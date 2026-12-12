//! `auth login`, `auth status`, `auth logout` and `auth reset`, and
//! [`Reader`]: reads on CBR's client API as one profile, renewing the ID
//! token by itself (the refresh token first, the password once if that is
//! refused).

use std::io::Write;

use pk_cli_auth::profile::store_signin;
use pk_cli_auth::vault::{Held, KEY_UNUSABLE};
use pk_cli_auth::{AuthLogin, AuthMethod, AuthStatus};
use pk_cli_config::profile::command::DropEntry;
use pk_cli_config::profile::leftovers::{Leftover, Leftovers, LeftoversArgs};
use pk_cli_config::profile::{Profiles, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::{output, CliError, Reason};
use pk_cli_secrets::{OnePassword, Secret};
use serde_json::json;

use crate::app::configured;
use crate::cli::{LoginCmd, BIN};
use crate::cognito::{self, Tokens};
use crate::http::{Answer, Client, Endpoints, Request};
use crate::session::{Login, LoginStore, Seen};

/// The client portal's key for `www2.cordblood.com/api`: public, sent by the
/// portal's own JavaScript to every visitor (docs/api.md, "The user token").
pub const WWW2_KEY: &str = "28957105-6e85-4eb0-8742-cf242faa2988";
/// What the client API takes as `app_name`.
pub const APP_NAME: &str = "cosi-cwp";
/// An ID token this close to its expiry is renewed before a read.
const RENEW_BEFORE: u64 = 120;

// ----------------------------------------------------------------- login

/// `auth login`. `load` reads the profiles as they are now: a sign-in whose
/// profile was removed meanwhile stores nothing.
pub fn login(
    cmd: &LoginCmd,
    signed_in: &StoredProfile,
    json: bool,
    quiet: bool,
    load: impl Fn() -> Result<Profiles, CliError>,
) -> Result<(), CliError> {
    login_in(&LoginStore::open()?, cmd, signed_in, json, quiet, load)
}

/// [`login`], into `store`.
fn login_in(
    store: &LoginStore,
    cmd: &LoginCmd,
    signed_in: &StoredProfile,
    json: bool,
    quiet: bool,
    load: impl Fn() -> Result<Profiles, CliError>,
) -> Result<(), CliError> {
    let profile = signed_in.name();
    if cmd.username_op.is_none() && cmd.username.as_deref().is_none_or(|u| u.trim().is_empty()) {
        return Err(CliError::Usage(
            "pass --username <EMAIL> or --username-op <REFERENCE>".into(),
        ));
    }
    // The keychain before a secret is read: what could not be stored is not
    // asked for, and no sign-in is spent on it.
    store.before_signin()?;
    let stored = !matches!(store.held(signed_in)?, Held::Nothing);
    if stored && !cmd.overwrite {
        return Err(CliError::Usage(format!(
            "a sign-in is already stored for profile `{profile}`; pass --overwrite to replace it \
             (`{BIN} auth logout --profile {profile}` removes it)"
        )));
    }
    let op = OnePassword::new();
    let username = match (&cmd.username, &cmd.username_op) {
        (Some(u), None) if !u.trim().is_empty() => Secret::new(u.trim().to_string()),
        (None, Some(reference)) => op.read(reference)?,
        _ => unreachable!("checked above"),
    };
    if username.is_empty() {
        return Err(CliError::Usage("the user name is empty".into()));
    }
    let password = cmd.password.read_with_op(&cmd.op, &op, Some("CBR password"))?;
    if password.is_empty() {
        return Err(CliError::Usage("the password is empty".into()));
    }
    let endpoints = Endpoints::current()?;
    let http = Client::new()?;
    let tokens = cognito::sign_in(&http, &endpoints.cognito, &username, &password)?;
    let now = crate::time::now_rfc3339();
    let mut login = Login {
        username,
        password,
        refresh_token: None,
        id_token: None,
        id_expires_at: None,
        signed_in_at: Some(now.clone()),
        used_at: Some(now),
    };
    keep(&mut login, tokens);
    store_signin(&store.lock, load, signed_in, |_| store.put(signed_in, &login))?;
    if !quiet {
        eprintln!("signed in; the sign-in is stored for profile `{profile}`");
    }
    if json {
        output::json(&AuthLogin::stored(true).to_json());
    }
    Ok(())
}

/// The new tokens into the login; a renewal keeps the refresh token stored.
fn keep(login: &mut Login, t: Tokens) {
    login.id_token = Some(t.id_token);
    login.id_expires_at = Some(crate::time::now() + t.expires_in);
    if let Some(r) = t.refresh_token {
        login.refresh_token = Some(r);
    }
}

// ---------------------------------------------------------------- status

/// Whether the profile has an entry, and the sign-in in it. A key that was not
/// given or is lost is an error: neither says the profile is signed out. A
/// damaged entry is there, with no sign-in to read and a warning on `say`.
fn held_by(
    store: &LoginStore,
    profile: &StoredProfile,
    say: &mut dyn Write,
) -> Result<(bool, Option<Login>), CliError> {
    Ok(match store.held(profile)? {
        Held::Nothing => (false, None),
        Held::Is(login) => (true, Some(login)),
        Held::Lost(e) if e.reason() == Some(KEY_UNUSABLE) => return Err(e),
        Held::Lost(e) => {
            let name = profile.name();
            let _ = writeln!(say, "warning: the sign-in stored for profile `{name}`: {e}");
            (true, None)
        }
    })
}

/// `auth status`: local facts only, no request.
pub fn status(stored_profile: &StoredProfile, json: bool, quiet: bool) -> Result<(), CliError> {
    let profile = stored_profile.name();
    let mut say: Box<dyn Write> = match quiet {
        true => Box::new(std::io::sink()),
        false => Box::new(std::io::stderr()),
    };
    let (stored, login) = held_by(&LoginStore::open()?, stored_profile, &mut *say)?;
    let mut status = AuthStatus::new(true, login.is_some(), AuthMethod::Password);
    status.account = Some(profile.to_string());
    status.credential_in_keychain = Some(stored);
    let signed_in_at = login.as_ref().and_then(|l| l.signed_in_at.clone());
    let used_at = login.as_ref().and_then(|l| l.used_at.clone());
    let token_expires_at = login.as_ref().and_then(|l| l.id_expires_at).map(crate::time::rfc3339);
    if json {
        let mut v = status.to_json();
        v["signed_in_at"] = json!(signed_in_at);
        v["used_at"] = json!(used_at);
        v["token_expires_at"] = json!(token_expires_at);
        v["renews_itself"] = json!(login.is_some());
        output::json(&v);
    } else {
        status.render();
        if let Some(at) = &signed_in_at {
            println!("Signed in:     {at}");
        }
        if let Some(at) = &used_at {
            println!("Last read:     {at}");
        }
        if let Some(at) = &token_expires_at {
            println!("Token until:   {at}");
        }
        if login.is_some() {
            println!("Renewal:       renews the token, or signs in again with the stored password");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- logout

pub fn logout(profile: &StoredProfile, json: bool, quiet: bool) -> Result<(), CliError> {
    let store = LoginStore::open()?;
    let removed = store.lock.forget(|| store.delete(profile))?;
    let profile = profile.name();
    if json {
        output::json(&json!({ "schema": "auth-logout/v1", "session_removed": removed }));
    } else if !quiet {
        eprintln!(
            "{}",
            if removed {
                format!("removed the sign-in stored for profile `{profile}`")
            } else {
                format!("no sign-in was stored for profile `{profile}`")
            }
        );
    }
    Ok(())
}

/// `profiles remove`: the profile's sign-in; `drop_entry` takes the profile out
/// of the config under the lock. A vault key is not needed.
pub fn remove_login(gone: &StoredProfile, drop_entry: DropEntry<'_>) -> Result<(), CliError> {
    remove_from(&LoginStore::open()?, gone, drop_entry)
}

/// [`remove_login`] over `store`.
fn remove_from(store: &LoginStore, gone: &StoredProfile, drop_entry: DropEntry<'_>) -> Result<(), CliError> {
    store.reachable()?;
    store.lock.forget_then(|| store.delete(gone), drop_entry).map(drop)
}

pub fn leftovers(args: &LeftoversArgs, found: &mut Leftovers) -> Result<(), CliError> {
    LoginStore::open()?.leftovers(args, found)
}

pub fn remove_leftover(left: &Leftover) -> Result<(), CliError> {
    remove_leftover_from(&LoginStore::open()?, left)
}

/// [`remove_leftover`] over `store`: refused, with nothing changed, when the
/// vault's key was not given or is lost.
fn remove_leftover_from(store: &LoginStore, left: &Leftover) -> Result<(), CliError> {
    store.read_key()?;
    store.remove_leftover(left)
}

/// What `auth reset` asks. One vault serves every `--config`, so it names
/// how many sign-ins no profile of this one has, when the vault can be
/// listed without a keychain dialog; its key is often why one resets it.
fn reset_question(store: &LoginStore, load: impl FnOnce() -> Result<Profiles, CliError>) -> String {
    let quietly = LeftoversArgs {
        no_dialog: true,
        ..Default::default()
    };
    let others = load().and_then(|profiles| {
        let mut found = Leftovers::new(BIN, &profiles)?;
        store.leftovers(&quietly, &mut found)?;
        Ok(found.list().leftovers.iter().map(|l| l.entries).sum::<usize>())
    });
    let others = match others {
        Ok(0) | Err(_) => String::new(),
        Ok(1) => ", 1 of them of no profile in this config".into(),
        Ok(n) => format!(", {n} of them of no profile in this config"),
    };
    format!(
        "Remove every sign-in in {BIN}'s vault{others}, and the vault's key? CBR is not told. \
         Every --config shares the vault. Each profile signs in again after"
    )
}

/// `auth reset`: every sign-in in the vault and its key, whichever `--config`
/// they are of, removed under the refresh lock and the vault's key lock
/// ([`LoginStore::clear`]). For a key that is lost or damaged, when no
/// sign-in reads; the profiles stay.
/// Destructive, so it asks on a terminal and needs `--force` otherwise
/// (exit 6), decided before the vault is opened.
pub fn reset(
    force: bool,
    interactive: bool,
    json: bool,
    quiet: bool,
    load: impl FnOnce() -> Result<Profiles, CliError>,
) -> Result<(), CliError> {
    let what = "remove every --config's sign-ins and the vault's key";
    pk_cli_core::confirm::require_confirmable(force, interactive, what)?;
    let store = LoginStore::open()?;
    if !force {
        pk_cli_core::confirm::confirm(force, &reset_question(&store, load))?;
    }
    let removed = store.clear()?;
    if json {
        output::json(&json!({ "schema": "auth-reset/v1", "removed": removed }));
    } else if !quiet {
        eprintln!("removed {removed} stored sign-in(s) and the vault's key");
    }
    Ok(())
}

// ---------------------------------------------------------------- reads

/// Reads as one profile: CBR's client API with the ID token, and the
/// `www2` user token when a certificate is read.
pub struct Reader {
    store: LoginStore,
    config: ConfigStore,
    profile: StoredProfile,
    login: Login,
    /// The stored sign-in `login` came from.
    seen: Seen,
    write_backs: WriteBacks,
    pub http: Client,
    pub endpoints: Endpoints,
    quiet: bool,
    /// Whether this run signed in with the password already: a second time
    /// in one run is an error, not another attempt.
    signed_in: bool,
    user_token: Option<Secret>,
    /// For `transaction_id`: distinct within a run.
    sequence: u32,
}

/// A run's writes of its sign-in back to the vault. The read each follows went
/// as it went, so a failure is a warning, once per run.
#[derive(Default)]
struct WriteBacks {
    warned: bool,
    /// Another process kept the lock for the whole wait. Waiting again after
    /// every request could hold the run up for minutes, so it writes no more.
    lock_held: bool,
}

impl WriteBacks {
    /// Whether it wrote.
    fn run(&mut self, write: impl FnOnce() -> Result<bool, CliError>) -> bool {
        if self.lock_held {
            return false;
        }
        write().unwrap_or_else(|e| {
            // The kind of a lock that was held, and of a keychain out of reach,
            // which a later write in this run does not get past either.
            self.lock_held = matches!(e.base(), CliError::Upstream(_));
            if !self.warned {
                eprintln!("warning: the sign-in's changes were not stored: {}", e.message());
                self.warned = true;
            }
            false
        })
    }
}

impl Reader {
    /// `config` says, when a change of the sign-in is kept, whether the profile
    /// is still there.
    pub fn open(config: ConfigStore, profile: &StoredProfile, quiet: bool) -> Result<Reader, CliError> {
        let store = LoginStore::open()?;
        let login = store.load(profile)?;
        Ok(Reader {
            store,
            config,
            profile: profile.clone(),
            seen: login.seen(),
            write_backs: WriteBacks::default(),
            login,
            http: Client::new()?,
            endpoints: Endpoints::current()?,
            quiet,
            signed_in: false,
            user_token: None,
            sequence: 0,
        })
    }

    /// The account's email: the client API looks the account up by it.
    pub fn username(&self) -> &Secret {
        &self.login.username
    }

    /// How many password sign-ins this run made: 0 or 1.
    pub fn sign_in_attempts(&self) -> u32 {
        u32::from(self.signed_in)
    }

    fn fresh(&self) -> bool {
        self.login.id_token.is_some()
            && self
                .login
                .id_expires_at
                .is_some_and(|at| at > crate::time::now() + RENEW_BEFORE)
    }

    /// A current ID token: the stored one, a renewed one, or one from a new
    /// sign-in with the stored password.
    fn id_token(&mut self, force_renew: bool) -> Result<Secret, CliError> {
        if !force_renew && self.fresh() {
            return Ok(copy(self.login.id_token.as_ref().expect("fresh means present")));
        }
        let renewed = match self.login.refresh_token.as_ref().map(copy) {
            Some(r) => match cognito::refresh(&self.http, &self.endpoints.cognito, &r) {
                Ok(t) => Some(t),
                Err(e) if e.is_auth() => None,
                Err(e) => return Err(e),
            },
            None => None,
        };
        let tokens = match renewed {
            Some(t) => t,
            None => self.sign_in_again()?,
        };
        keep(&mut self.login, tokens);
        self.save();
        Ok(copy(self.login.id_token.as_ref().expect("just kept")))
    }

    fn sign_in_again(&mut self) -> Result<Tokens, CliError> {
        if self.signed_in {
            return Err(CliError::Auth("CBR refused a token it issued in this run".into()));
        }
        if !self.quiet {
            eprintln!("the stored token has ended; signing in again");
        }
        // Marked before the attempt: a failed sign-in counts toward the
        // account's lock.
        self.signed_in = true;
        let t = cognito::sign_in(
            &self.http,
            &self.endpoints.cognito,
            &self.login.username,
            &self.login.password,
        )
        .map_err(|e| {
            if e.is_auth() {
                e.with_remedy(format!(
                    "{BIN} auth login --profile {} --overwrite with the account's current password",
                    self.profile.name()
                ))
            } else {
                e
            }
        })?;
        self.login.signed_in_at = Some(crate::time::now_rfc3339());
        Ok(t)
    }

    /// Keep the sign-in as it is now, with the time of the read, unless another
    /// sign-in replaced it or the profile was removed meanwhile.
    fn save(&mut self) {
        self.login.used_at = Some(crate::time::now_rfc3339());
        let load = || configured(&self.config);
        let wrote = self
            .write_backs
            .run(|| self.store.put_back(load, &self.profile, &self.seen, &self.login));
        if wrote {
            self.seen = self.login.seen();
        }
    }

    /// `transaction_id`: the portal's form, the time to the hundredth of a
    /// second, `yyyyMMddHHmmss` and two digits.
    fn transaction_id(&mut self) -> String {
        self.sequence += 1;
        let ms = crate::time::now_millis();
        let secs = i64::try_from(ms / 1000).unwrap_or(0);
        let stamp: String = pk_cli_core::dates::fmt_rfc3339(secs)
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        format!("{stamp}{:02}", (ms % 1000 / 10 + u128::from(self.sequence)) % 100)
    }

    /// GET `path` (with its query) on the client API. An answer that says
    /// the token was refused renews it once and reads again.
    pub fn api_get(&mut self, path: &str) -> Result<Answer, CliError> {
        if !path.starts_with('/') || path.contains("://") {
            return Err(CliError::Usage(format!(
                "`{path}`: give a path under the client API, starting with /"
            )));
        }
        let url = format!("{}{path}", self.endpoints.api);
        let mut renew = false;
        loop {
            let token = self.id_token(renew)?;
            let tid = self.transaction_id();
            let a = self.http.send(
                Request::get(&url)
                    .header("Authorization", token.expose())
                    .header("app_name", APP_NAME)
                    .header("transaction_id", tid)
                    .header("Origin", "https://clients.cordblood.com"),
            )?;
            if (a.status == 401 || (a.status == 403 && token_refused(&a))) && !renew {
                renew = true;
                continue;
            }
            if a.status == 401 || a.status == 403 {
                return Err(
                    CliError::Auth(format!("CBR's client API refused a new token ({})", a.status))
                        .because(Reason::CredentialRefused),
                );
            }
            self.save();
            return Ok(a);
        }
    }

    /// The `www2` user token: a sign-in with the email and password at
    /// `User/AuthenticateOnly`, once per run, as the portal makes after its
    /// own sign-in.
    pub fn user_token(&mut self) -> Result<Secret, CliError> {
        if let Some(t) = &self.user_token {
            return Ok(copy(t));
        }
        let url = format!("{}/User/AuthenticateOnly", self.endpoints.www2);
        let body = json!({ "email": self.login.username.expose(), "password": self.login.password.expose() });
        let a = self.http.send(
            Request::post(&url, "application/json", body.to_string())
                .header("cwpapikey", WWW2_KEY)
                .header("Origin", "https://clients.cordblood.com"),
        )?;
        if a.status == 401 || a.status == 403 {
            return Err(
                CliError::Auth(format!("www2.cordblood.com refused the sign-in ({})", a.status))
                    .because(Reason::CredentialRefused),
            );
        }
        if !a.ok() {
            return Err(CliError::Upstream(format!(
                "www2.cordblood.com answered {} to the sign-in",
                a.status
            )));
        }
        let v = a.json("www2.cordblood.com")?;
        let token = v["token"].as_str().filter(|t| !t.is_empty()).ok_or_else(|| {
            CliError::Auth("www2.cordblood.com's sign-in answered no user token".into())
                .because(Reason::CredentialRefused)
        })?;
        let t = Secret::new(token.to_string());
        self.user_token = Some(copy(&t));
        Ok(t)
    }
}

/// A second handle on a secret (`Secret` is deliberately not `Clone`).
fn copy(s: &Secret) -> Secret {
    Secret::new(s.expose().to_string())
}

/// API Gateway's answer to an expired or refused token.
fn token_refused(a: &Answer) -> bool {
    let t = a.text().to_ascii_lowercase();
    t.contains("expired") || t.contains("unauthorized") || t.contains("not authorized")
}

/// `api GET <PATH>`: the answer's body on stdout or to a file, its status
/// and type on stderr.
pub fn api(reader: &mut Reader, path: &str, out: Option<&std::path::Path>, quiet: bool) -> Result<(), CliError> {
    let a = reader.api_get(path)?;
    if !quiet {
        eprintln!(
            "{} {} ({} bytes)",
            a.status,
            a.content_type.as_deref().unwrap_or("no type"),
            a.body.len()
        );
    }
    match out {
        Some(p) => crate::fsutil::write_private(p, &a.body)?,
        None => {
            use std::io::Write;
            std::io::stdout()
                .write_all(&a.body)
                .map_err(|e| CliError::Other(format!("writing stdout: {e}")))?;
        }
    }
    if a.status >= 400 {
        return Err(CliError::Upstream(format!("CBR's client API answered {}", a.status)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pk_cli_auth::refresh_lock::RefreshLock;
    use pk_cli_auth::vault::{MemoryKeys, Refusal, Vault};
    use pk_cli_config::profile::{ProfileName, StorageName};
    use std::cell::Cell;
    use std::sync::Arc;
    use std::time::Duration;

    /// A vault folder of the test's own, not made yet.
    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("cordblood-auth-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// A profile a release from before storage names added.
    fn stored(name: &str) -> StoredProfile {
        let profiles: Profiles = serde_json::from_str(&format!(r#"{{"{name}":{{}}}}"#)).unwrap();
        profiles.stored(&ProfileName::parse(name).unwrap()).unwrap()
    }

    fn dummy() -> Login {
        Login {
            username: Secret::new("dummy@example.com"),
            password: Secret::new("dummy-password"),
            refresh_token: None,
            id_token: None,
            id_expires_at: None,
            signed_in_at: Some("2026-01-02T03:04:05Z".into()),
            used_at: None,
        }
    }

    /// One vault serves every `--config`: the question says so, with how many
    /// sign-ins are of no profile here. Counting them asks the person nothing:
    /// with a keychain that would show a dialog, the number is left out.
    #[test]
    fn a_reset_says_what_it_takes_from_other_configs() {
        let dir = temp_dir("reset");
        let keys = Arc::new(MemoryKeys::new());
        let open = || LoginStore::with_vault(Vault::new(keys.clone(), dir.join("vault")));
        for name in ["adult1", "adult2"] {
            open().put(&stored(name), &dummy()).unwrap();
        }
        let one = || Ok(serde_json::from_str(r#"{"adult1":{}}"#).unwrap());
        let asked = reset_question(&open(), one);
        assert!(asked.contains("vault, 1 of them of no profile"), "{asked}");
        keys.refuse(Refusal::Denied);
        let reads = keys.reads();
        let asked = reset_question(&open(), one);
        assert!(!asked.contains("of them"), "{asked}");
        assert!(asked.contains("Every --config shares the vault"), "{asked}");
        assert_eq!(keys.reads(), reads, "a dialog");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `auth status` of an entry that does not read: it is there, and not signed
    /// in. Another profile's is not touched by it.
    #[test]
    fn a_damaged_entry_is_stored_and_not_signed_in() {
        let dir = temp_dir("damaged");
        let keys = Arc::new(MemoryKeys::new());
        let open = || LoginStore::with_vault(Vault::new(keys.clone(), dir.join("vault")));
        for name in ["adult1", "adult2"] {
            open().put(&stored(name), &dummy()).unwrap();
        }
        let vault = Vault::new(keys.clone(), dir.join("vault"));
        vault.put("adult1", &Secret::new("not-a-sign-in")).unwrap();
        let of = |name: &str| {
            let mut said = Vec::new();
            let held = held_by(&open(), &stored(name), &mut said).unwrap();
            (held, String::from_utf8(said).unwrap())
        };
        let (held, said) = of("adult1");
        assert!(matches!(held, (true, None)));
        assert!(
            said.starts_with("warning: the sign-in stored for profile `adult1`: "),
            "{said}"
        );
        assert!(said.contains("cordblood auth logout --profile adult1"), "{said}");
        assert!(!said.contains("not-a-sign-in"), "{said}");
        let (held, said) = of("adult2");
        assert!(matches!(held, (true, Some(_))) && said.is_empty());
        assert!(matches!(of("adult3").0, (false, None)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A stored sign-in, also one that does not read, is replaced only with
    /// `--overwrite`, which is said before the password is read.
    #[test]
    fn a_stored_sign_in_is_replaced_with_overwrite_only() {
        use clap::Parser;
        let dir = temp_dir("overwrite");
        let keys = Arc::new(MemoryKeys::new());
        let open = || LoginStore::with_vault(Vault::new(keys.clone(), dir.join("vault")));
        let there: Profiles = serde_json::from_str(r#"{"adult1":{}}"#).unwrap();
        // A variable that is not set is exit 2 as well, with another message.
        let refused = |words: &[&str]| {
            let base = [
                "cordblood",
                "auth",
                "login",
                "--username",
                "u",
                "--from-env",
                "CORDBLOOD_TEST_NOT_SET",
            ];
            let cli = crate::cli::Cli::try_parse_from(base.iter().chain(words)).unwrap();
            let crate::cli::Command::Auth(crate::cli::AuthCmd::Login(cmd)) = cli.command else {
                panic!("not auth login")
            };
            let load = || Ok(there.clone());
            login_in(&open(), &cmd, &stored("adult1"), false, true, load).unwrap_err()
        };
        let vault = Vault::new(keys.clone(), dir.join("vault"));
        for damaged in [false, true] {
            open().put(&stored("adult1"), &dummy()).unwrap();
            if damaged {
                vault.put("adult1", &Secret::new("not-a-sign-in")).unwrap();
            }
            let e = refused(&[]);
            assert_eq!(e.exit_code(), 2, "{e}");
            assert!(e.message().contains("already stored"), "{e}");
            assert!(refused(&["--overwrite"]).message().contains("CORDBLOOD_TEST_NOT_SET"));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A keychain that does not give the key has lost nothing: a new sign-in
    /// and the removal of a leftover stop before a secret is read, with every
    /// file as it was, also for a profile with none beside another's, and `auth
    /// status` has the error. `auth logout` and `profiles remove` read no key,
    /// and stop only where nothing can be deleted. With the key lost, each names
    /// the way out.
    #[test]
    fn a_keychain_that_does_not_give_the_key_stops_with_nothing_changed() {
        let dir = temp_dir("refused");
        let keys = Arc::new(MemoryKeys::new());
        let open = || LoginStore::with_vault(Vault::new(keys.clone(), dir.join("vault")));
        let profiles: Profiles = serde_json::from_str(r#"{"adult1":{},"adult3":{}}"#).unwrap();
        // Reaching the password would be exit 2: the variable is not set.
        let cmd = {
            use clap::Parser;
            let words = [
                "cordblood",
                "auth",
                "login",
                "--username",
                "u",
                "--from-env",
                "CORDBLOOD_TEST_NOT_SET",
                "--overwrite",
            ];
            match crate::cli::Cli::try_parse_from(words).unwrap().command {
                crate::cli::Command::Auth(crate::cli::AuthCmd::Login(cmd)) => cmd,
                _ => panic!("not auth login"),
            }
        };
        let sign_in = |who: &str| login_in(&open(), &cmd, &stored(who), false, true, || Ok(profiles.clone()));
        let status = || held_by(&open(), &stored("adult1"), &mut Vec::new()).map(drop);
        let left = Leftover {
            storage_name: StorageName::parse("adult2").unwrap(),
            entries: 1,
            browser_profile: false,
            files: 0,
        };
        let leftover = || remove_leftover_from(&open(), &left);
        for name in ["adult1", "adult2"] {
            open().put(&stored(name), &dummy()).unwrap();
        }
        let files = || {
            let all = std::fs::read_dir(dir.join("vault")).unwrap();
            let mut all: Vec<_> = all.map(|f| f.unwrap().path()).collect();
            all.sort();
            let read = |f: std::path::PathBuf| (f.clone(), std::fs::read(f).unwrap());
            all.into_iter().map(read).collect::<Vec<_>>()
        };
        let before = files();
        let dropped = Cell::new(0);
        let remove = || {
            let drop_entry = || {
                dropped.set(dropped.get() + 1);
                Ok(())
            };
            remove_from(&open(), &stored("adult1"), &drop_entry)
        };
        let refusals = Refusal::ALL.map(Some).into_iter().chain([None]);
        for (how, code) in refusals.zip([1, 3, 3, 5]) {
            match how {
                Some(how) => keys.refuse(how),
                None => keys.cut_off(),
            }
            for r in [sign_in("adult1"), sign_in("adult3"), status(), leftover()] {
                let e = r.unwrap_err();
                assert!(e.key_not_given(), "{how:?}: {e}");
                assert_eq!((e.exit_code(), files()), (code, before.clone()), "{how:?}: {e}");
            }
            if how.is_none() {
                assert_eq!(remove().unwrap_err().exit_code(), 5);
                assert_eq!((files(), dropped.get()), (before.clone(), 0));
            }
            keys.reconnect();
        }
        assert_eq!(sign_in("adult1").unwrap_err().exit_code(), 2);
        keys.forget();
        for r in [sign_in("adult1"), sign_in("adult3"), status(), leftover()] {
            let e = r.unwrap_err();
            assert!(e.remedy().unwrap().starts_with("cordblood auth reset"), "{e}");
            assert_eq!(files(), before);
        }
        let reads = keys.reads();
        remove().unwrap();
        assert_eq!((files().len(), dropped.get()), (before.len() - 1, 1));
        assert_eq!(keys.reads(), reads, "a dialog");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A lock another process keeps is waited for once in a run. Any other
    /// failure is over at once, so the next change is tried again.
    #[test]
    fn a_lock_that_is_held_is_waited_for_once_in_a_run() {
        let lock = RefreshLock::for_test().wait_at_most(Duration::from_millis(50));
        let tried = Cell::new(0);
        let mut runs = WriteBacks::default();
        let mut write = |answer: fn() -> Result<bool, CliError>| {
            let wrote = runs.run(|| {
                tried.set(tried.get() + 1);
                lock.hold(answer)
            });
            (tried.get(), wrote, runs.warned)
        };
        assert_eq!(write(|| Ok(true)), (1, true, false));
        let unread = || Err(CliError::Other("the config does not read".into()));
        assert_eq!(write(unread), (2, false, true));
        let held = RefreshLock::at(lock.path()).hold(|| Ok([write(|| Ok(true)), write(|| Ok(true))]));
        assert_eq!(held.unwrap(), [(3, false, true); 2]);
        assert_eq!(write(|| Ok(true)), (3, false, true));
    }
}
