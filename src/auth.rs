//! `auth login`, `auth status`, `auth logout` and `auth reset`, and
//! [`Reader`]: reads on CBR's client API as one profile, renewing the ID
//! token by itself (the refresh token first, the password once if that is
//! refused).

use std::cell::Cell;
use std::io::Write;
use std::time::Duration;

use pk_cli_auth::profile::store_signin;
use pk_cli_auth::vault::{Held, KEY_UNUSABLE};
use pk_cli_auth::{AuthLogin, AuthMethod, AuthStatus};
use pk_cli_config::profile::command::DropEntry;
use pk_cli_config::profile::leftovers::{Leftover, Leftovers, LeftoversArgs};
use pk_cli_config::profile::{ProfileName, Profiles, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::{confirm, output, CliError, Reason};
use pk_cli_secrets::{OnePassword, Secret};
use serde_json::json;

use crate::app::configured;
use crate::cli::{LoginCmd, BIN};
use crate::cognito::{self, Tokens};
use crate::http::{Answer, Client, Endpoints, Request};
use crate::password_guard::{send_password, PasswordBlock, PasswordGuard, Sender, Unsigned, Why};
use crate::reauth::RunRenewal;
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
    let tokens =
        cognito::sign_in(&http, &endpoints.cognito, &username, &password).map_err(|unsigned| unsigned.error)?;
    let now = crate::time::now_rfc3339();
    let mut login = Login {
        username,
        password,
        refresh_token: None,
        id_token: None,
        id_expires_at: None,
        signed_in_at: Some(now.clone()),
        used_at: Some(now),
        guard: PasswordGuard::for_new_password()?,
        www2_guard: PasswordGuard::for_new_password()?,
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

/// The command that stores a password again.
fn sign_in_again(profile: &ProfileName) -> String {
    format!("{BIN} auth login --overwrite --profile {profile} --username <EMAIL> --stdin")
}

/// What a person can do about `block`.
fn way_on(profile: &ProfileName, block: &PasswordBlock) -> String {
    let new = sign_in_again(profile);
    let retry = format!("{BIN} auth retry --profile {profile}");
    match (block.why, &block.again_at) {
        (_, Some(at)) => format!("a command after {at} sends it once more, and {retry} now"),
        (Why::Refused, None) => format!("with the account's current password, {new}"),
        (Why::Locked, None) => format!(
            "the account may be locked: wait, or reset the password at clients.cordblood.com; then {new}, or with the \
             same password {retry}"
        ),
        // A code at every sign-in: each try would send another one.
        (Why::NeedsPerson, None) => format!(
            "sign in at clients.cordblood.com and finish what it asks. Once it asks for nothing more, {retry}, or with \
             another password, {new}. If it asks for a code each time, turn that off there first, or read the account \
             there"
        ),
        (Why::OutcomeUnknown, None) => format!("{retry} sends it once more; with another password, {new}"),
    }
}

/// An earlier run's try of the stored password stops this one. Nothing is sent.
fn blocked(profile: &ProfileName, block: &PasswordBlock) -> CliError {
    CliError::Auth(format!(
        "the password stored for profile `{profile}` was sent on {}, and CBR {}; it is not sent \
         again {}, since failed sign-ins can lock the account",
        block.at,
        block.why.said(),
        until(block)
    ))
    .because(block.why.reason())
    .with_remedy(way_on(profile, block))
}

fn until(block: &PasswordBlock) -> String {
    match &block.again_at {
        Some(at) => format!("before {at}"),
        None => "by itself".into(),
    }
}

/// [`blocked`] by the certificate's sign-in, which stops that alone.
fn www2_blocked(profile: &ProfileName, block: &PasswordBlock) -> CliError {
    CliError::Auth(format!(
        "the password stored for profile `{profile}` was sent to www2.cordblood.com for a certificate on {}, and it \
         {}; it is not sent there again {}. Everything but the certificates is read as before",
        block.at,
        block.why.said(),
        until(block)
    ))
    .because(block.why.reason())
    .with_remedy(way_on(profile, block))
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

/// `password_block` in `auth-status/v1`, as cli-common v0.57.0 prints it.
fn block_json(b: &PasswordBlock) -> serde_json::Value {
    let mut v = json!({ "reason": b.why.reason().slug(), "at": b.at });
    if let Some(at) = &b.again_at {
        v["again_at"] = json!(at);
    }
    v
}

/// `auth status`: local facts only, no request.
pub fn status(stored_profile: &StoredProfile, json: bool, quiet: bool) -> Result<(), CliError> {
    let profile = stored_profile.name();
    let mut say: Box<dyn Write> = match quiet {
        true => Box::new(std::io::sink()),
        false => Box::new(std::io::stderr()),
    };
    let (stored, login) = held_by(&LoginStore::open()?, stored_profile, &mut *say)?;
    let now = crate::time::now();
    let record = login.as_ref().and_then(|l| l.guard.record().cloned());
    let www2 = login.as_ref().and_then(|l| l.www2_guard.record().cloned());
    let stopped = login.as_ref().is_some_and(|l| l.guard.blocked(now).is_some());
    let token_valid = login.as_ref().is_some_and(fresh);
    // The refresh token needs no password; a refused one is not kept.
    let renews = login.as_ref().is_some_and(|l| !stopped || l.refresh_token.is_some());
    let usable = renews || token_valid;
    let mut status = AuthStatus::new(true, usable, AuthMethod::Password);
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
        v["renews_itself"] = json!(renews);
        if let Some(b) = &record {
            v["password_block"] = block_json(b);
        }
        if let Some(b) = &www2 {
            v["certificate_block"] = block_json(b);
        }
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
        if let Some(b) = &record {
            println!("Password:      sent on {}; CBR {}", b.at, b.why.said());
            println!("               {}", way_on(profile, b));
        } else if login.is_some() {
            println!("Renewal:       renews the token, or signs in again with the stored password");
        }
        if let Some(b) = &www2 {
            println!("Certificates:  {}", www2_blocked(profile, b).message());
            println!("               {}", way_on(profile, b));
        }
    }
    Ok(())
}

// ----------------------------------------------------------------- retry

/// `auth retry`: a person confirmed that the stored password is sent once more,
/// after a try that stopped the runs. Whatever comes of it is on record again.
pub fn retry(
    config: ConfigStore,
    profile: &StoredProfile,
    common: &pk_cli_core::CommonArgs,
    force: bool,
) -> Result<(), CliError> {
    let what = "send the stored password once more";
    confirm::require_confirmable(force, common.interactive(), what)?;
    let mut reader = Reader::open(config, profile, common.quiet)?;
    // CBR's own sign-in first: its record stops the certificate's as well.
    let own = reader.login.guard.record().cloned();
    let www2 = reader.login.www2_guard.record().cloned();
    let (Some(block), certificates) = (own.clone().or(www2), own.is_none()) else {
        // `signed_in` says that a sign-in is stored, as `auth status` does. Nobody
        // asked whether its password is right: `sent`.
        if common.json {
            output::json(
                &json!({ "schema": "auth-retry/v1", "signed_in": true, "sent": false, "certificates_blocked": false }),
            );
        } else if !common.quiet {
            eprintln!(
                "nothing to retry: no failed try holds back the password stored for profile `{}`",
                profile.name()
            );
        }
        return Ok(());
    };
    let question = match certificates {
        false => format!(
            "The password was sent on {} and CBR {}. Send it once more? A failed sign-in counts toward the \
             account's lock",
            block.at,
            block.why.said()
        ),
        true => format!(
            "The password was sent to www2.cordblood.com for a certificate on {}, and it {}. Send it there once \
             more? A failed sign-in can count toward the account's lock",
            block.at,
            block.why.said()
        ),
    };
    confirm::confirm(force, &question)?;
    match certificates {
        false => reader.renew(Sender::Person(&block))?,
        true => drop(reader.new_user_token(Sender::Person(&block))?),
    }
    let still = reader.login.www2_guard.blocked(crate::time::now()).is_some();
    if common.json {
        // `auth-retry/v1`, and two fields of cordblood's own.
        output::json(&json!({
            "schema": "auth-retry/v1",
            "signed_in": true, "sent": true,
            "sign_in": if certificates { "certificates" } else { "cbr" },
            "certificates_blocked": still,
        }));
    } else if !common.quiet {
        eprintln!(
            "{}",
            match certificates {
                false => "signed in; commands sign in by themselves again",
                true => "www2.cordblood.com took the password; certificates are read again",
            }
        );
    }
    if still && !common.quiet {
        eprintln!(
            "certificates are still skipped: `{BIN} auth retry --profile {}` sends the password to \
             www2.cordblood.com once more",
            profile.name()
        );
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
pub fn remove_login(store: &LoginStore, gone: &StoredProfile, drop_entry: DropEntry<'_>) -> Result<(), CliError> {
    store.reachable()?;
    store.lock.forget_then(|| store.delete(gone), drop_entry).map(drop)
}

/// `profiles leftovers --remove`: refused, with nothing changed, when the
/// vault's key was not given or is lost.
pub fn remove_leftover(store: &LoginStore, left: &Leftover) -> Result<(), CliError> {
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
    renewal: RunRenewal,
    user_token: Option<Secret>,
    /// The `www2` sign-ins of this run, one per certificate until one fails.
    user_tokens: RunRenewal,
    /// Whether the failed one of those is about `www2` alone.
    www2_failed: bool,
    /// For `transaction_id`: distinct within a run.
    sequence: u32,
}

/// A run's writes of its sign-in back to the vault. The read each follows went
/// as it went, so a failure is a warning, once per run.
#[derive(Default)]
struct WriteBacks {
    /// `--quiet`: the warning is left out.
    quiet: bool,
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
            if !self.warned && !self.quiet {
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
        Reader::over(LoginStore::open()?, Endpoints::current()?, config, profile, quiet)
    }

    /// [`open`](Self::open) with the sign-ins of `store`, at `endpoints`: a test's.
    fn over(
        store: LoginStore,
        endpoints: Endpoints,
        config: ConfigStore,
        profile: &StoredProfile,
        quiet: bool,
    ) -> Result<Reader, CliError> {
        let login = store.load(profile)?;
        Ok(Reader {
            store,
            config,
            profile: profile.clone(),
            seen: login.seen(),
            write_backs: WriteBacks {
                quiet,
                ..Default::default()
            },
            login,
            http: Client::new()?,
            endpoints,
            quiet,
            signed_in: false,
            renewal: RunRenewal::default(),
            user_token: None,
            user_tokens: RunRenewal::default(),
            www2_failed: false,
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

    /// A current ID token: the stored one, one another run stored meanwhile, or a
    /// new one ([`Reader::renew`]).
    fn id_token(&mut self, refused: bool) -> Result<Secret, CliError> {
        if refused || !fresh(&self.login) {
            self.renew(Sender::Run)?;
        }
        Ok(copy(self.login.id_token.as_ref().expect("renew leaves a token")))
    }

    /// The stored sign-in with a usable token, under the lock
    /// ([`LoginStore::renew`]): as another run renewed it meanwhile, or renewed
    /// here with the refresh token, or with the password as it is stored now,
    /// unless an earlier try of it stops this one.
    /// With [`Sender::Person`] the password is sent, whatever the refresh token
    /// would give. A failure is the run's one ([`RunRenewal`]).
    fn renew(&mut self, sender: Sender<'_>) -> Result<(), CliError> {
        let renewal = std::mem::take(&mut self.renewal);
        let done = renewal.renew(|| self.renew_now(sender));
        self.renewal = renewal;
        done
    }

    fn renew_now(&mut self, sender: Sender<'_>) -> Result<(), CliError> {
        if self.signed_in {
            return Err(CliError::Auth("CBR refused a token it issued in this run".into()));
        }
        let (http, base, quiet) = (&self.http, &self.endpoints.cognito, self.quiet);
        let profile = self.profile.name();
        let mine = held_token(&self.login);
        // Marked before the attempt: a failed sign-in counts toward the
        // account's lock.
        let asked = Cell::new(false);
        let renewed = self.store.renew(
            || configured(&self.config),
            &self.profile,
            &self.login.username,
            |stored| match sender {
                Sender::Run => held_token(stored) == mine || !fresh(stored),
                // `send_password` compares what is there with what was confirmed.
                Sender::Person(_) => true,
            },
            |stored, save| {
                http.within(RENEWAL_LIMIT, || {
                    let refresh = stored.refresh_token.as_ref().map(copy);
                    if let Some(refresh) = refresh.filter(|_| sender == Sender::Run) {
                        match cognito::refresh(http, base, &refresh) {
                            Ok(t) => {
                                keep(stored, t);
                                return Ok(());
                            }
                            Err(e) if e.is_auth() => {
                                // Over for sure: `auth status` must not count on them.
                                (stored.refresh_token, stored.id_token) = (None, None);
                                if stored.guard.blocked(crate::time::now()).is_some() {
                                    // Nothing below stores that then.
                                    let _ = save(stored);
                                }
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    if sender == Sender::Run {
                        // Over for sure: `auth status` must not call it valid.
                        stored.id_token = None;
                    }
                    let t = send_stored(stored, profile, Site::Cbr, sender, save, |l| {
                        asked.set(true);
                        if !quiet {
                            eprintln!("the stored token has ended; signing in again");
                        }
                        cognito::sign_in(http, base, &l.username, &l.password)
                    })?;
                    stored.signed_in_at = Some(crate::time::now_rfc3339());
                    keep(stored, t);
                    Ok(())
                })
            },
        );
        self.signed_in |= asked.get();
        let (login, unstored) = renewed?;
        self.take(sender, login, unstored)
    }

    /// Go on with the sign-in as it is stored now.
    fn take(&mut self, sender: Sender<'_>, login: Login, unstored: Option<CliError>) -> Result<(), CliError> {
        self.seen = login.seen();
        self.login = login;
        match (sender, unstored) {
            (Sender::Run, Some(e)) => drop(self.write_backs.run(|| Err(e))),
            // The record is still there, and stops the next command.
            (Sender::Person(_), Some(e)) => {
                return Err(e.with_note("the password signed in, but that could not be stored, so commands still stop"))
            }
            (_, None) => {}
        }
        Ok(())
    }

    /// Keep the time of the read, and nothing else: the stored tokens can be
    /// another run's, newer than these. Not over another sign-in, and not for a
    /// profile that was removed meanwhile.
    fn save(&mut self) {
        let load = || configured(&self.config);
        self.write_backs.run(|| {
            self.store.put_back(load, &self.profile, &self.seen, |stored| {
                stored.used_at = Some(crate::time::now_rfc3339());
            })
        });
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
    ///
    /// The inner error is the certificate's: the password is held back, or `www2`
    /// did not take it. The outer one ends the run, as a sign-in that is gone or is
    /// another account's by now.
    pub fn user_token(&mut self) -> Result<Result<Secret, CliError>, CliError> {
        if let Some(t) = &self.user_token {
            return Ok(Ok(copy(t)));
        }
        let renewal = std::mem::take(&mut self.user_tokens);
        let done = renewal.renew(|| self.new_user_token(Sender::Run));
        self.user_tokens = renewal;
        match done {
            Err(e) if !self.www2_failed => Err(e),
            done => Ok(done),
        }
    }

    /// The password is the stored one, so the lock is the same, and CBR's record
    /// stops it too. What `www2` answers is on a record of its own.
    fn new_user_token(&mut self, sender: Sender<'_>) -> Result<Secret, CliError> {
        let url = format!("{}/User/AuthenticateOnly", self.endpoints.www2);
        let (http, profile) = (&self.http, self.profile.name());
        let (token, www2) = (Cell::new(None), Cell::new(false));
        let renewed = self.store.renew(
            || configured(&self.config),
            &self.profile,
            &self.login.username,
            |_| true,
            |stored, save| {
                http.within(RENEWAL_LIMIT, || {
                    let now = crate::time::now();
                    www2.set(stored.guard.blocked(now).or(stored.www2_guard.blocked(now)).is_some());
                    if let Some(b) = stored.guard.blocked(now) {
                        let e = blocked(profile, b);
                        return Err(match sender {
                            Sender::Run => e,
                            // `auth retry` asks for this one only while CBR has no
                            // record: another command got it since.
                            Sender::Person(_) => refused_meanwhile(e),
                        });
                    }
                    let send = |l: &Login| {
                        www2.set(true);
                        user_token_of(http, &url, l)
                    };
                    token.set(Some(send_stored(stored, profile, Site::Www2, sender, save, send)?));
                    Ok(())
                })
            },
        );
        self.www2_failed = www2.get();
        let (login, unstored) = renewed?;
        self.take(sender, login, unstored)?;
        let t: Secret = token.into_inner().expect("set by the sign-in");
        self.user_token = Some(copy(&t));
        Ok(t)
    }
}

/// How long a renewal's requests may take together. It holds the lock, which
/// another run waits 75 seconds for.
const RENEWAL_LIMIT: Duration = Duration::from_secs(60);

/// Whether the sign-in's ID token is good for a while yet.
fn fresh(login: &Login) -> bool {
    login.id_token.is_some()
        && login
            .id_expires_at
            .is_some_and(|at| at > crate::time::now() + RENEW_BEFORE)
}

fn held_token(login: &Login) -> Option<String> {
    login.id_token.as_ref().map(|t| t.expose().to_string())
}

/// What [`send_password`] says when another record is there than the one a person
/// was asked about, for CBR's record under a retry of the certificates' sign-in.
fn refused_meanwhile(now: CliError) -> CliError {
    let e = CliError::Other(format!(
        "another command tried the stored password since this was asked, so nothing was sent: {}",
        now.message()
    ))
    .because(Reason::Provider("password_state_changed"));
    match now.remedy() {
        Some(remedy) => e.with_remedy(remedy),
        None => e,
    }
}

/// Where the stored password goes, each with a record of its own.
#[derive(Clone, Copy, PartialEq)]
enum Site {
    Cbr,
    Www2,
}

impl Site {
    fn guard(self, login: &mut Login) -> &mut PasswordGuard {
        match self {
            Site::Cbr => &mut login.guard,
            Site::Www2 => &mut login.www2_guard,
        }
    }
}

/// [`send_password`] with the password of `stored`.
fn send_stored<T>(
    stored: &mut Login,
    profile: &ProfileName,
    site: Site,
    sender: Sender<'_>,
    save: &dyn Fn(&Login) -> Result<(), CliError>,
    send: impl FnOnce(&Login) -> Result<T, Unsigned>,
) -> Result<T, CliError> {
    let sent = Cell::new(false);
    send_password(
        stored,
        |l| site.guard(l),
        crate::time::now(),
        sender,
        save,
        |b| match site {
            Site::Cbr => blocked(profile, b),
            Site::Www2 => www2_blocked(profile, b),
        },
        |l| {
            sent.set(true);
            send(l)
        },
    )
    .map_err(|e| match site.guard(stored).record() {
        // Nothing was sent: the error says itself what to do.
        _ if !sent.get() => e,
        // The first run it happened to says what to do too.
        Some(b) if matches!(b.why, Why::Refused | Why::NeedsPerson) || e.remedy().is_none() => {
            e.with_remedy(way_on(profile, b))
        }
        // A block at the edge is not lifted by another password.
        None if e.is_auth() && e.remedy().is_none() && e.reason() != Some(Reason::Forbidden) => {
            e.with_remedy(sign_in_again(profile))
        }
        _ => e,
    })
}

/// The portal's second sign-in, at `www2` (docs/api.md, "The user token").
fn user_token_of(http: &Client, url: &str, login: &Login) -> Result<Secret, Unsigned> {
    let unknown = |e| Unsigned::because(Why::OutcomeUnknown, e);
    let body = json!({ "email": login.username.expose(), "password": login.password.expose() });
    let a = http
        .try_send(
            Request::post(url, "application/json", body.to_string())
                .header("cwpapikey", WWW2_KEY)
                .header("Origin", "https://clients.cordblood.com"),
        )
        .map_err(|(sent, e)| if sent { unknown(e) } else { Unsigned::untried(e) })?;
    match a.status {
        // The password or the portal's public key: it does not say which.
        401 => Err(unknown(
            CliError::Auth("www2.cordblood.com refused the sign-in (401)".into()).because(Reason::CredentialRefused),
        )),
        // A block at its edge: not the password.
        403 => Err(Unsigned::untried(
            CliError::Auth("www2.cordblood.com refused the sign-in (403)".into()).because(Reason::Forbidden),
        )),
        429 | 500.. => Err(Unsigned::untried(CliError::Upstream(format!(
            "www2.cordblood.com answered {} to the sign-in",
            a.status
        )))),
        // Any other status may say something of the password.
        _ if !a.ok() => Err(unknown(CliError::Upstream(format!(
            "www2.cordblood.com answered {} to the sign-in",
            a.status
        )))),
        _ => {
            let v = a.json("www2.cordblood.com").map_err(unknown)?;
            let token = v["token"].as_str().filter(|t| !t.is_empty());
            token.map(|t| Secret::new(t.to_string())).ok_or_else(|| {
                unknown(
                    CliError::Auth("www2.cordblood.com's sign-in answered no user token".into())
                        .because(Reason::CredentialRefused),
                )
            })
        }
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
            guard: Default::default(),
            www2_guard: Default::default(),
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
        let leftover = || remove_leftover(&open(), &left);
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
            remove_login(&open(), &stored("adult1"), &drop_entry)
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

    /// `auth retry` asked about the certificates' sign-in, and another command got
    /// the password refused by CBR before the answer: that state is new, so it is
    /// exit 1 with nothing sent. A run on the same record is exit 3.
    #[test]
    fn a_certificates_retry_stops_when_cbr_refused_meanwhile() {
        let dir = temp_dir("meanwhile");
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.json");
        std::fs::write(&config, r#"{"profiles":{"adult1":{}}}"#).unwrap();
        let config = ConfigStore::new(BIN).with_override(Some(config)).with_lock_dir(&dir);
        let keys = Arc::new(MemoryKeys::new());
        let open = || LoginStore::with_vault(Vault::new(keys.clone(), dir.join("vault")));
        let on_record = |why: &str| -> PasswordGuard {
            let at = crate::time::now_rfc3339();
            serde_json::from_value(json!({ "password_block": { "why": why, "at": at } })).unwrap()
        };
        let asked = Login {
            www2_guard: on_record("outcome_unknown"),
            ..dummy()
        };
        let profile = stored("adult1");
        open().put(&profile, &asked).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let at = format!("http://{}", listener.local_addr().unwrap());
        let endpoints = Endpoints {
            cognito: at.clone(),
            api: at.clone(),
            www2: at.clone(),
            billing: at,
        };
        let mut reader = Reader::over(open(), endpoints, config, &profile, true).unwrap();
        let block = reader.login.www2_guard.record().cloned().unwrap();

        let refused = Login {
            guard: on_record("refused"),
            www2_guard: on_record("outcome_unknown"),
            ..dummy()
        };
        open().put(&profile, &refused).unwrap();
        let e = reader.new_user_token(Sender::Person(&block)).map(drop).unwrap_err();
        assert_eq!(e.exit_code(), 1, "{e}");
        assert_eq!(e.reason(), Some(Reason::Provider("password_state_changed")), "{e}");
        assert!(e.message().contains("refused"), "{e}");
        assert!(e.remedy().unwrap().contains("auth login --overwrite"), "{e}");
        let e = reader.new_user_token(Sender::Run).map(drop).unwrap_err();
        assert_eq!((e.exit_code(), e.reason()), (3, Some(Why::Refused.reason())), "{e}");
        assert!(listener.accept().is_err(), "something was sent");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
