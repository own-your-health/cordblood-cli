//! `auth login`, `auth status`, `auth logout` and `auth reset`, and
//! [`Reader`]: reads on CBR's client API as one profile, renewing the ID
//! token by itself (the refresh token first, the password once if that is
//! refused).

use pk_cli_auth::{AuthLogin, AuthMethod, AuthStatus};
use pk_cli_config::profile::ProfileName;
use pk_cli_core::{output, CliError, Reason};
use pk_cli_secrets::{OnePassword, Secret};
use serde_json::json;

use crate::cli::{LoginCmd, BIN};
use crate::cognito::{self, Tokens};
use crate::http::{Answer, Client, Endpoints, Request};
use crate::session::{Login, LoginStore};

/// The client portal's key for `www2.cordblood.com/api`: public, sent by the
/// portal's own JavaScript to every visitor (docs/api.md, "The user token").
pub const WWW2_KEY: &str = "28957105-6e85-4eb0-8742-cf242faa2988";
/// What the client API takes as `app_name`.
pub const APP_NAME: &str = "cosi-cwp";
/// An ID token this close to its expiry is renewed before a read.
const RENEW_BEFORE: u64 = 120;

// ----------------------------------------------------------------- login

pub fn login(cmd: &LoginCmd, profile: &ProfileName, json: bool, quiet: bool) -> Result<(), CliError> {
    let op = OnePassword::new();
    // The secrets first, so a bad flag reaches neither the vault nor CBR.
    let username = match (&cmd.username, &cmd.username_op) {
        (Some(u), None) if !u.trim().is_empty() => Secret::new(u.trim().to_string()),
        (None, Some(reference)) => op.read(reference)?,
        _ => {
            return Err(CliError::Usage(
                "pass --username <EMAIL> or --username-op <REFERENCE>".into(),
            ))
        }
    };
    if username.is_empty() {
        return Err(CliError::Usage("the user name is empty".into()));
    }
    let password = cmd.password.read_with_op(&cmd.op, &op, Some("CBR password"))?;
    if password.is_empty() {
        return Err(CliError::Usage("the password is empty".into()));
    }
    let store = LoginStore::open()?;
    if !cmd.overwrite {
        let stored = match store.get(profile) {
            Ok(found) => found.is_some(),
            Err(e) if e.reason() == Some(Reason::CredentialUnreadable) => true,
            Err(e) => return Err(e),
        };
        if stored {
            return Err(CliError::Usage(format!(
                "a sign-in is already stored for profile `{profile}`; pass --overwrite to replace it \
                 (`{BIN} auth logout --profile {profile}` removes it)"
            )));
        }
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
    store.put(profile, &login)?;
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

/// `auth status`: local facts only, no request.
pub fn status(profile: &ProfileName, json: bool, quiet: bool) -> Result<(), CliError> {
    let store = LoginStore::open()?;
    let (stored, login) = match store.get(profile) {
        Ok(l) => (l.is_some(), l),
        Err(e) if e.reason() == Some(Reason::CredentialUnreadable) => {
            if !quiet {
                eprintln!("warning: {}", e.message());
            }
            (true, None)
        }
        Err(e) => return Err(e),
    };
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

pub fn logout(profile: &ProfileName, json: bool, quiet: bool) -> Result<(), CliError> {
    let removed = LoginStore::open()?.delete(profile)?;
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

/// The profile's sign-in, removed (`profiles remove`). Whether there was one.
pub fn forget_profile(profile: &ProfileName) -> Result<bool, CliError> {
    LoginStore::open()?.delete(profile)
}

pub fn reset(force: bool, interactive: bool, json: bool, quiet: bool) -> Result<(), CliError> {
    pk_cli_core::confirm::require_confirmable(force, interactive, "remove every stored sign-in")?;
    pk_cli_core::confirm::confirm(
        force,
        "Remove every stored sign-in and the vault's key from the keychain?",
    )?;
    let removed = LoginStore::open()?.clear()?;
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
    profile: ProfileName,
    login: Login,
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

impl Reader {
    pub fn open(profile: &ProfileName, quiet: bool) -> Result<Reader, CliError> {
        let store = LoginStore::open()?;
        let login = store.load(profile)?;
        Ok(Reader {
            store,
            profile: profile.clone(),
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
        self.save()?;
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
                    self.profile
                ))
            } else {
                e
            }
        })?;
        self.login.signed_in_at = Some(crate::time::now_rfc3339());
        Ok(t)
    }

    fn save(&mut self) -> Result<(), CliError> {
        self.login.used_at = Some(crate::time::now_rfc3339());
        self.store.put(&self.profile, &self.login)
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
            self.save()?;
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
