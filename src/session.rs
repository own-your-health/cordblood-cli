//! Where a profile's sign-in is kept: the one seam that knows.
//!
//! A [`Login`] is the CBR account's email and password, and the Cognito
//! tokens the last sign-in got. It is kept as one JSON entry per profile in
//! cordblood's vault (`pk_cli_auth::vault`, cli-common DESIGN.md §2.5): an
//! encrypted owner-only file under `~/.config/cordblood/vault/`, all under one
//! key, the keychain item `vault-key` in `piekstra.cordblood`. A run with
//! nothing stored reads no keychain item at all.
//!
//! [`KEYCHAIN_SERVICE_ENV`] is for the tests and the smoke run: while it is
//! set, the vault is under `$XDG_CONFIG_HOME/cordblood/vault`, which must
//! then be set, and its key is a file beside it ([`TestFileKeys`]), not a
//! keychain item. No test reads or writes the keychain.

use std::path::PathBuf;

use pk_cli_auth::vault::KeyStore;
use pk_cli_auth::vault::{self, Vault};
use pk_cli_config::profile::ProfileName;
use pk_cli_core::{CliError, Reason};
use pk_cli_secrets::Secret;
use serde::{Deserialize, Serialize};

use crate::cli::BIN;

/// Names the keychain service holding the vault's key instead of
/// `piekstra.cordblood`, and moves the vault under `$XDG_CONFIG_HOME`. For
/// the tests and the smoke run only.
pub const KEYCHAIN_SERVICE_ENV: &str = "CORDBLOOD_KEYCHAIN_SERVICE";

/// A stored sign-in. Everything but the times is a secret and never printed.
pub struct Login {
    /// The account's email, its Cognito user name.
    pub username: Secret,
    pub password: Secret,
    /// Cognito's refresh token: a new ID token without the password.
    pub refresh_token: Option<Secret>,
    /// The last ID token, what CBR's client API takes.
    pub id_token: Option<Secret>,
    /// When the ID token expires, Unix seconds.
    pub id_expires_at: Option<u64>,
    /// When the account last signed in with its password, RFC 3339 UTC.
    pub signed_in_at: Option<String>,
    /// When a read last went through, RFC 3339 UTC.
    pub used_at: Option<String>,
}

#[derive(Serialize)]
struct EntryOut<'a> {
    username: &'a str,
    password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_in_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    used_at: Option<&'a str>,
}

#[derive(Deserialize)]
struct EntryIn {
    username: String,
    password: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    id_expires_at: Option<u64>,
    #[serde(default)]
    signed_in_at: Option<String>,
    #[serde(default)]
    used_at: Option<String>,
}

impl Login {
    fn entry(&self) -> EntryOut<'_> {
        EntryOut {
            username: self.username.expose(),
            password: self.password.expose(),
            refresh_token: self.refresh_token.as_ref().map(Secret::expose),
            id_token: self.id_token.as_ref().map(Secret::expose),
            id_expires_at: self.id_expires_at,
            signed_in_at: self.signed_in_at.as_deref(),
            used_at: self.used_at.as_deref(),
        }
    }

    fn from_entry(read: EntryIn) -> Option<Login> {
        let some = |v: Option<String>| v.filter(|t| !t.is_empty()).map(Secret::new);
        (!read.username.is_empty() && !read.password.is_empty()).then(|| Login {
            username: Secret::new(read.username),
            password: Secret::new(read.password),
            refresh_token: some(read.refresh_token),
            id_token: some(read.id_token),
            id_expires_at: read.id_expires_at,
            signed_in_at: read.signed_in_at,
            used_at: read.used_at,
        })
    }
}

/// The sign-ins, one per profile.
pub struct LoginStore {
    vault: Vault,
}

impl LoginStore {
    /// The store every command uses: the vault of `piekstra.cordblood`, or
    /// with [`KEYCHAIN_SERVICE_ENV`] a test's.
    pub fn open() -> Result<LoginStore, CliError> {
        let vault = match service_override(service_env().as_deref()) {
            None => Vault::for_binary(BIN)?,
            Some(_) => {
                let dir = test_vault_dir()?;
                Vault::new(
                    TestFileKeys {
                        dir: dir.join("test-keys"),
                    },
                    dir,
                )
            }
        };
        Ok(LoginStore { vault })
    }

    /// A store over `vault`: the tests' in-memory one.
    pub fn with_vault(vault: Vault) -> LoginStore {
        LoginStore { vault }
    }

    /// The sign-in stored for the profile, `None` when none is. An entry
    /// this cordblood cannot read is an error naming the profile and the
    /// command that removes it, never what it holds.
    pub fn get(&self, profile: &ProfileName) -> Result<Option<Login>, CliError> {
        let Some(raw) = self.vault.get(&entry(profile)).map_err(|e| remedied(e, profile))? else {
            return Ok(None);
        };
        let read: EntryIn = serde_json::from_str(raw.expose()).map_err(|_| unreadable(profile))?;
        Login::from_entry(read).map(Some).ok_or_else(|| unreadable(profile))
    }

    /// The sign-in, for a command that reads the account: none stored is
    /// exit 3, with the command that stores one.
    pub fn load(&self, profile: &ProfileName) -> Result<Login, CliError> {
        self.get(profile)?.ok_or_else(|| {
            CliError::Auth(format!("no sign-in is stored for profile `{profile}`"))
                .because(Reason::NoCredential)
                .with_remedy(format!(
                    "{BIN} auth login --profile {profile} --username <EMAIL> --stdin"
                ))
        })
    }

    pub fn put(&self, profile: &ProfileName, login: &Login) -> Result<(), CliError> {
        self.vault
            .put_json(&entry(profile), &login.entry())
            .map_err(|e| remedied(e, profile))
    }

    /// Whether there was a sign-in to remove. Reads no keychain item.
    pub fn delete(&self, profile: &ProfileName) -> Result<bool, CliError> {
        self.vault.delete(&entry(profile))
    }

    /// Remove every sign-in and the vault's key (`auth reset`). How many
    /// entries were removed.
    pub fn clear(&self) -> Result<usize, CliError> {
        self.vault.clear()
    }
}

/// The vault's key as an owner-only file, for the tests and the smoke run
/// alone ([`KEYCHAIN_SERVICE_ENV`]): each `cordblood` a test runs is a new process
/// on a freshly built binary, which a keychain item would make ask for
/// approval.
struct TestFileKeys {
    dir: PathBuf,
}

impl TestFileKeys {
    fn path(&self, account: &str) -> PathBuf {
        self.dir.join(account.replace(['/', '\\'], "_"))
    }
}

impl KeyStore for TestFileKeys {
    fn get(&self, account: &str) -> Result<Option<Secret>, CliError> {
        match std::fs::read_to_string(self.path(account)) {
            Ok(v) => Ok(Some(Secret::new(v))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CliError::Keychain(format!("reading the test key: {e}"))),
        }
    }

    fn set(&self, account: &str, value: &Secret) -> Result<(), CliError> {
        crate::fsutil::write_private(&self.path(account), value.expose().as_bytes())
    }

    fn delete(&self, account: &str) -> Result<bool, CliError> {
        match std::fs::remove_file(self.path(account)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(CliError::Keychain(format!("removing the test key: {e}"))),
        }
    }
}

/// The vault entry of a profile's sign-in.
fn entry(profile: &ProfileName) -> String {
    profile.as_str().to_string()
}

/// The vault's errors with cordblood's own commands as their remedies.
fn remedied(e: CliError, profile: &ProfileName) -> CliError {
    match e.remedy() {
        Some(vault::REMEDY_DELETE_ENTRY) => e
            .with_remedy(format!("{BIN} auth logout --profile {profile}, then sign in again"))
            .because(Reason::CredentialUnreadable),
        Some(vault::REMEDY_CLEAR) => e.with_remedy(format!(
            "{BIN} auth reset removes every stored sign-in and the key; then sign in again"
        )),
        _ => e,
    }
}

fn unreadable(profile: &ProfileName) -> CliError {
    CliError::Keychain(format!(
        "the sign-in stored for profile `{profile}` is not the shape this cordblood writes"
    ))
    .because(Reason::CredentialUnreadable)
    .with_remedy(format!("{BIN} auth logout --profile {profile}, then sign in again"))
}

/// Whether [`KEYCHAIN_SERVICE_ENV`] points the store elsewhere: a test or
/// the smoke run.
pub fn hermetic() -> bool {
    service_override(service_env().as_deref()).is_some()
}

/// A test's vault: under `$XDG_CONFIG_HOME/cordblood`, which must be set, so a test
/// never opens the owner's `~/.config/cordblood/vault`.
fn test_vault_dir() -> Result<PathBuf, CliError> {
    match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(base) => Ok(PathBuf::from(base).join(BIN).join("vault")),
        None => Err(CliError::Usage(format!(
            "{KEYCHAIN_SERVICE_ENV} is for tests and goes with XDG_CONFIG_HOME, so a test's vault is never the \
             owner's"
        ))),
    }
}

/// The variable's value. One that is not UTF-8 still counts as set, so it
/// never falls back to the real service.
fn service_env() -> Option<String> {
    std::env::var_os(KEYCHAIN_SERVICE_ENV).map(|v| v.to_string_lossy().into_owned())
}

/// A blank value names no service.
fn service_override(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pk_cli_auth::vault::MemoryKeys;
    use std::sync::Arc;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cordblood-session-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn home() -> ProfileName {
        ProfileName::parse("home").unwrap()
    }

    fn dummy() -> Login {
        Login {
            username: Secret::new("dummy@example.com"),
            password: Secret::new("dummy-password"),
            refresh_token: Some(Secret::new("dummy-refresh")),
            id_token: Some(Secret::new("dummy-id-token")),
            id_expires_at: Some(1_767_225_600),
            signed_in_at: Some("2026-01-02T03:04:05Z".into()),
            used_at: None,
        }
    }

    #[test]
    fn a_blank_service_names_none() {
        assert_eq!(service_override(None), None);
        assert_eq!(service_override(Some("  ")), None);
        assert_eq!(service_override(Some("x.hermetic")), Some("x.hermetic"));
    }

    /// One entry per profile; nothing stored reads no key, and no secret is
    /// on disk in the clear.
    #[test]
    fn each_profile_has_its_own_entry() {
        let dir = temp_dir("entries");
        let keys = Arc::new(MemoryKeys::new());
        let store = LoginStore::with_vault(Vault::new(keys.clone(), &dir));
        let work = ProfileName::parse("work").unwrap();
        assert!(store.get(&home()).unwrap().is_none());
        assert_eq!(keys.reads(), 0, "nothing stored, nothing read");

        store.put(&home(), &dummy()).unwrap();
        let read = store.get(&home()).unwrap().unwrap();
        assert_eq!(read.username.expose(), "dummy@example.com");
        assert_eq!(read.refresh_token.as_ref().map(Secret::expose), Some("dummy-refresh"));
        assert_eq!(read.id_expires_at, Some(1_767_225_600));
        assert!(store.get(&work).unwrap().is_none());

        for file in std::fs::read_dir(&dir).unwrap() {
            let path = file.unwrap().path();
            if path.is_dir() {
                continue;
            }
            let text = String::from_utf8_lossy(&std::fs::read(path).unwrap()).into_owned();
            assert!(!text.contains("dummy-password") && !text.contains("dummy-refresh"));
        }
        assert!(store.delete(&home()).unwrap());
        assert!(!store.delete(&home()).unwrap());
        assert!(store.load(&home()).err().unwrap().is_auth());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unreadable_entry_is_named_not_quoted() {
        let dir = temp_dir("unreadable");
        let vault = Vault::new(MemoryKeys::new(), &dir);
        vault.put("home", &Secret::new(r#"{"token":"dummy_secret"}"#)).unwrap();
        let store = LoginStore::with_vault(vault);
        let e = store.get(&home()).err().unwrap();
        assert_eq!(e.reason(), Some(Reason::CredentialUnreadable));
        assert!(!e.to_string().contains("dummy"), "{e}");
        assert!(e.remedy().unwrap().contains("auth logout --profile home"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
