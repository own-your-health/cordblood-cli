//! The command dispatch, and the commands that read no record: `profiles`,
//! `config`, `info`, `completions`, `self-update`.

use std::cell::OnceCell;

use clap::{CommandFactory, Parser};
use pk_cli_config::profile::command::{run_without_adopt, update_in, Change, DropEntry, ProfileHost};
use pk_cli_config::profile::leftovers::{Leftover, Leftovers, LeftoversArgs};
use pk_cli_config::profile::{Profiles, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::info::{AuthInfo, CliInfo};
use pk_cli_core::{output, CliError};
use pk_cli_selfupdate::Updater;
use pk_med_records::{refuse_profile, require_profile, EarlierSignIns};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::cli::*;
use crate::session::LoginStore;

const REPO: &str = "own-your-health/cordblood-cli";
/// `info`'s profiles: health-records/v1 and documents/v1.
pub const PROFILES: &[&str] = &[pk_med_records::PROFILE, pk_cli_documents::PROFILE];

/// The config file: the profiles by name. No secret, email or patient id is
/// in it.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Config {
    /// The logins, one per CBR client account.
    #[serde(default, skip_serializing_if = "Profiles::is_empty")]
    pub profiles: Profiles,
}

pub(crate) struct Ctx<'a> {
    pub cli: &'a Cli,
    pub store: ConfigStore,
}

impl Ctx<'_> {
    pub fn json(&self) -> bool {
        self.cli.common.json
    }

    pub fn quiet(&self) -> bool {
        self.cli.common.quiet
    }

    pub fn note(&self, msg: &str) {
        if !self.cli.common.quiet {
            eprintln!("{msg}");
        }
    }

    pub fn config(&self) -> Result<Config, CliError> {
        self.store.load::<Config>()
    }

    /// The profile a command signs in as: `--profile`, which must be given and
    /// configured. There is no default. cordblood has had profiles from its first
    /// sign-in.
    fn profile(&self, cfg: &Config) -> Result<StoredProfile, CliError> {
        let given = self.cli.profile.profile.as_deref();
        require_profile(given, &cfg.profiles, BIN, EarlierSignIns::Never)
    }

    /// For a command that uses no one profile's sign-in: `--profile` is exit 2.
    fn no_profile(&self, command: &str) -> Result<(), CliError> {
        refuse_profile(self.cli.profile.profile.as_deref(), BIN, command)
    }
}

pub fn main() {
    // A reader that closes the pipe early (`cordblood api ... | head`) ends the
    // process quietly, as it does any Unix tool, instead of a panic in
    // println!.
    #[cfg(unix)]
    // SAFETY: called first, before any thread starts; it only resets the
    // disposition Rust's runtime set for SIGPIPE back to the default.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    match run(&cli) {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(e) => {
            // An export that failed before its stream began: after the line
            // people read, its `--json` document as stderr's last line, for
            // medrec to read its reason (medical-common v0.6.20). One that
            // failed after the header ended its stream and exited already.
            if let Command::Records(RecordsCmd::Export(args)) = &cli.command {
                if args.ndjson {
                    std::process::exit(pk_med_records::fail_before_header(&e));
                }
            }
            std::process::exit(output::fail(&e, cli.common.json));
        }
    }
}

/// `auth key`: the vault's key read past every cache, with a lost key naming
/// `auth reset`, as every other read does. It needs no profile and refuses one.
pub fn auth_key(cli: &Cli, args: &pk_cli_auth::key::KeyArgs) -> Result<i32, CliError> {
    refuse_profile(cli.profile.profile.as_deref(), BIN, "auth key")?;
    let store = crate::session::LoginStore::open()?;
    let check = store.vault().check_key(args)?.map_failure(crate::session::lost_key);
    Ok(check.emit(cli.common.json))
}

fn store(cli: &Cli) -> ConfigStore {
    ConfigStore::new(BIN).with_override(cli.config.clone())
}

/// The command; `Ok` with the exit code to end with: a report's own
/// (`auth key`), else 0.
pub fn run(cli: &Cli) -> Result<i32, CliError> {
    let ctx = Ctx { cli, store: store(cli) };
    let done = match &cli.command {
        Command::Auth(AuthCmd::Key(args)) => return auth_key(cli, args),
        Command::Auth(AuthCmd::Reset { force }) => {
            ctx.no_profile("auth reset")?;
            // Asks, or needs --force (exit 6), before the vault is opened.
            pk_cli_core::confirm::require_confirmable(
                *force,
                cli.common.interactive(),
                "remove every --config's sign-ins and the vault's key",
            )?;
            let store = crate::session::LoginStore::open()?;
            let load = || configured(&ctx.store);
            pk_cli_auth::reset::Reset::new(BIN, "CBR", store.vault(), &store.lock)
                .profiles(&load)
                // 0.x's name for `entries_removed`, kept for this version and marked
                // deprecated; it goes at the next minor.
                .count_as("removed")
                .run(&pk_cli_auth::reset::ResetArgs { force: *force }, &cli.common)
        }
        Command::Auth(AuthCmd::Login(args)) => {
            let profile = ctx.profile(&ctx.config()?)?;
            crate::auth::login(args, &profile, ctx.json(), ctx.quiet(), || configured(&ctx.store))
        }
        Command::Auth(AuthCmd::Retry { force }) => {
            let profile = ctx.profile(&ctx.config()?)?;
            crate::auth::retry(store(cli), &profile, &cli.common, *force)
        }
        Command::Auth(AuthCmd::Status) => {
            let profile = ctx.profile(&ctx.config()?)?;
            crate::auth::status(&profile, ctx.json(), ctx.quiet())
        }
        Command::Auth(AuthCmd::Logout) => {
            let profile = ctx.profile(&ctx.config()?)?;
            crate::auth::logout(&profile, ctx.json(), ctx.quiet())
        }
        Command::Api(args) => {
            // The method first, so a write never reaches the vault.
            if !args.method.eq_ignore_ascii_case("GET") {
                return Err(CliError::Usage(format!(
                    "`{}`: cordblood is read-only and sends GET alone",
                    args.method
                )));
            }
            if !args.path.starts_with('/') || args.path.contains("://") {
                return Err(CliError::Usage(format!(
                    "`{}`: give a path under the client API, starting with /",
                    args.path
                )));
            }
            let cfg = ctx.config()?;
            let profile = ctx.profile(&cfg)?;
            let mut reader = crate::auth::Reader::open(store(cli), &profile, ctx.quiet())?;
            crate::auth::api(&mut reader, &args.path, args.output.as_deref(), ctx.quiet())
        }
        Command::Patients(_)
        | Command::Units(_)
        | Command::Payments(_)
        | Command::Records(_)
        | Command::Documents(_) => {
            crate::read::check_args(&cli.command, ctx.json())?;
            let cfg = ctx.config()?;
            let profile = ctx.profile(&cfg)?;
            let mut reader = crate::auth::Reader::open(store(cli), &profile, ctx.quiet())?;
            crate::read::run(&cli.command, &mut reader, ctx.json(), ctx.quiet())
        }
        Command::Profiles(cmd) => {
            ctx.no_profile("profiles")?;
            run_without_adopt(cmd, &Host::new(&ctx), &cli.common)
        }
        Command::Config(cmd) => {
            ctx.no_profile("config")?;
            config(&ctx, cmd)
        }
        Command::SelfUpdate(args) => {
            ctx.no_profile("self-update")?;
            Updater {
                repo: REPO.into(),
                binary: BIN.into(),
                target: env!("BUILD_TARGET").into(),
                current: env!("CARGO_PKG_VERSION").into(),
            }
            .run(args, ctx.json(), ctx.quiet())
        }
        Command::Completions { shell } => {
            ctx.no_profile("completions")?;
            clap_complete::generate(*shell, &mut Cli::command(), BIN, &mut std::io::stdout());
            Ok(())
        }
        Command::Info => {
            ctx.no_profile("info")?;
            output::json(&serde_json::to_value(info()).expect("CliInfo serializes"));
            Ok(())
        }
    };
    done.map(|()| 0)
}

/// `info`: cli-info/v1, with the health-records/v1 and documents/v1
/// profiles and `login-profiles`, since every command that reads the
/// account takes `--profile`.
pub fn info() -> CliInfo {
    CliInfo::new(
        BIN,
        env!("CARGO_PKG_VERSION"),
        &format!("https://github.com/{REPO}"),
        AuthInfo {
            required: true,
            method: "password".into(),
            login_hint: Some(format!("{BIN} auth login --profile <NAME> --username <EMAIL> --stdin")),
        },
        &[
            "profiles",
            "patients",
            "units",
            "payments",
            "records",
            "documents",
            "api",
            pk_med_records::LOGIN_PROFILES,
        ],
    )
    .with_profiles(PROFILES)
    .with_build(pk_cli_core::build_info!())
}

// -------------------------------------------------------------- profiles

/// The profiles in the config as it is now.
pub(crate) fn configured(store: &ConfigStore) -> Result<Profiles, CliError> {
    Ok(store.load::<Config>()?.profiles)
}

/// What cordblood keeps for a profile beside its config entry: the vault entry,
/// under its storage name.
struct Host<'a> {
    ctx: &'a Ctx<'a>,
    /// Opened once: `profiles leftovers --remove` lists and then deletes, and
    /// the vault key read for the one serves the other.
    logins: OnceCell<LoginStore>,
}

impl<'a> Host<'a> {
    fn new(ctx: &'a Ctx<'a>) -> Host<'a> {
        Host {
            ctx,
            logins: OnceCell::new(),
        }
    }

    fn logins(&self) -> Result<&LoginStore, CliError> {
        if self.logins.get().is_none() {
            let _ = self.logins.set(LoginStore::open()?);
        }
        Ok(self.logins.get().expect("set above"))
    }
}

impl ProfileHost for Host<'_> {
    type Help = crate::cli::Help;
    fn bin(&self) -> &str {
        BIN
    }
    fn load(&self) -> Result<Profiles, CliError> {
        configured(&self.ctx.store)
    }
    fn save(&self, profiles: &Profiles) -> Result<(), CliError> {
        self.update(&mut |now| {
            *now = profiles.clone();
            Ok(())
        })
    }
    fn update(&self, change: Change<'_>) -> Result<(), CliError> {
        update_in(&self.ctx.store, |cfg: &mut Config| &mut cfg.profiles, change)
    }
    fn remove_data(&self, gone: &StoredProfile, drop_entry: DropEntry<'_>) -> Result<(), CliError> {
        crate::auth::remove_login(self.logins()?, gone, drop_entry)
    }
    fn leftovers(&self, args: &LeftoversArgs, found: &mut Leftovers) -> Result<(), CliError> {
        self.logins()?.leftovers(args, found)
    }
    fn remove_leftover(&self, left: &Leftover) -> Result<(), CliError> {
        crate::auth::remove_leftover(self.logins()?, left)
    }
}

// ---------------------------------------------------------------- config

fn config(ctx: &Ctx, cmd: &ConfigCmd) -> Result<(), CliError> {
    match cmd {
        ConfigCmd::Path => {
            let path = ctx.store.path()?;
            if ctx.json() {
                output::json(&json!({ "schema": "config-path/v1", "path": path.display().to_string() }));
            } else {
                println!("{}", path.display());
            }
            Ok(())
        }
        ConfigCmd::Show => {
            let cfg = ctx.config()?;
            let v = serde_json::to_value(&cfg).unwrap_or_default();
            if ctx.json() {
                let mut v = v;
                v["schema"] = "config/v1".into();
                output::json(&v);
            } else if v.as_object().is_some_and(|o| o.is_empty()) {
                ctx.note(&format!("no settings (`{BIN} profiles add <NAME>` adds a profile)"));
            } else {
                output::render(&v);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vault key read for the listing, bounded by `--wait`, is the one the
    /// removal uses: a person answers one dialog.
    #[test]
    fn removing_a_leftover_reads_the_vaults_key_once() {
        let dir = std::env::temp_dir().join(format!("cordblood-host-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.json");
        std::fs::write(&config, r#"{"profiles":{"adult1":{}}}"#).unwrap();
        let keys = std::sync::Arc::new(pk_cli_auth::vault::MemoryKeys::new());
        let vault = || pk_cli_auth::vault::Vault::new(keys.clone(), dir.join("vault"));
        for entry in ["adult1", "adult2"] {
            vault().put(entry, &pk_cli_secrets::Secret::new("dummy")).unwrap();
        }
        let reads = keys.reads();
        let line = [
            "cordblood",
            "--quiet",
            "--config",
            config.to_str().unwrap(),
            "profiles",
            "leftovers",
        ];
        let cli = Cli::parse_from(line.into_iter().chain(["--remove", "adult2", "--force", "--wait", "5"]));
        let Command::Profiles(cmd) = &cli.command else {
            panic!("not profiles")
        };
        let ctx = Ctx {
            cli: &cli,
            store: store(&cli),
        };
        let host = Host::new(&ctx);
        assert!(host.logins.set(LoginStore::with_vault(vault())).is_ok());
        run_without_adopt(cmd, &host, &cli.common).unwrap();
        assert_eq!(vault().names().unwrap(), ["adult1"]);
        assert_eq!(keys.reads(), reads + 2, "the removal's one, and this test's");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
