//! The command tree (piekstra-cli/1, health-records/v1, documents/v1).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use clap_complete::Shell;
use pk_cli_config::profile::command::ProfilesWithoutAdopt;
use pk_cli_config::profile::{FlagHelp, ProfileFlag};
use pk_cli_core::CommonArgs;
use pk_cli_secrets::{OpArgs, SecretSourceArgs};
use pk_cli_selfupdate::SelfUpdateArgs;

pub const BIN: &str = "cordblood";

/// What `--profile`'s help says.
pub struct Help;

impl FlagHelp for Help {
    const ABOUT: &'static str = "The login to use, one per CBR client account. Every command that uses a sign-in \
                                 (auth, patients, units, payments, records, documents, api) requires it, except \
                                 `auth reset`, which covers every profile; `auth reset` and the other commands \
                                 refuse it. There is no default.";
    const SIGN_IN: &'static str = "auth login --profile <NAME> --username <EMAIL> --stdin";
}

/// A Cord Blood Registry (CBR) client account's own records: the stored
/// units, the storage certificate, invoices, statements and payments.
/// Read-only; unofficial, not affiliated with or endorsed by CBR.
#[derive(Parser, Debug)]
#[command(name = BIN, version, long_version = pk_cli_core::version!(), about, long_about = None)]
pub struct Cli {
    #[command(flatten)]
    pub common: CommonArgs,

    /// Override the config file location.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    #[command(flatten)]
    pub profile: ProfileFlag<Help>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// The CBR sign-in: one per --profile.
    #[command(subcommand)]
    Auth(AuthCmd),
    /// The logins: one profile per CBR client account: list,
    /// add, rename and remove them, and list what no profile has
    /// (profile-list/v1, profile-change/v1, profile-leftovers/v1).
    #[command(subcommand)]
    Profiles(ProfilesWithoutAdopt),
    /// The people the account holds records for: the account holder and
    /// each child whose units CBR stores (patient-list/v1).
    #[command(subcommand)]
    Patients(PatientsCmd),
    /// The stored units: cord blood and cord tissue, per child (unit-list/v1).
    #[command(subcommand)]
    Units(UnitsCmd),
    /// The payments on the account's billing ledger (payment-list/v1).
    #[command(subcommand)]
    Payments(PaymentsCmd),
    /// One person's records as a records-stream/v1 NDJSON stream.
    #[command(subcommand)]
    Records(RecordsCmd),
    /// The storage certificates and invoice PDFs (documents/v1).
    #[command(subcommand)]
    Documents(DocumentsCmd),
    /// One read of CBR's client API as --profile, printed as it answers:
    /// `GET <PATH>` under the API's root. Read-only: no other method is sent.
    Api(ApiArgs),
    /// Where the config file is, and what it holds.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Update to the latest release from GitHub.
    SelfUpdate(SelfUpdateArgs),
    /// Print a shell completion script.
    Completions { shell: Shell },
    /// Machine-readable capability discovery (cli-info/v1).
    Info,
}

#[derive(Subcommand, Debug)]
pub enum AuthCmd {
    /// Sign in to CBR as --profile with the account's email and password,
    /// and keep both and the tokens in cordblood's vault: encrypted files
    /// under ~/.config/cordblood/vault/, sealed with a key held in the OS
    /// keychain (auth-login/v1). Later commands renew the token, or sign in
    /// again with them, without a person.
    ///
    /// The password comes from --stdin, --from-env <VAR>, --op
    /// <op://vault/item/field>, or a prompt at a terminal; never from the
    /// command line.
    Login(LoginCmd),
    /// Whether a sign-in is stored for --profile, and when it was last used
    /// (auth-status/v1). Sends no request.
    Status,
    /// Send the stored password once more, after a try that did not sign in
    /// stopped the commands from doing so (auth-retry/v1): no answer came twice,
    /// or the password is right again. `auth status` says why they stopped. Asks
    /// first; without a terminal it needs --force (exit 6). For another password
    /// use `auth login --overwrite`. Certificates have a sign-in of their own:
    /// with both stopped this tries CBR's first, and run again, the certificates'.
    ///
    /// With nothing to retry it sends nothing and is exit 0: `sent` is false, and
    /// `signed_in` says only that a sign-in is stored.
    Retry {
        /// Do not ask.
        #[arg(long)]
        force: bool,
    },
    /// Remove the stored email, password and tokens for --profile
    /// (auth-logout/v1).
    Logout,
    /// Remove every stored sign-in and the vault's key from the keychain
    /// (auth-reset/v1): the way out when the key is lost. Every --config shares
    /// the one vault, so the sign-ins of the others go too. Asks first; without
    /// a terminal it needs --force (exit 6).
    Reset {
        /// Do not ask.
        #[arg(long)]
        force: bool,
    },
    /// Read the vault's key from the keychain past every cache and say whether
    /// macOS had to ask (auth-key/v1). The first command to run after an
    /// install or an update, at the screen, choosing Always Allow. Exit 3
    /// (`key_not_read`) when the key was not given, or `--no-dialog` finds that
    /// the next read would ask.
    Key(pk_cli_auth::key::KeyArgs),
}

#[derive(Args, Debug)]
pub struct LoginCmd {
    /// The account's email, as it signs in at clients.cordblood.com.
    #[arg(
        long,
        value_name = "EMAIL",
        conflicts_with = "username_op",
        required_unless_present = "username_op"
    )]
    pub username: Option<String>,
    /// Read the email from 1Password (a secret reference such as
    /// op://Vault/Item/username), instead of --username.
    #[arg(long, value_name = "REFERENCE")]
    pub username_op: Option<pk_cli_secrets::OpRef>,
    #[command(flatten)]
    pub password: SecretSourceArgs,
    #[command(flatten)]
    pub op: OpArgs,
    /// Replace a sign-in already stored for the profile.
    #[arg(long)]
    pub overwrite: bool,
}

#[derive(Subcommand, Debug)]
pub enum PatientsCmd {
    /// The account holder and each child, with the id `records export
    /// --patient` takes.
    #[command(visible_alias = "ls")]
    List,
}

#[derive(Subcommand, Debug)]
pub enum UnitsCmd {
    /// Every stored unit, by child.
    #[command(visible_alias = "ls")]
    List,
}

#[derive(Subcommand, Debug)]
pub enum PaymentsCmd {
    /// The payments on each enrollment's ledger, newest first. Opens the
    /// billing site with a one-time link, as the portal's "Payment history"
    /// does.
    #[command(visible_alias = "ls")]
    List,
}

#[derive(Subcommand, Debug)]
pub enum RecordsCmd {
    /// One person's records as records-stream/v1 (what `medrec import
    /// --from cordblood` reads): a child's Patient, stored units
    /// (Specimen) and storage certificate; or the account holder's Patient,
    /// enrollments (Account), invoices (Invoice, with each PDF) and
    /// payments (PaymentReconciliation). On stdout with --ndjson, or to
    /// DIR/records.ndjson with -o (test servers only).
    Export(ExportArgs),
}

#[derive(Args, Debug)]
pub struct ExportArgs {
    /// The person, as `patients list` names them.
    #[arg(long, value_name = "ID")]
    pub patient: String,
    /// Write the stream to stdout.
    #[arg(long, conflicts_with = "output", required_unless_present = "output")]
    pub ndjson: bool,
    /// Write the stream to DIR/records.ndjson instead (records-export/v1 on
    /// stdout). For test servers only: real records go straight into medrec.
    #[arg(short, long, value_name = "DIR")]
    pub output: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum DocumentsCmd {
    /// The storage certificates and invoice PDFs, newest first
    /// (document-list/v1). Lists without downloading. With --since or
    /// --until only invoices are listed: a certificate has no date of its own.
    #[command(visible_alias = "ls")]
    List {
        #[command(flatten)]
        range: pk_cli_documents::RangeArgs,
    },
    /// Save one document (`documents download <ID> [-o <PATH>]`, `-o -` for
    /// stdout, without -o its own name in the current directory) or every
    /// one (`--all [-o <DIR>]`).
    #[command(visible_alias = "get")]
    Download {
        /// A document id from `documents list`.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        /// Every document, into the directory -o names.
        #[arg(long)]
        all: bool,
        /// The file (one document; `-` for stdout) or the directory (--all).
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,
    },
}

/// `cordblood api GET <PATH>`: read-only, so the method is GET alone.
#[derive(Args, Debug, Clone)]
pub struct ApiArgs {
    /// GET (any case). No other method is sent.
    pub method: String,
    /// A path under the client API's root, with its query (e.g.
    /// /contact?emailId=...).
    pub path: String,
    /// Write the answer's body to this file instead of stdout.
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// Print the config file path.
    Path,
    /// Show the configuration: the profiles. It holds no secret.
    Show,
}
