//! Every command names its login, and nothing picks one silently
//! (medical-common DESIGN.md §1.1). The tests are pk-med-records'; this is
//! cordblood's command table.

use clap::CommandFactory;
use pk_med_records::test_util::commands::{Commands, Needs::*};

fn commands() -> Commands {
    Commands::new(
        env!("CARGO_BIN_EXE_cordblood"),
        cordblood::cli::Cli::command(),
        // The arguments leave only the command's login missing.
        &[
            ("auth login", &["--username", "u", "--stdin"], Login),
            ("auth status", &[], Login),
            ("auth retry", &["--force"], Login),
            ("auth logout", &[], Login),
            ("auth reset", &[], Nothing),
            ("auth key", &[], Nothing),
            ("patients list", &[], Records),
            ("units list", &[], Records),
            ("payments list", &[], Records),
            ("records export", &["--ndjson", "--patient", "h1"], Records),
            ("documents list", &[], Records),
            ("documents download", &["doc-1"], Records),
            ("api", &["GET", "/x"], Login),
            ("profiles list", &[], Nothing),
            ("profiles add", &["adult9"], Nothing),
            ("profiles rename", &["adult1", "adult9"], Nothing),
            ("profiles remove", &["adult1"], Nothing),
            ("profiles leftovers", &[], Nothing),
            ("config path", &[], Nothing),
            ("config show", &[], Nothing),
            ("self-update", &["--check"], Nothing),
            ("completions", &["bash"], Nothing),
            ("info", &[], Nothing),
        ],
    )
}

pk_med_records::command_tests!(commands());
