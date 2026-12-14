//! Every reading command, end to end against the synthetic CBR of
//! `support`: the sign-in, the renewals, the two records streams, the
//! documents and the payments. The vault is a test one under a temp config
//! directory (`CORDBLOOD_KEYCHAIN_SERVICE` with `CORDBLOOD_TEST_KEYS`, in a build
//! with the feature `test-keys`), so no keychain item is read.

mod support;
mod support_bin;

use assert_cmd::Command;
use serde_json::Value;
use support::{Fault, Mock, EMAIL, OTHER_EMAIL, PASSWORD};

fn tmp() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "cordblood-e2e-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct World {
    mock: Mock,
    config: std::path::PathBuf,
}

impl World {
    fn new() -> World {
        let w = World {
            mock: Mock::start(),
            config: tmp(),
        };
        w.cmd().args(["-q", "profiles", "add", "home"]).assert().success();
        w
    }

    fn cmd(&self) -> Command {
        let mut c = support_bin::command();
        c.env("CORDBLOOD_KEYCHAIN_SERVICE", "piekstra.cordblood.hermetic-tests")
            .env("CORDBLOOD_TEST_KEYS", "1")
            .env("XDG_CONFIG_HOME", &self.config)
            // A config write takes its lock under HOME.
            .env("HOME", self.config.join("home"))
            .env("CORDBLOOD_TEST_ROOT", &self.mock.root)
            .env_remove("NO_COLOR");
        c
    }

    fn signed_in() -> World {
        let w = World::new();
        w.cmd()
            .args([
                "-q",
                "auth",
                "login",
                "--profile",
                "home",
                "--username",
                EMAIL,
                "--stdin",
            ])
            .write_stdin(PASSWORD)
            .assert()
            .success();
        w
    }

    fn json(&self, args: &[&str]) -> Value {
        let out = self
            .cmd()
            .args(args)
            .args(["--profile", "home", "--json"])
            .assert()
            .success();
        serde_json::from_slice(&out.get_output().stdout).unwrap()
    }

    fn stream(&self, patient: &str) -> Vec<Value> {
        let out = self
            .cmd()
            .args([
                "-q",
                "records",
                "export",
                "--profile",
                "home",
                "--patient",
                patient,
                "--ndjson",
            ])
            .assert()
            .success();
        String::from_utf8_lossy(&out.get_output().stdout)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn patients(&self) -> Vec<Value> {
        self.json(&["patients", "list"])["items"].as_array().unwrap().clone()
    }
}

fn of_type<'a>(lines: &'a [Value], t: &str) -> Vec<&'a Value> {
    lines.iter().filter(|l| l["resourceType"] == t).collect()
}

#[test]
fn a_wrong_password_is_exit_3_and_stores_nothing() {
    let w = World::new();
    w.cmd()
        .args([
            "auth",
            "login",
            "--profile",
            "home",
            "--username",
            EMAIL,
            "--stdin",
            "--json",
        ])
        .write_stdin("not the password")
        .assert()
        .code(3);
    assert_eq!(w.mock.sign_ins(), 1, "one attempt");
    let s = w.json(&["auth", "status"]);
    assert_eq!(s["authenticated"], false);
}

#[test]
fn the_sign_in_is_srp_and_is_kept() {
    let w = World::signed_in();
    assert_eq!(w.mock.sign_ins(), 1);
    let s = w.json(&["auth", "status"]);
    assert_eq!(s["authenticated"], true);
    assert!(s["token_expires_at"].is_string());
    // The password never went over the wire to Cognito, only its proof.
    assert!(w.mock.requests().iter().all(|r| !r.contains(PASSWORD)));
    // A second login without --overwrite is refused before any request.
    w.cmd()
        .args(["auth", "login", "--profile", "home", "--username", EMAIL, "--stdin"])
        .write_stdin(PASSWORD)
        .assert()
        .code(2);
    assert_eq!(w.mock.sign_ins(), 1);
}

#[test]
fn patients_are_the_holder_and_each_child() {
    let w = World::signed_in();
    let p = w.patients();
    assert_eq!(p.len(), 3);
    assert_eq!(p[0]["relationship"], "self");
    assert_eq!(p[1]["relationship"], "proxy");
    assert!(p[0]["id"].as_str().unwrap().starts_with('h'));
    assert!(p[1]["id"].as_str().unwrap().starts_with('c'));
    assert_eq!(p[1]["name"], "Sam Example");
    assert_eq!(p[2]["name"], "Robin Example");
    assert_ne!(p[1]["id"], p[2]["id"], "twins are two people");
}

#[test]
fn an_ended_token_is_renewed_then_the_password_is_used_once() {
    let w = World::signed_in();
    w.mock.expire_token();
    w.patients();
    assert_eq!(
        (w.mock.refreshes(), w.mock.sign_ins()),
        (1, 1),
        "renewed with the refresh token"
    );
    w.mock.revoke_refresh();
    w.patients();
    assert_eq!(w.mock.sign_ins(), 2, "signed in again with the stored password");
    w.patients();
    assert_eq!(w.mock.sign_ins(), 2, "the new tokens were kept");
}

#[test]
fn the_childs_stream_has_the_units_and_certificate() {
    let w = World::signed_in();
    let child = w.patients()[2]["id"].as_str().unwrap().to_string();
    let lines = w.stream(&child);
    assert_eq!(lines[0]["schema"], "records-stream/v1");
    assert_eq!(lines[0]["method"], "portal");
    assert_eq!(lines[0]["patient"]["id"], child);
    assert!(lines[0]["patient"]["name"].is_null(), "the header carries no name");
    let trailer = lines.last().unwrap();
    assert_eq!(trailer["complete"], true, "{trailer}");
    let patient = of_type(&lines, "Patient");
    assert_eq!(patient[0]["birthDate"], "2020-01-01");
    let specimens = of_type(&lines, "Specimen");
    assert_eq!(specimens.len(), 2);
    for s in &specimens {
        assert_eq!(s["accessionIdentifier"]["system"], "urn:cordblood:enrollment");
        assert_eq!(s["accessionIdentifier"]["value"], "0000001");
        assert_eq!(s["subject"]["reference"], format!("Patient/{child}"));
        assert_eq!(s["status"], "available");
        assert_eq!(s["collection"]["collectedDateTime"], "2020-01-01");
    }
    assert_eq!(specimens[0]["collection"]["quantity"]["unit"], "mL");
    assert_eq!(specimens[0]["container"][0]["type"]["text"], "Bag");
    assert_eq!(specimens[1]["collection"].get("quantity"), None, "tissue has no volume");
    assert_eq!(specimens[1]["container"][0]["type"]["text"], "Vial");
    let docs = of_type(&lines, "DocumentReference");
    assert_eq!(docs.len(), 1);
    assert_eq!(docs[0]["type"]["text"], "storage certificate");
    assert_eq!(docs[0]["context"]["related"].as_array().unwrap().len(), 2);
    assert_eq!(of_type(&lines, "Binary").len(), 1);
    assert!(of_type(&lines, "Invoice").is_empty(), "bills are the holder's");
}

#[test]
fn the_holders_stream_has_the_bills_and_payments() {
    let w = World::signed_in();
    let holder = w.patients()[0]["id"].as_str().unwrap().to_string();
    let lines = w.stream(&holder);
    assert_eq!(lines.last().unwrap()["complete"], true);
    let account = of_type(&lines, "Account");
    assert_eq!(account.len(), 1);
    assert_eq!(account[0]["identifier"][0]["value"], "0000001");
    let inv = of_type(&lines, "Invoice");
    assert_eq!(inv.len(), 3);
    let owed: Vec<(String, String)> = inv
        .iter()
        .map(|i| {
            (
                i["status"].as_str().unwrap().to_string(),
                i["totalNet"]["value"].to_string(),
            )
        })
        .collect();
    // 600.00 billed, 400.00 paid: the 200.00 owed sits on the newest two.
    assert_eq!(
        owed,
        [
            ("balanced".to_string(), "0.00".to_string()),
            ("issued".to_string(), "50.00".to_string()),
            ("issued".to_string(), "150.00".to_string())
        ]
    );
    assert_eq!(inv[0]["identifier"][1]["system"], "urn:cordblood:enrollment");
    let docs = of_type(&lines, "DocumentReference");
    assert_eq!(docs.len(), 3);
    assert_eq!(docs[0]["type"]["coding"][0]["code"], "bill");
    assert_eq!(
        docs[0]["context"]["related"][0]["reference"],
        format!("Invoice/{}", inv[0]["id"].as_str().unwrap())
    );
    let pay = of_type(&lines, "PaymentReconciliation");
    assert_eq!(pay.len(), 2);
    assert_eq!(pay[0]["paymentDate"], "2020-01-20");
    assert_eq!(pay[0]["paymentAmount"]["value"].to_string(), "300.00");
    assert_eq!(pay[0]["paymentAmount"]["currency"], "USD");
    assert!(of_type(&lines, "Specimen").is_empty(), "units are the child's");
    assert_eq!(
        w.mock.billing_sign_ins(),
        1,
        "one billing sign-in per enrollment per run"
    );
}

#[test]
fn an_invoice_file_that_fails_is_a_skip() {
    let w = World::signed_in();
    w.mock.break_invoices();
    let holder = w.patients()[0]["id"].as_str().unwrap().to_string();
    let lines = w.stream(&holder);
    let trailer = lines.last().unwrap();
    assert_eq!(trailer["complete"], true);
    assert_eq!(trailer["skipped"].as_array().unwrap().len(), 3);
    assert_eq!(trailer["skipped"][0]["resource_type"], "DocumentReference");
    assert_eq!(of_type(&lines, "Invoice").len(), 3, "the bills are still there");
}

#[test]
fn an_unknown_patient_is_exit_4() {
    let w = World::signed_in();
    w.cmd()
        .args([
            "records",
            "export",
            "--profile",
            "home",
            "--patient",
            "h000",
            "--ndjson",
        ])
        .assert()
        .code(4);
}

#[test]
fn export_to_a_directory_on_a_test_server() {
    let w = World::signed_in();
    let child = w.patients()[1]["id"].as_str().unwrap().to_string();
    let dir = tmp();
    let out = w
        .cmd()
        .args(["records", "export", "--profile", "home", "--patient", &child, "-o"])
        .arg(&dir)
        .arg("--json")
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["schema"], "records-export/v1");
    assert!(dir.join("records.ndjson").exists());
}

#[test]
fn documents_list_and_download() {
    let w = World::signed_in();
    let list = w.json(&["documents", "list"]);
    assert_eq!(list["schema"], "document-list/v1");
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    assert_eq!(items[0]["category"], "storage certificate");
    assert_eq!(items[1]["category"], "storage certificate");
    assert_eq!(items[2]["date"], "2022-01-15", "invoices newest first");
    let dated = w.json(&["documents", "list", "--since", "2021-01-01"]);
    assert_eq!(dated["items"].as_array().unwrap().len(), 2, "a certificate has no date");

    let dir = tmp();
    let file = dir.join("one.pdf");
    let id = items[4]["id"].as_str().unwrap();
    let saved = w
        .cmd()
        .args(["documents", "download", id, "--profile", "home", "--json", "-o"])
        .arg(&file)
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&saved.get_output().stdout).unwrap();
    assert_eq!(v["schema"], "document-download/v1");
    assert_eq!(std::fs::read(&file).unwrap(), support::PDF);

    let all = dir.join("all");
    let batch = w
        .cmd()
        .args(["documents", "download", "--all", "--profile", "home", "--json", "-o"])
        .arg(&all)
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&batch.get_output().stdout).unwrap();
    assert_eq!(v["count"], 5);
    w.cmd()
        .args(["documents", "download", "statement-9", "--profile", "home"])
        .assert()
        .code(4);
}

#[test]
fn units_and_payments_list() {
    let w = World::signed_in();
    let u = w.json(&["units", "list"]);
    assert_eq!(u["schema"], "unit-list/v1");
    assert_eq!(u["items"].as_array().unwrap().len(), 3);
    let p = w.json(&["payments", "list"]);
    assert_eq!(p["schema"], "payment-list/v1");
    let items = p["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let amounts: Vec<&str> = items.iter().map(|i| i["amount"].as_str().unwrap()).collect();
    assert!(
        amounts.contains(&"300.00") && amounts.contains(&"100.00"),
        "{amounts:?}"
    );
    assert!(items.iter().any(|i| i["method"] == "Credit Card"));
}

#[test]
fn api_passes_a_read_through() {
    let w = World::signed_in();
    let out = w
        .cmd()
        .args([
            "-q",
            "api",
            "GET",
            "/contact?emailId=alex%40example.com",
            "--profile",
            "home",
        ])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert!(v["contact_response"].is_array());
    w.cmd()
        .args(["-q", "api", "GET", "/nothing", "--profile", "home"])
        .assert()
        .code(5);
}

#[test]
fn logout_removes_the_sign_in() {
    let w = World::signed_in();
    let v = w.json(&["auth", "logout"]);
    assert_eq!(v["session_removed"], true);
    w.cmd().args(["patients", "list", "--profile", "home"]).assert().code(3);
}

#[test]
fn lists_print_a_headed_table() {
    let w = World::signed_in();
    for (args, header) in [
        (["patients", "list"], "ID | RELATIONSHIP | NAME"),
        (["units", "list"], "ID | CHILD | KIND | CONTAINER | STATUS | STORED_AT"),
        (["payments", "list"], "ID | DATE | AMOUNT | CURRENCY | METHOD"),
        (["documents", "list"], "ID | NAME | CATEGORY | FILE | DATE"),
    ] {
        let out = w.cmd().args(args).args(["--profile", "home"]).assert().success();
        let text = String::from_utf8_lossy(&out.get_output().stdout).to_string();
        assert_eq!(text.lines().next(), Some(header), "{args:?}");
    }
}

/// A run that started with one sign-in never writes over a newer one, which
/// can be another account's, and a profile that was removed and added again
/// gets nothing.
#[test]
fn a_read_never_writes_over_a_newer_sign_in() {
    let w = World::signed_in();
    let who = ["--profile", "home"];
    let status = || -> Value {
        let out = w.cmd().args(["auth", "status", "--json"]).args(who).assert().success();
        serde_json::from_slice(&out.get_output().stdout).unwrap()
    };
    let read = ["api", "GET", "/contact?emailId=alex%40example.com"];
    let before = status()["signed_in_at"].clone();
    // The password is read from a variable: the commands run while a read waits.
    let mut commands = [w.cmd(), w.cmd()];
    commands[0].args(["auth", "logout"]).args(who);
    commands[1]
        .env("CORDBLOOD_E2E_PASSWORD", PASSWORD)
        .args([
            "auth",
            "login",
            "--username",
            EMAIL,
            "--from-env",
            "CORDBLOOD_E2E_PASSWORD",
        ])
        .args(who);
    let (tell, codes) = std::sync::mpsc::channel();
    w.mock.meanwhile(move || {
        // A sign-in is told from another by when it was made, to the second.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        for mut c in commands {
            let _ = tell.send(c.output().unwrap().status.code());
        }
        std::thread::sleep(std::time::Duration::from_millis(1100));
    });
    w.cmd().args(read).args(who).assert().success();
    assert_eq!(codes.iter().collect::<Vec<_>>(), [Some(0), Some(0)]);
    let s = status();
    assert_ne!(s["signed_in_at"], before, "{s}");
    // Its own token was dead by then: it went on with the new sign-in's.
    assert_eq!((w.mock.refreshes(), w.mock.sign_ins()), (0, 2));

    let mut commands = [w.cmd(), w.cmd()];
    commands[0].args(["profiles", "remove", "home", "--force"]);
    commands[1].args(["profiles", "add", "home"]);
    let (tell, codes) = std::sync::mpsc::channel();
    w.mock.meanwhile(move || {
        for mut c in commands {
            let _ = tell.send(c.output().unwrap().status.code());
        }
    });
    w.cmd().args(read).args(who).assert().success();
    assert_eq!(codes.iter().collect::<Vec<_>>(), [Some(0), Some(0)]);
    assert_eq!(status()["credential_in_keychain"], false);
}

/// A sign-in whose profile was removed meanwhile stores nothing, also when one
/// of its name was added again.
#[test]
fn a_sign_in_stores_nothing_for_a_profile_removed_meanwhile() {
    for added_again in [false, true] {
        let w = World::new();
        let mut commands = vec![w.cmd()];
        commands[0].args(["profiles", "remove", "home", "--force"]);
        if added_again {
            commands.push(w.cmd());
            commands[1].args(["profiles", "add", "home"]);
        }
        let (tell, codes) = std::sync::mpsc::channel();
        w.mock.meanwhile(move || {
            for mut c in commands {
                let _ = tell.send(c.output().unwrap().status.code());
            }
        });
        w.cmd()
            .args(["auth", "login", "--username", EMAIL, "--stdin"])
            .args(["--profile", "home"])
            .write_stdin(PASSWORD)
            .assert()
            .failure();
        assert!(codes.iter().all(|c| c == Some(0)));
        if !added_again {
            w.cmd().args(["-q", "profiles", "add", "home"]).assert().success();
        }
        let out = w
            .cmd()
            .args(["auth", "status", "--json"])
            .args(["--profile", "home"])
            .assert()
            .success();
        let s: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        assert_eq!(s["credential_in_keychain"], false, "{s}");
        let vault = std::fs::read_dir(w.config.join("cordblood/vault"))
            .into_iter()
            .flatten()
            .flatten();
        assert_eq!(
            vault
                .filter(|f| f.path().extension().is_some_and(|e| e == "pkv"))
                .count(),
            0
        );
    }
}

/// One read, and `auth status` after it: the exit code, `error.reason`, and the
/// status.
fn read_then_status(w: &World) -> (Option<i32>, Value, Value) {
    let json = |args: &[&str]| {
        let out = w.cmd().args(args).args(["--profile", "home"]).output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (out.status.code(), v)
    };
    let (code, v) = json(&["patients", "list", "--json"]);
    let (_, status) = json(&["auth", "status", "--json"]);
    (code, v["error"]["reason"].clone(), status)
}

/// A password that CBR did not take is sent once, whatever runs after it:
/// refused, past the limit of tries, asked for a code, or twice without an
/// answer. Why is in `auth status`. A server error judged nothing, and stops
/// nothing.
#[test]
fn a_password_that_did_not_sign_in_is_sent_once() {
    let fault = |w: &World, f: Option<Fault>| w.mock.state.lock().unwrap().fault = f;
    for (f, code, why, reason) in [
        (Fault::Wrong, 3, "refused", "password_refused"),
        (Fault::AttemptsExceeded, 3, "locked", "account_locked"),
        (Fault::Code, 3, "needs_person", "password_needs_person"),
        (Fault::NoAnswer, 5, "outcome_unknown", "password_outcome_unknown"),
    ] {
        let w = World::signed_in();
        w.mock.revoke_refresh();
        fault(&w, Some(f));
        let (first, said, status) = read_then_status(&w);
        assert_eq!(first, Some(code), "{why}");
        // The try itself says the same as the commands it stops.
        assert_eq!(said, if code == 3 { reason.into() } else { Value::Null });
        assert_eq!(status["authenticated"], false, "{status}");
        assert_eq!(status["password_block"]["reason"], reason, "{status}");
        assert!(status["password_block"].get("password_id").is_none(), "{status}");
        // One without an answer may be tried once more, later.
        assert_eq!(
            status["password_block"].get("again_at").is_some(),
            why == "outcome_unknown"
        );
        for _ in 0..2 {
            let (again, said, _) = read_then_status(&w);
            assert_eq!((again, said), (Some(3), reason.into()));
        }
        let out = w.cmd().args(["patients", "list", "--profile", "home"]).assert().code(3);
        let said = String::from_utf8_lossy(&out.get_output().stderr).to_string();
        let by_itself = said.contains("not sent again by itself");
        assert_eq!(by_itself, why != "outcome_unknown", "{said}");
        assert_eq!(w.mock.sign_ins(), 2, "the sign-in and one try: {why}");

        // A person has it sent once more: not without being asked, and the record
        // stays while nothing judges the password.
        fault(&w, Some(Fault::ServerError));
        let retry = |force: &[&str]| {
            let mut c = w.cmd();
            c.args(["auth", "retry", "--profile", "home"]).args(force);
            c.assert()
        };
        retry(&[]).code(6);
        assert_eq!(w.mock.sign_ins(), 2);
        retry(&["--force"]).code(5);
        assert_eq!(w.mock.sign_ins(), 3);
        let (stopped, said, after) = read_then_status(&w);
        assert_eq!((stopped, said), (Some(3), reason.into()));
        assert_eq!(after["password_block"], status["password_block"]);
        assert_eq!(w.mock.sign_ins(), 3);

        fault(&w, None);
        let refreshes = w.mock.refreshes();
        retry(&["--force"]).success();
        assert_eq!((w.mock.refreshes(), w.mock.sign_ins()), (refreshes, 4));
        let (after, _, status) = read_then_status(&w);
        assert_eq!((after, &status["password_block"]), (Some(0), &Value::Null));
        // Nothing is left to retry, and nothing is sent.
        let again = retry(&["--force", "--json"]).success();
        let again: Value = serde_json::from_slice(&again.get_output().stdout).unwrap();
        assert_eq!((&again["signed_in"], &again["sent"]), (&true.into(), &false.into()));
        assert_eq!(w.mock.sign_ins(), 4);
    }

    let w = World::signed_in();
    w.mock.revoke_refresh();
    fault(&w, Some(Fault::ServerError));
    for sign_ins in [2, 3] {
        let (code, _, status) = read_then_status(&w);
        assert_eq!((code, &status["password_block"]), (Some(5), &Value::Null));
        assert_eq!(w.mock.sign_ins(), sign_ins);
    }
}

/// `auth login` reports what CBR answered with the same reasons.
#[test]
fn a_login_says_why_it_failed() {
    for (f, reason) in [
        (Fault::Wrong, "password_refused"),
        (Fault::AttemptsExceeded, "account_locked"),
        (Fault::Code, "password_needs_person"),
    ] {
        let w = World::new();
        w.mock.state.lock().unwrap().fault = Some(f);
        let args = ["auth", "login", "--profile", "home", "--username", EMAIL, "--stdin"];
        let out = w.cmd().args(args).arg("--json").write_stdin(PASSWORD).assert().code(3);
        let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        assert_eq!(v["error"]["reason"], reason, "{v}");
        assert!(v["error"]["remedy"].is_string(), "{v}");
    }
}

/// The run that a code or a refusal stops says what to do, as the commands it
/// stops do.
#[test]
fn what_to_do_is_named_at_once() {
    for f in [Fault::Wrong, Fault::Code] {
        let w = World::signed_in();
        w.mock.revoke_refresh();
        w.mock.state.lock().unwrap().fault = Some(f);
        let remedy = || {
            let args = ["patients", "list", "--json", "--profile", "home"];
            let out = w.cmd().args(args).assert().code(3);
            let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
            v["error"]["remedy"].as_str().unwrap().to_string()
        };
        let first = remedy();
        assert!(first.contains("cordblood auth login --overwrite"), "{first}");
        assert_eq!(first.contains("a code each time"), f == Fault::Code, "{first}");
        assert_eq!(remedy(), first);
        assert_eq!(w.mock.sign_ins(), 2);
    }
}

fn www2_sign_ins(w: &World) -> usize {
    let all = w.mock.requests();
    all.iter().filter(|r| r.contains("AuthenticateOnly")).count()
}

/// `documents download --all`: its exit code and what it printed.
fn download_all(w: &World) -> (Option<i32>, Value) {
    let mut c = w.cmd();
    c.args(["documents", "download", "--all", "--profile", "home", "--json", "-o"]);
    let out = c.arg(tmp()).output().unwrap();
    (
        out.status.code(),
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
    )
}

/// The second sign-in, for a certificate, sends the same password and has a
/// record of its own: one that does not say whether it was right is not sent
/// again for the next certificate, nor by the next command. Only the
/// certificates are skipped for it, and CBR's own sign-in goes on.
#[test]
fn a_certificates_sign_in_stops_certificates_only() {
    let w = World::signed_in();
    w.mock.state.lock().unwrap().www2_status = Some(401);
    for (n, code) in [(1, "credential_refused"), (1, "password_outcome_unknown")] {
        let (exit, batch) = download_all(&w);
        assert_eq!((exit, &batch["count"]), (Some(0), &3.into()), "{batch}");
        let skipped = batch["skipped"].as_array().unwrap();
        assert_eq!(skipped.len(), 2, "{batch}");
        assert!(skipped.iter().all(|s| s["code"] == code), "{batch}");
        assert!(
            batch.to_string().contains("cordblood auth retry --profile home"),
            "{batch}"
        );
        assert_eq!(www2_sign_ins(&w), n);
    }
    let child = w.patients()[1]["id"].as_str().unwrap().to_string();
    let stream = w.stream(&child);
    let trailer = stream.last().unwrap();
    assert_eq!(trailer["complete"], true, "{trailer}");
    assert!(trailer.to_string().contains("cordblood auth retry"), "{trailer}");
    // A person reads on stderr what is missing and why; `-q` leaves it out.
    let text = |args: &[&str]| {
        let mut c = w.cmd();
        let out = c
            .args(args)
            .args(["--profile", "home"])
            .current_dir(tmp())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        String::from_utf8_lossy(&out.stderr).to_string()
    };
    let all = text(&["documents", "download", "--all"]);
    assert_eq!(all.matches("skipped ").count(), 2, "{all}");
    for said in [all, text(&["records", "export", "--ndjson", "--patient", &child])] {
        assert!(
            said.contains("skipped ") && said.contains("cordblood auth retry"),
            "{said}"
        );
    }
    assert_eq!(text(&["-q", "documents", "download", "--all"]), "");
    let id = w.json(&["documents", "list"])["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let one = ["documents", "download", &id, "--profile", "home", "-o", "-"];
    w.cmd().args(one).assert().code(3);
    assert_eq!(www2_sign_ins(&w), 1);

    // CBR's own sign-in does not ask that record.
    w.mock.revoke_refresh();
    let (reads, _, status) = read_then_status(&w);
    assert_eq!((reads, w.mock.sign_ins()), (Some(0), 2));
    assert_eq!(status["password_block"], Value::Null, "{status}");
    assert_eq!(status["certificate_block"]["reason"], "password_outcome_unknown");
    assert_eq!(
        (&status["authenticated"], &status["renews_itself"]),
        (&true.into(), &true.into())
    );

    // A person has it sent there once more.
    w.mock.state.lock().unwrap().www2_status = None;
    let retry = ["-q", "auth", "retry", "--force", "--profile", "home"];
    w.cmd().args(retry).assert().success();
    assert_eq!((www2_sign_ins(&w), w.mock.sign_ins()), (2, 2));
    assert_eq!(read_then_status(&w).2["certificate_block"], Value::Null);
    assert_eq!(download_all(&w).1["count"], 5);
}

/// CBR's record stops the certificate's sign-in too. `auth login --overwrite`
/// clears both.
#[test]
fn a_password_cbr_refused_is_not_sent_to_www2() {
    let w = World::signed_in();
    w.mock.state.lock().unwrap().www2_status = Some(401);
    assert_eq!(download_all(&w).0, Some(0));
    w.mock.revoke_refresh();
    w.mock.state.lock().unwrap().fault = Some(Fault::Wrong);
    let status = read_then_status(&w).2;
    assert_eq!(status["password_block"]["reason"], "password_refused");
    assert_eq!(status["certificate_block"]["reason"], "password_outcome_unknown");
    assert_eq!(status["renews_itself"], false, "{status}");

    w.mock.state.lock().unwrap().fault = None;
    // `auth retry` tries CBR's first, and says that the certificates wait.
    let retry = || {
        let args = ["auth", "retry", "--force", "--json", "--profile", "home"];
        let out = w.cmd().args(args).assert().success();
        let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        assert_eq!((&v["schema"], &v["sent"]), (&"auth-retry/v1".into(), &true.into()));
        let said = String::from_utf8_lossy(&out.get_output().stderr).to_string();
        let tried = v["sign_in"].as_str().unwrap().to_string();
        assert_eq!(
            said.contains("certificates are still skipped"),
            tried == "cbr",
            "{said}"
        );
        (tried, v["certificates_blocked"].clone())
    };
    assert_eq!(retry(), ("cbr".into(), true.into()));
    w.mock.state.lock().unwrap().www2_status = None;
    assert_eq!(retry(), ("certificates".into(), false.into()));

    w.mock.state.lock().unwrap().www2_status = Some(401);
    assert_eq!(download_all(&w).0, Some(0));
    w.mock.revoke_refresh();
    w.mock.state.lock().unwrap().fault = Some(Fault::Wrong);
    assert_eq!(read_then_status(&w).0, Some(3));
    w.mock.state.lock().unwrap().fault = None;
    let login = ["-q", "auth", "login", "--overwrite", "--profile", "home", "--username"];
    let mut c = w.cmd();
    c.args(login).args([EMAIL, "--stdin"]).write_stdin(PASSWORD);
    c.assert().success();
    let status = read_then_status(&w).2;
    assert_eq!(
        (&status["password_block"], &status["certificate_block"]),
        (&Value::Null, &Value::Null)
    );
}

/// The profile is signed in as another account, or signed out, before the
/// certificate's sign-in: that is the run's, not the certificate's, so the run
/// stops with nothing sent.
#[test]
fn a_run_that_lost_its_sign_in_does_not_skip_certificates() {
    let w = World::signed_in();
    let child = w.patients()[1]["id"].as_str().unwrap().to_string();
    let export = ["records", "export", "--ndjson", "--patient", &child];
    // Each with the last request before the certificate's sign-in.
    for (args, last) in [
        (&export[..], "/api/asset"),
        (&["documents", "download", "--all"], "/billing/rest/2.0/query"),
    ] {
        for (other_account, reason) in [(true, "account_mismatch"), (false, "no_credential")] {
            let w = World::signed_in();
            let mut other = w.cmd();
            if other_account {
                let login = ["auth", "login", "--overwrite", "--profile", "home", "--username"];
                other.args(login).args([OTHER_EMAIL, "--stdin"]).write_stdin(PASSWORD);
            } else {
                other.args(["auth", "logout", "--profile", "home"]);
            }
            let (tell, code) = std::sync::mpsc::channel();
            let state = w.mock.state.clone();
            w.mock.on_request(last, move || {
                let token = state.lock().unwrap().id_token.clone();
                tell.send(other.output().unwrap().status.code()).unwrap();
                // This run's own token still reads.
                state.lock().unwrap().id_token = token;
            });
            let mut c = w.cmd();
            c.args(args).args(["--profile", "home"]).current_dir(tmp());
            if args != export {
                c.arg("--json");
            }
            let out = c.assert().code(3);
            assert_eq!(code.recv().unwrap(), Some(0));
            let said = String::from_utf8_lossy(&out.get_output().stdout).to_string();
            if args == export {
                let trailer: Value = serde_json::from_str(said.lines().last().unwrap()).unwrap();
                assert_eq!(trailer["complete"], false, "{trailer}");
            } else {
                assert!(said.contains(reason), "{said}");
            }
            assert_eq!(www2_sign_ins(&w), 0);
        }
    }
}

/// What `www2` answers: a rate limit, a server error and the block at its edge
/// judged nothing, so the next command sends the password again. Any other
/// status may have.
#[test]
fn an_answer_www2_does_not_explain_counts() {
    for (status, sent) in [(429, 2), (503, 2), (403, 2), (400, 1), (404, 1), (302, 1)] {
        let w = World::signed_in();
        w.mock.state.lock().unwrap().www2_status = Some(status);
        for _ in 0..2 {
            let (exit, batch) = download_all(&w);
            assert_eq!((exit, &batch["count"]), (Some(0), &3.into()), "{status}");
            // Another password lifts no block at the edge.
            assert!(status != 403 || !batch.to_string().contains("auth login"), "{batch}");
        }
        assert_eq!(www2_sign_ins(&w), sent, "{status}");
    }
}

/// The token ends while an account is being read, and nothing renews it: the
/// bills' stream ends incomplete and `documents download --all` fails, each
/// after one try.
#[test]
fn a_renewal_that_fails_ends_a_download_and_an_export() {
    let w = World::signed_in();
    let holder = w.patients()[0]["id"].as_str().unwrap().to_string();
    let export = ["records", "export", "--ndjson", "--patient", &holder];
    for args in [&export[..], &["documents", "download", "--all"]] {
        let w = World::signed_in();
        let state = w.mock.state.clone();
        w.mock.on_request("payment-history", move || {
            let mut s = state.lock().unwrap();
            (s.id_token, s.refresh_token) = ("expired".into(), "revoked".into());
            s.fault = Some(Fault::ServerError);
        });
        let mut c = w.cmd();
        c.args(args).args(["--profile", "home", "-q"]).current_dir(tmp());
        let out = c.assert().code(5);
        if args == export {
            let said = String::from_utf8_lossy(&out.get_output().stdout).to_string();
            let trailer: Value = serde_json::from_str(said.lines().last().unwrap()).unwrap();
            assert_eq!(trailer["complete"], false, "{trailer}");
        }
        assert_eq!((w.mock.refreshes(), w.mock.sign_ins()), (1, 2));
        assert_eq!(www2_sign_ins(&w), 0);
    }
}

/// `auth retry` for a certificate, while CBR's own token still reads: that
/// token stays, whatever comes of the try.
#[test]
fn a_retry_that_fails_leaves_the_token_that_reads() {
    let w = World::signed_in();
    let www2 = |status| w.mock.state.lock().unwrap().www2_status = Some(status);
    www2(401);
    download_all(&w);
    www2(503);
    let retry = ["-q", "auth", "retry", "--force", "--profile", "home"];
    w.cmd().args(retry).assert().code(5);
    let (reads, _, status) = read_then_status(&w);
    assert_eq!((reads, w.mock.refreshes(), w.mock.sign_ins()), (Some(0), 0, 1));
    assert_eq!(status["certificate_block"]["reason"], "password_outcome_unknown");
}

/// `auth retry` whose sign-in could not be stored is an error: the record is
/// still there and stops the next command.
#[test]
fn a_retry_that_cannot_be_stored_did_not_work() {
    let w = World::signed_in();
    w.mock.revoke_refresh();
    let fault = |f: Option<Fault>| w.mock.state.lock().unwrap().fault = f;
    fault(Some(Fault::Wrong));
    assert_eq!(read_then_status(&w).0, Some(3));
    fault(None);
    let config = w.config.join("cordblood/config.json");
    let kept = std::fs::read(&config).unwrap();
    let broken = config.clone();
    w.mock
        .on_request("/cognito/", move || std::fs::write(&broken, "not a config").unwrap());
    let retry = ["-q", "auth", "retry", "--force", "--profile", "home"];
    let out = w.cmd().args(retry).assert().failure();
    let said = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(said.contains("could not be stored"), "{said}");
    std::fs::write(&config, kept).unwrap();
    assert_eq!(read_then_status(&w).0, Some(3));
}

/// Another run renews while this one waits for its answer: this one goes on with
/// the token that run stored, and the newer one stays in the vault.
#[test]
fn two_runs_renew_once() {
    let w = World::signed_in();
    let read = || {
        let mut c = w.cmd();
        c.args(["patients", "list", "--profile", "home"]);
        c
    };
    for (end, sign_ins) in [(Mock::expire_token as fn(&Mock), 1), (Mock::revoke_refresh, 2)] {
        end(&w.mock);
        let before = w.mock.refreshes();
        let mut other = read();
        let (tell, code) = std::sync::mpsc::channel();
        w.mock
            .meanwhile(move || tell.send(other.output().unwrap().status.code()).unwrap());
        read().assert().success();
        assert_eq!(code.recv().unwrap(), Some(0));
        assert_eq!((w.mock.refreshes(), w.mock.sign_ins()), (before + 1, sign_ins));
        read().assert().success();
        assert_eq!(w.mock.refreshes(), before + 1, "the stored token is the live one");
    }
}

/// A run that signed in again with the password goes on writing its sign-in
/// back: that is now the one it started with. The answer that comes late tells
/// the first write from the last one.
#[test]
fn a_run_that_signed_in_again_keeps_its_later_reads_too() {
    let w = World::signed_in();
    let who = ["--profile", "home"];
    let holder = w.patients()[0]["id"].as_str().unwrap().to_string();
    // The new sign-in is in another second than the first one, which tells them apart.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    w.mock.expire_token();
    w.mock.state.lock().unwrap().refresh_token = "none".into();
    let late = std::time::Duration::from_secs(3);
    w.mock.state.lock().unwrap().slow = Some(("payment", late));
    let mut export = w.cmd();
    export
        .args(["-q", "records", "export", "--ndjson", "--patient", &holder])
        .args(who);
    export.assert().success();
    let out = w.cmd().args(["auth", "status", "--json"]).args(who).assert().success();
    let s: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    let at = |key: &str| secs(s[key].as_str().unwrap());
    assert!(at("used_at") >= at("signed_in_at") + 2, "{s}");
}

/// An RFC 3339 time in UTC as seconds into its month.
fn secs(t: &str) -> u64 {
    let of = |i: usize| t[i..i + 2].parse::<u64>().unwrap();
    of(8) * 86_400 + of(11) * 3600 + of(14) * 60 + of(17)
}

/// A read whose sign-in could not be put back went through all the same: its
/// output and exit 0, with a warning.
#[test]
fn a_read_whose_sign_in_cannot_be_kept_succeeds_with_a_warning() {
    let w = World::signed_in();
    let read = |quiet: &[&str]| {
        let args = ["api", "GET", "/contact?emailId=alex%40example.com", "--profile", "home"];
        let out = w.cmd().args(args).args(quiet).assert().success().get_output().clone();
        (out.stdout, String::from_utf8(out.stderr).unwrap())
    };
    let (normal, said) = read(&[]);
    assert!(!said.contains("warning"), "{said}");
    let config = w.config.join("cordblood/config.json");
    let kept = std::fs::read(&config).unwrap();
    for (quiet, warnings) in [(&[][..], 1), (&["-q"], 0)] {
        let broken = config.clone();
        w.mock
            .meanwhile(move || std::fs::write(&broken, "not a config").unwrap());
        let (out, said) = read(quiet);
        assert_eq!(out, normal);
        let said = said.matches("the sign-in's changes were not stored").count();
        assert_eq!(said, warnings, "{quiet:?}");
        std::fs::write(&config, &kept).unwrap();
        assert_eq!(read(&[]).0, normal);
    }
}

/// What v0.1.1 stored (`fixtures/written-by-v0.1.1.json`) is there with no
/// sign-in and no new key. A rename moves none of it, and the config keeps the
/// shape v0.1.1 reads until then.
#[test]
fn what_an_earlier_release_stored_works_without_a_new_sign_in() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let w = World::new();
    let old: Value = serde_json::from_str(include_str!("fixtures/written-by-v0.1.1.json")).unwrap();
    let dir = w.config.join("cordblood");
    let vault = dir.join("vault");
    std::fs::write(dir.join("config.json"), old["config"].to_string()).unwrap();
    std::fs::create_dir_all(vault.join("test-keys")).unwrap();
    std::fs::write(vault.join("test-keys/vault-key"), old["vault_key"].as_str().unwrap()).unwrap();
    for (file, sealed) in old["vault"].as_object().unwrap() {
        let bytes = STANDARD.decode(sealed.as_str().unwrap()).unwrap();
        std::fs::write(vault.join(file), bytes).unwrap();
    }
    let files = || {
        let all = std::fs::read_dir(&vault).unwrap();
        let mut all: Vec<_> = all.map(|f| f.unwrap().path()).filter(|p| p.is_file()).collect();
        all.retain(|p| p.extension().is_some_and(|e| e == "pkv"));
        all.sort();
        all
    };
    let before = files();
    assert_eq!(before.len(), 2);
    let status = |profile: &str| -> Value {
        let args = ["auth", "status", "--json", "--profile", profile];
        let out = w.cmd().args(args).assert().success();
        serde_json::from_slice(&out.get_output().stdout).unwrap()
    };
    let was = status("adult1");
    assert_eq!(was["authenticated"], true, "{was}");
    let raw = || std::fs::read_to_string(dir.join("config.json")).unwrap();
    assert!(!raw().contains("storage_name"), "{}", raw());
    w.cmd()
        .args(["-q", "profiles", "rename", "adult1", "home"])
        .assert()
        .success();
    assert_eq!(status("home")["signed_in_at"], was["signed_in_at"]);
    assert_eq!(files(), before);
    w.cmd().args(["-q", "profiles", "add", "adult1"]).assert().success();
    assert_eq!(status("adult1")["authenticated"], false);
}
