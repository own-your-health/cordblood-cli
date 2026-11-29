//! Every reading command, end to end against the synthetic CBR of
//! `support`: the sign-in, the renewals, the two records streams, the
//! documents and the payments. The vault is a test one under a temp config
//! directory (`CORDBLOOD_KEYCHAIN_SERVICE`), so no keychain item is read.

mod support;
mod support_bin;

use assert_cmd::Command;
use serde_json::Value;
use support::{Mock, EMAIL, PASSWORD};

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
            .env("XDG_CONFIG_HOME", &self.config)
            .env("CORDBLOOD_TEST_ROOT", &self.mock.root)
            .env_remove("CORDBLOOD_PROFILE")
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
