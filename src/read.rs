//! The commands that read the account: `patients list`, `units list`,
//! `payments list`, `records export` and `documents list|download`.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use pk_cli_core::{output, CliError};
use pk_cli_documents::{fs_safe, Document, DownloadBatch, Paged, RangeArgs, SavedDocument, SkippedDocument};
use pk_med_records::{create_export_file, Finished, RecordsExport};
use serde_json::{json, Value};

use crate::auth::Reader;
use crate::billing::{Entry, Session};
use crate::cbr::{self, Account, Child, Enrollment};
use crate::cli::{Command, DocumentsCmd, ExportArgs, PatientsCmd, PaymentsCmd, RecordsCmd, UnitsCmd, BIN};
use crate::records::{self, Billing, Certificates, Person};

/// The checks a reading command's arguments get before the vault or CBR is
/// touched.
pub fn check_args(cmd: &Command, json: bool) -> Result<(), CliError> {
    match cmd {
        Command::Records(RecordsCmd::Export(args)) => export_args(args, json),
        Command::Documents(DocumentsCmd::List { range }) => range.validate(),
        Command::Documents(DocumentsCmd::Download { id, all, output }) => {
            if *all {
                if output.as_deref().is_some_and(|o| o == Path::new("-")) {
                    return Err(CliError::Usage("--all saves into a directory, not stdout".into()));
                }
                if let Some(dir) = output {
                    if dir.exists() && !dir.is_dir() {
                        return Err(CliError::Usage(format!(
                            "--all saves into a directory; {} is a file",
                            dir.display()
                        )));
                    }
                }
            } else {
                if json && output.as_deref() == Some(Path::new("-")) {
                    return Err(CliError::Usage(
                        "-o - writes the document to stdout, which is the output; drop --json".into(),
                    ));
                }
                if id.as_deref().is_none_or(|i| i.trim().is_empty()) {
                    return Err(CliError::Usage("give a document id from `documents list`".into()));
                }
                if let Some(path) = output {
                    if path != Path::new("-") && path.is_dir() {
                        return Err(CliError::Usage(format!(
                            "-o names the file to write; {} is a directory",
                            path.display()
                        )));
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn export_args(args: &ExportArgs, json: bool) -> Result<(), CliError> {
    if args.ndjson && json {
        return Err(CliError::Usage(
            "--ndjson writes the records stream, which is the output; drop --json".into(),
        ));
    }
    if args.patient.trim().is_empty() {
        return Err(CliError::Usage("give --patient, an id from `patients list`".into()));
    }
    if args.output.is_some() && !crate::http::Endpoints::current()?.is_test() {
        return Err(CliError::Usage(
            "-o writes records to a plain file, which is for tests against a local server only".into(),
        )
        .with_remedy(format!(
            "pipe real records into medrec: `{BIN} records export --profile <NAME> --patient <ID> --ndjson | medrec \
             import --from cordblood ...`"
        )));
    }
    Ok(())
}

pub fn run(cmd: &Command, reader: &mut Reader, json: bool, quiet: bool) -> Result<(), CliError> {
    match cmd {
        Command::Patients(PatientsCmd::List) => patients(reader, json),
        Command::Units(UnitsCmd::List) => units(reader, json),
        Command::Payments(PaymentsCmd::List) => payments(reader, json),
        Command::Records(RecordsCmd::Export(args)) => export(reader, args, json, quiet),
        Command::Documents(DocumentsCmd::List { range }) => {
            let account = cbr::account(reader)?;
            let mut live = Live::new(reader);
            let (docs, total) = listed(&account, &mut live, range)?;
            let mut page = Paged::new("document", docs.into_iter().map(|(d, _)| d).collect());
            page.total = Some(total);
            page.emit(json);
            Ok(())
        }
        Command::Documents(DocumentsCmd::Download { id, all, output }) => {
            let account = cbr::account(reader)?;
            let mut live = Live::new(reader);
            if *all {
                {
                    let dir = output.as_deref().unwrap_or(Path::new("."));
                    download_all(&account, &mut live, dir, json, quiet)
                }
            } else {
                download_one(
                    &account,
                    &mut live,
                    id.as_deref().unwrap_or_default().trim(),
                    output.as_deref(),
                    json,
                )
            }
        }
        _ => unreachable!("app dispatches only the reading commands here"),
    }
}

// ------------------------------------------------------------ the sources

/// The live billing site and certificates, for the account's enrollments:
/// one billing sign-in per enrollment per run.
pub struct Live<'r> {
    reader: &'r mut Reader,
    sessions: HashMap<String, Session>,
}

impl<'r> Live<'r> {
    pub fn new(reader: &'r mut Reader) -> Live<'r> {
        Live {
            reader,
            sessions: HashMap::new(),
        }
    }

    fn session(&mut self, e: &Enrollment) -> Result<&mut Session, CliError> {
        if !self.sessions.contains_key(&e.id) {
            let link = cbr::billing_link(self.reader, e)?;
            let s = Session::sign_in(&self.reader.endpoints.billing, &link)?;
            self.sessions.insert(e.id.clone(), s);
        }
        Ok(self.sessions.get_mut(&e.id).expect("inserted above"))
    }
}

impl Billing for Live<'_> {
    fn ledger(&mut self, e: &Enrollment) -> Result<Vec<Entry>, CliError> {
        let s = self.session(e)?;
        let profile = s.billing_profile()?;
        s.ledger(&profile)
    }

    fn invoice_pdf(&mut self, e: &Enrollment, invoice: &Entry) -> Result<(String, Vec<u8>), CliError> {
        self.session(e)?.invoice_pdf(&invoice.transaction)
    }
}

impl Certificates for Live<'_> {
    fn certificate(&mut self, c: &Child) -> Result<Vec<u8>, CliError> {
        cbr::certificate(self.reader, c)
    }
}

// ------------------------------------------------------------ the commands

fn to_json(v: &impl serde::Serialize) -> Result<serde_json::Value, CliError> {
    serde_json::to_value(v).map_err(|e| CliError::Other(format!("serializing: {e}")))
}

fn patients(reader: &mut Reader, json: bool) -> Result<(), CliError> {
    let account = cbr::account(reader)?;
    let people = records::people(&account);
    if json {
        let list = pk_med_records::patient_list(people.iter().map(Person::context).collect());
        output::json(&to_json(&list)?);
    } else {
        let rows: Vec<Value> = people
            .iter()
            .map(|p| json!({"id": p.id(), "relationship": p.role(), "name": p.name()}))
            .collect();
        output::table(&rows);
    }
    Ok(())
}

fn units(reader: &mut Reader, json: bool) -> Result<(), CliError> {
    let account = cbr::account(reader)?;
    let mut items = Vec::new();
    for (_, c) in account.children() {
        for u in &c.units {
            items.push(json!({
                "id": records::unit_id(u),
                "patient": records::child_id(c),
                "child": c.name(),
                "kind": u.kind,
                "status": u.status,
                "container": u.container,
                "processing": u.processing,
                "volume_ml": u.volume_ml,
                "serial": u.serial,
                "stored_at": u.installed.as_ref().or(c.storage_date.as_ref()),
            }));
        }
    }
    if json {
        output::json(&json!({ "schema": "unit-list/v1", "items": items }));
    } else if items.is_empty() {
        eprintln!("no stored units");
    } else {
        output::table(&output::table_view(
            &items,
            &["id", "child", "kind", "container", "status", "stored_at"],
        ));
    }
    Ok(())
}

fn payments(reader: &mut Reader, json: bool) -> Result<(), CliError> {
    let account = cbr::account(reader)?;
    let mut live = Live::new(reader);
    let mut items = Vec::new();
    for (e, _) in &account.enrollments {
        for entry in live.ledger(e)?.into_iter().filter(Entry::is_payment) {
            items.push(json!({
                "id": records::payment_id(&entry),
                "date": entry.date,
                "amount": entry.magnitude(),
                "currency": "USD",
                "method": entry.description,
                "enrollment": e.number,
            }));
        }
    }
    items.sort_by(|a, b| b["date"].as_str().cmp(&a["date"].as_str()));
    if json {
        output::json(&json!({ "schema": "payment-list/v1", "items": items }));
    } else if items.is_empty() {
        eprintln!("no payments on the ledger");
    } else {
        output::table(&output::table_view(
            &items,
            &["id", "date", "amount", "currency", "method"],
        ));
    }
    Ok(())
}

/// The exit code of a stream that ended incomplete: its error's.
fn incomplete_exit(f: &Finished) -> i32 {
    f.trailer.error.as_ref().and_then(|e| e.exit_code).unwrap_or(1)
}

fn export(reader: &mut Reader, args: &ExportArgs, json: bool, quiet: bool) -> Result<(), CliError> {
    let account = cbr::account(reader)?;
    let wanted = args.patient.trim();
    let mut live = Live::new(reader);
    let stream = |out: &mut dyn Write, live: &mut Live| -> Result<Finished, CliError> {
        if wanted == records::holder_id(&account.holder) {
            return records::export_holder(&account, live, out);
        }
        match account.children().find(|(_, c)| records::child_id(c) == wanted) {
            Some((e, c)) => records::export_child(e, c, live, out),
            None => Err(CliError::NotFound("no person on this account has that id".into())
                .with_remedy(format!("`{BIN} patients list --profile <NAME>` shows the ids"))),
        }
    };
    let finished = match &args.output {
        Some(dir) => {
            let mut file = create_export_file(dir)?;
            let finished = {
                let mut w = std::io::BufWriter::new(&mut file);
                stream(&mut w, &mut live)?
            };
            let path = file.commit(&finished)?;
            let summary = RecordsExport::new(path.display().to_string(), &finished);
            if json {
                output::json(&to_json(&summary)?);
            } else if !quiet {
                eprintln!("wrote {} ({} resources)", path.display(), finished.trailer.total());
            }
            finished
        }
        None => {
            let stdout = std::io::stdout();
            let mut lock = stdout.lock();
            stream(&mut lock, &mut live)?
        }
    };
    if !quiet && args.output.is_none() {
        let mut counts: Vec<String> = finished
            .trailer
            .counts
            .iter()
            .map(|(k, n)| format!("{n} {k}"))
            .collect();
        if !finished.trailer.skipped.is_empty() {
            counts.push(format!("{} skipped", finished.trailer.skipped.len()));
        }
        eprintln!("exported {}", counts.join(", "));
    }
    if !quiet {
        for s in &finished.trailer.skipped {
            eprintln!("skipped {}: {}", s.id.as_deref().unwrap_or("a search"), s.reason);
        }
    }
    if !finished.trailer.complete {
        if let Some(e) = &finished.trailer.error {
            eprintln!("error: {} (the stream ends incomplete)", e.message);
        }
        let _ = std::io::stdout().flush();
        std::process::exit(incomplete_exit(&finished));
    }
    Ok(())
}

// ------------------------------------------------------------ documents

/// What a listed document is.
pub enum Source {
    Certificate(Child),
    Invoice(Enrollment, Entry),
}

fn file_name(id: &str, date: Option<&str>) -> String {
    match date {
        Some(d) => format!("{}-{}.pdf", fs_safe(d), fs_safe(id)),
        None => format!("{}.pdf", fs_safe(id)),
    }
}

fn in_range(date: Option<&str>, range: &RangeArgs) -> bool {
    match date {
        Some(d) => range.since.as_deref().is_none_or(|s| d >= s) && range.until.as_deref().is_none_or(|u| d <= u),
        None => range.since.is_none() && range.until.is_none(),
    }
}

/// The certificates first, then the invoices newest first, within
/// `range`, and how many there are before `--limit`.
pub fn listed(
    account: &Account,
    billing: &mut dyn Billing,
    range: &RangeArgs,
) -> Result<(Vec<(Document, Source)>, u64), CliError> {
    let mut out = Vec::new();
    if range.since.is_none() && range.until.is_none() {
        for (_, c) in account.children() {
            let id = records::certificate_id(c);
            let mut d = Document::new(id.clone(), format!("{} ({})", records::CERTIFICATE_NAME, c.name()));
            d.category = Some(records::CERTIFICATE.into());
            d.file = Some(file_name(&id, None));
            out.push((d, Source::Certificate(c.clone())));
        }
    }
    let mut invoices = Vec::new();
    for (e, _) in &account.enrollments {
        for entry in billing.ledger(e)?.into_iter().filter(Entry::is_invoice) {
            let date = entry.file_date.clone().unwrap_or_else(|| entry.date.clone());
            if !in_range(Some(&date), range) {
                continue;
            }
            let id = records::statement_id(&entry);
            let mut d = Document::new(id.clone(), format!("Invoice {}", entry.transaction));
            d.date = Some(date.clone());
            d.category = Some("invoice".into());
            d.file = Some(file_name(&id, Some(&date)));
            invoices.push((d, Source::Invoice(e.clone(), entry)));
        }
    }
    invoices.sort_by(|a, b| b.0.date.cmp(&a.0.date));
    out.extend(invoices);
    let total = out.len() as u64;
    if let Some(n) = range.limit {
        out.truncate(n as usize);
    }
    Ok((out, total))
}

fn fetch<S: Billing + Certificates>(live: &mut S, source: &Source) -> Result<Vec<u8>, CliError> {
    match source {
        Source::Certificate(c) => live.certificate(c),
        Source::Invoice(e, entry) => live.invoice_pdf(e, entry).map(|(_, b)| b),
    }
}

fn saved(doc: &Document, path: &Path, bytes: usize) -> SavedDocument {
    let mut s = SavedDocument::from_document(doc, path.display().to_string(), bytes as u64);
    s.file = path.file_name().map(|f| f.to_string_lossy().into_owned());
    s
}

pub fn download_one<S: Billing + Certificates>(
    account: &Account,
    live: &mut S,
    id: &str,
    output: Option<&Path>,
    json: bool,
) -> Result<(), CliError> {
    let (all, _) = listed(account, live, &RangeArgs::default())?;
    let (doc, source) = all.into_iter().find(|(d, _)| d.id == id).ok_or_else(|| {
        CliError::NotFound("no document with that id".into())
            .with_remedy(format!("`{BIN} documents list` shows the ids"))
    })?;
    let bytes = fetch(live, &source)?;
    if output == Some(Path::new("-")) {
        let mut out = std::io::stdout().lock();
        out.write_all(&bytes)
            .and_then(|_| out.flush())
            .map_err(|e| CliError::Other(format!("writing to stdout: {e}")))?;
        return Ok(());
    }
    let path: PathBuf = match output {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(doc.file.clone().unwrap_or_else(|| file_name(&doc.id, None))),
    };
    crate::fsutil::write_private(&path, &bytes)?;
    pk_cli_documents::emit(&saved(&doc, &path, bytes.len()), json);
    Ok(())
}

pub fn download_all<S: Billing + Certificates>(
    account: &Account,
    live: &mut S,
    dir: &Path,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    crate::fsutil::create_private_dir(dir)?;
    let mut done = Vec::new();
    let mut skipped = Vec::new();
    for (doc, source) in listed(account, live, &RangeArgs::default())?.0 {
        match fetch(live, &source) {
            Ok(bytes) => {
                let path = dir.join(doc.file.clone().unwrap_or_else(|| file_name(&doc.id, None)));
                crate::fsutil::write_private(&path, &bytes)?;
                done.push(saved(&doc, &path, bytes.len()));
            }
            // A certificate has a sign-in of its own: the invoices do not need it.
            Err(e) if matches!(source, Source::Certificate(_)) => {
                let code = e.reason().map_or(pk_cli_documents::SKIP_UPSTREAM, |r| r.slug());
                skipped.push(SkippedDocument::new(doc.id.clone(), records::with_remedy(&e)).with_code(code));
            }
            Err(e) if e.is_auth() => return Err(e),
            Err(e) => skipped
                .push(SkippedDocument::new(doc.id.clone(), e.message()).with_code(pk_cli_documents::SKIP_UPSTREAM)),
        }
    }
    if !quiet {
        for s in &skipped {
            eprintln!("skipped {}: {}", s.id, s.reason);
        }
    }
    pk_cli_documents::emit(
        &DownloadBatch::new(dir.display().to_string(), done).with_skipped(skipped),
        json,
    );
    Ok(())
}
