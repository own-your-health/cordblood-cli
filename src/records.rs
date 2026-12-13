//! The account as FHIR R4 in records-stream/v1 (health-records/v1, method
//! `portal`; docs/fhir.md): one stream per person.
//!
//! - A child's stream: the Organization, the child's Patient, a Specimen per
//!   stored unit, and the storage certificate as a DocumentReference with
//!   its Binary.
//! - The account holder's stream: the Organization, the holder's Patient,
//!   an Account per enrollment, an Invoice per invoice on its ledger with
//!   the invoice's PDF as a bill DocumentReference and Binary, and a
//!   PaymentReconciliation per payment.
//!
//! A storage bill and the units it is for share one identifier, the
//! enrollment number in [`ENROLLMENT_SYSTEM`]: the Specimens'
//! `accessionIdentifier`, the Account's and Invoice's `identifier`.

use std::io::Write;

use base64::Engine;
use pk_cli_core::CliError;
use pk_med_records::bill::{self, Component, DocType};
use pk_med_records::dto::{kind, method, relationship};
use pk_med_records::{Finished, Header, Organization, PatientContext, RawResource, RecordsWriter, Skip, Source};
use serde_json::{json, Map, Number, Value};
use sha2::{Digest, Sha256};

use crate::billing::{self, Entry};
use crate::cbr::{Account, Child, Enrollment, Holder, Unit};
use crate::cli::BIN;

pub const META_SOURCE: &str = "cordblood:site";
pub const TAG_SYSTEM: &str = "https://github.com/own-your-health/cordblood-cli/fhir/tag";
pub const TAG_MAPPED: &str = "mapped-from-client-portal";
pub const ENROLLMENT_SYSTEM: &str = "urn:cordblood:enrollment";
pub const UNIT_SYSTEM: &str = "urn:cordblood:unit";
pub const INVOICE_SYSTEM: &str = "urn:cordblood:invoice";
pub const PAYMENT_SYSTEM: &str = "urn:cordblood:payment";
pub const ORG_ID: &str = "cbr";
pub const ORG_NAME: &str = "Cord Blood Registry";
pub const CERTIFICATE: &str = "storage certificate";
pub const CERTIFICATE_NAME: &str = "Certificate of Deposit";

/// A FHIR id from a prefix and one of CBR's numbers: letters and digits
/// kept, anything else a `-`, cut to 64.
pub fn id_of(prefix: &str, number: &str) -> String {
    let mut body: String = number
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while body.contains("--") {
        body = body.replace("--", "-");
    }
    let mut id = format!("{prefix}-{}", body.trim_matches('-'));
    id.truncate(64);
    id.trim_end_matches('-').to_string()
}

/// A person's id (health-records/v1 §1.3): a letter, then the first 20 hex
/// digits of SHA-256 over CBR's identifiers, each written with its length.
fn digest(letter: char, parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(format!("{}:{p};", p.len()).as_bytes());
    }
    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    format!("{letter}{}", &hex[..20])
}

/// The account holder's id, from CBR's contact id.
pub fn holder_id(h: &Holder) -> String {
    digest('h', &["cbr-contact", &h.id])
}

/// A child's id, from the enrollment and the storage record (asset).
pub fn child_id(c: &Child) -> String {
    digest('c', &["cbr-asset", &c.enrollment, &c.asset_id])
}

fn meta(last_updated: &str) -> Value {
    json!({
        "lastUpdated": last_updated,
        "source": META_SOURCE,
        "tag": [{"system": TAG_SYSTEM, "code": TAG_MAPPED, "display": "Mapped by cordblood from CBR's client portal"}],
    })
}

/// A calendar day as an instant: its start, UTC.
pub fn day_instant(day: &str) -> String {
    format!("{day}T00:00:00Z")
}

fn number(text: &str) -> Result<Number, CliError> {
    serde_json::from_str(text).map_err(|_| CliError::Other(format!("`{text}` is not a number")))
}

pub fn organization() -> Organization {
    Organization {
        id: ORG_ID.into(),
        name: ORG_NAME.into(),
        fhir_base: "https://clients.cordblood.com/".into(),
        vendor: Some("cbr".into()),
        location: None,
        aliases: vec!["CBR".into()],
    }
}

fn organization_resource(pulled_at: &str) -> Value {
    json!({
        "resourceType": "Organization",
        "id": ORG_ID,
        "meta": meta(pulled_at),
        "name": ORG_NAME,
        "alias": ["CBR"],
        "telecom": [{"system": "url", "value": "https://www.cordblood.com/"}],
    })
}

fn org_ref() -> Value {
    json!({"reference": format!("Organization/{ORG_ID}"), "display": ORG_NAME})
}

/// The people the sign-in sees: the holder, then each child.
pub enum Person<'a> {
    Holder(&'a Holder),
    Child(&'a Enrollment, &'a Child),
}

impl Person<'_> {
    pub fn id(&self) -> String {
        match self {
            Person::Holder(h) => holder_id(h),
            Person::Child(_, c) => child_id(c),
        }
    }

    pub fn context(&self) -> PatientContext {
        let id = self.id();
        PatientContext {
            id: id.clone(),
            organization: ORG_ID.into(),
            label: None,
            relationship: Some(
                match self {
                    Person::Holder(_) => relationship::SELF,
                    Person::Child(..) => relationship::PROXY,
                }
                .into(),
            ),
            kind: Some(kind::PATIENT.into()),
            member_role: None,
            fhir_user: None,
            name: Some(self.name()).filter(|n| !n.is_empty()),
            session: None,
        }
    }

    pub fn name(&self) -> String {
        let (f, l) = match self {
            Person::Holder(h) => (h.first_name.as_deref(), h.last_name.as_deref()),
            Person::Child(_, c) => (c.first_name.as_deref(), c.last_name.as_deref()),
        };
        [f, l]
            .into_iter()
            .flatten()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// `holder` or `child`, for `patients list`.
    pub fn role(&self) -> &'static str {
        match self {
            Person::Holder(_) => "account holder",
            Person::Child(..) => "child",
        }
    }
}

pub fn people(a: &Account) -> Vec<Person<'_>> {
    let mut out = vec![Person::Holder(&a.holder)];
    out.extend(a.children().map(|(e, c)| Person::Child(e, c)));
    out
}

fn patient_resource(p: &Person, pulled_at: &str) -> Value {
    let mut v = json!({
        "resourceType": "Patient",
        "id": p.id(),
        "meta": meta(pulled_at),
        "managingOrganization": org_ref(),
    });
    let (first, last, birth, gender) = match p {
        Person::Holder(h) => (&h.first_name, &h.last_name, &h.birth_date, None),
        Person::Child(_, c) => (&c.first_name, &c.last_name, &c.birth_date, c.gender.as_deref()),
    };
    let mut name = Map::new();
    if let Some(l) = last {
        name.insert("family".into(), l.clone().into());
    }
    if let Some(f) = first {
        name.insert("given".into(), json!([f]));
    }
    if !name.is_empty() {
        v["name"] = json!([name]);
    }
    if let Some(b) = birth {
        v["birthDate"] = b.clone().into();
    }
    match gender.map(str::to_ascii_uppercase).as_deref() {
        Some("F") | Some("FEMALE") => v["gender"] = "female".into(),
        Some("M") | Some("MALE") => v["gender"] = "male".into(),
        Some(_) => v["gender"] = "unknown".into(),
        None => {}
    }
    v
}

// ---------------------------------------------------------- a child's

pub fn unit_id(u: &Unit) -> String {
    id_of("unit", &u.id)
}

/// A stored unit as a Specimen.
pub fn specimen(c: &Child, u: &Unit, pulled_at: &str) -> Value {
    let status = match (u.acceptable, u.status.as_deref()) {
        (Some(false), _) => "unsatisfactory",
        (_, Some(s)) if s.eq_ignore_ascii_case("stored") => "available",
        _ => "unavailable",
    };
    let mut v = json!({
        "resourceType": "Specimen",
        "id": unit_id(u),
        "meta": meta(pulled_at),
        "accessionIdentifier": {"system": ENROLLMENT_SYSTEM, "value": c.enrollment},
        "status": status,
        "type": {"text": u.kind},
        "subject": {"reference": format!("Patient/{}", child_id(c))},
    });
    if let Some(s) = &u.serial {
        v["identifier"] = json!([{"system": UNIT_SYSTEM, "value": s}]);
    }
    if let Some(r) = &u.received {
        v["receivedTime"] = r.clone().into();
    }
    let mut collection = Map::new();
    // CBR gives the birth's local time without a zone, and FHIR's dateTime
    // with a time needs one, so the birth is kept as its day.
    if let Some(day) = c.birth_date.clone().or_else(|| {
        c.birth_time
            .as_ref()
            .filter(|t| t.len() >= 10)
            .map(|t| t[..10].to_string())
    }) {
        collection.insert("collectedDateTime".into(), day.into());
    }
    if let Some(ml) = &u.volume_ml {
        collection.insert(
            "quantity".into(),
            json!({"value": ml, "unit": "mL", "system": "http://unitsofmeasure.org", "code": "mL"}),
        );
    }
    if let Some(k) = &u.collection {
        collection.insert("method".into(), json!({"text": k}));
    }
    if !collection.is_empty() {
        v["collection"] = Value::Object(collection);
    }
    let mut processing = Vec::new();
    if let Some(p) = &u.processing {
        processing.push(json!({"description": p}));
    }
    if let Some(at) = u.installed.as_ref().or(c.storage_date.as_ref()) {
        processing.push(json!({"description": "storage", "timeDateTime": at}));
    }
    if !processing.is_empty() {
        v["processing"] = processing.into();
    }
    if let Some(k) = &u.container {
        v["container"] = json!([{"type": {"text": k}}]);
    }
    let mut notes = Vec::new();
    if let Some(n) = &u.total_cells {
        notes.push(format!("Total cell count: {n}"));
    }
    if let Some(n) = &u.mnc_count {
        notes.push(format!("MNC count: {n}"));
    }
    if let Some(s) = &u.status {
        notes.push(format!("Status at CBR: {s}"));
    }
    if !notes.is_empty() {
        v["note"] = notes.into_iter().map(|t| json!({"text": t})).collect::<Vec<_>>().into();
    }
    v
}

pub fn certificate_id(c: &Child) -> String {
    id_of("certificate", &c.asset_id)
}

fn certificate_reference(c: &Child, size: usize, pulled_at: &str) -> Value {
    let id = certificate_id(c);
    json!({
        "resourceType": "DocumentReference",
        "id": id,
        "meta": meta(pulled_at),
        "identifier": [{"system": ENROLLMENT_SYSTEM, "value": c.enrollment}],
        "status": "current",
        "type": {"text": CERTIFICATE},
        "category": [{"text": CERTIFICATE}],
        "subject": {"reference": format!("Patient/{}", child_id(c))},
        "custodian": org_ref(),
        "description": CERTIFICATE_NAME,
        "content": [{"attachment": {
            "contentType": "application/pdf",
            "url": format!("Binary/{id}"),
            "size": size,
            "title": CERTIFICATE_NAME,
        }}],
        "context": {"related": c.units.iter().map(|u| json!({"reference": format!("Specimen/{}", unit_id(u))})).collect::<Vec<_>>()},
    })
}

fn binary(id: &str, content_type: &str, bytes: &[u8], last_updated: &str) -> Value {
    json!({
        "resourceType": "Binary",
        "id": id,
        "meta": meta(last_updated),
        "contentType": content_type,
        "data": base64::engine::general_purpose::STANDARD.encode(bytes),
    })
}

// ---------------------------------------------------------- the holder's

pub fn account_id(e: &Enrollment) -> String {
    id_of("account", &e.number)
}

pub fn invoice_id(e: &Entry) -> String {
    id_of("invoice", &e.transaction)
}

pub fn statement_id(e: &Entry) -> String {
    id_of("statement", &e.transaction)
}

fn account_resource(holder: &Holder, e: &Enrollment, pulled_at: &str) -> Value {
    let closed = e.status.as_deref().is_some_and(|s| {
        ["cancel", "closed", "lost"]
            .iter()
            .any(|w| s.to_ascii_lowercase().contains(w))
    });
    json!({
        "resourceType": "Account",
        "id": account_id(e),
        "meta": meta(pulled_at),
        "identifier": [{"system": ENROLLMENT_SYSTEM, "value": e.number}],
        "status": if closed { "inactive" } else { "active" },
        "name": format!("{ORG_NAME} storage"),
        "subject": [{"reference": format!("Patient/{}", holder_id(holder))}],
        "owner": org_ref(),
    })
}

/// What each invoice still owes, in cents. The ledger's balance is the sum
/// of its signed amounts; payments and credits pay the oldest invoices
/// first, so what is owed sits on the newest (docs/fhir.md, "Balances").
pub fn owed(entries: &[Entry]) -> Vec<(usize, i64)> {
    let mut left = entries.iter().map(|e| billing::cents(&e.amount)).sum::<i64>().max(0);
    let mut invoices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.is_invoice())
        .map(|(i, _)| i)
        .collect();
    invoices.sort_by(|a, b| entries[*b].date.cmp(&entries[*a].date).then(b.cmp(a)));
    let mut out = Vec::new();
    for i in invoices {
        let amount = billing::cents(&entries[i].amount).max(0);
        let o = amount.min(left);
        left -= o;
        out.push((i, o));
    }
    out.sort();
    out
}

fn invoice_resource(
    holder: &Holder,
    en: &Enrollment,
    e: &Entry,
    owes: i64,
    pulled_at: &str,
) -> Result<Value, CliError> {
    let billed = number(e.magnitude())?;
    let owe = number(&billing::decimal(owes))?;
    let mut v = Map::new();
    v.insert("resourceType".into(), "Invoice".into());
    v.insert("id".into(), invoice_id(e).into());
    v.insert("meta".into(), meta(pulled_at));
    v.insert(
        "identifier".into(),
        json!([
            {"system": INVOICE_SYSTEM, "value": e.transaction},
            {"system": ENROLLMENT_SYSTEM, "value": en.number},
        ]),
    );
    v.insert("status".into(), if owes > 0 { "issued" } else { "balanced" }.into());
    v.insert("type".into(), json!({"text": "Storage"}));
    v.insert(
        "subject".into(),
        json!({"reference": format!("Patient/{}", holder_id(holder))}),
    );
    v.insert("date".into(), e.date.clone().into());
    v.insert("issuer".into(), org_ref());
    v.insert(
        "account".into(),
        json!({"reference": format!("Account/{}", account_id(en))}),
    );
    let parts = vec![
        Component::Billed.price_component(billed.clone()),
        Component::PatientResponsibility.price_component(owe.clone()),
    ];
    v.insert(
        "lineItem".into(),
        json!([{
            "sequence": 1,
            "chargeItemCodeableConcept": {"text": e.description.clone().unwrap_or_else(|| "Storage".into())},
            "priceComponent": parts,
        }]),
    );
    v.insert("totalPriceComponent".into(), json!(parts));
    bill::set_totals(&mut v, owe);
    Ok(Value::Object(v))
}

fn statement_reference(holder: &Holder, en: &Entry, enrollment: &Enrollment, name: &str, size: usize) -> Value {
    let id = statement_id(en);
    let day = en.file_date.clone().unwrap_or_else(|| en.date.clone());
    json!({
        "resourceType": "DocumentReference",
        "id": id,
        "meta": meta(&day_instant(&day)),
        "identifier": [{"system": INVOICE_SYSTEM, "value": en.transaction}],
        "status": "current",
        "type": DocType::Bill.concept(),
        "category": [{"text": "Billing statement"}],
        "subject": {"reference": format!("Patient/{}", holder_id(holder))},
        "date": day_instant(&day),
        "author": [org_ref()],
        "description": format!("Invoice {}", en.transaction),
        "content": [{"attachment": {
            "contentType": "application/pdf",
            "url": format!("Binary/{id}"),
            "size": size,
            "title": name,
            "creation": day,
        }}],
        "context": {"related": [
            {"reference": format!("Invoice/{}", invoice_id(en))},
            {"reference": format!("Account/{}", account_id(enrollment))},
        ]},
    })
}

pub fn payment_id(e: &Entry) -> String {
    id_of("payment", &e.transaction)
}

fn payment_resource(holder: &Holder, e: &Entry) -> Result<Value, CliError> {
    let mut v = json!({
        "resourceType": "PaymentReconciliation",
        "id": payment_id(e),
        "meta": meta(&day_instant(&e.date)),
        "identifier": [{"system": PAYMENT_SYSTEM, "value": e.transaction}],
        "status": "active",
        "created": e.date,
        "paymentIssuer": {"reference": format!("Patient/{}", holder_id(holder))},
        "requestor": org_ref(),
        "outcome": "complete",
        "paymentDate": e.date,
        "paymentAmount": bill::money(number(e.magnitude())?),
        "paymentIdentifier": {"system": PAYMENT_SYSTEM, "value": e.transaction},
    });
    if let Some(d) = &e.description {
        v["disposition"] = format!("Paid by {d}").into();
    }
    Ok(v)
}

// ------------------------------------------------------------ the stream

pub fn header(person: &Person, pulled_at: &str) -> Header {
    let mut h = Header::new(
        Source::new(BIN, env!("CARGO_PKG_VERSION")),
        organization(),
        person.context(),
        pulled_at,
    );
    h.method = Some(method::PORTAL.into());
    // `name` is for the person's own terminal; the stream names the person
    // by its Patient.
    h.patient.name = None;
    h
}

/// What a holder's stream reads per enrollment: the ledger and its PDFs,
/// from the source the caller gives (the live billing site, or a test's).
pub trait Billing {
    fn ledger(&mut self, e: &Enrollment) -> Result<Vec<Entry>, CliError>;
    fn invoice_pdf(&mut self, e: &Enrollment, invoice: &Entry) -> Result<(String, Vec<u8>), CliError>;
}

/// What a child's stream reads: the certificate. The inner error is the
/// certificate's alone, the outer one the run's.
pub trait Certificates {
    fn certificate(&mut self, c: &Child) -> Result<Result<Vec<u8>, CliError>, CliError>;
}

fn write(w: &mut RecordsWriter<impl Write>, v: &Value) -> Result<(), CliError> {
    w.resource(&RawResource::from_value(v)?)?;
    Ok(())
}

/// What a skipped certificate says: the error, and what a person can do.
pub fn with_remedy(e: &CliError) -> String {
    match e.remedy() {
        Some(remedy) => format!("{} ({remedy})", e.message()),
        None => e.message().to_string(),
    }
}

/// A child's stream.
pub fn export_child<W: Write>(
    e: &Enrollment,
    c: &Child,
    source: &mut dyn Certificates,
    out: W,
) -> Result<Finished, CliError> {
    let pulled_at = crate::time::now_rfc3339();
    let person = Person::Child(e, c);
    let mut w = RecordsWriter::start(out, &header(&person, &pulled_at))?;
    let result = (|| -> Result<(), CliError> {
        write(&mut w, &organization_resource(&pulled_at))?;
        write(&mut w, &patient_resource(&person, &pulled_at))?;
        for u in &c.units {
            write(&mut w, &specimen(c, u, &pulled_at))?;
        }
        match source.certificate(c)? {
            Ok(pdf) => {
                write(&mut w, &certificate_reference(c, pdf.len(), &pulled_at))?;
                write(&mut w, &binary(&certificate_id(c), "application/pdf", &pdf, &pulled_at))?;
            }
            // Its sign-in is its own: nothing else of the stream needs it.
            Err(err) => {
                let skip = Skip::from_error("DocumentReference", &certificate_id(c), &err);
                w.skip(Skip {
                    reason: with_remedy(&err),
                    ..skip
                });
            }
        }
        Ok(())
    })();
    w.finish(crate::time::now_rfc3339(), result.as_ref().err())
}

/// The holder's stream. A ledger that cannot be read ends it incomplete,
/// since a store reads a complete stream's bills as all of them.
pub fn export_holder<W: Write>(account: &Account, billing: &mut dyn Billing, out: W) -> Result<Finished, CliError> {
    let pulled_at = crate::time::now_rfc3339();
    let holder = &account.holder;
    let person = Person::Holder(holder);
    let mut w = RecordsWriter::start(out, &header(&person, &pulled_at))?;
    let result = (|| -> Result<(), CliError> {
        write(&mut w, &organization_resource(&pulled_at))?;
        write(&mut w, &patient_resource(&person, &pulled_at))?;
        for (en, _) in &account.enrollments {
            write(&mut w, &account_resource(holder, en, &pulled_at))?;
            let entries = billing.ledger(en)?;
            for (i, owes) in owed(&entries) {
                let entry = &entries[i];
                write(&mut w, &invoice_resource(holder, en, entry, owes, &pulled_at)?)?;
                match billing.invoice_pdf(en, entry) {
                    Ok((name, pdf)) => {
                        let day = entry.file_date.clone().unwrap_or_else(|| entry.date.clone());
                        write(&mut w, &statement_reference(holder, entry, en, &name, pdf.len()))?;
                        write(
                            &mut w,
                            &binary(&statement_id(entry), "application/pdf", &pdf, &day_instant(&day)),
                        )?;
                    }
                    Err(err) if err.is_auth() => return Err(err),
                    Err(err) => w.skip(Skip::from_error("DocumentReference", &statement_id(entry), &err)),
                }
            }
            for entry in entries.iter().filter(|e| e.is_payment()) {
                write(&mut w, &payment_resource(holder, entry)?)?;
            }
        }
        Ok(())
    })();
    w.finish(crate::time::now_rfc3339(), result.as_ref().err())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, tx: &str, date: &str, amount: &str) -> Entry {
        Entry {
            row: format!("r{tx}"),
            transaction: tx.into(),
            kind: kind.into(),
            date: date.into(),
            description: None,
            amount: amount.into(),
            file_date: None,
        }
    }

    #[test]
    fn payments_pay_the_oldest_invoices_first() {
        let e = vec![
            entry("INVOICE", "0000001", "2020-01-01", "100.00"),
            entry("PAYMENT", "0000002", "2020-01-10", "-100.00"),
            entry("INVOICE", "0000003", "2021-01-01", "150.00"),
            entry("PAYMENT", "0000004", "2021-01-05", "-50.00"),
        ];
        assert_eq!(owed(&e), vec![(0, 0), (2, 10000)]);
        let paid = vec![
            entry("INVOICE", "0000001", "2020-01-01", "100.00"),
            entry("PAYMENT", "0000002", "2020-01-10", "-100.00"),
        ];
        assert_eq!(owed(&paid), vec![(0, 0)]);
        let credit = vec![
            entry("INVOICE", "0000001", "2020-01-01", "100.00"),
            entry("PAYMENT", "0000002", "2020-01-10", "-150.00"),
        ];
        assert_eq!(owed(&credit), vec![(0, 0)], "a credit balance owes nothing");
    }

    #[test]
    fn ids_are_stable_and_fhir_safe() {
        assert_eq!(id_of("invoice", "0000001"), "invoice-0000001");
        assert_eq!(id_of("unit", "a/b c"), "unit-a-b-c");
        let h = Holder {
            id: "003EX000000000001".into(),
            first_name: None,
            last_name: None,
            birth_date: None,
        };
        let id = holder_id(&h);
        assert_eq!(id.len(), 21);
        assert!(id.starts_with('h'));
        assert_eq!(id, holder_id(&h.clone()));
    }

    #[test]
    fn an_invoice_carries_the_enrollment_and_its_totals() {
        let h = Holder {
            id: "003EX000000000001".into(),
            first_name: None,
            last_name: None,
            birth_date: None,
        };
        let en = Enrollment {
            id: "006EX000000000001".into(),
            number: "0000001".into(),
            status: None,
        };
        let v = invoice_resource(
            &h,
            &en,
            &entry("INVOICE", "0000001", "2020-01-01", "200.00"),
            0,
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(v["status"], "balanced");
        assert_eq!(v["identifier"][1]["system"], ENROLLMENT_SYSTEM);
        assert_eq!(v["totalNet"]["value"].to_string(), "0.00");
        assert_eq!(
            Component::Billed
                .amount_in(&v["totalPriceComponent"])
                .unwrap()
                .to_string(),
            "200.00"
        );
        assert_eq!(v["account"]["reference"], "Account/account-0000001");
    }
}
