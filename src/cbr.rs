//! What CBR's client API says about an account (docs/api.md, "Reading"):
//! the account holder, each enrollment (CBR's "opportunity"), the child and
//! stored units of each, and the storage certificate.
//!
//! Every answer wraps its rows in a named array (`contact_response`,
//! `asset_response`, ...). A row this cordblood cannot read is an error
//! naming the endpoint and the field, never a value.

use pk_cli_core::CliError;
use pk_cli_secrets::Secret;
use serde_json::Value;

use crate::auth::{Reader, WWW2_KEY};
use crate::http::Request;

/// The account holder (`contact`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    /// CBR's contact id.
    pub id: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    /// `YYYY-MM-DD`.
    pub birth_date: Option<String>,
}

/// One enrollment: a birth whose units CBR stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrollment {
    /// CBR's opportunity id, what `payment-history` takes.
    pub id: String,
    /// CBR's enrollment number (`opportunityName`).
    pub number: String,
    pub status: Option<String>,
}

/// One child's storage record (`asset`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Child {
    pub asset_id: String,
    pub enrollment: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    /// `F`, `M` as CBR spells it.
    pub gender: Option<String>,
    /// `YYYY-MM-DD`.
    pub birth_date: Option<String>,
    /// `YYYY-MM-DDTHH:MM:SS`, local time without a zone.
    pub birth_time: Option<String>,
    /// When storage began, an instant.
    pub storage_date: Option<String>,
    pub units: Vec<Unit>,
}

/// One stored unit (`collectionDevices[]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    pub id: String,
    /// `Cord Blood`, `Cord Tissue`.
    pub kind: String,
    pub serial: Option<String>,
    /// `Bag`, `Vial`.
    pub container: Option<String>,
    /// The collection kit, as CBR names it.
    pub collection: Option<String>,
    pub processing: Option<String>,
    /// `Stored`, ...
    pub status: Option<String>,
    pub acceptable: Option<bool>,
    /// Millilitres, as CBR spells the number.
    pub volume_ml: Option<serde_json::Number>,
    pub total_cells: Option<String>,
    pub mnc_count: Option<String>,
    /// When the unit went into storage, an instant.
    pub installed: Option<String>,
    /// When the kit was logged in at the lab, an instant.
    pub received: Option<String>,
}

impl Child {
    /// The name the portal shows: first and last.
    pub fn name(&self) -> String {
        [self.first_name.as_deref(), self.last_name.as_deref()]
            .into_iter()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn s(v: &Value, k: &str) -> Option<String> {
    match &v[k] {
        Value::String(t) if !t.trim().is_empty() => Some(t.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn day(v: &Value, k: &str) -> Option<String> {
    s(v, k)
        .filter(|d| d.len() >= 10 && pk_cli_core::dates::parse_iso(&d[..10]).is_ok())
        .map(|d| d[..10].to_string())
}

fn rows<'a>(v: &'a Value, key: &str, endpoint: &str) -> Result<&'a Vec<Value>, CliError> {
    v[key].as_array().ok_or_else(|| {
        CliError::Upstream(format!("CBR's `{endpoint}` answered without `{key}`"))
            .with_remedy("docs/api.md, \"Reading\", has the answers this cordblood expects")
    })
}

fn need(v: &Value, k: &str, endpoint: &str) -> Result<String, CliError> {
    s(v, k).ok_or_else(|| CliError::Upstream(format!("a row of CBR's `{endpoint}` has no `{k}`")))
}

/// The answer of a client API read as JSON; a 4xx other than a refused
/// token is an upstream error naming the endpoint.
fn read(reader: &mut Reader, endpoint: &str, query: &str) -> Result<Value, CliError> {
    let a = reader.api_get(&format!("/{endpoint}{query}"))?;
    if !a.ok() {
        return Err(CliError::Upstream(format!("CBR's `{endpoint}` answered {}", a.status))
            .with_remedy("docs/api.md, \"Traps\""));
    }
    a.json(&format!("CBR's `{endpoint}`"))
}

fn q(v: &str) -> String {
    url::form_urlencoded::byte_serialize(v.as_bytes()).collect()
}

pub fn parse_holder(v: &Value) -> Result<Holder, CliError> {
    let row = rows(v, "contact_response", "contact")?
        .first()
        .ok_or_else(|| CliError::NotFound("CBR has no client account for this sign-in".into()))?;
    Ok(Holder {
        id: need(row, "id", "contact")?,
        first_name: s(row, "firstName"),
        last_name: s(row, "lastName"),
        birth_date: day(row, "personBirthdate"),
    })
}

pub fn parse_enrollments(v: &Value) -> Result<Vec<Enrollment>, CliError> {
    let mut out: Vec<Enrollment> = Vec::new();
    for row in rows(v, "opportunity_contact_response", "opportunity-contact")? {
        let e = Enrollment {
            id: need(row, "opportunityId", "opportunity-contact")?,
            number: need(row, "opportunityName", "opportunity-contact")?,
            status: s(row, "opportunityStatus"),
        };
        if !out.iter().any(|o| o.id == e.id) {
            out.push(e);
        }
    }
    Ok(out)
}

pub fn parse_children(v: &Value, enrollment: &str) -> Result<Vec<Child>, CliError> {
    let mut out = Vec::new();
    for row in rows(v, "asset_response", "asset")? {
        let units = row["collectionDevices"]
            .as_array()
            .map(|ds| {
                ds.iter()
                    .map(|d| {
                        Ok(Unit {
                            id: need(d, "id", "asset")?,
                            kind: s(d, "collectionDevice").unwrap_or_else(|| "Stored unit".into()),
                            serial: s(d, "serialNumber"),
                            container: s(d, "containerType"),
                            collection: s(d, "collectionType"),
                            processing: s(d, "processingType"),
                            status: s(d, "status"),
                            acceptable: d["acceptableFlag"].as_bool(),
                            volume_ml: d["bloodVolume"]
                                .as_number()
                                .filter(|n| n.as_f64().is_some_and(|f| f > 0.0))
                                .cloned(),
                            total_cells: s(d, "totalCellCount"),
                            mnc_count: s(d, "MNCCount"),
                            installed: s(d, "installDate"),
                            received: s(d, "kitLoginStartDateTime"),
                        })
                    })
                    .collect::<Result<Vec<_>, CliError>>()
            })
            .transpose()?
            .unwrap_or_default();
        out.push(Child {
            asset_id: need(row, "assetId", "asset")?,
            enrollment: s(row, "opportunityName").unwrap_or_else(|| enrollment.to_string()),
            first_name: s(row, "babyFirstName"),
            last_name: s(row, "babyLastName"),
            gender: s(row, "babyGender"),
            birth_date: day(row, "babyDateofBirth"),
            birth_time: s(row, "babyDateTimeofBirth"),
            storage_date: s(row, "optyStorageDate"),
            units,
        });
    }
    Ok(out)
}

/// What the client API knows about the account.
pub struct Account {
    pub holder: Holder,
    pub enrollments: Vec<(Enrollment, Vec<Child>)>,
}

impl Account {
    pub fn children(&self) -> impl Iterator<Item = (&Enrollment, &Child)> {
        self.enrollments
            .iter()
            .flat_map(|(e, cs)| cs.iter().map(move |c| (e, c)))
    }
}

/// The holder, each enrollment and each child: 2 reads and one per
/// enrollment.
pub fn account(reader: &mut Reader) -> Result<Account, CliError> {
    let email = reader.username().expose().to_string();
    let holder = parse_holder(&read(reader, "contact", &format!("?emailId={}", q(&email)))?)?;
    let enrollments = parse_enrollments(&read(
        reader,
        "opportunity-contact",
        &format!("?contactId={}", q(&holder.id)),
    )?)?;
    let mut out = Vec::new();
    for e in enrollments {
        let children = parse_children(
            &read(reader, "asset", &format!("?opportunityName={}", q(&e.number)))?,
            &e.number,
        )?;
        out.push((e, children));
    }
    Ok(Account {
        holder,
        enrollments: out,
    })
}

/// The one-time BillingPlatform sign-in link for an enrollment's billing
/// (`payment-history`). A secret: it signs in whoever opens it.
pub fn billing_link(reader: &mut Reader, enrollment: &Enrollment) -> Result<pk_cli_secrets::Secret, CliError> {
    let v = read(reader, "payment-history", &format!("?userName={}", q(&enrollment.id)))?;
    v["auth_url_response"]["loginURL"]
        .as_str()
        .filter(|u| !u.is_empty())
        .map(|u| pk_cli_secrets::Secret::new(u.to_string()))
        .ok_or_else(|| {
            CliError::Upstream("CBR's `payment-history` answered no billing sign-in link".into())
                .with_remedy("docs/api.md, \"Billing\"")
        })
}

/// A child's storage certificate ("Certificate of Deposit") as the portal's
/// link opens it: a PDF from `www2`.
///
/// The inner error is the certificate's alone, which a run of many documents
/// skips. The outer one ends the run ([`Reader::user_token`]).
pub fn certificate(reader: &mut Reader, child: &Child) -> Result<Result<Vec<u8>, CliError>, CliError> {
    Ok(match reader.user_token()? {
        Ok(token) => certificate_with(reader, child, &token),
        Err(e) => Err(e),
    })
}

fn certificate_with(reader: &Reader, child: &Child, token: &Secret) -> Result<Vec<u8>, CliError> {
    // The portal's link names the child as "<first> <last>".
    let name = format!(
        "{} {}",
        child.first_name.as_deref().unwrap_or(""),
        child.last_name.as_deref().unwrap_or("")
    );
    let url = format!(
        "{}/Account/GenerateCertificateOfDeposit?a={}&b={}&c=print&ak={}&tk={}&bn={}&cbes=null",
        reader.endpoints.www2,
        q(&child.enrollment),
        q(&child.asset_id),
        q(WWW2_KEY),
        q(token.expose()),
        q(&name),
    );
    let a = reader.http.send(Request::get(&url))?;
    if a.status == 401 || a.status == 403 {
        return Err(CliError::Auth(format!(
            "www2.cordblood.com refused the certificate ({})",
            a.status
        )));
    }
    if !a.ok() {
        return Err(CliError::Upstream(format!(
            "www2.cordblood.com answered {} for a certificate",
            a.status
        )));
    }
    pk_cli_documents::verify_pdf(&a.body)
        .map_err(|_| CliError::Upstream(format!("the certificate is not a PDF ({} bytes)", a.body.len())))?;
    Ok(a.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Value {
        serde_json::from_str(
            &std::fs::read_to_string(format!("{}/tests/fixtures/api/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn reads_the_holder_enrollments_and_children() {
        let h = parse_holder(&fixture("contact.json")).unwrap();
        assert_eq!(h.id, "003EX000000000001");
        assert_eq!(h.birth_date.as_deref(), Some("1990-01-01"));
        let e = parse_enrollments(&fixture("opportunity-contact.json")).unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].number, "0000001");
        let c = parse_children(&fixture("asset.json"), "0000001").unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].units.len(), 1);
        assert_eq!(c[1].units.len(), 2);
        assert_eq!(c[1].units[0].kind, "Cord Blood");
        assert!(c[1].units[0].volume_ml.is_some());
        assert!(c[1].units[1].volume_ml.is_none(), "a volume of 0 is no volume");
        assert_eq!(c[0].name(), "Sam Example");
        assert_eq!(c[1].name(), "Robin Example");
    }

    #[test]
    fn a_missing_array_names_the_endpoint() {
        let e = parse_holder(&serde_json::json!({"x": 1})).err().unwrap();
        assert_eq!(e.exit_code(), 5);
        assert!(e.to_string().contains("contact_response"));
        let e = parse_holder(&serde_json::json!({"contact_response": []}))
            .err()
            .unwrap();
        assert_eq!(e.exit_code(), 4);
    }
}
