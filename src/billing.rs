//! CBR's billing, on BillingPlatform (docs/api.md, "Billing"): the
//! enrollment's ledger of invoices and payments, and each invoice's PDF.
//!
//! The client API hands out a one-time sign-in link per enrollment
//! ([`crate::cbr::billing_link`]). Opening it lands on a form the portal's
//! page posts to `login.do` by itself; the session cookie that answers is
//! what every query takes, as the cookie and as a `sessionid` header.
//!
//! cordblood sends only the queries the billing portal's own page sends:
//! the billing profile of the signed-in user, the ledger's list form
//! (`GetListFormQuery`), the query that form returns, and the invoice file.

use pk_cli_core::CliError;
use pk_cli_secrets::Secret;
use serde_json::{json, Value};

use crate::http::{Answer, Client, Request};

/// How many redirects the sign-in link may take, all on the billing host.
const MAX_HOPS: usize = 5;

/// The billing portal's own first query: the signed-in user's billing
/// profile.
pub const PROFILE_SQL: &str = "SELECT billingprofileid FROM external_user_account WHERE main_account = 1";

/// The ledger's list form (`14301`) as the portal's page asks for it, with
/// every period (`1=1`). Its answer is the query that reads the ledger.
const LEDGER_FORM: &str = include_str!("ledger-form.sql");

/// One ledger row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The ledger row's id.
    pub row: String,
    /// The invoice's or payment's id (`TransactionId`).
    pub transaction: String,
    /// `INVOICE`, `PAYMENT`, `CREDIT`, `REFUND PAYMENT`.
    pub kind: String,
    /// `YYYY-MM-DD`.
    pub date: String,
    /// What the ledger says it is: `Invoice # <n>`, a payment's method.
    pub description: Option<String>,
    /// The amount, signed as the ledger signs it: invoices positive,
    /// payments and credits negative. Two decimals, the site's digits.
    pub amount: String,
    /// When the invoice's PDF was made, `YYYY-MM-DD`.
    pub file_date: Option<String>,
}

impl Entry {
    pub fn is_invoice(&self) -> bool {
        self.kind.eq_ignore_ascii_case("INVOICE")
    }

    pub fn is_payment(&self) -> bool {
        self.kind.eq_ignore_ascii_case("PAYMENT")
    }

    /// The amount without its sign.
    pub fn magnitude(&self) -> &str {
        self.amount.trim_start_matches('-')
    }
}

/// `$1,234.56`, `-$1,234.56` as `1234.56`, `-1234.56`; `None` for anything
/// else.
pub fn amount(text: &str) -> Option<String> {
    let t = text.trim();
    let (neg, rest) = match t.strip_prefix('-') {
        Some(r) => (true, r.trim()),
        None => (false, t),
    };
    let digits: String = rest
        .strip_prefix('$')
        .unwrap_or(rest)
        .chars()
        .filter(|c| *c != ',')
        .collect();
    let (whole, frac) = digits.split_once('.').unwrap_or((&digits, ""));
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
        || frac.len() > 2
    {
        return None;
    }
    let frac = format!("{frac:0<2}");
    Some(format!("{}{whole}.{frac}", if neg { "-" } else { "" }))
}

/// Whole cents of an amount [`amount`] wrote.
pub fn cents(a: &str) -> i64 {
    let (neg, t) = match a.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, a),
    };
    let (w, f) = t.split_once('.').unwrap_or((t, "0"));
    let c = w.parse::<i64>().unwrap_or(0) * 100 + format!("{f:0<2}")[..2].parse::<i64>().unwrap_or(0);
    if neg {
        -c
    } else {
        c
    }
}

/// Cents as the amount spelling: `1234.50`.
pub fn decimal(c: i64) -> String {
    format!(
        "{}{}.{:02}",
        if c < 0 { "-" } else { "" },
        (c / 100).abs(),
        (c % 100).abs()
    )
}

/// `MM/DD/YYYY` as `YYYY-MM-DD`.
fn us_day(s: &str) -> Option<String> {
    let mut p = s.trim().split('/');
    let (m, d, y) = (p.next()?, p.next()?, p.next()?);
    let iso = format!("{y:0>4}-{m:0>2}-{d:0>2}");
    pk_cli_core::dates::parse_iso(&iso).ok().map(|_| iso)
}

fn text(v: &Value, k: &str) -> Option<String> {
    match &v[k] {
        Value::String(t) if !t.trim().is_empty() && t != "null" => Some(t.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The ledger's rows, by the column names the list form's query gives them.
pub fn parse_ledger(v: &Value) -> Result<Vec<Entry>, CliError> {
    let rows = v["queryResponse"]
        .as_array()
        .ok_or_else(|| upstream_shape("the ledger"))?;
    let mut out = Vec::new();
    for r in rows {
        let kind = text(r, "TransactionType")
            .or_else(|| text(r, "C__38652_2"))
            .ok_or_else(|| CliError::Upstream("a ledger row has no transaction type".into()))?;
        let signed = text(r, "C__38650_7")
            .and_then(|a| amount(&a))
            .ok_or_else(|| CliError::Upstream("a ledger row's amount is not an amount".into()))?;
        out.push(Entry {
            row: text(r, "node_key").ok_or_else(|| CliError::Upstream("a ledger row has no id".into()))?,
            transaction: text(r, "C__38655_1")
                .ok_or_else(|| CliError::Upstream("a ledger row has no transaction id".into()))?,
            kind,
            date: text(r, "C__38651_3")
                .and_then(|d| us_day(&d))
                .ok_or_else(|| CliError::Upstream("a ledger row's date is not MM/DD/YYYY".into()))?,
            description: text(r, "C__38652_4"),
            amount: signed,
            file_date: text(r, "FileDate")
                .filter(|d| d.len() >= 10)
                .map(|d| d[..10].to_string()),
        });
    }
    Ok(out)
}

/// How many rows the ledger holds, from its first row (`count_records`).
fn count(v: &Value) -> Option<usize> {
    text(&v["queryResponse"][0], "count_records").and_then(|c| c.parse().ok())
}

/// An answer's field names and value types, two levels deep, with no
/// values: what an error may say about a shape it did not expect.
fn outline(v: &Value) -> String {
    fn kind(v: &Value) -> &'static str {
        match v {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }
    fn fields(v: &Value, depth: usize) -> String {
        match v {
            Value::Object(m) => {
                let inner: Vec<String> = m
                    .iter()
                    .map(|(k, x)| {
                        if depth == 0 {
                            format!("{k}: {}", kind(x))
                        } else {
                            format!("{k}: {}", fields(x, depth - 1))
                        }
                    })
                    .collect();
                format!("{{{}}}", inner.join(", "))
            }
            Value::Array(a) => match a.first() {
                Some(x) if depth > 0 => format!("[{}; {}]", fields(x, depth - 1), a.len()),
                _ => format!("array of {}", a.len()),
            },
            other => kind(other).to_string(),
        }
    }
    fields(v, 3)
}

/// A file's `Data`: base64, standard or URL-safe, with any line breaks and
/// any `data:…;base64,` prefix. The error says only what kinds of
/// characters it held.
fn decode_file(data: &str) -> Result<Vec<u8>, String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    let body = match data.find(";base64,") {
        Some(i) if data.starts_with("data:") => &data[i + 8..],
        _ => data,
    };
    let clean: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(b) = engine.decode(&clean) {
            return Ok(b);
        }
    }
    let mut kinds = Vec::new();
    for (name, hit) in [
        ("line breaks", body.contains(['\r', '\n'])),
        ("spaces", body.contains(' ')),
        ("'-' or '_'", body.contains(['-', '_'])),
        ("'%'", body.contains('%')),
        (
            "other symbols",
            clean
                .chars()
                .any(|c| !c.is_ascii_alphanumeric() && !"+/=-_%".contains(c)),
        ),
    ] {
        if hit {
            kinds.push(name);
        }
    }
    Err(format!(
        "{} characters; {}",
        clean.len(),
        if kinds.is_empty() {
            "letters, digits, '+', '/' and '=' only".to_string()
        } else {
            kinds.join(", ")
        }
    ))
}

fn upstream_shape(what: &str) -> CliError {
    CliError::Upstream(format!(
        "BillingPlatform's answer for {what} is not the shape this cordblood reads"
    ))
    .with_remedy("docs/api.md, \"Billing\"")
}

/// A signed-in billing session.
pub struct Session {
    http: Client,
    /// The billing portal's root, `https://my.billingplatform.com/coopersurgical`.
    root: String,
    origin: String,
    cookies: Vec<(String, String)>,
}

fn origin_of(url: &str) -> Result<String, CliError> {
    let u = url::Url::parse(url).map_err(|_| CliError::Upstream("a billing address is not a URL".into()))?;
    Ok(u.origin().ascii_serialization())
}

impl Session {
    /// Open the one-time link and post the form it lands on. `root` is the
    /// billing portal's; the link must be on its host.
    pub fn sign_in(root: &str, link: &Secret) -> Result<Session, CliError> {
        let http = Client::new()?;
        let origin = origin_of(root)?;
        if origin_of(link.expose())? != origin {
            return Err(CliError::Upstream(
                "CBR's billing link is not on the billing host".into(),
            ));
        }
        let mut s = Session {
            http,
            root: root.trim_end_matches('/').to_string(),
            origin,
            cookies: Vec::new(),
        };
        let mut url = link.expose().to_string();
        let mut page = None;
        for _ in 0..MAX_HOPS {
            let a = s.send(Request::get(&url))?;
            match (a.status, &a.location) {
                (300..=399, Some(loc)) => {
                    let next = url::Url::parse(&url)
                        .and_then(|b| b.join(loc))
                        .map_err(|_| CliError::Upstream("the billing sign-in redirected to no URL".into()))?;
                    if next.origin().ascii_serialization() != s.origin {
                        return Err(CliError::Upstream(
                            "the billing sign-in redirected off the billing host".into(),
                        ));
                    }
                    url = next.to_string();
                }
                (200, _) => {
                    page = Some(a.text());
                    break;
                }
                (status, _) => {
                    return Err(CliError::Upstream(format!(
                        "the billing sign-in link answered {status}; it lasts about 30 minutes and works once"
                    )))
                }
            }
        }
        let page = page.ok_or_else(|| CliError::Upstream("the billing sign-in redirected too many times".into()))?;
        let field = |name: &str| {
            input_value(&page, name)
                .ok_or_else(|| CliError::Upstream(format!("the billing sign-in page carries no `{name}`")))
        };
        let body: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("action_in", &field("action_in")?)
            .append_pair("redirect_uri", &field("redirect_uri")?)
            .append_pair("thread_in", &field("thread_in")?)
            .finish();
        let login = format!("{}/login.do", s.root);
        let a = s.send(Request::post(&login, "application/x-www-form-urlencoded", body))?;
        let landed = a.location.as_deref().unwrap_or("");
        if !(300..400).contains(&a.status) || !landed.contains("admin.jsp") {
            return Err(CliError::Auth(format!(
                "BillingPlatform did not accept CBR's sign-in link ({})",
                a.status
            )));
        }
        if s.session_id().is_none() {
            return Err(CliError::Auth("BillingPlatform's sign-in set no session".into()));
        }
        Ok(s)
    }

    fn session_id(&self) -> Option<&str> {
        self.cookies
            .iter()
            .find(|(n, _)| n == "JSESSIONID")
            .map(|(_, v)| v.as_str())
    }

    fn send(&mut self, req: Request<'_>) -> Result<Answer, CliError> {
        let mut req = req.header("Origin", self.origin.clone());
        if !self.cookies.is_empty() {
            let jar = self
                .cookies
                .iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            req = req.header("Cookie", jar);
        }
        let a = self.http.send(req)?;
        for (n, v) in &a.cookies {
            self.cookies.retain(|(k, _)| k != n);
            self.cookies.push((n.clone(), v.clone()));
        }
        Ok(a)
    }

    /// One query, as the portal's page posts it.
    pub fn query(&mut self, sql: &str) -> Result<Value, CliError> {
        let url = format!("{}/rest/2.0/query", self.root);
        let sid = self
            .session_id()
            .ok_or_else(|| CliError::Auth("no billing session".into()))?
            .to_string();
        let a = self.send(
            Request::post(&url, "application/json", json!({ "sql": sql }).to_string()).header("sessionid", sid),
        )?;
        if a.status == 401 || a.status == 403 {
            return Err(CliError::Auth(format!(
                "BillingPlatform ended the session ({})",
                a.status
            )));
        }
        if !a.ok() {
            return Err(CliError::Upstream(format!(
                "BillingPlatform answered {} to a query",
                a.status
            )));
        }
        let v = a.json("BillingPlatform")?;
        if v.get("errors").is_some_and(|e| !e.is_null()) {
            return Err(CliError::Upstream(
                "BillingPlatform answered a query with errors".into(),
            ));
        }
        Ok(v)
    }

    /// The signed-in user's billing profile.
    pub fn billing_profile(&mut self) -> Result<String, CliError> {
        let v = self.query(PROFILE_SQL)?;
        // The column's case is the database's, so it is matched without case.
        let row = &v["queryResponse"][0];
        let id = row
            .as_object()
            .and_then(|o| o.keys().find(|k| k.eq_ignore_ascii_case("billingprofileid")))
            .and_then(|k| text(row, k))
            .ok_or_else(|| CliError::NotFound("BillingPlatform names no billing profile for this sign-in".into()))?;
        if !id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(upstream_shape("the billing profile"));
        }
        Ok(id)
    }

    /// The ledger: the list form's query for the profile, then that query
    /// as it came back, which asks for every row at once.
    pub fn ledger(&mut self, profile: &str) -> Result<Vec<Entry>, CliError> {
        let form = self.query(&LEDGER_FORM.replace("{BILLING_PROFILE_ID}", profile))?;
        let sql = text(&form["queryResponse"][0], "query")
            .or_else(|| text(&form["queryResponse"][0], "QUERY"))
            .ok_or_else(|| upstream_shape("the ledger's form"))?;
        whole_ledger(&self.query(&sql)?)
    }

    /// An invoice's PDF and its file name.
    pub fn invoice_pdf(&mut self, invoice: &str) -> Result<(String, Vec<u8>), CliError> {
        if invoice.is_empty() || !invoice.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CliError::Upstream("an invoice id is not a number".into()));
        }
        let url = format!("{}/rest/2.0/files/INVOICE/{invoice}/PdfFile", self.root);
        let sid = self.session_id().unwrap_or_default().to_string();
        let a = self.send(Request::get(&url).header("sessionid", sid))?;
        if !a.ok() {
            return Err(CliError::Upstream(format!(
                "BillingPlatform answered {} for an invoice's file",
                a.status
            )));
        }
        let v = a.json("BillingPlatform")?;
        let f = &v["fileDownloadResponse"][0];
        if text(f, "ErrorCode").is_some_and(|c| c != "0") {
            return Err(CliError::Upstream("BillingPlatform has no file for the invoice".into()));
        }
        let data = f["Data"]
            .as_str()
            .ok_or_else(|| upstream_shape(&format!("an invoice's file ({})", outline(&v))))?;
        let bytes = decode_file(data).map_err(|why| {
            CliError::Upstream(format!("BillingPlatform's invoice file is not base64 ({why})"))
                .with_remedy("docs/api.md, \"Billing\"")
        })?;
        pk_cli_documents::verify_pdf(&bytes)
            .map_err(|_| CliError::Upstream(format!("an invoice's file is not a PDF ({} bytes)", bytes.len())))?;
        let name = text(f, "FileName").unwrap_or_else(|| format!("invoice_{invoice}.pdf"));
        Ok((name, bytes))
    }
}

/// The ledger's rows, refused when their number differs from the
/// `count_records` the rows carry: the balance is placed from the whole
/// ledger. Only an empty ledger may carry no count.
fn whole_ledger(v: &Value) -> Result<Vec<Entry>, CliError> {
    let rows = parse_ledger(v)?;
    match count(v) {
        None if rows.is_empty() => Ok(rows),
        None => Err(upstream_shape("the ledger (no count_records)")),
        Some(total) if total != rows.len() => Err(CliError::Upstream(format!(
            "the ledger answered {} rows, and its count_records says {total}",
            rows.len()
        ))
        .with_remedy("docs/api.md, \"Billing\"")),
        Some(_) => Ok(rows),
    }
}

/// The `value` of the `<input name="…">` in a page.
fn input_value(page: &str, name: &str) -> Option<String> {
    let needle = format!("name=\"{name}\"");
    let at = page.find(&needle)?;
    let start = page[..at].rfind('<')?;
    let end = at + page[at..].find('>')?;
    let tag = &page[start..end];
    let v = tag.find("value=\"")? + 7;
    let rest = &tag[v..];
    let value = &rest[..rest.find('"')?];
    Some(
        value
            .replace("&amp;", "&")
            .replace("&quot;", "\"")
            .replace("&#x2F;", "/")
            .replace("&#47;", "/"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Value {
        serde_json::from_str(
            &std::fs::read_to_string(format!("{}/tests/fixtures/billing/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn amounts_read_as_the_ledger_prints_them() {
        assert_eq!(amount("$1,234.56").as_deref(), Some("1234.56"));
        assert_eq!(amount("-$12.5").as_deref(), Some("-12.50"));
        assert_eq!(amount("$7").as_deref(), Some("7.00"));
        assert_eq!(amount("abc"), None);
        assert_eq!(cents("-12.50"), -1250);
        assert_eq!(decimal(-1250), "-12.50");
        assert_eq!(decimal(5), "0.05");
    }

    #[test]
    fn reads_the_ledger_rows() {
        let rows = parse_ledger(&fixture("ledger.json")).unwrap();
        assert_eq!(rows.len(), 5);
        assert!(rows[0].is_invoice());
        assert_eq!(rows[0].transaction, "0000001");
        assert_eq!(rows[0].date, "2020-01-15");
        assert_eq!(rows[0].amount, "300.00");
        assert_eq!(rows[0].file_date.as_deref(), Some("2020-01-15"));
        assert!(rows[1].is_payment());
        assert_eq!(rows[1].amount, "-300.00");
        assert_eq!(rows[1].magnitude(), "300.00");
        assert_eq!(rows[1].file_date, None);
        assert_eq!(count(&fixture("ledger.json")), Some(5));
    }

    #[test]
    fn the_sign_in_form_gives_its_fields() {
        let page = r#"<form><input type="hidden" name="action_in" value="SSO_LOGIN"><input name="redirect_uri" type="hidden" value="/x/admin.jsp?a=1&amp;b=2"/></form>"#;
        assert_eq!(input_value(page, "action_in").as_deref(), Some("SSO_LOGIN"));
        assert_eq!(
            input_value(page, "redirect_uri").as_deref(),
            Some("/x/admin.jsp?a=1&b=2")
        );
        assert_eq!(input_value(page, "thread_in"), None);
    }

    #[test]
    fn an_outline_names_fields_and_types_only() {
        let v = json!({"fileDownloadResponse": [{"FileName": "invoice_0000009.pdf", "Data": null, "ErrorCode": 0}]});
        let o = outline(&v);
        assert_eq!(
            o,
            "{fileDownloadResponse: [{FileName: string, Data: null, ErrorCode: number}; 1]}"
        );
        assert!(!o.contains("0000009"));
    }

    #[test]
    fn file_data_decodes_with_line_breaks_and_either_alphabet() {
        let want = b"%PDF-1.4 example??>".to_vec();
        use base64::Engine;
        let std = base64::engine::general_purpose::STANDARD.encode(&want);
        let wrapped = format!("{}\r\n{}", &std[..8], &std[8..]);
        assert_eq!(decode_file(&wrapped).unwrap(), want);
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&want);
        assert_eq!(decode_file(&url).unwrap(), want);
        assert_eq!(
            decode_file(&format!("data:application/pdf;base64,{std}")).unwrap(),
            want
        );
        let e = decode_file("not base64!").unwrap_err();
        assert!(e.contains("spaces") && e.contains("other symbols"), "{e}");
    }

    #[test]
    fn a_short_ledger_is_refused() {
        let mut v = fixture("ledger.json");
        assert_eq!(whole_ledger(&v).unwrap().len(), 5);
        let full = v.clone();
        v["queryResponse"].as_array_mut().unwrap().pop();
        let e = whole_ledger(&v).unwrap_err().to_string();
        assert!(e.contains("answered 4 rows") && e.contains("says 5"), "{e}");
        let mut extra = full.clone();
        let row = extra["queryResponse"][0].clone();
        extra["queryResponse"].as_array_mut().unwrap().push(row);
        assert!(whole_ledger(&extra).is_err());
        let mut uncounted = full;
        for r in uncounted["queryResponse"].as_array_mut().unwrap() {
            r.as_object_mut().unwrap().remove("count_records");
        }
        assert!(whole_ledger(&uncounted)
            .unwrap_err()
            .to_string()
            .contains("no count_records"));
        assert!(whole_ledger(&json!({"queryResponse": []})).unwrap().is_empty());
    }

    #[test]
    fn the_form_query_is_the_portals() {
        assert!(LEDGER_FORM.contains("GetListFormQuery('14301'"));
        assert!(LEDGER_FORM.contains("{BILLING_PROFILE_ID}"));
    }
}
