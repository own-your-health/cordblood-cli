//! A CBR on 127.0.0.1 that answers as docs/api.md says the real one does,
//! under one root: Cognito's SRP sign-in and renewal (`/cognito/`), the
//! client API (`/api`), `www2` (`/www2`) and BillingPlatform (`/billing`).
//! Its Cognito checks the password claim with the server half of SRP, so a
//! wrong password is refused as Cognito refuses it. Synthetic throughout:
//! the answers are `tests/fixtures`.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::Engine;
use cordblood::srp;
use num_bigint::BigUint;
use serde_json::{json, Value};

pub const EMAIL: &str = "alex@example.com";
pub const PASSWORD: &str = "synthetic pass 1";
/// Another account, with the same password.
pub const OTHER_EMAIL: &str = "sam@example.com";
const USER_ID: &str = "00000000-0000-4000-8000-000000000001";
const SALT: &str = "0a1b2c3d4e5f";
const SESSION: &str = "example-billing-session";
/// The certificate and invoice files: the smallest thing that is a PDF.
pub const PDF: &[u8] = b"%PDF-1.4\n% synthetic\n%%EOF\n";

fn fixture(path: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// What another cordblood does while a request is being answered.
type Change = Box<dyn FnOnce() + Send>;

/// What comes of a password that is right by itself.
#[derive(Clone, Copy, PartialEq)]
pub enum Fault {
    /// The password was changed at the portal.
    Wrong,
    AttemptsExceeded,
    /// A code by text message.
    Code,
    /// The connection closes.
    NoAnswer,
    ServerError,
}

#[derive(Default)]
pub struct State {
    /// The ID token the API takes now.
    pub id_token: String,
    /// The refresh token Cognito takes now.
    pub refresh_token: String,
    pub generation: u32,
    /// Password sign-ins tried, good or bad.
    pub sign_ins: usize,
    pub refreshes: usize,
    pub billing_sign_ins: usize,
    /// `B`'s secret for the sign-in in flight, and the client's `A`.
    pending: Option<(BigUint, String)>,
    /// Every request line, in order.
    pub requests: Vec<String>,
    pub meanwhile: Option<Change>,
    pub on_request: Option<(&'static str, Change)>,
    /// Requests whose path holds the first are answered this much later.
    pub slow: Option<(&'static str, std::time::Duration)>,
    /// The invoice file answers 500.
    pub invoice_broken: bool,
    /// The status `www2` answers its sign-in with, when it is not a token.
    pub www2_status: Option<u16>,
    /// What Cognito answers to a password, when it is not its tokens.
    pub fault: Option<Fault>,
}

pub struct Mock {
    pub root: String,
    pub state: Arc<Mutex<State>>,
}

impl Mock {
    pub fn start() -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let root = format!("http://127.0.0.1:{port}");
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        let r = root.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let (shared, r) = (shared.clone(), r.clone());
                std::thread::spawn(move || handle(stream, &shared, &r));
            }
        });
        Mock { root, state }
    }

    /// The ID token ends, as Cognito's do after an hour.
    pub fn expire_token(&self) {
        self.state.lock().unwrap().id_token = "expired".into();
    }

    /// The refresh token ends too: the next read signs in with the password.
    pub fn revoke_refresh(&self) {
        let mut s = self.state.lock().unwrap();
        s.id_token = "expired".into();
        s.refresh_token = "revoked".into();
    }

    pub fn sign_ins(&self) -> usize {
        self.state.lock().unwrap().sign_ins
    }

    pub fn refreshes(&self) -> usize {
        self.state.lock().unwrap().refreshes
    }

    pub fn billing_sign_ins(&self) -> usize {
        self.state.lock().unwrap().billing_sign_ins
    }

    /// What another cordblood does while the next request is being answered. It runs
    /// on the mock's thread, where a failed assertion fails no test: send what it
    /// found back.
    pub fn meanwhile(&self, change: impl FnOnce() + Send + 'static) {
        self.state.lock().unwrap().meanwhile = Some(Box::new(change));
    }

    /// [`meanwhile`](Self::meanwhile) for the next request to `path`.
    pub fn on_request(&self, path: &'static str, change: impl FnOnce() + Send + 'static) {
        self.state.lock().unwrap().on_request = Some((path, Box::new(change)));
    }

    pub fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().requests.clone()
    }

    pub fn break_invoices(&self) {
        self.state.lock().unwrap().invoice_broken = true;
    }
}

struct Req {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn param(&self, name: &str) -> Option<String> {
        url::form_urlencoded::parse(self.query.as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

fn read_req(stream: &mut TcpStream) -> Option<Req> {
    let mut r = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        r.read_line(&mut h).ok()?;
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((n, v)) = h.split_once(':') {
            headers.push((n.trim().to_string(), v.trim().to_string()));
        }
    }
    let len = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    r.read_exact(&mut body).ok()?;
    let (path, query) = target
        .split_once('?')
        .map(|(p, q)| (p.to_string(), q.to_string()))
        .unwrap_or((target, String::new()));
    Some(Req {
        method,
        path,
        query,
        headers,
        body,
    })
}

struct Resp {
    status: u16,
    content_type: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn json_resp(status: u16, body: impl Into<String>) -> Resp {
    Resp {
        status,
        content_type: "application/json",
        headers: Vec::new(),
        body: body.into().into_bytes(),
    }
}

fn redirect(to: &str) -> Resp {
    Resp {
        status: 302,
        content_type: "text/html",
        headers: vec![("Location".into(), to.into())],
        body: Vec::new(),
    }
}

fn handle(mut stream: TcpStream, state: &Arc<Mutex<State>>, root: &str) {
    let Some(req) = read_req(&mut stream) else { return };
    let meanwhile = state.lock().unwrap().meanwhile.take();
    if let Some(change) = meanwhile {
        change();
    }
    let due = {
        let mut s = state.lock().unwrap();
        s.on_request.take_if(|(path, _)| req.path.contains(*path))
    };
    if let Some((_, change)) = due {
        change();
    }
    let slow = state.lock().unwrap().slow;
    if let Some((_, by)) = slow.filter(|(path, _)| req.path.contains(path)) {
        std::thread::sleep(by);
    }
    state
        .lock()
        .unwrap()
        .requests
        .push(format!("{} {}", req.method, req.path));
    let resp = route(&req, state, root);
    // No answer: the connection closes.
    if resp.status == 0 {
        return;
    }
    let mut out = format!(
        "HTTP/1.1 {} X\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.content_type,
        resp.body.len()
    );
    for (n, v) in &resp.headers {
        out.push_str(&format!("{n}: {v}\r\n"));
    }
    out.push_str("\r\n");
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.write_all(&resp.body);
}

fn route(req: &Req, state: &Arc<Mutex<State>>, root: &str) -> Resp {
    let p = req.path.as_str();
    if p == "/cognito/" {
        return cognito(req, state);
    }
    if let Some(rest) = p.strip_prefix("/api/") {
        let token = state.lock().unwrap().id_token.clone();
        if token.is_empty() || req.header("Authorization") != Some(token.as_str()) {
            return json_resp(401, r#"{"message":"Unauthorized"}"#);
        }
        if req.header("app_name") != Some("cosi-cwp") || req.header("transaction_id").is_none() {
            return json_resp(400, r#"{"Message":"Access Denied"}"#);
        }
        return match rest {
            "contact" if req.param("emailId").as_deref() == Some(EMAIL) => json_resp(200, fixture("api/contact.json")),
            "opportunity-contact" if req.param("contactId").as_deref() == Some("003EX000000000001") => {
                json_resp(200, fixture("api/opportunity-contact.json"))
            }
            "asset" if req.param("opportunityName").as_deref() == Some("0000001") => {
                json_resp(200, fixture("api/asset.json"))
            }
            "payment-history" if req.param("userName").as_deref() == Some("006EX000000000001") => json_resp(
                200,
                fixture("api/payment-history.json").replace("BILLING_ROOT", &format!("{root}/billing")),
            ),
            _ => json_resp(400, r#"{"errors":{"error_info":{"error_details":[]}}}"#),
        };
    }
    if p == "/www2/User/AuthenticateOnly" {
        let v = req.json();
        if let Some(status) = state.lock().unwrap().www2_status {
            return json_resp(status, "{}");
        }
        if req.header("cwpapikey") != Some(cordblood::auth::WWW2_KEY) {
            return json_resp(401, "{}");
        }
        if v["email"] == EMAIL && v["password"] == PASSWORD {
            return json_resp(200, fixture("www2/authenticate-only.json"));
        }
        return json_resp(200, r#"{"token":null}"#);
    }
    if p == "/www2/Account/GenerateCertificateOfDeposit" {
        let ok = req.param("tk").as_deref() == Some("example-user-token")
            && req.param("a").as_deref() == Some("0000001")
            && matches!(req.param("b").as_deref(), Some("0000001" | "0000002"))
            && req.param("ak").as_deref() == Some(cordblood::auth::WWW2_KEY);
        return if ok {
            Resp {
                status: 200,
                content_type: "application/pdf",
                headers: Vec::new(),
                body: PDF.to_vec(),
            }
        } else {
            json_resp(401, "{}")
        };
    }
    if let Some(rest) = p.strip_prefix("/billing/") {
        return billing(rest, req, state);
    }
    json_resp(404, "{}")
}

fn cognito(req: &Req, state: &Arc<Mutex<State>>) -> Resp {
    let target = req.header("X-Amz-Target").unwrap_or("").to_string();
    let v = req.json();
    let refused = || Resp {
        status: 400,
        content_type: "application/x-amz-json-1.1",
        headers: Vec::new(),
        body: fixture("cognito/not-authorized.json").into_bytes(),
    };
    let pool = cordblood::cognito::POOL_ID;
    let verifier = srp::server::verifier(pool, USER_ID, PASSWORD, SALT);
    let mut s = state.lock().unwrap();
    match (target.as_str(), v["AuthFlow"].as_str(), v["ChallengeName"].as_str()) {
        ("AWSCognitoIdentityProviderService.InitiateAuth", Some("USER_SRP_AUTH"), _) => {
            if v["AuthParameters"]["USERNAME"] != EMAIL && v["AuthParameters"]["USERNAME"] != OTHER_EMAIL {
                s.sign_ins += 1;
                return refused();
            }
            let a = v["AuthParameters"]["SRP_A"].as_str().unwrap_or("").to_string();
            let b = BigUint::from(0x1234_5678_9abc_u64 + s.sign_ins as u64);
            let b_hex = srp::server::public_hex(&verifier, &b);
            s.pending = Some((b, a));
            let body = fixture("cognito/challenge.json")
                .replace("SALT_HEX", SALT)
                .replace("SRP_B_HEX", &b_hex);
            Resp {
                status: 200,
                content_type: "application/x-amz-json-1.1",
                headers: Vec::new(),
                body: body.into_bytes(),
            }
        }
        ("AWSCognitoIdentityProviderService.RespondToAuthChallenge", _, Some("PASSWORD_VERIFIER")) => {
            s.sign_ins += 1;
            let Some((b, a)) = s.pending.take() else {
                return refused();
            };
            let r = &v["ChallengeResponses"];
            let Some(key) = srp::server::session_key(&a, &verifier, &b) else {
                return refused();
            };
            let expected = srp::claim_signature(
                &key,
                pool,
                USER_ID,
                r["PASSWORD_CLAIM_SECRET_BLOCK"].as_str().unwrap_or(""),
                r["TIMESTAMP"].as_str().unwrap_or(""),
            )
            .ok();
            if expected.as_deref() != r["PASSWORD_CLAIM_SIGNATURE"].as_str() {
                return refused();
            }
            match s.fault {
                None => {}
                Some(Fault::Wrong) => return refused(),
                Some(Fault::AttemptsExceeded) => {
                    let body = json!({"__type": "NotAuthorizedException", "message": "Password attempts exceeded"});
                    return json_resp(400, body.to_string());
                }
                Some(Fault::Code) => return json_resp(200, json!({"ChallengeName": "SMS_MFA"}).to_string()),
                Some(Fault::NoAnswer) => return json_resp(0, ""),
                Some(Fault::ServerError) => return json_resp(503, ""),
            }
            s.generation += 1;
            s.id_token = format!("example-id-token-{}", s.generation);
            s.refresh_token = format!("example-refresh-token-{}", s.generation);
            let mut res: Value = serde_json::from_str(&fixture("cognito/auth-result.json")).unwrap();
            res["AuthenticationResult"]["IdToken"] = json!(s.id_token);
            res["AuthenticationResult"]["RefreshToken"] = json!(s.refresh_token);
            json_resp(200, res.to_string())
        }
        ("AWSCognitoIdentityProviderService.InitiateAuth", Some("REFRESH_TOKEN_AUTH"), _) => {
            s.refreshes += 1;
            if s.refresh_token.is_empty() || v["AuthParameters"]["REFRESH_TOKEN"] != json!(s.refresh_token) {
                return refused();
            }
            s.generation += 1;
            s.id_token = format!("example-id-token-{}", s.generation);
            let mut res: Value = serde_json::from_str(&fixture("cognito/refresh-result.json")).unwrap();
            res["AuthenticationResult"]["IdToken"] = json!(s.id_token);
            json_resp(200, res.to_string())
        }
        _ => refused(),
    }
}

fn billing(rest: &str, req: &Req, state: &Arc<Mutex<State>>) -> Resp {
    let cookie = req.header("Cookie").unwrap_or("").to_string();
    match rest {
        "sso/login" if req.param("token").as_deref() == Some("example-one-time-token") => {
            let mut r = redirect("/billing/ssoLoggedIn.jsp?redirect_uri=%2Fcoopersurgical%2Fadmin.jsp");
            r.headers
                .push(("Set-Cookie".into(), "BPSSO=example; Path=/; HttpOnly".into()));
            r
        }
        "ssoLoggedIn.jsp" if cookie.contains("BPSSO=example") => Resp {
            status: 200,
            content_type: "text/html",
            headers: Vec::new(),
            body: fixture("billing/sso.html").into_bytes(),
        },
        "login.do" if req.method == "POST" => {
            let form: Vec<(String, String)> = url::form_urlencoded::parse(&req.body).into_owned().collect();
            let has = |k: &str, v: &str| form.iter().any(|(a, b)| a == k && b == v);
            if req.header("Origin").is_none() || !has("action_in", "SSO_LOGIN") || !has("thread_in", "example-thread") {
                return json_resp(403, "");
            }
            state.lock().unwrap().billing_sign_ins += 1;
            let mut r = redirect("/coopersurgical/admin.jsp?name=CUSTOMER_PORTAL_HOME");
            r.headers
                .push(("Set-Cookie".into(), format!("JSESSIONID={SESSION}; Path=/; HttpOnly")));
            r
        }
        "rest/2.0/query" => {
            if req.header("sessionid") != Some(SESSION) || !cookie.contains(&format!("JSESSIONID={SESSION}")) {
                return json_resp(401, r#"{"errors":[{"error_code":"INVALID_SESSION"}]}"#);
            }
            let sql = req.json()["sql"].as_str().unwrap_or("").to_string();
            if sql == cordblood::billing::PROFILE_SQL {
                json_resp(200, fixture("billing/profile.json"))
            } else if sql.contains("GetListFormQuery('14301'") && sql.contains("= 0000001 AND") {
                json_resp(200, fixture("billing/form.json"))
            } else if sql.contains("example_ledger_columns") && !sql.contains("offset") {
                json_resp(200, fixture("billing/ledger.json"))
            } else {
                json_resp(404, r#"{"errors":[{"error_code":"NOT_FOUND"}]}"#)
            }
        }
        "rest/2.0/files/INVOICE/0000001/PdfFile"
        | "rest/2.0/files/INVOICE/0000003/PdfFile"
        | "rest/2.0/files/INVOICE/0000004/PdfFile" => {
            if req.header("sessionid") != Some(SESSION) {
                return json_resp(401, "{}");
            }
            if state.lock().unwrap().invoice_broken {
                return json_resp(500, "{}");
            }
            let data = base64::engine::general_purpose::STANDARD.encode(PDF);
            json_resp(
                200,
                json!({"fileDownloadResponse": [{"FileName": format!("invoice_{}.pdf", &rest[23..30]), "Data": data, "ErrorCode": "0", "ErrorText": " ", "ErrorElementField": " "}]})
                    .to_string(),
            )
        }
        _ => json_resp(404, "{}"),
    }
}
