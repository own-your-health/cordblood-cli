//! The four hosts cordblood talks to, and one HTTP client for them.
//!
//! | Host | What | Credential |
//! |---|---|---|
//! | Cognito (`cognito-idp.us-west-2.amazonaws.com`) | sign-in and renewal | the password's SRP proof, a refresh token |
//! | CBR's client API (an API Gateway stage) | account, stored units, contract, billing summary | the Cognito ID token |
//! | `www2.cordblood.com/api` | the user token, the storage certificate | the password; the user token |
//! | BillingPlatform (`my.billingplatform.com/coopersurgical`) | the ledger and invoice PDFs | a one-time sign-in link, then a session cookie |
//!
//! No redirect is followed by the client: the one hop cordblood takes (the
//! billing sign-in) is taken by hand, on the billing host alone, so no
//! credential travels to a host it was not meant for. Every request says
//! it is a browser: BillingPlatform's front door refuses other agents
//! (docs/api.md, "Traps").

use std::cell::Cell;
use std::time::{Duration, Instant};

use pk_cli_core::CliError;
use reqwest::blocking::Client as Http;
use reqwest::header::{CONTENT_TYPE, LOCATION, SET_COOKIE};

use crate::session;

/// What every request says it is.
pub const USER_AGENT: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";

/// For the tests and the smoke run only, with
/// [`session::KEYCHAIN_SERVICE_ENV`] set: every host is this loopback root
/// instead, under `/cognito`, `/api`, `/www2` and `/billing`. Ignored
/// otherwise.
pub const TEST_ROOT_ENV: &str = "CORDBLOOD_TEST_ROOT";

/// Where each service is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    pub cognito: String,
    pub api: String,
    pub www2: String,
    pub billing: String,
}

impl Endpoints {
    pub fn production() -> Endpoints {
        Endpoints {
            cognito: "https://cognito-idp.us-west-2.amazonaws.com/".into(),
            api: "https://5mwqj61txe.execute-api.us-west-2.amazonaws.com/main".into(),
            www2: "https://www2.cordblood.com/api".into(),
            billing: "https://my.billingplatform.com/coopersurgical".into(),
        }
    }

    /// Production, or under the tests' override a server on this machine.
    pub fn current() -> Result<Endpoints, CliError> {
        if session::hermetic() {
            if let Some(root) = std::env::var(TEST_ROOT_ENV).ok().filter(|v| !v.trim().is_empty()) {
                return Endpoints::under(&root);
            }
        }
        Ok(Endpoints::production())
    }

    /// Every service under one loopback root.
    pub fn under(root: &str) -> Result<Endpoints, CliError> {
        let u = url::Url::parse(root).map_err(|_| CliError::Usage(format!("{TEST_ROOT_ENV} is not a URL")))?;
        let loopback = match u.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(d)) => d == "localhost",
            None => false,
        };
        if !loopback {
            return Err(CliError::Usage(format!(
                "{TEST_ROOT_ENV} must be a server on this machine"
            )));
        }
        let root = root.trim_end_matches('/');
        Ok(Endpoints {
            cognito: format!("{root}/cognito/"),
            api: format!("{root}/api"),
            www2: format!("{root}/www2"),
            billing: format!("{root}/billing"),
        })
    }

    /// Whether these are a test server's.
    pub fn is_test(&self) -> bool {
        *self != Endpoints::production()
    }
}

/// One answer.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub content_type: Option<String>,
    /// `Location`, as sent.
    pub location: Option<String>,
    /// `name=value` of each `Set-Cookie`.
    pub cookies: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn json(&self, what: &str) -> Result<serde_json::Value, CliError> {
        serde_json::from_slice(&self.body).map_err(|_| {
            CliError::Upstream(format!(
                "{what} answered {} with something that is not JSON",
                self.status
            ))
            .with_remedy("docs/api.md, \"Traps\"")
        })
    }
}

/// A request: method, URL, headers and an optional body. Header values may
/// be secrets; a request is never printed.
pub struct Request<'a> {
    pub method: reqwest::Method,
    pub url: &'a str,
    pub headers: Vec<(&'a str, String)>,
    pub body: Option<Vec<u8>>,
}

impl<'a> Request<'a> {
    pub fn get(url: &'a str) -> Request<'a> {
        Request {
            method: reqwest::Method::GET,
            url,
            headers: Vec::new(),
            body: None,
        }
    }

    pub fn post(url: &'a str, content_type: &str, body: impl Into<Vec<u8>>) -> Request<'a> {
        Request {
            method: reqwest::Method::POST,
            url,
            headers: vec![("Content-Type", content_type.to_string())],
            body: Some(body.into()),
        }
    }

    pub fn header(mut self, name: &'a str, value: impl Into<String>) -> Request<'a> {
        self.headers.push((name, value.into()));
        self
    }
}

pub struct Client {
    http: Http,
    /// When every request has to be over, inside [`Client::within`].
    until: Cell<Option<Instant>>,
}

impl Client {
    pub fn new() -> Result<Client, CliError> {
        let http = Http::builder()
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| CliError::Other(format!("building the HTTP client: {e}")))?;
        Ok(Client {
            http,
            until: Cell::new(None),
        })
    }

    /// Run `requests` with one time limit for all of them. A renewal holds the
    /// lock, and has to be done before another run gives up waiting for it.
    pub fn within<T>(&self, limit: Duration, requests: impl FnOnce() -> T) -> T {
        self.until.set(Some(Instant::now() + limit));
        let done = requests();
        self.until.set(None);
        done
    }

    /// Send one request; no redirect is followed. A URL that is not https
    /// (or a loopback test server) is refused before anything is sent.
    pub fn send(&self, req: Request<'_>) -> Result<Answer, CliError> {
        self.try_send(req).map_err(|(_, e)| e)
    }

    /// [`send`](Self::send), and whether the request can have reached the server.
    pub fn try_send(&self, req: Request<'_>) -> Result<Answer, (bool, CliError)> {
        pk_cli_core::transport::require_secure_url(req.url).map_err(|e| (false, e))?;
        let mut b = self.http.request(req.method, req.url);
        if let Some(until) = self.until.get() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err((false, CliError::Upstream("renewing the sign-in took too long".into())));
            }
            b = b.timeout(left);
        }
        for (name, value) in req.headers {
            b = b.header(name, value);
        }
        if let Some(body) = req.body {
            b = b.body(body);
        }
        let resp = b.send().map_err(|e| {
            let host = url::Url::parse(req.url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_default();
            let sent = !(e.is_connect() || e.is_builder());
            (
                sent,
                CliError::Upstream(format!("could not reach {host}: {}", without_url(&e))),
            )
        })?;
        let status = resp.status().as_u16();
        let headers = resp.headers();
        let content_type = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let location = headers.get(LOCATION).and_then(|v| v.to_str().ok()).map(str::to_string);
        let cookies = headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next())
            .filter_map(|pair| pair.split_once('='))
            .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
            .collect();
        let body = resp
            .bytes()
            .map_err(|e| {
                let e = format!("reading an answer: {}", without_url(&e));
                (true, CliError::Upstream(e))
            })?
            .to_vec();
        Ok(Answer {
            status,
            content_type,
            location,
            cookies,
            body,
        })
    }
}

/// reqwest's error text without the URL, which may carry a one-time token.
fn without_url(e: &reqwest::Error) -> String {
    let kind = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "could not connect"
    } else if e.is_body() || e.is_decode() {
        "the answer broke off"
    } else {
        "the request failed"
    };
    kind.to_string()
}

#[cfg(test)]
mod tests {
    /// Being offline judges no password: a connection that did not open sent
    /// nothing, and one that closed without an answer may have.
    #[test]
    fn a_request_is_sent_only_over_a_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let client = Client::new().unwrap();
        let post = || client.try_send(Request::post(&url, "application/json", "{}"));
        let server = std::thread::spawn(move || drop(listener.accept().unwrap()));
        assert!(post().err().unwrap().0);
        server.join().unwrap();
        // The listener went with the thread.
        assert!(!post().err().unwrap().0);
    }

    use super::*;

    #[test]
    fn a_test_root_must_be_loopback() {
        let e = Endpoints::under("http://127.0.0.1:9/").unwrap();
        assert_eq!(e.api, "http://127.0.0.1:9/api");
        assert_eq!(e.cognito, "http://127.0.0.1:9/cognito/");
        assert!(e.is_test());
        assert!(Endpoints::under("https://example.com/").is_err());
        assert!(Endpoints::under("not a url").is_err());
        assert!(!Endpoints::production().is_test());
    }

    #[test]
    fn plain_http_off_this_machine_is_refused() {
        let c = Client::new().unwrap();
        let e = c.send(Request::get("http://example.com/x")).err().unwrap();
        assert_eq!(e.exit_code(), 2, "{e}");
    }
}
