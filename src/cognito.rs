//! Amazon Cognito, CBR's sign-in (docs/api.md, "Signing in"): the user
//! pool's JSON API, as the client portal's own library calls it.
//!
//! - `InitiateAuth` with `USER_SRP_AUTH` and `SRP_A`; Cognito answers the
//!   `PASSWORD_VERIFIER` challenge.
//! - `RespondToAuthChallenge` with the password claim ([`crate::srp`]);
//!   Cognito answers the ID, access and refresh tokens.
//! - `InitiateAuth` with `REFRESH_TOKEN_AUTH`: a new ID token from the
//!   refresh token, without the password.
//!
//! Any other challenge (a code by text message, a new password) is refused
//! as exit 3: cordblood signs in with a password alone.

use pk_cli_core::{CliError, Reason};
use pk_cli_secrets::Secret;
use serde_json::{json, Value};

use crate::http::{Answer, Client, Request};
use crate::srp;
use pk_cli_auth::password_guard::{Unsigned, Why};

/// The client portal's user pool and app client: public, in the portal's
/// own JavaScript.
pub const POOL_ID: &str = "us-west-2_GQrmIUAqy";
pub const CLIENT_ID: &str = "1lvltc96vtpmacia1v3i2e7qdq";

/// What a sign-in or a renewal gets.
pub struct Tokens {
    pub id_token: Secret,
    /// Absent on a renewal: the refresh token stays the one stored.
    pub refresh_token: Option<Secret>,
    /// Seconds the ID token lasts.
    pub expires_in: u64,
}

fn call(http: &Client, base: &str, target: &str, body: &Value) -> Result<Answer, (bool, CliError)> {
    http.try_send(
        Request::post(base, "application/x-amz-json-1.1", body.to_string())
            .header("X-Amz-Target", format!("AWSCognitoIdentityProviderService.{target}"))
            .header("Origin", "https://clients.cordblood.com"),
    )
}

/// Cognito's error, by its `__type`, as cordblood's exit codes. Its
/// `message` is quoted only for types whose message names nothing of the
/// account.
fn refused(a: &Answer, step: &str) -> CliError {
    let v: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
    let kind = v["__type"]
        .as_str()
        .unwrap_or("")
        .rsplit('#')
        .next()
        .unwrap_or("")
        .to_string();
    match kind.as_str() {
        "NotAuthorizedException" | "UserNotFoundException" => CliError::Auth(format!(
            "CBR's sign-in refused the email or password ({kind})"
        ))
        .because(Reason::CredentialRefused)
        .with_remedy("check the password at clients.cordblood.com, then `cordblood auth login --profile <NAME> --username <EMAIL> --overwrite`; each refusal counts toward the account's lock"),
        "PasswordResetRequiredException" | "UserNotConfirmedException" => {
            CliError::Auth(format!("CBR's sign-in needs the account holder at clients.cordblood.com first ({kind})"))
                .because(Reason::CredentialRefused)
                .with_remedy(
                    "sign in once at clients.cordblood.com and finish what it asks, then `cordblood auth login \
                     --profile <NAME> --username <EMAIL> --overwrite`",
                )
        }
        "TooManyRequestsException" | "LimitExceededException" => {
            CliError::Upstream(format!("CBR's sign-in is rate-limiting ({kind}); try again later"))
        }
        _ => CliError::Upstream(format!(
            "CBR's sign-in answered {} at {step}{}",
            a.status,
            if kind.is_empty() { String::new() } else { format!(" ({kind})") }
        )),
    }
}

fn tokens(v: &Value) -> Result<Tokens, CliError> {
    let r = &v["AuthenticationResult"];
    let id = r["IdToken"]
        .as_str()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| CliError::Upstream("Cognito's answer carries no ID token".into()))?;
    Ok(Tokens {
        id_token: Secret::new(id.to_string()),
        refresh_token: r["RefreshToken"]
            .as_str()
            .filter(|t| !t.is_empty())
            .map(|t| Secret::new(t.to_string())),
        expires_in: r["ExpiresIn"].as_u64().unwrap_or(3600),
    })
}

/// What Cognito's refusal says of the password (docs/api.md, "Signing in").
/// `None`: it was not judged.
fn says(a: &Answer, sent_password: bool) -> Option<Why> {
    let v: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
    let kind = v["__type"].as_str().unwrap_or("").rsplit('#').next().unwrap_or("");
    let message = v["message"].as_str().unwrap_or("").to_ascii_lowercase();
    match kind {
        "NotAuthorizedException" if message.contains("attempts exceeded") => Some(Why::Locked),
        "NotAuthorizedException" if message.contains("incorrect username or password") => Some(Why::Refused),
        "UserNotFoundException" => Some(Why::Refused),
        "NotAuthorizedException" | "PasswordResetRequiredException" | "UserNotConfirmedException" => {
            Some(Why::NeedsPerson)
        }
        "TooManyRequestsException" | "LimitExceededException" => None,
        _ if a.status == 429 || a.status >= 500 => None,
        _ => sent_password.then_some(Why::OutcomeUnknown),
    }
}

/// [`refused`] in a sign-in with the password, with what it says of that.
fn unsigned(a: &Answer, step: &str, sent_password: bool) -> Unsigned {
    let error = refused(a, step);
    match says(a, sent_password) {
        None => Unsigned::untried(error),
        Some(why @ Why::Locked) => Unsigned::because(
            why,
            CliError::Auth("CBR's sign-in says that there were too many failed sign-ins".into())
                .because(why.reason())
                .with_remedy("the account may be locked: wait, or reset the password at clients.cordblood.com"),
        ),
        Some(why @ Why::OutcomeUnknown) => Unsigned::because(why, error),
        Some(why) => Unsigned::because(why, error.because(why.reason())),
    }
}

/// Sign in with the password: one attempt, which counts toward the
/// account's lock whatever its outcome.
pub fn sign_in(http: &Client, base: &str, username: &Secret, password: &Secret) -> Result<Tokens, Unsigned> {
    let unknown = |e| Unsigned::because(Why::OutcomeUnknown, e);
    let client = srp::Client::new().map_err(Unsigned::untried)?;
    let start = call(
        http,
        base,
        "InitiateAuth",
        &json!({
            "AuthFlow": "USER_SRP_AUTH",
            "ClientId": CLIENT_ID,
            "AuthParameters": {"USERNAME": username.expose(), "SRP_A": client.public_hex()},
            "ClientMetadata": {},
        }),
    )
    .map_err(|(_, e)| Unsigned::untried(e))?;
    if !start.ok() {
        return Err(unsigned(&start, "InitiateAuth", false));
    }
    let v = start.json("Cognito").map_err(Unsigned::untried)?;
    let challenge = v["ChallengeName"].as_str().unwrap_or("");
    if challenge != "PASSWORD_VERIFIER" {
        return Err(Unsigned::because(Why::NeedsPerson, other_challenge(challenge)));
    }
    let p = &v["ChallengeParameters"];
    let field = |k: &str| {
        p[k].as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Unsigned::untried(CliError::Upstream(format!("Cognito's challenge carries no {k}"))))
    };
    let user_id = field("USER_ID_FOR_SRP")?;
    let secret_block = field("SECRET_BLOCK")?;
    let challenge_user = p["USERNAME"].as_str().unwrap_or(user_id);
    let key = client
        .session_key(POOL_ID, user_id, password.expose(), field("SRP_B")?, field("SALT")?)
        .map_err(Unsigned::untried)?;
    let now = i64::try_from(crate::time::now()).unwrap_or(0);
    let timestamp = srp::timestamp(now);
    let signature =
        srp::claim_signature(&key, POOL_ID, user_id, secret_block, &timestamp).map_err(Unsigned::untried)?;
    let answer = call(
        http,
        base,
        "RespondToAuthChallenge",
        &json!({
            "ChallengeName": "PASSWORD_VERIFIER",
            "ClientId": CLIENT_ID,
            "ChallengeResponses": {
                "USERNAME": challenge_user,
                "PASSWORD_CLAIM_SECRET_BLOCK": secret_block,
                "TIMESTAMP": timestamp,
                "PASSWORD_CLAIM_SIGNATURE": signature,
            },
            "ClientMetadata": {},
        }),
    )
    .map_err(|(sent, e)| if sent { unknown(e) } else { Unsigned::untried(e) })?;
    if !answer.ok() {
        return Err(unsigned(&answer, "RespondToAuthChallenge", true));
    }
    let v = answer.json("Cognito").map_err(unknown)?;
    if let Some(next) = v["ChallengeName"].as_str().filter(|c| !c.is_empty()) {
        return Err(Unsigned::because(Why::NeedsPerson, other_challenge(next)));
    }
    tokens(&v).map_err(unknown)
}

fn other_challenge(name: &str) -> CliError {
    CliError::Auth(format!(
        "CBR's sign-in asks for `{}`, which cordblood does not answer: it signs in with a password alone",
        if name.is_empty() { "nothing it names" } else { name }
    ))
    .because(Why::NeedsPerson.reason())
    .with_remedy(
        "sign in at clients.cordblood.com and finish what it asks, then sign in here again. If it asks for a code \
         each time, turn that off there first, or read the account there",
    )
}

/// A new ID token from the refresh token. A refused one is exit 3 with
/// [`Reason::CredentialRefused`], so the caller signs in with the password.
pub fn refresh(http: &Client, base: &str, refresh_token: &Secret) -> Result<Tokens, CliError> {
    let a = call(
        http,
        base,
        "InitiateAuth",
        &json!({
            "AuthFlow": "REFRESH_TOKEN_AUTH",
            "ClientId": CLIENT_ID,
            "AuthParameters": {"REFRESH_TOKEN": refresh_token.expose()},
        }),
    )
    .map_err(|(_, e)| e)?;
    if !a.ok() {
        return Err(refused(&a, "the renewal"));
    }
    tokens(&a.json("Cognito")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u16, body: &str) -> Answer {
        Answer {
            status,
            content_type: None,
            location: None,
            cookies: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn errors_map_by_type() {
        let e = refused(
            &answer(400, r#"{"__type":"NotAuthorizedException","message":"x"}"#),
            "s",
        );
        assert_eq!(e.exit_code(), 3);
        assert_eq!(e.reason(), Some(Reason::CredentialRefused));
        let e = refused(&answer(400, r#"{"__type":"TooManyRequestsException"}"#), "s");
        assert_eq!(e.exit_code(), 5);
        let e = refused(&answer(500, "nope"), "s");
        assert_eq!(e.exit_code(), 5);
    }

    /// Every answer docs/api.md lists, and what it says of the password.
    #[test]
    fn what_an_answer_says_of_the_password() {
        let unknown = Some(Why::OutcomeUnknown);
        for (status, kind, message, sent, why) in [
            (
                400,
                "NotAuthorizedException",
                "Incorrect username or password.",
                true,
                Some(Why::Refused),
            ),
            (
                400,
                "NotAuthorizedException",
                "Password attempts exceeded",
                true,
                Some(Why::Locked),
            ),
            (
                400,
                "NotAuthorizedException",
                "User is disabled.",
                true,
                Some(Why::NeedsPerson),
            ),
            (
                400,
                "UserNotFoundException",
                "User does not exist.",
                false,
                Some(Why::Refused),
            ),
            (400, "PasswordResetRequiredException", "", true, Some(Why::NeedsPerson)),
            (400, "UserNotConfirmedException", "", true, Some(Why::NeedsPerson)),
            // Rate limits come with a 400.
            (400, "TooManyRequestsException", "", true, None),
            (400, "LimitExceededException", "", true, None),
            (429, "", "", true, None),
            (503, "", "", true, None),
            (500, "InternalErrorException", "", true, None),
            (400, "SomethingNewException", "", true, unknown),
            (403, "", "", true, unknown),
            // The password was not sent yet.
            (400, "SomethingNewException", "", false, None),
        ] {
            let body = json!({ "__type": format!("com.example#{kind}"), "message": message }).to_string();
            assert_eq!(says(&answer(status, &body), sent), why, "{status} {kind} {message}");
        }
        assert_eq!(says(&answer(400, "not json"), true), unknown);
    }

    #[test]
    fn tokens_read_cognitos_result() {
        let v: Value = serde_json::from_str(include_str!("../tests/fixtures/cognito/auth-result.json")).unwrap();
        let t = tokens(&v).unwrap();
        assert_eq!(t.expires_in, 3600);
        assert!(t.refresh_token.is_some());
        assert!(tokens(&json!({})).is_err());
    }
}
