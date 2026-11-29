//! Amazon Cognito's password sign-in, `USER_SRP_AUTH`: the client half of
//! SRP-6a over the 3072-bit group of RFC 5054 with SHA-256, as Cognito's own
//! JavaScript library computes it (docs/api.md, "Signing in"). The password
//! never leaves this process: Cognito receives `A` and, after its challenge,
//! an HMAC over its secret block.
//!
//! Cognito's spellings, which differ from RFC 5054 and are kept exactly:
//! numbers are hashed as hex strings padded to whole bytes, with `00`
//! prepended when the first nibble has its top bit set ([`pad_hex`]);
//! `x = H(salt | H(pool | user | ":" | password))` with the pool id's part
//! after `_`; the session key is HKDF-SHA256 of `S` salted with `u`, info
//! "Caldera Derived Key", 16 bytes; the claim is
//! `base64(HMAC(key, pool | user | secret block | timestamp))`.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use num_bigint::{BigInt, BigUint, Sign};
use pk_cli_core::CliError;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// RFC 5054's 3072-bit group, the one Cognito uses.
const N_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D",
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D",
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9",
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64",
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B",
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31",
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
);
const G: u32 = 2;
const INFO: &[u8] = b"Caldera Derived Key";

fn n() -> BigUint {
    BigUint::parse_bytes(N_HEX.as_bytes(), 16).expect("N is hex")
}

fn hex(n: &BigUint) -> String {
    n.to_str_radix(16)
}

fn parse_hex(text: &str, what: &str) -> Result<BigUint, CliError> {
    let t = text.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::Upstream(format!("Cognito's {what} is not hex")));
    }
    BigUint::parse_bytes(t.as_bytes(), 16).ok_or_else(|| CliError::Upstream(format!("Cognito's {what} is not hex")))
}

/// A hex string padded to whole bytes, with `00` before a first nibble of 8
/// or more, so it reads as a positive number (Cognito's `padHex`).
pub fn pad_hex(h: &str) -> String {
    if h.len() % 2 == 1 {
        format!("0{h}")
    } else if h.starts_with(|c: char| "89abcdefABCDEF".contains(c)) {
        format!("00{h}")
    } else {
        h.to_string()
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex from our own formatting"))
        .collect()
}

/// `H` of a hex string's bytes, as hex.
fn hex_hash(h: &str) -> String {
    sha256_hex(&from_hex(h))
}

/// `k = H(pad(N) | pad(g))`.
fn k() -> BigUint {
    let g_hex = pad_hex(&format!("{G:x}"));
    let k = hex_hash(&format!("{}{}", pad_hex(&N_HEX.to_lowercase()), g_hex));
    BigUint::parse_bytes(k.as_bytes(), 16).expect("hash is hex")
}

/// The client's secret `a` and public `A = g^a mod N` for one sign-in.
pub struct Client {
    a: BigUint,
    big_a: BigUint,
}

impl Client {
    /// A new `a` from the operating system's random source.
    pub fn new() -> Result<Client, CliError> {
        let mut bytes = [0u8; 128];
        getrandom::getrandom(&mut bytes).map_err(|e| CliError::Other(format!("no random source: {e}")))?;
        Ok(Client::with_secret(BigUint::from_bytes_be(&bytes) % n()))
    }

    /// With a given `a`: the tests' fixed one.
    pub fn with_secret(a: BigUint) -> Client {
        let big_a = BigUint::from(G).modpow(&a, &n());
        Client { a, big_a }
    }

    /// `SRP_A`, the hex Cognito's `InitiateAuth` takes.
    pub fn public_hex(&self) -> String {
        hex(&self.big_a)
    }

    /// The 16-byte session key from Cognito's challenge: `SRP_B`, `SALT`
    /// and `USER_ID_FOR_SRP`, with the password.
    pub fn session_key(
        &self,
        pool_id: &str,
        user_id: &str,
        password: &str,
        srp_b_hex: &str,
        salt_hex: &str,
    ) -> Result<[u8; 16], CliError> {
        let n = n();
        let big_b = parse_hex(srp_b_hex, "SRP_B")?;
        if (&big_b % &n) == BigUint::from(0u32) {
            return Err(CliError::Upstream("Cognito's SRP_B is 0 modulo N".into()));
        }
        let salt = salt_hex.trim();
        parse_hex(salt, "SALT")?;
        let u_hex = hex_hash(&format!("{}{}", pad_hex(&hex(&self.big_a)), pad_hex(&hex(&big_b))));
        let u = BigUint::parse_bytes(u_hex.as_bytes(), 16).expect("hash is hex");
        if u == BigUint::from(0u32) {
            return Err(CliError::Upstream("SRP's u is 0".into()));
        }
        let pool = pool_name(pool_id);
        let user_pass = sha256_hex(format!("{pool}{user_id}:{password}").as_bytes());
        let x_hex = hex_hash(&format!("{}{}", pad_hex(&salt.to_lowercase()), user_pass));
        let x = BigUint::parse_bytes(x_hex.as_bytes(), 16).expect("hash is hex");
        // S = (B - k * g^x) ^ (a + u * x) mod N, the base brought into [0, N).
        let gx = BigUint::from(G).modpow(&x, &n);
        let n_int = BigInt::from_biguint(Sign::Plus, n.clone());
        let mut base = BigInt::from_biguint(Sign::Plus, big_b) - BigInt::from_biguint(Sign::Plus, k() * gx);
        base = ((base % &n_int) + &n_int) % &n_int;
        let base = base.to_biguint().expect("reduced into [0, N)");
        let s = base.modpow(&(&self.a + &u * &x), &n);
        Ok(hkdf(
            &from_hex(&pad_hex(&hex(&s))),
            &from_hex(&pad_hex(&u_hex_trimmed(&u))),
        ))
    }
}

/// `u` as Cognito re-hexes it: from the number, so leading zeros go.
fn u_hex_trimmed(u: &BigUint) -> String {
    hex(u)
}

/// The part of a pool id after its region: `us-west-2_AbC` is `AbC`.
pub fn pool_name(pool_id: &str) -> &str {
    pool_id.split_once('_').map_or(pool_id, |(_, name)| name)
}

fn hkdf(ikm: &[u8], salt: &[u8]) -> [u8; 16] {
    let mut prk = HmacSha256::new_from_slice(salt).expect("HMAC takes any key");
    prk.update(ikm);
    let prk = prk.finalize().into_bytes();
    let mut okm = HmacSha256::new_from_slice(&prk).expect("HMAC takes any key");
    okm.update(INFO);
    okm.update(&[1u8]);
    let full = okm.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// `PASSWORD_CLAIM_SIGNATURE`: base64 of HMAC-SHA256 under the session key
/// over the pool's name, `USER_ID_FOR_SRP`, the decoded `SECRET_BLOCK` and
/// the timestamp.
pub fn claim_signature(
    key: &[u8; 16],
    pool_id: &str,
    user_id: &str,
    secret_block_b64: &str,
    timestamp: &str,
) -> Result<String, CliError> {
    let block = B64
        .decode(secret_block_b64.trim())
        .map_err(|_| CliError::Upstream("Cognito's SECRET_BLOCK is not base64".into()))?;
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes any key");
    mac.update(pool_name(pool_id).as_bytes());
    mac.update(user_id.as_bytes());
    mac.update(&block);
    mac.update(timestamp.as_bytes());
    Ok(B64.encode(mac.finalize().into_bytes()))
}

/// The `TIMESTAMP` Cognito expects: `Mon Jan 5 09:07:03 UTC 2026`, the day
/// of the month without padding, in UTC.
pub fn timestamp(unix_seconds: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix_seconds.div_euclid(86_400);
    let secs = unix_seconds.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{} {} {} {:02}:{:02}:{:02} UTC {}",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[(m - 1) as usize],
        d,
        secs / 3600,
        secs % 3600 / 60,
        secs % 60,
        y
    )
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The server half, for the tests' mock Cognito only: the verifier of a
/// password, and `B` for a server secret `b`.
#[doc(hidden)]
pub mod server {
    use super::*;

    /// `v = g^x mod N`.
    pub fn verifier(pool_id: &str, user_id: &str, password: &str, salt_hex: &str) -> BigUint {
        let user_pass = sha256_hex(format!("{}{user_id}:{password}", pool_name(pool_id)).as_bytes());
        let x_hex = hex_hash(&format!("{}{}", pad_hex(&salt_hex.to_lowercase()), user_pass));
        let x = BigUint::parse_bytes(x_hex.as_bytes(), 16).expect("hash is hex");
        BigUint::from(G).modpow(&x, &n())
    }

    /// `B = k v + g^b mod N`, as hex.
    pub fn public_hex(v: &BigUint, b: &BigUint) -> String {
        let n = n();
        hex(&((k() * v + BigUint::from(G).modpow(b, &n)) % &n))
    }

    /// The session key the server derives: `(A v^u)^b mod N`, through the
    /// same HKDF.
    pub fn session_key(a_hex: &str, v: &BigUint, b: &BigUint) -> Option<[u8; 16]> {
        let n = n();
        let big_a = BigUint::parse_bytes(a_hex.as_bytes(), 16)?;
        let big_b = BigUint::parse_bytes(public_hex(v, b).as_bytes(), 16)?;
        let u_hex = hex_hash(&format!("{}{}", pad_hex(&hex(&big_a)), pad_hex(&hex(&big_b))));
        let u = BigUint::parse_bytes(u_hex.as_bytes(), 16)?;
        let s = (big_a * v.modpow(&u, &n)).modpow(b, &n);
        Some(hkdf(&from_hex(&pad_hex(&hex(&s))), &from_hex(&pad_hex(&hex(&u)))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/srp/vectors.json")).unwrap()
    }

    fn s<'a>(v: &'a Value, k: &str) -> &'a str {
        v[k].as_str().unwrap()
    }

    /// Every intermediate and the claim match Cognito's reference client on
    /// the same invented inputs (tests/fixtures/srp/README.md).
    #[test]
    fn matches_the_reference_client() {
        let v = vectors();
        let a = BigUint::parse_bytes(s(&v, "small_a_hex").as_bytes(), 16).unwrap();
        assert_eq!(hex(&k()), s(&v, "k_hex"));
        let c = Client::with_secret(a);
        assert_eq!(c.public_hex(), s(&v, "srp_a_hex"));
        let key = c
            .session_key(
                s(&v, "pool_id"),
                s(&v, "user_id_for_srp"),
                s(&v, "password"),
                s(&v, "srp_b_hex"),
                s(&v, "salt_hex"),
            )
            .unwrap();
        let key_hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(key_hex, s(&v, "hkdf_hex"));
        let sig = claim_signature(
            &key,
            s(&v, "pool_id"),
            s(&v, "user_id_for_srp"),
            s(&v, "secret_block"),
            s(&v, "timestamp"),
        )
        .unwrap();
        assert_eq!(sig, s(&v, "signature"));
    }

    /// The client and the tests' server half agree on the key, and a wrong
    /// password does not.
    #[test]
    fn client_and_server_agree() {
        let pool = "us-west-2_ExamplePool";
        let salt = "0a1b2c3d";
        let v = server::verifier(pool, "user-1", "right", salt);
        let b = BigUint::from(123_456_789u64);
        let c = Client::new().unwrap();
        let b_hex = server::public_hex(&v, &b);
        let server_key = server::session_key(&c.public_hex(), &v, &b).unwrap();
        assert_eq!(
            c.session_key(pool, "user-1", "right", &b_hex, salt).unwrap(),
            server_key
        );
        assert_ne!(
            c.session_key(pool, "user-1", "wrong", &b_hex, salt).unwrap(),
            server_key
        );
    }

    #[test]
    fn pads_hex_as_cognito_does() {
        assert_eq!(pad_hex("abc"), "0abc");
        assert_eq!(pad_hex("8f"), "008f");
        assert_eq!(pad_hex("7f"), "7f");
    }

    #[test]
    fn formats_the_timestamp() {
        // 5 January 2026, 09:07:03 UTC: a Monday.
        assert_eq!(timestamp(1_767_604_023), "Mon Jan 5 09:07:03 UTC 2026");
        assert_eq!(timestamp(0), "Thu Jan 1 00:00:00 UTC 1970");
    }

    #[test]
    fn refuses_a_bad_challenge() {
        let c = Client::with_secret(BigUint::from(5u32));
        assert!(c.session_key("p_x", "u", "pw", "zz", "00").is_err());
        assert!(c.session_key("p_x", "u", "pw", "0", "00").is_err());
        assert!(claim_signature(&[0; 16], "p_x", "u", "%%%", "t").is_err());
    }
}
