//! JSON Web Tokens (`crates/jwt-verifier`): the input is a key set, a token
//! as it is sent, and, up to its first line break, the header and then the
//! claims of a token that is signed with a key of the set.

use jwt_verifier::{Claims, KeySet, Rejected, Verifier};
use ring::hmac;

const SECRET: &[u8] = b"a secret of the fuzz target only";
/// [`SECRET`] in a key set.
const KEYS: &str = r#"{"keys":[{"kty":"oct","alg":"HS256","k":"YSBzZWNyZXQgb2YgdGhlIGZ1enogdGFyZ2V0IG9ubHk"}]}"#;
/// The time it is: `exp` and `nbf` are around it in some inputs.
const NOW: i64 = 1_000_000;

fn verifier(keys: KeySet) -> Verifier {
    let mut verifier = Verifier::new(keys);
    verifier.issuers = vec!["joe".to_string()];
    verifier.audiences = vec!["shop".to_string()];
    verifier
}

/// The token of `header` and `claims`, signed with [`SECRET`].
fn signed(header: &[u8], claims: &[u8]) -> String {
    use base64::Engine;
    let base64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let signed = format!("{}.{}", base64(header), base64(claims));
    let signature = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, SECRET), signed.as_bytes());
    format!("{signed}.{}", base64(signature.as_ref()))
}

/// What a result must be, and that its texts can be made.
fn check(result: Result<Claims, Rejected>) {
    match result {
        Ok(claims) => {
            assert_eq!(claims.json()["iss"], "joe");
            assert!(claims.json()["exp"].as_f64().unwrap() > (NOW - 61) as f64);
            assert!(claims.values().iter().any(|(name, value)| name == "aud" && value == "shop"));
        }
        Err(rejected) => assert!(!rejected.name().is_empty() && !rejected.to_string().is_empty()),
    }
}

/// Runs one input.
pub fn run(data: &[u8]) {
    if let Ok(keys) = KeySet::from_jwks(data) {
        assert!(verifier(keys).verify(b"e30.e30.", NOW).is_err());
    }
    let verifier = verifier(KeySet::from_jwks(KEYS.as_bytes()).expect("the key set of the target"));
    check(verifier.verify(data, NOW));
    let line = data.iter().position(|&c| c == b'\n').unwrap_or(data.len());
    let (header, claims) = (&data[..line], data.get(line + 1..).unwrap_or_default());
    check(verifier.verify(signed(header, claims).as_bytes(), NOW));
    check(verifier.verify(signed(br#"{"alg":"HS256"}"#, data).as_bytes(), NOW));
}
