use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{self, KeyPair};
use ring::{hmac, rsa};

use super::*;

/// The time of the tests, a while before the `exp` of [`CLAIMS`].
const NOW: i64 = 1_300_819_000;
const CLAIMS: &str = r#"{"iss":"joe","exp":1300819380,"aud":"api"}"#;

// The keys and tokens of RFC 7515, appendix A, and RFC 8037, appendix A.

const RSA_N: &str = "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yR\
    T-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXB\
    dQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9ia\
    GNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ";
const RSA_PRIVATE: [&str; 6] = [
    "Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97IjlA7_GQ5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46su\
        i395IW_GO-pWJ1O0BkTGoVEn2bKVRUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn439X0M_V51gfpRLI9JYanrC4D4\
        qAdGcopV_0ZHHzQlBjudU2QvXt4ehNYTCBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuhLhBOneufuBiB\
        4cS98l2SR_RQyGWSeWjnczT0QU91p1DhOVRuOopznQ",
    "4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdiYrqBdss1l58BQ3KhooKeQTa9AB0Hw_Py5PJdTJNPY8\
        cQn7ouZ2KKDcmnPGBY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUc",
    "uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_YwD66t\
        62wDmpe_HlB-TnBA-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdc",
    "BwKfV3Akq5_MFZDFZCnW-wzl-CCo83WoZvnLQwCTeDv8uzluRSnm71I3QCLdhrqE2e9YkxvuxdBfpT_PI7Yz-FOKnu1R6HsJeDCj\
        n12Sk3vmAktV2zb34MCdy7cpdTh_YVr7tss2u6vneTwrA86rZtu5Mbr1C1XsmvkxHQAdYo0",
    "h_96-mK1R_7glhsum81dZxjTnYynPbZpHziZjeeHcXYsXaaMwkOlODsWa7I9xXDoRwbKgB719rrmI2oKr6N3Do9U0ajaHF-NKJnw\
        gjMd2w9cjz3_-kyNlxAr2v4IKhGNpmM5iIgOS1VZnOZ68m6_pbLBSp3nssTdlqvd0tIiTHU",
    "IYd7DHOhrWvxkwPQsRM2tOgrjbcrfvtQJipd-DlcxyVuuM9sQLdgjVk2oy26F0EmpScGLq2MowX7fhd_QJQ3ydy5cY7YIBi87w93\
        IKLEdfnbJtoOPLUW0ITrJReOgo1cq9SbsxYawBgfp_gh6A5603k2-ZQwVK0JKSHuLFkuQ3U",
];
const HS_KEY: &str =
    r#"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}"#;
const ES_KEY: &str = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
const ED_KEY: &str = r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
const HS_TOKEN: &str = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9\
    leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RS_TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19\
    yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt\
    _O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb\
    1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI\
    8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";
const ES_TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19\
    yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU\
    1Q";
const ED_TOKEN: &str = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6\
    dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";

/// The RSA key of the RFC as a JWK, with the members `more`.
fn rsa_key(more: &str) -> String {
    format!(r#"{{"kty":"RSA","n":"{RSA_N}","e":"AQAB"{more}}}"#)
}

fn key_set(keys: &[&str]) -> Result<KeySet, KeySetError> {
    KeySet::from_jwks(format!(r#"{{"keys":[{}]}}"#, keys.join(",")).as_bytes())
}

fn verifier(keys: &[&str]) -> Verifier {
    Verifier { leeway: 0, ..Verifier::new(key_set(keys).unwrap()) }
}

fn base64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decoded(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).unwrap()
}

/// The token of `header` and `claims` that `sign` signs.
fn token(header: &str, claims: &str, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
    let signed = format!("{}.{}", base64(header), base64(claims));
    let signature = base64(sign(signed.as_bytes()));
    format!("{signed}.{signature}")
}

/// A token signed with [`HS_KEY`], whose header is the usual one.
fn hs256(claims: &str) -> String {
    token(r#"{"alg":"HS256"}"#, claims, |message| hmac_of(hmac::HMAC_SHA256, message))
}

fn hmac_of(algorithm: hmac::Algorithm, message: &[u8]) -> Vec<u8> {
    let secret = decoded("AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow");
    hmac::sign(&hmac::Key::new(algorithm, &secret), message).as_ref().to_vec()
}

fn rsa_of(padding: &'static dyn signature::RsaEncoding, message: &[u8]) -> Vec<u8> {
    let [d, p, q, dp, dq, qi] = RSA_PRIVATE.map(decoded);
    let public_key = rsa::PublicKeyComponents { n: decoded(RSA_N), e: decoded("AQAB") };
    #[allow(non_snake_case)]
    let components = rsa::KeyPairComponents { public_key, d, p, q, dP: dp, dQ: dq, qInv: qi };
    let pair = rsa::KeyPair::from_components(&components).unwrap();
    let mut signature = vec![0; pair.public().modulus_len()];
    pair.sign(padding, &SystemRandom::new(), message, &mut signature).unwrap();
    signature
}

/// Why `verifier` refuses `token`, `valid` when it does not.
fn verdict(verifier: &Verifier, token: &str) -> &'static str {
    match verifier.verify(token.as_bytes(), NOW) {
        Ok(_) => "valid",
        Err(rejected) => rejected.name(),
    }
}

#[test]
fn the_tokens_of_the_rfcs() {
    for (key, token) in [(HS_KEY, HS_TOKEN), (&rsa_key(""), RS_TOKEN), (ES_KEY, ES_TOKEN)] {
        let claims = verifier(&[key]).verify(token.as_bytes(), NOW).unwrap();
        let mut values = claims.values();
        values.sort();
        let expected = [("exp", "1300819380"), ("http://example.com/is_root", "true"), ("iss", "joe")];
        assert_eq!(values, expected.map(|(name, value)| (name.to_string(), value.to_string())));
        // Every byte is signed, and so is the signature a signature of them.
        for at in 0..token.len() {
            let mut changed = token.as_bytes().to_vec();
            changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
            assert!(verifier(&[key]).verify(&changed, NOW).is_err(), "{at}");
        }
    }
    // Its payload is a text: past the signature, there are no claims.
    let ed25519 = verifier(&[ED_KEY]);
    assert_eq!(ed25519.verify(ED_TOKEN.as_bytes(), NOW), Err(Rejected::Malformed("a part is not a JSON object")));
    assert_eq!(verdict(&ed25519, &ED_TOKEN.replace("hgyY", "hgyZ")), "bad_signature");
}

/// A token of each algorithm, made by ring's signing.
#[test]
fn every_algorithm() {
    let random = SystemRandom::new();
    for (name, algorithm) in [("HS256", hmac::HMAC_SHA256), ("HS384", hmac::HMAC_SHA384), ("HS512", hmac::HMAC_SHA512)]
    {
        let key = HS_KEY.replace("{", &format!(r#"{{"alg":"{name}","#));
        let token = token(&format!(r#"{{"alg":"{name}"}}"#), CLAIMS, |message| hmac_of(algorithm, message));
        assert_eq!(verdict(&verifier(&[&key]), &token), "valid", "{name}");
    }
    let paddings: [(&str, &'static dyn signature::RsaEncoding); 6] = [
        ("RS256", &signature::RSA_PKCS1_SHA256),
        ("RS384", &signature::RSA_PKCS1_SHA384),
        ("RS512", &signature::RSA_PKCS1_SHA512),
        ("PS256", &signature::RSA_PSS_SHA256),
        ("PS384", &signature::RSA_PSS_SHA384),
        ("PS512", &signature::RSA_PSS_SHA512),
    ];
    for (name, padding) in paddings {
        let token = token(&format!(r#"{{"alg":"{name}"}}"#), CLAIMS, |message| rsa_of(padding, message));
        assert_eq!(verdict(&verifier(&[&rsa_key(&format!(r#","alg":"{name}""#))]), &token), "valid", "{name}");
        // A key that does not say is for RS256 only.
        let expected = if name == "RS256" { "valid" } else { "unknown_key" };
        assert_eq!(verdict(&verifier(&[&rsa_key("")]), &token), expected, "{name}");
    }
    for (name, curve, algorithm) in [
        ("ES256", "P-256", &signature::ECDSA_P256_SHA256_FIXED_SIGNING),
        ("ES384", "P-384", &signature::ECDSA_P384_SHA384_FIXED_SIGNING),
    ] {
        let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(algorithm, &random).unwrap();
        let pair = signature::EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref(), &random).unwrap();
        let point = &pair.public_key().as_ref()[1..];
        let (x, y) = point.split_at(point.len() / 2);
        let key = format!(r#"{{"kty":"EC","crv":"{curve}","x":"{}","y":"{}"}}"#, base64(x), base64(y));
        let token = token(&format!(r#"{{"alg":"{name}"}}"#), CLAIMS, |message| {
            pair.sign(&random, message).unwrap().as_ref().to_vec()
        });
        assert_eq!(verdict(&verifier(&[&key]), &token), "valid", "{name}");
    }
    let pair = signature::Ed25519KeyPair::from_seed_unchecked(&decoded("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"))
        .unwrap();
    for name in ["EdDSA", "Ed25519"] {
        let token = token(&format!(r#"{{"alg":"{name}"}}"#), CLAIMS, |message| pair.sign(message).as_ref().to_vec());
        assert_eq!(verdict(&verifier(&[ED_KEY]), &token), "valid", "{name}");
    }
}

/// The attacks of RFC 8725, section 2.1: what the header says does not
/// make a key another key's.
#[test]
fn the_header_does_not_choose_how_it_is_verified() {
    let rsa = rsa_key("");
    let verifier = verifier(&[&rsa]);
    for alg in ["none", "None", "NONE", "", "hs256"] {
        let unsigned = token(&format!(r#"{{"alg":"{alg}"}}"#), CLAIMS, |_| Vec::new());
        assert_eq!(verdict(&verifier, &unsigned), "unknown_key", "{alg}");
    }
    // The public key as the secret of an HMAC.
    for secret in [rsa.clone().into_bytes(), decoded(RSA_N)] {
        let forged = token(r#"{"alg":"HS256"}"#, CLAIMS, |message| {
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &secret), message).as_ref().to_vec()
        });
        assert_eq!(verdict(&verifier, &forged), "unknown_key");
    }
    // A key of the attacker in the header.
    let carried = format!(r#"{{"alg":"HS256","jwk":{HS_KEY}}}"#);
    let forged = token(&carried, CLAIMS, |message| hmac_of(hmac::HMAC_SHA256, message));
    assert_eq!(verdict(&verifier, &forged), "unknown_key");
}

#[test]
fn a_key_is_found_by_its_id() {
    let named = |id: &str| HS_KEY.replace("{", &format!(r#"{{"kid":"{id}","#));
    let signed = |header: &str| token(header, CLAIMS, |message| hmac_of(hmac::HMAC_SHA256, message));
    // Another key with the id `b`, and the right one with `a`.
    let other = format!(r#"{{"kty":"oct","kid":"b","k":"{}"}}"#, base64([7; 32]));
    let both = verifier(&[&other, &named("a")]);
    assert_eq!(verdict(&both, &signed(r#"{"alg":"HS256","kid":"a"}"#)), "valid");
    assert_eq!(verdict(&both, &signed(r#"{"alg":"HS256","kid":"b"}"#)), "bad_signature");
    assert_eq!(
        both.verify(signed(r#"{"alg":"HS256","kid":"c"}"#).as_bytes(), NOW),
        Err(Rejected::UnknownKey { alg: "HS256".to_string(), kid: Some("c".to_string()) })
    );
    // A token that names no key is tried with each of its algorithm; a key
    // without an id, with every token.
    assert_eq!(verdict(&both, &signed(r#"{"alg":"HS256"}"#)), "valid");
    assert_eq!(verdict(&verifier(&[HS_KEY]), &signed(r#"{"alg":"HS256","kid":"c"}"#)), "valid");
}

#[test]
fn malformed_tokens() {
    let verifier = verifier(&[HS_KEY]);
    let good = hs256(CLAIMS);
    assert_eq!(verdict(&verifier, &good), "valid");
    let [header, claims, signature] = good.split('.').collect::<Vec<_>>()[..] else { panic!() };
    for bad in [
        "".to_string(),
        "x".to_string(),
        "..".to_string(),
        format!("{header}.{claims}"),
        // Five parts: an encrypted token.
        format!("{good}.{claims}.{signature}"),
        format!("{good}."),
        format!("{good} "),
        format!("{good}="),
        format!(" {good}"),
        // The standard alphabet of base64.
        format!("{header}.{claims}.+{}", &signature[1..]),
        format!("{}.{claims}.{signature}", base64("[]")),
        format!("{}.{claims}.{signature}", base64("{}")),
        format!("{}.{claims}.{signature}", base64(r#"{"alg":1}"#)),
        format!("{}.{claims}.{signature}", base64(r#"{"alg":"HS256","kid":1}"#)),
        format!("{}.{claims}.{signature}", base64(r#"{"alg":"HS256","crit":["b64"],"b64":false}"#)),
        // Signed, and yet without claims.
        hs256("[]"),
        hs256("text"),
        hs256(r#"{"exp":"1300819380"}"#),
        hs256(r#"{"exp":1300819380,"nbf":null}"#),
    ] {
        assert_eq!(verdict(&verifier, &bad), "malformed", "{bad:?}");
    }
}

#[test]
fn times() {
    let mut verifier = verifier(&[HS_KEY]);
    let at = |verifier: &Verifier, claims: &str, now: i64| {
        verifier.verify(hs256(claims).as_bytes(), now).map_or_else(|rejected| rejected.name(), |_| "valid")
    };
    let claims = r#"{"nbf":100,"exp":200.5}"#;
    let expected = [(99, "not_yet_valid"), (100, "valid"), (200, "valid"), (201, "expired")];
    for (now, verdict) in expected {
        assert_eq!(at(&verifier, claims, now), verdict, "{now}");
    }
    // Not at the time of its expiry itself.
    assert_eq!(at(&verifier, r#"{"exp":200}"#, 200), "expired");
    assert_eq!(at(&verifier, r#"{"exp":-1}"#, 0), "expired");
    assert_eq!(at(&verifier, r#"{"exp":1e300}"#, 200), "valid");

    verifier.leeway = 10;
    let expected = [(89, "not_yet_valid"), (90, "valid"), (210, "valid"), (211, "expired")];
    for (now, verdict) in expected {
        assert_eq!(at(&verifier, claims, now), verdict, "{now}");
    }

    assert_eq!(at(&verifier, "{}", 0), "no_expiry");
    verifier.expiry_required = false;
    assert_eq!(at(&verifier, "{}", 0), "valid");
    assert_eq!(at(&verifier, claims, 300), "expired");
}

#[test]
fn issuer_and_audience() {
    let strings = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let verifier =
        Verifier { issuers: strings(&["joe", "ann"]), audiences: strings(&["api", "web"]), ..verifier(&[HS_KEY]) };
    for (claims, expected) in [
        (r#""iss":"joe","aud":"api""#, "valid"),
        (r#""iss":"ann","aud":["other","web"]"#, "valid"),
        (r#""iss":"Joe","aud":"api""#, "wrong_issuer"),
        (r#""iss":["joe"],"aud":"api""#, "wrong_issuer"),
        (r#""aud":"api""#, "wrong_issuer"),
        (r#""iss":"joe","aud":"ap""#, "wrong_audience"),
        (r#""iss":"joe","aud":[]"#, "wrong_audience"),
        (r#""iss":"joe","aud":{"api":1}"#, "wrong_audience"),
        (r#""iss":"joe""#, "wrong_audience"),
    ] {
        assert_eq!(verdict(&verifier, &hs256(&format!(r#"{{"exp":1300819380,{claims}}}"#))), expected, "{claims}");
    }
}

#[test]
fn claims_as_names_and_texts() {
    let claims = r#"{"exp":1300819380,"sub":"a \"b\"","admin":false,"level":1.5,"none":null,"empty":[],
        "roles":["x","y",["z"]],"realm":{"roles":["r"],"deep":{"a.b":1}}}"#;
    let mut values = verifier(&[HS_KEY]).verify(hs256(claims).as_bytes(), NOW).unwrap().values();
    values.sort();
    let expected = [
        ("admin", "false"),
        ("exp", "1300819380"),
        ("level", "1.5"),
        ("none", ""),
        ("realm.deep.a.b", "1"),
        ("realm.roles", "r"),
        ("roles", "x"),
        ("roles", "y"),
        ("roles", "z"),
        ("sub", "a \"b\""),
    ];
    assert_eq!(values, expected.map(|(name, value)| (name.to_string(), value.to_string())));
}

#[test]
fn keys_that_are_not_for_tokens_are_left_out() {
    let encryption = rsa_key(r#","use":"enc""#);
    let wrapping = rsa_key(r#","alg":"RSA-OAEP""#);
    let encrypts = rsa_key(r#","key_ops":["encrypt"]"#);
    let verifies = rsa_key(r#","key_ops":["verify"],"use":"sig""#);
    let others = [
        &encryption,
        &wrapping,
        &encrypts,
        r#"{"kty":"EC","crv":"P-521","x":"AA","y":"AA"}"#,
        r#"{"kty":"OKP","crv":"X25519","x":"AA"}"#,
        r#"{"kty":"new"}"#,
    ];
    let error = key_set(&others).unwrap_err().to_string();
    assert_eq!(error, "it has no key that verifies the signature of a token");
    let with_one = verifier(&[&others[..], &[&verifies]].concat());
    assert_eq!(verdict(&with_one, RS_TOKEN), "valid");
}

#[test]
fn key_sets_that_cannot_be_used() {
    let error = |text: &str| KeySet::from_jwks(text.as_bytes()).unwrap_err().to_string();
    assert!(error("-----BEGIN PUBLIC KEY-----").starts_with("not JSON: "));
    assert_eq!(error("{}"), "not a JWK set: it has no list `keys`");
    assert_eq!(error(HS_KEY), "not a JWK set: it has no list `keys`");
    assert_eq!(error(r#"{"keys":[1]}"#), "keys[0] is not an object");
    let error = |key: &str| key_set(&[HS_KEY, key]).unwrap_err().to_string();
    assert_eq!(error("{}"), "keys[1]: it has no `kty`");
    assert_eq!(error(r#"{"kty":1}"#), "keys[1]: its `kty` is not a string");
    assert_eq!(error(r#"{"kty":"RSA","e":"AQAB"}"#), "keys[1]: it has no `n`");
    assert_eq!(error(r#"{"kty":"RSA","n":"a b","e":"AQAB"}"#), "keys[1]: its `n` is not base64url");
    assert_eq!(
        error(&format!(r#"{{"kty":"RSA","n":"{}","e":"AQAB"}}"#, base64([0xff; 128]))),
        "keys[1]: an RSA key of 1024 bits: 2048 to 8192 are supported"
    );
    assert_eq!(error(&ES_KEY.replace("a0\"", "\"")), "keys[1]: its `y` is not base64url");
    assert_eq!(error(&ED_KEY.replace("11qY", "")), "keys[1]: its `x` has 29 bytes, not 32");
    assert_eq!(error(r#"{"kty":"oct","k":"c2VjcmV0"}"#), "keys[1]: its secret has 6 bytes: the algorithm needs 32");
    assert_eq!(error(&rsa_key(r#","alg":"HS256""#)), "keys[1]: a key of its type is not for HS256");
    assert_eq!(error(&rsa_key(r#","d":"AA""#)), "keys[1]: it is a private key: only the public one belongs here");
}

/// The debug form of a verifier, which a program may log, has no secret.
#[test]
fn debug_does_not_show_a_secret() {
    let shown = format!("{:?}", verifier(&[HS_KEY]));
    assert!(shown.contains("Hs256") && !shown.contains("AyM1") && !shown.contains("oct"), "{shown}");
}
