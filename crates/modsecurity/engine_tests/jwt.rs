//! `SecJwt`, `JWT` and `JWT_CLAIMS`, on transactions. (What makes a token
//! good or not is tested in the crate `jwt-verifier`.)

use super::{load, status};
use crate::instance::ModSecurity;
use crate::rule_set::{Rules, RulesBuilder};
use crate::transaction::Transaction;

/// The usual rule: a request without a good token is refused.
const REFUSES: &str = "SecRule JWT:api \"!@streq valid\" \"id:1,phase:1,deny,status:401\"\n";

/// Without a check of the name, the rule refuses the request: a misspelled
/// name does not leave the application open.
#[test]
fn a_name_without_a_check() {
    assert_eq!(status(REFUSES, "/"), Some(401));
    // Also through `SecRuleUpdateTargetById`, and only for a name that a
    // rule reads.
    let updated = "SecRule REQUEST_METHOD \"!@rx GET|valid\" \"id:1,phase:1,deny,status:401\"\n\
                   SecRuleUpdateTargetById 1 JWT:api\n";
    assert_eq!(status(updated, "/"), Some(401));
    for reads_none in [
        "SecRule JWT \"@unconditionalMatch\" \"id:1,phase:1,deny,status:401\"",
        "SecRule JWT:/api/ \"@unconditionalMatch\" \"id:1,phase:1,deny,status:401\"",
        "SecRule &JWT:api \"!@eq 0\" \"id:1,phase:1,deny,status:401\"",
        "SecRule JWT:api \"@unconditionalMatch\" \"id:1,phase:1,deny,status:401\"\nSecRuleRemoveById 1",
    ] {
        assert_eq!(status(reads_none, "/"), None, "{reads_none}");
    }
    let rules = load("SecRule JWT:api|JWT:API|JWT:web \"@unconditionalMatch\" \"id:1,phase:1,pass\"");
    let ms = ModSecurity::new();
    assert_eq!(jwt(&request(&ms, &rules, "/", &[])), ["JWT:api=not_configured", "JWT:web=not_configured"]);
}

/// A request under `rules`, up to the rules of phase 1.
fn request<'a>(ms: &'a ModSecurity, rules: &'a Rules, uri: &str, headers: &[(&str, &str)]) -> Transaction<'a> {
    let mut t = Transaction::new(ms, rules, None);
    t.process_connection("192.0.2.1", 1234, "192.0.2.2", 80);
    t.process_uri(uri.as_bytes(), b"GET", b"1.1");
    for (name, value) in headers {
        t.add_request_header(name.as_bytes(), value.as_bytes());
    }
    t.process_request_headers();
    t
}

/// The values of `JWT`, then the ones of `JWT_CLAIMS`, as `name=value`.
fn jwt(t: &Transaction<'_>) -> Vec<String> {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let values = t.vars.jwt.iter().chain(t.vars.jwt_claims.iter());
    values.map(|v| format!("{}={}", text(v.full_name()), text(v.value()))).collect()
}

#[cfg(not(feature = "jwt"))]
#[test]
fn a_build_without_the_feature_refuses_the_directive() {
    let error = RulesBuilder::new().load("SecJwt api \"keys:/etc/keys.json\"").unwrap_err();
    assert!(error.message().contains("not compiled with JWT support"), "{error}");
}

#[cfg(feature = "jwt")]
mod with_the_feature {
    use super::*;
    use crate::engine_tests::support::{has_log, logs};
    use crate::engine_tests::tx;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hmac::{Hmac, KeyInit, Mac};

    /// The key set of the tests, with one HS256 key.
    const KEYS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/test-cases/data/jwks.json");

    /// A token with `claims`, signed with the key of [`KEYS`].
    fn token(claims: &str) -> String {
        let secret = URL_SAFE_NO_PAD
            .decode("AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow")
            .unwrap();
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","kid":"tests"}"#);
        let signed = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims));
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&secret).unwrap();
        mac.update(signed.as_bytes());
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }

    /// `SecJwt api` with the keys of the tests and `options`, for tokens
    /// without an expiry.
    fn check(options: &str) -> String {
        format!("SecJwt api \"keys:{KEYS},exp:optional{options}\"\n")
    }

    /// What the check of `conf` gives for a request with `headers`.
    fn checked(conf: &str, uri: &str, headers: &[(&str, &str)]) -> Vec<String> {
        let (ms, rules) = (ModSecurity::new(), load(conf));
        jwt(&request(&ms, &rules, uri, headers))
    }

    #[test]
    fn the_rules_decide_by_the_check_and_the_claims() {
        let conf = format!(
            "{}{REFUSES}SecRule JWT_CLAIMS:api.role \"!@streq admin\" \"id:2,phase:1,deny,status:403\"",
            check(",issuer:joe")
        );
        let (ms, rules) = (ModSecurity::new(), load(&conf));
        let status = |claims: &str| {
            let bearer = format!("Bearer {}", token(claims));
            request(&ms, &rules, "/", &[("Authorization", &bearer)]).intervention().map(|it| it.status)
        };
        assert_eq!(status(r#"{"iss":"joe","role":"admin"}"#), None);
        assert_eq!(status(r#"{"iss":"joe","role":"user"}"#), Some(403));
        assert_eq!(status(r#"{"iss":"ann","role":"admin"}"#), Some(401));
        assert_eq!(request(&ms, &rules, "/", &[]).intervention().unwrap().status, 401);
    }

    #[test]
    fn the_token_is_where_the_check_says() {
        let conf = check(",from:REQUEST_HEADERS:X-Token,from:REQUEST_COOKIES:session,from:ARGS_GET:token");
        let good = token(r#"{"sub":"a"}"#);
        let valid = ["JWT:api=valid", "JWT_CLAIMS:api.sub=a"];
        assert_eq!(checked(&conf, "/", &[("x-token", &good)]), valid);
        assert_eq!(checked(&conf, "/", &[("Cookie", &format!("a=b; session={good}"))]), valid);
        assert_eq!(checked(&conf, &format!("/?token={good}"), &[]), valid);
        assert_eq!(checked(&conf, "/", &[("Authorization", &format!("Bearer {good}"))]), ["JWT:api=missing"]);
        // An empty value is what a server sends to delete a cookie.
        assert_eq!(checked(&conf, "/?token=", &[("Cookie", "session=")]), ["JWT:api=missing"]);
        // The header of a check that does not say.
        let bearer = format!("bearer {good}");
        assert_eq!(checked(&check(""), "/", &[("authorization", &bearer)]), valid);
    }

    /// The engine does not know which one the application uses.
    #[test]
    fn every_token_must_be_good() {
        let conf = check(",from:REQUEST_HEADERS:Authorization,from:REQUEST_COOKIES:session");
        let (a, b) = (token(r#"{"sub":"a"}"#), token(r#"{"sub":"b"}"#));
        let (bearer_a, bearer_b) = (format!("Bearer {a}"), format!("Bearer {b}"));
        let cookie = |value: &str| format!("session={value}");

        assert_eq!(
            checked(&conf, "/", &[("Authorization", &bearer_a), ("Cookie", &cookie(&a))]),
            ["JWT:api=valid", "JWT_CLAIMS:api.sub=a"]
        );
        let mut both = checked(&conf, "/", &[("Authorization", &bearer_a), ("Authorization", &bearer_b)]);
        both.sort();
        assert_eq!(both, ["JWT:api=valid", "JWT_CLAIMS:api.sub=a", "JWT_CLAIMS:api.sub=b"]);

        // One that is not leaves no claims of the other.
        for (authorization, session) in [(bearer_a.as_str(), "x"), ("Basic YTpi", &a), ("Bearer", &a)] {
            let headers = [("Authorization", authorization), ("Cookie", &cookie(session))];
            assert_eq!(checked(&conf, "/", &headers), ["JWT:api=malformed"], "{authorization} {session}");
        }
        let two_cookies = format!("session={a}; session=x");
        assert_eq!(checked(&conf, "/", &[("Cookie", &two_cookies)]), ["JWT:api=malformed"]);
    }

    #[test]
    fn why_a_token_is_refused_is_in_the_debug_log() {
        let conf = format!("SecJwt api \"keys:{KEYS},audience:shop\"\n");
        let (ms, rules) = (ModSecurity::new(), load(&conf));
        for (claims, verdict, log) in [
            ("{}", "no_expiry", "JWT: the check api gives no_expiry: it has no expiry"),
            (r#"{"exp":1}"#, "expired", "JWT: the check api gives expired: it expired"),
            (r#"{"exp":99999999999}"#, "wrong_audience", "JWT: the check api gives wrong_audience: it is for another"),
        ] {
            let bearer = format!("Bearer {}", token(claims));
            let t = request(&ms, &rules, "/", &[("Authorization", &bearer)]);
            assert_eq!(jwt(&t), [format!("JWT:api={verdict}")]);
            let logs = logs(&t);
            assert!(logs.iter().any(|line| line.starts_with(log)), "{logs:?}");
        }
        let t = request(&ms, &rules, "/", &[]);
        assert!(has_log(&t, "JWT: the check api gives missing"));
    }

    /// Nothing is checked, and the variables are empty.
    #[test]
    fn with_the_rule_engine_off() {
        let conf = format!("{}SecRuleEngine Off", check(""));
        assert!(checked(&conf, "/", &[]).is_empty());
    }

    /// As with the other settings: of two checks of one name, the one of
    /// the inner configuration, or the later one of a configuration, counts.
    #[test]
    fn checks_of_several_configurations() {
        let load = |conf: &str| {
            let mut rules = RulesBuilder::new();
            rules.load(conf).unwrap();
            rules
        };
        let named = |name: &str, issuer: &str| format!("SecJwt {name} \"keys:{KEYS},exp:optional,issuer:{issuer}\"\n");
        let ms = ModSecurity::new();
        let bearer = format!("Bearer {}", token(r#"{"iss":"joe"}"#));
        let checked = |rules: RulesBuilder| {
            let rules = rules.build();
            let t = request(&ms, &rules, "/", &[("Authorization", &bearer)]);
            t.vars
                .jwt
                .iter()
                .map(|v| {
                    String::from_utf8_lossy(v.full_name()).into_owned() + "=" + &String::from_utf8_lossy(v.value())
                })
                .collect::<Vec<_>>()
        };
        let outer = format!("SecRuleEngine On\n{}{}", named("api", "ann"), named("web", "joe"));

        let mut inner = load(&named("API", "joe"));
        inner.merge(&load(&outer).build()).unwrap();
        assert_eq!(checked(inner), ["JWT:API=valid", "JWT:web=valid"]);

        let mut pieces = load(&outer);
        pieces.load(&named("api", "joe")).unwrap();
        assert_eq!(checked(pieces), ["JWT:web=valid", "JWT:api=valid"]);

        // The check comes with the outer configuration, the rule with the
        // inner one.
        let mut inner = load(REFUSES);
        inner.merge(&load(&outer).build()).unwrap();
        assert_eq!(checked(inner), ["JWT:api=wrong_issuer", "JWT:web=valid"]);
    }

    #[test]
    fn keys_that_cannot_be_loaded() {
        let error = |conf: &str| RulesBuilder::new().load(conf).unwrap_err().message().to_string();
        assert!(error("SecJwt api \"keys:/nowhere/keys.json\"").contains("/nowhere/keys.json: Not able to open file"));
        let not_keys = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let message = error(&format!("SecJwt api \"keys:{not_keys}\""));
        assert!(message.contains("SecJwt: failed to load the keys") && message.contains("not JSON"), "{message}");
    }

    /// The page's own words, with the keys of the tests.
    fn page(language: &str) -> Vec<String> {
        const PAGE: &str = include_str!("../../../docs/jwt.md");
        let blocks = PAGE.split("\n```").skip(1).step_by(2);
        let of_language = blocks.filter_map(|block| block.strip_prefix(language)?.strip_prefix('\n'));
        of_language.map(|text| text.replace("/etc/modsecurity/keys.json", KEYS)).collect()
    }

    /// The rules of `docs/jwt.md` load together, and refuse what the page
    /// says.
    #[test]
    fn the_page_in_seclang() {
        let user = "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.user=%{USERID}\"";
        let conf = format!("{}\n{user}", page("apache").join("\n"));
        let (ms, rules) = (ModSecurity::new(), load(&conf));
        let status = |claims: &str, uri: &str| {
            let common = r#""iss":"https://login.example.com","aud":["shop"],"exp":99999999999"#;
            let bearer = format!("Bearer {}", token(&format!("{{{common}{claims}}}")));
            let mut t = request(&ms, &rules, uri, &[("Authorization", &bearer)]);
            (t.intervention().map(|it| it.status), t)
        };
        let (allowed, t) = status(r#","role":"admin","sub":"42","realm":{"groups":["a","b"]}"#, "/admin/");
        assert_eq!(allowed, None);
        let claims = jwt(&t);
        for claim in ["role=admin", "sub=42", "realm.groups=a", "realm.groups=b"] {
            assert!(claims.contains(&format!("JWT_CLAIMS:api.{claim}")), "{claims:?}");
        }
        assert_eq!(tx(&t, "user").as_deref(), Some("42"));
        assert_eq!(status(r#","role":"user""#, "/").0, Some(403));
        assert_eq!(status("", "/").0, Some(403));
        assert_eq!(request(&ms, &rules, "/", &[]).intervention().unwrap().status, 401);
    }

    #[test]
    fn the_page_in_json() {
        let directives = page("json").into_iter().filter(|text| text.contains("SecJwt")).collect::<Vec<_>>();
        assert_eq!(directives.len(), 1);
        let conf = format!(r#"{{"directives": [{{"directive": "SecRuleEngine", "value": "On"}}, {}]}}"#, directives[0]);
        let mut rules = RulesBuilder::new();
        rules.load_json(conf.as_bytes(), "main.json").unwrap();
        let (ms, rules) = (ModSecurity::new(), rules.build());
        assert_eq!(jwt(&request(&ms, &rules, "/", &[])), ["JWT:api=missing"]);
    }
}
