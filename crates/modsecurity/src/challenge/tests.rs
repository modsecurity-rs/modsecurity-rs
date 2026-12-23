//! The challenge tokens: issue and verify, then `SecChallengeKey`,
//! `CHALLENGE_TOKEN` and `@verifyChallenge` on transactions.

use super::*;
use crate::rules_set::RulesBuilder;

const NOW: i64 = 1_765_700_000;

fn keys(key: &[u8]) -> ChallengeKeys {
    ChallengeKeys::with(None, key.to_vec())
}

fn client<'a>(address: &'a str, user_agent: &'a str) -> Client<'a> {
    Client { address, user_agent: user_agent.as_bytes() }
}

const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0";

/// `<token>.<nonce>` with the first nonce (0, 1, 2, ... in decimal) that
/// does the work, as `rules/challenge/challenge.js` looks for it.
fn solve(token: &str) -> String {
    let difficulty: u32 = token.split('.').nth(2).unwrap().parse().unwrap();
    (0u64..)
        .map(|nonce| format!("{token}.{nonce}"))
        .find(|value| leading_zero_bits(&Sha256::digest(value.as_bytes())) >= difficulty)
        .unwrap()
}

/// A value whose work is not done: a nonce whose hash starts with a one.
fn unsolved(token: &str) -> String {
    (0u64..)
        .map(|nonce| format!("{token}.{nonce}"))
        .find(|value| leading_zero_bits(&Sha256::digest(value.as_bytes())) == 0)
        .unwrap()
}

#[test]
fn leading_zero_bits_counts_bits() {
    assert_eq!(leading_zero_bits(&[0x80]), 0);
    assert_eq!(leading_zero_bits(&[0x01]), 7);
    assert_eq!(leading_zero_bits(&[0, 0x10, 0xff]), 11);
    assert_eq!(leading_zero_bits(&[0, 0]), 16);
}

/// The value the JavaScript solver is tested with
/// (`rules/challenge/test.mjs`), also computed with Python's `hmac` and
/// `hashlib`: the same key, time, client and difficulty give the same
/// token and the same first nonce.
#[test]
fn the_vector_shared_with_the_solver() {
    let token = issue(&keys(&[b'k'; 32]), NOW, 12, &client("192.0.2.1", BROWSER));
    assert_eq!(token, "1.1765700000.12.M-h89syp_0m2HqA096Df_w");
    assert_eq!(solve(&token), "1.1765700000.12.M-h89syp_0m2HqA096Df_w.204");
}

#[test]
fn a_solved_token_verifies() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let value = solve(&issue(&k, NOW, 10, &c));
    assert_eq!(verify(&k, NOW, 3600, &c, value.as_bytes()), Ok(Level::ProofOfWork));
    // Until the end of its lifetime.
    assert_eq!(verify(&k, NOW + 3600, 3600, &c, value.as_bytes()), Ok(Level::ProofOfWork));
    assert_eq!(verify(&k, NOW + 3601, 3600, &c, value.as_bytes()), Err(Rejected::Expired));
    // A little before it was issued (another server's clock), not much.
    assert_eq!(verify(&k, NOW - 60, 3600, &c, value.as_bytes()), Ok(Level::ProofOfWork));
    assert_eq!(verify(&k, NOW - 61, 3600, &c, value.as_bytes()), Err(Rejected::Expired));
}

#[test]
fn difficulty_zero_needs_no_work() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let value = format!("{}.x", issue(&k, NOW, 0, &c));
    assert_eq!(verify(&k, NOW, 3600, &c, value.as_bytes()), Ok(Level::ProofOfWork));
}

#[test]
fn the_work_must_be_done() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 10, &c);
    assert_eq!(verify(&k, NOW, 3600, &c, unsolved(&token).as_bytes()), Err(Rejected::NoWork));
}

#[test]
fn a_token_is_bound_to_its_client() {
    let k = keys(&[7; 32]);
    let value = solve(&issue(&k, NOW, 8, &client("192.0.2.1", BROWSER)));
    let check = |address, user_agent| verify(&k, NOW, 3600, &client(address, user_agent), value.as_bytes());
    assert_eq!(check("192.0.2.2", BROWSER), Err(Rejected::Forged));
    assert_eq!(check("192.0.2.1", "curl/8.5.0"), Err(Rejected::Forged));
    assert_eq!(check("192.0.2.1", ""), Err(Rejected::Forged));
    // The IPv4 address mapped in IPv6 is the same client.
    assert_eq!(check("::ffff:192.0.2.1", BROWSER), Ok(Level::ProofOfWork));

    // An IPv6 client by its /64.
    let value = solve(&issue(&k, NOW, 8, &client("2001:db8:1:2::10", BROWSER)));
    let check = |address| verify(&k, NOW, 3600, &client(address, BROWSER), value.as_bytes());
    assert_eq!(check("2001:db8:1:2:ffff::1"), Ok(Level::ProofOfWork));
    assert_eq!(check("2001:db8:1:3::10"), Err(Rejected::Forged));
}

#[test]
fn a_changed_token_does_not_verify() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 8, &c);
    let fields: Vec<&str> = token.split('.').collect();
    // A later time, or less work, than the server asked for.
    for changed in [format!("1.{}.{}.{}", NOW + 3000, fields[2], fields[3]), format!("1.{}.0.{}", NOW, fields[3])] {
        assert_eq!(verify(&k, NOW, 3600, &c, format!("{changed}.x").as_bytes()), Err(Rejected::Forged), "{changed}");
    }
    // Another key.
    let other = keys(&[8; 32]);
    assert_eq!(verify(&other, NOW, 3600, &c, solve(&token).as_bytes()), Err(Rejected::Forged));
}

#[test]
fn values_that_are_not_tokens() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 0, &c);
    let fields: Vec<&str> = token.split('.').collect();
    let mac = fields[3];
    for value in [
        String::new(),
        "x".to_string(),
        token.clone(),
        format!("{token}."),
        format!("{token}.a.b"),
        format!("{token}.a-b"),
        format!("{token}.{}", "1".repeat(65)),
        format!("2.{NOW}.0.{mac}.1"),
        format!("1.0{NOW}.0.{mac}.1"),
        format!("1.{NOW}.00.{mac}.1"),
        format!("1.+{NOW}.0.{mac}.1"),
        format!("1.{NOW}.33.{mac}.1"),
        format!("1.{NOW}.0.{mac}A.1"),
        format!("1.{NOW}.0.{}.1", &mac[1..]),
        format!("1.{NOW}.0.{mac}=.1"),
        format!("1.99999999999999999999.0.{mac}.1"),
    ] {
        assert_eq!(verify(&k, NOW, 3600, &c, value.as_bytes()), Err(Rejected::Malformed), "{value}");
    }
    assert_eq!(verify(&k, NOW, 3600, &c, b"1.\xff.0.x.1"), Err(Rejected::Malformed));
}

#[test]
fn every_key_verifies_and_the_first_signs() {
    let old = vec![1; 32];
    let new = vec![2; 32];
    let c = client("192.0.2.1", BROWSER);
    let rotated = ChallengeKeys::with(Some(&keys(&new)), old.clone());
    let by_old = solve(&issue(&keys(&old), NOW, 8, &c));
    assert_eq!(verify(&rotated, NOW, 3600, &c, by_old.as_bytes()), Ok(Level::ProofOfWork));
    let by_rotated = solve(&issue(&rotated, NOW, 8, &c));
    assert_eq!(verify(&keys(&new), NOW, 3600, &c, by_rotated.as_bytes()), Ok(Level::ProofOfWork));
    assert_eq!(verify(&keys(&old), NOW, 3600, &c, by_rotated.as_bytes()), Err(Rejected::Forged));
}

#[test]
fn a_pass_verifies_for_its_client_until_it_expires() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let pass = issue_pass(&k, NOW, &c);
    assert!(pass.starts_with(&format!("2.{NOW}.")), "{pass}");
    assert_eq!(verify(&k, NOW, 3600, &c, pass.as_bytes()), Ok(Level::Interactive));
    assert_eq!(verify(&k, NOW + 3600, 3600, &c, pass.as_bytes()), Ok(Level::Interactive));
    assert_eq!(verify(&k, NOW + 3601, 3600, &c, pass.as_bytes()), Err(Rejected::Expired));
    assert_eq!(verify(&k, NOW - 61, 3600, &c, pass.as_bytes()), Err(Rejected::Expired));
    for other in [client("192.0.2.2", BROWSER), client("192.0.2.1", "curl/8.5.0")] {
        assert_eq!(verify(&k, NOW, 3600, &other, pass.as_bytes()), Err(Rejected::Forged));
    }
    assert_eq!(verify(&keys(&[8; 32]), NOW, 3600, &c, pass.as_bytes()), Err(Rejected::Forged));
}

/// The mac of a token is not the mac of a pass, nor the other way round:
/// a token given to a page (not solved) is no pass, and a pass is no
/// solved token.
#[test]
fn a_token_and_a_pass_are_not_each_other() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 0, &c);
    let mac = token.rsplit_once('.').unwrap().1;
    assert_eq!(verify(&k, NOW, 3600, &c, format!("2.{NOW}.{mac}").as_bytes()), Err(Rejected::Forged));
    let pass = issue_pass(&k, NOW, &c);
    let pass_mac = pass.rsplit_once('.').unwrap().1;
    let as_token = format!("1.{NOW}.0.{pass_mac}");
    assert_eq!(verify(&k, NOW, 3600, &c, format!("{as_token}.x").as_bytes()), Err(Rejected::Forged));
    assert_eq!(verify_token(&k, NOW, 3600, &c, as_token.as_bytes()), Err(Rejected::Forged));
}

#[test]
fn values_that_are_not_passes() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let pass = issue_pass(&k, NOW, &c);
    let mac = pass.rsplit_once('.').unwrap().1;
    for value in [
        "2".to_string(),
        "2.".to_string(),
        format!("2.{NOW}"),
        format!("2.{NOW}."),
        format!("2.0{NOW}.{mac}"),
        format!("2.{NOW}.{mac}.x"),
        format!("2.{NOW}.{}", &mac[1..]),
        format!("2..{NOW}.{mac}"),
    ] {
        assert_eq!(verify(&k, NOW, 3600, &c, value.as_bytes()), Err(Rejected::Malformed), "{value}");
    }
}

#[test]
fn a_token_as_issued_verifies_without_work() {
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 18, &c);
    assert_eq!(verify_token(&k, NOW, 3600, &c, token.as_bytes()), Ok(()));
    assert_eq!(verify_token(&k, NOW + 3601, 3600, &c, token.as_bytes()), Err(Rejected::Expired));
    assert_eq!(verify_token(&k, NOW, 3600, &client("192.0.2.2", BROWSER), token.as_bytes()), Err(Rejected::Forged));
    // Solved, or a pass: not a token as issued.
    for value in [format!("{token}.1"), issue_pass(&k, NOW, &c), String::new(), "1.2.3".to_string()] {
        assert_eq!(verify_token(&k, NOW, 3600, &c, value.as_bytes()), Err(Rejected::Malformed), "{value}");
    }
}

/// A key file in a new directory.
fn key_file(content: &[u8]) -> String {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("msc-challenge-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("challenge.key");
    std::fs::write(&file, content).unwrap();
    file.to_str().unwrap().to_string()
}

#[test]
fn the_directives_refuse_bad_values() {
    let short = key_file(b"0123456789\n");
    for (conf, error) in [
        (format!("SecChallengeKey {short}\n"), "too short: 10 bytes"),
        ("SecChallengeKey /nonexistent/challenge.key\n".to_string(), "Not able to open file"),
        ("SecChallengeDifficulty 33\n".to_string(), "Invalid value for SecChallengeDifficulty: 33"),
        ("SecChallengeDifficulty x\n".to_string(), "Invalid value for SecChallengeDifficulty"),
        ("SecChallengeLifetime 0\n".to_string(), "Invalid value for SecChallengeLifetime: 0"),
        ("SecChallengeLifetime 99999999999\n".to_string(), "Invalid value for SecChallengeLifetime"),
        (
            "SecRule REQUEST_COOKIES:x \"@verifyChallenge x\" \"id:1,phase:1,pass\"\n".to_string(),
            "The operator @verifyChallenge takes no parameter.",
        ),
    ] {
        let mut rules = RulesBuilder::new();
        let err = rules.load(&conf).expect_err(&conf);
        let err = err.to_string();
        assert!(err.contains(error), "{conf}: {err}");
    }
}

/// Solved values with random changes (a byte replaced, removed or added):
/// a changed value verifies only when its token is unchanged and the new
/// nonce happens to do the work too.
#[test]
fn generated_changes_of_a_solved_value() {
    use rand::{Rng as _, SeedableRng as _};
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let k = keys(&[7; 32]);
    let c = client("192.0.2.1", BROWSER);
    let token = issue(&k, NOW, 6, &c);
    let solved = solve(&token);
    let alphabet = b"0123456789.-_=+/aAzZ\xff\x00 ";
    for _ in 0..20_000 {
        let mut value = solved.clone().into_bytes();
        for _ in 0..rng.random_range(1..4) {
            let at = rng.random_range(0..=value.len());
            let byte = alphabet[rng.random_range(0..alphabet.len())];
            match rng.random_range(0..3) {
                0 if at < value.len() => value[at] = byte,
                1 if at < value.len() => {
                    value.remove(at);
                }
                _ => value.insert(at, byte),
            }
        }
        if verify(&k, NOW, 3600, &c, &value).is_ok() {
            let text = String::from_utf8(value).unwrap();
            assert_eq!(text.rsplit_once('.').unwrap().0, token, "{text}");
        }
    }
}
