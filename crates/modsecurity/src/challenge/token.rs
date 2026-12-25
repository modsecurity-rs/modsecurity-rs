//! The challenge tokens and passes: made and checked with a key, a time
//! and a client given by the caller, without a transaction.
//!
//! - A token is `1.<issued>.<difficulty>.<mac>`, where `issued` is the
//!   time in seconds since the epoch, `difficulty` the number of leading
//!   zero bits the proof of work needs, and `mac` the first 16 bytes of
//!   HMAC-SHA256(key, the other fields, the client's address and its
//!   `User-Agent`), in base64url.
//! - The browser solves it: it finds a `nonce` (any text of digits and
//!   letters) for which SHA-256(`<token>.<nonce>`) starts with
//!   `difficulty` zero bits. `<token>.<nonce>` verifies when the mac is
//!   right for the client (under any of the keys), the token is not older
//!   than its lifetime, and the work is done.
//! - A pass is `2.<issued>.<mac>`, for a client that something else than a
//!   proof of work vouched for. It verifies with the same keys, client and
//!   lifetime.
//!
//! The address is the client's IPv4 address, or the /64 of its IPv6
//! address. A value copied to another client (another address or browser)
//! does not verify.

use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};

use super::Level;

type HmacSha256 = hmac::Hmac<Sha256>;

/// The version of the token format, its first field.
const VERSION: &str = "1";
/// The version of a pass, its first field.
const PASS_VERSION: &str = "2";
/// The bytes of the mac kept in the token (128 bits).
const MAC_LEN: usize = 16;
/// The shortest key `SecChallengeKey` accepts, in bytes.
pub(super) const MIN_KEY_LEN: usize = 32;
/// The most leading zero bits a token may ask for.
pub(crate) const MAX_DIFFICULTY: u8 = 32;
/// How far in the future a token's time may be (clocks of servers that
/// share a key differ a little), in seconds.
const CLOCK_SKEW: i64 = 60;
/// The longest nonce accepted.
const MAX_NONCE_LEN: usize = 64;

/// The keys of `SecChallengeKey`: the first signs the new tokens, each of
/// them verifies (a key that is being replaced is kept for a lifetime).
/// Each is kept as an HMAC with the key already hashed in, which each
/// token clones: two SHA-256 blocks less per token than from the key.
#[derive(Clone)]
pub struct ChallengeKeys {
    keys: Vec<HmacSha256>,
}

impl std::fmt::Debug for ChallengeKeys {
    // The keys are secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ChallengeKeys({} keys)", self.keys.len())
    }
}

impl ChallengeKeys {
    /// The keys `keys`, then `key`.
    pub(crate) fn with(keys: Option<&ChallengeKeys>, key: Vec<u8>) -> Self {
        let mut keys = keys.map_or_else(Vec::new, |k| k.keys.clone());
        keys.push(HmacSha256::new_from_slice(&key).expect("HMAC takes a key of any length"));
        ChallengeKeys { keys }
    }

    fn signing(&self) -> &HmacSha256 {
        &self.keys[0]
    }
}

/// What a token is bound to: the client's address (an IPv6 address by its
/// /64) and its `User-Agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Client<'a> {
    pub address: &'a str,
    pub user_agent: Vec<u8>,
}

impl Client<'_> {
    /// The bytes of the address the token is bound to.
    fn address_bytes(&self) -> Vec<u8> {
        match self.address.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => v4.octets().to_vec(),
            Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                Some(v4) => v4.octets().to_vec(),
                None => v6.octets()[..8].to_vec(),
            },
            // Not an address (a connector that sets something else): as is.
            Err(_) => self.address.as_bytes().to_vec(),
        }
    }
}

/// The HMAC of `fields` under `key`, each field with its length first:
/// no two lists of fields give the same input.
fn mac_of(key: &HmacSha256, fields: &[&[u8]]) -> HmacSha256 {
    let mut mac = key.clone();
    for field in fields {
        mac.update(&(field.len() as u32).to_be_bytes());
        mac.update(field);
    }
    mac
}

/// The mac of a token, before it is cut to [`MAC_LEN`].
fn mac(key: &HmacSha256, issued: i64, difficulty: u8, client: &Client<'_>) -> HmacSha256 {
    let issued = issued.to_string();
    mac_of(key, &[VERSION.as_bytes(), issued.as_bytes(), &[difficulty], &client.address_bytes(), &client.user_agent])
}

/// The mac of a pass, before it is cut to [`MAC_LEN`]. Its first field,
/// the version, keeps it from being the mac of a token.
fn pass_mac(key: &HmacSha256, issued: i64, client: &Client<'_>) -> HmacSha256 {
    let issued = issued.to_string();
    mac_of(key, &[PASS_VERSION.as_bytes(), issued.as_bytes(), &client.address_bytes(), &client.user_agent])
}

/// A new token for `client`, issued at `now`.
pub(crate) fn issue(keys: &ChallengeKeys, now: i64, difficulty: u8, client: &Client<'_>) -> String {
    let mac = mac(keys.signing(), now, difficulty, client).finalize().into_bytes();
    format!("{VERSION}.{now}.{difficulty}.{}", URL_SAFE_NO_PAD.encode(&mac[..MAC_LEN]))
}

/// A new pass for `client`, issued at `now`.
pub(crate) fn issue_pass(keys: &ChallengeKeys, now: i64, client: &Client<'_>) -> String {
    let mac = pass_mac(keys.signing(), now, client).finalize().into_bytes();
    format!("{PASS_VERSION}.{now}.{}", URL_SAFE_NO_PAD.encode(&mac[..MAC_LEN]))
}

/// Why a value does not verify (for the debug log).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rejected {
    /// Not `<token>.<nonce>` with a token of this version, nor a pass.
    Malformed,
    /// The mac is wrong: another client, another key, or a changed token.
    Forged,
    /// Older than the lifetime, or issued in the future.
    Expired,
    /// The proof of work has fewer leading zero bits than the token asks.
    NoWork,
}

impl Rejected {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Rejected::Malformed => "not a solved challenge token",
            Rejected::Forged => "the token was not issued to this client",
            Rejected::Expired => "the token expired",
            Rejected::NoWork => "the proof of work is missing",
        }
    }
}

/// A token's fields: `1.<issued>.<difficulty>.<mac>`.
struct Token {
    issued: i64,
    difficulty: u8,
    mac: Vec<u8>,
}

/// The fields of the token `text`, written as [`issue`] writes them.
fn parse_token(text: &str) -> Result<Token, Rejected> {
    let mut fields = text.split('.');
    let (Some(VERSION), Some(issued), Some(difficulty), Some(mac), None) =
        (fields.next(), fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(Rejected::Malformed);
    };
    // The numbers as `issue` writes them, and nothing else: the mac is
    // computed on the value, not on the text.
    if !is_canonical_number(issued) || !is_canonical_number(difficulty) {
        return Err(Rejected::Malformed);
    }
    let issued: i64 = issued.parse().map_err(|_| Rejected::Malformed)?;
    let difficulty: u8 = difficulty.parse().map_err(|_| Rejected::Malformed)?;
    let mac = decode_mac(mac)?;
    if difficulty > MAX_DIFFICULTY {
        return Err(Rejected::Malformed);
    }
    Ok(Token { issued, difficulty, mac })
}

fn decode_mac(text: &str) -> Result<Vec<u8>, Rejected> {
    match URL_SAFE_NO_PAD.decode(text) {
        Ok(mac) if mac.len() == MAC_LEN => Ok(mac),
        _ => Err(Rejected::Malformed),
    }
}

/// Whether `claimed` is the mac `mac_under` computes under one of `keys`
/// (in constant time), and `issued` is not older than `lifetime` at `now`.
fn check_signed(
    keys: &ChallengeKeys,
    now: i64,
    lifetime: u32,
    issued: i64,
    claimed: &[u8],
    mac_under: impl Fn(&HmacSha256) -> HmacSha256,
) -> Result<(), Rejected> {
    if !keys.keys.iter().any(|key| mac_under(key).verify_truncated_left(claimed).is_ok()) {
        return Err(Rejected::Forged);
    }
    if issued > now.saturating_add(CLOCK_SKEW) || now.saturating_sub(issued) > i64::from(lifetime) {
        return Err(Rejected::Expired);
    }
    Ok(())
}

/// Checks `value` (`<token>.<nonce>`, or a pass) for `client` at `now`:
/// the level of the challenge it passed.
pub(crate) fn verify(
    keys: &ChallengeKeys,
    now: i64,
    lifetime: u32,
    client: &Client<'_>,
    value: &[u8],
) -> Result<Level, Rejected> {
    let text = std::str::from_utf8(value).map_err(|_| Rejected::Malformed)?;
    if let Some(pass) = text.strip_prefix(PASS_VERSION).and_then(|rest| rest.strip_prefix('.')) {
        return verify_pass(keys, now, lifetime, client, pass).map(|()| Level::Interactive);
    }
    let Some((token, nonce)) = text.rsplit_once('.') else {
        return Err(Rejected::Malformed);
    };
    if nonce.is_empty() || nonce.len() > MAX_NONCE_LEN || !nonce.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(Rejected::Malformed);
    }
    let token = parse_token(token)?;
    check_signed(keys, now, lifetime, token.issued, &token.mac, |key| {
        mac(key, token.issued, token.difficulty, client)
    })?;
    if leading_zero_bits(&Sha256::digest(value)) < u32::from(token.difficulty) {
        return Err(Rejected::NoWork);
    }
    Ok(Level::ProofOfWork)
}

/// Checks a pass, without its version: `<issued>.<mac>`.
fn verify_pass(keys: &ChallengeKeys, now: i64, lifetime: u32, client: &Client<'_>, pass: &str) -> Result<(), Rejected> {
    let Some((issued, mac_text)) = pass.split_once('.') else {
        return Err(Rejected::Malformed);
    };
    if !is_canonical_number(issued) {
        return Err(Rejected::Malformed);
    }
    let issued: i64 = issued.parse().map_err(|_| Rejected::Malformed)?;
    let claimed = decode_mac(mac_text)?;
    check_signed(keys, now, lifetime, issued, &claimed, |key| pass_mac(key, issued, client))
}

/// Checks a token as it was issued, not solved (`1.<issued>.<difficulty>.<mac>`),
/// for `client` at `now`: the page of a challenge provider sends it back
/// with the provider's answer.
pub(crate) fn verify_token(
    keys: &ChallengeKeys,
    now: i64,
    lifetime: u32,
    client: &Client<'_>,
    token: &[u8],
) -> Result<(), Rejected> {
    let text = std::str::from_utf8(token).map_err(|_| Rejected::Malformed)?;
    let token = parse_token(text)?;
    check_signed(keys, now, lifetime, token.issued, &token.mac, |key| mac(key, token.issued, token.difficulty, client))
}

/// Digits without a leading zero (but `0`).
fn is_canonical_number(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 19
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
}

/// The number of zero bits at the start of `hash`.
pub(crate) fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut bits = 0;
    for &byte in hash {
        if byte != 0 {
            return bits + byte.leading_zeros();
        }
        bits += 8;
    }
    bits
}
