//! The JavaScript challenge: a token the server signs, a proof of work the
//! browser does on it, and the check of the result. Nothing is stored on
//! the server.
//!
//! - `CHALLENGE_TOKEN` is a new token for the client of the transaction:
//!   `1.<issued>.<difficulty>.<mac>`, where `issued` is the time in
//!   seconds since the epoch, `difficulty` the number of leading zero bits
//!   the proof of work needs, and `mac` the first 16 bytes of
//!   HMAC-SHA256(key, the other fields, the client's address and its
//!   `User-Agent`), in base64url.
//! - The browser finds a `nonce` (any text of digits and letters) for which
//!   SHA-256(`<token>.<nonce>`) starts with `difficulty` zero bits, and
//!   sends `<token>.<nonce>` back (in a cookie).
//! - `@verifyChallenge` matches such a value when the mac is right for the
//!   client of the transaction (under any of the keys), the token is not
//!   older than `SecChallengeLifetime`, and the work is done.
//!
//! The address is the client's IPv4 address, or the /64 of its IPv6
//! address. A value copied to another client (another address or browser)
//! does not verify.

use std::net::IpAddr;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};

use crate::transaction::Transaction;

type HmacSha256 = hmac::Hmac<Sha256>;

/// The version of the token format, its first field.
const VERSION: &str = "1";
/// The bytes of the mac kept in the token (128 bits).
const MAC_LEN: usize = 16;
/// The shortest key `SecChallengeKey` accepts, in bytes.
pub(crate) const MIN_KEY_LEN: usize = 32;
/// The most leading zero bits a token may ask for.
pub(crate) const MAX_DIFFICULTY: u8 = 32;
/// `SecChallengeDifficulty` when not set: about 260,000 hashes on
/// average, a fraction of a second in a browser.
pub(crate) const DEFAULT_DIFFICULTY: u8 = 18;
/// `SecChallengeLifetime` when not set, in seconds.
pub(crate) const DEFAULT_LIFETIME: u32 = 3600;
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

/// The key used when no `SecChallengeKey` is given: random, made once per
/// process, when its first rule set is made ([`make_process_key`]). nginx
/// loads the rules before it starts its workers, so they share it, and it
/// lasts across reloads; a restart makes a new one (and every client is
/// challenged again).
static PROCESS_KEY: LazyLock<ChallengeKeys> = LazyLock::new(|| {
    let mut key = vec![0u8; MIN_KEY_LEN];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut key);
    ChallengeKeys::with(None, key)
});

/// Makes the process's own key now, if it is not made. A rule set calls
/// this when it is made, which is before a server starts the processes
/// that handle requests: made at the first request, each nginx worker
/// would have a key of its own, and a token solved for one would not
/// verify in another.
pub(crate) fn make_process_key() {
    LazyLock::force(&PROCESS_KEY);
}

/// What a token is bound to: the client's address (an IPv6 address by its
/// /64) and its `User-Agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Client<'a> {
    pub address: &'a str,
    pub user_agent: &'a [u8],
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

/// The mac of a token, before it is cut to [`MAC_LEN`].
fn mac(key: &HmacSha256, issued: i64, difficulty: u8, client: &Client<'_>) -> HmacSha256 {
    let mut mac = key.clone();
    // Each field with its length first: no two sets of fields give the
    // same input.
    let address = client.address_bytes();
    let issued = issued.to_string();
    let fields: [&[u8]; 5] = [VERSION.as_bytes(), issued.as_bytes(), &[difficulty], &address, client.user_agent];
    for field in fields {
        mac.update(&(field.len() as u32).to_be_bytes());
        mac.update(field);
    }
    mac
}

/// A new token for `client`, issued at `now`.
pub(crate) fn issue(keys: &ChallengeKeys, now: i64, difficulty: u8, client: &Client<'_>) -> String {
    let mac = mac(keys.signing(), now, difficulty, client).finalize().into_bytes();
    format!("{VERSION}.{now}.{difficulty}.{}", URL_SAFE_NO_PAD.encode(&mac[..MAC_LEN]))
}

/// Why a value does not verify (for the debug log).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rejected {
    /// Not `<token>.<nonce>` with a token of this version.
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

/// Checks `value` (`<token>.<nonce>`) for `client` at `now`.
pub(crate) fn verify(
    keys: &ChallengeKeys,
    now: i64,
    lifetime: u32,
    client: &Client<'_>,
    value: &[u8],
) -> Result<(), Rejected> {
    let text = std::str::from_utf8(value).map_err(|_| Rejected::Malformed)?;
    let mut fields = text.splitn(5, '.');
    let (Some(version), Some(issued), Some(difficulty), Some(mac_text), Some(nonce)) =
        (fields.next(), fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(Rejected::Malformed);
    };
    if version != VERSION
        || nonce.is_empty()
        || nonce.len() > MAX_NONCE_LEN
        || !nonce.bytes().all(|b| b.is_ascii_alphanumeric())
        // The numbers as `issue` writes them, and nothing else: the mac is
        // computed on the value, not on the text.
        || !is_canonical_number(issued)
        || !is_canonical_number(difficulty)
    {
        return Err(Rejected::Malformed);
    }
    let issued: i64 = issued.parse().map_err(|_| Rejected::Malformed)?;
    let difficulty: u8 = difficulty.parse().map_err(|_| Rejected::Malformed)?;
    let claimed = URL_SAFE_NO_PAD.decode(mac_text).map_err(|_| Rejected::Malformed)?;
    if difficulty > MAX_DIFFICULTY || claimed.len() != MAC_LEN {
        return Err(Rejected::Malformed);
    }
    // Constant-time comparison, under each key.
    if !keys.keys.iter().any(|key| mac(key, issued, difficulty, client).verify_truncated_left(&claimed).is_ok()) {
        return Err(Rejected::Forged);
    }
    if issued > now.saturating_add(CLOCK_SKEW) || now.saturating_sub(issued) > i64::from(lifetime) {
        return Err(Rejected::Expired);
    }
    if leading_zero_bits(&Sha256::digest(value)) < u32::from(difficulty) {
        return Err(Rejected::NoWork);
    }
    Ok(())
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

/// The client of `t`: `REMOTE_ADDR` and the first `User-Agent` header.
fn client_of<'t>(
    t: &'t Transaction<'_>,
    user_agent: &'t mut Vec<crate::variables::variable_value::VariableValue>,
) -> Client<'t> {
    t.vars.request_headers.resolve_key(b"user-agent", user_agent);
    Client { address: &t.http.client_ip_address, user_agent: user_agent.first().map_or(&[][..], |v| v.value()) }
}

/// The keys of the rules of `t`: `SecChallengeKey`, or the process's own.
fn keys_of<'a>(t: &'a Transaction<'_>) -> &'a ChallengeKeys {
    match &t.rules.properties.settings.challenge_keys {
        Some(keys) => keys,
        None => &PROCESS_KEY,
    }
}

/// `CHALLENGE_TOKEN`: a new token for the client of `t`.
pub(crate) fn token_for(t: &Transaction<'_>) -> String {
    let settings = &t.rules.properties.settings;
    let difficulty = settings.challenge_difficulty.unwrap_or(DEFAULT_DIFFICULTY);
    let mut user_agent = Vec::new();
    let client = client_of(t, &mut user_agent);
    issue(keys_of(t), crate::utils::system::now(), difficulty, &client)
}

/// `@verifyChallenge`: whether `value` is a token solved by the client of
/// `t`, not expired.
pub(crate) fn verify_for(t: &Transaction<'_>, value: &[u8]) -> Result<(), Rejected> {
    let lifetime = t.rules.properties.settings.challenge_lifetime.unwrap_or(DEFAULT_LIFETIME);
    let mut user_agent = Vec::new();
    let client = client_of(t, &mut user_agent);
    verify(keys_of(t), crate::utils::system::now(), lifetime, &client, value)
}

/// Reads a `SecChallengeKey` file: its bytes without the line end, at
/// least [`MIN_KEY_LEN`] of them.
pub(crate) fn read_key(file: &str) -> Result<Vec<u8>, String> {
    let mut key = std::fs::read(file).map_err(|e| format!("Failed to read the challenge key {file}: {e}"))?;
    while key.last().is_some_and(|b| b.is_ascii_whitespace()) {
        key.pop();
    }
    if key.len() < MIN_KEY_LEN {
        return Err(format!(
            "The challenge key {file} is too short: {} bytes, at least {MIN_KEY_LEN} are needed \
             (`openssl rand -hex 32` makes one)",
            key.len()
        ));
    }
    Ok(key)
}

#[cfg(test)]
mod tests;
