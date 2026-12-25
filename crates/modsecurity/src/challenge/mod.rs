//! The JavaScript challenge: the `challenge` action, `CHALLENGE_TOKEN`
//! and `@verifyChallenge`, for the client of a transaction. What a token
//! and a pass are, and how they are checked, is in [`token`]; nothing is
//! stored on the server.
//!
//! A solved token is a proof of work, a pass (which the server gives a
//! client that a challenge provider vouched for: [`provider`]) an
//! interactive challenge ([`Level`]): the `challenge` action can ask for
//! either, and a pass does for both.

use std::sync::LazyLock;

use crate::transaction::Transaction;

pub mod provider;
pub(crate) mod token;

pub use modsecurity_seclang::values::Level;
pub use token::ChallengeKeys;
pub(crate) use token::MAX_DIFFICULTY;
use token::{Client, MIN_KEY_LEN, Rejected, issue, issue_pass, verify, verify_token};

/// `SecChallengeDifficulty` when not set: about 260,000 hashes on
/// average, a fraction of a second in a browser.
pub(crate) const DEFAULT_DIFFICULTY: u8 = 18;
/// `SecChallengeLifetime` when not set, in seconds.
pub(crate) const DEFAULT_LIFETIME: u32 = 3600;
/// The key used when no `SecChallengeKey` is given: random, made once per
/// process, when its first rule set is made ([`make_process_key`]). nginx
/// loads the rules before it starts its workers, so they share it, and it
/// lasts across reloads; a restart makes a new one (and every client is
/// challenged again).
pub(crate) static PROCESS_KEY: LazyLock<ChallengeKeys> = LazyLock::new(|| {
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

/// The client of `t`: `REMOTE_ADDR` and the `User-Agent` header (the last
/// one of a request with several).
fn client_of<'t>(t: &'t Transaction<'_>) -> Client<'t> {
    let user_agent = t.vars.request_headers.last(b"user-agent").unwrap_or_default().to_vec();
    Client { address: &t.http.client_ip_address, user_agent }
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
    issue(keys_of(t), crate::utils::system::now(), difficulty, &client_of(t))
}

/// `@verifyChallenge`: whether `value` is a token solved by the client of
/// `t`, or a pass issued to it, not expired: the level it passed.
pub(crate) fn verify_for(t: &Transaction<'_>, value: &[u8]) -> Result<Level, Rejected> {
    verify(keys_of(t), crate::utils::system::now(), t.challenge_lifetime(), &client_of(t), value)
}

/// The cookie a client keeps its solved challenge or its pass in.
const PASS_COOKIE: &[u8] = b"msc_pass";

/// What the `challenge` action does with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Challenged {
    /// The client passed a challenge of the level asked for (or more): the
    /// request goes on.
    Passed,
    /// A page load without it: the challenge page, with this new token,
    /// for a challenge of this level.
    Page(String, Level),
    /// Anything else without it: denied.
    Denied,
}

/// The `challenge` action, asking for `asked` (the level the connector
/// offers when `None`), on the request of `t`: a client that passed a
/// challenge of that level or more (the cookie `msc_pass`, as
/// `@verifyChallenge` checks it) goes on; a page load (`GET` or `HEAD`
/// with `Sec-Fetch-Mode: navigate`, or an `Accept` with `text/html`) gets
/// the challenge page; anything else is denied, or goes on when
/// `TX:challenge_other_requests` is `pass` (a page cannot be shown to an
/// image, a script, a `fetch()` or a form `POST`).
pub(crate) fn challenge(t: &mut Transaction<'_>, asked: Option<Level>) -> Challenged {
    let level = level_of(t, asked);
    if lets_through(t, level) {
        Challenged::Passed
    } else if is_page_load(t) {
        crate::debug_log!(
            *t,
            4,
            "Challenge: a page load without a challenge passed: the challenge page ({})",
            level.name()
        );
        Challenged::Page(token_for(t), level)
    } else {
        crate::debug_log!(*t, 4, "Challenge: not a page load, without a challenge passed: denied");
        Challenged::Denied
    }
}

/// The level a `challenge` asking for `asked` asks for: without one, an
/// interactive challenge when the connector offers one, else a proof of
/// work. An interactive challenge the connector does not offer cannot be
/// passed: the server log says so (at most once a minute).
pub(crate) fn level_of(t: &Transaction<'_>, asked: Option<Level>) -> Level {
    let offered = if t.challenge.interactive_offered { Level::Interactive } else { Level::ProofOfWork };
    let level = asked.unwrap_or(offered);
    if level > offered {
        crate::debug_log!(*t, 1, "Challenge: an interactive challenge, and the connector offers none");
        t.ms.report_challenge_not_offered(t.log_callback_data.as_deref());
    }
    level
}

/// Whether a `challenge` asking for `level` lets the request of `t` go on:
/// the client passed a challenge of that level or more, or the request is
/// not a page load and `TX:challenge_other_requests` is `pass`.
pub(crate) fn lets_through(t: &mut Transaction<'_>, level: Level) -> bool {
    match passed(t) {
        Some(passed) if passed >= level => {
            crate::debug_log!(*t, 4, "Challenge: the client passed a challenge ({})", passed.name());
            return true;
        }
        Some(passed) => crate::debug_log!(
            *t,
            4,
            "Challenge: the client passed a challenge ({}), and this one asks for more ({})",
            passed.name(),
            level.name()
        ),
        None => {}
    }
    if !is_page_load(t) && t.tx.get(b"challenge_other_requests").is_some_and(|v| v == b"pass") {
        crate::debug_log!(*t, 4, "Challenge: not a page load, and TX:challenge_other_requests is pass");
        return true;
    }
    false
}

/// The highest level of the challenges the client of `t` passed (a solved
/// token or a pass of its own in the cookie `msc_pass`, not expired), if
/// any. Checked once per transaction: every `challenge` of its rules asks.
fn passed(t: &mut Transaction<'_>) -> Option<Level> {
    if let Some(passed) = t.challenge.passed {
        return passed;
    }
    let cookies = t.vars.request_cookies.get_all(PASS_COOKIE);
    let passed = cookies
        .filter_map(|cookie| match verify_for(t, cookie.value()) {
            Ok(level) => Some(level),
            Err(rejected) => {
                crate::debug_log!(*t, 4, "Challenge: the cookie msc_pass does not verify: {}", rejected.reason());
                None
            }
        })
        .max();
    t.challenge.passed = Some(passed);
    passed
}

/// Whether the request of `t` loads a page: `GET` or `HEAD`, by a browser
/// that navigates (`Sec-Fetch-Mode: navigate`) or that takes HTML
/// (`Accept` with `text/html`; a browser without `Sec-Fetch-*`).
fn is_page_load(t: &Transaction<'_>) -> bool {
    if !matches!(t.vars.request_method.value(), b"GET" | b"HEAD") {
        return false;
    }
    let headers = &t.vars.request_headers;
    headers.get_all(b"sec-fetch-mode").any(|mode| mode.value() == b"navigate")
        || headers.get_all(b"accept").any(|v| v.value().windows(b"text/html".len()).any(|w| w == b"text/html"))
}

/// The challenge of a transaction: what the connector offers, and what
/// the client passed.
#[derive(Debug, Default)]
pub(crate) struct ChallengeState {
    /// Whether the connector can show an interactive challenge (it has a
    /// challenge provider): [`Transaction::offer_interactive_challenge`].
    interactive_offered: bool,
    /// The highest level the client passed, once checked.
    passed: Option<Option<Level>>,
}

/// The challenge for connectors that let a challenge provider vouch for a
/// client (see [`provider`]).
impl Transaction<'_> {
    /// Whether `token` is a challenge token (`CHALLENGE_TOKEN`, as issued,
    /// not solved) of the client of this transaction, not older than
    /// `SecChallengeLifetime`: the page of a challenge provider sends it
    /// back with the provider's answer. The error says why not.
    ///
    /// The client is `REMOTE_ADDR` and the `User-Agent` header: call it
    /// once the request headers are processed.
    pub fn verify_challenge_token(&self, token: &[u8]) -> Result<(), &'static str> {
        let client = client_of(self);
        verify_token(keys_of(self), crate::utils::system::now(), self.challenge_lifetime(), &client, token).map_err(
            |rejected| match rejected {
                Rejected::Malformed => "not a challenge token",
                rejected => rejected.reason(),
            },
        )
    }

    /// A new pass for the client of this transaction: a value of the
    /// cookie `msc_pass` that `@verifyChallenge` matches for
    /// `SecChallengeLifetime`. For a client that a challenge provider
    /// vouched for; it costs the client no proof of work.
    pub fn issue_challenge_pass(&self) -> String {
        issue_pass(keys_of(self), crate::utils::system::now(), &client_of(self))
    }

    /// Says that the connector can show an interactive challenge (a
    /// challenge provider's widget, whose answer it checks and then gives
    /// the client a pass with [`Self::issue_challenge_pass`]). A
    /// `challenge` action that names no level then asks for one, and
    /// `challenge:interactive` can be passed. Call it before the request
    /// headers are processed.
    pub fn offer_interactive_challenge(&mut self) {
        self.challenge.interactive_offered = true;
    }

    /// How long a solved challenge or a pass lasts, in seconds
    /// (`SecChallengeLifetime`).
    pub fn challenge_lifetime(&self) -> u32 {
        self.rules.properties.settings.challenge_lifetime.unwrap_or(DEFAULT_LIFETIME)
    }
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
