//! What the values of actions and of directives say: the choices of words
//! of the language and its lists of rules.

use std::ops::RangeInclusive;

/// The number `text` writes: decimal digits only, which fit `T`.
pub fn number<T: std::str::FromStr>(text: &str) -> Option<T> {
    let digits = !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit());
    text.parse().ok().filter(|_| digits)
}

/// The value of the pair whose word is `word`, in any case.
fn choice<T: Copy>(word: &str, choices: &[(&str, T)]) -> Option<T> {
    choices.iter().find(|(w, _)| w.eq_ignore_ascii_case(word)).map(|&(_, value)| value)
}

/// `On` or `Off`.
pub(crate) fn on_off(word: &str) -> Option<bool> {
    choice(word, &[("On", true), ("Off", false)])
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// The id of a rule (`id:N`).
pub type Id = u64;

/// The id written as `text`: decimal digits only.
pub fn id(text: &str) -> Option<Id> {
    number(text)
}

/// The ids of a list as `SecRuleRemoveById` and `ctl:ruleRemoveById` take
/// it: ids and ranges (`first-last`) separated by spaces, each possibly in
/// quotes. A single id is a range of one.
pub fn ids(list: &str) -> Result<Vec<RangeInclusive<Id>>, String> {
    let mut ranges = Vec::new();
    for item in list.split(' ').map(unquoted).filter(|item| !item.is_empty()) {
        let bound = |text: &str| id(text).ok_or_else(|| format!("Not a number: {text}"));
        let range = match item.split_once('-') {
            None => id(item).map(|id| id..=id).ok_or_else(|| format!("Not a number or range: {item}"))?,
            Some((first, last)) => bound(first)?..=bound(last)?,
        };
        if range.is_empty() {
            return Err(format!("Invalid range: {item}"));
        }
        ranges.push(range);
    }
    if ranges.is_empty() {
        return Err(format!("Not a number or range: {list}"));
    }
    Ok(ranges)
}

/// An item of a list without the quotes it is written in: double quotes,
/// then single quotes inside them (`"'7'"` is `7`).
fn unquoted(item: &str) -> &str {
    fn inside(item: &str, quote: char) -> &str {
        item.strip_prefix(quote).and_then(|inner| inner.strip_suffix(quote)).unwrap_or(item)
    }
    inside(inside(item, '"'), '\'')
}

/// A phase of a transaction: a stage of an HTTP exchange at which the
/// rules of that phase (`phase:2`) inspect what is known so far. They
/// are in the order they happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// `0`: the connection is established, nothing of the request is
    /// read.
    Connection,
    /// `1`: the server has the request line and the request headers.
    RequestHeaders,
    /// `2` or `request`: the request body.
    RequestBody,
    /// `3`: just before the response headers are delivered.
    ResponseHeaders,
    /// `4` or `response`: the response body.
    ResponseBody,
    /// `5` or `logging`: no disruptive action can happen here.
    Logging,
}

impl Phase {
    /// Every phase, in order.
    pub const ALL: [Phase; 6] = [
        Phase::Connection,
        Phase::RequestHeaders,
        Phase::RequestBody,
        Phase::ResponseHeaders,
        Phase::ResponseBody,
        Phase::Logging,
    ];

    /// The number rules and logs know the phase by (`phase:2`), which is
    /// its position in [`Phase::ALL`].
    pub fn number(self) -> u8 {
        self as u8
    }

    /// The position of the phase in a table of one entry per phase.
    pub fn index(self) -> usize {
        self as usize
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        let phases = [
            ("0", Phase::Connection),
            ("1", Phase::RequestHeaders),
            ("2", Phase::RequestBody),
            ("request", Phase::RequestBody),
            ("3", Phase::ResponseHeaders),
            ("4", Phase::ResponseBody),
            ("response", Phase::ResponseBody),
            ("5", Phase::Logging),
            ("logging", Phase::Logging),
        ];
        choice(name, &phases)
    }
}

/// The number of a severity: 0 (`EMERGENCY`) to 7 (`DEBUG`), by its name
/// or as it is.
pub(crate) fn severity(text: &str) -> Option<u8> {
    const NAMES: [&str; 8] = ["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"];
    let named = NAMES.iter().zip(0..).find(|(name, _)| name.eq_ignore_ascii_case(text));
    named.map(|(_, severity)| severity).or_else(|| number(text))
}

/// One of the persistent collections, as rules name them (`setvar:ip.x`,
/// `initcol:global=...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Persistent {
    Global,
    Ip,
    Resource,
    Session,
    User,
}

impl Persistent {
    /// Every one, in the order of the enum: `ALL[c as usize]` is `c`.
    pub const ALL: [Persistent; 5] =
        [Persistent::Global, Persistent::Ip, Persistent::Resource, Persistent::Session, Persistent::User];

    /// The collection named `name` (`ip`, `IP`, ..., in any case).
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| name.eq_ignore_ascii_case(c.name()))
    }

    /// The collection name (`IP`, ...).
    pub fn name(self) -> &'static str {
        match self {
            Persistent::Global => "GLOBAL",
            Persistent::Ip => "IP",
            Persistent::Resource => "RESOURCE",
            Persistent::Session => "SESSION",
            Persistent::User => "USER",
        }
    }
}

/// `SecParseXmlIntoArgs` and `ctl:parseXmlIntoArgs`: whether the text and
/// the attributes of an XML body become arguments, and whether the
/// document is still built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlIntoArgs {
    On,
    Off,
    /// The arguments without the document.
    OnlyArgs,
}

impl XmlIntoArgs {
    /// The setting written `name` (`On`, `Off`, `OnlyArgs`, in any case).
    pub fn from_name(name: &str) -> Option<Self> {
        choice(name, &[("On", Self::On), ("Off", Self::Off), ("OnlyArgs", Self::OnlyArgs)])
    }

    /// How the debug log shows the setting.
    pub fn in_debug_log(self) -> &'static str {
        match self {
            XmlIntoArgs::On => "True",
            XmlIntoArgs::Off => "False",
            XmlIntoArgs::OnlyArgs => "OnlyArgs",
        }
    }
}

/// A collection whose variables rules set (`setvar`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collection {
    Tx,
    Persistent(Persistent),
}

impl Collection {
    /// The collection named `name` (`tx`, `ip`, ..., in any case).
    pub fn from_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("tx") {
            return Some(Collection::Tx);
        }
        Persistent::from_name(name).map(Collection::Persistent)
    }
}

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

/// The state of the rule engine (`SecRuleEngine`, `ctl:ruleEngine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleEngine {
    /// `Off`: rules are not evaluated.
    Disabled,
    /// `On`: rules are evaluated and their disruptive actions take effect.
    Enabled,
    /// `DetectionOnly`: rules are evaluated, but no disruptive action takes
    /// effect.
    DetectionOnly,
}

impl RuleEngine {
    pub fn from_name(name: &str) -> Option<Self> {
        let states = [("On", Self::Enabled), ("Off", Self::Disabled), ("DetectionOnly", Self::DetectionOnly)];
        choice(name, &states)
    }
}

/// `SecAuditEngine` and `ctl:auditEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEngine {
    // The debug log prints these numbers.
    On = 1,
    Off = 2,
    RelevantOnly = 3,
}

impl AuditEngine {
    pub fn from_name(name: &str) -> Option<Self> {
        choice(name, &[("On", Self::On), ("Off", Self::Off), ("RelevantOnly", Self::RelevantOnly)])
    }
}

/// What reads a request body: `ctl:requestBodyProcessor` names JSON, XML
/// or URL-encoded; the `Content-Type` of a request chooses multipart or
/// URL-encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyProcessor {
    Json,
    Xml,
    /// `application/x-www-form-urlencoded`.
    UrlEncoded,
    /// `multipart/form-data`: not one `ctl:requestBodyProcessor` names.
    Multipart,
}

impl BodyProcessor {
    /// The processor `ctl:requestBodyProcessor` names.
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        choice(name, &[("JSON", Self::Json), ("XML", Self::Xml), ("URLENCODED", Self::UrlEncoded)])
    }

    /// The name in `REQBODY_PROCESSOR` (and in `ctl:requestBodyProcessor`).
    pub fn name(self) -> &'static str {
        match self {
            Self::UrlEncoded => "URLENCODED",
            Self::Multipart => "MULTIPART",
            Self::Json => "JSON",
            Self::Xml => "XML",
        }
    }
}

/// What `allow` lets through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allow {
    /// `allow:request`: the rest of the request phases.
    Request,
    /// `allow:phase`: the rest of the current phase.
    Phase,
    /// `allow`: everything but the logging phase.
    FromNowOn,
}

/// What a client did to pass a challenge, and what a `challenge` asks
/// for: an interactive challenge (a pass, from a challenge provider) does
/// for a proof of work too, not the other way round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// A proof of work: a solved token. Invisible to a person, and stops
    /// a client that runs no JavaScript.
    ProofOfWork,
    /// A challenge provider's widget: a pass.
    Interactive,
}

impl Level {
    /// Its name, in `challenge:<name>` and `TX:challenge_level`.
    pub fn name(self) -> &'static str {
        match self {
            Level::ProofOfWork => "pow",
            Level::Interactive => "interactive",
        }
    }

    /// The level `name` names (any case).
    pub fn from_name(name: &str) -> Option<Level> {
        [Level::ProofOfWork, Level::Interactive].into_iter().find(|level| level.name().eq_ignore_ascii_case(name))
    }
}

// ---------------------------------------------------------------------------
// The parts of an audit log entry
// ---------------------------------------------------------------------------

bitflags::bitflags! {
    /// The parts of an audit log entry (`SecAuditLogParts`). The bit
    /// values are fixed: the debug log shows a set of parts as that
    /// number.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Parts: i32 {
        /// The entry header (always written).
        const A = 2;
        /// Request headers.
        const B = 4;
        /// Request body.
        const C = 8;
        /// Intermediary response headers. Not implemented: the native
        /// format writes an empty section.
        const D = 16;
        /// Response body.
        const E = 32;
        /// Response headers.
        const F = 64;
        /// Actual response body. Not implemented: the native format writes
        /// an empty section.
        const G = 128;
        /// The trailer: the rule messages (and, in JSON, the producer).
        const H = 256;
        /// The request body without the files of a multipart body, in place
        /// of C. Not implemented: the native format writes an empty section.
        const I = 512;
        /// The files of a multipart body. Not implemented: the native format
        /// writes an empty section.
        const J = 1024;
        /// Every rule that matched. Not implemented: the native format
        /// writes an empty section.
        const K = 2048;
        /// The end of the entry (always written).
        const Z = 4096;
    }
}

impl Parts {
    /// The parts logged when `SecAuditLogParts` is not set.
    pub const DEFAULT: Parts = Parts::A.union(Parts::B).union(Parts::C).union(Parts::F).union(Parts::H).union(Parts::Z);

    /// Whether `c` is the letter of a part (in upper case, as
    /// `ctl:auditLogParts` takes them).
    pub fn is_letter(c: u8) -> bool {
        Self::from_name(char::from(c).encode_utf8(&mut [0; 4])).is_some()
    }

    /// The parts whose letter (either case) appears anywhere in `letters`;
    /// other bytes are ignored.
    pub fn from_letters(letters: &str) -> Parts {
        letters.chars().filter_map(|c| Self::from_name(c.to_ascii_uppercase().encode_utf8(&mut [0; 4]))).collect()
    }

    /// The letters of the parts, in order (`ABCFHZ`).
    pub fn letters(self) -> String {
        self.iter_names().map(|(letter, _)| letter).collect()
    }
}

/// `ctl:auditLogParts=+X` / `-X`: whether parts are added or removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartsChange {
    Add,
    Remove,
}

impl PartsChange {
    /// `parts` after this change of `changed` (`ctl:auditLogParts=+E`,
    /// `=-FH`).
    pub fn apply(self, parts: Parts, changed: Parts) -> Parts {
        match self {
            PartsChange::Add => parts | changed,
            PartsChange::Remove => parts - changed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id() {
        assert_eq!(id("942100"), Some(942100));
        assert_eq!(id("0"), Some(0));
        assert_eq!(id("007"), Some(7));
        // Every 64 bit integer is itself (C++ reads an id as a floating
        // point number: this one is refused there).
        assert_eq!(id("9007199254740993"), Some(9007199254740993));
        assert_eq!(id("18446744073709551615"), Some(u64::MAX));
        for text in ["", "+1", "-1", " 1", "1.0", "9.421e5", "0x10", "942100abc", "18446744073709551616"] {
            assert_eq!(id(text), None, "{text}");
        }
    }

    #[test]
    fn collections() {
        assert!(Persistent::ALL.iter().enumerate().all(|(i, &c)| c as usize == i));
        for name in ["ip", "IP", "Ip"] {
            assert_eq!(Collection::from_name(name), Some(Collection::Persistent(Persistent::Ip)));
        }
        assert_eq!(Collection::from_name("Session"), Some(Collection::Persistent(Persistent::Session)));
        assert_eq!(Collection::from_name("tx"), Some(Collection::Tx));
        assert_eq!(Persistent::from_name("tx"), None);
        for name in ["ips", "", "i"] {
            assert_eq!(Collection::from_name(name), None, "{name}");
        }
    }

    #[test]
    fn lists_of_ids() {
        assert_eq!(ids("1  '2' 10-20 \"3\""), Ok(vec![1..=1, 2..=2, 10..=20, 3..=3]));
        assert_eq!(ids("\"'4'\" \"\" '' 6"), Ok(vec![4..=4, 6..=6]));
        assert_eq!(ids("1 \"").unwrap_err(), "Not a number or range: \"");
        assert_eq!(ids("'1\"").unwrap_err(), "Not a number or range: '1\"");
        for (list, error) in [
            ("10-5", "Invalid range: 10-5"),
            ("x", "Not a number or range: x"),
            ("12abc", "Not a number or range: 12abc"),
            ("1-x", "Not a number: x"),
            ("x-2", "Not a number: x"),
            ("-5", "Not a number: "),
            ("", "Not a number or range: "),
            ("  ", "Not a number or range:   "),
            ("30 x", "Not a number or range: x"),
        ] {
            assert_eq!(ids(list).unwrap_err(), error, "{list:?}");
        }
    }

    #[test]
    fn phases() {
        assert_eq!(Phase::from_name("0"), Some(Phase::Connection));
        assert_eq!(Phase::from_name("1"), Some(Phase::RequestHeaders));
        assert_eq!(Phase::from_name("2"), Some(Phase::RequestBody));
        assert_eq!(Phase::from_name("3"), Some(Phase::ResponseHeaders));
        assert_eq!(Phase::from_name("4"), Some(Phase::ResponseBody));
        assert_eq!(Phase::from_name("5"), Some(Phase::Logging));
        assert_eq!(Phase::from_name("REQUEST"), Some(Phase::RequestBody));
        assert_eq!(Phase::from_name("response"), Some(Phase::ResponseBody));
        assert_eq!(Phase::from_name("logging"), Some(Phase::Logging));
        // Anything else is refused. (C++ accepts it: the rule is in no
        // phase and never runs.)
        for unknown in ["foo", "6", "02", "+2", "2 ", "2147483648", "18446744073709551618", ""] {
            assert_eq!(Phase::from_name(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn parts_of_the_audit_log() {
        let parts = Parts::A | Parts::B | Parts::F | Parts::H | Parts::Z;
        assert_eq!(Parts::from_letters("abZfh"), parts);
        assert_eq!(parts.letters(), "ABFHZ");
        // Every letter in the string counts, other bytes are ignored.
        assert_eq!(Parts::from_letters("x-K+jIgEdCa").letters(), "ACDEGIJK");
        assert_eq!(PartsChange::Add.apply(parts, Parts::E), parts | Parts::E);
        assert_eq!(PartsChange::Remove.apply(parts, Parts::B | Parts::E), Parts::A | Parts::F | Parts::H | Parts::Z);
        assert!(Parts::is_letter(b'K') && !Parts::is_letter(b'k') && !Parts::is_letter(b'L'));
    }
}
