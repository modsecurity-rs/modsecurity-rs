//! The operators of ModSecurity rules, which ask whether a value matches:
//! regular expressions ([`Rx`]), phrases ([`Pm`]), text and number
//! comparisons ([`Text`], [`Compare`]), SQL injection and XSS
//! ([`DetectSQLi`], [`DetectXSS`]), addresses ([`IpMatch`]), encodings,
//! card numbers, ...
//!
//! An operator is built from its [`Param`]. That compiles or loads what the
//! parameter names (files and URLs through [`Resources`]) and fails with a
//! message when it cannot: an operator that exists is ready to be asked
//! whether values match. What it may do while matching is the [`Context`]
//! it is given: read its parameter for the transaction at hand, record
//! captures and match positions, write to the debug log. Nothing here
//! knows about rules, transactions or how a rule names its operator: that
//! is for who implements [`Context`] and [`Resources`].

#![forbid(unsafe_code)]

use std::borrow::Cow;

pub use modsecurity_debug::DebugSink;
pub(crate) use modsecurity_debug::ms_dbg;

mod candidates;
mod compare;
mod detect_sqli;
mod detect_xss;
mod fuzzy_hash;
pub mod geo_lookup;
mod ip_match;
mod ip_set;
pub mod libinjection_adapter;
mod no_match;
mod pm;
#[cfg(unix)]
mod rbl;
mod rx;
#[cfg(test)]
mod tests;
mod text;
mod unconditional_match;
mod validate_byte_range;
mod validate_url_encoding;
mod validate_utf8_encoding;
mod validate_xml;
mod verify_cc;
mod verify_cpf;
mod verify_number;
mod verify_ssn;
mod verify_svnr;

pub use compare::{Compare, Comparison};
pub use detect_sqli::DetectSQLi;
pub use detect_xss::DetectXSS;
pub use fuzzy_hash::FuzzyHash;
pub use geo_lookup::GeoLookup;
pub use ip_match::IpMatch;
pub use no_match::NoMatch;
pub use pm::Pm;
#[cfg(unix)]
pub use rbl::Rbl;
pub use rx::Rx;
pub use text::{Text, TextMatch};
pub use unconditional_match::UnconditionalMatch;
pub use validate_byte_range::ValidateByteRange;
pub use validate_url_encoding::ValidateUrlEncoding;
pub use validate_utf8_encoding::ValidateUtf8Encoding;
pub use validate_xml::{ValidateDTD, ValidateSchema};
pub use verify_number::{Number, VerifyNumber};

/// The parameter of an operator (`@op parameter`), as the operator keeps
/// it: the text without its macros, and whether it has any. When it does
/// (`%{TX.x}`), the operator gets the parameter expanded for each
/// transaction from its [`Context`].
#[derive(Debug, Default)]
pub struct Param {
    /// The parameter expanded without a transaction (macros left out):
    /// what operators compile or load when the rules are read.
    pub literal: Vec<u8>,
    has_macros: bool,
    /// Whether the match message shows the parameter expanded for the
    /// transaction or the literal.
    expanded_in_message: bool,
}

impl Param {
    /// A parameter whose text without macros is `literal`.
    pub fn new(literal: Vec<u8>, has_macros: bool) -> Self {
        Param { literal, has_macros, expanded_in_message: false }
    }

    /// A parameter without macros.
    pub fn from_text(text: &str) -> Self {
        Param::new(text.as_bytes().to_vec(), false)
    }

    /// The same parameter, shown in match messages with its macros
    /// expanded.
    pub fn expanded_in_message(self) -> Self {
        Param { expanded_in_message: true, ..self }
    }

    pub fn contains_macro(&self) -> bool {
        self.has_macros
    }

    /// Whether match messages show the parameter with its macros expanded.
    pub fn is_expanded_in_message(&self) -> bool {
        self.expanded_in_message
    }

    /// The literal as text, for operators whose parameter is a file name
    /// or similar.
    pub fn literal_lossy(&self) -> String {
        String::from_utf8_lossy(&self.literal).into_owned()
    }
}

/// What an operator may do while it evaluates a value.
pub trait Context: DebugSink {
    /// `param` with its macros expanded for this transaction, borrowed
    /// when it has none.
    fn param<'p>(&self, param: &'p Param) -> Cow<'p, [u8]>;

    /// Whether the rule has the `capture` action.
    fn captures(&self) -> bool;

    /// Stores a captured value as `TX:<group>` (`TX:0` ... `TX:9`); for
    /// rules that capture ([`Self::captures`]).
    fn set_capture(&mut self, group: usize, value: &[u8]);

    /// Records the position of a match in the input.
    fn offset(&mut self, offset: usize, len: usize);

    /// The database of `SecGeoLookupDb`, for `@geoLookup`; `None` when
    /// there is none.
    fn geo_db(&self) -> Option<std::sync::Arc<geo_lookup::GeoDb>>;

    /// The database of `SecAsnLookupDb`, for `@geoLookup`; `None` when
    /// there is none.
    fn asn_db(&self) -> Option<std::sync::Arc<geo_lookup::GeoDb>>;

    /// Sets `GEO:<name>`, for `@geoLookup`.
    fn set_geo(&mut self, name: &[u8], value: &[u8]);

    /// `SecPcreMatchLimit` (`None` when not set, or 0: PCRE2's own).
    fn pcre_match_limit(&self) -> Option<std::num::NonZeroU32>;

    /// Reports a regular expression that failed to compile.
    fn regex_compile_error(&mut self, pattern: &str);

    /// Reports a failed regular expression search by `op_name` (`error`:
    /// the match limit it hit, or what else went wrong).
    fn regex_search_error(&mut self, pattern: &str, error: modsecurity_native::regex::MatchError, op_name: &str);

    /// `SecHttpBlKey` (empty when not set), for `@rbl`.
    fn httpbl_key(&self) -> &[u8];

    /// The document the XML request body processor parsed and whether it
    /// is well formed, for `@validateDTD` and
    /// `@validateSchema`; `None` without a document.
    fn xml_document(&self) -> Option<(&modsecurity_native::libxml2::Document, bool)>;
}

/// Where a resource named in a configuration was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLookup {
    /// The path to open, when the resource was found.
    pub path: Option<String>,
    /// `Looking at: '…', '…'`: the places tried, for error messages.
    pub looked_at: String,
}

/// How operators get the files and URLs their parameters name
/// (`@pmFromFile`, `@ipMatchFromFile`, `@fuzzyHash`, `@validateDTD`,
/// `@validateSchema`).
pub trait Resources {
    /// Looks for `resource` as given and relative to the configuration
    /// file `config`.
    fn find(&self, resource: &str, config: &str) -> ResourceLookup;

    /// The contents of the file at `path`, a path that [`Resources::find`]
    /// gave.
    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        std::fs::read(path)
    }

    /// Downloads `url` (`https://...`); the error is the message to
    /// report.
    fn download(&self, url: &str) -> Result<Vec<u8>, String>;
}

/// Whether a value matches.
pub trait Operator: Send + Sync + std::fmt::Debug {
    /// The operator name shown in match messages and the debug log (e.g.
    /// `Rx`).
    fn name(&self) -> &'static str;

    /// The parameter, for operators that take one.
    fn param(&self) -> Option<&Param> {
        None
    }

    /// Whether `input` matches (before the negation of `!@op`).
    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool;

    /// The result of the rule's operator: [`Operator::evaluate`] with the
    /// negation of `!@op` applied. Operators whose failures must not match
    /// even when negated override this.
    fn evaluate_negatable(&self, negated: bool, cx: &mut dyn Context, input: &[u8]) -> bool {
        self.evaluate(cx, input) != negated
    }

    /// Whether the operator is known not to match a plain value: one of
    /// ASCII letters and digits only (the empty value is one). A rule
    /// whose operator says so need not be given such a value.
    fn never_matches_plain(&self) -> bool {
        false
    }

    /// The text logged for a match of `value` in the variable `key`;
    /// `param` is the parameter as the message shows it.
    fn resolve_match_message(&self, param: &[u8], key: &[u8], value: &[u8]) -> Vec<u8> {
        let from_request = self.param().is_some_and(Param::is_expanded_in_message);
        match_message(self.name(), param, from_request, key, value)
    }
}

/// The usual match message of an operator called `name`, with its
/// parameter as the message shows it (`param`). What comes from the
/// request has its quotes escaped ([`escape_quotes`]), after it is cut to
/// its length, so that an escape is never cut: the variable, its value,
/// and a parameter with its macros expanded (`param_from_request`). A
/// parameter the rule wrote is as written.
///
/// [`escape_quotes`]: modsecurity_codec::chars::escape_quotes
pub fn match_message(name: &str, param: &[u8], param_from_request: bool, key: &[u8], value: &[u8]) -> Vec<u8> {
    use modsecurity_codec::chars::{escape_quotes, limit_to, to_hex_if_needed, to_hex_limited};
    let shown = limit_to(200, param);
    let mut ret = Vec::new();
    ret.extend_from_slice(b"Matched \"Operator `");
    ret.extend_from_slice(name.as_bytes());
    ret.extend_from_slice(b"' with parameter `");
    ret.extend_from_slice(if param_from_request { escape_quotes(&shown) } else { Cow::Borrowed(&shown[..]) }.as_ref());
    ret.extend_from_slice(b"' against variable `");
    ret.extend_from_slice(&escape_quotes(to_hex_if_needed(key, false).as_bytes()));
    ret.extend_from_slice(b"' (Value: `");
    ret.extend_from_slice(&escape_quotes(to_hex_limited(100, value, false).as_bytes()));
    ret.extend_from_slice(b"' )");
    ret
}
