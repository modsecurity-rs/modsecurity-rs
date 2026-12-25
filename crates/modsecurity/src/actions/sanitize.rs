//! The `sanitize*` actions (also spelled `sanitise*`, as ModSecurity v2
//! accepts both): they hide values in the audit log. Rules still see
//! every value; the transaction only remembers what to hide, and the
//! audit log hides it when it writes the entry (see
//! `crate::transaction::sanitize`).
//!
//! - `sanitizeArg:name`: the arguments `name`;
//! - `sanitizeRequestHeader:name`, `sanitizeResponseHeader:name`: the
//!   headers `name`;
//! - `sanitizeMatched`: the variables the rule matched, when they are
//!   arguments, request or response headers, or cookies (the names of one
//!   of these, `ARGS_NAMES`, stand for their values);
//! - `sanitizeMatchedBytes[:start/end]`: in those variables, what the
//!   operator matched, but its first `start` and last `end` bytes (none
//!   when not given); the whole variable when the operator does not say
//!   what it matched.
//!
//! The messages of the rules the logs write hide the same values.

use crate::transaction::{Extent, Place, Transaction};

/// A `sanitize*` action: what it hides.
#[derive(Debug)]
pub enum Sanitize {
    /// `sanitizeArg:name`: the arguments `name`.
    Arg(Vec<u8>),
    /// `sanitizeRequestHeader:name`.
    RequestHeader(Vec<u8>),
    /// `sanitizeResponseHeader:name`.
    ResponseHeader(Vec<u8>),
    /// `sanitizeMatched`: the variables the rule matched.
    Matched,
    /// `sanitizeMatchedBytes[:start/end]`: what the rule matched in them,
    /// but the first `keep_start` and the last `keep_end` bytes of it
    /// (nothing is kept when they are not given).
    MatchedBytes { keep_start: usize, keep_end: usize },
}

impl Sanitize {
    /// The name of the action.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Sanitize::Arg(_) => "sanitizeArg",
            Sanitize::RequestHeader(_) => "sanitizeRequestHeader",
            Sanitize::ResponseHeader(_) => "sanitizeResponseHeader",
            Sanitize::Matched => "sanitizeMatched",
            Sanitize::MatchedBytes { .. } => "sanitizeMatchedBytes",
        }
    }

    /// Runs it for a rule that matched in `t`.
    pub(crate) fn run(&self, t: &mut Transaction<'_>) {
        match self {
            Sanitize::Arg(name) => hide(t, Place::Argument, name, Extent::Whole),
            Sanitize::RequestHeader(name) => hide(t, Place::RequestHeader, name, Extent::Whole),
            Sanitize::ResponseHeader(name) => hide(t, Place::ResponseHeader, name, Extent::Whole),
            Sanitize::Matched | Sanitize::MatchedBytes { .. } => self.hide_matched(t),
        }
    }

    /// Hides the variables the rule (with the rules of its chain) matched,
    /// as `MATCHED_VARS` has them: the variable (`ARGS:a`) and its value
    /// after the transformations.
    fn hide_matched(&self, t: &mut Transaction<'_>) {
        let matched: Vec<_> = t.vars.matches.iter().map(|(name, value, _)| (name.to_vec(), value.to_vec())).collect();
        for (key, value) in matched {
            let (collection, name) = key.split_at(key.iter().position(|&c| c == b':').unwrap_or(key.len()));
            let name = name.get(1..).unwrap_or_default();
            let Some(place) = Place::of_collection(collection) else {
                crate::debug_log!(t, 4, "{}: the audit log cannot hide {}", self.name(), String::from_utf8_lossy(&key));
                continue;
            };
            let &Sanitize::MatchedBytes { keep_start, keep_end } = self else {
                hide(t, place, name, Extent::Whole);
                t.outcome.sanitize.hide_in_messages(&value);
                continue;
            };
            // What the operators of the chain matched in the variable, when
            // they say it.
            let bytes_of = |(k, bytes): &(Vec<u8>, Vec<u8>)| (*k == key).then(|| bytes.clone());
            let matched: Vec<_> = t.eval.matched_bytes.iter().filter_map(bytes_of).collect();
            if matched.is_empty() {
                hide(t, place, name, Extent::Whole);
                t.outcome.sanitize.hide_in_messages(&value);
            }
            for bytes in matched {
                hide(t, place, name, Extent::Bytes { bytes, keep_start, keep_end });
            }
        }
    }
}

/// The audit log hides `extent` of the values named `name` at `place`.
fn hide(t: &mut Transaction<'_>, place: Place, name: &[u8], extent: Extent) {
    crate::debug_log!(t, 9, "The audit log hides the {} {}", place.describe(), String::from_utf8_lossy(name));
    t.outcome.sanitize.hide(place, name, extent);
}
