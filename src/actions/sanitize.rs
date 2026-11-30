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

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::transaction::{Extent, Place};

/// What a `sanitize*` action hides.
#[derive(Debug)]
enum Hides {
    /// The values named `name` at a place.
    Named(Place, Vec<u8>),
    /// The variables the rule matched.
    Matched,
    /// What the rule matched in them, but the first `keep_start` and the
    /// last `keep_end` bytes of it.
    MatchedBytes { keep_start: usize, keep_end: usize },
}

#[derive(Debug)]
pub struct Sanitize {
    /// The action name, as written.
    name: String,
    hides: Hides,
}

impl Sanitize {
    /// `sanitizeArg:name` (`place` an argument), `sanitizeRequestHeader:name`
    /// or `sanitizeResponseHeader:name`: `written` is the action name as
    /// written, `name` what it names.
    pub(crate) fn named(written: &str, place: Place, name: &str) -> Self {
        Sanitize { name: written.to_string(), hides: Hides::Named(place, name.as_bytes().to_vec()) }
    }

    /// `sanitizeMatched`.
    pub(crate) fn matched(written: &str) -> Self {
        Sanitize { name: written.to_string(), hides: Hides::Matched }
    }

    /// `sanitizeMatchedBytes` (`payload` empty) or
    /// `sanitizeMatchedBytes:start/end`.
    pub(crate) fn matched_bytes(written: &str, payload: &str) -> Result<Self, String> {
        let (keep_start, keep_end) = match payload {
            "" => (0, 0),
            p => keep_counts(p).ok_or_else(|| format!("{written}: expecting start/end, got: {p}"))?,
        };
        Ok(Sanitize { name: written.to_string(), hides: Hides::MatchedBytes { keep_start, keep_end } })
    }

    /// Whether the rules of its chain must keep what their operators match.
    pub(crate) fn keeps_matched_bytes(&self) -> bool {
        matches!(self.hides, Hides::MatchedBytes { .. })
    }
}

/// The `start/end` of `sanitizeMatchedBytes`: two numbers.
pub(crate) fn keep_counts(payload: &str) -> Option<(usize, usize)> {
    let (start, end) = payload.split_once('/')?;
    let number = |n: &str| n.bytes().all(|c| c.is_ascii_digit()).then(|| n.parse().ok()).flatten();
    Some((number(start)?, number(end)?))
}

impl Action for Sanitize {
    fn name(&self) -> &str {
        &self.name
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        match &self.hides {
            Hides::Named(place, name) => hide(cx, *place, name, Extent::Whole),
            Hides::Matched | Hides::MatchedBytes { .. } => {
                for (key, value) in cx.matched_variables() {
                    let (collection, name) = key.split_at(key.iter().position(|&c| c == b':').unwrap_or(key.len()));
                    let name = name.get(1..).unwrap_or_default();
                    let Some(place) = Place::of_collection(collection) else {
                        crate::ms_dbg!(
                            cx,
                            4,
                            "{}: the audit log cannot hide {}",
                            self.name,
                            String::from_utf8_lossy(&key)
                        );
                        continue;
                    };
                    let Hides::MatchedBytes { keep_start, keep_end } = self.hides else {
                        hide(cx, place, name, Extent::Whole);
                        cx.hide_in_messages(&value);
                        continue;
                    };
                    let matched = cx.matched_bytes(&key);
                    if matched.is_empty() {
                        // The operator did not say what it matched.
                        hide(cx, place, name, Extent::Whole);
                        cx.hide_in_messages(&value);
                    }
                    for bytes in matched {
                        hide(cx, place, name, Extent::Bytes { bytes, keep_start, keep_end });
                    }
                }
            }
        }
    }
}

fn hide(cx: &mut ActionContext<'_, '_, '_>, place: Place, name: &[u8], extent: Extent) {
    crate::ms_dbg!(cx, 9, "The audit log hides the {} {}", place.describe(), String::from_utf8_lossy(name));
    cx.hide_in_audit_log(place, name, extent);
}
