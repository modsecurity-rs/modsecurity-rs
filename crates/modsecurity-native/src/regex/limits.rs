//! What bounds the work of a search.

use super::MatchError;
use std::cell::Cell;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

/// What bounds the work of a search: nothing but the default match limit of
/// PCRE2, unless said.
#[derive(Debug, Clone, Copy, Default)]
pub struct Limits<'a> {
    /// The most steps PCRE2 may take from one offset (`None`: its own
    /// limit).
    pub match_limit: Option<NonZeroU32>,
    /// The time left for this search and the ones after it.
    pub time: Option<&'a Budget>,
}

/// The time a number of searches may take together: those of one request,
/// for example. Only the time spent searching counts.
///
/// PCRE2 is asked for matches in parts of a long value, and the clock is
/// read between two of them: a search can go on for some milliseconds after
/// the time is used up. An anchored pattern is searched in one part, and so
/// is every value with `fancy-regex`. The searches of values of some tens of
/// bytes do not count while they take few steps.
#[derive(Debug)]
pub struct Budget {
    left: Cell<Duration>,
}

impl Budget {
    pub fn new(time: Duration) -> Self {
        Budget { left: Cell::new(time) }
    }

    /// Whether nothing is left: every search fails
    /// ([`MatchError::TimeLimit`]).
    pub fn is_used_up(&self) -> bool {
        self.left.get().is_zero()
    }

    /// Runs a search, which fails when nothing is left, and takes its time,
    /// which is returned too.
    pub(super) fn run<R>(&self, search: impl FnOnce() -> R) -> Result<(R, Duration), MatchError> {
        if self.is_used_up() {
            return Err(MatchError::TimeLimit);
        }
        let start = Instant::now();
        let found = search();
        let took = start.elapsed();
        self.left.set(self.left.get().saturating_sub(took));
        Ok((found, took))
    }
}
