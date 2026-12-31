//! PCRE2, through `pcre2-sys`: the engine chooses the compile options,
//! decides when the JIT is used, sets the match limit and sees PCRE2's
//! error codes (a match limit hit is told apart from other errors). All
//! `unsafe` code of the regex layer is in this module.

use super::{Budget, Capture, Case, CompileError, Limits, Lines, MatchError};
use pcre2_sys::*;
use std::borrow::Cow;
use std::cell::Cell;
use std::num::NonZeroU32;
use std::ptr::{self, NonNull};
use std::time::Duration;

/// Whether the PCRE2 build treats CRLF as a newline sequence.
fn crlf_is_newline() -> bool {
    let mut newline: u32 = 0;
    // SAFETY: PCRE2_CONFIG_NEWLINE writes a single uint32_t into `where`.
    unsafe {
        pcre2_config_8(PCRE2_CONFIG_NEWLINE, &mut newline as *mut u32 as *mut _);
    }
    newline == PCRE2_NEWLINE_ANY || newline == PCRE2_NEWLINE_CRLF || newline == PCRE2_NEWLINE_ANYCRLF
}

/// How far past the end of a subject PCRE2 may read. Its JIT code tests the
/// byte at the end before comparing lengths (and scans in vector blocks),
/// which a C caller with NUL terminated subjects never notices. A Rust
/// slice has no byte after its end. The value read is never used (tested
/// in `tests/guard_page.rs`).
const READ_AHEAD: usize = 64;

/// A page size every real one is a multiple of.
const PAGE: usize = 4096;

/// The subject PCRE2 gets for an empty one: an empty slice may carry a
/// dangling (non-null, unreadable) pointer.
static EMPTY: [u8; READ_AHEAD] = [0; READ_AHEAD];

/// A subject PCRE2 can read up to `READ_AHEAD` bytes past: the bytes
/// themselves when that much of their page follows them (reads within a
/// mapped page cannot fault), a padded copy otherwise (about one subject
/// in 64). Build it once for all the matches against the same bytes.
pub struct Subject<'a> {
    bytes: Cow<'a, [u8]>,
    len: usize,
}

impl<'a> Subject<'a> {
    pub fn new(s: &'a [u8]) -> Self {
        if s.is_empty() {
            return Subject { bytes: Cow::Borrowed(&EMPTY), len: 0 };
        }
        let end = s.as_ptr() as usize + s.len();
        let room = (PAGE - end % PAGE) % PAGE;
        if room >= READ_AHEAD {
            return Subject { bytes: Cow::Borrowed(s), len: s.len() };
        }
        let mut padded = Vec::with_capacity(s.len() + READ_AHEAD);
        padded.extend_from_slice(s);
        padded.resize(s.len() + READ_AHEAD, 0);
        Subject { bytes: Cow::Owned(padded), len: s.len() }
    }

    fn as_ptr(&self) -> *const u8 {
        self.bytes.as_ptr()
    }
}

/// What a search writes to: PCRE2's match data and match context. A thread
/// has one and reuses it for every search, instead of creating and freeing
/// both each time (PCRE2 also keeps the frames of its interpreter in the
/// match data between searches).
struct Scratch {
    match_data: MatchData,
    /// The (start, end) pairs `match_data` has room for: one more than the
    /// capture groups of a pattern that can use it.
    pairs: u32,
    context: NonNull<pcre2_match_context_8>,
    /// PCRE2's own match limit.
    default_match_limit: u32,
    /// The match limit set on `context`.
    match_limit: u32,
    /// The last offset a match may start at, set on `context`.
    last_start: usize,
}

/// The fewest pairs a [`Scratch`] has room for.
const MIN_PAIRS: u32 = 16;

thread_local! {
    /// The scratch of the thread, when no search is using it.
    static SCRATCH: Cell<Option<Scratch>> = const { Cell::new(None) };
}

impl Scratch {
    /// The scratch of this thread, or a new one when it has none with room
    /// for `pairs`. `None` when there is no memory for it.
    fn take(pairs: u32) -> Option<Self> {
        // (The error is a thread that is ending.)
        let kept = SCRATCH.try_with(Cell::take).ok().flatten();
        kept.filter(|scratch| scratch.pairs >= pairs).or_else(|| Self::new(pairs.max(MIN_PAIRS)))
    }

    /// Keeps the scratch for the next search of the thread.
    fn give_back(self) {
        let _ = SCRATCH.try_with(|kept| kept.set(Some(self)));
    }

    fn new(pairs: u32) -> Option<Self> {
        // SAFETY: a null general context selects malloc.
        let context = NonNull::new(unsafe { pcre2_match_context_create_8(ptr::null_mut()) })?;
        // SAFETY: as above.
        let Some(match_data) = NonNull::new(unsafe { pcre2_match_data_create_8(pairs, ptr::null_mut()) }) else {
            // SAFETY: created above and not used afterwards.
            unsafe { pcre2_match_context_free_8(context.as_ptr()) };
            return None;
        };
        let mut default_match_limit: u32 = 0;
        // SAFETY: PCRE2_CONFIG_MATCHLIMIT writes a single uint32_t.
        unsafe { pcre2_config_8(PCRE2_CONFIG_MATCHLIMIT, (&raw mut default_match_limit).cast()) };
        let match_limit = default_match_limit;
        Some(Scratch { match_data, pairs, context, default_match_limit, match_limit, last_start: ANYWHERE })
    }

    /// Sets the match limit of the next searches (`None`: PCRE2's own).
    fn set_match_limit(&mut self, limit: Option<NonZeroU32>) {
        let limit = limit.map_or(self.default_match_limit, NonZeroU32::get);
        if self.match_limit != limit {
            // SAFETY: the context is live.
            unsafe { pcre2_set_match_limit_8(self.context.as_ptr(), limit) };
            self.match_limit = limit;
        }
    }

    /// Sets the last offset a match of the next search may start at. The
    /// match may end after it.
    fn set_last_start(&mut self, last_start: usize) {
        if self.last_start != last_start {
            // SAFETY: the context is live.
            unsafe { pcre2_set_offset_limit_8(self.context.as_ptr(), last_start) };
            self.last_start = last_start;
        }
    }
}

/// The last offset a match may start at, of a search that has none.
const ANYWHERE: usize = PCRE2_UNSET;

/// A value that is not longer is searched at once, and not in windows (see
/// [`Regex::search_in_windows`]).
const SHORT: usize = 256;

/// The time of a search of so few bytes is not taken, unless it needs more
/// than [`FEW_STEPS`]: reading the clock would take as long as the search
/// does.
const NOT_TIMED: usize = 64;

/// The match limit of a search that is not timed. One that hits it is made
/// again, and timed: an expression can backtrack for milliseconds in some
/// tens of bytes.
const FEW_STEPS: NonZeroU32 = NonZeroU32::new(100).unwrap();

/// The most bytes read in the first window of a search, by an expression
/// that reads on to the end of the value from every offset.
const FIRST_WINDOW_READS: usize = SHORT * (64 << 10);

/// A window that took less is followed by a longer one.
const QUICK_WINDOW: Duration = Duration::from_micros(500);

impl Drop for Scratch {
    fn drop(&mut self) {
        // SAFETY: both were created by `new` and are freed exactly once.
        unsafe {
            pcre2_match_data_free_8(self.match_data.as_ptr());
            pcre2_match_context_free_8(self.context.as_ptr());
        }
    }
}

/// Live match data, of the search that is running.
type MatchData = NonNull<pcre2_match_data_8>;

/// A compiled PCRE2 pattern.
pub struct Regex {
    pattern: String,
    code: NonNull<pcre2_code_8>,
    /// Whether PCRE2 compiled JIT code for it.
    jit: bool,
    /// Capture groups + 1: the ovector pairs a match can fill.
    pairs: u32,
    /// The fewest bytes a match has (`PCRE2_INFO_MINLENGTH`; 0 when PCRE2
    /// worked out none).
    min_length: usize,
    /// Whether the subject is read as UTF-8 (the pattern starts with
    /// `(*UTF)`).
    utf: bool,
    /// Whether a search that goes on at a later offset, after no match
    /// started before it, finds what one search finds
    /// (see [`Regex::search_in_windows`]).
    divisible: bool,
}

// SAFETY: a compiled pcre2_code (including its JIT code) is immutable after
// compilation and PCRE2 documents it as safe to share between threads; all
// per-match state (match data, contexts) is per call or per thread.
unsafe impl Send for Regex {}
// SAFETY: as for Send: matching only reads the compiled pattern, and each
// match gets its own match data.
unsafe impl Sync for Regex {}

impl std::fmt::Debug for Regex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Regex").field("pattern", &self.pattern).finish()
    }
}

impl Drop for Regex {
    fn drop(&mut self) {
        // SAFETY: compiled by pcre2_compile_8 and freed once.
        unsafe { pcre2_code_free_8(self.code.as_ptr()) }
    }
}

impl Regex {
    /// The pattern as written, as text (`.*` for an empty one).
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Compiles `pattern` (`.*` when empty); `.` always matches newlines.
    pub fn compile(pattern: &[u8], case: Case, lines: Lines) -> Result<Regex, CompileError> {
        let pattern: Vec<u8> = if pattern.is_empty() { b".*".to_vec() } else { pattern.to_vec() };
        let mut options = PCRE2_DOTALL
            | PCRE2_USE_OFFSET_LIMIT
            | match lines {
                Lines::Multi => PCRE2_MULTILINE,
                Lines::EndOnly => PCRE2_DOLLAR_ENDONLY,
            };
        if case == Case::Insensitive {
            options |= PCRE2_CASELESS;
        }
        let mut error_code: i32 = 0;
        let mut error_offset: usize = 0;
        // SAFETY: pattern points to `pattern.len()` readable bytes;
        // out-params are valid; a null compile context selects defaults.
        let code = unsafe {
            pcre2_compile_8(
                pattern.as_ptr(),
                pattern.len(),
                options,
                &mut error_code,
                &mut error_offset,
                ptr::null_mut(),
            )
        };
        let written = pattern;
        let pattern = String::from_utf8_lossy(&written).into_owned();
        let Some(code) = NonNull::new(code) else {
            return Err(CompileError { pattern, reason: String::new() });
        };
        // SAFETY: code is a valid compiled pattern.
        let jit = unsafe { pcre2_jit_compile_8(code.as_ptr(), PCRE2_JIT_COMPLETE) } == 0;
        let mut re = Regex { pattern, code, jit, pairs: 0, min_length: 0, utf: false, divisible: false };
        re.pairs = re.info(PCRE2_INFO_CAPTURECOUNT) + 1;
        re.min_length = re.info(PCRE2_INFO_MINLENGTH) as usize;
        let options = re.info(PCRE2_INFO_ALLOPTIONS);
        re.utf = options & PCRE2_UTF != 0;
        re.divisible = options & PCRE2_ANCHORED == 0 && !crlf_is_newline() && !minds_where_it_starts(&written);
        Ok(re)
    }

    /// What PCRE2 says of the compiled pattern: a `PCRE2_INFO_` value that
    /// is a number of 32 bits.
    fn info(&self, what: u32) -> u32 {
        let mut value: u32 = 0;
        // SAFETY: code is a valid compiled pattern; the callers pass only
        // values of `what` for which PCRE2 writes a uint32_t.
        unsafe { pcre2_pattern_info_8(self.code.as_ptr(), what, (&raw mut value).cast()) };
        value
    }

    /// Whether PCRE2 knows that no value of ASCII letters and digits only
    /// matches: every match starts with another byte, or has a certain
    /// other byte in it. `false` when it does not know.
    pub fn never_matches_plain(&self) -> bool {
        // In UTF mode a letter can match another character in caseless
        // mode (`k` and the Kelvin sign): not decided.
        if self.utf {
            return false;
        }
        let is_other = |byte: u32| u8::try_from(byte).is_ok_and(|b| !b.is_ascii_alphanumeric());
        // A type of 1: the code unit is one that every match has.
        let starts_with_other =
            self.info(PCRE2_INFO_FIRSTCODETYPE) == 1 && is_other(self.info(PCRE2_INFO_FIRSTCODEUNIT));
        let has_other = self.info(PCRE2_INFO_LASTCODETYPE) == 1 && is_other(self.info(PCRE2_INFO_LASTCODEUNIT));
        starts_with_other
            || has_other
            || self.first_bytes().is_some_and(|mut bytes| !bytes.any(|b| b.is_ascii_alphanumeric()))
    }

    /// The bytes a match can start with, when PCRE2 has worked them out.
    fn first_bytes(&self) -> Option<impl Iterator<Item = u8>> {
        let mut bitmap: *const [u8; 32] = ptr::null();
        // SAFETY: code is a valid compiled pattern; PCRE2_INFO_FIRSTBITMAP
        // writes a pointer.
        unsafe { pcre2_pattern_info_8(self.code.as_ptr(), PCRE2_INFO_FIRSTBITMAP, (&raw mut bitmap).cast()) };
        // SAFETY: null, or a bitmap of 256 bits in the compiled pattern,
        // which lives as long as `self`; it is copied.
        let bitmap = *unsafe { bitmap.as_ref() }?;
        Some((0..=u8::MAX).filter(move |b| bitmap[usize::from(b / 8)] & (1 << (b % 8)) != 0))
    }

    /// Whether the subject is read as UTF-8: a search then starts at the
    /// first byte of a character.
    pub fn is_utf(&self) -> bool {
        self.utf
    }

    /// Compiles `pattern`, case sensitive, in multi-line mode.
    pub fn new(pattern: &str) -> Result<Regex, CompileError> {
        Self::compile(pattern.as_bytes(), Case::Sensitive, Lines::Multi)
    }

    /// Whether no match can be found in `length` bytes of subject: fewer
    /// than every match of the pattern has. PCRE2 answers the same when
    /// it is called; this saves the call.
    fn too_short(&self, length: usize) -> bool {
        length < self.min_length
    }

    /// Runs one search, with the JIT code first and the interpreter when
    /// that runs out of stack. The interpreter only, without JIT code and
    /// with `options`, which the JIT code has no way to take. `offset` is
    /// within the subject or at its end: the JIT code does not check it.
    fn exec(&self, s: &Subject<'_>, offset: usize, options: u32, scratch: &Scratch) -> i32 {
        let (md, ctx) = (scratch.match_data, scratch.context.as_ptr());
        let mut rc = 0;
        let code = self.code.as_ptr();
        let jit = self.jit && options == 0;
        if jit {
            // SAFETY: code is a valid compiled pattern, `s` is readable for
            // its length and READ_AHEAD bytes more, `offset` is not past
            // its length (the callers pass 0 or check it), md has room for
            // all of this pattern's groups.
            rc = unsafe { pcre2_jit_match_8(code, s.as_ptr(), s.len, offset, 0, md.as_ptr(), ctx) };
        }
        if !jit || rc == PCRE2_ERROR_JIT_STACKLIMIT {
            // SAFETY: as above.
            rc = unsafe { pcre2_match_8(code, s.as_ptr(), s.len, offset, options | PCRE2_NO_JIT, md.as_ptr(), ctx) };
        }
        rc
    }

    /// Runs one search as [`Self::exec`], within `limits`.
    fn exec_within(
        &self,
        s: &Subject<'_>,
        offset: usize,
        options: u32,
        scratch: &mut Scratch,
        limits: Limits<'_>,
    ) -> Result<i32, MatchError> {
        scratch.set_last_start(ANYWHERE);
        if let Some(time) = limits.time
            && s.len - offset <= NOT_TIMED
            && !time.is_used_up()
        {
            scratch.set_match_limit(limits.match_limit.map_or(FEW_STEPS, |limit| limit.min(FEW_STEPS)).into());
            let rc = self.exec(s, offset, options, scratch);
            if rc != PCRE2_ERROR_MATCHLIMIT {
                return Ok(rc);
            }
        }
        scratch.set_match_limit(limits.match_limit);
        match limits.time {
            None => Ok(self.exec(s, offset, options, scratch)),
            Some(time) if self.divisible && options == 0 && s.len - offset > SHORT => {
                self.search_in_windows(s, offset, scratch, time)
            }
            Some(time) => time.run(|| self.exec(s, offset, options, scratch)).map(|(rc, _)| rc),
        }
    }

    /// Searches window after window of offsets a match may start at, and
    /// looks at the clock between two of them. (PCRE2 has no limit of time,
    /// and counts its match limit anew at each offset: a pattern that reads
    /// on to the end from every offset takes a time that grows with the
    /// square of the length, and never hits it.)
    ///
    /// A window is as long as the time of the one before it allows. What is
    /// found is what one search finds, except that the match limit can be
    /// hit where one search is not: PCRE2 remembers within a call where the
    /// first repetition of the pattern failed, and skips the offsets that
    /// would fail there again. (Seen in 3 of 13 million searches.)
    fn search_in_windows(
        &self,
        s: &Subject<'_>,
        mut offset: usize,
        scratch: &mut Scratch,
        time: &Budget,
    ) -> Result<i32, MatchError> {
        let mut window = (FIRST_WINDOW_READS / s.len).clamp(1, SHORT);
        loop {
            let last_start = offset.saturating_add(window).min(s.len);
            scratch.set_last_start(last_start);
            let (rc, took) = time.run(|| self.exec(s, offset, 0, scratch))?;
            if rc != PCRE2_ERROR_NOMATCH || last_start == s.len {
                return Ok(rc);
            }
            window = if took < QUICK_WINDOW { window.saturating_mul(4) } else { (window / 2).max(1) };
            offset = last_start + 1;
        }
    }

    /// Runs `search` with match data that has room for the groups of this
    /// pattern. The search fails when there is no memory for them.
    fn with_scratch<R>(&self, search: impl FnOnce(&mut Scratch) -> Result<R, MatchError>) -> Result<R, MatchError> {
        let mut scratch = Scratch::take(self.pairs).ok_or(MatchError::Other)?;
        let result = search(&mut scratch);
        scratch.give_back();
        result
    }

    /// Where group `i` of the last match starts and ends. A group that did
    /// not take part ends past every subject (`PCRE2_UNSET`). `\K` in a
    /// lookaround can make a match start after its end (through a
    /// subroutine call up to PCRE2 10.46): it is then empty, where it ends.
    fn bounds(md: MatchData, i: usize) -> (usize, usize) {
        // SAFETY: the match data is live; its ovector holds at least `rc`
        // pairs for a successful match and callers only read pairs below
        // `rc`.
        let (start, end) = unsafe {
            let ov = pcre2_get_ovector_pointer_8(md.as_ptr());
            (*ov.add(2 * i), *ov.add(2 * i + 1))
        };
        (start.min(end), end)
    }

    /// Appends the groups of the first match in `s` to `captures` (group 0
    /// is the whole match), within `limits`.
    pub fn search_first(&self, s: &[u8], captures: &mut Vec<Capture>, limits: Limits<'_>) -> Result<(), MatchError> {
        self.search_from(&Subject::new(s), 0, captures, limits)
    }

    /// Appends the groups of the first match that starts at or after
    /// `offset` to `captures` (none when there is no match). (It takes a
    /// [`Subject`] because callers try many offsets of one.)
    pub fn search_from(
        &self,
        s: &Subject<'_>,
        offset: usize,
        captures: &mut Vec<Capture>,
        limits: Limits<'_>,
    ) -> Result<(), MatchError> {
        // An offset past the subject has no match: the JIT code does not
        // check it, and would read from there.
        if offset > s.len || self.too_short(s.len - offset) {
            return Ok(());
        }
        self.with_scratch(|scratch| {
            let rc = self.exec_within(s, offset, 0, scratch, limits)?;
            for i in 0..rc.max(0) as usize {
                let (start, end) = Self::bounds(scratch.match_data, i);
                if end <= s.len {
                    captures.push(Capture::new(i, start, end - start));
                }
            }
            Self::to_result(rc)
        })
    }

    /// Appends the groups of every match in `s` to `captures`, numbered
    /// across matches, within `limits`. After an empty match the search moves
    /// on by one character (two over a CRLF when it is a newline).
    pub fn search_all(&self, s: &[u8], captures: &mut Vec<Capture>, limits: Limits<'_>) -> Result<(), MatchError> {
        if self.too_short(s.len()) {
            return Ok(());
        }
        self.with_scratch(|scratch| self.search_all_with(s, captures, scratch, limits))
    }

    fn search_all_with(
        &self,
        s: &[u8],
        captures: &mut Vec<Capture>,
        scratch: &mut Scratch,
        limits: Limits<'_>,
    ) -> Result<(), MatchError> {
        let subject = Subject::new(s);
        // After an empty match the search is tried again where it is, for a
        // match that is not empty; then it moves one character on. Every
        // round moves `start_offset` forward or turns that retry on, and
        // the retry is not repeated at one offset: the search ends.
        let mut retry_for_non_empty = false;
        let mut previous = None;
        let mut start_offset = 0usize;
        while start_offset <= s.len() {
            let options = if retry_for_non_empty { PCRE2_NOTEMPTY_ATSTART | PCRE2_ANCHORED } else { 0 };
            let rc = self.exec_within(&subject, start_offset, options, scratch, limits)?;
            let md = scratch.match_data;
            Self::to_result(rc)?;
            let one_character_on = if rc > 0 {
                let (start, end) = Self::bounds(md, 0);
                // `\K` can also give the match before this one again, from
                // a later offset: a match is reported once.
                if previous != Some((start, end)) {
                    let first_group = captures.len();
                    for i in 0..rc as usize {
                        let (start, end) = Self::bounds(md, i);
                        if end <= s.len() {
                            captures.push(Capture::new(first_group + i, start, end - start));
                        }
                    }
                    previous = Some((start, end));
                }
                if end > start && end > start_offset {
                    start_offset = end;
                    retry_for_non_empty = false;
                    false
                } else if end > start {
                    // `\K` in a lookbehind: a match that ends at or before
                    // where the search started.
                    true
                } else {
                    // An empty match: where the search started, or further
                    // on (the search is not anchored).
                    let at = start.max(start_offset);
                    if retry_for_non_empty && at == start_offset {
                        true
                    } else if at >= s.len() {
                        break;
                    } else {
                        start_offset = at;
                        retry_for_non_empty = true;
                        false
                    }
                }
            } else if retry_for_non_empty {
                true
            } else {
                break;
            };
            if one_character_on {
                start_offset += 1;
                if crlf_is_newline()
                    && start_offset < s.len()
                    && s[start_offset - 1] == b'\r'
                    && s[start_offset] == b'\n'
                {
                    start_offset += 1;
                }
                retry_for_non_empty = false;
            }
        }
        Ok(())
    }

    /// Whether `s` matches (a failed search does not).
    pub fn is_match(&self, s: &[u8]) -> bool {
        if self.too_short(s.len()) {
            return false;
        }
        let subject = Subject::new(s);
        self.with_scratch(|scratch| Ok(self.exec_within(&subject, 0, 0, scratch, Limits::default())? > 0))
            .unwrap_or(false)
    }

    fn to_result(rc: i32) -> Result<(), MatchError> {
        if rc > 0 || rc == PCRE2_ERROR_NOMATCH {
            Ok(())
        } else if rc == PCRE2_ERROR_MATCHLIMIT {
            Err(MatchError::MatchLimit)
        } else {
            Err(MatchError::Other)
        }
    }
}

/// Whether `pattern` may have something that minds where a search starts, or
/// that decides where it goes on: `\G`, or a verb (`(*SKIP)`, `(*COMMIT)`).
/// `(*UTF)` counts as one: a search does not start inside a character.
fn minds_where_it_starts(pattern: &[u8]) -> bool {
    pattern.windows(2).any(|w| w == br"\G")
        || pattern.windows(3).any(|w| w.starts_with(b"(*") && (w[2].is_ascii_uppercase() || w[2] == b':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What every kind of search of a pattern finds in a subject.
    #[derive(Debug, PartialEq)]
    struct Found {
        one: Vec<Capture>,
        all: Vec<Capture>,
        at_each_offset: Vec<Option<(usize, usize)>>,
        is_match: bool,
    }

    /// The bounds of the first match starting at or after `offset`.
    fn find_at(re: &Regex, s: &Subject<'_>, offset: usize) -> Result<Option<(usize, usize)>, MatchError> {
        let mut captures = Vec::new();
        re.search_from(s, offset, &mut captures, Limits::default())?;
        Ok(captures.first().map(|whole| (whole.offset, whole.offset + whole.length)))
    }

    fn searches(re: &Regex, s: &[u8]) -> Found {
        let (one, all) = searches_from_the_start(re, s);
        let subject = Subject::new(s);
        let at_each_offset = (0..=s.len()).map(|offset| find_at(re, &subject, offset).unwrap()).collect();
        Found { one, all, at_each_offset, is_match: re.is_match(s) }
    }

    /// A subject shorter than every match of a pattern is not searched.
    /// The answers are those of PCRE2: compared, for patterns whose
    /// shortest match is not plain to see, with the same pattern made to
    /// search every subject.
    #[test]
    fn a_subject_too_short_to_match_is_not_searched() {
        let patterns = [
            "abc",
            "(?i)select.+from",
            "^\\d{3}-\\d{2}$",
            "a|bcd",
            "(?:ab)+c?",
            "(?<=ab)cd",
            "ab\\Kcd",
            "\\bword\\b",
            "x*",
            "(a)(b)?(c)",
            "[0-9]\\s*'\\s*[0-9]",
            "(?=abc)a",
            "a{2,4}b",
            "(?s).{5}",
            "(?:(?:a)|(?:bb)){2}",
            "\\x41\\x42",
            "^$",
            "(?i)<script[^>]*>",
            "a(?!b)c?",
            "(foo|ba)r\\1",
        ];
        let pieces: [&[u8]; 16] = [
            b"a",
            b"b",
            b"c",
            b"d",
            b"ab",
            b"cd",
            b"abc",
            b"1",
            b"'",
            b" ",
            b"word",
            b"A",
            b"<script>",
            b"foo",
            b"r",
            b"\n",
        ];
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let (mut skipped, mut matched) = (0, 0);
        for pattern in patterns {
            let re = Regex::compile(pattern.as_bytes(), Case::Sensitive, Lines::Multi).unwrap();
            let mut searching = Regex::compile(pattern.as_bytes(), Case::Sensitive, Lines::Multi).unwrap();
            searching.min_length = 0;
            for _ in 0..2000 {
                let mut subject = Vec::new();
                for _ in 0..rng.random_range(0..5) {
                    subject.extend_from_slice(pieces[rng.random_range(0..pieces.len())]);
                }
                let found = searches(&re, &subject);
                assert_eq!(found, searches(&searching, &subject), "{pattern:?} in {subject:?}");
                skipped += usize::from(re.too_short(subject.len()));
                matched += usize::from(found.is_match);
            }
        }
        assert!(skipped > 5000 && matched > 2000, "{skipped} skipped, {matched} matched");
        // What PCRE2 worked out for some of them.
        let min = |p: &str| Regex::new(p).unwrap().min_length;
        assert_eq!((min("abc"), min("a|bcd"), min("x*"), min("(?<=ab)cd"), min("(?s).{5}")), (3, 1, 0, 2, 5));
    }

    /// An offset past the subject has no match, for a pattern that matches
    /// nothing too. (It was given to the JIT code, which does not check it.)
    #[test]
    fn find_at_an_offset_past_the_subject() {
        let subject = Subject::new(b"ab");
        for pattern in ["x*", "$", "b"] {
            let re = Regex::new(pattern).unwrap();
            assert_eq!(find_at(&re, &subject, 3), Ok(None), "{pattern}");
            assert_eq!(find_at(&re, &subject, usize::MAX), Ok(None), "{pattern}");
        }
        assert_eq!(find_at(&Regex::new("x*").unwrap(), &subject, 2), Ok(Some((2, 2))));
        assert!(Regex::new("(*UTF)x").unwrap().is_utf() && !Regex::new(r"\(*UTF").unwrap().is_utf());
    }

    /// The JIT code runs out of stack in a group repeated often enough: the
    /// interpreter then searches, for every kind of search. (A search for
    /// all matches failed.)
    #[test]
    fn a_search_the_jit_code_has_no_stack_for() {
        let re = Regex::new("^(?:a|b|cd)+$").unwrap();
        let subject = vec![b'a'; 20_000];
        let whole = vec![Capture::new(0, 0, subject.len())];
        assert_eq!(searches_from_the_start(&re, &subject), (whole.clone(), whole));
        assert!(re.is_match(&subject));
    }

    /// What a search for the first match and one for all give.
    fn searches_from_the_start(re: &Regex, s: &[u8]) -> (Vec<Capture>, Vec<Capture>) {
        let (mut one, mut all) = (Vec::new(), Vec::new());
        re.search_first(s, &mut one, Limits::default()).unwrap();
        re.search_all(s, &mut all, Limits::default()).unwrap();
        (one, all)
    }

    /// The per-thread match data grows for patterns with more groups than
    /// it has room for, and a match limit does not stick to later matches.
    #[test]
    fn shared_match_data() {
        let small = Regex::new("(a)").unwrap();
        let mut c = Vec::new();
        assert_eq!(small.search_first(b"a", &mut c, Limits::default()), Ok(()));
        assert_eq!(c.len(), 2);

        let pattern: String = (0..40).map(|_| "(x)").collect();
        let big = Regex::new(&pattern).unwrap();
        let subject = vec![b'x'; 40];
        let mut c = Vec::new();
        assert_eq!(big.search_first(&subject, &mut c, Limits::default()), Ok(()));
        assert_eq!(c.len(), 41);
        assert_eq!(c[40], Capture::new(40, 39, 1));

        let slow = Regex::new("(a+)+$").unwrap();
        let input = [&[b'a'; 30][..], b"b"].concat();
        assert_eq!(
            slow.search_first(&input, &mut Vec::new(), Limits { match_limit: NonZeroU32::new(10), time: None }),
            Err(MatchError::MatchLimit)
        );
        assert_eq!(small.search_first(b"a", &mut Vec::new(), Limits::default()), Ok(()));
    }

    const TIME_ENOUGH: Duration = Duration::from_secs(3600);

    /// With a limit of time a long value is searched in windows: what is
    /// found is the same, wherever the match starts and ends, and also for
    /// the patterns that cannot be searched that way.
    #[test]
    fn a_search_in_windows_finds_the_same() {
        let patterns = [
            "needle",
            "x[^x]*needle",
            "(a)?(needle)(?=(.?))",
            "(?<=x )needle|end$",
            "^needle.*$",
            "\\bneedle\\b",
            "needle\\K\\w*",
            "(?:needle\\s*)+",
            "(?i)NEEDLE[^a]{300}",
            "\\b|needle",
            "(?!.)",
            "\\Aneedle",
            ".*needle",
            "\\Gx",
            "x+(*SKIP)(*FAIL)|needle",
            "x(*COMMIT)y|needle",
            "(*UTF)needle|\u{e9}",
        ];
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let (mut found, mut divisible) = (0, 0);
        for pattern in patterns {
            let re = Regex::new(pattern).unwrap();
            divisible += usize::from(re.divisible);
            for _ in 0..60 {
                let mut subject = Vec::new();
                for _ in 0..rng.random_range(0..4) {
                    // The first windows end at 256 and at 1281.
                    let length = [0, 1, 245, 250, 255, 256, 257, 1015, 1280, 5000][rng.random_range(0..10)];
                    subject.resize(subject.len() + length, b"x \n"[rng.random_range(0..3)]);
                    subject.extend_from_slice(
                        [&b"needle"[..], b" needle\n", b"xneedlex", "\u{e9}".as_bytes()][rng.random_range(0..4)],
                    );
                }
                let time = Budget::new(TIME_ENOUGH);
                let limits = Limits { match_limit: None, time: Some(&time) };
                let (mut one, mut all) = (Vec::new(), Vec::new());
                re.search_first(&subject, &mut one, limits).unwrap();
                re.search_all(&subject, &mut all, limits).unwrap();
                found += usize::from(!one.is_empty());
                assert_eq!((one, all), searches_from_the_start(&re, &subject), "{pattern:?} in {subject:?}");
            }
        }
        assert!(found > 300 && divisible == 11, "{found} found, {divisible} divisible patterns");
    }

    /// A short value is not timed, until an expression takes many steps on
    /// it: the answer is the same, and a thousand of them end in time.
    #[test]
    fn the_time_limit_of_short_values() {
        let nested = Regex::new("(a+)+$").unwrap();
        let value = [&[b'a'; 40][..], b"b"].concat();
        let time = Budget::new(Duration::from_millis(50));
        for match_limit in [None, NonZeroU32::new(1000)] {
            let limits = Limits { match_limit, time: Some(&time) };
            assert_eq!(nested.search_first(&[b'a'; 40], &mut Vec::new(), limits), Ok(()));
        }
        let with_limit = Limits { match_limit: NonZeroU32::new(1000), time: Some(&time) };
        assert_eq!(nested.search_first(&value, &mut Vec::new(), with_limit), Err(MatchError::MatchLimit));
        let searches = (0..100_000)
            .take_while(|_| nested.search_first(&value, &mut Vec::new(), with_limit) != Err(MatchError::TimeLimit));
        assert!(searches.count() < 100_000);
    }

    /// Each of the searches of a budget takes from it, the one that uses it
    /// up fails, and so does every one after it. A search without a budget
    /// is not limited by the one before it.
    #[test]
    fn the_time_limit() {
        // From every offset it reads on to the end: minutes in all.
        let slow = Regex::new("a+[bc]").unwrap();
        let long = vec![b'a'; 4 << 20];
        let time = Budget::new(Duration::from_millis(20));
        let limits = Limits { match_limit: None, time: Some(&time) };
        assert_eq!(slow.search_first(b"aab", &mut Vec::new(), limits), Ok(()));
        assert!(!time.is_used_up());
        assert_eq!(slow.search_first(&long, &mut Vec::new(), limits), Err(MatchError::TimeLimit));
        assert!(time.is_used_up());
        assert_eq!(slow.search_first(b"aab", &mut Vec::new(), limits), Err(MatchError::TimeLimit));
        assert_eq!(slow.search_all(b"aab", &mut Vec::new(), limits), Err(MatchError::TimeLimit));
        // The match is 300 bytes on: past the last window of that search.
        let further = [&[b' '; 300][..], b"aab"].concat();
        assert_eq!(searches_from_the_start(&slow, &further).0, [Capture::new(0, 300, 3)]);
        assert_eq!(
            slow.search_all(
                &long,
                &mut Vec::new(),
                Limits { time: Some(&Budget::new(Duration::from_millis(5))), ..limits }
            ),
            Err(MatchError::TimeLimit)
        );
    }
}
