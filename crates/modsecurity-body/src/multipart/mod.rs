//! The `multipart/form-data` request body processor. The parser is a line
//! oriented state machine: the body is looked at in pieces, each a line
//! with its line feed or `MULTIPART_BUF_SIZE` (4096) bytes of a longer
//! line (`next_piece`), and every piece is examined as a possible
//! boundary, part header or part data. A NUL byte is a byte like any other
//! in a line; in a part header it is an error.
//!
//! The parts of the parser: the boundary from the Content-Type header
//! (`content_type`), the lines of a part (`part`), its Content-Disposition
//! header (`content_disposition`) and the temporary files of uploads
//! (`tmp_file`). This module has the state machine over the lines and what
//! is reported when the body ends.
//!
//! Form fields end up in `ARGS`/`ARGS_POST`, files in `FILES`,
//! `FILES_NAMES`, `FILES_SIZES`, `FILES_TMP_CONTENT`, `FILES_TMPNAMES`
//! and `FILES_COMBINED_SIZE`, and the anomalies found while parsing in the
//! `MULTIPART_*` flags.

use std::sync::Arc;

use modsecurity_compat::chars::{find, is_space};
use modsecurity_types::{DebugSink, ms_dbg};

mod content_disposition;
mod content_type;
mod part;
mod tmp_file;

use part::{MultipartPart, PartKind, PartState};
pub use tmp_file::MultipartPartTmpFile;

/// The size of the parser's buffer: the longest line it looks at as a
/// whole.
const MULTIPART_BUF_SIZE: usize = 4096;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Whether `s` has `needle` at `from` (never past its end, except for an
/// empty `needle`).
fn has_at(s: &[u8], from: usize, needle: &[u8]) -> bool {
    s[from.min(s.len())..].starts_with(needle)
}

// ---------------------------------------------------------------------------
// The context
// ---------------------------------------------------------------------------

/// The single valued variables the parser sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    MultipartBoundaryQuoted,
    MultipartBoundaryWhiteSpace,
    MultipartCrlfLfLines,
    MultipartDataAfter,
    MultipartDataBefore,
    MultipartDuplicatePartHeader,
    MultipartFileLimitExceeded,
    MultipartHeaderFolding,
    MultipartInvalidHeaderFolding,
    MultipartInvalidPart,
    MultipartInvalidQuoting,
    MultipartLfLine,
    MultipartMissingSemicolon,
    MultipartStrictError,
    MultipartUnmatchedBoundary,
    FilesCombinedSize,
}

/// The multi valued variables the parser adds entries to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entries {
    Args,
    ArgsPost,
    Files,
    FilesNames,
    FilesSizes,
    FilesTmpContent,
    FilesTmpNames,
    MultipartFileName,
    MultipartFileNameCharset,
    MultipartFileNameLanguage,
    MultipartName,
    MultipartPartHeaders,
}

/// The upload settings of the configuration.
#[derive(Debug, Clone, Copy, Default)]
pub struct Uploads {
    /// `SecUploadKeepFiles`.
    pub keep_files: Option<bool>,
    /// `SecTmpSaveUploadedFiles`.
    pub tmp_save_files: Option<bool>,
    /// `SecUploadFileLimit` (0 when not set).
    pub file_limit: u32,
    /// `SecUploadFileMode` (0 when not set).
    pub file_mode: u32,
}

/// What the multipart parser needs from the transaction it parses for: the
/// variables it reports, the upload settings and the debug log.
pub trait Context: DebugSink {
    /// The offset of the request body in the transaction (the base of the
    /// offsets of the variables).
    fn offset(&self) -> usize;

    /// Sets the variable `flag`; its origin is at `offset`.
    fn set(&mut self, flag: Flag, value: &[u8], offset: usize);

    /// [`Self::set`] with an origin of `len` bytes.
    fn set_with_len(&mut self, flag: Flag, value: &[u8], offset: usize, len: usize);

    /// Adds `key` = `value` to the variable `entries`; its origin is at
    /// `offset`.
    fn add(&mut self, entries: Entries, key: &[u8], value: &[u8], offset: usize);

    /// [`Self::add`] with an origin of `len` bytes.
    fn add_with_len(&mut self, entries: Entries, key: &[u8], value: &[u8], offset: usize, len: usize);

    /// The upload settings.
    fn uploads(&self) -> Uploads;

    /// The path of a temporary file for an uploaded part, up to its
    /// `-file-XXXXXX` suffix: the upload directory, the current time and
    /// the transaction id.
    fn upload_file_prefix(&self) -> String;

    /// Hands over a temporary file: the transaction keeps it (and decides
    /// about its deletion) until it is done.
    fn keep_tmp_file(&mut self, file: Arc<MultipartPartTmpFile>);
}

// ---------------------------------------------------------------------------
// Multipart
// ---------------------------------------------------------------------------

/// `MULTIPART_UNMATCHED_BOUNDARY`: whether a line looks like a boundary
/// (it starts with `--`, or has `--` and the boundary in it) and is not
/// this body's.
///
/// The data of a part may have such lines (a PEM file starts with
/// `-----BEGIN`), so the variable tells them from a broken body: 2 when
/// the line was in a part and a boundary of the body came after it, 1
/// otherwise. A rule that asks `@eq 1` lets such files through; `!@eq 0`
/// lets nothing through. (Until 3.0.18 the value was 2 for every body
/// with two boundaries, so `!@eq 0` refused them all.)
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Unmatched {
    /// No such line: 0.
    #[default]
    None,
    /// One before the first boundary. That is not the data of a part,
    /// whatever follows: 1.
    BeforeTheFirstBoundary,
    /// One in a part, and no boundary after it yet: 1.
    InPart,
    /// One in a part, and a boundary after it: 2.
    InPartBeforeBoundary,
}

impl Unmatched {
    /// A line that looks like a boundary and is not one.
    fn line_seen(&mut self, before_the_first_boundary: bool) {
        *self = match self {
            Unmatched::BeforeTheFirstBoundary => Unmatched::BeforeTheFirstBoundary,
            _ if before_the_first_boundary => Unmatched::BeforeTheFirstBoundary,
            _ => Unmatched::InPart,
        };
    }

    /// A boundary of the body.
    fn boundary_follows(&mut self) {
        if *self == Unmatched::InPart {
            *self = Unmatched::InPartBeforeBoundary;
        }
    }

    /// The value of the variable.
    fn value(self) -> &'static [u8] {
        match self {
            Unmatched::None => b"0",
            Unmatched::BeforeTheFirstBoundary | Unmatched::InPart => b"1",
            Unmatched::InPartBeforeBoundary => b"2",
        }
    }
}

/// What the parser found unusual (the `MULTIPART_*` variables say so to
/// the rules).
#[derive(Debug, Default)]
struct Flags {
    /// An error that ends the parsing.
    error: bool,
    data_before: bool,
    data_after: bool,
    duplicate_part_header: bool,
    header_folding: bool,
    boundary_quoted: bool,
    lf_line: bool,
    crlf_line: bool,
    unmatched_boundary: Unmatched,
    boundary_whitespace: bool,
    missing_semicolon: bool,
    invalid_quoting: bool,
    invalid_part: bool,
    invalid_header_folding: bool,
    file_limit_exceeded: bool,
}

/// A flag as the value of its variable.
fn bit(on: bool) -> &'static [u8] {
    if on { b"1" } else { b"0" }
}

/// What parsing a body gave, besides what the [`Context`] was told.
#[derive(Debug)]
pub struct Parsed {
    /// The most recent parsing error (`MULTIPART_*` failures and the
    /// upload file limit), to report as `REQBODY_ERROR_MSG`.
    pub error: Option<String>,
    /// The size of the body without the content of its files: what
    /// `SecRequestBodyNoFilesLimit` limits.
    pub no_files_length: usize,
}

/// Parses `body`, a request body with the Content-Type `header` that
/// starts at `offset` in the transaction: reports its parts and the
/// `MULTIPART_*` flags to `cx`, and hands over the temporary files of its
/// uploads.
pub fn parse(cx: &mut dyn Context, header: &[u8], body: &[u8], offset: usize) -> Parsed {
    let mut parser = Multipart::new();
    let seen_data = parser.read_header(cx, header) && !body.is_empty();
    let unhandled = if seen_data { parser.process(cx, body, offset) } else { b"" };
    parser.complete(cx, seen_data, unhandled);
    parser.cleanup(cx);
    Parsed { error: parser.error, no_files_length: parser.reqbody_no_files_length }
}

/// The piece of `rest` the parser looks at next, and whether it is `full`:
/// a line with its line feed, or [`MULTIPART_BUF_SIZE`] bytes of a longer
/// one (one less when the last of them would be a carriage return, so
/// that it stays next to its line feed). `None` when `rest` is the start
/// of a line that never ends, which is not looked at here.
fn next_piece(rest: &[u8]) -> Option<(&[u8], bool)> {
    let window = &rest[..rest.len().min(MULTIPART_BUF_SIZE)];
    if let Some(line_feed) = window.iter().position(|&c| c == b'\n') {
        return Some((&window[..=line_feed], line_feed + 1 == MULTIPART_BUF_SIZE));
    }
    match window {
        [head @ .., b'\r'] if window.len() == MULTIPART_BUF_SIZE => Some((head, true)),
        _ if window.len() == MULTIPART_BUF_SIZE => Some((window, true)),
        _ => None,
    }
}

/// `piece` without the line break it ends with, and that line break.
fn split_line_break(piece: &[u8]) -> (&[u8], &'static [u8]) {
    match piece {
        [line @ .., b'\r', b'\n'] => (line, b"\r\n"),
        [line @ .., b'\n'] => (line, b"\n"),
        _ => (piece, b""),
    }
}

/// The state of the multipart parser for one request body.
#[derive(Debug)]
struct Multipart {
    /// The size of the body without the content of its files.
    reqbody_no_files_length: usize,
    /// The most recent parsing error (`MULTIPART_*` failures and the
    /// upload file limit), reported as `REQBODY_ERROR_MSG`. A later error
    /// replaces an earlier one.
    error: Option<String>,
    /// The parts read so far.
    parts: Vec<MultipartPart>,

    /// How many parts were saved as files.
    nfiles: u32,

    /// The MIME boundary: where parts begin and end.
    boundary: Vec<u8>,
    /// `--` and the boundary: what a boundary line starts with.
    delimiter: Vec<u8>,
    /// How many boundary lines were found.
    boundary_count: usize,

    /// Whether the piece being looked at starts where a line starts.
    at_line_start: bool,
    /// Where the piece being looked at starts, as the offsets of the
    /// parts count it: the line break held back in `reserve` moves it
    /// (see [`Self::process_part_data`]).
    buf_offset: usize,
    /// The previous piece ended with a line feed alone (not after a
    /// carriage return).
    after_bare_lf: bool,

    /// The part being read.
    mpp: Option<MultipartPart>,
    part_state: PartState,
    /// While reading the data of a part: whether there was any since the
    /// empty line after its headers.
    part_data_read: bool,

    /// The line break that ended the previous piece of data, held back:
    /// it is data if more data follows, and belongs to the boundary if a
    /// boundary does.
    reserve: &'static [u8],

    /// The final boundary was found.
    is_complete: bool,

    flags: Flags,
}

impl Multipart {
    /// A parser that has read nothing yet.
    fn new() -> Self {
        Multipart {
            reqbody_no_files_length: 0,
            error: None,
            parts: Vec::new(),
            nfiles: 0,
            boundary: Vec::new(),
            delimiter: Vec::new(),
            boundary_count: 0,
            at_line_start: true,
            buf_offset: 0,
            after_bare_lf: false,
            mpp: None,
            part_state: PartState::Headers,
            part_data_read: false,
            reserve: b"",
            is_complete: false,
            flags: Flags::default(),
        }
    }

    /// Records `message` as the error of the body, and logs it at `level`.
    fn fail(&mut self, cx: &dyn Context, level: u8, message: impl Into<String>) {
        let message = message.into();
        ms_dbg!(cx, level, "{}", message);
        self.error = Some(message);
    }

    /// Logs `message`, what is wrong with the body as a whole, and records
    /// it as the error of the body unless a step of the parsing failed
    /// with its own: that one says more. (A message that is not a failure,
    /// as the one of the upload file limit, is replaced.)
    fn fail_at_end(&mut self, cx: &dyn Context, message: &str) {
        ms_dbg!(cx, 1, "{}", message);
        if !self.flags.error || self.error.is_none() {
            self.error = Some(message.to_string());
        }
    }

    /// Validates the Content-Type `header` and extracts the boundary;
    /// `false` when the body cannot be parsed.
    fn read_header(&mut self, cx: &mut dyn Context, header: &[u8]) -> bool {
        match self.read_boundary(cx, header) {
            Ok(()) => {
                self.delimiter = [b"--", &self.boundary[..]].concat();
                true
            }
            Err(message) => {
                self.flags.error = true;
                self.fail(cx, 4, message);
                false
            }
        }
    }

    /// Parses `data`, the body; `offset` is where it starts in the
    /// transaction. Returns what it did not handle: the last line when it
    /// has no line break, or what was left of the piece that failed.
    fn process<'d>(&mut self, cx: &mut dyn Context, data: &'d [u8], offset: usize) -> &'d [u8] {
        let mut rest = data;
        loop {
            let Some((piece, full)) = next_piece(rest) else {
                return rest;
            };
            rest = &rest[piece.len()..];
            // Where the piece ends in the transaction.
            let end = offset.wrapping_add(data.len() - rest.len());
            let handled = self.process_piece(cx, piece, full, end);
            let Some(handled) = handled else {
                return split_line_break(piece).0;
            };

            // Where the data we are about to read starts: this is how
            // the offsets of the files and variables are known.
            self.buf_offset = self.buf_offset.wrapping_add(handled);
            self.at_line_start = piece.ends_with(b"\n");
            self.after_bare_lf = self.at_line_start && !piece.ends_with(b"\r\n");

            if self.is_complete && !rest.is_empty() {
                self.flags.data_after = true;
                ms_dbg!(cx, 4, "Multipart: Ignoring data after last boundary ({}bytes left)", rest.len());
                return b"";
            }
        }
    }

    /// Handles `piece`, a line or `full` without the end of one: as a
    /// boundary, or as a header line or data of the part being read.
    /// Returns how much of it was taken (part data leaves its line break,
    /// see [`Self::process_part_data`]), or `None` on an error that ends
    /// the parsing.
    fn process_piece(&mut self, cx: &mut dyn Context, piece: &[u8], full: bool, offset: usize) -> Option<usize> {
        if self.at_line_start && self.boundary_line(cx, piece)? {
            return Some(piece.len());
        }

        let Some(mut mpp) = self.mpp.take() else {
            self.flags.data_before = true;
            ms_dbg!(cx, 4, "Multipart: Ignoring data before first boundary.");
            return Some(piece.len());
        };
        let handled = match self.part_state {
            PartState::Headers if full => {
                // part header lines must be shorter than
                // MULTIPART_BUF_SIZE bytes
                self.flags.error = true;
                self.flags.invalid_part = true;
                self.fail(cx, 4, format!("Multipart: Part header line over {} bytes long", MULTIPART_BUF_SIZE));
                None
            }
            PartState::Headers => match self.process_part_header(cx, &mut mpp, piece, offset) {
                Ok(()) => Some(piece.len()),
                Err(part::Refused) => {
                    self.flags.error = true;
                    self.flags.invalid_part = true;
                    None
                }
            },
            PartState::Data => {
                let (data, line_break) = split_line_break(piece);
                let ok = self.process_part_data(cx, &mut mpp, data, line_break, offset);
                if !ok {
                    self.flags.error = true;
                }
                ok.then_some(data.len())
            }
        };
        self.mpp = Some(mpp);
        handled
    }

    /// Looks at the line `buf` as a boundary. `Some(true)`: it is one, and
    /// the part before it is finished. `Some(false)`: it is not, or it
    /// must not be one here. `None`: it is a malformed one, an error that
    /// ends the parsing.
    fn boundary_line(&mut self, cx: &mut dyn Context, buf: &[u8]) -> Option<bool> {
        let line = buf;

        // Do we have something that looks like a boundary?
        if line.len() <= 3 || !line.starts_with(b"--") {
            // We do not think so. Look into the buffer to see if there's
            // anything there that resembles a boundary.
            if find(buf, &self.delimiter).is_some() {
                self.unmatched_boundary_seen();
            }
            return Some(false);
        }

        // Does it match our boundary?
        if line.len() < self.boundary.len() + 2 || !has_at(buf, 2, &self.boundary) {
            return self.unmatched_boundary_line(cx, buf, line.len());
        }

        if self.after_bare_lf {
            self.flags.lf_line = true;
        }
        if !self.part_data_read && self.boundary_count > 0 {
            // string matches our boundary, but it's where part data should
            // begin
            self.flags.invalid_part = true;
            ms_dbg!(cx, 3, "Multipart: Invalid part (data contains boundary)");
            return Some(false);
        }

        // Is this the final boundary?
        let mut end = 2 + self.boundary.len();
        let is_final = has_at(buf, end, b"--");
        if is_final {
            end += 2;
            if self.is_complete {
                self.flags.error = true;
                self.fail(cx, 4, "Multipart: Invalid boundary (final duplicate).");
                return None;
            }
        }

        // Allow for CRLF and LF line endings.
        let (lf, crlf) = (&buf[end..] == b"\n", &buf[end..] == b"\r\n");
        if !lf && !crlf {
            self.flags.error = true;
            self.fail(cx, 4, format!("Multipart: Invalid boundary: {}", String::from_utf8_lossy(line)));
            return None;
        }
        if lf {
            self.flags.lf_line = true;
        } else {
            self.flags.crlf_line = true;
        }

        self.flags.unmatched_boundary.boundary_follows();
        self.process_boundary(cx, is_final);
        if is_final {
            self.is_complete = true;
        }
        self.boundary_count += 1;
        Some(true)
    }

    /// A line of `len` characters that starts like a boundary but is not
    /// the boundary of this body: an error if it is the boundary in quotes
    /// or after whitespace.
    fn unmatched_boundary_line(&mut self, cx: &mut dyn Context, buf: &[u8], len: usize) -> Option<bool> {
        // Check if an attempt to use quotes around the boundary was made.
        if self.flags.boundary_quoted
            && len >= self.boundary.len() + 3
            && buf[2] == b'"'
            && has_at(buf, 3, &self.boundary)
        {
            self.flags.error = true;
            self.fail(cx, 4, "Multipart: Invalid boundary (quotes).");
            return None;
        }

        // Check the beginning of the boundary for whitespace.
        let mut p = 2;
        while buf.get(p).is_some_and(|&c| is_space(c)) {
            p += 1;
        }
        if p != 2 && has_at(buf, p, &self.boundary) {
            self.flags.error = true;
            self.fail(cx, 4, "Multipart: Invalid boundary (whitespace).");
            return None;
        }

        self.unmatched_boundary_seen();
        Some(false)
    }

    /// Records a line that looks like a boundary and is not this body's.
    fn unmatched_boundary_seen(&mut self) {
        let before_the_first = self.boundary_count == 0;
        self.flags.unmatched_boundary.line_seen(before_the_first);
    }

    /// Handles a boundary line: finishes the part being built, and starts a
    /// new one unless this is the last boundary.
    fn process_boundary(&mut self, cx: &mut dyn Context, last_part: bool) {
        if let Some(mpp) = self.mpp.take() {
            // The header lines of the part go to `MULTIPART_PART_HEADERS`.
            for (off, line) in &mpp.header_lines {
                cx.add(Entries::MultipartPartHeaders, &mpp.name.value, line, *off);
                ms_dbg!(cx, 9, "Multipart: Added part header line:{}", String::from_utf8_lossy(line));
            }

            if let PartKind::File(file) = &mpp.kind
                && let Some(f) = &file.tmp_file
            {
                f.close();
            }

            if mpp.name.value.is_empty() {
                self.flags.invalid_part = true;
                ms_dbg!(
                    cx,
                    3,
                    "Multipart: Skipping invalid part (part name missing): (offset {}, length {})",
                    mpp.offset,
                    mpp.length
                );
            } else {
                if mpp.file().is_some() {
                    // filename* takes precedence over filename
                    let fname = if !mpp.filename_star.value.is_empty() {
                        &mpp.filename_star.value
                    } else {
                        &mpp.filename.value
                    };
                    ms_dbg!(
                        cx,
                        9,
                        "Multipart: Added file part to the list: name \"{}\" file name \"{}\" (offset {}, length {})",
                        String::from_utf8_lossy(&mpp.name.value),
                        String::from_utf8_lossy(fname),
                        mpp.offset,
                        mpp.length
                    );
                } else {
                    ms_dbg!(
                        cx,
                        9,
                        "Multipart: Added part to the list: name \"{}\" (offset {}, length {})",
                        String::from_utf8_lossy(&mpp.name.value),
                        mpp.offset,
                        mpp.length
                    );
                }
                self.parts.push(mpp);
            }
        }

        if !last_part {
            self.mpp = Some(MultipartPart::default());
            self.part_state = PartState::Headers;
            self.part_data_read = false;
            self.reserve = b"";
        }
    }

    /// The end of the body: reports the flags and, unless the body is
    /// not whole, its parts. `seen_data`: there was a body to parse.
    fn complete(&mut self, cx: &mut dyn Context, seen_data: bool, unhandled: &[u8]) -> bool {
        self.report_flags(cx);

        if seen_data && !self.is_complete {
            if self.boundary_count == 0 {
                self.fail_at_end(cx, "Multipart: No boundaries found in payload.");
                return false;
            }

            // Check if we have the final boundary (that we haven't
            // processed yet) in the buffer.
            if self.at_line_start && self.is_final_boundary(unhandled) {
                self.final_boundary_without_line_end(cx);
            }

            if !self.is_complete {
                self.fail_at_end(cx, "Multipart: Final boundary missing.");
                return false;
            }
        }

        self.report_parts(cx);
        true
    }

    /// Sets the `MULTIPART_*` variables, and logs a warning for each
    /// anomaly.
    fn report_flags(&self, cx: &mut dyn Context) {
        let off = cx.offset();
        let flags = &self.flags;
        let report = |cx: &mut dyn Context, flag: Flag, on: bool, warning: &str| {
            cx.set(flag, bit(on), off);
            if on {
                ms_dbg!(cx, 4, "Multipart: Warning: {}", warning);
            }
        };

        cx.set(Flag::MultipartUnmatchedBoundary, flags.unmatched_boundary.value(), off);
        report(cx, Flag::MultipartDataBefore, flags.data_before, "seen data before first boundary.");
        report(cx, Flag::MultipartDataAfter, flags.data_after, "seen data after last boundary.");
        report(cx, Flag::MultipartDuplicatePartHeader, flags.duplicate_part_header, "seen duplicate part header.");
        report(cx, Flag::MultipartBoundaryQuoted, flags.boundary_quoted, "boundary was quoted.");
        report(cx, Flag::MultipartBoundaryWhiteSpace, flags.boundary_whitespace, "boundary whitespace in C-T header.");
        report(cx, Flag::MultipartHeaderFolding, flags.header_folding, "header folding used.");
        self.set_line_ending_flags(cx);
        report(cx, Flag::MultipartMissingSemicolon, flags.missing_semicolon, "missing semicolon in C-T header.");
        report(cx, Flag::MultipartInvalidQuoting, flags.invalid_quoting, "invalid quoting used.");
        report(cx, Flag::MultipartInvalidPart, flags.invalid_part, "invalid part parsing.");
        report(cx, Flag::MultipartInvalidHeaderFolding, flags.invalid_header_folding, "invalid header folding used.");

        // `MULTIPART_FILE_LIMIT_EXCEEDED` is 1 for a body with more files
        // than `SecUploadFileLimit`, and not set for any other: the
        // regression suite of the original ModSecurity, which never set
        // it, reads `FL %{MULTIPART_FILE_LIMIT_EXCEEDED}` as `FL ` and
        // nothing.
        if flags.file_limit_exceeded {
            cx.set(Flag::MultipartFileLimitExceeded, b"1", off);
        }
        let strict = flags.error
            || flags.boundary_quoted
            || flags.boundary_whitespace
            || flags.data_before
            || flags.data_after
            || flags.duplicate_part_header
            || flags.header_folding
            || flags.lf_line
            || flags.missing_semicolon
            || flags.invalid_quoting
            || flags.invalid_part
            || flags.invalid_header_folding
            || flags.file_limit_exceeded;
        cx.set(Flag::MultipartStrictError, bit(strict), off);
    }

    /// Sets `MULTIPART_LF_LINE` / `MULTIPART_CRLF_LF_LINES` and logs the
    /// line ending warnings.
    fn set_line_ending_flags(&self, cx: &mut dyn Context) {
        let off = cx.offset();
        cx.set(Flag::MultipartLfLine, bit(self.flags.lf_line), off);
        let mixed = self.flags.crlf_line && self.flags.lf_line;
        cx.set(Flag::MultipartCrlfLfLines, bit(mixed), off);
        if mixed {
            ms_dbg!(cx, 4, "Multipart: Warning: mixed line endings used (CRLF/LF).");
        } else if self.flags.lf_line {
            ms_dbg!(cx, 4, "Multipart: Warning: incorrect line endings used (LF).");
        }
    }

    /// Whether `line` is the final boundary, without a line break after
    /// it.
    fn is_final_boundary(&self, line: &[u8]) -> bool {
        line.strip_prefix(b"--").and_then(|line| line.strip_suffix(b"--")) == Some(&self.boundary[..])
    }

    /// The body ends with the final boundary and no line break: the line
    /// was not handled yet. The flags it changes are reported again.
    fn final_boundary_without_line_end(&mut self, cx: &mut dyn Context) {
        let off = cx.offset();
        if self.after_bare_lf && !self.flags.lf_line {
            self.flags.lf_line = true;
            self.set_line_ending_flags(cx);
            cx.set(Flag::MultipartStrictError, b"1", off);
        }
        if !self.part_data_read && !self.flags.invalid_part {
            // it looks like the final boundary, but it's where part data
            // should begin
            self.flags.invalid_part = true;
            ms_dbg!(cx, 3, "Multipart: Invalid part (data contains final boundary)");
            cx.set(Flag::MultipartStrictError, b"1", off);
            cx.set(Flag::MultipartInvalidPart, b"1", off);
            ms_dbg!(cx, 4, "Multipart: Warning: invalid part parsing.");
        }

        self.flags.unmatched_boundary.boundary_follows();
        cx.set(Flag::MultipartUnmatchedBoundary, self.flags.unmatched_boundary.value(), off);
        self.process_boundary(cx, true);
        self.is_complete = true;
    }

    /// Adds the parts to the variables: form fields to `ARGS` and
    /// `ARGS_POST`, files to the `FILES*` ones.
    fn report_parts(&self, cx: &mut dyn Context) {
        let mut file_combined_size: usize = 0;
        for m in &self.parts {
            if m.name.value.is_empty() {
                continue;
            }

            let Some(file) = m.file() else {
                ms_dbg!(
                    cx,
                    4,
                    "Adding request argument (BODY): name \"{}\", value \"{}\"",
                    String::from_utf8_lossy(&m.name.value),
                    String::from_utf8_lossy(&m.value)
                );
                let offset = (cx.offset() + 1).wrapping_add(m.value_offset);
                cx.add(Entries::Args, &m.name.value, &m.value, offset);
                cx.add(Entries::ArgsPost, &m.name.value, &m.value, offset);
                continue;
            };

            if let Some(f) = &file.tmp_file
                && !f.filename().is_empty()
            {
                let n = f.filename().as_bytes();
                cx.add(Entries::FilesTmpNames, n, n, m.filename.offset);
            }

            // filename* takes precedence over filename, so we set the
            // variable accordingly
            if !m.filename_star.value.is_empty() {
                cx.add(Entries::Files, &m.name.value, &m.filename_star.value, m.filename_star.offset);
            } else if !m.filename.value.is_empty() {
                cx.add(Entries::Files, &m.name.value, &m.filename.value, m.filename.offset);
            }

            cx.add(Entries::FilesNames, &m.name.value, &m.name.value, m.name.offset);

            cx.add_with_len(
                Entries::FilesSizes,
                &m.name.value,
                file.size.to_string().as_bytes(),
                file.offset,
                file.size,
            );

            cx.add(Entries::FilesTmpContent, &m.name.value, &m.value, m.value_offset);

            file_combined_size += file.size;

            cx.set_with_len(Flag::FilesCombinedSize, file_combined_size.to_string().as_bytes(), file.offset, file.size);
        }
    }

    /// Decides what becomes of the temporary files once the transaction is
    /// done with them: the files of the parts are kept with
    /// `SecUploadKeepFiles On`, and deleted otherwise. The file of a part
    /// that was never completed is always deleted.
    fn cleanup(&self, cx: &dyn Context) {
        let keep_files = cx.uploads().keep_files;
        ms_dbg!(
            cx,
            4,
            "Multipart: Cleanup started (keep files set to {})",
            match keep_files {
                Some(true) => "True",
                Some(false) => "False",
                None => "Not set",
            }
        );

        for m in &self.parts {
            if let Some(f) = m.file().and_then(|file| file.tmp_file.as_ref()) {
                if keep_files == Some(true) {
                    f.keep();
                } else {
                    // The file stays on disk until the transaction is
                    // complete.
                    ms_dbg!(cx, 9, "Multipart: Marking temporary file for deletion: {}", f.filename());
                }
            }
        }

        // The part being read when the body ended (a body cut short).
        if let Some(f) = self.mpp.as_ref().and_then(|m| m.file()).and_then(|file| file.tmp_file.as_ref()) {
            ms_dbg!(cx, 9, "Multipart: Marking temporary file for deletion: {}", f.filename());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use modsecurity_types::DebugSink;

    /// A context that keeps the values of `FILES_COMBINED_SIZE`.
    #[derive(Default)]
    struct Sizes(Vec<Vec<u8>>);

    impl DebugSink for Sizes {
        fn debug_enabled(&self, _level: u8) -> bool {
            false
        }
        fn debug(&self, _level: u8, _message: &str) {}
    }

    impl Context for Sizes {
        fn offset(&self) -> usize {
            0
        }
        fn set(&mut self, _flag: Flag, _value: &[u8], _offset: usize) {}
        fn set_with_len(&mut self, flag: Flag, value: &[u8], _offset: usize, _len: usize) {
            if flag == Flag::FilesCombinedSize {
                self.0.push(value.to_vec());
            }
        }
        fn add(&mut self, _entries: Entries, _key: &[u8], _value: &[u8], _offset: usize) {}
        fn add_with_len(&mut self, _entries: Entries, _key: &[u8], _value: &[u8], _offset: usize, _len: usize) {}
        fn uploads(&self) -> Uploads {
            Uploads::default()
        }
        fn upload_file_prefix(&self) -> String {
            String::new()
        }
        fn keep_tmp_file(&mut self, _file: Arc<MultipartPartTmpFile>) {}
    }

    /// `FILES_COMBINED_SIZE` is the sum of the sizes, however large. (It
    /// was kept in a 32 bit integer: two files of 2 GB gave a negative
    /// total, as in C++.)
    #[test]
    fn combined_size_of_large_files() {
        let mut parser = Multipart::new();
        for name in [&b"a"[..], b"b"] {
            let mut part = MultipartPart::default();
            part.name.value = name.to_vec();
            part.kind = PartKind::File(part::FilePart { tmp_file: None, size: 2_000_000_000, offset: 1 });
            parser.parts.push(part);
        }
        let mut cx = Sizes::default();
        parser.report_parts(&mut cx);
        assert_eq!(cx.0, [b"2000000000".to_vec(), b"4000000000".to_vec()]);
    }
}
