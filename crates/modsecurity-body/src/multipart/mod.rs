//! The `multipart/form-data` request body processor. The parser is a line
//! oriented state machine: the body is looked at in pieces, each a line
//! with its line feed or `LONGEST_PIECE` (4096) bytes of a longer
//! line (`next_piece`), and every piece is examined as a possible
//! boundary, part header or part data. A NUL byte is a byte like any other
//! in a line; in a part header it is an error.
//!
//! The body is whole when it is parsed, and the content of a part is one
//! range of it: the value of a form field is read from there, and the
//! file of an upload is written from there, at once.
//!
//! The parts of the parser: the boundary from the Content-Type header
//! (`content_type`), the lines of a part (`part`), its Content-Disposition
//! header (`content_disposition`) and the temporary files of uploads
//! (`tmp_file`). This module has the state machine over the lines and what
//! is reported when the body ends.
//!
//! The [`Context`] is given the form fields, the files and the headers of
//! the parts; what is unusual about the body is in [`Parsed::anomalies`].
//!
//! A body that is not whole (its final boundary is missing, or a part of
//! it is refused) gives no form field and no file: only the anomalies,
//! the error, and the names and headers of the parts read until then.

use std::ops::Range;

use modsecurity_codec::ascii::is_space;
use modsecurity_codec::io_error::io_reason;
use modsecurity_codec::search::{find, find_from};
use modsecurity_log::{DebugSink, debug_log};

mod anomalies;
mod content_disposition;
mod content_type;
mod part;
mod tmp_file;

pub use anomalies::{Anomalies, UnmatchedBoundary};
#[cfg(test)]
use part::Located;
use part::{Part, PartKind, PartState};
pub use tmp_file::TmpFile;

/// The longest line that is looked at as a whole.
const LONGEST_PIECE: usize = 4096;

/// Whether `s` has `needle` at `from` (never past its end, except for an
/// empty `needle`).
fn has_at(s: &[u8], from: usize, needle: &[u8]) -> bool {
    s[from.min(s.len())..].starts_with(needle)
}

/// A text in the headers of a part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderText {
    /// The name of the part, as its Content-Disposition header gives it.
    Name,
    /// A name of its file: a `filename*` or a `filename` that is not empty.
    FileName,
    /// The charset of its `filename*`.
    FileNameCharset,
    /// The language of its `filename*`.
    FileNameLanguage,
    /// A whole header line, with the lines folded into it.
    Line,
}

/// A file of a body: a part with a `filename`.
#[derive(Debug)]
pub struct UploadedFile<'p> {
    /// The name of its part, and where that is in the body.
    pub part: &'p [u8],
    pub part_at: Range<usize>,
    /// The names of the file, each with where it is in the body: two when
    /// its `filename*` and its `filename` are not the same.
    pub names: Vec<(&'p [u8], Range<usize>)>,
    /// Where the `filename` is, which makes the part a file.
    pub filename_at: Range<usize>,
    /// Where the content is.
    pub content_at: Range<usize>,
    /// The size of the files of the body up to this one, with it.
    pub combined_size: usize,
    /// The file on disk, when the content was written to one.
    pub saved: Option<SavedFile<'p>>,
}

/// The file on disk that has the content of an uploaded file.
#[derive(Debug)]
pub struct SavedFile<'p> {
    pub path: &'p str,
    pub content: &'p [u8],
}

/// What the names of the parts may take, given with each of their header
/// lines, when there is no [`Settings::no_files_limit`]: 1 MiB.
pub const PART_HEADER_NAMES_LIMIT: usize = 1 << 20;

/// The settings of the parser.
#[derive(Debug, Clone, Copy, Default)]
pub struct Settings {
    pub uploads: Uploads,
    /// The most bytes the body may have without the content of its files.
    /// The parser goes on when it has more: whoever calls it compares
    /// [`Parsed::no_files_length`].
    pub no_files_limit: Option<usize>,
}

/// What becomes of the files of a body.
#[derive(Debug, Clone, Copy, Default)]
pub struct Uploads {
    /// Whether they are written to disk and stay there.
    pub keep_files: Option<bool>,
    /// Whether they are written to disk while the body is inspected.
    pub tmp_save_files: Option<bool>,
    /// How many are written at most (0: any number).
    pub file_limit: u32,
    /// The permissions they are given (0: for their owner only).
    pub file_mode: u32,
}

impl Uploads {
    /// Whether the files of a body are written to disk. They are only
    /// counted otherwise.
    fn saves_files(&self) -> bool {
        self.keep_files == Some(true) || self.tmp_save_files == Some(true)
    }
}

/// Who the parser reports the parts of a body to, with the debug log.
///
/// The parser knows the body only: where a text is from is a range of the
/// body.
pub trait Context: DebugSink {
    /// A `text` in the headers of the part named `part`, which is `at` in
    /// the body. It is given when it is read, also in a body that is
    /// refused after it.
    fn add_header_text(&mut self, kind: HeaderText, part: &[u8], text: &[u8], at: Range<usize>);

    /// The form field `name` = `value`; `value_at` is where the value
    /// starts in the body. `false` when it is not taken, because the
    /// request has as many arguments as it may have: the rules do not see
    /// the field.
    fn add_field(&mut self, name: &[u8], value: &[u8], value_at: usize) -> bool;

    /// A file.
    fn add_file(&mut self, file: &UploadedFile<'_>);

    /// The path of a temporary file for an uploaded part, up to its
    /// `-file-XXXXXX` suffix.
    fn upload_file_prefix(&self) -> String;
}

/// What parsing a body gave, besides what the [`Context`] was told.
#[derive(Debug)]
pub struct Parsed {
    /// The error of the body: what the parsing failed with last, or that
    /// it has more files than it may have.
    pub error: Option<String>,
    /// What is unusual about the body.
    pub anomalies: Anomalies,
    /// The size of the body without the content of its files.
    pub no_files_length: usize,
    /// The files that were written to disk. Each is deleted with its
    /// value, unless it is to be kept.
    pub tmp_files: Vec<TmpFile>,
    /// A part has a `filename` and a `filename*` that are not the same. It
    /// is not one of the anomalies: clients send two names (.NET writes a
    /// non-ASCII name as an RFC 2047 encoded-word in `filename`).
    pub file_names_differ: bool,
    /// A form field was not taken as an argument
    /// ([`Context::add_field`]): where the first such part starts in the
    /// body (its first header line). The fields after it are refused too.
    pub first_refused_field: Option<usize>,
    /// There is no [`Settings::no_files_limit`], and the names of the parts
    /// given with their header lines went over [`PART_HEADER_NAMES_LIMIT`]:
    /// not every header line was given. (With the setting they count in
    /// [`Self::no_files_length`], which is then over it.)
    pub part_header_names_over_limit: bool,
}

/// Parses `body`, a request body with the Content-Type `header`: reports
/// its parts to `cx`, and writes the files
/// that the uploads of `settings` ask for.
pub fn parse(cx: &mut dyn Context, settings: Settings, header: &[u8], body: &[u8]) -> Parsed {
    let mut parser = Parser::new(settings, body);
    let seen_data = parser.read_header(cx, header) && !body.is_empty();
    let unhandled = if seen_data { parser.process(cx) } else { b"" };
    parser.complete(cx, seen_data, unhandled);
    parser.finish(cx)
}

/// The piece of `rest` the parser looks at next, and whether it is `full`:
/// a line with its line feed, or [`LONGEST_PIECE`] bytes of a longer
/// one (one less when the last of them would be a carriage return, so
/// that it stays next to its line feed). `None` when `rest` is the start
/// of a line that never ends, which is not looked at here.
fn next_piece(rest: &[u8]) -> Option<(&[u8], bool)> {
    let window = &rest[..rest.len().min(LONGEST_PIECE)];
    if let Some(line_feed) = window.iter().position(|&c| c == b'\n') {
        return Some((&window[..=line_feed], line_feed + 1 == LONGEST_PIECE));
    }
    match window {
        [head @ .., b'\r'] if window.len() == LONGEST_PIECE => Some((head, true)),
        _ if window.len() == LONGEST_PIECE => Some((window, true)),
        _ => None,
    }
}

/// Whether `c` is a space or a tab: the padding that RFC 2046 allows
/// between a boundary and its line break, and the blanks of a header.
fn is_blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t')
}

/// `piece` without the line break it ends with.
fn without_line_break(piece: &[u8]) -> &[u8] {
    match piece {
        [line @ .., b'\r', b'\n'] | [line @ .., b'\n'] => line,
        _ => piece,
    }
}

/// Why the parsing ends before the end of the body: the error of the body
/// is recorded ([`Parser::fail`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    /// A line that starts with the boundary and is not a boundary line,
    /// or a part that could not be finished at its boundary.
    Boundary,
    /// A line of a part: a header that is refused, or the data of a file
    /// that cannot be made.
    PartLine,
}

/// The state of the multipart parser for one request body.
#[derive(Debug, Default)]
struct Parser<'b> {
    uploads: Uploads,
    no_files_limit: Option<usize>,
    body: &'b [u8],

    /// The size of the header lines of the parts and of the form fields
    /// that are finished: the body without the content of its files.
    /// With a limit for it, the names of the parts given with their header
    /// lines count too.
    no_files_length: usize,
    /// The size of those names, when there is no limit for the body
    /// without its files: they have [`PART_HEADER_NAMES_LIMIT`].
    part_header_names_length: usize,
    /// They went over it.
    part_header_names_over_limit: bool,
    /// The error of the body. A later one replaces an earlier one.
    error: Option<String>,
    /// The parts read so far.
    parts: Vec<Part>,

    /// How many files were made on disk.
    files_made: u32,

    /// The MIME boundary: where parts begin and end.
    boundary: Vec<u8>,
    /// `--` and the boundary: what a boundary line starts with.
    delimiter: Vec<u8>,
    /// How many boundary lines were found.
    boundary_count: usize,
    /// Where `--` and the boundary are next in the body, from the piece
    /// being looked at on. The body is searched once, from one of them
    /// to the next, so a line of any length is searched whole, also
    /// where it is cut into pieces.
    next_delimiter: Option<usize>,

    /// Whether the piece being looked at starts where a line starts.
    at_line_start: bool,
    /// The previous piece ended with a line feed alone (not after a
    /// carriage return).
    after_bare_lf: bool,

    /// The part being read.
    part: Option<Part>,
    part_state: PartState,

    /// The final boundary was found.
    is_complete: bool,

    anomalies: Anomalies,
    /// A part has a `filename` and a `filename*` that are not the same.
    file_names_differ: bool,
    /// Where the first form field that was not taken as an argument
    /// starts.
    first_refused_field: Option<usize>,
}

impl<'b> Parser<'b> {
    /// A parser that has read nothing of `body` yet.
    fn new(settings: Settings, body: &'b [u8]) -> Self {
        Parser {
            uploads: settings.uploads,
            no_files_limit: settings.no_files_limit,
            body,
            at_line_start: true,
            ..Default::default()
        }
    }

    /// Records `message` as the error of the body, and logs it at `level`.
    fn fail(&mut self, cx: &dyn Context, level: u8, message: impl Into<String>) {
        let message = message.into();
        debug_log!(cx, level, "{}", message);
        self.error = Some(message);
    }

    /// [`Self::fail`] for an error that ends the parsing.
    fn refuse<T>(
        &mut self,
        cx: &dyn Context,
        level: u8,
        message: impl Into<String>,
        why: Refused,
    ) -> Result<T, Refused> {
        self.anomalies.refused = true;
        self.fail(cx, level, message);
        Err(why)
    }

    /// Logs `message`, what is wrong with the body as a whole, and records
    /// it as the error of the body unless a step of the parsing failed
    /// with its own: that one says more. (A message that is not a failure,
    /// as the one of the upload file limit, is replaced.)
    fn fail_at_end(&mut self, cx: &dyn Context, message: &str) {
        debug_log!(cx, 1, "{}", message);
        if !self.anomalies.refused {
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
                self.anomalies.refused = true;
                self.fail(cx, 4, message);
                false
            }
        }
    }

    /// Whether the part being read has data: a line, also an empty one,
    /// after the empty line that ends its headers.
    fn part_has_data(&self) -> bool {
        self.part.as_ref().is_some_and(|part| part.content.is_some())
    }

    /// Parses the body. Returns the line it did not handle and that may
    /// still be the final boundary ([`Self::complete`] looks): the last
    /// line when it has no line break, or a line of a part that was
    /// refused (`--b--` where the headers of a part are expected is
    /// refused as a header, and ends the body all the same).
    fn process(&mut self, cx: &mut dyn Context) -> &'b [u8] {
        let body = self.body;
        self.next_delimiter = find(body, &self.delimiter);
        let mut at = 0;
        loop {
            let Some((piece, full)) = next_piece(&body[at..]) else {
                return &body[at..];
            };
            let delimiter_inside_line = self.delimiter_inside_line(at, at + piece.len());
            match self.process_piece(cx, piece, at, full, delimiter_inside_line) {
                Ok(()) => {}
                Err(Refused::Boundary) => return b"",
                Err(Refused::PartLine) => return without_line_break(piece),
            }
            at += piece.len();
            self.at_line_start = piece.ends_with(b"\n");
            self.after_bare_lf = self.at_line_start && !piece.ends_with(b"\r\n");

            if self.is_complete && at < body.len() {
                self.anomalies.data_after = true;
                debug_log!(cx, 4, "Multipart: Ignoring data after last boundary ({}bytes left)", body.len() - at);
                return b"";
            }
        }
    }

    /// Whether `--` and the boundary start in the piece at `at..end`
    /// somewhere that is not the start of a line. Goes over the ones that
    /// start in the piece.
    ///
    /// One at the start of a line is for [`Self::boundary_line`] to
    /// judge, and the search goes on after it: one that overlaps it
    /// (the boundary `-` in its own final line, `-----`) is not looked
    /// for.
    fn delimiter_inside_line(&mut self, at: usize, end: usize) -> bool {
        let mut inside_line = false;
        while let Some(found) = self.next_delimiter.filter(|&found| found < end) {
            inside_line |= found > at || !self.at_line_start;
            self.next_delimiter = find_from(self.body, &self.delimiter, found + self.delimiter.len());
        }
        inside_line
    }

    /// Handles `piece`, which is at `at` in the body: a line, or `full`
    /// without the end of one. It is a boundary, or a header line or data
    /// of the part being read. `delimiter_inside_line`: `--` and the
    /// boundary start in it, not at the start of a line.
    fn process_piece(
        &mut self,
        cx: &mut dyn Context,
        piece: &[u8],
        at: usize,
        full: bool,
        delimiter_inside_line: bool,
    ) -> Result<(), Refused> {
        if self.at_line_start && self.boundary_line(cx, piece)? {
            return Ok(());
        }

        // A server that does not ask for a line break before a boundary
        // ends the part there, and reads what follows as another part.
        if delimiter_inside_line {
            self.unmatched_boundary_seen();
            self.anomalies.invalid_part = true;
            debug_log!(cx, 3, "Multipart: Invalid part (boundary inside a line).");
        }

        let Some(mut part) = self.part.take() else {
            self.anomalies.data_before = true;
            debug_log!(cx, 4, "Multipart: Ignoring data before first boundary.");
            return Ok(());
        };
        let handled = match self.part_state {
            PartState::Headers if full => {
                // part header lines must be shorter than
                // LONGEST_PIECE bytes
                self.anomalies.invalid_part = true;
                let message = format!("Multipart: Part header line over {} bytes long", LONGEST_PIECE);
                self.refuse(cx, 4, message, Refused::PartLine)
            }
            PartState::Headers => {
                let handled = self.process_part_header(cx, &mut part, piece, at);
                if handled.is_err() {
                    self.anomalies.invalid_part = true;
                }
                handled
            }
            PartState::Data => self.process_part_data(cx, &mut part, without_line_break(piece), at),
        };
        self.part = Some(part);
        handled
    }

    /// Looks at `line` as a boundary. RFC 2046 allows padding after any
    /// boundary, and here only the final one may have it: for a server that
    /// does not know of padding, the line of another one is data of the part
    /// before it, and what is read here as the content of a file, which no
    /// rule inspects, can be the value of a form field there. `Ok(true)`: it is one, and the part
    /// before it is finished. `Ok(false)`: it is not, or it must not be
    /// one here.
    fn boundary_line(&mut self, cx: &mut dyn Context, line: &[u8]) -> Result<bool, Refused> {
        // Do we have something that looks like a boundary? Any line that
        // starts with `--`, however short: `--` alone is one that is not
        // this body's.
        if !line.starts_with(b"--") {
            return Ok(false);
        }

        // Does it match our boundary?
        if !has_at(line, 2, &self.boundary) {
            return self.unmatched_boundary_line(cx, line);
        }

        if self.after_bare_lf {
            self.anomalies.lf_line = true;
        }
        if !self.part_has_data() && self.boundary_count > 0 {
            // string matches our boundary, but it's where part data should
            // begin
            self.anomalies.invalid_part = true;
            debug_log!(cx, 3, "Multipart: Invalid part (data contains boundary)");
            return Ok(false);
        }

        // Is this the final boundary?
        let mut end = 2 + self.boundary.len();
        let is_final = has_at(line, end, b"--");
        if is_final {
            end += 2;
            end += line[end..].iter().take_while(|&&c| is_blank(c)).count();
        }

        // Allow for CRLF and LF line endings.
        match &line[end..] {
            b"\n" => self.anomalies.lf_line = true,
            b"\r\n" => self.anomalies.crlf_line = true,
            _ => {
                let message = format!("Multipart: Invalid boundary: {}", String::from_utf8_lossy(line));
                return self.refuse(cx, 4, message, Refused::Boundary);
            }
        }

        self.anomalies.unmatched_boundary.boundary_follows();
        self.end_part(cx)?;
        if is_final {
            self.is_complete = true;
        } else {
            self.start_part();
        }
        self.boundary_count += 1;
        Ok(true)
    }

    /// A line that starts like a boundary but is not the boundary of this
    /// body: an error if it is the boundary in quotes or after whitespace.
    fn unmatched_boundary_line(&mut self, cx: &mut dyn Context, line: &[u8]) -> Result<bool, Refused> {
        // Check if an attempt to use quotes around the boundary was made.
        if self.anomalies.boundary_quoted && has_at(line, 2, b"\"") && has_at(line, 3, &self.boundary) {
            return self.refuse(cx, 4, "Multipart: Invalid boundary (quotes).", Refused::Boundary);
        }

        // Check the beginning of the boundary for whitespace.
        let blanks = line[2..].iter().take_while(|&&c| is_space(c)).count();
        if blanks > 0 && has_at(line, 2 + blanks, &self.boundary) {
            return self.refuse(cx, 4, "Multipart: Invalid boundary (whitespace).", Refused::Boundary);
        }

        self.unmatched_boundary_seen();
        Ok(false)
    }

    /// Records a line that looks like a boundary and is not this body's.
    fn unmatched_boundary_seen(&mut self) {
        let before_the_first = self.boundary_count == 0;
        self.anomalies.unmatched_boundary.line_seen(before_the_first);
    }

    /// The part after a boundary that is not the final one.
    fn start_part(&mut self) {
        self.part = Some(Part::default());
        self.part_state = PartState::Headers;
    }

    /// A boundary: the part being read, if there is one, is finished. Its
    /// header lines are reported, and its file is written.
    fn end_part(&mut self, cx: &mut dyn Context) -> Result<(), Refused> {
        let Some(mut part) = self.part.take() else {
            return Ok(());
        };

        let content = part.content();
        if matches!(part.kind, PartKind::Field) {
            self.no_files_length += content.len();
        }
        self.report_header_lines(cx, &part);

        match &mut part.kind {
            PartKind::Field | PartKind::File { tmp_file: None } => {}
            PartKind::File { tmp_file: Some(tmp) } => {
                if let Err(error) = tmp.store(&self.body[content.clone()]) {
                    let message = format!("Multipart: writing to \"{}\" failed: {}", tmp.path(), io_reason(&error));
                    // The part is kept, for its file to be deleted.
                    self.part = Some(part);
                    return self.refuse(cx, 1, message, Refused::Boundary);
                }
            }
        }

        // A part without a name: one whose headers did not end, before
        // the final boundary of a body that ends without a line break.
        if part.name().is_empty() {
            self.anomalies.invalid_part = true;
            debug_log!(
                cx,
                3,
                "Multipart: Skipping invalid part (part name missing): (offset {}, length {})",
                content.start,
                content.len()
            );
            return Ok(());
        }
        match &part.kind {
            PartKind::File { .. } => debug_log!(
                cx,
                9,
                "Multipart: Added file part to the list: name \"{}\" file name \"{}\" (offset {}, length {})",
                String::from_utf8_lossy(part.name()),
                String::from_utf8_lossy(part.filename.as_ref().map_or(&b""[..], |name| &name.value)),
                content.start,
                content.len()
            ),
            PartKind::Field => debug_log!(
                cx,
                9,
                "Multipart: Added part to the list: name \"{}\" (offset {}, length {})",
                String::from_utf8_lossy(part.name()),
                content.start,
                content.len()
            ),
        }
        self.parts.push(part);
        Ok(())
    }

    /// The end of the body: logs the anomalies and, unless the body is
    /// not whole, its parts. `seen_data`: there was a body to parse;
    /// `unhandled`: the line [`Self::process`] left.
    fn complete(&mut self, cx: &mut dyn Context, seen_data: bool, unhandled: &[u8]) {
        let mut not_whole = None;
        if seen_data && !self.is_complete {
            if self.boundary_count == 0 {
                not_whole = Some("Multipart: No boundaries found in payload.");
            } else {
                if self.at_line_start && self.is_final_boundary(unhandled) {
                    self.final_boundary_without_line_end(cx);
                }
                if !self.is_complete {
                    not_whole = Some("Multipart: Final boundary missing.");
                }
            }
        }

        self.log_anomalies(cx);
        match not_whole {
            Some(message) => self.fail_at_end(cx, message),
            None => self.first_refused_field = self.report_parts(cx),
        }
    }

    /// Gives the header lines of `part`, each with the name of the part.
    ///
    /// The body has the name once and it is given once for each line, so
    /// a long name and thousands of short lines make many times the size
    /// of the body. The names are therefore counted
    /// as the body without its files is, or against
    /// [`PART_HEADER_NAMES_LIMIT`] when there is no limit for that. From
    /// the line that goes over, no line is given,
    /// of this part and of the ones after it, and the body is in error.
    fn report_header_lines(&mut self, cx: &mut dyn Context, part: &Part) {
        let name = part.name();
        let (limit, counted) = match self.no_files_limit {
            Some(limit) => (limit, &mut self.no_files_length),
            None => (PART_HEADER_NAMES_LIMIT, &mut self.part_header_names_length),
        };
        for (at, line) in &part.header_lines {
            if *counted > limit {
                return;
            }
            *counted += name.len();
            if *counted > limit {
                let default = if self.no_files_limit.is_none() { "the default " } else { "" };
                self.part_header_names_over_limit = self.no_files_limit.is_none();
                debug_log!(
                    cx,
                    4,
                    "Multipart: MULTIPART_PART_HEADERS reached {}SecRequestBodyNoFilesLimit ({}), \
                     remaining part header lines are not stored.",
                    default,
                    limit
                );
                return;
            }
            cx.add_header_text(HeaderText::Line, name, line, at.clone());
            debug_log!(cx, 9, "Multipart: Added part header line:{}", String::from_utf8_lossy(line));
        }
    }

    /// Logs a warning for each anomaly.
    fn log_anomalies(&self, cx: &dyn Context) {
        let found = &self.anomalies;
        let line_ends = if found.mixed_line_ends() {
            "mixed line endings used (CRLF/LF)."
        } else {
            "incorrect line endings used (LF)."
        };
        for (is_found, warning) in [
            (found.data_before, "seen data before first boundary."),
            (found.data_after, "seen data after last boundary."),
            (found.duplicate_part_header, "seen duplicate part header."),
            (found.boundary_quoted, "boundary was quoted."),
            (found.boundary_whitespace, "boundary whitespace in C-T header."),
            (found.header_folding, "header folding used."),
            (found.lf_line, line_ends),
            (found.missing_semicolon, "missing semicolon in C-T header."),
            (found.invalid_quoting, "invalid quoting used."),
            (found.invalid_part, "invalid part parsing."),
            (found.invalid_header_folding, "invalid header folding used."),
            (found.nested_multipart, "nested multipart part not inspected."),
        ] {
            if is_found {
                debug_log!(cx, 4, "Multipart: Warning: {}", warning);
            }
        }
    }

    /// Whether `line` is the final boundary, without a line break after
    /// it.
    fn is_final_boundary(&self, line: &[u8]) -> bool {
        let padding = line.iter().rev().take_while(|&&c| is_blank(c)).count();
        let line = &line[..line.len() - padding];
        line.strip_prefix(b"--").and_then(|line| line.strip_suffix(b"--")) == Some(&self.boundary[..])
    }

    /// The body ends with the final boundary and no line break: the line
    /// was not handled yet.
    fn final_boundary_without_line_end(&mut self, cx: &mut dyn Context) {
        if self.after_bare_lf {
            self.anomalies.lf_line = true;
        }
        if !self.part_has_data() && !self.anomalies.invalid_part {
            // it looks like the final boundary, but it's where part data
            // should begin
            self.anomalies.invalid_part = true;
            debug_log!(cx, 3, "Multipart: Invalid part (data contains final boundary)");
        }

        self.anomalies.unmatched_boundary.boundary_follows();
        // A file that cannot be written leaves the body not whole.
        self.is_complete = self.end_part(cx).is_ok();
    }

    /// Reports the form fields and the files. Gives where the first part of a form
    /// field that was not taken starts; the fields after it are still
    /// given, each to be refused or not.
    fn report_parts(&self, cx: &mut dyn Context) -> Option<usize> {
        let mut first_refused = None;
        let mut files_combined_size: usize = 0;
        for part in &self.parts {
            let Some(part_name) = &part.name else { continue };
            let name = &part_name.value;
            let content = part.content();
            // A file has a `filename`: that is what makes it one.
            let (PartKind::File { tmp_file }, Some(file_name)) = (&part.kind, &part.filename) else {
                if !cx.add_field(name, &self.body[content.clone()], content.start) {
                    // The part starts with its first header line, which it
                    // has: the one that gave its name.
                    let part_at = part.header_lines.first().map_or(part_name.at, |(at, _)| at.start);
                    first_refused.get_or_insert(part_at);
                }
                continue;
            };

            files_combined_size += content.len();
            cx.add_file(&UploadedFile {
                part: name,
                part_at: part_name.origin(),
                names: part.file_names().map(|name| (&name.value[..], name.origin())).collect(),
                filename_at: file_name.origin(),
                combined_size: files_combined_size,
                saved: tmp_file
                    .as_ref()
                    .map(|tmp| SavedFile { path: tmp.path(), content: &self.body[content.clone()] }),
                content_at: content,
            });
        }
        first_refused
    }

    /// Hands over what the parsing gave. The temporary files of the parts
    /// are kept when the settings say so and deleted otherwise, when whoever
    /// has them is done with them; the file of a part that was
    /// never finished is always deleted.
    fn finish(self, cx: &dyn Context) -> Parsed {
        let keep_files = self.uploads.keep_files;
        debug_log!(
            cx,
            4,
            "Multipart: Cleanup started (keep files set to {})",
            match keep_files {
                Some(true) => "True",
                Some(false) => "False",
                None => "Not set",
            }
        );

        let mut no_files_length = self.no_files_length;
        let mut tmp_files = Vec::new();
        let finished = self.parts.into_iter().map(|part| (part, true));
        // The part being read when the body ended (a body cut short).
        let unfinished = self.part.into_iter().map(|part| (part, false));
        for (part, finished) in finished.chain(unfinished) {
            let content = part.content();
            match part.kind {
                PartKind::Field if !finished => no_files_length += content.len(),
                PartKind::File { tmp_file: Some(mut tmp) } => {
                    if finished && keep_files == Some(true) {
                        tmp.keep();
                    } else {
                        // The file stays on disk as long as its value is
                        // there.
                        debug_log!(cx, 9, "Multipart: Marking temporary file for deletion: {}", tmp.path());
                    }
                    tmp_files.push(tmp);
                }
                _ => {}
            }
        }
        Parsed {
            error: self.error,
            anomalies: self.anomalies,
            no_files_length,
            tmp_files,
            file_names_differ: self.file_names_differ,
            first_refused_field: self.first_refused_field,
            part_header_names_over_limit: self.part_header_names_over_limit,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use modsecurity_log::DebugSink;

    /// A context that keeps the combined sizes of the files.
    #[derive(Default)]
    struct Sizes(Vec<usize>);

    impl DebugSink for Sizes {
        fn debug_enabled(&self, _level: u8) -> bool {
            false
        }
        fn debug(&self, _level: u8, _message: &str) {}
    }

    impl Context for Sizes {
        fn add_header_text(&mut self, _kind: HeaderText, _part: &[u8], _text: &[u8], _at: Range<usize>) {}
        fn add_field(&mut self, _name: &[u8], _value: &[u8], _value_at: usize) -> bool {
            true
        }
        fn add_file(&mut self, file: &UploadedFile<'_>) {
            self.0.push(file.combined_size);
        }
        fn upload_file_prefix(&self) -> String {
            String::new()
        }
    }

    /// The combined size is the sum of the sizes, however large. (It
    /// was kept in a 32 bit integer: two files of 2 GB gave a negative
    /// total, as in C++.)
    #[test]
    fn combined_size_of_large_files() {
        let mut parser = Parser::new(Settings::default(), b"");
        for name in [&b"a"[..], b"b"] {
            let mut part = Part::default();
            part.name = Some(Located { value: name.to_vec(), at: 0 });
            part.filename = Some(Located { value: b"f".to_vec(), at: 0 });
            part.kind = PartKind::File { tmp_file: None };
            part.content = Some(1..2_000_000_001);
            parser.parts.push(part);
        }
        let mut cx = Sizes::default();
        assert_eq!(parser.report_parts(&mut cx), None);
        assert_eq!(cx.0, [2_000_000_000, 4_000_000_000]);
    }
}
