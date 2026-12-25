//! What is unusual about a multipart body.

/// What the parser found unusual in a body. Servers read such a body in
/// ways that differ, or no client sends it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Anomalies {
    /// The body was refused: an error ended the parsing.
    pub refused: bool,
    /// There is data before the first boundary.
    pub data_before: bool,
    /// There is data after the final boundary.
    pub data_after: bool,
    /// A part has a header, or a parameter of its Content-Disposition,
    /// twice.
    pub duplicate_part_header: bool,
    /// A header of a part goes on in the next line.
    pub header_folding: bool,
    /// Such a line starts with other white space than spaces and tabs.
    pub invalid_header_folding: bool,
    /// The boundary is in quotes in the Content-Type header.
    pub boundary_quoted: bool,
    /// There is white space around the `=` of the boundary parameter.
    pub boundary_whitespace: bool,
    /// There is no semicolon before the boundary parameter.
    pub missing_semicolon: bool,
    /// A line ends with a line feed alone.
    pub lf_line: bool,
    /// A line ends with a carriage return and a line feed.
    pub crlf_line: bool,
    /// A line looks like a boundary and is not this body's.
    pub unmatched_boundary: UnmatchedBoundary,
    /// A value is in quotes, or without them, in a way that servers do not
    /// read alike.
    pub invalid_quoting: bool,
    /// A part is not one that every server reads as it is read here.
    pub invalid_part: bool,
    /// A part is a multipart body itself (it is an invalid part too).
    pub nested_multipart: bool,
    /// The body has more files than it may have.
    pub file_limit_exceeded: bool,
}

impl Anomalies {
    /// Whether the lines of the body do not all end alike.
    pub fn mixed_line_ends(&self) -> bool {
        self.crlf_line && self.lf_line
    }

    /// Whether a strict reader would refuse the body. A line that looks
    /// like a boundary is no reason: the data of a part may have one.
    pub fn is_strict_error(&self) -> bool {
        self.refused
            || self.boundary_quoted
            || self.boundary_whitespace
            || self.data_before
            || self.data_after
            || self.duplicate_part_header
            || self.header_folding
            || self.lf_line
            || self.missing_semicolon
            || self.invalid_quoting
            || self.invalid_part
            || self.invalid_header_folding
            || self.file_limit_exceeded
    }
}

/// Whether a line looks like a boundary (it starts with `--`, or has `--`
/// and the boundary in it) and is not this body's.
///
/// The data of a part may have such lines (a PEM file starts with
/// `-----BEGIN`): one that a boundary of the body comes after is likely
/// that, and one that none comes after a broken body.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum UnmatchedBoundary {
    /// No such line.
    #[default]
    None,
    /// One before the first boundary. That is not the data of a part,
    /// whatever follows.
    BeforeTheFirstBoundary,
    /// One in a part, and no boundary after it.
    InPart,
    /// One in a part, and a boundary after it.
    InPartBeforeBoundary,
}

impl UnmatchedBoundary {
    /// A line that looks like a boundary and is not one.
    pub(super) fn line_seen(&mut self, before_the_first_boundary: bool) {
        *self = match self {
            UnmatchedBoundary::BeforeTheFirstBoundary => UnmatchedBoundary::BeforeTheFirstBoundary,
            _ if before_the_first_boundary => UnmatchedBoundary::BeforeTheFirstBoundary,
            _ => UnmatchedBoundary::InPart,
        };
    }

    /// A boundary of the body.
    pub(super) fn boundary_follows(&mut self) {
        if *self == UnmatchedBoundary::InPart {
            *self = UnmatchedBoundary::InPartBeforeBoundary;
        }
    }
}
