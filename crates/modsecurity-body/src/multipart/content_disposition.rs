//! The Content-Disposition header of a part: `form-data; name="a";
//! filename="b"; filename*=UTF-8'en'c`.

use modsecurity_types::ms_dbg;

use super::part::MultipartPart;
use super::{Context, Entries, Multipart};

const MIME_CHARSET_SPECIAL: &[u8] = b"!#$%&+-^_`{}~";
const ATTR_CHAR_SPECIAL: &[u8] = b"!#$&+-.^_`~";

/// Why a Content-Disposition header is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Invalid {
    NotFormData,
    NoSemicolonAfterFormData,
    NothingAfterSemicolon,
    EndsInName,
    EndsAfterName,
    NoValue,
    OnlyAnOpeningQuote,
    EndsWithBackslash,
    UnknownParameter,
    NoSemicolonAfterValue,
    NoEqualsAfterName,
    DuplicateName,
    NoClosingQuote,
    /// `filename` twice, or `filename*` twice.
    DuplicateFilename,
    NoCharset,
    NoEndOfLanguage,
    BadPercentEncoding,
    BadFilenameCharacter,
}

impl Invalid {
    /// The number of the reason in the error message: the ones of
    /// ModSecurity v2, which the regression tests of the original
    /// ModSecurity read.
    pub(super) fn code(self) -> i32 {
        match self {
            Invalid::NotFormData => -1,
            Invalid::NoSemicolonAfterFormData => -2,
            Invalid::NothingAfterSemicolon => -3,
            Invalid::EndsInName => -4,
            Invalid::EndsAfterName => -5,
            Invalid::NoValue => -6,
            Invalid::OnlyAnOpeningQuote => -7,
            Invalid::EndsWithBackslash => -8,
            Invalid::NoClosingQuote => -10,
            Invalid::UnknownParameter => -11,
            Invalid::NoSemicolonAfterValue => -12,
            Invalid::NoEqualsAfterName => -13,
            Invalid::DuplicateName => -14,
            Invalid::DuplicateFilename => -15,
            Invalid::NoCharset => -16,
            Invalid::NoEndOfLanguage => -17,
            Invalid::BadPercentEncoding => -18,
            Invalid::BadFilenameCharacter => -19,
        }
    }

    /// What is wrong with the header, for the error message: the words
    /// of libmodsecurity 3.0.18, which its regression tests read.
    pub(super) fn reason(self) -> &'static str {
        match self {
            Invalid::NotFormData => "disposition type is not form-data",
            Invalid::NoSemicolonAfterFormData => "expected ';' after form-data",
            Invalid::NothingAfterSemicolon => "missing parameter after ';'",
            Invalid::EndsInName => "parameter has no value",
            Invalid::EndsAfterName => "missing '=' after parameter name",
            Invalid::NoValue => "parameter value is empty",
            Invalid::OnlyAnOpeningQuote => "end of header after opening quote",
            Invalid::EndsWithBackslash => "backslash at end of quoted value",
            Invalid::UnknownParameter => "unknown parameter",
            Invalid::NoSemicolonAfterValue => "expected ';' after parameter value",
            Invalid::NoEqualsAfterName => "expected '=' after parameter name",
            Invalid::DuplicateName => "duplicate name parameter",
            Invalid::NoClosingQuote => "closing quote not found",
            Invalid::DuplicateFilename => "duplicate filename or filename* parameter",
            Invalid::NoCharset => "filename*: missing or invalid charset",
            Invalid::NoEndOfLanguage => "filename*: closing quote of language not found",
            Invalid::BadPercentEncoding => "filename*: invalid percent-encoding",
            Invalid::BadFilenameCharacter => "filename*: invalid character",
        }
    }
}

/// A position in the header value.
struct Cursor<'a> {
    s: &'a [u8],
    p: usize,
}

impl<'a> Cursor<'a> {
    /// The byte at the position, if not at the end.
    fn at(&self) -> Option<u8> {
        self.ahead(0)
    }

    /// The byte `n` after the position, if there is one.
    fn ahead(&self, n: usize) -> Option<u8> {
        self.s.get(self.p + n).copied()
    }

    fn at_end(&self) -> bool {
        self.at().is_none()
    }

    /// Goes over spaces and tabs.
    fn skip_blanks(&mut self) {
        self.take_while(|c| c == b'\t' || c == b' ');
    }

    /// Goes over the bytes `wanted` accepts, and gives them.
    fn take_while(&mut self, wanted: impl Fn(u8) -> bool) -> &'a [u8] {
        let start = self.p;
        while self.at().is_some_and(&wanted) {
            self.p += 1;
        }
        &self.s[start..self.p]
    }
}

impl Multipart {
    /// Sets `MULTIPART_INVALID_QUOTING` when `data`, a value not enclosed in
    /// double quotes, contains a single quote.
    fn validate_quotes(&mut self, cx: &dyn Context, data: &[u8], double_quoted: bool) {
        if double_quoted {
            return;
        }
        for &c in data {
            if c == b'\'' {
                ms_dbg!(
                    cx,
                    9,
                    "Multipart: Invalid quoting detected: {} length {} bytes",
                    String::from_utf8_lossy(data),
                    data.len()
                );
                self.flags.invalid_quoting = true;
            }
        }
    }

    /// Parses the Content-Disposition header of the part `mpp`: `c_d_value`
    /// is the header value, `offset` where it starts. Gives whether
    /// `filename` or `filename*` has blanks before its `=`
    /// (`filename ="a"`), which a parser that looks for `filename=` does
    /// not see as a file.
    pub(super) fn parse_content_disposition(
        &mut self,
        cx: &mut dyn Context,
        mpp: &mut MultipartPart,
        c_d_value: &[u8],
        offset: usize,
    ) -> Result<bool, Invalid> {
        let cd = c_d_value;
        let mut filename_spaced = false;

        // accept only what we understand
        if !cd.starts_with(b"form-data") {
            return Err(Invalid::NotFormData);
        }

        // see if there are any other parts to parse
        let mut c = Cursor { s: cd, p: 9 };
        c.skip_blanks();
        if c.at_end() {
            return Ok(false);
        }
        if c.at() != Some(b';') {
            return Err(Invalid::NoSemicolonAfterFormData);
        }
        c.p += 1;

        // parse the appended parts
        while !c.at_end() {
            c.skip_blanks();
            if c.at_end() {
                return Err(Invalid::NothingAfterSemicolon);
            }

            let name = c.take_while(|b| b != b'=' && b != b'\t' && b != b' ');
            if c.at_end() {
                return Err(Invalid::EndsInName);
            }

            let spaced = c.at() != Some(b'=');
            c.skip_blanks();
            if c.at_end() {
                return Err(Invalid::EndsAfterName);
            }
            if c.at() != Some(b'=') {
                return Err(Invalid::NoEqualsAfterName);
            }
            if spaced && (name == b"filename" || name == b"filename*") {
                filename_spaced = true;
            }
            c.p += 1;

            c.skip_blanks();
            if c.at_end() {
                return Err(Invalid::NoValue);
            }

            let (value, double_quoted) = if name == b"filename*" {
                (self.extended_value(cx, mpp, &mut c, offset)?, false)
            } else if c.at() == Some(b'"') || c.at() == Some(b'\'') {
                self.quoted_value(&mut c)?
            } else {
                (c.take_while(Self::is_token_char).to_vec(), false)
            };

            let value_offset = offset.wrapping_add(c.p - value.len());
            self.set_parameter(cx, mpp, name, value, double_quoted, value_offset)?;

            // After the value: the end, or a semicolon and the next
            // parameter.
            if !c.at_end() {
                c.skip_blanks();
                if !c.at_end() {
                    if c.at() != Some(b';') {
                        c.p -= 1;
                        // A quote before the character that is not a `;`
                        // (`name="a"b`), or that character itself
                        // (`name=a"b"`, `name="a" 'b'`).
                        let is_quote = |b: Option<u8>| matches!(b, Some(b'\'' | b'"'));
                        if is_quote(c.at()) || is_quote(c.ahead(1)) {
                            ms_dbg!(
                                cx,
                                9,
                                "Multipart: Invalid quoting detected: {} length {} bytes",
                                String::from_utf8_lossy(&cd[c.p..]),
                                cd.len() - c.p
                            );
                            self.flags.invalid_quoting = true;
                        }
                        return Err(Invalid::NoSemicolonAfterValue);
                    }
                    c.p += 1; // move over the semi-colon
                }
            }
        }

        // filename* takes precedence over filename, so we set the variable
        // accordingly
        if !mpp.filename_star.value.is_empty() {
            cx.add(Entries::MultipartFileName, &mpp.name.value, &mpp.filename_star.value, mpp.filename_star.offset);

            if !mpp.filename_charset.value.is_empty() {
                cx.add(
                    Entries::MultipartFileNameCharset,
                    &mpp.name.value,
                    &mpp.filename_charset.value,
                    mpp.filename_charset.offset,
                );
            }
            if !mpp.filename_language.value.is_empty() {
                cx.add(
                    Entries::MultipartFileNameLanguage,
                    &mpp.name.value,
                    &mpp.filename_language.value,
                    mpp.filename_language.offset,
                );
            }
        } else if !mpp.filename.value.is_empty() {
            cx.add(Entries::MultipartFileName, &mpp.name.value, &mpp.filename.value, mpp.filename.offset);
        }

        Ok(filename_spaced)
    }

    /// The value of `filename*`: `charset'[language]'percent-encoded name`.
    /// Keeps the charset and the language in `mpp`, and gives the name
    /// still encoded.
    fn extended_value(
        &mut self,
        cx: &dyn Context,
        mpp: &mut MultipartPart,
        c: &mut Cursor<'_>,
        offset: usize,
    ) -> Result<Vec<u8>, Invalid> {
        let charset = c.take_while(|b| b.is_ascii_alphanumeric() || MIME_CHARSET_SPECIAL.contains(&b));
        if c.at() != Some(b'\'') || charset.is_empty() {
            // Must be at least one legit char before ' for start of
            // language. A double quote there (`filename*="UTF-8''a"`) is
            // invalid quoting too. A single quote is not counted: it is
            // the end of an empty charset (`filename*=''a`), which cannot
            // be told from a value in single quotes.
            if c.at() == Some(b'"') {
                self.flags.invalid_quoting = true;
            }
            return Err(Invalid::NoCharset);
        }
        mpp.filename_charset.value = charset.to_vec();
        mpp.filename_charset.offset = offset.wrapping_add(c.p - charset.len());
        ms_dbg!(
            cx,
            4,
            "Multipart: Content-Disposition filename* charset: {}.",
            String::from_utf8_lossy(&mpp.filename_charset.value)
        );
        c.p += 1;

        let language = c.take_while(|b| b != b'\'');
        if c.at() != Some(b'\'') {
            self.flags.invalid_quoting = true;
            return Err(Invalid::NoEndOfLanguage);
        }
        mpp.filename_language.value = language.to_vec();
        mpp.filename_language.offset = offset.wrapping_add(c.p - language.len());
        ms_dbg!(
            cx,
            4,
            "Multipart: Content-Disposition filename* language: {}.",
            String::from_utf8_lossy(&mpp.filename_language.value)
        );
        c.p += 1;

        // Now read what should be the actual filename
        let start = c.p;
        while !c.at_end() && c.at() != Some(b';') {
            if c.at() == Some(b'%') {
                if !(1..=2).all(|n| c.ahead(n).is_some_and(|b| b.is_ascii_hexdigit())) {
                    return Err(Invalid::BadPercentEncoding);
                }
                c.p += 3;
            } else if c.at().is_some_and(|b| b.is_ascii_alphanumeric() || ATTR_CHAR_SPECIAL.contains(&b)) {
                c.p += 1;
            } else {
                // A quote in the name: `filename*=UTF-8''"a.txt"`.
                if matches!(c.at(), Some(b'"' | b'\'')) {
                    self.flags.invalid_quoting = true;
                }
                return Err(Invalid::BadFilenameCharacter);
            }
        }
        Ok(c.s[start..c.p].to_vec())
    }

    /// A value in double or single quotes, unescaped, and whether the
    /// quotes are double.
    /// Both quotes are accepted as some backends accept them, but `'` is
    /// invalid: `MULTIPART_INVALID_QUOTING` is set so that the rules can
    /// deal with it.
    fn quoted_value(&mut self, c: &mut Cursor<'_>) -> Result<(Vec<u8>, bool), Invalid> {
        let quote = c.at().unwrap_or_default();
        if quote == b'\'' {
            self.flags.invalid_quoting = true;
        }

        c.p += 1;
        if c.at_end() {
            self.flags.invalid_quoting = true;
            return Err(Invalid::OnlyAnOpeningQuote);
        }

        let mut value = Vec::new();
        while let Some(mut b) = c.at() {
            if b == b'\\' {
                let Some(escaped) = c.ahead(1) else {
                    self.flags.invalid_quoting = true;
                    return Err(Invalid::EndsWithBackslash);
                };
                // Only the quote and \ can be escaped. Anything else is
                // improper escaping, allowed because IE sends improperly
                // escaped content and there is nothing we can do about it.
                if escaped == quote || escaped == b'\\' {
                    c.p += 1;
                    b = escaped;
                }
            } else if b == quote {
                break;
            }

            value.push(b);
            c.p += 1;
        }

        if c.at() != Some(quote) {
            self.flags.invalid_quoting = true;
            return Err(Invalid::NoClosingQuote);
        }
        c.p += 1; // go over the quote at the end
        Ok((value, quote == b'"'))
    }

    /// Stores the parameter `name` of the header in `mpp`.
    fn set_parameter(
        &mut self,
        cx: &mut dyn Context,
        mpp: &mut MultipartPart,
        name: &[u8],
        value: Vec<u8>,
        double_quoted: bool,
        value_offset: usize,
    ) -> Result<(), Invalid> {
        match name {
            b"name" => {
                self.validate_quotes(cx, &value, double_quoted);

                // A second name refuses the header, and is not a name of
                // the body (`MULTIPART_NAME`).
                if !mpp.name.value.is_empty() {
                    self.flags.duplicate_part_header = true;
                    ms_dbg!(
                        cx,
                        4,
                        "Multipart: Warning: Duplicate Content-Disposition name: {}. Previously: {}",
                        String::from_utf8_lossy(&value),
                        String::from_utf8_lossy(&mpp.name.value)
                    );
                    return Err(Invalid::DuplicateName);
                }
                cx.add(Entries::MultipartName, &value, &value, value_offset);
                ms_dbg!(cx, 9, "Multipart: Content-Disposition name: {}.", String::from_utf8_lossy(&value));
                mpp.name.value = value;
                mpp.name.offset = value_offset;
            }
            b"filename" => {
                // A second `filename` is refused (`filename*` is counted apart).
                if !mpp.filename.value.is_empty() {
                    self.flags.duplicate_part_header = true;
                    ms_dbg!(
                        cx,
                        4,
                        "Multipart: Warning: Duplicate Content-Disposition filename: {}.",
                        String::from_utf8_lossy(&value)
                    );
                    return Err(Invalid::DuplicateFilename);
                }
                self.validate_quotes(cx, &value, double_quoted);
                ms_dbg!(cx, 9, "Multipart: Content-Disposition filename: {}.", String::from_utf8_lossy(&value));
                mpp.filename.value = value;
                mpp.filename.offset = value_offset;
            }
            b"filename*" => {
                // A second `filename*` is refused (`filename` is counted apart).
                if !mpp.filename_star.value.is_empty() {
                    self.flags.duplicate_part_header = true;
                    ms_dbg!(
                        cx,
                        4,
                        "Multipart: Warning: Duplicate Content-Disposition filename*: {}.",
                        String::from_utf8_lossy(&value)
                    );
                    return Err(Invalid::DuplicateFilename);
                }

                let mut decoded_value = value;
                if modsecurity_transformations::url::decode_percent(&mut decoded_value) > 0 {
                    self.flags.invalid_part = true;
                }
                mpp.filename_star.value = decoded_value;
                mpp.filename_star.offset = value_offset;
                ms_dbg!(
                    cx,
                    9,
                    "Multipart: Content-Disposition filename*: {}.",
                    String::from_utf8_lossy(&mpp.filename_star.value)
                );
            }
            _ => return Err(Invalid::UnknownParameter),
        }
        Ok(())
    }
}
