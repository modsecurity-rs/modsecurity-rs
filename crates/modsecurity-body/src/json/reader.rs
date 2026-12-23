//! A JSON reader: gives the parts of a document one by one ([`Reader::next`]).
//!
//! It reads the JSON of RFC 8259, and some that is not. The rules must see
//! what an application behind them would read, and the rest of a body that is
//! refused is hidden from them, so what other parsers let through is
//! accepted: half of a surrogate pair (`"\ud83d"`: valid JSON, which some
//! parsers refuse), UTF-8 that is longer than it should be or encodes a
//! surrogate, and vertical tabs and form feeds between tokens. This is what
//! yajl accepts, the parser of the C++ library, and the errors are worded as
//! its own.
//!
//! The reader keeps the open containers in a list of its own, so nested
//! input cannot overflow the stack.

use std::borrow::Cow;
use std::ops::Range;

/// Why a document is refused.
pub type Error = &'static str;

const PREMATURE_EOF: Error = "parse error: premature EOF";

/// A part of a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event<'a> {
    Null,
    Bool(bool),
    /// A number, as written.
    Number(&'a [u8]),
    /// A string, decoded. It is a part of the input when it has no escapes.
    String(Cow<'a, [u8]>),
    /// The key of the value that follows, in an object.
    Key(Cow<'a, [u8]>),
    StartObject,
    StartArray,
    /// The end of the innermost object or array.
    End,
}

/// What may come next in the document.
#[derive(Debug, Clone, Copy)]
enum Expect {
    Value,
    /// After `[`: a value, or the end of the array.
    FirstValue,
    /// After `{`: a key, or the end of the object.
    FirstKey,
    /// After a value: a comma or the end of the container; outside of one,
    /// the end of the document.
    AfterValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Container {
    Object,
    Array,
}

/// Reads a complete document.
#[derive(Debug)]
pub struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
    /// Where the last value starts.
    value_start: usize,
    expect: Expect,
    open: Vec<Container>,
}

impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Reader { input, pos: 0, value_start: 0, expect: Expect::Value, open: Vec::new() }
    }

    /// Where the scalar that [`Self::next`] just gave is in the input: its
    /// text as written, a string with its quotes.
    pub fn scalar_at(&self) -> Range<usize> {
        self.value_start..self.pos
    }

    /// The next part of the document; `None` at its end.
    #[allow(clippy::should_implement_trait)] // An iterator would go on after an error.
    pub fn next(&mut self) -> Result<Option<Event<'a>>, Error> {
        self.skip_space();
        let expect = self.expect;
        match expect {
            Expect::Value => self.value(),
            Expect::FirstValue if self.eat(b']') => Ok(self.end()),
            Expect::FirstValue => self.value(),
            Expect::FirstKey if self.eat(b'}') => Ok(self.end()),
            Expect::FirstKey => self.key(),
            Expect::AfterValue => match self.open.last().copied() {
                None if self.pos == self.input.len() => Ok(None),
                None => Err("parse error: trailing garbage"),
                Some(Container::Object) if self.eat(b'}') => Ok(self.end()),
                Some(Container::Object) if self.eat(b',') => {
                    self.skip_space();
                    self.key()
                }
                Some(Container::Object) => {
                    self.unexpected("parse error: after key and value, inside map, I expect ',' or '}'")
                }
                Some(Container::Array) if self.eat(b']') => Ok(self.end()),
                Some(Container::Array) if self.eat(b',') => {
                    self.skip_space();
                    self.value()
                }
                Some(Container::Array) => self.unexpected("parse error: after array element, I expect ',' or ']'"),
            },
        }
    }

    fn end(&mut self) -> Option<Event<'a>> {
        self.open.pop();
        self.expect = Expect::AfterValue;
        Some(Event::End)
    }

    fn value(&mut self) -> Result<Option<Event<'a>>, Error> {
        self.value_start = self.pos;
        let event = if self.eat(b'{') {
            self.open.push(Container::Object);
            self.expect = Expect::FirstKey;
            Event::StartObject
        } else if self.eat(b'[') {
            self.open.push(Container::Array);
            self.expect = Expect::FirstValue;
            Event::StartArray
        } else if matches!(self.peek(), Some(b'}' | b']' | b':' | b',')) {
            return Err("parse error: unallowed token at this point in JSON text");
        } else {
            self.expect = Expect::AfterValue;
            self.scalar()?
        };
        Ok(Some(event))
    }

    /// A key and the colon after it.
    fn key(&mut self) -> Result<Option<Event<'a>>, Error> {
        if self.peek() != Some(b'"') {
            return self.unexpected("parse error: invalid object key (must be a string)");
        }
        let key = self.string()?;
        self.skip_space();
        if !self.eat(b':') {
            return self.unexpected("parse error: object key and value must be separated by a colon (':')");
        }
        self.expect = Expect::Value;
        Ok(Some(Event::Key(key)))
    }

    /// The error for what is here instead of what `error` expects: `error`,
    /// unless what is here is wrong in itself.
    fn unexpected<T>(&mut self, error: Error) -> Result<T, Error> {
        if !matches!(self.peek(), Some(b'{' | b'}' | b'[' | b']' | b':' | b',')) {
            self.scalar()?;
        }
        Err(error)
    }

    fn scalar(&mut self) -> Result<Event<'a>, Error> {
        match self.peek() {
            None => Err(PREMATURE_EOF),
            Some(b'"') => self.string().map(Event::String),
            Some(b'-' | b'0'..=b'9') => self.number().map(Event::Number),
            Some(b't') => self.literal(b"true", Event::Bool(true)),
            Some(b'f') => self.literal(b"false", Event::Bool(false)),
            Some(b'n') => self.literal(b"null", Event::Null),
            Some(b'/') => Err("lexical error: probable comment found in input text, comments are not enabled."),
            Some(_) => Err("lexical error: invalid char in json text."),
        }
    }

    fn literal(&mut self, literal: &[u8], event: Event<'a>) -> Result<Event<'a>, Error> {
        let rest = &self.input[self.pos..];
        if rest.starts_with(literal) {
            self.pos += literal.len();
            Ok(event)
        } else if literal.starts_with(rest) {
            Err(PREMATURE_EOF)
        } else {
            Err("lexical error: invalid string in json text.")
        }
    }

    fn number(&mut self) -> Result<&'a [u8], Error> {
        let start = self.pos;
        if self.eat(b'-') {
            self.digit_or("lexical error: malformed number, a digit is required after the minus sign.")?;
        }
        // Nothing follows a leading zero.
        if !self.eat(b'0') {
            self.skip_digits();
        }
        if self.eat(b'.') {
            self.digit_or("lexical error: malformed number, a digit is required after the decimal point.")?;
            self.skip_digits();
        }
        if self.eat(b'e') || self.eat(b'E') {
            let _sign = self.eat(b'+') || self.eat(b'-');
            self.digit_or("lexical error: malformed number, a digit is required after the exponent.")?;
            self.skip_digits();
        }
        Ok(&self.input[start..self.pos])
    }

    /// `error`, unless a digit is next.
    fn digit_or(&self, error: Error) -> Result<(), Error> {
        match self.peek() {
            None => Err(PREMATURE_EOF),
            Some(b'0'..=b'9') => Ok(()),
            Some(_) => Err(error),
        }
    }

    fn skip_digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
    }

    /// The string that starts here, at its quote.
    fn string(&mut self) -> Result<Cow<'a, [u8]>, Error> {
        self.pos += 1;
        let mut text = Cow::Borrowed(self.unescaped()?);
        while !self.eat(b'"') {
            let text = text.to_mut();
            self.escape(text)?;
            text.extend_from_slice(self.unescaped()?);
        }
        Ok(text)
    }

    /// The part of a string before the next escape or its closing quote.
    fn unescaped(&mut self) -> Result<&'a [u8], Error> {
        let start = self.pos;
        loop {
            match self.peek() {
                None => return Err(PREMATURE_EOF),
                Some(b'"' | b'\\') => return Ok(&self.input[start..self.pos]),
                Some(..0x20) => return Err("lexical error: invalid character inside string."),
                Some(0x20..0x80) => self.pos += 1,
                Some(_) => self.pos += multibyte_len(&self.input[self.pos..])?,
            }
        }
    }

    /// Decodes the escape that starts here, at its backslash, onto `text`.
    fn escape(&mut self, text: &mut Vec<u8>) -> Result<(), Error> {
        let escaped = *self.input.get(self.pos + 1).ok_or(PREMATURE_EOF)?;
        self.pos += 2;
        text.push(match escaped {
            b'"' | b'\\' | b'/' => escaped,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'u' => return self.unicode_escape(text),
            _ => return Err("lexical error: inside a string, '\\' occurs before a character which it may not."),
        });
        Ok(())
    }

    /// Decodes `\uXXXX`, from its digits, and the second half of a surrogate
    /// pair. A first half alone is `?`; a second half alone is encoded as if
    /// it were a character.
    fn unicode_escape(&mut self, text: &mut Vec<u8>) -> Result<(), Error> {
        let mut code = self.hex4()?;
        if (0xD800..0xDC00).contains(&code) {
            let after_first = self.pos;
            let second = if self.input[self.pos..].starts_with(b"\\u") {
                self.pos += 2;
                self.hex4()?
            } else {
                0
            };
            if (0xDC00..0xE000).contains(&second) {
                code = 0x10000 + ((code & 0x3FF) << 10 | (second & 0x3FF));
            } else {
                // The escape that follows, if there is one, is read by itself.
                self.pos = after_first;
                code = u32::from(b'?');
            }
        }
        match char::from_u32(code) {
            Some(c) => text.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
            None => {
                text.extend([0xE0 | (code >> 12) as u8, 0x80 | (code >> 6 & 0x3F) as u8, 0x80 | (code & 0x3F) as u8])
            }
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let digits = self.input.get(self.pos..self.pos + 4).ok_or(PREMATURE_EOF)?;
        self.pos += 4;
        digits
            .iter()
            .try_fold(0, |code, &digit| Some(code * 16 + char::from(digit).to_digit(16)?))
            .ok_or("lexical error: invalid (non-hex) character occurs after '\\u' inside string.")
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    /// Skips `byte` if it is next.
    fn eat(&mut self, byte: u8) -> bool {
        let here = self.peek() == Some(byte);
        self.pos += usize::from(here);
        here
    }
}

/// The length of the character of several bytes that `s` starts with: what
/// its first byte says, if as many bytes that continue one follow.
fn multibyte_len(s: &[u8]) -> Result<usize, Error> {
    let len = match s[0] {
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        _ => return Err("lexical error: invalid bytes in UTF8 string."),
    };
    if !s[1..].iter().take(len - 1).all(|b| (0x80..0xC0).contains(b)) {
        return Err("lexical error: invalid bytes in UTF8 string.");
    }
    if s.len() < len { Err(PREMATURE_EOF) } else { Ok(len) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parts of `input`, each scalar with its text in the input, and
    /// the error that ends them.
    fn read(input: &[u8]) -> (Vec<String>, Option<Error>) {
        let mut reader = Reader::new(input);
        let mut seen = Vec::new();
        loop {
            let event = match reader.next() {
                Ok(Some(event)) => event,
                Ok(None) => return (seen, None),
                Err(error) => return (seen, Some(error)),
            };
            let at = input[reader.scalar_at()].escape_ascii();
            seen.push(match event {
                Event::Null => format!("null {at}"),
                Event::Bool(value) => format!("{value} {at}"),
                Event::Number(text) => format!("{} {at}", text.escape_ascii()),
                Event::String(text) => format!("'{}' {at}", text.escape_ascii()),
                Event::Key(text) => format!("{}:", text.escape_ascii()),
                Event::StartObject => "{".to_string(),
                Event::StartArray => "[".to_string(),
                Event::End => "end".to_string(),
            });
        }
    }

    #[test]
    fn the_parts_of_a_document() {
        let (seen, error) = read(br#" { "k" : "ab" , "n":[ -1.5e3,true, null ,false],"o":{},"k":[]} "#);
        let expected = [
            "{",
            "k:",
            "'ab' \\\"ab\\\"",
            "n:",
            "[",
            "-1.5e3 -1.5e3",
            "true true",
            "null null",
            "false false",
            "end",
            "o:",
            "{",
            "end",
            "k:",
            "[",
            "end",
            "end",
        ];
        assert_eq!((seen, error), (expected.map(String::from).to_vec(), None));
        // A document that is only a scalar.
        assert_eq!(read(b"\t42\n"), (vec!["42 42".to_string()], None));
    }

    /// A string is a part of the input unless something in it is escaped.
    #[test]
    fn strings() {
        let string = |text: &str| match Reader::new(text.as_bytes()).next() {
            Ok(Some(Event::String(text))) => (matches!(text, Cow::Borrowed(_)), text.into_owned()),
            other => panic!("{text}: {other:?}"),
        };
        assert_eq!(string("\"a \u{e9}\u{1f600}/\x7f\""), (true, "a \u{e9}\u{1f600}/\x7f".into()));
        assert_eq!(string(r#""\"\\\/\b\f\n\r\t""#), (false, b"\"\\/\x08\x0c\n\r\t".into()));
        assert_eq!(string(r#""x\u0041\u00e9\ud83d\ude00y""#), (false, "xA\u{e9}\u{1f600}y".into()));
        // Halves of a pair, alone or before another escape.
        assert_eq!(string(r#""\ud83d""#).1, b"?");
        assert_eq!(string(r#""\ud83dx\ud83d\n""#).1, b"?x?\n");
        assert_eq!(string(r#""\ud83d\u0041""#).1, b"?A");
        assert_eq!(string(r#""\ud83d\ud83d\ude00""#).1, "?\u{1f600}".as_bytes());
        assert_eq!(string(r#""\ude00""#).1, b"\xed\xb8\x80");
    }

    /// What is not JSON and is read all the same.
    #[test]
    fn leniencies() {
        for (input, seen) in [
            (&b"\x0b1\x0c"[..], "1 1"),
            (b"\"\xc0\xaf\"", r#"'\xc0\xaf' \"\xc0\xaf\""#),
            (b"\"\xed\xa0\x80\"", r#"'\xed\xa0\x80' \"\xed\xa0\x80\""#),
        ] {
            assert_eq!(read(input), (vec![seen.to_string()], None));
        }
        let long = [b'7'; 5000];
        assert_eq!(read(&long).1, None);
    }

    #[test]
    fn errors() {
        for (input, error) in [
            (&b""[..], "parse error: premature EOF"),
            (b"{\"a\":", "parse error: premature EOF"),
            (b"[1", "parse error: premature EOF"),
            (b"\"a", "parse error: premature EOF"),
            (b"\"\xe2\x82", "parse error: premature EOF"),
            (b"\"\\u00", "parse error: premature EOF"),
            (b"tru", "parse error: premature EOF"),
            (b"-", "parse error: premature EOF"),
            (b"{} x", "parse error: trailing garbage"),
            (b"01", "parse error: trailing garbage"),
            (b"[1,]", "parse error: unallowed token at this point in JSON text"),
            (b"{\"a\":1,}", "parse error: invalid object key (must be a string)"),
            (b"{1:1}", "parse error: invalid object key (must be a string)"),
            (b"{\"a\" 1}", "parse error: object key and value must be separated by a colon (':')"),
            (b"{\"a\":1 2}", "parse error: after key and value, inside map, I expect ',' or '}'"),
            (b"[1 2]", "parse error: after array element, I expect ',' or ']'"),
            // What is wrong in itself is said first.
            (b"[1 \"\xff\"]", "lexical error: invalid bytes in UTF8 string."),
            (b"{a}", "lexical error: invalid char in json text."),
            (b"NaN", "lexical error: invalid char in json text."),
            (b"/* */1", "lexical error: probable comment found in input text, comments are not enabled."),
            (b"trux", "lexical error: invalid string in json text."),
            (b"\"\x01\"", "lexical error: invalid character inside string."),
            (b"\"\\x\"", "lexical error: inside a string, '\\' occurs before a character which it may not."),
            (b"\"\\u00g0\"", "lexical error: invalid (non-hex) character occurs after '\\u' inside string."),
            (b"\"\xc3(\"", "lexical error: invalid bytes in UTF8 string."),
            (b"-x", "lexical error: malformed number, a digit is required after the minus sign."),
            (b"1.x", "lexical error: malformed number, a digit is required after the decimal point."),
            (b"1e+x", "lexical error: malformed number, a digit is required after the exponent."),
        ] {
            assert_eq!(read(input).1, Some(error), "{}", input.escape_ascii());
        }
    }

    /// What follows the value is not read as JSON: a string that never ends
    /// is refused as any other byte there.
    #[test]
    fn nothing_is_read_after_the_value() {
        for tail in ["\"", "\"x", " \"x\\", "\n\"a\":1"] {
            assert_eq!(
                read(format!("{{\"a\":1}}{tail}").as_bytes()).1,
                Some("parse error: trailing garbage"),
                "{tail}"
            );
        }
    }

    #[test]
    fn deep_nesting_does_not_use_the_stack() {
        let input = [vec![b'['; 100_000], vec![b']'; 100_000]].concat();
        let (seen, error) = read(&input);
        assert_eq!((seen.len(), error), (200_000, None));
    }
}
