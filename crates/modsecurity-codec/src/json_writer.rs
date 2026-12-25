//! A JSON writer for byte strings: compact, `/` is not escaped, and what
//! it writes is always UTF-8, since a byte that is not of a UTF-8 character
//! is written as the text `\xHH`.

/// JSON being written: values one after the other, in the containers that
/// are open.
#[derive(Debug, Default)]
pub struct JsonWriter {
    json: Vec<u8>,
    /// The containers that are open, the innermost last.
    open: Vec<Container>,
}

#[derive(Debug)]
struct Container {
    is_object: bool,
    /// The strings and values written in it. In an object keys and values
    /// alternate, and both count.
    written: usize,
}

impl JsonWriter {
    /// Writes what separates the next key or value from the one before.
    fn separate(&mut self) {
        let Some(container) = self.open.last_mut() else { return };
        if container.is_object && container.written % 2 == 1 {
            self.json.push(b':');
        } else if container.written > 0 {
            self.json.push(b',');
        }
        container.written += 1;
    }

    fn open(&mut self, bracket: u8, is_object: bool) {
        self.separate();
        self.json.push(bracket);
        self.open.push(Container { is_object, written: 0 });
    }

    fn close(&mut self, bracket: u8) {
        self.open.pop();
        self.json.push(bracket);
    }

    /// Writes a string, or the key of a member.
    pub fn string(&mut self, s: &[u8]) {
        self.separate();
        self.json.push(b'"');
        escape_into(&mut self.json, s);
        self.json.push(b'"');
    }

    /// Writes an integer.
    pub fn integer(&mut self, v: i64) {
        self.separate();
        self.json.extend_from_slice(v.to_string().as_bytes());
    }

    /// Writes `true` or `false`.
    pub fn bool(&mut self, v: bool) {
        self.separate();
        self.json.extend_from_slice(if v { b"true" } else { b"false" });
    }

    /// Writes a value that is JSON already.
    pub fn raw(&mut self, json: &[u8]) {
        self.separate();
        self.json.extend_from_slice(json);
    }

    /// Opens an object.
    pub fn open_object(&mut self) {
        self.open(b'{', true);
    }

    /// Closes the innermost object.
    pub fn close_object(&mut self) {
        self.close(b'}');
    }

    /// Opens an array.
    pub fn open_array(&mut self) {
        self.open(b'[', false);
    }

    /// Closes the innermost array.
    pub fn close_array(&mut self) {
        self.close(b']');
    }

    /// Writes the member `key` of an object, a string.
    pub fn string_member(&mut self, key: &str, value: &[u8]) {
        self.string(key.as_bytes());
        self.string(value);
    }

    /// Writes the member `key` of an object, an integer.
    pub fn integer_member(&mut self, key: &str, value: i64) {
        self.string(key.as_bytes());
        self.integer(value);
    }

    /// The JSON.
    pub fn into_json(self) -> Vec<u8> {
        self.json
    }
}

/// Escapes `s` as the content of a string. A byte that is not of a UTF-8
/// character is written as the text `\xHH`: JSON is UTF-8.
fn escape_into(out: &mut Vec<u8>, s: &[u8]) {
    for chunk in s.utf8_chunks() {
        for &c in chunk.valid().as_bytes() {
            match c {
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'"' => out.extend_from_slice(b"\\\""),
                0x0c => out.extend_from_slice(b"\\f"),
                0x08 => out.extend_from_slice(b"\\b"),
                b'\t' => out.extend_from_slice(b"\\t"),
                c if c < 0x20 => {
                    out.extend_from_slice(b"\\u00");
                    out.extend_from_slice(&crate::hex::upper_pair(c));
                }
                c => out.push(c),
            }
        }
        for &c in chunk.invalid() {
            out.extend_from_slice(b"\\\\x");
            out.extend_from_slice(&crate::hex::lower_pair(c));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A string is written as UTF-8: its characters as they are, the bytes
    /// that are not of one as `\xHH`.
    #[test]
    fn writes_utf8() {
        let mut g = JsonWriter::default();
        g.string("caf\u{e9} \u{5e9} \u{1f600}".as_bytes());
        assert_eq!(g.into_json(), "\"caf\u{e9} \u{5e9} \u{1f600}\"".as_bytes());
        // A byte alone, a character cut short, an overlong form, a surrogate.
        for (bytes, written) in [
            (&b"a\xffb"[..], r#""a\\xffb""#),
            (b"\xc3", r#""\\xc3""#),
            (b"\xe2\x82", r#""\\xe2\\x82""#),
            (b"\xc0\xaf", r#""\\xc0\\xaf""#),
            (b"\xed\xa0\x80", r#""\\xed\\xa0\\x80""#),
            (b"\xc3\xa9\x80\n", "\"\u{e9}\\\\x80\\n\""),
        ] {
            let mut g = JsonWriter::default();
            g.string(bytes);
            let json = g.into_json();
            assert_eq!(std::str::from_utf8(&json), Ok(written));
            assert!(serde_json::from_slice::<String>(&json).is_ok());
        }
    }

    #[test]
    fn writes_compact_json() {
        let mut g = JsonWriter::default();
        g.open_object();
        g.string_member("a", b"x\"y\n");
        g.integer_member("n", 5);
        g.string(b"arr");
        g.open_array();
        g.string(b"1");
        g.bool(true);
        g.close_array();
        g.close_object();
        assert_eq!(g.into_json(), br#"{"a":"x\"y\n","n":5,"arr":["1",true]}"#);
    }
}
