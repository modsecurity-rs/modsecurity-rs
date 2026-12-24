//! A JSON writer for byte strings: compact, `/` is not escaped, and what
//! it writes is always UTF-8, since a byte that is not of a UTF-8 character
//! is written as the text `\xHH`.

/// JSON being written: values one after the other, in the containers that
/// are open.
#[derive(Debug, Default)]
pub struct JsonWriter {
    buf: Vec<u8>,
    /// Per open container: (is_map, number of items written).
    stack: Vec<(bool, usize)>,
}

impl JsonWriter {
    fn before_value(&mut self) {
        if let Some((is_map, n)) = self.stack.last_mut() {
            if *is_map {
                // keys and values alternate: n counts both
                if *n % 2 == 0 {
                    if *n > 0 {
                        self.buf.push(b',');
                    }
                } else {
                    self.buf.push(b':');
                }
            } else if *n > 0 {
                self.buf.push(b',');
            }
            *n += 1;
        }
    }

    /// Writes a string (or a map key), escaped.
    pub fn string(&mut self, s: &[u8]) {
        self.before_value();
        self.buf.push(b'"');
        escape_into(&mut self.buf, s);
        self.buf.push(b'"');
    }

    /// Writes an integer.
    pub fn integer(&mut self, v: i64) {
        self.before_value();
        self.buf.extend_from_slice(v.to_string().as_bytes());
    }

    /// Writes `true` or `false`.
    pub fn bool(&mut self, v: bool) {
        self.before_value();
        self.buf.extend_from_slice(if v { b"true" } else { b"false" });
    }

    /// Writes a value that is JSON already.
    pub fn raw(&mut self, json: &[u8]) {
        self.before_value();
        self.buf.extend_from_slice(json);
    }

    /// Opens an object.
    pub fn map_open(&mut self) {
        self.before_value();
        self.buf.push(b'{');
        self.stack.push((true, 0));
    }

    /// Closes the innermost object.
    pub fn map_close(&mut self) {
        self.stack.pop();
        self.buf.push(b'}');
    }

    /// Opens an array.
    pub fn array_open(&mut self) {
        self.before_value();
        self.buf.push(b'[');
        self.stack.push((false, 0));
    }

    /// Closes the innermost array.
    pub fn array_close(&mut self) {
        self.stack.pop();
        self.buf.push(b']');
    }

    /// Writes the object member `key`: `value` (a string).
    pub fn add(&mut self, key: &str, value: &[u8]) {
        self.string(key.as_bytes());
        self.string(value);
    }

    /// Writes the object member `key`: `value` (an integer).
    pub fn add_num(&mut self, key: &str, value: i64) {
        self.string(key.as_bytes());
        self.integer(value);
    }

    /// The JSON.
    pub fn into_buf(self) -> Vec<u8> {
        self.buf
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
                    out.extend_from_slice(&crate::hex::upper(c));
                }
                c => out.push(c),
            }
        }
        for &c in chunk.invalid() {
            out.extend_from_slice(b"\\\\x");
            out.extend_from_slice(&crate::hex::lower(c));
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
        assert_eq!(g.into_buf(), "\"caf\u{e9} \u{5e9} \u{1f600}\"".as_bytes());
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
            let json = g.into_buf();
            assert_eq!(std::str::from_utf8(&json), Ok(written));
            assert!(serde_json::from_slice::<String>(&json).is_ok());
        }
    }

    #[test]
    fn writes_compact_json() {
        let mut g = JsonWriter::default();
        g.map_open();
        g.add("a", b"x\"y\n");
        g.add_num("n", 5);
        g.string(b"arr");
        g.array_open();
        g.string(b"1");
        g.bool(true);
        g.array_close();
        g.map_close();
        assert_eq!(g.into_buf(), br#"{"a":"x\"y\n","n":5,"arr":["1",true]}"#);
    }
}
