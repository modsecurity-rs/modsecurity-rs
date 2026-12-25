//! The `CmdLine` transformation: normalises a command line (drops
//! quotes, backslashes and carets, collapses separators into one space,
//! removes a space before `/` or `(`, and lowercases).

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    let mut written = 0;
    let mut after_space = false;
    for read in 0..value.len() {
        let byte = value[read];
        match byte {
            // Dropped.
            b'"' | b'\'' | b'\\' | b'^' => {}
            // Separators: a run of them becomes one space.
            b' ' | b',' | b';' | b'\t' | b'\r' | b'\n' => {
                if !after_space {
                    value[written] = b' ';
                    written += 1;
                    after_space = true;
                }
            }
            // No space before `/` or `(`.
            b'/' | b'(' => {
                if after_space {
                    written -= 1;
                }
                after_space = false;
                value[written] = byte;
                written += 1;
            }
            // Anything else is copied, lowercased.
            _ => {
                value[written] = byte.to_ascii_lowercase();
                written += 1;
                after_space = false;
            }
        }
    }
    value.truncate(written);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::CmdLine;

    #[test]
    fn drops_quotes_backslashes_and_carets() {
        assert_eq!(CmdLine.of(b"w\\h\"o\'a^m\\i"), b"whoami");
    }

    #[test]
    fn collapses_separators_into_one_space() {
        assert_eq!(CmdLine.of(b"a ,;\t\r\nb"), b"a b");
        assert_eq!(CmdLine.of(b"  a"), b" a");
        assert_eq!(CmdLine.of(b"a "), b"a ");
    }

    #[test]
    fn removes_a_space_before_slash_or_parenthesis() {
        assert_eq!(CmdLine.of(b"cat /etc/passwd"), b"cat/etc/passwd");
        assert_eq!(CmdLine.of(b"echo (x)"), b"echo(x)");
        assert_eq!(CmdLine.of(b"\"Ca^t\" /etc/pass\'wd"), b"cat/etc/passwd");
    }
}
