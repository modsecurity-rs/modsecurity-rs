//! The `t:removeComments` transformation: removes `/* */` and `<!-- -->`
//! comments, and cuts the value at `--` or `#`.

use modsecurity_codec::find::first_of;

/// Transforms `value` in place: the text outside comments is moved down
/// in blocks, from one mark to the next.
pub fn transform(value: &mut Vec<u8>) {
    let mut written = 0;
    let mut read = 0;
    // The first `#` at or after `read`: searched for again only once a
    // comment has passed over it, so that the value is read for it once.
    let mut hash = first_of(b"#", value);
    loop {
        if hash.is_some_and(|at| at < read) {
            hash = first_of(b"#", &value[read..]).map(|at| read + at);
        }
        let (text, mark) = match next_mark(value, read, hash) {
            Some((at, mark)) => (at, Some(mark)),
            None => (value.len(), None),
        };
        value.copy_within(read..text, written);
        written += text - read;
        match mark {
            Some(Mark::Open(len)) => match comment_end(&value[text + len..]) {
                Some(end) => read = text + len + end,
                // An unterminated comment becomes a space.
                None => {
                    value[written] = b' ';
                    written += 1;
                    break;
                }
            },
            // `--`, `#` or the end: the value is cut here.
            Some(Mark::Cut) | None => break,
        }
    }
    value.truncate(written);
}

/// What starts at a position outside a comment.
enum Mark {
    /// `/*` or `<!--`, of this length.
    Open(usize),
    /// `--` or `#`: what follows is dropped.
    Cut,
}

/// The first mark at or after `from`, given the first `#` there: where it
/// is, and what it is.
fn next_mark(value: &[u8], from: usize, hash: Option<usize>) -> Option<(usize, Mark)> {
    let mut at = from;
    while let Some(found) = first_of(b"/<-", &value[at..hash.unwrap_or(value.len())]) {
        at += found;
        match &value[at..] {
            [b'/', b'*', ..] => return Some((at, Mark::Open(2))),
            [b'<', b'!', b'-', b'-', ..] => return Some((at, Mark::Open(4))),
            [b'-', b'-', ..] => return Some((at, Mark::Cut)),
            _ => at += 1,
        }
    }
    hash.map(|at| (at, Mark::Cut))
}

/// Where the comment `text` is in ends: after its first `*/` or `-->`
/// (either closes either kind).
fn comment_end(text: &[u8]) -> Option<usize> {
    let mut at = 0;
    while let Some(found) = first_of(b"*-", &text[at..]) {
        at += found;
        match &text[at..] {
            [b'*', b'/', ..] => return Some(at + 2),
            [b'-', b'-', b'>', ..] => return Some(at + 3),
            _ => at += 1,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::Transformation::RemoveComments;
    use crate::testing::every_input;

    /// The transformation as a byte-at-a-time state machine, the way it
    /// was first written: [`transform`] must give the same values.
    fn reference(input: &mut Vec<u8>) {
        let input_len = input.len();
        let mut incomment = false;
        let mut i = 0usize;
        let mut j = 0usize;

        while i < input_len {
            if !incomment {
                if input[i..].starts_with(b"/*") {
                    incomment = true;
                    i += 2;
                } else if input[i..].starts_with(b"<!--") {
                    incomment = true;
                    i += 4;
                } else if input[i..].starts_with(b"--") || input[i] == b'#' {
                    // The value is cut here.
                    break;
                } else {
                    input[j] = input[i];
                    i += 1;
                    j += 1;
                }
            } else if input[i..].starts_with(b"*/") {
                incomment = false;
                i += 2;
            } else if input[i..].starts_with(b"-->") {
                incomment = false;
                i += 3;
            } else {
                i += 1;
            }
        }

        if incomment {
            input[j] = b' ';
            j += 1;
        }

        input.truncate(j);
    }

    #[test]
    fn removes_c_and_html_comments() {
        assert_eq!(RemoveComments.of(b"a/*x*/b"), b"ab");
        assert_eq!(RemoveComments.of(b"a<!--x-->b"), b"ab");
        assert_eq!(RemoveComments.of(b"un/**/ion"), b"union");
        assert_eq!(RemoveComments.of(b"UNION/**//**/SELECT"), b"UNIONSELECT");
        assert_eq!(RemoveComments.of(b"foo<!-- first comment --><!-- second comment -->bar"), b"foobar");
        // `--` inside a C comment does not end it.
        assert_eq!(RemoveComments.of(b"/* -- */x"), b"x");
    }

    #[test]
    fn cuts_the_value_at_double_dash_or_hash() {
        assert_eq!(RemoveComments.of(b"select 1 -- rest"), b"select 1 ");
        assert_eq!(RemoveComments.of(b"a#b"), b"a");
        assert_eq!(RemoveComments.of(b"--"), b"");
    }

    #[test]
    fn an_unterminated_comment_becomes_a_space() {
        assert_eq!(RemoveComments.of(b"a/*xyz"), b"a ");
        assert_eq!(RemoveComments.of(b"a<!--x"), b"a ");
    }

    #[test]
    fn lone_comment_characters_are_kept() {
        assert_eq!(RemoveComments.of(b"a-b/c*d<!e"), b"a-b/c*d<!e");
        assert_eq!(RemoveComments.of(b"a*/b"), b"a*/b");
        assert_eq!(RemoveComments.of(b""), b"");
    }

    #[test]
    fn gives_what_the_state_machine_gives() {
        every_input(b"/*<!->#a", 6, |input| {
            let mut expected = input.to_vec();
            reference(&mut expected);
            assert_eq!(RemoveComments.of(input), expected, "{:?}", String::from_utf8_lossy(input));
        });
    }
}
