//! The `t:removeComments` transformation: removes `/* */` and `<!-- -->`
//! comments, and cuts the value at `--` or `#`.

/// Transforms the value in place.
pub fn transform(input: &mut Vec<u8>) {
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

#[cfg(test)]
mod tests {
    use crate::Transformation::RemoveComments;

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
}
