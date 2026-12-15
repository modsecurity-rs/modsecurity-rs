//! The `t:replaceComments` transformation: replaces each `/* */` comment
//! (also an unterminated one) with a single space.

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
            } else {
                input[j] = input[i];
                i += 1;
                j += 1;
            }
        } else if input[i..].starts_with(b"*/") {
            incomment = false;
            i += 2;
            input[j] = b' ';
            j += 1;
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
    use crate::Transformation::ReplaceComments;

    #[test]
    fn replaces_each_comment_with_a_space() {
        assert_eq!(ReplaceComments.of(b"a/*x*/b"), b"a b");
        assert_eq!(ReplaceComments.of(b"a/**/b/**/c"), b"a b c");
        assert_eq!(ReplaceComments.of(b"/*/"), b" ");
    }

    #[test]
    fn an_unterminated_comment_becomes_a_space() {
        assert_eq!(ReplaceComments.of(b"a/*xyz"), b"a ");
    }

    #[test]
    fn other_comment_syntaxes_are_kept() {
        assert_eq!(ReplaceComments.of(b"a*/b"), b"a*/b");
        assert_eq!(ReplaceComments.of(b"a<!--x-->b--c#d"), b"a<!--x-->b--c#d");
        assert_eq!(ReplaceComments.of(b""), b"");
    }
}
