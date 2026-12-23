//! The `t:urlDecode` transformation: decodes the `%XX` escapes, and `+` as
//! a space. An escape that is not two hex digits is kept as it is.

use modsecurity_codec::url;

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    url::decode_form(value);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::UrlDecode;

    #[test]
    fn invalid_escapes_are_kept() {
        assert_eq!(UrlDecode.of(b"%zz%4"), b"%zz%4");
        assert_eq!(UrlDecode.of(b"%"), b"%");
        // `%u` is an escape of `t:urlDecodeUni` only.
        assert_eq!(UrlDecode.of(b"%u0041"), b"%u0041");
    }
}
