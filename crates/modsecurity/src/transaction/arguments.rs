//! The request arguments (`ARGS`, `ARGS_GET`, `ARGS_POST`), as the query
//! string, a URL-encoded form body, the form fields of a multipart body
//! and the JSON and XML body processors add them.

use std::ops::Range;

use super::Transaction;
use crate::rules_set::Rules;
use crate::variables::variable_origin::VariableOrigin;
use modsecurity_codec::chars::ssplit_pair;
use modsecurity_codec::url::decode_form;

/// Where an argument comes from. Every argument is in `ARGS`; those of
/// the query string are also in `ARGS_GET`, those of a URL-encoded form
/// body and the form fields of a multipart body in `ARGS_POST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArgumentOrigin {
    /// The query string.
    Get,
    /// A URL-encoded form body.
    Post,
    /// A form field of a multipart body.
    Multipart,
    /// A JSON body.
    Json,
    /// An XML body (`SecParseXmlIntoArgs`).
    Xml,
}

impl ArgumentOrigin {
    /// The name the debug log gives it.
    fn name(self) -> &'static str {
        match self {
            ArgumentOrigin::Get => "GET",
            ArgumentOrigin::Post => "POST",
            ArgumentOrigin::Multipart => "BODY",
            ArgumentOrigin::Json => "JSON",
            ArgumentOrigin::Xml => "XML",
        }
    }
}

impl Transaction<'_> {
    /// Adds the argument `key` = `value`; `offset` is where the key is in
    /// the request. `false` when the arguments limit
    /// (`SecArgumentsLimit`) was reached.
    pub(crate) fn add_argument(&mut self, origin: ArgumentOrigin, key: &[u8], value: &[u8], offset: usize) -> bool {
        // The value follows the key and its `=`.
        let value_at = offset + key.len() + 1;
        self.add_argument_at(origin, key, value, offset, value_at..value_at + value.len())
    }

    /// Adds the argument `key` = `value`, which are at `key_offset` and
    /// at `value_at` in the request (as written there: `value_at` may be
    /// longer than `value`). `false` when the arguments limit
    /// (`SecArgumentsLimit`) was reached.
    pub(crate) fn add_argument_at(
        &mut self,
        origin: ArgumentOrigin,
        key: &[u8],
        value: &[u8],
        key_offset: usize,
        value_at: Range<usize>,
    ) -> bool {
        crate::ms_dbg!(
            self,
            4,
            "Adding request argument ({}): name \"{}\", value \"{}\"",
            origin.name(),
            String::from_utf8_lossy(key),
            String::from_utf8_lossy(value)
        );
        if let Some(limit) = self.rules.properties.settings.arguments_limit
            && self.vars.args.len() >= limit as usize
        {
            crate::ms_dbg!(self, 4, "Skipping request argument, over limit ({})", limit);
            return false;
        }
        let (offset, length) = (value_at.start, value_at.len());
        self.vars.args.set_with_len(key, value, offset, length);
        match origin {
            ArgumentOrigin::Get => self.vars.args_get.set_with_len(key, value, offset, length),
            ArgumentOrigin::Post | ArgumentOrigin::Multipart => {
                self.vars.args_post.set_with_len(key, value, offset, length)
            }
            ArgumentOrigin::Json | ArgumentOrigin::Xml => {}
        }
        self.http.args_combined_size += key.len() + value.len();
        let mut size = itoa::Buffer::new();
        let size = size.format(self.http.args_combined_size);
        // The size comes from every argument: each adds its name and value
        // to the origins.
        let origins = [VariableOrigin { offset: key_offset, length: key.len() }, VariableOrigin { offset, length }];
        self.vars.args_combined_size.set_adding_origins(size.as_bytes(), origins);
        true
    }

    /// Adds the arguments of a query string or a URL-encoded form body,
    /// which is at `offset` in the request; a value's origin is its text
    /// as written there. Returns where the first argument over
    /// `SecArgumentsLimit` starts, if one is.
    pub(crate) fn extract_arguments(
        &mut self,
        origin: ArgumentOrigin,
        body: &[u8],
        mut offset: usize,
    ) -> Option<usize> {
        let separator = argument_separator(self.rules);
        let mut refused = None;
        // An empty input or a trailing separator produces no extra
        // argument. Each part is borrowed from the input; only its name and
        // value are copied, to be decoded.
        for part in body.split_inclusive(|&byte| byte == separator) {
            let part = part.strip_suffix(&[separator]).unwrap_or(part);
            let (mut key, mut value) = ssplit_pair(part, b'=');
            // A bad escape in the name counts as well as one in the value.
            let invalid_count = decode_form(&mut key) + decode_form(&mut value);
            if invalid_count > 0 {
                self.vars.url_encoded_error.set_flag(true, self.vars.offset);
            }
            // Form decoding keeps scanning after an argument limit is hit,
            // so a later invalid escape still sets URLENCODED_ERROR.
            let eq = part.iter().position(|&c| c == b'=').unwrap_or(part.len());
            let value_at = offset + eq + 1..(offset + part.len()).max(offset + eq + 1);
            if !self.add_argument_at(origin, &key, &value, offset, value_at) && refused.is_none() {
                refused = Some(offset);
            }
            offset = offset + part.len() + 1;
        }
        refused
    }
}

/// The separator of the arguments of a query string or a URL-encoded body
/// (`SecArgumentSeparator`).
pub(crate) fn argument_separator(rules: &Rules) -> u8 {
    let separator = rules.properties.settings.argument_separator.as_ref();
    separator.and_then(|s| s.as_bytes().first().copied()).unwrap_or(b'&')
}

#[cfg(test)]
mod tests {
    use super::ArgumentOrigin;
    use crate::instance::ModSecurity;
    use crate::test_support::{log, rules as new_rules};
    use crate::transaction::Transaction;
    use crate::variables::variable_origin::VariableOrigin;

    #[test]
    fn form_decoding_preserves_bytes_offsets_and_limit_logging() {
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.argument_separator = Some(";".into());
        rules.properties.settings.arguments_limit = Some(2);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.vars.offset = 77;
        t.extract_arguments(ArgumentOrigin::Post, b"a%00=%ff+;bare;bad=%Q0;", 10);
        assert_eq!(t.vars.args_post.resolve_first(b"a\0").unwrap(), b"\xff ");
        assert_eq!(t.vars.args_post.resolve_first(b"bare").unwrap(), b"");
        assert_eq!(t.vars.args_post.len(), 2);
        assert!(t.vars.args_get.is_empty());
        assert_eq!(t.vars.url_encoded_error.value(), b"1");
        assert_eq!(t.vars.url_encoded_error.offset(), 77);
        assert_eq!(t.vars.args_combined_size.value(), b"8");
        let mut values = Vec::new();
        t.vars.args_combined_size.evaluate_into(&mut values);
        assert_eq!(
            values[0].origin(),
            &[
                VariableOrigin { offset: 10, length: 2 },
                // The value as written, `%ff+` after `a%00=`.
                VariableOrigin { offset: 15, length: 4 },
                VariableOrigin { offset: 20, length: 4 },
                VariableOrigin { offset: 25, length: 0 },
            ]
        );
        assert!(log(&rules).ends_with(&[
            "Adding request argument (POST): name \"bad\", value \"%Q0\"".into(),
            "Skipping request argument, over limit (2)".into(),
        ]));
    }

    /// The origin of a value is its text as written, escapes and all.
    /// (It used to start after the decoded name and have the length of the
    /// decoded value.)
    #[test]
    fn a_value_is_where_it_is_written() {
        let ms = ModSecurity::new();
        let rules = new_rules().build();
        let mut t = Transaction::new(&ms, &rules, None);
        let form = b"pass%77ord=s%65cret&b=%2B";
        assert_eq!(t.extract_arguments(ArgumentOrigin::Post, form, 100), None);
        let mut values = Vec::new();
        t.vars.args_post.resolve(&mut values);
        let written: Vec<_> = values
            .iter()
            .map(|v| {
                let o = v.origin()[0];
                (v.value().to_vec(), form[o.offset - 100..][..o.length].to_vec())
            })
            .collect();
        assert_eq!(written, [(b"secret".to_vec(), b"s%65cret".to_vec()), (b"+".to_vec(), b"%2B".to_vec())]);
    }

    /// An invalid escape in the name of an argument sets URLENCODED_ERROR,
    /// as one in its value does.
    #[test]
    fn invalid_escape_in_an_argument_name() {
        let ms = ModSecurity::new();
        for (body, error) in [(&b"a%zz=b"[..], true), (b"a=b%zz", true), (b"a%41=b%20", false), (b"a%=b", true)] {
            let rules = new_rules();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.extract_arguments(ArgumentOrigin::Get, body, 0);
            assert_eq!(t.vars.url_encoded_error.value() == b"1", error, "{body:?}");
        }
    }

    #[test]
    fn form_separators_preserve_empty_arguments_and_origins() {
        let ms = ModSecurity::new();
        for (body, count) in [(&b""[..], 0), (b"&", 1), (b"&&", 2), (b"a=1&", 1), (b"&a=1&&", 3)] {
            let rules = new_rules();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.extract_arguments(ArgumentOrigin::Get, body, 0);
            assert_eq!(t.vars.args.len(), count, "{body:?}");
            assert_eq!(t.vars.args_get.len(), count);
        }
        // JSON arguments are only in ARGS.
        let rules = new_rules();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.add_argument(ArgumentOrigin::Json, b"a", b"1", 0);
        assert_eq!(t.vars.args.resolve_first(b"a").unwrap(), b"1");
        assert!(t.vars.args_get.is_empty() && t.vars.args_post.is_empty());
    }
}
