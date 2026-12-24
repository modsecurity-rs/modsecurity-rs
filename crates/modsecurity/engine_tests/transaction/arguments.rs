//! The arguments of the query string.

use crate::engine_tests::support::rules as new_rules;
use crate::instance::ModSecurity;
use crate::transaction::Transaction;

/// The variables of the request line, and what a second URI without a
/// query string does: QUERY_STRING keeps the first one, and no argument
/// is added. (Its arguments used to be added again, a second time, as in
/// C++.)
#[test]
fn request_line_variables_and_a_second_uri() {
    let ms = ModSecurity::new();
    let rules = new_rules();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"http://example.com/dir/file.php?a=1&b=%32#frag", b"GET", b"1.1");
    assert_eq!(t.vars.request_line.value(), b"GET http://example.com/dir/file.php?a=1&b=%32#frag HTTP/1.1");
    assert_eq!(t.vars.request_protocol.value(), b"HTTP/1.1");
    assert_eq!(t.vars.request_protocol.offset(), 51);
    assert_eq!((t.vars.query_string.value(), t.vars.query_string.offset()), (&b"a=1&b=%32"[..], 36));
    assert_eq!(t.vars.request_basename.value(), b"file.php");
    assert_eq!(t.vars.request_uri.value(), b"/dir/file.php?a=1&b=2");
    assert_eq!(t.vars.args_get.resolve_first(b"b").unwrap(), b"2");
    assert_eq!(t.vars.args_get.len(), 2);

    t.process_uri(b"/other", b"GET", b"1.1");
    assert_eq!(t.vars.query_string.value(), b"a=1&b=%32");
    assert_eq!(t.vars.request_uri.value(), b"/other");
    assert_eq!(t.vars.args_get.len(), 2);
    assert_eq!(t.vars.args.len(), 2);
}
