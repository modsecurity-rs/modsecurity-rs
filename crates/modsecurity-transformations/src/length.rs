//! The `t:length` transformation: the length of the value in bytes, in
//! decimal digits.

use std::io::Write;

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    let len = value.len();
    value.clear();
    // Writing to a Vec cannot fail.
    let _ = write!(value, "{len}");
}
