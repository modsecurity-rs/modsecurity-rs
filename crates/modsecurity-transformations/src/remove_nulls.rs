//! The `t:removeNulls` transformation: removes NUL bytes.

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    value.retain(|&c| c != 0);
}
