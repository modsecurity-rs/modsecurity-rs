//! String helpers: hex conversions, splitting, truncation and number parsing.
//!
//! Request data and rule values are byte strings, so the helpers here operate
//! on `&[u8]`/`Vec<u8>`. Helpers that only ever see configuration text also
//! have `&str` conveniences.

pub use modsecurity_codec::chars::{
    escape_quotes, getline_split, is_space, limit_to, split, ssplit_pair, to_hex_if_needed, to_hex_limited,
};
pub use modsecurity_codec::hex::encode as string_to_hex;

/// The bytes of `s`, or `-` when it is missing or empty.
pub fn dash_if_empty(s: Option<&[u8]>) -> &[u8] {
    s.filter(|s| !s.is_empty()).unwrap_or(b"-")
}

/// The number written as `text` in decimal digits only (no sign, no white
/// space), when it fits `T`: how the numbers of a configuration are read.
pub fn parse_digits<T: std::str::FromStr>(text: &str) -> Option<T> {
    let digits = !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit());
    text.parse().ok().filter(|_| digits)
}
