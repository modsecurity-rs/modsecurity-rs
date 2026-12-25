//! Reading and writing byte strings that need not be text.
//!
//! Encodings:
//! - [`hex`]: hexadecimal digits;
//! - [`url`]: `%XX` and `+`;
//! - [`base64`]: encoding, and strict and lenient decoding;
//! - [`in_place`]: the loop that decoders share whose escapes are never
//!   shorter than what they decode to;
//! - [`json_writer`]: JSON of values that may not be UTF-8.
//!
//! Looking at bytes:
//! - [`search`]: for a byte string, or for a byte of a small set;
//! - [`split`]: the parts of a byte string;
//! - [`integer`]: the integer a byte string starts with;
//! - [`ascii`]: kinds of characters;
//! - [`classes`]: the kinds of bytes a value has.
//!
//! Text for messages:
//! - [`log_text`]: values escaped and cut to a length;
//! - [`io_error`]: why an operation on a file failed.
//!
//! A NUL byte is a byte as any other. A caller for whom it ends the value
//! cuts it there first ([`split::up_to_nul`]).

#![forbid(unsafe_code)]

pub mod ascii;
pub mod base64;
pub mod classes;
pub mod hex;
pub mod in_place;
pub mod integer;
pub mod io_error;
pub mod json_writer;
pub mod log_text;
pub mod search;
pub mod split;
pub mod url;
