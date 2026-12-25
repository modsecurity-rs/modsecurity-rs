//! libxml2 (feature `libxml2`).
//!
//! - [`parse_document`] reads a text into a [`Document`], and
//!   [`parse_elements`] reports its elements to an [`ElementHandler`];
//! - [`Document::xpath`] gives the content of nodes;
//! - a document is validated against a [`Dtd`] or a [`Schema`].

use std::cell::Cell;
use std::ffi::{CString, c_char, c_int};
use std::ptr;

mod document;
mod elements;
mod ffi;
mod parser;
mod validation;

pub use document::{Document, XPathError};
pub use elements::{Attribute, Element, ElementHandler, Namespace, parse_elements};
pub use parser::{Outcome, parse_document};
pub use validation::{Dtd, Message, Schema, SchemaError};

/// Initialises libxml2, once per process (later calls do nothing):
/// `xmlInitParser()` and the built-in types of XML schemas.
///
/// libxml2 sets those types up on the first schema it parses, and that is
/// not thread safe: two threads parsing their first schemas at once fail
/// to load them ("the given type is not a built-in type") or free memory
/// twice (libxml2 2.14). Set up here before any schema is parsed, they are
/// only read afterwards. [`Schema::load`] calls this, so that no caller
/// has to.
pub fn init() {
    static INIT: std::sync::Once = std::sync::Once::new();
    // SAFETY: both take no arguments; `Once` runs them on one thread, once,
    // before any other call of this function returns.
    INIT.call_once(|| unsafe {
        ffi::xmlInitParser();
        ffi::xmlSchemaInitTypes();
    });
}

thread_local! {
    /// What [`allow_external_entities`] last set on this thread (libxml2's
    /// loader setting is per thread too).
    static EXTERNAL_ENTITIES: Cell<bool> = const { Cell::new(true) };
}

/// Whether the parsers of this thread may load external entities (the
/// libxml2 default loader) or load none (`SecXMLExternalEntity Off`). The
/// setting also applies to the files [`Dtd::load`] and [`Schema::load`]
/// read: with external entities off, they load nothing.
pub fn allow_external_entities(allowed: bool) {
    EXTERNAL_ENTITIES.set(allowed);
    /// An external entity loader that loads nothing.
    unsafe extern "C" fn load_nothing(_uri: *const c_char, _enc: c_int) -> *mut ffi::xmlParserInputBuffer {
        ptr::null_mut()
    }
    let loader: ffi::xmlParserInputBufferCreateFilenameFunc =
        if allowed { ffi::__xmlParserInputBufferCreateFilename } else { load_nothing };
    // SAFETY: sets libxml2's (thread local) external entity loader to a
    // function with the expected signature.
    unsafe {
        ffi::xmlParserInputBufferCreateFilenameDefault(Some(loader));
    }
}

/// Whether this thread's parsers may load external entities, as
/// [`allow_external_entities`] last set it (they may until it is called):
/// whether [`Dtd::load`] and [`Schema::load`] can read their file.
pub fn external_entities_allowed() -> bool {
    EXTERNAL_ENTITIES.get()
}

/// A NUL terminated copy of `s`, cut at its first NUL byte (libxml2 takes
/// C strings, which cannot hold one).
fn c_string(s: &[u8]) -> CString {
    CString::new(s.split(|&c| c == 0).next().unwrap_or_default()).expect("no NUL byte")
}
