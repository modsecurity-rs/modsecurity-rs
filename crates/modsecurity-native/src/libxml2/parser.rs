//! The parser context of libxml2, and the parser that builds a document.

use std::cell::Cell;
use std::ffi::{CStr, c_int, c_void};
use std::ptr::{self, NonNull};

use super::{Document, ffi};

/// An owned libxml2 parser context, freed (with the document it may hold)
/// on drop.
#[derive(Debug)]
pub(super) struct ParserContext(NonNull<ffi::xmlParserCtxt>);

impl ParserContext {
    /// `xmlCreatePushParserCtxt` with the whole input, which is parsed by
    /// [`Self::finish`]. Parser errors are not printed, and the parser
    /// fetches nothing over the network, loads no external subset,
    /// substitutes no entity and adds no attribute default, whatever the
    /// defaults of the process are (another user of libxml2 in the process
    /// may have changed them).
    pub(super) fn new(sax: *mut ffi::xmlSAXHandler, input: &[u8], filename: Option<&CStr>) -> Option<Self> {
        let filename = filename.map_or(ptr::null(), CStr::as_ptr);
        // SAFETY: chunk/size describe `input`; `sax` is null or a handler
        // that outlives the context (the callers); the filename is null
        // or NUL terminated.
        let p = unsafe {
            ffi::xmlCreatePushParserCtxt(sax, ptr::null_mut(), input.as_ptr().cast(), c_len(input), filename)
        };
        let ctxt = ParserContext(NonNull::new(p)?);
        // SAFETY: the context is live. The options not given are turned off.
        unsafe {
            let options = ffi::XML_PARSE_NOWARNING | ffi::XML_PARSE_NOERROR | ffi::XML_PARSE_NONET;
            ffi::xmlCtxtSetOptions(ctxt.as_ptr(), options);
        }
        Some(ctxt)
    }

    pub(super) fn as_ptr(&self) -> *mut ffi::xmlParserCtxt {
        self.0.as_ptr()
    }

    /// Ends the input (the final `xmlParseChunk`): whether libxml2 read
    /// all of it as a well-formed document. Both of its answers count: a
    /// libxml2 that stops at bytes it cannot decode may report the error
    /// and leave `wellFormed` set, with the document read so far.
    pub(super) fn finish(&self) -> bool {
        // SAFETY: the context is live; no more bytes are given.
        let read = unsafe { ffi::xmlParseChunk(self.as_ptr(), ptr::null(), 0, 1) == 0 };
        // SAFETY: the context is live while `self` exists.
        read && unsafe { (*self.as_ptr()).wellFormed == 1 }
    }

    /// Whether the document type declaration that libxml2 is reporting
    /// (`internalSubset`) has an internal subset. libxml2 reports the
    /// declaration once it has read its name and its external identifier,
    /// and the white space after them: the next byte is the `[` that opens
    /// the internal subset, or the `>` that ends the declaration.
    ///
    /// # Safety
    /// `ctxt` must be a live parser context.
    pub(super) unsafe fn at_internal_subset(ctxt: *mut ffi::xmlParserCtxt) -> bool {
        // SAFETY: the context is live (the caller); its input is null or
        // live, and `cur` is null or inside what the input holds when it
        // is before `end`.
        unsafe {
            let Some(input) = (*ctxt).input.as_ref() else {
                return false;
            };
            !input.cur.is_null() && input.cur < input.end && *input.cur == b'['
        }
    }

    /// How the parse ended, with what the context knows of the input.
    pub(super) fn outcome(&self, well_formed: bool, internal_subset: bool) -> Outcome {
        /// A copy of the string at `p`, if there is one.
        ///
        /// # Safety
        /// `p` must be null or a NUL terminated string.
        unsafe fn copy(p: *const u8) -> Option<Vec<u8>> {
            // SAFETY: guaranteed by the caller.
            (!p.is_null()).then(|| unsafe { ffi::c_bytes(p) }.to_vec())
        }
        // SAFETY: the context is live; its strings are null or NUL
        // terminated. Its input is null or live, with a null or live
        // buffer, whose decoder is null or live with a null or NUL
        // terminated name.
        unsafe {
            let ctxt = &*self.as_ptr();
            let buffer = ctxt.input.as_ref().and_then(|input| input.buf.as_ref());
            let decoder = buffer.and_then(|buffer| match buffer.encoder.as_ref() {
                Some(decoder) => copy(decoder.name.cast()),
                None => Some(b"UTF-8".to_vec()),
            });
            Outcome {
                well_formed,
                internal_subset,
                version: copy(ctxt.version),
                declared_encoding: copy(ctxt.encoding),
                decoder,
            }
        }
    }

    /// Takes the document the context built (`myDoc`), if any; the context
    /// no longer refers to it.
    fn take_doc(&self) -> Option<Document> {
        // SAFETY: the context is live; `myDoc` is null or a document the
        // context built, which nothing else frees: it becomes owned by the
        // returned `Document` once the context forgets it.
        unsafe {
            let doc = NonNull::new((*self.as_ptr()).myDoc).map(Document::owning);
            (*self.as_ptr()).myDoc = ptr::null_mut();
            doc
        }
    }
}

impl Drop for ParserContext {
    fn drop(&mut self) {
        // A document left in the context (not taken by `take_doc`): one the
        // parse was abandoned in, or the one libxml2 builds for the entities
        // of a DTD while parsing with SAX callbacks.
        drop(self.take_doc());
        // SAFETY: the context is owned by `self` and freed only here.
        // `xmlFreeParserCtxt` does not free `myDoc`.
        unsafe { ffi::xmlFreeParserCtxt(self.as_ptr()) }
    }
}

/// The parser contexts are given chunks with a C `int` size.
fn c_len(buf: &[u8]) -> c_int {
    c_int::try_from(buf.len()).unwrap_or(c_int::MAX)
}

/// How a parse ended, and what the parser read in the XML declaration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// libxml2 read the whole input as a well-formed document: it reported
    /// no error, nothing stopped it, and [`parse_document`] has a document.
    pub well_formed: bool,
    /// The parser stopped at a document type declaration with an internal
    /// subset (see [`parse_document`]).
    pub internal_subset: bool,
    /// The XML version of the document: the one its XML declaration
    /// gives, or the `1.0` libxml2 takes without a declaration; `None`
    /// when the parser did not get that far. libxml2 reads every `1.x` by
    /// the rules of XML 1.0, with a warning only.
    pub version: Option<Vec<u8>>,
    /// The encoding that the XML declaration names, if it names one that
    /// libxml2 has a decoder for. (When the first bytes of the input show
    /// UTF-8 or UTF-16, libxml2 reads it so whatever the declaration
    /// says, and this is the name of what it read.)
    pub declared_encoding: Option<Vec<u8>>,
    /// The name of the decoder libxml2 read the input with, `UTF-8` when
    /// it read it as it is, without one. libxml2 takes the decoder from
    /// the first bytes of the input (a byte order mark, or `<?xm` in
    /// UTF-16, UCS-4 or EBCDIC), and else from the XML declaration. `None`
    /// when the context no longer has its input.
    pub decoder: Option<Vec<u8>>,
}

/// Reads `input` into a document: how the parse ended, and the document,
/// which may be a part of the input when it is not well formed. `None` when
/// libxml2 could not create the parser.
///
/// Like [`parse_elements`](super::parse_elements), it refuses a document
/// type declaration with an
/// internal subset (`<!DOCTYPE r [...]>`, an empty one too): it stops
/// there, reads nothing after it, and says so in the [`Outcome`]. The
/// declarations of an internal subset (entities, attribute defaults) make
/// a document say something else to a parser that applies them than to
/// one that does not, and expanding entities costs memory and time. A
/// declaration with an external identifier only is accepted; the external
/// subset is never loaded.
pub fn parse_document(input: &[u8]) -> Option<(Outcome, Option<Document>)> {
    let refused = Cell::new(false);
    let ctxt = ParserContext::new(ptr::null_mut(), input, Some(c"body.xml"))?;
    // SAFETY: the context is live; a context created without a handler
    // table has its own copy of libxml2's (null is checked), which only
    // this parser uses. `refused` outlives the context.
    unsafe {
        let sax = (*ctxt.as_ptr()).sax.as_mut()?;
        sax.internalSubset = Some(document_callbacks::internal_subset);
        sax.entityDecl = Some(document_callbacks::entity_decl);
        sax.attributeDecl = Some(document_callbacks::attribute_decl);
        sax.externalSubset = None;
        sax._private = (&raw const refused).cast_mut().cast();
    }
    let well_formed = ctxt.finish();
    let doc = ctxt.take_doc();
    Some((ctxt.outcome(well_formed && doc.is_some(), refused.get()), doc))
}

/// The callbacks of [`parse_document`] that replace libxml2's: their `ctx`
/// is the parser context, and the `_private` of its handler table is the
/// flag [`parse_document`] reads.
mod document_callbacks {
    use super::*;

    /// Stops the parser and sets the flag.
    ///
    /// # Safety
    /// `ctx` must be the live context of the running [`parse_document`].
    unsafe fn refuse(ctx: *mut c_void) {
        let ctxt = ctx.cast::<ffi::xmlParserCtxt>();
        // SAFETY: the context is live (the caller) and has its own handler
        // table, whose `_private` is a `Cell<bool>` that outlives it
        // (`parse_document`; null is checked).
        unsafe {
            if let Some(refused) = (*(*ctxt).sax)._private.cast::<Cell<bool>>().as_ref() {
                refused.set(true);
            }
            ffi::xmlStopParser(ctxt);
        }
    }

    pub(super) unsafe extern "C" fn internal_subset(
        ctx: *mut c_void,
        name: *const u8,
        external_id: *const u8,
        system_id: *const u8,
    ) {
        // SAFETY: libxml2 calls this with the context of the parser, as it
        // would call the function it replaces, `xmlSAX2InternalSubset`.
        unsafe {
            if ParserContext::at_internal_subset(ctx.cast()) {
                refuse(ctx);
            } else {
                ffi::xmlSAX2InternalSubset(ctx, name, external_id, system_id);
            }
        }
    }

    // The parser stops at the declaration, so no entity or attribute list
    // declaration is reported. Should a libxml2 report one all the same,
    // it is refused here: these are the declarations that change what the
    // document says.

    pub(super) unsafe extern "C" fn entity_decl(
        ctx: *mut c_void,
        _name: *const u8,
        _type: c_int,
        _public_id: *const u8,
        _system_id: *const u8,
        _content: *mut u8,
    ) {
        // SAFETY: as in `internal_subset`.
        unsafe { refuse(ctx) }
    }

    pub(super) unsafe extern "C" fn attribute_decl(
        ctx: *mut c_void,
        _elem: *const u8,
        _fullname: *const u8,
        _type: c_int,
        _def: c_int,
        _default_value: *const u8,
        tree: *mut ffi::xmlEnumeration,
    ) {
        // SAFETY: as in `internal_subset`; the enumeration is null or
        // owned by this callback, as libxml2 documents.
        unsafe {
            if !tree.is_null() {
                ffi::xmlFreeEnumeration(tree);
            }
            refuse(ctx);
        }
    }
}
