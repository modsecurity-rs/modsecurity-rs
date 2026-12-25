//! The declarations of the libxml2 functions and structures used here.
//!
//! Only the leading members of the structures whose fields are read
//! directly are declared; those members have kept their position since
//! libxml2 2.0 (the structures are only ever accessed through pointers
//! handed out by libxml2).
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals, dead_code)]

use std::ffi::{c_char, c_int, c_uint, c_void};

/// `xmlDoc` (opaque).
#[repr(C)]
pub struct xmlDoc {
    _private: [u8; 0],
}

/// `xmlValidCtxt` (opaque).
#[repr(C)]
pub struct xmlValidCtxt {
    _private: [u8; 0],
}

/// `xmlDtd` (opaque).
#[repr(C)]
pub struct xmlDtd {
    _private: [u8; 0],
}

/// `xmlNode` (opaque).
#[repr(C)]
pub struct xmlNode {
    _private: [u8; 0],
}

/// The leading members of `struct _xmlParserInputBuffer`.
#[repr(C)]
pub struct xmlParserInputBuffer {
    pub context: *mut c_void,
    pub readcallback: *const c_void,
    pub closecallback: *const c_void,
    /// what decodes the input, null when it is read as it is (UTF-8)
    pub encoder: *mut xmlCharEncodingHandler,
}

/// The leading member of `struct _xmlCharEncodingHandler`.
#[repr(C)]
pub struct xmlCharEncodingHandler {
    pub name: *const c_char,
}

/// `xmlEnumeration` (opaque).
#[repr(C)]
pub struct xmlEnumeration {
    _private: [u8; 0],
}

/// The leading members of `struct _xmlParserInput`.
#[repr(C)]
pub struct xmlParserInput {
    pub buf: *mut xmlParserInputBuffer,
    pub filename: *const c_char,
    pub directory: *const c_char,
    /// the start of what the parser has of the input, decoded
    pub base: *const u8,
    /// the byte the parser is at
    pub cur: *const u8,
    /// the end of what the parser has
    pub end: *const u8,
}

/// `xmlXPathContext` (opaque).
#[repr(C)]
pub struct xmlXPathContext {
    _private: [u8; 0],
}

/// `xmlSchemaParserCtxt` (opaque).
#[repr(C)]
pub struct xmlSchemaParserCtxt {
    _private: [u8; 0],
}

/// `xmlSchema` (opaque).
#[repr(C)]
pub struct xmlSchema {
    _private: [u8; 0],
}

/// `xmlSchemaValidCtxt` (opaque).
#[repr(C)]
pub struct xmlSchemaValidCtxt {
    _private: [u8; 0],
}

/// The leading members of `struct _xmlParserCtxt`.
#[repr(C)]
pub struct xmlParserCtxt {
    pub sax: *mut xmlSAXHandler,
    pub userData: *mut c_void,
    /// the document being built
    pub myDoc: *mut xmlDoc,
    /// is the document well formed?
    pub wellFormed: c_int,
    pub replaceEntities: c_int,
    /// the version of the XML declaration
    pub version: *const u8,
    /// the encoding the XML declaration names
    pub encoding: *const u8,
    pub standalone: c_int,
    pub html: c_int,
    /// the input being read
    pub input: *mut xmlParserInput,
}

/// The leading members of `struct _xmlNodeSet`.
#[repr(C)]
pub struct xmlNodeSet {
    pub nodeNr: c_int,
    pub nodeMax: c_int,
    pub nodeTab: *mut *mut xmlNode,
}

/// The leading members of `struct _xmlXPathObject`.
#[repr(C)]
pub struct xmlXPathObject {
    pub type_: c_int,
    pub nodesetval: *mut xmlNodeSet,
}

/// The leading members of `struct _xmlError`.
#[repr(C)]
pub struct xmlError {
    pub domain: c_int,
    pub code: c_int,
    pub message: *mut c_char,
    pub level: c_int,
}

/// `XML_ERR_WARNING` (`xmlErrorLevel`)
pub const XML_ERR_WARNING: c_int = 1;

/// `XML_FROM_SCHEMASP` / `XML_FROM_SCHEMASV` (`xmlErrorDomain`)
pub const XML_FROM_SCHEMASP: c_int = 16;
pub const XML_FROM_SCHEMASV: c_int = 17;

pub const XML_PARSE_NOERROR: c_int = 1 << 5;
pub const XML_PARSE_NOWARNING: c_int = 1 << 6;
pub const XML_PARSE_NONET: c_int = 1 << 11;

pub const XML_SAX2_MAGIC: c_uint = 0xDEED_BEAF;

pub type charactersSAXFunc = unsafe extern "C" fn(ctx: *mut c_void, ch: *const u8, len: c_int);
pub type startElementNsSAX2Func = unsafe extern "C" fn(
    ctx: *mut c_void,
    localname: *const u8,
    prefix: *const u8,
    URI: *const u8,
    nb_namespaces: c_int,
    namespaces: *mut *const u8,
    nb_attributes: c_int,
    nb_defaulted: c_int,
    attributes: *mut *const u8,
);
pub type endElementNsSAX2Func =
    unsafe extern "C" fn(ctx: *mut c_void, localname: *const u8, prefix: *const u8, URI: *const u8);
/// `internalSubsetSAXFunc` and `externalSubsetSAXFunc`.
pub type subsetSAXFunc =
    unsafe extern "C" fn(ctx: *mut c_void, name: *const u8, ExternalID: *const u8, SystemID: *const u8);
/// Returns an `xmlEntity`, or null for an entity that is not known.
pub type getEntitySAXFunc = unsafe extern "C" fn(ctx: *mut c_void, name: *const u8) -> *mut c_void;
pub type entityDeclSAXFunc = unsafe extern "C" fn(
    ctx: *mut c_void,
    name: *const u8,
    type_: c_int,
    publicId: *const u8,
    systemId: *const u8,
    content: *mut u8,
);
pub type attributeDeclSAXFunc = unsafe extern "C" fn(
    ctx: *mut c_void,
    elem: *const u8,
    fullname: *const u8,
    type_: c_int,
    def: c_int,
    defaultValue: *const u8,
    tree: *mut xmlEnumeration,
);
pub type xmlStructuredErrorFunc = unsafe extern "C" fn(userData: *mut c_void, error: *const xmlError);
pub type xmlParserInputBufferCreateFilenameFunc =
    unsafe extern "C" fn(URI: *const c_char, enc: c_int) -> *mut xmlParserInputBuffer;
pub type xmlFreeFunc = unsafe extern "C" fn(mem: *mut c_void);

/// `struct _xmlSAXHandler` (complete: libxml2 reads all of it).
#[repr(C)]
#[derive(Debug)]
pub struct xmlSAXHandler {
    pub internalSubset: Option<subsetSAXFunc>,
    /// `isStandalone` .. `resolveEntity`, unused.
    pub unused_entities: [*const c_void; 4],
    pub getEntity: Option<getEntitySAXFunc>,
    pub entityDecl: Option<entityDeclSAXFunc>,
    pub notationDecl: *const c_void,
    pub attributeDecl: Option<attributeDeclSAXFunc>,
    /// `elementDecl` .. `reference`, unused.
    pub unused_document: [*const c_void; 8],
    pub characters: Option<charactersSAXFunc>,
    /// `ignorableWhitespace` .. `cdataBlock`, unused.
    pub unused_text: [*const c_void; 8],
    pub externalSubset: Option<subsetSAXFunc>,
    pub initialized: c_uint,
    pub _private: *mut c_void,
    pub startElementNs: Option<startElementNsSAX2Func>,
    pub endElementNs: Option<endElementNsSAX2Func>,
    pub serror: Option<xmlStructuredErrorFunc>,
}

impl xmlSAXHandler {
    /// A handler with every callback unset (what `memset(.., 0, ..)` gives in C).
    pub fn zeroed() -> Self {
        xmlSAXHandler {
            internalSubset: None,
            unused_entities: [std::ptr::null(); 4],
            getEntity: None,
            entityDecl: None,
            notationDecl: std::ptr::null(),
            attributeDecl: None,
            unused_document: [std::ptr::null(); 8],
            characters: None,
            unused_text: [std::ptr::null(); 8],
            externalSubset: None,
            initialized: 0,
            _private: std::ptr::null_mut(),
            startElementNs: None,
            endElementNs: None,
            serror: None,
        }
    }
}

#[link(name = "xml2")]
unsafe extern "C" {
    pub static xmlFree: Option<xmlFreeFunc>;

    pub fn xmlInitParser();
    pub fn xmlSchemaInitTypes() -> c_int;

    // Push parser
    pub fn xmlCreatePushParserCtxt(
        sax: *mut xmlSAXHandler,
        user_data: *mut c_void,
        chunk: *const c_char,
        size: c_int,
        filename: *const c_char,
    ) -> *mut xmlParserCtxt;
    pub fn xmlParseChunk(ctxt: *mut xmlParserCtxt, chunk: *const c_char, size: c_int, terminate: c_int) -> c_int;
    pub fn xmlStopParser(ctxt: *mut xmlParserCtxt);
    pub fn xmlFreeParserCtxt(ctxt: *mut xmlParserCtxt);
    pub fn xmlCtxtSetOptions(ctxt: *mut xmlParserCtxt, options: c_int) -> c_int;
    pub fn xmlFreeDoc(doc: *mut xmlDoc);

    // The document type declaration
    pub fn xmlSAX2InternalSubset(ctx: *mut c_void, name: *const u8, ExternalID: *const u8, SystemID: *const u8);
    pub fn xmlFreeEnumeration(cur: *mut xmlEnumeration);

    // External entities
    pub fn xmlParserInputBufferCreateFilenameDefault(
        func: Option<xmlParserInputBufferCreateFilenameFunc>,
    ) -> Option<xmlParserInputBufferCreateFilenameFunc>;
    pub fn __xmlParserInputBufferCreateFilename(URI: *const c_char, enc: c_int) -> *mut xmlParserInputBuffer;

    // Tree / XPath
    pub fn xmlNodeGetContent(node: *const xmlNode) -> *mut u8;
    pub fn xmlXPathNewContext(doc: *mut xmlDoc) -> *mut xmlXPathContext;
    pub fn xmlXPathFreeContext(ctxt: *mut xmlXPathContext);
    pub fn xmlXPathRegisterNs(ctxt: *mut xmlXPathContext, prefix: *const u8, ns_uri: *const u8) -> c_int;
    pub fn xmlXPathEvalExpression(str: *const u8, ctxt: *mut xmlXPathContext) -> *mut xmlXPathObject;
    pub fn xmlXPathFreeObject(obj: *mut xmlXPathObject);

    // DTD validation
    pub fn xmlParseDTD(ExternalID: *const u8, SystemID: *const u8) -> *mut xmlDtd;
    pub fn xmlFreeDtd(dtd: *mut xmlDtd);
    pub fn xmlNewValidCtxt() -> *mut xmlValidCtxt;
    pub fn xmlFreeValidCtxt(ctxt: *mut xmlValidCtxt);
    pub fn xmlValidateDtd(ctxt: *mut xmlValidCtxt, doc: *mut xmlDoc, dtd: *mut xmlDtd) -> c_int;

    // Error reporting (the structured handler is thread local)
    pub fn xmlSetStructuredErrorFunc(ctx: *mut c_void, handler: Option<xmlStructuredErrorFunc>);
    pub fn __xmlStructuredError() -> *mut Option<xmlStructuredErrorFunc>;
    pub fn __xmlStructuredErrorContext() -> *mut *mut c_void;

    // Schema validation
    pub fn xmlSchemaNewParserCtxt(URL: *const c_char) -> *mut xmlSchemaParserCtxt;
    pub fn xmlSchemaSetParserStructuredErrors(
        ctxt: *mut xmlSchemaParserCtxt,
        serror: Option<xmlStructuredErrorFunc>,
        ctx: *mut c_void,
    );
    pub fn xmlSchemaParse(ctxt: *mut xmlSchemaParserCtxt) -> *mut xmlSchema;
    pub fn xmlSchemaFreeParserCtxt(ctxt: *mut xmlSchemaParserCtxt);
    pub fn xmlSchemaFree(schema: *mut xmlSchema);
    pub fn xmlSchemaNewValidCtxt(schema: *mut xmlSchema) -> *mut xmlSchemaValidCtxt;
    pub fn xmlSchemaFreeValidCtxt(ctxt: *mut xmlSchemaValidCtxt);
    pub fn xmlSchemaSetValidStructuredErrors(
        ctxt: *mut xmlSchemaValidCtxt,
        serror: Option<xmlStructuredErrorFunc>,
        ctx: *mut c_void,
    );
    pub fn xmlSchemaValidateDoc(ctxt: *mut xmlSchemaValidCtxt, doc: *mut xmlDoc) -> c_int;
}

/// Frees memory handed out by libxml2 (`xmlFree`).
///
/// # Safety
/// `p` must be null or memory allocated by libxml2 and not freed yet.
pub unsafe fn xml_free(p: *mut c_void) {
    // SAFETY: xmlFree is initialised by libxml2 before any allocation it
    // hands out; the caller guarantees `p` is such an allocation.
    unsafe {
        if let Some(f) = xmlFree {
            f(p);
        }
    }
}

/// The bytes of a NUL terminated libxml2 string.
///
/// # Safety
/// `p` must be null or point to a NUL terminated string that outlives
/// the returned slice.
pub unsafe fn c_bytes<'s>(p: *const u8) -> &'s [u8] {
    if p.is_null() {
        return &[];
    }
    // SAFETY: guaranteed by the caller.
    unsafe { std::ffi::CStr::from_ptr(p as *const c_char).to_bytes() }
}
