//! The parser that reports the elements of a document, and builds none.

use std::borrow::Cow;
use std::ffi::{c_int, c_void};
use std::ptr;

use super::ffi;
use super::parser::{Outcome, ParserContext};

/// An element that [`parse_elements`] reports the start of: its name, and the
/// namespace declarations and the attributes of its start tag. What it
/// gives is libxml2's, for the time of the report.
#[derive(Debug)]
pub struct Element<'a> {
    /// The name, without its namespace prefix.
    pub name: &'a [u8],
    /// A prefix and a URI for each namespace declaration.
    namespaces: &'a [[*const u8; 2]],
    /// For each attribute: its name, prefix and namespace URI, and the
    /// start and the end of its value.
    attributes: &'a [[*const u8; 5]],
}

/// A namespace declaration of an [`Element`]: `xmlns="uri"` or
/// `xmlns:prefix="uri"`.
#[derive(Debug, PartialEq, Eq)]
pub struct Namespace<'a> {
    /// `None` for the default namespace.
    pub prefix: Option<&'a [u8]>,
    /// Empty for `xmlns=""`.
    pub uri: &'a [u8],
}

/// An attribute of an [`Element`].
#[derive(Debug, PartialEq, Eq)]
pub struct Attribute<'a> {
    /// The namespace prefix of the name, if it has one.
    pub prefix: Option<&'a [u8]>,
    /// The name, without its prefix.
    pub name: &'a [u8],
    /// The value, with its character references and the five entities of
    /// XML resolved.
    pub value: Cow<'a, [u8]>,
}

impl<'a> Element<'a> {
    /// The element of a `startElementNs` callback.
    ///
    /// # Safety
    /// The arguments must be those of the callback, and `'a` must end
    /// before the callback returns: `name` is a NUL terminated string,
    /// `namespaces` points to `nb_namespaces` pairs of strings and
    /// `attributes` to `nb_attributes` times five pointers.
    unsafe fn new(
        name: *const u8,
        nb_namespaces: c_int,
        namespaces: *mut *const u8,
        nb_attributes: c_int,
        attributes: *mut *const u8,
    ) -> Self {
        /// `count` groups of `N` pointers at `first`.
        ///
        /// # Safety
        /// `first` must be null or point to that many pointers, alive
        /// for `'s`.
        unsafe fn groups<'s, const N: usize>(first: *mut *const u8, count: c_int) -> &'s [[*const u8; N]] {
            match usize::try_from(count) {
                // SAFETY: guaranteed by the caller; an array of pointers
                // is laid out as the pointers one after the other.
                Ok(count) if !first.is_null() => unsafe { std::slice::from_raw_parts(first.cast(), count) },
                _ => &[],
            }
        }
        // SAFETY: guaranteed by the caller.
        unsafe {
            Element {
                name: ffi::c_bytes(name),
                namespaces: groups(namespaces, nb_namespaces),
                attributes: groups(attributes, nb_attributes),
            }
        }
    }

    /// The namespace declarations of the start tag, as written.
    pub fn namespaces(&self) -> impl Iterator<Item = Namespace<'a>> {
        self.namespaces.iter().map(|&[prefix, uri]| {
            // SAFETY: each is null or a NUL terminated string of libxml2,
            // alive for `'a` (`new`). libxml2 gives no prefix for the
            // default namespace and no URI for `xmlns=""`.
            unsafe { Namespace { prefix: (!prefix.is_null()).then(|| ffi::c_bytes(prefix)), uri: ffi::c_bytes(uri) } }
        })
    }

    /// The attributes of the start tag, as written.
    pub fn attributes(&self) -> impl Iterator<Item = Attribute<'a>> {
        self.attributes.iter().map(|&[name, prefix, _uri, start, end]| {
            // SAFETY: the name and the prefix are as in `namespaces`. The
            // value is the bytes from `start` to `end`, in one buffer of
            // libxml2 that is alive for `'a` (`new`); it is not NUL
            // terminated.
            unsafe {
                let value = if start.is_null() || end.is_null() {
                    &[]
                } else {
                    std::slice::from_raw_parts(start, usize::try_from(end.offset_from(start)).unwrap_or(0))
                };
                Attribute {
                    prefix: (!prefix.is_null()).then(|| ffi::c_bytes(prefix)),
                    name: ffi::c_bytes(name),
                    value: attribute_value(value),
                }
            }
        })
    }
}

/// The value of an attribute as it is written in the document, from the
/// one libxml2 hands to a SAX handler. A parser that does not substitute
/// entities, as the ones here, gives every character of a value as itself
/// but the `&` (`&amp;` or `&#38;` in the document), which it gives as the
/// five bytes `&#38;`: the `&` is put back. (`&amp;#38;` in the document
/// comes as `&#38;#38;` and is `&#38;`.)
fn attribute_value(raw: &[u8]) -> Cow<'_, [u8]> {
    const AMPERSAND: &[u8] = b"&#38;";
    if !raw.contains(&b'&') {
        return Cow::Borrowed(raw);
    }
    let mut value = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((&byte, after)) = rest.split_first() {
        value.push(byte);
        rest = rest.strip_prefix(AMPERSAND).unwrap_or(after);
    }
    Cow::Owned(value)
}

/// Takes what [`parse_elements`] reports.
pub trait ElementHandler {
    /// An element starts. Returns `false` to stop the parser.
    fn start_element(&mut self, element: &Element<'_>) -> bool;
    /// The innermost open element ends. Returns `false` to stop the
    /// parser.
    fn end_element(&mut self) -> bool;
    /// Text, possibly in several pieces.
    fn characters(&mut self, text: &[u8]);
    /// A reference to the entity `name` in the text of an element or in
    /// the value of an attribute, which the parser does not resolve (see
    /// [`parse_elements`]): the text or the value comes without it.
    fn unresolved_entity(&mut self, name: &[u8]);
}

/// What the callbacks of libxml2 receive (`userData`): the handler, and the
/// context to stop.
struct RunningParse<'a> {
    handler: &'a mut dyn ElementHandler,
    ctxt: *mut ffi::xmlParserCtxt,
    /// The parser was stopped at an internal subset.
    internal_subset: bool,
}

impl RunningParse<'_> {
    /// Stops the parser at an internal subset.
    fn refuse_internal_subset(&mut self) {
        self.internal_subset = true;
        // SAFETY: the context outlives this value (`parse_elements`).
        unsafe { ffi::xmlStopParser(self.ctxt) };
    }
}

/// Reads `input` and reports its elements and texts to `handler`, without
/// a document: how the parse ended, or `None` when libxml2 could not create
/// the parser. It stops at an internal subset, as
/// [`parse_document`](super::parse_document) does.
///
/// It knows the five entities of XML (`&lt;`, `&amp;`, ...) and character
/// references, and no other entity: none can be declared without an
/// internal subset, and the external one is not loaded. libxml2 refuses a
/// reference to another entity as not well formed, unless the document
/// type declaration has an external identifier: the entity could be
/// declared there, so libxml2 goes on without its text. Such a reference
/// is reported to the handler (`unresolved_entity`).
pub fn parse_elements(input: &[u8], handler: &mut dyn ElementHandler) -> Option<Outcome> {
    let mut callbacks = ffi::xmlSAXHandler {
        initialized: ffi::XML_SAX2_MAGIC,
        getEntity: Some(get_entity),
        internalSubset: Some(internal_subset),
        entityDecl: Some(entity_decl),
        attributeDecl: Some(attribute_decl),
        startElementNs: Some(start),
        endElementNs: Some(end),
        characters: Some(characters),
        ..ffi::xmlSAXHandler::zeroed()
    };
    let context = ParserContext::new(&mut callbacks, input, None)?;
    let ctxt = context.as_ptr();
    let mut parse = RunningParse { handler, ctxt, internal_subset: false };
    // SAFETY: the context is live; `parse` outlives the libxml2 call, after
    // which the context forgets it.
    unsafe { (*ctxt).userData = (&raw mut parse).cast() };
    let well_formed = context.finish();
    // SAFETY: as above.
    unsafe { (*ctxt).userData = ptr::null_mut() };
    Some(context.outcome(well_formed, parse.internal_subset))
}

// The callbacks.

unsafe extern "C" fn start(
    user_data: *mut c_void,
    name: *const u8,
    _prefix: *const u8,
    _uri: *const u8,
    nb_namespaces: c_int,
    namespaces: *mut *const u8,
    nb_attributes: c_int,
    _nb_defaulted: c_int,
    attributes: *mut *const u8,
) {
    // SAFETY: `user_data` is null or the `RunningParse` of
    // `parse_elements`, whose context is live; the other
    // arguments are libxml2's for a `startElementNs` callback, and
    // the element made of them is not kept after it.
    unsafe {
        if let Some(call) = user_data.cast::<RunningParse<'_>>().as_mut() {
            let element = Element::new(name, nb_namespaces, namespaces, nb_attributes, attributes);
            if !call.handler.start_element(&element) {
                ffi::xmlStopParser(call.ctxt);
            }
        }
    }
}

unsafe extern "C" fn end(user_data: *mut c_void, _name: *const u8, _prefix: *const u8, _uri: *const u8) {
    // SAFETY: as in `start`.
    unsafe {
        if let Some(call) = user_data.cast::<RunningParse<'_>>().as_mut()
            && !call.handler.end_element()
        {
            ffi::xmlStopParser(call.ctxt);
        }
    }
}

unsafe extern "C" fn characters(user_data: *mut c_void, ch: *const u8, len: c_int) {
    // SAFETY: as in `start`; libxml2 passes `len` valid bytes at `ch`.
    unsafe {
        if let Some(call) = user_data.cast::<RunningParse<'_>>().as_mut() {
            let text = if ch.is_null() || len <= 0 { &[][..] } else { std::slice::from_raw_parts(ch, len as usize) };
            call.handler.characters(text);
        }
    }
}

unsafe extern "C" fn internal_subset(
    user_data: *mut c_void,
    _name: *const u8,
    _external_id: *const u8,
    _system_id: *const u8,
) {
    // SAFETY: as in `start`; the context of the call is live.
    unsafe {
        if let Some(call) = user_data.cast::<RunningParse<'_>>().as_mut()
            && ParserContext::at_internal_subset(call.ctxt)
        {
            call.refuse_internal_subset();
        }
    }
}

// As for `parse_document`: no declaration is reported after the
// parser stopped, and one that is reported all the same is refused.
unsafe extern "C" fn entity_decl(
    user_data: *mut c_void,
    _name: *const u8,
    _type: c_int,
    _public_id: *const u8,
    _system_id: *const u8,
    _content: *mut u8,
) {
    // SAFETY: as in `start`.
    unsafe {
        if let Some(call) = user_data.cast::<RunningParse<'_>>().as_mut() {
            call.refuse_internal_subset();
        }
    }
}

unsafe extern "C" fn attribute_decl(
    user_data: *mut c_void,
    _elem: *const u8,
    _fullname: *const u8,
    _type: c_int,
    _def: c_int,
    _default_value: *const u8,
    tree: *mut ffi::xmlEnumeration,
) {
    // SAFETY: as in `start`; the enumeration is null or owned by
    // this callback, as libxml2 documents.
    unsafe {
        if !tree.is_null() {
            ffi::xmlFreeEnumeration(tree);
        }
        if let Some(call) = user_data.cast::<RunningParse<'_>>().as_mut() {
            call.refuse_internal_subset();
        }
    }
}

/// libxml2 asks for every entity that is not one of the five of
/// XML. None is known.
unsafe extern "C" fn get_entity(user_data: *mut c_void, name: *const u8) -> *mut c_void {
    // SAFETY: as in `start`.
    unsafe {
        if let Some(call) = user_data.cast::<RunningParse<'_>>().as_mut() {
            call.handler.unresolved_entity(ffi::c_bytes(name));
        }
    }
    ptr::null_mut()
}
