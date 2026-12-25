//! The validation of a document against a DTD or an XML schema.

use std::ffi::c_void;
use std::ptr::{self, NonNull};

use super::{Document, c_string, ffi, init};

/// A message libxml2 reports while validating.
#[derive(Debug, Clone, Copy)]
pub struct Message<'a> {
    /// The message text (as libxml2 formats it).
    pub text: &'a [u8],
    /// A warning (not an error).
    pub warning: bool,
    /// Raised by the schema code (`XML_FROM_SCHEMASP`/`XML_FROM_SCHEMASV`),
    /// not by the parser reading the schema document.
    pub from_schema: bool,
}

/// Takes the messages.
type Log<'a> = &'a mut dyn FnMut(Message<'_>);

/// The structured error callback: `ctx` is a `*mut Log`.
unsafe extern "C" fn deliver(ctx: *mut c_void, error: *const ffi::xmlError) {
    if ctx.is_null() || error.is_null() {
        return;
    }
    // SAFETY: libxml2 passes the context given with this callback (a live
    // `*mut Log`, see the callers) and a live error whose message is null
    // or NUL terminated.
    unsafe {
        let sink = &mut *ctx.cast::<Log<'_>>();
        let e = &*error;
        sink(Message {
            text: ffi::c_bytes(e.message as *const u8),
            warning: e.level == ffi::XML_ERR_WARNING,
            from_schema: matches!(e.domain, ffi::XML_FROM_SCHEMASP | ffi::XML_FROM_SCHEMASV),
        });
    }
}

impl Document {
    /// Validates the document against `dtd`: `None` when no validation
    /// context could be created, otherwise whether the document is valid.
    /// The validator's messages go to `log`.
    pub fn validate_dtd(&self, dtd: &Dtd, log: &mut dyn FnMut(Message<'_>)) -> Option<bool> {
        // SAFETY: plain constructor; the context starts without callbacks.
        let cvp = unsafe { ffi::xmlNewValidCtxt() };
        if cvp.is_null() {
            return None;
        }
        // With no callbacks in the validation context, libxml2 reports to
        // the thread's structured error handler: pointed at `log` for the
        // duration of the validation, then restored.
        let mut log = log;
        // SAFETY: cvp, the document and the DTD are live; the handler
        // context is `log`, alive for the whole validation; the previous
        // handler is restored before returning; cvp is freed once.
        let valid = unsafe {
            let prev_handler = *ffi::__xmlStructuredError();
            let prev_ctx = *ffi::__xmlStructuredErrorContext();
            ffi::xmlSetStructuredErrorFunc((&mut log as *mut Log<'_>).cast(), Some(deliver));
            let valid = ffi::xmlValidateDtd(cvp, self.as_ptr(), dtd.0.as_ptr());
            ffi::xmlSetStructuredErrorFunc(prev_ctx, prev_handler);
            ffi::xmlFreeValidCtxt(cvp);
            valid
        };
        Some(valid != 0)
    }

    /// Validates the document against `schema`: `None` when no validation
    /// context could be created, otherwise whether the document is valid.
    /// The validator's messages go to `log`.
    pub fn validate_schema(&self, schema: &Schema, log: &mut dyn FnMut(Message<'_>)) -> Option<bool> {
        // SAFETY: the schema is live (owned by `schema`).
        let valid_ctx = unsafe { ffi::xmlSchemaNewValidCtxt(schema.0.as_ptr()) };
        if valid_ctx.is_null() {
            return None;
        }
        let mut log = log;
        // SAFETY: the validation context is live and freed exactly once,
        // after the validation; its error context is `log`, alive until
        // then; the document is live.
        let rc = unsafe {
            ffi::xmlSchemaSetValidStructuredErrors(valid_ctx, Some(deliver), (&mut log as *mut Log<'_>).cast());
            let rc = ffi::xmlSchemaValidateDoc(valid_ctx, self.as_ptr());
            ffi::xmlSchemaFreeValidCtxt(valid_ctx);
            rc
        };
        Some(rc == 0)
    }
}

/// A parsed XML schema, freed on drop.
#[derive(Debug)]
pub struct Schema(NonNull<ffi::xmlSchema>);

impl Schema {
    /// Parses the schema in `file`; the messages of loading it go to
    /// `log`.
    pub fn load(file: &str, log: &mut dyn FnMut(Message<'_>)) -> Result<Schema, SchemaError> {
        init();
        let file = c_string(file.as_bytes());
        // SAFETY: the file name is NUL terminated.
        let parser = unsafe { ffi::xmlSchemaNewParserCtxt(file.as_ptr()) };
        if parser.is_null() {
            return Err(SchemaError::Load);
        }
        let mut log = log;
        // SAFETY: `parser` is live and freed exactly once, after parsing;
        // its error context is `log`, alive until then. The schema
        // does not refer to the parser context.
        let schema = unsafe {
            ffi::xmlSchemaSetParserStructuredErrors(parser, Some(deliver), (&mut log as *mut Log<'_>).cast());
            let schema = ffi::xmlSchemaParse(parser);
            ffi::xmlSchemaFreeParserCtxt(parser);
            schema
        };
        NonNull::new(schema).map(Schema).ok_or(SchemaError::Parse)
    }
}

impl Drop for Schema {
    fn drop(&mut self) {
        // SAFETY: returned by xmlSchemaParse and freed once.
        unsafe { ffi::xmlSchemaFree(self.0.as_ptr()) };
    }
}

// SAFETY: a schema is owned by one `Schema` and libxml2 does not tie it to
// the thread that parsed it (its dictionary's reference count is
// protected by libxml2's own lock). It is not `Sync`: callers that share
// one between threads validate with it under a lock.
unsafe impl Send for Schema {}

/// An owned DTD, freed on drop.
#[derive(Debug)]
pub struct Dtd(NonNull<ffi::xmlDtd>);

// SAFETY: a DTD is owned by one `Dtd` and libxml2 does not tie it to the
// thread that parsed it. It is not `Sync`: validating with it builds the
// content models of its element declarations, so callers that share one
// between threads validate with it under a lock.
unsafe impl Send for Dtd {}

impl Dtd {
    /// `xmlParseDTD` of the file (`None` when it cannot be loaded).
    pub fn load(file: &str) -> Option<Self> {
        let file = c_string(file.as_bytes());
        // SAFETY: the system id is NUL terminated; the result is owned by
        // the returned `Dtd`.
        NonNull::new(unsafe { ffi::xmlParseDTD(ptr::null(), file.as_ptr().cast()) }).map(Dtd)
    }
}

impl Drop for Dtd {
    fn drop(&mut self) {
        // SAFETY: returned by xmlParseDTD and freed once.
        unsafe { ffi::xmlFreeDtd(self.0.as_ptr()) };
    }
}

/// Why a schema could not be loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaError {
    /// No schema parser could be created (the file cannot be read).
    Load,
    /// The schema could not be parsed.
    Parse,
}
