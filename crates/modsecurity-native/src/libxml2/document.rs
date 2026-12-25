//! A document in memory, and the XPath expressions over it.

use std::ptr::NonNull;

use super::{c_string, ffi};

/// An owned libxml2 document, freed on drop.
#[derive(Debug)]
pub struct Document(NonNull<ffi::xmlDoc>);

impl Drop for Document {
    fn drop(&mut self) {
        // SAFETY: the document is owned by `self` and freed only here.
        unsafe { ffi::xmlFreeDoc(self.0.as_ptr()) }
    }
}

// SAFETY: a document is owned by one `Document`, and libxml2 does not tie
// it to the thread that built it. It is not `Sync`: libxml2 writes to a
// document that it validates against a DTD (and puts it back).
unsafe impl Send for Document {}

/// Why an XPath expression gave no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XPathError {
    /// libxml2 could not create an XPath context.
    Context,
    /// The namespace at this index of the list could not be registered.
    Namespace(usize),
    /// The expression could not be evaluated.
    Eval,
}

impl Document {
    /// The document at `doc`, which nothing else may use or free from now on.
    pub(super) fn owning(doc: NonNull<ffi::xmlDoc>) -> Self {
        Document(doc)
    }

    pub(super) fn as_ptr(&self) -> *mut ffi::xmlDoc {
        self.0.as_ptr()
    }

    /// The content of the nodes `expr` selects, with the `(prefix, href)`
    /// namespaces registered.
    pub fn xpath(&self, expr: &[u8], namespaces: &[(&[u8], &[u8])]) -> Result<Vec<Vec<u8>>, XPathError> {
        /// Frees the XPath context on every return path.
        struct Ctx(*mut ffi::xmlXPathContext);
        impl Drop for Ctx {
            fn drop(&mut self) {
                // SAFETY: created by xmlXPathNewContext and freed once.
                unsafe { ffi::xmlXPathFreeContext(self.0) };
            }
        }
        // SAFETY: the document is live.
        let ctx = unsafe { ffi::xmlXPathNewContext(self.as_ptr()) };
        if ctx.is_null() {
            return Err(XPathError::Context);
        }
        let ctx = Ctx(ctx);
        for (i, (prefix, href)) in namespaces.iter().enumerate() {
            let (prefix, href) = (c_string(prefix), c_string(href));
            // SAFETY: the context is live; prefix and URI are NUL
            // terminated (libxml2 copies them).
            let rc = unsafe { ffi::xmlXPathRegisterNs(ctx.0, prefix.as_ptr().cast(), href.as_ptr().cast()) };
            if rc != 0 {
                return Err(XPathError::Namespace(i));
            }
        }
        let expr = c_string(expr);
        // SAFETY: the expression is NUL terminated and the context live.
        let obj = unsafe { ffi::xmlXPathEvalExpression(expr.as_ptr().cast(), ctx.0) };
        if obj.is_null() {
            return Err(XPathError::Eval);
        }
        let mut out = Vec::new();
        // SAFETY: `obj` is a live XPath object; its node set (when it has
        // one) holds `nodeNr` valid node pointers into the document. Node
        // contents are copies freed with xmlFree. The object is freed once,
        // after the last use.
        unsafe {
            let nodes = (*obj).nodesetval;
            if !nodes.is_null() {
                let nr = usize::try_from((*nodes).nodeNr).unwrap_or(0);
                for i in 0..nr {
                    let content = ffi::xmlNodeGetContent(*(*nodes).nodeTab.add(i));
                    if !content.is_null() {
                        out.push(ffi::c_bytes(content).to_vec());
                        ffi::xml_free(content.cast());
                    }
                }
            }
            ffi::xmlXPathFreeObject(obj);
        }
        Ok(out)
    }
}
