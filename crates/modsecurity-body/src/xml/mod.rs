//! The XML request body processor. The body is parsed with libxml2's push
//! parser into a document, which the `XML` variable (XPath) and the
//! `@validateDTD` / `@validateSchema` operators work on.
//! With [`Settings::arguments`] (`SecParseXmlIntoArgs` set to `On` or
//! `OnlyArgs`) a second, SAX based, parser turns the body into `ARGS`
//! named after the path of
//! their element: the text of each element without a child element
//! (`xml.root.child`), the text an element has next to its child elements,
//! and the value of each attribute (`xml.root.child.@name`) and namespace
//! declaration (`xml.root.@xmlns:prefix`).
//!
//! A body whose document type declaration has an internal subset is an
//! error, and nothing after the declaration is read: the entities and the
//! attribute defaults declared there would reach an application that
//! applies them, and not the rules. So is a body of another XML version
//! than 1.0, which libxml2 would read as 1.0, and a body in an encoding
//! that does not keep ASCII as it is (`encoding`).
//!
//! libxml2 itself is behind the safe API of `modsecurity_native::libxml2`.
//! Without the `libxml2` feature every XML body is an error.

use modsecurity_debug::DebugSink;

#[cfg(not(feature = "libxml2"))]
mod disabled;
#[cfg(feature = "libxml2")]
mod encoding;
#[cfg(feature = "libxml2")]
mod processor;

#[cfg(not(feature = "libxml2"))]
pub use self::disabled::Xml;
#[cfg(feature = "libxml2")]
pub use self::processor::Xml;

/// The XML settings of the configuration.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// `SecXmlExternalEntity`: whether libxml2 may load files. A body has
    /// none to load (its external subset is never loaded, and it can
    /// declare no entity); `@validateDTD` and `@validateSchema` have theirs.
    pub external_entities: bool,
    /// Whether the text and the attributes become arguments.
    pub arguments: bool,
    /// Whether the document is built (`SecParseXmlIntoArgs` builds none
    /// with `OnlyArgs`).
    pub document: bool,
}

/// What the XML processor needs from the transaction it parses for:
/// the arguments it reports and the debug log.
pub trait Context: DebugSink {
    /// Adds the argument `name` = `value` (the text of an element, or an
    /// attribute); `false` when the arguments limit was reached and
    /// parsing has to stop.
    fn add_argument(&mut self, name: &[u8], value: &[u8]) -> bool;
}
