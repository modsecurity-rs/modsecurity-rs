//! The XML request body processor (feature `libxml2`). The body is parsed
//! with libxml2's push parser into a document, which the `XML` variable
//! (XPath) and the `@validateDTD` / `@validateSchema` operators work on.
//! With `SecParseXmlIntoArgs` set to `On` or `OnlyArgs` a second, SAX
//! based, parser turns the leaf elements of the document into `ARGS` named
//! after their path (`xml.root.child`).
//!
//! libxml2 itself is behind the safe API of `modsecurity_native::libxml2`.

/// Initialises libxml2, once per process (see
/// `modsecurity_native::libxml2::init_parser`); the `ModSecurity`
/// constructor calls it.
pub fn init_parser() {
    #[cfg(feature = "libxml2")]
    modsecurity_native::libxml2::init_parser();
}

/// `SecParseXmlIntoArgs`: whether the leaf elements of an XML body become
/// arguments, and whether the document is still built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseXmlIntoArgs {
    On,
    Off,
    /// The arguments without the document.
    OnlyArgs,
}

impl ParseXmlIntoArgs {
    /// The setting as the debug log shows it.
    pub fn name(self) -> &'static str {
        match self {
            ParseXmlIntoArgs::On => "True",
            ParseXmlIntoArgs::Off => "False",
            ParseXmlIntoArgs::OnlyArgs => "OnlyArgs",
        }
    }
}

#[cfg(feature = "libxml2")]
pub use with_libxml2::{Context, Settings, Xml};

#[cfg(feature = "libxml2")]
mod with_libxml2 {
    use modsecurity_native::libxml2::{self, Document, PushParser, SaxHandler, SaxParser};
    use modsecurity_types::{DebugSink, ms_dbg};

    use super::ParseXmlIntoArgs;
    use crate::names::NameBudget;

    /// The XML settings of the configuration.
    #[derive(Debug, Clone, Copy)]
    pub struct Settings {
        /// `SecXmlExternalEntity`: whether external entities are loaded.
        pub external_entities: bool,
        /// `SecParseXmlIntoArgs`.
        pub into_args: ParseXmlIntoArgs,
    }

    /// What the XML processor needs from the transaction it parses for:
    /// the arguments it reports and the debug log.
    pub trait Context: DebugSink {
        /// Adds the argument `name` = `value` (a leaf element); `false`
        /// when the arguments limit was reached and parsing has to stop.
        fn add_argument(&mut self, name: &[u8], value: &[u8]) -> bool;
    }

    /// The error of a body whose argument names exceed their allowance
    /// (`crate::names`).
    const NAMES_TOO_LONG: &str = "XML: Argument names too long.";

    /// The error `message` of a body, which the debug log has too.
    fn fail(cx: &dyn Context, message: &str) -> Result<(), String> {
        ms_dbg!(cx, 4, "{}", message);
        Err(message.to_string())
    }

    /// The SAX handler that turns the leaf elements into `ARGS`.
    struct ArgsHandler<'a> {
        /// The transaction the arguments go to.
        cx: &'a mut dyn Context,
        /// Whether each open element has a child (libxml2 limits how deep
        /// they go).
        open: Vec<bool>,
        /// `xml.` and the names of the open elements, joined by dots.
        path: Vec<u8>,
        /// The text of the current element.
        text: Vec<u8>,
        /// What is left of the allowance of argument names.
        names: NameBudget,
        /// Parsing stopped because the names exceeded their allowance.
        names_too_long: bool,
    }

    impl<'a> ArgsHandler<'a> {
        /// For a body of `body_len` bytes.
        fn new(cx: &'a mut dyn Context, body_len: usize) -> Self {
            ArgsHandler {
                cx,
                open: Vec::new(),
                // The names start with the pseudo root 'xml'.
                path: b"xml.".to_vec(),
                text: Vec::new(),
                names: NameBudget::for_body(body_len),
                names_too_long: false,
            }
        }
    }

    impl SaxHandler for ArgsHandler<'_> {
        /// Opens the element `name`: appends it to the path.
        fn start_element(&mut self, name: &[u8]) {
            // The root element follows the dot of `xml.`; any other one
            // needs a dot of its own.
            if let Some(parent_has_child) = self.open.last_mut() {
                *parent_has_child = true;
                self.path.push(b'.');
            }
            self.open.push(false);
            self.path.extend_from_slice(name);
            // The text between the tags before it (line breaks, ...) is not
            // part of its value.
            self.text.clear();
        }

        /// Closes the element `name`; a leaf element becomes an argument.
        /// Returns `false` when parsing has to stop because the number of
        /// arguments reached the limit, or their names their allowance.
        fn end_element(&mut self, name: &[u8]) -> bool {
            let mut keep_parsing = true;
            if self.open.pop() == Some(false) {
                if self.names.take(self.path.len()) {
                    keep_parsing = self.cx.add_argument(&self.path, &self.text);
                } else {
                    self.names_too_long = true;
                    keep_parsing = false;
                }
            }
            // The name goes, with its dot unless it is the root element.
            let dot = usize::from(!self.open.is_empty());
            self.path.truncate(self.path.len().saturating_sub(name.len() + dot));
            self.text.clear();
            keep_parsing
        }

        /// Text of the current element. libxml2 may give it in several
        /// pieces (around multibyte characters, for instance).
        fn characters(&mut self, text: &[u8]) {
            self.text.extend_from_slice(text);
        }
    }

    /// The XML body of a transaction, parsed: the document, unless only
    /// `ARGS` were wanted.
    #[derive(Debug, Default)]
    pub struct Xml {
        doc: Option<Document>,
        well_formed: bool,
    }

    impl Xml {
        /// The parsed document.
        pub fn document(&self) -> Option<&Document> {
            self.doc.as_ref()
        }

        /// Whether the document is well formed.
        pub fn well_formed(&self) -> bool {
            self.well_formed
        }

        /// Parses `body`: builds the document (`XML`, `@validateDTD` and
        /// `@validateSchema` need it) unless `SecParseXmlIntoArgs` is
        /// `OnlyArgs`, and gives the leaf elements to `cx` as arguments
        /// when it is `On` or `OnlyArgs`. The document is kept whatever
        /// the result.
        pub fn parse(cx: &mut dyn Context, settings: Settings, body: &[u8]) -> (Self, Result<(), String>) {
            let mut xml = Xml::default();
            let result = xml.read(cx, settings, body);
            (xml, result)
        }

        fn read(&mut self, cx: &mut dyn Context, settings: Settings, body: &[u8]) -> Result<(), String> {
            libxml2::allow_external_entities(settings.external_entities);
            let mode = settings.into_args;
            let into_args = matches!(mode, ParseXmlIntoArgs::On | ParseXmlIntoArgs::OnlyArgs);
            if into_args {
                ms_dbg!(cx, 9, "XML: SecParseXmlIntoArgs is set to {}", mode.name());
            }
            ms_dbg!(cx, 4, "XML: Initialising parser.");

            // The SAX parser builds no document: a push parser builds it.
            if mode != ParseXmlIntoArgs::OnlyArgs {
                let Some(parser) = PushParser::new(body) else {
                    return fail(cx, "XML: Failed to create parsing context.");
                };
                (self.well_formed, self.doc) = parser.finish();
                ms_dbg!(cx, 4, "XML: Parsing complete (well_formed {}).", u8::from(self.well_formed));
                if !self.well_formed {
                    return fail(cx, "XML: Failed to parse document.");
                }
            }
            if into_args {
                let Some(parser) = SaxParser::new(body) else {
                    return fail(cx, "XML: Failed to create parsing context for ARGS.");
                };
                let mut handler = ArgsHandler::new(cx, body.len());
                let complete = parser.finish(&mut handler);
                if handler.names_too_long {
                    return fail(cx, NAMES_TOO_LONG);
                }
                if !complete {
                    return fail(cx, "XML: Failed to parse document for ARGS.");
                }
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::names::{NAMES_BASE, NAMES_PER_BODY_BYTE};

        /// Counts the arguments and the size of their names.
        #[derive(Default)]
        struct Count {
            count: usize,
            total: usize,
        }

        impl DebugSink for Count {
            fn debug_enabled(&self, _level: u8) -> bool {
                false
            }
            fn debug(&self, _level: u8, _message: &str) {}
        }

        impl Context for Count {
            fn add_argument(&mut self, name: &[u8], _value: &[u8]) -> bool {
                self.count += 1;
                self.total += name.len();
                true
            }
        }

        /// Parses `body` (given whole) into ARGS: the number of arguments,
        /// the total size of their names, and the result.
        fn names(mode: ParseXmlIntoArgs, body: &[u8]) -> (usize, usize, Result<(), String>) {
            super::super::init_parser();
            let mut cx = Count::default();
            let settings = Settings { external_entities: false, into_args: mode };
            let (_, result) = Xml::parse(&mut cx, settings, body);
            (cx.count, cx.total, result)
        }

        /// `values` empty elements `<v/>` inside the elements `path`.
        fn document(path: &[String], values: usize) -> Vec<u8> {
            let open: String = path.iter().map(|name| format!("<{name}>")).collect();
            let close: String = path.iter().rev().map(|name| format!("</{name}>")).collect();
            format!("{open}{}{close}", "<v/>".repeat(values)).into_bytes()
        }

        /// Long element names over many values are repeated in the name of
        /// each: the names stop at their allowance, with an error. A body
        /// that only gives some of its arguments always reports an error.
        #[test]
        fn total_size_of_names_is_bounded() {
            for mode in [ParseXmlIntoArgs::On, ParseXmlIntoArgs::OnlyArgs] {
                let body = document(&["a".repeat(40_000), "b".repeat(40_000)], 10_000);
                let (count, total, result) = names(mode, &body);
                assert_eq!(result.unwrap_err(), NAMES_TOO_LONG);
                assert!(total <= NAMES_BASE + NAMES_PER_BODY_BYTE * body.len(), "{total}");
                assert!(count < 10_000, "{count}");

                let path: Vec<String> = ["root", "level", "items", "item"].map(String::from).to_vec();
                let body = document(&path, 100_000);
                let (count, total, result) = names(mode, &body);
                assert_eq!(result, Ok(()));
                assert_eq!(count, 100_000);
                assert!(total > NAMES_BASE, "{total}");
            }
        }
    }
}
