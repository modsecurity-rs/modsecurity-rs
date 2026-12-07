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

#[cfg(feature = "libxml2")]
pub use with_libxml2::{Context, IntoArgs, Xml};

#[cfg(feature = "libxml2")]
mod with_libxml2 {
    /// `SecParseXmlIntoArgs`: whether the leaf elements become arguments,
    /// and whether the document is still built.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum IntoArgs {
        Off,
        On,
        OnlyArgs,
    }

    impl IntoArgs {
        /// The setting as the debug log shows it.
        fn as_str(self) -> &'static str {
            match self {
                IntoArgs::On => "True",
                IntoArgs::Off => "False",
                IntoArgs::OnlyArgs => "OnlyArgs",
            }
        }
    }

    /// What the XML processor needs from the transaction it parses for.
    pub trait Context: DebugSink {
        /// `SecXmlExternalEntity`: whether external entities are loaded.
        fn external_entities(&self) -> bool;

        /// `SecParseXmlIntoArgs` for this transaction.
        fn args_mode(&self) -> IntoArgs;

        /// Adds the argument `name` = `value` (a leaf element); `false`
        /// when the arguments limit was reached and parsing has to stop.
        fn add_argument(&mut self, name: &[u8], value: &[u8]) -> bool;
    }

    use modsecurity_native::libxml2::{self, Document, PushParser, SaxHandler, SaxParser};
    use modsecurity_types::{DebugSink, ms_dbg};

    use crate::names::NameBudget;

    /// The error of a body whose argument names exceed their allowance
    /// (`crate::names`).
    const NAMES_TOO_LONG: &str = "XML: Argument names too long.";

    /// An open element while parsing XML into args.
    #[derive(Debug, Default)]
    struct NodeData {
        has_child: bool,
    }

    /// The state of the SAX parser that turns the XML into `ARGS`.
    #[derive(Debug)]
    struct XmlNodes {
        /// The open elements (libxml2 limits how deep they go).
        nodes: Vec<NodeData>,
        /// `xml.` and the names of the open elements, joined by dots.
        currpath: Vec<u8>,
        /// The text of the current element.
        currval: Vec<u8>,
        /// What is left of the allowance of argument names.
        names: NameBudget,
        /// Parsing stopped because the names exceeded their allowance.
        names_too_long: bool,
    }

    impl XmlNodes {
        /// For a body of `body_len` bytes.
        fn new(body_len: usize) -> Self {
            XmlNodes {
                nodes: Vec::new(),
                // The names start with the pseudo root 'xml'.
                currpath: b"xml.".to_vec(),
                currval: Vec::new(),
                names: NameBudget::for_body(body_len),
                names_too_long: false,
            }
        }

        /// Opens the element `name`: appends it to the current path and
        /// clears the current value.
        fn on_start_element(&mut self, name: &[u8]) {
            self.nodes.push(NodeData::default());
            // The root element follows the dot of `xml.`; any other one
            // needs a dot of its own.
            let n = self.nodes.len();
            if n > 1 {
                self.currpath.push(b'.');
                self.nodes[n - 2].has_child = true;
            }
            self.currpath.extend_from_slice(name);
            // The text between the tags before it (line breaks, ...) is not
            // part of its value.
            self.currval.clear();
        }

        /// Closes the element `name`; a leaf element becomes an argument.
        /// Returns `false` when parsing has to stop because the number of
        /// arguments reached the limit, or their names their allowance.
        fn on_end_element(&mut self, cx: &mut dyn Context, name: &[u8]) -> bool {
            let mut keep_parsing = true;
            if self.nodes.last().is_some_and(|nd| !nd.has_child) {
                if self.names.take(self.currpath.len()) {
                    keep_parsing = cx.add_argument(&self.currpath, &self.currval);
                } else {
                    self.names_too_long = true;
                    keep_parsing = false;
                }
            }
            // The name goes, with its dot unless it is the root element.
            let dot = usize::from(self.nodes.len() > 1);
            let new_len = self.currpath.len().saturating_sub(name.len() + dot);
            self.currpath.truncate(new_len);
            self.nodes.pop();
            self.currval.clear();
            keep_parsing
        }

        /// Appends text to the value of the current element.
        fn on_characters(&mut self, content: &[u8]) {
            // libxml2 may give the text of one element in several pieces
            // (around multibyte characters, for instance).
            self.currval.extend_from_slice(content);
        }
    }

    /// The SAX handler of the parser into ARGS: the parser state and the
    /// transaction the arguments go to.
    struct ArgsHandler<'a> {
        nodes: &'a mut XmlNodes,
        cx: &'a mut dyn Context,
    }

    impl SaxHandler for ArgsHandler<'_> {
        /// An element starts.
        fn start_element(&mut self, name: &[u8]) {
            self.nodes.on_start_element(name);
        }

        /// An element ends; `false` stops the parser.
        fn end_element(&mut self, name: &[u8]) -> bool {
            self.nodes.on_end_element(self.cx, name)
        }

        /// Text of the current element.
        fn characters(&mut self, text: &[u8]) {
            self.nodes.on_characters(text);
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
        pub fn parse(cx: &mut dyn Context, body: &[u8]) -> (Self, Result<(), String>) {
            let mut xml = Xml::default();
            let result = xml.read(cx, body);
            (xml, result)
        }

        fn read(&mut self, cx: &mut dyn Context, body: &[u8]) -> Result<(), String> {
            libxml2::allow_external_entities(cx.external_entities());
            let mode = cx.args_mode();
            let into_args = matches!(mode, IntoArgs::On | IntoArgs::OnlyArgs);
            if into_args {
                ms_dbg!(cx, 9, "XML: SecParseXmlIntoArgs is set to {}", mode.as_str());
            }
            ms_dbg!(cx, 4, "XML: Initialising parser.");

            // The SAX parser builds no document: a push parser builds it.
            // A parser that cannot be made is reported after the other is
            // done.
            let mut made = Ok(());
            let mut document_parser = None;
            if mode != IntoArgs::OnlyArgs {
                document_parser = PushParser::new(body);
                if document_parser.is_none() {
                    ms_dbg!(cx, 4, "XML: Failed to create parsing context.");
                    made = Err("XML: Failed to create parsing context.".to_string());
                }
            }
            let mut args_parser = None;
            if into_args && made.is_ok() {
                args_parser = SaxParser::new(body);
                if args_parser.is_none() {
                    made = Err("XML: Failed to create parsing context for ARGS.".to_string());
                }
            }

            if let Some(parser) = document_parser {
                (self.well_formed, self.doc) = parser.finish();
                ms_dbg!(cx, 4, "XML: Parsing complete (well_formed {}).", u8::from(self.well_formed));
                if !self.well_formed {
                    ms_dbg!(cx, 4, "XML: Failed to parse document.");
                    return Err("XML: Failed to parse document.".to_string());
                }
            }
            if let Some(parser) = args_parser {
                let mut nodes = XmlNodes::new(body.len());
                let complete = parser.finish(&mut ArgsHandler { nodes: &mut nodes, cx });
                if nodes.names_too_long {
                    ms_dbg!(cx, 4, "{}", NAMES_TOO_LONG);
                    return Err(NAMES_TOO_LONG.to_string());
                }
                if !complete {
                    return Err("XML: Failed to parse document for ARGS.".to_string());
                }
            }
            made
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::names::{NAMES_BASE, NAMES_PER_BODY_BYTE};

        /// Counts the arguments and the size of their names.
        struct Count {
            mode: IntoArgs,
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
            fn external_entities(&self) -> bool {
                false
            }
            fn args_mode(&self) -> IntoArgs {
                self.mode
            }
            fn add_argument(&mut self, name: &[u8], _value: &[u8]) -> bool {
                self.count += 1;
                self.total += name.len();
                true
            }
        }

        /// Parses `body` (given whole) into ARGS: the number of arguments,
        /// the total size of their names, and the result.
        fn names(mode: IntoArgs, body: &[u8]) -> (usize, usize, Result<(), String>) {
            super::super::init_parser();
            let mut cx = Count { mode, count: 0, total: 0 };
            let (_, result) = Xml::parse(&mut cx, body);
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
            for mode in [IntoArgs::On, IntoArgs::OnlyArgs] {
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
