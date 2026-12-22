//! The processor, with libxml2.

use modsecurity_codec::chars::to_hex_if_needed;
use modsecurity_native::libxml2::{self, Document, PushParser, SaxHandler, SaxParser};
use modsecurity_types::ms_dbg;

use super::{Context, ParseXmlIntoArgs, Settings};
use crate::names::NameBudget;

/// The error of a body whose argument names exceed their allowance
/// (`crate::names`).
const NAMES_TOO_LONG: &str = "XML: Argument names too long.";

/// The error of a body whose document type declaration has an internal
/// subset.
const INTERNAL_SUBSET: &str = "XML: DTD internal subset is not allowed.";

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
    /// The first entity that a reference named and the parser does not
    /// know: its text is missing from an argument.
    unresolved_entity: Option<Vec<u8>>,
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
            unresolved_entity: None,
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

    /// The parser goes on, so that the rest of the document is in the
    /// arguments; the body is an error once it is read.
    fn unresolved_entity(&mut self, name: &[u8]) {
        self.unresolved_entity.get_or_insert_with(|| name.to_vec());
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
            let (outcome, doc) = parser.finish();
            self.doc = doc;
            self.well_formed = outcome.well_formed && !outcome.internal_subset;
            ms_dbg!(cx, 4, "XML: Parsing complete (well_formed {}).", u8::from(self.well_formed));
            if outcome.internal_subset {
                return fail(cx, INTERNAL_SUBSET);
            }
            if !self.well_formed {
                return fail(cx, "XML: Failed to parse document.");
            }
        }
        if into_args {
            let Some(parser) = SaxParser::new(body) else {
                return fail(cx, "XML: Failed to create parsing context for ARGS.");
            };
            let mut handler = ArgsHandler::new(cx, body.len());
            let outcome = parser.finish(&mut handler);
            let ArgsHandler { names_too_long, unresolved_entity, .. } = handler;
            if outcome.internal_subset {
                return fail(cx, INTERNAL_SUBSET);
            }
            if names_too_long {
                return fail(cx, NAMES_TOO_LONG);
            }
            if !outcome.well_formed {
                return fail(cx, "XML: Failed to parse document for ARGS.");
            }
            // An application that has the entity (from the external subset,
            // which is not loaded here) reads text that no argument has.
            if let Some(name) = unresolved_entity {
                let name = to_hex_if_needed(&name, false);
                return fail(cx, &format!("XML: Unresolved entity reference '{name}' in document for ARGS."));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::{NAMES_BASE, NAMES_PER_BODY_BYTE};
    use modsecurity_types::DebugSink;

    /// Keeps the arguments.
    #[derive(Default)]
    struct Arguments(Vec<(String, String)>);

    impl DebugSink for Arguments {
        fn debug_enabled(&self, _level: u8) -> bool {
            false
        }
        fn debug(&self, _level: u8, _message: &str) {}
    }

    impl Context for Arguments {
        fn add_argument(&mut self, name: &[u8], value: &[u8]) -> bool {
            self.0.push((String::from_utf8_lossy(name).into_owned(), String::from_utf8_lossy(value).into_owned()));
            true
        }
    }

    const MODES: [ParseXmlIntoArgs; 3] = [ParseXmlIntoArgs::Off, ParseXmlIntoArgs::On, ParseXmlIntoArgs::OnlyArgs];
    const INTO_ARGS: [ParseXmlIntoArgs; 2] = [ParseXmlIntoArgs::On, ParseXmlIntoArgs::OnlyArgs];

    /// Parses `body` (given whole): the arguments, the document and the
    /// result.
    fn parse(mode: ParseXmlIntoArgs, body: &[u8]) -> (Vec<(String, String)>, Xml, Result<(), String>) {
        libxml2::init_parser();
        let mut cx = Arguments::default();
        let settings = Settings { external_entities: false, into_args: mode };
        let (xml, result) = Xml::parse(&mut cx, settings, body);
        (cx.0, xml, result)
    }

    /// The arguments as pairs of `&str`, to compare with.
    fn pairs(arguments: &[(String, String)]) -> Vec<(&str, &str)> {
        arguments.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect()
    }

    /// The text of every node `expr` selects in the document of `xml`.
    fn xpath(xml: &Xml, expr: &str) -> Vec<String> {
        let nodes = xml.document().map(|doc| doc.xpath(expr.as_bytes(), &[]).unwrap()).unwrap_or_default();
        nodes.iter().map(|text| String::from_utf8_lossy(text).into_owned()).collect()
    }

    /// `text` in UTF-16, little endian, after its byte order mark.
    fn utf16(text: &str) -> Vec<u8> {
        "\u{feff}".encode_utf16().chain(text.encode_utf16()).flat_map(u16::to_le_bytes).collect()
    }

    /// `values` empty elements `<v/>` inside the elements `path`.
    fn document(path: &[String], values: usize) -> Vec<u8> {
        let open: String = path.iter().map(|name| format!("<{name}>")).collect();
        let close: String = path.iter().rev().map(|name| format!("</{name}>")).collect();
        format!("{open}{}{close}", "<v/>".repeat(values)).into_bytes()
    }

    /// A document type declaration with an internal subset is an error,
    /// whatever the subset declares, in every mode. Nothing after the
    /// declaration is read: the element is in no argument and in no
    /// document.
    #[test]
    fn an_internal_subset_is_refused() {
        let declarations = [
            r#"<!DOCTYPE r [<!ENTITY e "attack">]>"#,
            r#"<!DOCTYPE r [<!ENTITY % p "attack">]>"#,
            r#"<!DOCTYPE r [<!ATTLIST r a CDATA "attack">]>"#,
            r#"<!DOCTYPE r [<!ELEMENT r ANY>]>"#,
            "<!DOCTYPE r [<!-- c --><?pi x?>]>",
            "<!DOCTYPE r []>",
            "<!DOCTYPE r \n\t [ ]>",
            r#"<!DOCTYPE r SYSTEM "r.dtd" [<!ENTITY e "attack">]>"#,
            r#"<!DOCTYPE r PUBLIC "-//X//DTD X//EN" "r.dtd" []>"#,
            r#"<?xml version="1.0" encoding="ISO-8859-1"?><!-- c --><!DOCTYPE r [<!ENTITY e "attack">]>"#,
        ];
        for declaration in declarations {
            let body = format!("{declaration}<r><a>seen</a></r>");
            for body in [body.clone().into_bytes(), utf16(&body)] {
                for mode in MODES {
                    let (arguments, xml, result) = parse(mode, &body);
                    assert_eq!(result.unwrap_err(), INTERNAL_SUBSET, "{declaration} {mode:?}");
                    assert_eq!(arguments, [], "{declaration} {mode:?}");
                    assert!(!xml.well_formed());
                    assert_eq!(xpath(&xml, "//a"), [""; 0], "{declaration} {mode:?}");
                }
            }
        }
    }

    /// A document type declaration without an internal subset is accepted,
    /// with an external identifier too: the external subset is not loaded.
    #[test]
    fn a_doctype_without_internal_subset_is_accepted() {
        let declarations = [
            "<!DOCTYPE r>",
            "<!DOCTYPE r >",
            r#"<!DOCTYPE r SYSTEM "file:///nonexistent/r.dtd">"#,
            r#"<!DOCTYPE r PUBLIC "-//X//DTD X//EN" "http://127.0.0.1:9/r.dtd" >"#,
        ];
        for declaration in declarations {
            // A `[` that does not open an internal subset.
            let body = format!("{declaration}<r><a>[seen]</a></r>");
            for body in [body.clone().into_bytes(), utf16(&body)] {
                for mode in MODES {
                    let (arguments, xml, result) = parse(mode, &body);
                    assert_eq!(result, Ok(()), "{declaration} {mode:?}");
                    if mode != ParseXmlIntoArgs::Off {
                        assert_eq!(pairs(&arguments), [("xml.r.a", "[seen]")]);
                    }
                    if mode != ParseXmlIntoArgs::OnlyArgs {
                        assert!(xml.well_formed());
                        assert_eq!(xpath(&xml, "//a"), ["[seen]"]);
                    }
                }
            }
        }
    }

    /// A reference to an entity that the document type declaration could
    /// declare in its external subset, which is not loaded: libxml2 reads
    /// on without the text of the entity, and the body is an error when
    /// its elements become arguments, which are all there. A document is
    /// built from it without an error, as before.
    #[test]
    fn an_unresolved_entity_is_an_error_of_the_arguments() {
        let unresolved = |name: &str| Err(format!("XML: Unresolved entity reference '{name}' in document for ARGS."));
        let cases = [
            // In the text of an element, and in the value of an attribute.
            (r#"<!DOCTYPE r SYSTEM "r.dtd"><r><a>at&e;tack</a><b>seen</b></r>"#, "e"),
            (r#"<!DOCTYPE r PUBLIC "-//X//DTD X//EN" "r.dtd"><r><a v="1&nbsp;2">attack</a><b>seen</b></r>"#, "nbsp"),
            // The first one is named; one that is not ASCII is escaped.
            (r#"<!DOCTYPE r SYSTEM "r.dtd"><r><a>attack&first;&second;</a><b>seen</b></r>"#, "first"),
            ("<!DOCTYPE r SYSTEM \"r.dtd\"><r><a>attack&\u{e9};</a><b>seen</b></r>", "\\xc3\\xa9"),
        ];
        for (body, name) in cases {
            for mode in INTO_ARGS {
                let (arguments, _, result) = parse(mode, body.as_bytes());
                assert_eq!(result, unresolved(name), "{body}");
                assert_eq!(pairs(&arguments), [("xml.r.a", "attack"), ("xml.r.b", "seen")], "{body}");
            }
            let (_, xml, result) = parse(ParseXmlIntoArgs::Off, body.as_bytes());
            assert_eq!(result, Ok(()), "{body}");
            assert_eq!(xpath(&xml, "//b"), ["seen"]);
        }

        // A document that is not well formed is that error first.
        for mode in INTO_ARGS {
            let (_, _, result) = parse(mode, br#"<!DOCTYPE r SYSTEM "r.dtd"><r><a>&e;</a><b>x</b"#);
            let parser = if mode == ParseXmlIntoArgs::On { "document" } else { "document for ARGS" };
            assert_eq!(result, Err(format!("XML: Failed to parse {parser}.")));
        }
        // Without an external identifier nothing can declare the entity:
        // the document is not well formed, for libxml2 too.
        for mode in MODES {
            let (_, _, result) = parse(mode, b"<r><a>attack&e;</a></r>");
            let parser = if mode == ParseXmlIntoArgs::OnlyArgs { "document for ARGS" } else { "document" };
            assert_eq!(result, Err(format!("XML: Failed to parse {parser}.")));
        }
    }

    /// The five entities of XML and the character references are text.
    #[test]
    fn predefined_entities_and_character_references() {
        let body = br#"<!DOCTYPE r SYSTEM "r.dtd"><r><a>&lt;&gt;&amp;&apos;&quot;&#65;&#x42;</a></r>"#;
        for mode in MODES {
            let (arguments, xml, result) = parse(mode, body);
            assert_eq!(result, Ok(()));
            if mode != ParseXmlIntoArgs::Off {
                assert_eq!(pairs(&arguments), [("xml.r.a", "<>&'\"AB")]);
            }
            if mode != ParseXmlIntoArgs::OnlyArgs {
                assert_eq!(xpath(&xml, "//a"), ["<>&'\"AB"]);
            }
        }
    }

    /// Long element names over many values are repeated in the name of
    /// each: the names stop at their allowance, with an error. A body
    /// that only gives some of its arguments always reports an error.
    #[test]
    fn total_size_of_names_is_bounded() {
        let total = |arguments: &[(String, String)]| arguments.iter().map(|(name, _)| name.len()).sum::<usize>();
        for mode in INTO_ARGS {
            let body = document(&["a".repeat(40_000), "b".repeat(40_000)], 10_000);
            let (arguments, _, result) = parse(mode, &body);
            assert_eq!(result.unwrap_err(), NAMES_TOO_LONG);
            assert!(total(&arguments) <= NAMES_BASE + NAMES_PER_BODY_BYTE * body.len());
            assert!(arguments.len() < 10_000);

            let path: Vec<String> = ["root", "level", "items", "item"].map(String::from).to_vec();
            let body = document(&path, 100_000);
            let (arguments, _, result) = parse(mode, &body);
            assert_eq!(result, Ok(()));
            assert_eq!(arguments.len(), 100_000);
            assert!(total(&arguments) > NAMES_BASE);
        }
    }
}
