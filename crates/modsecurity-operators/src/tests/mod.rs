//! The tests of the operators together, and what the tests of each use: a
//! context for a rule, and the files of `test/`.

mod side_effects;
mod upstream_vectors;

use crate::*;

/// A context for a rule that captures, without macros or debug log.
#[derive(Default)]
pub struct TestContext {
    pub captures: Vec<(usize, Vec<u8>)>,
    pub offsets: Vec<(usize, usize)>,
    pub httpbl_key: Vec<u8>,
    pub geo_db: Option<std::sync::Arc<geo_lookup::GeoDb>>,
    pub asn_db: Option<std::sync::Arc<geo_lookup::GeoDb>>,
    /// The `GEO` entries set.
    pub geo: Vec<(Vec<u8>, Vec<u8>)>,
}

impl DebugSink for TestContext {
    fn debug_enabled(&self, _level: u8) -> bool {
        false
    }
    fn debug(&self, _level: u8, _message: &str) {}
}

impl Context for TestContext {
    fn expand<'p>(&self, param: &'p Param) -> Cow<'p, [u8]> {
        Cow::Borrowed(&param.literal)
    }
    fn wants_captures(&self) -> bool {
        true
    }
    fn set_capture(&mut self, group: usize, value: &[u8]) {
        self.captures.push((group, value.to_vec()));
    }
    fn record_match(&mut self, start: usize, len: usize) {
        self.offsets.push((start, len));
    }
    fn geo_db(&self) -> Option<std::sync::Arc<geo_lookup::GeoDb>> {
        self.geo_db.clone()
    }
    fn asn_db(&self) -> Option<std::sync::Arc<geo_lookup::GeoDb>> {
        self.asn_db.clone()
    }
    fn set_geo(&mut self, name: &[u8], value: &[u8]) {
        self.geo.push((name.to_vec(), value.to_vec()));
    }
    fn search_limits(&self) -> modsecurity_native::regex::Limits<'_> {
        Default::default()
    }
    fn report_invalid_regex(&mut self, _pattern: &str) {}
    fn report_failed_search(&mut self, _pattern: &str, _error: modsecurity_native::regex::MatchError, _op_name: &str) {}
    fn httpbl_key(&self) -> &[u8] {
        &self.httpbl_key
    }
    fn xml_document(&self) -> Option<(&modsecurity_native::libxml2::Document, bool)> {
        None
    }
}

/// Resources of the local file system: names as given, then relative to
/// the directory of the configuration file. No downloads.
pub struct LocalFiles;

impl Resources for LocalFiles {
    fn find(&self, resource: &str, config: &str) -> ResourceLookup {
        let dir = config.rfind('/').map_or("", |i| &config[..i]);
        let relative = format!("{dir}/{resource}");
        for candidate in [resource, relative.as_str()] {
            if std::fs::File::open(candidate).is_ok() {
                return ResourceLookup { path: Some(candidate.to_string()), looked_at: String::new() };
            }
        }
        ResourceLookup { path: None, looked_at: format!("Looking at: '{resource}', '{relative}'.") }
    }
    fn download(&self, url: &str) -> Result<Vec<u8>, String> {
        Err(format!("no downloads in tests: {url}"))
    }
}

/// `op` applied to `input`.
pub fn eval(op: &dyn Operator, input: &[u8]) -> bool {
    op.evaluate(&mut TestContext::default(), input)
}

/// The operator that a vector or a table of the tests names `name`, with
/// the parameter `param`; the files it names are relative to `test/`.
pub fn named(name: &str, param: &str) -> Result<Box<dyn Operator>, String> {
    let config = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/vectors.json");
    let param = Param::from_text(param);
    Ok(match name.to_ascii_lowercase().as_str() {
        "beginswith" => Box::new(Text::new(TextMatch::BeginsWith, param)),
        "contains" => Box::new(Text::new(TextMatch::Contains, param)),
        "containsword" => Box::new(Text::new(TextMatch::ContainsWord, param)),
        "detectsqli" => Box::new(DetectSQLi::new()),
        "detectxss" => Box::new(DetectXSS::new()),
        "endswith" => Box::new(Text::new(TextMatch::EndsWith, param)),
        "eq" => Box::new(Compare::new(Comparison::Eq, param)),
        "ge" => Box::new(Compare::new(Comparison::Ge, param)),
        "gt" => Box::new(Compare::new(Comparison::Gt, param)),
        "ipmatch" => Box::new(IpMatch::new(param)?),
        "ipmatchf" => Box::new(IpMatch::from_file(param, config, &LocalFiles)?),
        "le" => Box::new(Compare::new(Comparison::Le, param)),
        "lt" => Box::new(Compare::new(Comparison::Lt, param)),
        "nomatch" => Box::new(NoMatch),
        "pm" => Box::new(Pm::new(param)),
        "pmfromfile" => Box::new(Pm::from_files(param, config, &LocalFiles)?),
        "rx" => Box::new(Rx::new(param, false)?),
        "rxglobal" => Box::new(Rx::new(param, true)?),
        "streq" => Box::new(Text::new(TextMatch::StrEq, param)),
        "strmatch" => Box::new(Text::new(TextMatch::StrMatch, param)),
        "unconditionalmatch" => Box::new(UnconditionalMatch),
        "validatebyterange" => Box::new(ValidateByteRange::new(param)?),
        "validateurlencoding" => Box::new(ValidateUrlEncoding),
        "validateutf8encoding" => Box::new(ValidateUtf8Encoding),
        "verifycc" => Box::new(VerifyNumber::new(Number::Cc, param)?),
        "verifycpf" => Box::new(VerifyNumber::new(Number::Cpf, param)?),
        "verifyssn" => Box::new(VerifyNumber::new(Number::Ssn, param)?),
        "verifysvnr" => Box::new(VerifyNumber::new(Number::Svnr, param)?),
        "within" => Box::new(Text::new(TextMatch::Within, param)),
        _ => panic!("no operator {name}"),
    })
}
