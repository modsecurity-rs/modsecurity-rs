//! Building an operator from its name and its parameter.

use crate::*;
use compare::{Compare, Comparison};
use text::{Text, TextMatch};
use verify_number::{Kind, VerifyNumber};

type Built = Result<Box<dyn Operator>, String>;

/// Builds an operator with a parameter, for a rule of a configuration file.
type Build = fn(Param, &str, &dyn Resources) -> Built;

/// The operators of this crate, by the names SecLang gives them.
#[rustfmt::skip]
const OPERATORS: &[(&str, Build)] = &[
    ("beginsWith", |param, _, _| ready(Text::new(TextMatch::BeginsWith, param))),
    ("contains", |param, _, _| ready(Text::new(TextMatch::Contains, param))),
    ("containsWord", |param, _, _| ready(Text::new(TextMatch::ContainsWord, param))),
    ("detectSQLi", |_, _, _| ready(detect_sqli::DetectSQLi::new())),
    ("detectXSS", |_, _, _| ready(detect_xss::DetectXSS::new())),
    ("endsWith", |param, _, _| ready(Text::new(TextMatch::EndsWith, param))),
    ("eq", |param, _, _| ready(Compare::new(Comparison::Eq, param))),
    #[cfg(feature = "ssdeep")]
    ("fuzzyHash", |param, file, resources| built(fuzzy_hash::FuzzyHash::new(param, file, resources))),
    #[cfg(not(feature = "ssdeep"))]
    ("fuzzyHash", |_, _, _| Err("@fuzzyHash: SSDEEP support was not enabled during the compilation.".to_string())),
    ("ge", |param, _, _| ready(Compare::new(Comparison::Ge, param))),
    ("geoLookup", |_, _, _| match geo_lookup::UNAVAILABLE {
        None => ready(geo_lookup::GeoLookup),
        Some(error) => Err(error.to_string()),
    }),
    ("gt", |param, _, _| ready(Compare::new(Comparison::Gt, param))),
    ("ipMatch", |param, _, _| built(ip_match::IpMatch::new(param))),
    ("ipMatchF", |param, file, resources| built(ip_match::IpMatch::from_file(param, file, resources))),
    ("le", |param, _, _| ready(Compare::new(Comparison::Le, param))),
    ("lt", |param, _, _| ready(Compare::new(Comparison::Lt, param))),
    // Not an operator of SecLang: only the unit suite of the original
    // ModSecurity has it.
    ("noMatch", |_, _, _| ready(no_match::NoMatch)),
    ("pm", |param, _, _| ready(pm::Pm::new(param))),
    ("pmFromFile", |param, file, resources| built(pm::Pm::from_files(param, file, resources))),
    #[cfg(unix)]
    ("rbl", |param, _, _| ready(rbl::Rbl::new(param))),
    #[cfg(not(unix))]
    ("rbl", |_, _, _| Err("@rbl needs DNS lookups, which this system does not have.".to_string())),
    ("rx", |param, _, _| built(rx::Rx::new(param, false))),
    ("rxGlobal", |param, _, _| built(rx::Rx::new(param, true))),
    ("streq", |param, _, _| ready(Text::new(TextMatch::StrEq, param))),
    ("strmatch", |param, _, _| ready(Text::new(TextMatch::StrMatch, param))),
    ("unconditionalMatch", |_, _, _| ready(unconditional_match::UnconditionalMatch)),
    ("validateByteRange", |param, _, _| built(validate_byte_range::ValidateByteRange::new(param))),
    ("validateDTD", |param, file, resources| built(validate_xml::ValidateDTD::new(param, file, resources))),
    ("validateSchema", |param, file, resources| built(validate_xml::ValidateSchema::new(param, file, resources))),
    ("validateUrlEncoding", |_, _, _| ready(validate_url_encoding::ValidateUrlEncoding)),
    ("validateUtf8Encoding", |_, _, _| ready(validate_utf8_encoding::ValidateUtf8Encoding)),
    ("verifyCC", |param, _, _| built(VerifyNumber::new(Kind::Cc, param))),
    ("verifyCPF", |param, _, _| built(VerifyNumber::new(Kind::Cpf, param))),
    ("verifySSN", |param, _, _| built(VerifyNumber::new(Kind::Ssn, param))),
    ("verifySVNR", |param, _, _| built(VerifyNumber::new(Kind::Svnr, param))),
    ("within", |param, _, _| ready(Text::new(TextMatch::Within, param))),
];

/// The names of the operators of this crate.
pub fn names() -> impl Iterator<Item = &'static str> {
    OPERATORS.iter().map(|&(name, _)| name)
}

/// Builds the operator named `name` (in any case, without the `@`) with the
/// parameter `param`, compiling or loading what the parameter names; `file`
/// is the configuration file of the rule. The error is the message to
/// report. `None` when it is not an operator of this crate.
pub fn build(name: &str, param: Param, file: &str, resources: &dyn Resources) -> Option<Built> {
    let (_, build) = OPERATORS.iter().find(|(n, _)| n.eq_ignore_ascii_case(name))?;
    Some(build(param, file, resources))
}

/// An operator that cannot fail to be built.
fn ready(op: impl Operator + 'static) -> Built {
    Ok(Box::new(op))
}

/// An operator that compiles or loads something to be built.
fn built(op: Result<impl Operator + 'static, String>) -> Built {
    op.map(|op| Box::new(op) as Box<dyn Operator>)
}
