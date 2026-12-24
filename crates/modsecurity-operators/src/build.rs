//! Building an operator of SecLang from its parameter.

use modsecurity_seclang::OperatorName;

use crate::*;

/// Builds `operator` with the parameter `param`, compiling or loading what
/// the parameter names; `file` is the configuration file of the rule. The
/// error is the message to report. `None` for the operators that need the
/// transaction, which the engine builds: `@inspectFile` runs Lua with it,
/// and `@verifyChallenge` checks a challenge token against its client.
pub fn build(
    operator: OperatorName,
    param: Param,
    file: &str,
    resources: &dyn Resources,
) -> Option<Result<Box<dyn Operator>, String>> {
    Some(match operator {
        OperatorName::BeginsWith => ready(text::Text::new(text::TextMatch::BeginsWith, param)),
        OperatorName::Contains => ready(text::Text::new(text::TextMatch::Contains, param)),
        OperatorName::ContainsWord => ready(text::Text::new(text::TextMatch::ContainsWord, param)),
        OperatorName::DetectSqli => ready(detect_sqli::DetectSQLi::new()),
        OperatorName::DetectXss => ready(detect_xss::DetectXSS::new()),
        OperatorName::EndsWith => ready(text::Text::new(text::TextMatch::EndsWith, param)),
        OperatorName::Eq => ready(compare::Compare::new(compare::Comparison::Eq, param)),
        #[cfg(feature = "ssdeep")]
        OperatorName::FuzzyHash => built(fuzzy_hash::FuzzyHash::new(param, file, resources)),
        #[cfg(not(feature = "ssdeep"))]
        OperatorName::FuzzyHash => {
            Err("@fuzzyHash: SSDEEP support was not enabled during the compilation.".to_string())
        }
        OperatorName::Ge => ready(compare::Compare::new(compare::Comparison::Ge, param)),
        OperatorName::GeoLookup => match geo_lookup::UNAVAILABLE {
            None => ready(geo_lookup::GeoLookup),
            Some(error) => Err(error.to_string()),
        },
        OperatorName::Gt => ready(compare::Compare::new(compare::Comparison::Gt, param)),
        OperatorName::InspectFile | OperatorName::VerifyChallenge => return None,
        OperatorName::IpMatch => built(ip_match::IpMatch::new(param)),
        OperatorName::IpMatchFromFile => built(ip_match::IpMatch::from_file(param, file, resources)),
        OperatorName::Le => ready(compare::Compare::new(compare::Comparison::Le, param)),
        OperatorName::Lt => ready(compare::Compare::new(compare::Comparison::Lt, param)),
        OperatorName::Pm => ready(pm::Pm::new(param)),
        OperatorName::PmFromFile => built(pm::Pm::from_files(param, file, resources)),
        #[cfg(unix)]
        OperatorName::Rbl => ready(rbl::Rbl::new(param)),
        #[cfg(not(unix))]
        OperatorName::Rbl => Err("@rbl needs DNS lookups, which this system does not have.".to_string()),
        OperatorName::Rx => built(rx::Rx::new(param, false)),
        OperatorName::RxGlobal => built(rx::Rx::new(param, true)),
        OperatorName::StrEq => ready(text::Text::new(text::TextMatch::StrEq, param)),
        OperatorName::StrMatch => ready(text::Text::new(text::TextMatch::StrMatch, param)),
        OperatorName::UnconditionalMatch => ready(unconditional_match::UnconditionalMatch),
        OperatorName::ValidateByteRange => built(validate_byte_range::ValidateByteRange::new(param)),
        OperatorName::ValidateDtd => built(validate_xml::ValidateDTD::new(param, file, resources)),
        OperatorName::ValidateSchema => built(validate_xml::ValidateSchema::new(param, file, resources)),
        OperatorName::ValidateUrlEncoding => ready(validate_url_encoding::ValidateUrlEncoding),
        OperatorName::ValidateUtf8Encoding => ready(validate_utf8_encoding::ValidateUtf8Encoding),
        OperatorName::VerifyCc => built(verify_number::VerifyNumber::new(verify_number::Kind::Cc, param)),
        OperatorName::VerifyCpf => built(verify_number::VerifyNumber::new(verify_number::Kind::Cpf, param)),
        OperatorName::VerifySsn => built(verify_number::VerifyNumber::new(verify_number::Kind::Ssn, param)),
        OperatorName::VerifySvnr => built(verify_number::VerifyNumber::new(verify_number::Kind::Svnr, param)),
        OperatorName::Within => ready(text::Text::new(text::TextMatch::Within, param)),
    })
}

/// Builds the operator named `name` (in any case, without the `@`) as
/// [`build`] does, for the tests; `None` when it is not one of this
/// crate's. It has `noMatch` too, which only the unit suite of the original
/// ModSecurity uses.
pub fn instantiate(
    name: &str,
    param: Param,
    file: &str,
    resources: &dyn Resources,
) -> Option<Result<Box<dyn Operator>, String>> {
    if name.eq_ignore_ascii_case("noMatch") {
        return Some(ready(no_match::NoMatch));
    }
    build(OperatorName::from_name(name)?, param, file, resources)
}

/// An operator that cannot fail to be built.
fn ready(op: impl Operator + 'static) -> Result<Box<dyn Operator>, String> {
    Ok(Box::new(op))
}

/// An operator that compiles or loads something to be built.
fn built(op: Result<impl Operator + 'static, String>) -> Result<Box<dyn Operator>, String> {
    op.map(|op| Box::new(op) as Box<dyn Operator>)
}
