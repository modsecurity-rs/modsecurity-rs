//! `variables`: the targets of rules.
//!
//! [`variable::Variable`] is a target; [`new_variable`] builds it from its
//! name in the rule. The variables that only read a value of the
//! transaction are declared in [`table`], which [`new_variable`] looks up
//! first. The variables with logic of their own have a module: the
//! collections ([`persistent`], and `TX` in [`variable`]), [`rule`],
//! [`env`](mod@env), [`xml`] and the [`computed`] ones (`TIME*`, `DURATION`, ...).

pub(crate) mod computed;
pub mod env;
pub mod matches;
pub mod multi;
pub mod persistent;
pub mod rule;
pub mod single;
pub(crate) mod table;
pub mod variable;
pub mod xml;

/// The resolved values and their origin (the `modsecurity-types` crate).
pub(crate) use modsecurity_types::{variable_origin, variable_value};

use modsecurity_native::regex::{Case, Lines, Regex};
use variable::{Selector, Source, Variable};

/// How a variable is selected in a rule target: `ARGS`, `ARGS:foo` or
/// `ARGS:/regex/`.
#[derive(Debug)]
pub enum WrittenKey {
    None,
    Name(String),
    Regex(String),
}

/// Why [`new_variable`] gives no variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VariableError {
    /// No variable has the name, or it does not accept the selector.
    Unknown,
    /// The regular expression of a `COLLECTION:/regex/` selector does not
    /// compile: the pattern.
    InvalidRegex(String),
}

impl std::fmt::Display for VariableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VariableError::Unknown => f.write_str("Unknown variable"),
            VariableError::InvalidRegex(pattern) => write!(f, "Invalid regular expression: {pattern}"),
        }
    }
}

impl std::error::Error for VariableError {}

/// Compiles the regex of a `COLLECTION:/regex/` selector: case
/// insensitive, multi-line.
pub(crate) fn selector_regex(pattern: &str) -> Result<Regex, VariableError> {
    Regex::compile(pattern.as_bytes(), Case::Insensitive, Lines::Multi)
        .map_err(|_| VariableError::InvalidRegex(pattern.to_string()))
}

/// Creates the variable named `name` with the given selector. Fails with
/// [`VariableError::Unknown`] for unknown names, for selectors a variable
/// does not accept (e.g. `REQUEST_METHOD:foo`) and for
/// `WEBSERVER_ERROR_LOG`, and with [`VariableError::InvalidRegex`] for a
/// regex selector that does not compile; the parser reports these as
/// errors. The `!` / `&` modifiers are applied by the caller.
///
/// `name` is matched case insensitively. The computed variables
/// (`DURATION`, `MODSEC_BUILD`, `HIGHEST_SEVERITY`, `REMOTE_USER`, `TIME*`,
/// ...) are named with the text as written in the rule, so `name` is used
/// verbatim for those.
///
/// | token(s) | `None` | `Name(e)` | `Regex(r)` |
/// |---|---|---|---|
/// | the multi valued variables (`ARGS`, `REQUEST_HEADERS`, `FILES`, ..., and their `*_NAMES`), `RULE` | all entries | one key | keys matching |
/// | `TX`, `IP`, `GLOBAL`, `SESSION`, `USER`, `RESOURCE` | all entries | one key | keys matching |
/// | `ENV` | all | `ENV:e` | `ENV:r` |
/// | `XML` | the document | `XML:e` (XPath) | `XML:r` (XPath) |
/// | every single valued variable (`REQUEST_METHOD`, `TIME`, `DURATION`, ...) | the value | - | - |
///
/// (The `ENV:/regex/` and `XML:/regex/` forms are not regular
/// expressions: the text between the slashes is used as the key.)
pub fn new_variable(name: &str, selector: WrittenKey) -> Result<Variable, VariableError> {
    use WrittenKey as K;
    use computed::Computed;
    use persistent::Persistent;

    // A variable without keys, called `name`.
    let plain = |name: &str, selector: WrittenKey, source: Source| match selector {
        K::None => Ok(Variable::new(name, None, source)),
        _ => Err(VariableError::Unknown),
    };
    // A variable with keys.
    let keyed = |collection: &str, selector: WrittenKey, source: fn(Selector) -> Source| {
        let (key, selector) = Selector::new(selector)?;
        Ok(Variable::new(collection, key.as_deref(), source(selector)))
    };

    let token = name.to_ascii_uppercase();
    // The variables of the transaction (the shared table).
    if let Some(v) = table::MULTI.iter().find(|v| v.token == token) {
        let (key, selector) = Selector::new(selector)?;
        return Ok(Variable::new(v.token, key.as_deref(), Source::Multi(v.get, selector)));
    }
    if let Some(v) = table::names_of(|names| names == token) {
        let (key, selector) = Selector::new(selector)?;
        return Ok(Variable::new(&token, key.as_deref(), Source::Names(v.get, selector)));
    }
    if let Some(v) = table::SINGLE.iter().find(|v| v.seclang && v.token == token) {
        return plain(v.name, selector, Source::Single(v.get));
    }
    if let Some(collection) = Persistent::parse(token.as_bytes()) {
        return persistent::variable(collection, selector);
    }
    // Named as the rule writes it.
    if let Some(computed) = Computed::parse(&token) {
        return plain(name, selector, Source::Computed(computed));
    }
    match token.as_str() {
        "RULE" => keyed(rule::RULE, selector, Source::Rule),
        "TX" => keyed("TX", selector, Source::Tx),

        // `ENV` and `XML`: a regex selector is taken as a key.
        "ENV" => match selector {
            K::None => Ok(Variable::new("ENV", None, Source::Env)),
            K::Name(e) | K::Regex(e) => Ok(Variable::new("ENV", Some(&e), Source::Env)),
        },
        "XML" => match selector {
            K::None => Ok(Variable::new("XML", None, Source::XmlDocument)),
            K::Name(e) | K::Regex(e) => Ok(Variable::new("XML", Some(&e), Source::XmlPath)),
        },

        // `WEBSERVER_ERROR_LOG` is rejected by the parser ("not
        // supported by libModSecurity"); anything else is unknown.
        _ => Err(VariableError::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::variable::Variable;
    use super::*;

    use crate::rules_set::RulesBuilder;

    fn var(token: &str, sel: WrittenKey) -> Variable {
        new_variable(token, sel).unwrap_or_else(|e| panic!("no variable for {}: {e}", token))
    }

    fn sel_none() -> WrittenKey {
        WrittenKey::None
    }

    fn sel_key(k: &str) -> WrittenKey {
        WrittenKey::Name(k.to_string())
    }

    fn sel_re(k: &str) -> WrittenKey {
        WrittenKey::Regex(k.to_string())
    }

    const DICTS: &[&str] = &[
        "ARGS",
        "ARGS_POST",
        "ARGS_GET",
        "FILES_SIZES",
        "FILES_NAMES",
        "FILES_TMP_CONTENT",
        "MULTIPART_FILENAME",
        "MULTIPART_FILENAME_CHARSET",
        "MULTIPART_FILENAME_LANGUAGE",
        "MULTIPART_NAME",
        "MATCHED_VARS_NAMES",
        "MATCHED_VARS",
        "FILES",
        "REQUEST_COOKIES",
        "REQUEST_HEADERS",
        "RESPONSE_HEADERS",
        "GEO",
        "REQUEST_COOKIES_NAMES",
        "MULTIPART_PART_HEADERS",
        "FILES_TMPNAMES",
        "ARGS_NAMES",
        "ARGS_GET_NAMES",
        "ARGS_POST_NAMES",
        "REQUEST_HEADERS_NAMES",
        "RESPONSE_HEADERS_NAMES",
        "RULE",
    ];

    const COLLECTIONS: &[&str] = &["TX", "IP", "GLOBAL", "SESSION", "USER", "RESOURCE"];

    /// (token, name of the variable)
    const SINGLES: &[(&str, &str)] = &[
        ("RESPONSE_CONTENT_TYPE", "RESPONSE_CONTENT_TYPE"),
        ("ARGS_COMBINED_SIZE", "ARGS_COMBINED_SIZE"),
        ("AUTH_TYPE", "AUTH_TYPE"),
        ("FILES_COMBINED_SIZE", "FILES_COMBINED_SIZE"),
        ("FULL_REQUEST", "FULL_REQUEST"),
        ("FULL_REQUEST_LENGTH", "FULL_REQUEST_LENGTH"),
        ("INBOUND_DATA_ERROR", "INBOUND_DATA_ERROR"),
        ("MATCHED_VAR", "MATCHED_VAR"),
        ("MATCHED_VAR_NAME", "MATCHED_VAR_NAME"),
        ("MSC_PCRE_ERROR", "MSC_PCRE_ERROR"),
        ("MSC_PCRE_LIMITS_EXCEEDED", "MSC_PCRE_LIMITS_EXCEEDED"),
        ("MULTIPART_BOUNDARY_QUOTED", "MULTIPART_BOUNDARY_QUOTED"),
        ("MULTIPART_BOUNDARY_WHITESPACE", "MULTIPART_BOUNDARY_WHITESPACE"),
        ("MULTIPART_CRLF_LF_LINES", "MULTIPART_CRLF_LF_LINES"),
        ("MULTIPART_DATA_AFTER", "MULTIPART_DATA_AFTER"),
        ("MULTIPART_DATA_BEFORE", "MULTIPART_DATA_BEFORE"),
        ("MULTIPART_DUPLICATE_PART_HEADER", "MULTIPART_DUPLICATE_PART_HEADER"),
        ("MULTIPART_FILE_LIMIT_EXCEEDED", "MULTIPART_FILE_LIMIT_EXCEEDED"),
        ("MULTIPART_HEADER_FOLDING", "MULTIPART_HEADER_FOLDING"),
        ("MULTIPART_INVALID_HEADER_FOLDING", "MULTIPART_INVALID_HEADER_FOLDING"),
        ("MULTIPART_INVALID_PART", "MULTIPART_INVALID_PART"),
        ("MULTIPART_INVALID_QUOTING", "MULTIPART_INVALID_QUOTING"),
        ("MULTIPART_LF_LINE", "MULTIPART_LF_LINE"),
        ("MULTIPART_MISSING_SEMICOLON", "MULTIPART_MISSING_SEMICOLON"),
        ("MULTIPART_SEMICOLON_MISSING", "MULTIPART_MISSING_SEMICOLON"),
        ("MULTIPART_STRICT_ERROR", "MULTIPART_STRICT_ERROR"),
        ("MULTIPART_UNMATCHED_BOUNDARY", "MULTIPART_UNMATCHED_BOUNDARY"),
        ("OUTBOUND_DATA_ERROR", "OUTBOUND_DATA_ERROR"),
        ("PATH_INFO", "PATH_INFO"),
        ("QUERY_STRING", "QUERY_STRING"),
        ("REMOTE_ADDR", "REMOTE_ADDR"),
        ("REMOTE_HOST", "REMOTE_HOST"),
        ("REMOTE_PORT", "REMOTE_PORT"),
        ("REQBODY_ERROR", "REQBODY_ERROR"),
        ("REQBODY_ERROR_MSG", "REQBODY_ERROR_MSG"),
        ("REQBODY_PROCESSOR", "REQBODY_PROCESSOR"),
        ("REQBODY_PROCESSOR_ERROR", "REQBODY_PROCESSOR_ERROR"),
        ("REQBODY_PROCESSOR_ERROR_MSG", "REQBODY_PROCESSOR_ERROR_MSG"),
        ("REQUEST_BASENAME", "REQUEST_BASENAME"),
        ("REQUEST_BODY", "REQUEST_BODY"),
        ("REQUEST_BODY_LENGTH", "REQUEST_BODY_LENGTH"),
        ("REQUEST_FILENAME", "REQUEST_FILENAME"),
        ("REQUEST_LINE", "REQUEST_LINE"),
        ("REQUEST_METHOD", "REQUEST_METHOD"),
        ("REQUEST_PROTOCOL", "REQUEST_PROTOCOL"),
        ("REQUEST_URI", "REQUEST_URI"),
        ("REQUEST_URI_RAW", "REQUEST_URI_RAW"),
        ("RESPONSE_BODY", "RESPONSE_BODY"),
        ("RESPONSE_CONTENT_LENGTH", "RESPONSE_CONTENT_LENGTH"),
        ("RESPONSE_PROTOCOL", "RESPONSE_PROTOCOL"),
        ("RESPONSE_STATUS", "RESPONSE_STATUS"),
        ("SERVER_ADDR", "SERVER_ADDR"),
        ("SERVER_NAME", "SERVER_NAME"),
        ("SERVER_PORT", "SERVER_PORT"),
        ("SESSIONID", "SESSIONID"),
        ("UNIQUE_ID", "UNIQUE_ID"),
        ("URLENCODED_ERROR", "URLENCODED_ERROR"),
        ("USERID", "USERID"),
        ("STATUS", "STATUS"),
        ("STATUS_LINE", "STATUS"),
        ("WEBAPPID", "WEBAPPID"),
        ("DURATION", "DURATION"),
        ("CHALLENGE_TOKEN", "CHALLENGE_TOKEN"),
        ("MODSEC_BUILD", "MODSEC_BUILD"),
        ("HIGHEST_SEVERITY", "HIGHEST_SEVERITY"),
        ("REMOTE_USER", "REMOTE_USER"),
        ("TIME", "TIME"),
        ("TIME_DAY", "TIME_DAY"),
        ("TIME_EPOCH", "TIME_EPOCH"),
        ("TIME_HOUR", "TIME_HOUR"),
        ("TIME_MIN", "TIME_MIN"),
        ("TIME_MON", "TIME_MON"),
        ("TIME_SEC", "TIME_SEC"),
        ("TIME_WDAY", "TIME_WDAY"),
        ("TIME_YEAR", "TIME_YEAR"),
    ];

    #[test]
    fn factory_dict_variables() {
        for &n in DICTS {
            let v = var(n, sel_none());
            assert_eq!(v.full_name(), n);
            assert_eq!(v.collection_name(), n);
            let v = var(n, sel_key("foo"));
            assert_eq!(v.full_name(), format!("{}:foo", n));
            assert_eq!(v.name(), "foo");
            assert!(v.regex().is_none());
            let v = var(n, sel_re("^f"));
            assert_eq!(v.full_name(), format!("{}:regex(^f)", n));
            assert_eq!(v.regex().map(|r| r.pattern()), Some("^f"));
            // Case insensitive token.
            assert!(new_variable(&n.to_lowercase(), sel_none()).is_ok());
        }
    }

    #[test]
    fn factory_collections() {
        for &n in COLLECTIONS {
            let v = var(n, sel_none());
            assert_eq!(v.full_name(), n);
            let v = var(n, sel_key("foo"));
            assert_eq!(v.full_name(), format!("{}:foo", n));
            let v = var(n, sel_re("^f"));
            assert_eq!(v.regex().map(|r| r.pattern()), Some("^f"));
            let expected = if n == "RESOURCE" { "RESOURCE::regex(^f)".to_string() } else { format!("{}:regex(^f)", n) };
            assert_eq!(v.full_name(), expected);
        }
    }

    #[test]
    fn factory_single_and_runtime_variables() {
        for &(token, name) in SINGLES {
            let v = var(token, sel_none());
            assert_eq!(v.full_name(), name, "{}", token);
            assert!(new_variable(token, sel_key("x")).is_err(), "{}", token);
            assert!(new_variable(token, sel_re("x")).is_err(), "{}", token);
        }
        // The computed variables: named after the text as written.
        assert_eq!(var("time_hour", sel_none()).full_name(), "time_hour");
        // ENV and XML.
        assert_eq!(var("ENV", sel_none()).full_name(), "ENV");
        assert_eq!(var("ENV", sel_key("PATH")).full_name(), "ENV:PATH");
        assert_eq!(var("ENV", sel_re("PA")).full_name(), "ENV:PA");
        assert_eq!(var("XML", sel_none()).full_name(), "XML");
        assert_eq!(var("XML", sel_key("/a/b")).full_name(), "XML:/a/b");
        // Unknown / unsupported.
        assert!(new_variable("WEBSERVER_ERROR_LOG", sel_none()).is_err());
        assert!(new_variable("NOT_A_VARIABLE", sel_none()).is_err());
    }

    /// A regex selector that does not compile refuses the configuration,
    /// in every place a selector is written. (Such a regex used to match
    /// nothing: `SecRule ARGS:/(/ ...` loaded and inspected no value.)
    #[test]
    fn invalid_selector_regexes_refuse_the_configuration() {
        let refused = |conf: &str| {
            let mut rules = RulesBuilder::new();
            let error = rules.load(conf).expect_err(conf);
            assert!(error.message().contains("Invalid regular expression: ("), "{conf}: {error}");
        };
        for target in
            ["ARGS:/(/", "ARGS_NAMES:/(/", "REQUEST_HEADERS:/(/", "RULE:/(/", "TX:/(/", "IP:/(/", "ARGS|!ARGS:/(/"]
        {
            refused(&format!("SecRule {target} \"@rx x\" \"id:1,phase:1,pass\""));
        }
        refused("SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,msg:'%{ARGS:/(/}'\"");
        refused("SecRule ARGS \"@rx x\" \"id:1,phase:1,pass\"\nSecRuleUpdateTargetById 1 \"!ARGS:/(/\"");
        refused("SecAuditLogRelevantStatus \"(\"");

        // Valid ones load; ENV and XML take the text between the slashes as a key.
        let mut rules = RulesBuilder::new();
        rules.load("SecRule ARGS:/^a(b)?$/|!ARGS:/c+/|ENV:/(/|XML:/(/ \"@rx x\" \"id:1,phase:1,pass\"").unwrap();
        assert_eq!(new_variable("ARGS", sel_re("(")).unwrap_err(), VariableError::InvalidRegex("(".into()));
    }
}
