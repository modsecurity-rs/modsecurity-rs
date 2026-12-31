//! The variables of SecLang, by their names.

/// Declares [`VariableName`]: the variables with keys (`ARGS:name`), then
/// the ones without.
macro_rules! variables {
    (
        keyed { $( $(#[$kdoc:meta])* $keyed:ident $kname:literal, )* }
        single { $( $(#[$sdoc:meta])* $single:ident $sname:literal, )* }
    ) => {
        /// A variable of SecLang.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum VariableName {
            $( $(#[$kdoc])* $keyed, )*
            $( $(#[$sdoc])* $single, )*
        }

        impl VariableName {
            /// Every variable.
            pub const ALL: &[VariableName] = &[$( VariableName::$keyed, )* $( VariableName::$single, )*];

            /// Its name, which its values have in the logs.
            pub const fn name(self) -> &'static str {
                match self {
                    $( VariableName::$keyed => $kname, )*
                    $( VariableName::$single => $sname, )*
                }
            }

            /// Whether its values have keys: `ARGS:name`, `ARGS:/regex/`.
            pub fn has_keys(self) -> bool {
                matches!(self, $( VariableName::$keyed )|*)
            }
        }
    };
}

variables! {
    keyed {
        Args "ARGS",
        ArgsNames "ARGS_NAMES",
        ArgsGet "ARGS_GET",
        ArgsGetNames "ARGS_GET_NAMES",
        ArgsPost "ARGS_POST",
        ArgsPostNames "ARGS_POST_NAMES",
        /// The environment of the process.
        Env "ENV",
        Files "FILES",
        FilesNames "FILES_NAMES",
        FilesSizes "FILES_SIZES",
        FilesTmpContent "FILES_TMP_CONTENT",
        FilesTmpNames "FILES_TMPNAMES",
        Geo "GEO",
        Global "GLOBAL",
        Ip "IP",
        /// What the check of a token (`SecJwt`) gave: its key is the name
        /// of the check.
        Jwt "JWT",
        /// The claims of the tokens: the key is `check.claim`.
        JwtClaims "JWT_CLAIMS",
        MatchedVars "MATCHED_VARS",
        MatchedVarsNames "MATCHED_VARS_NAMES",
        MultipartFilename "MULTIPART_FILENAME",
        MultipartFilenameCharset "MULTIPART_FILENAME_CHARSET",
        MultipartFilenameLanguage "MULTIPART_FILENAME_LANGUAGE",
        MultipartName "MULTIPART_NAME",
        MultipartPartHeaders "MULTIPART_PART_HEADERS",
        OpenapiViolations "OPENAPI_VIOLATIONS",
        RequestCookies "REQUEST_COOKIES",
        RequestCookiesNames "REQUEST_COOKIES_NAMES",
        RequestHeaders "REQUEST_HEADERS",
        RequestHeadersNames "REQUEST_HEADERS_NAMES",
        Resource "RESOURCE",
        ResponseHeaders "RESPONSE_HEADERS",
        ResponseHeadersNames "RESPONSE_HEADERS_NAMES",
        /// What the rule says of itself (`RULE:id`).
        Rule "RULE",
        Session "SESSION",
        Tx "TX",
        User "USER",
        /// The XML body: its key is an XPath expression.
        Xml "XML",
    }
    single {
        ArgsCombinedSize "ARGS_COMBINED_SIZE",
        AuthType "AUTH_TYPE",
        ChallengeToken "CHALLENGE_TOKEN",
        Duration "DURATION",
        FilesCombinedSize "FILES_COMBINED_SIZE",
        FullRequest "FULL_REQUEST",
        FullRequestLength "FULL_REQUEST_LENGTH",
        HighestSeverity "HIGHEST_SEVERITY",
        InboundDataError "INBOUND_DATA_ERROR",
        MatchedVar "MATCHED_VAR",
        MatchedVarName "MATCHED_VAR_NAME",
        ModsecBuild "MODSEC_BUILD",
        MscPcreError "MSC_PCRE_ERROR",
        MscPcreLimitsExceeded "MSC_PCRE_LIMITS_EXCEEDED",
        MultipartBoundaryQuoted "MULTIPART_BOUNDARY_QUOTED",
        MultipartBoundaryWhitespace "MULTIPART_BOUNDARY_WHITESPACE",
        MultipartCrlfLfLines "MULTIPART_CRLF_LF_LINES",
        MultipartDataAfter "MULTIPART_DATA_AFTER",
        MultipartDataBefore "MULTIPART_DATA_BEFORE",
        MultipartDuplicatePartHeader "MULTIPART_DUPLICATE_PART_HEADER",
        MultipartFileLimitExceeded "MULTIPART_FILE_LIMIT_EXCEEDED",
        MultipartHeaderFolding "MULTIPART_HEADER_FOLDING",
        MultipartInvalidHeaderFolding "MULTIPART_INVALID_HEADER_FOLDING",
        MultipartInvalidPart "MULTIPART_INVALID_PART",
        MultipartInvalidQuoting "MULTIPART_INVALID_QUOTING",
        MultipartLfLine "MULTIPART_LF_LINE",
        MultipartMissingSemicolon "MULTIPART_MISSING_SEMICOLON",
        MultipartStrictError "MULTIPART_STRICT_ERROR",
        MultipartUnmatchedBoundary "MULTIPART_UNMATCHED_BOUNDARY",
        OpenapiError "OPENAPI_ERROR",
        OpenapiErrorMsg "OPENAPI_ERROR_MSG",
        OpenapiOperation "OPENAPI_OPERATION",
        OpenapiUnmatched "OPENAPI_UNMATCHED",
        OutboundDataError "OUTBOUND_DATA_ERROR",
        PathInfo "PATH_INFO",
        QueryString "QUERY_STRING",
        RemoteAddr "REMOTE_ADDR",
        RemoteHost "REMOTE_HOST",
        RemotePort "REMOTE_PORT",
        RemoteUser "REMOTE_USER",
        ReqbodyError "REQBODY_ERROR",
        ReqbodyErrorMsg "REQBODY_ERROR_MSG",
        ReqbodyProcessor "REQBODY_PROCESSOR",
        ReqbodyProcessorError "REQBODY_PROCESSOR_ERROR",
        ReqbodyProcessorErrorMsg "REQBODY_PROCESSOR_ERROR_MSG",
        RequestBasename "REQUEST_BASENAME",
        RequestBody "REQUEST_BODY",
        RequestBodyLength "REQUEST_BODY_LENGTH",
        RequestFilename "REQUEST_FILENAME",
        RequestLine "REQUEST_LINE",
        RequestMethod "REQUEST_METHOD",
        RequestProtocol "REQUEST_PROTOCOL",
        RequestUri "REQUEST_URI",
        RequestUriRaw "REQUEST_URI_RAW",
        ResponseBody "RESPONSE_BODY",
        ResponseContentLength "RESPONSE_CONTENT_LENGTH",
        ResponseContentType "RESPONSE_CONTENT_TYPE",
        ResponseProtocol "RESPONSE_PROTOCOL",
        ResponseStatus "RESPONSE_STATUS",
        ServerAddr "SERVER_ADDR",
        ServerName "SERVER_NAME",
        ServerPort "SERVER_PORT",
        SessionId "SESSIONID",
        /// The value of `RESPONSE_STATUS`.
        Status "STATUS",
        Time "TIME",
        TimeDay "TIME_DAY",
        TimeEpoch "TIME_EPOCH",
        TimeHour "TIME_HOUR",
        TimeMin "TIME_MIN",
        TimeMon "TIME_MON",
        TimeSec "TIME_SEC",
        TimeWday "TIME_WDAY",
        TimeYear "TIME_YEAR",
        UniqueId "UNIQUE_ID",
        UrlencodedError "URLENCODED_ERROR",
        UserId "USERID",
        WebAppId "WEBAPPID",
    }
}

/// Other names of a variable.
pub const ALIASES: [(&str, VariableName); 2] =
    [("MULTIPART_SEMICOLON_MISSING", VariableName::MultipartMissingSemicolon), ("STATUS_LINE", VariableName::Status)];

/// Which values of a variable are meant: `ARGS`, `ARGS:key` or
/// `ARGS:/regex/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    All,
    Key(String),
    Regex(String),
}

impl VariableName {
    /// The variable called `name`, in any case.
    pub fn from_name(name: &str) -> Option<VariableName> {
        let names = Self::ALL.iter().map(|v| (v.name(), *v)).chain(ALIASES);
        names.into_iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v)
    }

    /// The variable `name` of a rule that selects its values with
    /// `selector`, or why there is none.
    pub fn read(name: &str, selector: &Selector) -> Result<VariableName, String> {
        match Self::from_name(name) {
            Some(variable) if variable.has_keys() || *selector == Selector::All => Ok(variable),
            None if name.eq_ignore_ascii_case("WEBSERVER_ERROR_LOG") => {
                Err("Variable VARIABLE_WEBSERVER_ERROR_LOG is not supported by libModSecurity".to_string())
            }
            _ => Err(format!("Expecting a variable, got: {name}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for &variable in VariableName::ALL {
            assert_eq!(VariableName::from_name(variable.name()), Some(variable));
            assert_eq!(VariableName::from_name(&variable.name().to_ascii_lowercase()), Some(variable));
        }
        assert_eq!(VariableName::from_name("status_line"), Some(VariableName::Status));
        assert_eq!(
            VariableName::from_name("MULTIPART_SEMICOLON_MISSING"),
            Some(VariableName::MultipartMissingSemicolon)
        );
        assert_eq!(VariableName::from_name("NOT_A_VARIABLE"), None);
    }

    #[test]
    fn selectors() {
        let key = Selector::Key("k".to_string());
        let regex = Selector::Regex("k".to_string());
        assert_eq!(VariableName::read("args", &key), Ok(VariableName::Args));
        assert_eq!(VariableName::read("TX", &regex), Ok(VariableName::Tx));
        assert_eq!(VariableName::read("REQUEST_METHOD", &Selector::All), Ok(VariableName::RequestMethod));
        for selector in [key, regex] {
            let refused = VariableName::read("REQUEST_METHOD", &selector);
            assert_eq!(refused, Err("Expecting a variable, got: REQUEST_METHOD".to_string()));
        }
        assert!(VariableName::read("WEBSERVER_ERROR_LOG", &Selector::All).unwrap_err().contains("is not supported"));
    }
}
