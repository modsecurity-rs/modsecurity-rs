//! The variables a transaction holds, declared once: the table below
//! makes the [`TransactionVariables`] struct (one field per variable), its
//! constructor, and the rows that SecLang targets
//! ([`new_variable`](super::new_variable)) and the Lua engine's lookup by
//! name (`m.getvar`, `crate::lua::lookup`) read.
//!
//! The two lookups reach different subsets: Lua does not know six of the
//! `MULTIPART_*` flags nor `STATUS`, and its `RESOURCE` is the single variable set by `setrsc` where SecLang's is
//! the persistent collection. The variables with logic of their own (the
//! collections, `RULE`, `ENV`, `XML`, the computed ones) are not in the
//! table.

use crate::variables::VariableName;
use crate::variables::matches::Matches;
use crate::variables::multi::MultiVariable;
use crate::variables::single::SingleVariable;

use VariableName as V;

type Vars = TransactionVariables;

/// How a single valued variable is found by name.
pub(crate) struct Single {
    /// The key of the variable's value.
    pub(crate) name: VariableName,
    pub(crate) get: fn(&Vars) -> &SingleVariable,
    /// Whether SecLang targets know it.
    pub(crate) seclang: bool,
    /// Whether Lua's lookup by name knows it.
    #[cfg_attr(not(feature = "lua"), allow(dead_code))]
    pub(crate) lua: bool,
}

impl Single {
    /// Known to both lookups.
    const fn new(name: VariableName, get: fn(&Vars) -> &SingleVariable) -> Self {
        Single { name, get, seclang: true, lua: true }
    }
}

/// How a multi valued variable is found by name.
pub(crate) struct Multi {
    /// The collection of its values.
    pub(crate) name: VariableName,
    pub(crate) get: fn(&Vars) -> &MultiVariable,
    /// The variable of its keys (`ARGS_NAMES`), if it has one (see
    /// [`MultiVariable::names`]).
    pub(crate) names: Option<VariableName>,
    /// Lua's lookup compares the whole name, key included, with this
    /// one (sic), so it finds the variable only without a key.
    #[cfg_attr(not(feature = "lua"), allow(dead_code))]
    pub(crate) lua_whole_name: bool,
}

impl Multi {
    const fn new(name: VariableName, get: fn(&Vars) -> &MultiVariable) -> Self {
        Multi { name, get, names: None, lua_whole_name: false }
    }

    fn variable(&self) -> MultiVariable {
        match self.names {
            Some(names) => MultiVariable::with_names(self.name.name(), names.name()),
            None => MultiVariable::new(self.name.name()),
        }
    }
}

/// Declares the variables: `field: Name`, optionally followed by `{ ... }`
/// with the fields of its [`Single`] or [`Multi`] row that differ from the
/// defaults. `others` are rows without a field of their own.
macro_rules! transaction_variables {
    (
        single { $( $sf:ident : $st:ident $({ $($sk:ident : $sv:expr),* $(,)? })? ),* $(,)? }
        multi { $( $mf:ident : $mt:ident $({ $($mk:ident : $mv:expr),* $(,)? })? ),* $(,)? }
        others { single { $( $xs:expr ),* $(,)? } multi { $( $xm:expr ),* $(,)? } }
    ) => {
        /// The variables of a transaction that hold what it was given and
        /// what it computed (`REQUEST_METHOD`, `ARGS`, ...), one field
        /// each. Each is empty, and allocates nothing, until it is set.
        #[derive(Debug, Clone)]
        pub struct TransactionVariables {
            $( pub $sf: SingleVariable, )*
            $( pub $mf: MultiVariable, )*
            /// What the rule being evaluated matched: `MATCHED_VAR`, ...
            pub matches: Matches,
            /// Where in the request the value being set starts.
            pub offset: usize,
        }

        impl TransactionVariables {
            pub fn new() -> Self {
                TransactionVariables {
                    $( $sf: SingleVariable::new(V::$st.name()), )*
                    $( $mf: {
                        const ROW: Multi = Multi { $($($mk: $mv,)*)? ..Multi::new(V::$mt, |v| &v.$mf) };
                        ROW.variable()
                    }, )*
                    matches: Matches::default(),
                    offset: 0,
                }
            }
        }

        /// The single valued variables.
        pub(crate) static SINGLE: &[Single] = &[
            $( Single { $($($sk: $sv,)*)? ..Single::new(V::$st, |v| &v.$sf) }, )*
            $( $xs, )*
        ];

        /// The multi valued variables.
        pub(crate) static MULTI: &[Multi] = &[
            $( Multi { $($($mk: $mv,)*)? ..Multi::new(V::$mt, |v| &v.$mf) }, )*
            $( $xm, )*
        ];
    };
}

transaction_variables! {
    single {
        args_combined_size: ArgsCombinedSize,
        auth_type: AuthType,
        files_combined_size: FilesCombinedSize,
        full_request: FullRequest,
        full_request_length: FullRequestLength,
        inbound_data_error: InboundDataError,
        msc_pcre_error: MscPcreError,
        msc_pcre_limits_exceeded: MscPcreLimitsExceeded,
        multipart_boundary_quoted: MultipartBoundaryQuoted { lua: false },
        multipart_boundary_white_space: MultipartBoundaryWhitespace { lua: false },
        multipart_crlf_lf_lines: MultipartCrlfLfLines,
        multipart_data_after: MultipartDataAfter,
        multipart_data_before: MultipartDataBefore { lua: false },
        multipart_duplicate_part_header: MultipartDuplicatePartHeader,
        multipart_file_limit_exceeded: MultipartFileLimitExceeded,
        multipart_header_folding: MultipartHeaderFolding,
        multipart_invalid_header_folding: MultipartInvalidHeaderFolding,
        multipart_invalid_part: MultipartInvalidPart { lua: false },
        multipart_invalid_quoting: MultipartInvalidQuoting,
        multipart_lf_line: MultipartLfLine { lua: false },
        multipart_missing_semicolon: MultipartMissingSemicolon { lua: false },
        multipart_strict_error: MultipartStrictError,
        multipart_unmatched_boundary: MultipartUnmatchedBoundary,
        // The validation of the request against `SecOpenApiSpec` (the
        // `openapi` module).
        openapi_error: OpenapiError,
        openapi_error_msg: OpenapiErrorMsg,
        openapi_operation: OpenapiOperation,
        openapi_unmatched: OpenapiUnmatched,
        outbound_data_error: OutboundDataError,
        path_info: PathInfo,
        query_string: QueryString,
        remote_addr: RemoteAddr,
        remote_host: RemoteHost,
        remote_port: RemotePort,
        reqbody_error: ReqbodyError,
        reqbody_error_msg: ReqbodyErrorMsg,
        reqbody_processor: ReqbodyProcessor,
        reqbody_processor_error: ReqbodyProcessorError,
        reqbody_processor_error_msg: ReqbodyProcessorErrorMsg,
        request_basename: RequestBasename,
        request_body: RequestBody,
        request_body_length: RequestBodyLength,
        request_filename: RequestFilename,
        request_line: RequestLine,
        request_method: RequestMethod,
        request_protocol: RequestProtocol,
        request_uri: RequestUri,
        request_uri_raw: RequestUriRaw,
        // `setrsc`'s value. In SecLang, `RESOURCE` is the persistent
        // collection.
        resource: Resource { seclang: false },
        response_body: ResponseBody,
        response_content_length: ResponseContentLength,
        response_content_type: ResponseContentType,
        response_protocol: ResponseProtocol,
        response_status: ResponseStatus,
        server_addr: ServerAddr,
        server_name: ServerName,
        server_port: ServerPort,
        session_id: SessionId,
        unique_id: UniqueId,
        url_encoded_error: UrlencodedError,
        user_id: UserId,
    }
    multi {
        args: Args { names: Some(V::ArgsNames) },
        args_get: ArgsGet { names: Some(V::ArgsGetNames) },
        args_post: ArgsPost { names: Some(V::ArgsPostNames) },
        files: Files,
        files_names: FilesNames,
        files_sizes: FilesSizes,
        files_tmp_content: FilesTmpContent,
        files_tmp_names: FilesTmpNames,
        geo: Geo,
        multipart_file_name: MultipartFilename,
        multipart_file_name_charset: MultipartFilenameCharset,
        multipart_file_name_language: MultipartFilenameLanguage,
        multipart_name: MultipartName,
        multipart_part_headers: MultipartPartHeaders,
        openapi_violations: OpenapiViolations,
        request_cookies: RequestCookies,
        request_cookies_names: RequestCookiesNames,
        request_headers: RequestHeaders,
        request_headers_names: RequestHeadersNames { lua_whole_name: true },
        response_headers: ResponseHeaders,
        response_headers_names: ResponseHeadersNames { lua_whole_name: true },
    }
    others {
        single {
            // The value of another.
            Single { lua: false, ..Single::new(V::Status, |v| &v.response_status) },
            // Built from the matches of the rule when they are read.
            Single::new(V::MatchedVar, |v| v.matches.var()),
            Single::new(V::MatchedVarName, |v| v.matches.var_name()),
        }
        multi {
            Multi::new(V::MatchedVars, |v| v.matches.vars()),
            Multi::new(V::MatchedVarsNames, |v| v.matches.vars_names()),
        }
    }
}

impl Default for TransactionVariables {
    fn default() -> Self {
        Self::new()
    }
}

impl TransactionVariables {
    /// Records a matched target, its name `key` and its (transformed)
    /// `value`, for `MATCHED_VAR`, `MATCHED_VAR_NAME`, `MATCHED_VARS` and
    /// `MATCHED_VARS_NAMES`.
    pub(crate) fn record_match(&mut self, key: &[u8], value: &[u8]) {
        self.matches.record(key, value, self.offset);
    }

    /// Forgets the matches (after each rule).
    pub(crate) fn clear_matches(&mut self) {
        self.matches.clear();
    }
}

/// The multi valued variable whose names variable (`ARGS_NAMES`, ...) is
/// the one `matches` accepts.
pub(crate) fn names_of(matches: impl Fn(VariableName) -> bool) -> Option<&'static Multi> {
    MULTI.iter().find(|m| m.names.is_some_and(&matches))
}

/// No variable is declared twice.
#[cfg(test)]
#[test]
fn names_are_unique() {
    let mut names = std::collections::HashSet::new();
    let declared = SINGLE.iter().map(|v| v.name).chain(MULTI.iter().map(|v| v.name));
    for name in declared.chain(MULTI.iter().filter_map(|v| v.names)) {
        assert!(names.insert(name), "{name:?}");
    }
}
