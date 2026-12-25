//! The variables a transaction holds, declared once: the table below says
//! which field of [`TransactionVariables`] each variable of SecLang is, and
//! makes the struct, its constructor, and [`stored`], which finds a
//! variable by its name.

use modsecurity_seclang::VariableName;
use modsecurity_variables::{MultiVariable, SingleVariable};

use super::matches::Matches;

type Vars = TransactionVariables;

/// Where a transaction holds a variable.
#[derive(Clone, Copy)]
pub enum Stored {
    Single(fn(&Vars) -> &SingleVariable),
    Multi(fn(&Vars) -> &MultiVariable),
    /// The variable is the keys of another (`ARGS_NAMES` of `ARGS`, see
    /// [`MultiVariable::names`]).
    Names(fn(&Vars) -> &MultiVariable),
}

/// Declares the variables: `field: Name`, and `names Name` after a multi
/// valued one whose keys are a variable too.
macro_rules! transaction_variables {
    (
        single { $( $sf:ident : $sn:ident, )* }
        multi { $( $mf:ident : $mn:ident $(names $names:ident)?, )* }
    ) => {
        /// The variables of a transaction that hold what it was given and
        /// what it computed (`REQUEST_METHOD`, `ARGS`, ...), one field
        /// each. Each is empty, and allocates nothing, until it is set.
        #[derive(Debug, Clone)]
        pub struct TransactionVariables {
            $( pub $sf: SingleVariable, )*
            $( pub $mf: MultiVariable, )*
            /// The value of `setrsc`. Only Lua reads it: in SecLang
            /// `RESOURCE` is the persistent collection.
            pub resource: SingleVariable,
            /// What the rule being evaluated matched: `MATCHED_VAR`, ...
            pub matches: Matches,
            /// Where in the request the value being set starts.
            pub offset: usize,
        }

        impl TransactionVariables {
            pub fn new() -> Self {
                TransactionVariables {
                    $( $sf: SingleVariable::new(VariableName::$sn.name()), )*
                    $( $mf: MultiVariable::new(VariableName::$mn.name())
                        $( .with_names(VariableName::$names.name()) )?, )*
                    resource: SingleVariable::new(VariableName::Resource.name()),
                    matches: Matches::default(),
                    offset: 0,
                }
            }
        }

        /// Where a transaction holds the variable `name`; `None` for one it
        /// does not hold: the collections, and what is computed when it is
        /// read.
        pub fn stored(name: VariableName) -> Option<Stored> {
            Some(match name {
                $( VariableName::$sn => Stored::Single(|v| &v.$sf), )*
                $( VariableName::$mn => Stored::Multi(|v| &v.$mf), )*
                $( $( VariableName::$names => Stored::Names(|v| &v.$mf), )? )*
                // The value of another.
                VariableName::Status => Stored::Single(|v| &v.response_status),
                // Built from the matches of the rule when they are read.
                VariableName::MatchedVar => Stored::Single(|v| v.matches.var()),
                VariableName::MatchedVarName => Stored::Single(|v| v.matches.var_name()),
                VariableName::MatchedVars => Stored::Multi(|v| v.matches.vars()),
                VariableName::MatchedVarsNames => Stored::Multi(|v| v.matches.vars_names()),
                _ => return None,
            })
        }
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
        multipart_boundary_quoted: MultipartBoundaryQuoted,
        multipart_boundary_white_space: MultipartBoundaryWhitespace,
        multipart_crlf_lf_lines: MultipartCrlfLfLines,
        multipart_data_after: MultipartDataAfter,
        multipart_data_before: MultipartDataBefore,
        multipart_duplicate_part_header: MultipartDuplicatePartHeader,
        multipart_file_limit_exceeded: MultipartFileLimitExceeded,
        multipart_header_folding: MultipartHeaderFolding,
        multipart_invalid_header_folding: MultipartInvalidHeaderFolding,
        multipart_invalid_part: MultipartInvalidPart,
        multipart_invalid_quoting: MultipartInvalidQuoting,
        multipart_lf_line: MultipartLfLine,
        multipart_missing_semicolon: MultipartMissingSemicolon,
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
        args: Args names ArgsNames,
        args_get: ArgsGet names ArgsGetNames,
        args_post: ArgsPost names ArgsPostNames,
        files: Files,
        files_names: FilesNames,
        files_sizes: FilesSizes,
        files_tmp_content: FilesTmpContent,
        files_tmp_names: FilesTmpNames,
        geo: Geo,
        // What the checks of `SecJwt` gave (the `jwt` module).
        jwt: Jwt,
        jwt_claims: JwtClaims,
        multipart_file_name: MultipartFilename,
        multipart_file_name_charset: MultipartFilenameCharset,
        multipart_file_name_language: MultipartFilenameLanguage,
        multipart_name: MultipartName,
        multipart_part_headers: MultipartPartHeaders,
        openapi_violations: OpenapiViolations,
        request_cookies: RequestCookies,
        request_cookies_names: RequestCookiesNames,
        request_headers: RequestHeaders,
        request_headers_names: RequestHeadersNames,
        response_headers: ResponseHeaders,
        response_headers_names: ResponseHeadersNames,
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
    pub fn record_match(&mut self, key: &[u8], value: &[u8]) {
        self.matches.record(key, value, self.offset);
    }

    /// Forgets the matches (after each rule).
    pub fn clear_matches(&mut self) {
        self.matches.clear();
    }
}
