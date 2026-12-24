//! The variables a transaction holds, declared once: the table below
//! makes the [`TransactionVariables`] struct (one field per variable), its
//! constructor, and the rows the two lookups by name read: the targets of
//! SecLang rules and the Lua engine's `m.getvar`.
//!
//! A variable is named as SecLang names it (`ARGS`); which language names
//! reach which variable is for the engine to say.

use crate::matches::Matches;
use crate::multi::MultiVariable;
use crate::single::SingleVariable;
type Vars = TransactionVariables;

/// How a single valued variable is found by name.
pub struct Single {
    /// The key of the variable's value.
    pub name: &'static str,
    pub get: fn(&Vars) -> &SingleVariable,
}

impl Single {
    const fn new(name: &'static str, get: fn(&Vars) -> &SingleVariable) -> Self {
        Single { name, get }
    }
}

/// How a multi valued variable is found by name.
pub struct Multi {
    /// The collection of its values.
    pub name: &'static str,
    pub get: fn(&Vars) -> &MultiVariable,
    /// The variable of its keys (`ARGS_NAMES`), if it has one (see
    /// [`MultiVariable::names`]).
    pub names: Option<&'static str>,
}

impl Multi {
    const fn new(name: &'static str, get: fn(&Vars) -> &MultiVariable) -> Self {
        Multi { name, get, names: None }
    }

    fn variable(&self) -> MultiVariable {
        match self.names {
            Some(names) => MultiVariable::with_names(self.name, names),
            None => MultiVariable::new(self.name),
        }
    }
}

/// Declares the variables: `field: Name`, optionally followed by `{ ... }`
/// with the fields of its [`Single`] or [`Multi`] row that differ from the
/// defaults. `others` are rows without a field of their own.
macro_rules! transaction_variables {
    (
        single { $( $sf:ident : $st:literal ),* $(,)? }
        multi { $( $mf:ident : $mt:literal $({ $($mk:ident : $mv:expr),* $(,)? })? ),* $(,)? }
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
                    $( $sf: SingleVariable::new($st), )*
                    $( $mf: {
                        const ROW: Multi = Multi { $($($mk: $mv,)*)? ..Multi::new($mt, |v| &v.$mf) };
                        ROW.variable()
                    }, )*
                    matches: Matches::default(),
                    offset: 0,
                }
            }
        }

        /// The single valued variables.
        pub static SINGLE: &[Single] = &[
            $( Single::new($st, |v| &v.$sf), )*
            $( $xs, )*
        ];

        /// The multi valued variables.
        pub static MULTI: &[Multi] = &[
            $( Multi { $($($mk: $mv,)*)? ..Multi::new($mt, |v| &v.$mf) }, )*
            $( $xm, )*
        ];
    };
}

transaction_variables! {
    single {
        args_combined_size: "ARGS_COMBINED_SIZE",
        auth_type: "AUTH_TYPE",
        files_combined_size: "FILES_COMBINED_SIZE",
        full_request: "FULL_REQUEST",
        full_request_length: "FULL_REQUEST_LENGTH",
        inbound_data_error: "INBOUND_DATA_ERROR",
        msc_pcre_error: "MSC_PCRE_ERROR",
        msc_pcre_limits_exceeded: "MSC_PCRE_LIMITS_EXCEEDED",
        multipart_boundary_quoted: "MULTIPART_BOUNDARY_QUOTED",
        multipart_boundary_white_space: "MULTIPART_BOUNDARY_WHITESPACE",
        multipart_crlf_lf_lines: "MULTIPART_CRLF_LF_LINES",
        multipart_data_after: "MULTIPART_DATA_AFTER",
        multipart_data_before: "MULTIPART_DATA_BEFORE",
        multipart_duplicate_part_header: "MULTIPART_DUPLICATE_PART_HEADER",
        multipart_file_limit_exceeded: "MULTIPART_FILE_LIMIT_EXCEEDED",
        multipart_header_folding: "MULTIPART_HEADER_FOLDING",
        multipart_invalid_header_folding: "MULTIPART_INVALID_HEADER_FOLDING",
        multipart_invalid_part: "MULTIPART_INVALID_PART",
        multipart_invalid_quoting: "MULTIPART_INVALID_QUOTING",
        multipart_lf_line: "MULTIPART_LF_LINE",
        multipart_missing_semicolon: "MULTIPART_MISSING_SEMICOLON",
        multipart_strict_error: "MULTIPART_STRICT_ERROR",
        multipart_unmatched_boundary: "MULTIPART_UNMATCHED_BOUNDARY",
        // The validation of the request against `SecOpenApiSpec` (the
        // `openapi` module).
        openapi_error: "OPENAPI_ERROR",
        openapi_error_msg: "OPENAPI_ERROR_MSG",
        openapi_operation: "OPENAPI_OPERATION",
        openapi_unmatched: "OPENAPI_UNMATCHED",
        outbound_data_error: "OUTBOUND_DATA_ERROR",
        path_info: "PATH_INFO",
        query_string: "QUERY_STRING",
        remote_addr: "REMOTE_ADDR",
        remote_host: "REMOTE_HOST",
        remote_port: "REMOTE_PORT",
        reqbody_error: "REQBODY_ERROR",
        reqbody_error_msg: "REQBODY_ERROR_MSG",
        reqbody_processor: "REQBODY_PROCESSOR",
        reqbody_processor_error: "REQBODY_PROCESSOR_ERROR",
        reqbody_processor_error_msg: "REQBODY_PROCESSOR_ERROR_MSG",
        request_basename: "REQUEST_BASENAME",
        request_body: "REQUEST_BODY",
        request_body_length: "REQUEST_BODY_LENGTH",
        request_filename: "REQUEST_FILENAME",
        request_line: "REQUEST_LINE",
        request_method: "REQUEST_METHOD",
        request_protocol: "REQUEST_PROTOCOL",
        request_uri: "REQUEST_URI",
        request_uri_raw: "REQUEST_URI_RAW",
        // `setrsc`'s value (which SecLang does not name: there `RESOURCE`
        // is the persistent collection).
        resource: "RESOURCE",
        response_body: "RESPONSE_BODY",
        response_content_length: "RESPONSE_CONTENT_LENGTH",
        response_content_type: "RESPONSE_CONTENT_TYPE",
        response_protocol: "RESPONSE_PROTOCOL",
        response_status: "RESPONSE_STATUS",
        server_addr: "SERVER_ADDR",
        server_name: "SERVER_NAME",
        server_port: "SERVER_PORT",
        session_id: "SESSIONID",
        unique_id: "UNIQUE_ID",
        url_encoded_error: "URLENCODED_ERROR",
        user_id: "USERID",
    }
    multi {
        args: "ARGS" { names: Some("ARGS_NAMES") },
        args_get: "ARGS_GET" { names: Some("ARGS_GET_NAMES") },
        args_post: "ARGS_POST" { names: Some("ARGS_POST_NAMES") },
        files: "FILES",
        files_names: "FILES_NAMES",
        files_sizes: "FILES_SIZES",
        files_tmp_content: "FILES_TMP_CONTENT",
        files_tmp_names: "FILES_TMPNAMES",
        geo: "GEO",
        multipart_file_name: "MULTIPART_FILENAME",
        multipart_file_name_charset: "MULTIPART_FILENAME_CHARSET",
        multipart_file_name_language: "MULTIPART_FILENAME_LANGUAGE",
        multipart_name: "MULTIPART_NAME",
        multipart_part_headers: "MULTIPART_PART_HEADERS",
        openapi_violations: "OPENAPI_VIOLATIONS",
        request_cookies: "REQUEST_COOKIES",
        request_cookies_names: "REQUEST_COOKIES_NAMES",
        request_headers: "REQUEST_HEADERS",
        request_headers_names: "REQUEST_HEADERS_NAMES",
        response_headers: "RESPONSE_HEADERS",
        response_headers_names: "RESPONSE_HEADERS_NAMES",
    }
    others {
        single {
            // The value of another.
            Single::new("STATUS", |v| &v.response_status),
            // Built from the matches of the rule when they are read.
            Single::new("MATCHED_VAR", |v| v.matches.var()),
            Single::new("MATCHED_VAR_NAME", |v| v.matches.var_name()),
        }
        multi {
            Multi::new("MATCHED_VARS", |v| v.matches.vars()),
            Multi::new("MATCHED_VARS_NAMES", |v| v.matches.vars_names()),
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
    pub fn record_match(&mut self, key: &[u8], value: &[u8]) {
        self.matches.record(key, value, self.offset);
    }

    /// Forgets the matches (after each rule).
    pub fn clear_matches(&mut self) {
        self.matches.clear();
    }
}

/// The multi valued variable whose names variable (`ARGS_NAMES`, ...) is
/// the one `matches` accepts.
pub fn names_of(matches: impl Fn(&str) -> bool) -> Option<&'static Multi> {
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
