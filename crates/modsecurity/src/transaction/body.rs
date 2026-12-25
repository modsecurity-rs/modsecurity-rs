//! The request body of a transaction: which processor parses it
//! (`modsecurity-body` has them) and what is reported about it, and the
//! transaction as the context of those processors (where their variables
//! go, the settings they read).

use std::ops::Range;

use crate::transaction::arguments::ArgumentOrigin;
use crate::transaction::sanitize::ParsedBody;
use crate::transaction::{BodyDirection, BodyProcessor, Transaction};
use crate::variables::VariableOrigin;
use modsecurity_body::json;
use modsecurity_body::multipart::{self, Anomalies, HeaderText, UnmatchedBoundary, UploadedFile, Uploads};

impl Transaction<'_> {
    /// The processor of the request body: the one a rule chose with
    /// `ctl:requestBodyProcessor`, or the one of the Content-Type. `None`:
    /// nothing is known about the body, and it is not parsed.
    fn request_body_processor(&self) -> Option<BodyProcessor> {
        self.body.chosen.or(self.body.from_content_type)
    }

    /// Parses the request body with its processor, and sets `REQBODY_ERROR`
    /// and the variables that go with it.
    pub(super) fn parse_request_body(&mut self) {
        // A body over `SecRequestBodyNoFilesLimit` is reported and not
        // parsed (a multipart body is measured without its files, once
        // parsed).
        let processor = self.request_body_processor();
        let over_limit =
            !matches!(processor, None | Some(BodyProcessor::Multipart)) && self.request_body_over_no_files_limit();
        match processor {
            Some(BodyProcessor::Xml | BodyProcessor::Json) if over_limit => {}
            Some(BodyProcessor::Xml) => {
                self.body.parsed = Some(ParsedBody::Xml);
                let result = self.parse_xml_body();
                self.set_reqbody_result("XML parsing error: ", result);
            }
            Some(BodyProcessor::Json) => {
                // An empty body is not an error.
                let result =
                    self.parse_json_body().or_else(|e| if self.http.request_body.is_empty() { Ok(()) } else { Err(e) });
                self.set_reqbody_result("JSON parsing error: ", result);
            }
            Some(BodyProcessor::Multipart) => self.parse_multipart_body(),
            Some(BodyProcessor::UrlEncoded) => {
                let base = self.request_body_offset();
                self.vars.offset += 1;
                if !over_limit {
                    let refused =
                        self.read_request_body(|t, body| t.extract_arguments(ArgumentOrigin::Post, body, base));
                    let unread_from = refused.map(|at| at - base);
                    self.body.parsed = Some(ParsedBody::Located { base, unread_from });
                }
            }
            None => self.set_reqbody_result("", Ok(())),
        }
    }

    /// Whether the body is larger than `SecRequestBodyNoFilesLimit`. Reports
    /// it.
    fn request_body_over_no_files_limit(&mut self) -> bool {
        match self.rules.properties.settings.request_body_no_files_limit {
            Some(limit) if self.http.request_body.len() as u64 > limit => {
                self.set_reqbody_over_no_files_limit(limit);
                true
            }
            _ => false,
        }
    }

    /// Reports a body (without its files) over `SecRequestBodyNoFilesLimit`.
    fn set_reqbody_over_no_files_limit(&mut self, limit: u64) {
        self.vars.reqbody_error.set_flag(true, 0);
        self.vars.reqbody_error_msg.set(b"Request body excluding files is bigger than the maximum expected.", 0);
        self.set_body_over_limit(BodyDirection::Request);
        crate::debug_log!(
            self,
            5,
            "Request body excluding files is bigger than the maximum expected. Limit: {}",
            limit
        );
    }

    /// Sets `REQBODY_ERROR` and `REQBODY_PROCESSOR_ERROR` from the result
    /// of a processor; the error messages are `prefix` and the error.
    fn set_reqbody_result(&mut self, prefix: &str, result: Result<(), String>) {
        let off = self.vars.offset;
        match result {
            Ok(()) => {
                self.vars.reqbody_error.set_flag(false, off);
                self.vars.reqbody_processor_error.set_flag(false, off);
            }
            Err(error) => {
                let msg = format!("{}{}", prefix, error);
                self.vars.reqbody_error.set_flag(true, off);
                self.vars.reqbody_processor_error.set_flag(true, off);
                self.vars.reqbody_error_msg.set(msg.as_bytes(), off);
                self.vars.reqbody_processor_error_msg.set(msg.as_bytes(), off);
            }
        }
    }

    fn parse_xml_body(&mut self) -> Result<(), String> {
        use crate::rules_set::properties::XmlIntoArgs;
        use modsecurity_body::xml::{Settings, Xml};
        let into_args = (self.ctl.parse_xml_into_args)
            .or(self.rules.properties.settings.parse_xml_into_args)
            .unwrap_or(XmlIntoArgs::Off);
        if into_args != XmlIntoArgs::Off {
            crate::debug_log!(self, 9, "XML: SecParseXmlIntoArgs is set to {}", into_args.in_debug_log());
        }
        let settings = Settings {
            external_entities: self.rules.properties.settings.xml_external_entity == Some(true),
            arguments: into_args != XmlIntoArgs::Off,
            document: into_args != XmlIntoArgs::OnlyArgs,
        };
        let (xml, result) = self.read_request_body(|t, body| Xml::parse(t, settings, body));
        self.body.xml = Some(xml);
        result
    }

    /// Parses a JSON body. A value is where it is written in the body:
    /// inside the quotes of a string, with its escapes. The name of an
    /// argument is a path, which is nowhere in the body: it is given the
    /// place of the value.
    fn parse_json_body(&mut self) -> Result<(), String> {
        let max_depth = self.rules.properties.settings.request_body_json_depth_limit;
        let base = self.request_body_offset();
        let mut unread_from = None;
        let result = self.read_request_body(|t, body| {
            json::parse(body, max_depth, |key, value, at| {
                let text = if body[at.clone()].starts_with(b"\"") { at.start + 1..at.end - 1 } else { at.clone() };
                let value_at = base + text.start..base + text.end;
                let added = t.add_argument_at(ArgumentOrigin::Json, key, value, value_at.clone(), value_at);
                if !added {
                    unread_from = Some(at.start);
                }
                added
            })
        });
        self.body.parsed = Some(ParsedBody::Located { base, unread_from });
        result
    }

    /// Gives the request body to a processor, which writes to the
    /// transaction while it reads it.
    fn read_request_body<T>(&mut self, read: impl FnOnce(&mut Self, &[u8]) -> T) -> T {
        let body = std::mem::take(&mut self.http.request_body);
        let result = read(self, &body);
        self.http.request_body = body;
        result
    }

    /// Parses a `multipart/form-data` body and reports its result: an
    /// error of the parser, form data (the body without its files) over
    /// `SecRequestBodyNoFilesLimit`, or form fields over
    /// `SecArgumentsLimit`.
    fn parse_multipart_body(&mut self) {
        let Some(content_type) = self.vars.request_headers.last(b"Content-Type").map(<[u8]>::to_vec) else {
            return self.set_reqbody_result("", Ok(()));
        };
        let no_files_limit = self.rules.properties.settings.request_body_no_files_limit;
        let settings = multipart::Settings {
            uploads: self.uploads(),
            no_files_limit: no_files_limit.map(|limit| usize::try_from(limit).unwrap_or(usize::MAX)),
        };
        let parsed = self.read_request_body(|t, body| multipart::parse(t, settings, &content_type, body));
        self.body.upload_files = parsed.tmp_files;
        self.set_multipart_flags(&parsed.anomalies);
        if parsed.file_names_differ {
            self.tx.set(b"MSC_MULTIPART_FILENAME_MISMATCH", b"1");
            crate::debug_log!(self, 4, "Set TX.MSC_MULTIPART_FILENAME_MISMATCH to 1");
        }
        let base = self.request_body_offset();
        self.body.parsed = Some(ParsedBody::Multipart { base, unread_from: parsed.first_refused_field });

        match (parsed.error, no_files_limit) {
            (Some(error), _) => self.set_reqbody_result("Multipart parsing error: ", Err(error)),
            (None, Some(limit)) if parsed.no_files_length as u64 > limit => self.set_reqbody_over_no_files_limit(limit),
            // The names of the parts in `MULTIPART_PART_HEADERS` have a
            // limit of their own when the body without its files has
            // none; the parser said so in the debug log.
            (None, None) if parsed.part_header_names_over_limit => {
                self.set_reqbody_over_no_files_limit(multipart::PART_HEADER_NAMES_LIMIT as u64);
            }
            // Form fields that are in no `ARGS`: the rules did not see
            // them, so the body is in error, for a rule on
            // `REQBODY_ERROR` to refuse the request.
            (None, _) if parsed.first_refused_field.is_some() => {
                let limit = self.rules.properties.settings.arguments_limit.unwrap_or_default();
                let error = "SecArgumentsLimit exceeded";
                crate::debug_log!(
                    self,
                    4,
                    "Request body error: {} ({}), multipart form fields were skipped",
                    error,
                    limit
                );
                self.set_reqbody_result("", Err(error.into()));
            }
            (None, _) => self.set_reqbody_result("", Ok(())),
        }
    }

    /// Whether the request body is kept for the rules: with the rule
    /// engine on or detecting, and access to the request body. For a
    /// connector, once the request headers are given: a body that is not
    /// kept need not be read from where the server has it.
    pub fn request_body_is_inspected(&self) -> bool {
        self.rules_run() && self.has_request_body_access()
    }

    /// Whether the rules are given the request body: `SecRequestBodyAccess`,
    /// unless a rule changed it with `ctl:requestBodyAccess`.
    pub(super) fn has_request_body_access(&self) -> bool {
        self.ctl.request_body_access.or(self.rules.properties.settings.request_body_access) != Some(false)
    }

    /// [`Self::has_request_body_access`], said in the debug log: for the
    /// request body phase.
    pub(super) fn request_body_access(&self) -> bool {
        let access = self.has_request_body_access();
        let said = match (self.rules.properties.settings.request_body_access == Some(false), access) {
            (true, false) => "disabled",
            (true, true) => "disabled, but enabled to this transaction due to ctl:requestBodyAccess action",
            (false, false) => "enabled, but disabled to this transaction due to ctl:requestBodyAccess action",
            (false, true) => return true,
        };
        crate::debug_log!(self, 4, "Request body processing is {said}");
        access
    }

    /// Sets `FULL_REQUEST` and its length: the request line, an empty
    /// line, the headers (`name: value`, a line each), an empty line and
    /// the body, which is the layout of ModSecurity 2. The body is the one
    /// kept for the rules: none without access to the request body, and
    /// then the request line and the headers are still there for a rule on
    /// the whole request or on its size.
    pub(super) fn set_full_request(&mut self) {
        let (line, headers, body) =
            (self.vars.request_line.value(), &self.vars.request_headers, &self.http.request_body);
        let headers_len: usize = headers.iter().map(|header| header.key().len() + header.value().len() + 3).sum();
        let mut full_request = Vec::with_capacity(line.len() + 2 + headers_len + 1 + body.len());
        full_request.extend_from_slice(line);
        full_request.extend_from_slice(b"\n\n");
        for header in headers.iter() {
            full_request.extend_from_slice(header.key());
            full_request.extend_from_slice(b": ");
            full_request.extend_from_slice(header.value());
            full_request.push(b'\n');
        }
        full_request.push(b'\n');
        full_request.extend_from_slice(body);
        let off = self.vars.offset;
        self.vars.full_request.set(&full_request, off);
        self.vars.full_request_length.set(full_request.len().to_string().as_bytes(), off);
    }

    /// Sets `REQUEST_BODY` and its length.
    pub(super) fn set_request_body_variables(&mut self) {
        let off = self.vars.offset;
        if !self.http.request_body.is_empty() {
            self.vars.request_body.set(&self.http.request_body, off);
            let length = self.http.request_body.len();
            let origin = VariableOrigin { offset: off, length };
            self.vars.request_body_length.set_at(length.to_string().as_bytes(), origin);
        }
    }
}

impl multipart::Context for Transaction<'_> {
    fn add_header_text(&mut self, kind: HeaderText, part: &[u8], text: &[u8], at: Range<usize>) {
        let origin = self.multipart_origin(at);
        let variable = match kind {
            HeaderText::Name => &mut self.vars.multipart_name,
            HeaderText::FileName => &mut self.vars.multipart_file_name,
            HeaderText::FileNameCharset => &mut self.vars.multipart_file_name_charset,
            HeaderText::FileNameLanguage => &mut self.vars.multipart_file_name_language,
            HeaderText::Line => &mut self.vars.multipart_part_headers,
        };
        variable.add_at(part, text, origin, origin);
    }

    fn add_field(&mut self, name: &[u8], value: &[u8], value_at: usize) -> bool {
        // As an argument like those of the other bodies, so the limit of
        // arguments and `ARGS_COMBINED_SIZE` count it.
        let base = self.request_body_offset();
        let value_at = base + value_at;
        // The origin of the name is not where the name is, in the
        // Content-Disposition header: it is as long as the name and ends
        // before the value, as if the part were `name=value`. That is
        // where C++ puts it, and where the regression suite of the
        // original ModSecurity reads it (`variable-ARGS_POST_NAMES.json`:
        // `ARGS_POST_NAMES` at `v206,5`).
        let name_at = value_at.saturating_sub(name.len() + 1);
        self.add_argument_at(
            ArgumentOrigin::Multipart,
            name,
            value,
            name_at..name_at + name.len(),
            value_at..value_at + value.len(),
        )
    }

    /// Sets the `FILES*` variables, all under the name of the part:
    /// `FILES_TMPNAMES:avatar` is the file of the field `avatar`.
    fn add_file(&mut self, file: &UploadedFile<'_>) {
        let origin = |at: &Range<usize>| self.multipart_origin(at.clone());
        let (part_at, filename_at, content_at) =
            (origin(&file.part_at), origin(&file.filename_at), origin(&file.content_at));
        let names: Vec<_> = file.names.iter().map(|(name, at)| (*name, origin(at))).collect();
        let vars = &mut self.vars;
        for (name, at) in names {
            vars.files.add_at(file.part, name, at, at);
        }
        vars.files_names.add_at(file.part, file.part, part_at, part_at);
        let size = file.content_at.len().to_string();
        vars.files_sizes.add_at(file.part, size.as_bytes(), content_at, content_at);
        // The content of a file is given when it was written to disk.
        match &file.saved {
            Some(saved) => {
                vars.files_tmp_names.add_at(file.part, saved.path.as_bytes(), filename_at, filename_at);
                vars.files_tmp_content.add_at(file.part, saved.content, content_at, content_at);
            }
            None => {
                let nothing_at = VariableOrigin { length: 0, ..content_at };
                vars.files_tmp_content.add_at(file.part, b"", nothing_at, nothing_at);
            }
        }
        // The size comes from every file: each adds its origin.
        vars.files_combined_size.set_adding_origins(file.combined_size.to_string().as_bytes(), [content_at]);
    }

    fn upload_file_prefix(&self) -> String {
        let time = crate::utils::system::strftime_local(crate::utils::system::now(), "/%Y%m%d-%H%M%S");
        let directory = self.rules.properties.settings.upload_directory.as_deref().unwrap_or_default();
        format!("{}{}-{}", directory, time, self.id_in_file_name())
    }
}

impl Transaction<'_> {
    /// The upload settings of the configuration.
    fn uploads(&self) -> Uploads {
        let settings = &self.rules.properties.settings;
        Uploads {
            keep_files: settings.upload_keep_files,
            tmp_save_files: settings.tmp_save_uploaded_files,
            file_limit: settings.upload_file_limit.unwrap_or(0),
            file_mode: settings.upload_file_mode.unwrap_or(0),
        }
    }

    /// Where the request body starts, as the origins of the variables
    /// count.
    fn request_body_offset(&self) -> usize {
        self.vars.offset + 1
    }

    /// The origin of what is at `at` in a multipart body.
    fn multipart_origin(&self, at: Range<usize>) -> VariableOrigin {
        VariableOrigin { offset: self.request_body_offset() + at.start, length: at.len() }
    }

    /// Sets the `MULTIPART_*` variables that say what is unusual about the
    /// body: `1` or `0`.
    fn set_multipart_flags(&mut self, found: &Anomalies) {
        let offset = self.vars.offset;
        let v = &mut self.vars;
        for (variable, is_found) in [
            (&mut v.multipart_boundary_quoted, found.boundary_quoted),
            (&mut v.multipart_boundary_white_space, found.boundary_whitespace),
            (&mut v.multipart_crlf_lf_lines, found.mixed_line_ends()),
            (&mut v.multipart_data_after, found.data_after),
            (&mut v.multipart_data_before, found.data_before),
            (&mut v.multipart_duplicate_part_header, found.duplicate_part_header),
            (&mut v.multipart_header_folding, found.header_folding),
            (&mut v.multipart_invalid_header_folding, found.invalid_header_folding),
            (&mut v.multipart_invalid_part, found.invalid_part),
            (&mut v.multipart_invalid_quoting, found.invalid_quoting),
            (&mut v.multipart_lf_line, found.lf_line),
            (&mut v.multipart_missing_semicolon, found.missing_semicolon),
            (&mut v.multipart_strict_error, found.is_strict_error()),
        ] {
            variable.set_flag(is_found, offset);
        }
        // 2 for a line that is likely the data of a part (a PEM file), 1
        // for one of a broken body. A rule that asks `@eq 1` lets such
        // files through; `!@eq 0` lets nothing through. (Until 3.0.18 the
        // value was 2 for every body with two boundaries, so `!@eq 0`
        // refused them all.)
        let unmatched: &[u8] = match found.unmatched_boundary {
            UnmatchedBoundary::None => b"0",
            UnmatchedBoundary::BeforeTheFirstBoundary | UnmatchedBoundary::InPart => b"1",
            UnmatchedBoundary::InPartBeforeBoundary => b"2",
        };
        v.multipart_unmatched_boundary.set(unmatched, offset);
        // `MULTIPART_FILE_LIMIT_EXCEEDED` is 1 for a body with more files
        // than `SecUploadFileLimit`, and not set for any other: the
        // regression suite of the original ModSecurity, which never set
        // it, reads `FL %{MULTIPART_FILE_LIMIT_EXCEEDED}` as `FL ` and
        // nothing.
        if found.file_limit_exceeded {
            v.multipart_file_limit_exceeded.set_flag(true, offset);
        }
    }
}

impl modsecurity_body::xml::Context for Transaction<'_> {
    fn add_argument(&mut self, name: &[u8], value: &[u8]) -> bool {
        Transaction::add_argument(self, ArgumentOrigin::Xml, name, value, 0)
    }
}
