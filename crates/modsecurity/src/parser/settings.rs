//! The setting directives: every directive that is a keyword and a value
//! (`SecRuleEngine On`, `SecAuditLog /var/log/audit.log`, `Include
//! rules/*.conf`).
//!
//! The parser has them all, with how the value of each is written
//! (`modsecurity-seclang`, its `setting` module); [`Builder::setting`]
//! has what each does with its value.

use crate::audit_log::{AuditLogFormat, AuditLogType, Parts, encryption};
use crate::parser::build::{Builder, load};
use crate::parser::driver::{FileError, INCLUDES_ITSELF, Res, download_rules};
use crate::parser::syntax::{Setting, values};
use crate::rule::Id;
use crate::rules_set::properties::{
    BodyLimitAction, ConfigUnicodeMap, MAX_COLLECTION_TIMEOUT, MimeTypes, RulesSetProperties,
};
use crate::utils::system::{find_resource, io_reason};
use modsecurity_operators::{Resources, geo_lookup};
use std::ops::RangeInclusive;
use std::path::Path;

const BODY_LIMIT_ACTIONS: &[(&str, BodyLimitAction)] =
    &[("ProcessPartial", BodyLimitAction::ProcessPartial), ("Reject", BodyLimitAction::Reject)];

/// The parser gives a directive with a choice of words one of the words of
/// its form.
const KNOWN_WORD: &str = "the word given is one of the choices";

/// The value of the word `v` among `choices`.
fn word<T: Copy>(choices: &[(&str, T)], v: &str) -> T {
    choices.iter().find(|(word, _)| *word == v).expect(KNOWN_WORD).1
}

impl Builder<'_> {
    /// Applies the setting directive `name` with its value `v`, which is
    /// in the form the parser's `setting::SETTINGS` gives the directive.
    pub(super) fn setting(&mut self, setting: Setting, v: &str) -> Res<()> {
        let name = setting.name();
        match setting {
            // --- Audit log -----------------------------------------------
            Setting::SecAuditEngine => {
                self.props().audit_log.set_status(values::AuditEngine::from_name(v).expect(KNOWN_WORD))
            }
            Setting::SecAuditLog => self.props().audit_log.set_log(v),
            Setting::SecAuditLog2 => self.props().audit_log.set_log2(v),
            Setting::SecAuditLogEncryptedParts => {
                // A and Z say which entry it is.
                if Parts::from_letters(v).intersects(Parts::A | Parts::Z) {
                    return self.fail("SecAuditLogEncryptedParts: parts A and Z cannot be encrypted.");
                }
                self.props().audit_log.set_encrypted_parts(v)
            }
            Setting::SecAuditLogEncryptionKey => self.audit_log_encryption_key(v)?,
            Setting::SecAuditLogEncryptionCipher => {
                if let Some(error) = encryption::UNAVAILABLE {
                    return self.fail(error);
                }
                self.props().audit_log.set_encryption_cipher(word(&encryption::Cipher::ALL, v))
            }
            Setting::SecAuditLogDirMode => {
                let mode = self.mode(name, v)?;
                self.props().audit_log.set_storage_dir_mode(mode)
            }
            Setting::SecAuditLogFileMode => {
                let mode = self.mode(name, v)?;
                self.props().audit_log.set_file_mode(mode)
            }
            Setting::SecAuditLogFormat => {
                let format = word(&[("JSON", AuditLogFormat::Json), ("Native", AuditLogFormat::Native)], v);
                self.props().audit_log.set_format(format)
            }
            Setting::SecAuditLogParts => self.props().audit_log.set_parts(v),
            Setting::SecAuditLogPrefix => self.props().audit_log.set_prefix(v),
            Setting::SecAuditLogRelevantStatus => {
                if let Err(error) = self.props().audit_log.set_relevant_status(v) {
                    return self.fail(&error);
                }
            }
            Setting::SecAuditLogStorageDir => self.props().audit_log.set_storage_dir(v),
            Setting::SecAuditLogType => {
                let kind = word(
                    &[
                        ("Serial", AuditLogType::Serial),
                        ("Parallel", AuditLogType::Parallel),
                        ("Concurrent", AuditLogType::Parallel),
                        ("https", AuditLogType::Https),
                    ],
                    v,
                );
                self.props().audit_log.set_type(kind)
            }

            // --- Debug log -----------------------------------------------
            Setting::SecDebugLog => {
                if let Err(error) = self.props().debug_log.set_file(v) {
                    return self.fail(&format!("Failed to start DebugLog: {}", error));
                }
            }
            // A number too large for a level asks for everything.
            Setting::SecDebugLogLevel => self.props().debug_log.set_level(values::number(v).unwrap_or(u8::MAX)),

            // --- The engine and what it inspects -------------------------
            Setting::SecRuleEngine => {
                self.props().settings.rule_engine = Some(values::RuleEngine::from_name(v).expect(KNOWN_WORD))
            }
            Setting::SecRequestBodyAccess => self.props().settings.request_body_access = Some(v == "On"),
            Setting::SecResponseBodyAccess => self.props().settings.response_body_access = Some(v == "On"),
            Setting::SecResponseBodyMimeType => {
                let tokens: std::collections::BTreeSet<&str> = v.split_ascii_whitespace().collect();
                let listed = self.props().response_body_mime_types.get_or_insert_with(Default::default);
                listed.types.extend(tokens.into_iter().map(str::to_ascii_lowercase));
            }
            Setting::SecResponseBodyMimeTypesClear => {
                self.props().response_body_mime_types = Some(MimeTypes { cleared: true, ..Default::default() })
            }
            Setting::SecXmlExternalEntity => self.props().settings.xml_external_entity = Some(v == "On"),
            Setting::SecParseXmlIntoArgs => {
                self.props().settings.parse_xml_into_args = Some(values::XmlIntoArgs::from_name(v).expect(KNOWN_WORD))
            }
            Setting::SecArgumentSeparator => {
                if v.len() != 1 {
                    return self.fail("Argument separator should be set to a single character.");
                }
                self.props().settings.argument_separator = Some(v.to_string())
            }
            Setting::SecCookieFormat => {
                if values::number(v) == Some(1u32) {
                    return self.fail("SecCookieFormat 1 is not yet supported.");
                }
            }
            Setting::SecUnicodeMapFile => self.unicode_map_file(v)?,
            Setting::SecGeoLookupDb => self.geo_lookup_db(v)?,
            Setting::SecAsnLookupDb => self.asn_lookup_db(v)?,
            Setting::SecOpenApiSpec => self.openapi_spec(v)?,
            Setting::SecChallengeKey => self.challenge_key(v)?,
            Setting::SecChallengeLifetime => match values::number::<u32>(v) {
                Some(seconds) if seconds > 0 => self.props().settings.challenge_lifetime = Some(seconds),
                _ => {
                    return self.fail(&format!("Invalid value for SecChallengeLifetime: {} (seconds, more than 0)", v));
                }
            },
            Setting::SecChallengeDifficulty => match values::number::<u8>(v) {
                Some(bits) if bits <= crate::challenge::MAX_DIFFICULTY => {
                    self.props().settings.challenge_difficulty = Some(bits)
                }
                _ => {
                    return self.fail(&format!(
                        "Invalid value for SecChallengeDifficulty: {} (leading zero bits, 0 to {})",
                        v,
                        crate::challenge::MAX_DIFFICULTY
                    ));
                }
            },
            Setting::SecHttpBlKey => self.props().settings.httpbl_key = Some(v.to_string()),
            Setting::SecCollectionTimeout => match values::number(v) {
                Some(seconds) if seconds <= MAX_COLLECTION_TIMEOUT => {
                    self.props().settings.collection_timeout = Some(seconds)
                }
                _ => {
                    return self.fail(&format!(
                        "Invalid value for SecCollectionTimeout: {} (0, for no timeout, to {MAX_COLLECTION_TIMEOUT} seconds)",
                        v
                    ));
                }
            },
            Setting::SecWebAppId => self.props().settings.web_app_id = Some(v.to_string()),
            Setting::SecComponentSignature => self.props().components.push(v.to_string()),

            // --- Limits --------------------------------------------------
            Setting::SecArgumentsLimit => self.props().settings.arguments_limit = Some(self.number(name, v)?),
            Setting::SecRequestBodyJsonDepthLimit => {
                self.props().settings.request_body_json_depth_limit = Some(self.number(name, v)?)
            }
            Setting::SecRequestBodyLimit => self.props().settings.request_body_limit = Some(self.number(name, v)?),
            Setting::SecRequestBodyNoFilesLimit => {
                self.props().settings.request_body_no_files_limit = Some(self.number(name, v)?)
            }
            Setting::SecResponseBodyLimit => self.props().settings.response_body_limit = Some(self.number(name, v)?),
            Setting::SecPcreMatchLimit => self.props().settings.pcre_match_limit = Some(self.number(name, v)?),
            Setting::SecRequestBodyLimitAction => {
                self.props().settings.request_body_limit_action = Some(word(BODY_LIMIT_ACTIONS, v))
            }
            Setting::SecResponseBodyLimitAction => {
                self.props().settings.response_body_limit_action = Some(word(BODY_LIMIT_ACTIONS, v))
            }

            // --- Uploads -------------------------------------------------
            Setting::SecUploadDir => self.props().settings.upload_directory = Some(v.to_string()),
            Setting::SecUploadFileLimit => self.props().settings.upload_file_limit = Some(self.number(name, v)?),
            Setting::SecUploadFileMode => self.props().settings.upload_file_mode = Some(self.mode(name, v)?),
            Setting::SecUploadKeepFiles => {
                if v == "RelevantOnly" {
                    return self.fail(
                        "SecUploadKeepFiles RelevantOnly is not currently supported. Accepted values are On or Off",
                    );
                }
                self.props().settings.upload_keep_files = Some(v == "On")
            }
            Setting::SecTmpSaveUploadedFiles => self.props().settings.tmp_save_uploaded_files = Some(v == "On"),

            // --- Rules ---------------------------------------------------
            Setting::SecMarker => self.driver.add_sec_marker(v),
            Setting::SecRuleRemoveById => {
                let ids = self.ids(name, v)?;
                self.props().exceptions.removed_ids.extend(ids)
            }
            Setting::SecRuleRemoveByMsg => self.props().exceptions.removed_msgs.push(v.to_string()),
            Setting::SecRemoveScoreById => {
                let ids = self.ids(name, v)?;
                self.props().exceptions.score_removed_ids.extend(ids)
            }
            Setting::SecRemoveScoreByTag => self.props().exceptions.score_removed_tags.push(v.to_string()),
            Setting::SecRuleRemoveByTag => self.props().exceptions.removed_tags.push(v.to_string()),
            Setting::Include => self.include(v)?,
            Setting::SecRemoteRules => self.remote_rules(v)?,
            Setting::SecRemoteRulesFailAction => self.props().abort_on_failed_remote_rules = v == "Abort",

            Setting::SecDataDir => self.props().settings.data_directory = Some(v.to_string()),

            // --- Accepted without effect ---------------------------------
            // (`SecPcreMatchLimitRecursion` so that modsecurity.conf-recommended
            // loads.)
            Setting::SecPcreMatchLimitRecursion | Setting::SecTmpDir | Setting::SecStatusEngine => {}

            // --- Switches that can only be off ---------------------------
            Setting::SecConnEngine
            | Setting::SecContentInjection
            | Setting::SecHashEngine
            | Setting::SecInterceptOnError
            | Setting::SecRuleInheritance => {
                if v == "On" {
                    return self.fail(&format!("{name} is not yet supported."));
                }
            }
            Setting::SecDisableBackendCompression => {
                if v == "On" {
                    return self.fail("SecDisableBackendCompression is not supported.");
                }
            }

            // --- Not supported -------------------------------------------
            Setting::SecCacheTransformations
            | Setting::SecChrootDir
            | Setting::SecGsbLookupDb
            | Setting::SecGuardianLog
            | Setting::SecServerSignature
            | Setting::SecStreamInBodyInspection
            | Setting::SecStreamOutBodyInspection => {
                return self.fail(&format!("{name} is not supported."));
            }
            Setting::SecConnReadStateLimit
            | Setting::SecConnWriteStateLimit
            | Setting::SecCookieV0Separator
            | Setting::SecHashKey
            | Setting::SecHashMethodPm
            | Setting::SecHashMethodRx
            | Setting::SecHashParam
            | Setting::SecRulePerfTime
            | Setting::SecSensorId => {
                return self.fail(&format!("{name} is not yet supported."));
            }
            Setting::SecRequestBodyInMemoryLimit => {
                return self.fail(
                    "As of ModSecurity version 3.0, SecRequestBodyInMemoryLimit is no longer supported. Instead, you can use your web server configurations to control those values. ModSecurity will follow the web server decision.",
                );
            }
        }
        Ok(())
    }

    /// The properties the setting directives set.
    fn props(&mut self) -> &mut RulesSetProperties {
        &mut self.driver.rules.properties
    }

    /// The number of the directive `name`, at most the largest `T`.
    fn number<T: std::str::FromStr>(&mut self, name: &str, v: &str) -> Res<T> {
        parse_config_number(v).or_else(|e| self.fail(&format!("Failed to parse {}: {}", name, e)))
    }

    /// The octal file mode of the directive `name`.
    fn mode(&mut self, name: &str, v: &str) -> Res<u32> {
        parse_octal_mode(v).or_else(|e| self.fail(&format!("Failed to parse {}: {}", name, e)))
    }

    /// The list of ids of rules of the directive `name`.
    fn ids(&mut self, name: &str, v: &str) -> Res<Vec<RangeInclusive<Id>>> {
        values::ids(v).or_else(|error| self.fail(&format!("{name}: failed to load:{v}. {error}")))
    }

    /// `SecGeoLookupDb <file>`
    fn geo_lookup_db(&mut self, v: &str) -> Res<()> {
        if let Some(error) = geo_lookup::UNAVAILABLE {
            return self.fail(error);
        }
        let lookup = find_resource(v, self.file);
        let Some(file) = lookup.path else {
            return self.fail(&format!("Failed to load locate the GeoDB file from: {} {}", v, lookup.looked_at));
        };
        match geo_lookup::GeoDb::open(&file) {
            Ok(db) => self.driver.rules.properties.settings.geo_db = Some(std::sync::Arc::new(db)),
            // A database opened before stays in use.
            Err(_) if self.driver.rules.properties.settings.geo_db.is_some() => {}
            Err(err) => return self.fail(&format!("Failed to load the GeoDB from: {}. {}", file, err)),
        }
        Ok(())
    }

    /// The file `name` of the directive, looked for as the ones of the
    /// configuration are; fails when it is not found.
    fn resource(&mut self, name: &str) -> Res<String> {
        let lookup = find_resource(name, self.file);
        match lookup.path {
            Some(file) => Ok(file),
            None => self.fail_to_open(name, &lookup.looked_at),
        }
    }

    /// `SecAsnLookupDb <file>`: a MaxMind database of autonomous systems
    /// (GeoLite2-ASN, GeoIP2-ISP or one in their format), which
    /// `@geoLookup` reads besides the one of `SecGeoLookupDb`. Unlike
    /// `SecGeoLookupDb`, a file that does not open is an error even when
    /// another one was opened before.
    fn asn_lookup_db(&mut self, v: &str) -> Res<()> {
        if let Some(error) = geo_lookup::UNAVAILABLE {
            return self.fail(error);
        }
        let file = self.resource(v)?;
        match geo_lookup::GeoDb::open(&file) {
            Ok(db) => {
                self.driver.rules.properties.settings.asn_db = Some(std::sync::Arc::new(db));
                Ok(())
            }
            Err(err) => self.fail(&format!("Failed to load the ASN database from: {}. {}", file, err)),
        }
    }

    /// `SecOpenApiSpec <file>`: the OpenAPI document (YAML, or JSON for a
    /// `.json` file) the requests are validated against, compiled now.
    fn openapi_spec(&mut self, v: &str) -> Res<()> {
        if let Some(error) = crate::openapi::UNAVAILABLE {
            return self.fail(error);
        }
        let file = self.resource(v)?;
        match crate::openapi::OpenApiSpec::load(&file) {
            Ok(spec) => {
                self.driver.rules.properties.settings.openapi_spec = Some(std::sync::Arc::new(spec));
                Ok(())
            }
            Err(error) => self.fail(&format!("Failed to load the OpenAPI document {file}: {error}")),
        }
    }

    /// `SecChallengeKey <file>`: a key of the challenge tokens. The first
    /// one given signs; each one given verifies, so that a key can be
    /// replaced without failing the tokens it signed.
    fn challenge_key(&mut self, v: &str) -> Res<()> {
        let file = self.resource(v)?;
        match crate::challenge::read_key(&file) {
            Ok(key) => {
                let settings = &mut self.driver.rules.properties.settings;
                let keys = crate::challenge::ChallengeKeys::with(settings.challenge_keys.as_deref(), key);
                settings.challenge_keys = Some(std::sync::Arc::new(keys));
                Ok(())
            }
            Err(error) => self.fail(&error),
        }
    }

    /// `SecAuditLogEncryptionKey <file>`: the public key (PEM) the
    /// encrypted parts of the audit log are encrypted to.
    fn audit_log_encryption_key(&mut self, v: &str) -> Res<()> {
        if let Some(error) = encryption::UNAVAILABLE {
            return self.fail(error);
        }
        let file = self.resource(v)?;
        let key = std::fs::read(&file).map_err(|e| e.to_string()).and_then(|pem| encryption::PublicKey::from_pem(&pem));
        match key {
            Ok(key) => {
                self.driver.rules.properties.audit_log.set_encryption_key(key);
                Ok(())
            }
            Err(error) => self.fail(&format!("Failed to load the audit log encryption key {file}: {error}")),
        }
    }

    /// `SecUnicodeMapFile <file> <code page>`: the code page is the last
    /// word, and the spaces before it are not part of the file name.
    fn unicode_map_file(&mut self, v: &str) -> Res<()> {
        let Some((f, last)) = v.trim_end_matches(' ').rsplit_once(' ') else {
            return self.fail(&format!("Failed to process unicode map, missing parameter: {} ", v));
        };
        let f = f.trim_end_matches(' ');
        let Some(num) = values::number(last) else {
            return self
                .fail(&format!("Failed to process unicode map, last parameter is expected to be a number: {} ", last));
        };
        let files = &self.driver.rules.files;
        let lookup = files.find(f, self.file);
        let Some(file) = lookup.path else {
            return self.fail(&format!("Failed to locate the unicode map file from: {} {}", f, lookup.looked_at));
        };
        match ConfigUnicodeMap::load(files, &file, num) {
            Ok(map) => {
                self.driver.rules.properties.unicode_map = Some(map);
                Ok(())
            }
            Err(error) => self.fail(&error),
        }
    }

    /// `Include <path>`: loads each file the (glob) path names, in place.
    fn include(&mut self, file: &str) -> Res<()> {
        let lookup = self.driver.rules.files.find(file, self.file);
        let Some(fi) = lookup.path else {
            return self.fail_to_open(file, &lookup.looked_at);
        };
        let files = self.driver.rules.files.expand(&fi);
        if files.is_empty() {
            return self.fail_to_open(file, &lookup.looked_at);
        }
        for f in files {
            match self.driver.load_file(Path::new(&f)) {
                Ok(()) => {}
                Err(FileError::Unreadable(e)) => return self.fail_to_open(&f, &io_reason(&e)),
                Err(FileError::IncludesItself) => return self.fail(&format!("{f}: {INCLUDES_ITSELF}")),
                Err(FileError::Refused(failed)) => return Err(failed),
            }
        }
        Ok(())
    }

    /// `SecRemoteRules <key> <url>`: downloads the rules and loads them.
    fn remote_rules(&mut self, v: &str) -> Res<()> {
        let Some((key, url)) = v.split_once(' ') else {
            return self.fail("SecRemoteRules demands a key and a URI");
        };
        let rules = match download_rules(key, url) {
            Ok(rules) => rules,
            Err(error) if self.driver.rules.properties.abort_on_failed_remote_rules => return self.fail(&error),
            // Known limitation: the failed download is not reported in the
            // server log.
            Err(_) => return Ok(()),
        };
        load(self.driver, &rules, url)
    }
}

/// The number of a numeric directive (`SecRequestBodyLimit 131072`):
/// decimal digits only (no sign, no white space) that fit `T`.
fn parse_config_number<T: std::str::FromStr>(a: &str) -> Result<T, String> {
    if a.is_empty() || !a.bytes().all(|c| c.is_ascii_digit()) {
        return Err("Invalid number format (not numeric)".to_string());
    }
    a.parse().map_err(|_| "Value is too big.".to_string())
}

/// A file mode (`SecUploadFileMode 0640`): octal digits that fit a `u32`.
fn parse_octal_mode(a: &str) -> Result<u32, String> {
    if a.is_empty() || a.bytes().any(|c| !(b'0'..=b'7').contains(&c)) {
        return Err("Invalid octal number".to_string());
    }
    u32::from_str_radix(a, 8).map_err(|_| "Value is too big.".to_string())
}

#[cfg(test)]
mod number_tests {
    use super::*;

    #[test]
    fn config_value_parse() {
        assert_eq!(parse_config_number::<u32>("10"), Ok(10));
        assert_eq!(parse_config_number::<u32>("99999999999").unwrap_err(), "Value is too big.");
        assert_eq!(parse_config_number::<u32>("x").unwrap_err(), "Invalid number format (not numeric)");
        assert_eq!(parse_config_number::<u64>("99999999999999999999999").unwrap_err(), "Value is too big.");
        for not_digits in ["", " 1", "-1", "+1", "1x"] {
            assert!(parse_config_number::<u64>(not_digits).is_err(), "{not_digits:?}");
        }
        assert_eq!(parse_octal_mode("0640"), Ok(0o640));
        assert_eq!(parse_octal_mode("000000000640"), Ok(0o640));
        assert_eq!(parse_octal_mode("08").unwrap_err(), "Invalid octal number");
        assert_eq!(parse_octal_mode("777777777777").unwrap_err(), "Value is too big.");
    }
}

#[cfg(test)]
mod table_tests {
    use crate::parser::driver::Driver;
    use crate::parser::syntax::setting::{Form, SETTINGS};

    /// Every word of a directive with a choice of words is understood
    /// (`word` and `from_name` panic on a word they do not know).
    #[test]
    fn every_word_of_a_setting_is_understood() {
        for (keyword, form) in SETTINGS {
            if let Form::Words(words) = form {
                for word in *words {
                    let _ = Driver::new().parse(&format!("{keyword} {word}\n"), "t");
                }
            }
        }
    }
}

/// `SecUnicodeMapFile`: the code page is a decimal integer.
#[cfg(test)]
mod unicode_map_tests {
    use crate::rules_set::RulesBuilder;

    #[test]
    fn code_page() {
        let load = |code_page: &str| {
            let mut rules = RulesBuilder::new();
            let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../unicode.mapping");
            rules
                .load(&format!("SecUnicodeMapFile {file} {code_page}\n"))
                .map(|_| rules.properties.unicode_map.as_ref().unwrap().code_page)
        };
        assert_eq!(load("20127").ok(), Some(20127));
        // Spaces between the file and the code page are not part of the
        // file name; before, `a.map  20127` looked for `a.map `.
        assert_eq!(load(" 20127").ok(), Some(20127));
        assert_eq!(load("   20127").ok(), Some(20127));
        // C++ reads the longest floating point prefix of each of these.
        for code_page in ["20127x", "20127.0", "2.0127e4", "+20127", "-1", "0x4e9f", "4294967296"] {
            assert!(load(code_page).is_err(), "{code_page}");
        }
    }
}

/// `SecAsnLookupDb`: a database of autonomous systems for `@geoLookup`,
/// alone or with the one of `SecGeoLookupDb`.
#[cfg(all(test, feature = "maxmind"))]
mod asn_lookup_db_tests {

    use crate::rules_set::RulesBuilder;

    #[test]
    fn a_file_that_does_not_open() {
        let bad = format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR"));
        for (conf, error) in [
            (format!("SecAsnLookupDb {bad}\n"), format!("Failed to load the ASN database from: {bad}. Can't open: ")),
            ("SecAsnLookupDb /nonexistent/asn.mmdb\n".to_string(), "Not able to open file".to_string()),
        ] {
            let mut rules = RulesBuilder::new();
            let err = rules.load(&conf).unwrap_err();
            assert!(err.message().contains(&error), "{err}");
        }
    }
}

/// Without the `maxmind` feature, `SecAsnLookupDb` is refused.
#[cfg(all(test, not(feature = "maxmind")))]
#[test]
fn asn_lookup_db_without_maxmind() {
    let mut rules = crate::rules_set::RulesBuilder::new();
    let err = rules.load("SecAsnLookupDb /etc/asn.mmdb\n").unwrap_err();
    assert!(err.message().contains("not compiled with GeoIP or MaxMind support"), "{err}");
}
