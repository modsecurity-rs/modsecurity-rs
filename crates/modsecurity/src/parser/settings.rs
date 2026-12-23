//! The setting directives: every directive that is a keyword and a value
//! (`SecRuleEngine On`, `SecAuditLog /var/log/audit.log`, `Include
//! rules/*.conf`).
//!
//! The parser has them all, with how the value of each is written
//! (`modsecurity-seclang`, its `setting` module); [`effect`] has what each
//! does with its value.

use crate::audit_log::{AuditLogFormat, AuditLogType, Parts, encryption};
use crate::parser::build::{Builder, load};
use crate::parser::driver::{FileError, INCLUDES_ITSELF, Res, download_rules};
use crate::parser::syntax::values;
use crate::rule::Id;
use crate::rules_set::properties::{
    BodyLimitAction, ConfigUnicodeMap, MAX_COLLECTION_TIMEOUT, MimeTypes, OnFailedRemoteRulesAction,
    RulesSetProperties, parse_xml_into_args,
};
use crate::utils::system::{expand_env, find_resource, io_reason};
use modsecurity_operators::geo_lookup;
use std::ops::RangeInclusive;
use std::path::Path;

/// What a directive does with its value.
type Effect = Box<dyn Fn(&mut Builder<'_>, &str) -> Res<()>>;

/// A directive with a value (or a word).
fn value(apply: impl Fn(&mut Builder<'_>, &str) -> Res<()> + 'static) -> Option<Effect> {
    Some(Box::new(apply))
}

/// A choice of words, each with the value it stands for: `set` stores the
/// value of the word given. The words are those of the directive's form.
fn choice<T: Copy + 'static>(
    choices: &'static [(&'static str, T)],
    set: fn(&mut RulesSetProperties, T),
) -> Option<Effect> {
    value(move |b: &mut Builder<'_>, v: &str| {
        let (_, value) = choices.iter().find(|(word, _)| *word == v).expect("the word given is one of the choices");
        set(&mut b.driver.rules.properties, *value);
        Ok(())
    })
}

/// A choice of words that the parser reads: `set` stores the value of the
/// word given.
fn named<T: 'static>(from_name: fn(&str) -> Option<T>, set: fn(&mut RulesSetProperties, T)) -> Option<Effect> {
    value(move |b, v| {
        set(&mut b.driver.rules.properties, from_name(v).expect("the word given is one of the choices"));
        Ok(())
    })
}

/// `On` or `Off`.
fn on_off(set: fn(&mut RulesSetProperties, bool)) -> Option<Effect> {
    choice(&[("On", true), ("Off", false)], set)
}

/// A switch that can only be off: `On` is refused with `message`.
fn only_off(message: &'static str) -> Option<Effect> {
    value(move |b, v| if v == "On" { b.fail(message) } else { Ok(()) })
}

/// A value whose text `set` stores.
fn text(set: fn(&mut RulesSetProperties, String)) -> Option<Effect> {
    value(move |b, v| {
        set(&mut b.driver.rules.properties, v.to_string());
        Ok(())
    })
}

/// A number, at most the largest `T`; `name` is the directive's name in the
/// error message.
fn limit<T: std::str::FromStr + 'static>(name: &'static str, set: fn(&mut RulesSetProperties, T)) -> Option<Effect> {
    value(move |b, v| match parse_config_number(v) {
        Ok(n) => {
            set(&mut b.driver.rules.properties, n);
            Ok(())
        }
        Err(e) => b.fail(&format!("Failed to parse {}: {}", name, e)),
    })
}

/// An octal file mode; `name` is the directive's name in the error message.
fn mode(name: &'static str, set: fn(&mut RulesSetProperties, u32)) -> Option<Effect> {
    value(move |b, v| match parse_octal_mode(v) {
        Ok(mode) => {
            set(&mut b.driver.rules.properties, mode);
            Ok(())
        }
        Err(e) => b.fail(&format!("Failed to parse {}: {}", name, e)),
    })
}

/// A list of ids of rules; `name` is the directive's name in the error
/// message.
fn ids(name: &'static str, set: fn(&mut RulesSetProperties, Vec<RangeInclusive<Id>>)) -> Option<Effect> {
    value(move |b, v| match values::ids(v) {
        Ok(ids) => {
            set(&mut b.driver.rules.properties, ids);
            Ok(())
        }
        Err(error) => b.fail(&format!("{name}: failed to load:{v}. {error}")),
    })
}

/// Accepted and ignored (`SecTmpDir`, `SecStatusEngine`, ...).
fn ignored() -> Option<Effect> {
    value(|_, _| Ok(()))
}

/// Rejected with this message (once its value is well formed).
fn unsupported(message: &'static str) -> Option<Effect> {
    value(move |b, _| b.fail(message))
}

const BODY_LIMIT_ACTIONS: &[(&str, BodyLimitAction)] =
    &[("ProcessPartial", BodyLimitAction::ProcessPartial), ("Reject", BodyLimitAction::Reject)];

/// What the directive `name` does: one entry per directive of the parser's
/// `setting::SETTINGS`.
fn effect(name: &str) -> Option<Effect> {
    match name {
        // --- Audit log ---------------------------------------------------
        "SecAuditEngine" => named(values::AuditEngine::from_name, |p, s| p.audit_log.set_status(s)),
        "SecAuditLog" => text(|p, path| p.audit_log.set_log(&path)),
        "SecAuditLog2" => text(|p, path| p.audit_log.set_log2(&path)),
        "SecAuditLogEncryptedParts" => value(|b, v| {
            // A and Z say which entry it is.
            if Parts::from_letters(v).intersects(Parts::A | Parts::Z) {
                return b.fail("SecAuditLogEncryptedParts: parts A and Z cannot be encrypted.");
            }
            b.driver.rules.properties.audit_log.set_encrypted_parts(v);
            Ok(())
        }),
        "SecAuditLogEncryptionKey" => value(|b, v| b.audit_log_encryption_key(v)),
        "SecAuditLogEncryptionCipher" => match encryption::UNAVAILABLE {
            None => choice(&encryption::Cipher::ALL, |p, c| p.audit_log.set_encryption_cipher(c)),
            Some(error) => value(move |b, _| b.fail(error)),
        },
        "SecAuditLogDirMode" => mode("SecAuditLogDirMode", |p, m| p.audit_log.set_storage_dir_mode(m)),
        "SecAuditLogFileMode" => mode("SecAuditLogFileMode", |p, m| p.audit_log.set_file_mode(m)),
        "SecAuditLogFormat" => choice(&[("JSON", AuditLogFormat::Json), ("Native", AuditLogFormat::Native)], |p, f| {
            p.audit_log.set_format(f)
        }),
        "SecAuditLogParts" => text(|p, parts| p.audit_log.set_parts(&parts)),
        "SecAuditLogPrefix" => text(|p, prefix| p.audit_log.set_prefix(&prefix)),
        "SecAuditLogRelevantStatus" => value(|b, v| {
            let set = b.driver.rules.properties.audit_log.set_relevant_status(v);
            set.or_else(|error| b.fail(&error))
        }),
        "SecAuditLogStorageDir" => text(|p, dir| p.audit_log.set_storage_dir(&dir)),
        "SecAuditLogType" => choice(
            &[
                ("Serial", AuditLogType::Serial),
                ("Parallel", AuditLogType::Parallel),
                ("Concurrent", AuditLogType::Parallel),
                ("https", AuditLogType::Https),
            ],
            |p, t| p.audit_log.set_type(t),
        ),

        // --- Debug log ---------------------------------------------------
        "SecDebugLog" => value(|b, v| match b.driver.rules.properties.debug_log.set_file(v) {
            Ok(()) => Ok(()),
            Err(error) => b.fail(&format!("Failed to start DebugLog: {}", error)),
        }),
        "SecDebugLogLevel" => value(|b, v| {
            // A number too large for a level asks for everything.
            b.driver.rules.properties.debug_log.set_level(parse_digits(v).unwrap_or(u8::MAX));
            Ok(())
        }),

        // --- The engine and what it inspects -------------------------------
        "SecRuleEngine" => named(values::RuleEngine::from_name, |p, e| p.settings.rule_engine = Some(e)),
        "SecRequestBodyAccess" => on_off(|p, on| p.settings.request_body_access = Some(on)),
        "SecResponseBodyAccess" => on_off(|p, on| p.settings.response_body_access = Some(on)),
        "SecResponseBodyMimeType" => value(|b, v| {
            let tokens: std::collections::BTreeSet<&str> = v.split_ascii_whitespace().collect();
            let listed = b.driver.rules.properties.response_body_mime_types.get_or_insert_with(Default::default);
            listed.types.extend(tokens.into_iter().map(str::to_ascii_lowercase));
            Ok(())
        }),
        "SecResponseBodyMimeTypesClear" => value(|b, _| {
            b.driver.rules.properties.response_body_mime_types =
                Some(MimeTypes { cleared: true, ..Default::default() });
            Ok(())
        }),
        "SecXmlExternalEntity" => on_off(|p, on| p.settings.xml_external_entity = Some(on)),
        "SecParseXmlIntoArgs" => {
            named(values::XmlIntoArgs::from_name, |p, x| p.settings.parse_xml_into_args = Some(parse_xml_into_args(x)))
        }
        "SecArgumentSeparator" => value(|b, v| {
            if v.len() != 1 {
                return b.fail("Argument separator should be set to a single character.");
            }
            b.driver.rules.properties.settings.argument_separator = Some(v.to_string());
            Ok(())
        }),
        "SecCookieFormat" => value(|b, v| {
            if parse_digits(v) == Some(1u32) { b.fail("SecCookieFormat 1 is not yet supported.") } else { Ok(()) }
        }),
        "SecUnicodeMapFile" => value(|b, v| b.unicode_map_file(v)),
        "SecGeoLookupDb" => value(|b, v| b.geo_lookup_db(v)),
        "SecAsnLookupDb" => value(|b, v| b.asn_lookup_db(v)),
        "SecOpenApiSpec" => value(|b, v| b.openapi_spec(v)),
        "SecChallengeKey" => value(|b, v| b.challenge_key(v)),
        "SecChallengeLifetime" => value(|b, v| match parse_digits::<u32>(v) {
            Some(seconds) if seconds > 0 => {
                b.driver.rules.properties.settings.challenge_lifetime = Some(seconds);
                Ok(())
            }
            _ => b.fail(&format!("Invalid value for SecChallengeLifetime: {} (seconds, more than 0)", v)),
        }),
        "SecChallengeDifficulty" => value(|b, v| match parse_digits::<u8>(v) {
            Some(bits) if bits <= crate::challenge::MAX_DIFFICULTY => {
                b.driver.rules.properties.settings.challenge_difficulty = Some(bits);
                Ok(())
            }
            _ => b.fail(&format!(
                "Invalid value for SecChallengeDifficulty: {} (leading zero bits, 0 to {})",
                v,
                crate::challenge::MAX_DIFFICULTY
            )),
        }),
        "SecHttpBlKey" => text(|p, key| p.settings.httpbl_key = Some(key)),
        "SecCollectionTimeout" => value(|b, v| match parse_digits(v) {
            Some(seconds) if seconds <= MAX_COLLECTION_TIMEOUT => {
                b.driver.rules.properties.settings.collection_timeout = Some(seconds);
                Ok(())
            }
            _ => b.fail(&format!(
                "Invalid value for SecCollectionTimeout: {} (0, for no timeout, to {MAX_COLLECTION_TIMEOUT} seconds)",
                v
            )),
        }),
        "SecWebAppId" => text(|p, id| p.settings.web_app_id = Some(id)),
        "SecComponentSignature" => text(|p, signature| p.components.push(signature)),

        // --- Limits ------------------------------------------------------
        "SecArgumentsLimit" => limit("SecArgumentsLimit", |p, n| p.settings.arguments_limit = Some(n)),
        "SecRequestBodyJsonDepthLimit" => {
            limit("SecRequestBodyJsonDepthLimit", |p, n| p.settings.request_body_json_depth_limit = Some(n))
        }
        "SecRequestBodyLimit" => limit("SecRequestBodyLimit", |p, n| p.settings.request_body_limit = Some(n)),
        "SecRequestBodyNoFilesLimit" => {
            limit("SecRequestBodyNoFilesLimit", |p, n| p.settings.request_body_no_files_limit = Some(n))
        }
        "SecResponseBodyLimit" => limit("SecResponseBodyLimit", |p, n| p.settings.response_body_limit = Some(n)),
        "SecPcreMatchLimit" => limit("SecPcreMatchLimit", |p, n| p.settings.pcre_match_limit = Some(n)),
        "SecRequestBodyLimitAction" => {
            choice(BODY_LIMIT_ACTIONS, |p, a| p.settings.request_body_limit_action = Some(a))
        }
        "SecResponseBodyLimitAction" => {
            choice(BODY_LIMIT_ACTIONS, |p, a| p.settings.response_body_limit_action = Some(a))
        }

        // --- Uploads -----------------------------------------------------
        "SecUploadDir" => text(|p, dir| p.settings.upload_directory = Some(dir)),
        "SecUploadFileLimit" => limit("SecUploadFileLimit", |p, n| p.settings.upload_file_limit = Some(n)),
        "SecUploadFileMode" => mode("SecUploadFileMode", |p, m| p.settings.upload_file_mode = Some(m)),
        "SecUploadKeepFiles" => value(|b, v| {
            if v == "RelevantOnly" {
                return b
                    .fail("SecUploadKeepFiles RelevantOnly is not currently supported. Accepted values are On or Off");
            }
            b.driver.rules.properties.settings.upload_keep_files = Some(v == "On");
            Ok(())
        }),
        "SecTmpSaveUploadedFiles" => on_off(|p, on| p.settings.tmp_save_uploaded_files = Some(on)),

        // --- Rules -------------------------------------------------------
        "SecMarker" => value(|b, v| {
            b.driver.add_sec_marker(v);
            Ok(())
        }),
        "SecRuleRemoveById" => ids("SecRuleRemoveById", |p, ids| p.exceptions.remove_by_id(ids)),
        "SecRuleRemoveByMsg" => text(|p, msg| p.exceptions.remove_by_msg(&msg)),
        "SecRemoveScoreById" => ids("SecRemoveScoreById", |p, ids| p.exceptions.remove_score_by_id(ids)),
        "SecRemoveScoreByTag" => text(|p, tag| p.exceptions.remove_score_by_tag(&tag)),
        "SecRuleRemoveByTag" => text(|p, tag| p.exceptions.remove_by_tag(&tag)),
        "Include" => value(|b, v| b.include(v)),
        "SecRemoteRules" => value(|b, v| b.remote_rules(v)),
        "SecRemoteRulesFailAction" => {
            choice(&[("Abort", OnFailedRemoteRulesAction::Abort), ("Warn", OnFailedRemoteRulesAction::Warn)], |p, a| {
                p.remote_rules_action_on_failed = Some(a)
            })
        }

        "SecDataDir" => text(|p, dir| p.settings.data_directory = Some(dir)),

        // --- Accepted without effect -------------------------------------
        // (`SecPcreMatchLimitRecursion` so that modsecurity.conf-recommended
        // loads.)
        "SecPcreMatchLimitRecursion" => ignored(),
        "SecTmpDir" => ignored(),
        "SecStatusEngine" => ignored(),

        // --- Switches that can only be off -------------------------------
        "SecConnEngine" => only_off("SecConnEngine is not yet supported."),
        "SecContentInjection" => only_off("SecContentInjection is not yet supported."),
        "SecDisableBackendCompression" => only_off("SecDisableBackendCompression is not supported."),
        "SecHashEngine" => only_off("SecHashEngine is not yet supported."),
        "SecInterceptOnError" => only_off("SecInterceptOnError is not yet supported."),
        "SecRuleInheritance" => only_off("SecRuleInheritance is not yet supported."),

        // --- Not supported -----------------------------------------------
        "SecCacheTransformations" => unsupported("SecCacheTransformations is not supported."),
        "SecChrootDir" => unsupported("SecChrootDir is not supported."),
        "SecConnReadStateLimit" => unsupported("SecConnReadStateLimit is not yet supported."),
        "SecConnWriteStateLimit" => unsupported("SecConnWriteStateLimit is not yet supported."),
        "SecCookieV0Separator" => unsupported("SecCookieV0Separator is not yet supported."),
        "SecGsbLookupDb" => unsupported("SecGsbLookupDb is not supported."),
        "SecGuardianLog" => unsupported("SecGuardianLog is not supported."),
        "SecHashKey" => unsupported("SecHashKey is not yet supported."),
        "SecHashMethodPm" => unsupported("SecHashMethodPm is not yet supported."),
        "SecHashMethodRx" => unsupported("SecHashMethodRx is not yet supported."),
        "SecHashParam" => unsupported("SecHashParam is not yet supported."),
        "SecRequestBodyInMemoryLimit" => unsupported(
            "As of ModSecurity version 3.0, SecRequestBodyInMemoryLimit is no longer supported. Instead, you can use your web server configurations to control those values. ModSecurity will follow the web server decision.",
        ),
        "SecRulePerfTime" => unsupported("SecRulePerfTime is not yet supported."),
        "SecSensorId" => unsupported("SecSensorId is not yet supported."),
        "SecServerSignature" => unsupported("SecServerSignature is not supported."),
        "SecStreamInBodyInspection" => unsupported("SecStreamInBodyInspection is not supported."),
        "SecStreamOutBodyInspection" => unsupported("SecStreamOutBodyInspection is not supported."),
        _ => None,
    }
}

impl Builder<'_> {
    /// Applies the setting directive `name` with its value.
    pub(super) fn setting(&mut self, name: &str, value: &str) -> Res<()> {
        let apply = effect(name).expect("every directive of the parser has an effect");
        apply(self, value)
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
        let Some(num) = parse_digits(last) else {
            return self
                .fail(&format!("Failed to process unicode map, last parameter is expected to be a number: {} ", last));
        };
        let lookup = find_resource(f, self.file);
        let Some(file) = lookup.path else {
            return self.fail(&format!("Failed to locate the unicode map file from: {} {}", f, lookup.looked_at));
        };
        match ConfigUnicodeMap::load(&file, num) {
            Ok(map) => {
                self.driver.rules.properties.unicode_map = Some(map);
                Ok(())
            }
            Err(error) => self.fail(&error),
        }
    }

    /// `Include <path>`: loads each file the (glob) path names, in place.
    fn include(&mut self, file: &str) -> Res<()> {
        let lookup = find_resource(file, self.file);
        let Some(fi) = lookup.path else {
            return self.fail_to_open(file, &lookup.looked_at);
        };
        // A name that is a file as it is written is that file, whatever a
        // shell would make of it (a space splits it, a parenthesis is an
        // error); any other is expanded (`*.conf`, `$DIR/rules.conf`).
        let files = if Path::new(&fi).is_file() { vec![fi] } else { expand_env(&fi) };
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
            Err(error) => match self.driver.rules.properties.remote_rules_action_on_failed {
                Some(OnFailedRemoteRulesAction::Abort) => return self.fail(&error),
                // Known limitation: the failed download is not reported in
                // the server log.
                _ => return Ok(()),
            },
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

/// [`parse_config_number`] for the directives that do not say why a number
/// is refused.
fn parse_digits<T: std::str::FromStr>(text: &str) -> Option<T> {
    parse_config_number(text).ok()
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
    use super::effect;
    use crate::parser::driver::Driver;
    use crate::parser::syntax::setting::{Form, SETTINGS};

    /// Every directive of the table has an effect, and the effect of a
    /// directive with a choice of words knows each of them (`choice`
    /// panics on a word it does not know).
    #[test]
    fn every_setting_has_an_effect() {
        for (keyword, form) in SETTINGS {
            assert!(effect(keyword).is_some(), "{keyword}");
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
