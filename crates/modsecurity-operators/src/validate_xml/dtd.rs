//! The `@validateDTD` operator: validates the XML document parsed by the
//! XML request body processor against a DTD. Matches (returns true) when
//! the DTD cannot be loaded or the document is missing, not well formed or
//! not valid.

use super::message;
use crate::{Context, Operator, Param, Resources};

#[derive(Debug)]
pub struct ValidateDTD {
    param: Param,
    path: String,
    /// The DTD, parsed by the first evaluation that could load it. Each
    /// validation holds this lock: validating changes the DTD (it builds
    /// the content models of its element declarations).
    dtd: std::sync::Mutex<Option<modsecurity_native::libxml2::Dtd>>,
}

impl ValidateDTD {
    /// Finds the file `param` names; `config_file` is the configuration file of
    /// the rule.
    pub fn new(param: Param, config_file: &str, resources: &dyn Resources) -> Result<Self, String> {
        let path = super::find_file(&param, config_file, resources)?;
        Ok(ValidateDTD { param, path, dtd: Default::default() })
    }
}

impl Operator for ValidateDTD {
    fn name(&self) -> &'static str {
        "ValidateDTD"
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    fn evaluate(&self, cx: &mut dyn Context, _input: &[u8]) -> bool {
        use modsecurity_native::libxml2::{self, Dtd};

        // The DTD is read where it is used: with `SecXMLExternalEntity Off`
        // libxml2 loads no file on this thread, and the load fails at each
        // evaluation (`config-xml_external_entity.json`, "XXE 2").
        // Otherwise it is parsed once and kept.
        let mut kept = self.dtd.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let fresh;
        let dtd = if let Some(dtd) = kept.as_ref().filter(|_| libxml2::external_entities_allowed()) {
            dtd
        } else {
            let Some(dtd) = Dtd::load(&self.path) else {
                crate::debug_log!(cx, 4, "XML: Failed to load DTD: {}", self.path);
                return true;
            };
            if libxml2::external_entities_allowed() {
                &*kept.insert(dtd)
            } else {
                fresh = dtd;
                &fresh
            }
        };

        let Some((doc, well_formed)) = cx.xml_document() else {
            crate::debug_log!(cx, 4, "XML document tree could not be found for DTD validation.");
            return true;
        };

        if !well_formed {
            crate::debug_log!(cx, 4, "XML: DTD validation failed because content is not well formed.");
            return true;
        }

        // Validator errors/warnings go to the debug log.
        let Some(valid) = doc.validate_dtd(dtd, &mut |m| {
            if let Some(msg) = message(m) {
                crate::debug_log!(cx, 4, "{}", msg);
            }
        }) else {
            crate::debug_log!(cx, 4, "XML: Failed to create a validation context.");
            return true;
        };

        if !valid {
            crate::debug_log!(cx, 4, "XML: DTD validation failed.");
            return true;
        }

        crate::debug_log!(cx, 4, "XML: Successfully validated payload against DTD: {}", self.path);

        false
    }
}
