//! `@validateDTD` and `@validateSchema`: the validation of the document the
//! XML request body processor parsed. Without the `libxml2` feature they
//! always match.

#[cfg(not(feature = "libxml2"))]
mod disabled;
#[cfg(feature = "libxml2")]
mod dtd;
#[cfg(feature = "libxml2")]
mod schema;

#[cfg(not(feature = "libxml2"))]
pub use self::disabled::{ValidateDTD, ValidateSchema};
#[cfg(feature = "libxml2")]
pub use self::{dtd::ValidateDTD, schema::ValidateSchema};

/// The file `param` names, looked for from `config_file`, the configuration
/// file of the rule.
#[cfg(feature = "libxml2")]
fn find_file(param: &crate::Param, config_file: &str, resources: &dyn crate::Resources) -> Result<String, String> {
    let name = param.literal_lossy();
    let lookup = resources.find(&name, config_file);
    lookup.path.ok_or_else(|| format!("XML: File not found: {}. {}", name, lookup.looked_at))
}

/// A libxml2 message for the debug log: its first 1023 bytes at most,
/// after its level; `None` when it is empty.
#[cfg(feature = "libxml2")]
fn message(m: modsecurity_native::libxml2::Message<'_>) -> Option<String> {
    let text = &m.text[..m.text.len().min(1023)];
    let level = if m.warning { "XML Warning: " } else { "XML Error: " };
    (!text.is_empty()).then(|| format!("{level}{}", String::from_utf8_lossy(text)))
}
