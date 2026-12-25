//! The checks of a build without the `jwt` feature: there are none.

use super::Outcome;
use crate::transaction::Transaction;
use modsecurity_seclang::JwtCheck;

/// The check of a token: there is none in this build.
#[derive(Debug)]
pub(crate) enum Check {}

impl Check {
    /// Fails: there is no support for tokens.
    pub(crate) fn load(_written: JwtCheck, _keys: &str) -> Result<Check, String> {
        Err(super::UNAVAILABLE.unwrap_or_default().to_string())
    }

    pub(crate) fn name(&self) -> &str {
        match *self {}
    }

    pub(crate) fn run(&self, _t: &Transaction<'_>) -> Outcome {
        match *self {}
    }
}
