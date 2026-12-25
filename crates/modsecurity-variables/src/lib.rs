//! Variables that rules can match: values that remember their name and
//! where in the input (an HTTP request, say) they were found.
//!
//! - [`VariableValue`]: a value, its name and its [`VariableOrigin`]s;
//!   copies share it;
//! - [`SingleVariable`]: a variable with one value;
//! - [`MultiVariable`]: values under keys, a key more than once, in the
//!   order they were added;
//! - [`NamedVariables`]: variables set by name, one value each;
//! - [`Selector`]: which values of a variable with keys are meant: all, the
//!   ones of a key, or the ones whose key a regular expression matches.
//!
//! The crate does not know which variables there are: whoever uses it names
//! them.
//!
//! ```
//! use modsecurity_variables::{MultiVariable, Selector};
//!
//! let mut headers = MultiVariable::new("HEADERS");
//! headers.add(b"Host", b"example.com", 6);
//! let mut values = Vec::new();
//! headers.select(&Selector::Key("host".into()), &mut values);
//! assert_eq!(values[0].full_name(), b"HEADERS:Host");
//! assert_eq!(values[0].value(), b"example.com");
//! assert_eq!(values[0].origins()[0].offset, 6);
//! ```

#![forbid(unsafe_code)]

pub mod multi;
pub mod named;
pub mod single;
pub mod value;

pub use multi::MultiVariable;
pub use named::NamedVariables;
pub use single::SingleVariable;
pub use value::{VariableOrigin, VariableValue};

use std::sync::Arc;

use modsecurity_native::regex::{Case, Lines, Regex};

/// Which values of a variable are meant, by their keys (the names, for
/// [`NamedVariables`]).
#[derive(Debug)]
pub enum Selector {
    All,
    /// Those under the key, in any case.
    Key(String),
    /// Those whose key matches.
    Regex(Arc<Regex>),
}

impl Selector {
    /// The keys that `pattern` matches, without case; `^` and `$` match at
    /// lines too. The error says why the pattern does not compile.
    pub fn regex(pattern: &str) -> Result<Selector, String> {
        let regex = Regex::compile(pattern.as_bytes(), Case::Insensitive, Lines::Multi).map_err(|e| e.to_string())?;
        Ok(Selector::Regex(Arc::new(regex)))
    }
}
