//! `expirevar:collection.variable=seconds` — sets the expiry of a variable
//! of a persistent collection.

use crate::transaction::Transaction;
use modsecurity_seclang::values::Persistent;
use std::time::Duration;

/// What an `expirevar` expression says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Expiry {
    /// The text after `=` is not a number.
    NonNumeric,
    /// No `.` separates a collection from the variable.
    NoCollection,
    /// `collection` is `None` when the collection is not a persistent one.
    Parsed { collection: Option<Persistent>, variable: Vec<u8>, seconds: u64 },
}

impl Expiry {
    /// Reads `collection.variable=seconds`. The collection is named in any
    /// case; without `=`, the seconds are 0.
    fn parse(expression: &[u8]) -> Expiry {
        let (fully_qualified_var, seconds) = match expression.iter().position(|&c| c == b'=') {
            None => (expression, 0),
            Some(pos_equals) => {
                let expiry = &expression[pos_equals + 1..];
                if !expiry.iter().all(u8::is_ascii_digit) {
                    return Expiry::NonNumeric;
                }
                // An empty value gives 0; a number too large to hold is the
                // largest.
                let digits = String::from_utf8_lossy(expiry);
                let seconds = if digits.is_empty() { 0 } else { digits.parse().unwrap_or(u64::MAX) };
                (&expression[..pos_equals], seconds)
            }
        };
        let Some(pos_dot) = fully_qualified_var.iter().position(|&c| c == b'.') else {
            return Expiry::NoCollection;
        };
        let collection = std::str::from_utf8(&fully_qualified_var[..pos_dot]).ok().and_then(Persistent::from_name);
        Expiry::Parsed { collection, variable: fully_qualified_var[pos_dot + 1..].to_vec(), seconds }
    }
}

/// Runs an `expirevar` whose expression, with its macros expanded, is
/// `expression`.
pub(crate) fn run(expression: &[u8], t: &mut Transaction<'_>) {
    let expiry = Expiry::parse(expression);
    let (variable, seconds) = match &expiry {
        Expiry::NonNumeric => {
            crate::debug_log!(t, 5, "Non-numeric expiry seconds found in expirevar expression.");
            return;
        }
        Expiry::NoCollection => {
            crate::debug_log!(t, 5, "No collection found in expirevar expression.");
            return;
        }
        Expiry::Parsed { collection: Some(collection), variable, seconds } => {
            t.stored(t.records[*collection].set_expiry(variable, Duration::from_secs(*seconds)));
            (variable, *seconds)
        }
        Expiry::Parsed { collection: None, variable, seconds } => {
            crate::debug_log!(
                t,
                5,
                "Invalid collection found in expirevar expression: collection must be `ip', `global', `resource', `user' or `session'"
            );
            (variable, *seconds)
        }
    };
    // Logged even for an invalid collection.
    crate::debug_log!(
        t,
        9,
        "Setting variable `{}' to expire in {} seconds.",
        String::from_utf8_lossy(variable),
        seconds
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expressions() {
        assert_eq!(
            Expiry::parse(b"ip.a=5"),
            Expiry::Parsed { collection: Some(Persistent::Ip), variable: b"a".to_vec(), seconds: 5 }
        );
        // The collection is named in any case, as everywhere else.
        assert_eq!(
            Expiry::parse(b"Session.a.b"),
            Expiry::Parsed { collection: Some(Persistent::Session), variable: b"a.b".to_vec(), seconds: 0 }
        );
        assert_eq!(Expiry::parse(b"ip.a=1x"), Expiry::NonNumeric);
        assert_eq!(Expiry::parse(b"a=10"), Expiry::NoCollection);
        assert_eq!(Expiry::parse(b"tx.a"), Expiry::Parsed { collection: None, variable: b"a".to_vec(), seconds: 0 });
    }

    /// A number too large to hold is the largest.
    #[test]
    fn seconds() {
        let seconds = |expression: &str| match Expiry::parse(expression.as_bytes()) {
            Expiry::Parsed { collection: Some(_), seconds, .. } => seconds,
            other => panic!("{expression}: {other:?}"),
        };
        assert_eq!(seconds("ip.a="), 0);
        assert_eq!(seconds("ip.a=007"), 7);
        assert_eq!(seconds("ip.a=99999999999999999999"), u64::MAX);
    }
}
