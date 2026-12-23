//! `severity:N` or `severity:'CRITICAL'` — the severity of the rule match.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::utils::string::parse_digits;

#[derive(Debug)]
pub struct Severity {
    /// 0 (emergency) to 7 (debug).
    pub severity: u8,
}

impl Severity {
    /// The payload is a severity name or its number.
    pub fn new(payload: &str) -> Result<Self, String> {
        let a = payload.to_ascii_lowercase();
        let severity = match a.as_str() {
            "emergency" => 0,
            "alert" => 1,
            "critical" => 2,
            "error" => 3,
            "warning" => 4,
            "notice" => 5,
            "info" => 6,
            "debug" => 7,
            _ => parse_digits(&a).ok_or_else(|| format!("Severity: The input \"{}\" is not a number.", a))?,
        };
        Ok(Severity { severity })
    }
}

impl Action for Severity {
    fn name(&self) -> &'static str {
        "severity"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(
            cx,
            9,
            "This rule severity is: {} current transaction is: {}",
            self.severity,
            cx.highest_severity()
        );
        cx.set_severity(self.severity);
        cx.raise_highest_severity(self.severity);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_numbers() {
        let severity = |payload| Severity::new(payload).map(|s| s.severity);
        assert_eq!(severity("CRITICAL"), Ok(2));
        assert_eq!(severity("Warning"), Ok(4));
        assert_eq!(severity("debug"), Ok(7));
        assert_eq!(severity("3"), Ok(3));
        assert_eq!(severity("Foo"), Err("Severity: The input \"foo\" is not a number.".to_string()));
    }
}
