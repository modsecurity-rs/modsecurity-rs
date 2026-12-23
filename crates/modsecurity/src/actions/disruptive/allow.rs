//! `allow`, `allow:phase`, `allow:request` — stops the evaluation of the
//! rules (from now on, for the current phase, or for the request phases).

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

/// What an `allow` action lets through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowType {
    /// `allow:request`: the rest of the request phases.
    Request,
    /// `allow:phase`: the rest of the current phase.
    Phase,
    /// `allow`: everything but the logging phase.
    FromNowOn,
}

#[derive(Debug)]
pub struct Allow {
    allow_type: AllowType,
}

impl Allow {
    /// `allow` (no payload), `allow:phase` or `allow:request`.
    pub fn new(payload: Option<&str>) -> Result<Self, String> {
        let allow_type = match payload.map(str::to_ascii_lowercase).as_deref() {
            None => AllowType::FromNowOn,
            Some("phase") => AllowType::Phase,
            Some("request") => AllowType::Request,
            Some(_) => return Err("Allow: if specified, the parameter must be: phase, request".to_string()),
        };
        Ok(Allow { allow_type })
    }

    /// The name of an allow type, as the debug log prints it.
    fn allow_type_to_name(a: AllowType) -> &'static str {
        match a {
            AllowType::Request => "Request",
            AllowType::Phase => "Phase",
            AllowType::FromNowOn => "FromNowOn",
        }
    }
}

impl Action for Allow {
    fn name(&self) -> &'static str {
        "allow"
    }

    fn is_disruptive(&self) -> bool {
        true
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(
            cx,
            4,
            "Dropping the evaluation of upcoming rules in favor of an `allow' action of type: {}",
            Self::allow_type_to_name(self.allow_type)
        );
        cx.allow(self.allow_type);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_allowed() {
        let allowed = |payload| Allow::new(payload).map(|allow| allow.allow_type);
        assert_eq!(allowed(None), Ok(AllowType::FromNowOn));
        assert_eq!(allowed(Some("phase")), Ok(AllowType::Phase));
        assert_eq!(allowed(Some("REQUEST")), Ok(AllowType::Request));
        assert_eq!(allowed(Some("foo")), Err("Allow: if specified, the parameter must be: phase, request".to_string()));
    }
}
