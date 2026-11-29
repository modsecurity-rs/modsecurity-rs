//! [`RuleAction`]: the closed set of SecLang actions.
//!
//! Every action the parser can build is one variant, holding the action's
//! own type. Code that needs to know which action it has (a transformation,
//! an `xmlns`, `block`) matches on the variant; the operations every
//! action has ([`Action`]: name, evaluate) are dispatched
//! by a `match` as well, so no action is behind a trait object.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::actions::{self, ctl, data, disruptive};

/// Declares [`RuleAction`] with one variant per action type, the
/// `From` conversions, and the dispatch of the [`Action`] operations.
macro_rules! rule_actions {
    ($($variant:ident($ty:ty),)*) => {
        /// A SecLang action of a rule, a `SecDefaultAction` or a
        /// `SecRuleUpdateActionById`.
        pub enum RuleAction {
            $($variant($ty),)*
        }

        $(
            impl From<$ty> for RuleAction {
                fn from(a: $ty) -> Self {
                    RuleAction::$variant(a)
                }
            }
        )*

        impl RuleAction {
            /// The action name, as written in the rule.
            pub fn name(&self) -> &str {
                match self { $(RuleAction::$variant(a) => a.name(),)* }
            }

            pub fn is_disruptive(&self) -> bool {
                match self { $(RuleAction::$variant(a) => a.is_disruptive(),)* }
            }

            /// Runs the action.
            pub fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
                match self { $(RuleAction::$variant(a) => a.evaluate(cx),)* }
            }
        }

        /// The action's own `Debug` (the variant adds nothing).
        impl std::fmt::Debug for RuleAction {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self { $(RuleAction::$variant(a) => a.fmt(f),)* }
            }
        }
    };
}

rule_actions! {
    Allow(disruptive::allow::Allow),
    AuditLog(actions::audit_log::AuditLog),
    Block(actions::block::Block),
    Capture(actions::capture::Capture),
    Ctl(ctl::Ctl),
    Deny(disruptive::deny::Deny),
    Drop(disruptive::drop::Drop),
    Exec(actions::exec::Exec),
    ExpireVar(actions::expire_var::ExpireVar),
    Inert(actions::action::InertAction),
    InitCol(actions::init_col::InitCol),
    Log(actions::log::Log),
    LogData(actions::log_data::LogData),
    Msg(actions::msg::Msg),
    MultiMatch(actions::multi_match::MultiMatch),
    NoAuditLog(actions::no_audit_log::NoAuditLog),
    NoLog(actions::no_log::NoLog),
    Pass(disruptive::pass::Pass),
    Redirect(disruptive::redirect::Redirect),
    SetEnv(actions::set_env::SetENV),
    SetRsc(actions::set_rsc::SetRSC),
    SetSid(actions::set_sid::SetSID),
    SetUid(actions::set_uid::SetUID),
    SetVar(actions::set_var::SetVar),
    Severity(actions::severity::Severity),
    Skip(actions::skip::Skip),
    SkipAfter(actions::skip_after::SkipAfter),
    Status(data::status::Status),
    Tag(actions::tag::Tag),
    Transformation(actions::transformation::Transformation),
    XmlNs(actions::xmlns::XmlNS),
}

impl RuleAction {
    /// The transformation, if this action is one.
    pub fn as_transformation(&self) -> Option<&actions::transformation::Transformation> {
        match self {
            RuleAction::Transformation(t) => Some(t),
            _ => None,
        }
    }

    /// Whether this is a transformation: it rewrites a target value before
    /// the operator runs, where every other action runs on a match.
    pub fn is_transformation(&self) -> bool {
        matches!(self, RuleAction::Transformation(_))
    }

    /// Whether this is `t:none`.
    pub fn is_transformation_none(&self) -> bool {
        self.as_transformation().is_some_and(actions::transformation::Transformation::is_none)
    }
}
