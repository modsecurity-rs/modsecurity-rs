//! `msg:'...'` — the message (with macro expansion) logged with the rule
//! match.
//!
//! The message of a rule or a chain goes to the error and audit logs; it
//! is never sent to the client. A rule may have several `msg` actions: the
//! last one counts. For instance:
//!
//! ```text
//! SecRule &REQUEST_HEADERS:Host "@eq 0" "id:60008,log,msg:'Request Missing a Host Header'"
//! ```

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::rule::Rule;
use crate::run_time_string::RunTimeString;
use crate::transaction::Transaction;

#[derive(Debug)]
pub struct Msg {
    pub string: RunTimeString,
}

impl Msg {
    pub fn with_rts(z: RunTimeString) -> Self {
        Msg { string: z }
    }

    /// The text, expanded for `t` as a string of `rule`.
    pub fn data(&self, t: &Transaction<'_>, rule: &Rule) -> Vec<u8> {
        self.string.expand_in_rule(t, rule).into_owned()
    }
}

impl Action for Msg {
    fn name(&self) -> &str {
        "msg"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let (msg, expanded) = cx.expand_marked(&self.string);
        crate::ms_dbg!(cx, 9, "Saving msg: {}", String::from_utf8_lossy(&msg));
        cx.set_message(msg, expanded);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::audit_log::AuditLog;
    use crate::actions::log::Log;
    use crate::actions::log_data::LogData;
    use crate::actions::no_audit_log::NoAuditLog;
    use crate::actions::no_log::NoLog;
    use crate::actions::tag::Tag;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::test_support::*;

    /// msg, logdata, tag, log, nolog, auditlog, noauditlog.
    #[test]
    fn message_actions() {
        let ms = ModSecurity::new();
        let rules = rules();
        let r = rule(vec![RuleAction::Msg(Msg::with_rts(rts("hello"))), RuleAction::Tag(Tag::with_rts(rts("a/b")))]);
        assert!(r.has_msg());
        let mut t = Transaction::new(&ms, &rules, None);
        assert_eq!(r.msg(&t), b"hello");
        assert!(r.has_expanded_tag("a/b", &t));

        let mut rm = RuleMessage::new(&r);
        Msg::with_rts(rts("m1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(rm.message, b"m1");
        assert!(has_log(&t, "Saving msg: m1"));
        LogData::with_rts(rts("d1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(rm.data, b"d1");
        Tag::with_rts(rts("t1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        Tag::with_rts(rts("t2")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(rm.tags, vec![b"t1".to_vec(), b"t2".to_vec()]);
        assert!(has_log(&t, "Rule tag: t2"));

        NoLog::new("nolog").evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!((rm.server_logged(), rm.audit_logged()), (false, false));
        AuditLog::new("auditlog").evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!((rm.server_logged(), rm.audit_logged()), (false, true));
        Log::new("log").evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!((rm.server_logged(), rm.audit_logged()), (true, true));
        assert!(has_log(&t, "Saving transaction to logs"));
        NoAuditLog::new("noauditlog").evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!((rm.server_logged(), rm.audit_logged()), (true, false));
        // Without a `log` or a `nolog`, the server log follows the audit log.
        let mut rm = RuleMessage::new(&r);
        assert_eq!((rm.server_logged(), rm.audit_logged()), (true, true));
        NoAuditLog::new("noauditlog").evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!((rm.server_logged(), rm.audit_logged()), (false, false));
    }
}
