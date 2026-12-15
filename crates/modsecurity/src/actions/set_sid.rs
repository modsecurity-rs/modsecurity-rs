//! `setsid:'...'` — sets the session id (SESSION collection key and SESSIONID).

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::run_time_string::RunTimeString;

#[derive(Debug)]
pub struct SetSid {
    pub string: RunTimeString,
}

impl SetSid {
    pub fn new(string: RunTimeString) -> Self {
        SetSid { string }
    }
}

impl Action for SetSid {
    fn name(&self) -> &'static str {
        "setsid"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let session_id = cx.expand(&self.string);
        crate::ms_dbg!(cx, 8, "Session ID initiated with value: '{}'.", String::from_utf8_lossy(&session_id));
        cx.set_session_id(session_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::init_col::InitCol;
    use crate::actions::set_rsc::SetRsc;
    use crate::actions::set_uid::SetUid;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    /// setsid, setuid, setrsc, initcol.
    #[test]
    fn collection_keys() {
        let ms = ModSecurity::new();
        let rules = rules();
        let r = rule(vec![]);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        let mut rm = RuleMessage::new(&r);

        SetSid::new(rts("s1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(t.collections.session.key(), b"s1");
        assert!(has_log(&t, "Session ID initiated with value: 's1'."));
        SetUid::new(rts("u1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(t.collections.user.key(), b"u1");
        assert!(has_log(&t, "User collection initiated with value: 'u1'."));
        SetRsc::new(rts("r1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(t.collections.resource.key(), b"r1");
        assert!(has_log(&t, "RESOURCE initiated with value: 'r1'."));

        for (col, field) in [("ip", 0), ("global", 1), ("resource", 2)] {
            let a = InitCol::new(col, rts("k")).unwrap();
            a.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
            let c = &t.collections;
            let key = [c.ip.key(), c.global.key(), c.resource.key()][field];
            assert_eq!(key, b"k");
            assert!(has_log(&t, &format!("Collection `{}' initialized with value: k", col)));
        }
        assert_eq!(
            InitCol::new("session", rts("x")).unwrap_err(),
            "Something wrong with initcol: collection must be `ip', `global' or `resource'"
        );
    }
}
