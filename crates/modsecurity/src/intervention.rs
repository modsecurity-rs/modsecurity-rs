//! A disruptive action of the rules: [`Intervention`], what a transaction
//! hands out, and [`PendingIntervention`], what the rules build until then.
//! (The C API exchanges it as `capi::intervention::ModSecurityIntervention`.)

/// A disruptive action requested by the rules (`deny`, `drop`, `redirect`,
/// a body limit set to `Reject`, or `SecPcreTimeLimit`): the transaction is to be interrupted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intervention {
    /// The HTTP status code to answer with.
    pub status: u16,
    /// The redirect target (`redirect` action), as raw bytes.
    pub url: Option<Vec<u8>>,
    /// The log message (`[client ...] ModSecurity: Access denied ...`),
    /// for the caller to write to the server log. Empty when the rule that
    /// interrupted has `nolog`: there is nothing to write then.
    pub log: String,
}

/// The log of a pending intervention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InterventionLog {
    /// Nothing to write: the rule that interrupts has `nolog`, or its
    /// actions are still running.
    None,
    /// A message that is no rule's: a body limit that rejects, or
    /// `SecPcreTimeLimit`.
    Text(String),
    /// The log line of the rule message that disrupted, in two parts: the
    /// status code goes between them when the intervention is handed out
    /// (`... Access denied` `with code 403` ` (phase 1). ...`).
    RuleMessage { before_code: String, after_code: String },
}

impl InterventionLog {
    /// The log text, with `status` as the status code of a rule message.
    pub(crate) fn render(&self, status: u16) -> String {
        match self {
            InterventionLog::None => String::new(),
            InterventionLog::Text(text) => text.clone(),
            InterventionLog::RuleMessage { before_code, after_code } => {
                format!("{before_code} with code {status}{after_code}")
            }
        }
    }
}

/// What the rules decided so far about interrupting the transaction,
/// until the transaction hands the intervention out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum PendingIntervention {
    /// Nothing.
    #[default]
    None,
    /// A `status` action set the status a later disruptive action
    /// answers with.
    Status(u16),
    /// A disruptive action interrupts the transaction. (A `status` action
    /// of a later rule still changes the status until it is handed out.)
    Disruptive { status: u16, url: Option<Vec<u8>>, log: InterventionLog },
}

impl PendingIntervention {
    /// The status set so far, by a `status` or a disruptive action.
    pub(crate) fn status(&self) -> Option<u16> {
        match self {
            PendingIntervention::None => None,
            PendingIntervention::Status(status) | PendingIntervention::Disruptive { status, .. } => Some(*status),
        }
    }

    /// `status`: sets the status, of the disruption too if there is one.
    pub(crate) fn set_status(&mut self, new: u16) {
        match self {
            PendingIntervention::Disruptive { status, .. } => *status = new,
            _ => *self = PendingIntervention::Status(new),
        }
    }

    /// A disruptive action: it replaces whatever was pending.
    pub(crate) fn disrupt(&mut self, status: u16, url: Option<Vec<u8>>, log: InterventionLog) {
        *self = PendingIntervention::Disruptive { status, url, log };
    }

    /// `pass`: nothing is pending any more, the status of a `status`
    /// action neither.
    pub(crate) fn reset(&mut self) {
        *self = PendingIntervention::None;
    }

    /// The log of the disruption that is pending, if one is: the line of
    /// the rule that interrupts, once its actions have all run.
    pub(crate) fn set_log(&mut self, new: InterventionLog) {
        if let PendingIntervention::Disruptive { log, .. } = self {
            *log = new;
        }
    }

    pub(crate) fn is_disruptive(&self) -> bool {
        matches!(self, PendingIntervention::Disruptive { .. })
    }

    /// Hands out a disruptive intervention, its log with the status code,
    /// and clears it. A status without a disruption stays pending.
    pub(crate) fn take(&mut self) -> Option<Intervention> {
        match std::mem::take(self) {
            PendingIntervention::Disruptive { status, url, log } => {
                Some(Intervention { status, url, log: log.render(status) })
            }
            other => {
                *self = other;
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_states() {
        let mut p = PendingIntervention::default();
        assert_eq!((p.status(), p.take()), (None, None));
        p.set_status(404);
        assert_eq!((p.status(), p.take()), (Some(404), None));
        assert_eq!(p, PendingIntervention::Status(404), "a status alone stays pending");
        p.disrupt(302, Some(b"/a".to_vec()), InterventionLog::Text("x".into()));
        p.set_status(301);
        let it = p.take().unwrap();
        assert_eq!((it.status, it.url.as_deref(), it.log.as_str()), (301, Some(&b"/a"[..]), "x"));
        assert_eq!(p, PendingIntervention::None);
    }
}
