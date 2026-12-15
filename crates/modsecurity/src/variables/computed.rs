//! The variables whose value is computed when they are evaluated: `TIME*`,
//! `DURATION`, `MODSEC_BUILD`, `HIGHEST_SEVERITY`, `REMOTE_USER`,
//! `WEBAPPID` and `CHALLENGE_TOKEN`.

use crate::instance::{MODSECURITY_MAJOR, MODSECURITY_MINOR, MODSECURITY_PATCHLEVEL, MODSECURITY_TAG_NUM};
use crate::transaction::Transaction;
use crate::utils::system::{localtime, now, strftime_local};
use crate::variables::variable::Variable;
use crate::variables::variable_value::VariableValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Computed {
    /// A new challenge token for the client (see [`crate::challenge`]).
    ChallengeToken,
    /// The time since the transaction was created, in seconds.
    Duration,
    ModsecBuild,
    HighestSeverity,
    RemoteUser,
    WebAppId,
    /// `TIME`: `HH:MM:SS`.
    Time,
    TimeDay,
    TimeEpoch,
    TimeHour,
    TimeMin,
    /// The month, 1 to 12, not zero padded.
    TimeMon,
    TimeSec,
    TimeWDay,
    TimeYear,
}

impl Computed {
    pub(crate) fn evaluate(self, var: &Variable, t: &Transaction<'_>, l: &mut Vec<VariableValue>) {
        let local = |fmt: &str| strftime_local(now(), fmt);
        // The value is named with a constant, whatever the spelling of the
        // variable in the rule.
        let (key, value): (&str, String) = match self {
            // Elapsed time on the monotonic clock: waiting counts, a change
            // of the system time does not. In seconds with six decimals:
            // the regression test issue-1725.json expects `0.[0-9]+`. (The
            // reference manual says milliseconds.)
            Computed::ChallengeToken => ("CHALLENGE_TOKEN", crate::challenge::token_for(t)),
            Computed::Duration => ("DURATION", format!("{:.6}", t.created.elapsed().as_secs_f64())),
            // Each part is zero padded to two digits.
            Computed::ModsecBuild => (
                "MODSEC_BUILD",
                format!(
                    "{:0>2}{:0>2}{:0>2}{:0>2}",
                    MODSECURITY_MAJOR, MODSECURITY_MINOR, MODSECURITY_PATCHLEVEL, MODSECURITY_TAG_NUM
                ),
            ),
            // This one is named as written in the rule.
            Computed::HighestSeverity => (var.full_name(), t.outcome.highest_severity_value().to_string()),
            Computed::RemoteUser => {
                if let Some((header, user)) = remote_user(t) {
                    let mut value = VariableValue::new(header.key_with_collection(), &user);
                    value.reserve_origin(header.origin().len());
                    for origin in header.origin() {
                        value.add_origin(*origin);
                    }
                    l.push(value);
                }
                return;
            }
            Computed::WebAppId => {
                // Sic: the value is named with the part of the name after
                // the `:`, which is empty for `WEBAPPID`.
                l.push(VariableValue::new(var.name().as_bytes(), t.rules.properties.web_app_id()));
                return;
            }
            Computed::Time => ("TIME", local("%H:%M:%S")),
            Computed::TimeDay => ("TIME_DAY", local("%d")),
            Computed::TimeEpoch => ("TIME_EPOCH", now().to_string()),
            Computed::TimeHour => ("TIME_HOUR", local("%H")),
            Computed::TimeMin => ("TIME_MIN", local("%M")),
            // jiff months are 1 to 12.
            Computed::TimeMon => ("TIME_MON", localtime(now()).month().to_string()),
            Computed::TimeSec => ("TIME_SEC", local("%S")),
            Computed::TimeWDay => ("TIME_WDAY", local("%u")),
            Computed::TimeYear => ("TIME_YEAR", local("%Y")),
        };
        l.push(VariableValue::new(key.as_bytes(), value.as_bytes()));
    }
}

/// The first `Authorization` header and the user name decoded from it
/// (HTTP Basic authentication).
fn remote_user(t: &Transaction<'_>) -> Option<(VariableValue, Vec<u8>)> {
    let mut headers = Vec::new();
    t.vars.request_headers.resolve_key(b"authorization", &mut headers);
    let header = headers.into_iter().next()?;
    let value = header.value();
    let base64: &[u8] = if value.starts_with(b"Basic ") { &value[6..] } else { b"" };
    // Read as a C string: up to the first NUL byte.
    let decoded = modsecurity_codec::base64::decode(modsecurity_compat::chars::c_str(base64))?;
    let pos = decoded.iter().position(|&c| c == b':')?;
    let user = decoded[..pos].to_vec();
    Some((header, user))
}

/// The `REMOTE_USER` value of `t` (empty when there is none), for the
/// audit log.
pub(crate) fn remote_user_name(t: &Transaction<'_>) -> Vec<u8> {
    remote_user(t).map(|(_, user)| user).unwrap_or_default()
}
