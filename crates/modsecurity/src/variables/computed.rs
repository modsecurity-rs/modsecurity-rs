//! The variables whose value is computed when they are evaluated: `TIME*`,
//! `DURATION`, `MODSEC_BUILD`, `HIGHEST_SEVERITY`, `REMOTE_USER`,
//! `WEBAPPID` and `CHALLENGE_TOKEN`.

use crate::instance::{MODSECURITY_MAJOR, MODSECURITY_MINOR, MODSECURITY_PATCHLEVEL, MODSECURITY_TAG_NUM};
use crate::transaction::Transaction;
use crate::utils::system::{localtime, now, strftime_local};
use crate::variables::VariableName;
use crate::variables::variable::Variable;
use crate::variables::variable_value::VariableValue;

/// Adds the value of `var`, the computed variable `variable`, to `values`
/// under the name of `var`.
pub(crate) fn evaluate(variable: VariableName, var: &Variable, t: &Transaction<'_>, values: &mut Vec<VariableValue>) {
    use VariableName as V;
    let name = var.full_name().as_bytes();
    let local = |fmt: &str| strftime_local(now(), fmt);
    let value = match variable {
        V::ChallengeToken => crate::challenge::token_for(t),
        // Elapsed time on the monotonic clock: waiting counts, a change
        // of the system time does not. In seconds with six decimals:
        // the regression test issue-1725.json expects `0.[0-9]+`. (The
        // reference manual says milliseconds.)
        V::Duration => format!("{:.6}", t.created.elapsed().as_secs_f64()),
        // Each part is zero padded to two digits.
        V::ModsecBuild => format!(
            "{:0>2}{:0>2}{:0>2}{:0>2}",
            MODSECURITY_MAJOR, MODSECURITY_MINOR, MODSECURITY_PATCHLEVEL, MODSECURITY_TAG_NUM
        ),
        V::HighestSeverity => t.outcome.highest_severity.to_string(),
        V::RemoteUser => {
            // At the place of the header it is decoded from.
            if let Some((header, user)) = remote_user(t) {
                let mut value = VariableValue::new(name, &user);
                value.reserve_origin(header.origin().len());
                for origin in header.origin() {
                    value.add_origin(*origin);
                }
                values.push(value);
            }
            return;
        }
        V::WebAppId => {
            return values.push(VariableValue::new(name, t.rules.properties.web_app_id()));
        }
        V::Time => local("%H:%M:%S"),
        V::TimeDay => local("%d"),
        V::TimeEpoch => now().to_string(),
        V::TimeHour => local("%H"),
        V::TimeMin => local("%M"),
        // jiff months are 1 to 12.
        V::TimeMon => localtime(now()).month().to_string(),
        V::TimeSec => local("%S"),
        V::TimeWday => local("%u"),
        V::TimeYear => local("%Y"),
        _ => unreachable!("{variable:?} is not a computed variable"),
    };
    values.push(VariableValue::new(name, value.as_bytes()));
}

/// The `Authorization` header (the last one of a request with several) and
/// the user name decoded from it (HTTP Basic authentication).
fn remote_user(t: &Transaction<'_>) -> Option<(VariableValue, Vec<u8>)> {
    let mut headers = Vec::new();
    t.vars.request_headers.resolve_key(b"authorization", &mut headers);
    let header = headers.into_iter().next()?;
    let value = header.value();
    let base64: &[u8] = if value.starts_with(b"Basic ") { &value[6..] } else { b"" };
    // Read as a C string: up to the first NUL byte.
    let decoded = modsecurity_codec::base64::decode(modsecurity_codec::chars::c_str(base64))?;
    let pos = decoded.iter().position(|&c| c == b':')?;
    let user = decoded[..pos].to_vec();
    Some((header, user))
}

/// The `REMOTE_USER` value of `t` (empty when there is none), for the
/// audit log.
pub(crate) fn remote_user_name(t: &Transaction<'_>) -> Vec<u8> {
    remote_user(t).map(|(_, user)| user).unwrap_or_default()
}
