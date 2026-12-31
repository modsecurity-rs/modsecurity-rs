//! The engine instance ([`ModSecurity`]): its collections, server log
//! callback and connector information, and the version constants.

use std::any::Any;
use std::ffi::{CStr, CString};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::collection::{Storage, StorageError};
use crate::rule_message::RuleMessage;
use crate::transaction::Transaction;
use modsecurity_seclang::values::Persistent;

// The version of libmodsecurity this library says it is: the version of
// the crate, which `Cargo.toml` of the workspace has.
pub const MODSECURITY_MAJOR: &str = env!("CARGO_PKG_VERSION_MAJOR");
pub const MODSECURITY_MINOR: &str = env!("CARGO_PKG_VERSION_MINOR");
pub const MODSECURITY_PATCHLEVEL: &str = env!("CARGO_PKG_VERSION_PATCH");
pub const MODSECURITY_TAG_NUM: &str = "100";
pub const MODSECURITY_VERSION: &str = env!("CARGO_PKG_VERSION");

/// How the server log callback receives the message of a rule
/// ([`ModSecurity::set_server_log_cb`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerLogFormat {
    /// The text of the log entry.
    Text,
    /// The rule message itself.
    RuleMessage,
}

/// What the server log callback receives: the message of a rule, in the
/// [`ServerLogFormat`] the callback was set with, or the text of an entry
/// that is no rule's message.
pub enum ServerLogEntry<'m, 't> {
    Text(&'m str),
    RuleMessage(&'m RuleMessage<'m>, &'m Transaction<'t>),
}

/// The server log callback: called with the transaction's callback data
/// (given when the transaction was created) and the log entry.
pub type ModSecLogCb = Box<dyn Fn(Option<&(dyn Any + Send)>, ServerLogEntry<'_, '_>) + Send + Sync>;

/// The engine instance: persistent collections, connector information and
/// the server log callback. Shared (read-only) by all transactions.
pub struct ModSecurity {
    /// The storage of each persistent collection, by [`Persistent`].
    pub(crate) collections: [Box<dyn Storage>; Persistent::ALL.len()],
    connector: String,
    /// The library version and platform, NUL terminated for
    /// `msc_who_am_i`.
    whoami: CString,
    log_cb: Option<(ModSecLogCb, ServerLogFormat)>,
    storage_failures: Mutex<FailureReports>,
    audit_log_failures: Mutex<FailureReports>,
    challenges_not_offered: Mutex<FailureReports>,
    /// Transactions that used up `SecPcreTimeLimit` and were not denied.
    regex_time_limits: Mutex<FailureReports>,
}

/// When the failures of one kind (the persistent collections' storage, the
/// audit log) are reported: the first one, then at most one per
/// [`FailureReports::INTERVAL`] (what fails, fails for every request),
/// saying how many were not reported in between.
#[derive(Debug, Default)]
struct FailureReports {
    last_report: Option<Instant>,
    not_reported: u64,
}

impl FailureReports {
    const INTERVAL: Duration = Duration::from_secs(60);

    /// Whether the failure that happened at `now` is reported, and if so
    /// how many before it were not.
    fn report_at(&mut self, now: Instant) -> Option<u64> {
        if self.last_report.is_some_and(|last| now.saturating_duration_since(last) < Self::INTERVAL) {
            self.not_reported += 1;
            return None;
        }
        self.last_report = Some(now);
        Some(std::mem::take(&mut self.not_reported))
    }
}

impl Default for ModSecurity {
    fn default() -> Self {
        Self::new()
    }
}

/// A persistent collection, in the backend the build chose: redb, else
/// LMDB, else the memory of the process
/// ([`ModSecurity::keep_collections_in`] replaces it).
#[cfg_attr(not(any(feature = "lmdb", feature = "redb")), allow(unused_variables))] // Its name in the file.
fn new_collection(collection: Persistent) -> Box<dyn Storage> {
    #[cfg(feature = "redb")]
    {
        Box::new(crate::collection::backend::redb::Redb::new(collection.name()))
    }
    #[cfg(all(feature = "lmdb", not(feature = "redb")))]
    {
        Box::new(crate::collection::backend::lmdb::Lmdb::new(collection.name()))
    }
    #[cfg(not(any(feature = "lmdb", feature = "redb")))]
    {
        Box::new(crate::collection::backend::in_memory::InMemory::default())
    }
}

/// `ModSecurity v3.0.19 (Linux)`: the version and the platform, as the
/// C++ library names it.
fn who_am_i() -> CString {
    let platform = match std::env::consts::OS {
        "aix" => "AIX",
        "linux" => "Linux",
        "openbsd" => "OpenBSD",
        "solaris" => "Solaris",
        "macos" => "MacOSX",
        "freebsd" => "FreeBSD",
        "dragonfly" => "DragonFlyBSD",
        "netbsd" => "NetBSD",
        "windows" => "Windows",
        _ => "Unknown platform",
    };
    CString::new(format!("ModSecurity v{MODSECURITY_VERSION} ({platform})")).unwrap_or_default()
}

impl ModSecurity {
    pub fn new() -> Self {
        // Computed once per process, here and not by the first transaction.
        crate::utils::server_id::server_id();
        // libxml2 is set up once per process (nothing to do without it).
        modsecurity_native::libxml2::init();
        ModSecurity {
            collections: Persistent::ALL.map(new_collection),
            connector: String::new(),
            whoami: who_am_i(),
            log_cb: None,
            storage_failures: Mutex::default(),
            audit_log_failures: Mutex::default(),
            challenges_not_offered: Mutex::default(),
            regex_time_limits: Mutex::default(),
        }
    }

    /// The library version and platform, e.g.
    /// `ModSecurity v3.0.19 (Linux)`.
    pub fn who_am_i(&self) -> &str {
        // ASCII: the conversion cannot fail.
        self.who_am_i_c().to_str().unwrap_or_default()
    }

    /// Keeps the persistent collections in `zone`, memory that the
    /// processes of the server share, and not in the backend of the build.
    #[cfg(feature = "shared-memory")]
    pub fn keep_collections_in(&mut self, zone: crate::Zone) {
        self.collections =
            Persistent::ALL.map(|collection| Box::new(zone.storage(collection.name())) as Box<dyn Storage>);
    }

    /// The storage of a persistent collection.
    pub(crate) fn collection(&self, collection: Persistent) -> &dyn Storage {
        self.collections[collection as usize].as_ref()
    }

    /// [`who_am_i`](Self::who_am_i) as a C string (`msc_who_am_i`), which
    /// lives as long as the instance.
    pub fn who_am_i_c(&self) -> &CStr {
        &self.whoami
    }

    pub fn set_connector_information(&mut self, connector: &str) {
        self.connector = connector.to_string();
    }

    pub fn connector_information(&self) -> &str {
        &self.connector
    }

    /// Sets the server log callback, which receives the messages of the
    /// rules in `format`. Entries that are no rule's message (a failure of
    /// the persistent collections' storage) are text in either case.
    pub fn set_server_log_cb(&mut self, format: ServerLogFormat, cb: ModSecLogCb) {
        self.log_cb = Some((cb, format));
    }

    /// Removes the server log callback: rule messages are only in the audit
    /// log and in [`Transaction::rule_messages`] from then on.
    pub fn remove_server_log_cb(&mut self) {
        self.log_cb = None;
    }

    /// Reports a failure of the persistent collections' storage to the
    /// server log: nothing was stored or found, and the rules went on
    /// without it.
    pub(crate) fn report_storage_failure(&self, data: Option<&(dyn Any + Send)>, error: &StorageError) {
        self.report_failure(
            &self.storage_failures,
            data,
            format_args!("The persistent collections cannot be used: {error}"),
        );
    }

    /// Reports to the server log that a transaction was not written to the
    /// audit log (a full disk, a log server that does not answer).
    pub(crate) fn report_audit_log_failure(&self, data: Option<&(dyn Any + Send)>, error: &str) {
        self.report_failure(&self.audit_log_failures, data, format_args!("The audit log cannot be written: {error}"));
    }

    /// Reports to the server log that a rule asked for an interactive
    /// challenge, which the connector does not offer: no client can pass
    /// it.
    pub(crate) fn report_challenge_not_offered(&self, data: Option<&(dyn Any + Send)>) {
        self.report_failure(
            &self.challenges_not_offered,
            data,
            format_args!(
                "A rule asks for an interactive challenge (challenge:interactive), and there is no challenge \
                 provider here (modsecurity_challenge_provider in nginx): no client can pass it"
            ),
        );
    }

    /// Reports to the server log that `SecPcreTimeLimit` was used up in a
    /// transaction that is not denied for it.
    pub(crate) fn report_out_of_regex_time(&self, data: Option<&(dyn Any + Send)>, what: &str) {
        self.report_failure(&self.regex_time_limits, data, format_args!("{what}: later searches fail"));
    }

    /// Writes a warning about a failure to the server log, at most one a
    /// minute for its kind, see [`FailureReports`]. It is text whatever the
    /// format of the callback: it is no rule's message.
    fn report_failure(
        &self,
        reports: &Mutex<FailureReports>,
        data: Option<&(dyn Any + Send)>,
        what: std::fmt::Arguments<'_>,
    ) {
        let Some((cb, _)) = &self.log_cb else { return };
        let Some(not_reported) = reports.lock().unwrap_or_else(|e| e.into_inner()).report_at(Instant::now()) else {
            return;
        };
        let mut line = format!("ModSecurity: Warning. {what}");
        if not_reported > 0 {
            line.push_str(&format!(" ({not_reported} more failures since the last report)"));
        }
        cb(data, ServerLogEntry::Text(&line));
    }

    /// Sends a rule message to the server log callback, in the format it was
    /// set with. Without a callback there is no server log: the message is
    /// in the audit log and in [`Transaction::rule_messages`].
    pub(crate) fn server_log(&self, data: Option<&(dyn Any + Send)>, rm: &RuleMessage<'_>, t: &Transaction<'_>) {
        match &self.log_cb {
            Some((cb, ServerLogFormat::Text)) => cb(data, ServerLogEntry::Text(&rm.log(t, None))),
            Some((cb, ServerLogFormat::RuleMessage)) => cb(data, ServerLogEntry::RuleMessage(rm, t)),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first failure is reported, then one a minute at most, with the
    /// number of those that were not.
    #[test]
    fn storage_failures_are_reported_once_a_minute() {
        let mut reports = FailureReports::default();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        assert_eq!(reports.report_at(at(0)), Some(0));
        assert_eq!(reports.report_at(at(1)), None);
        assert_eq!(reports.report_at(at(59)), None);
        assert_eq!(reports.report_at(at(60)), Some(2));
        assert_eq!(reports.report_at(at(200)), Some(0));
        // A clock that goes back reports nothing until a minute after the
        // last report.
        assert_eq!(reports.report_at(at(100)), None);
        assert_eq!(reports.report_at(at(260)), Some(1));
    }
}
