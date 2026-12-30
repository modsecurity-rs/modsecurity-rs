//! What a storage keeps under a key: a value and the times it ends at, and
//! the form they have in a file.
//!
//! The form resembles JSON but has the bytes of the value unescaped, and
//! data of any other form is read as a value without times: do not
//! substitute a JSON parser or relax the fixed width of the times.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The last time an entry can hold, in seconds since the epoch: the
/// format has ten digits for it (the year 2286).
const LAST_TIME: u64 = 9_999_999_999;

/// What precedes the two times and the value of an entry.
const EXPIRY: &[u8] = b"\"__expire_\":";
const TIMEOUT: &[u8] = b"\"__timeout_\":";
const VALUE: &[u8] = b"\"__value_\":\"";

/// A value and the two times it can end at: it is gone at the earlier one.
#[derive(Debug, Clone, Default)]
pub struct Entry {
    pub(super) value: Option<Vec<u8>>,
    /// The time it was given; a write of the value keeps it.
    pub(super) expires_at: Option<SystemTime>,
    /// The last write plus the timeout it was made with; every write
    /// replaces it (a write without a timeout removes it).
    pub(super) times_out_at: Option<SystemTime>,
}

/// `duration` after `now`, and no later than an entry can hold.
fn after(now: SystemTime, duration: Duration) -> SystemTime {
    let last = UNIX_EPOCH + Duration::from_secs(LAST_TIME);
    now.checked_add(duration).map_or(last, |at| at.min(last))
}

impl Entry {
    #[cfg_attr(not(any(feature = "lmdb", feature = "redb")), allow(dead_code))] // The form in the files of LMDB and redb.
    pub(super) fn with_value(value: &[u8]) -> Self {
        Self { value: Some(value.to_vec()), ..Self::default() }
    }

    /// The entry before a write: one that has expired starts over, without
    /// its value and its times.
    fn start_over_if_expired(&mut self) {
        if self.is_expired() {
            *self = Entry::default();
        }
    }

    /// Sets the value, in a write with `timeout`.
    pub fn set_value(&mut self, value: &[u8], timeout: Option<Duration>) {
        self.start_over_if_expired();
        self.value = Some(value.to_vec());
        self.written(SystemTime::now(), timeout);
    }

    /// Sets the value to what `compute` makes of the current one, in a
    /// write with `timeout`; returns the new value.
    pub(super) fn update(
        &mut self,
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
        timeout: Option<Duration>,
    ) -> Vec<u8> {
        self.start_over_if_expired();
        let value = compute(self.value.as_deref());
        self.set_value(&value, timeout);
        value
    }

    /// Makes the entry expire `duration` from now, in a write with
    /// `timeout`.
    pub fn set_expiry(&mut self, duration: Duration, timeout: Option<Duration>) {
        self.start_over_if_expired();
        self.set_expiry_at(SystemTime::now(), duration, timeout);
    }

    fn set_expiry_at(&mut self, now: SystemTime, duration: Duration, timeout: Option<Duration>) {
        self.expires_at = Some(after(now, duration));
        self.written(now, timeout);
    }

    fn written(&mut self, now: SystemTime, timeout: Option<Duration>) {
        self.times_out_at = timeout.map(|timeout| after(now, timeout));
    }

    pub fn is_expired(&self) -> bool {
        (self.expires_at.is_some() || self.times_out_at.is_some()) && self.is_expired_at(SystemTime::now())
    }

    pub(crate) fn is_expired_at(&self, now: SystemTime) -> bool {
        [self.expires_at, self.times_out_at].into_iter().flatten().any(|at| now >= at)
    }

    #[cfg_attr(not(any(feature = "lmdb", feature = "redb")), allow(dead_code))] // The form in the files of LMDB and redb.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut fields = Vec::new();
        for (name, time) in [(EXPIRY, self.expires_at), (TIMEOUT, self.times_out_at)] {
            if let Some(time) = time {
                // Ten digits, which is what the reader takes.
                let secs = time.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0).min(LAST_TIME);
                fields.push([name, format!("{secs:010}").as_bytes()].concat());
            }
        }
        if let Some(value) = &self.value {
            fields.push([VALUE, value, b"\""].concat());
        }
        [b"{", fields.join(&b","[..]).as_slice(), b"}"].concat()
    }

    #[cfg_attr(not(any(feature = "lmdb", feature = "redb")), allow(dead_code))] // The form in the files of LMDB and redb.
    /// The entry that `data` is the form of; any other data (`{}` too) is a
    /// value, without times.
    pub fn from_bytes(data: &[u8]) -> Self {
        Self::decode(data).unwrap_or_else(|| Self::with_value(data))
    }

    #[cfg_attr(not(any(feature = "lmdb", feature = "redb")), allow(dead_code))] // The form in the files of LMDB and redb.
    fn decode(data: &[u8]) -> Option<Self> {
        let mut rest = data.strip_prefix(b"{")?.strip_suffix(b"}")?;
        // The times it has, in this order.
        let mut times = [None, None];
        for (time, name) in times.iter_mut().zip([EXPIRY, TIMEOUT]) {
            let Some(after_name) = rest.strip_prefix(name) else { continue };
            // Exactly ten decimal digits are consumed. Zero is treated as
            // absent and, unusually, does not consume a following comma.
            let digits = after_name.get(..10)?;
            if !digits.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let seconds: u64 = std::str::from_utf8(digits).ok()?.parse().ok()?;
            rest = &after_name[10..];
            if seconds > 0 {
                *time = Some(UNIX_EPOCH + Duration::from_secs(seconds));
                if rest.is_empty() {
                    // Times alone: an expiry was set where there is no value.
                    break;
                }
                rest = rest.strip_prefix(b",")?;
                if rest.is_empty() {
                    return None;
                }
            }
        }
        let [expires_at, times_out_at] = times;
        let value = match rest {
            [] if expires_at.is_some() || times_out_at.is_some() => None,
            _ => Some(rest.strip_prefix(VALUE)?.strip_suffix(b"\"")?.to_vec()),
        };
        Some(Self { value, expires_at, times_out_at })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_bytesd_bytes_and_legacy_fallback() {
        let expiry = UNIX_EPOCH + Duration::from_secs(1_234_567_890);
        let timeout = UNIX_EPOCH + Duration::from_secs(1_234_567_000);
        for (input, value, expires, times_out) in [
            (&b"plain"[..], Some(&b"plain"[..]), None, None),
            (b"", Some(&b""[..]), None, None),
            (b"{}", Some(&b"{}"[..]), None, None),
            (b"{\"__value_\":\"\"}", Some(&b""[..]), None, None),
            (b"{\"__value_\":\"a\xff\0\"b\"}", Some(&b"a\xff\0\"b"[..]), None, None),
            (b"{\"__expire_\":1234567890}", None, Some(expiry), None),
            (b"{\"__expire_\":1234567890,\"__value_\":\"abc\"}", Some(&b"abc"[..]), Some(expiry), None),
            (b"{\"__expire_\":0000000000\"__value_\":\"abc\"}", Some(&b"abc"[..]), None, None),
            (b"{\"__timeout_\":1234567000}", None, None, Some(timeout)),
            (b"{\"__timeout_\":1234567000,\"__value_\":\"abc\"}", Some(&b"abc"[..]), None, Some(timeout)),
            (b"{\"__expire_\":1234567890,\"__timeout_\":1234567000}", None, Some(expiry), Some(timeout)),
            (
                b"{\"__expire_\":1234567890,\"__timeout_\":1234567000,\"__value_\":\"abc\"}",
                Some(&b"abc"[..]),
                Some(expiry),
                Some(timeout),
            ),
            // A value that looks like the start of an entry is a value.
            (b"{\"__value_\":\"\"__timeout_\":1234567000\"}", Some(&b"\"__timeout_\":1234567000"[..]), None, None),
        ] {
            let entry = Entry::from_bytes(input);
            assert_eq!(entry.value.as_deref(), value, "{input:?}");
            assert_eq!((entry.expires_at, entry.times_out_at), (expires, times_out), "{input:?}");
            // What is read is written the same (but for a time of zero).
            if !input.starts_with(b"{\"") || input.contains(&b'1') {
                assert_eq!(entry.to_bytes(), Entry::from_bytes(&entry.to_bytes()).to_bytes());
            }
        }
        for input in [
            &b"{\"__expire_\":123456789}"[..],
            b"{\"__expire_\":12345678901}",
            b"{\"__expire_\":123456789x}",
            b"{\"__expire_\":0000000000}",
            b"{\"__expire_\":0000000000,\"__value_\":\"x\"}",
            b"{\"__expire_\":1234567890,}",
            b"{\"__value_\":\"x\",\"__expire_\":1234567890}",
            b"{\"__value_\":x}",
            b"{\"__timeout_\":123456700}",
            b"{\"__timeout_\":1234567000,}",
            b"{\"__expire_\":1234567890,\"__timeout_\":1234567000,}",
            b"{\"__timeout_\":1234567000,\"__expire_\":1234567890}",
            b"{\"__expire_\":1234567890\"__timeout_\":1234567000}",
        ] {
            let entry = Entry::from_bytes(input);
            assert_eq!(entry.value.as_deref(), Some(input));
            assert_eq!((entry.expires_at, entry.times_out_at), (None, None));
        }
        let mut entry = Entry { value: Some(b"a\xff\0\"b".to_vec()), expires_at: Some(expiry), times_out_at: None };
        assert_eq!(entry.to_bytes(), b"{\"__expire_\":1234567890,\"__value_\":\"a\xff\0\"b\"}");
        entry.times_out_at = Some(timeout);
        assert_eq!(
            entry.to_bytes(),
            b"{\"__expire_\":1234567890,\"__timeout_\":1234567000,\"__value_\":\"a\xff\0\"b\"}"
        );
        assert_eq!(Entry::default().to_bytes(), b"{}");
        let before_epoch = Some(UNIX_EPOCH - Duration::from_secs(1));
        let before_epoch = Entry { value: None, expires_at: before_epoch, times_out_at: None };
        assert_eq!(before_epoch.to_bytes(), b"{\"__expire_\":0000000000}");
    }

    #[test]
    fn expiry_boundaries_and_value_updates() {
        let now = UNIX_EPOCH + Duration::from_secs(3_000_000_000);
        let mut entry = Entry::default();
        assert!(!entry.is_expired_at(now));
        for seconds in [0, 1, u64::from(u32::MAX), 10_000_000_000, u64::MAX] {
            entry.set_expiry_at(now, Duration::from_secs(seconds), None);
            assert_eq!(entry.is_expired_at(now), seconds == 0);
            // What is written is read back the same.
            entry.set_value(b"v", None);
            let read = Entry::from_bytes(&entry.to_bytes());
            assert_eq!((read.value.as_deref(), read.expires_at), (Some(&b"v"[..]), entry.expires_at), "{seconds}");
            entry.value = None;
            let expiry = entry.expires_at.unwrap();
            assert!(entry.is_expired_at(expiry));
            assert!(!entry.is_expired_at(expiry - Duration::from_nanos(1)));
            entry.set_value(b"", None);
            assert_eq!(entry.value.as_deref(), Some(&b""[..]));
            assert_eq!(entry.expires_at, Some(expiry));
        }
    }

    /// An entry is gone when it has not been written for as long as the
    /// timeout of its last write, or when its expiry comes, whichever is
    /// first.
    #[test]
    fn an_entry_times_out_after_its_last_write() {
        let now = UNIX_EPOCH + Duration::from_secs(3_000_000_000);
        let in_seconds = |seconds| now + Duration::from_secs(seconds);
        let hour = Some(Duration::from_secs(3600));
        let mut entry = Entry::with_value(b"1");
        entry.written(now, hour);
        assert!(!entry.is_expired_at(in_seconds(3599)));
        assert!(entry.is_expired_at(in_seconds(3600)));
        // A write starts the hour again; the time is stored.
        entry.written(in_seconds(3000), hour);
        let mut entry = Entry::from_bytes(&entry.to_bytes());
        assert!(!entry.is_expired_at(in_seconds(6599)));
        assert!(entry.is_expired_at(in_seconds(6600)));
        // Setting the expiry is a write, and the earlier of the two times counts.
        entry.set_expiry_at(in_seconds(6000), Duration::from_secs(60), hour);
        assert!(!entry.is_expired_at(in_seconds(6059)));
        assert!(entry.is_expired_at(in_seconds(6060)));
        entry.set_expiry_at(in_seconds(6000), Duration::from_secs(7200), hour);
        assert!(!entry.is_expired_at(in_seconds(9599)));
        assert!(entry.is_expired_at(in_seconds(9600)));
        // A write without a timeout leaves the expiry alone.
        entry.written(in_seconds(6000), None);
        assert!(!entry.is_expired_at(in_seconds(13_199)));
        assert!(entry.is_expired_at(in_seconds(13_200)));
        // The longest timeout is within what an entry holds.
        entry.written(now, Some(Duration::MAX));
        assert_eq!(Entry::from_bytes(&entry.to_bytes()).times_out_at, entry.times_out_at);
    }
}
