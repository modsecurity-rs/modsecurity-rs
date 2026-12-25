//! Logs: a debug log with levels, and the files logs are written to.
//!
//! - [`DebugSink`]: the debug log as the code that writes to it sees it,
//!   and the [`debug_log`] macro, which formats a message only when its level
//!   is logged;
//! - `DebugLog` (feature `file`): a debug log, which writes to a file or to
//!   a `DebugLogOutput` of the program;
//! - `SharedFile` (feature `file`): a file that threads and processes
//!   append whole records to, and that follows a rotation.

#![forbid(unsafe_code)]

#[cfg(feature = "file")]
mod debug_log;
#[cfg(feature = "file")]
mod shared_file;

#[cfg(feature = "file")]
pub use debug_log::{DebugLog, DebugLogOutput};
#[cfg(feature = "file")]
pub use shared_file::SharedFile;

/// Something that takes debug log messages: a transaction, or one of the
/// contexts that stand for it.
pub trait DebugSink {
    /// Whether the debug log takes messages of `level`.
    fn debug_enabled(&self, level: u8) -> bool;

    /// Writes `message` to the debug log.
    fn debug(&self, level: u8, message: &str);
}

impl<T: DebugSink + ?Sized> DebugSink for &T {
    fn debug_enabled(&self, level: u8) -> bool {
        (**self).debug_enabled(level)
    }

    fn debug(&self, level: u8, message: &str) {
        (**self).debug(level, message);
    }
}

impl<T: DebugSink + ?Sized> DebugSink for &mut T {
    fn debug_enabled(&self, level: u8) -> bool {
        (**self).debug_enabled(level)
    }

    fn debug(&self, level: u8, message: &str) {
        (**self).debug(level, message);
    }
}

/// Writes to the debug log of a [`DebugSink`] (given by value or by
/// reference): the message is only formatted when the debug level is high
/// enough.
#[macro_export]
macro_rules! debug_log {
    ($sink:expr, $lvl:expr, $($arg:tt)*) => {{
        if $crate::DebugSink::debug_enabled(&$sink, $lvl) {
            $crate::DebugSink::debug(&$sink, $lvl, &format!($($arg)*));
        }
    }};
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::DebugSink;

    struct Lines {
        level: u8,
        lines: RefCell<Vec<String>>,
    }

    impl DebugSink for Lines {
        fn debug_enabled(&self, level: u8) -> bool {
            level <= self.level
        }

        fn debug(&self, level: u8, message: &str) {
            self.lines.borrow_mut().push(format!("[{level}] {message}"));
        }
    }

    /// A trait with the sink as its supertrait, as the contexts are.
    trait Context: DebugSink {}
    impl Context for Lines {}

    #[test]
    fn formats_only_what_is_logged() {
        let mut sink = Lines { level: 4, lines: RefCell::default() };
        let formatted = RefCell::new(0);
        let text = |s: &str| {
            *formatted.borrow_mut() += 1;
            s.to_string()
        };
        crate::debug_log!(sink, 4, "by value {}", text("a"));
        crate::debug_log!(sink, 5, "too detailed {}", text("b"));
        {
            let by_ref: &mut dyn Context = &mut sink;
            crate::debug_log!(by_ref, 1, "through a context {}", text("c"));
        }
        assert_eq!(*sink.lines.borrow(), ["[4] by value a", "[1] through a context c"]);
        assert_eq!(*formatted.borrow(), 2);
    }
}
