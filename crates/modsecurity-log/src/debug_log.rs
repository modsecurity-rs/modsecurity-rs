//! The debug log.
//!
//! A [`Logger`] has a level and a file, each once it is set, and writes the
//! messages of that level and below to the file, or to a [`DebugLog`] the
//! program gave it. It is written to through `&self`: threads share it.

use std::sync::Arc;

use crate::SharedFile;

/// Takes the messages of a debug log in place of a file: those of the
/// levels that are logged.
pub trait DebugLog: Send + Sync {
    /// Logs `msg` at `level` for the transaction `id` handling `uri`.
    fn write(&self, level: u8, id: &str, uri: &str, msg: &str);
}

/// Where the lines go.
#[derive(Default)]
enum Sink {
    /// Nowhere: no file was set, or it could not be opened.
    #[default]
    None,
    File(Arc<SharedFile>),
    Custom(Box<dyn DebugLog>),
}

/// A debug log.
#[derive(Default)]
pub struct Logger {
    level: Option<u8>,
    file_name: Option<String>,
    sink: Sink,
}

impl Logger {
    /// A debug log whose lines go to `log`, whatever file is set.
    pub fn custom(log: Box<dyn DebugLog>) -> Self {
        Logger { sink: Sink::Custom(log), ..Logger::default() }
    }

    /// The level, when set.
    pub fn level(&self) -> Option<u8> {
        self.level
    }

    pub fn set_level(&mut self, level: u8) {
        self.level = Some(level);
    }

    /// The log file, when set.
    pub fn file(&self) -> Option<&str> {
        self.file_name.as_deref()
    }

    /// Writes to the file `file_name` from now on; to none when it cannot be
    /// opened.
    pub fn set_file(&mut self, file_name: &str) -> Result<(), String> {
        self.file_name = None;
        if matches!(self.sink, Sink::None | Sink::File(_)) {
            // The previous file is released before the new one is opened
            // (it is reopened if it is the same and nothing else holds it).
            self.sink = Sink::None;
            self.sink = Sink::File(SharedFile::open(file_name)?);
        }
        self.file_name = Some(file_name.to_string());
        Ok(())
    }

    /// Whether messages of `level` are logged (what `ms_dbg!`
    /// checks before formatting a message): never without a place to write
    /// them to.
    pub fn enabled(&self, level: u8) -> bool {
        self.level.is_some_and(|l| l >= level) && !matches!(self.sink, Sink::None)
    }

    /// Logs `msg` at `level` for the transaction `id` handling `uri`.
    pub fn write(&self, level: u8, id: &str, uri: &str, msg: &str) {
        if !self.enabled(level) {
            return;
        }
        match &self.sink {
            Sink::None => {}
            // Write errors are ignored.
            Sink::File(file) => drop(file.write(format!("[{}] [{}] [{}] {}\n", id, uri, level, msg).as_bytes())),
            Sink::Custom(log) => log.write(level, id, uri, msg),
        }
    }

    /// Takes the file and the level of `from` where this one has none.
    pub fn merge(&mut self, from: &Logger) -> Result<(), String> {
        if let (Some(file), None) = (from.file(), self.file()) {
            self.set_file(file)?;
        }
        if let (Some(level), None) = (from.level, self.level) {
            self.level = Some(level);
        }
        Ok(())
    }

    /// Takes the file and the level that `later` sets.
    pub fn replace_set(&mut self, later: &Logger) -> Result<(), String> {
        if let Some(file) = later.file() {
            self.set_file(file)?;
        }
        if later.level.is_some() {
            self.level = later.level;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_file_nothing_is_logged() {
        let mut log = Logger::default();
        log.set_level(9);
        assert!(!log.enabled(1));
        // One that cannot be opened is none, and a merge can give another.
        assert!(log.set_file("/nonexistent-dir/debug.log").is_err());
        assert!(!log.enabled(1) && log.file().is_none());
        let mut from = Logger::default();
        from.set_file("/dev/null").unwrap();
        log.merge(&from).unwrap();
        assert!(log.enabled(9) && log.file() == Some("/dev/null"));
    }
}
