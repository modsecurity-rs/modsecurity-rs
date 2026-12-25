//! The debug log.
//!
//! A [`DebugLog`] has a level and a file, each once it is set, and writes
//! the messages of that level and below to the file, or to the
//! [`DebugLogOutput`] of the program. It is written to through `&self`: threads share it.

use std::sync::Arc;

use crate::SharedFile;

/// Takes the messages of a debug log in place of a file: those of the
/// levels that are logged.
pub trait DebugLogOutput: Send + Sync {
    /// Writes `msg`, of `level`, about the request `id` of `uri`.
    fn write(&self, level: u8, id: &str, uri: &str, msg: &str);
}

/// Where the messages go.
#[derive(Default)]
enum Output {
    /// Nowhere: no file was set, or it could not be opened.
    #[default]
    None,
    File(Arc<SharedFile>),
    Program(Box<dyn DebugLogOutput>),
}

/// A debug log.
#[derive(Default)]
pub struct DebugLog {
    level: Option<u8>,
    file_name: Option<String>,
    output: Output,
}

impl DebugLog {
    /// A debug log that writes to `output`, whatever file is set.
    pub fn to(output: Box<dyn DebugLogOutput>) -> Self {
        DebugLog { output: Output::Program(output), ..DebugLog::default() }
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
        if matches!(self.output, Output::None | Output::File(_)) {
            // The previous file is released before the new one is opened
            // (it is reopened if it is the same and nothing else holds it).
            self.output = Output::None;
            self.output = Output::File(SharedFile::open(file_name)?);
        }
        self.file_name = Some(file_name.to_string());
        Ok(())
    }

    /// Whether messages of `level` are logged (what `debug_log!`
    /// checks before formatting a message): never without a place to write
    /// them to.
    pub fn enabled(&self, level: u8) -> bool {
        self.level.is_some_and(|l| l >= level) && !matches!(self.output, Output::None)
    }

    /// Writes `msg`, of `level`, about the request `id` of `uri`.
    pub fn write(&self, level: u8, id: &str, uri: &str, msg: &str) {
        if !self.enabled(level) {
            return;
        }
        match &self.output {
            Output::None => {}
            // Write errors are ignored.
            Output::File(file) => drop(file.append(format!("[{}] [{}] [{}] {}\n", id, uri, level, msg).as_bytes())),
            Output::Program(output) => output.write(level, id, uri, msg),
        }
    }

    /// Takes the file and the level of `from` where this one has none.
    pub fn merge_unset(&mut self, from: &DebugLog) -> Result<(), String> {
        if let (Some(file), None) = (from.file(), self.file()) {
            self.set_file(file)?;
        }
        if let (Some(level), None) = (from.level, self.level) {
            self.level = Some(level);
        }
        Ok(())
    }

    /// Takes the file and the level that `later` sets.
    pub fn replace_set(&mut self, later: &DebugLog) -> Result<(), String> {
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
        let mut log = DebugLog::default();
        log.set_level(9);
        assert!(!log.enabled(1));
        // One that cannot be opened is none, and a merge can give another.
        assert!(log.set_file("/nonexistent-dir/debug.log").is_err());
        assert!(!log.enabled(1) && log.file().is_none());
        let mut from = DebugLog::default();
        from.set_file("/dev/null").unwrap();
        log.merge_unset(&from).unwrap();
        assert!(log.enabled(9) && log.file() == Some("/dev/null"));
    }
}
