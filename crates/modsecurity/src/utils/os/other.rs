//! A system that is not Unix: WebAssembly (`wasm32-wasip1`). There is one
//! process and one thread, no permissions, and no program to run.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{DirBuilder, File, OpenOptions};

/// There is no shell: the words are one name.
pub fn word_expansion(words: &str) -> Vec<String> {
    vec![words.to_string()]
}

pub fn bytes(s: &OsStr) -> &[u8] {
    s.as_encoded_bytes()
}

pub fn env_var(name: &[u8]) -> Option<Vec<u8>> {
    std::env::var_os(str::from_utf8(name).ok()?).map(|value| bytes(&value).to_vec())
}

pub fn dir_builder(_mode: u32) -> DirBuilder {
    DirBuilder::new()
}

pub fn open_options(_mode: u32) -> OpenOptions {
    OpenOptions::new()
}

/// Nothing renames a log file here.
pub fn is_file_at(_file: &File, _name: &str) -> bool {
    true
}

/// No other process writes to a file.
pub struct FileLock;

impl FileLock {
    pub fn exclusive(_file: &File) -> Self {
        FileLock
    }
}

pub fn machine_name() -> String {
    String::new()
}

pub fn mac_address() -> String {
    String::new()
}

pub fn run_program(_file: &str, _arg: &[u8], _envs: &BTreeMap<Vec<u8>, Vec<u8>>) -> std::io::Result<Vec<u8>> {
    Err(std::io::ErrorKind::Unsupported.into())
}
