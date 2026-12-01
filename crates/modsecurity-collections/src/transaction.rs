//! Transaction-owned variables (`TX`).
//!
//! TX has no persistence or expiry actions. Mutation requires the owning
//! transaction; reads borrow bytes without locks or cleanup side effects.
//! The compatibility container and its initial reserve retain the observable
//! ordering used by macro expansion and rule targets.

use modsecurity_compat::unordered_multimap::UnorderedMultimap;
use modsecurity_native::regex::Regex;
use modsecurity_types::KeyExclusions;
use modsecurity_types::variable_value::VariableValue;

pub struct TransactionVariables {
    values: UnorderedMultimap<Vec<u8>>,
}

impl Default for TransactionVariables {
    fn default() -> Self {
        Self { values: UnorderedMultimap::with_reserve(1000) }
    }
}

impl TransactionVariables {
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.values.find(key).map(|(_, value)| value.as_slice())
    }

    /// Sets the value of `key`, the only one it has. A key that is there
    /// already, in any case, keeps its spelling and its position.
    pub fn set(&mut self, key: &[u8], value: Vec<u8>) {
        if let Some(stored) = self.values.find_mut(key) {
            *stored = value;
        } else {
            self.values.insert(key.to_vec(), value);
        }
    }

    pub fn remove(&mut self, key: &[u8]) {
        self.values.erase(key);
    }

    /// Appends the values of every key, or of `key` when it is not empty,
    /// last first (in reverse container order), as the persistent
    /// collections do.
    pub fn resolve_multi_matches(&self, key: &[u8], out: &mut Vec<VariableValue>, exclusions: &KeyExclusions) {
        let start = out.len();
        if key.is_empty() {
            for (key, value) in self.values.iter() {
                if !exclusions.excludes(key) {
                    out.push(VariableValue::with_collection(b"TX", key, value));
                }
            }
        } else if !exclusions.excludes(key)
            && let Some(value) = self.get(key)
        {
            // A keyed resolution reports the requested spelling, whereas
            // whole-collection and regex resolutions use the stored spelling.
            out.push(VariableValue::with_collection(b"TX", key, value));
        }
        out[start..].reverse();
    }

    /// Appends the values whose key matches `regex`, last first.
    pub fn resolve_regex(&self, regex: &Regex, out: &mut Vec<VariableValue>, exclusions: &KeyExclusions) {
        let start = out.len();
        for (key, value) in self.values.iter() {
            if regex.is_match(key) && !exclusions.excludes(key) {
                out.push(VariableValue::with_collection(b"TX", key, value));
            }
        }
        out[start..].reverse();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_binary_and_case_insensitive_values() {
        let mut tx = TransactionVariables::default();
        assert_eq!(tx.get(b"name"), None);
        tx.set(b"Name", b"\xff\0value".to_vec());
        assert_eq!(tx.get(b"NAME"), Some(&b"\xff\0value"[..]));
        tx.set(b"name", Vec::new());
        assert_eq!(tx.get(b"NAME"), Some(&b""[..]));
        let mut out = Vec::new();
        tx.resolve_multi_matches(b"", &mut out, &KeyExclusions::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].key_with_collection(), b"TX:Name");
        tx.remove(b"nAmE");
        assert_eq!(tx.get(b"Name"), None);
        tx.set(b"", b"empty key".to_vec());
        assert_eq!(tx.get(b""), Some(&b"empty key"[..]));
    }
}
