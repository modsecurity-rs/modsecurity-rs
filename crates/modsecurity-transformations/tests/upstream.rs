//! The test vectors of the original project
//! (`test/test-cases/secrules-language-tests/transformations/*.json`), run
//! on this crate alone.
//!
//! The engine's `unit_tests` runner runs them too, through the `t:` action
//! of a rule; this test runs them without the engine, so that a change in
//! the crate is checked by the crate's own tests.

use std::collections::BTreeSet;
use std::path::Path;

use modsecurity_compat::json::{JsonValue, parse_tree};
use modsecurity_transformations::{Buffers, Context, Transformation};

/// Transformations without vectors upstream: the crate's unit tests cover
/// them (`simple_kinds` in `lib.rs`; `digest.rs` for `t:sha256`, which
/// upstream does not have).
const WITHOUT_VECTORS: &[Transformation] = &[Transformation::None, Transformation::Sha256, Transformation::UpperCase];

/// The vectors of a transformation that is not one of this crate's
/// (libmodsecurity does not have it either).
const NOT_HERE: &str = "phpArgsNames";

#[test]
fn upstream_vectors() {
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test/test-cases/secrules-language-tests/transformations");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();

    // Kept from one vector to the next, as the engine keeps it.
    let mut buffers = Buffers::default();
    let mut covered = BTreeSet::new();
    let mut failures = Vec::new();
    let mut count = 0;
    for path in &files {
        let file = path.file_name().unwrap().to_string_lossy();
        let data = std::fs::read(path).unwrap();
        let Ok(JsonValue::Array(vectors)) = parse_tree(&data) else {
            panic!("{file}: not an array of test cases");
        };
        for (i, vector) in vectors.iter().enumerate() {
            assert_eq!(text(vector, "type"), b"tfn", "{file} #{i}");
            let name = String::from_utf8(text(vector, "name")).unwrap();
            if name == NOT_HERE {
                continue;
            }
            // The suite's own spelling of `cmdLine`.
            let rule_name = if name == "cmd_line" { "cmdLine" } else { &name };
            let t = Transformation::from_name(rule_name).unwrap_or_else(|| panic!("{file} #{i}: no t:{name}"));
            covered.insert(t.name());
            count += 1;

            let mut value = bytes(vector, "input");
            let expected = bytes(vector, "output");
            t.apply(&mut value, &mut buffers, &Context::default());
            if value != expected {
                failures.push(format!(
                    "{file} #{i}: t:{name} of \"{}\"\n  expected \"{}\"\n       got \"{}\"",
                    bytes(vector, "input").escape_ascii(),
                    expected.escape_ascii(),
                    value.escape_ascii()
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{} of {count} vectors fail:\n{}", failures.len(), failures.join("\n"));

    // Every transformation is checked here or by the unit tests, and the
    // list of those without vectors is not out of date.
    for &t in Transformation::ALL {
        let has_vectors = covered.contains(t.name());
        assert_ne!(has_vectors, WITHOUT_VECTORS.contains(&t), "t:{}", t.name());
    }
    assert!(count > 300, "only {count} vectors");
}

/// The string `key` of a test case, up to its first NUL byte (the
/// original runner reads it as a C string).
fn text(vector: &JsonValue, key: &str) -> Vec<u8> {
    let value = vector.get(key).and_then(JsonValue::as_str).unwrap_or_default();
    value.split(|&c| c == 0).next().unwrap_or_default().to_vec()
}

/// The bytes the string `key` stands for: [`text`] with its `\xHH` and
/// `\uHHHH` escapes replaced (as `json2bin` of the original runner does,
/// and the engine's runner in `src/bin/common`).
fn bytes(vector: &JsonValue, key: &str) -> Vec<u8> {
    let mut s = text(vector, key);
    // Each pass finds the first escape and replaces all its occurrences;
    // the \x escapes are processed first, then the \u ones.
    for (prefix, len) in [(b'x', 2usize), (b'u', 4usize)] {
        loop {
            let found = s
                .windows(2 + len)
                .find(|w| w[0] == b'\\' && w[1] == prefix && w[2..].iter().all(u8::is_ascii_alphanumeric));
            let Some(escape) = found.map(<[u8]>::to_vec) else {
                break;
            };
            // The leading hex digits of the group, as sscanf("%x") reads
            // them (0 when there are none); the byte is the low 8 bits.
            let digits: Vec<u8> = escape[2..].iter().copied().take_while(u8::is_ascii_hexdigit).collect();
            let byte =
                std::str::from_utf8(&digits).ok().and_then(|d| u32::from_str_radix(d, 16).ok()).unwrap_or(0) as u8;
            let mut out = Vec::with_capacity(s.len());
            let mut j = 0;
            while j < s.len() {
                if s[j..].starts_with(&escape) {
                    out.push(byte);
                    j += escape.len();
                } else {
                    out.push(s[j]);
                    j += 1;
                }
            }
            s = out;
        }
    }
    s
}
