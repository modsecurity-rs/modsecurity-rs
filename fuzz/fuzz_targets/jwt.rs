//! JSON Web Tokens and their keys: `modsecurity_fuzz::jwt`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| modsecurity_fuzz::jwt::run(data));
