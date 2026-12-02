//! Links the system C libraries the optional features bind to directly (no
//! `-sys` crate links them).

fn main() {
    if std::env::var_os("CARGO_FEATURE_LIBXML2").is_some() {
        println!("cargo:rustc-link-lib=xml2");
    }
    if std::env::var_os("CARGO_FEATURE_LIBFUZZY").is_some() {
        println!("cargo:rustc-link-lib=fuzzy");
    }
}
