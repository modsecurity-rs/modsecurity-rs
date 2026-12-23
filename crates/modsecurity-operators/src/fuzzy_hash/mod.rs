//! The `@fuzzyHash` operator: matches when the ssdeep hash of the input is
//! similar enough to one of the hashes listed in a file. Without the
//! `ssdeep` feature it cannot be built (see `build`).

mod operator;
mod ssdeep;

pub(crate) use self::operator::FuzzyHash;
