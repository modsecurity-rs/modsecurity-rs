//! The records of a transaction in the persistent collections.

use std::ops::{Index, IndexMut};

use modsecurity_seclang::values::Persistent;

use crate::collection::Record;

/// The record of a transaction in each persistent collection:
/// `records[Persistent::Ip]`.
pub struct Records<'a>([Record<'a>; Persistent::ALL.len()]);

impl<'a> Records<'a> {
    /// The records that `record` gives.
    pub fn new(record: impl Fn(Persistent) -> Record<'a>) -> Self {
        Records(Persistent::ALL.map(record))
    }
}

impl<'a> Index<Persistent> for Records<'a> {
    type Output = Record<'a>;

    fn index(&self, collection: Persistent) -> &Record<'a> {
        &self.0[collection as usize]
    }
}

impl IndexMut<Persistent> for Records<'_> {
    fn index_mut(&mut self, collection: Persistent) -> &mut Self::Output {
        &mut self.0[collection as usize]
    }
}
