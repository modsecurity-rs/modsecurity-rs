//! The storages: in memory, and in a file of LMDB or redb.

mod entry;
pub mod in_memory;
pub mod lmdb;
pub mod redb;
pub mod sorted_file;
