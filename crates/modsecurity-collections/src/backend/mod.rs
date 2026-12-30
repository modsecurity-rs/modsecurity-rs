//! The storages: in memory, in memory that processes share, and in a file
//! of LMDB or redb.

mod entry;
pub mod in_memory;
pub mod lmdb;
pub mod redb;
pub mod shared_memory;
pub mod sorted_file;
