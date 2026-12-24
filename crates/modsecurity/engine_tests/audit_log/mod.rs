//! The audit log of a transaction.

#[cfg(feature = "audit-log-encryption")]
mod encryption;
mod entries;
mod https;
