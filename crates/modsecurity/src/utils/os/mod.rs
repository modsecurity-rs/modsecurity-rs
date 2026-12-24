//! What the engine asks of the system that `std` does not have for every
//! one: the same functions for Unix and for the others.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(not(unix))]
mod other;
#[cfg(not(unix))]
pub use other::*;
