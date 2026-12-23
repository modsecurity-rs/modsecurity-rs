//! The databases of a build without the `maxmind` feature: none can be
//! opened.

use crate::Context;

/// An open geolocation database: there is none in this build.
#[derive(Debug)]
pub enum GeoDb {}

impl GeoDb {
    /// Fails: no library reads it.
    pub fn open(file_path: &str) -> Result<GeoDb, String> {
        Err(format!("Can't open:  {}. Support enabled for:.", file_path))
    }

    pub fn lookup(&self, _target: &[u8], _cx: &mut dyn Context) -> bool {
        match *self {}
    }
}
