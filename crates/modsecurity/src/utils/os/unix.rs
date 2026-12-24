//! Linux and the other Unix systems.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{DirBuilder, File, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use rustix::fs::{FlockOperation, fcntl_lock};
use rustix::io::retry_on_intr;

pub use modsecurity_native::posix::word_expansion;

/// The bytes of a string of the system.
pub fn bytes(s: &OsStr) -> &[u8] {
    s.as_bytes()
}

/// The environment variable `name` of the process.
pub fn env_var(name: &[u8]) -> Option<Vec<u8>> {
    std::env::var_os(OsStr::from_bytes(name)).map(|value| value.as_bytes().to_vec())
}

/// What makes a directory with the permissions `mode`.
pub fn dir_builder(mode: u32) -> DirBuilder {
    let mut builder = DirBuilder::new();
    builder.mode(mode);
    builder
}

/// What opens a file with the permissions `mode` when it makes one.
pub fn open_options(mode: u32) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.mode(mode);
    options
}

/// Whether `name` is still the path of `file`.
pub fn is_file_at(file: &File, name: &str) -> bool {
    match (file.metadata(), std::fs::metadata(name)) {
        (Ok(open), Ok(at_path)) => open.dev() == at_path.dev() && open.ino() == at_path.ino(),
        _ => false,
    }
}

/// An exclusive `fcntl` lock on a whole file, released on drop. A wait
/// that a signal interrupts is started again; other errors are ignored
/// (the record is written without the lock).
pub struct FileLock<'f>(&'f File);

impl<'f> FileLock<'f> {
    pub fn exclusive(file: &'f File) -> Self {
        let _ = retry_on_intr(|| fcntl_lock(file, FlockOperation::LockExclusive));
        FileLock(file)
    }
}

impl Drop for FileLock<'_> {
    fn drop(&mut self) {
        let _ = fcntl_lock(self.0, FlockOperation::Unlock);
    }
}

/// The machine name: the `uname` node name.
pub fn machine_name() -> String {
    String::from_utf8_lossy(rustix::system::uname().nodename().to_bytes()).into_owned()
}

/// The hardware address of the first interface with an IPv4 address
/// whose hardware address does not start with three zero bytes, as
/// `xx:xx:xx:xx:xx:xx`, or an empty string.
///
/// The interfaces are taken from `getifaddrs`, in the order it gives
/// them. Those with an IPv4 address are the ones the `SIOCGIFCONF`
/// ioctl lists, in the same order.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn mac_address() -> String {
    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return String::new();
    };
    let addrs: Vec<_> = addrs.collect();
    let hardware = |name: &str| {
        addrs.iter().filter(|a| a.interface_name == name).find_map(|a| a.address.as_ref()?.as_link_addr()?.addr())
    };
    addrs
        .iter()
        .filter(|a| a.address.as_ref().is_some_and(|ad| ad.as_sockaddr_in().is_some()))
        .filter_map(|a| hardware(&a.interface_name))
        .find(|d| d[..3] != [0, 0, 0])
        .map(|d| format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", d[0], d[1], d[2], d[3], d[4], d[5]))
        .unwrap_or_default()
}

/// The MAC address on the other platforms: none is looked up, and
/// the string is empty.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn mac_address() -> String {
    String::new()
}

/// Runs `file` with `arg`, as `posix_spawn` would: the path is
/// not searched in `PATH`, stdin and stderr are inherited and stdout
/// is captured. The program gets the environment of the process plus
/// `envs`, what `setenv` actions set in the transaction. Returns what
/// the program printed, whatever its exit status (a program that prints
/// its verdict and is then killed has given it).
pub fn run_program(file: &str, arg: &[u8], envs: &BTreeMap<Vec<u8>, Vec<u8>>) -> std::io::Result<Vec<u8>> {
    // The path is used as it is; `std::process` would search PATH
    // for a bare name, so make such a path explicitly relative.
    let program = if file.contains('/') { file.to_string() } else { format!("./{}", file) };
    // What the system cannot take as an environment entry is left out.
    let passable = |(name, value): &(&Vec<u8>, &Vec<u8>)| {
        !name.is_empty() && !name.contains(&b'=') && !name.contains(&0) && !value.contains(&0)
    };
    let envs = envs.iter().filter(passable).map(|(n, v)| (OsStr::from_bytes(n), OsStr::from_bytes(v)));

    let output = Command::new(program)
        .arg0(file)
        .arg(OsStr::from_bytes(arg))
        .envs(envs)
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .output()?;
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_address_format() {
        let mac = mac_address();
        if !mac.is_empty() {
            // `xx:xx:xx:xx:xx:xx`
            assert_eq!(mac.len(), 17);
            assert_eq!(mac.matches(':').count(), 5);
        }
    }
}
