//! The C library functions the engine's tests compare its Rust code with
//! (the `testing` feature, enabled by the engine's dev-dependency only).

use std::ffi::{CStr, CString, c_char, c_int, c_void};

/// `strftime(fmt, localtime_r(t))` in the C locale.
pub fn strftime_local(t: i64, fmt: &str) -> String {
    let tt = t as libc::time_t;
    let cfmt = CString::new(fmt).expect("a format without NUL");
    let mut buf = [0u8; 256];
    // SAFETY: tm is a plain C struct that localtime_r fills; buf is
    // writable for its length and the format is NUL terminated.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&tt, &mut tm);
        let n = libc::strftime(buf.as_mut_ptr() as *mut c_char, buf.len(), cfmt.as_ptr(), &tm);
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
}

/// `localtime_r(t).tm_mon` (0 for January).
pub fn localtime_month(t: i64) -> i32 {
    let tt = t as libc::time_t;
    // SAFETY: as in `strftime_local`.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&tt, &mut tm);
        tm.tm_mon
    }
}

/// `strerror(errnum)`.
pub fn strerror(errnum: i32) -> String {
    // SAFETY: strerror returns a NUL terminated string; the comparison
    // only needs it until it is copied.
    unsafe { CStr::from_ptr(libc::strerror(errnum)) }.to_string_lossy().into_owned()
}

// `inet_pton` is part of the C library but not exposed by `libc`.
unsafe extern "C" {
    fn inet_pton(af: c_int, src: *const c_char, dst: *mut c_void) -> c_int;
}

/// `inet_pton(af, src)`: the address bytes (4 for `AF_INET`, 16 for
/// `AF_INET6`), or `None` when it rejects `src`.
pub fn c_inet_pton(af: c_int, src: &[u8]) -> Option<Vec<u8>> {
    let c = CString::new(src).ok()?;
    let mut dst = [0u8; 16];
    // SAFETY: `c` is NUL terminated and `dst` has room for either family.
    let ok = unsafe { inet_pton(af, c.as_ptr(), dst.as_mut_ptr().cast()) > 0 };
    ok.then(|| dst[..if af == libc::AF_INET { 4 } else { 16 }].to_vec())
}

/// `strtol(s, NULL, base)`.
pub fn c_strtol(s: &[u8], base: c_int) -> Option<i64> {
    let c = CString::new(s).ok()?;
    // SAFETY: `c` is NUL terminated; a null end pointer is allowed.
    Some(unsafe { libc::strtol(c.as_ptr(), std::ptr::null_mut(), base) })
}

#[cfg(feature = "libfuzzy")]
mod libfuzzy {
    use std::ffi::c_char;

    // libfuzzy (fuzzy.h)
    unsafe extern "C" {
        pub fn fuzzy_hash_buf(buf: *const u8, buf_len: u32, result: *mut c_char) -> i32;
        pub fn fuzzy_compare(sig1: *const c_char, sig2: *const c_char) -> i32;
    }
}

/// libfuzzy's `fuzzy_hash_buf`: the ssdeep hash of `buf` (at most 4 GB),
/// `None` when it fails.
#[cfg(feature = "libfuzzy")]
pub fn fuzzy_hash_buf(buf: &[u8]) -> Option<Vec<u8>> {
    let len = u32::try_from(buf.len()).ok()?;
    // FUZZY_MAX_RESULT: 2 * SPAMSUM_LENGTH + 20.
    let mut result = [0 as c_char; 2 * 64 + 20];
    // SAFETY: `buf` is readable for `len` bytes and `result` has room for
    // FUZZY_MAX_RESULT bytes, as fuzzy_hash_buf requires.
    let rc = unsafe { libfuzzy::fuzzy_hash_buf(buf.as_ptr(), len, result.as_mut_ptr()) };
    // SAFETY: on success fuzzy_hash_buf NUL terminates its result within the
    // buffer.
    (rc == 0).then(|| unsafe { CStr::from_ptr(result.as_ptr()) }.to_bytes().to_vec())
}

/// libfuzzy's `fuzzy_compare` of two hashes (without NUL bytes): 0 to 100,
/// -1 when one cannot be read.
#[cfg(feature = "libfuzzy")]
pub fn fuzzy_compare(sig1: &[u8], sig2: &[u8]) -> i32 {
    let (sig1, sig2) = (CString::new(sig1).expect("no NUL"), CString::new(sig2).expect("no NUL"));
    // SAFETY: both arguments are NUL terminated strings.
    unsafe { libfuzzy::fuzzy_compare(sig1.as_ptr(), sig2.as_ptr()) }
}

/// `words` words of the file `path` (made if it is not there, of zeros),
/// mapped for as long as the process runs: the processes of a test that
/// map one file share its memory.
pub fn shared_words(path: &std::path::Path, words: usize) -> &'static [std::sync::atomic::AtomicU32] {
    use std::os::fd::AsRawFd;
    let bytes = words * size_of::<u32>();
    let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path);
    let file = file.expect("a file to map");
    file.set_len(bytes as u64).expect("a file of that size");
    let access = libc::PROT_READ | libc::PROT_WRITE;
    // SAFETY: a new mapping, of a file of that length.
    let p = unsafe { libc::mmap(std::ptr::null_mut(), bytes, access, libc::MAP_SHARED, file.as_raw_fd(), 0) };
    assert_ne!(p, libc::MAP_FAILED, "mmap");
    // SAFETY: the mapping has that many words, is aligned to a page, is
    // never unmapped, and is only used as atomics, here and elsewhere.
    unsafe { std::slice::from_raw_parts(p.cast(), words) }
}
