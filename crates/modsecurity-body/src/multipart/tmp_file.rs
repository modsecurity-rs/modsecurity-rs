//! The temporary files of uploaded file parts.

use std::fs::File;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use modsecurity_types::{ms_dbg, ms_dbg_opt};

use super::Context;

/// A temporary file holding the content of an uploaded file part. It is
/// shared between the part being built and the transaction
/// ([`Context::keep_tmp_file`]), which keeps it (and the file on disk)
/// alive until the transaction is done.
#[derive(Debug)]
pub struct MultipartPartTmpFile {
    tmp_file_name: String,
    /// The open file; `None` once closed, or when the file could not be
    /// created.
    file: Mutex<Option<File>>,
    /// Whether there is a file on disk whose fate is still open: it was
    /// created, and [`MultipartPartTmpFile::release`] has not handled it.
    on_disk: AtomicBool,
    /// Whether the file stays on disk when the transaction is done
    /// (`SecUploadKeepFiles`). It does not unless this is asked for, so
    /// that a file nobody decided about (an upload that was cut short) is
    /// not left behind.
    keep: AtomicBool,
}

impl MultipartPartTmpFile {
    /// Creates and opens the file in `SecUploadDir`, named after the current
    /// time and the transaction id ([`Context::upload_file_prefix`]).
    pub(super) fn open(cx: &dyn Context) -> Self {
        let mode = cx.uploads().file_mode;
        Self::open_with(cx, |f| {
            use std::os::unix::fs::PermissionsExt;
            if mode == 0 { Ok(()) } else { f.set_permissions(std::fs::Permissions::from_mode(mode)) }
        })
    }

    /// [`Self::open`], giving the file its permissions with `chmod`.
    fn open_with(cx: &dyn Context, chmod: impl FnOnce(&File) -> std::io::Result<()>) -> Self {
        // `<directory>/<time>-<id>-file-<six random characters>`, readable
        // and writable by its owner only.
        let prefix = cx.upload_file_prefix();
        let name_at = prefix.rfind('/').map_or(0, |slash| slash + 1);
        let (directory, name) = prefix.split_at(name_at);
        let created = tempfile::Builder::new()
            .prefix(&format!("{name}-file-"))
            .rand_bytes(6)
            .tempfile_in(if directory.is_empty() { "." } else { directory })
            // The file outlives this handle: `release` decides about it.
            .and_then(|file| file.keep().map_err(|e| e.error));
        let (path, mut file) = match created {
            Ok((file, path)) => {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                (format!("{directory}{name}"), Some(file))
            }
            Err(_) => (format!("{prefix}-file-XXXXXX"), None),
        };
        ms_dbg!(cx, 4, "MultipartPartTmpFile: Create filename= {}", path);
        // Whether there is a file on disk, to delete when done: also when
        // it cannot be given its permissions below.
        let on_disk = file.is_some();

        if let Some(f) = &file
            && chmod(f).is_err()
        {
            // The file is closed and counts as not opened: writing to it
            // fails.
            file = None;
        }

        MultipartPartTmpFile {
            tmp_file_name: path,
            on_disk: AtomicBool::new(on_disk),
            file: Mutex::new(file),
            keep: AtomicBool::new(false),
        }
    }

    /// The name of the file.
    pub fn filename(&self) -> &str {
        &self.tmp_file_name
    }

    /// Leaves the file on disk when the transaction is done.
    pub(super) fn keep(&self) {
        self.keep.store(true, Ordering::Relaxed);
    }

    pub(super) fn is_open(&self) -> bool {
        self.file.lock().map(|f| f.is_some()).unwrap_or(false)
    }

    /// Appends `data` to the file; `false` unless all of it was written.
    pub(super) fn write(&self, data: &[u8]) -> bool {
        let Ok(guard) = self.file.lock() else {
            return false;
        };
        match guard.as_ref() {
            Some(mut f) => f.write_all(data).is_ok(),
            None => false,
        }
    }

    /// Closes the file.
    pub(super) fn close(&self) {
        if let Ok(mut f) = self.file.lock() {
            *f = None;
        }
    }

    /// Deletes the file unless it is to be kept, logging the outcome to the
    /// transaction's debug log. The transaction may call this when it is
    /// done with its temporary files; otherwise the deletion happens
    /// (without the debug messages) when the last reference is dropped.
    pub fn release(&self, cx: Option<&dyn Context>) {
        if !self.on_disk.swap(false, Ordering::Relaxed) || self.keep.load(Ordering::Relaxed) {
            return;
        }
        // make sure it is closed first
        self.close();

        match std::fs::remove_file(&self.tmp_file_name) {
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                ms_dbg_opt!(
                    cx,
                    1,
                    "Multipart: Failed to delete file (part) \"{}\" because {}({})",
                    self.tmp_file_name,
                    errno,
                    modsecurity_compat::errno::strerror(errno)
                );
            }
            Ok(()) => {
                ms_dbg_opt!(cx, 4, "Multipart: file deleted successfully (part) \"{}\"", self.tmp_file_name);
            }
        }
    }
}

impl Drop for MultipartPartTmpFile {
    fn drop(&mut self) {
        self.release(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multipart::{Entries, Flag, Uploads};
    use modsecurity_types::DebugSink;
    use std::path::Path;
    use std::sync::Arc;

    /// A context whose uploads go to a directory.
    struct UploadDir(String);

    impl DebugSink for UploadDir {
        fn debug_enabled(&self, _level: u8) -> bool {
            false
        }
        fn debug(&self, _level: u8, _message: &str) {}
    }

    impl Context for UploadDir {
        fn offset(&self) -> usize {
            0
        }
        fn set(&mut self, _flag: Flag, _value: &[u8], _offset: usize) {}
        fn set_with_len(&mut self, _flag: Flag, _value: &[u8], _offset: usize, _len: usize) {}
        fn add(&mut self, _entries: Entries, _key: &[u8], _value: &[u8], _offset: usize) {}
        fn add_with_len(&mut self, _entries: Entries, _key: &[u8], _value: &[u8], _offset: usize, _len: usize) {}
        fn uploads(&self) -> Uploads {
            Uploads::default()
        }
        fn upload_file_prefix(&self) -> String {
            self.0.clone()
        }
        fn keep_tmp_file(&mut self, _file: Arc<MultipartPartTmpFile>) {}
    }

    /// A file that was created but could not be given its permissions
    /// (`SecUploadFileMode`) is not written to, and is deleted when the
    /// transaction is done, like any other. (It was left on disk.)
    #[test]
    fn a_file_without_its_permissions_is_deleted() {
        let dir = std::env::temp_dir().join(format!("msrs-tmp-file-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cx = UploadDir(dir.join("upload").to_str().unwrap().to_string());

        let denied = MultipartPartTmpFile::open_with(&cx, |_| Err(std::io::ErrorKind::PermissionDenied.into()));
        assert!(!denied.is_open());
        assert!(!denied.write(b"data"));
        let path = denied.filename().to_string();
        assert!(Path::new(&path).exists());
        denied.release(None);
        assert!(!Path::new(&path).exists());

        let allowed = MultipartPartTmpFile::open_with(&cx, |_| Ok(()));
        assert!(allowed.write(b"data"));
        let path = allowed.filename().to_string();
        // `<prefix>-file-` and six random characters, for its owner only.
        let random = path.strip_prefix(&format!("{}-file-", cx.0)).expect("the prefix");
        assert!(random.len() == 6 && random.bytes().all(|c| c.is_ascii_alphanumeric()), "{random}");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        drop(allowed);
        assert!(!Path::new(&path).exists());

        std::fs::remove_dir(&dir).unwrap();
    }
}
