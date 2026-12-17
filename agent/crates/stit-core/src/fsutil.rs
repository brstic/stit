//! Crash safe file replacement: temporary file in the same directory, fsync,
//! rename, fsync of the directory.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Creates `dir` (and parents) with owner-only permissions where supported.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

fn temp_path(dir: &Path, name: &str) -> io::Result<PathBuf> {
    let id = crate::id::new_id().map_err(|e| io::Error::other(e.to_string()))?;
    Ok(dir.join(format!(".{name}.{id}.tmp")))
}

/// Atomically replaces `dir/name` with `data`. After a crash at any point the
/// file holds either the old or the new content, never a mixture.
pub fn atomic_write(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    create_private_dir(dir)?;
    let tmp = temp_path(dir, name)?;
    let result = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, dir.join(name))?;
        // Persist the rename itself. Directories cannot be opened for sync on
        // every platform; failing to do so does not invalidate the content.
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
