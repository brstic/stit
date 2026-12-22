//! `stit-sandbox log`: writes what it reads to a file that never takes more
//! than its limit. The older half is in `<file>.1`. Started by `run --log`.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub struct LogFile {
    path: PathBuf,
    file: File,
    /// Bytes in the current file, and how many it may have.
    len: u64,
    half: u64,
}

impl LogFile {
    pub fn open(path: &Path, max_bytes: u64) -> io::Result<Self> {
        let file = open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        Ok(Self {
            path: path.to_path_buf(),
            file,
            len: meta.len(),
            half: (max_bytes / 2).max(1),
        })
    }

    pub fn write(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            if self.len >= self.half {
                let mut old = self.path.clone().into_os_string();
                old.push(".1");
                std::fs::rename(&self.path, old)?;
                self.file = open(&self.path)?;
                self.len = 0;
            }
            let room = usize::try_from(self.half - self.len).unwrap_or(usize::MAX);
            let n = self.file.write(&data[..data.len().min(room)])?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.len += n as u64;
            data = &data[n..];
        }
        Ok(())
    }

    /// Until the last writer is gone. What cannot be written is dropped: a
    /// full disk must not stop the workload.
    pub fn follow(&mut self, mut from: impl Read) -> io::Result<()> {
        let mut buf = [0; 16 << 10];
        loop {
            match from.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    let _ = self.write(&buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

fn open(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    o.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_files_never_exceed_the_limit_and_end_with_the_newest() {
        let dir = std::env::temp_dir().join(format!("stit-logfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.log");
        let old = dir.join("w.log.1");
        let size = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
        let mut text = Vec::new();
        for i in 0..500 {
            text.extend(format!("line {i}\n").into_bytes());
        }
        // Opened again half way, as after a restart.
        let (a, b) = text.split_at(text.len() / 2);
        for part in [a, b] {
            let mut l = LogFile::open(&path, 1000).unwrap();
            for chunk in part.chunks(77) {
                l.follow(chunk).unwrap();
                assert!(size(&path) + size(&old) <= 1000);
            }
        }
        let mut kept = std::fs::read(&old).unwrap();
        kept.extend(std::fs::read(&path).unwrap());
        assert!(kept.len() > 500 && text.ends_with(&kept));
        #[cfg(unix)]
        {
            let link = dir.join("link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(LogFile::open(&link, 1000).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
