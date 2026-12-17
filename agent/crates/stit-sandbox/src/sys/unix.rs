//! POSIX helpers shared by every unix target.
#![allow(unsafe_code)]

use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd};

/// Effective user and group id of this process.
pub fn effective_ids() -> (u32, u32) {
    // SAFETY: geteuid/getegid take no arguments, cannot fail and touch no memory.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

/// Result of [`exec_probe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecResult {
    /// `execve` succeeded; the new program was killed immediately.
    Executed,
    /// `execve` failed with this errno.
    Failed(i32),
    /// The attempt could not be made (pipe or fork failed) with this errno.
    NotAttempted(i32),
}

fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Creates a pipe whose both ends are close-on-exec.
fn cloexec_pipe() -> io::Result<(File, libc::c_int)> {
    let mut fds: [libc::c_int; 2] = [-1, -1];
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `fds` is a valid, writable array of two c_int.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: `fds` is a valid, writable array of two c_int.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in fds {
            // SAFETY: `fd` was just returned by pipe(2) and is owned by us.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
    }
    // SAFETY: fds[0] is a freshly created descriptor that nothing else owns;
    // File takes over closing it.
    let read_end = unsafe { File::from_raw_fd(fds[0]) };
    Ok((read_end, fds[1]))
}

/// Attempts `execve(path, [path], [])` in a forked child and reports whether
/// the kernel allowed it.
///
/// The child holds the write end of a close-on-exec pipe: a failed `execve`
/// writes its errno there, a successful one closes the pipe, which the parent
/// sees as end-of-file and answers with `SIGKILL`. The probed program gets no
/// arguments, an empty environment and `stdio` (normally `/dev/null`, opened
/// before the sandbox was applied) as its standard streams.
pub fn exec_probe(path: &CStr, stdio: Option<BorrowedFd<'_>>) -> ExecResult {
    let (mut read_end, write_fd) = match cloexec_pipe() {
        Ok(p) => p,
        Err(e) => return ExecResult::NotAttempted(e.raw_os_error().unwrap_or(0)),
    };
    // Everything the child needs is prepared before fork: after it, only
    // async-signal-safe calls are made.
    let argv = [path.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null::<libc::c_char>()];
    let stdio_fd = stdio.map(|f| f.as_raw_fd());

    // SAFETY: fork(2) has no memory-safety preconditions. The child branch
    // below restricts itself to async-signal-safe functions (dup2, close,
    // execve, write, _exit) and never returns into Rust code that could
    // allocate or take locks.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let e = last_errno();
        // SAFETY: write_fd is the pipe's write end, owned by this function.
        unsafe { libc::close(write_fd) };
        return ExecResult::NotAttempted(e);
    }
    if pid == 0 {
        // SAFETY: child process. All descriptors are valid in the child (they
        // were inherited), `argv`/`envp` are NULL-terminated arrays of valid
        // C strings that outlive the call, and the errno buffer is a local.
        unsafe {
            match stdio_fd {
                Some(fd) => {
                    libc::dup2(fd, 0);
                    libc::dup2(fd, 1);
                    libc::dup2(fd, 2);
                }
                None => {
                    libc::close(0);
                    libc::close(1);
                    libc::close(2);
                }
            }
            libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
            let errno = last_errno().to_ne_bytes();
            libc::write(write_fd, errno.as_ptr().cast(), errno.len());
            libc::_exit(127);
        }
    }

    // Parent.
    // SAFETY: write_fd is owned by this function and not used afterwards; it
    // must be closed so that end-of-file can be observed.
    unsafe { libc::close(write_fd) };
    let mut buf = [0u8; 4];
    let mut got = 0;
    while got < buf.len() {
        match read_end.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let result = match got {
        0 => {
            // SAFETY: `pid` is our own, not yet reaped child.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            ExecResult::Executed
        }
        4 => ExecResult::Failed(i32::from_ne_bytes(buf)),
        _ => ExecResult::NotAttempted(libc::EIO),
    };
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `status` is a valid out pointer; `pid` is our child.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc >= 0 || last_errno() != libc::EINTR {
            break;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;

    fn devnull() -> File {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap()
    }

    #[test]
    fn exec_of_a_real_program_is_reported_and_reaped() {
        let _serial = crate::testdata::fork_lock();
        let null = devnull();
        let sh = CString::new("/bin/sh").unwrap();
        assert_eq!(exec_probe(&sh, Some(null.as_fd())), ExecResult::Executed);
        // Also without a stdio descriptor.
        assert_eq!(exec_probe(&sh, None), ExecResult::Executed);
    }

    #[test]
    fn missing_program_reports_enoent() {
        let _serial = crate::testdata::fork_lock();
        let null = devnull();
        let p = CString::new("/nonexistent/stit/probe").unwrap();
        assert_eq!(
            exec_probe(&p, Some(null.as_fd())),
            ExecResult::Failed(libc::ENOENT)
        );
    }

    #[test]
    fn non_executable_file_reports_eacces() {
        let _serial = crate::testdata::fork_lock();
        let dir = std::env::temp_dir().join(format!("stit-exec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("plain");
        std::fs::write(&file, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let p = CString::new(file.to_str().unwrap()).unwrap();
        let null = devnull();
        assert_eq!(
            exec_probe(&p, Some(null.as_fd())),
            ExecResult::Failed(libc::EACCES)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ids_are_stable() {
        assert_eq!(effective_ids(), effective_ids());
    }
}
