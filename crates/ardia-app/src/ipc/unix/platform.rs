use crate::ipc::socket::Access;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

pub fn extended_access(_: std::os::raw::c_int) -> Access {
    Access::None
}

pub fn others_can_modify(_: &std::path::Path) -> Access {
    Access::None
}

pub fn clear(_: std::os::raw::c_int) -> bool {
    false
}

pub(crate) fn ignores_ownership(_: std::os::raw::c_int) -> Option<bool> {
    Some(false)
}

pub(crate) fn repair_owned_lock_mode(path: &Path) -> bool {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let fd = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return false;
    }
    let handle = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(handle.as_raw_fd(), &mut info) } != 0 {
        return false;
    }
    if info.st_mode & libc::S_IFMT != libc::S_IFREG || info.st_uid != unsafe { libc::geteuid() } {
        return false;
    }
    let Ok(proc_fd) = std::ffi::CString::new(format!("/proc/self/fd/{}", handle.as_raw_fd()))
    else {
        return false;
    };
    unsafe { libc::chmod(proc_fd.as_ptr(), 0o600) == 0 }
}

pub(crate) fn peer_uid(stream: &UnixStream) -> Option<libc::uid_t> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let got = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    (got == 0).then_some(cred.uid)
}
