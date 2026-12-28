use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{Access, extended_access, others_can_modify, platform};
use crate::plugins::os_fs::{FileLock, TryLock};
use platform::{ignores_ownership, repair_owned_lock_mode};

const MAX_SOCKET_PATH: usize = 100;
pub(super) fn only_owner_can_connect(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.file_type().is_socket()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o777 == 0o600
    })
}

pub(super) fn identity(path: &Path) -> Option<(u64, u64)> {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|meta| meta.file_type().is_socket())
        .map(|meta| (meta.dev(), meta.ino()))
}

pub fn lock_path(socket: &Path) -> PathBuf {
    let mut name = socket.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

fn only_owner_can_read(lock: &std::fs::File) -> bool {
    let fd = lock.as_raw_fd();
    if unsafe { libc::fchmod(fd, 0o600) } != 0 {
        return false;
    }
    if extended_access(fd) != Access::None
        && (!platform::clear(fd) || extended_access(fd) != Access::None)
    {
        return false;
    }
    lock.metadata().is_ok_and(|meta| {
        meta.file_type().is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o7777 == 0o600
    })
}

fn open_lock_file(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

pub(super) fn take_lock(socket: &Path) -> io::Result<FileLock> {
    let path = lock_path(socket);
    let lock = match open_lock_file(&path) {
        Ok(lock) => Ok(lock),
        Err(problem)
            if problem.kind() == io::ErrorKind::PermissionDenied
                && repair_owned_lock_mode(&path) =>
        {
            open_lock_file(&path)
        }
        Err(problem) => Err(problem),
    }
    .map_err(|problem| {
        io::Error::new(
            problem.kind(),
            format!("Couldn't open the socket's lock file ({problem})."),
        )
    })?;
    if !only_owner_can_read(&lock) {
        ardia_telemetry::counts::count("cli_socket_lock_refusals");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The socket's lock file isn't yours alone, so Ardia won't serve this data folder.",
        ));
    }
    match FileLock::try_acquire(lock) {
        TryLock::Held(lock) => Ok(lock),
        TryLock::Busy(_) | TryLock::Failed(_) => {
            ardia_telemetry::counts::count("cli_socket_lock_refusals");
            Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "Another Ardia is serving this data folder.",
            ))
        }
    }
}

pub(super) fn claim(path: &Path) -> io::Result<(UnixListener, FileLock)> {
    if path.as_os_str().len() > MAX_SOCKET_PATH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the data folder's path is too long for a control socket",
        ));
    }
    let lock = take_lock(path)?;
    claim_locked(path).map(|listener| (listener, lock))
}

fn claim_locked(path: &Path) -> io::Result<UnixListener> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "something that isn't a control socket has the socket's name, so it stays",
            ));
        }
        let stale = Some((meta.dev(), meta.ino()));
        if UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another Ardia already answers on this control socket",
            ));
        }
        if identity(path) != stale {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the control socket changed while Ardia checked it, so it stays",
            ));
        }
        std::fs::remove_file(path)?;
    }
    bind_privately(path)
}

fn bind_privately(path: &Path) -> io::Result<UnixListener> {
    use std::os::unix::fs::DirBuilderExt;
    static STAGED: AtomicUsize = AtomicUsize::new(0);
    let mut staging = PathBuf::new();
    for attempt in 0..8 {
        let tag = (std::process::id() as usize)
            .wrapping_mul(31)
            .wrapping_add(STAGED.fetch_add(1, Ordering::Relaxed))
            & 0xff_ffff;
        staging = path.with_file_name(format!(".acs{tag:06x}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&staging) {
            Ok(()) => break,
            Err(problem) if problem.kind() == io::ErrorKind::AlreadyExists && attempt < 7 => {
                continue;
            }
            Err(problem) => return Err(problem),
        }
    }
    let inner = staging.join("s");
    let placed = UnixListener::bind(&inner).and_then(|listener| {
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&inner, path)?;
        Ok(listener)
    });
    if placed.is_err() {
        let _ = std::fs::remove_file(&inner);
    }
    let _ = std::fs::remove_dir(&staging);
    placed
}

fn writable_by_others(mode: u32) -> bool {
    mode & 0o022 != 0
}

pub fn folder_problem(dir: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    let shown = dir.display();
    let Ok(name) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return Some(format!("The data folder {shown} isn't a real folder."));
    };
    let fd = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        return Some(match error.raw_os_error() {
            Some(libc::ELOOP | libc::ENOTDIR) => {
                format!("The data folder {shown} isn't a real folder.")
            }
            _ => format!("Couldn't read the data folder {shown} ({error})."),
        });
    }
    let folder = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    let file = std::fs::File::from(folder);
    let Ok(meta) = file.metadata() else {
        return Some(format!("Couldn't read the data folder {shown}."));
    };
    if !meta.is_dir() {
        return Some(format!("The data folder {shown} isn't a real folder."));
    }
    if meta.uid() != unsafe { libc::geteuid() } {
        return Some(format!("The data folder {shown} belongs to another user."));
    }
    if writable_by_others(meta.mode()) {
        return Some(format!("Others can write to the data folder {shown}."));
    }
    let fd = file.as_raw_fd();
    match ignores_ownership(fd) {
        None => {
            return Some(format!(
                "Couldn't read the disk the data folder {shown} is on."
            ));
        }
        Some(true) => {
            ardia_telemetry::counts::count("cli_socket_open_folders_refused");
            return Some(format!(
                "The data folder {shown} is on a disk that ignores ownership, so anyone could use the socket there."
            ));
        }
        Some(false) => {}
    }
    match extended_access(fd) {
        Access::None | Access::DenyOnly => None,
        Access::AllowsOthers => {
            ardia_telemetry::counts::count("cli_socket_open_folders_refused");
            Some(format!(
                "The data folder {shown} has an access list that lets someone else in."
            ))
        }
        Access::Unknown => Some(format!(
            "Couldn't read the data folder {shown}'s access list."
        )),
    }
}

pub fn ancestor_problem(dir: &Path) -> Option<String> {
    let Ok(real) = std::fs::canonicalize(dir) else {
        return Some(format!(
            "Couldn't tell where the data folder {} is.",
            dir.display()
        ));
    };
    let me = unsafe { libc::geteuid() };
    for ancestor in real.ancestors().skip(1) {
        let shown = ancestor.display();
        let Ok(meta) = std::fs::symlink_metadata(ancestor) else {
            return Some(format!("Couldn't read {shown}."));
        };
        if !meta.file_type().is_dir() {
            return Some(format!(
                "{shown}, which holds the data folder, isn't a real folder."
            ));
        }
        if meta.uid() != 0 && meta.uid() != me {
            return Some(format!(
                "{shown}, which holds the data folder, belongs to another user, who could swap it."
            ));
        }
        if writable_by_others(meta.mode()) && meta.mode() & 0o1000 == 0 {
            return Some(format!(
                "Others can write to {shown}, which holds the data folder, so they could swap it."
            ));
        }
        match others_can_modify(ancestor) {
            Access::None | Access::DenyOnly => {}
            Access::AllowsOthers => {
                ardia_telemetry::counts::count("cli_socket_open_folders_refused");
                return Some(format!(
                    "{shown}, which holds the data folder, has an access list that lets someone else change it."
                ));
            }
            Access::Unknown => {
                return Some(format!(
                    "Couldn't read the access list of {shown}, which holds the data folder."
                ));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_data_dir(dir: &tempfile::TempDir) -> PathBuf {
        let folder = std::fs::canonicalize(dir.path())
            .expect("real")
            .join("data");
        crate::test_folders::create_dir_all(&folder).expect("folder");
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).expect("private");
        folder
    }

    #[test]
    fn repair_owned_lock_mode_repairs_mode_000_regular_file_and_rejects_non_regular() {
        let dir = crate::test_folders::tempdir().expect("dir");
        let folder = private_data_dir(&dir);

        let lock = folder.join("ArdiaControl.sock.lock");
        std::fs::write(&lock, b"").expect("lock");
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable");
        assert!(repair_owned_lock_mode(&lock));
        assert_eq!(
            std::fs::symlink_metadata(&lock).expect("lock").mode() & 0o7777,
            0o600
        );

        let target = folder.join("target");
        std::fs::write(&target, b"").expect("target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable target");
        let link = folder.join("linked.lock");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(!repair_owned_lock_mode(&link));
        assert_eq!(
            std::fs::symlink_metadata(&target).expect("target").mode() & 0o7777,
            0o000
        );
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
            .expect("restore target");

        let subdir = folder.join("subdir.lock");
        crate::test_folders::create_dir_all(&subdir).expect("subdir");
        std::fs::set_permissions(&subdir, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable subdir");
        let repaired_dir = repair_owned_lock_mode(&subdir);
        let dir_mode = std::fs::symlink_metadata(&subdir).expect("subdir").mode() & 0o7777;
        std::fs::set_permissions(&subdir, std::fs::Permissions::from_mode(0o700))
            .expect("restore subdir");
        assert!(!repaired_dir);
        assert_eq!(dir_mode, 0o000);

        assert!(!repair_owned_lock_mode(&folder.join("missing.lock")));
    }

    #[test]
    fn take_lock_recovers_mode_000_owned_lock_and_refuses_symlinked_lock() {
        let dir = crate::test_folders::tempdir().expect("dir");
        let folder = private_data_dir(&dir);
        let socket = folder.join("ArdiaControl.sock");
        let lock = lock_path(&socket);

        std::fs::write(&lock, b"").expect("lock");
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable");
        let held = take_lock(&socket).expect("mode-000 owned lock recovers");
        assert_eq!(
            std::fs::symlink_metadata(&lock).expect("lock").mode() & 0o7777,
            0o600
        );
        drop(held);

        std::fs::remove_file(&lock).expect("remove lock");
        let target = folder.join("elsewhere");
        std::fs::write(&target, b"").expect("target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable target");
        std::os::unix::fs::symlink(&target, &lock).expect("symlink");
        let refused = take_lock(&socket);
        let target_mode = std::fs::symlink_metadata(&target).expect("target").mode() & 0o7777;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
            .expect("restore target");
        assert!(refused.is_err(), "symlinked lock must not be followed");
        assert_eq!(target_mode, 0o000);
    }
}
