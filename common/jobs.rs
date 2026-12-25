//! Limits the number of concurrent mold processes.

// Many build systems attempt to invoke as many linker processes as there
// are cores, based on the assumption that the linker is single-threaded.
// However, since mold is multi-threaded, such build systems' behavior is
// not beneficial and just increases the overall peak memory usage.
// On machines with limited memory, this could lead to an out-of-memory
// error.
//
// This file implements a feature that limits the number of concurrent
// mold processes to just 1 for each user. It is intended to be used as
// `MOLD_JOBS=1 ninja` or `MOLD_JOBS=1 make -j$(nproc)`.

#[cfg(not(windows))]
use std::ffi::CStr;
#[cfg(not(windows))]
use std::fs::{File, OpenOptions};
#[cfg(not(windows))]
use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};
#[cfg(not(windows))]
use std::sync::Mutex;

#[cfg(not(windows))]
static LOCK_FILE: Mutex<Option<File>> = Mutex::new(None);

#[cfg(not(windows))]
pub fn acquire_global_lock() {
    if std::env::var_os("MOLD_JOBS").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }

    // Like other XDG variables, an empty XDG_RUNTIME_DIR counts as unset.
    let path = if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        std::path::PathBuf::from(dir).join("mold-lock")
    } else {
        // SAFETY: getpwuid returns either null or a pointer to process-global
        // storage. We copy the name before making another libc call.
        let name = unsafe {
            let pwd = libc::getpwuid(libc::getuid());
            if pwd.is_null() || (*pwd).pw_name.is_null() {
                return;
            }
            CStr::from_ptr((*pwd).pw_name).to_bytes().to_vec()
        };
        let name = String::from_utf8_lossy(&name);
        std::path::PathBuf::from(format!("/tmp/mold-lock-{name}"))
    };
    let Ok(file) =
        OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(path)
    else {
        return;
    };
    // SAFETY: file owns a valid descriptor. Keep lockf for compatibility with
    // other mold processes; flock uses a different locking protocol.
    if unsafe { libc::lockf(file.as_raw_fd(), libc::F_LOCK, 0) } == -1 {
        return;
    }
    *LOCK_FILE.lock().unwrap() = Some(file);
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::Mutex;

    type Handle = *mut c_void;
    const INFINITE: u32 = u32::MAX;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_ABANDONED: u32 = 0x80;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateMutexW(attrs: *mut c_void, initial_owner: i32, name: *const u16) -> Handle;
        fn WaitForSingleObject(handle: Handle, millis: u32) -> u32;
        fn ReleaseMutex(handle: Handle) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    struct MutexHandle(Handle);
    unsafe impl Send for MutexHandle {}

    static LOCK_MUTEX: Mutex<Option<MutexHandle>> = Mutex::new(None);

    pub fn acquire() {
        if LOCK_MUTEX.lock().unwrap().is_some() {
            return;
        }
        let user = std::env::var_os("USERNAME").unwrap_or_default();
        let mut name: Vec<u16> =
            "Local\\mold-global-lock-".encode_utf16().collect();
        // Replace '\' so the user name cannot create extra object namespaces.
        for u in user.encode_wide() {
            name.push(if u == b'\\' as u16 { b'_' as u16 } else { u });
        }
        name.push(0);
        // SAFETY: name is NUL-terminated; WaitForSingleObject serializes callers
        // and handles abandoned mutexes if a previous mold process crashed.
        let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
        if handle.is_null() {
            return;
        }
        let wait = unsafe { WaitForSingleObject(handle, INFINITE) };
        if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
            unsafe { CloseHandle(handle) };
            return;
        }
        *LOCK_MUTEX.lock().unwrap() = Some(MutexHandle(handle));
    }

    pub fn release() {
        if let Some(MutexHandle(handle)) = LOCK_MUTEX.lock().unwrap().take() {
            unsafe {
                ReleaseMutex(handle);
                CloseHandle(handle);
            }
        }
    }
}

#[cfg(windows)]
pub fn acquire_global_lock() {
    if std::env::var_os("MOLD_JOBS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        win::acquire();
    }
}

#[cfg(not(windows))]
pub fn release_global_lock() {
    drop(LOCK_FILE.lock().unwrap().take());
}

#[cfg(windows)]
pub fn release_global_lock() {
    win::release();
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn global_lock_acquire_and_release() {
        win::acquire();
        win::acquire();
        win::release();
    }
}
