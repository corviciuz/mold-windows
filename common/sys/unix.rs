use std::ffi::{CStr, CString, OsStr, c_char, c_void};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use memmap2::{MmapMut, MmapOptions};

pub type FileId = (u64, u64);

pub enum FileMapping {
    ReadWrite(MmapMut),
}

impl FileMapping {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::ReadWrite(m) => m,
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::ReadWrite(m) => m,
        }
    }

    pub fn len(&self) -> usize {
        self.as_slice().len()
    }
}

pub fn open_for_read(path: &Path) -> io::Result<(File, u64)> {
    let file = File::open(path)?;
    let md = file.metadata()?;
    Ok((file, md.len()))
}

pub fn open_for_rw(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).truncate(true).open(path)
}

pub fn map_file_copy(file: &File, len: usize) -> io::Result<FileMapping> {
    let map = unsafe { MmapOptions::new().len(len).map_copy(file)? };
    Ok(FileMapping::ReadWrite(map))
}

pub fn map_file_read_only(file: &File, len: usize) -> io::Result<&'static [u8]> {
    let map = unsafe { MmapOptions::new().len(len).map(file)? };
    #[cfg(target_os = "macos")]
    let _ = map.advise(memmap2::Advice::Random);
    Ok(crate::mem::leak(map))
}

pub fn map_file_rw(file: &File, len: usize) -> io::Result<FileMapping> {
    let map = unsafe { MmapOptions::new().len(len).map_mut(file)? };
    Ok(FileMapping::ReadWrite(map))
}

pub fn map_file_rw_growable(file: &File, len: usize) -> io::Result<FileMapping> {
    let map = unsafe { MmapOptions::new().len(len * 2).map_mut(file) }
        .or_else(|_| unsafe { MmapMut::map_mut(file) })?;
    Ok(FileMapping::ReadWrite(map))
}

pub fn file_id(file: &File, _path: &Path) -> io::Result<FileId> {
    let md = file.metadata()?;
    Ok((md.dev(), md.ino()))
}

pub fn path_file_id(path: &Path) -> io::Result<FileId> {
    let md = std::fs::metadata(path)?;
    Ok((md.dev(), md.ino()))
}

pub fn replace_file(tmp: &Path, dest: &Path) -> io::Result<()> {
    // If an output file already exists, open it and then remove it.
    // This is the fastest way to unlink a file, as it does not make the
    // system immediately release disk blocks occupied by the file.
    // The descriptor is kept until the process exits.
    if let Ok(old) = File::open(dest) {
        let _ = std::fs::remove_file(dest);
        std::mem::forget(old);
    }
    std::fs::rename(tmp, dest)
}

pub fn to_long_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

pub fn find_file(dir: &Path, name: &OsStr) -> Option<PathBuf> {
    let candidate = dir.join(name);
    candidate.is_file().then_some(candidate)
}

pub fn alloc_zeroed_pages(bufsize: usize) -> io::Result<*mut u8> {
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            bufsize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
            -1,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    Ok(ptr.cast())
}

/// # Safety
///
/// `ptr` must have been returned by [`alloc_zeroed_pages`] with `bufsize`.
pub unsafe fn free_pages(ptr: *mut u8, bufsize: usize) {
    let _ = unsafe { libc::munmap(ptr.cast(), bufsize) };
}

pub fn process_cpu_times() -> (f64, f64) {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut usage) };
    let to_secs = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1_000_000.0;
    (to_secs(usage.ru_utime), to_secs(usage.ru_stime))
}

pub fn exit_immediate(status: i32) -> ! {
    // SAFETY: `_exit` terminates the process immediately without running destructors.
    unsafe { libc::_exit(status) }
}

pub struct DynamicLibrary {
    handle: *mut c_void,
}

unsafe impl Send for DynamicLibrary {}
unsafe impl Sync for DynamicLibrary {}

impl DynamicLibrary {
    pub fn open(path: &Path) -> Result<Self, String> {
        let c_path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|e| format!("invalid library path: {e}"))?;
        let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            let err = unsafe { libc::dlerror() };
            let msg = if err.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(err) }.to_string_lossy().into_owned()
            };
            return Err(msg);
        }
        Ok(Self { handle })
    }

    pub fn symbol(&self, name: &CStr) -> Option<*mut c_void> {
        let sym = unsafe { libc::dlsym(self.handle, name.as_ptr()) };
        (!sym.is_null()).then_some(sym)
    }

    pub fn last_error() -> String {
        let err = unsafe { libc::dlerror() };
        if err.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(err) }.to_string_lossy().into_owned()
        }
    }
}

pub fn os_str_to_cstring(s: &OsStr) -> Result<CString, std::ffi::NulError> {
    CString::new(s.as_encoded_bytes())
}

pub fn raw_c_char_ptr(s: &CStr) -> *const c_char {
    s.as_ptr()
}
