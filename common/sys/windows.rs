use std::ffi::{CStr, c_void};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

type Handle = *mut c_void;
type Dword = u32;
type Bool = i32;

const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

const GENERIC_READ: Dword = 0x8000_0000;
pub const GENERIC_WRITE: Dword = 0x4000_0000;
pub const DELETE: Dword = 0x0001_0000;
pub const OUTPUT_ACCESS_MODE: Dword = GENERIC_READ | GENERIC_WRITE | DELETE;
const FILE_SHARE_READ: Dword = 0x0000_0001;
const FILE_SHARE_WRITE: Dword = 0x0000_0002;
const FILE_SHARE_DELETE: Dword = 0x0000_0004;
const OPEN_EXISTING: Dword = 3;
const FILE_ATTRIBUTE_READONLY: Dword = 0x0000_0001;
const FILE_ATTRIBUTE_NORMAL: Dword = 0x0000_0080;
const INVALID_FILE_ATTRIBUTES: Dword = u32::MAX;
const FILE_DISPOSITION_INFO: Dword = 4;

#[repr(C)]
struct FileDispositionInfo {
    delete_file: u8,
}

const PAGE_READONLY: Dword = 0x0000_0002;
const PAGE_READWRITE: Dword = 0x0000_0004;
const PAGE_WRITECOPY: Dword = 0x0000_0008;
const FILE_MAP_READ: Dword = 0x0000_0004;
const FILE_MAP_ALL_ACCESS: Dword = 0x000F_001F;
const FILE_MAP_COPY: Dword = 0x0000_0001;

const MEM_COMMIT: Dword = 0x0000_1000;
const MEM_RESERVE: Dword = 0x0000_2000;
const MEM_RELEASE: Dword = 0x0000_8000;

const MOVEFILE_REPLACE_EXISTING: Dword = 0x0000_0001;
const MOVEFILE_WRITE_THROUGH: Dword = 0x0000_0008;

#[repr(C)]
#[derive(Default)]
struct FileTime {
    low: Dword,
    high: Dword,
}

#[repr(C)]
#[derive(Default)]
struct ByHandleFileInformation {
    file_attributes: Dword,
    creation_time: FileTime,
    last_access_time: FileTime,
    last_write_time: FileTime,
    volume_serial_number: Dword,
    file_size_high: Dword,
    file_size_low: Dword,
    number_of_links: Dword,
    file_index_high: Dword,
    file_index_low: Dword,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        file_name: *const u16,
        desired_access: Dword,
        share_mode: Dword,
        security_attributes: *mut c_void,
        creation_disposition: Dword,
        flags_and_attributes: Dword,
        template_file: Handle,
    ) -> Handle;
    fn CreateFileMappingW(
        file: Handle,
        attributes: *mut c_void,
        protect: Dword,
        max_size_high: Dword,
        max_size_low: Dword,
        name: *const u16,
    ) -> Handle;
    fn MapViewOfFile(
        file_mapping_object: Handle,
        desired_access: Dword,
        file_offset_high: Dword,
        file_offset_low: Dword,
        number_of_bytes_to_map: usize,
    ) -> *mut c_void;
    fn UnmapViewOfFile(base_address: *const c_void) -> Bool;
    fn CloseHandle(object: Handle) -> Bool;
    fn GetFileSizeEx(file: Handle, file_size: *mut i64) -> Bool;
    fn GetFileInformationByHandle(
        file: Handle,
        file_information: *mut ByHandleFileInformation,
    ) -> Bool;
    fn SetFileInformationByHandle(
        file: Handle,
        file_information_class: Dword,
        file_information: *const c_void,
        buffer_size: Dword,
    ) -> Bool;
    fn GetFileAttributesW(file_name: *const u16) -> Dword;
    fn SetFileAttributesW(file_name: *const u16, file_attributes: Dword) -> Bool;
    fn MoveFileExW(existing_file_name: *const u16, new_file_name: *const u16, flags: Dword)
    -> Bool;
    fn VirtualAlloc(
        address: *mut c_void,
        size: usize,
        allocation_type: Dword,
        protect: Dword,
    ) -> *mut c_void;
    fn VirtualFree(address: *mut c_void, size: usize, free_type: Dword) -> Bool;
    fn GetCurrentProcess() -> Handle;
    fn TerminateProcess(process: Handle, exit_code: Dword) -> Bool;
    fn GetProcessTimes(
        process: Handle,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> Bool;
    fn LoadLibraryExW(
        lib_file_name: *const u16,
        file: Handle,
        flags: Dword,
    ) -> Handle;
    fn GetProcAddress(module: Handle, proc_name: *const i8) -> *mut c_void;
}

const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: Dword = 0x0000_0100;
const LOAD_LIBRARY_SEARCH_DEFAULT_DIRS: Dword = 0x0000_1000;

/// Unique file identity `(volume_serial, file_index_high, file_index_low)`.
pub type FileId = (u32, u32, u32);

/// Memory-mapped view backed by `CreateFileMappingW` + `MapViewOfFile`.
pub struct FileMapping {
    ptr: *mut u8,
    len: usize,
    mapping: Handle,
}

// SAFETY: the mapped view is either process-private copy-on-write or exclusively
// owned by `OutputFile` until closed.
unsafe impl Send for FileMapping {}
unsafe impl Sync for FileMapping {}

impl FileMapping {
    pub fn as_slice(&self) -> &[u8] {
        if self.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.len == 0 {
            &mut []
        } else {
            unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }
}

impl Drop for FileMapping {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { UnmapViewOfFile(self.ptr.cast()) };
        }
        if !self.mapping.is_null() {
            unsafe { CloseHandle(self.mapping) };
        }
    }
}

/// Converts a Windows path to an extended-length `\\?\` path when it nears `MAX_PATH`.
pub fn to_long_path(path: &Path) -> PathBuf {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.starts_with(br"\\?\") || raw.starts_with(br"\\.\") {
        return path.to_path_buf();
    }
    if path.is_absolute() && path.as_os_str().encode_wide().count() < 248 {
        return path.to_path_buf();
    }
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    if abs.as_os_str().encode_wide().count() < 248 {
        return path.to_path_buf();
    }
    let abs_str = abs.as_os_str().to_string_lossy();
    if abs_str.starts_with(r"\\?\") {
        abs
    } else if let Some(unc) = abs_str.strip_prefix(r"\\") {
        PathBuf::from(format!(r"\\?\UNC\{unc}"))
    } else {
        PathBuf::from(format!(r"\\?\{abs_str}"))
    }
}

fn to_wide_nul(path: &Path) -> Vec<u16> {
    let long = to_long_path(path);
    long.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

pub fn open_for_read(path: &Path) -> io::Result<(File, u64)> {
    let wide = to_wide_nul(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is an owned Win32 file handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let mut size = 0i64;
    if unsafe { GetFileSizeEx(handle, &raw mut size) } == 0 {
        let md = file.metadata()?;
        return Ok((file, md.len()));
    }
    Ok((file, size as u64))
}

pub fn open_for_rw(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(to_long_path(path))
}

fn map_view(file: &File, len: usize, protect: Dword, access: Dword) -> io::Result<FileMapping> {
    if len == 0 {
        return Ok(FileMapping { ptr: std::ptr::null_mut(), len: 0, mapping: std::ptr::null_mut() });
    }
    let handle = file.as_raw_handle().cast();
    let max_high = ((len as u64) >> 32) as Dword;
    let max_low = (len as u64 & 0xFFFF_FFFF) as Dword;
    let mapping = unsafe {
        CreateFileMappingW(handle, std::ptr::null_mut(), protect, max_high, max_low, std::ptr::null())
    };
    if mapping.is_null() {
        return Err(io::Error::last_os_error());
    }
    let ptr = unsafe { MapViewOfFile(mapping, access, 0, 0, len) };
    if ptr.is_null() {
        let err = io::Error::last_os_error();
        unsafe { CloseHandle(mapping) };
        return Err(err);
    }
    Ok(FileMapping { ptr: ptr.cast(), len, mapping })
}

/// Marks or unmarks an open file handle (opened with `DELETE` access) for
/// deletion when all handles and mappings close. Used on temporary outputs so
/// `TerminateProcess` deletes them without unmapping views under live threads.
pub fn set_delete_disposition(file: &File, delete: bool) -> io::Result<()> {
    let info = FileDispositionInfo { delete_file: u8::from(delete) };
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle().cast(),
            FILE_DISPOSITION_INFO,
            (&raw const info).cast(),
            size_of::<FileDispositionInfo>() as Dword,
        )
    };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Removes a temporary output file using an extended-length path, clearing
/// `FILE_ATTRIBUTE_READONLY` if needed. Does not unmap active views.
pub fn remove_tmp_file(path: &Path) {
    let long = to_long_path(path);
    if std::fs::remove_file(&long).is_ok() {
        return;
    }
    let wide = to_wide_nul(&long);
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
        unsafe { SetFileAttributesW(wide.as_ptr(), attrs & !FILE_ATTRIBUTE_READONLY) };
        let _ = std::fs::remove_file(&long);
    }
}

pub fn map_file_copy(file: &File, len: usize) -> io::Result<FileMapping> {
    map_view(file, len, PAGE_WRITECOPY, FILE_MAP_COPY)
}

/// Maps a read-only view and closes the section handle immediately so large
/// links don't exhaust open handle limits; the view stays valid until exit.
pub fn map_file_read_only(file: &File, len: usize) -> io::Result<&'static [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    let handle = file.as_raw_handle().cast();
    let mapping = unsafe {
        CreateFileMappingW(handle, std::ptr::null_mut(), PAGE_READONLY, 0, 0, std::ptr::null())
    };
    if mapping.is_null() {
        return Err(io::Error::last_os_error());
    }
    let ptr = unsafe { MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, len) };
    let err = if ptr.is_null() { Some(io::Error::last_os_error()) } else { None };
    unsafe { CloseHandle(mapping) };
    if let Some(e) = err {
        return Err(e);
    }
    Ok(unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) })
}

pub fn map_file_rw(file: &File, len: usize) -> io::Result<FileMapping> {
    map_view(file, len, PAGE_READWRITE, FILE_MAP_ALL_ACCESS)
}

// On Windows, CreateFileMappingW with a size larger than the file grows it
// on disk immediately; OutputFile::extend remaps when the file grows.
pub fn map_file_rw_growable(file: &File, len: usize) -> io::Result<FileMapping> {
    map_file_rw(file, len)
}

pub fn file_id(file: &File, _path: &Path) -> io::Result<FileId> {
    let mut info = ByHandleFileInformation::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((info.volume_serial_number, info.file_index_high, info.file_index_low))
}

pub fn path_file_id(path: &Path) -> io::Result<FileId> {
    let (file, _) = open_for_read(path)?;
    file_id(&file, path)
}

pub fn replace_file(tmp: &Path, dest: &Path) -> io::Result<()> {
    let tmp_w = to_wide_nul(tmp);
    let dest_w = to_wide_nul(dest);

    if unsafe {
        MoveFileExW(
            tmp_w.as_ptr(),
            dest_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } != 0
    {
        return Ok(());
    }

    let err = io::Error::last_os_error();
    let attrs = unsafe { GetFileAttributesW(dest_w.as_ptr()) };
    let had_readonly = attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0;
    if had_readonly {
        unsafe { SetFileAttributesW(dest_w.as_ptr(), attrs & !FILE_ATTRIBUTE_READONLY) };
        if unsafe {
            MoveFileExW(
                tmp_w.as_ptr(),
                dest_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } != 0
        {
            return Ok(());
        }
    }

    // If an in-use executable/DLL prevents direct replacement, rename it aside
    // before moving the new output into place. Preserve the original extension.
    let base_name = dest.file_name().unwrap_or_default();
    let stale_prefix = format!("{}.mold-old-", base_name.to_string_lossy());
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()).or(Some(Path::new(".")))
        && let Ok(entries) = std::fs::read_dir(parent)
    {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(&stale_prefix) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let mut backup_name = base_name.to_os_string();
    backup_name.push(format!(".mold-old-{}", std::process::id()));
    let backup = dest.with_file_name(backup_name);
    let backup_w = to_wide_nul(&backup);
    if unsafe { MoveFileExW(dest_w.as_ptr(), backup_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) } != 0 {
        if unsafe {
            MoveFileExW(
                tmp_w.as_ptr(),
                dest_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } != 0
        {
            let _ = std::fs::remove_file(&backup);
            return Ok(());
        }
        // Restore original `dest` if moving `tmp` into place failed after backup.
        unsafe { MoveFileExW(backup_w.as_ptr(), dest_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
    }
    if had_readonly {
        unsafe { SetFileAttributesW(dest_w.as_ptr(), attrs) };
    }
    Err(err)
}

pub fn alloc_zeroed_pages(bufsize: usize) -> io::Result<*mut u8> {
    if bufsize == 0 {
        return Ok(std::ptr::NonNull::dangling().as_ptr());
    }
    let ptr = unsafe { VirtualAlloc(std::ptr::null_mut(), bufsize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
    if ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(ptr.cast())
}

/// # Safety
///
/// `ptr` must have been returned by [`alloc_zeroed_pages`].
pub unsafe fn free_pages(ptr: *mut u8, bufsize: usize) {
    if bufsize != 0 && !ptr.is_null() {
        unsafe { VirtualFree(ptr.cast(), 0, MEM_RELEASE) };
    }
}

pub fn process_cpu_times() -> (f64, f64) {
    let mut creation = FileTime::default();
    let mut exit = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        );
    }
    let to_secs = |time: FileTime| {
        let ticks = (u64::from(time.high) << 32) | u64::from(time.low);
        ticks as f64 / 10_000_000.0
    };
    (to_secs(user), to_secs(kernel))
}

pub fn exit_immediate(status: i32) -> ! {
    // SAFETY: TerminateProcess ends the process without running atexit/TLS destructors,
    // matching libc::_exit on Unix. Callers flush stdout/stderr beforehand.
    unsafe {
        TerminateProcess(GetCurrentProcess(), status as u32);
    }
    std::process::exit(status)
}

pub struct DynamicLibrary {
    handle: Handle,
}

unsafe impl Send for DynamicLibrary {}
unsafe impl Sync for DynamicLibrary {}

impl DynamicLibrary {
    pub fn open(path: &Path) -> Result<Self, String> {
        let resolved = if !path.is_absolute() && path.components().count() == 1 {
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
                .filter(|dir| dir.is_absolute())
                .map(|dir| dir.join(path))
                .find(|cand| cand.is_file())
                .unwrap_or_else(|| path.to_path_buf())
        } else {
            path.to_path_buf()
        };
        let wide = to_wide_nul(&resolved);
        // Never search the working directory for dependencies; DLL_LOAD_DIR
        // requires an absolute path on Windows.
        let flags = if resolved.is_absolute() {
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
        } else {
            LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
        };
        let handle = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), flags) };
        if handle.is_null() {
            return Err(io::Error::last_os_error().to_string());
        }
        Ok(Self { handle })
    }

    pub fn symbol(&self, name: &CStr) -> Option<*mut c_void> {
        let sym = unsafe { GetProcAddress(self.handle, name.as_ptr()) };
        (!sym.is_null()).then_some(sym)
    }

    pub fn last_error() -> String {
        io::Error::last_os_error().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_long_path_counts_utf16_units() {
        // 150 Cyrillic chars = 300 UTF-8 bytes (>248), but 150 UTF-16 code units (<248).
        let short_unicode = format!(r"C:\{}\a.obj", "я".repeat(150));
        let p = Path::new(&short_unicode);
        assert_eq!(to_long_path(p), p);

        let long_ascii = format!(r"C:\{}\a.obj", "a".repeat(250));
        let lp = to_long_path(Path::new(&long_ascii));
        assert!(lp.as_os_str().to_string_lossy().starts_with(r"\\?\"));

        // Relative path shorter than 248 units whose resolved path exceeds 248 must also get `\\?\`.
        if let Ok(cwd) = std::env::current_dir() {
            let cwd_len = cwd.as_os_str().encode_wide().count();
            if cwd_len < 240 {
                let rel_len = 247usize.saturating_sub(cwd_len) + 5;
                if rel_len < 248 {
                    let rel = format!(r"{}\a.obj", "b".repeat(rel_len));
                    let lp_rel = to_long_path(Path::new(&rel));
                    assert!(lp_rel.as_os_str().to_string_lossy().starts_with(r"\\?\"));
                }
            }
        }
    }
}
