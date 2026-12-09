//! OS-specific primitives for file mapping, paths, memory, process control,
//! and dynamic library loading.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn maps_file_copy_and_rw_and_replaces_existing() {
        let dir = std::env::temp_dir().join(format!("mold-sys-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let src = dir.join("input.bin");
        fs::write(&src, b"hello world!").unwrap();

        let (file, size) = open_for_read(&src).unwrap();
        assert_eq!(size, 12);
        let mut map = map_file_copy(&file, size as usize).unwrap();
        assert_eq!(map.as_slice(), b"hello world!");
        // Copy-on-write mutation must not alter the underlying file.
        map.as_mut_slice()[0] = b'H';
        drop(map);
        drop(file);
        assert_eq!(fs::read(&src).unwrap(), b"hello world!");

        let dst = dir.join("out.bin");
        fs::write(&dst, b"old-contents").unwrap();
        let tmp = dir.join(".out.bin.tmp");
        let out_file = open_for_rw(&tmp).unwrap();
        out_file.set_len(12).unwrap();
        let mut rw = map_file_rw(&out_file, 12).unwrap();
        rw.as_mut_slice().copy_from_slice(b"new-contents");
        drop(rw);
        drop(out_file);

        replace_file(&tmp, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"new-contents");
        assert!(!tmp.exists());

        // Missing `tmp` must fail without deleting or renaming existing `dst`.
        assert!(replace_file(&dir.join("missing.tmp"), &dst).is_err());
        assert_eq!(fs::read(&dst).unwrap(), b"new-contents");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn finds_file_case_insensitively_on_windows() {
        let dir = std::env::temp_dir().join(format!("mold-sys-ci-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("Kernel32.Lib");
        fs::write(&target, b"lib").unwrap();

        assert!(find_file(&dir, std::ffi::OsStr::new("Kernel32.Lib")).is_some());
        #[cfg(windows)]
        assert!(find_file(&dir, std::ffi::OsStr::new("kernel32.lib")).is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allocates_and_frees_zeroed_pages() {
        let len = 64 * 1024;
        let ptr = alloc_zeroed_pages(len).unwrap();
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(slice.iter().all(|&b| b == 0));
        unsafe { free_pages(ptr, len) };
    }

    #[cfg(windows)]
    #[test]
    fn loads_dynamic_library_via_wide_path() {
        let lib = DynamicLibrary::open(std::path::Path::new("kernel32.dll")).unwrap();
        assert!(lib.symbol(c"GetCurrentProcessId").is_some());
    }
}
