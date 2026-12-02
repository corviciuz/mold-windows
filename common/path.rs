//! Lexical path manipulation, which doesn't consult the file system.

/// Normalizes a path lexically, resolving `.` and `..` components without
/// consulting the file system.
pub fn path_clean(path: &str) -> String {
    clean_path(std::path::Path::new(path)).to_string_lossy().into_owned()
}

/// The bytes of a path, as the file system and Mach-O load commands
/// hold them.
pub fn path_bytes(path: &std::path::Path) -> &[u8] {
    path.as_os_str().as_encoded_bytes()
}

/// Normalizes an OS path without resolving symlinks.
pub fn clean_path(path: &std::path::Path) -> std::path::PathBuf {
    use std::path::{Component, PathBuf};
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::RootDir | Component::Prefix(_)) => {}
                None | Some(Component::ParentDir) => out.push(".."),
                _ => {
                    out.pop();
                }
            },
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() { PathBuf::from(".") } else { out }
}

/// Strips a leading root/prefix so `path` can be joined onto a `--chroot` or sysroot.
pub fn strip_root_prefix(path: &std::path::Path) -> &std::path::Path {
    use std::path::Component;
    let mut comps = path.components();
    while matches!(comps.clone().next(), Some(Component::Prefix(_) | Component::RootDir)) {
        comps.next();
    }
    comps.as_path()
}

/// Returns true if `b` is a path separator on the host OS.
#[inline]
pub fn is_path_sep(b: u8) -> bool {
    b == b'/' || (cfg!(windows) && b == b'\\')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_paths() {
        let sep = std::path::MAIN_SEPARATOR;
        assert_eq!(path_clean("a/./b/../c"), format!("a{sep}c"));
        assert_eq!(path_clean("/a/../.."), format!("{sep}"));
        assert_eq!(path_clean("../a"), format!("..{sep}a"));
        assert_eq!(path_clean("../../a/b"), format!("..{sep}..{sep}a{sep}b"));
        assert_eq!(path_clean("a/../../b"), format!("..{sep}b"));
        assert_eq!(path_clean("a/b/../../../c"), format!("..{sep}c"));
        assert_eq!(path_clean(".."), "..");
        assert_eq!(path_clean("/.."), format!("{sep}"));
    }

    #[cfg(windows)]
    #[test]
    fn clean_windows_paths() {
        assert_eq!(path_clean(r"C:\a\.\b\..\c"), r"C:\a\c");
        assert_eq!(path_clean(r"C:\a\..\.."), r"C:\");
        assert_eq!(
            strip_root_prefix(std::path::Path::new(r"C:\foo\bar")),
            std::path::Path::new(r"foo\bar")
        );
    }
}
