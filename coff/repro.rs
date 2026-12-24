//! Self-contained reproducer archive writer (`/REPRO`, `/LINKREPRO:<dir>`, `MOLD_REPRO`).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::{Mutex, OnceLock};

use mold_common::fatal;
use mold_common::path::clean_path;
use mold_common::response_file::append_argument;
use mold_common::tar::TarWriter;

use crate::cmdline::{ParsedArgs, find_library};

static CAPTURE: OnceLock<Mutex<BTreeMap<PathBuf, Vec<u8>>>> = OnceLock::new();
static ROOT: OnceLock<PathBuf> = OnceLock::new();
static RAW_ARGV: OnceLock<Vec<OsString>> = OnceLock::new();

pub fn init(enabled: bool) {
    if enabled {
        CAPTURE.get_or_init(Default::default);
    }
}

pub fn set_root(root: PathBuf) {
    let _ = ROOT.set(root);
}

pub fn replaying() -> bool {
    ROOT.get().is_some()
}

pub fn is_under_root(path: &Path) -> bool {
    ROOT.get().is_some_and(|r| path.starts_with(r))
}

/// Redirects an absolute path (e.g. inside a thin archive) into `--repro-root` when replaying.
pub fn rooted(path: &Path) -> Option<PathBuf> {
    let root = ROOT.get()?;
    archive_path(root, path)
}

pub fn set_argv(argv: &[Cow<'static, OsStr>]) {
    let _ = RAW_ARGV.set(argv.iter().map(|a| a.clone().into_owned()).collect());
}

pub fn write_repro_tar_from_saved_argv(args: &ParsedArgs, output: &Path) {
    let argv: Vec<Cow<'static, OsStr>> = RAW_ARGV
        .get()
        .map(|v| v.iter().map(|a| Cow::Owned(a.clone())).collect())
        .unwrap_or_default();
    write_repro_tar(args, &argv, output);
}

pub fn enabled() -> bool {
    CAPTURE.get().is_some()
}

pub fn record(path: &Path, data: &[u8]) {
    let Some(state) = CAPTURE.get() else {
        return;
    };
    let Some(rel) = relative_archive_path(path) else {
        return;
    };
    let mut map = state.lock().unwrap();
    if !map.contains_key(&rel) {
        map.insert(rel, data.to_vec());
    }
}

pub fn record_file(path: &Path) {
    if CAPTURE.get().is_none() {
        return;
    }
    if let Ok(bytes) = std::fs::read(path) {
        record(path, &bytes);
    }
}

fn type_server_archive_path(root: &Path, (guid, index): ([u8; 16], usize)) -> PathBuf {
    let id = u128::from_be_bytes(guid);
    if index == 0 {
        root.join(format!("pdb/{id:032x}.pdb"))
    } else {
        root.join(format!("pdb/{id:032x}-{index}.pdb"))
    }
}

pub fn record_type_server(key: ([u8; 16], usize), data: &[u8]) {
    let Some(state) = CAPTURE.get() else {
        return;
    };
    let rel = type_server_archive_path(Path::new("files"), key);
    let mut map = state.lock().unwrap();
    if !map.contains_key(&rel) {
        map.insert(rel, data.to_vec());
    }
}

pub fn type_server_path(key: ([u8; 16], usize)) -> Option<PathBuf> {
    Some(type_server_archive_path(ROOT.get()?, key))
}

fn relative_archive_path(path: &Path) -> Option<PathBuf> {
    let abs = std::path::absolute(path).ok()?;
    archive_path(Path::new("files"), &abs)
}

pub fn write_lib_repro_tar(
    argv: &[Cow<'static, OsStr>],
    output: &Path,
    def_file: Option<&Path>,
    inputs: &[PathBuf],
    lib_paths: &[PathBuf],
) {
    let mut tar_p = output.as_os_str().to_owned();
    tar_p.push(".repro.tar");
    let tar_path = PathBuf::from(tar_p);
    let base = tar_path.file_stem().unwrap_or_else(|| OsStr::new("repro"));
    let mut tar = TarWriter::open(&tar_path, base)
        .unwrap_or_else(|e| fatal!("cannot open {}: {e}", tar_path.display()));

    let mut rsp = b"/lldignoreenv\n--repro-root=files\n".to_vec();
    for dir in std::iter::once(Path::new(".")).chain(lib_paths.iter().map(PathBuf::as_path)) {
        if let Some(rel) = relative_archive_path(dir) {
            push_path_arg(&mut rsp, b"/libpath:", &rel);
        }
    }
    let out_name = output.file_name().unwrap_or_else(|| OsStr::new("a.lib"));
    push_path_arg(&mut rsp, b"/out:", Path::new(out_name));

    let mut recorded: HashSet<PathBuf> = HashSet::new();
    let mut append_file = |path: &Path| {
        if let Some(rel) = relative_archive_path(path)
            && recorded.insert(rel.clone())
            && let Ok(bytes) = std::fs::read(path)
        {
            let _ = tar.append(&rel, &bytes);
        }
    };
    if let Some(def) = def_file {
        append_file(def);
    }
    for inp in inputs {
        let resolved = find_library(&inp.to_string_lossy(), lib_paths)
            .unwrap_or_else(|| inp.clone());
        append_file(&resolved);
    }

    for arg in argv.iter().skip(1) {
        let s = arg.to_string_lossy();
        let trimmed = s
            .strip_prefix('/')
            .or_else(|| s.strip_prefix("--"))
            .or_else(|| s.strip_prefix('-'));
        if let Some(rest) = trimmed {
            let (key, val) = match rest.find([':', '=']) {
                Some(i) => (&rest[..i], Some(&rest[i + 1..])),
                None => (rest, None),
            };
            let k = key.to_ascii_lowercase();
            match k.as_str() {
                "repro" | "repro-root" | "libpath" | "lldignoreenv" | "out" => continue,
                "def" => {
                    if let Some(v) = val
                        && let Some(rel) = relative_archive_path(Path::new(v))
                    {
                        let pfx = format!("/{key}:");
                        push_path_arg(&mut rsp, pfx.as_bytes(), &rel);
                        continue;
                    }
                }
                _ => {}
            }
            append_argument(&mut rsp, arg.as_encoded_bytes());
        } else {
            let resolved = find_library(&s, lib_paths).unwrap_or_else(|| PathBuf::from(arg));
            if let Some(rel) = relative_archive_path(&resolved) {
                push_path_arg(&mut rsp, b"", &rel);
            } else {
                append_argument(&mut rsp, arg.as_encoded_bytes());
            }
        }
    }

    let ver = match mold_common::GIT_HASH {
        Some(hash) => format!("mold {} ({hash})\n", env!("CARGO_PKG_VERSION")),
        None => format!("mold {}\n", env!("CARGO_PKG_VERSION")),
    };
    tar.append(Path::new("response.txt"), &rsp)
        .unwrap_or_else(|e| fatal!("{}: {e}", tar_path.display()));
    tar.append(Path::new("version.txt"), ver.as_bytes())
        .unwrap_or_else(|e| fatal!("{}: {e}", tar_path.display()));
}

fn archive_path(root: &Path, path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut out = root.to_path_buf();
    for comp in clean_path(path).components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                    out.push((d.to_ascii_uppercase() as char).to_string());
                }
                Prefix::UNC(host, share) | Prefix::VerbatimUNC(host, share) => {
                    out.push("UNC");
                    out.push(host);
                    out.push(share);
                }
                _ => return None,
            },
            _ => {}
        }
    }
    Some(out)
}

fn push_path_arg(out: &mut Vec<u8>, prefix: &[u8], path: &Path) {
    let mut arg = prefix.to_vec();
    let start = arg.len();
    arg.extend_from_slice(path.as_os_str().as_encoded_bytes());
    if cfg!(windows) {
        for c in &mut arg[start..] {
            if *c == b'\\' {
                *c = b'/';
            }
        }
    }
    append_argument(out, &arg);
}

fn build_response(args: &ParsedArgs, raw_argv: &[Cow<'static, OsStr>], output: &Path) -> Vec<u8> {
    let mut out = b"/lldignoreenv\n--repro-root=files\n".to_vec();
    for dir in std::iter::once(Path::new(".")).chain(args.lib_paths.iter().map(PathBuf::as_path)) {
        if let Some(rel) = relative_archive_path(dir) {
            push_path_arg(&mut out, b"/libpath:", &rel);
        }
    }
    let out_name = output.file_name().unwrap_or_else(|| OsStr::new("a.exe"));
    push_path_arg(&mut out, b"/out:", Path::new(out_name));

    for arg in raw_argv.iter().skip(1) {
        let s = arg.to_string_lossy();
        let trimmed = s
            .strip_prefix('/')
            .or_else(|| s.strip_prefix("--"))
            .or_else(|| s.strip_prefix('-'));
        if let Some(rest) = trimmed {
            let (key, val) = match rest.find([':', '=']) {
                Some(i) => (&rest[..i], Some(&rest[i + 1..])),
                None => (rest, None),
            };
            let k = key.to_ascii_lowercase();
            match k.as_str() {
                "repro" | "repro-root" | "linkrepro" | "libpath" | "lldignoreenv" | "lldltocache" | "out" => {
                    continue;
                }
                "wholearchive" => {
                    if let Some(v) = val {
                        let resolved = find_library(v, &args.lib_paths)
                            .unwrap_or_else(|| PathBuf::from(v));
                        if let Some(rel) = relative_archive_path(&resolved) {
                            push_path_arg(&mut out, b"/wholearchive:", &rel);
                            continue;
                        }
                    }
                }
                "def" | "manifestinput" | "natvis" => {
                    if let Some(v) = val
                        && let Some(rel) = relative_archive_path(Path::new(v))
                    {
                        let pfx = format!("/{key}:");
                        push_path_arg(&mut out, pfx.as_bytes(), &rel);
                        continue;
                    }
                }
                "pdb" | "implib" | "manifestfile" | "pdbstripped" | "map" => {
                    if let Some(v) = val {
                        let pfx = format!("/{key}:");
                        let fname = Path::new(v).file_name().unwrap_or_default();
                        push_path_arg(&mut out, pfx.as_bytes(), Path::new(fname));
                        continue;
                    }
                }
                _ => {}
            }
            append_argument(&mut out, arg.as_encoded_bytes());
        } else {
            let s = arg.to_string_lossy();
            let resolved = find_library(&s, &args.lib_paths)
                .unwrap_or_else(|| PathBuf::from(arg));
            if let Some(rel) = relative_archive_path(&resolved) {
                push_path_arg(&mut out, b"", &rel);
            } else {
                append_argument(&mut out, arg.as_encoded_bytes());
            }
        }
    }
    out
}

pub fn write_repro_tar(
    args: &ParsedArgs,
    raw_argv: &[Cow<'static, OsStr>],
    output: &Path,
) {
    let Some(state) = CAPTURE.get() else {
        return;
    };
    let tar_path = if let Some(dir) = &args.linkrepro_dir {
        let _ = std::fs::create_dir_all(dir);
        dir.join("repro.tar")
    } else {
        let mut p = output.as_os_str().to_owned();
        p.push(".repro.tar");
        PathBuf::from(p)
    };
    let base = tar_path.file_stem().unwrap_or_else(|| OsStr::new("repro"));
    let mut tar = TarWriter::open(&tar_path, base)
        .unwrap_or_else(|e| fatal!("cannot open {}: {e}", tar_path.display()));

    let rsp = build_response(args, raw_argv, output);
    let ver = match mold_common::GIT_HASH {
        Some(hash) => format!("mold {} ({hash})\n", env!("CARGO_PKG_VERSION")),
        None => format!("mold {}\n", env!("CARGO_PKG_VERSION")),
    };
    tar.append(Path::new("response.txt"), &rsp)
        .unwrap_or_else(|e| fatal!("{}: {e}", tar_path.display()));
    tar.append(Path::new("version.txt"), ver.as_bytes())
        .unwrap_or_else(|e| fatal!("{}: {e}", tar_path.display()));

    let files = state.lock().unwrap();
    let mut seen: HashSet<&Path> = HashSet::new();
    for (name, data) in files.iter() {
        if seen.insert(name.as_path()) {
            tar.append(name, data)
                .unwrap_or_else(|e| fatal!("{}: cannot archive {}: {e}", tar_path.display(), name.display()));
        }
    }
    for path in &args.natvis {
        if let Some(rel) = relative_archive_path(path)
            && !seen.contains(rel.as_path())
            && let Ok(data) = std::fs::read(path)
        {
            tar.append(&rel, &data)
                .unwrap_or_else(|e| fatal!("{}: cannot archive {}: {e}", tar_path.display(), rel.display()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_windows_and_relative_paths() {
        let root = Path::new("files");
        #[cfg(windows)]
        {
            assert_eq!(
                archive_path(root, Path::new(r"c:\work\x.obj")).unwrap(),
                root.join("C").join("work").join("x.obj")
            );
            assert_eq!(
                archive_path(root, Path::new(r"\\server\share\dir\x.obj")).unwrap(),
                root.join("UNC").join("server").join("share").join("dir").join("x.obj")
            );
        }
        assert_eq!(archive_path(root, Path::new("../x.obj")), None);
    }

    #[test]
    fn builds_response_file_without_repro_flag() {
        let mut args = ParsedArgs::default();
        args.repro = true;
        let argv = vec![
            Cow::Owned(OsStr::new("mold-link").to_owned()),
            Cow::Owned(OsStr::new("/repro").to_owned()),
            Cow::Owned(OsStr::new("/out:dir/foo.exe").to_owned()),
            Cow::Owned(OsStr::new("/nologo").to_owned()),
        ];
        let rsp = String::from_utf8(build_response(&args, &argv, Path::new("dir/foo.exe"))).unwrap();
        assert!(rsp.contains("/lldignoreenv"));
        assert!(rsp.contains("/out:foo.exe"));
        assert!(rsp.contains("/nologo"));
        assert!(!rsp.contains("/repro"));
    }
}
