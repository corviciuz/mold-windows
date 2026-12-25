//! GNU `ld` / MinGW (`-m i386pep` / `i386pe` / `arm64pe`) command-line parser.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use mold_common::{error, fatal};

use crate::cmdline::Args;
use crate::coff::*;

enum InputToken {
    File { path: PathBuf, whole_archive: bool },
    Lib { spec: String, static_only: bool, whole_archive: bool },
}

pub fn is_pe_emulation(val: &str) -> bool {
    matches!(val, "i386pep" | "i386pe" | "arm64pe")
}

/// Returns `true` if `args` (or any `@file` response file) selects a Windows PE emulation.
/// Best-effort and non-fatal so non-PE invocations aren't aborted before their own driver runs.
pub fn has_pe_emulation(args: &[OsString]) -> bool {
    if args.len() <= 1 {
        return false;
    }
    let slice: Vec<String> = args[1..].iter().map(|a| a.to_string_lossy().into_owned()).collect();
    scan_pe_emulation(&slice, 0)
}

fn scan_pe_emulation(items: &[String], depth: usize) -> bool {
    if depth > 10 {
        return false;
    }
    let mut i = 0;
    while i < items.len() {
        let s = items[i].as_str();
        if s == "--" {
            return false;
        }
        if s == "-m" {
            if items.get(i + 1).is_some_and(|next| is_pe_emulation(next)) {
                return true;
            }
            i += 2;
            continue;
        }
        if let Some(val) = s.strip_prefix("-m")
            && is_pe_emulation(val)
        {
            return true;
        }
        if let Some(path) = s.strip_prefix('@')
            && !path.is_empty()
            && !matches!(
                s,
                _ if s.starts_with("@rpath")
                    || s.starts_with("@loader_path")
                    || s.starts_with("@executable_path")
            )
            && let Ok(raw) = std::fs::read(path)
        {
            let bytes = if let Some(rest) = raw.strip_prefix(&[0xFF, 0xFE]) {
                if rest.len() % 2 != 0 {
                    i += 1;
                    continue;
                }
                let units: Vec<u16> =
                    rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                let Ok(text) = String::from_utf16(&units) else {
                    i += 1;
                    continue;
                };
                text.into_bytes()
            } else if let Some(rest) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
                rest.to_vec()
            } else {
                raw
            };
            if let Ok(tokens) = mold_common::response_file::tokenize_windows_args(&bytes) {
                let nested: Vec<String> =
                    tokens.into_iter().map(|t| String::from_utf8_lossy(&t).into_owned()).collect();
                if scan_pe_emulation(&nested, depth + 1) {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn next_arg<'a>(args: &'a [std::borrow::Cow<'static, OsStr>], i: &mut usize, flag: &str) -> &'a OsStr {
    let Some(v) = args.get(*i) else {
        fatal!("missing argument to {flag}");
    };
    *i += 1;
    v.as_ref()
}

fn parse_u64(flag: &str, s: &str) -> u64 {
    let s = s.trim();
    let parsed = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16)
    } else {
        s.parse::<u64>()
    };
    parsed.unwrap_or_else(|_| fatal!("invalid {flag} value: {s}"))
}

fn parse_pair_u64(flag: &str, s: &str) -> (u64, u64) {
    if let Some((a, b)) = s.split_once(',') {
        (parse_u64(flag, a), parse_u64(flag, b))
    } else {
        (parse_u64(flag, s), 4096)
    }
}

fn parse_subsystem(raw: &str) -> (Option<u16>, Option<(u16, u16)>) {
    let norm = raw.replace(':', ",");
    let (name, ver) = norm.split_once(',').map_or((norm.as_str(), None), |(n, v)| (n, Some(v)));
    let sub = match name.to_ascii_lowercase().as_str() {
        "windows" => Some(IMAGE_SUBSYSTEM_WINDOWS_GUI),
        "console" => Some(IMAGE_SUBSYSTEM_WINDOWS_CUI),
        "native" => Some(IMAGE_SUBSYSTEM_NATIVE),
        "posix" => Some(IMAGE_SUBSYSTEM_POSIX_CUI),
        "efi_application" => Some(IMAGE_SUBSYSTEM_EFI_APPLICATION),
        "efi_boot_service_driver" => Some(IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER),
        "efi_runtime_driver" => Some(IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER),
        "efi_rom" => Some(IMAGE_SUBSYSTEM_EFI_ROM),
        "windows_boot_application" => Some(IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION),
        "default" => None,
        other => {
            let n = other.parse::<u16>().unwrap_or_else(|_| fatal!("unknown subsystem: {raw}"));
            Some(n)
        }
    };
    let parsed_ver = ver.map(|v| {
        let (maj, min) = v.split_once('.').unwrap_or((v, "0"));
        (
            maj.parse::<u16>().unwrap_or_else(|_| fatal!("invalid subsystem version: {v}")),
            min.parse::<u16>().unwrap_or_else(|_| fatal!("invalid subsystem version: {v}")),
        )
    });
    (sub, parsed_ver)
}

fn resolve_mingw_library(spec: &str, static_only: bool, libpaths: &[PathBuf]) -> Option<PathBuf> {
    if let Some(exact) = spec.strip_prefix(':') {
        let p = Path::new(exact);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
        for dir in libpaths {
            let cand = dir.join(exact);
            if cand.is_file() {
                return Some(cand);
            }
        }
        return None;
    }
    let candidates: &[String] = if static_only {
        &[
            format!("lib{spec}.a"),
            format!("{spec}.lib"),
            format!("lib{spec}.lib"),
            format!("{spec}.a"),
        ]
    } else {
        &[
            format!("lib{spec}.dll.a"),
            format!("{spec}.dll.a"),
            format!("lib{spec}.a"),
            format!("{spec}.lib"),
            format!("lib{spec}.lib"),
            format!("{spec}.a"),
        ]
    };
    for dir in libpaths {
        for cand in candidates {
            let p = dir.join(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn expand_sysroot(path: &Path, sysroot: Option<&Path>) -> PathBuf {
    if let Some(root) = sysroot
        && let Some(s) = path.to_str()
        && let Some(rest) = s.strip_prefix('=')
    {
        return root.join(rest.trim_start_matches(['/', '\\']));
    }
    path.to_path_buf()
}

fn apply_kv_flag(args: &mut Args, flag: &str, val: &str) {
    let parse_u16 = || val.parse::<u16>().unwrap_or_else(|_| fatal!("invalid {flag} value: {val}"));
    match flag {
        "-Map" => args.map = Some(PathBuf::from(val)),
        "-sysroot" => args.sysroot = Some(PathBuf::from(val)),
        "-wrap" => args.wraps.push(val.to_owned()),
        "-threads" => {
            let n = val.parse::<usize>().unwrap_or_else(|_| fatal!("invalid {flag} value: {val}"));
            if n == 0 {
                fatal!("invalid {flag} value: {val}");
            }
            args.thread_count = Some(n);
        }
        "-major-os-version" => {
            let (_, min) = args.os_version.unwrap_or((6, 0));
            args.os_version = Some((parse_u16(), min));
        }
        "-minor-os-version" => {
            let (maj, _) = args.os_version.unwrap_or((6, 0));
            args.os_version = Some((maj, parse_u16()));
        }
        "-major-image-version" => args.version.0 = parse_u16(),
        "-minor-image-version" => args.version.1 = parse_u16(),
        "-major-subsystem-version" => {
            let (_, min) = args.subsystem_version.unwrap_or((6, 0));
            args.subsystem_version = Some((parse_u16(), min));
        }
        "-minor-subsystem-version" => {
            let (maj, _) = args.subsystem_version.unwrap_or((6, 0));
            args.subsystem_version = Some((maj, parse_u16()));
        }
        "-error-limit" => {
            mold_common::warn!("ignoring unsupported option: -{flag}");
        }
        _ => {}
    }
}

pub fn parse_args(argv: &[OsString]) -> Args {
    let mut args = Args::new();
    args.mingw = true;
    args.debug_dwarf = true;
    args.gc = false;
    args.icf = false;
    args.dynamic_base = true;
    args.ts_aware = true;
    let mut gc_opt = None;
    let mut icf_opt = None;
    let mut tokens = Vec::new();
    let mut static_mode = false;
    let mut whole_archive = false;
    let mut i = 0;

    #[cfg(windows)]
    let expanded = mold_common::response_file::expand_windows_response_files(argv[1..].to_vec());
    #[cfg(not(windows))]
    let expanded = mold_common::response_file::expand_response_files(argv[1..].to_vec(), false);

    while i < expanded.len() {
        let arg = &expanded[i];
        i += 1;
        let raw = arg.to_string_lossy();
        let s = raw.as_ref();

        if s == "--" {
            while i < expanded.len() {
                tokens.push(InputToken::File {
                    path: PathBuf::from(&*expanded[i]),
                    whole_archive,
                });
                i += 1;
            }
            break;
        }
        if !s.starts_with('-') || s == "-" {
            tokens.push(InputToken::File { path: PathBuf::from(&**arg), whole_archive });
            continue;
        }

        let opt = s.strip_prefix("--").map(|r| format!("-{r}")).unwrap_or_else(|| s.to_owned());
        let k = opt.as_str();

        if k == "-help" || s == "-h" {
            println!("Usage: mold -m i386pep [options] file...");
            std::process::exit(0);
        } else if s == "-v" || s == "--version" || s == "-V" {
            println!("mold {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        } else if k == "-verbose" || s == "-t" || k == "-trace" {
            args.verbose = true;
        } else if k == "-o" || k == "-output" {
            args.output = PathBuf::from(next_arg(&expanded, &mut i, s));
        } else if let Some(v) = s.strip_prefix("-o") {
            args.output = PathBuf::from(v);
        } else if let Some(v) = k.strip_prefix("-output=") {
            args.output = PathBuf::from(v);
        } else if k == "-L" || k == "-library-path" {
            args.libpaths.push(PathBuf::from(next_arg(&expanded, &mut i, s)));
        } else if let Some(v) = s.strip_prefix("-L") {
            args.libpaths.push(PathBuf::from(v));
        } else if let Some(v) = k.strip_prefix("-library-path=") {
            args.libpaths.push(PathBuf::from(v));
        } else if k == "-l" || k == "-library" {
            let v = next_arg(&expanded, &mut i, s).to_string_lossy().into_owned();
            tokens.push(InputToken::Lib { spec: v, static_only: static_mode, whole_archive });
        } else if let Some(v) = s.strip_prefix("-l") {
            tokens.push(InputToken::Lib {
                spec: v.to_owned(),
                static_only: static_mode,
                whole_archive,
            });
        } else if let Some(v) = k.strip_prefix("-library=") {
            tokens.push(InputToken::Lib {
                spec: v.to_owned(),
                static_only: static_mode,
                whole_archive,
            });
        } else if s == "-m" {
            let v = next_arg(&expanded, &mut i, s).to_string_lossy();
            args.machine = Some(match v.as_ref() {
                "i386pep" => "x86_64",
                "i386pe" => "i386",
                "arm64pe" => "arm64",
                other => fatal!("unsupported PE emulation: {other}"),
            });
        } else if let Some(v) = s.strip_prefix("-m") {
            match v {
                "windows" => args.subsystem = Some(IMAGE_SUBSYSTEM_WINDOWS_GUI),
                "console" => args.subsystem = Some(IMAGE_SUBSYSTEM_WINDOWS_CUI),
                "i386pep" => args.machine = Some("x86_64"),
                "i386pe" => args.machine = Some("i386"),
                "arm64pe" => args.machine = Some("arm64"),
                other => fatal!("unsupported PE emulation: {other}"),
            }
        } else if matches!(k, "-Bstatic" | "-static" | "-dn" | "-non_shared") {
            static_mode = true;
        } else if matches!(k, "-Bdynamic" | "-dy" | "-call_shared") {
            static_mode = false;
        } else if k == "-whole-archive" {
            whole_archive = true;
        } else if k == "-no-whole-archive" {
            whole_archive = false;
        } else if k == "-e" || k == "-entry" {
            args.entry = Some(next_arg(&expanded, &mut i, s).to_string_lossy().into_owned());
        } else if let Some(v) = k.strip_prefix("-entry=") {
            args.entry = Some(v.to_owned());
        } else if k == "-u" || k == "-undefined" || k == "-require-defined" {
            args.directives.includes.push(next_arg(&expanded, &mut i, s).to_string_lossy().into_owned());
        } else if let Some(v) = k.strip_prefix("-undefined=").or_else(|| k.strip_prefix("-require-defined=")) {
            args.directives.includes.push(v.to_owned());
        } else if let Some(v) = s.strip_prefix("-u") {
            args.directives.includes.push(v.to_owned());
        } else if k == "-subsystem" {
            let v = next_arg(&expanded, &mut i, s).to_string_lossy();
            let (sub, ver) = parse_subsystem(&v);
            args.subsystem = sub;
            if let Some(pv) = ver {
                args.subsystem_version = Some(pv);
            }
        } else if let Some(v) = k.strip_prefix("-subsystem=") {
            let (sub, ver) = parse_subsystem(v);
            args.subsystem = sub;
            if let Some(pv) = ver {
                args.subsystem_version = Some(pv);
            }
        } else if k == "-image-base" {
            let v = next_arg(&expanded, &mut i, s).to_string_lossy();
            args.image_base = Some(parse_u64("--image-base", &v));
        } else if let Some(v) = k.strip_prefix("-image-base=") {
            args.image_base = Some(parse_u64("--image-base", v));
        } else if k == "-stack" {
            let v = next_arg(&expanded, &mut i, s).to_string_lossy();
            args.stack = parse_pair_u64("--stack", &v);
        } else if let Some(v) = k.strip_prefix("-stack=") {
            args.stack = parse_pair_u64("--stack", v);
        } else if k == "-heap" {
            let v = next_arg(&expanded, &mut i, s).to_string_lossy();
            args.heap = parse_pair_u64("--heap", &v);
        } else if let Some(v) = k.strip_prefix("-heap=") {
            args.heap = parse_pair_u64("--heap", v);
        } else if k == "-section-alignment" {
            let v = next_arg(&expanded, &mut i, s).to_string_lossy();
            args.section_align = parse_u64("--section-alignment", &v) as u32;
        } else if let Some(v) = k.strip_prefix("-section-alignment=") {
            args.section_align = parse_u64("--section-alignment", v) as u32;
        } else if k == "-file-alignment" {
            let v = next_arg(&expanded, &mut i, s).to_string_lossy();
            args.file_align = parse_u64("--file-alignment", &v) as u32;
        } else if let Some(v) = k.strip_prefix("-file-alignment=") {
            args.file_align = parse_u64("--file-alignment", v) as u32;
        } else if k == "-defsym" || k.starts_with("-defsym=") {
            let v = if let Some(v) = k.strip_prefix("-defsym=") {
                v.to_owned()
            } else {
                next_arg(&expanded, &mut i, s).to_string_lossy().into_owned()
            };
            let (lhs, rhs) = v.split_once('=').unwrap_or_else(|| fatal!("invalid --defsym: {v}"));
            args.directives.alternate_names.push((lhs.to_owned(), rhs.to_owned()));
        } else if k == "-dynamicbase" {
            args.dynamic_base = true;
        } else if matches!(k, "-disable-dynamicbase" | "-no-dynamicbase") {
            args.dynamic_base = false;
        } else if k == "-nxcompat" {
            args.nx_compat = true;
        } else if matches!(k, "-disable-nxcompat" | "-no-nxcompat") {
            args.nx_compat = false;
        } else if k == "-high-entropy-va" {
            args.high_entropy_va = true;
        } else if matches!(k, "-disable-high-entropy-va" | "-no-high-entropy-va") {
            args.high_entropy_va = false;
        } else if k == "-large-address-aware" {
            args.large_address_aware = true;
            args.large_address_aware_set = true;
        } else if k == "-disable-large-address-aware" {
            args.large_address_aware = false;
            args.large_address_aware_set = true;
        } else if k == "-no-entry" {
            args.no_entry = true;
        } else if k == "-shared" {
            args.dll = true;
            args.ts_aware = false;
        } else if k == "-export-all-symbols" {
            args.export_all_symbols = true;
        } else if k == "-exclude-all-symbols" {
            args.exclude_all_symbols = true;
        } else if matches!(k, "-k" | "-kill-at") {
            args.kill_at = true;
        } else if k == "-output-def" {
            args.output_def = Some(PathBuf::from(next_arg(&expanded, &mut i, s)));
        } else if let Some(v) = k.strip_prefix("-output-def=") {
            args.output_def = Some(PathBuf::from(v));
        } else if k == "-out-implib" {
            args.implib = Some(PathBuf::from(next_arg(&expanded, &mut i, s)));
        } else if let Some(v) = k.strip_prefix("-out-implib=") {
            args.implib = Some(PathBuf::from(v));
        } else if k == "-exclude-symbols" || k.starts_with("-exclude-symbols=") {
            let v = if let Some(v) = k.strip_prefix("-exclude-symbols=") {
                v.to_owned()
            } else {
                next_arg(&expanded, &mut i, s).to_string_lossy().into_owned()
            };
            for item in v.split([',', ':']).filter(|x| !x.is_empty()) {
                args.exclude_symbols.insert(item.to_owned());
            }
        } else if k == "-exclude-libs" || k.starts_with("-exclude-libs=") {
            let v = if let Some(v) = k.strip_prefix("-exclude-libs=") {
                v.to_owned()
            } else {
                next_arg(&expanded, &mut i, s).to_string_lossy().into_owned()
            };
            for item in v.split([',', ':']).filter(|x| !x.is_empty()) {
                args.exclude_libs.insert(item.to_ascii_lowercase());
            }
        } else if k == "-gc-sections" {
            gc_opt = Some(true);
        } else if k == "-no-gc-sections" {
            gc_opt = Some(false);
        } else if k == "-icf" || k.starts_with("-icf=") {
            let v = if let Some(v) = k.strip_prefix("-icf=") {
                v.to_owned()
            } else {
                next_arg(&expanded, &mut i, s).to_string_lossy().into_owned()
            };
            match v.to_ascii_lowercase().as_str() {
                "none" => {
                    icf_opt = Some(false);
                    args.icf_safe = false;
                }
                "safe" => {
                    icf_opt = Some(true);
                    args.icf_safe = true;
                }
                "all" => {
                    icf_opt = Some(true);
                    args.icf_safe = false;
                }
                _ => fatal!("unknown --icf value: {v}"),
            }
        } else if k == "-fat-lto-objects" {
            args.fat_lto_objects = true;
        } else if k == "-no-fat-lto-objects" {
            args.fat_lto_objects = false;
        } else if k == "-lto-library" || k == "-lto_library" {
            args.lto_library = Some(PathBuf::from(next_arg(&expanded, &mut i, s)));
        } else if let Some(v) =
            k.strip_prefix("-lto-library=").or_else(|| k.strip_prefix("-lto_library="))
        {
            args.lto_library = Some(PathBuf::from(v));
        } else if k == "-thinlto-cache-dir" {
            args.thin_lto_cache = Some(PathBuf::from(next_arg(&expanded, &mut i, s)));
        } else if let Some(v) = k.strip_prefix("-thinlto-cache-dir=") {
            args.thin_lto_cache = Some(PathBuf::from(v));
        } else if k == "-thinlto-cache-policy" {
            args.lto_cache_policy =
                Some(next_arg(&expanded, &mut i, s).to_string_lossy().into_owned());
        } else if let Some(v) = k.strip_prefix("-thinlto-cache-policy=") {
            args.lto_cache_policy = Some(v.to_owned());
        } else if k == "-pdb" {
            let v = next_arg(&expanded, &mut i, s);
            if !v.is_empty() {
                args.pdb = Some(PathBuf::from(v));
            }
            args.debug = true;
        } else if let Some(v) = k.strip_prefix("-pdb=") {
            if !v.is_empty() {
                args.pdb = Some(PathBuf::from(v));
            }
            args.debug = true;
        } else if k == "-enable-reloc-section" {
            args.fixed = false;
        } else if k == "-disable-reloc-section" {
            args.fixed = true;
        } else if k == "-fatal-warnings" {
            error::set_fatal_warnings(true);
        } else if k == "-no-fatal-warnings" {
            error::set_fatal_warnings(false);
        } else if k == "-allow-multiple-definition" {
            args.force_multiple = true;
        } else if k == "-tsaware" {
            args.ts_aware = true;
        } else if k == "-disable-tsaware" {
            args.ts_aware = false;
        } else if k == "-appcontainer" {
            args.app_container = true;
        } else if k == "-disable-appcontainer" {
            args.app_container = false;
        } else if k == "-no-insert-timestamp" {
            args.timestamp = 0;
            args.brepro = true;
        } else if matches!(k, "-s" | "-strip-all" | "-S" | "-strip-debug") {
            args.debug = false;
            args.debug_dwarf = false;
        } else if matches!(
            k,
            "-rpath"
                | "-rpath-link"
                | "-soname"
                | "-z"
                | "-Map"
                | "-sysroot"
                | "-plugin"
                | "-plugin-opt"
                | "-threads"
                | "-major-os-version"
                | "-minor-os-version"
                | "-major-image-version"
                | "-minor-image-version"
                | "-major-subsystem-version"
                | "-minor-subsystem-version"
                | "-error-limit"
                | "-wrap"
        ) {
            let val = next_arg(&expanded, &mut i, s);
            let vs = val.to_string_lossy();
            apply_kv_flag(&mut args, k, &vs);
        } else if k == "-enable-auto-import" {
            args.auto_import = true;
        } else if k == "-disable-auto-import" {
            args.auto_import = false;
        } else if k == "-enable-runtime-pseudo-reloc" {
            args.runtime_pseudo_reloc = true;
        } else if k == "-disable-runtime-pseudo-reloc" {
            args.runtime_pseudo_reloc = false;
        } else if matches!(
            k,
            "-(" | "-)"
                | "-start-group"
                | "-end-group"
                | "-as-needed"
                | "-no-as-needed"
                | "-build-id"
                | "-enable-stdcall-fixup"
                | "-disable-stdcall-fixup"
                | "-enable-auto-image-base"
                | "-disable-auto-image-base"
                | "-enable-extra-pe-debug"
                | "-color-diagnostics"
                | "-no-color-diagnostics"
                | "-eh-frame-hdr"
                | "-no-undefined"
                | "-allow-shlib-undefined"
                | "-enable-long-section-names"
                | "-disable-long-section-names"
                | "-pie"
                | "-no-pie"
        ) || k.starts_with("-O")
            || k.starts_with("-sysroot=")
            || k.starts_with("-wrap=")
            || k.starts_with("-build-id=")
            || k.starts_with("-Map=")
            || k.starts_with("-threads=")
            || k.starts_with("-major-")
            || k.starts_with("-minor-")
            || k.starts_with("-error-limit=")
            || k.starts_with("-color-diagnostics=")
            || k.starts_with("-sort-section")
            || k.starts_with("-plugin=")
            || k.starts_with("-plugin-opt=")
        {
            if let Some((flag, val)) = k.split_once('=') {
                apply_kv_flag(&mut args, flag, val);
            }
        } else {
            fatal!("unknown option: {s}");
        }
    }

    if let Some(sysroot) = args.sysroot.clone() {
        for dir in &mut args.libpaths {
            *dir = expand_sysroot(dir, Some(&sysroot));
        }
    }

    for tok in tokens {
        match tok {
            InputToken::File { path, whole_archive: wa } => {
                if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("def")) {
                    crate::cmdline::read_def_file(&path, &mut args)
                        .unwrap_or_else(|e| fatal!("{e}"));
                    args.def = Some(path);
                } else {
                    if wa {
                        args.whole_archive_files.push(path.clone());
                    }
                    args.inputs.push(path);
                }
            }
            InputToken::Lib { spec, static_only, whole_archive: wa } => {
                let path = resolve_mingw_library(&spec, static_only, &args.libpaths)
                    .unwrap_or_else(|| fatal!("unable to find library -l{spec}"));
                if wa {
                    args.whole_archive_files.push(path.clone());
                }
                args.inputs.push(path);
            }
        }
    }

    args.gc = gc_opt.unwrap_or(false);
    args.icf = icf_opt.unwrap_or(false);
    if args.output.as_os_str().is_empty() {
        args.output = PathBuf::from(if args.dll { "a.dll" } else { "a.exe" });
    }
    if args.subsystem.is_none() {
        args.subsystem = Some(IMAGE_SUBSYSTEM_WINDOWS_CUI);
    }
    if args.debug {
        let pdb = args.pdb.get_or_insert_with(|| args.output.with_extension("pdb"));
        if args.pdb_alt_path.is_none() {
            let abs = std::path::absolute(&*pdb).unwrap_or_else(|_| pdb.to_path_buf());
            args.pdb_alt_path =
                Some(mold_common::path::clean_path(&abs).to_string_lossy().into_owned());
        }
    }
    if args.inputs.is_empty() {
        fatal!("no input files");
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gnu_mingw_flags() {
        let args = parse_args(&[
            OsString::from("ld"),
            OsString::from("-m"),
            OsString::from("i386pep"),
            OsString::from("-o"),
            OsString::from("out.exe"),
            OsString::from("--gc-sections"),
            OsString::from("--icf=safe"),
            OsString::from("--subsystem"),
            OsString::from("windows:6.1"),
            OsString::from("--kill-at"),
            OsString::from("--wrap=malloc"),
            OsString::from("--sysroot=/my/sysroot"),
            OsString::from("-L=/lib"),
            OsString::from("--disable-auto-import"),
            OsString::from("--disable-runtime-pseudo-reloc"),
            OsString::from("crt2.o"),
        ]);
        assert!(args.mingw);
        assert_eq!(args.machine, Some("x86_64"));
        assert_eq!(args.output, Path::new("out.exe"));
        assert!(args.gc && args.icf && args.icf_safe && args.kill_at);
        assert_eq!(args.subsystem, Some(IMAGE_SUBSYSTEM_WINDOWS_GUI));
        assert_eq!(args.subsystem_version, Some((6, 1)));
        assert_eq!(args.wraps, ["malloc"]);
        assert_eq!(args.libpaths, [PathBuf::from("/my/sysroot").join("lib")]);
        assert!(!args.auto_import && !args.runtime_pseudo_reloc);
    }

    #[test]
    fn detects_pe_emulation_in_quoted_rsp_and_ignores_macho_rpath() {
        assert!(!has_pe_emulation(&[
            OsString::from("mold"),
            OsString::from("@rpath/libfoo.dylib"),
            OsString::from("main.o"),
        ]));
        let rsp = std::env::temp_dir().join(format!("mold_pe_emu_{}.rsp", std::process::id()));
        std::fs::write(&rsp, "\"-m\" \"i386pep\" main.o\n").unwrap();
        let found = has_pe_emulation(&[
            OsString::from("mold"),
            OsString::from(format!("@{}", rsp.display())),
        ]);
        let _ = std::fs::remove_file(&rsp);
        assert!(found);

        assert!(!has_pe_emulation(&[
            OsString::from("mold"),
            OsString::from("@nonexistent_mold_test.rsp"),
        ]));
        assert!(!has_pe_emulation(&[
            OsString::from("mold"),
            OsString::from("--"),
            OsString::from("-m"),
            OsString::from("i386pep"),
        ]));

        let utf16_rsp = dir_utf16_rsp();
        let found16 = has_pe_emulation(&[
            OsString::from("mold"),
            OsString::from(format!("@{}", utf16_rsp.display())),
        ]);
        let _ = std::fs::remove_file(&utf16_rsp);
        assert!(found16);
    }

    fn dir_utf16_rsp() -> PathBuf {
        let rsp = std::env::temp_dir().join(format!("mold_pe_u16_{}.rsp", std::process::id()));
        let mut bytes = vec![0xFF, 0xFE];
        for u in "-m i386pep C:\\src\\main.o\n".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(&rsp, bytes).unwrap();
        rsp
    }
}
