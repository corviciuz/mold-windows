//! GNU `ld` / MinGW (`-m i386pep`) command-line parser for the PE/COFF driver.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use mold_common::fatal;

use crate::cmdline::{ParsedArgs, Subsystem, parse_pair_u64, parse_subsystem, parse_u64};

enum InputToken {
    File { path: PathBuf, whole_archive: bool },
    Lib { spec: String, static_only: bool, whole_archive: bool },
}

fn next_arg<'a>(
    args: &'a [Cow<'_, OsStr>],
    i: &mut usize,
    flag: &str,
) -> Cow<'a, str> {
    if *i >= args.len() {
        fatal!("missing argument to {flag}");
    }
    let val = args[*i].to_string_lossy();
    *i += 1;
    val
}

fn resolve_mingw_library(spec: &str, static_only: bool, lib_paths: &[PathBuf]) -> Option<PathBuf> {
    if let Some(exact) = spec.strip_prefix(':') {
        let exact_path = Path::new(exact);
        if exact_path.is_file() {
            return Some(exact_path.to_path_buf());
        }
        for dir in lib_paths {
            let p = dir.join(exact);
            if p.is_file() {
                return Some(p);
            }
            if let Some(found) = mold_common::sys::find_file(dir, OsStr::new(exact)) {
                return Some(found);
            }
        }
        return None;
    }

    let candidates: Vec<String> = if static_only {
        vec![
            format!("lib{spec}.a"),
            format!("{spec}.lib"),
            format!("lib{spec}.lib"),
            format!("{spec}.a"),
        ]
    } else {
        vec![
            format!("lib{spec}.dll.a"),
            format!("{spec}.dll.a"),
            format!("lib{spec}.a"),
            format!("{spec}.lib"),
            format!("lib{spec}.lib"),
            format!("{spec}.a"),
        ]
    };

    for dir in lib_paths {
        for cand in &candidates {
            let p = dir.join(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn try_parse_int(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

pub fn is_pe_emulation(val: &str) -> bool {
    matches!(val, "i386pep" | "i386pe" | "arm64pe")
}

/// Returns `true` if `args` (or any `@file` response file referenced by `args`)
/// specifies a Windows PE emulation (`-m i386pep` / `i386pe` / `arm64pe`).
pub fn has_pe_emulation(args: &[OsString]) -> bool {
    fn tokenize_response(bytes: &[u8]) -> Vec<String> {
        let text_owned;
        let s: &str = if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
            let units: Vec<u16> =
                rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            text_owned = String::from_utf16_lossy(&units);
            &text_owned
        } else {
            let b = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
            text_owned = String::from_utf8_lossy(b).into_owned();
            &text_owned
        };
        let b = s.as_bytes();
        let mut tokens = Vec::new();
        let mut i = 0;
        while i < b.len() {
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i == b.len() {
                break;
            }
            let mut tok = Vec::new();
            let mut quote = None;
            while i < b.len() {
                let c = b[i];
                if c == b'\\' && i + 1 < b.len() {
                    tok.push(b[i + 1]);
                    i += 2;
                } else if let Some(q) = quote {
                    if c == q {
                        quote = None;
                    } else {
                        tok.push(c);
                    }
                    i += 1;
                } else if c == b'\'' || c == b'"' {
                    quote = Some(c);
                    i += 1;
                } else if c.is_ascii_whitespace() {
                    break;
                } else {
                    tok.push(c);
                    i += 1;
                }
            }
            tokens.push(String::from_utf8_lossy(&tok).into_owned());
        }
        tokens
    }

    fn scan_tokens(tokens: &[String], depth: usize) -> bool {
        if depth > 10 {
            return false;
        }
        let mut it = tokens.iter();
        while let Some(s) = it.next() {
            if s == "-m" {
                if it.next().is_some_and(|next| is_pe_emulation(next)) {
                    return true;
                }
            } else if let Some(rest) = s.strip_prefix("-m")
                && is_pe_emulation(rest)
            {
                return true;
            } else if let Some(rsp) = s.strip_prefix('@')
                && !rsp.is_empty()
                && let Ok(bytes) = std::fs::read(rsp)
            {
                let nested = tokenize_response(&bytes);
                if scan_tokens(&nested, depth + 1) {
                    return true;
                }
            }
        }
        false
    }

    let raw: Vec<String> = args.iter().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    scan_tokens(&raw, 0)
}

pub fn print_version() {
    let version = env!("CARGO_PKG_VERSION");
    match mold_common::GIT_HASH {
        Some(hash) => println!("mold {version} ({hash}; compatible with GNU ld / LLD MinGW)"),
        None => println!("mold {version} (compatible with GNU ld / LLD MinGW)"),
    }
}

pub fn print_help() {
    println!("OVERVIEW: mold PE/COFF MinGW/GNU linker\n");
    println!("USAGE: mold -m i386pep [options] file...\n");
    println!("OPTIONS:");
    println!("  -m <emul>                 Set emulation (i386pep)");
    println!("  -o <file>                 Write output to <file>");
    println!("  -L <dir>                  Add directory to library search path");
    println!("  -l <lib>                  Search for library <lib> (or -l:<filename>)");
    println!("  -Bstatic / -Bdynamic      Prefer static or dynamic/import libraries");
    println!("  -e, --entry=<sym>         Set entry point symbol");
    println!("  -u, --undefined=<sym>     Force symbol to be resolved");
    println!("  --subsystem=<val>         Specify PE subsystem (console, windows, ...)");
    println!("  --image-base=<addr>       Base address of the image");
    println!("  --stack=<res[,com]>       Stack reserve and commit sizes");
    println!("  --heap=<res[,com]>        Heap reserve and commit sizes");
    println!("  -v, --version             Display version information");
    println!("  --help                    Display available options");
}

pub fn parse_args(args: &[Cow<'_, OsStr>]) -> ParsedArgs {
    let mut parsed = ParsedArgs {
        mingw: true,
        ..ParsedArgs::default()
    };

    let mut tokens = Vec::new();
    let mut static_mode = false;
    let mut whole_archive = false;
    let mut i = 1;

    while i < args.len() {
        let raw = args[i].to_string_lossy();
        let s = raw.as_ref();
        i += 1;

        if s == "--" {
            while i < args.len() {
                tokens.push(InputToken::File {
                    path: PathBuf::from(&*args[i]),
                    whole_archive,
                });
                i += 1;
            }
            break;
        }

        if !s.starts_with('-') || s == "-" {
            tokens.push(InputToken::File { path: PathBuf::from(s), whole_archive });
            continue;
        }

        // Normalize `--foo` to `-foo` style checks cleanly while preserving exact matching.
        let opt = s.strip_prefix("--").map(|r| Cow::Owned(format!("-{r}"))).unwrap_or(Cow::Borrowed(s));
        let k = opt.as_ref();

        if k == "-help" || s == "-h" {
            parsed.help = true;
        } else if s == "-v" || s == "--version" || s == "-V" {
            parsed.version = true;
        } else if k == "-verbose" || s == "-t" || k == "-trace" {
            parsed.verbose = true;
        } else if k == "-o" || k == "-output" {
            let v = next_arg(args, &mut i, s);
            parsed.output = Some(PathBuf::from(v.as_ref()));
        } else if let Some(v) = s.strip_prefix("-o") {
            parsed.output = Some(PathBuf::from(v));
        } else if let Some(v) = k.strip_prefix("-output=") {
            parsed.output = Some(PathBuf::from(v));
        } else if k == "-L" || k == "-library-path" {
            let v = next_arg(args, &mut i, s);
            parsed.lib_paths.push(PathBuf::from(v.as_ref()));
        } else if let Some(v) = s.strip_prefix("-L") {
            parsed.lib_paths.push(PathBuf::from(v));
        } else if let Some(v) = k.strip_prefix("-library-path=") {
            parsed.lib_paths.push(PathBuf::from(v));
        } else if k == "-l" || k == "-library" {
            let v = next_arg(args, &mut i, s);
            tokens.push(InputToken::Lib {
                spec: v.into_owned(),
                static_only: static_mode,
                whole_archive,
            });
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
            let v = next_arg(args, &mut i, s);
            parsed.machine = match v.as_ref() {
                "i386pep" => "x86_64",
                "i386pe" => "i386",
                "arm64pe" => "arm64",
                other => fatal!("unsupported PE emulation: {other}"),
            };
            parsed.explicit_machine = true;
        } else if let Some(v) = s.strip_prefix("-m") {
            if v == "windows" {
                parsed.subsystem = Subsystem::Windows;
            } else if v == "console" {
                parsed.subsystem = Subsystem::Console;
            } else {
                parsed.machine = match v {
                    "i386pep" => "x86_64",
                    "i386pe" => "i386",
                    "arm64pe" => "arm64",
                    other => fatal!("unsupported PE emulation: {other}"),
                };
                parsed.explicit_machine = true;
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
            parsed.entry = Some(next_arg(args, &mut i, s).into_owned());
        } else if let Some(v) = k.strip_prefix("-e").filter(|_| {
            s.starts_with("-e")
                && !matches!(k, "-end-group" | "-eh-frame-hdr")
                && !s.starts_with("-entry")
                && !s.starts_with("-enable")
                && !s.starts_with("-exclude")
                && !s.starts_with("-export")
                && !s.starts_with("-error")
        }) {
            parsed.entry = Some(v.to_owned());
        } else if let Some(v) = k.strip_prefix("-entry=") {
            parsed.entry = Some(v.to_owned());
        } else if matches!(k, "-u" | "-undefined" | "-require-defined") {
            parsed.forced_undefined.push(next_arg(args, &mut i, s).into_owned());
        } else if let Some(v) = k.strip_prefix("-undefined=").or_else(|| k.strip_prefix("-require-defined=")) {
            parsed.forced_undefined.push(v.to_owned());
        } else if let Some(v) = s.strip_prefix("-u") {
            parsed.forced_undefined.push(v.to_owned());
        } else if k == "-subsystem" {
            let v = next_arg(args, &mut i, s).replace(':', ",");
            let (sub, ver) = parse_subsystem(&v);
            parsed.subsystem = sub;
            if let Some((maj, min)) = ver {
                parsed.subsystem_major = maj;
                parsed.subsystem_minor = min;
            }
        } else if let Some(v) = k.strip_prefix("-subsystem=") {
            let norm = v.replace(':', ",");
            let (sub, ver) = parse_subsystem(&norm);
            parsed.subsystem = sub;
            if let Some((maj, min)) = ver {
                parsed.subsystem_major = maj;
                parsed.subsystem_minor = min;
            }
        } else if k == "-image-base" {
            let v = next_arg(args, &mut i, s);
            parsed.image_base = Some(parse_u64("--image-base", &v));
        } else if let Some(v) = k.strip_prefix("-image-base=") {
            parsed.image_base = Some(parse_u64("--image-base", v));
        } else if k == "-stack" {
            let v = next_arg(args, &mut i, s);
            parse_pair_u64("--stack", &v, &mut parsed.stack_reserve, &mut parsed.stack_commit);
        } else if let Some(v) = k.strip_prefix("-stack=") {
            parse_pair_u64("--stack", v, &mut parsed.stack_reserve, &mut parsed.stack_commit);
        } else if k == "-heap" {
            let v = next_arg(args, &mut i, s);
            parse_pair_u64("--heap", &v, &mut parsed.heap_reserve, &mut parsed.heap_commit);
        } else if let Some(v) = k.strip_prefix("-heap=") {
            parse_pair_u64("--heap", v, &mut parsed.heap_reserve, &mut parsed.heap_commit);
        } else if k == "-section-alignment" {
            let v = next_arg(args, &mut i, s);
            parsed.section_align = parse_u64("--section-alignment", &v) as u32;
        } else if let Some(v) = k.strip_prefix("-section-alignment=") {
            parsed.section_align = parse_u64("--section-alignment", v) as u32;
        } else if k == "-file-alignment" {
            let v = next_arg(args, &mut i, s);
            parsed.file_align = parse_u64("--file-alignment", &v) as u32;
        } else if let Some(v) = k.strip_prefix("-file-alignment=") {
            parsed.file_align = parse_u64("--file-alignment", v) as u32;
        } else if k == "-defsym" {
            let v = next_arg(args, &mut i, s);
            let (lhs, rhs) = v
                .split_once('=')
                .unwrap_or_else(|| fatal!("invalid --defsym argument: {v}"));
            if let Some(num) = try_parse_int(rhs) {
                parsed.abs_defs.push((lhs.to_owned(), num));
            } else {
                parsed.alternate_names.push((lhs.to_owned(), rhs.to_owned()));
            }
        } else if let Some(v) = k.strip_prefix("-defsym=") {
            let (lhs, rhs) = v
                .split_once('=')
                .unwrap_or_else(|| fatal!("invalid --defsym argument: {v}"));
            if let Some(num) = try_parse_int(rhs) {
                parsed.abs_defs.push((lhs.to_owned(), num));
            } else {
                parsed.alternate_names.push((lhs.to_owned(), rhs.to_owned()));
            }
        } else if k == "-dynamicbase" {
            parsed.dynamic_base = Some(true);
        } else if matches!(k, "-disable-dynamicbase" | "-no-dynamicbase") {
            parsed.dynamic_base = Some(false);
        } else if k == "-nxcompat" {
            parsed.nx_compat = true;
        } else if matches!(k, "-disable-nxcompat" | "-no-nxcompat") {
            parsed.nx_compat = false;
        } else if k == "-high-entropy-va" {
            parsed.high_entropy_va = true;
        } else if matches!(k, "-disable-high-entropy-va" | "-no-high-entropy-va") {
            parsed.high_entropy_va = false;
        } else if k == "-large-address-aware" {
            parsed.large_address_aware = true;
            parsed.large_address_aware_set = true;
        } else if k == "-disable-large-address-aware" {
            parsed.large_address_aware = false;
            parsed.large_address_aware_set = true;
        } else if k == "-no-entry" {
            parsed.no_entry = true;
        } else if k == "-shared" {
            parsed.dll = true;
        } else if k == "-export-all-symbols" {
            parsed.export_all_symbols = true;
        } else if k == "-exclude-all-symbols" {
            parsed.exclude_all_symbols = true;
        } else if matches!(k, "-k" | "-kill-at") {
            parsed.kill_at = true;
        } else if k == "-output-def" {
            parsed.output_def = Some(PathBuf::from(next_arg(args, &mut i, s).as_ref()));
        } else if let Some(v) = k.strip_prefix("-output-def=") {
            parsed.output_def = Some(PathBuf::from(v));
        } else if k == "-exclude-symbols" {
            let v = next_arg(args, &mut i, s);
            for item in v.split([',', ':']) {
                if !item.is_empty() {
                    parsed.exclude_symbols.insert(item.to_owned());
                }
            }
        } else if let Some(v) = k.strip_prefix("-exclude-symbols=") {
            for item in v.split([',', ':']) {
                if !item.is_empty() {
                    parsed.exclude_symbols.insert(item.to_owned());
                }
            }
        } else if k == "-exclude-libs" {
            let v = next_arg(args, &mut i, s);
            for item in v.split([',', ':']) {
                if !item.is_empty() {
                    parsed.exclude_libs.insert(item.to_ascii_lowercase());
                }
            }
        } else if let Some(v) = k.strip_prefix("-exclude-libs=") {
            for item in v.split([',', ':']) {
                if !item.is_empty() {
                    parsed.exclude_libs.insert(item.to_ascii_lowercase());
                }
            }
        } else if k == "-out-implib" {
            parsed.implib = Some(PathBuf::from(next_arg(args, &mut i, s).as_ref()));
        } else if let Some(v) = k.strip_prefix("-out-implib=") {
            parsed.implib = Some(PathBuf::from(v));
        } else if k == "-tsaware" {
            parsed.ts_aware = Some(true);
        } else if k == "-disable-tsaware" {
            parsed.ts_aware = Some(false);
        } else if k == "-appcontainer" {
            parsed.app_container = true;
        } else if k == "-disable-appcontainer" {
            parsed.app_container = false;
        } else if k == "-enable-reloc-section" {
            parsed.fixed = false;
        } else if k == "-disable-reloc-section" {
            parsed.fixed = true;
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
            let _ = next_arg(args, &mut i, s);
        } else if k == "-icf" {
            let v = next_arg(args, &mut i, s);
            parsed.opt_icf = if v.eq_ignore_ascii_case("none") {
                crate::cmdline::IcfMode::None
            } else if v.eq_ignore_ascii_case("safe") {
                crate::cmdline::IcfMode::Safe
            } else if v.eq_ignore_ascii_case("all") {
                crate::cmdline::IcfMode::All
            } else {
                fatal!("unknown --icf value: {v}");
            };
        } else if k == "-gc-sections" {
            parsed.opt_ref = Some(true);
        } else if k == "-no-gc-sections" {
            parsed.opt_ref = Some(false);
        } else if k == "-icf=none" {
            parsed.opt_icf = crate::cmdline::IcfMode::None;
        } else if k == "-icf=safe" {
            parsed.opt_icf = crate::cmdline::IcfMode::Safe;
        } else if k == "-icf=all" {
            parsed.opt_icf = crate::cmdline::IcfMode::All;
        } else if k == "-fat-lto-objects" {
            parsed.fat_lto_objects = true;
        } else if k == "-no-fat-lto-objects" {
            parsed.fat_lto_objects = false;
        } else if k == "-lto-library" || k == "-lto_library" {
            parsed.lto_library = Some(PathBuf::from(next_arg(args, &mut i, s).as_ref()));
        } else if let Some(v) = k.strip_prefix("-lto-library=").or_else(|| k.strip_prefix("-lto_library=")) {
            parsed.lto_library = Some(PathBuf::from(v));
        } else if k == "-thinlto-cache-dir" {
            parsed.lto_cache_dir = Some(PathBuf::from(next_arg(args, &mut i, s).as_ref()));
        } else if let Some(v) = k.strip_prefix("-thinlto-cache-dir=") {
            parsed.lto_cache_dir = Some(PathBuf::from(v));
        } else if k == "-thinlto-cache-policy" {
            parsed.lto_cache_policy = Some(next_arg(args, &mut i, s).into_owned());
        } else if let Some(v) = k.strip_prefix("-thinlto-cache-policy=") {
            parsed.lto_cache_policy = Some(v.to_owned());
        } else if k == "-mllvm" {
            parsed.mllvm.push(next_arg(args, &mut i, s).as_bytes().to_vec());
        } else if let Some(v) = k.strip_prefix("-mllvm=") {
            parsed.mllvm.push(v.as_bytes().to_vec());
        } else if let Some(v) = k.strip_prefix("-plugin-opt=") {
            if let Some(dir) = v.strip_prefix("cache-dir=") {
                parsed.lto_cache_dir = Some(PathBuf::from(dir));
            } else if let Some(pol) = v.strip_prefix("cache-policy=") {
                parsed.lto_cache_policy = Some(pol.to_owned());
            } else if let Some(cpu) = v.strip_prefix("mcpu=") {
                parsed.lto_cpu = Some(cpu.to_owned());
            } else if let Some(m) = v.strip_prefix("-mllvm=") {
                parsed.mllvm.push(m.as_bytes().to_vec());
            }
        } else if matches!(k, "-s" | "-strip-all" | "-S" | "-strip-debug") {
            parsed.strip_debug = true;
        } else if k == "-pdb" {
            let v = next_arg(args, &mut i, s);
            if !v.is_empty() {
                parsed.pdb_path = Some(PathBuf::from(v.as_ref()));
            }
            parsed.debug_info = true;
        } else if let Some(v) = k.strip_prefix("-pdb=") {
            if !v.is_empty() {
                parsed.pdb_path = Some(PathBuf::from(v));
            }
            parsed.debug_info = true;
        } else if matches!(
            k,
            "-("
                | "-)"
                | "-start-group"
                | "-end-group"
                | "-as-needed"
                | "-no-as-needed"
                | "-build-id"
                | "-enable-auto-import"
                | "-disable-auto-import"
                | "-enable-runtime-pseudo-reloc"
                | "-disable-runtime-pseudo-reloc"
                | "-enable-stdcall-fixup"
                | "-disable-stdcall-fixup"
                | "-enable-auto-image-base"
                | "-disable-auto-image-base"
                | "-enable-extra-pe-debug"
                | "-tsaware"
                | "-disable-tsaware"
                | "-allow-multiple-definition"
                | "-fatal-warnings"
                | "-no-fatal-warnings"
                | "-color-diagnostics"
                | "-no-color-diagnostics"
                | "-eh-frame-hdr"
                | "-no-undefined"
                | "-allow-shlib-undefined"
                | "-enable-long-section-names"
                | "-disable-long-section-names"
                | "-no-insert-timestamp"
                | "-pie"
                | "-no-pie"
        ) || k.starts_with("-O")
            || k.starts_with("-sysroot=")
            || k.starts_with("-build-id=")
            || k.starts_with("-Map=")
            || k.starts_with("-threads=")
            || k.starts_with("-major-")
            || k.starts_with("-minor-")
            || k.starts_with("-error-limit=")
            || k.starts_with("-color-diagnostics=")
            || k.starts_with("-sort-section")
        {
            // Accepted GNU/MinGW flags that either have default-on behavior or are not needed for MVP.
        } else {
            fatal!("unknown option: {s}");
        }
    }

    if let Some(lib_env) = std::env::var_os("LIB") {
        for dir in std::env::split_paths(&lib_env) {
            if !dir.as_os_str().is_empty() {
                parsed.lib_paths.push(dir);
            }
        }
    }

    for tok in tokens {
        let (path, wa) = match tok {
            InputToken::File { path, whole_archive: wa } => {
                if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("def")) {
                    parsed.def_files.push(path);
                    continue;
                }
                (path, wa)
            }
            InputToken::Lib { spec, static_only, whole_archive: wa } => {
                let path = resolve_mingw_library(&spec, static_only, &parsed.lib_paths)
                    .unwrap_or_else(|| fatal!("unable to find library -l{spec}"));
                (path, wa)
            }
        };
        let idx = parsed.inputs.len();
        parsed.inputs.push(path);
        if wa {
            parsed.whole_archive_indices.insert(idx);
        }
    }

    parsed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_args(items: &[&str]) -> Vec<Cow<'static, OsStr>> {
        items.iter().map(|s| Cow::Owned(OsStr::new(s).to_owned())).collect()
    }

    #[test]
    fn parses_gnu_mingw_flags() {
        let dir = std::env::temp_dir().join("mold_mingw_flag_test");
        let _ = std::fs::create_dir_all(&dir);
        let dummy_lib = dir.join("libfoo.dll.a");
        std::fs::write(&dummy_lib, b"").unwrap();
        let l_flag = format!("-L{}", dir.display());

        let parsed = parse_args(&to_args(&[
            "ld.lld",
            "-m",
            "i386pep",
            "-Bdynamic",
            "-o",
            "out.exe",
            &l_flag,
            "crt2.o",
            "-Bstatic",
            "--whole-archive",
            "bar.a",
            "--no-whole-archive",
            "-Bdynamic",
            "-lfoo",
            "--subsystem",
            "windows:6.1",
            "--nxcompat",
            "--gc-sections",
            "--kill-at",
            "--exclude-all-symbols",
            "--output-def=out.def",
            "--exclude-symbols=sym_a,sym_b",
            "--exclude-libs=libfoo.a:libbar.a",
            "--sysroot=D:/msys64/mingw64",
            "--icf",
            "all",
            "--defsym",
            "my_abs=0x1234",
            "--defsym=alias_a=target_b",
            "--thinlto-cache-policy=prune_interval=10m:cache_size=25%",
            "-plugin-opt=mcpu=x86-64",
            "-u",
            "forced_sym",
            "--no-fat-lto-objects",
            "--fat-lto-objects",
        ]));

        assert!(parsed.mingw);
        assert_eq!(parsed.machine, "x86_64");
        assert_eq!(parsed.output.as_deref(), Some(Path::new("out.exe")));
        assert_eq!(parsed.subsystem, Subsystem::Windows);
        assert_eq!((parsed.subsystem_major, parsed.subsystem_minor), (6, 1));
        assert_eq!(parsed.abs_defs, vec![("my_abs".to_owned(), 0x1234)]);
        assert_eq!(parsed.alternate_names, vec![("alias_a".to_owned(), "target_b".to_owned())]);
        assert_eq!(parsed.forced_undefined, vec!["forced_sym".to_owned()]);
        assert_eq!(parsed.inputs, vec![PathBuf::from("crt2.o"), PathBuf::from("bar.a"), dummy_lib]);
        assert!(parsed.whole_archive_indices.contains(&1));
        assert!(!parsed.whole_archive_indices.contains(&0));
        assert!(parsed.kill_at);
        assert!(parsed.exclude_all_symbols);
        assert_eq!(parsed.output_def.as_deref(), Some(Path::new("out.def")));
        assert!(parsed.exclude_symbols.contains("sym_a"));
        assert!(parsed.exclude_symbols.contains("sym_b"));
        assert!(parsed.exclude_libs.contains("libfoo.a"));
        assert!(parsed.exclude_libs.contains("libbar.a"));
        assert_eq!(parsed.opt_icf, crate::cmdline::IcfMode::All);
        assert!(parsed.fat_lto_objects);
        assert_eq!(
            parsed.lto_cache_policy.as_deref(),
            Some("prune_interval=10m:cache_size=25%")
        );
        assert_eq!(parsed.lto_cpu.as_deref(), Some("x86-64"));

        let pe32 = parse_args(&to_args(&["ld", "--fat-lto-objects", "--no-fat-lto-objects", "-m", "i386pe", "a.o"]));
        assert_eq!(pe32.machine, "i386");
        assert!(!pe32.fat_lto_objects);
        let pe_arm = parse_args(&to_args(&[
            "ld", "-m", "arm64pe", "--start-group", "a.o", "-end-group", "-build-id", "-eh-frame-hdr", "b.o",
        ]));
        assert_eq!(pe_arm.machine, "arm64");
        assert!(pe_arm.entry.is_none());
        assert_eq!(pe_arm.inputs, vec![PathBuf::from("a.o"), PathBuf::from("b.o")]);
        assert_eq!(pe_arm.machine, "arm64");

        let rsp_path = dir.join("quoted.rsp");
        std::fs::write(&rsp_path, "\"-m\" 'i386pep' \"foo.o\"\n").unwrap();
        assert!(has_pe_emulation(&[
            OsString::from("mold"),
            OsString::from(format!("@{}", rsp_path.display())),
        ]));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
