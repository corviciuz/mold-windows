//! Command line and `.drectve` parsing for the PE/COFF (`link.exe` / `lld-link`) driver.
//!
//! Options accept `/`, `-`, or `--` prefixes and are matched ASCII
//! case-insensitively.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use mold_common::{fatal, warn};

use crate::arch;
use crate::def::{ExportSpec, parse_export_arg};
use crate::pe::*;

pub static VERSION_BANNER: LazyLock<String> = LazyLock::new(|| {
    let version = env!("CARGO_PKG_VERSION");
    match mold_common::GIT_HASH {
        Some(hash) => format!("mold-coff {version} ({hash}; compatible with lld-link)"),
        None => format!("mold-coff {version} (compatible with lld-link)"),
    }
});

pub fn print_version() {
    println!("{}", *VERSION_BANNER);
}

pub fn print_help() {
    println!("OVERVIEW: mold PE/COFF linker (lld-link / link.exe compatible)\n");
    println!("USAGE: lld-link [options] file...\n");
    println!("OPTIONS:");
    println!("  /?, /help               Display available options");
    println!("  /align:<value>          Section alignment");
    println!("  /alternatename:<value>  Define weak alias (from=to)");
    println!("  /base:<value>           Base address of the program");
    println!("  /defaultlib:<value>     Add default library to search");
    println!("  /entry:<value>          Name of entry point symbol");
    println!("  /filealign:<value>      File alignment");
    println!("  /fixed[:no]             Disable/enable base relocations");
    println!("  /heap:<reserve[,commit]> Heap reserve and commit sizes");
    println!("  /include:<value>        Force symbol to be added to symbol table");
    println!("  /libpath:<value>        Additional library search path");
    println!("  /machine:<value>        Target platform (x64, x86, arm64)");
    println!("  /merge:<from>=<to>      Merge sections");
    println!("  /nodefaultlib[:<value>] Ignore default libraries");
    println!("  /nologo                 Suppress copyright message");
    println!("  /out:<value>            Path to file to write output");
    println!("  /pdbpagesize:<value>    Set PDB page size in bytes (4096, 8192, 16384, 32768)");
    println!("  /release                Set the PE header checksum");
    println!("  /repro                  Write a reproducer tar archive");
    println!("  /linkrepro:<dir>        Write reproducer tar archive into <dir>");
    println!("  /stack:<reserve[,commit]> Stack reserve and commit sizes");
    println!("  /subsystem:<value>      Specify subsystem (console, windows, ...)");
    println!("  /verbose                Print verbose linker progress");
    println!("  /version, --version     Display the version number and exit");
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Subsystem {
    #[default]
    Unknown,
    Console,
    Windows,
    Native,
    Posix,
    EfiApplication,
    EfiBootServiceDriver,
    EfiRuntimeDriver,
    BootApplication,
}

impl Subsystem {
    pub fn to_pe(self) -> u16 {
        match self {
            Self::Unknown | Self::Console => IMAGE_SUBSYSTEM_WINDOWS_CUI,
            Self::Windows => IMAGE_SUBSYSTEM_WINDOWS_GUI,
            Self::Native => IMAGE_SUBSYSTEM_NATIVE,
            Self::Posix => IMAGE_SUBSYSTEM_POSIX_CUI,
            Self::EfiApplication => IMAGE_SUBSYSTEM_EFI_APPLICATION,
            Self::EfiBootServiceDriver => IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER,
            Self::EfiRuntimeDriver => IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER,
            Self::BootApplication => IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ManifestMode {
    #[default]
    None,
    Sidecar,
    Embed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IcfMode {
    #[default]
    None,
    Safe,
    All,
}

#[derive(Debug)]
pub struct ParsedArgs {
    pub machine: &'static str,
    pub output: Option<PathBuf>,
    pub inputs: Vec<PathBuf>,
    pub lib_paths: Vec<PathBuf>,
    pub default_libs: Vec<String>,
    pub nodefaultlib_all: bool,
    pub no_default_libs: HashSet<String>,
    pub forced_undefined: Vec<String>,
    pub alternate_names: Vec<(String, String)>,
    pub merges: Vec<(String, String)>,
    pub sections: Vec<(String, u32)>,
    pub subsystem: Subsystem,
    pub subsystem_major: u16,
    pub subsystem_minor: u16,
    pub entry: Option<String>,
    pub section_align: u32,
    pub file_align: u32,
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub image_base: Option<u64>,
    pub fixed: bool,
    pub dynamic_base: Option<bool>,
    pub high_entropy_va: bool,
    pub nx_compat: bool,
    pub large_address_aware: bool,
    pub large_address_aware_set: bool,
    pub release: bool,
    pub verbose: bool,
    pub version: bool,
    pub help: bool,
    pub mingw: bool,
    pub explicit_machine: bool,
    pub safeseh: Option<bool>,
    pub whole_archive_indices: HashSet<usize>,
    pub abs_defs: Vec<(String, u64)>,
    pub dll: bool,
    pub no_entry: bool,
    pub implib: Option<PathBuf>,
    pub no_implib: bool,
    pub def_files: Vec<PathBuf>,
    pub exports: Vec<ExportSpec>,
    pub delay_loads: HashSet<String>,
    pub delay_unload: bool,
    pub export_all_symbols: bool,
    pub manifest_mode: ManifestMode,
    pub manifest_file: Option<PathBuf>,
    pub manifest_input: Option<PathBuf>,
    pub manifest_uac: Option<String>,
    pub manifest_deps: Vec<String>,
    pub ts_aware: Option<bool>,
    pub app_container: bool,
    pub integrity_check: bool,
    pub cet_compat: bool,
    pub guard_cf: bool,
    pub guard_longjmp: bool,
    pub guard_ehcont: bool,
    pub force_unresolved: bool,
    pub force_multiple: bool,
    pub whole_archive_all: bool,
    pub whole_archive_libs: HashSet<String>,
    pub image_version: (u16, u16),
    pub os_version: Option<(u16, u16)>,
    pub stats: bool,
    pub timestamp: u32,
    pub brepro: bool,
    pub opt_ref: Option<bool>,
    pub opt_icf: IcfMode,
    pub fat_lto_objects: bool,
    pub lto_library: Option<PathBuf>,
    pub lto_cache_dir: Option<PathBuf>,
    pub lto_cache_policy: Option<String>,
    pub lto_cpu: Option<String>,
    pub mllvm: Vec<Vec<u8>>,
    pub debug_info: bool,
    pub pdb_path: Option<PathBuf>,
    pub pdb_alt_path: Option<PathBuf>,
    pub pdb_stripped_path: Option<PathBuf>,
    pub pdb_source_paths: Vec<PathBuf>,
    pub pdb_page_size: Option<u32>,
    pub natvis: Vec<PathBuf>,
    pub map: Option<PathBuf>,
    pub repro: bool,
    pub linkrepro_dir: Option<PathBuf>,
    pub ignore_env: bool,
    pub functionpadmin: bool,
    pub unsupported_warnings: Vec<String>,
    pub strip_debug: bool,
    pub output_def: Option<PathBuf>,
    pub kill_at: bool,
    pub exclude_all_symbols: bool,
    pub exclude_symbols: HashSet<String>,
    pub exclude_libs: HashSet<String>,
}

impl Default for ParsedArgs {
    fn default() -> Self {
        Self {
            machine: "x86_64",
            output: None,
            inputs: Vec::new(),
            lib_paths: Vec::new(),
            default_libs: Vec::new(),
            nodefaultlib_all: false,
            no_default_libs: HashSet::new(),
            forced_undefined: Vec::new(),
            alternate_names: Vec::new(),
            merges: Vec::new(),
            sections: Vec::new(),
            subsystem: Subsystem::Unknown,
            subsystem_major: 6,
            subsystem_minor: 0,
            entry: None,
            section_align: 4096,
            file_align: 512,
            stack_reserve: 1024 * 1024,
            stack_commit: 4096,
            heap_reserve: 1024 * 1024,
            heap_commit: 4096,
            image_base: None,
            fixed: false,
            dynamic_base: None,
            high_entropy_va: true,
            nx_compat: true,
            large_address_aware: true,
            large_address_aware_set: false,
            release: false,
            verbose: false,
            version: false,
            help: false,
            mingw: false,
            explicit_machine: false,
            safeseh: None,
            whole_archive_indices: HashSet::new(),
            abs_defs: Vec::new(),
            dll: false,
            no_entry: false,
            implib: None,
            no_implib: false,
            def_files: Vec::new(),
            exports: Vec::new(),
            delay_loads: HashSet::new(),
            delay_unload: false,
            export_all_symbols: false,
            manifest_mode: ManifestMode::None,
            manifest_file: None,
            manifest_input: None,
            manifest_uac: None,
            manifest_deps: Vec::new(),
            ts_aware: None,
            app_container: false,
            integrity_check: false,
            cet_compat: false,
            guard_cf: false,
            guard_longjmp: true,
            guard_ehcont: false,
            force_unresolved: false,
            force_multiple: false,
            whole_archive_all: false,
            whole_archive_libs: HashSet::new(),
            image_version: (0, 0),
            os_version: None,
            stats: false,
            timestamp: 0,
            brepro: false,
            opt_ref: None,
            opt_icf: IcfMode::None,
            fat_lto_objects: false,
            lto_library: None,
            lto_cache_dir: None,
            lto_cache_policy: None,
            lto_cpu: None,
            mllvm: Vec::new(),
            debug_info: false,
            pdb_path: None,
            pdb_alt_path: None,
            pdb_stripped_path: None,
            pdb_source_paths: Vec::new(),
            pdb_page_size: None,
            natvis: Vec::new(),
            map: None,
            repro: std::env::var_os("MOLD_REPRO").is_some_and(|v| !v.is_empty()),
            linkrepro_dir: None,
            ignore_env: false,
            functionpadmin: false,
            unsupported_warnings: Vec::new(),
            strip_debug: false,
            output_def: None,
            kill_at: false,
            exclude_all_symbols: false,
            exclude_symbols: HashSet::new(),
            exclude_libs: HashSet::new(),
        }
    }
}

fn strip_option_prefix(s: &str) -> Option<(bool, &str)> {
    if let Some(rest) = s.strip_prefix("--") {
        Some((false, rest))
    } else if let Some(rest) = s.strip_prefix('/') {
        Some((true, rest))
    } else if let Some(rest) = s.strip_prefix('-') {
        Some((false, rest))
    } else {
        None
    }
}

fn split_key_value(opt: &str) -> (&str, Option<&str>) {
    match opt.find([':', '=']) {
        Some(i) => (&opt[..i], Some(&opt[i + 1..])),
        None => (opt, None),
    }
}

pub(crate) fn parse_u64(opt: &str, s: &str) -> u64 {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or_else(|_| fatal!("{opt}: invalid number: {s}"))
    } else {
        s.parse::<u64>().unwrap_or_else(|_| fatal!("{opt}: invalid number: {s}"))
    }
}

pub(crate) fn parse_pair_u64(opt: &str, s: &str, reserve: &mut u64, commit: &mut u64) {
    if let Some((a, b)) = s.split_once(',') {
        if !a.is_empty() {
            *reserve = parse_u64(opt, a);
        }
        if !b.is_empty() {
            *commit = parse_u64(opt, b);
        }
    } else {
        *reserve = parse_u64(opt, s);
    }
}

fn parse_bool_suffix(opt: &str, val: Option<&str>) -> bool {
    match val {
        None => true,
        Some(v) if v.eq_ignore_ascii_case("no") => false,
        Some(v) if v.eq_ignore_ascii_case("yes") => true,
        Some(v) => fatal!("unknown {opt} option: {v}"),
    }
}

pub(crate) fn parse_subsystem(s: &str) -> (Subsystem, Option<(u16, u16)>) {
    let (name, ver) = match s.split_once(',') {
        Some((n, v)) => (n, Some(v)),
        None => (s, None),
    };
    let sub = if name.eq_ignore_ascii_case("default") {
        Subsystem::Unknown
    } else if name.eq_ignore_ascii_case("console") {
        Subsystem::Console
    } else if name.eq_ignore_ascii_case("windows") {
        Subsystem::Windows
    } else if name.eq_ignore_ascii_case("native") {
        Subsystem::Native
    } else if name.eq_ignore_ascii_case("posix") {
        Subsystem::Posix
    } else if name.eq_ignore_ascii_case("efi_application") {
        Subsystem::EfiApplication
    } else if name.eq_ignore_ascii_case("efi_boot_service_driver") {
        Subsystem::EfiBootServiceDriver
    } else if name.eq_ignore_ascii_case("efi_runtime_driver") {
        Subsystem::EfiRuntimeDriver
    } else if name.eq_ignore_ascii_case("boot_application") {
        Subsystem::BootApplication
    } else {
        fatal!("unknown /subsystem: value: {s}");
    };

    let parsed_ver = ver.map(|v| {
        if let Some((maj, min)) = v.split_once('.') {
            let maj = maj.parse::<u16>().unwrap_or_else(|_| fatal!("invalid subsystem version: {v}"));
            let min = min.parse::<u16>().unwrap_or_else(|_| fatal!("invalid subsystem version: {v}"));
            (maj, min)
        } else {
            let maj = v.parse::<u16>().unwrap_or_else(|_| fatal!("invalid subsystem version: {v}"));
            (maj, 0)
        }
    });
    (sub, parsed_ver)
}

pub fn normalize_lib_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".lib") || lower.ends_with(".a") || lower.ends_with(".obj") || lower.ends_with(".o") {
        lower
    } else {
        format!("{lower}.lib")
    }
}

/// Applies one linker flag (`key` + optional `val`) shared between CLI and `.drectve`.
/// Returns `false` if `key` is unknown.
fn apply_flag(
    parsed: &mut ParsedArgs,
    key: &str,
    val: Option<&str>,
    from_directive: bool,
    fail_if_mismatch: &mut HashMap<String, String>,
) -> bool {
    if key.eq_ignore_ascii_case("defaultlib") {
        let v = val.unwrap_or_else(|| fatal!("missing value for /defaultlib:"));
        if !v.is_empty() {
            parsed.default_libs.push(normalize_lib_name(v));
        }
    } else if key.eq_ignore_ascii_case("nodefaultlib") {
        match val {
            None => parsed.nodefaultlib_all = true,
            Some(v) if !v.is_empty() => {
                parsed.no_default_libs.insert(normalize_lib_name(v));
            }
            Some(_) => parsed.nodefaultlib_all = true,
        }
    } else if key.eq_ignore_ascii_case("include") {
        let v = val.unwrap_or_else(|| fatal!("missing value for /include:"));
        parsed.forced_undefined.push(v.to_owned());
    } else if key.eq_ignore_ascii_case("alternatename") {
        let v = val.unwrap_or_else(|| fatal!("missing value for /alternatename:"));
        let (from, to) = v
            .split_once('=')
            .unwrap_or_else(|| fatal!("invalid /alternatename: value (expected from=to): {v}"));
        parsed.alternate_names.push((from.to_owned(), to.to_owned()));
    } else if key.eq_ignore_ascii_case("section") {
        let v = val.unwrap_or_else(|| fatal!("missing value for /section:"));
        let (name, attrs) = v
            .split_once(',')
            .unwrap_or_else(|| fatal!("invalid /section: value: {v}"));
        let mut flags = 0u32;
        for b in attrs.bytes() {
            match b.to_ascii_uppercase() {
                b'R' => flags |= IMAGE_SCN_MEM_READ,
                b'W' => flags |= IMAGE_SCN_MEM_WRITE,
                b'E' => flags |= IMAGE_SCN_MEM_EXECUTE,
                b'S' => flags |= IMAGE_SCN_MEM_SHARED,
                b'D' => flags |= IMAGE_SCN_MEM_DISCARDABLE,
                b'P' => flags |= IMAGE_SCN_MEM_NOT_PAGED,
                b'K' => flags |= IMAGE_SCN_MEM_NOT_CACHED,
                b'!' => {}
                _ => fatal!("unknown /section: attribute '{}' in {v}", b as char),
            }
        }
        // Match link.exe / origin/main: last /section: for a given section wins.
        if let Some(existing) = parsed.sections.iter_mut().find(|(n, _)| n == name) {
            existing.1 = flags;
        } else {
            parsed.sections.push((name.to_owned(), flags));
        }
    } else if key.eq_ignore_ascii_case("merge") {
        let v = val.unwrap_or_else(|| fatal!("missing value for /merge:"));
        let (from, to) = v
            .split_once('=')
            .unwrap_or_else(|| fatal!("invalid /merge: value (expected from=to): {v}"));
        // Match link.exe / origin/main: first /merge: for a given source section wins.
        if !parsed.merges.iter().any(|(f, _)| f == from) {
            parsed.merges.push((from.to_owned(), to.to_owned()));
        }
    } else if key.eq_ignore_ascii_case("subsystem") {
        let v = val.unwrap_or_else(|| fatal!("missing value for /subsystem:"));
        let (sub, ver) = parse_subsystem(v);
        parsed.subsystem = sub;
        if let Some((maj, min)) = ver {
            parsed.subsystem_major = maj;
            parsed.subsystem_minor = min;
        }
    } else if key.eq_ignore_ascii_case("entry") {
        let v = val.unwrap_or_else(|| fatal!("missing value for /entry:"));
        if !from_directive || parsed.entry.is_none() {
            parsed.entry = Some(v.to_owned());
        }
    } else if key.eq_ignore_ascii_case("stack") {
        let v = val.unwrap_or_else(|| fatal!("missing value for /stack:"));
        parse_pair_u64("/stack:", v, &mut parsed.stack_reserve, &mut parsed.stack_commit);
    } else if key.eq_ignore_ascii_case("heap") {
        let v = val.unwrap_or_else(|| fatal!("missing value for /heap:"));
        parse_pair_u64("/heap:", v, &mut parsed.heap_reserve, &mut parsed.heap_commit);
    } else if key.eq_ignore_ascii_case("export") {
        let v = val.unwrap_or_else(|| fatal!("missing value for /export:"));
        if !v.is_empty() {
            let mut spec = parse_export_arg(v);
            spec.from_directive = from_directive;
            parsed.exports.push(spec);
        }
    } else if key.eq_ignore_ascii_case("failifmismatch") {
        if let Some(v) = val
            && let Some((k, expected)) = v.split_once('=')
            && let Some(prev) = fail_if_mismatch.insert(k.to_owned(), expected.to_owned())
            && prev != expected
        {
            fatal!("/failifmismatch: mismatch detected for {k}: '{prev}' vs '{expected}'");
        }
    } else if !from_directive {
        if key.eq_ignore_ascii_case("version") && val.is_none() {
            parsed.version = true;
        } else if (key == "?" || key.eq_ignore_ascii_case("help")) && val.is_none() {
            parsed.help = true;
        } else if key.eq_ignore_ascii_case("verbose") {
            parsed.verbose = true;
        } else if key.eq_ignore_ascii_case("nologo") && val.is_none() {
            // Accepted banner suppression flag.
        } else if key.eq_ignore_ascii_case("dll") && val.is_none() {
            parsed.dll = true;
        } else if key.eq_ignore_ascii_case("noentry") && val.is_none() {
            parsed.no_entry = true;
        } else if key.eq_ignore_ascii_case("noimplib") && val.is_none() {
            parsed.no_implib = true;
        } else if key.eq_ignore_ascii_case("implib") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /implib:"));
            parsed.implib = Some(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("def") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /def:"));
            parsed.def_files.push(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("delayload") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /delayload:"));
            if !v.is_empty() {
                let lower = Path::new(v)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(v)
                    .to_ascii_lowercase();
                parsed.delay_loads.insert(lower);
            }
        } else if key.eq_ignore_ascii_case("delay") {
            match val.map(|v| v.to_ascii_lowercase()).as_deref() {
                Some("unload") => parsed.delay_unload = true,
                Some("nobind") => {}
                Some(v) => fatal!("unknown /delay: option: {v}"),
                None => fatal!("missing value for /delay:"),
            }
        } else if key.eq_ignore_ascii_case("out") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /out:"));
            parsed.output = Some(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("machine") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /machine:"));
            parsed.machine =
                arch::canonical_name(v).unwrap_or_else(|| fatal!("unknown /machine: value: {v}"));
            parsed.explicit_machine = true;
        } else if key.eq_ignore_ascii_case("libpath") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /libpath:"));
            parsed.lib_paths.push(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("align") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /align:"));
            let n = parse_u64("/align:", v);
            if !n.is_power_of_two() || n > u32::MAX as u64 {
                fatal!("/align: must be a power of two: {v}");
            }
            parsed.section_align = n as u32;
        } else if key.eq_ignore_ascii_case("filealign") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /filealign:"));
            let n = parse_u64("/filealign:", v);
            if !n.is_power_of_two() || !(512..=65536).contains(&n) {
                fatal!("/filealign: must be a power of two between 512 and 65536: {v}");
            }
            parsed.file_align = n as u32;
        } else if key.eq_ignore_ascii_case("base") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /base:"));
            let addr_str = v.split(',').next().unwrap_or(v);
            parsed.image_base = Some(parse_u64("/base:", addr_str));
        } else if key.eq_ignore_ascii_case("fixed") {
            parsed.fixed = parse_bool_suffix("/fixed", val);
        } else if key.eq_ignore_ascii_case("dynamicbase") {
            parsed.dynamic_base = Some(parse_bool_suffix("/dynamicbase", val));
        } else if key.eq_ignore_ascii_case("highentropyva") {
            parsed.high_entropy_va = parse_bool_suffix("/highentropyva", val);
        } else if key.eq_ignore_ascii_case("nxcompat") {
            parsed.nx_compat = parse_bool_suffix("/nxcompat", val);
        } else if key.eq_ignore_ascii_case("largeaddressaware") {
            parsed.large_address_aware = parse_bool_suffix("/largeaddressaware", val);
            parsed.large_address_aware_set = true;
        } else if key.eq_ignore_ascii_case("safeseh") {
            parsed.safeseh = Some(parse_bool_suffix("/safeseh", val));
        } else if key.eq_ignore_ascii_case("tsaware") {
            parsed.ts_aware = Some(parse_bool_suffix("/tsaware", val));
        } else if key.eq_ignore_ascii_case("appcontainer") {
            parsed.app_container = parse_bool_suffix("/appcontainer", val);
        } else if key.eq_ignore_ascii_case("integritycheck") {
            parsed.integrity_check = parse_bool_suffix("/integritycheck", val);
        } else if key.eq_ignore_ascii_case("cetcompat") {
            parsed.cet_compat = parse_bool_suffix("/cetcompat", val);
        } else if key.eq_ignore_ascii_case("guard") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /guard:"));
            for part in v.split(',') {
                let p = part.trim();
                if p.eq_ignore_ascii_case("cf") {
                    parsed.guard_cf = true;
                } else if p.eq_ignore_ascii_case("no") {
                    parsed.guard_cf = false;
                    parsed.guard_ehcont = false;
                } else if p.eq_ignore_ascii_case("nolongjmp") {
                    parsed.guard_longjmp = false;
                } else if p.eq_ignore_ascii_case("longjmp") {
                    parsed.guard_longjmp = true;
                } else if p.eq_ignore_ascii_case("ehcont") {
                    parsed.guard_ehcont = true;
                } else {
                    fatal!("unknown /guard: option: {p}");
                }
            }
        } else if key.eq_ignore_ascii_case("manifest") {
            match val {
                None => {
                    if parsed.manifest_mode == ManifestMode::None {
                        parsed.manifest_mode = ManifestMode::Sidecar;
                    }
                }
                Some(v) if v.eq_ignore_ascii_case("embed") => parsed.manifest_mode = ManifestMode::Embed,
                Some(v) if v.eq_ignore_ascii_case("no") => parsed.manifest_mode = ManifestMode::None,
                Some(v) => {
                    for part in v.split(',') {
                        let p = part.trim();
                        if p.eq_ignore_ascii_case("embed") {
                            parsed.manifest_mode = ManifestMode::Embed;
                        } else if p.eq_ignore_ascii_case("no") {
                            parsed.manifest_mode = ManifestMode::None;
                        }
                    }
                }
            }
        } else if key.eq_ignore_ascii_case("manifestfile") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /manifestfile:"));
            parsed.manifest_file = Some(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("manifestinput") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /manifestinput:"));
            parsed.manifest_input = Some(PathBuf::from(v));
            if parsed.manifest_mode == ManifestMode::None {
                parsed.manifest_mode = ManifestMode::Sidecar;
            }
        } else if key.eq_ignore_ascii_case("manifestuac") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /manifestuac:"));
            parsed.manifest_uac = Some(v.to_owned());
        } else if key.eq_ignore_ascii_case("manifestdependency") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /manifestdependency:"));
            parsed.manifest_deps.push(v.to_owned());
        } else if key.eq_ignore_ascii_case("wholearchive") {
            match val {
                None => parsed.whole_archive_all = true,
                Some(v) if v.is_empty() => parsed.whole_archive_all = true,
                Some(v) => {
                    let idx = parsed.inputs.len();
                    parsed.inputs.push(PathBuf::from(v));
                    parsed.whole_archive_indices.insert(idx);
                }
            }
        } else if key.eq_ignore_ascii_case("force") {
            match val {
                None => {
                    parsed.force_unresolved = true;
                    parsed.force_multiple = true;
                }
                Some(v) if v.eq_ignore_ascii_case("unresolved") => parsed.force_unresolved = true,
                Some(v) if v.eq_ignore_ascii_case("multiple") => parsed.force_multiple = true,
                Some(v) => fatal!("unknown /force: option: {v}"),
            }
        } else if key.eq_ignore_ascii_case("version") {
            // /version:<major[.minor]> (distinguished from standalone `/version` above).
            let v = val.unwrap();
            if let Some((maj, min)) = v.split_once('.') {
                parsed.image_version = (
                    maj.parse::<u16>().unwrap_or_else(|_| fatal!("invalid /version: {v}")),
                    min.parse::<u16>().unwrap_or_else(|_| fatal!("invalid /version: {v}")),
                );
            } else {
                parsed.image_version = (
                    v.parse::<u16>().unwrap_or_else(|_| fatal!("invalid /version: {v}")),
                    0,
                );
            }
        } else if key.eq_ignore_ascii_case("timestamp") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /timestamp:"));
            parsed.timestamp = parse_u64("/timestamp:", v) as u32;
        } else if key.eq_ignore_ascii_case("brepro") && val.is_none() {
            parsed.brepro = true;
        } else if key.eq_ignore_ascii_case("release") && val.is_none() {
            parsed.release = true;
        } else if key.eq_ignore_ascii_case("opt") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /opt:"));
            for part in v.split(',') {
                let p = part.trim();
                if p.eq_ignore_ascii_case("ref") {
                    parsed.opt_ref = Some(true);
                } else if p.eq_ignore_ascii_case("noref") {
                    parsed.opt_ref = Some(false);
                } else if p.eq_ignore_ascii_case("icf") {
                    parsed.opt_icf = IcfMode::All;
                } else if p.eq_ignore_ascii_case("noicf") {
                    parsed.opt_icf = IcfMode::None;
                } else if let Some(rest) = p.strip_prefix("icf=").or_else(|| p.strip_prefix("ICF=")) {
                    if rest.eq_ignore_ascii_case("all") {
                        parsed.opt_icf = IcfMode::All;
                    } else if rest.eq_ignore_ascii_case("safe") {
                        parsed.opt_icf = IcfMode::Safe;
                    } else if rest.eq_ignore_ascii_case("no") || rest.eq_ignore_ascii_case("none") || rest == "0" {
                        parsed.opt_icf = IcfMode::None;
                    } else if rest.parse::<u32>().is_ok() {
                        parsed.opt_icf = IcfMode::All;
                    } else {
                        fatal!("unknown /opt:icf option: {rest}");
                    }
                } else if p.eq_ignore_ascii_case("lbr")
                    || p.eq_ignore_ascii_case("nolbr")
                    || p.eq_ignore_ascii_case("win98")
                    || p.eq_ignore_ascii_case("nowin98")
                    || p.to_ascii_lowercase().starts_with("lldlto")
                {
                    // Accepted /OPT: options.
                } else {
                    fatal!("unknown /opt: option: {p}");
                }
            }
        } else if key.eq_ignore_ascii_case("ltcg") {
            // Bitcode/LTO objects trigger LTCG automatically when present.
        } else if key.eq_ignore_ascii_case("fat-lto-objects") {
            parsed.fat_lto_objects = !matches!(val, Some(v) if v.eq_ignore_ascii_case("no"));
        } else if key.eq_ignore_ascii_case("no-fat-lto-objects") {
            parsed.fat_lto_objects = false;
        } else if key.eq_ignore_ascii_case("lld-lto-cache")
            || key.eq_ignore_ascii_case("lldltocache")
            || key.eq_ignore_ascii_case("lto-cache")
            || key.eq_ignore_ascii_case("ltocache")
        {
            let v = val.unwrap_or_else(|| fatal!("missing value for /{key}:"));
            parsed.lto_cache_dir = Some(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("lld-lto-cache-policy")
            || key.eq_ignore_ascii_case("lldltocachepolicy")
        {
            let v = val.unwrap_or_else(|| fatal!("missing value for /{key}:"));
            parsed.lto_cache_policy = Some(v.to_owned());
        } else if key.eq_ignore_ascii_case("lto-library") || key.eq_ignore_ascii_case("ltolibrary") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /{key}:"));
            parsed.lto_library = Some(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("mllvm") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /mllvm:"));
            parsed.mllvm.push(v.as_bytes().to_vec());
        } else if key.eq_ignore_ascii_case("debug") {
            match val {
                None => parsed.debug_info = true,
                Some(v) => {
                    for part in v.split(',') {
                        let p = part.trim();
                        if p.eq_ignore_ascii_case("none") {
                            parsed.debug_info = false;
                        } else if p.eq_ignore_ascii_case("full")
                            || p.eq_ignore_ascii_case("dwarf")
                            || p.eq_ignore_ascii_case("ghash")
                            || p.eq_ignore_ascii_case("gchash")
                            || p.eq_ignore_ascii_case("fastlink")
                        {
                            parsed.debug_info = true;
                        } else if p.eq_ignore_ascii_case("nodwarf") {
                            parsed.strip_debug = true;
                        } else if p.eq_ignore_ascii_case("nopdb") {
                            // Accepted /DEBUG modifiers.
                        } else {
                            fatal!("unknown /debug: option: {p}");
                        }
                    }
                }
            }
        } else if key.eq_ignore_ascii_case("pdb") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /pdb:"));
            parsed.pdb_path = Some(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("pdbaltpath") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /pdbaltpath:"));
            parsed.pdb_alt_path = Some(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("pdbstripped") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /pdbstripped:"));
            parsed.pdb_stripped_path = Some(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("pdbsourcepath") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /pdbsourcepath:"));
            parsed.pdb_source_paths.push(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("pdbpagesize") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /pdbpagesize:"));
            let sz = parse_u64("/pdbpagesize", v);
            if !matches!(sz, 4096 | 8192 | 16384 | 32768) {
                fatal!("unsupported /pdbpagesize: value: {sz}");
            }
            parsed.pdb_page_size = Some(sz as u32);
        } else if key.eq_ignore_ascii_case("kill-at") {
            parsed.kill_at = true;
        } else if key.eq_ignore_ascii_case("repro") {
            parsed.repro = true;
        } else if key.eq_ignore_ascii_case("linkrepro") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /linkrepro:"));
            parsed.repro = true;
            parsed.linkrepro_dir = Some(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("repro-root") {
            let v = val.unwrap_or_else(|| fatal!("missing value for --repro-root="));
            crate::repro::set_root(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("threads") || key.eq_ignore_ascii_case("thread-count") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /{key}:"));
            if parse_u64("/threads", v) == 0 {
                fatal!("/threads: value must be positive");
            }
        } else if key.eq_ignore_ascii_case("no-threads") {
            // Accepted for compatibility with mold-coff CLI.
        } else if key.eq_ignore_ascii_case("wx") {
            match val.map(|v| v.to_ascii_lowercase()).as_deref() {
                Some("no") => mold_common::error::set_fatal_warnings(false),
                None => mold_common::error::set_fatal_warnings(true),
                Some(v) => fatal!("invalid /wx: value: {v}"),
            }
        } else if key.eq_ignore_ascii_case("ignore") {
            if let Some(v) = val {
                for tok in v.split(',') {
                    let _ = parse_u64("/ignore", tok);
                }
            }
        } else if key.eq_ignore_ascii_case("functionpadmin") {
            parsed.functionpadmin = true;
        } else if key.eq_ignore_ascii_case("lldignoreenv") {
            parsed.ignore_env = true;
        } else if key.eq_ignore_ascii_case("osversion") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /osversion:"));
            let (maj_s, min_s) = v.split_once('.').unwrap_or((v, "0"));
            let maj = maj_s.parse::<u16>().unwrap_or_else(|_| fatal!("invalid /osversion: {v}"));
            let min = min_s.parse::<u16>().unwrap_or_else(|_| fatal!("invalid /osversion: {v}"));
            parsed.os_version = Some((maj, min));
        } else if key.eq_ignore_ascii_case("stats") {
            parsed.stats = true;
            mold_common::perf::Counter::enable();
        } else if key.eq_ignore_ascii_case("natvis") {
            let v = val.unwrap_or_else(|| fatal!("missing value for /natvis:"));
            parsed.natvis.push(PathBuf::from(v));
        } else if key.eq_ignore_ascii_case("map") {
            parsed.map = Some(PathBuf::from(val.unwrap_or("")));
        } else if key.eq_ignore_ascii_case("swaprun")
            || key.eq_ignore_ascii_case("mapinfo")
            || key.eq_ignore_ascii_case("errorlimit")
        {
            parsed.unsupported_warnings.push(format!("ignoring unsupported /{key}"));
        } else if key.eq_ignore_ascii_case("incremental")
            || key.eq_ignore_ascii_case("errorreport")
            || key.eq_ignore_ascii_case("tlbid")
        {
            // Ignored or deferred to later phases.
        } else {
            return false;
        }
    } else if key.eq_ignore_ascii_case("disallowlib") {
        if let Some(v) = val
            && !v.is_empty()
        {
            parsed.no_default_libs.insert(normalize_lib_name(v));
        }
    } else if key.eq_ignore_ascii_case("linker")
        || key.eq_ignore_ascii_case("thrownew")
        || key.eq_ignore_ascii_case("editandcontinue")
        || key.eq_ignore_ascii_case("fastfail")
        || key.eq_ignore_ascii_case("guard")
    {
        // Recognized directives ignored/deferred to later phases.
    } else {
        return false;
    }
    true
}

pub fn parse_args(args: &[Cow<'static, OsStr>]) -> ParsedArgs {
    let mut parsed = ParsedArgs::default();
    let mut fail_if_mismatch = HashMap::new();

    let mut i = 1;
    while i < args.len() {
        let raw: &OsStr = args[i].as_ref();
        i += 1;

        let Some(s) = raw.to_str() else {
            parsed.inputs.push(PathBuf::from(raw));
            continue;
        };

        let Some((is_slash, body)) = strip_option_prefix(s) else {
            parsed.inputs.push(PathBuf::from(raw));
            continue;
        };

        if is_slash && body.contains('/') && !body.contains(':') && Path::new(raw).exists() {
            parsed.inputs.push(PathBuf::from(raw));
            continue;
        }

        let (key, val) = split_key_value(body);
        if !apply_flag(&mut parsed, key, val, false, &mut fail_if_mismatch) {
            if is_slash && body.contains('/') && !body.contains(':') {
                parsed.inputs.push(PathBuf::from(raw));
            } else {
                fatal!("unknown option: {s}");
            }
        }
    }

    if parsed.functionpadmin {
        warn!("ignoring unsupported /functionpadmin");
    }
    for msg in parsed.unsupported_warnings.drain(..) {
        warn!("{msg}");
    }

    if !parsed.ignore_env
        && let Some(lib_env) = std::env::var_os("LIB")
    {
        for dir in std::env::split_paths(&lib_env) {
            if !dir.as_os_str().is_empty() {
                parsed.lib_paths.push(dir);
            }
        }
    }

    parsed
}

/// Parses a `.drectve` section from an input `.obj`, mutating `parsed` and
/// returning any newly requested `/DEFAULTLIB` names.
pub fn parse_directives(
    file_name: &Path,
    bytes: &[u8],
    parsed: &mut ParsedArgs,
    fail_if_mismatch: &mut HashMap<String, String>,
) -> Vec<String> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let tokens = mold_common::response_file::tokenize_windows_args(bytes)
        .unwrap_or_else(|e| fatal!("{}: malformed .drectve: {e}", file_name.display()));

    let prev_defaultlibs = parsed.default_libs.len();
    for tok in tokens {
        let Ok(s) = std::str::from_utf8(&tok) else {
            continue;
        };
        if s.contains('\0') {
            fatal!("{}: NUL byte in directive", file_name.display());
        }
        let Some((_, body)) = strip_option_prefix(s) else {
            continue;
        };
        let (key, val) = split_key_value(body);
        if !apply_flag(parsed, key, val, true, fail_if_mismatch) && parsed.verbose {
            warn!("{}: ignoring directive: {s}", file_name.display());
        }
    }
    parsed.default_libs[prev_defaultlibs..].to_vec()
}

/// Resolves a library or input path across the current directory and `/LIBPATH:` / `LIB` dirs
/// using case-insensitive filename matching on Windows.
pub fn find_library(name: &str, lib_paths: &[PathBuf]) -> Option<PathBuf> {
    let p = Path::new(name);
    if (!crate::repro::replaying() || crate::repro::is_under_root(p)) && p.is_file() {
        return Some(p.to_path_buf());
    }
    if p.is_absolute()
        && let Some(rooted) = crate::repro::rooted(p)
        && rooted.is_file()
    {
        return Some(rooted);
    }
    if p.components().count() > 1 {
        return None;
    }
    let os_name = OsStr::new(name);
    for dir in lib_paths {
        if let Some(found) = mold_common::sys::find_file(dir, os_name) {
            return Some(found);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_args(items: &[&str]) -> Vec<Cow<'static, OsStr>> {
        items.iter().map(|s| Cow::Owned(OsStr::new(s).to_owned())).collect()
    }

    #[test]
    fn parses_windows_and_gnu_style_flags_case_insensitively() {
        let args = to_args(&[
            "lld-link.exe",
            "/NOLOGO",
            "-Verbose",
            "/OUT:bin/app.exe",
            "-machine:X64",
            "/SUBSYSTEM:WINDOWS,6.1",
            "/ENTRY:CustomMain",
            "/LIBPATH:libs",
            "/NODEFAULTLIB:oldnames",
            "/DEFAULTLIB:kernel32",
            "/INCLUDE:foo",
            "/ALTERNATENAME:a=b",
            "/MERGE:.rdata=.text",
            "/ALIGN:8192",
            "/FILEALIGN:1024",
            "/STACK:0x200000,0x4000",
            "/HEAP:0x100000,0x2000",
            "/BASE:0x140000000",
            "/FIXED",
            "/RELEASE",
            "/fat-lto-objects",
            "--version",
            "main.obj",
        ]);
        let parsed = parse_args(&args);
        assert!(parsed.verbose);
        assert!(parsed.version);
        assert_eq!(parsed.output.as_deref(), Some(Path::new("bin/app.exe")));
        assert_eq!(parsed.machine, "x86_64");
        assert_eq!(parsed.subsystem, Subsystem::Windows);
        assert_eq!((parsed.subsystem_major, parsed.subsystem_minor), (6, 1));
        assert_eq!(parsed.entry.as_deref(), Some("CustomMain"));
        assert!(parsed.lib_paths.contains(&PathBuf::from("libs")));
        assert!(parsed.no_default_libs.contains("oldnames.lib"));
        assert_eq!(parsed.default_libs, vec!["kernel32.lib"]);
        assert_eq!(parsed.forced_undefined, vec!["foo"]);
        assert_eq!(parsed.alternate_names, vec![("a".to_owned(), "b".to_owned())]);
        assert_eq!(parsed.merges, vec![(".rdata".to_owned(), ".text".to_owned())]);
        assert_eq!(parsed.section_align, 8192);
        assert_eq!(parsed.file_align, 1024);
        assert_eq!((parsed.stack_reserve, parsed.stack_commit), (0x200000, 0x4000));
        assert_eq!((parsed.heap_reserve, parsed.heap_commit), (0x100000, 0x2000));
        assert_eq!(parsed.image_base, Some(0x140000000));
        assert!(parsed.fixed);
        assert!(parsed.release);
        assert!(parsed.fat_lto_objects);
        assert_eq!(parsed.inputs, vec![PathBuf::from("main.obj")]);

        let no_fat = parse_args(&to_args(&["lld-link", "/fat-lto-objects", "/fat-lto-objects:no", "a.obj"]));
        assert!(!no_fat.fat_lto_objects);
    }

    #[test]
    fn parses_help_flags() {
        for flag in ["/?", "/HELP", "-help", "--help"] {
            let parsed = parse_args(&to_args(&["mold-link", flag]));
            assert!(parsed.help, "{flag}");
        }
    }

    #[test]
    fn treats_unix_slash_paths_as_inputs() {
        let parsed = parse_args(&to_args(&["lld-link", "/tmp/foo/bar.obj"]));
        assert_eq!(parsed.inputs, vec![PathBuf::from("/tmp/foo/bar.obj")]);
    }

    #[test]
    fn parses_drectve_directives() {
        let mut parsed = ParsedArgs::default();
        let mut mismatches = HashMap::new();
        let added = parse_directives(
            Path::new("a.obj"),
            br#"  /DEFAULTLIB:"LIBCMT" /DEFAULTLIB:"OLDNAMES" /alternatename:__x=__y /FAILIFMISMATCH:"_CRT=1" "#,
            &mut parsed,
            &mut mismatches,
        );
        assert_eq!(added, vec!["libcmt.lib", "oldnames.lib"]);
        assert_eq!(parsed.alternate_names, vec![("__x".to_owned(), "__y".to_owned())]);
        assert_eq!(mismatches.get("_CRT").map(String::as_str), Some("1"));
    }
}
