//! LLVM LTO and ThinLTO integration via dynamic loading of `libLTO.dll` / `LTO.dll`.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use mold_common::mem::leak_bytes;
use mold_common::path::path_bytes;
use mold_common::siphash::SipHashTmpl;
use mold_common::sys::DynamicLibrary;
use mold_common::{fatal, warn};

use crate::arch::Target;
use crate::context::Context;

const LTO_SYMBOL_DEFINITION_MASK: u32 = 0x700;
const LTO_SYMBOL_DEFINITION_REGULAR: u32 = 0x100;
const LTO_SYMBOL_DEFINITION_TENTATIVE: u32 = 0x200;
const LTO_SYMBOL_DEFINITION_WEAK: u32 = 0x300;
const LTO_SYMBOL_SCOPE_MASK: u32 = 0x3800;
const LTO_SYMBOL_SCOPE_INTERNAL: u32 = 0x800;
const LTO_SYMBOL_COMDAT: u32 = 0x4000;
const LTO_SYMBOL_ALIAS: u32 = 0x8000;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LtoObjectBuffer {
    pub buffer: *const c_char,
    pub size: usize,
}

#[derive(Clone, Copy)]
pub struct LtoPlugin {
    pub get_error_message: unsafe extern "C" fn() -> *const c_char,
    pub module_create_from_memory_with_path:
        unsafe extern "C" fn(*const c_void, usize, *const c_char) -> *mut c_void,
    pub module_dispose: unsafe extern "C" fn(*mut c_void),
    pub module_get_num_symbols: unsafe extern "C" fn(*mut c_void) -> u32,
    pub module_get_symbol_name: unsafe extern "C" fn(*mut c_void, u32) -> *const c_char,
    pub module_get_symbol_attribute: unsafe extern "C" fn(*mut c_void, u32) -> u32,
    pub module_get_target_triple: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    pub module_get_linkeropts: Option<unsafe extern "C" fn(*mut c_void) -> *const c_char>,
    pub module_is_thinlto: unsafe extern "C" fn(*mut c_void) -> bool,
    pub codegen_create: unsafe extern "C" fn() -> *mut c_void,
    pub codegen_dispose: unsafe extern "C" fn(*mut c_void),
    pub codegen_add_module: unsafe extern "C" fn(*mut c_void, *mut c_void) -> bool,
    pub codegen_add_must_preserve_symbol: unsafe extern "C" fn(*mut c_void, *const c_char),
    pub codegen_debug_options_array: Option<unsafe extern "C" fn(*mut c_void, *const *const c_char, c_int)>,
    pub codegen_optimize: unsafe extern "C" fn(*mut c_void) -> bool,
    pub codegen_compile_optimized: unsafe extern "C" fn(*mut c_void, *mut usize) -> *const c_void,
    pub codegen_set_cpu: Option<unsafe extern "C" fn(*mut c_void, *const c_char)>,
    pub thinlto_debug_options: Option<unsafe extern "C" fn(*const *const c_char, c_int)>,
    pub thinlto_create_codegen: unsafe extern "C" fn() -> *mut c_void,
    pub thinlto_codegen_dispose: unsafe extern "C" fn(*mut c_void),
    pub thinlto_codegen_add_must_preserve_symbol:
        unsafe extern "C" fn(*mut c_void, *const c_char, c_int),
    pub thinlto_codegen_add_cross_referenced_symbol:
        unsafe extern "C" fn(*mut c_void, *const c_char, c_int),
    pub thinlto_codegen_add_module:
        unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, c_int),
    pub thinlto_codegen_set_cpu: Option<unsafe extern "C" fn(*mut c_void, *const c_char)>,
    pub thinlto_codegen_process: unsafe extern "C" fn(*mut c_void),
    pub thinlto_module_get_num_objects: unsafe extern "C" fn(*mut c_void) -> u32,
    pub thinlto_module_get_object: unsafe extern "C" fn(*mut c_void, u32) -> LtoObjectBuffer,
}

impl LtoPlugin {
    fn error_message(self) -> String {
        unsafe {
            let ptr = (self.get_error_message)();
            if ptr.is_null() {
                "unknown libLTO error".to_owned()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        }
    }
}

unsafe fn dlsym<T>(lib: &DynamicLibrary, name: &CStr) -> T {
    let ptr = lib
        .symbol(name)
        .unwrap_or_else(|| fatal!("LTO library is missing symbol '{}'", name.to_string_lossy()));
    assert_eq!(size_of::<T>(), size_of::<*mut c_void>());
    unsafe { std::mem::transmute_copy(&ptr) }
}

unsafe fn dlsym_opt<T>(lib: &DynamicLibrary, name: &CStr) -> Option<T> {
    let ptr = lib.symbol(name)?;
    assert_eq!(size_of::<T>(), size_of::<*mut c_void>());
    Some(unsafe { std::mem::transmute_copy(&ptr) })
}

static LOADED_PLUGIN: OnceLock<(DynamicLibrary, LtoPlugin)> = OnceLock::new();

fn candidate_paths(explicit: Option<&Path>) -> Vec<PathBuf> {
    let mut cands = Vec::new();
    if let Some(p) = explicit {
        cands.push(p.to_path_buf());
        return cands;
    }
    if let Ok(env_p) = std::env::var("MOLD_LTO_LIBRARY")
        && !env_p.is_empty()
    {
        cands.push(PathBuf::from(env_p));
    }

    #[cfg(windows)]
    let names = ["libLTO.dll", "LTO.dll"];
    #[cfg(target_os = "macos")]
    let names = ["libLTO.dylib"];
    #[cfg(all(unix, not(target_os = "macos")))]
    let names = ["libLTO.so", "libLTO.so.20", "libLTO.so.19", "libLTO.so.18"];

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for name in names {
            let p = dir.join(name);
            if p.is_file() {
                cands.push(p);
            }
        }
        if let Some(lib_dir) = dir.parent().map(|p| p.join("lib")) {
            for name in names {
                let p = lib_dir.join(name);
                if p.is_file() {
                    cands.push(p);
                }
            }
        }
    }

    for name in names {
        cands.push(PathBuf::from(name));
    }

    #[cfg(windows)]
    {
        for fallback in [
            r"C:\Program Files\LLVM\bin\LTO.dll",
            r"C:\Program Files\LLVM\bin\libLTO.dll",
        ] {
            let p = Path::new(fallback);
            if p.is_file() {
                cands.push(p.to_path_buf());
            }
        }
    }

    cands
}

pub fn load_plugin(explicit: Option<&Path>) -> LtoPlugin {
    LOADED_PLUGIN
        .get_or_init(|| {
            let cands = candidate_paths(explicit);
            let mut last_err = String::new();
            let mut loaded: Option<DynamicLibrary> = None;
            for path in &cands {
                match DynamicLibrary::open(path) {
                    Ok(lib) => {
                        loaded = Some(lib);
                        break;
                    }
                    Err(e) => last_err = format!("{}: {e}", path.display()),
                }
            }

            let lib = loaded.unwrap_or_else(|| {
                fatal!(
                    "cannot link LLVM bitcode: failed to load LTO library (libLTO.dll / LTO.dll; pass /LTO-LIBRARY:<path> or add LLVM/Clang bin to PATH): {last_err}"
                )
            });

            let plugin = unsafe {
                LtoPlugin {
                    get_error_message: dlsym(&lib, c"lto_get_error_message"),
                    module_create_from_memory_with_path: dlsym(
                        &lib,
                        c"lto_module_create_from_memory_with_path",
                    ),
                    module_dispose: dlsym(&lib, c"lto_module_dispose"),
                    module_get_num_symbols: dlsym(&lib, c"lto_module_get_num_symbols"),
                    module_get_symbol_name: dlsym(&lib, c"lto_module_get_symbol_name"),
                    module_get_symbol_attribute: dlsym(&lib, c"lto_module_get_symbol_attribute"),
                    module_get_target_triple: dlsym(&lib, c"lto_module_get_target_triple"),
                    module_get_linkeropts: dlsym_opt(&lib, c"lto_module_get_linkeropts"),
                    module_is_thinlto: dlsym(&lib, c"lto_module_is_thinlto"),
                    codegen_create: dlsym(&lib, c"lto_codegen_create"),
                    codegen_dispose: dlsym(&lib, c"lto_codegen_dispose"),
                    codegen_add_module: dlsym(&lib, c"lto_codegen_add_module"),
                    codegen_add_must_preserve_symbol: dlsym(
                        &lib,
                        c"lto_codegen_add_must_preserve_symbol",
                    ),
                    codegen_debug_options_array: dlsym_opt(&lib, c"lto_codegen_debug_options_array"),
                    codegen_optimize: dlsym(&lib, c"lto_codegen_optimize"),
                    codegen_compile_optimized: dlsym(&lib, c"lto_codegen_compile_optimized"),
                    codegen_set_cpu: dlsym_opt(&lib, c"lto_codegen_set_cpu"),
                    thinlto_debug_options: dlsym_opt(&lib, c"thinlto_debug_options"),
                    thinlto_create_codegen: dlsym(&lib, c"thinlto_create_codegen"),
                    thinlto_codegen_dispose: dlsym(&lib, c"thinlto_codegen_dispose"),
                    thinlto_codegen_add_must_preserve_symbol: dlsym(
                        &lib,
                        c"thinlto_codegen_add_must_preserve_symbol",
                    ),
                    thinlto_codegen_add_cross_referenced_symbol: dlsym(
                        &lib,
                        c"thinlto_codegen_add_cross_referenced_symbol",
                    ),
                    thinlto_codegen_add_module: dlsym(&lib, c"thinlto_codegen_add_module"),
                    thinlto_codegen_set_cpu: dlsym_opt(&lib, c"thinlto_codegen_set_cpu"),
                    thinlto_codegen_process: dlsym(&lib, c"thinlto_codegen_process"),
                    thinlto_module_get_num_objects: dlsym(&lib, c"thinlto_module_get_num_objects"),
                    thinlto_module_get_object: dlsym(&lib, c"thinlto_module_get_object"),
                }
            };
            (lib, plugin)
        })
        .1
}

#[derive(Clone, Debug)]
pub struct LtoSymEntry {
    pub name: &'static [u8],
    pub is_defined: bool,
    pub is_weak: bool,
    pub is_common: bool,
    pub is_comdat: bool,
    pub is_alias: bool,
    pub common_size: u64,
}

#[derive(Debug)]
pub struct LtoModule {
    pub name: PathBuf,
    pub data: &'static [u8],
    pub handle: usize,
    pub is_thin: bool,
    pub syms: Vec<LtoSymEntry>,
    pub drectve: &'static [u8],
    pub is_archive_member: bool,
}

fn target_matches_triple<E: Target>(triple: &str) -> bool {
    let arch = triple.split('-').next().unwrap_or("");
    match E::NAME {
        "x86_64" => matches!(arch, "x86_64" | "amd64" | "x86_64h"),
        "i386" => matches!(arch, "i386" | "i486" | "i586" | "i686"),
        "arm64" => matches!(arch, "aarch64" | "arm64"),
        _ => false,
    }
}

// libLTO module creation and codegen are not guaranteed thread-safe across threads.
static LTO_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Extracts defined external symbol names from an LLVM bitcode buffer (used by `mold-lib`).
pub fn bitcode_defined_symbols(name: &Path, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let _guard = LTO_LOCK.lock().unwrap();
    let plugin = load_plugin(None);
    let c_name = CString::new(path_bytes(name)).unwrap_or_default();
    let module = unsafe {
        (plugin.module_create_from_memory_with_path)(
            data.as_ptr().cast::<c_void>(),
            data.len(),
            c_name.as_ptr(),
        )
    };
    if module.is_null() {
        return Err(format!(
            "{}: lto_module_create_from_memory failed: {}",
            name.display(),
            plugin.error_message()
        ));
    }
    let num_syms = unsafe { (plugin.module_get_num_symbols)(module) };
    let mut out = Vec::new();
    unsafe {
        for i in 0..num_syms {
            let name_ptr = (plugin.module_get_symbol_name)(module, i);
            let attr = (plugin.module_get_symbol_attribute)(module, i);
            let def = attr & LTO_SYMBOL_DEFINITION_MASK;
            let scope = attr & LTO_SYMBOL_SCOPE_MASK;
            if scope == LTO_SYMBOL_SCOPE_INTERNAL || name_ptr.is_null() {
                continue;
            }
            if matches!(
                def,
                LTO_SYMBOL_DEFINITION_REGULAR
                    | LTO_SYMBOL_DEFINITION_TENTATIVE
                    | LTO_SYMBOL_DEFINITION_WEAK
            ) {
                out.push(CStr::from_ptr(name_ptr).to_bytes().to_vec());
            }
        }
        (plugin.module_dispose)(module);
    }
    Ok(out)
}

/// Extracts exact COMMON sizes and FB_indirect alias flags from LLVM IRSymtab (v3/v4).
fn read_bitcode_symtab_extras(
    data: &[u8],
) -> (crate::fxhash::FxHashMap<Vec<u8>, u64>, crate::fxhash::FxHashSet<Vec<u8>>) {
    use mold_common::endian::{read_ul32, read_ul64};
    let mut common_sizes = crate::fxhash::FxHashMap::default();
    let mut indirects = crate::fxhash::FxHashSet::default();
    let Some(mut rest) = data.strip_prefix(b"BC\xC0\xDE") else {
        return (common_sizes, indirects);
    };
    fn blob(block: &[u8]) -> Option<&[u8]> {
        block.strip_prefix(b"\x12\x03\x94")?;
        let mut size = 0u64;
        for i in 0..7 {
            let bit = 24 + 6 * i;
            let byte = bit / 8;
            let group = mold_common::endian::read_ul16(block.get(byte..byte + 2)?) >> (bit % 8);
            size |= u64::from(group & 31) << (5 * i);
            if group & 32 == 0 {
                let start = (bit + 6).div_ceil(32) * 4;
                return block.get(start..)?.get(..usize::try_from(size).ok()?);
            }
        }
        None
    }
    let (mut symtab, mut strtab) = (None, None);
    while !rest.is_empty() {
        let Some(header) = rest.get(..8) else { break };
        let code = read_ul32(header);
        if code & 3 != 1 || code >> 2 & 0x80 != 0 || code >> 10 >= 8 {
            return (common_sizes, indirects);
        }
        let Some(size) = (read_ul32(&header[4..]) as usize).checked_mul(4) else { break };
        let Some((block, next)) = rest[8..].split_at_checked(size) else { break };
        match code >> 2 & 0x7f {
            23 if code >> 10 == 3 => strtab = blob(block),
            25 if code >> 10 == 3 => symtab = blob(block),
            _ => {}
        }
        rest = next;
    }
    let (Some(symtab), Some(strtab)) = (symtab, strtab) else {
        return (common_sizes, indirects);
    };
    let Some(hdr) = symtab.get(..76) else {
        return (common_sizes, indirects);
    };
    let extra_size = match read_ul32(hdr) {
        3 => 24,
        4 => 28,
        _ => return (common_sizes, indirects),
    };
    let start = read_ul32(&hdr[28..]) as usize;
    let count = read_ul32(&hdr[32..]) as usize;
    let Some(records) = symtab.get(start..).and_then(|s| s.get(..count.checked_mul(24)?)) else {
        return (common_sizes, indirects);
    };
    let off = read_ul32(&hdr[36..]) as usize;
    let num_extra = read_ul32(&hdr[40..]) as usize;
    let Some(mut extra) = symtab.get(off..).and_then(|s| s.get(..num_extra.checked_mul(extra_size)?)) else {
        return (common_sizes, indirects);
    };
    for rec in records.as_chunks::<24>().0 {
        let flags = read_ul32(&rec[20..]);
        let uncommon = if flags & (1 << 2) != 0 {
            let Some((r, next)) = extra.split_at_checked(extra_size) else { break };
            extra = next;
            Some(r)
        } else {
            None
        };
        if flags & ((1 << 10) | (1 << 11)) != (1 << 10) {
            continue;
        }
        let noff = read_ul32(rec) as usize;
        let nsz = read_ul32(&rec[4..]) as usize;
        let Some(name) = strtab.get(noff..).and_then(|s| s.get(..nsz)) else { continue };
        if flags & (1 << 5) != 0
            && let Some(u) = uncommon
        {
            let sz = if extra_size == 24 {
                u64::from(read_ul32(u))
            } else {
                read_ul64(u)
            };
            common_sizes.insert(name.to_vec(), sz);
        }
        if flags & (1 << 6) != 0 {
            indirects.insert(name.to_vec());
        }
    }
    (common_sizes, indirects)
}

pub fn parse_bitcode_module<E: Target>(
    plugin: LtoPlugin,
    name: PathBuf,
    data: &'static [u8],
) -> LtoModule {
    let _guard = LTO_LOCK.lock().unwrap();
    let c_name = CString::new(path_bytes(&name)).unwrap_or_default();
    let module = unsafe {
        (plugin.module_create_from_memory_with_path)(
            data.as_ptr().cast::<c_void>(),
            data.len(),
            c_name.as_ptr(),
        )
    };
    if module.is_null() {
        fatal!(
            "{}: lto_module_create_from_memory failed: {}",
            name.display(),
            plugin.error_message()
        );
    }

    let triple = unsafe {
        let ptr = (plugin.module_get_target_triple)(module);
        if ptr.is_null() {
            String::new()
        } else {
            CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    };
    if !triple.is_empty() && !target_matches_triple::<E>(&triple) {
        unsafe { (plugin.module_dispose)(module) };
        fatal!(
            "{}: bitcode triple '{}' does not match target '{}'",
            name.display(),
            triple,
            E::NAME
        );
    }

    let is_thin = unsafe { (plugin.module_is_thinlto)(module) };
    let (common_sizes, indirects) = read_bitcode_symtab_extras(data);
    let num_syms = unsafe { (plugin.module_get_num_symbols)(module) };
    let mut syms = Vec::with_capacity(num_syms as usize);
    unsafe {
        for i in 0..num_syms {
            let name_ptr = (plugin.module_get_symbol_name)(module, i);
            let attr = (plugin.module_get_symbol_attribute)(module, i);
            let def = attr & LTO_SYMBOL_DEFINITION_MASK;
            let scope = attr & LTO_SYMBOL_SCOPE_MASK;
            // Internal-linkage symbols stay local to LTO and don't participate in COFF resolution.
            if scope == LTO_SYMBOL_SCOPE_INTERNAL || name_ptr.is_null() {
                continue;
            }
            let raw_name = CStr::from_ptr(name_ptr).to_bytes();
            let sym_name = leak_bytes(raw_name.to_vec());
            let is_defined = matches!(
                def,
                LTO_SYMBOL_DEFINITION_REGULAR
                    | LTO_SYMBOL_DEFINITION_TENTATIVE
                    | LTO_SYMBOL_DEFINITION_WEAK
            );
            let is_common = def == LTO_SYMBOL_DEFINITION_TENTATIVE;
            let is_comdat = (attr & LTO_SYMBOL_COMDAT) != 0;
            let is_alias = (attr & LTO_SYMBOL_ALIAS) != 0 || indirects.contains(raw_name);
            let common_size = if is_common {
                common_sizes.get(raw_name).copied().unwrap_or(0)
            } else {
                0
            };
            syms.push(LtoSymEntry {
                name: sym_name,
                is_defined,
                is_weak: def == LTO_SYMBOL_DEFINITION_WEAK,
                is_common,
                is_comdat,
                is_alias,
                common_size,
            });
        }
    }

    let drectve: &'static [u8] = if let Some(get_opts) = plugin.module_get_linkeropts {
        unsafe {
            let ptr = get_opts(module);
            if ptr.is_null() {
                &[]
            } else {
                let bytes = CStr::from_ptr(ptr).to_bytes();
                if bytes.is_empty() { &[] } else { leak_bytes(bytes.to_vec()) }
            }
        }
    } else {
        &[]
    };

    LtoModule {
        name,
        data,
        handle: module as usize,
        is_thin,
        syms,
        drectve,
        is_archive_member: false,
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ThinLtoCachePolicy {
    prune_interval: Option<i32>,
    prune_after: Option<u32>,
    cache_size_pct: Option<u32>,
    cache_size_bytes: Option<u64>,
    cache_size_files: Option<u32>,
}

fn parse_duration_secs(val: &str) -> Result<i64, String> {
    let (num_str, mult) = if let Some(s) = val.strip_suffix('s') {
        (s, 1i64)
    } else if let Some(s) = val.strip_suffix('m') {
        (s, 60)
    } else if let Some(s) = val.strip_suffix('h') {
        (s, 3600)
    } else {
        (val, 1)
    };
    let n: i64 = num_str.parse().map_err(|_| format!("invalid duration: {val}"))?;
    Ok(n.saturating_mul(mult))
}

fn parse_size_bytes(val: &str) -> Result<u64, String> {
    let lower = val.to_ascii_lowercase();
    let (num_str, shift) = if let Some(s) = lower.strip_suffix('k') {
        (s, 10u32)
    } else if let Some(s) = lower.strip_suffix('m') {
        (s, 20)
    } else if let Some(s) = lower.strip_suffix('g') {
        (s, 30)
    } else if let Some(s) = lower.strip_suffix('t') {
        (s, 40)
    } else {
        (lower.as_str(), 0)
    };
    let n: u64 = num_str.parse().map_err(|_| format!("invalid byte size: {val}"))?;
    Ok(n.saturating_mul(1u64.checked_shl(shift).unwrap_or(u64::MAX)))
}

fn parse_cache_policy(policy: &str) -> Result<ThinLtoCachePolicy, String> {
    let mut parsed = ThinLtoCachePolicy::default();
    for item in policy.split(':') {
        if item.is_empty() {
            continue;
        }
        let Some((key, val)) = item.split_once('=') else {
            return Err(format!("expected key=value, got '{item}'"));
        };
        match key {
            "prune_interval" => {
                let secs = parse_duration_secs(val)?;
                parsed.prune_interval = Some(secs.clamp(i32::MIN as i64, i32::MAX as i64) as i32);
            }
            "prune_after" => {
                let secs = parse_duration_secs(val)?;
                if secs < 0 {
                    return Err(format!("negative prune_after: {val}"));
                }
                parsed.prune_after = Some(secs.min(u32::MAX as i64) as u32);
            }
            "cache_size" => {
                let pct_str = val
                    .strip_suffix('%')
                    .ok_or_else(|| format!("cache_size must end with '%': {val}"))?;
                let pct: u32 = pct_str.parse().map_err(|_| format!("invalid percentage: {val}"))?;
                parsed.cache_size_pct = Some(pct.min(100));
            }
            "cache_size_bytes" => {
                parsed.cache_size_bytes = Some(parse_size_bytes(val)?);
            }
            "cache_size_files" => {
                let files: u32 =
                    val.parse().map_err(|_| format!("invalid file count: {val}"))?;
                parsed.cache_size_files = Some(files);
            }
            _ => return Err(format!("unknown key '{key}'")),
        }
    }
    Ok(parsed)
}

pub fn compile_lto_modules<E: Target>(
    ctx: &mut Context<E>,
    preserve: &[&'static [u8]],
    cross_refs: &[&'static [u8]],
) -> Vec<(PathBuf, &'static [u8])> {
    let _guard = LTO_LOCK.lock().unwrap();
    let plugin = ctx
        .lto_plugin
        .unwrap_or_else(|| load_plugin(ctx.args.lto_library.as_deref()));

    let n_thin = ctx.lto_modules.iter().filter(|m| m.is_thin).count();
    let n_full = ctx.lto_modules.len() - n_thin;
    if ctx.args.verbose {
        mold_common::notice!("LTO: {n_full} full, {n_thin} thin modules");
    }
    let mllvm: Vec<CString> = ctx
        .args
        .mllvm
        .iter()
        .filter_map(|o| CString::new(o.as_slice()).ok())
        .collect();
    let mllvm_ptrs: Vec<*const c_char> = mllvm.iter().map(|s| s.as_ptr()).collect();

    if n_full == 0 {
        let policy = ctx.args.lto_cache_policy.as_deref().map(|p| {
            parse_cache_policy(p)
                .unwrap_or_else(|e| fatal!("invalid ThinLTO cache policy '{p}': {e}"))
        });
        let cache_file = ctx
            .args
            .lto_cache_dir
            .as_ref()
            .map(|dir| thinlto_cache_path(dir, ctx, preserve, cross_refs));

        if let Some(ref path) = cache_file
            && let Some(cached) = read_thinlto_cache(path)
        {
            for m in &ctx.lto_modules {
                unsafe { (plugin.module_dispose)(m.handle as *mut c_void) };
            }
            ctx.lto_modules.clear();
            return cached;
        }

        let out = compile_thin_group(plugin, ctx, &ctx.lto_modules, preserve, cross_refs, &mllvm_ptrs);
        for m in &ctx.lto_modules {
            unsafe { (plugin.module_dispose)(m.handle as *mut c_void) };
        }
        ctx.lto_modules.clear();

        if let Some(ref path) = cache_file {
            write_thinlto_cache(path, &out, policy.as_ref());
        }
        return out;
    }

    if n_thin > 0 {
        // Mixed Full + ThinLTO (matching origin/main:coff/lto.rs:695-755): compile each
        // group separately so module flags such as EnableSplitLTOUnit never collide.
        let mut full_weak: crate::fxhash::FxHashSet<&'static [u8]> =
            crate::fxhash::FxHashSet::default();
        for m in &ctx.lto_modules {
            if !m.is_thin {
                for e in &m.syms {
                    if e.is_defined && (e.is_weak || e.is_comdat || e.is_common) {
                        full_weak.insert(e.name);
                    }
                }
            }
        }
        let mut full_mods = Vec::with_capacity(n_full);
        let mut thin_mods = Vec::with_capacity(n_thin);
        let mut full_roots: Vec<&'static [u8]> = Vec::new();
        let mut thin_roots: Vec<&'static [u8]> = preserve.to_vec();
        let mut cross: Vec<&'static [u8]> = cross_refs.to_vec();
        for m in &ctx.lto_modules {
            for e in &m.syms {
                if !e.is_defined || e.is_common {
                    if m.is_thin {
                        cross.push(e.name);
                    } else {
                        thin_roots.push(e.name);
                    }
                } else if m.is_thin
                    && (e.is_weak || e.is_comdat)
                    && full_weak.remove(e.name)
                {
                    full_roots.push(e.name);
                    thin_roots.push(e.name);
                }
            }
            if m.is_thin {
                thin_mods.push(m);
            } else {
                full_mods.push(m);
            }
        }
        full_roots.extend_from_slice(preserve);
        full_roots.extend_from_slice(&cross);
        let mut out = compile_full_group(plugin, ctx, &full_mods, &full_roots, &mllvm_ptrs);
        let thin_refs: Vec<&LtoModule> = thin_mods;
        out.extend(compile_thin_group_refs(plugin, ctx, &thin_refs, &thin_roots, &cross, &mllvm_ptrs));
        for m in &ctx.lto_modules {
            unsafe { (plugin.module_dispose)(m.handle as *mut c_void) };
        }
        ctx.lto_modules.clear();
        return out;
    }

    let full_refs: Vec<&LtoModule> = ctx.lto_modules.iter().collect();
    let out = compile_full_group(plugin, ctx, &full_refs, preserve, &mllvm_ptrs);
    for m in &ctx.lto_modules {
        unsafe { (plugin.module_dispose)(m.handle as *mut c_void) };
    }
    ctx.lto_modules.clear();
    out
}

fn compile_thin_group<E: Target>(
    plugin: LtoPlugin,
    ctx: &Context<E>,
    modules: &[LtoModule],
    preserve: &[&'static [u8]],
    cross_refs: &[&'static [u8]],
    mllvm_ptrs: &[*const c_char],
) -> Vec<(PathBuf, &'static [u8])> {
    let refs: Vec<&LtoModule> = modules.iter().collect();
    compile_thin_group_refs(plugin, ctx, &refs, preserve, cross_refs, mllvm_ptrs)
}

fn compile_thin_group_refs<E: Target>(
    plugin: LtoPlugin,
    ctx: &Context<E>,
    modules: &[&LtoModule],
    preserve: &[&'static [u8]],
    cross_refs: &[&'static [u8]],
    mllvm_ptrs: &[*const c_char],
) -> Vec<(PathBuf, &'static [u8])> {
    if !mllvm_ptrs.is_empty()
        && let Some(set_dbg) = plugin.thinlto_debug_options
    {
        unsafe { set_dbg(mllvm_ptrs.as_ptr(), mllvm_ptrs.len() as c_int) };
    }
    let cg = unsafe { (plugin.thinlto_create_codegen)() };
    if cg.is_null() {
        fatal!("thinlto_create_codegen failed: {}", plugin.error_message());
    }
    if let (Some(cpu), Some(set_cpu)) = (&ctx.args.lto_cpu, plugin.thinlto_codegen_set_cpu)
        && let Ok(c_cpu) = CString::new(cpu.as_str())
    {
        unsafe { set_cpu(cg, c_cpu.as_ptr()) };
    }

    for &name in preserve {
        unsafe {
            (plugin.thinlto_codegen_add_must_preserve_symbol)(
                cg,
                name.as_ptr().cast(),
                name.len() as c_int,
            );
        }
    }
    for &name in cross_refs {
        unsafe {
            (plugin.thinlto_codegen_add_cross_referenced_symbol)(
                cg,
                name.as_ptr().cast(),
                name.len() as c_int,
            );
        }
    }
    for (idx, m) in modules.iter().enumerate() {
        let unique_id = format!("{}#{idx}", m.name.display());
        let c_id = CString::new(unique_id).unwrap_or_default();
        unsafe {
            (plugin.thinlto_codegen_add_module)(
                cg,
                c_id.as_ptr(),
                m.data.as_ptr().cast(),
                m.data.len() as c_int,
            );
        }
    }

    unsafe { (plugin.thinlto_codegen_process)(cg) };
    let count = unsafe { (plugin.thinlto_module_get_num_objects)(cg) };
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        let buf = unsafe { (plugin.thinlto_module_get_object)(cg, i) };
        if buf.size == 0 || buf.buffer.is_null() {
            continue;
        }
        let slice = unsafe { std::slice::from_raw_parts(buf.buffer.cast::<u8>(), buf.size) };
        let leaked = leak_bytes(slice.to_vec());
        let obj_path = modules
            .get(i as usize)
            .map(|m| m.name.with_extension("thinlto.obj"))
            .unwrap_or_else(|| PathBuf::from(format!("lto-{i}.obj")));
        out.push((obj_path, leaked));
    }

    unsafe { (plugin.thinlto_codegen_dispose)(cg) };
    out
}

fn compile_full_group<E: Target>(
    plugin: LtoPlugin,
    ctx: &Context<E>,
    modules: &[&LtoModule],
    preserve: &[&'static [u8]],
    mllvm_ptrs: &[*const c_char],
) -> Vec<(PathBuf, &'static [u8])> {
    let cg = unsafe { (plugin.codegen_create)() };
    if cg.is_null() {
        fatal!("lto_codegen_create failed: {}", plugin.error_message());
    }
    if !mllvm_ptrs.is_empty()
        && let Some(set_dbg) = plugin.codegen_debug_options_array
    {
        unsafe { set_dbg(cg, mllvm_ptrs.as_ptr(), mllvm_ptrs.len() as c_int) };
    }
    if let (Some(cpu), Some(set_cpu)) = (&ctx.args.lto_cpu, plugin.codegen_set_cpu)
        && let Ok(c_cpu) = CString::new(cpu.as_str())
    {
        unsafe { set_cpu(cg, c_cpu.as_ptr()) };
    }
    for m in modules {
        if unsafe { (plugin.codegen_add_module)(cg, m.handle as *mut c_void) } {
            fatal!("lto_codegen_add_module failed: {}", plugin.error_message());
        }
    }
    for &name in preserve {
        if let Ok(c_name) = CString::new(name) {
            unsafe { (plugin.codegen_add_must_preserve_symbol)(cg, c_name.as_ptr()) };
        }
    }
    if unsafe { (plugin.codegen_optimize)(cg) } {
        fatal!("lto_codegen_optimize failed: {}", plugin.error_message());
    }
    let mut size = 0usize;
    let ptr = unsafe { (plugin.codegen_compile_optimized)(cg, &raw mut size) };
    if ptr.is_null() || size == 0 {
        fatal!("lto_codegen_compile_optimized failed: {}", plugin.error_message());
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), size) };
    let leaked = leak_bytes(slice.to_vec());

    unsafe { (plugin.codegen_dispose)(cg) };
    vec![(PathBuf::from("lto-merged.obj"), leaked)]
}

fn thinlto_cache_path<E: Target>(
    cache_dir: &Path,
    ctx: &Context<E>,
    preserve: &[&'static [u8]],
    cross_refs: &[&'static [u8]],
) -> PathBuf {
    let mut h = SipHashTmpl::<2, 4, 128>::new(b"mold-thinlto-v01");
    let feed = |h: &mut SipHashTmpl<2, 4, 128>, data: &[u8]| {
        h.update_u64(data.len() as u64);
        h.update(data);
    };
    feed(&mut h, ctx.args.machine.as_bytes());
    feed(&mut h, ctx.args.lto_cpu.as_deref().unwrap_or("").as_bytes());
    h.update_u64(ctx.args.mllvm.len() as u64);
    for opt in &ctx.args.mllvm {
        feed(&mut h, opt);
    }
    let mut p_sorted: Vec<&[u8]> = preserve.to_vec();
    p_sorted.sort_unstable();
    h.update_u64(p_sorted.len() as u64);
    for s in p_sorted {
        feed(&mut h, s);
    }
    let mut c_sorted: Vec<&[u8]> = cross_refs.to_vec();
    c_sorted.sort_unstable();
    h.update_u64(c_sorted.len() as u64);
    for s in c_sorted {
        feed(&mut h, s);
    }
    h.update_u64(ctx.lto_modules.len() as u64);
    for m in &ctx.lto_modules {
        feed(&mut h, path_bytes(&m.name));
        feed(&mut h, m.data);
    }
    let mut digest = [0u8; 16];
    h.finish(&mut digest);
    let hi = u64::from_le_bytes(digest[..8].try_into().unwrap());
    let lo = u64::from_le_bytes(digest[8..].try_into().unwrap());
    cache_dir.join(format!("llvmcache-{hi:016x}{lo:016x}"))
}

fn read_thinlto_cache(path: &Path) -> Option<Vec<(PathBuf, &'static [u8])>> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() < 8 || &bytes[..4] != b"MTHN" {
        return None;
    }
    let count = u32::from_le_bytes(bytes[4..8].try_into().ok()?) as usize;
    let mut off = 8usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let plen = u32::from_le_bytes(bytes.get(off..off + 4)?.try_into().ok()?) as usize;
        off += 4;
        let pbytes = bytes.get(off..off + plen)?;
        off += plen;
        let dlen = u32::from_le_bytes(bytes.get(off..off + 4)?.try_into().ok()?) as usize;
        off += 4;
        let dbytes = bytes.get(off..off + dlen)?;
        off += dlen;
        let path_str = String::from_utf8_lossy(pbytes).into_owned();
        out.push((PathBuf::from(path_str), leak_bytes(dbytes.to_vec())));
    }
    (off == bytes.len()).then_some(out)
}

fn write_thinlto_cache(
    path: &Path,
    objs: &[(PathBuf, &'static [u8])],
    policy: Option<&ThinLtoCachePolicy>,
) {
    let Some(dir) = path.parent() else {
        return;
    };
    if !dir.is_dir()
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        warn!("unable to create ThinLTO cache directory {}: {e}", dir.display());
        return;
    }
    let mut buf = Vec::with_capacity(8 + objs.len() * 64);
    buf.extend_from_slice(b"MTHN");
    buf.extend_from_slice(&(objs.len() as u32).to_le_bytes());
    for (p, data) in objs {
        let pb = path_bytes(p);
        buf.extend_from_slice(&(pb.len() as u32).to_le_bytes());
        buf.extend_from_slice(pb);
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(data);
    }
    let tmp = dir.join(format!(
        "{}.tmp.{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    if std::fs::write(&tmp, &buf).is_ok() {
        let _ = std::fs::rename(&tmp, path);
        let _ = std::fs::remove_file(&tmp);
    }
    if let Some(pol) = policy
        && let Some(max_files) = pol.cache_size_files
        && let Ok(rd) = std::fs::read_dir(dir)
    {
        let mut entries: Vec<_> = rd
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("llvmcache-"))
            .collect();
        if entries.len() > max_files as usize {
            entries.sort_by_key(|e| e.metadata().and_then(|m| m.modified()).ok());
            for old in entries.iter().take(entries.len() - max_files as usize) {
                let _ = std::fs::remove_file(old.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_thinlto_cache_policy() {
        let pol = parse_cache_policy(
            "prune_interval=20m:prune_after=168h:cache_size=200%:cache_size_bytes=40g:cache_size_files=100000",
        )
        .unwrap();
        assert_eq!(pol.prune_interval, Some(20 * 60));
        assert_eq!(pol.prune_after, Some(168 * 3600));
        assert_eq!(pol.cache_size_pct, Some(100));
        assert_eq!(pol.cache_size_bytes, Some(40u64 << 30));
        assert_eq!(pol.cache_size_files, Some(100_000));

        let disabled = parse_cache_policy("prune_interval=-1s:cache_size_bytes=512M").unwrap();
        assert_eq!(disabled.prune_interval, Some(-1));
        assert_eq!(disabled.cache_size_bytes, Some(512u64 << 20));

        assert!(parse_cache_policy("cache_size=50").is_err());
        assert!(parse_cache_policy("unknown_key=1").is_err());
    }
}
