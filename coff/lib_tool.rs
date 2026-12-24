//! COFF static library & import library tool (`mold-lib.exe` / `/lib`).
//!
//! Supports regular (`!<arch>\n`) and thin (`!<thin>\n`) archives, `/def:`
//! import library generation, `/list`, `/out:`, `/machine:`, `/llvmlibthin`,
//! `/llvmlibempty`, `/libpath:`, `/wx`, and LLVM bitcode symbol indexing.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};

use mold_common::bytes::cstr_at;
use mold_common::mapped_file::MappedFile;
use mold_common::output_file::{OutputFile, split_at_offsets};
use mold_common::parallel::rayon::prelude::*;
use mold_common::path::clean_path;
use mold_common::{error, fatal, warn};

use crate::arch::Target;
use crate::archive::ArchiveFile;
use crate::cmdline::{find_library, parse_u64};
use crate::context::Context;
use crate::def::{ExportSpec, parse_def_file, parse_export_arg};
use crate::input_files::{FileKind, identify_file, parse_import_object};
use crate::pe::*;

const AR_MAGIC: &[u8] = b"!<arch>\n";
const AR_THIN_MAGIC: &[u8] = b"!<thin>\n";

struct LibArgs {
    output: Option<PathBuf>,
    def_file: Option<PathBuf>,
    dll_name: Option<String>,
    exports: Vec<ExportSpec>,
    inputs: Vec<PathBuf>,
    lib_paths: Vec<PathBuf>,
    machine: Option<u16>,
    thin: bool,
    allow_empty: bool,
    list: bool,
    ignore_env: bool,
    time: bool,
    repro: bool,
}

fn parse_machine(s: &str) -> u16 {
    match s.to_ascii_lowercase().as_str() {
        "x64" | "amd64" => IMAGE_FILE_MACHINE_AMD64,
        "x86" | "i386" => IMAGE_FILE_MACHINE_I386,
        "arm64" | "aarch64" => IMAGE_FILE_MACHINE_ARM64,
        _ => fatal!("unsupported /machine: value: {s}"),
    }
}

fn parse_lib_args(argv: &[Cow<'static, OsStr>]) -> LibArgs {
    let mut args = LibArgs {
        output: None,
        def_file: None,
        dll_name: None,
        exports: Vec::new(),
        inputs: Vec::new(),
        lib_paths: Vec::new(),
        machine: None,
        thin: false,
        allow_empty: false,
        list: false,
        ignore_env: false,
        time: false,
        repro: std::env::var_os("MOLD_REPRO").is_some_and(|v| !v.is_empty()),
    };

    for raw in argv.iter().skip(1) {
        let s = raw.to_string_lossy();
        let opt = s
            .strip_prefix('/')
            .or_else(|| s.strip_prefix("--"))
            .or_else(|| s.strip_prefix('-'));
        if let Some(rest) = opt {
            let (key, val) = match rest.find([':', '=']) {
                Some(i) => (&rest[..i], Some(&rest[i + 1..])),
                None => (rest, None),
            };
            let k = key.to_ascii_lowercase();
            match k.as_str() {
                "lib" | "nologo" | "nodefaultlib" | "verbose" | "no-threads" | "stats" => {}
                "time" | "perf" => args.time = true,
                "threads" | "thread-count" => {
                    let v = val.unwrap_or_else(|| fatal!("missing value for /{key}:"));
                    if parse_u64("/threads", v) == 0 {
                        fatal!("/threads: value must be positive");
                    }
                }
                "lldignoreenv" => args.ignore_env = true,
                "repro" => args.repro = true,
                "repro-root" => {
                    let v = val.unwrap_or_else(|| fatal!("missing value for --repro-root="));
                    crate::repro::set_root(PathBuf::from(v));
                }
                "llvmlibthin" => args.thin = true,
                "llvmlibempty" => args.allow_empty = true,
                "list" => args.list = true,
                "wx" => match val.map(|v| v.to_ascii_lowercase()).as_deref() {
                    Some("no") => mold_common::error::set_fatal_warnings(false),
                    None => mold_common::error::set_fatal_warnings(true),
                    Some(v) => fatal!("invalid /wx: value: {v}"),
                },
                "ignore" => {
                    if let Some(v) = val {
                        for tok in v.split(',') {
                            let _ = parse_u64("/ignore", tok);
                        }
                    }
                }
                "out" => {
                    let v = val.unwrap_or_else(|| fatal!("missing value for /out:"));
                    args.output = Some(PathBuf::from(v));
                }
                "def" => {
                    let v = val.unwrap_or_else(|| fatal!("missing value for /def:"));
                    args.def_file = Some(PathBuf::from(v));
                }
                "name" => {
                    let v = val.unwrap_or_else(|| fatal!("missing value for /name:"));
                    args.dll_name = Some(v.to_owned());
                }
                "export" => {
                    let v = val.unwrap_or_else(|| fatal!("missing value for /export:"));
                    args.exports.push(parse_export_arg(v));
                }
                "libpath" => {
                    let v = val.unwrap_or_else(|| fatal!("missing value for /libpath:"));
                    args.lib_paths.push(PathBuf::from(v));
                }
                "machine" => {
                    let v = val.unwrap_or_else(|| fatal!("missing value for /machine:"));
                    args.machine = Some(parse_machine(v));
                }
                "help" | "?" => {
                    println!("USAGE: mold-lib [options] files...");
                    println!("  /out:<path>       Output library path");
                    println!("  /def:<path>       Build import library from .def file");
                    println!("  /list             List archive members");
                    println!("  /machine:<arch>   x64, x86, or arm64");
                    println!("  /llvmlibthin      Create a thin archive");
                    println!("  /llvmlibempty     Allow empty archive");
                    std::process::exit(0);
                }
                _ => {
                    // On Unix-like paths `/foo/bar.obj` is a positional file input.
                    if Path::new(raw).exists() {
                        args.inputs.push(PathBuf::from(raw));
                    } else {
                        warn!("ignoring unknown /lib option: {s}");
                    }
                }
            }
        } else {
            args.inputs.push(PathBuf::from(raw));
        }
    }

    if !args.ignore_env
        && let Some(lib_env) = std::env::var_os("LIB")
    {
        for dir in std::env::split_paths(&lib_env) {
            if !dir.as_os_str().is_empty() {
                args.lib_paths.push(dir);
            }
        }
    }
    args
}

pub fn run(argv: &[Cow<'static, OsStr>]) {
    let mut args = parse_lib_args(argv);
    mold_common::error::checkpoint();

    let timers = if args.time {
        mold_common::perf::Timers::new()
    } else {
        mold_common::perf::Timers::disabled()
    };

    if args.list {
        list_archives(&args);
        return;
    }

    if args.repro && crate::repro::replaying() {
        args.repro = false;
    }

    if let Some(def_path) = &args.def_file {
        let _t = timers.start("write_import_library");
        let out_path = write_import_lib_from_def(&args, def_path);
        if args.repro {
            crate::repro::write_lib_repro_tar(argv, &out_path, Some(def_path), &args.inputs, &args.lib_paths);
        }
        drop(_t);
        if args.time {
            timers.print(&mut std::io::stdout());
        }
        return;
    }

    let _t = timers.start("write_archive");
    let (out_path, repro_members) = write_archive(&args).unwrap_or_else(|e| fatal!("{e}"));
    if args.repro {
        let mut all_inputs = args.inputs.clone();
        all_inputs.extend(repro_members);
        crate::repro::write_lib_repro_tar(argv, &out_path, None, &all_inputs, &args.lib_paths);
    }
    drop(_t);
    if args.time {
        timers.print(&mut std::io::stdout());
    }
}

fn resolve_input(path: &Path, lib_paths: &[PathBuf]) -> PathBuf {
    if path.is_absolute()
        && let Some(rooted) = crate::repro::rooted(path)
        && rooted.exists()
    {
        return rooted;
    }
    if (!crate::repro::replaying() || crate::repro::is_under_root(path)) && path.exists() {
        return path.to_path_buf();
    }
    find_library(&path.to_string_lossy(), lib_paths)
        .unwrap_or_else(|| fatal!("cannot open input file: {}", path.display()))
}

fn list_archives(args: &LibArgs) {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for p in &args.inputs {
        let resolved = resolve_input(p, &args.lib_paths);
        let mf = MappedFile::must_open(&resolved);
        let ar = ArchiveFile::parse(mf);
        for (_, name) in ar.member_offsets() {
            let _ = writeln!(out, "{}", String::from_utf8_lossy(name));
        }
    }
}

fn write_import_lib_from_def(args: &LibArgs, def_path: &Path) -> PathBuf {
    let def = parse_def_file(def_path);
    let machine = args.machine.unwrap_or(IMAGE_FILE_MACHINE_AMD64);
    let mut parsed = crate::cmdline::ParsedArgs::default();
    parsed.dll = true;
    parsed.exports = def.exports;
    parsed.exports.extend(args.exports.iter().cloned());
    let dll_name = args
        .dll_name
        .clone()
        .or(def.output_name)
        .unwrap_or_else(|| {
            def_path
                .file_stem()
                .map(|s| format!("{}.dll", s.to_string_lossy()))
                .unwrap_or_else(|| "a.dll".to_owned())
        });
    parsed.output = Some(PathBuf::from(&dll_name));
    let out_path = args.output.clone().unwrap_or_else(|| def_path.with_extension("lib"));

    fn emit<E: Target>(mut parsed: crate::cmdline::ParsedArgs, out_path: &Path) {
        let mut ctx = Context::<E>::new(parsed.clone_for_implib());
        let mut ord: u16 = 1;
        let mut used = HashSet::new();
        for e in &parsed.exports {
            if let Some(o) = e.ordinal {
                used.insert(o);
            }
        }
        let mut exports = std::mem::take(&mut parsed.exports);
        for e in &mut exports {
            if e.ordinal.is_none() {
                while used.contains(&ord) {
                    ord = ord.checked_add(1).unwrap_or_else(|| fatal!("too many exports"));
                }
                used.insert(ord);
                e.ordinal = Some(ord);
            }
        }
        ctx.exports = exports
            .into_iter()
            .map(|e| crate::context::ResolvedExport {
                name: e.name,
                import_symbol: e.import_symbol,
                undecorate: e.undecorate,
                sym_id: None,
                forward_to: e.forward_to,
                ordinal: e.ordinal.unwrap(),
                noname: e.noname,
                data: e.data,
                private: e.private,
            })
            .collect();
        ctx.exports.sort_by_key(|e| e.ordinal);
        crate::implib::write_implib(&ctx, out_path);
    }

    match machine {
        IMAGE_FILE_MACHINE_AMD64 => emit::<crate::x86_64::X86_64>(parsed, &out_path),
        IMAGE_FILE_MACHINE_I386 => emit::<crate::i386::I386>(parsed, &out_path),
        IMAGE_FILE_MACHINE_ARM64 => emit::<crate::arm64::Arm64>(parsed, &out_path),
        _ => fatal!("unsupported machine for /def: import library: {machine:#x}"),
    }
    out_path
}

trait ImplibArgsClone {
    fn clone_for_implib(&self) -> crate::cmdline::ParsedArgs;
}

impl ImplibArgsClone for crate::cmdline::ParsedArgs {
    fn clone_for_implib(&self) -> crate::cmdline::ParsedArgs {
        let mut p = crate::cmdline::ParsedArgs::default();
        p.dll = self.dll;
        p.output = self.output.clone();
        p
    }
}

struct Member {
    path: PathBuf,
    display_name: Vec<u8>,
    data: &'static [u8],
}

pub fn build_archive_bytes(
    members: &[(&[u8], &[u8])],
    symbols_per_member: &[Vec<Vec<u8>>],
    thin: bool,
) -> Result<(Vec<u8>, Vec<[u8; 60]>, Vec<u64>, u64), String> {
    let mut index = ArchiveIndex::new(thin, members.len());
    let mut defined = HashSet::new();
    let mut headers = Vec::with_capacity(members.len());
    for (i, (name, data)) in members.iter().enumerate() {
        if data.len() as u64 > 9_999_999_999 {
            return Err(format!("{}: archive member is too large", String::from_utf8_lossy(name)));
        }
        headers.push(index.add(name, data.len()));
        for sym in &symbols_per_member[i] {
            if !index.coff || defined.insert(sym.as_slice()) {
                index.symbol(sym);
            }
        }
    }
    let head = index.finish()?;
    Ok((head, headers, index.offsets, index.size))
}

fn write_archive(args: &LibArgs) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let resolved: Vec<PathBuf> =
        args.inputs.iter().map(|p| resolve_input(p, &args.lib_paths)).collect();
    let mut seen = HashSet::new();
    let mut members: Vec<Member> = Vec::new();

    let mut repro_members = Vec::new();
    for path in &resolved {
        let key = clean_path(path);
        if !seen.insert(key) {
            continue;
        }
        let mf = MappedFile::must_open(path);
        let data = mf.data();
        match identify_file(data) {
            FileKind::Archive => {
                let ar = ArchiveFile::parse(mf);
                if args.thin && !ar.is_thin {
                    return Err(format!(
                        "{}: cannot reference embedded objects in a thin archive",
                        path.display()
                    ));
                }
                for (off, mname) in ar.member_offsets() {
                    let Some((mpath, mdata)) = ar.read_member(off) else {
                        continue;
                    };
                    if ar.is_thin {
                        repro_members.push(mpath.clone());
                    }
                    members.push(Member {
                        path: mpath,
                        display_name: mname.to_vec(),
                        data: mdata,
                    });
                }
            }
            _ => {
                let fname = path
                    .file_name()
                    .map(|n| n.as_encoded_bytes().to_vec())
                    .unwrap_or_default();
                members.push(Member { path: path.clone(), display_name: fname, data });
            }
        }
    }

    if members.is_empty() && !args.allow_empty {
        return Err("cannot create an empty archive without /llvmlibempty".into());
    }

    let output = match &args.output {
        Some(p) => p.clone(),
        None => {
            let first = members.first().ok_or("cannot infer output name for an empty archive")?;
            first.path.with_extension("lib")
        }
    };

    // Match lib.exe: store members in reverse order so the first input wins duplicates.
    members.reverse();

    let expected_machine = args.machine;
    let symbols_per_member: Vec<Vec<Vec<u8>>> = members
        .par_iter()
        .map(|m| extract_member_symbols(&m.path, m.data, expected_machine))
        .collect::<Result<_, _>>()?;

    let mut thin_names: Vec<Vec<u8>> = Vec::new();
    if args.thin {
        let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
        let dir = clean_path(&cwd.join(&output));
        let dir = dir.parent().ok_or("invalid output path")?;
        for m in &members {
            thin_names.push(relative_path(&cwd, dir, &m.path));
        }
    }

    let member_refs: Vec<(&[u8], &[u8])> = members
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let name: &[u8] = if args.thin { &thin_names[i] } else { &m.display_name };
            (name, m.data)
        })
        .collect();

    let (head, headers, offsets, body_size) =
        build_archive_bytes(&member_refs, &symbols_per_member, args.thin)?;

    let mut out = OutputFile::open(&output, head.len() as u64 + body_size, 0o666, false, true);
    let (hbuf, body) = out.buf().split_at_mut(head.len());
    hbuf.copy_from_slice(&head);
    split_at_offsets(body, &offsets)
        .into_par_iter()
        .zip(headers)
        .zip(members)
        .for_each(|((buf, header), m)| {
            let (dst_hdr, dst_data) = buf.split_at_mut(60);
            dst_hdr.copy_from_slice(&header);
            if !args.thin {
                dst_data[..m.data.len()].copy_from_slice(m.data);
                if dst_data.len() != m.data.len() {
                    dst_data[m.data.len()] = b'\n';
                }
            }
        });
    out.close();
    Ok((output, repro_members))
}

fn relative_path(cwd: &Path, dir: &Path, path: &Path) -> Vec<u8> {
    let mut target = clean_path(&cwd.join(path));
    if path.is_relative() {
        let common = dir.components().zip(target.components()).take_while(|(a, b)| a == b).count();
        if common > 0 {
            let mut rel = PathBuf::new();
            for _ in dir.components().skip(common) {
                rel.push("..");
            }
            rel.extend(target.components().skip(common));
            target = rel;
        }
    }
    let mut name = target.into_os_string().into_encoded_bytes();
    if cfg!(windows) {
        for c in &mut name {
            if *c == b'\\' {
                *c = b'/';
            }
        }
    }
    name
}

fn coff_sym_name(raw: &[u8; 8], strtab: &[u8]) -> Option<Vec<u8>> {
    if raw[0..4] == [0, 0, 0, 0] {
        let off = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        let s = cstr_at(strtab, off);
        if s.is_empty() { None } else { Some(s.to_vec()) }
    } else {
        let end = raw.iter().position(|&b| b == 0).unwrap_or(8);
        if end == 0 { None } else { Some(raw[..end].to_vec()) }
    }
}

fn extract_member_symbols(
    path: &Path,
    data: &[u8],
    expected_machine: Option<u16>,
) -> Result<Vec<Vec<u8>>, String> {
    let mut names = Vec::new();
    let machine = match identify_file(data) {
        FileKind::CoffObj => {
            let hdr = read_record::<CoffFileHeader>(data)
                .ok_or_else(|| format!("{}: truncated COFF header", path.display()))?;
            let symtab_off = hdr.pointer_to_symbol_table.get() as usize;
            let nsyms = hdr.number_of_symbols.get() as usize;
            if symtab_off != 0 && nsyms != 0 {
                let strtab_off = symtab_off
                    .checked_add(nsyms.checked_mul(18).ok_or("symbol table overflow")?)
                    .ok_or("symbol table overflow")?;
                let strtab = data.get(strtab_off..).unwrap_or(&[]);
                let mut i = 0;
                while i < nsyms {
                    let off = symtab_off + i * 18;
                    let Some(sym) = read_record::<CoffSym16>(data.get(off..).unwrap_or(&[])) else {
                        break;
                    };
                    let naux = sym.number_of_aux_symbols as usize;
                    let raw_sec = sym.section_number.get();
                    let sec = if raw_sec > IMAGE_SYM_SECTION_MAX {
                        i32::from(raw_sec as i16)
                    } else {
                        i32::from(raw_sec)
                    };
                    let is_def = (sym.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (sec > 0 || sec == IMAGE_SYM_ABSOLUTE || (sec == 0 && sym.value.get() != 0)))
                        || (sym.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL && naux > 0 && {
                            let aux_off = off + 18;
                            data.get(aux_off + 4..aux_off + 8)
                                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                                == Some(IMAGE_WEAK_EXTERN_SEARCH_ALIAS)
                        });
                    if is_def && let Some(name) = coff_sym_name(&sym.name, strtab) {
                        names.push(name);
                    }
                    i += 1 + naux;
                }
            }
            hdr.machine.get()
        }
        FileKind::BigObj => {
            let hdr = read_record::<BigObjHeader>(data)
                .ok_or_else(|| format!("{}: truncated BigObj header", path.display()))?;
            let symtab_off = hdr.pointer_to_symbol_table.get() as usize;
            let nsyms = hdr.number_of_symbols.get() as usize;
            if symtab_off != 0 && nsyms != 0 {
                let strtab_off = symtab_off
                    .checked_add(nsyms.checked_mul(20).ok_or("symbol table overflow")?)
                    .ok_or("symbol table overflow")?;
                let strtab = data.get(strtab_off..).unwrap_or(&[]);
                let mut i = 0;
                while i < nsyms {
                    let off = symtab_off + i * 20;
                    let Some(sym) = read_record::<CoffSym32>(data.get(off..).unwrap_or(&[])) else {
                        break;
                    };
                    let naux = sym.number_of_aux_symbols as usize;
                    let sec = sym.section_number.get();
                    let is_def = (sym.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (sec > 0 || sec == IMAGE_SYM_ABSOLUTE || (sec == 0 && sym.value.get() != 0)))
                        || (sym.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL && naux > 0 && {
                            let aux_off = off + 20;
                            data.get(aux_off + 4..aux_off + 8)
                                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                                == Some(IMAGE_WEAK_EXTERN_SEARCH_ALIAS)
                        });
                    if is_def && let Some(name) = coff_sym_name(&sym.name, strtab) {
                        names.push(name);
                    }
                    i += 1 + naux;
                }
            }
            hdr.machine.get()
        }
        FileKind::ImportObj => {
            let hdr = read_record::<ImportObjectHeader>(data)
                .ok_or_else(|| format!("{}: truncated import header", path.display()))?;
            let imp = parse_import_object(path.to_path_buf(), Box::leak(data.to_vec().into_boxed_slice()), hdr.machine.get());
            let mut imp_sym = Vec::with_capacity(6 + imp.symbol_name.len());
            imp_sym.extend_from_slice(b"__imp_");
            imp_sym.extend_from_slice(imp.symbol_name);
            names.push(imp_sym);
            if imp.import_type != IMPORT_DATA {
                names.push(imp.symbol_name.to_vec());
            }
            hdr.machine.get()
        }
        FileKind::LlvmBitcode => {
            return crate::lto::bitcode_defined_symbols(path, data);
        }
        FileKind::Res => return Ok(names),
        _ => {
            return Err(format!(
                "{}: expected a COFF object, import object, LLVM bitcode, or resource file",
                path.display()
            ));
        }
    };
    if let Some(exp) = expected_machine
        && machine != exp
        && machine != IMAGE_FILE_MACHINE_UNKNOWN
    {
        error!(
            "{}: incompatible machine type {machine:#x}, expected {exp:#x}",
            path.display()
        );
    }
    Ok(names)
}

#[derive(Default)]
struct ArchiveIndex<'a> {
    thin: bool,
    coff: bool,
    size: u64,
    offsets: Vec<u64>,
    names: HashMap<&'a [u8], usize>,
    longnames: Vec<u8>,
    sym_members: Vec<usize>,
    strings: Vec<u8>,
}

impl<'a> ArchiveIndex<'a> {
    fn new(thin: bool, count: usize) -> Self {
        Self { thin, coff: !thin && count < u16::MAX as usize, ..Default::default() }
    }

    fn add(&mut self, name: &'a [u8], size: usize) -> [u8; 60] {
        self.offsets.push(self.size);
        self.size += 60;
        if !self.thin {
            self.size += (size as u64).next_multiple_of(2);
        }

        if self.thin || name.len() >= 16 || name.contains(&b'/') {
            let offset = *self.names.entry(name).or_insert_with(|| {
                let offset = self.longnames.len();
                self.longnames.extend_from_slice(name);
                self.longnames.extend_from_slice(if self.coff { b"\0" } else { b"/\n" });
                offset
            });
            member_header(format!("/{offset}").as_bytes(), size)
        } else {
            let mut header = member_header(name, size);
            header[name.len()] = b'/';
            header
        }
    }

    fn symbol(&mut self, name: &[u8]) {
        self.sym_members.push(self.offsets.len() - 1);
        self.strings.extend_from_slice(name);
        self.strings.push(0);
    }

    fn finish(&self) -> Result<Vec<u8>, String> {
        let n = self.sym_members.len();
        let m = self.offsets.len();
        let strings = self.strings.len();
        let first = (4 + n * 4 + strings).next_multiple_of(2);
        let second = (8 + m * 4 + n * 2 + strings).next_multiple_of(2);
        let mut size = 8 + 60 + first;
        if self.coff {
            size += 60 + second;
        }
        if !self.longnames.is_empty() {
            size += 60 + self.longnames.len().next_multiple_of(2);
        }
        if size as u64 + self.size > u32::MAX as u64 {
            return Err("archive is too large".into());
        }

        let offset = |i: usize| (size as u64 + self.offsets[i]) as u32;
        let mut buf = Vec::with_capacity(size);
        buf.extend_from_slice(if self.thin { AR_THIN_MAGIC } else { AR_MAGIC });
        buf.extend_from_slice(&member_header(b"/", first));
        buf.extend_from_slice(&(n as u32).to_be_bytes());
        for &i in &self.sym_members {
            buf.extend_from_slice(&offset(i).to_be_bytes());
        }
        buf.extend_from_slice(&self.strings);
        if !buf.len().is_multiple_of(2) {
            buf.push(0);
        }

        if self.coff {
            let mut symbols: Vec<_> = self
                .strings
                .split(|&c| c == 0)
                .take(n)
                .zip(self.sym_members.iter().copied())
                .collect();
            symbols.par_sort_unstable();
            buf.extend_from_slice(&member_header(b"/", second));
            buf.extend_from_slice(&(m as u32).to_le_bytes());
            for i in 0..m {
                buf.extend_from_slice(&offset(i).to_le_bytes());
            }
            buf.extend_from_slice(&(n as u32).to_le_bytes());
            for &(_, i) in &symbols {
                buf.extend_from_slice(&((i + 1) as u16).to_le_bytes());
            }
            for (name, _) in symbols {
                buf.extend_from_slice(name);
                buf.push(0);
            }
            if !buf.len().is_multiple_of(2) {
                buf.push(0);
            }
        }
        if !self.longnames.is_empty() {
            let len = self.longnames.len().next_multiple_of(2);
            buf.extend_from_slice(&member_header(b"//", len));
            buf.extend_from_slice(&self.longnames);
            if !buf.len().is_multiple_of(2) {
                buf.push(b'\n');
            }
        }
        debug_assert_eq!(buf.len(), size);
        Ok(buf)
    }
}

fn member_header(name: &[u8], size: usize) -> [u8; 60] {
    let mut header = [b' '; 60];
    header[..name.len()].copy_from_slice(name);
    if name != b"//" {
        for i in [16, 28, 34] {
            header[i] = b'0';
        }
        header[40..43].copy_from_slice(if name == b"/" { b"0  " } else { b"644" });
    }
    write!(&mut header[48..58], "{size}").unwrap();
    header[58..].copy_from_slice(b"`\n");
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_regular_and_thin_archives() {
        let dir = std::env::temp_dir().join(format!("mold-lib-tool-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Build minimal x64 COFF object exporting `hello_lib`.
        let mut obj = Vec::new();
        obj.extend_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        obj.extend_from_slice(&1u16.to_le_bytes()); // num_sections
        obj.extend_from_slice(&0u32.to_le_bytes()); // timestamp
        let symtab_off = 20u32 + 40u32 + 1u32;
        obj.extend_from_slice(&symtab_off.to_le_bytes());
        obj.extend_from_slice(&1u32.to_le_bytes()); // num_symbols
        obj.extend_from_slice(&0u16.to_le_bytes()); // opt hdr size
        obj.extend_from_slice(&0u16.to_le_bytes()); // chars
        let mut shdr = [0u8; 40];
        shdr[..5].copy_from_slice(b".text");
        shdr[16..20].copy_from_slice(&1u32.to_le_bytes());
        shdr[20..24].copy_from_slice(&60u32.to_le_bytes());
        obj.extend_from_slice(&shdr);
        obj.push(0xC3); // ret
        let mut sym = [0u8; 18];
        sym[..4].copy_from_slice(&0u32.to_le_bytes());
        sym[4..8].copy_from_slice(&4u32.to_le_bytes());
        sym[12..14].copy_from_slice(&1u16.to_le_bytes());
        sym[16] = IMAGE_SYM_CLASS_EXTERNAL;
        obj.extend_from_slice(&sym);
        let str_payload = b"hello_lib\0";
        obj.extend_from_slice(&(4u32 + str_payload.len() as u32).to_le_bytes());
        obj.extend_from_slice(str_payload);

        let obj_path = dir.join("sample.obj");
        std::fs::write(&obj_path, &obj).unwrap();

        // Regular archive
        let reg_lib = dir.join("reg.lib");
        let argv_reg: Vec<Cow<'static, OsStr>> = vec![
            Cow::Owned("mold-lib".into()),
            Cow::Owned(format!("/out:{}", reg_lib.display()).into()),
            Cow::Owned("/machine:x64".into()),
            Cow::Owned(obj_path.clone().into_os_string()),
        ];
        run(&argv_reg);
        let reg_mf = MappedFile::must_open(&reg_lib);
        assert!(reg_mf.data().starts_with(AR_MAGIC));
        let reg_ar = ArchiveFile::parse(reg_mf);
        assert!(!reg_ar.is_thin);
        let off = reg_ar.lookup(b"hello_lib").unwrap();
        let (_, body) = reg_ar.read_member(off).unwrap();
        assert_eq!(body, obj.as_slice());

        // Thin archive
        let thin_lib = dir.join("thin.lib");
        let argv_thin: Vec<Cow<'static, OsStr>> = vec![
            Cow::Owned("mold-lib".into()),
            Cow::Owned("/llvmlibthin".into()),
            Cow::Owned(format!("/out:{}", thin_lib.display()).into()),
            Cow::Owned(obj_path.clone().into_os_string()),
        ];
        run(&argv_thin);
        let thin_mf = MappedFile::must_open(&thin_lib);
        assert!(thin_mf.data().starts_with(AR_THIN_MAGIC));
        let thin_ar = ArchiveFile::parse(thin_mf);
        assert!(thin_ar.is_thin);
        let toff = thin_ar.lookup(b"hello_lib").unwrap();
        let (_, tbody) = thin_ar.read_member(toff).unwrap();
        assert_eq!(tbody, obj.as_slice());

        // Import library via /def:
        let def_path = dir.join("sample.def");
        std::fs::write(&def_path, "LIBRARY sample.dll\nEXPORTS\n  exported_fn\n").unwrap();
        let imp_lib = dir.join("sample.lib");
        let argv_def: Vec<Cow<'static, OsStr>> = vec![
            Cow::Owned("mold-lib".into()),
            Cow::Owned(format!("/def:{}", def_path.display()).into()),
            Cow::Owned(format!("/out:{}", imp_lib.display()).into()),
            Cow::Owned("/machine:arm64".into()),
        ];
        run(&argv_def);
        let imp_mf = MappedFile::must_open(&imp_lib);
        let imp_ar = ArchiveFile::parse(imp_mf);
        assert!(imp_ar.lookup(b"exported_fn").is_some());
        assert!(imp_ar.lookup(b"__imp_exported_fn").is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn indexes_only_alias_weak_externals_and_supports_long_names_and_empty_archive() {
        let dir = std::env::temp_dir().join(format!("mold-lib-extra-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Build COFF object with:
        //  sym 0: `target_fn` (strong external in .text)
        //  sym 1+2: `w_alias` (SEARCH_ALIAS -> sym 0)
        //  sym 3+4: `w_nolib` (SEARCH_NOLIBRARY -> sym 0)
        //  sym 5+6: `w_lib`   (SEARCH_LIBRARY -> sym 0)
        let mut obj = Vec::new();
        obj.extend_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        obj.extend_from_slice(&1u16.to_le_bytes()); // num_sections
        obj.extend_from_slice(&0u32.to_le_bytes());
        let symtab_off = 20u32 + 40u32 + 1u32;
        obj.extend_from_slice(&symtab_off.to_le_bytes());
        obj.extend_from_slice(&7u32.to_le_bytes()); // num_symbols
        obj.extend_from_slice(&0u16.to_le_bytes());
        obj.extend_from_slice(&0u16.to_le_bytes());
        let mut shdr = [0u8; 40];
        shdr[..5].copy_from_slice(b".text");
        shdr[16..20].copy_from_slice(&1u32.to_le_bytes());
        shdr[20..24].copy_from_slice(&60u32.to_le_bytes());
        obj.extend_from_slice(&shdr);
        obj.push(0xC3);

        let mut strtab = vec![0u8; 4];
        let mut add_str = |s: &[u8]| -> u32 {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(s);
            strtab.push(0);
            off
        };
        let push_sym = |out: &mut Vec<u8>, name_off: u32, sec: u16, class: u8, naux: u8| {
            let mut r = [0u8; 18];
            r[4..8].copy_from_slice(&name_off.to_le_bytes());
            r[12..14].copy_from_slice(&sec.to_le_bytes());
            r[16] = class;
            r[17] = naux;
            out.extend_from_slice(&r);
        };
        let push_weak_aux = |out: &mut Vec<u8>, tag_idx: u32, chars: u32| {
            let mut r = [0u8; 18];
            r[0..4].copy_from_slice(&tag_idx.to_le_bytes());
            r[4..8].copy_from_slice(&chars.to_le_bytes());
            out.extend_from_slice(&r);
        };
        let n_target = add_str(b"target_fn");
        let n_alias = add_str(b"w_alias");
        let n_nolib = add_str(b"w_nolib");
        let n_lib = add_str(b"w_lib");
        push_sym(&mut obj, n_target, 1, IMAGE_SYM_CLASS_EXTERNAL, 0);
        push_sym(&mut obj, n_alias, 0, IMAGE_SYM_CLASS_WEAK_EXTERNAL, 1);
        push_weak_aux(&mut obj, 0, IMAGE_WEAK_EXTERN_SEARCH_ALIAS);
        push_sym(&mut obj, n_nolib, 0, IMAGE_SYM_CLASS_WEAK_EXTERNAL, 1);
        push_weak_aux(&mut obj, 0, IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY);
        push_sym(&mut obj, n_lib, 0, IMAGE_SYM_CLASS_WEAK_EXTERNAL, 1);
        push_weak_aux(&mut obj, 0, IMAGE_WEAK_EXTERN_SEARCH_LIBRARY);
        let st_len = strtab.len() as u32;
        strtab[..4].copy_from_slice(&st_len.to_le_bytes());
        obj.extend_from_slice(&strtab);

        let long_obj = dir.join("very_long_archive_member_name_test.obj");
        std::fs::write(&long_obj, &obj).unwrap();

        let lib_path = dir.join("weak_idx.lib");
        let argv: Vec<Cow<'static, OsStr>> = vec![
            Cow::Owned("mold-lib".into()),
            Cow::Owned(format!("/out:{}", lib_path.display()).into()),
            Cow::Owned(long_obj.clone().into_os_string()),
        ];
        run(&argv);
        let mf = MappedFile::must_open(&lib_path);
        let ar = ArchiveFile::parse(mf);
        assert!(ar.lookup(b"target_fn").is_some());
        assert!(ar.lookup(b"w_alias").is_some());
        assert!(ar.lookup(b"w_nolib").is_none());
        assert!(ar.lookup(b"w_lib").is_none());
        let members = ar.member_offsets();
        assert_eq!(members.len(), 1);
        assert!(members[0].1.ends_with(b"very_long_archive_member_name_test.obj"));

        // Empty archive via /llvmlibempty
        let empty_lib = dir.join("empty.lib");
        let argv_empty: Vec<Cow<'static, OsStr>> = vec![
            Cow::Owned("mold-lib".into()),
            Cow::Owned("/llvmlibempty".into()),
            Cow::Owned(format!("/out:{}", empty_lib.display()).into()),
        ];
        run(&argv_empty);
        let empty_mf = MappedFile::must_open(&empty_lib);
        assert!(empty_mf.data().starts_with(AR_MAGIC));
        let empty_ar = ArchiveFile::parse(empty_mf);
        assert!(empty_ar.member_offsets().is_empty());

        // /lib /def: keeps /out: .lib path separate from LIBRARY .dll name + descriptor members
        let def_path = dir.join("prov.def");
        std::fs::write(&def_path, "LIBRARY actual_runtime.dll\nEXPORTS\n  api_call\n").unwrap();
        let renamed_lib = dir.join("client_name.lib");
        for (mach, expected_sym) in [
            ("x64", b"__IMPORT_DESCRIPTOR_actual_runtime".as_slice()),
            ("x86", b"__IMPORT_DESCRIPTOR_actual_runtime".as_slice()),
            ("arm64", b"__IMPORT_DESCRIPTOR_actual_runtime".as_slice()),
        ] {
            let argv_def: Vec<Cow<'static, OsStr>> = vec![
                Cow::Owned("mold-lib".into()),
                Cow::Owned(format!("/machine:{mach}").into()),
                Cow::Owned(format!("/def:{}", def_path.display()).into()),
                Cow::Owned(format!("/out:{}", renamed_lib.display()).into()),
            ];
            run(&argv_def);
            let imp_mf = MappedFile::must_open(&renamed_lib);
            let imp_ar = ArchiveFile::parse(imp_mf);
            assert!(imp_ar.lookup(expected_sym).is_some(), "missing descriptor for {mach}");
            assert!(imp_ar.lookup(b"__NULL_IMPORT_DESCRIPTOR").is_some());
            assert!(imp_ar.lookup(b"\x7factual_runtime_NULL_THUNK_DATA").is_some());
            let off = imp_ar.lookup(expected_sym).unwrap();
            let (_, body) = imp_ar.read_member(off).unwrap();
            assert!(body.windows(18).any(|w| w == b"actual_runtime.dll"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
