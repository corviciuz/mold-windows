//! COFF static libraries and GNU thin archives. A thin member keeps its
//! original size in the header but has no body. The linker opens it by
//! name relative to the archive, so even short names go in the name table.

use std::io::Write;
use std::path::{Path, PathBuf};

use hashbrown::{HashMap, HashSet};
use mold_common::mem::leak_bytes;
use mold_common::output_file::{OutputFile, split_at_offsets};
use mold_common::path::clean_path;
use rayon::prelude::*;

use crate::cmdline::Args;
use crate::coff::*;
use crate::input_files::Input;
use crate::{lto, reader, repro};

pub fn list(args: &Args) -> Result<(), String> {
    for path in &args.inputs {
        let file = reader::open(args, path, false);
        match get_file_type(file.data) {
            FileType::Archive | FileType::ThinArchive => {
                let members: Vec<_> = file.members().collect();
                for member in members {
                    println!("{}", String::from_utf8_lossy(member.name));
                }
            }
            _ => return Err(format!("{file}: not a COFF archive")),
        }
    }
    Ok(())
}

fn dedup_key(name: &[u8]) -> Vec<u8> {
    let cleaned = clean_path(Path::new(&String::from_utf8_lossy(name).into_owned()));
    let mut bytes = cleaned.into_os_string().into_encoded_bytes();
    if cfg!(windows) {
        bytes.make_ascii_lowercase();
    }
    bytes
}

fn member_matches(member: &[u8], pattern: &str) -> bool {
    let norm = |s: &[u8]| {
        let b = s.rsplit(|&c| c == b'/' || c == b'\\').next().unwrap_or(s);
        if cfg!(windows) { b.to_ascii_lowercase() } else { b.to_vec() }
    };
    let full = if cfg!(windows) { member.to_ascii_lowercase() } else { member.to_vec() };
    let pat = if cfg!(windows) { pattern.to_ascii_lowercase().into_bytes() } else { pattern.as_bytes().to_vec() };
    full == pat || norm(member) == norm(pattern.as_bytes())
}

pub fn extract(args: &Args) -> Result<(), String> {
    let mut matched = vec![false; args.archive_extract.len()];
    let single_out = args.archive_extract.len() == 1 && !args.output.as_os_str().is_empty();
    for path in &args.inputs {
        let file = reader::open(args, path, false);
        match get_file_type(file.data) {
            FileType::Archive | FileType::ThinArchive => {
                let members: Vec<_> = file.members().collect();
                for member in members {
                    for (i, pat) in args.archive_extract.iter().enumerate() {
                        if !matched[i] && member_matches(member.name, pat) {
                            matched[i] = true;
                            let dest = if single_out {
                                args.output.clone()
                            } else {
                                let base = member
                                    .name
                                    .rsplit(|&c| c == b'/' || c == b'\\')
                                    .next()
                                    .unwrap_or(member.name);
                                PathBuf::from(String::from_utf8_lossy(base).into_owned())
                            };
                            std::fs::write(&dest, member.data)
                                .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
                        }
                    }
                }
            }
            _ => return Err(format!("{file}: not a COFF archive")),
        }
    }
    for (pat, ok) in args.archive_extract.iter().zip(matched) {
        if !ok {
            return Err(format!("member not found in archive: {pat}"));
        }
    }
    Ok(())
}

pub fn main_ar(argv: Vec<std::ffi::OsString>) {
    if let Err(err) = run_ar(&argv) {
        eprintln!("mold-ar: {err}");
        std::process::exit(1);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArOp {
    Replace,
    Quick,
    List,
    Extract,
    Delete,
    Print,
    IndexOnly,
}

fn run_ar(argv: &[std::ffi::OsString]) -> Result<(), String> {
    #[cfg(windows)]
    let expanded = mold_common::response_file::expand_windows_response_files(argv[1..].to_vec());
    #[cfg(not(windows))]
    let expanded = mold_common::response_file::expand_response_files(argv[1..].to_vec(), false);

    let mut op_flags: Option<String> = None;
    let mut thin = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < expanded.len() {
        let s = expanded[i].to_string_lossy();
        i += 1;
        if s == "--" {
            while i < expanded.len() {
                positional.push(expanded[i].to_string_lossy().into_owned());
                i += 1;
            }
            break;
        }
        if s == "--help" || s == "-h" {
            println!("Usage: mold-ar [rcs|q|t|x|d|p|s] [--thin] archive [member...]");
            return Ok(());
        }
        if s == "--version" || s == "-V" {
            println!("mold {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        if s == "--thin" {
            thin = true;
            continue;
        }
        if s.starts_with("--") {
            return Err(format!("unknown option: {s}"));
        }
        if op_flags.is_none() {
            op_flags = Some(s.strip_prefix('-').unwrap_or(&s).to_owned());
            continue;
        }
        positional.push(s.into_owned());
    }

    let flags = op_flags.ok_or("missing operation")?;
    let mut op: Option<ArOp> = None;
    let mut verbose = false;
    for ch in flags.chars() {
        match ch {
            'r' => op = Some(ArOp::Replace),
            'q' => op = Some(ArOp::Quick),
            't' => op = Some(ArOp::List),
            'x' => op = Some(ArOp::Extract),
            'd' => op = Some(ArOp::Delete),
            'p' => op = Some(ArOp::Print),
            's' => {
                if op.is_none() {
                    op = Some(ArOp::IndexOnly);
                }
            }
            'T' => thin = true,
            'v' => verbose = true,
            'c' | 'u' | 'D' | 'U' | 'S' | 'o' | 'P' | 'L' => {}
            other => return Err(format!("unsupported ar flag: {other}")),
        }
    }
    let op = op.ok_or_else(|| format!("no operation specified in '{flags}'"))?;
    let archive_path = positional.first().ok_or("missing archive file")?;
    let archive_path = PathBuf::from(archive_path);
    let member_args = &positional[1..];

    let args = Args::new();
    let existing = if archive_path.is_file() {
        let f = reader::open(&args, &archive_path, false);
        match get_file_type(f.data) {
            FileType::Archive | FileType::ThinArchive => {
                if matches!(get_file_type(f.data), FileType::ThinArchive) {
                    thin = true;
                }
                let ms: Vec<_> = f.members().collect();
                ms
            }
            _ => return Err(format!("{}: not an archive", archive_path.display())),
        }
    } else {
        Vec::new()
    };

    let selected = |name: &[u8]| {
        member_args.is_empty() || member_args.iter().any(|p| member_matches(name, p))
    };

    match op {
        ArOp::List => {
            if !archive_path.is_file() {
                return Err(format!("{}: file not found", archive_path.display()));
            }
            for m in existing {
                if selected(m.name) {
                    let name = String::from_utf8_lossy(m.name);
                    if verbose {
                        println!("rw-r--r-- 0/0 {:>8} {name}", m.data.len());
                    } else {
                        println!("{name}");
                    }
                }
            }
            Ok(())
        }
        ArOp::Print => {
            if !archive_path.is_file() {
                return Err(format!("{}: file not found", archive_path.display()));
            }
            let mut out = std::io::stdout().lock();
            for m in existing {
                if selected(m.name) {
                    if verbose {
                        println!("\n<{}>", String::from_utf8_lossy(m.name));
                    }
                    out.write_all(m.data).map_err(|e| e.to_string())?;
                }
            }
            Ok(())
        }
        ArOp::Extract => {
            if !archive_path.is_file() {
                return Err(format!("{}: file not found", archive_path.display()));
            }
            for m in existing {
                if selected(m.name) {
                    let base = m
                        .name
                        .rsplit(|&c| c == b'/' || c == b'\\')
                        .next()
                        .unwrap_or(m.name);
                    let dest = PathBuf::from(String::from_utf8_lossy(base).into_owned());
                    std::fs::write(&dest, m.data)
                        .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
                    if verbose {
                        println!("x - {}", dest.display());
                    }
                }
            }
            Ok(())
        }
        ArOp::Delete => {
            if !archive_path.is_file() {
                return Err(format!("{}: file not found", archive_path.display()));
            }
            let kept: Vec<Input> = existing
                .into_iter()
                .filter(|m| !member_args.iter().any(|p| member_matches(m.name, p)))
                .collect();
            write_archive_members(&archive_path, kept, thin, true)
        }
        ArOp::IndexOnly => {
            if !archive_path.is_file() {
                return Err(format!("{}: file not found", archive_path.display()));
            }
            write_archive_members(&archive_path, existing, thin, true)
        }
        ArOp::Quick => {
            let mut members = existing;
            for p in member_args {
                let path = PathBuf::from(p);
                let f = reader::open(&args, &path, false);
                if verbose {
                    println!("a - {p}");
                }
                members.push(f);
            }
            write_archive_members(&archive_path, members, thin, true)
        }
        ArOp::Replace => {
            let mut members = existing;
            for p in member_args {
                let path = PathBuf::from(p);
                let f = reader::open(&args, &path, false);
                if let Some(pos) = members.iter().position(|m| member_matches(m.name, p)) {
                    if verbose {
                        println!("r - {p}");
                    }
                    members[pos] = f;
                } else {
                    if verbose {
                        println!("a - {p}");
                    }
                    members.push(f);
                }
            }
            write_archive_members(&archive_path, members, thin, true)
        }
    }
}

fn write_archive_members(
    output: &Path,
    members: Vec<Input>,
    thin: bool,
    allow_unknown: bool,
) -> Result<(), String> {
    let symbols: Vec<_> = members
        .par_iter()
        .map(|file| {
            let res = symbols(file);
            if allow_unknown { Ok(res.unwrap_or_default()) } else { res.map_err(|err| format!("{file}: {err}")) }
        })
        .collect::<Result<_, _>>()?;

    let mut names = Vec::new();
    if thin {
        let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
        let dir = clean_path(&cwd.join(output));
        let dir = dir.parent().ok_or("invalid output path")?;
        for file in &members {
            names.push(relative_path(&cwd, dir, file.path()));
        }
    }

    let mut index = Index::new(thin, members.len());
    let mut defined = HashSet::new();
    let mut headers = Vec::with_capacity(members.len());
    for (i, file) in members.iter().enumerate() {
        let name: &[u8] = if thin {
            &names[i]
        } else if allow_unknown {
            file.name.rsplit(|&c| c == b'/' || c == b'\\').next().unwrap_or(file.name)
        } else {
            file.name
        };
        if file.data.len() as u64 > 9_999_999_999 {
            return Err(format!("{file}: archive member is too large"));
        }
        headers.push(index.add(name, file.data.len()));
        for &sym in &symbols[i] {
            if !index.coff || defined.insert(sym) {
                index.symbol(b"", sym);
            }
        }
    }

    let head = index.finish()?;
    let mut out = OutputFile::open(output, head.len() as u64 + index.size, 0o666, false, true);
    let (buf, body) = out.buf().split_at_mut(head.len());
    buf.copy_from_slice(&head);
    split_at_offsets(body, &index.offsets).into_par_iter().zip(headers).zip(members).for_each(
        |((buf, header), file)| {
            let (buf, data) = buf.split_at_mut(60);
            buf.copy_from_slice(&header);
            if !thin {
                data[..file.data.len()].copy_from_slice(file.data);
                if data.len() != file.data.len() {
                    data[file.data.len()] = b'\n';
                }
            }
        },
    );
    out.close();
    Ok(())
}

pub fn write(args: &Args, thin: bool) -> Result<(), String> {
    let files: Vec<_> = args.inputs.par_iter().map(|p| reader::open(args, p, false)).collect();

    // lib.exe ignores repeated command-line paths but keeps all the
    // members of an input library, even if their names coincide.
    let mut seen = HashSet::new();
    let mut members = Vec::new();
    for &file in &files {
        if !seen.insert(dedup_key(file.name)) {
            continue;
        }
        match get_file_type(file.data) {
            FileType::Archive if thin => {
                return Err(format!("{file}: cannot reference embedded objects in a thin archive"));
            }
            FileType::Archive | FileType::ThinArchive => {
                members.par_extend(file.members());
            }
            _ => members.push(file),
        }
    }
    if !args.archive_remove.is_empty() {
        members.retain(|m| !args.archive_remove.iter().any(|p| member_matches(m.name, p)));
    }

    let output = if args.output.as_os_str().is_empty() {
        let first = members.first().ok_or("cannot infer output name for an empty archive")?;
        first.path().with_extension("lib")
    } else {
        args.output.clone()
    };
    repro::start(args, &output, files.iter().copied());

    // MSVC stores members in reverse command-line order. When several
    // objects define the same symbol, the first one stored wins.
    members.reverse();
    write_archive_members(&output, members, thin, false)
}

// Keep absolute paths absolute. Rebase relative paths without requiring
// the output file to exist yet or resolving symbolic links.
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

fn symbols(file: &Input) -> Result<Vec<&'static [u8]>, String> {
    let data = file.data;
    let mut names = Vec::new();
    let machine = match get_file_type(data) {
        FileType::Object => {
            let obj = CoffObject::parse_headers(data)?;
            for (i, sym) in obj.symbols.iter() {
                sym.check_aux(i)?;
                // A common symbol has no section but its value is the
                // allocation size. Weak aliases also define a name.
                if sym.storage_class() == IMAGE_SYM_CLASS_EXTERNAL {
                    let sec = sym.section_number();
                    if sec > 0 || sec == IMAGE_SYM_ABSOLUTE || (sec == 0 && sym.value() != 0) {
                        names.push(sym.name()?);
                    }
                } else if sym
                    .weak_external()
                    .is_some_and(|w| w.characteristics == IMAGE_WEAK_EXTERN_SEARCH_ALIAS)
                {
                    names.push(sym.name()?);
                }
            }
            obj.machine
        }
        FileType::Import => {
            let imp = ImportObject::parse(data)?;
            names.push(leak_bytes([b"__imp_".as_slice(), imp.name].concat()));
            if imp.ty != IMPORT_DATA {
                names.push(imp.name);
            }
            imp.machine
        }
        FileType::Bitcode => {
            let module = lto::parse(&file.to_string(), data)?;
            for sym in module.symbols {
                if sym.kind.is_definition() {
                    names.push(sym.name);
                }
            }
            return Ok(names);
        }
        FileType::Resource => return Ok(names),
        _ => return Err("expected a COFF object, LLVM bitcode or a resource file".into()),
    };
    // CRT libraries include machine-independent alias objects.
    if !matches!(
        machine,
        IMAGE_FILE_MACHINE_AMD64
            | IMAGE_FILE_MACHINE_I386
            | IMAGE_FILE_MACHINE_ARM64
            | IMAGE_FILE_MACHINE_UNKNOWN
    ) {
        return Err(format!("incompatible machine type {machine:#x}"));
    }
    Ok(names)
}

// Static libraries and import libraries use the same index. All member
// offsets are relative to the end of the index until we know its size.
#[derive(Default)]
pub struct Index<'a> {
    thin: bool,
    coff: bool,
    size: u64,
    offsets: Vec<u64>,
    names: HashMap<&'a [u8], usize>,
    longnames: Vec<u8>,
    // sym_members[i] identifies the member defining the i-th name in strings.
    sym_members: Vec<usize>,
    strings: Vec<u8>,
}

impl<'a> Index<'a> {
    pub fn new(thin: bool, count: usize) -> Self {
        // The second COFF linker member has 16-bit member indices. Use
        // GNU format when these would overflow, as for a thin archive.
        Self { thin, coff: !thin && count < u16::MAX as usize, ..Default::default() }
    }

    pub fn add(&mut self, name: &'a [u8], size: usize) -> [u8; 60] {
        self.offsets.push(self.size);
        self.size += 60;
        if !self.thin {
            self.size += (size as u64).next_multiple_of(2);
        }

        if self.thin || name.len() >= 16 || name.contains(&b'/') {
            let offset = self.names.entry(name).or_insert_with(|| {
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

    pub fn symbol(&mut self, prefix: &[u8], name: &[u8]) {
        self.sym_members.push(self.offsets.len() - 1);
        self.strings.extend_from_slice(prefix);
        self.strings.extend_from_slice(name);
        self.strings.push(0);
    }

    // The first linker member lists archive offsets and symbol names in
    // member order, in big endian. The second uses little-endian indices
    // into an offset array, in lexicographic order for binary search.
    pub fn finish(&self) -> Result<Vec<u8>, String> {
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
        buf.extend_from_slice(if self.thin { b"!<thin>\n" } else { b"!<arch>\n" });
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
            let mut symbols: Vec<_> =
                self.strings.split(|&c| c == 0).zip(self.sym_members.iter().copied()).collect();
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
    // The name table omits all metadata. The other members have a
    // deterministic timestamp, owner and mode, as in llvm-lib.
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
    fn dedup_and_member_matching() {
        if cfg!(windows) {
            assert_eq!(dedup_key(b"./Foo.OBJ"), dedup_key(b"foo.obj"));
            assert!(member_matches(b"dir/Foo.Obj", "foo.obj"));
        } else {
            assert_eq!(dedup_key(b"./foo.obj"), dedup_key(b"foo.obj"));
            assert!(member_matches(b"dir/foo.obj", "foo.obj"));
        }
        assert!(!member_matches(b"bar.obj", "foo.obj"));
    }

    #[test]
    fn ar_create_replace_delete_list() {
        let dir = std::env::temp_dir().join(format!("mold-ar-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.bin");
        let b = dir.join("b.bin");
        let lib = dir.join("test.a");
        std::fs::write(&a, b"alpha").unwrap();
        std::fs::write(&b, b"bravo").unwrap();

        let os = |s: &Path| s.as_os_str().to_owned();
        let s = |x: &str| std::ffi::OsString::from(x);
        run_ar(&[s("ar"), s("rcs"), os(&lib), os(&a), os(&b)]).unwrap();
        let f = reader::open(&Args::new(), &lib, false);
        let names: Vec<_> = f.members().map(|m| m.name).collect::<Vec<_>>();
        assert_eq!(names.len(), 2);

        // Replace `a.bin` using a file in a subdirectory with the same basename.
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let a2 = sub.join("a.bin");
        std::fs::write(&a2, b"ALPHA2").unwrap();
        let lib2 = dir.join("test2.a");
        std::fs::copy(&lib, &lib2).unwrap();
        run_ar(&[s("ar"), s("r"), os(&lib2), os(&a2)]).unwrap();
        let f2 = reader::open(&Args::new(), &lib2, false);
        let ms: Vec<_> = f2.members().collect();
        assert_eq!(ms.len(), 2);
        assert_eq!(ms[0].name, b"a.bin");
        assert_eq!(ms[0].data, b"ALPHA2");

        // Delete `b.bin`.
        let lib3 = dir.join("test3.a");
        std::fs::copy(&lib2, &lib3).unwrap();
        run_ar(&[s("ar"), s("d"), os(&lib3), s("b.bin")]).unwrap();
        let f3 = reader::open(&Args::new(), &lib3, false);
        let ms: Vec<_> = f3.members().collect();
        assert_eq!(ms.len(), 1);
        assert_eq!(ms[0].data, b"ALPHA2");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
