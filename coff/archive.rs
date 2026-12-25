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
                                safe_extract_name(member.name)?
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
    Move,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArPos {
    End,
    After,
    Before,
}

fn open_exact(path: &Path) -> Result<Input, String> {
    Input::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))
}

fn split_mri_args(line: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == ';' {
            break;
        }
        let mut tok = String::new();
        if ch == '"' {
            chars.next();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    let mut slashes = 1usize;
                    while chars.peek() == Some(&'\\') {
                        chars.next();
                        slashes += 1;
                    }
                    if chars.peek() == Some(&'"') {
                        // Windows quoting rule: backslashes only escape a following `"`.
                        for _ in 0..slashes / 2 {
                            tok.push('\\');
                        }
                        if slashes % 2 == 1 {
                            chars.next();
                            tok.push('"');
                        }
                    } else {
                        for _ in 0..slashes {
                            tok.push('\\');
                        }
                    }
                } else if c == '"' {
                    closed = true;
                    break;
                } else {
                    tok.push(c);
                }
            }
            if !closed {
                return Err("MRI: unterminated quote".into());
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() || c == ';' {
                    break;
                }
                tok.push(c);
                chars.next();
            }
        }
        args.push(tok);
    }
    Ok(args)
}

fn run_mri() -> Result<(), String> {
    run_mri_from(std::io::stdin().lock())
}

fn run_mri_from(reader: impl std::io::BufRead) -> Result<(), String> {
    let mut output: Option<PathBuf> = None;
    let mut thin = false;
    let mut members: Vec<Input> = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|e| e.to_string())?;
        let toks = split_mri_args(&line)?;
        let Some((cmd, args)) = toks.split_first() else { continue };
        match cmd.to_ascii_uppercase().as_str() {
            "CREATE" | "CREATETHIN" => {
                let path = args.first().ok_or_else(|| format!("MRI {cmd}: missing archive path"))?;
                output = Some(PathBuf::from(path));
                thin = cmd.eq_ignore_ascii_case("CREATETHIN");
                members.clear();
            }
            "OPEN" => {
                let raw = args.first().ok_or("MRI OPEN: missing archive path")?;
                let path = PathBuf::from(raw);
                let f = open_exact(&path)?;
                match get_file_type(f.data) {
                    FileType::Archive => thin = false,
                    FileType::ThinArchive => thin = true,
                    _ => return Err(format!("MRI OPEN: not an archive: {}", path.display())),
                }
                members = f.members().collect();
                output = Some(path);
            }
            "ADDMOD" => {
                for tok in args {
                    members.push(open_exact(Path::new(tok))?);
                }
            }
            "ADDLIB" => {
                let raw = args.first().ok_or("MRI ADDLIB: missing archive path")?;
                let f = open_exact(Path::new(raw))?;
                if !matches!(get_file_type(f.data), FileType::Archive | FileType::ThinArchive) {
                    return Err(format!("MRI ADDLIB: not an archive: {raw}"));
                }
                members.par_extend(f.members());
            }
            "DELETE" => {
                for tok in args {
                    members.retain(|m| !member_matches(m.name, tok));
                }
            }
            "SAVE" => {
                let path = output.as_deref().ok_or("MRI SAVE: no output archive opened")?;
                write_archive_members(
                    path,
                    members.clone(),
                    ArWriteOpts {
                        thin,
                        allow_unknown: true,
                        write_index: true,
                        full_paths: false,
                        timestamps: None,
                    },
                )?;
            }
            "END" => break,
            "LIST" => {
                for m in &members {
                    println!("{}", String::from_utf8_lossy(m.name));
                }
            }
            "VERBOSE" | "CLEAR" => {
                if cmd.eq_ignore_ascii_case("CLEAR") {
                    members.clear();
                }
            }
            _ => return Err(format!("MRI: unsupported command: {cmd}")),
        }
    }
    Ok(())
}

fn read_archive_mtimes(data: &[u8]) -> Vec<u64> {
    let thin = data.starts_with(b"!<thin>\n");
    let Some(mut rest) = data.strip_prefix(b"!<arch>\n").or_else(|| data.strip_prefix(b"!<thin>\n"))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    while rest.len() >= 60 {
        let (hdr, body) = rest.split_at(60);
        if &hdr[58..60] != b"`\n" {
            break;
        }
        let name = hdr[..16].trim_ascii_end();
        let size_s = std::str::from_utf8(&hdr[48..58]).unwrap_or("").trim();
        let Ok(size) = size_s.parse::<usize>() else { break };
        let is_special = name == b"/" || name == b"//" || name == b"/SYM64/";
        if !is_special {
            let ts = std::str::from_utf8(&hdr[16..28])
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            out.push(ts);
        }
        let advance = if thin && !is_special { 0 } else { size.next_multiple_of(2) };
        let Some(next) = body.get(advance..) else { break };
        rest = next;
    }
    out
}

fn file_mtime_secs(path: &Path) -> u64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

fn safe_extract_name(member: &[u8]) -> Result<PathBuf, String> {
    let base = member.rsplit(|&c| c == b'/' || c == b'\\').next().unwrap_or(member);
    let s = String::from_utf8_lossy(base);
    if s.is_empty() || s == "." || s == ".." {
        return Err(format!("refusing to extract unsafe member name: {s}"));
    }
    Ok(PathBuf::from(s.into_owned()))
}

fn check_missing_members(member_args: &[String], matched: &[bool]) -> Result<(), String> {
    for (pat, &ok) in member_args.iter().zip(matched) {
        if !ok {
            return Err(format!("no entry {pat} in archive"));
        }
    }
    Ok(())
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
            println!("Usage: mold-ar [rcsS|q|t|x|d|p|m|ab] [--thin|-M] [relpos] archive [member...]");
            return Ok(());
        }
        if s == "-M" && op_flags.is_none() {
            return run_mri();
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
    let mut write_index = true;
    let mut deterministic = true;
    let mut update_only = false;
    let mut preserve_mtime = false;
    let mut full_paths = false;
    let mut expand_archives = false;
    let mut rel_pos = ArPos::End;
    for ch in flags.chars() {
        match ch {
            'r' => op = Some(ArOp::Replace),
            'q' => op = Some(ArOp::Quick),
            't' => op = Some(ArOp::List),
            'x' => op = Some(ArOp::Extract),
            'd' => op = Some(ArOp::Delete),
            'p' => op = Some(ArOp::Print),
            'm' => op = Some(ArOp::Move),
            's' => {
                write_index = true;
                if op.is_none() {
                    op = Some(ArOp::IndexOnly);
                }
            }
            'S' => write_index = false,
            'T' => thin = true,
            'v' => verbose = true,
            'u' => update_only = true,
            'D' => deterministic = true,
            'U' => deterministic = false,
            'o' => preserve_mtime = true,
            'P' => full_paths = true,
            'L' => expand_archives = true,
            'a' => rel_pos = ArPos::After,
            'b' | 'i' => rel_pos = ArPos::Before,
            'c' => {}
            other => return Err(format!("unsupported ar flag: {other}")),
        }
    }
    let op = op.ok_or_else(|| format!("no operation specified in '{flags}'"))?;
    if op == ArOp::IndexOnly {
        write_index = true;
    }
    let (anchor, rest_pos) = if rel_pos != ArPos::End {
        let a = positional.first().ok_or("missing position argument")?.clone();
        (Some(a), &positional[1..])
    } else {
        (None, positional.as_slice())
    };
    let archive_path = rest_pos.first().ok_or("missing archive file")?;
    let archive_path = PathBuf::from(archive_path);
    let member_args = &rest_pos[1..];

    let (existing, mut mtimes) = if archive_path.is_file() {
        let f = open_exact(&archive_path)?;
        match get_file_type(f.data) {
            FileType::Archive | FileType::ThinArchive => {
                if matches!(get_file_type(f.data), FileType::ThinArchive) {
                    thin = true;
                }
                let ts = read_archive_mtimes(f.data);
                let ms: Vec<_> = f.members().collect();
                (ms, ts)
            }
            _ => return Err(format!("{}: not an archive", archive_path.display())),
        }
    } else {
        (Vec::new(), Vec::new())
    };
    mtimes.resize(existing.len(), 0);

    let matches_arg = |name: &[u8], pat: &str| {
        if full_paths {
            let a = if cfg!(windows) { name.to_ascii_lowercase() } else { name.to_vec() };
            let b = if cfg!(windows) {
                pat.to_ascii_lowercase().into_bytes()
            } else {
                pat.as_bytes().to_vec()
            };
            a == b
        } else {
            member_matches(name, pat)
        }
    };

    let mut matched = vec![false; member_args.len()];
    let mut select = |name: &[u8]| {
        if member_args.is_empty() {
            return true;
        }
        let mut hit = false;
        for (idx, p) in member_args.iter().enumerate() {
            if matches_arg(name, p) {
                matched[idx] = true;
                hit = true;
            }
        }
        hit
    };

    let expand_input = |p: &str| -> Result<Vec<(Input, u64)>, String> {
        let path = PathBuf::from(p);
        let f = open_exact(&path)?;
        if expand_archives && matches!(get_file_type(f.data), FileType::Archive | FileType::ThinArchive) {
            let ts = read_archive_mtimes(f.data);
            let ms: Vec<_> = f.members().collect();
            return Ok(ms
                .into_iter()
                .enumerate()
                .map(|(k, m)| (m, ts.get(k).copied().unwrap_or(0)))
                .collect());
        }
        Ok(vec![(f, file_mtime_secs(&path))])
    };

    let write_opts = |ts: Vec<u64>| ArWriteOpts {
        thin,
        allow_unknown: true,
        write_index,
        full_paths,
        timestamps: (!deterministic).then_some(ts),
    };

    match op {
        ArOp::List => {
            if !archive_path.is_file() {
                return Err(format!("{}: file not found", archive_path.display()));
            }
            for (k, m) in existing.iter().enumerate() {
                if select(m.name) {
                    let name = String::from_utf8_lossy(m.name);
                    if verbose {
                        println!("rw-r--r-- 0/0 {:>8} {} {name}", m.data.len(), mtimes[k]);
                    } else {
                        println!("{name}");
                    }
                }
            }
            check_missing_members(member_args, &matched)
        }
        ArOp::Print => {
            if !archive_path.is_file() {
                return Err(format!("{}: file not found", archive_path.display()));
            }
            let mut out = std::io::stdout().lock();
            for m in existing {
                if select(m.name) {
                    if verbose {
                        println!("\n<{}>", String::from_utf8_lossy(m.name));
                    }
                    out.write_all(m.data).map_err(|e| e.to_string())?;
                }
            }
            check_missing_members(member_args, &matched)
        }
        ArOp::Extract => {
            if !archive_path.is_file() {
                return Err(format!("{}: file not found", archive_path.display()));
            }
            for (k, m) in existing.iter().enumerate() {
                if select(m.name) {
                    let dest = safe_extract_name(m.name)?;
                    std::fs::write(&dest, m.data)
                        .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
                    if preserve_mtime && mtimes[k] != 0 {
                        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(mtimes[k]);
                        let file = std::fs::File::options()
                            .write(true)
                            .open(&dest)
                            .map_err(|e| format!("cannot open {} to set mtime: {e}", dest.display()))?;
                        file.set_modified(t)
                            .map_err(|e| format!("cannot set mtime on {}: {e}", dest.display()))?;
                    }
                    if verbose {
                        println!("x - {}", dest.display());
                    }
                }
            }
            check_missing_members(member_args, &matched)
        }
        ArOp::Delete => {
            if !archive_path.is_file() {
                return Err(format!("{}: file not found", archive_path.display()));
            }
            let mut kept = Vec::new();
            let mut kept_ts = Vec::new();
            for (m, ts) in existing.into_iter().zip(mtimes) {
                if select(m.name) {
                    if verbose {
                        println!("d - {}", String::from_utf8_lossy(m.name));
                    }
                } else {
                    kept.push(m);
                    kept_ts.push(ts);
                }
            }
            check_missing_members(member_args, &matched)?;
            write_archive_members(&archive_path, kept, write_opts(kept_ts))
        }
        ArOp::IndexOnly => {
            if !archive_path.is_file() {
                return Err(format!("{}: file not found", archive_path.display()));
            }
            write_archive_members(&archive_path, existing, write_opts(mtimes))
        }
        ArOp::Quick => {
            let mut members = existing;
            let mut timestamps = if deterministic { vec![0; mtimes.len()] } else { mtimes };
            for p in member_args {
                for (f, ts) in expand_input(p)? {
                    if verbose {
                        println!("a - {}", String::from_utf8_lossy(f.name));
                    }
                    members.push(f);
                    timestamps.push(ts);
                }
            }
            write_archive_members(&archive_path, members, write_opts(timestamps))
        }
        ArOp::Move => {
            if !archive_path.is_file() {
                return Err(format!("{}: file not found", archive_path.display()));
            }
            let mut kept = Vec::new();
            let mut kept_ts = Vec::new();
            let mut moved = Vec::new();
            let mut moved_ts = Vec::new();
            for (m, ts) in existing.into_iter().zip(mtimes) {
                if select(m.name) {
                    moved.push(m);
                    moved_ts.push(ts);
                } else {
                    kept.push(m);
                    kept_ts.push(ts);
                }
            }
            check_missing_members(member_args, &matched)?;
            let insert_at = if let Some(ref anch) = anchor {
                let pos = kept
                    .iter()
                    .position(|m| matches_arg(m.name, anch))
                    .ok_or_else(|| format!("no entry {anch} in archive"))?;
                if rel_pos == ArPos::After { pos + 1 } else { pos }
            } else {
                kept.len()
            };
            kept.splice(insert_at..insert_at, moved);
            kept_ts.splice(insert_at..insert_at, moved_ts);
            let final_ts = if deterministic { vec![0; kept_ts.len()] } else { kept_ts };
            write_archive_members(&archive_path, kept, write_opts(final_ts))
        }
        ArOp::Replace => {
            let mut members = existing;
            let mut timestamps = mtimes;
            let mut changed = false;
            for p in member_args {
                for (f, ts) in expand_input(p)? {
                    let needle = String::from_utf8_lossy(f.name).into_owned();
                    if let Some(pos) = members.iter().position(|m| matches_arg(m.name, &needle)) {
                        if update_only && ts <= timestamps[pos] && timestamps[pos] != 0 {
                            continue;
                        }
                        if verbose {
                            println!("r - {}", needle);
                        }
                        members[pos] = f;
                        timestamps[pos] = ts;
                        changed = true;
                    } else {
                        if verbose {
                            println!("a - {}", needle);
                        }
                        let insert_at = if let Some(ref anch) = anchor {
                            let pos = members
                                .iter()
                                .position(|m| matches_arg(m.name, anch))
                                .ok_or_else(|| format!("no entry {anch} in archive"))?;
                            if rel_pos == ArPos::After { pos + 1 } else { pos }
                        } else {
                            members.len()
                        };
                        members.insert(insert_at, f);
                        timestamps.insert(insert_at, ts);
                        changed = true;
                    }
                }
            }
            if update_only && !changed && archive_path.is_file() {
                return Ok(());
            }
            write_archive_members(&archive_path, members, write_opts(timestamps))
        }
    }
}

struct ArWriteOpts {
    thin: bool,
    allow_unknown: bool,
    write_index: bool,
    full_paths: bool,
    timestamps: Option<Vec<u64>>,
}

fn write_archive_members(
    output: &Path,
    members: Vec<Input>,
    opts: ArWriteOpts,
) -> Result<(), String> {
    let ArWriteOpts { thin, allow_unknown, write_index, full_paths, timestamps } = opts;
    let symbols: Vec<_> = if write_index {
        members
            .par_iter()
            .map(|file| {
                if allow_unknown && matches!(get_file_type(file.data), FileType::Unknown) {
                    return Ok(Vec::new());
                }
                symbols(file).map_err(|err| format!("{file}: {err}"))
            })
            .collect::<Result<_, _>>()?
    } else {
        vec![Vec::new(); members.len()]
    };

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
        } else if allow_unknown && !full_paths {
            file.name.rsplit(|&c| c == b'/' || c == b'\\').next().unwrap_or(file.name)
        } else {
            file.name
        };
        if file.data.len() as u64 > 9_999_999_999 {
            return Err(format!("{file}: archive member is too large"));
        }
        let ts = timestamps.as_ref().and_then(|v| v.get(i).copied()).unwrap_or(0);
        headers.push(index.add_with_mtime(name, file.data.len(), ts));
        if write_index {
            for &sym in &symbols[i] {
                if !index.coff || defined.insert(sym) {
                    index.symbol(b"", sym);
                }
            }
        }
    }

    let head = index.finish_with(write_index)?;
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
    write_archive_members(
        &output,
        members,
        ArWriteOpts {
            thin,
            allow_unknown: false,
            write_index: true,
            full_paths: false,
            timestamps: None,
        },
    )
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
        self.add_with_mtime(name, size, 0)
    }

    pub fn add_with_mtime(&mut self, name: &'a [u8], size: usize, mtime: u64) -> [u8; 60] {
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
            member_header_with_mtime(format!("/{offset}").as_bytes(), size, mtime)
        } else {
            let mut header = member_header_with_mtime(name, size, mtime);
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
        self.finish_with(true)
    }

    pub fn finish_with(&self, write_index: bool) -> Result<Vec<u8>, String> {
        let n = self.sym_members.len();
        let m = self.offsets.len();
        let strings = self.strings.len();
        let first = (4 + n * 4 + strings).next_multiple_of(2);
        let second = (8 + m * 4 + n * 2 + strings).next_multiple_of(2);
        let mut size = 8;
        if write_index {
            size += 60 + first;
            if self.coff {
                size += 60 + second;
            }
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
        if write_index {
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
    member_header_with_mtime(name, size, 0)
}

fn member_header_with_mtime(name: &[u8], size: usize, mtime: u64) -> [u8; 60] {
    let mut header = [b' '; 60];
    header[..name.len()].copy_from_slice(name);
    // The name table omits all metadata. The other members have a
    // deterministic timestamp, owner and mode unless -U requested mtime.
    if name != b"//" {
        let ts = if name == b"/" { 0 } else { mtime };
        write!(&mut header[16..28], "{ts}").unwrap();
        header[28] = b'0';
        header[34] = b'0';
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

        // Missing member returns error in t/d.
        assert!(run_ar(&[s("ar"), s("t"), os(&lib3), s("missing.bin")]).is_err());
        assert!(run_ar(&[s("ar"), s("d"), os(&lib3), s("missing.bin")]).is_err());

        // `S` suppresses the `/` symbol index member.
        let lib_no_idx = dir.join("noindex.a");
        run_ar(&[s("ar"), s("rcS"), os(&lib_no_idx), os(&a), os(&b)]).unwrap();
        let raw = std::fs::read(&lib_no_idx).unwrap();
        assert!(raw.starts_with(b"!<arch>\n"));
        assert_ne!(raw[8..24].trim_ascii_end(), b"/");

        // `P` stores full path, `L` flattens nested archive members.
        let lib_full = dir.join("full.a");
        run_ar(&[s("ar"), s("rcP"), os(&lib_full), os(&a2)]).unwrap();
        let f_full = reader::open(&Args::new(), &lib_full, false);
        let full_names: Vec<_> = f_full.members().map(|m| m.name).collect();
        assert_eq!(full_names.len(), 1);
        assert!(full_names[0].windows(b"sub".len()).any(|w| w == b"sub"));

        let lib_flat = dir.join("flat.a");
        run_ar(&[s("ar"), s("rcL"), os(&lib_flat), os(&lib), os(&b)]).unwrap();
        let f_flat = reader::open(&Args::new(), &lib_flat, false);
        assert_eq!(f_flat.members().count(), 2);

        let lib_flat_q = dir.join("flat_q.a");
        run_ar(&[s("ar"), s("qcL"), os(&lib_flat_q), os(&lib), os(&b)]).unwrap();
        let f_flat_q = reader::open(&Args::new(), &lib_flat_q, false);
        assert_eq!(f_flat_q.members().count(), 3);

        // `U` stores non-zero mtime from disk.
        let lib_ts = dir.join("ts.a");
        run_ar(&[s("ar"), s("rcU"), os(&lib_ts), os(&a)]).unwrap();
        let ts_raw = std::fs::read(&lib_ts).unwrap();
        assert!(read_archive_mtimes(&ts_raw).into_iter().all(|t| t > 0));

        // `m` moves member, `mb`/`ma` position relative to anchor.
        let lib_mv = dir.join("mv.a");
        run_ar(&[s("ar"), s("rcs"), os(&lib_mv), os(&a), os(&b)]).unwrap();
        run_ar(&[s("ar"), s("mb"), s("a.bin"), os(&lib_mv), s("b.bin")]).unwrap();
        let f_mv = reader::open(&Args::new(), &lib_mv, false);
        let mv_names: Vec<_> = f_mv.members().map(|m| m.name).collect();
        assert_eq!(mv_names, [b"b.bin".as_slice(), b"a.bin".as_slice()]);
        run_ar(&[s("ar"), s("ma"), s("a.bin"), os(&lib_mv), s("b.bin")]).unwrap();
        let f_mv2 = reader::open(&Args::new(), &lib_mv, false);
        let mv_names2: Vec<_> = f_mv2.members().map(|m| m.name).collect();
        assert_eq!(mv_names2, [b"a.bin".as_slice(), b"b.bin".as_slice()]);

        // Missing anchor returns an error in both `m` and `r`.
        let c = dir.join("c.bin");
        std::fs::write(&c, b"charlie").unwrap();
        assert!(run_ar(&[s("ar"), s("mb"), s("nope.bin"), os(&lib_mv), s("b.bin")]).is_err());
        assert!(run_ar(&[s("ar"), s("rb"), s("nope.bin"), os(&lib_mv), os(&c)]).is_err());
        assert!(run_ar(&[s("ar"), s("ra"), s("nope.bin"), os(&lib_mv), os(&c)]).is_err());

        // `ru` in default deterministic mode respects existing archive mtimes.
        let old_file = dir.join("upd.bin");
        std::fs::write(&old_file, b"v1").unwrap();
        let t1 = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let t2 = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_100);
        std::fs::File::options().write(true).open(&old_file).unwrap().set_modified(t1).unwrap();
        let lib_upd = dir.join("upd.a");
        run_ar(&[s("ar"), s("rcU"), os(&lib_upd), os(&old_file)]).unwrap();
        std::fs::write(&old_file, b"v2").unwrap();
        std::fs::File::options().write(true).open(&old_file).unwrap().set_modified(t1).unwrap();
        run_ar(&[s("ar"), s("ru"), os(&lib_upd), os(&old_file)]).unwrap();
        let ms_same: Vec<_> = open_exact(&lib_upd).unwrap().members().collect();
        assert_eq!(ms_same[0].data, b"v1");
        std::fs::File::options().write(true).open(&old_file).unwrap().set_modified(t2).unwrap();
        run_ar(&[s("ar"), s("rcU"), os(&lib_upd), os(&old_file)]).unwrap();
        std::fs::write(&old_file, b"v1").unwrap();
        std::fs::File::options().write(true).open(&old_file).unwrap().set_modified(t1).unwrap();
        run_ar(&[s("ar"), s("ru"), os(&lib_upd), os(&old_file)]).unwrap();
        let ms_older: Vec<_> = open_exact(&lib_upd).unwrap().members().collect();
        assert_eq!(ms_older[0].data, b"v2");
        assert!(read_archive_mtimes(&std::fs::read(&lib_upd).unwrap()).iter().all(|&t| t > 0));
        std::fs::write(&old_file, b"v3").unwrap();
        let t3 = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_200);
        std::fs::File::options().write(true).open(&old_file).unwrap().set_modified(t3).unwrap();
        run_ar(&[s("ar"), s("ru"), os(&lib_upd), os(&old_file)]).unwrap();
        let ms_newer: Vec<_> = open_exact(&lib_upd).unwrap().members().collect();
        assert_eq!(ms_newer[0].data, b"v3");
        assert!(read_archive_mtimes(&std::fs::read(&lib_upd).unwrap()).iter().all(|&t| t == 0));

        // Extensionless archive and member paths work without appending `.obj`.
        let extless_mod = dir.join("rawmod");
        let extless_ar = dir.join("libraw");
        std::fs::write(&extless_mod, b"rawdata").unwrap();
        run_ar(&[s("ar"), s("rcs"), os(&extless_ar), os(&extless_mod)]).unwrap();
        let ext_ms: Vec<_> = open_exact(&extless_ar).unwrap().members().collect();
        assert_eq!(ext_ms.len(), 1);
        assert_eq!(ext_ms[0].name, b"rawmod");
        assert_eq!(ext_ms[0].data, b"rawdata");

        // MRI scripts handle quoted paths with spaces and Windows backslashes.
        let space_dir = dir.join("dir with spaces");
        std::fs::create_dir_all(&space_dir).unwrap();
        let spaced_mod = space_dir.join("my mod");
        let spaced_ar = space_dir.join("out lib");
        std::fs::write(&spaced_mod, b"spaced").unwrap();
        let script = format!(
            "CREATE \"{}\" ; comment\nADDMOD \"{}\"\nADDLIB \"{}\"\nDELETE rawmod\nSAVE\nEND\n",
            spaced_ar.display(),
            spaced_mod.display(),
            extless_ar.display(),
        );
        run_mri_from(script.as_bytes()).unwrap();
        let mri_ms: Vec<_> = open_exact(&spaced_ar).unwrap().members().collect();
        assert_eq!(mri_ms.len(), 1);
        assert_eq!(mri_ms[0].name, b"my mod");
        assert_eq!(mri_ms[0].data, b"spaced");
        assert_eq!(
            split_mri_args("ADDMOD \"C:\\Program Files\\a b.obj\" \"x \\\"y\\\".obj\" \"C:\\dir\\\\\" c.obj ; trailing").unwrap(),
            ["ADDMOD", "C:\\Program Files\\a b.obj", "x \"y\".obj", "C:\\dir\\", "c.obj"]
        );
        assert!(split_mri_args("ADDMOD \"unterminated").is_err());
        assert!(split_mri_args("ADDMOD \"unterminated\\\"").is_err());

        // `safe_extract_name` rejects traversal/empty names used by `extract`.
        assert!(safe_extract_name(b"").is_err());
        assert!(safe_extract_name(b".").is_err());
        assert!(safe_extract_name(b"..").is_err());
        assert!(safe_extract_name(b"dir/..").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
