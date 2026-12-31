//! COFF static libraries and GNU thin archives. A thin member keeps its
//! original size in the header but has no body. The linker opens it by
//! name relative to the archive, so even short names go in the name table.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use hashbrown::HashSet;
use mold_common::archive_file::{self, member_header};
use mold_common::bytes::os_str;
use mold_common::path::clean_path;
use mold_common::perf::Timers;
use mold_common::{error, fatal, out};
use rayon::prelude::*;

use crate::arch::{Arm64, I386, X86_64};
use crate::cmdline::{self, Export, option};
use crate::coff::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    IMAGE_FILE_MACHINE_UNKNOWN,
};
use crate::{driver, reader, writer};

const HELP: &str = "mold COFF librarian

Usage: mold-lib [options] file...

  /?                        Show this help
  --version                 Show version information
  @FILE                     Read options and inputs from FILE
  /out:FILE                 Write the library to FILE
  /libpath:DIR              Search DIR for inputs
  /llvmlibthin              Store paths to the objects in a thin archive
  /llvmlibempty             Allow an empty library
  /machine:{x86|x64|arm64}  Set the import library target
  /def:FILE                 Create an import library from FILE
  /export:NAME[=SYMBOL]     Add an export to the import library
  /list                     List archive members
  /remove:NAME              Remove a member from the archive
  /extract:NAME             Extract a member from the archive
  /threads:N                Use N threads
  /time                     Print timing information";

#[derive(Default)]
struct Args {
    machine: u16,
    inputs: Vec<PathBuf>,
    libpaths: Vec<PathBuf>,
    output: PathBuf,
    thin: bool,
    list: bool,
    remove: Vec<String>,
    extract: Vec<String>,
    def: Option<PathBuf>,
    exports: Vec<Export>,
    threads: Option<usize>,
    perf: bool,
}

pub fn main(argv: &[OsString]) {
    run(&cmdline::expand_args(&argv[1..]));
}

pub(crate) fn run(argv: &[OsString]) {
    let args = parse_args(argv).unwrap_or_else(|e| fatal!("{e}"));
    let timers = if args.perf { Timers::new() } else { Timers::disabled() };
    let all = timers.start("all");
    let mut threads = args.threads.unwrap_or_else(driver::default_thread_count);
    if args.thin {
        // A build often starts many librarians in parallel, each with
        // just a handful of inputs.
        threads = threads.min(args.inputs.len().max(1));
    }
    driver::init(threads);
    if let Some(path) = &args.def {
        let _t = timers.start("write_import_library");
        write_import_library(&args, path).unwrap_or_else(|e| fatal!("{e}"));
    } else if args.list {
        list_archive(&args).unwrap_or_else(|e| fatal!("{e}"));
    } else if !args.extract.is_empty() {
        extract_archive(&args).unwrap_or_else(|e| fatal!("{e}"));
    } else {
        let _t = timers.start("write_archive");
        write_archive(&args).unwrap_or_else(|e| fatal!("{e}"));
    }
    mold_common::jobs::release_global_lock();
    mold_common::mapped_file::drop_mappings();
    drop(all);
    timers.print(&mut std::io::stdout());
    error::exit_after_cleanup(0)
}

fn parse_args(argv: &[OsString]) -> Result<Args, String> {
    let mut args = Args::default();
    let mut empty = false;
    let mut use_env = true;
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            args.inputs.extend(iter.map(PathBuf::from));
            break;
        }
        let Some((key, raw)) = option(arg) else {
            args.inputs.push(arg.into());
            continue;
        };
        let value = || {
            raw.filter(|s| !s.is_empty())
                .ok_or_else(|| format!("{}: missing argument", arg.to_string_lossy()))
        };
        let text =
            || std::str::from_utf8(value()?).map_err(|_| "invalid UTF-8 in option".to_string());
        match key.to_ascii_lowercase().as_slice() {
            b"?" | b"??" | b"help" => {
                out!("{HELP}");
                std::process::exit(0);
            }
            b"version" | b"v" if raw.is_none() => {
                out!("mold-lib {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            b"out" => args.output = os_str(value()?).into(),
            b"libpath" => args.libpaths.push(os_str(value()?).into()),
            b"llvmlibthin" if raw.is_none() => args.thin = true,
            b"llvmlibempty" if raw.is_none() => empty = true,
            b"list" if raw.is_none() => args.list = true,
            b"remove" => args.remove.push(text()?.to_owned()),
            b"extract" => args.extract.push(text()?.to_owned()),
            b"lldignoreenv" if raw.is_none() => use_env = false,
            b"def" => args.def = Some(os_str(value()?).into()),
            b"export" => args.exports.push(Export::parse(text()?)?),
            b"threads" | b"thread-count" => args.threads = Some(cmdline::thread_count(text()?)?),
            b"no-threads" => args.threads = Some(1),
            b"time" | b"perf" => args.perf = true,
            b"machine" => args.machine = cmdline::parse_machine(text()?)?,
            b"wx" => {
                let fatal = raw.is_none() || cmdline::boolean(Some(text()?))?;
                error::set_fatal_warnings(fatal);
            }
            b"lib" | b"nologo" | b"ltcg" | b"brepro" if raw.is_none() => (),
            b"ignore" | b"errorreport" => (),
            _ => return Err(format!("unsupported option {}", arg.to_string_lossy())),
        }
    }
    if args.def.is_some() {
        if !args.inputs.is_empty() {
            return Err("/lib cannot combine object files with /def".into());
        }
        if args.machine == IMAGE_FILE_MACHINE_UNKNOWN {
            return Err("/machine is required with /def".into());
        }
    } else {
        if !args.exports.is_empty() {
            return Err("/export requires /def".into());
        }
        if args.inputs.is_empty() {
            if !empty || args.list || !args.extract.is_empty() {
                return Err("no input files".into());
            }
            if args.output.as_os_str().is_empty() {
                return Err("an empty library requires /out".into());
            }
        }
    }
    if use_env {
        cmdline::add_libpaths(&mut args.libpaths);
    }
    Ok(args)
}

fn write_import_library(args: &Args, path: &Path) -> Result<(), String> {
    // /out selects the library file. LIBRARY in the .def changes only
    // the DLL name stored in the short imports.
    let name = Path::new(path.file_name().ok_or("cannot infer DLL name")?);
    let mut def = cmdline::Args::new();
    def.output = name.with_extension("dll");
    def.directives.exports.clone_from(&args.exports);
    cmdline::read_def_file(path, &mut def)?;
    let output = if args.output.as_os_str().is_empty() {
        name.with_extension("lib")
    } else {
        args.output.clone()
    };
    if args.machine == IMAGE_FILE_MACHINE_I386 {
        crate::i386::decorate_exports(&mut def.directives.exports, false);
    }
    let exports = writer::exports(&def);
    match args.machine {
        IMAGE_FILE_MACHINE_I386 => exports.write_implib::<I386>(&output),
        IMAGE_FILE_MACHINE_AMD64 => exports.write_implib::<X86_64>(&output),
        IMAGE_FILE_MACHINE_ARM64 => exports.write_implib::<Arm64>(&output),
        _ => unreachable!(),
    }
    .map_err(|e| format!("{}: {e}", output.display()))
}

// A member either lives in its own file or is a slice of an input library.
struct Member {
    path: PathBuf,
    size: usize,
    data: Option<&'static [u8]>,
}

impl Member {
    fn open(path: &Path) -> io::Result<Self> {
        let meta = fs::metadata(path)?;
        if meta.is_dir() {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        let size = usize::try_from(meta.len()).map_err(|_| io::ErrorKind::FileTooLarge)?;
        // For an object file a thin archive needs only the size. Map
        // libraries so we can flatten them without buffering their bodies.
        let data = if path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("obj") || s.eq_ignore_ascii_case("o"))
        {
            None
        } else {
            Some(mold_common::mapped_file::read_contents(&File::open(path)?, &meta, path))
        };
        Ok(Self { path: path.to_owned(), size, data })
    }
}

fn member_matches(name: &[u8], pattern: &str) -> bool {
    let norm = |s: &str| s.replace('\\', "/");
    let n = norm(&String::from_utf8_lossy(name));
    let p = norm(pattern);
    n.eq_ignore_ascii_case(&p)
        || n.rsplit('/').next().is_some_and(|base| base.eq_ignore_ascii_case(&p))
}

fn list_archive(args: &Args) -> Result<(), String> {
    for p in &args.inputs {
        let file = reader::find_file(&args.libpaths, p, true, Member::open);
        let data = file.data.filter(|d| d.starts_with(b"!<arch>\n") || d.starts_with(b"!<thin>\n"))
            .ok_or_else(|| format!("{}: not a COFF archive", file.path.display()))?;
        for m in archive_file::members(&file.path, data) {
            out!("{}", String::from_utf8_lossy(m.name));
        }
    }
    Ok(())
}

fn extract_archive(args: &Args) -> Result<(), String> {
    let mut matched = vec![false; args.extract.len()];
    let single_out = args.extract.len() == 1 && !args.output.as_os_str().is_empty();
    for p in &args.inputs {
        let file = reader::find_file(&args.libpaths, p, true, Member::open);
        let thin = file.data.is_some_and(|d| d.starts_with(b"!<thin>\n"));
        let data = file.data.filter(|d| d.starts_with(b"!<arch>\n") || thin)
            .ok_or_else(|| format!("{}: not a COFF archive", file.path.display()))?;
        for m in archive_file::members(&file.path, data) {
            for (i, pat) in args.extract.iter().enumerate() {
                if !matched[i] && member_matches(m.name, pat) {
                    matched[i] = true;
                    let dest = if single_out {
                        args.output.clone()
                    } else {
                        let s = String::from_utf8_lossy(m.name);
                        let base = s.rsplit(['/', '\\']).next().unwrap_or(&s);
                        PathBuf::from(base)
                    };
                    if thin {
                        let src = file.path.with_file_name(os_str(m.name));
                        fs::copy(&src, &dest)
                            .map_err(|e| format!("{}: {e}", src.display()))?;
                    } else {
                        fs::write(&dest, m.data)
                            .map_err(|e| format!("{}: {e}", dest.display()))?;
                    }
                    break;
                }
            }
        }
    }
    for (pat, ok) in args.extract.iter().zip(matched) {
        if !ok {
            return Err(format!("member not found in archive: {pat}"));
        }
    }
    Ok(())
}

fn write_archive(args: &Args) -> Result<(), String> {
    let files: Vec<_> = args
        .inputs
        .par_iter()
        .map(|p| reader::find_file(&args.libpaths, p, true, Member::open))
        .collect();

    // lib.exe ignores repeated command-line paths but keeps all the
    // members of an input library, even if their names coincide.
    let mut seen = HashSet::new();
    let mut members = Vec::new();
    for file in files {
        if !seen.insert(file.path.as_os_str().to_owned()) {
            continue;
        }
        let path = &file.path;
        match file.data {
            Some(data) if data.starts_with(b"!<arch>\n") => {
                if args.thin {
                    return Err(format!(
                        "{}: cannot reference embedded objects in a thin archive",
                        path.display()
                    ));
                }
                for m in archive_file::members(path, data) {
                    members.push(Member {
                        path: os_str(m.name).into(),
                        size: m.data.len(),
                        data: Some(m.data),
                    });
                }
            }
            Some(data) if data.starts_with(b"!<thin>\n") => {
                for m in archive_file::members(path, data) {
                    let path = path.with_file_name(os_str(m.name));
                    members
                        .push(Member::open(&path).map_err(|e| format!("{}: {e}", path.display()))?);
                }
            }
            _ => members.push(file),
        }
    }

    let output = if args.output.as_os_str().is_empty() {
        let first = members.first().ok_or("cannot infer output name for an empty archive")?;
        first.path.with_extension("lib")
    } else {
        args.output.clone()
    };

    // MSVC stores members in reverse command-line order. When several
    // objects define the same symbol, the first one stored wins.
    if !args.remove.is_empty() {
        members.retain(|m| {
            let name = m.path.as_os_str().as_encoded_bytes();
            !args.remove.iter().any(|pat| member_matches(name, pat))
        });
    }
    members.reverse();
    write_members(&output, &members, args.thin).map_err(|e| format!("{}: {e}", output.display()))
}

fn write_members(output: &Path, members: &[Member], thin: bool) -> io::Result<()> {
    let mut names = Vec::new();
    let mut headers = Vec::with_capacity(members.len());
    let cwd = if thin { std::env::current_dir()? } else { PathBuf::new() };
    let directory = clean_path(&cwd.join(output));
    let dir = directory.parent().ok_or(io::ErrorKind::InvalidInput)?;
    for m in members {
        if m.size as u64 > 9_999_999_999 {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                format!("{}: archive member is too large", m.path.display()),
            ));
        }
        let name = m.path.as_os_str().as_encoded_bytes();
        let header = if thin || name.len() >= 16 || name.contains(&b'/') {
            let offset = names.len();
            if thin {
                names.extend_from_slice(&relative_path(&cwd, dir, &m.path));
            } else {
                names.extend_from_slice(name);
            }
            names.extend_from_slice(b"/\n");
            member_header(format!("/{offset}").as_bytes(), m.size)
        } else {
            let mut header = member_header(name, m.size);
            header[name.len()] = b'/';
            header
        };
        headers.push(header);
    }

    // The output may itself be one of the inputs.
    let mut tmp = None;
    let sink: Box<dyn Write> = if output == Path::new("-") {
        Box::new(io::stdout().lock())
    } else if (cfg!(windows) && output.as_os_str().eq_ignore_ascii_case("nul"))
        || fs::metadata(output).is_ok_and(|m| !m.is_file())
    {
        Box::new(File::create(output)?)
    } else {
        let path = output.with_added_extension(format!("{}.tmp", std::process::id()));
        let file = File::create_new(&path)?;
        mold_common::output_file::set_tmpfile(Some(&path));
        tmp = Some(path);
        Box::new(file)
    };
    let mut out = BufWriter::with_capacity(256 * 1024, sink);
    out.write_all(if thin { b"!<thin>\n" } else { b"!<arch>\n" })?;
    if !names.is_empty() {
        if !names.len().is_multiple_of(2) {
            names.push(b'\n');
        }
        out.write_all(&member_header(b"//", names.len()))?;
        out.write_all(&names)?;
    }
    for (m, header) in members.iter().zip(headers) {
        out.write_all(&header)?;
        if thin {
            continue;
        }
        if let Some(data) = m.data {
            out.write_all(data)?;
        } else {
            let mut file = File::open(&m.path).map_err(|e| {
                io::Error::new(e.kind(), format!("cannot open {}: {e}", m.path.display()))
            })?;
            if io::copy(&mut file, &mut out)? != m.size as u64 {
                return Err(io::Error::other(format!("{}: file size changed", m.path.display())));
            }
        }
        if !m.size.is_multiple_of(2) {
            out.write_all(b"\n")?;
        }
    }
    out.flush()?;
    drop(out);
    if let Some(tmp) = tmp {
        fs::rename(tmp, output)?;
        mold_common::output_file::set_tmpfile(None);
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn options(argv: &[&str]) -> Result<Args, String> {
        parse_args(&argv.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn archive() {
        let a = options(&["dir/a.obj", "b.obj"]).unwrap();
        assert!(!a.thin);
        let b = options(&["/LLVMLIBTHIN", "/lib", "/out:test.lib", "a.obj"]).unwrap();
        assert!(b.thin);
        assert_eq!(b.output, Path::new("test.lib"));
        assert!(options(&["/llvmlibempty", "/out:test.lib"]).is_ok());
        assert!(options(&["/llvmlibempty"]).is_err());
        assert!(options(&["/lib", "/dll", "a.obj"]).is_err());
        assert!(options(&["/def:a.def"]).is_err());
        assert!(options(&["/def:a.def", "/machine:x64"]).is_ok());
        assert!(options(&["/def:a.def", "/machine:x64", "a.obj"]).is_err());
        assert!(options(&["/repro", "a.obj"]).is_err());
    }
}
