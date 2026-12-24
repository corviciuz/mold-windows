//! The PE/COFF linker driver.

use std::ffi::OsString;
use std::fs::File;
use std::io::Read;

use mold_common::fatal;

use crate::arch::Target;
use crate::cmdline;
use crate::context::Context;
use crate::input_files::{FileKind, identify_file};
use crate::passes;
use crate::pe::*;
use crate::reader;

pub use crate::cmdline::ParsedArgs;

fn machine_to_target(machine: u16) -> Option<&'static str> {
    match machine {
        IMAGE_FILE_MACHINE_AMD64 => Some("x86_64"),
        IMAGE_FILE_MACHINE_I386 => Some("i386"),
        IMAGE_FILE_MACHINE_ARM64 => Some("arm64"),
        _ => None,
    }
}

fn machine_from_bytes(buf: &[u8]) -> Option<&'static str> {
    match identify_file(buf) {
        FileKind::CoffObj => {
            read_record::<CoffFileHeader>(buf).and_then(|h| machine_to_target(h.machine.get()))
        }
        FileKind::BigObj => {
            read_record::<BigObjHeader>(buf).and_then(|h| machine_to_target(h.machine.get()))
        }
        FileKind::ImportObj => {
            read_record::<ImportObjectHeader>(buf).and_then(|h| machine_to_target(h.machine.get()))
        }
        FileKind::Archive if buf.starts_with(b"!<arch>\n") => {
            let mut off = 8usize;
            while off + 60 <= buf.len() {
                let hdr = &buf[off..off + 60];
                let name = &hdr[..16];
                let size_str = std::str::from_utf8(&hdr[48..58]).ok()?.trim();
                let size: usize = size_str.parse().ok()?;
                let data_start = off + 60;
                let data_end = data_start.checked_add(size)?;
                if !name.starts_with(b"/ ") && !name.starts_with(b"//") && !name.starts_with(b"/SYM") {
                    if let Some(member) = buf.get(data_start..data_end.min(buf.len()))
                        && !member.is_empty()
                        && let Some(m) = machine_from_bytes(member)
                    {
                        return Some(m);
                    }
                }
                off = data_end + (data_end & 1);
            }
            None
        }
        _ => None,
    }
}

fn infer_machine(parsed: &ParsedArgs) -> &'static str {
    if parsed.explicit_machine {
        return parsed.machine;
    }
    let mut buf = vec![0u8; 64 * 1024];
    for p in &parsed.inputs {
        let Some(resolved) = cmdline::find_library(&p.to_string_lossy(), &parsed.lib_paths) else {
            continue;
        };
        let Ok(mut f) = File::open(resolved) else {
            continue;
        };
        let Ok(n) = f.read(&mut buf) else {
            continue;
        };
        if let Some(m) = machine_from_bytes(&buf[..n]) {
            return m;
        }
    }
    parsed.machine
}

/// Runs the PE/COFF linker with the given command line.
pub fn main(argv: Vec<OsString>, link_for_target: impl Fn(&str, ParsedArgs)) {
    let mut cmdline = mold_common::response_file::expand_windows_response_files(argv);
    if cmdline.iter().skip(1).any(|a| {
        let s = a.to_string_lossy();
        s.eq_ignore_ascii_case("/lib")
            || s.eq_ignore_ascii_case("-lib")
            || s.eq_ignore_ascii_case("--lib")
    }) {
        crate::lib_tool::run(&cmdline);
        return;
    }
    let ignore_env = cmdline.iter().skip(1).any(|a| {
        let s = a.to_string_lossy();
        let t = s
            .strip_prefix('/')
            .or_else(|| s.strip_prefix("--"))
            .or_else(|| s.strip_prefix('-'))
            .unwrap_or(&s);
        t.eq_ignore_ascii_case("lldignoreenv")
    });
    if !ignore_env {
        let expand_env = |var: &str| -> Vec<std::borrow::Cow<'static, std::ffi::OsStr>> {
            let Some(val) = std::env::var_os(var) else {
                return Vec::new();
            };
            let tokens = mold_common::response_file::tokenize_windows_args(val.as_encoded_bytes())
                .unwrap_or_else(|e| fatal!("invalid {var} env var: {e}"));
            let mut raw = Vec::with_capacity(tokens.len());
            for tok in tokens {
                // SAFETY: Windows env var bytes come from valid WTF-8 OsStr.
                let os = unsafe { OsString::from_encoded_bytes_unchecked(tok) };
                raw.push(os);
            }
            if raw.is_empty() {
                return Vec::new();
            }
            let mut with_dummy = Vec::with_capacity(raw.len() + 1);
            with_dummy.push(OsString::new());
            with_dummy.extend(raw);
            let mut expanded = mold_common::response_file::expand_windows_response_files(with_dummy);
            expanded.remove(0);
            expanded
        };
        let before = expand_env("LINK");
        let after = expand_env("_LINK_");
        if !before.is_empty() {
            cmdline.splice(1..1, before);
        }
        if !after.is_empty() {
            cmdline.extend(after);
        }
    }
    let mut parsed = cmdline::parse_args(&cmdline);

    if parsed.version {
        cmdline::print_version();
        return;
    }
    if parsed.help {
        cmdline::print_help();
        return;
    }

    parsed.machine = infer_machine(&parsed);
    mold_common::error::checkpoint();
    if parsed.repro && !crate::repro::replaying() {
        crate::repro::init(true);
        crate::repro::set_argv(&cmdline);
    } else {
        parsed.repro = false;
    }
    link_for_target(parsed.machine, parsed);
}

/// Runs the PE/COFF linker with GNU `ld` / MinGW (`-m i386pep`) command-line syntax.
pub fn main_mingw(argv: Vec<OsString>, link_for_target: impl Fn(&str, ParsedArgs)) {
    let cmdline = mold_common::response_file::expand_response_files(argv, false);
    let mut parsed = crate::mingw::parse_args(&cmdline);

    if parsed.version {
        crate::mingw::print_version();
        if parsed.inputs.is_empty() {
            return;
        }
    }
    if parsed.help {
        crate::mingw::print_help();
        return;
    }

    parsed.machine = infer_machine(&parsed);
    mold_common::error::checkpoint();
    if parsed.repro && !crate::repro::replaying() {
        crate::repro::init(true);
        crate::repro::set_argv(&cmdline);
    } else {
        parsed.repro = false;
    }
    link_for_target(parsed.machine, parsed);
}

/// Links for the target `E`.
pub fn link<E: Target>(parsed: ParsedArgs) {
    if parsed.inputs.is_empty()
        && !(parsed.dll && (!parsed.def_files.is_empty() || !parsed.exports.is_empty()))
    {
        fatal!("no input files");
    }

    mold_common::subprocess::install_signal_handler();
    mold_common::error::install_panic_hook();

    let mut ctx = Context::<E>::new(parsed);
    reader::read_and_resolve(&mut ctx);
    if ctx.args.repro && mold_common::error::has_error() {
        crate::repro::write_repro_tar_from_saved_argv(&ctx.args, &ctx.resolved_output_path());
    }
    mold_common::error::checkpoint();

    passes::layout_sections(&mut ctx);
    if ctx.args.repro && mold_common::error::has_error() {
        crate::repro::write_repro_tar_from_saved_argv(&ctx.args, &ctx.resolved_output_path());
    }
    mold_common::error::checkpoint();

    if ctx.wants_pdb() {
        crate::pdb::write_pdb(&ctx);
        if ctx.args.repro && mold_common::error::has_error() {
            crate::repro::write_repro_tar_from_saved_argv(&ctx.args, &ctx.resolved_output_path());
        }
        mold_common::error::checkpoint();
    }

    passes::write_output(&ctx);
    mold_common::error::checkpoint();

    if ctx.args.map.is_some() {
        passes::write_map(&ctx);
        mold_common::error::checkpoint();
    }

    if ctx.args.dll
        && !ctx.args.no_implib
        && (ctx.args.implib.is_some()
            || (!ctx.args.mingw && ctx.exports.iter().any(|e| !e.private)))
    {
        let implib_path = ctx
            .args
            .implib
            .clone()
            .unwrap_or_else(|| ctx.resolved_output_path().with_extension("lib"));
        crate::implib::write_implib(&ctx, &implib_path);
        mold_common::error::checkpoint();
    }

    if let Some(def_path) = &ctx.args.output_def {
        crate::def::write_output_def(&ctx, def_path);
        mold_common::error::checkpoint();
    }

    if ctx.args.manifest_mode == crate::cmdline::ManifestMode::Sidecar {
        let out_path = ctx.args.manifest_file.clone().unwrap_or_else(|| {
            let mut p = ctx.resolved_output_path().into_os_string();
            p.push(".manifest");
            std::path::PathBuf::from(p)
        });
        let xml = crate::rsrc::build_manifest_xml(
            ctx.args.manifest_uac.as_deref(),
            &ctx.args.manifest_deps,
            ctx.args.manifest_input.as_deref(),
        );
        if let Err(e) = std::fs::write(&out_path, xml) {
            fatal!("cannot write manifest file {}: {e}", out_path.display());
        }
    }

    if ctx.args.stats {
        passes::show_stats(&ctx);
    }

    if ctx.args.repro {
        crate::repro::write_repro_tar_from_saved_argv(&ctx.args, &ctx.resolved_output_path());
    }

    if ctx.args.verbose {
        ctx.timers.print(&mut std::io::stderr());
    }
}
