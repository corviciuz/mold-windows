//! The PE/COFF linker driver.

use std::ffi::OsString;

use mold_common::{error, fatal};

use crate::arch::Target;
use crate::chunks::{output_section, reloc};
use crate::cmdline::{Args, OutputKind};
use crate::context::Context;
use crate::reader::Reader;
use crate::{archive, cmdline, gc_sections, icf, passes, repro, writer};

fn thread_count(args: &Args) -> usize {
    // As in ELF, limit the default to 32 threads.
    let threads = args
        .thread_count
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()).min(32));

    // Build systems often start many librarians in parallel, each
    // making a thin archive of just a handful of object files.
    match args.output_kind {
        OutputKind::Archive { thin: true } => threads.min(args.inputs.len().max(1)),
        _ => threads,
    }
}

use crate::coff::{
    ANON_OBJECT, FileType, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
    IMAGE_FILE_MACHINE_I386, get_file_type,
};
use mold_common::endian::read_ul16;

fn infer_machine(args: &Args) -> &'static str {
    use std::io::Read;
    if let Some(m) = args.machine {
        return m;
    }
    let mut buf = [0u8; 64];
    for path in &args.inputs {
        let Ok(mut file) = std::fs::File::open(path) else { continue };
        let Ok(n) = file.read(&mut buf) else { continue };
        let data = &buf[..n];
        let machine = match get_file_type(data) {
            FileType::Object if data.starts_with(ANON_OBJECT) => data.get(6..8).map(read_ul16),
            FileType::Object => data.get(0..2).map(read_ul16),
            FileType::Import => data.get(6..8).map(read_ul16),
            FileType::Bitcode => std::fs::read(path).ok().and_then(|b| crate::lto::peek_machine(&b)),
            _ => None,
        };
        match machine {
            Some(IMAGE_FILE_MACHINE_I386) => return "i386",
            Some(IMAGE_FILE_MACHINE_ARM64) => return "arm64",
            Some(IMAGE_FILE_MACHINE_AMD64) => return "x86_64",
            _ => continue,
        }
    }
    "x86_64"
}

pub fn main(argv: Vec<OsString>, dispatch: impl FnOnce(&str, Args)) {
    let args = cmdline::parse_args(&argv);
    error::checkpoint();
    let machine = infer_machine(&args);
    dispatch(machine, args);
}

pub fn main_mingw(argv: Vec<OsString>, dispatch: impl FnOnce(&str, Args)) {
    let args = crate::mingw::parse_args(&argv);
    error::checkpoint();
    let machine = infer_machine(&args);
    dispatch(machine, args);
}

pub fn link<E: Target>(argv: Vec<OsString>) {
    let args = cmdline::parse_args(&argv);
    error::checkpoint();
    link_args::<E>(args);
}

pub fn link_args<E: Target>(mut args: Args) {
    if !E::IS_64 && !args.large_address_aware_set {
        args.large_address_aware = false;
    }
    crate::lto::set_library(args.lto_library.as_deref());
    let mut ctx = Context::<E>::new(args);
    let t_all = ctx.timer("all");
    mold_common::subprocess::install_signal_handler();
    error::install_panic_hook();
    mold_common::jobs::acquire_global_lock();

    let args = &ctx.args;
    let threads = thread_count(args);
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .use_current_thread()
        .build_global()
        .unwrap_or_else(|err| fatal!("failed to build linker thread pool: {err}"));

    match args.output_kind {
        OutputKind::Image => link_image(&mut ctx),
        OutputKind::Archive { thin } => {
            if args.archive_list {
                archive::list(args).unwrap_or_else(|e| fatal!("{e}"));
            } else if !args.archive_extract.is_empty() {
                archive::extract(args).unwrap_or_else(|e| fatal!("{e}"));
            } else {
                let _t = ctx.timer("write_archive");
                archive::write(args, thin).unwrap_or_else(|e| fatal!("{e}"));
            }
        }
        // A .def file on its own describes an import library. Sorting
        // the exports also uses the thread pool configured above.
        OutputKind::ImportLibrary => {
            let _t = ctx.timer("write_import_library");
            let path = args.implib.as_ref().unwrap();
            repro::start(args, path, std::iter::empty());
            writer::exports(args)
                .write_implib(path)
                .unwrap_or_else(|err| fatal!("{}: {err}", path.display()));
        }
    }
    // Type server PDBs are opened while writing the output PDB.
    repro::flush();
    error::checkpoint();
    mold_common::jobs::release_global_lock();

    {
        let _t = ctx.timer("drop_mappings");
        mold_common::mapped_file::drop_mappings();
    }
    drop(t_all);
    if ctx.args.perf {
        ctx.timers.print(&mut std::io::stdout());
    }

    // Freeing each input section and symbol individually can take a
    // substantial fraction of the link time. Leave it to the OS.
    error::exit_after_cleanup(0)
}

fn link_image<E: Target>(ctx: &mut Context<E>) {
    let mut reader = Reader::default();
    reader.read_inputs(ctx);

    let t_before_copy = ctx.timer("before_copy");

    // Discard unselected archive members and duplicate COMDATs before
    // following relocations. Only the remaining sections can keep other
    // sections alive or participate in identical code folding.
    passes::resolve_symbols(ctx, reader);
    passes::convert_common_symbols(ctx);
    gc_sections::gc_sections(ctx);
    if ctx.args.icf {
        icf::fold_identical_sections(ctx);
    }
    if ctx.args.stats {
        passes::show_stats(ctx);
    }

    writer::create_synthetic_sections(ctx);
    // Imports and the guard tables are the last users of the per-file
    // globals. Live objects still need their symbol IDs for relocations.
    ctx.symbols.release_input_symbols(&mut ctx.files);
    output_section::create_output_sections(ctx);
    output_section::assign_addresses(ctx);
    writer::assign_symbol_addresses(ctx);
    ctx.relocs = reloc::collect(ctx);
    output_section::add_relocs(ctx);
    output_section::finalize_coff_strtab(ctx);
    error::checkpoint();
    drop(t_before_copy);

    writer::write(ctx);
}
