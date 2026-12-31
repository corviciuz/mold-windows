//! Select the ELF, Mach-O or PE/COFF linker and the target architecture.
//! Each target is instantiated in a crate of its own so that the compiler
//! can build them in parallel, and a feature per target decides which of
//! them are built in.

// rustc emits asynchronous unwind tables, which compact unwind can't
// encode, so the unwind info of most functions goes to __eh_frame. In a
// debug build, that section exceeds the 16 MiB that compact unwind can
// refer to, and Apple's ld warns about that. The warning concerns only
// the speed of unwinding, so we keep rustc from reporting it.
#![cfg_attr(all(target_vendor = "apple", debug_assertions), allow(linker_messages))]

use mold_elf::driver::Cmdline;
use std::path::Path;

// A Rust executable can define only one global allocator, so select mimalloc
// here rather than in the linker library.
#[cfg(not(feature = "system-allocator"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

// Select System explicitly so this crate references malloc and free.
// Otherwise the references come from libstd, too late for --as-needed
// to keep a shared allocator passed to cargo rustc with -l mimalloc.
#[cfg(feature = "system-allocator")]
#[global_allocator]
static GLOBAL: std::alloc::System = std::alloc::System;

type LinkFn = fn(Cmdline) -> Option<&'static str>;
type CoffLinkFn = fn(mold_coff::driver::LinkInput);
type MachoLinkFn = fn(mold_macho::driver::ParsedArgs);

// Each target has its own monomorphized link function. The ELF linker
// starts with the first enabled target and switches to the matching
// function if the inputs are for another target. The Mach-O and COFF
// linkers select the target before calling its link function.
const ELF_TARGETS: &[(&str, LinkFn)] = &[
    #[cfg(feature = "x86_64")]
    ("x86_64", mold_elf_x86_64::link),
    #[cfg(feature = "i386")]
    ("i386", mold_elf_i386::link),
    #[cfg(feature = "arm32")]
    ("arm32", mold_elf_arm32::link),
    #[cfg(feature = "arm32be")]
    ("arm32be", mold_elf_arm32be::link),
    #[cfg(feature = "arm64")]
    ("arm64", mold_elf_arm64::link),
    #[cfg(feature = "arm64be")]
    ("arm64be", mold_elf_arm64be::link),
    #[cfg(feature = "riscv64")]
    ("riscv64", mold_elf_riscv64::link),
    #[cfg(feature = "riscv64be")]
    ("riscv64be", mold_elf_riscv64be::link),
    #[cfg(feature = "riscv32")]
    ("riscv32", mold_elf_riscv32::link),
    #[cfg(feature = "riscv32be")]
    ("riscv32be", mold_elf_riscv32be::link),
    #[cfg(feature = "ppc64v2")]
    ("ppc64v2le", mold_elf_ppc64v2::link),
    #[cfg(feature = "ppc64v2be")]
    ("ppc64v2be", mold_elf_ppc64v2be::link),
    #[cfg(feature = "ppc32")]
    ("ppc32", mold_elf_ppc32::link),
    #[cfg(feature = "ppc64v1")]
    ("ppc64v1be", mold_elf_ppc64v1::link),
    #[cfg(feature = "s390x")]
    ("s390x", mold_elf_s390x::link),
    #[cfg(feature = "sparc64")]
    ("sparc64", mold_elf_sparc64::link),
    #[cfg(feature = "m68k")]
    ("m68k", mold_elf_m68k::link),
    #[cfg(feature = "mips")]
    ("mips", mold_elf_mips::link),
    #[cfg(feature = "mipsel")]
    ("mipsel", mold_elf_mipsel::link),
    #[cfg(feature = "mips64")]
    ("mips64", mold_elf_mips64::link),
    #[cfg(feature = "mips64el")]
    ("mips64el", mold_elf_mips64el::link),
    #[cfg(feature = "sh4")]
    ("sh4", mold_elf_sh4::link),
    #[cfg(feature = "sh4be")]
    ("sh4be", mold_elf_sh4be::link),
    #[cfg(feature = "loongarch64")]
    ("loongarch64", mold_elf_loongarch64::link),
    #[cfg(feature = "loongarch32")]
    ("loongarch32", mold_elf_loongarch32::link),
];

const MACHO_TARGETS: &[(&str, MachoLinkFn)] = &[
    #[cfg(feature = "macho-arm64")]
    ("arm64", mold_macho_arm64::link),
    #[cfg(feature = "macho-arm64e")]
    ("arm64e", mold_macho_arm64e::link),
    #[cfg(feature = "macho-x86_64")]
    ("x86_64", mold_macho_x86_64::link),
];

const COFF_TARGETS: &[(&str, CoffLinkFn)] = &[
    #[cfg(feature = "coff-arm64")]
    ("arm64", mold_coff_arm64::link),
    #[cfg(feature = "coff-i386")]
    ("i386", mold_coff_i386::link),
    #[cfg(feature = "coff-x86_64")]
    ("x86_64", mold_coff_x86_64::link),
];

fn link_fn<F: Copy>(targets: &[(&str, F)], target: &str) -> F {
    for &(name, link) in targets {
        if name == target {
            return link;
        }
    }
    eprintln!(
        "mold: unsupported target: {target}; rebuild mold with the appropriate target support"
    );
    std::process::exit(1);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flavor {
    Elf,
    Macho,
    Coff,
    CoffGnu,
    Ar,
}

fn parse_flavor(val: &str) -> Flavor {
    if val.eq_ignore_ascii_case("link") || val.eq_ignore_ascii_case("coff") {
        Flavor::Coff
    } else if val.eq_ignore_ascii_case("mingw") || val.eq_ignore_ascii_case("coff-gnu") {
        Flavor::CoffGnu
    } else if val.eq_ignore_ascii_case("ar") {
        Flavor::Ar
    } else if val.eq_ignore_ascii_case("darwin") || val.eq_ignore_ascii_case("ld64") {
        Flavor::Macho
    } else if val.eq_ignore_ascii_case("gnu") || val.eq_ignore_ascii_case("elf") {
        Flavor::Elf
    } else {
        eprintln!("mold: unknown flavor: {val}");
        std::process::exit(1);
    }
}

fn extract_flavor(args: &mut Vec<std::ffi::OsString>) -> Option<Flavor> {
    let mut flavor = None;
    let mut out = Vec::with_capacity(args.len());
    let mut iter = std::mem::take(args).into_iter();
    if let Some(argv0) = iter.next() {
        out.push(argv0);
    }
    let mut first = true;
    while let Some(arg) = iter.next() {
        if let Some(s) = arg.to_str() {
            if s == "--" || (first && (s == "-run" || s == "--run")) {
                out.push(arg);
                out.extend(iter);
                break;
            }
            if s.eq_ignore_ascii_case("-flavor") || s.eq_ignore_ascii_case("--flavor") {
                let Some(next) = iter.next() else {
                    eprintln!("mold: missing argument to {s}");
                    std::process::exit(1);
                };
                flavor = Some(parse_flavor(&next.to_string_lossy()));
                first = false;
                continue;
            }
            let b = s.as_bytes();
            let val = if b.get(..9).is_some_and(|p| p.eq_ignore_ascii_case(b"--flavor=")) {
                Some(&s[9..])
            } else if b.get(..8).is_some_and(|p| {
                p.eq_ignore_ascii_case(b"-flavor=") || p.eq_ignore_ascii_case(b"/flavor:")
            }) {
                Some(&s[8..])
            } else {
                None
            };
            if let Some(val) = val {
                flavor = Some(parse_flavor(val));
                first = false;
                continue;
            }
        }
        first = false;
        out.push(arg);
    }
    *args = out;
    flavor
}

fn main() {
    let mut args: Vec<_> = std::env::args_os().collect();
    let explicit_flavor = extract_flavor(&mut args);
    let link_coff = |target: &str, input| link_fn(COFF_TARGETS, target)(input);

    if let Some(flavor) = explicit_flavor {
        match flavor {
            Flavor::Macho => {
                let archs = MACHO_TARGETS.iter().map(|&(name, _)| name);
                let link = |target: &str, parsed| link_fn(MACHO_TARGETS, target)(parsed);
                mold_macho::driver::main(args, archs, link);
            }
            Flavor::Coff => return mold_coff::driver::main(&args, link_coff),
            Flavor::CoffGnu => {
                let args = mold_common::response_file::expand_response_files(args, false);
                let machine = mold_coff::driver::mingw_emulation(&args)
                    .unwrap_or(mold_coff::coff::IMAGE_FILE_MACHINE_AMD64);
                return mold_coff::driver::main_mingw(args, machine, link_coff);
            }
            Flavor::Ar => return mold_coff::archive::main_ar(args),
            Flavor::Elf => {
                let Some(&(initial_target, _)) = ELF_TARGETS.first() else {
                    eprintln!(
                        "mold: no targets enabled; rebuild mold with the appropriate target support"
                    );
                    std::process::exit(1);
                };
                let args = mold_common::response_file::expand_response_files(args, false);
                let link = |target: &str, cmdline| link_fn(ELF_TARGETS, target)(cmdline);
                mold_elf::driver::main(args.into(), initial_target, link);
            }
        }
        std::process::exit(0);
    }

    let name = args.first().and_then(|s| Path::new(s).file_name()).unwrap_or_default();
    let name = name.as_encoded_bytes();

    // clang on macOS looks for ld64.mold when given -fuse-ld=mold.
    if name == b"ld64" || name.starts_with(b"ld64.") {
        let archs = MACHO_TARGETS.iter().map(|&(name, _)| name);
        let link = |target: &str, parsed| link_fn(MACHO_TARGETS, target)(parsed);
        mold_macho::driver::main(args, archs, link);
        std::process::exit(0);
    }

    // MSBuild invokes link.exe and lib.exe separately. Accept the names
    // mold-link, lld-link, mold-lib, and ar aliases too.
    let name = name.to_ascii_lowercase();
    let name = name.strip_suffix(b".exe").unwrap_or(&name);
    let name = name.strip_prefix(b"mold-").unwrap_or(name);
    match name {
        b"lib" => return mold_coff::mold_lib::main(&args),
        b"link" | b"lld-link" => return mold_coff::driver::main(&args, link_coff),
        b"ar" | b"llvm-ar" => return mold_coff::archive::main_ar(args),
        _ if name.starts_with(b"lld-link.") || name.starts_with(b"link.") => {
            return mold_coff::driver::main(&args, link_coff);
        }
        _ if name.starts_with(b"lib.") => return mold_coff::mold_lib::main(&args),
        _ if name.starts_with(b"ar.")
            || name.starts_with(b"llvm-ar.")
            || (name.windows(7).any(|w| w == b"mingw32") && name.ends_with(b"-ar")) =>
        {
            return mold_coff::archive::main_ar(args);
        }
        _ => (),
    }

    let mingw = mold_coff::driver::mingw_linker(name);

    // Arguments after -run belong to the command being run.
    if mingw.is_none() && args.get(1).is_some_and(|s| s == "-run" || s == "--run") {
        mold_elf::run::process_run_subcommand(&args);
    }

    // GCC may put even the emulation name in a response file.
    let args = mold_common::response_file::expand_response_files(args, false);
    if let Some(machine) = mingw.or_else(|| mold_coff::driver::mingw_emulation(&args)) {
        return mold_coff::driver::main_mingw(args, machine, link_coff);
    }

    let Some(&(initial_target, _)) = ELF_TARGETS.first() else {
        eprintln!("mold: no targets enabled; rebuild mold with the appropriate target support");
        std::process::exit(1);
    };
    let link = |target: &str, cmdline| link_fn(ELF_TARGETS, target)(cmdline);
    mold_elf::driver::main(args.into(), initial_target, link);
    std::process::exit(0);
}
