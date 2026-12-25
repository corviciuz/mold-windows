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
use std::ffi::{OsStr, OsString};
use std::path::Path;

// A Rust executable can define only one global allocator, so select mimalloc
// here rather than in the linker library.
#[cfg(not(feature = "system-allocator"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

type LinkFn = fn(Cmdline) -> Option<&'static str>;
type MachoLinkFn = fn(mold_macho::driver::ParsedArgs);
type CoffLinkFn = fn(mold_coff::cmdline::Args);

// Each target has its own monomorphized link function. The ELF linker
// starts with the first enabled target and switches to the matching
// function if the inputs are for another target. The Mach-O linker finds
// the target as it parses the options, and calls its function.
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
    ("ppc64v2", mold_elf_ppc64v2::link),
    #[cfg(feature = "ppc32")]
    ("ppc32", mold_elf_ppc32::link),
    #[cfg(feature = "ppc64v1")]
    ("ppc64v1", mold_elf_ppc64v1::link),
    #[cfg(feature = "s390x")]
    ("s390x", mold_elf_s390x::link),
    #[cfg(feature = "sparc64")]
    ("sparc64", mold_elf_sparc64::link),
    #[cfg(feature = "m68k")]
    ("m68k", mold_elf_m68k::link),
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
    #[cfg(feature = "coff-x86_64")]
    ("x86_64", mold_coff_x86_64::link_args),
    #[cfg(feature = "coff-i386")]
    ("i386", mold_coff_i386::link_args),
    #[cfg(feature = "coff-arm64")]
    ("arm64", mold_coff_arm64::link_args),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flavor {
    Elf,
    Macho,
    Coff,
    CoffGnu,
    Ar,
}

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

fn exe_stem(argv0: &OsStr) -> String {
    let lower = Path::new(argv0).file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

// As with lld's ld64.lld, the name tells mold to act as Apple's linker,
// ld64. clang on macOS looks for ld64.mold when given -fuse-ld=mold.
fn is_ld64(argv0: &OsStr) -> bool {
    let name = exe_stem(argv0);
    name == "ld64" || name.starts_with("ld64.")
}

fn is_coff_driver(argv0: &OsStr) -> bool {
    let name = exe_stem(argv0);
    matches!(name.as_str(), "lld-link" | "mold-link" | "link")
        || name.starts_with("lld-link.")
        || name.starts_with("mold-link.")
}

fn is_lib_driver(argv0: &OsStr) -> bool {
    let name = exe_stem(argv0);
    matches!(name.as_str(), "mold-lib" | "lib")
        || name.starts_with("mold-lib.")
}

fn is_ar_driver(argv0: &OsStr) -> bool {
    let name = exe_stem(argv0);
    matches!(name.as_str(), "ar" | "mold-ar" | "llvm-ar")
        || name.starts_with("mold-ar.")
        || name.starts_with("llvm-ar.")
        || (name.contains("mingw32") && name.ends_with("-ar"))
}

fn is_mingw_driver(argv0: &OsStr) -> bool {
    let name = exe_stem(argv0);
    name.contains("mingw32") && name.contains("ld")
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

fn extract_flavor(args: &mut Vec<OsString>) -> Option<Flavor> {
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
    let flavor = extract_flavor(&mut args).unwrap_or_else(|| {
        if args.first().is_some_and(|argv0| is_ld64(argv0)) {
            Flavor::Macho
        } else if args.first().is_some_and(|argv0| is_lib_driver(argv0)) {
            args.insert(1, OsString::from("/lib"));
            Flavor::Coff
        } else if args.first().is_some_and(|argv0| is_ar_driver(argv0)) {
            Flavor::Ar
        } else if args.first().is_some_and(|argv0| is_coff_driver(argv0)) {
            Flavor::Coff
        } else if args.first().is_some_and(|argv0| is_mingw_driver(argv0))
            || (!args
                .get(1)
                .and_then(|a| a.to_str())
                .is_some_and(|s| s == "-run" || s == "--run")
                && mold_coff::mingw::has_pe_emulation(&args))
        {
            Flavor::CoffGnu
        } else {
            Flavor::Elf
        }
    });

    match flavor {
        Flavor::Macho => {
            let archs = MACHO_TARGETS.iter().map(|&(name, _)| name);
            let link = |target: &str, parsed| link_fn(MACHO_TARGETS, target)(parsed);
            mold_macho::driver::main(args, archs, link);
        }
        Flavor::Coff => {
            let link = |target: &str, parsed| link_fn(COFF_TARGETS, target)(parsed);
            mold_coff::driver::main(args, link);
        }
        Flavor::CoffGnu => {
            let link = |target: &str, parsed| link_fn(COFF_TARGETS, target)(parsed);
            mold_coff::driver::main_mingw(args, link);
        }
        Flavor::Ar => {
            mold_coff::archive::main_ar(args);
        }
        Flavor::Elf => {
            let Some(&(initial_target, _)) = ELF_TARGETS.first() else {
                eprintln!(
                    "mold: no targets enabled; rebuild mold with the appropriate target support"
                );
                std::process::exit(1);
            };
            let link = |target: &str, cmdline| link_fn(ELF_TARGETS, target)(cmdline);
            mold_elf::driver::main(args, initial_target, link);
        }
    }
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_driver_names() {
        assert!(is_coff_driver(OsStr::new("lld-link")));
        assert!(is_coff_driver(OsStr::new(r"C:\bin\LLD-LINK.EXE")));
        assert!(is_coff_driver(OsStr::new("mold-link.exe")));
        assert!(is_coff_driver(OsStr::new("link.exe")));
        assert!(is_ar_driver(OsStr::new("ar.exe")));
        assert!(is_ar_driver(OsStr::new("mold-ar.exe")));
        assert!(is_ar_driver(OsStr::new("llvm-ar")));
        assert!(is_ar_driver(OsStr::new("x86_64-w64-mingw32-ar.exe")));
        assert!(!is_coff_driver(OsStr::new("mold.exe")));
        assert!(!is_coff_driver(OsStr::new("🦀a")));
        assert!(is_ld64(OsStr::new("ld64.mold.exe")));
    }

    #[test]
    fn extracts_and_strips_flavor_flags() {
        let mut args =
            vec![OsString::from("mold"), OsString::from("--flavor=coff"), OsString::from("--version")];
        assert_eq!(extract_flavor(&mut args), Some(Flavor::Coff));
        assert_eq!(args, vec![OsString::from("mold"), OsString::from("--version")]);

        let mut args = vec![
            OsString::from("mold"),
            OsString::from("-flavor"),
            OsString::from("link"),
            OsString::from("/version"),
        ];
        assert_eq!(extract_flavor(&mut args), Some(Flavor::Coff));
        assert_eq!(args, vec![OsString::from("mold"), OsString::from("/version")]);

        let mut args =
            vec![OsString::from("lld-link"), OsString::from("-flavor"), OsString::from("gnu")];
        assert_eq!(extract_flavor(&mut args), Some(Flavor::Elf));

        let mut args =
            vec![OsString::from("mold"), OsString::from("-flavor"), OsString::from("mingw")];
        assert_eq!(extract_flavor(&mut args), Some(Flavor::CoffGnu));

        // Non-ASCII slash argument must not panic on UTF-8 boundary slicing.
        let mut non_ascii = vec![OsString::from("mold"), OsString::from("/abcdef🦀")];
        assert_eq!(extract_flavor(&mut non_ascii), None);

        // Must stop at `-run` and `--`, and match `--FLAVOR=` case-insensitively.
        let mut run_args = vec![
            OsString::from("mold"),
            OsString::from("-run"),
            OsString::from("tool"),
            OsString::from("-flavor"),
            OsString::from("darwin"),
        ];
        assert_eq!(extract_flavor(&mut run_args), None);
        assert_eq!(run_args.len(), 5);

        let mut dashdash = vec![
            OsString::from("mold"),
            OsString::from("--"),
            OsString::from("/flavor:coff"),
        ];
        assert_eq!(extract_flavor(&mut dashdash), None);
        assert_eq!(dashdash.len(), 3);

        let mut upper = vec![OsString::from("mold"), OsString::from("--FLAVOR=COFF")];
        assert_eq!(extract_flavor(&mut upper), Some(Flavor::Coff));
    }

    #[test]
    fn detects_mingw_pe_emulation() {
        assert!(mold_coff::mingw::has_pe_emulation(&[
            OsString::from("mold.exe"),
            OsString::from("-m"),
            OsString::from("i386pep"),
            OsString::from("a.o"),
        ]));
        assert!(mold_coff::mingw::has_pe_emulation(&[
            OsString::from("mold"),
            OsString::from("-mi386pep")
        ]));
        assert!(!mold_coff::mingw::has_pe_emulation(&[
            OsString::from("mold"),
            OsString::from("-m"),
            OsString::from("elf_x86_64"),
        ]));
        assert!(is_mingw_driver(OsStr::new("x86_64-w64-mingw32-ld.exe")));
    }
}
