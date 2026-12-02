//! The PE/COFF tests' targets.

use std::env;
use std::path::Path;
use std::process::ExitCode;

use crate::{
    Mode, Target, fail, make_jobs, parse_options, prepare_work_dir, print_inventory,
    print_summary, run_jobs, selected_scripts,
};

fn native_machine() -> &'static str {
    if cfg!(target_arch = "aarch64") { "arm64" } else { "x86_64" }
}

fn target(machine: &str, work_dir: &Path) -> Target {
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    Target {
        label: machine.to_owned(),
        arch: Some(machine.to_owned()),
        env: vec![
            ("MACHINE", Some(machine.to_owned())),
            ("MOLD", Some(work_dir.join(format!("mold{exe_suffix}")).display().to_string())),
            ("LLD_LINK_MOLD", Some(work_dir.join(format!("lld-link{exe_suffix}")).display().to_string())),
            ("MOLD_LINK", Some(work_dir.join(format!("mold-link{exe_suffix}")).display().to_string())),
            ("LD64_MOLD", Some(work_dir.join(format!("ld64.mold{exe_suffix}")).display().to_string())),
            ("MSYS2_ARG_CONV_EXCL", Some("*".to_owned())),
        ],
    }
}

/// Runs the COFF test scripts in `cases_dir` with the linker at `mold`.
pub fn run(cases_dir: &Path, mold: &Path) -> ExitCode {
    let options = parse_options();
    let work_dir = prepare_work_dir(mold).unwrap_or_else(|err| fail(err));
    let machine = env::var("MACHINE").unwrap_or_else(|_| native_machine().to_owned());
    let targets = match &options.mode {
        Mode::Triple(triple) => {
            let arch = triple.split('-').next().unwrap_or(triple);
            vec![target(arch, &work_dir)]
        }
        _ => vec![target(&machine, &work_dir)],
    };
    let scripts = selected_scripts(cases_dir, &options.patterns).unwrap_or_else(|err| fail(err));
    if options.list {
        return print_inventory(&scripts, &work_dir, targets, &[]);
    }
    let jobs = make_jobs(&scripts, &work_dir, targets, true).unwrap_or_else(|err| fail(err));
    print_summary(&run_jobs(&work_dir, jobs, &options))
}
