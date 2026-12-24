//! PE/COFF tests: supports both our `.sh` (MinGW/Clang/MSVC/Rust) and
//! upstream `.ps1` (MSVC Developer Shell) test suites.

use std::env;
use std::path::Path;
use std::process::{Command, ExitCode};

use crate::{
    Mode, Target, fail, make_jobs, parse_options, prepare_work_dir, print_inventory,
    print_summary, run_jobs, selected_scripts_ext,
};

pub(super) fn powershell(script: &Path) -> Command {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File"]);
    cmd.arg(script);
    cmd
}

fn native_machine() -> &'static str {
    if cfg!(target_arch = "aarch64") { "arm64" } else { "x86_64" }
}

fn target_sh(machine: &str, work_dir: &Path) -> Target {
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

fn target_ps1(work_dir: &Path) -> Target {
    Target {
        label: "x86_64-pc-windows-msvc".to_owned(),
        arch: None,
        // Keep the SDK paths, but let each test supply its own compiler
        // and linker options, including those set by lib-env.ps1.
        env: vec![
            ("mold", Some(work_dir.join("mold-link.exe").display().to_string())),
            ("CL", None),
            ("_CL_", None),
            ("LINK", None),
            ("_LINK_", None),
            ("MOLD_REPRO", None),
        ],
    }
}

/// Runs the COFF test scripts in `cases_dir` with the linker at `mold`.
pub fn run(cases_dir: &Path, mold: &Path) -> ExitCode {
    let options = parse_options();
    let work_dir = prepare_work_dir(mold).unwrap_or_else(|err| fail(err));
    let machine = env::var("MACHINE").unwrap_or_else(|_| native_machine().to_owned());
    let arch = match &options.mode {
        Mode::Triple(triple) => triple.split('-').next().unwrap_or(triple).to_owned(),
        _ => machine,
    };
    let run_sh = env::var_os("MOLD_COFF_PS1_ONLY").is_none();
    let run_ps1 = env::var_os("MOLD_COFF_SH_ONLY").is_none();
    let mut jobs = Vec::new();
    let mut all_targets = Vec::new();
    let mut all_scripts = Vec::new();
    if run_sh {
        let scripts = selected_scripts_ext(cases_dir, &options.patterns, &["sh"])
            .unwrap_or_else(|err| fail(err));
        let targets = vec![target_sh(&arch, &work_dir)];
        if options.list {
            all_targets.extend(targets);
            all_scripts.extend(scripts);
        } else {
            jobs.extend(make_jobs(&scripts, &work_dir, targets, true).unwrap_or_else(|err| fail(err)));
        }
    }
    if run_ps1 {
        let mut scripts = selected_scripts_ext(cases_dir, &options.patterns, &["ps1"])
            .unwrap_or_else(|err| fail(err));
        scripts.retain(|(name, _)| name != "common");
        let targets = vec![target_ps1(&work_dir)];
        if options.list {
            all_targets.extend(targets);
            all_scripts.extend(scripts);
        } else {
            jobs.extend(make_jobs(&scripts, &work_dir, targets, true).unwrap_or_else(|err| fail(err)));
        }
    }
    if options.list {
        return print_inventory(&all_scripts, &work_dir, all_targets, &[]);
    }
    print_summary(&run_jobs(&work_dir, jobs, &options))
}
