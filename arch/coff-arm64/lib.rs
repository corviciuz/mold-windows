//! Instantiate the PE/COFF linker for arm64 (AArch64 PE32+).

pub fn link(argv: Vec<std::ffi::OsString>) {
    mold_coff::driver::link::<mold_coff::arch::Arm64>(argv)
}
