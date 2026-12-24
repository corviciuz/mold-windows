//! Instantiate the PE/COFF linker for i386 (PE32).

pub fn link(argv: Vec<std::ffi::OsString>) {
    mold_coff::driver::link::<mold_coff::arch::I386>(argv)
}
