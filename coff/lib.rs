//! A high-performance PE/COFF linker.

pub mod arch;
pub mod archive;
pub mod arm64;
pub mod chunks;
pub mod cmdline;
pub mod context;
pub mod cv;
pub mod def;
pub mod driver;
pub mod fxhash;
pub mod gc;
pub mod i386;
pub mod icf;
pub mod implib;
pub mod input_files;
pub mod lto;
pub mod mingw;
pub mod msf;
pub mod passes;
pub mod pdb;
pub mod pe;
pub mod reader;
pub mod rsrc;
pub mod repro;
pub mod symbol;
pub mod x86_64;
