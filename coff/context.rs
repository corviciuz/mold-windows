//! Linker context for PE/COFF.

use std::collections::HashMap;
use std::marker::PhantomData;
use std::path::PathBuf;

use mold_common::perf::{Timer, Timers};

use crate::arch::Target;
use crate::archive::ArchiveFile;
use crate::cmdline::ParsedArgs;
use crate::input_files::{ImportMember, ObjectFile, RelocTarget};
use crate::rsrc::ResourceEntry;
use crate::symbol::{SymbolId, SymbolTable};

#[derive(Debug)]
pub struct OutputSection {
    pub name: Vec<u8>,
    /// Offset into `Context::coff_strtab` if `name.len() > 8` (`0` otherwise).
    pub name_off: u32,
    pub characteristics: u32,
    pub rva: u32,
    pub vsize: u32,
    pub file_off: u32,
    pub raw_size: u32,
    /// `(obj_idx, sec_idx)` members in emitted order.
    pub members: Vec<(u32, u32)>,
    /// Offset and size of synthetic import thunks appended to `.text`.
    pub thunk_offset: u32,
    pub thunk_size: u32,
    /// Zero-initialized tail bytes appended to `.data` (`.bss` and COMMON symbols).
    pub bss_size: u32,
    pub bss_offset: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportTableKind {
    Descriptor(&'static [u8]),
    NullDescriptor,
    NullThunk(&'static [u8]),
}

#[derive(Default)]
pub struct IdataLayout {
    pub sec_idx: Option<usize>,
    pub has_classic: bool,
    pub has_classic_terminator: bool,
    pub bytes: Vec<u8>,
    pub short_idt_off: u32,
    pub short_idt_bytes: Vec<u8>,
    pub short_tail_off: u32,
    pub classic_idt_bytes_len: u32,
    pub classic_iat_off: u32,
    pub classic_iat_len: u32,
    pub idt_rva: u32,
    pub idt_size: u32,
    pub iat_rva: u32,
    pub iat_size: u32,
    pub table_syms: Vec<(SymbolId, ImportTableKind)>,
    pub table_sym_rvas: Vec<(SymbolId, u32)>,
}

#[derive(Default)]
pub struct RelocLayout {
    pub sec_idx: Option<usize>,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub struct PseudoRelocEntry {
    pub imp_sym_id: SymbolId,
    pub target_obj: u32,
    pub target_sec: u32,
    pub reloc_off: u32,
    pub bits: u32,
}

#[derive(Default)]
pub struct MinGwLayout {
    pub rdata_sec_idx: Option<usize>,
    pub ctor_header_off: Option<u32>,
    pub dtor_header_off: Option<u32>,
    pub pseudo_relocs: Vec<PseudoRelocEntry>,
    pub pseudo_off: u32,
    pub pseudo_bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ResolvedExport {
    pub name: String,
    pub import_symbol: Option<String>,
    pub undecorate: bool,
    pub sym_id: Option<SymbolId>,
    pub forward_to: Option<String>,
    pub ordinal: u16,
    pub noname: bool,
    pub data: bool,
    pub private: bool,
}

#[derive(Default)]
pub struct EdataLayout {
    pub sec_idx: Option<usize>,
    pub bytes: Vec<u8>,
}

#[derive(Default)]
pub struct RsrcLayout {
    pub sec_idx: Option<usize>,
    pub bytes: Vec<u8>,
    pub rva: u32,
    pub size: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct GuardTarget {
    pub obj_idx: u32,
    pub target: RelocTarget,
}

#[derive(Default)]
pub struct GuardLayout {
    pub fids: Vec<GuardTarget>,
    pub longjmp: Vec<GuardTarget>,
    pub iat: Vec<GuardTarget>,
    pub ehcont: Vec<GuardTarget>,
    pub safeseh: Vec<GuardTarget>,
    pub fids_rva: u32,
    pub longjmp_rva: u32,
    pub iat_rva: u32,
    pub ehcont_rva: u32,
    pub safeseh_rva: u32,
    pub rdata_off: u32,
    pub rdata_bytes: Vec<u8>,
}

#[derive(Default)]
pub struct RangeIsland {
    pub after_member_count: usize,
    pub offset: u32,
    pub entries: Vec<(u32, GuardTarget)>, // (thunk_rva, target)
}

#[derive(Default)]
pub struct DebugLayout {
    pub dir_off: u32,
    pub dir_rva: u32,
    pub dir_size: u32,
    pub bytes: Vec<u8>,
    pub pdb_guid: [u8; 16],
    pub pdb_age: u32,
    pub rsds_path: Vec<u8>,
}

#[derive(Default)]
pub struct DelayDllLayout {
    pub dll_name: Vec<u8>,
    pub import_indices: Vec<usize>,
    pub desc_rva: u32,
    pub module_handle_off: u32,
    pub iat_off: u32,
    pub int_off: u32,
    pub tail_merge_rva: u32,
}

#[derive(Default)]
pub struct DelayLayout {
    pub rdata_off: u32,
    pub rdata_size: u32,
    pub rdata_bytes: Vec<u8>,
    pub data_off: u32,
    pub data_size: u32,
    pub text_off: u32,
    pub text_size: u32,
    pub unwind_off: u32,
    pub pdata_off: u32,
    pub helper_sym_id: Option<SymbolId>,
    pub dlls: Vec<DelayDllLayout>,
}

pub struct Context<E: Target> {
    pub args: ParsedArgs,
    pub objs: Vec<ObjectFile>,
    pub lto_modules: Vec<crate::lto::LtoModule>,
    pub lto_plugin: Option<crate::lto::LtoPlugin>,
    pub imports: Vec<ImportMember>,
    pub archives: Vec<ArchiveFile>,
    pub symbols: SymbolTable,
    pub forced_roots: Vec<SymbolId>,
    pub output_sections: Vec<OutputSection>,
    pub exports: Vec<ResolvedExport>,
    pub resources: Vec<ResourceEntry>,
    pub idata: IdataLayout,
    pub edata: EdataLayout,
    pub rsrc: RsrcLayout,
    pub delay: DelayLayout,
    pub local_imports: Vec<(SymbolId, SymbolId)>,
    pub local_imports_rdata_off: u32,
    pub guard: GuardLayout,
    pub debug: DebugLayout,
    pub reloc: RelocLayout,
    pub mingw: MinGwLayout,
    pub coff_strtab: Vec<u8>,
    pub range_islands: Vec<RangeIsland>,
    pub range_thunk_map: HashMap<(u32, u32, u32), u32>,
    pub image_base: u64,
    pub entry_sym: Option<SymbolId>,
    pub entry_rva: u32,
    pub base_of_code: u32,
    pub size_of_code: u32,
    pub size_of_initialized_data: u32,
    pub size_of_uninitialized_data: u32,
    pub size_of_headers: u32,
    pub size_of_image: u32,
    pub load_config_rva: u32,
    pub load_config_size: u32,
    pub tls_rva: u32,
    pub tls_size: u32,
    pub tls_align: u32,
    pub exception_rva: u32,
    pub exception_size: u32,
    pub exception_sec_idx: Option<usize>,
    pub exception_sec_off: u32,
    pub timers: Timers,
    _marker: PhantomData<E>,
}

impl<E: Target> Context<E> {
    pub fn new(args: ParsedArgs) -> Self {
        let image_base = args.image_base.unwrap_or(E::DEFAULT_IMAGE_BASE);
        let timers = if args.verbose { Timers::new() } else { Timers::disabled() };
        Self {
            args,
            objs: Vec::new(),
            lto_modules: Vec::new(),
            lto_plugin: None,
            imports: Vec::new(),
            archives: Vec::new(),
            symbols: SymbolTable::default(),
            forced_roots: Vec::new(),
            output_sections: Vec::new(),
            exports: Vec::new(),
            resources: Vec::new(),
            idata: IdataLayout::default(),
            edata: EdataLayout::default(),
            rsrc: RsrcLayout::default(),
            delay: DelayLayout::default(),
            local_imports: Vec::new(),
            local_imports_rdata_off: 0,
            guard: GuardLayout::default(),
            debug: DebugLayout::default(),
            reloc: RelocLayout::default(),
            mingw: MinGwLayout::default(),
            coff_strtab: Vec::new(),
            range_islands: Vec::new(),
            range_thunk_map: HashMap::new(),
            image_base,
            entry_sym: None,
            entry_rva: 0,
            base_of_code: 0,
            size_of_code: 0,
            size_of_initialized_data: 0,
            size_of_uninitialized_data: 0,
            size_of_headers: 0,
            size_of_image: 0,
            load_config_rva: 0,
            load_config_size: 0,
            tls_rva: 0,
            tls_size: 0,
            tls_align: 1,
            exception_rva: 0,
            exception_size: 0,
            exception_sec_idx: None,
            exception_sec_off: 0,
            timers,
            _marker: PhantomData,
        }
    }

    pub fn wants_pdb(&self) -> bool {
        !self.args.strip_debug && self.args.debug_info
    }

    pub fn timer(&self, name: &str) -> Timer {
        self.timers.start(name)
    }

    pub fn resolved_output_path(&self) -> PathBuf {
        if let Some(out) = &self.args.output {
            return out.clone();
        }
        let stem = self
            .args
            .inputs
            .first()
            .and_then(|p| p.file_stem())
            .unwrap_or_else(|| std::ffi::OsStr::new("a"));
        let mut name = stem.to_os_string();
        name.push(if self.args.dll { ".dll" } else { ".exe" });
        PathBuf::from(name)
    }
}
