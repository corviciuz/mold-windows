//! PE/COFF file format structures and constants.

pub use mold_common::record::{
    FileRecord, record_from_bytes, records_from_bytes, records_from_bytes_mut,
};

#[inline]
pub fn read_record<R: FileRecord>(data: &[u8]) -> Option<&R> {
    (data.len() >= size_of::<R>()).then(|| record_from_bytes::<R>(&data[..size_of::<R>()]))
}

#[inline]
pub fn read_records<R: FileRecord>(data: &[u8], count: usize) -> Option<&[R]> {
    let bytes = count.checked_mul(size_of::<R>())?;
    data.get(..bytes).map(records_from_bytes::<R>)
}

macro_rules! le_integer {
    ($name:ident, $int:ty) => {
        #[repr(transparent)]
        #[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
        pub struct $name([u8; size_of::<$int>()]);

        impl $name {
            #[inline(always)]
            pub const fn new(value: $int) -> Self {
                Self(value.to_le_bytes())
            }

            #[inline(always)]
            pub const fn get(&self) -> $int {
                <$int>::from_le_bytes(self.0)
            }

            #[inline(always)]
            pub fn set(&mut self, value: $int) {
                self.0 = value.to_le_bytes();
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                self.get().fmt(f)
            }
        }

        // SAFETY: transparent wrapper around a byte array.
        unsafe impl FileRecord for $name {}
    };
}

le_integer!(U16, u16);
le_integer!(U32, u32);
le_integer!(U64, u64);
le_integer!(I16, i16);
le_integer!(I32, i32);

pub const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D; // "MZ"
pub const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
pub const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x10B;
pub const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x20B;

// Machine types
pub const IMAGE_FILE_MACHINE_UNKNOWN: u16 = 0x0;
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x14C;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

// File characteristics
pub const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;
pub const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
pub const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;
pub const IMAGE_FILE_32BIT_MACHINE: u16 = 0x0100;
pub const IMAGE_FILE_DLL: u16 = 0x2000;

// DLL characteristics
pub const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: u16 = 0x0020;
pub const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
pub const IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY: u16 = 0x0080;
pub const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
pub const IMAGE_DLLCHARACTERISTICS_APPCONTAINER: u16 = 0x1000;
pub const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;
pub const IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE: u16 = 0x8000;

// Guard flags (IMAGE_LOAD_CONFIG_DIRECTORY.GuardFlags)
pub const IMAGE_GUARD_CF_INSTRUMENTED: u32 = 0x0000_0100;
pub const IMAGE_GUARD_CFW_INSTRUMENTED: u32 = 0x0000_0200;
pub const IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT: u32 = 0x0000_0400;
pub const IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT: u32 = 0x0001_0000;
pub const IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT: u32 = 0x0040_0000;

// Debug types and ExDllCharacteristics
pub const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
pub const IMAGE_DEBUG_TYPE_REPRO: u32 = 16;
pub const IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;
pub const IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT: u32 = 0x0001;

// Subsystems
pub const IMAGE_SUBSYSTEM_UNKNOWN: u16 = 0;
pub const IMAGE_SUBSYSTEM_NATIVE: u16 = 1;
pub const IMAGE_SUBSYSTEM_WINDOWS_GUI: u16 = 2;
pub const IMAGE_SUBSYSTEM_WINDOWS_CUI: u16 = 3;
pub const IMAGE_SUBSYSTEM_POSIX_CUI: u16 = 7;
pub const IMAGE_SUBSYSTEM_EFI_APPLICATION: u16 = 10;
pub const IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: u16 = 11;
pub const IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER: u16 = 12;
pub const IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION: u16 = 16;

// Section characteristics
pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const IMAGE_SCN_LNK_INFO: u32 = 0x0000_0200;
pub const IMAGE_SCN_LNK_REMOVE: u32 = 0x0000_0800;
pub const IMAGE_SCN_LNK_COMDAT: u32 = 0x0000_1000;
pub const IMAGE_SCN_GPREL: u32 = 0x0000_8000;
pub const IMAGE_SCN_ALIGN_MASK: u32 = 0x00F0_0000;
pub const IMAGE_SCN_LNK_NRELOC_OVFL: u32 = 0x0100_0000;
pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const IMAGE_SCN_MEM_NOT_CACHED: u32 = 0x0400_0000;
pub const IMAGE_SCN_MEM_NOT_PAGED: u32 = 0x0800_0000;
pub const IMAGE_SCN_MEM_SHARED: u32 = 0x1000_0000;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

// Special section numbers
pub const IMAGE_SYM_UNDEFINED: i32 = 0;
pub const IMAGE_SYM_ABSOLUTE: i32 = -1;
pub const IMAGE_SYM_DEBUG: i32 = -2;
// Standard COFF reserves 0xFF00..=0xFFFF for special values (-256..-1); 1..=0xFEFF are unsigned section indices.
pub const IMAGE_SYM_SECTION_MAX: u16 = 0xFEFF;

// Symbol storage classes
pub const IMAGE_SYM_CLASS_EXTERNAL: u8 = 2;
pub const IMAGE_SYM_CLASS_STATIC: u8 = 3;
pub const IMAGE_SYM_CLASS_LABEL: u8 = 6;
pub const IMAGE_SYM_CLASS_FUNCTION: u8 = 101;
pub const IMAGE_SYM_CLASS_FILE: u8 = 103;
pub const IMAGE_SYM_CLASS_SECTION: u8 = 104;
pub const IMAGE_SYM_CLASS_WEAK_EXTERNAL: u8 = 105;

// COMDAT selection modes
pub const IMAGE_COMDAT_SELECT_NODUPLICATES: u8 = 1;
pub const IMAGE_COMDAT_SELECT_ANY: u8 = 2;
pub const IMAGE_COMDAT_SELECT_SAME_SIZE: u8 = 3;
pub const IMAGE_COMDAT_SELECT_EXACT_MATCH: u8 = 4;
pub const IMAGE_COMDAT_SELECT_ASSOCIATIVE: u8 = 5;
pub const IMAGE_COMDAT_SELECT_LARGEST: u8 = 6;

// Weak external search types
pub const IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY: u32 = 1;
pub const IMAGE_WEAK_EXTERN_SEARCH_LIBRARY: u32 = 2;
pub const IMAGE_WEAK_EXTERN_SEARCH_ALIAS: u32 = 3;
pub const IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY: u32 = 4;

// Import object types and name types
pub const IMPORT_CODE: u16 = 0;
pub const IMPORT_DATA: u16 = 1;
pub const IMPORT_CONST: u16 = 2;

pub const IMPORT_ORDINAL: u16 = 0;
pub const IMPORT_NAME: u16 = 1;
pub const IMPORT_NAME_NOPREFIX: u16 = 2;
pub const IMPORT_NAME_UNDECORATE: u16 = 3;
pub const IMPORT_NAME_EXPORTAS: u16 = 4;

// AMD64 relocation types
pub const IMAGE_REL_AMD64_ABSOLUTE: u16 = 0x0000;
pub const IMAGE_REL_AMD64_ADDR64: u16 = 0x0001;
pub const IMAGE_REL_AMD64_ADDR32: u16 = 0x0002;
pub const IMAGE_REL_AMD64_ADDR32NB: u16 = 0x0003;
pub const IMAGE_REL_AMD64_REL32: u16 = 0x0004;
pub const IMAGE_REL_AMD64_REL32_1: u16 = 0x0005;
pub const IMAGE_REL_AMD64_REL32_2: u16 = 0x0006;
pub const IMAGE_REL_AMD64_REL32_3: u16 = 0x0007;
pub const IMAGE_REL_AMD64_REL32_4: u16 = 0x0008;
pub const IMAGE_REL_AMD64_REL32_5: u16 = 0x0009;
pub const IMAGE_REL_AMD64_SECTION: u16 = 0x000A;
pub const IMAGE_REL_AMD64_SECREL: u16 = 0x000B;

// i386 relocation types
pub const IMAGE_REL_I386_ABSOLUTE: u16 = 0x0000;
pub const IMAGE_REL_I386_DIR32: u16 = 0x0006;
pub const IMAGE_REL_I386_DIR32NB: u16 = 0x0007;
pub const IMAGE_REL_I386_SECTION: u16 = 0x000A;
pub const IMAGE_REL_I386_SECREL: u16 = 0x000B;
pub const IMAGE_REL_I386_REL32: u16 = 0x0014;

// ARM64 relocation types
pub const IMAGE_REL_ARM64_ABSOLUTE: u16 = 0x0000;
pub const IMAGE_REL_ARM64_ADDR32: u16 = 0x0001;
pub const IMAGE_REL_ARM64_ADDR32NB: u16 = 0x0002;
pub const IMAGE_REL_ARM64_BRANCH26: u16 = 0x0003;
pub const IMAGE_REL_ARM64_PAGEBASE_REL21: u16 = 0x0004;
pub const IMAGE_REL_ARM64_REL21: u16 = 0x0005;
pub const IMAGE_REL_ARM64_PAGEOFFSET_12A: u16 = 0x0006;
pub const IMAGE_REL_ARM64_PAGEOFFSET_12L: u16 = 0x0007;
pub const IMAGE_REL_ARM64_SECREL: u16 = 0x0008;
pub const IMAGE_REL_ARM64_SECREL_LOW12A: u16 = 0x0009;
pub const IMAGE_REL_ARM64_SECREL_HIGH12A: u16 = 0x000A;
pub const IMAGE_REL_ARM64_SECREL_LOW12L: u16 = 0x000B;
pub const IMAGE_REL_ARM64_TOKEN: u16 = 0x000C;
pub const IMAGE_REL_ARM64_SECTION: u16 = 0x000D;
pub const IMAGE_REL_ARM64_ADDR64: u16 = 0x000E;
pub const IMAGE_REL_ARM64_BRANCH19: u16 = 0x000F;
pub const IMAGE_REL_ARM64_BRANCH14: u16 = 0x0010;
pub const IMAGE_REL_ARM64_REL32: u16 = 0x0011;

// Base relocation types
pub const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
pub const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
pub const IMAGE_REL_BASED_DIR64: u16 = 10;

// Data directory indices
pub const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
pub const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
pub const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
pub const IMAGE_DIRECTORY_ENTRY_EXCEPTION: usize = 3;
pub const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
pub const IMAGE_DIRECTORY_ENTRY_DEBUG: usize = 6;
pub const IMAGE_DIRECTORY_ENTRY_TLS: usize = 9;
pub const IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG: usize = 10;
pub const IMAGE_DIRECTORY_ENTRY_IAT: usize = 12;
pub const IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT: usize = 13;

/// BigObj ClassID `{D1BAA1C7-BAEE-4BA9-AF20-FAF66AA4DCB8}` in mixed-endian GUID bytes.
pub const BIGOBJ_UUID: [u8; 16] = [
    0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B,
    0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8,
];

/// MSVC `/GL` LTCG ClassID `{0CB3FE38-D9A5-4DAB-AC9B-D6B6222653C2}`.
pub const MSVC_LTCG_UUID: [u8; 16] = [
    0x38, 0xFE, 0xB3, 0x0C, 0xA5, 0xD9, 0xAB, 0x4D,
    0xAC, 0x9B, 0xD6, 0xB6, 0x22, 0x26, 0x53, 0xC2,
];

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DosHeader {
    pub e_magic: U16,
    pub e_cblp: U16,
    pub e_cp: U16,
    pub e_crlc: U16,
    pub e_cparhdr: U16,
    pub e_minalloc: U16,
    pub e_maxalloc: U16,
    pub e_ss: U16,
    pub e_sp: U16,
    pub e_csum: U16,
    pub e_ip: U16,
    pub e_cs: U16,
    pub e_lfarlc: U16,
    pub e_ovno: U16,
    pub e_res: [U16; 4],
    pub e_oemid: U16,
    pub e_oeminfo: U16,
    pub e_res2: [U16; 10],
    pub e_lfanew: U32,
}
unsafe impl FileRecord for DosHeader {}
const _: () = assert!(size_of::<DosHeader>() == 64);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CoffFileHeader {
    pub machine: U16,
    pub number_of_sections: U16,
    pub time_date_stamp: U32,
    pub pointer_to_symbol_table: U32,
    pub number_of_symbols: U32,
    pub size_of_optional_header: U16,
    pub characteristics: U16,
}
unsafe impl FileRecord for CoffFileHeader {}
const _: () = assert!(size_of::<CoffFileHeader>() == 20);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BigObjHeader {
    pub sig1: U16,
    pub sig2: U16,
    pub version: U16,
    pub machine: U16,
    pub time_date_stamp: U32,
    pub uuid: [u8; 16],
    pub unused: [U32; 4],
    pub number_of_sections: U32,
    pub pointer_to_symbol_table: U32,
    pub number_of_symbols: U32,
}
unsafe impl FileRecord for BigObjHeader {}
const _: () = assert!(size_of::<BigObjHeader>() == 56);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ImportObjectHeader {
    pub sig1: U16,
    pub sig2: U16,
    pub version: U16,
    pub machine: U16,
    pub time_date_stamp: U32,
    pub size_of_data: U32,
    pub ordinal_or_hint: U16,
    pub flags: U16,
}
unsafe impl FileRecord for ImportObjectHeader {}
const _: () = assert!(size_of::<ImportObjectHeader>() == 20);

impl ImportObjectHeader {
    #[inline]
    pub fn import_type(&self) -> u16 {
        self.flags.get() & 0b11
    }

    #[inline]
    pub fn name_type(&self) -> u16 {
        (self.flags.get() >> 2) & 0b111
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CoffSectionHeader {
    pub name: [u8; 8],
    pub virtual_size: U32,
    pub virtual_address: U32,
    pub size_of_raw_data: U32,
    pub pointer_to_raw_data: U32,
    pub pointer_to_relocations: U32,
    pub pointer_to_linenumbers: U32,
    pub number_of_relocations: U16,
    pub number_of_linenumbers: U16,
    pub characteristics: U32,
}
unsafe impl FileRecord for CoffSectionHeader {}
const _: () = assert!(size_of::<CoffSectionHeader>() == 40);

impl CoffSectionHeader {
    /// Returns the alignment in bytes encoded in `Characteristics`, defaulting to 1.
    pub fn alignment(&self) -> u32 {
        let shift = (self.characteristics.get() & IMAGE_SCN_ALIGN_MASK) >> 20;
        if shift == 0 { 1 } else { 1u32 << (shift - 1) }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CoffSym16 {
    pub name: [u8; 8],
    pub value: U32,
    pub section_number: U16,
    pub sym_type: U16,
    pub storage_class: u8,
    pub number_of_aux_symbols: u8,
}
unsafe impl FileRecord for CoffSym16 {}
const _: () = assert!(size_of::<CoffSym16>() == 18);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CoffSym32 {
    pub name: [u8; 8],
    pub value: U32,
    pub section_number: I32,
    pub sym_type: U16,
    pub storage_class: u8,
    pub number_of_aux_symbols: u8,
}
unsafe impl FileRecord for CoffSym32 {}
const _: () = assert!(size_of::<CoffSym32>() == 20);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AuxSectionDef {
    pub length: U32,
    pub number_of_relocations: U16,
    pub number_of_linenumbers: U16,
    pub check_sum: U32,
    pub number_low: U16,
    pub selection: u8,
    pub unused: u8,
    pub number_high: U16,
}
unsafe impl FileRecord for AuxSectionDef {}
const _: () = assert!(size_of::<AuxSectionDef>() == 18);

impl AuxSectionDef {
    #[inline]
    pub fn assoc_section(&self) -> u32 {
        u32::from(self.number_low.get()) | (u32::from(self.number_high.get()) << 16)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AuxWeakExternal {
    pub tag_index: U32,
    pub characteristics: U32,
    pub unused: [u8; 10],
}
unsafe impl FileRecord for AuxWeakExternal {}
const _: () = assert!(size_of::<AuxWeakExternal>() == 18);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CoffReloc {
    pub virtual_address: U32,
    pub symbol_table_index: U32,
    pub reloc_type: U16,
}
unsafe impl FileRecord for CoffReloc {}
const _: () = assert!(size_of::<CoffReloc>() == 10);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DataDirectory {
    pub virtual_address: U32,
    pub size: U32,
}
unsafe impl FileRecord for DataDirectory {}
const _: () = assert!(size_of::<DataDirectory>() == 8);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OptionalHeader64 {
    pub magic: U16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub size_of_code: U32,
    pub size_of_initialized_data: U32,
    pub size_of_uninitialized_data: U32,
    pub address_of_entry_point: U32,
    pub base_of_code: U32,
    pub image_base: U64,
    pub section_alignment: U32,
    pub file_alignment: U32,
    pub major_operating_system_version: U16,
    pub minor_operating_system_version: U16,
    pub major_image_version: U16,
    pub minor_image_version: U16,
    pub major_subsystem_version: U16,
    pub minor_subsystem_version: U16,
    pub win32_version_value: U32,
    pub size_of_image: U32,
    pub size_of_headers: U32,
    pub check_sum: U32,
    pub subsystem: U16,
    pub dll_characteristics: U16,
    pub size_of_stack_reserve: U64,
    pub size_of_stack_commit: U64,
    pub size_of_heap_reserve: U64,
    pub size_of_heap_commit: U64,
    pub loader_flags: U32,
    pub number_of_rva_and_sizes: U32,
    pub data_directories: [DataDirectory; 16],
}
unsafe impl FileRecord for OptionalHeader64 {}
const _: () = assert!(size_of::<OptionalHeader64>() == 240);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OptionalHeader32 {
    pub magic: U16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub size_of_code: U32,
    pub size_of_initialized_data: U32,
    pub size_of_uninitialized_data: U32,
    pub address_of_entry_point: U32,
    pub base_of_code: U32,
    pub base_of_data: U32,
    pub image_base: U32,
    pub section_alignment: U32,
    pub file_alignment: U32,
    pub major_operating_system_version: U16,
    pub minor_operating_system_version: U16,
    pub major_image_version: U16,
    pub minor_image_version: U16,
    pub major_subsystem_version: U16,
    pub minor_subsystem_version: U16,
    pub win32_version_value: U32,
    pub size_of_image: U32,
    pub size_of_headers: U32,
    pub check_sum: U32,
    pub subsystem: U16,
    pub dll_characteristics: U16,
    pub size_of_stack_reserve: U32,
    pub size_of_stack_commit: U32,
    pub size_of_heap_reserve: U32,
    pub size_of_heap_commit: U32,
    pub loader_flags: U32,
    pub number_of_rva_and_sizes: U32,
    pub data_directories: [DataDirectory; 16],
}
unsafe impl FileRecord for OptionalHeader32 {}
const _: () = assert!(size_of::<OptionalHeader32>() == 224);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ImportDescriptor {
    pub import_lookup_table_rva: U32,
    pub time_date_stamp: U32,
    pub forwarder_chain: U32,
    pub name_rva: U32,
    pub import_address_table_rva: U32,
}
unsafe impl FileRecord for ImportDescriptor {}
const _: () = assert!(size_of::<ImportDescriptor>() == 20);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ExportDirectory {
    pub export_flags: U32,
    pub time_date_stamp: U32,
    pub major_version: U16,
    pub minor_version: U16,
    pub name_rva: U32,
    pub ordinal_base: U32,
    pub address_table_entries: U32,
    pub number_of_name_pointers: U32,
    pub export_address_table_rva: U32,
    pub name_pointer_rva: U32,
    pub ordinal_table_rva: U32,
}
unsafe impl FileRecord for ExportDirectory {}
const _: () = assert!(size_of::<ExportDirectory>() == 40);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DelayLoadDescriptor {
    pub attributes: U32,
    pub name_rva: U32,
    pub module_handle_rva: U32,
    pub import_address_table_rva: U32,
    pub import_name_table_rva: U32,
    pub bound_delay_import_table_rva: U32,
    pub unload_delay_import_table_rva: U32,
    pub time_date_stamp: U32,
}
unsafe impl FileRecord for DelayLoadDescriptor {}
const _: () = assert!(size_of::<DelayLoadDescriptor>() == 32);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RuntimeFunction {
    pub begin_address: U32,
    pub end_address: U32,
    pub unwind_info_address: U32,
}
unsafe impl FileRecord for RuntimeFunction {}
const _: () = assert!(size_of::<RuntimeFunction>() == 12);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RuntimeFunctionArm64 {
    pub begin_address: U32,
    pub unwind_data: U32,
}
unsafe impl FileRecord for RuntimeFunctionArm64 {}
const _: () = assert!(size_of::<RuntimeFunctionArm64>() == 8);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ResourceDirectory {
    pub characteristics: U32,
    pub time_date_stamp: U32,
    pub major_version: U16,
    pub minor_version: U16,
    pub number_of_named_entries: U16,
    pub number_of_id_entries: U16,
}
unsafe impl FileRecord for ResourceDirectory {}
const _: () = assert!(size_of::<ResourceDirectory>() == 16);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ResourceDirectoryEntry {
    pub name_or_id: U32,
    pub offset_to_data_or_subdir: U32,
}
unsafe impl FileRecord for ResourceDirectoryEntry {}
const _: () = assert!(size_of::<ResourceDirectoryEntry>() == 8);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ResourceDataEntry {
    pub data_rva: U32,
    pub size: U32,
    pub code_page: U32,
    pub reserved: U32,
}
unsafe impl FileRecord for ResourceDataEntry {}
const _: () = assert!(size_of::<ResourceDataEntry>() == 16);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DebugDirectoryEntry {
    pub characteristics: U32,
    pub time_date_stamp: U32,
    pub major_version: U16,
    pub minor_version: U16,
    pub debug_type: U32,
    pub size_of_data: U32,
    pub address_of_raw_data: U32,
    pub pointer_to_raw_data: U32,
}
unsafe impl FileRecord for DebugDirectoryEntry {}
const _: () = assert!(size_of::<DebugDirectoryEntry>() == 28);
