//! Target descriptions for PE/COFF.

pub use crate::arm64::Arm64;
pub use crate::i386::I386;
pub use crate::x86_64::X86_64;

pub trait Target: Copy + Default + Send + Sync + 'static {
    const NAME: &'static str;
    const MACHINE: u16;
    const IS_64: bool;
    const PAGE_SIZE: u64;
    const DEFAULT_IMAGE_BASE: u64;
    const DEFAULT_DLL_IMAGE_BASE: u64;
    const IMPORT_THUNK_SIZE: u32;
    const IMPORT_THUNK_RELOC_OFFSET: Option<u32>;
    const PDATA_ENTRY_SIZE: usize;
    const DELAY_THUNK_SIZE: u32;
    const DELAY_TAIL_MERGE_SIZE: u32;
    const DELAY_UNWIND: &'static [u8] = &[];
    const RANGE_THUNK_SIZE: u32;

    /// Returns byte slice width read/written for `reloc_type`.
    fn reloc_width(reloc_type: u16) -> usize;

    /// Returns `Some(IMAGE_REL_BASED_*)` if `reloc_type` requires a `.reloc` entry for non-absolute targets.
    fn base_reloc_type(reloc_type: u16) -> Option<u16>;

    /// Returns `true` for relocations that can target an ARM64 range-extension thunk when out of range.
    fn is_range_extensible_reloc(_reloc_type: u16) -> bool {
        false
    }

    /// Applies a single COFF relocation at `loc` (within the output section buffer).
    fn apply_reloc(
        reloc_type: u16,
        loc: &mut [u8],
        p_va: u64,
        s_va: u64,
        s_sec_va: u64,
        s_sec_idx: u16,
        image_base: u64,
    ) -> Result<(), String>;

    /// Writes a direct-call import thunk jumping through the IAT slot at `iat_va`.
    fn write_import_thunk(buf: &mut [u8], thunk_va: u64, iat_va: u64);

    /// Writes a per-import delay-load thunk loading `iat_va` and jumping to `tail_merge_va`.
    fn write_delay_thunk(buf: &mut [u8], thunk_va: u64, iat_va: u64, tail_merge_va: u64);

    /// Writes a per-DLL `__tailMerge` stub invoking `__delayLoadHelper2(desc_va, ...)`.
    fn write_delay_tail_merge(buf: &mut [u8], stub_va: u64, desc_va: u64, helper_va: u64);

    /// Writes a `RUNTIME_FUNCTION` entry covering one `__tailMerge` stub at `stub_rva`.
    fn write_delay_pdata(_buf: &mut [u8], _stub_rva: u32, _unwind_rva: u32) {}

    /// Returns optional base-reloc offsets (relative to thunk/stub start) for non-64-bit targets.
    fn delay_thunk_relocs(_thunk_rva: u32) -> &'static [u32] {
        &[]
    }

    fn delay_tail_merge_relocs(_stub_rva: u32) -> &'static [u32] {
        &[]
    }

    /// Writes an absolute branch range-extension thunk targeting `target_va`.
    fn write_range_thunk(_buf: &mut [u8], _thunk_va: u64, _target_va: u64) {}
}

/// Canonicalizes a `/MACHINE:` value or target name to mold's internal target name.
pub fn canonical_name(name: &str) -> Option<&'static str> {
    if name.eq_ignore_ascii_case("x64")
        || name.eq_ignore_ascii_case("amd64")
        || name.eq_ignore_ascii_case("x86_64")
    {
        Some("x86_64")
    } else if name.eq_ignore_ascii_case("arm64") || name.eq_ignore_ascii_case("aarch64") {
        Some("arm64")
    } else if name.eq_ignore_ascii_case("x86") || name.eq_ignore_ascii_case("i386") {
        Some("i386")
    } else {
        None
    }
}
