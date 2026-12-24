//! PE/COFF input files: COFF objects, BigObj objects, and short import libraries.

use std::path::PathBuf;

use mold_common::bytes::{cstr_at, split_once};
use mold_common::endian::read_ul32;
use mold_common::fatal;

use crate::pe::*;
use crate::symbol::SymbolId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Archive,
    CoffObj,
    BigObj,
    ImportObj,
    Res,
    MsvcGlLtcg,
    LlvmBitcode,
    Unknown,
}

#[inline]
pub fn is_llvm_bitcode(data: &[u8]) -> bool {
    data.starts_with(b"BC\xc0\xde") || data.starts_with(&[0xDE, 0xC0, 0x17, 0x0B])
}

pub fn identify_file(data: &[u8]) -> FileKind {
    if data.starts_with(b"!<arch>\n") || data.starts_with(b"!<thin>\n") {
        return FileKind::Archive;
    }
    if data.starts_with(&crate::rsrc::RES_MAGIC_PREFIX) {
        return FileKind::Res;
    }
    if is_llvm_bitcode(data) {
        return FileKind::LlvmBitcode;
    }
    if data.len() >= 20 {
        let sig1 = u16::from_le_bytes([data[0], data[1]]);
        let sig2 = u16::from_le_bytes([data[2], data[3]]);
        if sig1 == IMAGE_FILE_MACHINE_UNKNOWN && sig2 == 0xFFFF {
            let version = u16::from_le_bytes([data[4], data[5]]);
            if version == 0 {
                return FileKind::ImportObj;
            }
            if data.len() >= 28 {
                let uuid = &data[12..28];
                if uuid == MSVC_LTCG_UUID {
                    return FileKind::MsvcGlLtcg;
                }
                if uuid == BIGOBJ_UUID && version >= 2 {
                    return FileKind::BigObj;
                }
            }
        }
    }
    if data.len() >= size_of::<CoffFileHeader>() {
        return FileKind::CoffObj;
    }
    if data.len() >= 2 {
        let machine = u16::from_le_bytes([data[0], data[1]]);
        if matches!(
            machine,
            IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_I386 | IMAGE_FILE_MACHINE_ARM64
        ) {
            return FileKind::CoffObj;
        }
    }
    FileKind::Unknown
}

#[derive(Clone, Copy, Debug)]
pub enum RelocTarget {
    None,
    Section { sec_idx: u32, value: u64 },
    Absolute(u64),
    Global(SymbolId),
}

#[derive(Debug)]
pub struct InputSection {
    pub name: &'static [u8],
    pub base_name: &'static [u8],
    pub suffix: &'static [u8],
    pub characteristics: u32,
    pub align: u32,
    pub raw_size: u32,
    pub data: &'static [u8],
    pub relocs: &'static [CoffReloc],
    pub comdat_selection: u8,
    pub comdat_assoc_sec: Option<u32>,
    pub comdat_leader_sym: Option<u32>,
    pub live: bool,
    pub addrsig: bool,
    pub folded_into: Option<(u32, u32)>,
    pub out_sec_idx: u32,
    pub out_offset: u64,
}

impl InputSection {
    pub fn is_bss(&self) -> bool {
        (self.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) != 0 && self.data.is_empty()
    }
}

#[derive(Clone, Debug)]
pub struct ParsedObjSymbol {
    pub sym_idx: u32,
    pub name: &'static [u8],
    pub value: u32,
    pub sec_num: i32,
    pub storage_class: u8,
    pub weak_tag_index: Option<u32>,
    pub weak_characteristics: u32,
}

#[derive(Debug)]
pub struct ObjectFile {
    pub name: PathBuf,
    pub sections: Vec<InputSection>,
    pub drectve: &'static [u8],
    pub ext_symbols: Vec<ParsedObjSymbol>,
    /// Maps raw COFF symbol-table index -> relocation target (Section / Absolute / Global).
    pub reloc_targets: Vec<RelocTarget>,
    pub num_raw_syms: usize,
    pub guard_fids: Vec<u32>,
    pub guard_longjmp: Vec<u32>,
    pub guard_iat: Vec<u32>,
    pub guard_ehcont: Vec<u32>,
    pub sxdata: Vec<u32>,
    pub feat_00: Option<u32>,
    pub has_addrsig: bool,
    pub addrsig_syms: Vec<u32>,
    pub llvm_lto_bitcode: Option<&'static [u8]>,
    pub is_archive_member: bool,
}

#[derive(Debug)]
pub struct ImportMember {
    pub name: PathBuf,
    pub symbol_name: &'static [u8],
    pub imp_name: &'static [u8],
    pub dll_name: &'static [u8],
    pub import_name: &'static [u8],
    pub import_type: u16,
    pub name_type: u16,
    pub ordinal_or_hint: u16,
    pub sym_id: Option<SymbolId>,
    pub imp_sym_id: SymbolId,
    pub iat_rva: u32,
    pub thunk_rva: u32,
    pub needs_thunk: bool,
    pub is_delay: bool,
}

pub fn parse_import_object(
    name: PathBuf,
    data: &'static [u8],
    expected_machine: u16,
) -> ImportMember {
    let hdr = read_record::<ImportObjectHeader>(data)
        .unwrap_or_else(|| fatal!("{}: truncated import object", name.display()));
    let machine = hdr.machine.get();
    if machine != IMAGE_FILE_MACHINE_UNKNOWN && machine != expected_machine {
        fatal!(
            "{}: import object machine 0x{machine:04x} does not match target 0x{expected_machine:04x}",
            name.display()
        );
    }

    let rest = &data[size_of::<ImportObjectHeader>()..];
    let symbol_name = cstr_at(rest, 0);
    let dll_offset = symbol_name.len() + 1;
    let dll_name = cstr_at(rest, dll_offset);
    if symbol_name.is_empty() || dll_name.is_empty() {
        fatal!("{}: malformed import object strings", name.display());
    }

    let mut imp_vec = Vec::with_capacity(6 + symbol_name.len());
    imp_vec.extend_from_slice(b"__imp_");
    imp_vec.extend_from_slice(symbol_name);
    let imp_name: &'static [u8] = Vec::leak(imp_vec);

    let name_type = hdr.name_type();
    let import_name = match name_type {
        IMPORT_NAME_NOPREFIX => strip_import_prefix(symbol_name),
        IMPORT_NAME_UNDECORATE => {
            let s = strip_import_prefix(symbol_name);
            let end = s.iter().position(|&b| b == b'@').unwrap_or(s.len());
            &s[..end]
        }
        IMPORT_NAME_EXPORTAS => {
            let exp_offset = dll_offset + dll_name.len() + 1;
            let exp_name = cstr_at(rest, exp_offset);
            if exp_name.is_empty() {
                fatal!("{}: malformed IMPORT_NAME_EXPORTAS string", name.display());
            }
            exp_name
        }
        _ => symbol_name,
    };

    ImportMember {
        name,
        symbol_name,
        imp_name,
        dll_name,
        import_name,
        import_type: hdr.import_type(),
        name_type,
        ordinal_or_hint: hdr.ordinal_or_hint.get(),
        sym_id: None,
        imp_sym_id: 0,
        iat_rva: 0,
        thunk_rva: 0,
        needs_thunk: false,
        is_delay: false,
    }
}

fn strip_import_prefix(s: &[u8]) -> &[u8] {
    s.strip_prefix(b"?")
        .or_else(|| s.strip_prefix(b"@"))
        .or_else(|| s.strip_prefix(b"_"))
        .unwrap_or(s)
}

fn coff_sym_name(raw_name: &'static [u8], strtab: &'static [u8]) -> &'static [u8] {
    if raw_name[0..4] == [0, 0, 0, 0] {
        let offset = u32::from_le_bytes([raw_name[4], raw_name[5], raw_name[6], raw_name[7]]) as usize;
        return cstr_at(strtab, offset);
    }
    let name8 = &raw_name[..8];
    let end = name8.iter().position(|&b| b == 0).unwrap_or(8);
    &name8[..end]
}

/// Decodes a COFF big-endian base64 string-table offset used after `//` when
/// the offset exceeds 7 decimal digits (`>= 10_000_000`).
fn decode_coff_base64(s: &[u8]) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut val: usize = 0;
    for &b in s {
        let digit = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        val = val.checked_mul(64)?.checked_add(usize::from(digit))?;
    }
    Some(val)
}

fn section_name(raw_name: &'static [u8; 8], strtab: &'static [u8]) -> Result<&'static [u8], usize> {
    let end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
    let s = &raw_name[..end];
    if let Some(rest) = s.strip_prefix(b"/") {
        let off = if let Some(b64) = rest.strip_prefix(b"/") {
            decode_coff_base64(b64)
        } else {
            std::str::from_utf8(rest).ok().and_then(|v| v.parse::<usize>().ok())
        };
        let Some(off) = off.filter(|&o| o >= 4 && o < strtab.len()) else {
            return Err(off.unwrap_or(0));
        };
        return Ok(cstr_at(strtab, off));
    }
    Ok(s)
}

fn is_discarded_metadata_section(name: &[u8], characteristics: u32) -> bool {
    if (characteristics & IMAGE_SCN_LNK_REMOVE) != 0 {
        return true;
    }
    name == b".drectve"
        || name.starts_with(b".debug$")
        || name == b".chks64"
        || name == b".sxdata"
        || name == b".gfids$y"
        || name == b".gljmp$y"
        || name == b".giats$y"
        || name == b".gehcont$y"
        || name == b".llvm_addrsig"
}

pub fn parse_object(name: PathBuf, data: &'static [u8], expected_machine: u16, is_bigobj: bool) -> ObjectFile {
    let (machine, num_sections, symtab_off, num_syms, sec_table_off, sym_size) = if is_bigobj {
        let hdr = read_record::<BigObjHeader>(data)
            .unwrap_or_else(|| fatal!("{}: truncated BigObj header", name.display()));
        (
            hdr.machine.get(),
            hdr.number_of_sections.get() as usize,
            hdr.pointer_to_symbol_table.get() as usize,
            hdr.number_of_symbols.get() as usize,
            size_of::<BigObjHeader>(),
            size_of::<CoffSym32>(),
        )
    } else {
        let hdr = read_record::<CoffFileHeader>(data)
            .unwrap_or_else(|| fatal!("{}: truncated COFF header", name.display()));
        let sec_off = size_of::<CoffFileHeader>() + hdr.size_of_optional_header.get() as usize;
        (
            hdr.machine.get(),
            hdr.number_of_sections.get() as usize,
            hdr.pointer_to_symbol_table.get() as usize,
            hdr.number_of_symbols.get() as usize,
            sec_off,
            size_of::<CoffSym16>(),
        )
    };

    if machine != IMAGE_FILE_MACHINE_UNKNOWN && machine != expected_machine {
        fatal!(
            "{}: incompatible machine type 0x{machine:04x}, expected 0x{expected_machine:04x}",
            name.display()
        );
    }

    let sec_bytes = data
        .get(sec_table_off..)
        .unwrap_or_else(|| fatal!("{}: truncated section headers", name.display()));
    let sec_hdrs = read_records::<CoffSectionHeader>(sec_bytes, num_sections)
        .unwrap_or_else(|| fatal!("{}: truncated section table", name.display()));

    let strtab: &'static [u8] = if symtab_off != 0 && num_syms > 0 {
        let strtab_off = symtab_off
            .checked_add(num_syms.saturating_mul(sym_size))
            .unwrap_or_else(|| fatal!("{}: symbol table offset overflow", name.display()));
        let rest = data.get(strtab_off..).unwrap_or(&[]);
        if rest.len() >= 4 {
            let sz = read_ul32(rest) as usize;
            rest.get(..sz.min(rest.len())).unwrap_or(rest)
        } else {
            &[]
        }
    } else {
        &[]
    };

    let mut sections = Vec::with_capacity(num_sections);
    let mut drectve: &'static [u8] = &[];
    let mut guard_fids = Vec::new();
    let mut guard_longjmp = Vec::new();
    let mut guard_iat = Vec::new();
    let mut guard_ehcont = Vec::new();
    let mut sxdata = Vec::new();
    let mut feat_00: Option<u32> = None;
    let mut has_addrsig = false;
    let mut addrsig_syms = Vec::new();
    let mut llvm_lto_bitcode: Option<&'static [u8]> = None;

    let push_sym_indices = |dst: &mut Vec<u32>, bytes: &[u8]| {
        for chunk in bytes.chunks_exact(4) {
            dst.push(read_ul32(chunk));
        }
    };

    for sh in sec_hdrs {
        let sec_name = section_name(&sh.name, strtab).unwrap_or_else(|off| {
            fatal!(
                "{}: invalid section name string-table reference '{}' (offset {off}, strtab len {})",
                name.display(),
                String::from_utf8_lossy(&sh.name),
                strtab.len()
            )
        });
        let chars = sh.characteristics.get();
        let raw_size = sh.size_of_raw_data.get();
        let raw_ptr = sh.pointer_to_raw_data.get() as usize;
        let sec_data: &'static [u8] = if raw_size == 0
            || (raw_ptr == 0 && (chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA) != 0)
        {
            &[]
        } else if raw_ptr == 0 {
            fatal!("{}: missing COFF section data", name.display());
        } else {
            data.get(raw_ptr..raw_ptr.saturating_add(raw_size as usize))
                .unwrap_or_else(|| {
                    fatal!(
                        "{}: section '{}' raw data out of bounds",
                        name.display(),
                        String::from_utf8_lossy(sec_name)
                    )
                })
        };

        if sec_name == b".drectve" && (chars & IMAGE_SCN_LNK_INFO) != 0 {
            drectve = sec_data;
        } else if sec_name == b".gfids$y" {
            push_sym_indices(&mut guard_fids, sec_data);
        } else if sec_name == b".gljmp$y" {
            push_sym_indices(&mut guard_longjmp, sec_data);
        } else if sec_name == b".giats$y" {
            push_sym_indices(&mut guard_iat, sec_data);
        } else if sec_name == b".gehcont$y" {
            push_sym_indices(&mut guard_ehcont, sec_data);
        } else if sec_name == b".sxdata" {
            push_sym_indices(&mut sxdata, sec_data);
        } else if sec_name == b".llvm_addrsig" {
            has_addrsig = true;
            let mut cur = sec_data;
            while !cur.is_empty() {
                addrsig_syms.push(mold_common::leb128::read_uleb(&mut cur) as u32);
            }
        } else if sec_name == b".llvm.lto" && is_llvm_bitcode(sec_data) {
            llvm_lto_bitcode = Some(sec_data);
        }

        let relocs: &'static [CoffReloc] = {
            let rel_ptr = sh.pointer_to_relocations.get() as usize;
            let nrel = sh.number_of_relocations.get() as usize;
            if nrel == 0 && (chars & IMAGE_SCN_LNK_NRELOC_OVFL) == 0 {
                &[]
            } else if rel_ptr == 0 {
                fatal!("{}: missing COFF relocation table", name.display());
            } else if (chars & IMAGE_SCN_LNK_NRELOC_OVFL) != 0 && nrel == 0xFFFF {
                let rel_slice = data
                    .get(rel_ptr..)
                    .unwrap_or_else(|| fatal!("{}: truncated overflow relocation", name.display()));
                let first = read_record::<CoffReloc>(rel_slice)
                    .unwrap_or_else(|| fatal!("{}: truncated overflow relocation", name.display()));
                let total = first.virtual_address.get() as usize;
                if total == 0 {
                    fatal!("{}: invalid overflow relocation count 0", name.display());
                }
                let all = read_records::<CoffReloc>(rel_slice, total)
                    .unwrap_or_else(|| fatal!("{}: truncated relocations", name.display()));
                &all[1..]
            } else {
                read_records::<CoffReloc>(data.get(rel_ptr..).unwrap_or(&[]), nrel)
                    .unwrap_or_else(|| fatal!("{}: truncated relocations", name.display()))
            }
        };

        let (base_name, suffix) = split_once(sec_name, b'$').unwrap_or((sec_name, &[]));
        let discarded = is_discarded_metadata_section(sec_name, chars);
        sections.push(InputSection {
            name: sec_name,
            base_name,
            suffix,
            characteristics: chars,
            align: sh.alignment(),
            raw_size,
            data: sec_data,
            relocs,
            comdat_selection: 0,
            comdat_assoc_sec: None,
            comdat_leader_sym: None,
            live: !discarded,
            addrsig: false,
            folded_into: None,
            out_sec_idx: 0,
            out_offset: 0,
        });
    }

    let mut ext_symbols = Vec::new();
    let mut reloc_targets = vec![RelocTarget::None; num_syms];
    if num_syms > 0 && symtab_off == 0 {
        fatal!("{}: truncated symbol table", name.display());
    }
    let symtab_bytes = if symtab_off != 0 && num_syms > 0 {
        let symtab_end = symtab_off
            .checked_add(
                num_syms
                    .checked_mul(sym_size)
                    .unwrap_or_else(|| fatal!("{}: symbol table size overflow", name.display())),
            )
            .unwrap_or_else(|| fatal!("{}: symbol table offset overflow", name.display()));
        data.get(symtab_off..symtab_end)
            .unwrap_or_else(|| fatal!("{}: truncated symbol table", name.display()))
    } else {
        &[]
    };

    let mut i = 0usize;
    let mut pending_comdat_sec: Option<usize> = None;
    while i < num_syms {
        let entry = &symtab_bytes[i * sym_size..(i + 1) * sym_size];
        let (value, sec_num, storage_class, naux) = if is_bigobj {
            let s = record_from_bytes::<CoffSym32>(entry);
            (s.value.get(), s.section_number.get(), s.storage_class, s.number_of_aux_symbols as usize)
        } else {
            let s = record_from_bytes::<CoffSym16>(entry);
            let raw = s.section_number.get();
            let sec = if raw > IMAGE_SYM_SECTION_MAX { i32::from(raw as i16) } else { i32::from(raw) };
            (s.value.get(), sec, s.storage_class, s.number_of_aux_symbols as usize)
        };
        let sym_name = coff_sym_name(entry, strtab);

        if storage_class == IMAGE_SYM_CLASS_STATIC && sec_num > 0 && value == 0 && naux >= 1 {
            let aux_off = (i + 1) * sym_size;
            if let Some(aux) = symtab_bytes.get(aux_off..).and_then(read_record::<AuxSectionDef>) {
                let sec_idx = (sec_num - 1) as usize;
                if let Some(sec) = sections.get_mut(sec_idx)
                    && (sec.characteristics & IMAGE_SCN_LNK_COMDAT) != 0
                {
                    sec.comdat_selection = aux.selection;
                    if aux.selection == IMAGE_COMDAT_SELECT_ASSOCIATIVE {
                        let assoc = if is_bigobj {
                            aux.assoc_section()
                        } else {
                            u32::from(aux.number_low.get())
                        };
                        sec.comdat_assoc_sec = assoc.checked_sub(1);
                    } else {
                        pending_comdat_sec = Some(sec_idx);
                    }
                }
            }
        } else if let Some(csec_idx) = pending_comdat_sec
            && sec_num == (csec_idx as i32 + 1)
            && matches!(storage_class, IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_STATIC)
        {
            sections[csec_idx].comdat_leader_sym = Some(i as u32);
            pending_comdat_sec = None;
        } else if storage_class != IMAGE_SYM_CLASS_STATIC {
            pending_comdat_sec = None;
        }

        if sec_num > 0 {
            let sec_idx = (sec_num - 1) as u32;
            if (sec_idx as usize) >= sections.len() {
                fatal!("{}: symbol '{}' references out-of-range section {sec_num}", name.display(), String::from_utf8_lossy(sym_name));
            }
            reloc_targets[i] = RelocTarget::Section { sec_idx, value: u64::from(value) };
        } else if sec_num == IMAGE_SYM_ABSOLUTE {
            reloc_targets[i] = RelocTarget::Absolute(u64::from(value));
            if sym_name == b"@feat.00" {
                feat_00 = Some(value);
            }
        }

        if storage_class == IMAGE_SYM_CLASS_EXTERNAL || storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL {
            let (weak_tag_index, weak_characteristics) = if storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL && naux >= 1 {
                let aux_off = (i + 1) * sym_size;
                let aux = symtab_bytes
                    .get(aux_off..)
                    .and_then(read_record::<AuxWeakExternal>)
                    .unwrap_or_else(|| fatal!("{}: truncated weak external aux symbol", name.display()));
                (Some(aux.tag_index.get()), aux.characteristics.get())
            } else {
                (None, 0)
            };

            ext_symbols.push(ParsedObjSymbol {
                sym_idx: i as u32,
                name: sym_name,
                value,
                sec_num,
                storage_class,
                weak_tag_index,
                weak_characteristics,
            });
        }

        i += 1 + naux;
    }

    ObjectFile {
        name,
        sections,
        drectve,
        ext_symbols,
        reloc_targets,
        num_raw_syms: num_syms,
        guard_fids,
        guard_longjmp,
        guard_iat,
        guard_ehcont,
        sxdata,
        feat_00,
        has_addrsig,
        addrsig_syms,
        llvm_lto_bitcode,
        is_archive_member: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_coff16_unsigned_section_indices_above_32767() {
        const NUM_SECTIONS: usize = 43_363;
        const SYM_COUNT: usize = 4;
        let sec_table_off = size_of::<CoffFileHeader>();
        let symtab_off = sec_table_off + NUM_SECTIONS * size_of::<CoffSectionHeader>();
        let strtab_off = symtab_off + SYM_COUNT * size_of::<CoffSym16>();
        let mut buf = vec![0u8; strtab_off + 4];

        // CoffFileHeader
        buf[0..2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        buf[2..4].copy_from_slice(&(NUM_SECTIONS as u16).to_le_bytes());
        buf[8..12].copy_from_slice(&(symtab_off as u32).to_le_bytes());
        buf[12..16].copy_from_slice(&(SYM_COUNT as u32).to_le_bytes());

        // Target section at 1-based index 43_363 (0xA963 > i16::MAX)
        let target_sec_off = sec_table_off + (NUM_SECTIONS - 1) * size_of::<CoffSectionHeader>();
        buf[target_sec_off..target_sec_off + 6].copy_from_slice(b".rdata");
        buf[target_sec_off + 36..target_sec_off + 40].copy_from_slice(&IMAGE_SCN_LNK_COMDAT.to_le_bytes());

        // Sym 0: STATIC section symbol with AuxSectionDef for section 43_363
        let s0 = symtab_off;
        buf[s0..s0 + 6].copy_from_slice(b".rdata");
        buf[s0 + 12..s0 + 14].copy_from_slice(&(NUM_SECTIONS as u16).to_le_bytes());
        buf[s0 + 16] = IMAGE_SYM_CLASS_STATIC;
        buf[s0 + 17] = 1;

        // Sym 1: AuxSectionDef (selection = ANY)
        let s1 = symtab_off + size_of::<CoffSym16>();
        buf[s1 + 14] = IMAGE_COMDAT_SELECT_ANY;

        // Sym 2: EXTERNAL COMDAT leader in section 43_363
        let s2 = symtab_off + 2 * size_of::<CoffSym16>();
        buf[s2..s2 + 6].copy_from_slice(b"refsym");
        buf[s2 + 8..s2 + 12].copy_from_slice(&8u32.to_le_bytes());
        buf[s2 + 12..s2 + 14].copy_from_slice(&(NUM_SECTIONS as u16).to_le_bytes());
        buf[s2 + 16] = IMAGE_SYM_CLASS_EXTERNAL;

        // Sym 3: IMAGE_SYM_ABSOLUTE (0xFFFF => -1)
        let s3 = symtab_off + 3 * size_of::<CoffSym16>();
        buf[s3..s3 + 8].copy_from_slice(b"@feat.00");
        buf[s3 + 8..s3 + 12].copy_from_slice(&1u32.to_le_bytes());
        buf[s3 + 12..s3 + 14].copy_from_slice(&0xFFFFu16.to_le_bytes());
        buf[s3 + 16] = IMAGE_SYM_CLASS_STATIC;

        buf[strtab_off..strtab_off + 4].copy_from_slice(&4u32.to_le_bytes());

        let leaked: &'static [u8] = Box::leak(buf.into_boxed_slice());
        let obj = parse_object(PathBuf::from("high_sec.o"), leaked, IMAGE_FILE_MACHINE_AMD64, false);

        let sec = &obj.sections[NUM_SECTIONS - 1];
        assert_eq!(sec.comdat_selection, IMAGE_COMDAT_SELECT_ANY);
        assert_eq!(sec.comdat_leader_sym, Some(2));
        assert_eq!(obj.ext_symbols.len(), 1);
        assert_eq!(obj.ext_symbols[0].sec_num, NUM_SECTIONS as i32);
        assert!(matches!(obj.reloc_targets[2], RelocTarget::Section { sec_idx: 43_362, value: 8 }));
        assert!(matches!(obj.reloc_targets[3], RelocTarget::Absolute(1)));
        assert_eq!(obj.feat_00, Some(1));
    }

    #[test]
    fn decodes_coff_base64_and_decimal_long_section_names() {
        let target_off = 10_000_000usize;
        let sec_text = b".tls$long_rust_tls_symbol\0";
        let strtab_len = target_off + sec_text.len();
        let mut strtab = vec![0u8; strtab_len];
        strtab[0..4].copy_from_slice(&(strtab_len as u32).to_le_bytes());
        strtab[4..11].copy_from_slice(b".debug\0");
        strtab[target_off..].copy_from_slice(sec_text);
        let leaked: &'static [u8] = Box::leak(strtab.into_boxed_slice());

        // Decimal `/4`
        assert_eq!(section_name(b"/4\0\0\0\0\0\0", leaked), Ok(&b".debug"[..]));
        // Base64 `//AAmJaA` == 10_000_000 (verified against llvm-readobj)
        assert_eq!(
            section_name(b"//AAmJaA", leaked),
            Ok(&b".tls$long_rust_tls_symbol"[..])
        );
        // Invalid offset `< 4` or bad base64 must error instead of reading strtab size header at 0.
        assert!(section_name(b"/0\0\0\0\0\0\0", leaked).is_err());
        assert!(section_name(b"//??????", leaked).is_err());
        assert!(section_name(b"//zzzzzz", leaked).is_err());
    }
}
