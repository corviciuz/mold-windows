//! Synthetic PE chunks: DOS/NT headers, `.idata` import tables, `.reloc` base
//! relocations, and PE checksum calculation.

use std::collections::BTreeMap;

use mold_common::bits::align_to;
use mold_common::endian::{write_ul32, write_ul64};

use crate::arch::Target;
use crate::context::Context;
use crate::pe::*;

/// Minimal 128-byte DOS header + 16-bit stub returning exit code 1.
const DOS_STUB: [u8; 64] = [
    0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21, 0x54, 0x68,
    0x69, 0x73, 0x20, 0x70, 0x72, 0x6f, 0x67, 0x72, 0x61, 0x6d, 0x20, 0x63, 0x61, 0x6e, 0x6e, 0x6f,
    0x74, 0x20, 0x62, 0x65, 0x20, 0x72, 0x75, 0x6e, 0x20, 0x69, 0x6e, 0x20, 0x44, 0x4f, 0x53, 0x20,
    0x6d, 0x6f, 0x64, 0x65, 0x2e, 0x0d, 0x0d, 0x0a, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

pub const PE_HEADER_OFFSET: usize = size_of::<DosHeader>() + DOS_STUB.len(); // 0x80
pub const CHECKSUM_FILE_OFFSET: usize = PE_HEADER_OFFSET + 4 + size_of::<CoffFileHeader>() + 64;

pub fn count_short_import_dlls<E: Target>(ctx: &Context<E>) -> usize {
    let mut dlls = std::collections::BTreeSet::new();
    for imp in &ctx.imports {
        if imp.is_delay {
            continue;
        }
        let slot_sym = &ctx.symbols.syms[imp.imp_sym_id as usize];
        if slot_sym.is_referenced() || imp.needs_thunk {
            dlls.insert(String::from_utf8_lossy(imp.dll_name).to_ascii_lowercase());
        }
    }
    dlls.len()
}

fn dll_stem_lower(name: &[u8]) -> Vec<u8> {
    let stem = match name.iter().rposition(|&b| b == b'.') {
        Some(pos) => &name[..pos],
        None => name,
    };
    stem.to_ascii_lowercase()
}

/// Builds `.idata` (Import Directory Table, ILT, IAT, Hint/Name Table, DLL names)
/// and updates each referenced import's `iat_rva` and `SymbolKind::ImportSlot` RVA.
pub fn build_idata<E: Target>(ctx: &mut Context<E>, idata_rva: u32) {
    let mut by_dll: BTreeMap<String, (&'static [u8], Vec<usize>)> = BTreeMap::new();
    for (idx, imp) in ctx.imports.iter().enumerate() {
        if imp.is_delay {
            continue;
        }
        let slot_sym = &ctx.symbols.syms[imp.imp_sym_id as usize];
        if slot_sym.is_referenced() || imp.needs_thunk {
            let key = String::from_utf8_lossy(imp.dll_name).to_ascii_lowercase();
            by_dll.entry(key).or_insert((imp.dll_name, Vec::new())).1.push(idx);
        }
    }
    if !ctx.idata.has_classic {
        for &(_, kind) in &ctx.idata.table_syms {
            if let crate::context::ImportTableKind::Descriptor(dll) = kind {
                let key = String::from_utf8_lossy(dll).to_ascii_lowercase();
                by_dll.entry(key).or_insert((dll, Vec::new()));
            }
        }
    }

    if !ctx.idata.has_classic && by_dll.is_empty() && ctx.idata.table_syms.is_empty() {
        return;
    }

    for (_, list) in by_dll.values_mut() {
        list.sort_by(|&a, &b| {
            let ia = &ctx.imports[a];
            let ib = &ctx.imports[b];
            ia.import_name.cmp(ib.import_name).then(ia.ordinal_or_hint.cmp(&ib.ordinal_or_hint))
        });
    }

    if ctx.idata.has_classic {
        build_hybrid_idata(ctx, idata_rva, &by_dll);
        return;
    }

    let slot_sz = if E::IS_64 { 8 } else { 4 };
    let n_dlls = by_dll.len();
    let idt_size = (n_dlls + 1) * size_of::<ImportDescriptor>();
    let mut dll_terminators: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut total_entries = 0usize;
    for &(dll_name, ref list) in by_dll.values() {
        total_entries += list.len();
        dll_terminators.entry(dll_stem_lower(dll_name)).or_insert(total_entries * slot_sz);
        total_entries += 1;
    }
    let mut extra_entries = 0usize;
    for &(_, kind) in &ctx.idata.table_syms {
        if let crate::context::ImportTableKind::NullThunk(stem) = kind {
            let key = stem.to_ascii_lowercase();
            if !dll_terminators.contains_key(&key) {
                dll_terminators.insert(key, (total_entries + extra_entries) * slot_sz);
                extra_entries += 1;
            }
        }
    }
    total_entries += extra_entries;
    let ilt_offset = align_to(idt_size as u64, slot_sz as u64) as usize;
    let ilt_size = total_entries * slot_sz;
    let iat_offset = ilt_offset + ilt_size;
    let iat_size = total_entries * slot_sz;
    let strings_offset = iat_offset + iat_size;

    let mut buf = vec![0u8; strings_offset];
    let dll_name_rvas = encode_short_imports(
        ctx,
        &by_dll,
        idata_rva,
        idata_rva,
        ilt_offset,
        iat_offset,
        &mut buf,
    );
    write_import_descriptors(&mut buf, idata_rva, &dll_name_rvas);

    ctx.idata.table_sym_rvas.clear();
    if !ctx.idata.table_syms.is_empty() {
        let mut dll_desc_rva: BTreeMap<String, u32> = BTreeMap::new();
        for (i, key) in by_dll.keys().enumerate() {
            dll_desc_rva.insert(key.clone(), idata_rva + (i * size_of::<ImportDescriptor>()) as u32);
        }
        let null_desc_rva = idata_rva + (n_dlls * size_of::<ImportDescriptor>()) as u32;
        for &(id, kind) in &ctx.idata.table_syms {
            let rva = match kind {
                crate::context::ImportTableKind::Descriptor(dll) => {
                    let key = String::from_utf8_lossy(dll).to_ascii_lowercase();
                    dll_desc_rva[&key]
                }
                crate::context::ImportTableKind::NullDescriptor => null_desc_rva,
                crate::context::ImportTableKind::NullThunk(stem) => {
                    let slot = dll_terminators[&stem.to_ascii_lowercase()];
                    idata_rva + (iat_offset + slot) as u32
                }
            };
            ctx.idata.table_sym_rvas.push((id, rva));
        }
    }

    ctx.idata.bytes = buf;
    ctx.idata.idt_rva = idata_rva;
    ctx.idata.idt_size = idt_size as u32;
    ctx.idata.iat_rva = idata_rva + iat_offset as u32;
    ctx.idata.iat_size = iat_size as u32;
}

fn build_hybrid_idata<E: Target>(
    ctx: &mut Context<E>,
    idata_rva: u32,
    by_dll: &BTreeMap<String, (&'static [u8], Vec<usize>)>,
) {
    let tail_rva = idata_rva + ctx.idata.short_tail_off;
    let slot_sz = if E::IS_64 { 8 } else { 4 };
    let n_dlls = by_dll.len();

    if n_dlls == 0 {
        ctx.idata.bytes.clear();
        if ctx.idata.has_classic_terminator {
            ctx.idata.short_idt_bytes.clear();
            ctx.idata.idt_size = ctx.idata.classic_idt_bytes_len;
        } else {
            ctx.idata.short_idt_bytes.resize(20, 0);
            ctx.idata.short_idt_bytes.fill(0);
            ctx.idata.idt_size = ctx.idata.classic_idt_bytes_len + 20;
        }
        ctx.idata.idt_rva = idata_rva;
        ctx.idata.iat_rva = if ctx.idata.classic_iat_len > 0 {
            idata_rva + ctx.idata.classic_iat_off
        } else {
            0
        };
        ctx.idata.iat_size = ctx.idata.classic_iat_len;
        return;
    }

    let short_idt_size = (n_dlls + 1) * size_of::<ImportDescriptor>();
    let total_entries: usize = by_dll.values().map(|(_, v)| v.len() + 1).sum();
    let ilt_offset = 0usize;
    let ilt_size = total_entries * slot_sz;
    let iat_offset = ilt_offset + ilt_size;
    let iat_size = total_entries * slot_sz;
    let strings_offset = iat_offset + iat_size;

    let mut idt_buf = vec![0u8; short_idt_size];
    let mut tail_buf = vec![0u8; strings_offset];
    let dll_name_rvas = encode_short_imports(
        ctx,
        by_dll,
        idata_rva,
        tail_rva,
        ilt_offset,
        iat_offset,
        &mut tail_buf,
    );
    write_import_descriptors(&mut idt_buf, tail_rva, &dll_name_rvas);

    ctx.idata.short_idt_bytes = idt_buf;
    ctx.idata.bytes = tail_buf;
    ctx.idata.idt_rva = idata_rva;
    ctx.idata.idt_size = ctx.idata.classic_idt_bytes_len + short_idt_size as u32;
    ctx.idata.iat_rva = if ctx.idata.classic_iat_len > 0 {
        idata_rva + ctx.idata.classic_iat_off
    } else {
        tail_rva + iat_offset as u32
    };
    ctx.idata.iat_size = if ctx.idata.classic_iat_len > 0 {
        ctx.idata.classic_iat_len
    } else {
        iat_size as u32
    };
}

fn encode_short_imports<E: Target>(
    ctx: &mut Context<E>,
    by_dll: &BTreeMap<String, (&'static [u8], Vec<usize>)>,
    idata_rva: u32,
    tail_rva: u32,
    ilt_offset: usize,
    iat_offset: usize,
    buf: &mut Vec<u8>,
) -> Vec<(u32, usize, usize)> {
    let slot_sz = if E::IS_64 { 8 } else { 4 };
    let mut dll_name_rvas = Vec::with_capacity(by_dll.len());
    let mut ilt_cursor = ilt_offset;
    let mut iat_cursor = iat_offset;

    for &(dll_name, ref indices) in by_dll.values() {
        let dll_rva = tail_rva + buf.len() as u32;
        dll_name_rvas.push((dll_rva, ilt_cursor, iat_cursor));
        buf.extend_from_slice(dll_name);
        buf.push(0);
        if buf.len() % 2 != 0 {
            buf.push(0);
        }

        for &imp_idx in indices {
            let entry_val: u64 = if ctx.imports[imp_idx].name_type == IMPORT_ORDINAL {
                let ord = u64::from(ctx.imports[imp_idx].ordinal_or_hint);
                if E::IS_64 { (1u64 << 63) | ord } else { (1u64 << 31) | ord }
            } else {
                let hn_rva = tail_rva + buf.len() as u32;
                let hint = ctx.imports[imp_idx].ordinal_or_hint;
                let name = ctx.imports[imp_idx].import_name;
                buf.extend_from_slice(&hint.to_le_bytes());
                buf.extend_from_slice(name);
                buf.push(0);
                if buf.len() % 2 != 0 {
                    buf.push(0);
                }
                u64::from(hn_rva)
            };

            if E::IS_64 {
                write_ul64(&mut buf[ilt_cursor..ilt_cursor + 8], entry_val);
                write_ul64(&mut buf[iat_cursor..iat_cursor + 8], entry_val);
            } else {
                write_ul32(&mut buf[ilt_cursor..ilt_cursor + 4], entry_val as u32);
                write_ul32(&mut buf[iat_cursor..iat_cursor + 4], entry_val as u32);
            }

            let slot_rva = tail_rva + iat_cursor as u32;
            ctx.imports[imp_idx].iat_rva = slot_rva;
            let imp_sym_id = ctx.imports[imp_idx].imp_sym_id;
            ctx.symbols.syms[imp_sym_id as usize].rva = u64::from(slot_rva);
            ctx.symbols.syms[imp_sym_id as usize].out_sec_idx =
                ctx.idata.sec_idx.map_or(0, |i| (i + 1) as u16);
            ctx.symbols.syms[imp_sym_id as usize].out_sec_rva = u64::from(idata_rva);

            ilt_cursor += slot_sz;
            iat_cursor += slot_sz;
        }

        // Null-terminated ILT & IAT runs per DLL (already zeroed).
        ilt_cursor += slot_sz;
        iat_cursor += slot_sz;
    }

    dll_name_rvas
}

fn write_import_descriptors(
    idt_buf: &mut [u8],
    table_base_rva: u32,
    dll_name_rvas: &[(u32, usize, usize)],
) {
    for (dll_idx, &(dll_rva, dll_ilt_off, dll_iat_off)) in dll_name_rvas.iter().enumerate() {
        let desc_off = dll_idx * size_of::<ImportDescriptor>();
        let desc = ImportDescriptor {
            import_lookup_table_rva: U32::new(table_base_rva + dll_ilt_off as u32),
            time_date_stamp: U32::new(0),
            forwarder_chain: U32::new(0),
            name_rva: U32::new(dll_rva),
            import_address_table_rva: U32::new(table_base_rva + dll_iat_off as u32),
        };
        desc.write(&mut idt_buf[desc_off..desc_off + size_of::<ImportDescriptor>()]);
    }
}

/// Builds `.edata` (Export Directory Table, EAT, Name Pointer Table, Ordinal Table, Strings).
pub fn build_edata<E: Target>(ctx: &mut Context<E>, edata_rva: u32) {
    if ctx.exports.is_empty() {
        ctx.edata.bytes.clear();
        return;
    }

    let min_ord = ctx.exports.iter().map(|e| e.ordinal).min().unwrap_or(1);
    let max_ord = ctx.exports.iter().map(|e| e.ordinal).max().unwrap_or(1);
    let num_eat = usize::from(max_ord - min_ord) + 1;

    let mut named: Vec<usize> = ctx
        .exports
        .iter()
        .enumerate()
        .filter(|(_, e)| !e.noname)
        .map(|(i, _)| i)
        .collect();
    named.sort_by(|&a, &b| ctx.exports[a].name.as_bytes().cmp(ctx.exports[b].name.as_bytes()));

    let dir_size = size_of::<ExportDirectory>();
    let eat_off = dir_size;
    let npt_off = eat_off + num_eat * 4;
    let ot_off = npt_off + named.len() * 4;
    let str_start = ot_off + named.len() * 2;

    let mut buf = vec![0u8; str_start];

    let out_path = ctx.resolved_output_path();
    let dll_name = out_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "a.dll".to_owned());
    let dll_name_rva = edata_rva + buf.len() as u32;
    buf.extend_from_slice(dll_name.as_bytes());
    buf.push(0);

    for (pos, &exp_idx) in named.iter().enumerate() {
        let exp = &ctx.exports[exp_idx];
        let name_rva = edata_rva + buf.len() as u32;
        buf.extend_from_slice(exp.name.as_bytes());
        buf.push(0);
        write_ul32(&mut buf[npt_off + pos * 4..], name_rva);
        let biased = exp.ordinal - min_ord;
        buf[ot_off + pos * 2..ot_off + pos * 2 + 2].copy_from_slice(&biased.to_le_bytes());
    }

    for exp in &ctx.exports {
        let eat_idx = usize::from(exp.ordinal - min_ord);
        let rva = if let Some(fwd) = &exp.forward_to {
            let fwd_rva = edata_rva + buf.len() as u32;
            buf.extend_from_slice(fwd.as_bytes());
            buf.push(0);
            fwd_rva
        } else if let Some(sym_id) = exp.sym_id {
            let resolved = ctx.symbols.resolve_alias(sym_id);
            ctx.symbols.syms[resolved as usize].rva as u32
        } else {
            0
        };
        write_ul32(&mut buf[eat_off + eat_idx * 4..], rva);
    }

    let dir = ExportDirectory {
        export_flags: U32::new(0),
        time_date_stamp: U32::new(ctx.args.timestamp),
        major_version: U16::new(0),
        minor_version: U16::new(0),
        name_rva: U32::new(dll_name_rva),
        ordinal_base: U32::new(u32::from(min_ord)),
        address_table_entries: U32::new(num_eat as u32),
        number_of_name_pointers: U32::new(named.len() as u32),
        export_address_table_rva: U32::new(edata_rva + eat_off as u32),
        name_pointer_rva: U32::new(edata_rva + npt_off as u32),
        ordinal_table_rva: U32::new(edata_rva + ot_off as u32),
    };
    dir.write(&mut buf[..dir_size]);

    ctx.edata.bytes = buf;
}

/// Builds `.rdata` delay-import descriptors, Delay INTs, Hint/Name entries, and DLL strings.
pub fn build_delay_rdata<E: Target>(ctx: &mut Context<E>, rdata_rva: u32, data_rva: u32) {
    if ctx.delay.dlls.is_empty() {
        ctx.delay.rdata_bytes.clear();
        return;
    }

    let slot_sz = if E::IS_64 { 8 } else { 4 };
    let base_off = ctx.delay.rdata_off;
    let n_dlls = ctx.delay.dlls.len();
    let desc_table_size = (n_dlls + 1) * size_of::<DelayLoadDescriptor>();
    let total_int_entries: usize = ctx.delay.dlls.iter().map(|d| d.import_indices.len() + 1).sum();
    let int_rel_start = desc_table_size;
    let unload_rel_start = int_rel_start + total_int_entries * slot_sz;
    let str_rel_start = if ctx.args.delay_unload {
        unload_rel_start + total_int_entries * slot_sz
    } else {
        unload_rel_start
    };

    let mut buf = vec![0u8; str_rel_start];
    let mut int_cursor = int_rel_start;
    let mut unload_cursor = unload_rel_start;
    let text_rva = ctx.output_sections.iter().find(|o| o.name == b".text").map_or(0, |o| o.rva);
    let mut thunk_cursor_rva = text_rva + ctx.delay.text_off;

    for (dll_idx, dll) in ctx.delay.dlls.iter_mut().enumerate() {
        let desc_rva = rdata_rva + base_off + (dll_idx * size_of::<DelayLoadDescriptor>()) as u32;
        dll.desc_rva = desc_rva;
        let dll_int_rva = rdata_rva + base_off + int_cursor as u32;
        dll.int_off = base_off + int_cursor as u32;
        let dll_unload_rva = if ctx.args.delay_unload {
            rdata_rva + base_off + unload_cursor as u32
        } else {
            0
        };

        let dll_name_rva = rdata_rva + base_off + buf.len() as u32;
        buf.extend_from_slice(&dll.dll_name);
        buf.push(0);
        if buf.len() % 2 != 0 {
            buf.push(0);
        }

        for &imp_idx in &dll.import_indices {
            let imp = &ctx.imports[imp_idx];
            let entry_val = if imp.name_type == IMPORT_ORDINAL {
                let ord = u64::from(imp.ordinal_or_hint);
                if E::IS_64 { (1u64 << 63) | ord } else { (1u64 << 31) | ord }
            } else {
                let hn_rva = rdata_rva + base_off + buf.len() as u32;
                buf.extend_from_slice(&imp.ordinal_or_hint.to_le_bytes());
                buf.extend_from_slice(imp.import_name);
                buf.push(0);
                if buf.len() % 2 != 0 {
                    buf.push(0);
                }
                u64::from(hn_rva)
            };
            if E::IS_64 {
                write_ul64(&mut buf[int_cursor..int_cursor + 8], entry_val);
            } else {
                write_ul32(&mut buf[int_cursor..int_cursor + 4], entry_val as u32);
            }
            int_cursor += slot_sz;

            if ctx.args.delay_unload {
                let thunk_va = ctx.image_base + u64::from(thunk_cursor_rva);
                if E::IS_64 {
                    write_ul64(&mut buf[unload_cursor..unload_cursor + 8], thunk_va);
                } else {
                    write_ul32(&mut buf[unload_cursor..unload_cursor + 4], thunk_va as u32);
                }
                unload_cursor += slot_sz;
            }
            thunk_cursor_rva += E::DELAY_THUNK_SIZE;
        }
        int_cursor += slot_sz; // Null terminator for Delay INT
        if ctx.args.delay_unload {
            unload_cursor += slot_sz; // Null terminator for Unload IAT
        }
        thunk_cursor_rva += E::DELAY_TAIL_MERGE_SIZE;

        let desc = DelayLoadDescriptor {
            attributes: U32::new(1), // RVA-based (dlattrRva)
            name_rva: U32::new(dll_name_rva),
            module_handle_rva: U32::new(data_rva + dll.module_handle_off),
            import_address_table_rva: U32::new(data_rva + dll.iat_off),
            import_name_table_rva: U32::new(dll_int_rva),
            bound_delay_import_table_rva: U32::new(0),
            unload_delay_import_table_rva: U32::new(dll_unload_rva),
            time_date_stamp: U32::new(0),
        };
        let d_off = dll_idx * size_of::<DelayLoadDescriptor>();
        desc.write(&mut buf[d_off..d_off + size_of::<DelayLoadDescriptor>()]);
    }

    if !E::DELAY_UNWIND.is_empty() {
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
        ctx.delay.unwind_off = base_off + buf.len() as u32;
        buf.extend_from_slice(E::DELAY_UNWIND);
    }

    ctx.delay.rdata_size = buf.len() as u32;
    ctx.delay.rdata_bytes = buf;
}

/// Encodes `(rva, basereloc_type)` entries into PE `.reloc` 4 KiB page blocks.
pub fn build_base_relocs(mut entries: Vec<(u32, u16)>) -> Vec<u8> {
    if entries.is_empty() {
        return Vec::new();
    }
    entries.sort_unstable();
    entries.dedup();

    let mut out = Vec::with_capacity(entries.len() * 2 + 64);
    let mut i = 0;
    while i < entries.len() {
        let page = entries[i].0 & !0xFFF;
        let block_start = out.len();
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // placeholder for BlockSize

        while i < entries.len() && (entries[i].0 & !0xFFF) == page {
            let (rva, ty) = entries[i];
            let entry = (ty << 12) | ((rva & 0xFFF) as u16);
            out.extend_from_slice(&entry.to_le_bytes());
            i += 1;
        }
        if (out.len() - block_start) % 4 != 0 {
            out.extend_from_slice(&IMAGE_REL_BASED_ABSOLUTE.to_le_bytes());
        }
        let block_size = (out.len() - block_start) as u32;
        write_ul32(&mut out[block_start + 4..block_start + 8], block_size);
    }
    out
}

pub fn write_pe_headers<E: Target>(ctx: &Context<E>, buf: &mut [u8]) {
    let dos = DosHeader {
        e_magic: U16::new(IMAGE_DOS_SIGNATURE),
        e_cblp: U16::new(0x0090),
        e_cp: U16::new(3),
        e_cparhdr: U16::new(4),
        e_maxalloc: U16::new(0xFFFF),
        e_sp: U16::new(0x00B8),
        e_lfarlc: U16::new(0x0040),
        e_lfanew: U32::new(PE_HEADER_OFFSET as u32),
        ..Default::default()
    };
    dos.write(&mut buf[0..size_of::<DosHeader>()]);
    let tag = format!("mold {}", env!("CARGO_PKG_VERSION"));
    let tag_bytes = tag.as_bytes();
    let tag_len = tag_bytes.len().min(20);
    buf[40..40 + tag_len].copy_from_slice(&tag_bytes[..tag_len]);
    buf[size_of::<DosHeader>()..PE_HEADER_OFFSET].copy_from_slice(&DOS_STUB);

    let pe_off = PE_HEADER_OFFSET;
    write_ul32(&mut buf[pe_off..pe_off + 4], IMAGE_NT_SIGNATURE);

    let mut file_chars = IMAGE_FILE_EXECUTABLE_IMAGE;
    if !E::IS_64 {
        file_chars |= IMAGE_FILE_32BIT_MACHINE;
    }
    if ctx.args.dll {
        file_chars |= IMAGE_FILE_DLL;
    }
    if ctx.args.large_address_aware && (E::IS_64 || ctx.args.large_address_aware_set) {
        file_chars |= IMAGE_FILE_LARGE_ADDRESS_AWARE;
    }
    if ctx.args.fixed {
        file_chars |= IMAGE_FILE_RELOCS_STRIPPED;
    }

    let ptr_symtab = if ctx.coff_strtab.is_empty() {
        0
    } else {
        ctx.size_of_headers
            .saturating_add(ctx.output_sections.iter().map(|s| s.raw_size).sum::<u32>())
    };
    let opt_size =
        if E::IS_64 { size_of::<OptionalHeader64>() } else { size_of::<OptionalHeader32>() };
    let coff_off = pe_off + 4;
    let coff = CoffFileHeader {
        machine: U16::new(E::MACHINE),
        number_of_sections: U16::new(ctx.output_sections.len() as u16),
        time_date_stamp: U32::new(ctx.args.timestamp),
        pointer_to_symbol_table: U32::new(ptr_symtab),
        number_of_symbols: U32::new(0),
        size_of_optional_header: U16::new(opt_size as u16),
        characteristics: U16::new(file_chars),
    };
    coff.write(&mut buf[coff_off..coff_off + size_of::<CoffFileHeader>()]);

    let dynamic_base = !ctx.args.fixed && ctx.args.dynamic_base.unwrap_or(true);
    let ts_aware = ctx.args.ts_aware.unwrap_or(!ctx.args.dll);
    let mut dll_chars = 0u16;
    if ts_aware {
        dll_chars |= IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE;
    }
    if dynamic_base {
        dll_chars |= IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
        if E::IS_64 && ctx.args.high_entropy_va {
            dll_chars |= IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA;
        }
    }
    if ctx.args.nx_compat {
        dll_chars |= IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    }
    if ctx.args.app_container {
        dll_chars |= IMAGE_DLLCHARACTERISTICS_APPCONTAINER;
    }
    if ctx.args.integrity_check {
        dll_chars |= IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY;
    }
    if ctx.args.guard_cf {
        dll_chars |= IMAGE_DLLCHARACTERISTICS_GUARD_CF;
    }

    let mut dirs = [DataDirectory::default(); 16];
    if let Some(edata_idx) = ctx.edata.sec_idx {
        let sec = &ctx.output_sections[edata_idx];
        dirs[IMAGE_DIRECTORY_ENTRY_EXPORT] = DataDirectory {
            virtual_address: U32::new(sec.rva),
            size: U32::new(sec.vsize),
        };
    }
    if ctx.idata.idt_size > 0 {
        dirs[IMAGE_DIRECTORY_ENTRY_IMPORT] = DataDirectory {
            virtual_address: U32::new(ctx.idata.idt_rva),
            size: U32::new(ctx.idata.idt_size),
        };
        dirs[IMAGE_DIRECTORY_ENTRY_IAT] = DataDirectory {
            virtual_address: U32::new(ctx.idata.iat_rva),
            size: U32::new(ctx.idata.iat_size),
        };
    }
    if !ctx.delay.dlls.is_empty() {
        dirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT] = DataDirectory {
            virtual_address: U32::new(ctx.delay.dlls[0].desc_rva),
            size: U32::new(((ctx.delay.dlls.len() + 1) * size_of::<DelayLoadDescriptor>()) as u32),
        };
    }
    if ctx.exception_rva != 0 {
        dirs[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = DataDirectory {
            virtual_address: U32::new(ctx.exception_rva),
            size: U32::new(ctx.exception_size),
        };
    }
    if ctx.rsrc.size != 0 {
        dirs[IMAGE_DIRECTORY_ENTRY_RESOURCE] = DataDirectory {
            virtual_address: U32::new(ctx.rsrc.rva),
            size: U32::new(ctx.rsrc.size),
        };
    }
    if ctx.debug.dir_size != 0 {
        dirs[IMAGE_DIRECTORY_ENTRY_DEBUG] = DataDirectory {
            virtual_address: U32::new(ctx.debug.dir_rva),
            size: U32::new(ctx.debug.dir_size),
        };
    }
    if let Some(rel_idx) = ctx.reloc.sec_idx {
        let sec = &ctx.output_sections[rel_idx];
        dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC] = DataDirectory {
            virtual_address: U32::new(sec.rva),
            size: U32::new(sec.vsize),
        };
    }
    if ctx.tls_rva != 0 {
        dirs[IMAGE_DIRECTORY_ENTRY_TLS] = DataDirectory {
            virtual_address: U32::new(ctx.tls_rva),
            size: U32::new(ctx.tls_size),
        };
    }
    if ctx.load_config_rva != 0 {
        dirs[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG] = DataDirectory {
            virtual_address: U32::new(ctx.load_config_rva),
            size: U32::new(ctx.load_config_size),
        };
    }

    let opt_off = coff_off + size_of::<CoffFileHeader>();
    if E::IS_64 {
        let opt = OptionalHeader64 {
            magic: U16::new(IMAGE_NT_OPTIONAL_HDR64_MAGIC),
            major_linker_version: 14,
            minor_linker_version: 0,
            size_of_code: U32::new(ctx.size_of_code),
            size_of_initialized_data: U32::new(ctx.size_of_initialized_data),
            size_of_uninitialized_data: U32::new(ctx.size_of_uninitialized_data),
            address_of_entry_point: U32::new(ctx.entry_rva),
            base_of_code: U32::new(ctx.base_of_code),
            image_base: U64::new(ctx.image_base),
            section_alignment: U32::new(ctx.args.section_align),
            file_alignment: U32::new(ctx.args.file_align),
            major_operating_system_version: U16::new(
                ctx.args.os_version.map_or(ctx.args.subsystem_major, |v| v.0),
            ),
            minor_operating_system_version: U16::new(
                ctx.args.os_version.map_or(ctx.args.subsystem_minor, |v| v.1),
            ),
            major_image_version: U16::new(ctx.args.image_version.0),
            minor_image_version: U16::new(ctx.args.image_version.1),
            major_subsystem_version: U16::new(ctx.args.subsystem_major),
            minor_subsystem_version: U16::new(ctx.args.subsystem_minor),
            win32_version_value: U32::new(0),
            size_of_image: U32::new(ctx.size_of_image),
            size_of_headers: U32::new(ctx.size_of_headers),
            check_sum: U32::new(0),
            subsystem: U16::new(ctx.args.subsystem.to_pe()),
            dll_characteristics: U16::new(dll_chars),
            size_of_stack_reserve: U64::new(ctx.args.stack_reserve),
            size_of_stack_commit: U64::new(ctx.args.stack_commit),
            size_of_heap_reserve: U64::new(ctx.args.heap_reserve),
            size_of_heap_commit: U64::new(ctx.args.heap_commit),
            loader_flags: U32::new(0),
            number_of_rva_and_sizes: U32::new(16),
            data_directories: dirs,
        };
        opt.write(&mut buf[opt_off..opt_off + opt_size]);
    } else {
        let base_of_data = ctx
            .output_sections
            .iter()
            .find(|s| s.name == b".data" || s.name == b".rdata")
            .map_or(0, |s| s.rva);
        let opt = OptionalHeader32 {
            magic: U16::new(IMAGE_NT_OPTIONAL_HDR32_MAGIC),
            major_linker_version: 14,
            minor_linker_version: 0,
            size_of_code: U32::new(ctx.size_of_code),
            size_of_initialized_data: U32::new(ctx.size_of_initialized_data),
            size_of_uninitialized_data: U32::new(ctx.size_of_uninitialized_data),
            address_of_entry_point: U32::new(ctx.entry_rva),
            base_of_code: U32::new(ctx.base_of_code),
            base_of_data: U32::new(base_of_data),
            image_base: U32::new(ctx.image_base as u32),
            section_alignment: U32::new(ctx.args.section_align),
            file_alignment: U32::new(ctx.args.file_align),
            major_operating_system_version: U16::new(
                ctx.args.os_version.map_or(ctx.args.subsystem_major, |v| v.0),
            ),
            minor_operating_system_version: U16::new(
                ctx.args.os_version.map_or(ctx.args.subsystem_minor, |v| v.1),
            ),
            major_image_version: U16::new(ctx.args.image_version.0),
            minor_image_version: U16::new(ctx.args.image_version.1),
            major_subsystem_version: U16::new(ctx.args.subsystem_major),
            minor_subsystem_version: U16::new(ctx.args.subsystem_minor),
            win32_version_value: U32::new(0),
            size_of_image: U32::new(ctx.size_of_image),
            size_of_headers: U32::new(ctx.size_of_headers),
            check_sum: U32::new(0),
            subsystem: U16::new(ctx.args.subsystem.to_pe()),
            dll_characteristics: U16::new(dll_chars),
            size_of_stack_reserve: U32::new(ctx.args.stack_reserve as u32),
            size_of_stack_commit: U32::new(ctx.args.stack_commit as u32),
            size_of_heap_reserve: U32::new(ctx.args.heap_reserve as u32),
            size_of_heap_commit: U32::new(ctx.args.heap_commit as u32),
            loader_flags: U32::new(0),
            number_of_rva_and_sizes: U32::new(16),
            data_directories: dirs,
        };
        opt.write(&mut buf[opt_off..opt_off + opt_size]);
    }

    let sec_table_off = opt_off + opt_size;
    for (i, osec) in ctx.output_sections.iter().enumerate() {
        let mut name = [0u8; 8];
        if osec.name_off > 0 {
            let tag = format!("/{}", osec.name_off);
            let b = tag.as_bytes();
            let copy_len = b.len().min(8);
            name[..copy_len].copy_from_slice(&b[..copy_len]);
        } else {
            let copy_len = osec.name.len().min(8);
            name[..copy_len].copy_from_slice(&osec.name[..copy_len]);
        }
        let sh = CoffSectionHeader {
            name,
            virtual_size: U32::new(osec.vsize),
            virtual_address: U32::new(osec.rva),
            size_of_raw_data: U32::new(osec.raw_size),
            pointer_to_raw_data: U32::new(if osec.raw_size == 0 { 0 } else { osec.file_off }),
            pointer_to_relocations: U32::new(0),
            pointer_to_linenumbers: U32::new(0),
            number_of_relocations: U16::new(0),
            number_of_linenumbers: U16::new(0),
            characteristics: U32::new(osec.characteristics),
        };
        let off = sec_table_off + i * size_of::<CoffSectionHeader>();
        sh.write(&mut buf[off..off + size_of::<CoffSectionHeader>()]);
    }
}

pub fn total_headers_size(is_64: bool, num_sections: usize, file_align: u32) -> u32 {
    let opt_size =
        if is_64 { size_of::<OptionalHeader64>() } else { size_of::<OptionalHeader32>() };
    let raw = PE_HEADER_OFFSET
        + 4
        + size_of::<CoffFileHeader>()
        + opt_size
        + num_sections * size_of::<CoffSectionHeader>();
    align_to(raw as u64, u64::from(file_align)) as u32
}

/// Computes the standard PE CheckSum (equivalent to Windows `CheckSumMappedFile`)
/// and writes it into `OptionalHeader64::check_sum`.
pub fn write_pe_checksum(buf: &mut [u8]) {
    write_ul32(&mut buf[CHECKSUM_FILE_OFFSET..CHECKSUM_FILE_OFFSET + 4], 0);
    let mut sum: u64 = 0;
    for chunk in buf.chunks_exact(2) {
        sum += u64::from(u16::from_le_bytes([chunk[0], chunk[1]]));
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    if buf.len() % 2 != 0 {
        sum += u64::from(*buf.last().unwrap());
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    let checksum = (sum as u32).wrapping_add(buf.len() as u32);
    write_ul32(&mut buf[CHECKSUM_FILE_OFFSET..CHECKSUM_FILE_OFFSET + 4], checksum);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arm64::Arm64;
    use crate::cmdline::ParsedArgs;
    use crate::input_files::ImportMember;
    use crate::pe::{IMPORT_CODE, IMPORT_NAME};
    use crate::symbol::{FileId, SymbolKind};
    use std::path::PathBuf;

    #[test]
    fn aligns_64bit_idata_iat_for_even_dll_count() {
        let mut ctx = Context::<Arm64>::new(ParsedArgs::default());
        for (idx, (dll, name)) in [("a.dll", "fn_a"), ("b.dll", "fn_b")].into_iter().enumerate() {
            let sym_name = Vec::leak(name.as_bytes().to_vec());
            let imp_name = Vec::leak(format!("__imp_{name}").into_bytes());
            let sym_id = ctx.symbols.get_or_intern(sym_name);
            let imp_sym_id = ctx.symbols.get_or_intern(imp_name);
            ctx.symbols.syms[imp_sym_id as usize].kind = SymbolKind::ImportSlot;
            ctx.symbols.syms[imp_sym_id as usize].file = Some(FileId::Import(idx as u32));
            ctx.imports.push(ImportMember {
                name: PathBuf::from(dll),
                symbol_name: sym_name,
                imp_name,
                dll_name: Vec::leak(dll.as_bytes().to_vec()),
                import_name: sym_name,
                import_type: IMPORT_CODE,
                name_type: IMPORT_NAME,
                ordinal_or_hint: 0,
                sym_id: Some(sym_id),
                imp_sym_id,
                iat_rva: 0,
                thunk_rva: 0,
                needs_thunk: true,
                is_delay: false,
            });
        }

        build_idata(&mut ctx, 0x3000);
        assert_eq!(ctx.idata.iat_rva % 8, 0);
        assert_eq!(ctx.imports[0].iat_rva % 8, 0);
        assert_eq!(ctx.imports[1].iat_rva % 8, 0);
    }

    #[test]
    fn skips_extra_terminator_when_classic_idata3_exists() {
        let mut ctx = Context::<Arm64>::new(ParsedArgs::default());
        ctx.idata.has_classic = true;
        ctx.idata.has_classic_terminator = true;
        ctx.idata.classic_idt_bytes_len = 40;
        build_idata(&mut ctx, 0x4000);
        assert!(ctx.idata.short_idt_bytes.is_empty());
        assert_eq!(ctx.idata.idt_size, 40);
    }
}
