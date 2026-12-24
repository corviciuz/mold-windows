//! Short-import library (`.lib` / `.dll.a`) archive generator for PE/COFF.

use std::path::Path;

use mold_common::bits::align_to;
use mold_common::output_file::OutputFile;

use crate::arch::Target;
use crate::context::Context;
use crate::pe::*;

fn dll_stem(name: &[u8]) -> &[u8] {
    match name.iter().rposition(|&b| b == b'.') {
        Some(pos) => &name[..pos],
        None => name,
    }
}

fn build_descriptor_obj(
    machine: u16,
    sections: &[([u8; 8], u32, &[u8], &[(u32, u32, u16)])],
    symbols: &[(&[u8], i16, u8)],
) -> Vec<u8> {
    let nsec = sections.len();
    let nsym = symbols.len();
    let mut raw_cursor = 20 + nsec * 40;
    let mut raw_offs = Vec::with_capacity(nsec);
    let mut rel_offs = Vec::with_capacity(nsec);
    for &(_, _, data, rels) in sections {
        raw_offs.push(raw_cursor as u32);
        raw_cursor += data.len();
        rel_offs.push(if rels.is_empty() { 0u32 } else { raw_cursor as u32 });
        raw_cursor += rels.len() * 10;
    }
    let sym_off = raw_cursor as u32;
    let mut strtab = vec![0u8; 4];
    let mut sym_records = Vec::with_capacity(nsym * 18);
    for &(name, sec_num, class) in symbols {
        if name.len() <= 8 {
            let mut short = [0u8; 8];
            short[..name.len()].copy_from_slice(name);
            sym_records.extend_from_slice(&short);
        } else {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(name);
            strtab.push(0);
            sym_records.extend_from_slice(&0u32.to_le_bytes());
            sym_records.extend_from_slice(&off.to_le_bytes());
        }
        sym_records.extend_from_slice(&0u32.to_le_bytes()); // value
        sym_records.extend_from_slice(&sec_num.to_le_bytes());
        sym_records.extend_from_slice(&0u16.to_le_bytes()); // type
        sym_records.push(class);
        sym_records.push(0); // aux count
    }
    let strtab_len = strtab.len() as u32;
    strtab[..4].copy_from_slice(&strtab_len.to_le_bytes());

    let mut out = Vec::with_capacity(raw_cursor + sym_records.len() + strtab.len());
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&(nsec as u16).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // timestamp
    out.extend_from_slice(&sym_off.to_le_bytes());
    out.extend_from_slice(&(nsym as u32).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // opt header size
    out.extend_from_slice(&0u16.to_le_bytes()); // characteristics

    for (i, &(name, chars, data, rels)) in sections.iter().enumerate() {
        out.extend_from_slice(&name);
        out.extend_from_slice(&0u32.to_le_bytes()); // vsize
        out.extend_from_slice(&0u32.to_le_bytes()); // vaddr
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&raw_offs[i].to_le_bytes());
        out.extend_from_slice(&rel_offs[i].to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // line numbers
        out.extend_from_slice(&(rels.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // line count
        out.extend_from_slice(&(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | chars).to_le_bytes());
    }
    for &(_, _, data, rels) in sections {
        out.extend_from_slice(data);
        for &(off, sym, ty) in rels {
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&sym.to_le_bytes());
            out.extend_from_slice(&ty.to_le_bytes());
        }
    }
    out.extend_from_slice(&sym_records);
    out.extend_from_slice(&strtab);
    out
}

fn push_descriptor_members<E: Target>(
    dll_name: &str,
    member_bodies: &mut Vec<Vec<u8>>,
    syms: &mut Vec<(Vec<u8>, usize)>,
) {
    let dll_bytes = dll_name.as_bytes();
    let stem = dll_stem(dll_bytes);
    let mut descriptor = Vec::with_capacity(20 + stem.len());
    descriptor.extend_from_slice(b"__IMPORT_DESCRIPTOR_");
    descriptor.extend_from_slice(stem);
    let null_descriptor = b"__NULL_IMPORT_DESCRIPTOR";
    let mut null_thunk = Vec::with_capacity(1 + stem.len() + 16);
    null_thunk.push(b'\x7f');
    null_thunk.extend_from_slice(stem);
    null_thunk.extend_from_slice(b"_NULL_THUNK_DATA");

    let mut dll_nul = Vec::with_capacity(dll_bytes.len() + 1);
    dll_nul.extend_from_slice(dll_bytes);
    dll_nul.push(0);

    let nb_reloc = if E::MACHINE == IMAGE_FILE_MACHINE_ARM64 {
        IMAGE_REL_ARM64_ADDR32NB
    } else if E::IS_64 {
        IMAGE_REL_AMD64_ADDR32NB
    } else {
        IMAGE_REL_I386_DIR32NB
    };
    let relocs = [(0, 3, nb_reloc), (12, 2, nb_reloc), (16, 4, nb_reloc)];
    let desc_obj = build_descriptor_obj(
        E::MACHINE,
        &[
            (*b".idata$2", 0x0030_0000, &[0u8; 20], &relocs),
            (*b".idata$6", 0x0020_0000, &dll_nul, &[]),
        ],
        &[
            (&descriptor, 1, IMAGE_SYM_CLASS_EXTERNAL),
            (b".idata$2", 1, IMAGE_SYM_CLASS_SECTION),
            (b".idata$6", 2, IMAGE_SYM_CLASS_STATIC),
            (b".idata$4", 0, IMAGE_SYM_CLASS_SECTION),
            (b".idata$5", 0, IMAGE_SYM_CLASS_SECTION),
            (null_descriptor, 0, IMAGE_SYM_CLASS_EXTERNAL),
            (&null_thunk, 0, IMAGE_SYM_CLASS_EXTERNAL),
        ],
    );
    let desc_idx = member_bodies.len();
    member_bodies.push(desc_obj);
    syms.push((descriptor, desc_idx));

    let null_desc_obj = build_descriptor_obj(
        E::MACHINE,
        &[(*b".idata$3", 0x0030_0000, &[0u8; 20], &[])],
        &[(null_descriptor, 1, IMAGE_SYM_CLASS_EXTERNAL)],
    );
    let null_desc_idx = member_bodies.len();
    member_bodies.push(null_desc_obj);
    syms.push((null_descriptor.to_vec(), null_desc_idx));

    let slot_len = if E::IS_64 { 8 } else { 4 };
    let slot_align = if E::IS_64 { 0x0040_0000 } else { 0x0030_0000 };
    let zero_slot = [0u8; 8];
    let null_thunk_obj = build_descriptor_obj(
        E::MACHINE,
        &[
            (*b".idata$5", slot_align, &zero_slot[..slot_len], &[]),
            (*b".idata$4", slot_align, &zero_slot[..slot_len], &[]),
        ],
        &[(&null_thunk, 1, IMAGE_SYM_CLASS_EXTERNAL)],
    );
    let null_thunk_idx = member_bodies.len();
    member_bodies.push(null_thunk_obj);
    syms.push((null_thunk, null_thunk_idx));
}

fn push_ar_header(out: &mut Vec<u8>, raw_name: &[u8], body_len: usize) {
    let mut hdr = [b' '; 60];
    let nlen = raw_name.len().min(16);
    hdr[..nlen].copy_from_slice(&raw_name[..nlen]);
    hdr[16] = b'0'; // mtime
    hdr[28] = b'0'; // uid
    hdr[34] = b'0'; // gid
    hdr[40..46].copy_from_slice(b"100644");
    let sz_str = body_len.to_string();
    let sz_bytes = sz_str.as_bytes();
    hdr[48..48 + sz_bytes.len().min(10)].copy_from_slice(&sz_bytes[..sz_bytes.len().min(10)]);
    hdr[58] = b'`';
    hdr[59] = b'\n';
    out.extend_from_slice(&hdr);
}

fn align2_pad(out: &mut Vec<u8>) {
    if out.len() % 2 != 0 {
        out.push(b'\n');
    }
}

pub fn build_implib_bytes<E: Target>(ctx: &Context<E>) -> Vec<u8> {
    let dll_path = ctx.resolved_output_path();
    let dll_name = dll_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "a.dll".to_owned());

    let exports: Vec<_> = ctx.exports.iter().filter(|e| !e.private).collect();
    if exports.is_empty() {
        return Vec::new();
    }

    let mut short_raw_name = format!("{dll_name}/");
    let mut longnames_body: Option<Vec<u8>> = None;
    if short_raw_name.len() > 16 {
        let mut ln = Vec::with_capacity(dll_name.len() + 2);
        ln.extend_from_slice(dll_name.as_bytes());
        ln.extend_from_slice(b"/\n");
        longnames_body = Some(ln);
        short_raw_name = "/0".to_owned();
    }

    let mut member_bodies: Vec<Vec<u8>> = Vec::with_capacity(exports.len());
    // Collect `(symbol_name, member_idx_0based)` for linker symbol tables.
    let mut syms: Vec<(Vec<u8>, usize)> = Vec::with_capacity(exports.len() * 2);

    let mut name_idx: u16 = 0;
    for (idx, exp) in exports.iter().enumerate() {
        let def_sym_name = exp
            .sym_id
            .map(|id| String::from_utf8_lossy(ctx.symbols.syms[id as usize].name).into_owned());
        let (sym_name, name_type, alias_name) = if exp.noname {
            // Public exported name (not internal DLL symbol `exp.sym_id`).
            let base = exp.import_symbol.clone().unwrap_or_else(|| exp.name.clone());
            let s = if !E::IS_64
                && !base.starts_with('_')
                && !base.starts_with('@')
                && !base.starts_with('?')
            {
                format!("_{base}")
            } else {
                base
            };
            (s, IMPORT_ORDINAL, None)
        } else if exp.undecorate && let Some(imp) = &exp.import_symbol {
            (imp.clone(), IMPORT_NAME_UNDECORATE, None)
        } else if let Some(imp) = &exp.import_symbol {
            (imp.clone(), IMPORT_NAME_EXPORTAS, Some(exp.name.as_str()))
        } else if !E::IS_64 {
            let pair = match def_sym_name {
                Some(s)
                    if s.strip_prefix('_')
                        .or_else(|| s.strip_prefix('@'))
                        .or_else(|| s.strip_prefix('?'))
                        == Some(exp.name.as_str()) =>
                {
                    (s, IMPORT_NAME_NOPREFIX)
                }
                Some(s)
                    if s.strip_prefix('_').and_then(|r| r.split('@').next())
                        == Some(exp.name.as_str()) =>
                {
                    (s, IMPORT_NAME_UNDECORATE)
                }
                Some(s) if s == exp.name => (s, IMPORT_NAME),
                _ if !exp.name.starts_with('_')
                    && !exp.name.starts_with('@')
                    && !exp.name.starts_with('?') =>
                {
                    (format!("_{}", exp.name), IMPORT_NAME_NOPREFIX)
                }
                _ => (exp.name.clone(), IMPORT_NAME),
            };
            (pair.0, pair.1, None)
        } else {
            (exp.name.clone(), IMPORT_NAME, None)
        };

        let alias_len = alias_name.map_or(0, |a| a.len() + 1);
        let mut body = Vec::with_capacity(20 + sym_name.len() + dll_name.len() + 2 + alias_len);
        let imp_type = if exp.data { IMPORT_DATA } else { IMPORT_CODE };
        let flags = (imp_type & 0b11) | ((name_type & 0b111) << 2);
        let ord_or_hint = if exp.noname { exp.ordinal } else { name_idx };
        if !exp.noname {
            name_idx = name_idx.saturating_add(1);
        }
        let payload_len = sym_name.len() + 1 + dll_name.len() + 1 + alias_len;

        body.extend_from_slice(&0u16.to_le_bytes()); // sig1 = IMAGE_FILE_MACHINE_UNKNOWN
        body.extend_from_slice(&0xFFFFu16.to_le_bytes()); // sig2
        body.extend_from_slice(&0u16.to_le_bytes()); // version = 0 (short import)
        body.extend_from_slice(&E::MACHINE.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // timestamp
        body.extend_from_slice(&(payload_len as u32).to_le_bytes());
        body.extend_from_slice(&ord_or_hint.to_le_bytes());
        body.extend_from_slice(&flags.to_le_bytes());
        body.extend_from_slice(sym_name.as_bytes());
        body.push(0);
        body.extend_from_slice(dll_name.as_bytes());
        body.push(0);
        if let Some(a) = alias_name {
            body.extend_from_slice(a.as_bytes());
            body.push(0);
        }

        member_bodies.push(body);

        let mut imp_sym = Vec::with_capacity(6 + sym_name.len());
        imp_sym.extend_from_slice(b"__imp_");
        imp_sym.extend_from_slice(sym_name.as_bytes());
        syms.push((imp_sym, idx));
        if !exp.data {
            syms.push((sym_name.into_bytes(), idx));
        }
    }

    push_descriptor_members::<E>(&dll_name, &mut member_bodies, &mut syms);
    syms.sort_by(|a, b| a.0.cmp(&b.0));

    let nmembers = member_bodies.len();
    if nmembers > usize::from(u16::MAX) {
        mold_common::fatal!("import library has too many members ({nmembers}; max 65535)");
    }
    let nsyms = syms.len();
    let strtab_size: usize = syms.iter().map(|(s, _)| s.len() + 1).sum();

    let first_size = 4 + nsyms * 4 + strtab_size;
    let second_size = 4 + nmembers * 4 + 4 + nsyms * 2 + strtab_size;

    let mut cur_off = 8usize; // "!<arch>\n"
    cur_off += 60 + align_to(first_size as u64, 2) as usize;
    cur_off += 60 + align_to(second_size as u64, 2) as usize;
    if let Some(ln) = &longnames_body {
        cur_off += 60 + align_to(ln.len() as u64, 2) as usize;
    }

    let mut member_offsets = Vec::with_capacity(nmembers);
    for body in &member_bodies {
        member_offsets.push(cur_off);
        cur_off += 60 + align_to(body.len() as u64, 2) as usize;
    }

    let mut out = Vec::with_capacity(cur_off);
    out.extend_from_slice(b"!<arch>\n");

    // 1st linker member (big-endian counts and offsets).
    push_ar_header(&mut out, b"/               ", first_size);
    out.extend_from_slice(&(nsyms as u32).to_be_bytes());
    for &(_, m_idx) in &syms {
        out.extend_from_slice(&(member_offsets[m_idx] as u32).to_be_bytes());
    }
    for (s, _) in &syms {
        out.extend_from_slice(s);
        out.push(0);
    }
    align2_pad(&mut out);

    // 2nd linker member (little-endian member table + 1-based member indices).
    push_ar_header(&mut out, b"/               ", second_size);
    out.extend_from_slice(&(nmembers as u32).to_le_bytes());
    for &off in &member_offsets {
        out.extend_from_slice(&(off as u32).to_le_bytes());
    }
    out.extend_from_slice(&(nsyms as u32).to_le_bytes());
    for &(_, m_idx) in &syms {
        out.extend_from_slice(&((m_idx + 1) as u16).to_le_bytes());
    }
    for (s, _) in &syms {
        out.extend_from_slice(s);
        out.push(0);
    }
    align2_pad(&mut out);

    if let Some(ln) = &longnames_body {
        push_ar_header(&mut out, b"//              ", ln.len());
        out.extend_from_slice(ln);
        align2_pad(&mut out);
    }

    let raw_bytes = short_raw_name.as_bytes();
    for body in &member_bodies {
        push_ar_header(&mut out, raw_bytes, body.len());
        out.extend_from_slice(body);
        align2_pad(&mut out);
    }

    out
}

pub fn write_implib<E: Target>(ctx: &Context<E>, path: &Path) {
    let bytes = build_implib_bytes(ctx);
    if bytes.is_empty() {
        return;
    }
    let mut out = OutputFile::open(path, bytes.len() as u64, 0o644, false, false);
    out.buf().copy_from_slice(&bytes);
    out.close();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::ArchiveFile;
    use crate::context::ResolvedExport;
    use crate::input_files::{FileKind, identify_file, parse_import_object};
    use crate::x86_64::X86_64;
    use mold_common::mapped_file::MappedFile;

    #[test]
    fn builds_valid_parseable_import_library() {
        let mut args = crate::cmdline::ParsedArgs::default();
        args.dll = true;
        args.output = Some("mytest.dll".into());
        let mut ctx = Context::<X86_64>::new(args);
        ctx.exports = vec![
            ResolvedExport {
                name: "fn_pub".to_owned(),
                import_symbol: None,
                undecorate: false,
                sym_id: None,
                forward_to: None,
                ordinal: 1,
                noname: false,
                data: false,
                private: false,
            },
            ResolvedExport {
                name: "fn_ord".to_owned(),
                import_symbol: None,
                undecorate: false,
                sym_id: None,
                forward_to: None,
                ordinal: 5,
                noname: true,
                data: false,
                private: false,
            },
            ResolvedExport {
                name: "g_data".to_owned(),
                import_symbol: None,
                undecorate: false,
                sym_id: None,
                forward_to: None,
                ordinal: 6,
                noname: false,
                data: true,
                private: false,
            },
            ResolvedExport {
                name: "fn_secret".to_owned(),
                import_symbol: None,
                undecorate: false,
                sym_id: None,
                forward_to: None,
                ordinal: 7,
                noname: false,
                data: false,
                private: true,
            },
            ResolvedExport {
                name: "exported_alias".to_owned(),
                import_symbol: Some("caller_sym".to_owned()),
                undecorate: false,
                sym_id: None,
                forward_to: None,
                ordinal: 8,
                noname: false,
                data: false,
                private: false,
            },
        ];

        let dir = std::env::temp_dir().join("mold_implib_unit_test");
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("mytest.lib");
        write_implib(&ctx, &p);

        let mf = MappedFile::must_open(&p);
        let ar = ArchiveFile::parse(mf);
        assert!(ar.lookup(b"fn_pub").is_some());
        assert!(ar.lookup(b"__imp_fn_pub").is_some());
        assert!(ar.lookup(b"fn_ord").is_some());
        assert!(ar.lookup(b"__imp_fn_ord").is_some());
        assert!(ar.lookup(b"__imp_g_data").is_some());
        assert!(ar.lookup(b"g_data").is_none());
        assert!(ar.lookup(b"fn_secret").is_none());

        let ord_off = ar.lookup(b"fn_ord").unwrap();
        let (_, bytes) = ar.read_member(ord_off).unwrap();
        assert_eq!(identify_file(bytes), FileKind::ImportObj);
        let imp = parse_import_object("m".into(), bytes, IMAGE_FILE_MACHINE_AMD64);
        assert_eq!(imp.name_type, IMPORT_ORDINAL);
        assert_eq!(imp.ordinal_or_hint, 5);
        assert_eq!(imp.dll_name, b"mytest.dll");

        let ea_off = ar.lookup(b"caller_sym").unwrap();
        let (_, ea_bytes) = ar.read_member(ea_off).unwrap();
        let ea = parse_import_object("ea".into(), ea_bytes, IMAGE_FILE_MACHINE_AMD64);
        assert_eq!(ea.name_type, IMPORT_NAME_EXPORTAS);
        assert_eq!(ea.symbol_name, b"caller_sym");
        assert_eq!(ea.import_name, b"exported_alias");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
