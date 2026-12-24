//! Full Windows PDB v7 generator (DBI, TPI/IPI hashes, GSI/PSI publics & globals,
//! `/names`, parallel `.debug$S` rewriter, `* Linker *` module, `/PDBSTRIPPED:`).

use std::borrow::Cow;
use std::path::PathBuf;

use mold_common::bytes::cstr_at;
use mold_common::endian::{read_ul16, read_ul32, write_ul16, write_ul32};
use mold_common::parallel::rayon;
use mold_common::parallel::rayon::prelude::*;

use crate::arch::Target;
use crate::context::Context;
use crate::cv::{
    self, CV_SIGNATURE_C13, MergedTypes, TPI_NUM_HASH_BUCKETS, TypeStreamBuilder,
    cv_hash_string_v1, cv_numeric_len, raw_crc32,
};
use crate::fxhash::{FxHashMap, FxHashSet, fx_hash64};
use crate::input_files::{ObjectFile, RelocTarget};
use crate::msf::write_msf_with_page_size;
use crate::pe::*;
use crate::symbol::{FileId, SymbolKind};

// Stream indices (matching canonical Microsoft / LLD layout)
const STREAM_LINK_INFO: usize = 5;
const STREAM_GSI: usize = 6;
const STREAM_PSI: usize = 7;
const STREAM_SYM_RECS: usize = 8;
const STREAM_TPI_HASH: usize = 9;
const STREAM_SEC_HDR: usize = 10;
const STREAM_NAMES: usize = 11;
const STREAM_IPI_HASH: usize = 12;
const FIRST_MOD_STREAM: usize = 13;

// PDB stream / header signatures
const PDB_STREAM_VERSION_VC70: u32 = 2000_0404;
const PDB_FEATURE_VC140: u32 = 2014_0508;
const DBI_STREAM_VER_SIG: u32 = 0xFFFF_FFFF;
const DBI_STREAM_VERSION_V70: u32 = 1999_0903;
const DBI_SC_VER60: u32 = 0xF12E_BA2D;
const TPI_STREAM_VERSION_V80: u32 = 2004_0203;
const GSI_HASH_HDR_SIG: u32 = 0xFFFF_FFFF;
const GSI_HASH_HDR_VER: u32 = 0xF12F_091A;
const IPHR_HASH: usize = 4096;
const NAMES_SIG: u32 = 0xEFFE_EFFE;

// C13 Subsection IDs
const DEBUG_S_SYMBOLS: u32 = 0xF1;
const DEBUG_S_LINES: u32 = 0xF2;
const DEBUG_S_STRINGTABLE: u32 = 0xF3;
const DEBUG_S_FILECHKSMS: u32 = 0xF4;
const DEBUG_S_INLINEELINES: u32 = 0xF6;

// CodeView Symbol Record Kinds (`S_*`)
const S_END: u16 = 0x0006;
const S_OBJNAME: u16 = 0x1101;
const S_THUNK32: u16 = 0x1102;
const S_BLOCK32: u16 = 0x1103;
const S_WITH32: u16 = 0x1104;
const S_LABEL32: u16 = 0x1105;
const S_CONSTANT: u16 = 0x1107;
const S_UDT: u16 = 0x1108;
const S_BPREL32: u16 = 0x110B;
const S_LDATA32: u16 = 0x110C;
const S_GDATA32: u16 = 0x110D;
const S_PUB32: u16 = 0x110E;
const S_LPROC32: u16 = 0x110F;
const S_GPROC32: u16 = 0x1110;
const S_REGREL32: u16 = 0x1111;
const S_LTHREAD32: u16 = 0x1112;
const S_GTHREAD32: u16 = 0x1113;
const S_PROCREF: u16 = 0x1125;
const S_LPROCREF: u16 = 0x1127;
const S_SEPCODE: u16 = 0x1132;
const S_SECTION: u16 = 0x1136;
const S_COFFGROUP: u16 = 0x1137;
const S_CALLSITEINFO: u16 = 0x1139;
const S_COMPILE3: u16 = 0x113C;
const S_ENVBLOCK: u16 = 0x113D;
const S_LOCAL: u16 = 0x113E;
const S_LPROC32_ID: u16 = 0x1146;
const S_GPROC32_ID: u16 = 0x1147;
const S_BUILDINFO: u16 = 0x114C;
const S_INLINESITE: u16 = 0x114D;
const S_INLINESITE_END: u16 = 0x114E;
const S_PROC_ID_END: u16 = 0x114F;
const S_FILESTATIC: u16 = 0x1153;
const S_LPROC32_DPC: u16 = 0x1155;
const S_LPROC32_DPC_ID: u16 = 0x1156;
const S_CALLEES: u16 = 0x115A;
const S_CALLERS: u16 = 0x115B;
const S_HEAPALLOCSITE: u16 = 0x115E;
const S_INLINEES: u16 = 0x1168;

/// Resolves PDB output path and initializes `ctx.debug.pdb_guid`, `pdb_age`, and `rsds_path`
/// before PE `.rdata` layout reserves space for the `RSDS` entry.
pub fn init_debug_layout<E: Target>(ctx: &mut Context<E>) {
    let pdb_path = resolve_pdb_path(ctx);
    let clean_pdb = canonical_pdb_display(&pdb_path);

    let rsds = if let Some(alt) = &ctx.args.pdb_alt_path {
        let s = alt.to_string_lossy();
        if s.contains("%_PDB%") {
            let fname = pdb_path
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_else(|| clean_pdb.clone());
            s.replace("%_PDB%", &fname)
        } else {
            s.into_owned()
        }
    } else {
        clean_pdb
    };

    ctx.debug.rsds_path = rsds.into_bytes();
    ctx.debug.pdb_age = 1;
    ctx.debug.pdb_guid = compute_pdb_guid(ctx);
}

fn canonical_pdb_display(pdb_path: &std::path::Path) -> String {
    let abs = std::path::absolute(pdb_path).unwrap_or_else(|_| pdb_path.to_path_buf());
    strip_verbatim_prefix(&abs.to_string_lossy())
}

pub fn resolve_pdb_path<E: Target>(ctx: &Context<E>) -> PathBuf {
    if let Some(p) = &ctx.args.pdb_path {
        return p.clone();
    }
    ctx.resolved_output_path().with_extension("pdb")
}

fn strip_verbatim_prefix(s: &str) -> String {
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        s.to_owned()
    }
}

fn is_empty_pdb_module(obj: &ObjectFile) -> bool {
    !obj.sections.iter().any(|s| {
        (s.live && s.raw_size > 0) || matches!(s.name, b".debug$S" | b".debug$T" | b".debug$P")
    })
}

fn compute_pdb_guid<E: Target>(ctx: &Context<E>) -> [u8; 16] {
    let active_objs: Vec<&ObjectFile> =
        ctx.objs.iter().filter(|o| !is_empty_pdb_module(o)).collect();
    let mut h1: u64 = 0x6c62_272e_07bb_0142 ^ u64::from(ctx.args.timestamp);
    let mut h2: u64 = 0x9e37_79b9_7f4a_7c15 ^ (active_objs.len() as u64);

    let mix = |acc: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *acc = acc.wrapping_mul(0x1000_0000_01b3).wrapping_add(u64::from(b));
            *acc ^= *acc >> 31;
        }
    };

    // Always derive the PDB GUID deterministically from content hashes (independent of time/PID).
    mix(&mut h1, ctx.args.machine.as_bytes());
    mix(&mut h2, &ctx.image_base.to_le_bytes());
    for obj in active_objs {
        mix(&mut h1, &obj.sections.len().to_le_bytes());
        for sec in &obj.sections {
            if sec.live {
                mix(&mut h1, &sec.raw_size.to_le_bytes());
                mix(&mut h2, &raw_crc32(sec.data).to_le_bytes());
            }
        }
    }
    for sp in &ctx.args.pdb_source_paths {
        mix(&mut h1, b"src");
        mix(&mut h1, sp.as_os_str().as_encoded_bytes());
    }
    for nv in &ctx.args.natvis {
        mix(&mut h2, b"natvis");
        for &b in nv.as_os_str().as_encoded_bytes() {
            let nb = if b == b'/' { b'\\' } else { b.to_ascii_lowercase() };
            mix(&mut h2, &[nb]);
        }
        if let Ok(data) = std::fs::read(nv) {
            mix(&mut h1, &raw_crc32(&data).to_le_bytes());
            mix(&mut h2, &(data.len() as u64).to_le_bytes());
        }
    }

    let mut guid = [0u8; 16];
    guid[0..8].copy_from_slice(&h1.to_le_bytes());
    guid[8..16].copy_from_slice(&h2.to_le_bytes());
    guid[6] = (guid[6] & 0x0F) | 0x40;
    guid[8] = (guid[8] & 0x3F) | 0x80;
    guid
}

/// Generates the full `.pdb` (and optional `/PDBSTRIPPED:` `.pdb`) after linking.
pub fn write_pdb<E: Target>(ctx: &Context<E>) {
    let _t = ctx.timer("write_pdb");
    let pdb_path = resolve_pdb_path(ctx);
    let pdb_display = canonical_pdb_display(&pdb_path);

    // 1. Merge `.debug$T` / `.debug$H` / `.debug$P` / TypeServers into global TPI & IPI
    let merged = cv::merge_all_types(ctx);

    // Leave objects with neither live sections nor debug info out of the PDB module list (4f270c43d).
    let mut active_objs: Vec<usize> = Vec::with_capacity(ctx.objs.len());
    let mut obj_to_mod: Vec<Option<usize>> = vec![None; ctx.objs.len()];
    for (obj_idx, obj) in ctx.objs.iter().enumerate() {
        if !is_empty_pdb_module(obj) {
            obj_to_mod[obj_idx] = Some(active_objs.len());
            active_objs.push(obj_idx);
        }
    }

    // 2. Collect file checksums in parallel, then intern `/names` string table (PDB path first at offset 1 just like LLD)
    let prep_files: Vec<(Vec<RawFileChecksum>, FxHashMap<(usize, u32), u32>)> = active_objs
        .par_iter()
        .map(|&obj_idx| prepare_obj_file_checksums(&ctx.objs[obj_idx], ctx))
        .collect();

    let mut names = StringTableBuilder::new();
    let pdb_ni = names.intern(pdb_display.as_bytes());
    let mut mod_file_tables: Vec<Vec<FileChecksumEntry>> = Vec::with_capacity(prep_files.len());
    let mut mod_file_maps: Vec<FxHashMap<(usize, u32), u32>> = Vec::with_capacity(prep_files.len());
    for (raw_entries, off_map) in prep_files {
        let mut entries = Vec::with_capacity(raw_entries.len());
        for raw in raw_entries {
            let name_id = names.intern(raw.norm_fname.as_ref());
            entries.push(FileChecksumEntry {
                name_id,
                checksum_len: raw.checksum_len,
                checksum_kind: raw.checksum_kind,
                checksum: raw.checksum,
            });
        }
        mod_file_tables.push(entries);
        mod_file_maps.push(off_map);
    }

    // 3. Rewrite all active module `.debug$S` streams in parallel
    let mut rewritten_mods: Vec<RewrittenModule> = active_objs
        .par_iter()
        .enumerate()
        .map(|(mod_idx, &obj_idx)| {
            rewrite_module_debug_s(
                ctx,
                obj_idx,
                mod_idx,
                &ctx.objs[obj_idx],
                &merged,
                &mod_file_tables[mod_idx],
                &mod_file_maps[mod_idx],
            )
        })
        .collect();
    deduplicate_globals(&mut rewritten_mods);

    // 4. Collect `* Linker *` module stream + section headers + section contributions + section map
    let linker_mod_stream = build_linker_module_stream(ctx, &pdb_display);
    let sec_hdr_stream = build_section_headers_stream(ctx);
    let sec_map_bytes = build_section_map(ctx);
    let sec_contribs_bytes = build_section_contribs(ctx, &obj_to_mod);
    let ec_substream = {
        let mut ec = StringTableBuilder::new();
        ec.intern(pdb_display.as_bytes());
        ec.finish()
    };
    let linker_sym_len = linker_mod_stream.len() as u32 - 4;
    let linker_bytes = {
        let mut v = linker_mod_stream;
        v.extend_from_slice(&0u32.to_le_bytes()); // GlobalRefs size = 0
        v
    };
    let total_mods = rewritten_mods.len() + 1;

    // 5 & 6 & 7. Build Globals/Publics, TPI/IPI & Hashes, DBI, `/names` in parallel before moving `rewritten_mods`!
    let ((sym_recs_stream, gsi_stream, psi_stream, stripped_sym_recs, stripped_psi), ((tpi_stream, ipi_stream, tpi_hash_stream, ipi_hash_stream), (dbi_stream, names_stream))) =
        rayon::join(
            || build_globals_and_publics(ctx, &merged, &rewritten_mods),
            || {
                rayon::join(
                    || {
                        let ((tpi_s, ipi_s), (tpi_h, ipi_h)) = rayon::join(
                            || {
                                rayon::join(
                                    || serialize_type_stream(&merged.tpi, STREAM_TPI_HASH as u16),
                                    || serialize_type_stream(&merged.ipi, STREAM_IPI_HASH as u16),
                                )
                            },
                            || {
                                rayon::join(
                                    || serialize_tpi_hash_stream(&merged.tpi),
                                    || serialize_tpi_hash_stream(&merged.ipi),
                                )
                            },
                        );
                        (tpi_s, ipi_s, tpi_h, ipi_h)
                    },
                    || {
                        let dbi = build_dbi_stream(
                            ctx,
                            &active_objs,
                            &rewritten_mods,
                            total_mods,
                            pdb_ni,
                            linker_sym_len,
                            &sec_contribs_bytes,
                            &sec_map_bytes,
                            &mod_file_tables,
                            &names,
                            &ec_substream,
                            false,
                        );
                        let nm = ();
                        (dbi, nm)
                    },
                )
            },
        );
    let _ = names_stream;

    let mut named_streams: Vec<(Vec<u8>, u32)> = vec![
        (b"/LinkInfo".to_vec(), STREAM_LINK_INFO as u32),
        (b"/names".to_vec(), STREAM_NAMES as u32),
    ];
    let mut source_streams = build_natvis_streams(
        FIRST_MOD_STREAM + total_mods,
        &ctx.args.natvis,
        &mut names,
        &mut named_streams,
    );
    let names_stream = names.finish();

    let pdb_info_stream = build_pdb_info_stream(
        ctx.debug.pdb_guid,
        ctx.debug.pdb_age,
        &named_streams,
    );

    let mut streams: Vec<Vec<u8>> =
        Vec::with_capacity(FIRST_MOD_STREAM + total_mods + source_streams.len());
    streams.extend([
        Vec::new(),      // 0: Old MSF Dir
        pdb_info_stream, // 1: PDB Info
        tpi_stream,      // 2: TPI
        dbi_stream,      // 3: DBI
        ipi_stream,      // 4: IPI
        Vec::new(),      // 5: /LinkInfo
        gsi_stream,      // 6: GSI Globals
        psi_stream,      // 7: PSI Publics
        sym_recs_stream, // 8: Symbol Records
        tpi_hash_stream, // 9: TPI Hash
        sec_hdr_stream,  // 10: Section Headers
        names_stream,    // 11: /names
        ipi_hash_stream, // 12: IPI Hash
    ]);
    for m in rewritten_mods {
        streams.push(m.bytes);
    }
    streams.push(linker_bytes);
    streams.append(&mut source_streams);

    mold_common::error::checkpoint();
    let stream_slices: Vec<Option<&[u8]>> = streams.iter().map(|v| Some(v.as_slice())).collect();
    write_msf_with_page_size(&pdb_path, &stream_slices, ctx.args.pdb_page_size);

    // 8. Optional `/PDBSTRIPPED:<path>` public-only PDB
    if let Some(stripped_path) = &ctx.args.pdb_stripped_path {
        let stripped_sec_hdr = std::mem::take(&mut streams[10]);
        drop(streams);
        let empty_tpi = TypeStreamBuilder::new();
        let empty_ipi = TypeStreamBuilder::new();
        let empty_names = StringTableBuilder::new();
        let empty_ec = StringTableBuilder::new().finish();
        let stripped_dbi = build_dbi_stream(
            ctx,
            &[],
            &[],
            0,
            0,
            0,
            &[],
            &sec_map_bytes,
            &[],
            &empty_names,
            &empty_ec,
            true,
        );
        let stripped_info = build_pdb_info_stream(
            ctx.debug.pdb_guid,
            ctx.debug.pdb_age,
            &[(b"/LinkInfo".to_vec(), STREAM_LINK_INFO as u32)],
        );
        let stripped_gsi = build_empty_gsi_stream();
        let s_streams = [
            Vec::new(),
            stripped_info,
            serialize_type_stream(&empty_tpi, STREAM_TPI_HASH as u16),
            stripped_dbi,
            serialize_type_stream(&empty_ipi, STREAM_IPI_HASH as u16),
            Vec::new(),
            stripped_gsi,
            stripped_psi,
            stripped_sym_recs,
            serialize_tpi_hash_stream(&empty_tpi),
            stripped_sec_hdr,
            Vec::new(),
            serialize_tpi_hash_stream(&empty_ipi),
        ];
        let slices: Vec<Option<&[u8]>> = s_streams.iter().map(|v| Some(v.as_slice())).collect();
        write_msf_with_page_size(stripped_path, &slices, ctx.args.pdb_page_size);
    }
}

struct FileChecksumEntry {
    name_id: u32,
    checksum_len: u8,
    checksum_kind: u8,
    checksum: [u8; 32],
}

struct StringTableBuilder {
    buf: Vec<u8>,
    /// Open-addressing `(fx_hash64(s), id_offset)` where `id_offset == 0` is empty.
    slots: Vec<(u64, u32)>,
    offsets: Vec<u32>,
}

impl StringTableBuilder {
    fn new() -> Self {
        Self {
            buf: vec![0u8],
            slots: vec![(0, 0); 2048],
            offsets: Vec::with_capacity(512),
        }
    }

    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(2048);
        let mask = new_cap - 1;
        let mut next = vec![(0u64, 0u32); new_cap];
        for &(h, id) in &self.slots {
            if id == 0 {
                continue;
            }
            let mut slot = (h as usize) & mask;
            while next[slot].1 != 0 {
                slot = (slot + 1) & mask;
            }
            next[slot] = (h, id);
        }
        self.slots = next;
    }

    fn intern(&mut self, s: &[u8]) -> u32 {
        let h = fx_hash64(s);
        let mask = self.slots.len() - 1;
        let mut slot = (h as usize) & mask;
        loop {
            let (eh, eid) = self.slots[slot];
            if eid == 0 {
                break;
            }
            if eh == h && self.string_at(eid) == s {
                return eid;
            }
            slot = (slot + 1) & mask;
        }
        let id = self.buf.len() as u32;
        self.buf.extend_from_slice(s);
        self.buf.push(0);
        self.offsets.push(id);
        if (self.offsets.len() + 1) * 10 >= self.slots.len() * 7 {
            self.grow();
            let mask = self.slots.len() - 1;
            let mut nslot = (h as usize) & mask;
            while self.slots[nslot].1 != 0 {
                nslot = (nslot + 1) & mask;
            }
            self.slots[nslot] = (h, id);
        } else {
            self.slots[slot] = (h, id);
        }
        id
    }

    #[inline]
    fn string_at(&self, id: u32) -> &[u8] {
        cstr_at(&self.buf, id as usize)
    }

    fn finish(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&NAMES_SIG.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // HashVersion = 1
        out.extend_from_slice(&(self.buf.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.buf);

        let bucket_count = (self.offsets.len() * 2 + 1).next_power_of_two().max(4);
        let mut buckets = vec![0u32; bucket_count];
        for &id in &self.offsets {
            let s = self.string_at(id);
            let mut slot = (cv_hash_string_v1(s) as usize) % bucket_count;
            while buckets[slot] != 0 {
                slot = (slot + 1) % bucket_count;
            }
            buckets[slot] = id;
        }
        out.extend_from_slice(&(bucket_count as u32).to_le_bytes());
        for b in buckets {
            out.extend_from_slice(&b.to_le_bytes());
        }
        out.extend_from_slice(&(self.offsets.len() as u32).to_le_bytes());
        out
    }
}

struct RawFileChecksum {
    norm_fname: Cow<'static, [u8]>,
    checksum_len: u8,
    checksum_kind: u8,
    checksum: [u8; 32],
}

fn normalize_source_path<E: Target>(ctx: &Context<E>, raw: &'static [u8]) -> Cow<'static, [u8]> {
    if ctx.args.pdb_source_paths.is_empty() {
        return Cow::Borrowed(raw);
    }
    let s = String::from_utf8_lossy(raw);
    let p = std::path::Path::new(s.as_ref());
    if p.is_relative() {
        for base in &ctx.args.pdb_source_paths {
            let joined = base.join(p);
            if joined.exists() {
                return Cow::Owned(joined.to_string_lossy().into_owned().into_bytes());
            }
        }
    }
    Cow::Borrowed(raw)
}

#[inline]
fn resolve_file_id(
    file_off_map: &FxHashMap<(usize, u32), u32>,
    sec_idx: usize,
    old_fid: u32,
) -> Option<u32> {
    file_off_map
        .get(&(sec_idx, old_fid))
        .copied()
        .or_else(|| file_off_map.get(&(usize::MAX, old_fid)).copied())
}

fn find_section_strtab(sec_data: &'static [u8]) -> Option<&'static [u8]> {
    let mut cur = sec_data.get(4..)?;
    while cur.len() >= 8 {
        let stype = read_ul32(&cur[0..4]);
        let slen = read_ul32(&cur[4..8]) as usize;
        let body = cur.get(8..8 + slen)?;
        if stype == DEBUG_S_STRINGTABLE {
            return Some(body);
        }
        let step = align4(8 + slen);
        cur = cur.get(step..).unwrap_or(&[]);
    }
    None
}

fn prepare_obj_file_checksums<E: Target>(
    obj: &ObjectFile,
    ctx: &Context<E>,
) -> (Vec<RawFileChecksum>, FxHashMap<(usize, u32), u32>) {
    let mut entries = Vec::new();
    let mut off_map = FxHashMap::default();
    let mut cur_c13_off = 0u32;

    let first_obj_strtab: &'static [u8] = obj
        .sections
        .iter()
        .find_map(|sec| {
            if sec.name == b".debug$S"
                && sec.data.len() >= 4
                && read_ul32(&sec.data[0..4]) == CV_SIGNATURE_C13
            {
                find_section_strtab(sec.data)
            } else {
                None
            }
        })
        .unwrap_or(&[]);

    for (sec_idx, sec) in obj.sections.iter().enumerate() {
        if sec.name != b".debug$S"
            || sec.data.len() < 4
            || read_ul32(&sec.data[0..4]) != CV_SIGNATURE_C13
        {
            continue;
        }
        let sec_strtab = find_section_strtab(sec.data).unwrap_or(first_obj_strtab);
        let mut cur = &sec.data[4..];
        while cur.len() >= 8 {
            let stype = read_ul32(&cur[0..4]);
            let slen = read_ul32(&cur[4..8]) as usize;
            let Some(body) = cur.get(8..8 + slen) else { break };
            if stype == DEBUG_S_FILECHKSMS {
                let mut pos = 0usize;
                while pos + 6 <= body.len() {
                    let str_off = read_ul32(&body[pos..pos + 4]) as usize;
                    let c_len = body[pos + 4];
                    let c_kind = body[pos + 5];
                    let mut csum = [0u8; 32];
                    let disk_len = usize::from(c_len);
                    let copy_len = disk_len.min(32);
                    if pos + 6 + disk_len > body.len() {
                        break;
                    }
                    csum[..copy_len].copy_from_slice(&body[pos + 6..pos + 6 + copy_len]);
                    if !off_map.contains_key(&(sec_idx, pos as u32)) {
                        let raw_fname = cstr_at(sec_strtab, str_off);
                        let norm_fname = normalize_source_path(ctx, raw_fname);
                        off_map.insert((sec_idx, pos as u32), cur_c13_off);
                        off_map.entry((usize::MAX, pos as u32)).or_insert(cur_c13_off);
                        let stored_len = copy_len as u8;
                        let rec_len = align4(6 + usize::from(stored_len)) as u32;
                        entries.push(RawFileChecksum {
                            norm_fname,
                            checksum_len: stored_len,
                            checksum_kind: c_kind,
                            checksum: csum,
                        });
                        cur_c13_off += rec_len;
                    }
                    pos += align4(6 + disk_len);
                }
            }
            let step = align4(8 + slen);
            cur = cur.get(step..).unwrap_or(&[]);
        }
    }
    (entries, off_map)
}

#[derive(Clone)]
struct GlobalProcRef {
    is_global: bool,
    ib_sym: u32,
    imod: u16,
    name: &'static [u8],
}

struct RewrittenModule {
    bytes: Vec<u8>,
    sym_bytes_len: u32,
    c13_bytes_len: u32,
    proc_refs: Vec<GlobalProcRef>,
    /// Live `S_GDATA32` / `S_GTHREAD32` / `S_CONSTANT` / `S_UDT` raw symbol records to publish in GSI
    global_syms: Vec<(Vec<u8>, Vec<u8>)>, // (name, record_bytes)
}

#[inline]
fn is_dedupable_global(rec: &[u8]) -> bool {
    rec.len() >= 4 && matches!(read_ul16(&rec[2..4]), S_UDT | S_CONSTANT)
}

// Compare full remapped records: the same name can denote different types or values.
fn deduplicate_globals_batch(mods: &mut [RewrittenModule]) {
    let mut seen: FxHashSet<Box<[u8]>> = FxHashSet::default();
    for m in mods {
        m.global_syms.retain(|(_, rec)| {
            if !is_dedupable_global(rec) {
                return true;
            }
            if seen.contains(rec.as_slice()) {
                return false;
            }
            seen.insert(rec.as_slice().into());
            true
        });
    }
}

fn deduplicate_globals(mods: &mut [RewrittenModule]) {
    const MODULES_PER_BATCH: usize = 1024;
    if mods.len() > MODULES_PER_BATCH {
        mods.par_chunks_mut(MODULES_PER_BATCH)
            .for_each(deduplicate_globals_batch);
    }
    deduplicate_globals_batch(mods);
}

#[derive(Clone, Copy)]
struct ResolvedTarget {
    live: bool,
    seg: u16,
    off: u32,
}

fn resolve_reloc_target<E: Target>(
    ctx: &Context<E>,
    obj: &ObjectFile,
    sym_idx: u32,
) -> ResolvedTarget {
    let Some(&rt) = obj.reloc_targets.get(sym_idx as usize) else {
        return ResolvedTarget { live: false, seg: 0, off: 0 };
    };
    match rt {
        RelocTarget::Section { sec_idx, value } => {
            let mut target_obj = obj;
            let mut target_sec = &obj.sections[sec_idx as usize];
            if let Some((fold_o, fold_s)) = target_sec.folded_into {
                target_obj = &ctx.objs[fold_o as usize];
                target_sec = &target_obj.sections[fold_s as usize];
            }
            if !target_sec.live {
                return ResolvedTarget { live: false, seg: 0, off: 0 };
            }
            let _ = target_obj;
            let seg = (target_sec.out_sec_idx + 1) as u16;
            let off = (target_sec.out_offset as u64).wrapping_add(value) as u32;
            ResolvedTarget { live: true, seg, off }
        }
        RelocTarget::Global(gid) => {
            let sym = &ctx.symbols.syms[gid as usize];
            match sym.kind {
                SymbolKind::DefinedSection => {
                    let Some(FileId::Obj(obj_idx)) = sym.file else {
                        return ResolvedTarget { live: false, seg: 0, off: 0 };
                    };
                    let mut target_sec = &ctx.objs[obj_idx as usize].sections[sym.index as usize];
                    if let Some((fold_o, fold_s)) = target_sec.folded_into {
                        target_sec = &ctx.objs[fold_o as usize].sections[fold_s as usize];
                    }
                    if !target_sec.live {
                        return ResolvedTarget { live: false, seg: 0, off: 0 };
                    }
                    let seg = (target_sec.out_sec_idx + 1) as u16;
                    let off = (target_sec.out_offset as u64).wrapping_add(sym.value) as u32;
                    ResolvedTarget { live: true, seg, off }
                }
                SymbolKind::DefinedAbsolute => ResolvedTarget {
                    live: true,
                    seg: (ctx.output_sections.len() + 1) as u16,
                    off: sym.value as u32,
                },
                SymbolKind::DefinedImageBase => ResolvedTarget {
                    live: true,
                    seg: (ctx.output_sections.len() + 1) as u16,
                    off: 0,
                },
                _ if sym.out_sec_idx > 0 && sym.rva >= sym.out_sec_rva => ResolvedTarget {
                    live: true,
                    seg: sym.out_sec_idx,
                    off: (sym.rva - sym.out_sec_rva) as u32,
                },
                _ => ResolvedTarget { live: false, seg: 0, off: 0 },
            }
        }
        RelocTarget::Absolute(val) => ResolvedTarget {
            live: true,
            seg: (ctx.output_sections.len() + 1) as u16,
            off: val as u32,
        },
        RelocTarget::None => ResolvedTarget { live: true, seg: 0, off: 0 },
    }
}

fn rewrite_module_debug_s<E: Target>(
    ctx: &Context<E>,
    obj_idx: usize,
    mod_idx: usize,
    obj: &ObjectFile,
    merged: &MergedTypes,
    file_entries: &[FileChecksumEntry],
    file_off_map: &FxHashMap<(usize, u32), u32>,
) -> RewrittenModule {
    let mut sym_out = Vec::new();
    sym_out.extend_from_slice(&CV_SIGNATURE_C13.to_le_bytes());

    let mut c13_out = Vec::new();
    let mut proc_refs = Vec::new();
    let mut global_syms = Vec::new();
    let imod = (mod_idx + 1) as u16;

    for (sec_idx, sec) in obj.sections.iter().enumerate() {
        if sec.name != b".debug$S" || sec.data.len() < 4 || read_ul32(&sec.data[0..4]) != CV_SIGNATURE_C13 {
            continue;
        }
        // Skip associative `.debug$S` belonging to discarded COMDAT or GC'd section
        if let Some(assoc_idx) = sec.comdat_assoc_sec
            && obj.sections.get(assoc_idx as usize).is_some_and(|s| !s.live)
        {
            continue;
        }

        let data = sec.data;
        let relocs = sec.relocs;
        let mut cursor = 4usize;

        while cursor + 8 <= data.len() {
            let stype = read_ul32(&data[cursor..cursor + 4]);
            let slen = read_ul32(&data[cursor + 4..cursor + 8]) as usize;
            let body_start = cursor + 8;
            let Some(body_end) = body_start.checked_add(slen).filter(|&e| e <= data.len()) else {
                break;
            };
            let body = &data[body_start..body_end];

            match stype {
                DEBUG_S_SYMBOLS => {
                    rewrite_sym_subsection(
                        ctx,
                        obj_idx,
                        sec_idx,
                        obj,
                        merged,
                        imod,
                        body,
                        body_start as u32,
                        relocs,
                        file_off_map,
                        &mut sym_out,
                        &mut proc_refs,
                        &mut global_syms,
                    );
                }
                DEBUG_S_LINES => {
                    rewrite_lines_subsection(
                        ctx,
                        sec_idx,
                        obj,
                        body,
                        body_start as u32,
                        relocs,
                        file_off_map,
                        &mut c13_out,
                    );
                }
                DEBUG_S_INLINEELINES => {
                    rewrite_inlinee_lines_subsection(
                        obj_idx,
                        sec_idx,
                        merged,
                        body,
                        file_off_map,
                        &mut c13_out,
                    );
                }
                DEBUG_S_STRINGTABLE | DEBUG_S_FILECHKSMS => {}
                _ => {
                    // Preserve any unknown subsection (e.g. FrameData / CrossScope) cleanly
                    c13_out.extend_from_slice(&stype.to_le_bytes());
                    c13_out.extend_from_slice(&(body.len() as u32).to_le_bytes());
                    c13_out.extend_from_slice(body);
                    while c13_out.len() % 4 != 0 {
                        c13_out.push(0);
                    }
                }
            }

            cursor = align4(body_end);
        }
    }

    // Emit merged FileChecksums subsection (0xF4) for this module
    if !file_entries.is_empty() {
        let mut chksum_body = Vec::new();
        for fe in file_entries {
            chksum_body.extend_from_slice(&fe.name_id.to_le_bytes());
            chksum_body.push(fe.checksum_len);
            chksum_body.push(fe.checksum_kind);
            chksum_body.extend_from_slice(&fe.checksum[..usize::from(fe.checksum_len)]);
            while chksum_body.len() % 4 != 0 {
                chksum_body.push(0);
            }
        }
        c13_out.extend_from_slice(&DEBUG_S_FILECHKSMS.to_le_bytes());
        c13_out.extend_from_slice(&(chksum_body.len() as u32).to_le_bytes());
        c13_out.extend_from_slice(&chksum_body);
    }

    let sym_bytes_len = sym_out.len() as u32;
    let c13_bytes_len = c13_out.len() as u32;
    let mut bytes = sym_out;
    bytes.extend_from_slice(&c13_out);
    bytes.extend_from_slice(&0u32.to_le_bytes()); // GlobalRefs size = 0

    RewrittenModule {
        bytes,
        sym_bytes_len,
        c13_bytes_len,
        proc_refs,
        global_syms,
    }
}

#[allow(clippy::too_many_arguments)]
fn rewrite_sym_subsection<E: Target>(
    ctx: &Context<E>,
    obj_idx: usize,
    sec_idx: usize,
    obj: &ObjectFile,
    merged: &MergedTypes,
    imod: u16,
    body: &'static [u8],
    sec_base: u32,
    relocs: &[CoffReloc],
    file_off_map: &FxHashMap<(usize, u32), u32>,
    out: &mut Vec<u8>,
    proc_refs: &mut Vec<GlobalProcRef>,
    global_syms: &mut Vec<(Vec<u8>, Vec<u8>)>,
) {
    let mut scope_stack: Vec<usize> = Vec::new();
    let mut dead_depth = 0usize;
    let mut pos = 0usize;
    let mut rec_buf = Vec::with_capacity(128);

    while pos + 4 <= body.len() {
        let raw_len = read_ul16(&body[pos..pos + 2]) as usize;
        let total = 2usize + raw_len;
        if total < 4 || pos + total > body.len() {
            break;
        }
        let rec = &body[pos..pos + total];
        let rec_sec_off = sec_base + pos as u32;
        let raw_kind = read_ul16(&rec[2..4]);
        pos += total;

        let opens_scope = matches!(
            raw_kind,
            S_GPROC32 | S_LPROC32 | S_GPROC32_ID | S_LPROC32_ID | S_LPROC32_DPC | S_LPROC32_DPC_ID
                | S_BLOCK32 | S_WITH32 | S_THUNK32 | S_SEPCODE | S_INLINESITE
        );
        let closes_scope = matches!(raw_kind, S_END | S_PROC_ID_END | S_INLINESITE_END);

        if dead_depth > 0 {
            if opens_scope {
                dead_depth += 1;
            } else if closes_scope {
                dead_depth -= 1;
            }
            continue;
        }

        if closes_scope {
            let end_off = out.len() as u32;
            if let Some(parent_off) = scope_stack.pop() {
                write_ul32(&mut out[parent_off + 8..parent_off + 12], end_off);
            }
            let out_kind = if raw_kind == S_PROC_ID_END { S_END } else { raw_kind };
            out.extend_from_slice(&2u16.to_le_bytes());
            out.extend_from_slice(&out_kind.to_le_bytes());
            continue;
        }

        // Check if this record has a primary code/data section relocation pointing to a dead section
        let mut target_dead = false;
        let rec_end_off = rec_sec_off + total as u32;
        for r in relocs_in_range(relocs, rec_sec_off, rec_end_off) {
            let rt = resolve_reloc_target(ctx, obj, r.symbol_table_index.get());
            if !rt.live {
                target_dead = true;
                break;
            }
        }
        if target_dead
            && matches!(
                raw_kind,
                S_GPROC32 | S_LPROC32 | S_GPROC32_ID | S_LPROC32_ID | S_LPROC32_DPC | S_LPROC32_DPC_ID
                    | S_GDATA32 | S_LDATA32 | S_GTHREAD32 | S_LTHREAD32 | S_THUNK32 | S_BLOCK32
                    | S_WITH32 | S_SEPCODE | S_LABEL32
            )
        {
            if opens_scope {
                dead_depth = 1;
            }
            continue;
        }

        rec_buf.clear();
        rec_buf.extend_from_slice(rec);
        while rec_buf.len() % 4 != 0 {
            rec_buf.push(0);
        }
        let rec_len_val = (rec_buf.len() - 2) as u16;
        write_ul16(&mut rec_buf[0..2], rec_len_val);

        // Apply SECREL & SECTION relocations inside `rec_buf`
        for r in relocs_in_range(relocs, rec_sec_off, rec_end_off) {
            let in_rec = (r.virtual_address.get() - rec_sec_off) as usize;
            let rt = resolve_reloc_target(ctx, obj, r.symbol_table_index.get());
            if !rt.live {
                continue;
            }
            let rtype = r.reloc_type.get();
            if is_secrel_reloc::<E>(rtype) && in_rec + 4 <= rec_buf.len() {
                let addend = read_ul32(&rec_buf[in_rec..in_rec + 4]);
                write_ul32(&mut rec_buf[in_rec..in_rec + 4], rt.off.wrapping_add(addend));
            } else if is_section_reloc::<E>(rtype) && in_rec + 2 <= rec_buf.len() {
                write_ul16(&mut rec_buf[in_rec..in_rec + 2], rt.seg);
            }
        }

        // Remap TypeIndex / IPI Index fields + lower *_ID proc records
        let out_rec_off = out.len() as u32;
        match raw_kind {
            S_GPROC32_ID | S_LPROC32_ID | S_LPROC32_DPC_ID => {
                let lowered = match raw_kind {
                    S_GPROC32_ID => S_GPROC32,
                    S_LPROC32_ID => S_LPROC32,
                    _ => S_LPROC32_DPC,
                };
                write_ul16(&mut rec_buf[2..4], lowered);
                if rec_buf.len() >= 32 {
                    let old_id = read_ul32(&rec_buf[28..32]);
                    let m = merged.map_local_id(obj_idx, old_id);
                    let proc_tpi = if m.is_ipi {
                        merged.func_id_to_type.get(&m.ti).copied().unwrap_or(0)
                    } else {
                        m.ti
                    };
                    write_ul32(&mut rec_buf[28..32], proc_tpi);
                }
                if rec_buf.len() >= 40 {
                    let pname = cstr_at(rec, 39);
                    proc_refs.push(GlobalProcRef {
                        is_global: raw_kind == S_GPROC32_ID,
                        ib_sym: out_rec_off,
                        imod,
                        name: pname,
                    });
                }
            }
            S_GPROC32 | S_LPROC32 | S_LPROC32_DPC => {
                if rec_buf.len() >= 32 {
                    let old_ti = read_ul32(&rec_buf[28..32]);
                    let new_ti = merged.map_local_ti(obj_idx, old_ti).ti;
                    write_ul32(&mut rec_buf[28..32], new_ti);
                }
                if rec_buf.len() >= 40 {
                    let pname = cstr_at(rec, 39);
                    proc_refs.push(GlobalProcRef {
                        is_global: raw_kind == S_GPROC32,
                        ib_sym: out_rec_off,
                        imod,
                        name: pname,
                    });
                }
            }
            S_LOCAL | S_BUILDINFO | S_CONSTANT | S_UDT => {
                if rec_buf.len() >= 8 {
                    let old_ti = read_ul32(&rec_buf[4..8]);
                    let new_ti = if raw_kind == S_BUILDINFO {
                        merged.map_local_id(obj_idx, old_ti).ti
                    } else {
                        merged.map_local_ti(obj_idx, old_ti).ti
                    };
                    write_ul32(&mut rec_buf[4..8], new_ti);
                    if raw_kind == S_UDT {
                        let name = cstr_at(&rec_buf, 8).to_vec();
                        global_syms.push((name, rec_buf.clone()));
                    } else if raw_kind == S_CONSTANT
                        && let Some(nlen) = cv_numeric_len(&rec_buf[8..])
                    {
                        let name = cstr_at(&rec_buf, 8 + nlen).to_vec();
                        global_syms.push((name, rec_buf.clone()));
                    }
                }
            }
            S_GDATA32 | S_LDATA32 | S_GTHREAD32 | S_LTHREAD32 => {
                if rec_buf.len() >= 15 {
                    let old_ti = read_ul32(&rec_buf[4..8]);
                    let new_ti = merged.map_local_ti(obj_idx, old_ti).ti;
                    write_ul32(&mut rec_buf[4..8], new_ti);
                    if raw_kind == S_GDATA32 || raw_kind == S_GTHREAD32 {
                        let name = cstr_at(&rec_buf, 14).to_vec();
                        global_syms.push((name, rec_buf.clone()));
                    }
                }
            }
            S_BPREL32 | S_REGREL32 => {
                if rec_buf.len() >= 12 {
                    let old_ti = read_ul32(&rec_buf[8..12]);
                    let new_ti = merged.map_local_ti(obj_idx, old_ti).ti;
                    write_ul32(&mut rec_buf[8..12], new_ti);
                }
            }
            S_CALLSITEINFO | S_HEAPALLOCSITE => {
                if rec_buf.len() >= 16 {
                    let old_ti = read_ul32(&rec_buf[12..16]);
                    let new_ti = merged.map_local_ti(obj_idx, old_ti).ti;
                    write_ul32(&mut rec_buf[12..16], new_ti);
                }
            }
            S_INLINESITE => {
                if rec_buf.len() >= 16 {
                    let old_id = read_ul32(&rec_buf[12..16]);
                    let new_id = merged.map_local_id(obj_idx, old_id).ti;
                    write_ul32(&mut rec_buf[12..16], new_id);
                }
            }
            S_CALLEES | S_CALLERS | S_INLINEES => {
                if rec_buf.len() >= 8 {
                    let count = read_ul32(&rec_buf[4..8]) as usize;
                    for i in 0..count {
                        let off = 8 + i * 4;
                        if off + 4 > rec_buf.len() {
                            break;
                        }
                        let old_id = read_ul32(&rec_buf[off..off + 4]);
                        let new_id = merged.map_local_id(obj_idx, old_id).ti;
                        write_ul32(&mut rec_buf[off..off + 4], new_id);
                    }
                }
            }
            S_FILESTATIC => {
                if rec_buf.len() >= 12 {
                    let old_ti = read_ul32(&rec_buf[4..8]);
                    let new_ti = merged.map_local_ti(obj_idx, old_ti).ti;
                    write_ul32(&mut rec_buf[4..8], new_ti);
                    let old_file = read_ul32(&rec_buf[8..12]);
                    if let Some(new_file) = resolve_file_id(file_off_map, sec_idx, old_file) {
                        write_ul32(&mut rec_buf[8..12], new_file);
                    }
                }
            }
            _ => {}
        }

        if opens_scope {
            if let Some(&parent_off) = scope_stack.last()
                && rec_buf.len() >= 8
            {
                write_ul32(&mut rec_buf[4..8], parent_off as u32);
            }
            scope_stack.push(out.len());
        }
        out.extend_from_slice(&rec_buf);
    }
}

fn rewrite_lines_subsection<E: Target>(
    ctx: &Context<E>,
    sec_idx: usize,
    obj: &ObjectFile,
    body: &[u8],
    sec_base: u32,
    relocs: &[CoffReloc],
    file_off_map: &FxHashMap<(usize, u32), u32>,
    out: &mut Vec<u8>,
) {
    if body.len() < 12 {
        return;
    }
    let mut buf = body.to_vec();
    for r in relocs_in_range(relocs, sec_base, sec_base + 8) {
        let in_rec = (r.virtual_address.get() - sec_base) as usize;
        let rt = resolve_reloc_target(ctx, obj, r.symbol_table_index.get());
        if !rt.live {
            return;
        }
        let rtype = r.reloc_type.get();
        if is_secrel_reloc::<E>(rtype) && in_rec == 0 {
            let add = read_ul32(&buf[0..4]);
            write_ul32(&mut buf[0..4], rt.off.wrapping_add(add));
        } else if is_section_reloc::<E>(rtype) && in_rec == 4 {
            write_ul16(&mut buf[4..6], rt.seg);
        }
    }

    // Rewrite FileChecksums offset in each FileBlock
    let mut pos = 12usize;
    while pos + 12 <= buf.len() {
        let old_fid = read_ul32(&buf[pos..pos + 4]);
        let blk_size = read_ul32(&buf[pos + 8..pos + 12]) as usize;
        if blk_size < 12 || pos + blk_size > buf.len() {
            break;
        }
        if let Some(new_fid) = resolve_file_id(file_off_map, sec_idx, old_fid) {
            write_ul32(&mut buf[pos..pos + 4], new_fid);
        }
        pos += blk_size;
    }

    out.extend_from_slice(&DEBUG_S_LINES.to_le_bytes());
    out.extend_from_slice(&(buf.len() as u32).to_le_bytes());
    out.extend_from_slice(&buf);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn rewrite_inlinee_lines_subsection(
    obj_idx: usize,
    sec_idx: usize,
    merged: &MergedTypes,
    body: &[u8],
    file_off_map: &FxHashMap<(usize, u32), u32>,
    out: &mut Vec<u8>,
) {
    if body.len() < 4 {
        return;
    }
    let mut buf = body.to_vec();
    let sig = read_ul32(&buf[0..4]);
    let mut pos = 4usize;
    while pos + 12 <= buf.len() {
        let old_inlinee = read_ul32(&buf[pos..pos + 4]);
        let new_inlinee = merged.map_local_id(obj_idx, old_inlinee).ti;
        write_ul32(&mut buf[pos..pos + 4], new_inlinee);
        let old_fid = read_ul32(&buf[pos + 4..pos + 8]);
        if let Some(new_fid) = resolve_file_id(file_off_map, sec_idx, old_fid) {
            write_ul32(&mut buf[pos + 4..pos + 8], new_fid);
        }
        pos += 12;
        if sig == 1 && pos + 4 <= buf.len() {
            let n_extra = read_ul32(&buf[pos..pos + 4]) as usize;
            pos += 4;
            for _ in 0..n_extra {
                if pos + 4 > buf.len() {
                    break;
                }
                let old_e = read_ul32(&buf[pos..pos + 4]);
                if let Some(new_e) = resolve_file_id(file_off_map, sec_idx, old_e) {
                    write_ul32(&mut buf[pos..pos + 4], new_e);
                }
                pos += 4;
            }
        }
    }

    out.extend_from_slice(&DEBUG_S_INLINEELINES.to_le_bytes());
    out.extend_from_slice(&(buf.len() as u32).to_le_bytes());
    out.extend_from_slice(&buf);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

#[inline]
fn relocs_in_range(relocs: &[CoffReloc], start: u32, end: u32) -> impl Iterator<Item = &CoffReloc> {
    let lo = relocs.partition_point(|r| r.virtual_address.get() < start);
    let hi = lo + relocs[lo..].partition_point(|r| r.virtual_address.get() < end);
    relocs[lo..hi].iter()
}

#[inline]
fn is_secrel_reloc<E: Target>(rtype: u16) -> bool {
    match E::MACHINE {
        IMAGE_FILE_MACHINE_AMD64 => rtype == IMAGE_REL_AMD64_SECREL,
        IMAGE_FILE_MACHINE_I386 => rtype == IMAGE_REL_I386_SECREL,
        IMAGE_FILE_MACHINE_ARM64 => rtype == IMAGE_REL_ARM64_SECREL,
        _ => false,
    }
}

#[inline]
fn is_section_reloc<E: Target>(rtype: u16) -> bool {
    match E::MACHINE {
        IMAGE_FILE_MACHINE_AMD64 => rtype == IMAGE_REL_AMD64_SECTION,
        IMAGE_FILE_MACHINE_I386 => rtype == IMAGE_REL_I386_SECTION,
        IMAGE_FILE_MACHINE_ARM64 => rtype == IMAGE_REL_ARM64_SECTION,
        _ => false,
    }
}

fn build_linker_module_stream<E: Target>(ctx: &Context<E>, pdb_display: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&CV_SIGNATURE_C13.to_le_bytes());

    // S_OBJNAME "* Linker *"
    push_sym_rec(&mut out, S_OBJNAME, |b| {
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(b"* Linker *\0");
    });

    // S_COMPILE3
    let cv_machine: u16 = match E::MACHINE {
        IMAGE_FILE_MACHINE_AMD64 => 0x00D0, // X64
        IMAGE_FILE_MACHINE_ARM64 => 0x00F6, // ARM64
        _ => 0x0007,                        // 80686
    };
    push_sym_rec(&mut out, S_COMPILE3, |b| {
        b.extend_from_slice(&7u32.to_le_bytes()); // Language = LINK (0x07)
        b.extend_from_slice(&cv_machine.to_le_bytes());
        b.extend_from_slice(&[0u8; 16]); // frontend + backend versions (u16 x 8)
        b.extend_from_slice(b"mold Linker\0");
    });

    // S_ENVBLOCK
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "mold".to_owned());
    let cmd = std::env::args()
        .skip(1)
        .filter(|a| {
            let l = a.to_ascii_lowercase();
            let t = l.strip_prefix('/').or_else(|| l.strip_prefix("--")).or_else(|| l.strip_prefix('-')).unwrap_or(&l);
            !t.starts_with("threads:")
                && !t.starts_with("threads=")
                && !t.starts_with("thread-count:")
                && !t.starts_with("thread-count=")
                && t != "no-threads"
                && !t.starts_with("opt:lldltojobs=")
                && !t.starts_with("lldltocache:")
                && !t.starts_with("lld-lto-cache:")
        })
        .collect::<Vec<_>>()
        .join(" ");
    push_sym_rec(&mut out, S_ENVBLOCK, |b| {
        b.push(0); // flags
        for (k, v) in [("cwd", cwd.as_str()), ("exe", exe.as_str()), ("pdb", pdb_display), ("cmd", cmd.as_str())] {
            b.extend_from_slice(k.as_bytes());
            b.push(0);
            b.extend_from_slice(v.as_bytes());
            b.push(0);
        }
        b.push(0);
    });

    // S_SECTION + S_COFFGROUP for each PE output section
    for (idx, osec) in ctx.output_sections.iter().enumerate() {
        let isect = (idx + 1) as u16;
        push_sym_rec(&mut out, S_SECTION, |b| {
            b.extend_from_slice(&isect.to_le_bytes());
            b.push(12); // log2(4096) alignment
            b.push(0);
            b.extend_from_slice(&osec.rva.to_le_bytes());
            b.extend_from_slice(&osec.vsize.to_le_bytes());
            b.extend_from_slice(&osec.characteristics.to_le_bytes());
            b.extend_from_slice(&osec.name);
            b.push(0);
        });
        push_sym_rec(&mut out, S_COFFGROUP, |b| {
            b.extend_from_slice(&osec.vsize.to_le_bytes());
            b.extend_from_slice(&osec.characteristics.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&isect.to_le_bytes());
            b.extend_from_slice(&osec.name);
            b.push(0);
        });
    }

    out
}

#[inline]
fn push_sym_rec(out: &mut Vec<u8>, kind: u16, fill: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    fill(out);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    let rec_len = (out.len() - start - 2) as u16;
    write_ul16(&mut out[start..start + 2], rec_len);
}

#[allow(clippy::type_complexity)]
fn build_globals_and_publics<E: Target>(
    ctx: &Context<E>,
    merged: &MergedTypes,
    mods: &[RewrittenModule],
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut sym_recs = Vec::with_capacity(mods.len() * 1024 + ctx.symbols.syms.len() * 48);
    let mut global_entries: Vec<(&[u8], u32)> = Vec::with_capacity(
        mods.iter()
            .map(|m| m.proc_refs.len() + m.global_syms.len())
            .sum(),
    );
    let mut public_entries: Vec<(&[u8], u32, u16, u32)> = Vec::with_capacity(ctx.symbols.syms.len());

    // 1. Publics (`S_PUB32`) for all defined live symbols
    for sym in &ctx.symbols.syms {
        let (seg, off, is_code) = match sym.kind {
            SymbolKind::DefinedSection => {
                let Some(FileId::Obj(obj_idx)) = sym.file else {
                    continue;
                };
                let mut sec = &ctx.objs[obj_idx as usize].sections[sym.index as usize];
                if let Some((fo, fs)) = sec.folded_into {
                    sec = &ctx.objs[fo as usize].sections[fs as usize];
                }
                if !sec.live {
                    continue;
                }
                let is_code = (sec.characteristics & IMAGE_SCN_CNT_CODE) != 0;
                ((sec.out_sec_idx + 1) as u16, (sec.out_offset as u64 + sym.value) as u32, is_code)
            }
            SymbolKind::ImportThunk
            | SymbolKind::ImportSlot
            | SymbolKind::DefinedSynthetic
            | SymbolKind::DefinedCommon
                if sym.out_sec_idx > 0 && sym.rva >= sym.out_sec_rva =>
            {
                let idx = (sym.out_sec_idx - 1) as usize;
                let is_code = ctx
                    .output_sections
                    .get(idx)
                    .is_some_and(|o| (o.characteristics & IMAGE_SCN_CNT_CODE) != 0);
                (sym.out_sec_idx, (sym.rva - sym.out_sec_rva) as u32, is_code)
            }
            _ => continue,
        };
        if sym.name.is_empty() || sym.name == b"@feat.00" || sym.name == b"@comp.id" {
            continue;
        }
        let rec_off = sym_recs.len() as u32;
        let pub_flags: u32 = if is_code { 0x0000_0002 } else { 0 }; // CV_PFLAG_FUNCTION
        // Keep S_PUB32 record length below u16::MAX (0xff00 - header/null overhead).
        let pub_name = &sym.name[..sym.name.len().min(0xff00 - 15)];
        push_sym_rec(&mut sym_recs, S_PUB32, |b| {
            b.extend_from_slice(&pub_flags.to_le_bytes());
            b.extend_from_slice(&off.to_le_bytes());
            b.extend_from_slice(&seg.to_le_bytes());
            b.extend_from_slice(pub_name);
            b.push(0);
        });
        public_entries.push((pub_name, rec_off, seg, off));
    }

    // Stripped PDB only retains S_PUB32 records in its SymbolRecords stream!
    let (stripped_sym_recs, stripped_psi) = if ctx.args.pdb_stripped_path.is_some() {
        (sym_recs.clone(), build_psi_stream(&public_entries))
    } else {
        (Vec::new(), Vec::new())
    };

    // 2. Globals (`S_PROCREF` / `S_LPROCREF` + `S_GDATA32` / `S_UDT` / `S_CONSTANT`)
    let mut seen_udt_names: FxHashSet<&[u8]> = FxHashSet::default();
    for m in mods {
        for pref in &m.proc_refs {
            let rec_off = sym_recs.len() as u32;
            let kind = if pref.is_global { S_PROCREF } else { S_LPROCREF };
            push_sym_rec(&mut sym_recs, kind, |b| {
                b.extend_from_slice(&0u32.to_le_bytes()); // sumName
                b.extend_from_slice(&pref.ib_sym.to_le_bytes());
                b.extend_from_slice(&pref.imod.to_le_bytes());
                b.extend_from_slice(pref.name);
                b.push(0);
            });
            global_entries.push((pref.name, rec_off));
        }
        for (name, rec_bytes) in &m.global_syms {
            let rec_off = sym_recs.len() as u32;
            sym_recs.extend_from_slice(rec_bytes);
            global_entries.push((name.as_slice(), rec_off));
            if rec_bytes.len() >= 4 && read_ul16(&rec_bytes[2..4]) == S_UDT {
                seen_udt_names.insert(name.as_slice());
            }
        }
    }

    for (name, ti) in &merged.udt_records {
        if !seen_udt_names.insert(name.as_slice()) {
            continue;
        }
        let rec_off = sym_recs.len() as u32;
        push_sym_rec(&mut sym_recs, S_UDT, |b| {
            b.extend_from_slice(&ti.to_le_bytes());
            b.extend_from_slice(name);
            b.push(0);
        });
        global_entries.push((name.as_slice(), rec_off));
    }

    let (gsi_stream, psi_stream) =
        rayon::join(|| build_gsi_hash(&global_entries), || build_psi_stream(&public_entries));

    (sym_recs, gsi_stream, psi_stream, stripped_sym_recs, stripped_psi)
}

fn build_gsi_hash(entries: &[(&[u8], u32)]) -> Vec<u8> {
    let mut bucketed: Vec<(usize, u32, usize)> = if entries.len() > 2048 {
        entries
            .par_iter()
            .enumerate()
            .map(|(idx, &(name, rec_off))| {
                let b = (cv_hash_string_v1(name) as usize) % IPHR_HASH;
                (b, rec_off, idx)
            })
            .collect()
    } else {
        entries
            .iter()
            .enumerate()
            .map(|(idx, &(name, rec_off))| {
                let b = (cv_hash_string_v1(name) as usize) % IPHR_HASH;
                (b, rec_off, idx)
            })
            .collect()
    };
    if bucketed.len() > 2048 {
        bucketed.par_sort_unstable_by_key(|&(b, _, idx)| (b, idx));
    } else {
        bucketed.sort_unstable_by_key(|&(b, _, idx)| (b, idx));
    }

    let hr_bytes_len = (bucketed.len() * 8) as u32;
    let mut hr_bytes = Vec::with_capacity(hr_bytes_len as usize);
    let mut bitmap = vec![0u32; IPHR_HASH / 32 + 1];
    let mut bucket_offsets = Vec::new();
    let mut last_bucket = usize::MAX;

    for (pos, &(bucket, rec_off, _)) in bucketed.iter().enumerate() {
        hr_bytes.extend_from_slice(&(rec_off + 1).to_le_bytes());
        hr_bytes.extend_from_slice(&1u32.to_le_bytes()); // refcnt = 1
        if bucket != last_bucket {
            bitmap[bucket / 32] |= 1u32 << (bucket % 32);
            bucket_offsets.push((pos as u32) * 12);
            last_bucket = bucket;
        }
    }

    let num_buckets_bytes = ((bitmap.len() + bucket_offsets.len()) * 4) as u32;
    let mut out = Vec::with_capacity(16 + hr_bytes.len() + num_buckets_bytes as usize);
    out.extend_from_slice(&GSI_HASH_HDR_SIG.to_le_bytes());
    out.extend_from_slice(&GSI_HASH_HDR_VER.to_le_bytes());
    out.extend_from_slice(&hr_bytes_len.to_le_bytes());
    out.extend_from_slice(&num_buckets_bytes.to_le_bytes());
    out.extend_from_slice(&hr_bytes);
    for w in bitmap {
        out.extend_from_slice(&w.to_le_bytes());
    }
    for off in bucket_offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out
}

fn build_empty_gsi_stream() -> Vec<u8> {
    build_gsi_hash(&[])
}

fn build_psi_stream(publics: &[(&[u8], u32, u16, u32)]) -> Vec<u8> {
    let gsi_pairs: Vec<(&[u8], u32)> =
        publics.iter().map(|&(n, off, _, _)| (n, off)).collect();

    let sort_addr = || {
        let mut sorted_addr: Vec<(u16, u32, u32)> = publics
            .iter()
            .map(|&(_, rec_off, seg, off)| (seg, off, rec_off))
            .collect();
        if sorted_addr.len() > 2048 {
            sorted_addr.par_sort_unstable();
        } else {
            sorted_addr.sort_unstable();
        }
        sorted_addr
    };

    let (gsi_bytes, sorted_addr) = if publics.len() > 2048 {
        rayon::join(|| build_gsi_hash(&gsi_pairs), sort_addr)
    } else {
        (build_gsi_hash(&gsi_pairs), sort_addr())
    };

    let sym_hash = gsi_bytes.len() as u32;
    let addr_map_bytes = (sorted_addr.len() * 4) as u32;

    let mut out = Vec::with_capacity(28 + gsi_bytes.len() + addr_map_bytes as usize);
    out.extend_from_slice(&sym_hash.to_le_bytes());
    out.extend_from_slice(&addr_map_bytes.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // numThunks
    out.extend_from_slice(&0u32.to_le_bytes()); // sizeOfThunk
    out.extend_from_slice(&0u16.to_le_bytes()); // isectThunkTable
    out.extend_from_slice(&0u16.to_le_bytes()); // padding
    out.extend_from_slice(&0u32.to_le_bytes()); // offThunkTable
    out.extend_from_slice(&0u32.to_le_bytes()); // numSections (thunk table)
    out.extend_from_slice(&gsi_bytes);
    for (_, _, rec_off) in sorted_addr {
        out.extend_from_slice(&rec_off.to_le_bytes());
    }
    out
}

fn serialize_type_stream(sb: &TypeStreamBuilder, hash_stream_idx: u16) -> Vec<u8> {
    let hdr_size = 56u32;
    let type_rec_bytes = sb.data.len() as u32;
    let hash_val_bytes = (sb.hashes.len() * 4) as u32;
    let ti_off_bytes = (sb.ti_offset_chunks.len() * 8) as u32;
    let hash_adj_bytes = 0u32;

    let mut out = Vec::with_capacity(56 + sb.data.len());
    out.extend_from_slice(&TPI_STREAM_VERSION_V80.to_le_bytes());
    out.extend_from_slice(&hdr_size.to_le_bytes());
    out.extend_from_slice(&sb.ti_begin().to_le_bytes());
    out.extend_from_slice(&sb.ti_end().to_le_bytes());
    out.extend_from_slice(&type_rec_bytes.to_le_bytes());
    out.extend_from_slice(&hash_stream_idx.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // HashAuxStreamIndex = nil
    out.extend_from_slice(&4u32.to_le_bytes()); // HashKeySize
    out.extend_from_slice(&TPI_NUM_HASH_BUCKETS.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // HashValueBuffer.Offset
    out.extend_from_slice(&hash_val_bytes.to_le_bytes());
    out.extend_from_slice(&(hash_val_bytes as i32).to_le_bytes()); // IndexOffsetBuffer.Offset
    out.extend_from_slice(&ti_off_bytes.to_le_bytes());
    out.extend_from_slice(&((hash_val_bytes + ti_off_bytes) as i32).to_le_bytes());
    out.extend_from_slice(&hash_adj_bytes.to_le_bytes());
    out.extend_from_slice(&sb.data);
    let _ = hash_adj_bytes;
    out
}

fn serialize_tpi_hash_stream(sb: &TypeStreamBuilder) -> Vec<u8> {
    let mut out = Vec::with_capacity(sb.hashes.len() * 4 + sb.ti_offset_chunks.len() * 8 + 8);
    for &h in &sb.hashes {
        out.extend_from_slice(&(h % TPI_NUM_HASH_BUCKETS).to_le_bytes());
    }
    for &(ti, off) in &sb.ti_offset_chunks {
        out.extend_from_slice(&ti.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
    }
    // Empty HashAdjusters: size = 0, capacity = 1 (Wait: `HashTable::load` reads size=0, cap=4, present_words=0, deleted_words=0 -> 16 bytes OR 0 bytes!)
    // Actually when `HashAdjBuffer.Length == 0`, set HashAdjBuffer.Length = 0!
    // Wait: let's fix HashAdjBuffer.Length = 0 above (`serialize_type_stream`)?
    out
}

fn build_section_headers_stream<E: Target>(ctx: &Context<E>) -> Vec<u8> {
    let mut out = Vec::with_capacity(ctx.output_sections.len() * size_of::<CoffSectionHeader>());
    for osec in &ctx.output_sections {
        let mut hdr = CoffSectionHeader::default();
        if osec.name.len() <= 8 {
            hdr.name[..osec.name.len()].copy_from_slice(&osec.name);
        } else {
            hdr.name[..8].copy_from_slice(&osec.name[..8]);
        }
        hdr.virtual_size.set(osec.vsize);
        hdr.virtual_address.set(osec.rva);
        hdr.size_of_raw_data.set(osec.raw_size);
        hdr.pointer_to_raw_data.set(osec.file_off);
        hdr.characteristics.set(osec.characteristics);
        let mut buf = [0u8; size_of::<CoffSectionHeader>()];
        hdr.write(&mut buf);
        out.extend_from_slice(&buf);
    }
    out
}

fn build_section_map<E: Target>(ctx: &Context<E>) -> Vec<u8> {
    let count = (ctx.output_sections.len() + 1) as u16;
    let mut out = Vec::with_capacity(4 + usize::from(count) * 20);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    for (idx, osec) in ctx.output_sections.iter().enumerate() {
        let mut flags: u16 = 0x0108; // AddressIs32Bit | Selector
        if (osec.characteristics & IMAGE_SCN_MEM_READ) != 0 {
            flags |= 0x0001;
        }
        if (osec.characteristics & IMAGE_SCN_MEM_WRITE) != 0 {
            flags |= 0x0002;
        }
        if (osec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 {
            flags |= 0x0004;
        }
        let frame = (idx + 1) as u16;
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // ovl
        out.extend_from_slice(&0u16.to_le_bytes()); // group
        out.extend_from_slice(&frame.to_le_bytes());
        out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // name
        out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // class
        out.extend_from_slice(&0u32.to_le_bytes()); // offset
        out.extend_from_slice(&osec.vsize.to_le_bytes());
    }

    // Trailing absolute pseudo-section
    let abs_frame = (ctx.output_sections.len() + 1) as u16;
    out.extend_from_slice(&0x0208u16.to_le_bytes()); // AddressIs32Bit | IsAbsoluteAddress
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&abs_frame.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out
}

fn build_section_contribs<E: Target>(ctx: &Context<E>, obj_to_mod: &[Option<usize>]) -> Vec<u8> {
    let mut entries = Vec::new();
    for (obj_idx, obj) in ctx.objs.iter().enumerate() {
        let Some(mod_idx) = obj_to_mod[obj_idx] else {
            continue;
        };
        let imod = mod_idx as u16;
        for sec in &obj.sections {
            if !sec.live || sec.raw_size == 0 {
                continue;
            }
            let isect = (sec.out_sec_idx + 1) as u16;
            entries.push((isect, sec.out_offset as i32, sec.raw_size as i32, sec.characteristics, imod, sec.data));
        }
    }
    // DIA/dbghelp binary-search Section Contribs by (isect, offset).
    entries.sort_unstable_by_key(|&(isect, off, _, _, imod, _)| (isect, off, imod));
    let mut out = Vec::with_capacity(4 + entries.len() * 28);
    out.extend_from_slice(&DBI_SC_VER60.to_le_bytes());
    for (isect, off, size, chars, imod, data) in entries {
        out.extend_from_slice(&isect.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&chars.to_le_bytes());
        out.extend_from_slice(&imod.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&raw_crc32(data).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_dbi_stream<E: Target>(
    ctx: &Context<E>,
    active_objs: &[usize],
    mods: &[RewrittenModule],
    total_mods: usize,
    linker_pdb_ni: u32,
    linker_sym_len: u32,
    sec_contribs: &[u8],
    sec_map: &[u8],
    mod_file_tables: &[Vec<FileChecksumEntry>],
    names: &StringTableBuilder,
    ec_substream: &[u8],
    stripped: bool,
) -> Vec<u8> {
    // 1. Module Info substream
    let mut mod_info = Vec::new();
    if !stripped {
        for (mod_idx, &obj_idx) in active_objs.iter().enumerate() {
            let obj = &ctx.objs[obj_idx];
            let m = &mods[mod_idx];
            let mod_stream = (FIRST_MOD_STREAM + mod_idx) as u16;
            let num_files = mod_file_tables[mod_idx].len() as u16;
            let name_s = strip_verbatim_prefix(&obj.name.to_string_lossy());
            let mut first_sc = None::<(u16, i32, i32, u32, u32)>;
            for sec in &obj.sections {
                if sec.live && sec.raw_size > 0 {
                    first_sc = Some((
                        (sec.out_sec_idx + 1) as u16,
                        sec.out_offset as i32,
                        sec.raw_size as i32,
                        sec.characteristics,
                        raw_crc32(sec.data),
                    ));
                    break;
                }
            }
            write_dbi_mod_entry(
                &mut mod_info,
                first_sc,
                mod_stream,
                m.sym_bytes_len,
                m.c13_bytes_len,
                num_files,
                0,
                name_s.as_bytes(),
                name_s.as_bytes(),
            );
        }
        // `* Linker *` module
        if total_mods > mods.len() {
            let mod_stream = (FIRST_MOD_STREAM + mods.len()) as u16;
            write_dbi_mod_entry(
                &mut mod_info,
                None,
                mod_stream,
                linker_sym_len,
                0,
                0,
                linker_pdb_ni,
                b"* Linker *",
                b"",
            );
        }
    }

    // 2. FileInfo substream
    let mut file_info = Vec::new();
    if !stripped && !active_objs.is_empty() {
        let num_mods = total_mods as u16;
        let mut total_files: u32 = 0;
        let mut mod_indices = Vec::with_capacity(total_mods);
        let mut mod_counts = Vec::with_capacity(total_mods);
        let mut file_name_offs = Vec::new();
        let mut names_buf = Vec::new();

        for tbl in mod_file_tables {
            mod_indices.push(total_files as u16);
            mod_counts.push(tbl.len() as u16);
            total_files += tbl.len() as u32;
            for entry in tbl {
                let s = names.string_at(entry.name_id);
                file_name_offs.push(names_buf.len() as u32);
                names_buf.extend_from_slice(s);
                names_buf.push(0);
            }
        }
        if total_mods > mod_file_tables.len() {
            // `* Linker *` module has 0 files
            mod_indices.push(total_files as u16);
            mod_counts.push(0);
        }
        file_info.extend_from_slice(&num_mods.to_le_bytes());
        file_info.extend_from_slice(&(total_files as u16).to_le_bytes());
        for i in mod_indices {
            file_info.extend_from_slice(&i.to_le_bytes());
        }
        for c in mod_counts {
            file_info.extend_from_slice(&c.to_le_bytes());
        }
        for off in file_name_offs {
            file_info.extend_from_slice(&off.to_le_bytes());
        }
        file_info.extend_from_slice(&names_buf);
        while file_info.len() % 4 != 0 {
            file_info.push(0);
        }
    }

    // 3. Optional DbgHeader (11 * u16, slot 5 = SectionHdr stream)
    let mut dbg_hdr = Vec::with_capacity(22);
    for slot in 0..11 {
        let val: u16 = if slot == 5 { STREAM_SEC_HDR as u16 } else { 0xFFFF };
        dbg_hdr.extend_from_slice(&val.to_le_bytes());
    }

    // 4. Assemble DBI Header (64 bytes) + substreams
    let mut dbi_flags: u16 = 0;
    if stripped {
        dbi_flags |= 0x0002;
    }

    let mut out = Vec::with_capacity(64 + mod_info.len() + sec_contribs.len() + sec_map.len() + file_info.len() + ec_substream.len() + dbg_hdr.len());
    out.extend_from_slice(&DBI_STREAM_VER_SIG.to_le_bytes());
    out.extend_from_slice(&DBI_STREAM_VERSION_V70.to_le_bytes());
    out.extend_from_slice(&ctx.debug.pdb_age.to_le_bytes());
    out.extend_from_slice(&(STREAM_GSI as u16).to_le_bytes());
    out.extend_from_slice(&0x8E0Bu16.to_le_bytes()); // buildNumber (14.11)
    out.extend_from_slice(&(STREAM_PSI as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // pdbDllVersion
    out.extend_from_slice(&(STREAM_SYM_RECS as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // pdbDllRbld
    out.extend_from_slice(&(mod_info.len() as u32).to_le_bytes());
    out.extend_from_slice(&(sec_contribs.len() as u32).to_le_bytes());
    out.extend_from_slice(&(sec_map.len() as u32).to_le_bytes());
    out.extend_from_slice(&(file_info.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // typeServerMapSize
    out.extend_from_slice(&0u32.to_le_bytes()); // mfcTypeServerIndex
    out.extend_from_slice(&(dbg_hdr.len() as u32).to_le_bytes());
    out.extend_from_slice(&(ec_substream.len() as u32).to_le_bytes());
    out.extend_from_slice(&dbi_flags.to_le_bytes());
    out.extend_from_slice(&E::MACHINE.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // padding

    out.extend_from_slice(&mod_info);
    out.extend_from_slice(sec_contribs);
    out.extend_from_slice(sec_map);
    out.extend_from_slice(&file_info);
    out.extend_from_slice(ec_substream);
    out.extend_from_slice(&dbg_hdr);
    out
}

#[allow(clippy::too_many_arguments)]
fn write_dbi_mod_entry(
    out: &mut Vec<u8>,
    first_sc: Option<(u16, i32, i32, u32, u32)>,
    mod_stream: u16,
    sym_bytes_len: u32,
    c13_bytes_len: u32,
    num_files: u16,
    pdb_file_ni: u32,
    mod_name: &[u8],
    obj_name: &[u8],
) {
    out.extend_from_slice(&0u32.to_le_bytes()); // unused1
    // Embedded SectionContribEntry (28 bytes)
    if let Some((isect, off, sz, chars, data_crc)) = first_sc {
        out.extend_from_slice(&isect.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&sz.to_le_bytes());
        out.extend_from_slice(&chars.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&data_crc.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    } else {
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&(-1i32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&mod_stream.to_le_bytes());
    out.extend_from_slice(&sym_bytes_len.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // C11ByteSize
    out.extend_from_slice(&c13_bytes_len.to_le_bytes());
    out.extend_from_slice(&num_files.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // fileNameOffsets (unused on disk)
    out.extend_from_slice(&0u32.to_le_bytes()); // srcFileNameNI
    out.extend_from_slice(&pdb_file_ni.to_le_bytes());
    out.extend_from_slice(mod_name);
    out.push(0);
    out.extend_from_slice(obj_name);
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn write_pdb_hash_table(out: &mut Vec<u8>, entries: &[(u16, u32, u32)]) {
    let capacity = (2 * entries.len()).max(2);
    let mut slots: Vec<Option<(u32, u32)>> = vec![None; capacity];
    let mut present = vec![0u32; capacity.div_ceil(32)];
    for &(hash, key, value) in entries {
        let mut i = (hash as usize) % capacity;
        while slots[i].is_some() {
            i = (i + 1) % capacity;
        }
        slots[i] = Some((key, value));
        present[i / 32] |= 1u32 << (i % 32);
    }
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&(capacity as u32).to_le_bytes());
    out.extend_from_slice(&(present.len() as u32).to_le_bytes());
    for bits in present {
        out.extend_from_slice(&bits.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // deleted_words = 0
    for (key, value) in slots.into_iter().flatten() {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn build_natvis_streams(
    first_source: usize,
    natvis: &[PathBuf],
    names: &mut StringTableBuilder,
    named: &mut Vec<(Vec<u8>, u32)>,
) -> Vec<Vec<u8>> {
    if natvis.is_empty() {
        return Vec::new();
    }
    const SOURCE_VERSION: u32 = 1998_0827;
    let mut streams = Vec::new();
    let empty = names.intern(b"");
    let mut seen = FxHashSet::default();
    let mut entries: Vec<(u16, u32, Vec<u8>)> = Vec::new();
    for path in natvis {
        let key: Vec<u8> = path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .map(|&b| if b == b'/' { b'\\' } else { b.to_ascii_lowercase() })
            .collect();
        if !seen.insert(key.clone()) {
            continue;
        }
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) => {
                mold_common::warn!("cannot read Natvis file {}: {e}", path.display());
                continue;
            }
        };
        crate::repro::record(path, &data);
        let Ok(size) = u32::try_from(data.len()) else {
            mold_common::warn!("Natvis file too large: {}", path.display());
            continue;
        };
        let filename = names.intern(path.as_os_str().as_encoded_bytes());
        let virtual_name = names.intern(&key);
        let mut entry = Vec::with_capacity(40);
        entry.extend_from_slice(&40u32.to_le_bytes());
        entry.extend_from_slice(&SOURCE_VERSION.to_le_bytes());
        entry.extend_from_slice(&raw_crc32(&data).to_le_bytes());
        entry.extend_from_slice(&size.to_le_bytes());
        entry.extend_from_slice(&filename.to_le_bytes());
        entry.extend_from_slice(&empty.to_le_bytes());
        entry.extend_from_slice(&virtual_name.to_le_bytes());
        entry.resize(40, 0);
        entries.push((virtual_name as u16, virtual_name, entry));

        let mut sname = b"/src/files/".to_vec();
        sname.extend_from_slice(&key);
        named.push((sname, (first_source + streams.len()) as u32));
        streams.push(data);
    }
    if !entries.is_empty() {
        let capacity = (2 * entries.len()).max(2);
        let mut slots: Vec<Option<(u32, &[u8])>> = vec![None; capacity];
        let mut present = vec![0u32; capacity.div_ceil(32)];
        for (hash, key, val) in &entries {
            let mut i = (*hash as usize) % capacity;
            while slots[i].is_some() {
                i = (i + 1) % capacity;
            }
            slots[i] = Some((*key, val.as_slice()));
            present[i / 32] |= 1u32 << (i % 32);
        }
        let mut header = vec![0u8; 64];
        header.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        header.extend_from_slice(&(capacity as u32).to_le_bytes());
        header.extend_from_slice(&(present.len() as u32).to_le_bytes());
        for bits in present {
            header.extend_from_slice(&bits.to_le_bytes());
        }
        header.extend_from_slice(&0u32.to_le_bytes());
        for (key, val) in slots.into_iter().flatten() {
            header.extend_from_slice(&key.to_le_bytes());
            header.extend_from_slice(val);
        }
        let hdr_len = header.len() as u32;
        write_ul32(&mut header[0..4], SOURCE_VERSION);
        write_ul32(&mut header[4..8], hdr_len);
        named.push((b"/src/headerblock".to_vec(), (first_source + streams.len()) as u32));
        streams.push(header);
    }
    streams
}

fn build_pdb_info_stream(guid: [u8; 16], age: u32, named_streams: &[(Vec<u8>, u32)]) -> Vec<u8> {
    let sig = u32::from_le_bytes(guid[0..4].try_into().unwrap());
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&PDB_STREAM_VERSION_VC70.to_le_bytes());
    out.extend_from_slice(&sig.to_le_bytes());
    out.extend_from_slice(&age.to_le_bytes());
    out.extend_from_slice(&guid);

    // String buffer of NUL-terminated stream names
    let mut str_buf = Vec::new();
    let mut entries = Vec::with_capacity(named_streams.len());
    for (name, strm) in named_streams {
        let off = str_buf.len() as u32;
        str_buf.extend_from_slice(name);
        str_buf.push(0);
        entries.push((cv_hash_string_v1(name) as u16, off, *strm));
    }
    out.extend_from_slice(&(str_buf.len() as u32).to_le_bytes());
    out.extend_from_slice(&str_buf);

    write_pdb_hash_table(&mut out, &entries);

    // Trailing feature signature
    out.extend_from_slice(&PDB_FEATURE_VC140.to_le_bytes());
    out
}

#[inline]
const fn align4(v: usize) -> usize {
    (v + 3) & !3
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmdline::ParsedArgs;
    use crate::input_files::InputSection;
    use crate::x86_64::X86_64;
    use std::path::PathBuf;

    fn make_debug_s(chunks: &[(u32, &[u8])]) -> &'static [u8] {
        let mut buf = Vec::new();
        buf.extend_from_slice(&CV_SIGNATURE_C13.to_le_bytes());
        for &(stype, body) in chunks {
            buf.extend_from_slice(&stype.to_le_bytes());
            buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
            buf.extend_from_slice(body);
            while buf.len() % 4 != 0 {
                buf.push(0);
            }
        }
        Vec::leak(buf)
    }

    #[test]
    fn collects_multiple_debug_s_checksums_and_clamps_checksum_len() {
        let strtab1 = b"\0a.cpp\0";
        let mut chk1 = vec![1, 0, 0, 0, 64, 1]; // str_off=1, c_len=64 (>32!)
        chk1.extend_from_slice(&[0x11u8; 64]);
        let sec1_data = make_debug_s(&[(DEBUG_S_STRINGTABLE, strtab1), (DEBUG_S_FILECHKSMS, &chk1)]);

        let strtab2 = b"\0b.cpp\0";
        let mut chk2 = vec![1, 0, 0, 0, 4, 1, 0x22, 0x33, 0x44, 0x55];
        chk2.extend_from_slice(&[0, 0]); // align4
        let sec2_data = make_debug_s(&[(DEBUG_S_STRINGTABLE, strtab2), (DEBUG_S_FILECHKSMS, &chk2)]);

        let mk_sec = |data| InputSection {
            name: b".debug$S",
            base_name: b".debug$S",
            suffix: b"",
            characteristics: 0,
            align: 4,
            raw_size: 0,
            data,
            relocs: &[],
            comdat_selection: 0,
            comdat_assoc_sec: None,
            comdat_leader_sym: None,
            live: true,
            addrsig: false,
            folded_into: None,
            out_sec_idx: 0,
            out_offset: 0,
        };

        let obj = ObjectFile {
            name: PathBuf::from("multi.obj"),
            sections: vec![mk_sec(sec1_data), mk_sec(sec2_data)],
            drectve: &[],
            ext_symbols: Vec::new(),
            reloc_targets: Vec::new(),
            num_raw_syms: 0,
            guard_fids: Vec::new(),
            guard_longjmp: Vec::new(),
            guard_iat: Vec::new(),
            guard_ehcont: Vec::new(),
            sxdata: Vec::new(),
            feat_00: None,
            has_addrsig: false,
            addrsig_syms: Vec::new(),
            llvm_lto_bitcode: None,
            is_archive_member: false,
        };

        let ctx = Context::<X86_64>::new(ParsedArgs::default());
        let mut names = StringTableBuilder::new();
        let (raw_entries, off_map) = prepare_obj_file_checksums(&obj, &ctx);
        let entries: Vec<FileChecksumEntry> = raw_entries
            .into_iter()
            .map(|r| FileChecksumEntry {
                name_id: names.intern(r.norm_fname.as_ref()),
                checksum_len: r.checksum_len,
                checksum_kind: r.checksum_kind,
                checksum: r.checksum,
            })
            .collect();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].checksum_len, 32);
        let id0 = resolve_file_id(&off_map, 0, 0).unwrap();
        let id1 = resolve_file_id(&off_map, 1, 0).unwrap();
        assert_ne!(id0, id1);
        assert_eq!(entries[1].checksum[..4], [0x22, 0x33, 0x44, 0x55]);
    }

    #[test]
    fn omits_empty_objects_from_pdb_modules_and_guid() {
        let mk_obj = |name: &str, secs: Vec<InputSection>| ObjectFile {
            name: PathBuf::from(name),
            sections: secs,
            drectve: &[],
            ext_symbols: Vec::new(),
            reloc_targets: Vec::new(),
            num_raw_syms: 0,
            guard_fids: Vec::new(),
            guard_longjmp: Vec::new(),
            guard_iat: Vec::new(),
            guard_ehcont: Vec::new(),
            sxdata: Vec::new(),
            feat_00: None,
            has_addrsig: false,
            addrsig_syms: Vec::new(),
            llvm_lto_bitcode: None,
            is_archive_member: false,
        };
        let empty = mk_obj("tmp1/symbols.o", Vec::new());
        let pch = mk_obj(
            "header.obj",
            vec![InputSection {
                name: b".debug$P",
                base_name: b".debug$P",
                suffix: b"",
                characteristics: 0,
                align: 4,
                raw_size: 4,
                data: &[4, 0, 0, 0],
                relocs: &[],
                comdat_selection: 0,
                comdat_assoc_sec: None,
                comdat_leader_sym: None,
                live: false,
                addrsig: false,
                folded_into: None,
                out_sec_idx: 0,
                out_offset: 0,
            }],
        );
        assert!(is_empty_pdb_module(&empty));
        assert!(!is_empty_pdb_module(&pch));
        let mut ctx1 = Context::<X86_64>::new(ParsedArgs::default());
        ctx1.objs = vec![empty];
        let mut ctx2 = Context::<X86_64>::new(ParsedArgs::default());
        ctx2.objs = vec![mk_obj("tmp2/symbols.o", Vec::new())];
        assert_eq!(compute_pdb_guid(&ctx1), compute_pdb_guid(&ctx2));
    }

    #[test]
    fn deduplicates_udts_across_batches() {
        let mk_udt = |ti: u32, name: &[u8]| {
            let mut rec = Vec::new();
            push_sym_rec(&mut rec, S_UDT, |b| {
                b.extend_from_slice(&ti.to_le_bytes());
                b.extend_from_slice(name);
                b.push(0);
            });
            (name.to_vec(), rec)
        };
        let mk_mod = |syms: Vec<(Vec<u8>, Vec<u8>)>| RewrittenModule {
            bytes: Vec::new(),
            sym_bytes_len: 0,
            c13_bytes_len: 0,
            proc_refs: Vec::new(),
            global_syms: syms,
        };
        let mut mods = Vec::with_capacity(1025);
        mods.push(mk_mod(vec![
            mk_udt(0x74, b"foo"),
            mk_udt(0x75, b"foo"),
            mk_udt(0x74, b"foo"),
        ]));
        mods.resize_with(1024, || mk_mod(Vec::new()));
        mods.push(mk_mod(vec![mk_udt(0x74, b"foo"), mk_udt(0x75, b"foo")]));

        deduplicate_globals(&mut mods);
        assert_eq!(mods[0].global_syms.len(), 2);
        assert_eq!(read_ul32(&mods[0].global_syms[0].1[4..8]), 0x74);
        assert_eq!(read_ul32(&mods[0].global_syms[1].1[4..8]), 0x75);
        assert!(mods[1024].global_syms.is_empty());
    }
}
