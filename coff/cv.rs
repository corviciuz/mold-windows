//! CodeView type parser, deduplicating TPI/IPI merger, Type Server (/Zi) & PCH (.debug$P),
//! `.debug$H` ghash fast path, and PDB/CodeView hash functions.

use std::collections::HashMap;
use std::path::Path;

use mold_common::bytes::cstr_at;
use mold_common::endian::{read_ul16, read_ul32, write_ul16, write_ul32};

use crate::arch::Target;
use crate::context::Context;
use crate::msf::MsfFile;

pub const CV_SIGNATURE_C13: u32 = 4;
pub const FIRST_NON_PRIM_TI: u32 = 0x1000;

pub const DEBUG_H_MAGIC: u32 = 0x0133_C9C5;
pub const DEBUG_H_HASH_SHA1_8: u16 = 2;

pub const TPI_NUM_HASH_BUCKETS: u32 = 262_143; // 0x3FFFF

// CodeView Type Leaf Kinds (`LF_*`)
pub const LF_ENDPRECOMP: u16 = 0x0014;
pub const LF_VTSHAPE: u16 = 0x000A;
pub const LF_LABEL: u16 = 0x000E;

pub const LF_MODIFIER: u16 = 0x1001;
pub const LF_POINTER: u16 = 0x1002;
pub const LF_PROCEDURE: u16 = 0x1008;
pub const LF_MFUNCTION: u16 = 0x1009;

pub const LF_ARGLIST: u16 = 0x1201;
pub const LF_FIELDLIST: u16 = 0x1203;
pub const LF_BITFIELD: u16 = 0x1205;
pub const LF_METHODLIST: u16 = 0x1206;

// LF_FIELDLIST sub-leaves
pub const LF_BCLASS: u16 = 0x1400;
pub const LF_VBCLASS: u16 = 0x1401;
pub const LF_IVBCLASS: u16 = 0x1402;
pub const LF_INDEX: u16 = 0x1404;
pub const LF_VFUNCTAB: u16 = 0x1409;
pub const LF_FRIENDCLS: u16 = 0x140A;
pub const LF_FRIENDFCN: u16 = 0x140B;
pub const LF_VFUNCOFF: u16 = 0x140C;

pub const LF_ENUMERATE: u16 = 0x1502;
pub const LF_ARRAY: u16 = 0x1503;
pub const LF_CLASS: u16 = 0x1504;
pub const LF_STRUCTURE: u16 = 0x1505;
pub const LF_UNION: u16 = 0x1506;
pub const LF_ENUM: u16 = 0x1507;
pub const LF_PRECOMP: u16 = 0x1509;
pub const LF_ALIAS: u16 = 0x150A;
pub const LF_MEMBER: u16 = 0x150D;
pub const LF_STMEMBER: u16 = 0x150E;
pub const LF_METHOD: u16 = 0x150F;
pub const LF_NESTTYPE: u16 = 0x1510;
pub const LF_ONEMETHOD: u16 = 0x1511;
pub const LF_NESTTYPEEX: u16 = 0x1513;
pub const LF_TYPESERVER2: u16 = 0x1515;
pub const LF_STRIDED_ARRAY: u16 = 0x1516;
pub const LF_VECTOR: u16 = 0x1517;
pub const LF_MATRIX: u16 = 0x1518;
pub const LF_INTERFACE: u16 = 0x1519;
pub const LF_BINTERFACE: u16 = 0x151A;
pub const LF_VFTABLE: u16 = 0x151D;

// IPI ItemId leaves
pub const LF_FUNC_ID: u16 = 0x1601;
pub const LF_MFUNC_ID: u16 = 0x1602;
pub const LF_BUILDINFO: u16 = 0x1603;
pub const LF_SUBSTR_LIST: u16 = 0x1604;
pub const LF_STRING_ID: u16 = 0x1605;
pub const LF_UDT_SRC_LINE: u16 = 0x1606;
pub const LF_UDT_MOD_SRC_LINE: u16 = 0x1607;

// Class/Struct/Enum properties flags
pub const CV_PROP_FORWARD_REF: u16 = 0x0080;
pub const CV_PROP_SCOPED: u16 = 0x0100;
pub const CV_PROP_HAS_UNIQUE_NAME: u16 = 0x0200;

/// Raw unreflected-init/final CRC32 matching LLVM's `pdb::hashBufferV8` for TPI/IPI records.
pub fn raw_crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut j = 0;
            while j < 8 {
                c = if (c & 1) != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
                j += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };
    let mut crc = 0u32;
    for &b in data {
        crc = TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// CodeView `hashStringV1` used by TPI UDT name hashing and GSI/PSI hash buckets.
pub fn cv_hash_string_v1(s: &[u8]) -> u32 {
    let mut hash = 0u32;
    let mut i = 0;
    while i + 4 <= s.len() {
        hash ^= read_ul32(&s[i..i + 4]);
        i += 4;
    }
    if s.len() - i >= 2 {
        hash ^= u32::from(read_ul16(&s[i..i + 2]));
        i += 2;
    }
    if s.len() - i == 1 {
        hash ^= u32::from(s[i]);
    }
    hash |= 0x2020_2020;
    hash ^= hash >> 11;
    hash ^ (hash >> 16)
}

#[inline]
pub fn is_ipi_leaf(kind: u16) -> bool {
    matches!(
        kind,
        LF_FUNC_ID
            | LF_MFUNC_ID
            | LF_BUILDINFO
            | LF_SUBSTR_LIST
            | LF_STRING_ID
            | LF_UDT_SRC_LINE
            | LF_UDT_MOD_SRC_LINE
    )
}

/// Returns byte length of a CodeView numeric value (`CV_NUMERIC`) starting at `bytes[0..]`
/// or `None` if truncated.
pub fn cv_numeric_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 2 {
        return None;
    }
    let tag = read_ul16(bytes);
    if tag < 0x8000 {
        return Some(2);
    }
    let extra = match tag {
        0x8000 => 1,  // LF_CHAR
        0x8001 => 2,  // LF_SHORT
        0x8002 => 2,  // LF_USHORT
        0x8003 => 4,  // LF_LONG
        0x8004 => 4,  // LF_ULONG
        0x8005 => 4,  // LF_REAL32
        0x8006 => 8,  // LF_REAL64
        0x8007 => 10, // LF_REAL80
        0x8008 => 16, // LF_REAL128
        0x8009 => 8,  // LF_QUADWORD
        0x800A => 8,  // LF_UQUADWORD
        0x800B => 6,  // LF_REAL48
        0x800C => 8,  // LF_COMPLEX32
        0x800D => 16, // LF_COMPLEX64
        _ => return None,
    };
    if bytes.len() < 2 + extra {
        return None;
    }
    Some(2 + extra)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MappedTi {
    pub is_ipi: bool,
    pub ti: u32,
}

/// One type/item stream built during linking (`TPI` or `IPI`).
pub struct TypeStreamBuilder {
    /// Raw concatenated records (each begins with `[len: u16, kind: u16, ...]`, already 4-byte padded).
    pub data: Vec<u8>,
    /// Start byte offset within `data` for each index `0..count` (where TI = `0x1000 + idx`).
    pub rec_offsets: Vec<u32>,
    /// Full 32-bit TPI/IPI hash value for each record (prior to `% num_buckets`).
    pub hashes: Vec<u32>,
    /// TypeIndex -> byte offset checkpoints (every ~8KB) for PDB TPI/IPI Hash stream `TypeIndexOffsets`.
    pub ti_offset_chunks: Vec<(u32, u32)>,
    /// Map from canonical remapped record bytes -> assigned global TI (`0x1000 + idx`).
    dedup_by_bytes: HashMap<u64, Vec<u32>>,
    /// Map from `(is_udt_name_key)` -> canonical TI (optional quick lookup; TPI allows forward ref + def).
    next_chunk_offset: u32,
}

impl TypeStreamBuilder {
    pub fn new() -> Self {
        Self {
            data: Vec::new(),
            rec_offsets: Vec::new(),
            hashes: Vec::new(),
            ti_offset_chunks: Vec::new(),
            dedup_by_bytes: HashMap::new(),
            next_chunk_offset: 0,
        }
    }

    pub fn count(&self) -> usize {
        self.rec_offsets.len()
    }

    pub fn ti_begin(&self) -> u32 {
        FIRST_NON_PRIM_TI
    }

    pub fn ti_end(&self) -> u32 {
        FIRST_NON_PRIM_TI + self.rec_offsets.len() as u32
    }

    pub fn record_bytes(&self, ti: u32) -> Option<&[u8]> {
        let idx = ti.checked_sub(FIRST_NON_PRIM_TI)? as usize;
        let start = *self.rec_offsets.get(idx)? as usize;
        let end = self
            .rec_offsets
            .get(idx + 1)
            .map(|&x| x as usize)
            .unwrap_or(self.data.len());
        self.data.get(start..end)
    }

    /// Interns an already-canonical (remapped & 4-byte padded) record into the stream.
    pub fn intern(&mut self, rec: &[u8]) -> u32 {
        let h64 = fx_hash64(rec);
        if let Some(cands) = self.dedup_by_bytes.get(&h64) {
            for &cand_ti in cands {
                if self.record_bytes(cand_ti) == Some(rec) {
                    return cand_ti;
                }
            }
        }

        let ti = self.ti_end();
        let off = self.data.len() as u32;
        if off >= self.next_chunk_offset {
            self.ti_offset_chunks.push((ti, off));
            self.next_chunk_offset = off.saturating_add(8192);
        }

        let hash = compute_tpi_hash(rec);
        self.rec_offsets.push(off);
        self.hashes.push(hash);
        self.data.extend_from_slice(rec);
        self.dedup_by_bytes.entry(h64).or_default().push(ti);
        ti
    }
}

#[inline]
fn fx_hash64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0x517c_c1b7_2722_0a95;
    let mut i = 0;
    while i + 8 <= bytes.len() {
        let w = u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
        h = (h.rotate_left(5) ^ w).wrapping_mul(0x517c_c1b7_2722_0a95);
        i += 8;
    }
    for &b in &bytes[i..] {
        h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    h
}

/// Computes full 32-bit TPI/IPI hash for a canonical record (`[len: u16, kind: u16, ...]`).
/// Non-forward-ref, non-scoped, non-anonymous UDT definitions hash by their name (`hashStringV1`)
/// to match `lld-link` and Windows `dbghelp.dll`!
pub fn compute_tpi_hash(rec: &[u8]) -> u32 {
    if rec.len() < 4 {
        return 0;
    }
    let kind = read_ul16(&rec[2..4]);
    if (kind == LF_UDT_SRC_LINE || kind == LF_UDT_MOD_SRC_LINE) && rec.len() >= 8 {
        return cv_hash_string_v1(&rec[4..8]);
    }
    if let Some(name) = udt_hash_name(kind, &rec[4..]) {
        return cv_hash_string_v1(name);
    }
    raw_crc32(rec)
}

fn udt_hash_name(kind: u16, payload: &[u8]) -> Option<&[u8]> {
    let (props, name_off_hint) = match kind {
        LF_CLASS | LF_STRUCTURE | LF_INTERFACE => {
            if payload.len() < 16 {
                return None;
            }
            (read_ul16(&payload[2..4]), 16)
        }
        LF_UNION => {
            if payload.len() < 8 {
                return None;
            }
            (read_ul16(&payload[2..4]), 8)
        }
        LF_ENUM => {
            if payload.len() < 12 {
                return None;
            }
            (read_ul16(&payload[2..4]), 12)
        }
        _ => return None,
    };

    if (props & CV_PROP_FORWARD_REF) != 0 {
        return None;
    }

    let name_start = if kind == LF_ENUM {
        name_off_hint
    } else {
        let num_len = cv_numeric_len(payload.get(name_off_hint..)?)?;
        name_off_hint + num_len
    };
    let name = cstr_at(payload, name_start);
    if (props & CV_PROP_SCOPED) != 0 || is_anon_udt_name(name) {
        return None;
    }
    Some(name)
}

fn is_anon_udt_name(name: &[u8]) -> bool {
    name.ends_with(b"::<unnamed-tag>")
        || name.ends_with(b"::__unnamed")
        || name == b"<unnamed-tag>"
        || name == b"__unnamed"
}

/// Merged TPI/IPI result across all COFF objects (plus Type Servers / PCHs).
pub struct MergedTypes {
    pub tpi: TypeStreamBuilder,
    pub ipi: TypeStreamBuilder,
    /// Per object index -> local type index table (`0x1000..` indexed by `ti - 0x1000`).
    pub obj_maps: Vec<Vec<MappedTi>>,
    /// Per `/Zi` object index -> separate IPI (Stream 4) ID map (`0x1000..` indexed by `id - 0x1000`).
    pub obj_ipi_maps: Vec<Vec<MappedTi>>,
    /// Maps IPI `LF_FUNC_ID` / `LF_MFUNC_ID` global TI -> TPI `LF_PROCEDURE` / `LF_MFUNCTION` global TI.
    pub func_id_to_type: HashMap<u32, u32>,
    /// Global UDT `(name, global_tpi_ti)` entries for GSI `S_UDT` emission.
    pub udt_records: Vec<(Vec<u8>, u32)>,
}

impl MergedTypes {
    #[inline]
    pub fn map_local_ti(&self, obj_idx: usize, ti: u32) -> MappedTi {
        if ti < FIRST_NON_PRIM_TI {
            return MappedTi { is_ipi: false, ti };
        }
        self.obj_maps
            .get(obj_idx)
            .and_then(|m| m.get((ti - FIRST_NON_PRIM_TI) as usize))
            .copied()
            .unwrap_or(MappedTi { is_ipi: false, ti })
    }

    #[inline]
    pub fn map_local_id(&self, obj_idx: usize, id: u32) -> MappedTi {
        if id < FIRST_NON_PRIM_TI {
            return MappedTi { is_ipi: true, ti: id };
        }
        if let Some(ipi_map) = self.obj_ipi_maps.get(obj_idx).filter(|m| !m.is_empty()) {
            return ipi_map
                .get((id - FIRST_NON_PRIM_TI) as usize)
                .copied()
                .unwrap_or(MappedTi { is_ipi: true, ti: id });
        }
        self.map_local_ti(obj_idx, id)
    }
}

/// Parses and deduplicates all `.debug$T` / `.debug$P` / `.debug$H` sections across `ctx.objs`.
pub fn merge_all_types<E: Target>(ctx: &Context<E>) -> MergedTypes {
    let mut tpi = TypeStreamBuilder::new();
    let mut ipi = TypeStreamBuilder::new();
    let mut func_id_to_type = HashMap::new();
    let mut udt_records = Vec::new();
    let mut seen_udts: HashMap<Vec<u8>, u32> = HashMap::new();

    // Cache for `.debug$H` global hashes (8-byte SHA1 prefix -> canonical MappedTi)
    let mut ghash_cache: HashMap<[u8; 8], MappedTi> = HashMap::new();
    // Cache for loaded `/Zi` Type Server PDBs keyed by `(guid, age)` -> `(tpi_map, ipi_map)`
    let mut typeserver_cache: HashMap<([u8; 16], u32), (Vec<MappedTi>, Vec<MappedTi>)> =
        HashMap::new();
    // Cache for `.debug$P` PCH streams keyed by `(signature, name)`
    let mut pch_cache: HashMap<u32, Vec<MappedTi>> = HashMap::new();

    // First pass: collect any `.debug$P` (PCH) sections if present so objects referencing LF_PRECOMP find them
    for obj in &ctx.objs {
        for sec in &obj.sections {
            if sec.name == b".debug$P"
                && sec.data.len() >= 4
                && read_ul32(&sec.data[0..4]) == CV_SIGNATURE_C13
            {
                let (_, mut sig_opt) = (sec.data, None::<u32>);
                if let Some(last) = scan_last_record(&sec.data[4..])
                    && read_ul16(&last[2..4]) == LF_ENDPRECOMP
                    && last.len() >= 8
                {
                    sig_opt = Some(read_ul32(&last[4..8]));
                }
                if let Some(sig) = sig_opt
                    && !pch_cache.contains_key(&sig)
                {
                    let mut map = Vec::new();
                    merge_record_stream(
                        &sec.data[4..],
                        None,
                        &mut map,
                        &mut tpi,
                        &mut ipi,
                        &mut func_id_to_type,
                        &mut udt_records,
                        &mut seen_udts,
                        &mut ghash_cache,
                    );
                    pch_cache.insert(sig, map);
                }
            }
        }
    }

    let mut obj_maps = vec![Vec::new(); ctx.objs.len()];
    let mut obj_ipi_maps = vec![Vec::new(); ctx.objs.len()];
    for (obj_idx, obj) in ctx.objs.iter().enumerate() {
        let mut debug_t: &[u8] = &[];
        let mut debug_h: &[u8] = &[];
        for sec in &obj.sections {
            if sec.name == b".debug$T" {
                debug_t = sec.data;
            } else if sec.name == b".debug$H" {
                debug_h = sec.data;
            }
        }
        if debug_t.len() < 4 || read_ul32(&debug_t[0..4]) != CV_SIGNATURE_C13 {
            continue;
        }
        let records = &debug_t[4..];
        let ghashes = parse_debug_h(debug_h);
        let map = &mut obj_maps[obj_idx];

        // Check if first record is LF_TYPESERVER2 or LF_PRECOMP
        if let Some((first_rec, rest)) = next_cv_record(records) {
            let first_kind = read_ul16(&first_rec[2..4]);
            if first_kind == LF_TYPESERVER2 && first_rec.len() >= 25 {
                let sig: [u8; 16] = first_rec[4..20].try_into().unwrap();
                let age = read_ul32(&first_rec[20..24]);
                let pdb_name = String::from_utf8_lossy(cstr_at(first_rec, 24)).into_owned();
                if let Some((ts_tpi, ts_ipi)) = typeserver_cache.get(&(sig, age)) {
                    *map = ts_tpi.clone();
                    obj_ipi_maps[obj_idx] = ts_ipi.clone();
                } else {
                    let loaded = load_typeserver_pdb(
                        &pdb_name,
                        &obj.name,
                        sig,
                        age,
                        &mut tpi,
                        &mut ipi,
                        &mut func_id_to_type,
                        &mut udt_records,
                        &mut seen_udts,
                    );
                    typeserver_cache.insert((sig, age), loaded.clone());
                    *map = loaded.0;
                    obj_ipi_maps[obj_idx] = loaded.1;
                }
                if !rest.is_empty() {
                    merge_record_stream(
                        rest,
                        ghashes.map(|g| g.get(1..).unwrap_or(&[])),
                        map,
                        &mut tpi,
                        &mut ipi,
                        &mut func_id_to_type,
                        &mut udt_records,
                        &mut seen_udts,
                        &mut ghash_cache,
                    );
                }
                continue;
            } else if first_kind == LF_PRECOMP && first_rec.len() >= 16 {
                let precomp_sig = read_ul32(&first_rec[12..16]);
                if let Some(pch_map) = pch_cache.get(&precomp_sig) {
                    map.extend_from_slice(pch_map);
                    merge_record_stream(
                        rest,
                        ghashes.map(|g| g.get(1..).unwrap_or(&[])),
                        map,
                        &mut tpi,
                        &mut ipi,
                        &mut func_id_to_type,
                        &mut udt_records,
                        &mut seen_udts,
                        &mut ghash_cache,
                    );
                    continue;
                }
            }
        }

        merge_record_stream(
            records,
            ghashes,
            map,
            &mut tpi,
            &mut ipi,
            &mut func_id_to_type,
            &mut udt_records,
            &mut seen_udts,
            &mut ghash_cache,
        );
    }

    MergedTypes {
        tpi,
        ipi,
        obj_maps,
        obj_ipi_maps,
        func_id_to_type,
        udt_records,
    }
}

fn parse_debug_h(sec: &[u8]) -> Option<&[[u8; 8]]> {
    if sec.len() < 8 {
        return None;
    }
    let magic = read_ul32(&sec[0..4]);
    let ver = read_ul16(&sec[4..6]);
    let alg = read_ul16(&sec[6..8]);
    if magic != DEBUG_H_MAGIC || ver != 0 || alg != DEBUG_H_HASH_SHA1_8 {
        return None;
    }
    let body = &sec[8..];
    if body.len() % 8 != 0 {
        return None;
    }
    // SAFETY: slice length is multiple of 8; [u8; 8] has align 1.
    Some(unsafe { std::slice::from_raw_parts(body.as_ptr().cast::<[u8; 8]>(), body.len() / 8) })
}

fn next_cv_record(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if data.len() < 4 {
        return None;
    }
    let rec_len = read_ul16(&data[0..2]) as usize;
    let total = 2usize.checked_add(rec_len)?;
    if total < 4 || total > data.len() {
        return None;
    }
    Some((&data[..total], &data[total..]))
}

fn scan_last_record(mut data: &[u8]) -> Option<&[u8]> {
    let mut last = None;
    while let Some((rec, rest)) = next_cv_record(data) {
        last = Some(rec);
        data = rest;
    }
    last
}

#[allow(clippy::too_many_arguments)]
fn merge_record_stream(
    mut stream: &[u8],
    ghashes: Option<&[[u8; 8]]>,
    local_map: &mut Vec<MappedTi>,
    tpi: &mut TypeStreamBuilder,
    ipi: &mut TypeStreamBuilder,
    func_id_to_type: &mut HashMap<u32, u32>,
    udt_records: &mut Vec<(Vec<u8>, u32)>,
    seen_udts: &mut HashMap<Vec<u8>, u32>,
    ghash_cache: &mut HashMap<[u8; 8], MappedTi>,
) {
    let mut buf = Vec::with_capacity(256);
    let mut rec_idx = 0usize;
    while let Some((rec, rest)) = next_cv_record(stream) {
        stream = rest;
        let ghash = ghashes.and_then(|g| g.get(rec_idx)).copied();
        rec_idx += 1;

        if let Some(gh) = ghash
            && let Some(&cached) = ghash_cache.get(&gh)
        {
            local_map.push(cached);
            continue;
        }

        let kind = read_ul16(&rec[2..4]);
        if kind == LF_ENDPRECOMP {
            continue;
        }

        buf.clear();
        buf.extend_from_slice(rec);
        // Ensure 4-byte padded length
        while buf.len() % 4 != 0 {
            let pad = (4 - (buf.len() % 4)) as u8;
            let _ = pad;
            buf.push(0);
        }
        let rec_len = (buf.len() - 2) as u16;
        write_ul16(&mut buf[0..2], rec_len);

        remap_type_record(&mut buf, local_map);

        let is_ipi = is_ipi_leaf(kind);
        let global_ti = if is_ipi {
            ipi.intern(&buf)
        } else {
            tpi.intern(&buf)
        };
        let mapped = MappedTi {
            is_ipi,
            ti: global_ti,
        };
        if (kind == LF_FUNC_ID || kind == LF_MFUNC_ID) && buf.len() >= 12 {
            func_id_to_type.insert(global_ti, read_ul32(&buf[8..12]));
        } else if !is_ipi {
            maybe_record_udt(kind, &buf[4..], global_ti, udt_records, seen_udts);
        }
        if let Some(gh) = ghash {
            ghash_cache.insert(gh, mapped);
        }
        local_map.push(mapped);
    }
}

fn maybe_record_udt(
    kind: u16,
    payload: &[u8],
    global_ti: u32,
    udt_records: &mut Vec<(Vec<u8>, u32)>,
    seen_udts: &mut HashMap<Vec<u8>, u32>,
) {
    let name: &[u8] = if kind == LF_ALIAS && payload.len() >= 5 {
        cstr_at(payload, 4)
    } else if let Some(n) = udt_hash_name(kind, payload) {
        n
    } else {
        return;
    };
    if name.is_empty() {
        return;
    }
    if !seen_udts.contains_key(name) {
        let owned = name.to_vec();
        seen_udts.insert(owned.clone(), global_ti);
        udt_records.push((owned, global_ti));
    }
}

#[inline]
fn remap_slot(buf: &mut [u8], off: usize, map: &[MappedTi]) {
    if off + 4 > buf.len() {
        return;
    }
    let old = read_ul32(&buf[off..off + 4]);
    if old >= FIRST_NON_PRIM_TI
        && let Some(m) = map.get((old - FIRST_NON_PRIM_TI) as usize)
    {
        write_ul32(&mut buf[off..off + 4], m.ti);
    }
}

/// Remaps all `TypeIndex` slots inside one CodeView type/IPI record in place.
pub fn remap_type_record(buf: &mut [u8], map: &[MappedTi]) {
    if buf.len() < 4 {
        return;
    }
    let kind = read_ul16(&buf[2..4]);
    match kind {
        LF_MODIFIER => remap_slot(buf, 4, map),
        LF_POINTER => {
            remap_slot(buf, 4, map);
            if buf.len() >= 12 {
                let attrs = read_ul32(&buf[8..12]);
                let ptr_mode = (attrs >> 5) & 0x7;
                if (ptr_mode == 2 || ptr_mode == 3) && buf.len() >= 16 {
                    remap_slot(buf, 12, map);
                }
            }
        }
        LF_PROCEDURE => {
            remap_slot(buf, 4, map);
            remap_slot(buf, 12, map);
        }
        LF_MFUNCTION => {
            remap_slot(buf, 4, map);
            remap_slot(buf, 8, map);
            remap_slot(buf, 12, map);
            remap_slot(buf, 20, map);
        }
        LF_ARGLIST | LF_SUBSTR_LIST => {
            if buf.len() >= 8 {
                let cnt = read_ul32(&buf[4..8]) as usize;
                for i in 0..cnt {
                    remap_slot(buf, 8 + i * 4, map);
                }
            }
        }
        LF_BUILDINFO => {
            if buf.len() >= 6 {
                let cnt = read_ul16(&buf[4..6]) as usize;
                for i in 0..cnt {
                    remap_slot(buf, 6 + i * 4, map);
                }
            }
        }
        LF_BITFIELD | LF_STRING_ID | LF_ALIAS | LF_VECTOR | LF_MATRIX => remap_slot(buf, 4, map),
        LF_ARRAY | LF_STRIDED_ARRAY => {
            remap_slot(buf, 4, map);
            remap_slot(buf, 8, map);
        }
        LF_CLASS | LF_STRUCTURE | LF_INTERFACE => {
            remap_slot(buf, 8, map);
            remap_slot(buf, 12, map);
            remap_slot(buf, 16, map);
        }
        LF_UNION => remap_slot(buf, 8, map),
        LF_ENUM => {
            remap_slot(buf, 8, map);
            remap_slot(buf, 12, map);
        }
        LF_VFTABLE => {
            remap_slot(buf, 4, map);
            remap_slot(buf, 8, map);
        }
        LF_FUNC_ID | LF_MFUNC_ID | LF_UDT_SRC_LINE | LF_UDT_MOD_SRC_LINE => {
            remap_slot(buf, 4, map);
            remap_slot(buf, 8, map);
        }
        LF_METHODLIST => {
            let mut off = 4usize;
            while off + 8 <= buf.len() {
                let attrs = read_ul16(&buf[off..off + 2]);
                let prop = (attrs >> 2) & 0x7;
                remap_slot(buf, off + 4, map);
                off += if prop == 4 || prop == 6 { 12 } else { 8 };
            }
        }
        LF_FIELDLIST => remap_fieldlist(buf, map),
        _ => {}
    }
}

fn remap_fieldlist(buf: &mut [u8], map: &[MappedTi]) {
    let mut off = 4usize;
    while off + 2 <= buf.len() {
        while off < buf.len() && buf[off] >= 0xF0 {
            let pad = usize::from(buf[off] & 0x0F);
            if pad == 0 {
                return;
            }
            off += pad;
        }
        if off + 2 > buf.len() {
            break;
        }
        let kind = read_ul16(&buf[off..off + 2]);
        off += 2;
        match kind {
            LF_BCLASS | LF_BINTERFACE => {
                // [attr: u16, type: TI, offset: CV_NUMERIC]
                remap_slot(buf, off + 2, map);
                let Some(nlen) = cv_numeric_len(buf.get(off + 6..).unwrap_or(&[])) else {
                    break;
                };
                off += 6 + nlen;
            }
            LF_VBCLASS | LF_IVBCLASS => {
                // [attr: u16, dbtype: TI, vbtype: TI, vbpoff: CV_NUMERIC, vboff: CV_NUMERIC]
                remap_slot(buf, off + 2, map);
                remap_slot(buf, off + 6, map);
                let Some(n1) = cv_numeric_len(buf.get(off + 10..).unwrap_or(&[])) else {
                    break;
                };
                let Some(n2) = cv_numeric_len(buf.get(off + 10 + n1..).unwrap_or(&[])) else {
                    break;
                };
                off += 10 + n1 + n2;
            }
            LF_INDEX | LF_VFUNCTAB | LF_FRIENDCLS => {
                // [pad: u16, type: TI]
                remap_slot(buf, off + 2, map);
                off += 6;
            }
            LF_VFUNCOFF => {
                // [pad: u16, type: TI, offset: u32]
                remap_slot(buf, off + 2, map);
                off += 10;
            }
            LF_ENUMERATE => {
                // [attr: u16, value: CV_NUMERIC, name: cstr]
                let Some(nlen) = cv_numeric_len(buf.get(off + 2..).unwrap_or(&[])) else {
                    break;
                };
                let name = cstr_at(buf, off + 2 + nlen);
                off += 2 + nlen + name.len() + 1;
            }
            LF_MEMBER => {
                // [attr: u16, type: TI, offset: CV_NUMERIC, name: cstr]
                remap_slot(buf, off + 2, map);
                let Some(nlen) = cv_numeric_len(buf.get(off + 6..).unwrap_or(&[])) else {
                    break;
                };
                let name = cstr_at(buf, off + 6 + nlen);
                off += 6 + nlen + name.len() + 1;
            }
            LF_STMEMBER | LF_METHOD | LF_NESTTYPE | LF_NESTTYPEEX | LF_FRIENDFCN => {
                // [u16, type: TI, name: cstr]
                remap_slot(buf, off + 2, map);
                let name = cstr_at(buf, off + 6);
                off += 6 + name.len() + 1;
            }
            LF_ONEMETHOD => {
                // [attr: u16, type: TI, (vbaseoff: u32 if Intro/PureIntro), name: cstr]
                if off + 6 > buf.len() {
                    break;
                }
                let attrs = read_ul16(&buf[off..off + 2]);
                let prop = (attrs >> 2) & 0x7;
                remap_slot(buf, off + 2, map);
                let name_off = off + if prop == 4 || prop == 6 { 10 } else { 6 };
                let name = cstr_at(buf, name_off);
                off = name_off + name.len() + 1;
            }
            _ => break,
        }
    }
}

/// Loads `/Zi` Type Server `.pdb` TPI (Stream 2) and IPI (Stream 4) into the merged builders.
#[allow(clippy::too_many_arguments)]
fn load_typeserver_pdb(
    pdb_name: &str,
    obj_path: &Path,
    expected_sig: [u8; 16],
    _expected_age: u32,
    tpi: &mut TypeStreamBuilder,
    ipi: &mut TypeStreamBuilder,
    func_id_to_type: &mut HashMap<u32, u32>,
    udt_records: &mut Vec<(Vec<u8>, u32)>,
    seen_udts: &mut HashMap<Vec<u8>, u32>,
) -> (Vec<MappedTi>, Vec<MappedTi>) {
    let candidate = if Path::new(pdb_name).is_absolute() {
        Path::new(pdb_name).to_path_buf()
    } else if let Some(dir) = obj_path.parent() {
        dir.join(pdb_name)
    } else {
        Path::new(pdb_name).to_path_buf()
    };
    let Ok(bytes) = std::fs::read(&candidate).or_else(|_| std::fs::read(pdb_name)) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(msf) = MsfFile::parse(&bytes) else {
        return (Vec::new(), Vec::new());
    };
    // Verify PDB Info (Stream 1) GUID if present
    if let Some(info) = msf.read_stream(1)
        && info.len() >= 28
    {
        let guid: [u8; 16] = info[12..28].try_into().unwrap();
        if guid != expected_sig {
            return (Vec::new(), Vec::new());
        }
    }

    let mut tpi_map = Vec::new();
    if let Some(tpi_stream) = msf.read_stream(2)
        && tpi_stream.len() >= 56
    {
        let mut dummy_ghash = HashMap::new();
        let hdr_size = read_ul32(&tpi_stream[4..8]) as usize;
        let rec_bytes_len = read_ul32(&tpi_stream[16..20]) as usize;
        if let Some(recs) = tpi_stream.get(hdr_size..hdr_size.saturating_add(rec_bytes_len)) {
            merge_record_stream(
                recs,
                None,
                &mut tpi_map,
                tpi,
                ipi,
                func_id_to_type,
                udt_records,
                seen_udts,
                &mut dummy_ghash,
            );
        }
    }
    let mut ipi_map = Vec::new();
    if let Some(ipi_stream) = msf.read_stream(4)
        && ipi_stream.len() >= 56
    {
        let hdr_size = read_ul32(&ipi_stream[4..8]) as usize;
        let rec_bytes_len = read_ul32(&ipi_stream[16..20]) as usize;
        if let Some(recs) = ipi_stream.get(hdr_size..hdr_size.saturating_add(rec_bytes_len)) {
            // IPI records may reference TPI records, so pass `tpi_map` when remapping
            let mut stream = recs;
            let mut buf = Vec::new();
            while let Some((rec, rest)) = next_cv_record(stream) {
                stream = rest;
                let kind = read_ul16(&rec[2..4]);
                buf.clear();
                buf.extend_from_slice(rec);
                while buf.len() % 4 != 0 {
                    buf.push(0);
                }
                let rlen = (buf.len() - 2) as u16;
                write_ul16(&mut buf[0..2], rlen);
                // Remap TPI references first, then self IPI references via a small combined helper
                match kind {
                    LF_UDT_SRC_LINE | LF_UDT_MOD_SRC_LINE => {
                        remap_slot(&mut buf, 4, &tpi_map);
                        remap_slot(&mut buf, 8, &ipi_map);
                    }
                    LF_FUNC_ID | LF_MFUNC_ID => {
                        remap_slot(&mut buf, 4, if kind == LF_MFUNC_ID { &tpi_map } else { &ipi_map });
                        remap_slot(&mut buf, 8, &tpi_map);
                    }
                    _ => remap_type_record(&mut buf, &ipi_map),
                }
                let global_ti = ipi.intern(&buf);
                if (kind == LF_FUNC_ID || kind == LF_MFUNC_ID) && buf.len() >= 12 {
                    func_id_to_type.insert(global_ti, read_ul32(&buf[8..12]));
                }
                ipi_map.push(MappedTi {
                    is_ipi: true,
                    ti: global_ti,
                });
            }
        }
    }
    (tpi_map, ipi_map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_llvm_compatible_tpi_and_string_hashes() {
        let lf_arglist = [0x06, 0x00, 0x01, 0x12, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(compute_tpi_hash(&lf_arglist) % TPI_NUM_HASH_BUCKETS, 0x32484);

        let mut lf_struct_def = vec![
            0x16, 0x00, 0x05, 0x15, // len, LF_STRUCTURE
            0x01, 0x00, 0x00, 0x00, // count=1, props=0
            0x03, 0x10, 0x00, 0x00, // fieldlist=0x1003
            0x00, 0x00, 0x00, 0x00, // derived
            0x00, 0x00, 0x00, 0x00, // vshape
            0x04, 0x00, // size=4
            b'S', 0x00,
        ];
        assert_eq!(compute_tpi_hash(&lf_struct_def) % TPI_NUM_HASH_BUCKETS, 0xC5C);

        // Forward reference (count=0, props = 0x80) hashes whole record
        lf_struct_def[4] = 0x00;
        lf_struct_def[6] = 0x80;
        lf_struct_def[8] = 0x00;
        lf_struct_def[9] = 0x00;
        lf_struct_def[20] = 0x00;
        assert_eq!(compute_tpi_hash(&lf_struct_def) % TPI_NUM_HASH_BUCKETS, 0x1C6EB);
    }

    #[test]
    fn merges_and_dedups_tpi_and_ipi_records() {
        let mut obj1 = Vec::new();
        obj1.extend_from_slice(&CV_SIGNATURE_C13.to_le_bytes());
        // 0x1000: LF_ARGLIST (0 args)
        obj1.extend_from_slice(&[0x06, 0x00, 0x01, 0x12, 0, 0, 0, 0]);
        // 0x1001: LF_PROCEDURE (ret int 0x74, arglist 0x1000)
        obj1.extend_from_slice(&[
            0x0E, 0x00, 0x08, 0x10, 0x74, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0, 0,
        ]);
        // 0x1002: LF_FUNC_ID ("foo", type 0x1001)
        obj1.extend_from_slice(&[
            0x0E, 0x00, 0x01, 0x16, 0, 0, 0, 0, 0x01, 0x10, 0, 0, b'f', b'o', b'o', 0,
        ]);

        let mut tpi = TypeStreamBuilder::new();
        let mut ipi = TypeStreamBuilder::new();
        let mut func_id_to_type = HashMap::new();
        let mut udts = Vec::new();
        let mut seen = HashMap::new();
        let mut gcache = HashMap::new();
        let mut map1 = Vec::new();
        let mut map2 = Vec::new();

        merge_record_stream(
            &obj1[4..],
            None,
            &mut map1,
            &mut tpi,
            &mut ipi,
            &mut func_id_to_type,
            &mut udts,
            &mut seen,
            &mut gcache,
        );
        merge_record_stream(
            &obj1[4..],
            None,
            &mut map2,
            &mut tpi,
            &mut ipi,
            &mut func_id_to_type,
            &mut udts,
            &mut seen,
            &mut gcache,
        );

        assert_eq!(tpi.count(), 2);
        assert_eq!(ipi.count(), 1);
        assert_eq!(map1[2].is_ipi, true);
        assert_eq!(map1[2].ti, 0x1000);
        assert_eq!(map2[1].ti, 0x1001);
        assert_eq!(func_id_to_type.get(&0x1000), Some(&0x1001));
    }

    #[test]
    fn remaps_mfunction_and_vector_without_corrupting_scalars() {
        let map = [
            MappedTi { is_ipi: false, ti: 0x2000 },
            MappedTi { is_ipi: false, ti: 0x2001 },
        ];
        // LF_MFUNCTION: len=26, kind=0x1009, rv=0x74, cls=0x1000, this=0x1001, call+attr+parms=0, arglist=0x1000, thisadjust=0x1234
        let mut mf = [0u8; 28];
        mf[0..2].copy_from_slice(&26u16.to_le_bytes());
        mf[2..4].copy_from_slice(&LF_MFUNCTION.to_le_bytes());
        mf[4..8].copy_from_slice(&0x74u32.to_le_bytes());
        mf[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
        mf[12..16].copy_from_slice(&0x1001u32.to_le_bytes());
        mf[20..24].copy_from_slice(&0x1000u32.to_le_bytes());
        mf[24..28].copy_from_slice(&0x1234u32.to_le_bytes());
        remap_type_record(&mut mf, &map);
        assert_eq!(read_ul32(&mf[8..12]), 0x2000);
        assert_eq!(read_ul32(&mf[12..16]), 0x2001);
        assert_eq!(read_ul32(&mf[20..24]), 0x2000);
        assert_eq!(read_ul32(&mf[24..28]), 0x1234);

        // LF_VECTOR: len=14, kind=LF_VECTOR, elemtype=0x1000, count=0x1005
        let mut vec_rec = [0u8; 16];
        vec_rec[0..2].copy_from_slice(&14u16.to_le_bytes());
        vec_rec[2..4].copy_from_slice(&LF_VECTOR.to_le_bytes());
        vec_rec[4..8].copy_from_slice(&0x1000u32.to_le_bytes());
        vec_rec[8..12].copy_from_slice(&0x1005u32.to_le_bytes());
        remap_type_record(&mut vec_rec, &map);
        assert_eq!(read_ul32(&vec_rec[4..8]), 0x2000);
        assert_eq!(read_ul32(&vec_rec[8..12]), 0x1005);
    }

    #[test]
    fn pch_endprecomp_does_not_shift_and_zi_separates_ipi_map() {
        let mut pch_stream = Vec::new();
        // 0x1000: LF_ARGLIST (0 args)
        pch_stream.extend_from_slice(&[0x06, 0x00, 0x01, 0x12, 0, 0, 0, 0]);
        // LF_ENDPRECOMP (0x0014): sig=0x11223344
        pch_stream.extend_from_slice(&[0x06, 0x00, 0x14, 0x00, 0x44, 0x33, 0x22, 0x11]);

        let mut tpi = TypeStreamBuilder::new();
        let mut ipi = TypeStreamBuilder::new();
        let mut func_id_to_type = HashMap::new();
        let mut udts = Vec::new();
        let mut seen = HashMap::new();
        let mut gcache = HashMap::new();
        let mut pch_map = Vec::new();
        merge_record_stream(
            &pch_stream,
            None,
            &mut pch_map,
            &mut tpi,
            &mut ipi,
            &mut func_id_to_type,
            &mut udts,
            &mut seen,
            &mut gcache,
        );
        assert_eq!(pch_map.len(), 1);
        assert_eq!(pch_map[0].ti, 0x1000);

        let merged = MergedTypes {
            tpi: TypeStreamBuilder::new(),
            ipi: TypeStreamBuilder::new(),
            obj_maps: vec![vec![MappedTi { is_ipi: false, ti: 0x1005 }]],
            obj_ipi_maps: vec![vec![MappedTi { is_ipi: true, ti: 0x2009 }]],
            func_id_to_type: HashMap::new(),
            udt_records: Vec::new(),
        };
        assert_eq!(merged.map_local_ti(0, 0x1000).ti, 0x1005);
        assert_eq!(merged.map_local_id(0, 0x1000).ti, 0x2009);
    }
}
