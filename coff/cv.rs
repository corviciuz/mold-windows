//! CodeView type parser, deduplicating TPI/IPI merger, Type Server (/Zi) & PCH (.debug$P),
//! `.debug$H` ghash fast path, and PDB/CodeView hash functions.

use std::path::{Path, PathBuf};

use mold_common::bytes::cstr_at;
use mold_common::endian::{read_ul16, read_ul32, write_ul16, write_ul32};
use mold_common::parallel::rayon;
use mold_common::parallel::rayon::prelude::*;

use crate::arch::Target;
use crate::context::Context;
use crate::fxhash::{FxHashMap, fx_hash64};
use crate::msf::MsfFile;

pub const CV_SIGNATURE_C13: u32 = 4;
pub const FIRST_NON_PRIM_TI: u32 = 0x1000;

pub const DEBUG_H_MAGIC: u32 = 0x0133_C9C5;
pub const DEBUG_H_HASH_SHA1_8: u16 = 2;

pub const TPI_NUM_HASH_BUCKETS: u32 = 262_143; // 0x3FFFF

// CodeView Type Leaf Kinds (`LF_*`)
pub const LF_VTSHAPE: u16 = 0x000A;
pub const LF_LABEL: u16 = 0x000E;
pub const LF_ENDPRECOMP: u16 = 0x0014;

pub const LF_MODIFIER: u16 = 0x1001;
pub const LF_POINTER: u16 = 0x1002;
pub const LF_PROCEDURE: u16 = 0x1008;
pub const LF_MFUNCTION: u16 = 0x1009;
pub const LF_BARRAY: u16 = 0x100B;
pub const LF_VFTPATH: u16 = 0x100D;

pub const LF_ARGLIST: u16 = 0x1201;
pub const LF_FIELDLIST: u16 = 0x1203;
pub const LF_DERIVED: u16 = 0x1204;
pub const LF_BITFIELD: u16 = 0x1205;
pub const LF_METHODLIST: u16 = 0x1206;

// LF_FIELDLIST sub-leaves
pub const LF_BCLASS: u16 = 0x1400;
pub const LF_VBCLASS: u16 = 0x1401;
pub const LF_IVBCLASS: u16 = 0x1402;
pub const LF_INDEX: u16 = 0x1404;
pub const LF_VFUNCTAB: u16 = 0x1409;
pub const LF_FRIENDCLS: u16 = 0x140A;
pub const LF_VFUNCOFF: u16 = 0x140C;

pub const LF_ENUMERATE: u16 = 0x1502;
pub const LF_ARRAY: u16 = 0x1503;
pub const LF_CLASS: u16 = 0x1504;
pub const LF_STRUCTURE: u16 = 0x1505;
pub const LF_UNION: u16 = 0x1506;
pub const LF_ENUM: u16 = 0x1507;
pub const LF_DIMARRAY: u16 = 0x1508;
pub const LF_PRECOMP: u16 = 0x1509;
pub const LF_ALIAS: u16 = 0x150A;
pub const LF_DEFARG: u16 = 0x150B;
pub const LF_FRIENDFCN: u16 = 0x150C;
pub const LF_MEMBER: u16 = 0x150D;
pub const LF_STMEMBER: u16 = 0x150E;
pub const LF_METHOD: u16 = 0x150F;
pub const LF_NESTTYPE: u16 = 0x1510;
pub const LF_ONEMETHOD: u16 = 0x1511;
pub const LF_NESTTYPEEX: u16 = 0x1512;
pub const LF_MEMBERMODIFY: u16 = 0x1513;
pub const LF_TYPESERVER2: u16 = 0x1515;
pub const LF_STRIDED_ARRAY: u16 = 0x1516;
pub const LF_MODIFIER_EX: u16 = 0x1518;
pub const LF_INTERFACE: u16 = 0x1519;
pub const LF_BINTERFACE: u16 = 0x151A;
pub const LF_VECTOR: u16 = 0x151B;
pub const LF_MATRIX: u16 = 0x151C;
pub const LF_VFTABLE: u16 = 0x151D;

// IPI ItemId leaves
pub const LF_FUNC_ID: u16 = 0x1601;
pub const LF_MFUNC_ID: u16 = 0x1602;
pub const LF_BUILDINFO: u16 = 0x1603;
pub const LF_SUBSTR_LIST: u16 = 0x1604;
pub const LF_STRING_ID: u16 = 0x1605;
pub const LF_UDT_SRC_LINE: u16 = 0x1606;
pub const LF_UDT_MOD_SRC_LINE: u16 = 0x1607;
pub const LF_CLASS2: u16 = 0x1608;
pub const LF_STRUCTURE2: u16 = 0x1609;
pub const LF_UNION2: u16 = 0x160A;
pub const LF_INTERFACE2: u16 = 0x160B;

// Class/Struct/Enum properties flags
pub const CV_PROP_FORWARD_REF: u16 = 0x0080;
pub const CV_PROP_SCOPED: u16 = 0x0100;
pub const CV_PROP_HAS_UNIQUE_NAME: u16 = 0x0200;

/// Raw unreflected-init/final CRC32 matching LLVM's `pdb::hashBufferV8` for TPI/IPI records (slice-by-8).
pub fn raw_crc32(data: &[u8]) -> u32 {
    const TABLES: [[u32; 256]; 8] = {
        let mut t = [[0u32; 256]; 8];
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
            t[0][i] = c;
            i += 1;
        }
        let mut slice = 1;
        while slice < 8 {
            let mut i = 0;
            while i < 256 {
                let prev = t[slice - 1][i];
                t[slice][i] = (prev >> 8) ^ t[0][(prev & 0xFF) as usize];
                i += 1;
            }
            slice += 1;
        }
        t
    };

    let mut crc = 0u32;
    let mut i = 0;
    while i + 8 <= data.len() {
        crc ^= u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        let hi = u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]);
        crc = TABLES[7][(crc & 0xFF) as usize]
            ^ TABLES[6][((crc >> 8) & 0xFF) as usize]
            ^ TABLES[5][((crc >> 16) & 0xFF) as usize]
            ^ TABLES[4][(crc >> 24) as usize]
            ^ TABLES[3][(hi & 0xFF) as usize]
            ^ TABLES[2][((hi >> 8) & 0xFF) as usize]
            ^ TABLES[1][((hi >> 16) & 0xFF) as usize]
            ^ TABLES[0][(hi >> 24) as usize];
        i += 8;
    }
    while i < data.len() {
        crc = TABLES[0][((crc ^ u32::from(data[i])) & 0xFF) as usize] ^ (crc >> 8);
        i += 1;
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
    /// Flat open-addressing dedup table storing `(h64, ti)` where `ti == 0` is empty.
    dedup_slots: Vec<(u64, u32)>,
    dedup_len: usize,
    next_chunk_offset: u32,
}

impl TypeStreamBuilder {
    pub fn new() -> Self {
        Self {
            data: Vec::new(),
            rec_offsets: Vec::new(),
            hashes: Vec::new(),
            ti_offset_chunks: Vec::new(),
            dedup_slots: vec![(0, 0); 1024],
            dedup_len: 0,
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

    #[inline]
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

    #[inline]
    fn dedup_grow(&mut self) {
        let new_cap = (self.dedup_slots.len() * 2).max(1024);
        let mask = new_cap - 1;
        let mut next = vec![(0u64, 0u32); new_cap];
        for &(h, ti) in &self.dedup_slots {
            if ti == 0 {
                continue;
            }
            let mut slot = (h as usize) & mask;
            while next[slot].1 != 0 {
                slot = (slot + 1) & mask;
            }
            next[slot] = (h, ti);
        }
        self.dedup_slots = next;
    }

    #[inline]
    pub fn intern(&mut self, rec: &[u8]) -> u32 {
        self.intern_opt(rec, true)
    }

    #[inline]
    pub fn intern_deferred(&mut self, rec: &[u8]) -> u32 {
        self.intern_opt(rec, false)
    }

    /// Interns an already-canonical (remapped & 4-byte padded) record into the stream.
    fn intern_opt(&mut self, rec: &[u8], with_hash: bool) -> u32 {
        let h64 = fx_hash64(rec);
        let mask = self.dedup_slots.len() - 1;
        let mut slot = (h64 as usize) & mask;
        loop {
            let (eh, eti) = self.dedup_slots[slot];
            if eti == 0 {
                break;
            }
            if eh == h64 && self.record_bytes(eti) == Some(rec) {
                return eti;
            }
            slot = (slot + 1) & mask;
        }

        let ti = self.ti_end();
        let off = self.data.len() as u32;
        if off >= self.next_chunk_offset {
            self.ti_offset_chunks.push((ti, off));
            self.next_chunk_offset = off.saturating_add(8192);
        }

        self.rec_offsets.push(off);
        self.hashes.push(if with_hash { compute_tpi_hash(rec) } else { 0 });
        self.data.extend_from_slice(rec);

        if (self.dedup_len + 1) * 10 >= self.dedup_slots.len() * 7 {
            self.dedup_grow();
            let mask = self.dedup_slots.len() - 1;
            let mut nslot = (h64 as usize) & mask;
            while self.dedup_slots[nslot].1 != 0 {
                nslot = (nslot + 1) & mask;
            }
            self.dedup_slots[nslot] = (h64, ti);
        } else {
            self.dedup_slots[slot] = (h64, ti);
        }
        self.dedup_len += 1;
        ti
    }

    pub fn compute_hashes_par(&mut self) {
        let n = self.rec_offsets.len();
        let data = &self.data;
        let offs = &self.rec_offsets;
        self.hashes = (0..n)
            .into_par_iter()
            .map(|i| {
                let start = offs[i] as usize;
                let end = offs.get(i + 1).map(|&x| x as usize).unwrap_or(data.len());
                compute_tpi_hash(&data[start..end])
            })
            .collect();
    }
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
    pub func_id_to_type: FxHashMap<u32, u32>,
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

struct UdtIndexTable {
    /// Open-addressing `(hash, index_in_udt_records + 1)`, 0 = empty.
    slots: Vec<(u64, u32)>,
    len: usize,
}

impl UdtIndexTable {
    fn new() -> Self {
        Self {
            slots: vec![(0, 0); 1024],
            len: 0,
        }
    }

    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(1024);
        let mask = new_cap - 1;
        let mut next = vec![(0u64, 0u32); new_cap];
        for &(h, idx1) in &self.slots {
            if idx1 == 0 {
                continue;
            }
            let mut slot = (h as usize) & mask;
            while next[slot].1 != 0 {
                slot = (slot + 1) & mask;
            }
            next[slot] = (h, idx1);
        }
        self.slots = next;
    }

    #[inline]
    fn insert_if_new(&mut self, name: &[u8], global_ti: u32, udt_records: &mut Vec<(Vec<u8>, u32)>) {
        let h = fx_hash64(name);
        let mask = self.slots.len() - 1;
        let mut slot = (h as usize) & mask;
        loop {
            let (eh, eidx1) = self.slots[slot];
            if eidx1 == 0 {
                break;
            }
            if eh == h && udt_records[(eidx1 - 1) as usize].0.as_slice() == name {
                return;
            }
            slot = (slot + 1) & mask;
        }
        udt_records.push((name.to_vec(), global_ti));
        let idx1 = udt_records.len() as u32;
        if (self.len + 1) * 10 >= self.slots.len() * 7 {
            self.grow();
            let mask = self.slots.len() - 1;
            let mut nslot = (h as usize) & mask;
            while self.slots[nslot].1 != 0 {
                nslot = (nslot + 1) & mask;
            }
            self.slots[nslot] = (h, idx1);
        } else {
            self.slots[slot] = (h, idx1);
        }
        self.len += 1;
    }
}

#[derive(Clone, Copy, Default)]
struct CanonSlot {
    h1: u64,
    h2: u64,
    ti: u32,
    is_ipi: bool,
}

struct CanonCache {
    slots: Vec<CanonSlot>,
    len: usize,
}

impl CanonCache {
    fn with_capacity(min_cap: usize) -> Self {
        let cap = min_cap.next_power_of_two().max(1024);
        Self {
            slots: vec![CanonSlot::default(); cap],
            len: 0,
        }
    }

    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(1024);
        let mask = new_cap - 1;
        let mut next = vec![CanonSlot::default(); new_cap];
        for &entry in &self.slots {
            if entry.ti == 0 {
                continue;
            }
            let mut slot = (entry.h1 as usize) & mask;
            while next[slot].ti != 0 {
                slot = (slot + 1) & mask;
            }
            next[slot] = entry;
        }
        self.slots = next;
    }

    #[inline]
    fn get(&self, h1: u64, h2: u64) -> Option<MappedTi> {
        let mask = self.slots.len() - 1;
        let mut slot = (h1 as usize) & mask;
        loop {
            let entry = self.slots[slot];
            if entry.ti == 0 {
                return None;
            }
            if entry.h1 == h1 && entry.h2 == h2 {
                return Some(MappedTi {
                    is_ipi: entry.is_ipi,
                    ti: entry.ti,
                });
            }
            slot = (slot + 1) & mask;
        }
    }

    #[inline]
    fn insert(&mut self, h1: u64, h2: u64, mapped: MappedTi) {
        if (self.len + 1) * 10 >= self.slots.len() * 7 {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let mut slot = (h1 as usize) & mask;
        loop {
            let entry = &mut self.slots[slot];
            if entry.ti == 0 {
                *entry = CanonSlot {
                    h1,
                    h2,
                    ti: mapped.ti,
                    is_ipi: mapped.is_ipi,
                };
                self.len += 1;
                return;
            }
            if entry.h1 == h1 && entry.h2 == h2 {
                return;
            }
            slot = (slot + 1) & mask;
        }
    }
}

struct PreRec {
    rec: &'static [u8],
    h1: u64,
    h2: u64,
    ghash: u64,
    has_hash: bool,
    has_ghash: bool,
}

enum PreObjKind {
    Empty,
    Fast(Vec<PreRec>),
    Special {
        records: &'static [u8],
        ghashes: Option<&'static [[u8; 8]]>,
    },
}

#[inline]
fn mix128_bytes(mut h1: u64, mut h2: u64, mut bytes: &[u8]) -> (u64, u64) {
    const K1: u64 = 0x517c_c1b7_2722_0a95;
    const K2: u64 = 0x9e37_79b9_7f4a_7c15;
    while bytes.len() >= 8 {
        let w = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        h1 = (h1.rotate_left(5) ^ w).wrapping_mul(K1);
        h2 = (h2.rotate_right(7) ^ w.wrapping_add(1)).wrapping_mul(K2);
        bytes = &bytes[8..];
    }
    if !bytes.is_empty() {
        let mut w = 0u64;
        for (i, &b) in bytes.iter().enumerate() {
            w |= u64::from(b) << (i * 8);
        }
        h1 = (h1.rotate_left(5) ^ w).wrapping_mul(K1);
        h2 = (h2.rotate_right(7) ^ w.wrapping_add(bytes.len() as u64)).wrapping_mul(K2);
    }
    (h1, h2)
}

#[inline]
fn mix128_u64(h1: u64, h2: u64, a: u64, b: u64) -> (u64, u64) {
    const K1: u64 = 0x517c_c1b7_2722_0a95;
    const K2: u64 = 0x9e37_79b9_7f4a_7c15;
    let h1 = (h1.rotate_left(5) ^ a).wrapping_mul(K1);
    let h1 = (h1.rotate_left(5) ^ b).wrapping_mul(K1);
    let h2 = (h2.rotate_right(7) ^ b).wrapping_mul(K2);
    let h2 = (h2.rotate_right(7) ^ a.wrapping_add(0x9E37)).wrapping_mul(K2);
    (h1, h2)
}

#[inline]
fn compute_structural_hash(rec: &[u8], prev_hashes: &[(u64, u64, bool)]) -> (u64, u64, bool) {
    if rec.len() < 4 {
        return (0, 0, false);
    }
    let aligned_len = (rec.len() + 3) & !3;
    let kind = read_ul16(&rec[2..4]);
    let hdr = ((aligned_len as u64) << 16) | u64::from(kind);
    let (mut h1, mut h2) = mix128_u64(
        0x243F_6A88_85A3_08D3,
        0x1319_8A2E_0370_7344,
        hdr,
        u64::from(kind),
    );
    let mut cursor = 4usize;
    let mut valid = true;

    visit_type_slots(rec, |slot_off| {
        if !valid || slot_off < cursor || slot_off + 4 > rec.len() {
            return;
        }
        if slot_off > cursor {
            (h1, h2) = mix128_bytes(h1, h2, &rec[cursor..slot_off]);
        }
        let old_ti = read_ul32(&rec[slot_off..slot_off + 4]);
        if old_ti < FIRST_NON_PRIM_TI {
            (h1, h2) = mix128_u64(h1, h2, 0x1, u64::from(old_ti));
        } else {
            let idx = (old_ti - FIRST_NON_PRIM_TI) as usize;
            if let Some(&(ch1, ch2, cvalid)) = prev_hashes.get(idx)
                && cvalid
            {
                (h1, h2) = mix128_u64(h1, h2, ch1 ^ 0x55AA_55AA, ch2);
            } else {
                valid = false;
            }
        }
        cursor = slot_off + 4;
    });

    if !valid {
        return (0, 0, false);
    }
    if cursor < rec.len() {
        let mut end = rec.len();
        while end > cursor && rec[end - 1] == 0 {
            end -= 1;
        }
        if end > cursor {
            (h1, h2) = mix128_bytes(h1, h2, &rec[cursor..end]);
        }
        (h1, h2) = mix128_u64(h1, h2, (end - cursor) as u64, aligned_len as u64);
    }
    (h1, h2, true)
}

fn prescan_debug_t(debug_t: &'static [u8], debug_h: &'static [u8]) -> PreObjKind {
    if debug_t.len() < 4 || read_ul32(&debug_t[0..4]) != CV_SIGNATURE_C13 {
        return PreObjKind::Empty;
    }
    let records = &debug_t[4..];
    let ghashes = parse_debug_h(debug_h);
    if let Some((first_rec, _)) = next_cv_record(records) {
        let first_kind = read_ul16(&first_rec[2..4]);
        if first_kind == LF_TYPESERVER2 || first_kind == LF_PRECOMP {
            return PreObjKind::Special { records, ghashes };
        }
    }

    let approx = (records.len() / 32).max(16);
    let mut out = Vec::with_capacity(approx);
    let mut prev_hashes: Vec<(u64, u64, bool)> = Vec::with_capacity(approx);
    let mut stream = records;
    let mut rec_idx = 0usize;
    while let Some((rec, rest)) = next_cv_record(stream) {
        stream = rest;
        let ghash_opt = ghashes.and_then(|g| g.get(rec_idx)).copied();
        rec_idx += 1;
        let kind = read_ul16(&rec[2..4]);
        if kind == LF_ENDPRECOMP {
            continue;
        }
        let (h1, h2, has_hash) = compute_structural_hash(rec, &prev_hashes);
        prev_hashes.push((h1, h2, has_hash));
        let (ghash, has_ghash) = match ghash_opt {
            Some(g) => (u64::from_le_bytes(g), true),
            None => (0, false),
        };
        out.push(PreRec {
            rec,
            h1,
            h2,
            ghash,
            has_hash,
            has_ghash,
        });
    }
    PreObjKind::Fast(out)
}

/// Parses and deduplicates all `.debug$T` / `.debug$P` / `.debug$H` sections across `ctx.objs`.
pub fn merge_all_types<E: Target>(ctx: &Context<E>) -> MergedTypes {
    let mut tpi = TypeStreamBuilder::new();
    let mut ipi = TypeStreamBuilder::new();
    let mut func_id_to_type = FxHashMap::default();
    let mut udt_records = Vec::new();
    let mut seen_udts = UdtIndexTable::new();

    // Cache for `.debug$H` global hashes (8-byte SHA1 prefix -> canonical MappedTi)
    let mut ghash_cache: FxHashMap<u64, MappedTi> = FxHashMap::default();
    // Cache for loaded `/Zi` Type Server PDBs keyed by `(server_id)` -> `(tpi_map, ipi_map)`
    let mut typeserver_cache: FxHashMap<([u8; 16], usize), (Vec<MappedTi>, Vec<MappedTi>)> =
        FxHashMap::default();
    let mut server_ids: FxHashMap<([u8; 16], PathBuf), usize> = FxHashMap::default();
    let mut guid_counts: FxHashMap<[u8; 16], usize> = FxHashMap::default();
    let out_pdb_dir = ctx
        .args
        .pdb_path
        .clone()
        .unwrap_or_else(|| ctx.resolved_output_path().with_extension("pdb"))
        .parent()
        .map(Path::to_path_buf);
    // Cache for `.debug$P` PCH streams keyed by signature
    let mut pch_cache: FxHashMap<u32, Vec<MappedTi>> = FxHashMap::default();

    // Phase 1: Parallel scan + structural hashing of all regular `.debug$T` objects
    let pre_objs: Vec<PreObjKind> = ctx
        .objs
        .par_iter()
        .map(|obj| {
            let mut debug_t: &'static [u8] = &[];
            let mut debug_h: &'static [u8] = &[];
            for sec in &obj.sections {
                if sec.name == b".debug$T" {
                    debug_t = sec.data;
                } else if sec.name == b".debug$H" {
                    debug_h = sec.data;
                }
            }
            prescan_debug_t(debug_t, debug_h)
        })
        .collect();

    // First pass: collect any `.debug$P` (PCH) sections if present so objects referencing LF_PRECOMP find them
    for obj in &ctx.objs {
        for sec in &obj.sections {
            if (sec.name == b".debug$P" || sec.name == b".debug$T")
                && sec.data.len() >= 4
                && read_ul32(&sec.data[0..4]) == CV_SIGNATURE_C13
            {
                let mut sig_opt = None::<u32>;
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
                    merge_record_stream_inner(
                        &sec.data[4..],
                        None,
                        &mut map,
                        &mut tpi,
                        &mut ipi,
                        &mut func_id_to_type,
                        &mut udt_records,
                        &mut seen_udts,
                        &mut ghash_cache,
                        true,
                    );
                    pch_cache.insert(sig, map);
                }
            }
        }
    }

    let mut obj_maps = vec![Vec::new(); ctx.objs.len()];
    let mut obj_ipi_maps = vec![Vec::new(); ctx.objs.len()];
    let mut canon_cache = CanonCache::with_capacity(65536);
    let mut buf = Vec::with_capacity(256);
    let mut unknown_leaves = std::collections::BTreeSet::new();

    // Phase 2: Sequential fast-merge with O(1) structural hash / ghash hits
    for (obj_idx, pre) in pre_objs.into_iter().enumerate() {
        let map = &mut obj_maps[obj_idx];
        match pre {
            PreObjKind::Empty => continue,
            PreObjKind::Fast(recs) => {
                map.reserve(recs.len());
                for pr in recs {
                    if pr.has_ghash
                        && let Some(&cached) = ghash_cache.get(&pr.ghash)
                    {
                        map.push(cached);
                        continue;
                    }
                    if pr.has_hash
                        && let Some(cached) = canon_cache.get(pr.h1, pr.h2)
                    {
                        if pr.has_ghash {
                            ghash_cache.insert(pr.ghash, cached);
                        }
                        map.push(cached);
                        continue;
                    }

                    let kind = read_ul16(&pr.rec[2..4]);
                    buf.clear();
                    buf.extend_from_slice(pr.rec);
                    while buf.len() % 4 != 0 {
                        buf.push(0);
                    }
                    let rec_len = (buf.len() - 2) as u16;
                    write_ul16(&mut buf[0..2], rec_len);
                    if let Some(leaf) = remap_type_record(&mut buf, map) {
                        unknown_leaves.insert(leaf);
                    }

                    let is_ipi = is_ipi_leaf(kind);
                    let global_ti = if is_ipi {
                        ipi.intern_deferred(&buf)
                    } else {
                        tpi.intern_deferred(&buf)
                    };
                    let mapped = MappedTi {
                        is_ipi,
                        ti: global_ti,
                    };
                    if (kind == LF_FUNC_ID || kind == LF_MFUNC_ID) && buf.len() >= 12 {
                        func_id_to_type.insert(global_ti, read_ul32(&buf[8..12]));
                    } else if !is_ipi {
                        maybe_record_udt_fast(
                            kind,
                            &buf[4..],
                            global_ti,
                            &mut udt_records,
                            &mut seen_udts,
                        );
                    }
                    if pr.has_hash {
                        canon_cache.insert(pr.h1, pr.h2, mapped);
                    }
                    if pr.has_ghash {
                        ghash_cache.insert(pr.ghash, mapped);
                    }
                    map.push(mapped);
                }
            }
            PreObjKind::Special { records, ghashes } => {
                if let Some((first_rec, rest)) = next_cv_record(records) {
                    let first_kind = read_ul16(&first_rec[2..4]);
                    if first_kind == LF_TYPESERVER2 && first_rec.len() >= 25 {
                        let sig: [u8; 16] = first_rec[4..20].try_into().unwrap();
                        let age = read_ul32(&first_rec[20..24]);
                        let pdb_name =
                            String::from_utf8_lossy(cstr_at(first_rec, 24)).into_owned();
                        let server_key = resolve_typeserver_key(
                            &pdb_name,
                            &ctx.objs[obj_idx].name,
                            out_pdb_dir.as_deref(),
                            sig,
                            &mut server_ids,
                            &mut guid_counts,
                        );
                        if let Some((ts_tpi, ts_ipi)) = typeserver_cache.get(&server_key) {
                            *map = ts_tpi.clone();
                            obj_ipi_maps[obj_idx] = ts_ipi.clone();
                        } else {
                            let loaded = load_typeserver_pdb_inner(
                                &pdb_name,
                                &ctx.objs[obj_idx].name,
                                out_pdb_dir.as_deref(),
                                server_key,
                                sig,
                                age,
                                &mut tpi,
                                &mut ipi,
                                &mut func_id_to_type,
                                &mut udt_records,
                                &mut seen_udts,
                                true,
                            );
                            typeserver_cache.insert(server_key, loaded.clone());
                            *map = loaded.0;
                            obj_ipi_maps[obj_idx] = loaded.1;
                        }
                        if !rest.is_empty() {
                            merge_record_stream_inner(
                                rest,
                                ghashes.map(|g| g.get(1..).unwrap_or(&[])),
                                map,
                                &mut tpi,
                                &mut ipi,
                                &mut func_id_to_type,
                                &mut udt_records,
                                &mut seen_udts,
                                &mut ghash_cache,
                                true,
                            );
                        }
                        continue;
                    } else if first_kind == LF_PRECOMP && first_rec.len() >= 16 {
                        let precomp_sig = read_ul32(&first_rec[12..16]);
                        if let Some(pch_map) = pch_cache.get(&precomp_sig) {
                            map.extend_from_slice(pch_map);
                            merge_record_stream_inner(
                                rest,
                                ghashes.map(|g| g.get(1..).unwrap_or(&[])),
                                map,
                                &mut tpi,
                                &mut ipi,
                                &mut func_id_to_type,
                                &mut udt_records,
                                &mut seen_udts,
                                &mut ghash_cache,
                                true,
                            );
                            continue;
                        }
                    }
                }
                merge_record_stream_inner(
                    records,
                    ghashes,
                    map,
                    &mut tpi,
                    &mut ipi,
                    &mut func_id_to_type,
                    &mut udt_records,
                    &mut seen_udts,
                    &mut ghash_cache,
                    true,
                );
            }
        }
    }

    // Phase 3: Compute all TPI/IPI CRC32/name hashes in parallel
    rayon::join(|| tpi.compute_hashes_par(), || ipi.compute_hashes_par());
    for leaf in unknown_leaves {
        mold_common::warn!(
            "unknown CodeView type {leaf:#x}, copying it without remapping type indices"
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
fn merge_record_stream_inner(
    mut stream: &[u8],
    ghashes: Option<&[[u8; 8]]>,
    local_map: &mut Vec<MappedTi>,
    tpi: &mut TypeStreamBuilder,
    ipi: &mut TypeStreamBuilder,
    func_id_to_type: &mut FxHashMap<u32, u32>,
    udt_records: &mut Vec<(Vec<u8>, u32)>,
    seen_udts: &mut UdtIndexTable,
    ghash_cache: &mut FxHashMap<u64, MappedTi>,
    defer_hash: bool,
) {
    let mut buf = Vec::with_capacity(256);
    let mut rec_idx = 0usize;
    while let Some((rec, rest)) = next_cv_record(stream) {
        stream = rest;
        let ghash = ghashes.and_then(|g| g.get(rec_idx)).copied().map(u64::from_le_bytes);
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
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
        let rec_len = (buf.len() - 2) as u16;
        write_ul16(&mut buf[0..2], rec_len);

        if let Some(leaf) = remap_type_record(&mut buf, local_map) {
            mold_common::warn!(
                "unknown CodeView type {leaf:#x}, copying it without remapping type indices"
            );
        }

        let is_ipi = is_ipi_leaf(kind);
        let global_ti = match (is_ipi, defer_hash) {
            (true, true) => ipi.intern_deferred(&buf),
            (true, false) => ipi.intern(&buf),
            (false, true) => tpi.intern_deferred(&buf),
            (false, false) => tpi.intern(&buf),
        };
        let mapped = MappedTi {
            is_ipi,
            ti: global_ti,
        };
        if (kind == LF_FUNC_ID || kind == LF_MFUNC_ID) && buf.len() >= 12 {
            func_id_to_type.insert(global_ti, read_ul32(&buf[8..12]));
        } else if !is_ipi {
            maybe_record_udt_fast(kind, &buf[4..], global_ti, udt_records, seen_udts);
        }
        if let Some(gh) = ghash {
            ghash_cache.insert(gh, mapped);
        }
        local_map.push(mapped);
    }
}

#[inline]
fn maybe_record_udt_fast(
    kind: u16,
    payload: &[u8],
    global_ti: u32,
    udt_records: &mut Vec<(Vec<u8>, u32)>,
    seen_udts: &mut UdtIndexTable,
) {
    let name: &[u8] = if kind == LF_ALIAS && payload.len() >= 5 {
        cstr_at(payload, 4)
    } else if let Some(n) = udt_hash_name(kind, payload) {
        n
    } else {
        return;
    };
    if !name.is_empty() {
        seen_udts.insert_if_new(name, global_ti, udt_records);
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

/// Visits every 4-byte `TypeIndex` slot byte-offset inside one CodeView type/IPI record in ascending order.
/// Returns `Some(leaf)` when encountering an unrecognized leaf kind (preserving bytes intact).
#[inline]
fn visit_type_slots(buf: &[u8], mut f: impl FnMut(usize)) -> Option<u16> {
    if buf.len() < 4 {
        return None;
    }
    let kind = read_ul16(&buf[2..4]);
    match kind {
        LF_LABEL | LF_VTSHAPE => {}
        LF_MODIFIER | LF_MODIFIER_EX | LF_BARRAY | LF_BITFIELD | LF_ALIAS | LF_DEFARG
        | LF_VECTOR | LF_MATRIX | LF_STRING_ID | LF_UDT_MOD_SRC_LINE => f(4),
        LF_POINTER => {
            f(4);
            if buf.len() >= 12 {
                let attrs = read_ul32(&buf[8..12]);
                let ptr_mode = (attrs >> 5) & 0x7;
                if (ptr_mode == 2 || ptr_mode == 3 || (attrs & 31) == 8) && buf.len() >= 16 {
                    f(12);
                }
            }
        }
        LF_PROCEDURE => {
            f(4);
            f(12);
        }
        LF_MFUNCTION => {
            f(4);
            f(8);
            f(12);
            f(20);
        }
        LF_ARGLIST | LF_SUBSTR_LIST | LF_DERIVED | LF_VFTPATH => {
            if buf.len() >= 8 {
                let cnt = read_ul32(&buf[4..8]) as usize;
                let max_cnt = (buf.len() - 8) / 4;
                for i in 0..cnt.min(max_cnt) {
                    f(8 + i * 4);
                }
            }
        }
        LF_BUILDINFO => {
            if buf.len() >= 6 {
                let cnt = read_ul16(&buf[4..6]) as usize;
                let max_cnt = (buf.len() - 6) / 4;
                for i in 0..cnt.min(max_cnt) {
                    f(6 + i * 4);
                }
            }
        }
        LF_ARRAY | LF_DIMARRAY | LF_STRIDED_ARRAY | LF_VFTABLE | LF_FUNC_ID | LF_MFUNC_ID
        | LF_UDT_SRC_LINE => {
            f(4);
            f(8);
        }
        LF_CLASS | LF_STRUCTURE | LF_INTERFACE | LF_CLASS2 | LF_STRUCTURE2 | LF_INTERFACE2 => {
            f(8);
            f(12);
            f(16);
        }
        LF_UNION | LF_UNION2 => f(8),
        LF_ENUM => {
            f(8);
            f(12);
        }
        LF_METHODLIST => {
            let mut off = 4usize;
            while off + 8 <= buf.len() {
                let attrs = read_ul16(&buf[off..off + 2]);
                let prop = (attrs >> 2) & 0x7;
                f(off + 4);
                off += if prop == 4 || prop == 6 { 12 } else { 8 };
            }
        }
        LF_FIELDLIST => return visit_fieldlist_slots(buf, f),
        _ => return Some(kind),
    }
    None
}

fn visit_fieldlist_slots(buf: &[u8], mut f: impl FnMut(usize)) -> Option<u16> {
    let mut off = 4usize;
    while off + 2 <= buf.len() {
        while off < buf.len() && buf[off] >= 0xF0 {
            let pad = usize::from(buf[off] & 0x0F);
            if pad == 0 {
                return None;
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
                f(off + 2);
                let Some(nlen) = cv_numeric_len(buf.get(off + 6..).unwrap_or(&[])) else {
                    break;
                };
                off += 6 + nlen;
            }
            LF_VBCLASS | LF_IVBCLASS => {
                f(off + 2);
                f(off + 6);
                let Some(n1) = cv_numeric_len(buf.get(off + 10..).unwrap_or(&[])) else {
                    break;
                };
                let Some(n2) = cv_numeric_len(buf.get(off + 10 + n1..).unwrap_or(&[])) else {
                    break;
                };
                off += 10 + n1 + n2;
            }
            LF_INDEX | LF_VFUNCTAB | LF_FRIENDCLS => {
                f(off + 2);
                off += 6;
            }
            LF_VFUNCOFF => {
                f(off + 2);
                off += 10;
            }
            LF_ENUMERATE => {
                let Some(nlen) = cv_numeric_len(buf.get(off + 2..).unwrap_or(&[])) else {
                    break;
                };
                let name = cstr_at(buf, off + 2 + nlen);
                off += 2 + nlen + name.len() + 1;
            }
            LF_MEMBER => {
                f(off + 2);
                let Some(nlen) = cv_numeric_len(buf.get(off + 6..).unwrap_or(&[])) else {
                    break;
                };
                let name = cstr_at(buf, off + 6 + nlen);
                off += 6 + nlen + name.len() + 1;
            }
            LF_STMEMBER | LF_METHOD | LF_NESTTYPE | LF_NESTTYPEEX | LF_FRIENDFCN
            | LF_MEMBERMODIFY => {
                f(off + 2);
                let name = cstr_at(buf, off + 6);
                off += 6 + name.len() + 1;
            }
            LF_ONEMETHOD => {
                if off + 6 > buf.len() {
                    break;
                }
                let attrs = read_ul16(&buf[off..off + 2]);
                let prop = (attrs >> 2) & 0x7;
                f(off + 2);
                let name_off = off + if prop == 4 || prop == 6 { 10 } else { 6 };
                let name = cstr_at(buf, name_off);
                off = name_off + name.len() + 1;
            }
            _ => return Some(kind),
        }
    }
    None
}

/// Remaps all `TypeIndex` slots inside one CodeView type/IPI record in place.
/// Returns `Some(leaf)` if an unknown leaf kind was preserved without remapping.
pub fn remap_type_record(buf: &mut [u8], map: &[MappedTi]) -> Option<u16> {
    let mut off_buf = [0u16; 32];
    let mut n = 0usize;
    let mut extra = Vec::new();
    let unknown = visit_type_slots(buf, |off| {
        if n < off_buf.len() {
            off_buf[n] = off as u16;
            n += 1;
        } else {
            extra.push(off);
        }
    });
    for &off in &off_buf[..n] {
        remap_slot(buf, off as usize, map);
    }
    for off in extra {
        remap_slot(buf, off, map);
    }
    unknown
}

fn resolve_typeserver_key(
    pdb_name: &str,
    obj_path: &Path,
    out_pdb_dir: Option<&Path>,
    sig: [u8; 16],
    server_ids: &mut FxHashMap<([u8; 16], std::path::PathBuf), usize>,
    guid_counts: &mut FxHashMap<[u8; 16], usize>,
) -> ([u8; 16], usize) {
    let fname = Path::new(pdb_name).file_name().map(Path::new);
    let mut cands = Vec::with_capacity(3);
    cands.push(Path::new(pdb_name).to_path_buf());
    if let (Some(dir), Some(f)) = (obj_path.parent(), fname) {
        cands.push(dir.join(f));
    }
    if let (Some(dir), Some(f)) = (out_pdb_dir, fname) {
        cands.push(dir.join(f));
    }
    let key_path = cands
        .iter()
        .find(|p| p.is_file())
        .cloned()
        .unwrap_or_else(|| cands[0].clone());
    // Use (sig, canonicalized candidate path) so identical-GUID PDBs stay separate.
    let norm = std::path::absolute(&key_path).unwrap_or(key_path);
    let idx = *server_ids.entry((sig, norm)).or_insert_with(|| {
        let count = guid_counts.entry(sig).or_insert(0);
        let id = *count;
        *count += 1;
        id
    });
    (sig, idx)
}

/// Loads `/Zi` Type Server `.pdb` TPI (Stream 2) and IPI (Stream 4) into the merged builders.
#[allow(clippy::too_many_arguments)]
fn load_typeserver_pdb_inner(
    pdb_name: &str,
    obj_path: &Path,
    out_pdb_dir: Option<&Path>,
    server_key: ([u8; 16], usize),
    expected_sig: [u8; 16],
    expected_age: u32,
    tpi: &mut TypeStreamBuilder,
    ipi: &mut TypeStreamBuilder,
    func_id_to_type: &mut FxHashMap<u32, u32>,
    udt_records: &mut Vec<(Vec<u8>, u32)>,
    seen_udts: &mut UdtIndexTable,
    defer_hash: bool,
) -> (Vec<MappedTi>, Vec<MappedTi>) {
    let mut cands = Vec::with_capacity(4);
    if let Some(rp) = crate::repro::type_server_path(server_key) {
        cands.push(rp);
    }
    let fname = Path::new(pdb_name).file_name().map(Path::new);
    cands.push(Path::new(pdb_name).to_path_buf());
    if let (Some(dir), Some(f)) = (obj_path.parent(), fname) {
        cands.push(dir.join(f));
    }
    if let (Some(dir), Some(f)) = (out_pdb_dir, fname) {
        cands.push(dir.join(f));
    }
    let mut bytes_opt = None;
    let mut last_bytes = None;
    for cand in &cands {
        let Ok(b) = std::fs::read(cand) else {
            continue;
        };
        if let Ok(msf) = MsfFile::parse(&b)
            && let Some(info) = msf.read_stream(1)
            && info.len() >= 28
        {
            let guid: [u8; 16] = info[12..28].try_into().unwrap();
            let age = read_ul32(&info[8..12]);
            if guid == expected_sig && age >= expected_age {
                crate::repro::record_type_server(server_key, &b);
                bytes_opt = Some(b);
                break;
            }
        }
        last_bytes = Some(b);
    }
    let Some(bytes) = bytes_opt else {
        if let Some(b) = last_bytes {
            crate::repro::record_type_server(server_key, &b);
        }
        return (Vec::new(), Vec::new());
    };
    let Ok(msf) = MsfFile::parse(&bytes) else {
        return (Vec::new(), Vec::new());
    };

    let mut tpi_map = Vec::new();
    if let Some(tpi_stream) = msf.read_stream(2)
        && tpi_stream.len() >= 56
    {
        let mut dummy_ghash = FxHashMap::default();
        let hdr_size = read_ul32(&tpi_stream[4..8]) as usize;
        let rec_bytes_len = read_ul32(&tpi_stream[16..20]) as usize;
        if let Some(recs) = tpi_stream.get(hdr_size..hdr_size.saturating_add(rec_bytes_len)) {
            merge_record_stream_inner(
                recs,
                None,
                &mut tpi_map,
                tpi,
                ipi,
                func_id_to_type,
                udt_records,
                seen_udts,
                &mut dummy_ghash,
                defer_hash,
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
                match kind {
                    LF_UDT_SRC_LINE | LF_UDT_MOD_SRC_LINE => {
                        remap_slot(&mut buf, 4, &tpi_map);
                        remap_slot(&mut buf, 8, &ipi_map);
                    }
                    LF_FUNC_ID | LF_MFUNC_ID => {
                        remap_slot(&mut buf, 4, if kind == LF_MFUNC_ID { &tpi_map } else { &ipi_map });
                        remap_slot(&mut buf, 8, &tpi_map);
                    }
                    _ => {
                        if let Some(leaf) = remap_type_record(&mut buf, &ipi_map) {
                            mold_common::warn!(
                                "unknown CodeView type {leaf:#x}, copying it without remapping type indices"
                            );
                        }
                    }
                }
                let global_ti = if defer_hash {
                    ipi.intern_deferred(&buf)
                } else {
                    ipi.intern(&buf)
                };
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
        let mut func_id_to_type = FxHashMap::default();
        let mut udts = Vec::new();
        let mut seen = UdtIndexTable::new();
        let mut gcache = FxHashMap::default();
        let mut map1 = Vec::new();
        let mut map2 = Vec::new();

        merge_record_stream_inner(
            &obj1[4..],
            None,
            &mut map1,
            &mut tpi,
            &mut ipi,
            &mut func_id_to_type,
            &mut udts,
            &mut seen,
            &mut gcache,
            false,
        );
        merge_record_stream_inner(
            &obj1[4..],
            None,
            &mut map2,
            &mut tpi,
            &mut ipi,
            &mut func_id_to_type,
            &mut udts,
            &mut seen,
            &mut gcache,
            false,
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
        let mut func_id_to_type = FxHashMap::default();
        let mut udts = Vec::new();
        let mut seen = UdtIndexTable::new();
        let mut gcache = FxHashMap::default();
        let mut pch_map = Vec::new();
        merge_record_stream_inner(
            &pch_stream,
            None,
            &mut pch_map,
            &mut tpi,
            &mut ipi,
            &mut func_id_to_type,
            &mut udts,
            &mut seen,
            &mut gcache,
            false,
        );
        assert_eq!(pch_map.len(), 1);
        assert_eq!(pch_map[0].ti, 0x1000);

        let merged = MergedTypes {
            tpi: TypeStreamBuilder::new(),
            ipi: TypeStreamBuilder::new(),
            obj_maps: vec![vec![MappedTi { is_ipi: false, ti: 0x1005 }]],
            obj_ipi_maps: vec![vec![MappedTi { is_ipi: true, ti: 0x2009 }]],
            func_id_to_type: FxHashMap::default(),
            udt_records: Vec::new(),
        };
        assert_eq!(merged.map_local_ti(0, 0x1000).ti, 0x1005);
        assert_eq!(merged.map_local_id(0, 0x1000).ti, 0x2009);
    }

    #[test]
    fn structural_hash_matches_padded_and_dedups_via_canon_cache() {
        let r_unpadded = vec![
            0x0C, 0x00, 0x01, 0x16, // LF_FUNC_ID, unpadded 14 bytes (2-byte aligned)
            0x00, 0x00, 0x00, 0x00,
            0x74, 0x00, 0x00, 0x00,
            b'f', 0x00,
        ];
        let mut r_padded = vec![0u8; 16];
        r_padded[..14].copy_from_slice(&r_unpadded);
        write_ul16(&mut r_padded[0..2], 14);

        let h_unpad = compute_structural_hash(&r_unpadded, &[]);
        let h_pad = compute_structural_hash(&r_padded, &[]);
        assert!(h_unpad.2 && h_pad.2);
        assert_eq!((h_unpad.0, h_unpad.1), (h_pad.0, h_pad.1));

        // Forward reference safely falls back (`has_hash = false`).
        let fwd_rec = [0x06, 0x00, 0x01, 0x10, 0x00, 0x10, 0x00, 0x00];
        assert!(!compute_structural_hash(&fwd_rec, &[]).2);

        let mut cache = CanonCache::with_capacity(16);
        let m = MappedTi { is_ipi: false, ti: 0x1042 };
        cache.insert(h_unpad.0, h_unpad.1, m);
        assert_eq!(cache.get(h_pad.0, h_pad.1).unwrap().ti, 0x1042);

        let mut tb_fast = TypeStreamBuilder::new();
        let ti = tb_fast.intern_deferred(&r_padded);
        assert_eq!(ti, 0x1000);
        tb_fast.compute_hashes_par();
        let mut tb_sync = TypeStreamBuilder::new();
        tb_sync.intern(&r_padded);
        assert_eq!(tb_fast.hashes, tb_sync.hashes);
    }
}
