//! Static `.lib` / `.a` archive parser for PE/COFF.
//!
//! Reads COFF 2nd linker members (LE) when available, falling back to 1st linker
//! members (BE), plus `//` longnames.

use std::path::PathBuf;

use crate::fxhash::{FxHashMap, FxHashSet};

use mold_common::bytes::cstr_at;
use mold_common::endian::{read_ub32, read_ul16, read_ul32};
use mold_common::fatal;
use mold_common::mapped_file::MappedFile;

const AR_MAGIC: &[u8] = b"!<arch>\n";
const AR_THIN_MAGIC: &[u8] = b"!<thin>\n";
const HEADER_SIZE: usize = 60;

#[derive(Debug)]
pub struct ArchiveMemberHeader<'a> {
    pub raw_name: &'a [u8],
    pub size: usize,
}

impl<'a> ArchiveMemberHeader<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let hdr = data.get(..HEADER_SIZE)?;
        if &hdr[58..60] != b"`\n" {
            return None;
        }
        let size = parse_decimal(&hdr[48..58]);
        Some(Self { raw_name: &hdr[..16], size })
    }
}

fn parse_decimal(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .skip_while(|b| b.is_ascii_whitespace())
        .take_while(|b| b.is_ascii_digit())
        .fold(0, |acc, &b| acc.saturating_mul(10).saturating_add((b - b'0') as usize))
}

pub struct ArchiveFile {
    pub mf: &'static MappedFile,
    pub is_thin: bool,
    /// Map from exported symbol name to the byte offset of the member header inside `mf`.
    pub sym_to_offset: FxHashMap<&'static [u8], usize>,
    pub longnames: &'static [u8],
    pub loaded_offsets: FxHashSet<usize>,
    pub first_member_offset: usize,
}

impl ArchiveFile {
    pub fn parse(mf: &'static MappedFile) -> Self {
        let data = mf.data();
        let is_thin = if data.starts_with(AR_THIN_MAGIC) {
            true
        } else if data.starts_with(AR_MAGIC) {
            false
        } else {
            fatal!("{}: not a valid COFF archive", mf.name.display());
        };

        let mut pos = AR_MAGIC.len();
        let mut first_linker_member: Option<&'static [u8]> = None;
        let mut second_linker_member: Option<&'static [u8]> = None;
        let mut ec_symbols_member: Option<&'static [u8]> = None;
        let mut sym64_member: Option<&'static [u8]> = None;
        let mut longnames: &'static [u8] = &[];

        while pos + HEADER_SIZE <= data.len() {
            if pos % 2 != 0 {
                pos += 1;
            }
            if pos + HEADER_SIZE > data.len() {
                break;
            }
            let Some(hdr) = ArchiveMemberHeader::parse(&data[pos..]) else {
                fatal!("{}: corrupt archive member header at offset 0x{pos:x}", mf.name.display());
            };
            let body_start = pos + HEADER_SIZE;
            let body_end = body_start.saturating_add(hdr.size).min(data.len());
            let body = &data[body_start..body_end];

            if hdr.raw_name.starts_with(b"/ ") {
                if first_linker_member.is_none() {
                    first_linker_member = Some(body);
                } else if second_linker_member.is_none() {
                    second_linker_member = Some(body);
                }
            } else if hdr.raw_name.starts_with(b"/SYM64/") {
                if sym64_member.is_none() {
                    sym64_member = Some(body);
                }
            } else if hdr.raw_name.starts_with(b"// ") {
                longnames = body;
            } else if hdr.raw_name.starts_with(b"/<ECSYMBOLS>/") {
                ec_symbols_member = Some(body);
            } else if hdr.raw_name.starts_with(b"/<") {
                // Skip other special metadata members.
            } else {
                break;
            }

            pos = body_end;
        }

        let mut sym_to_offset = FxHashMap::default();
        if let Some(sec) = second_linker_member {
            parse_second_linker_member(mf, sec, &mut sym_to_offset);
            if let Some(ec) = ec_symbols_member {
                parse_ec_symbols_member(sec, ec, &mut sym_to_offset);
            }
        } else if let Some(sym64) = sym64_member {
            parse_sym64_member(mf, sym64, &mut sym_to_offset);
        } else if let Some(first) = first_linker_member {
            parse_first_linker_member(mf, first, &mut sym_to_offset);
        }

        Self {
            mf,
            is_thin,
            sym_to_offset,
            longnames,
            loaded_offsets: FxHashSet::default(),
            first_member_offset: pos,
        }
    }

    pub fn member_offsets(&self) -> Vec<(usize, &'static [u8])> {
        let data = self.mf.data();
        let mut pos = self.first_member_offset;
        let mut out = Vec::new();
        while pos + HEADER_SIZE <= data.len() {
            if !self.is_thin && pos % 2 != 0 {
                pos += 1;
            }
            if pos + HEADER_SIZE > data.len() {
                break;
            }
            let Some(hdr) = ArchiveMemberHeader::parse(&data[pos..]) else {
                break;
            };
            let body_start = pos + HEADER_SIZE;
            let body_end = if self.is_thin {
                body_start
            } else {
                body_start.saturating_add(hdr.size).min(data.len())
            };
            if !hdr.raw_name.starts_with(b"/ ")
                && !hdr.raw_name.starts_with(b"// ")
                && !hdr.raw_name.starts_with(b"/SYM64/")
                && !hdr.raw_name.starts_with(b"/<")
            {
                let name = resolve_member_name(hdr.raw_name, self.longnames);
                out.push((pos, name));
            }
            pos = body_end;
        }
        out
    }

    pub fn lookup(&self, sym: &[u8]) -> Option<usize> {
        self.sym_to_offset.get(sym).copied()
    }

    pub fn read_member(&self, offset: usize) -> Option<(PathBuf, &'static [u8])> {
        let data = self.mf.data();
        let hdr = ArchiveMemberHeader::parse(data.get(offset..)?)?;
        let member_name = resolve_member_name(hdr.raw_name, self.longnames);
        if self.is_thin {
            let rel = PathBuf::from(mold_common::bytes::os_str(member_name));
            let resolved = if rel.is_absolute() {
                crate::repro::rooted(&rel).unwrap_or(rel)
            } else if let Some(dir) = self.mf.name.parent() {
                dir.join(rel)
            } else {
                rel
            };
            let mf = MappedFile::must_open(&resolved);
            crate::repro::record(&resolved, mf.data());
            return Some((resolved, mf.data()));
        }
        let body_start = offset + HEADER_SIZE;
        let body_end = body_start.saturating_add(hdr.size).min(data.len());
        let body = &data[body_start..body_end];
        let mut full = self.mf.name.as_os_str().to_os_string();
        full.push("(");
        full.push(mold_common::bytes::os_str(member_name));
        full.push(")");
        Some((PathBuf::from(full), body))
    }
}

fn resolve_member_name<'a>(raw: &'a [u8], longnames: &'a [u8]) -> &'a [u8] {
    if let Some(rest) = raw.strip_prefix(b"/") {
        let off = parse_decimal(rest);
        let slice = longnames.get(off..).unwrap_or(&[]);
        // Thin/GNU longnames may contain `/` path separators and end with `/\n` (or `\0` in COFF).
        let mut end = slice.len();
        for (i, &b) in slice.iter().enumerate() {
            if b == 0 || b == b'\n' || (b == b'/' && matches!(slice.get(i + 1), None | Some(&b'\n')))
            {
                end = i;
                break;
            }
        }
        return &slice[..end];
    }
    let end = raw.iter().position(|&b| b == b'/').unwrap_or(raw.len());
    raw[..end].trim_ascii_end()
}

fn parse_sym64_member(
    mf: &MappedFile,
    data: &'static [u8],
    out: &mut FxHashMap<&'static [u8], usize>,
) {
    if data.len() < 8 {
        return;
    }
    let nsyms = u64::from_be_bytes(data[..8].try_into().unwrap()) as usize;
    let offsets_end = 8usize.saturating_add(nsyms.saturating_mul(8));
    if offsets_end > data.len() {
        fatal!("{}: truncated /SYM64/ archive member", mf.name.display());
    }
    out.reserve(nsyms);
    let mut str_off = offsets_end;
    for i in 0..nsyms {
        let off_start = 8 + i * 8;
        let member_off =
            u64::from_be_bytes(data[off_start..off_start + 8].try_into().unwrap()) as usize;
        if str_off >= data.len() {
            break;
        }
        let name = cstr_at(data, str_off);
        str_off += name.len() + 1;
        out.entry(name).or_insert(member_off);
    }
}

fn parse_first_linker_member(
    mf: &MappedFile,
    data: &'static [u8],
    out: &mut FxHashMap<&'static [u8], usize>,
) {
    if data.len() < 4 {
        return;
    }
    let nsyms = read_ub32(data) as usize;
    let offsets_end = 4usize.saturating_add(nsyms.saturating_mul(4));
    if offsets_end > data.len() {
        fatal!("{}: truncated 1st archive linker member", mf.name.display());
    }
    out.reserve(nsyms);
    let mut str_off = offsets_end;
    for i in 0..nsyms {
        let member_off = read_ub32(&data[4 + i * 4..]) as usize;
        if str_off >= data.len() {
            break;
        }
        let name = cstr_at(data, str_off);
        str_off += name.len() + 1;
        out.entry(name).or_insert(member_off);
    }
}

fn parse_second_linker_member(
    mf: &MappedFile,
    data: &'static [u8],
    out: &mut FxHashMap<&'static [u8], usize>,
) {
    if data.len() < 8 {
        return;
    }
    let nmembers = read_ul32(data) as usize;
    let offsets_start: usize = 4;
    let offsets_end = offsets_start.saturating_add(nmembers.saturating_mul(4));
    if offsets_end + 4 > data.len() {
        fatal!("{}: truncated 2nd archive linker member", mf.name.display());
    }
    let nsyms = read_ul32(&data[offsets_end..]) as usize;
    let indices_start = offsets_end + 4;
    let indices_end = indices_start.saturating_add(nsyms.saturating_mul(2));
    if indices_end > data.len() {
        fatal!("{}: truncated 2nd archive symbol index table", mf.name.display());
    }
    out.reserve(nsyms);
    let mut str_off = indices_end;
    for i in 0..nsyms {
        let member_idx_1 = read_ul16(&data[indices_start + i * 2..]) as usize;
        if str_off >= data.len() {
            break;
        }
        let name = cstr_at(data, str_off);
        str_off += name.len() + 1;
        if let Some(member_idx) = member_idx_1.checked_sub(1)
            && member_idx < nmembers
        {
            let member_off = read_ul32(&data[offsets_start + member_idx * 4..]) as usize;
            out.entry(name).or_insert(member_off);
        }
    }
}

fn parse_ec_symbols_member(
    second_member: &'static [u8],
    ec_data: &'static [u8],
    out: &mut FxHashMap<&'static [u8], usize>,
) {
    if second_member.len() < 4 || ec_data.len() < 4 {
        return;
    }
    let nmembers = read_ul32(second_member) as usize;
    let offsets_end = 4usize.saturating_add(nmembers.saturating_mul(4));
    if offsets_end > second_member.len() {
        return;
    }
    let nsyms = read_ul32(ec_data) as usize;
    let indices_end = 4usize.saturating_add(nsyms.saturating_mul(2));
    if indices_end > ec_data.len() {
        return;
    }
    let mut str_off = indices_end;
    for i in 0..nsyms {
        let member_idx_1 = read_ul16(&ec_data[4 + i * 2..]) as usize;
        if str_off >= ec_data.len() {
            break;
        }
        let name = cstr_at(ec_data, str_off);
        str_off += name.len() + 1;
        if let Some(member_idx) = member_idx_1.checked_sub(1)
            && member_idx < nmembers
        {
            let member_off = read_ul32(&second_member[4 + member_idx * 4..]) as usize;
            out.entry(name).or_insert(member_off);
        }
    }
}
