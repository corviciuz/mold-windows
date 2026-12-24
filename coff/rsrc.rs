//! Windows `.res` parser, XML manifest generator, and PE `.rsrc` directory builder.

use std::collections::BTreeMap;
use std::path::Path;

use mold_common::bits::align_to;
use mold_common::endian::{read_ul16, read_ul32, write_ul32};
use mold_common::fatal;

use crate::pe::*;

pub const RES_MAGIC_PREFIX: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00,
];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResKey {
    /// Named entries always precede ID entries in PE resource directories.
    Name(Vec<u16>),
    Id(u16),
}

#[derive(Clone, Debug)]
pub struct ResourceEntry {
    pub res_type: ResKey,
    pub res_name: ResKey,
    pub lang: u16,
    pub data: Vec<u8>,
    pub code_page: u32,
}

fn read_res_key(bytes: &[u8], pos: &mut usize, path: &Path) -> ResKey {
    if *pos + 2 > bytes.len() {
        fatal!("{}: truncated .res resource key", path.display());
    }
    let first = read_ul16(&bytes[*pos..]);
    if first == 0xFFFF {
        if *pos + 4 > bytes.len() {
            fatal!("{}: truncated .res numeric ID", path.display());
        }
        let id = read_ul16(&bytes[*pos + 2..]);
        *pos += 4;
        ResKey::Id(id)
    } else {
        let mut units = Vec::new();
        loop {
            if *pos + 2 > bytes.len() {
                fatal!("{}: unterminated .res UTF-16 string", path.display());
            }
            let ch = read_ul16(&bytes[*pos..]);
            *pos += 2;
            if ch == 0 {
                break;
            }
            units.push(ch);
        }
        ResKey::Name(units)
    }
}

pub fn parse_res_bytes(path: &Path, data: &[u8]) -> Vec<ResourceEntry> {
    if !data.starts_with(&RES_MAGIC_PREFIX) {
        fatal!("{}: invalid .res file signature", path.display());
    }
    let mut entries = Vec::new();
    let mut pos = 0usize;

    while pos + 8 <= data.len() {
        pos = align_to(pos as u64, 4) as usize;
        if pos + 8 > data.len() {
            break;
        }
        let data_size = read_ul32(&data[pos..]) as usize;
        let hdr_size = read_ul32(&data[pos + 4..]) as usize;
        let hdr_end = pos
            .checked_add(hdr_size)
            .filter(|&e| hdr_size >= 32 && e <= data.len())
            .unwrap_or_else(|| fatal!("{}: corrupt .res record header at 0x{pos:x}", path.display()));
        let mut cur = pos + 8;
        let res_type = read_res_key(data, &mut cur, path);
        let res_name = read_res_key(data, &mut cur, path);
        let rel_cur = align_to((cur - pos) as u64, 4) as usize;
        let fixed_off = pos + rel_cur;
        if fixed_off + 16 > hdr_end {
            fatal!("{}: truncated .res fixed header at 0x{pos:x}", path.display());
        }
        // MemoryFlags: fixed_off + 4..6, LanguageId: fixed_off + 6..8
        let lang = read_ul16(&data[fixed_off + 6..]);

        let payload_start = hdr_end;
        let payload_end = payload_start
            .checked_add(data_size)
            .filter(|&e| e <= data.len())
            .unwrap_or_else(|| fatal!("{}: truncated .res payload at 0x{pos:x}", path.display()));

        // Skip the initial dummy 32-byte header record (`data_size == 0 && Id(0) / Id(0)`).
        let is_dummy = data_size == 0 && res_type == ResKey::Id(0) && res_name == ResKey::Id(0);
        if !is_dummy {
            entries.push(ResourceEntry {
                res_type,
                res_name,
                lang,
                data: data[payload_start..payload_end].to_vec(),
                code_page: 0,
            });
        }

        pos = align_to(payload_end as u64, 4) as usize;
    }

    entries
}

pub fn build_manifest_xml(
    uac: Option<&str>,
    deps: &[String],
    input: Option<&Path>,
) -> Vec<u8> {
    if let Some(in_path) = input {
        let bytes = std::fs::read(in_path)
            .unwrap_or_else(|e| fatal!("cannot open /MANIFESTINPUT file {}: {e}", in_path.display()));
        crate::repro::record(in_path, &bytes);
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return bytes;
        };
        let uac_trimmed = uac.unwrap_or("level='asInvoker' uiAccess='false'").trim();
        let need_uac = !uac_trimmed.eq_ignore_ascii_case("NO") && !text.contains("<trustInfo");
        let need_deps = !deps.is_empty();
        if !need_uac && !need_deps {
            return bytes;
        }
        let mut insert = String::new();
        if need_uac {
            insert.push_str(
                "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\n\
                 \x20   <security>\n\
                 \x20     <requestedPrivileges>\n\
                 \x20       <requestedExecutionLevel ",
            );
            insert.push_str(uac_trimmed);
            insert.push_str(
                "/>\n\
                 \x20     </requestedPrivileges>\n\
                 \x20   </security>\n\
                 \x20 </trustInfo>\n",
            );
        }
        for dep in deps {
            insert.push_str("  <dependency>\n    <dependentAssembly>\n      <assemblyIdentity ");
            insert.push_str(dep.trim());
            insert.push_str("/>\n    </dependentAssembly>\n  </dependency>\n");
        }
        if let Some(pos) = text.rfind("</assembly>") {
            let mut merged = String::with_capacity(text.len() + insert.len());
            merged.push_str(&text[..pos]);
            merged.push_str(&insert);
            merged.push_str(&text[pos..]);
            return merged.into_bytes();
        }
        return bytes;
    }

    let uac_trimmed = uac.unwrap_or("level='asInvoker' uiAccess='false'").trim();
    let mut xml = String::from(
        "<?xml version=\"1.0\" standalone=\"yes\"?>\n\
         <assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n",
    );
    if !uac_trimmed.eq_ignore_ascii_case("NO") {
        xml.push_str(
            "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\n\
             \x20   <security>\n\
             \x20     <requestedPrivileges>\n\
             \x20       <requestedExecutionLevel ",
        );
        xml.push_str(uac_trimmed);
        xml.push_str(
            "/>\n\
             \x20     </requestedPrivileges>\n\
             \x20   </security>\n\
             \x20 </trustInfo>\n",
        );
    }
    for dep in deps {
        xml.push_str("  <dependency>\n    <dependentAssembly>\n      <assemblyIdentity ");
        xml.push_str(dep.trim());
        xml.push_str("/>\n    </dependentAssembly>\n  </dependency>\n");
    }
    xml.push_str("</assembly>\n");
    xml.into_bytes()
}

/// Builds a canonical 3-level PE `.rsrc` section (`Type -> Name -> Language`).
pub fn build_rsrc_section(entries: &[ResourceEntry], rsrc_rva: u32, timestamp: u32) -> Vec<u8> {
    if entries.is_empty() {
        return Vec::new();
    }

    let mut tree: BTreeMap<&ResKey, BTreeMap<&ResKey, BTreeMap<u16, &ResourceEntry>>> =
        BTreeMap::new();
    for e in entries {
        tree.entry(&e.res_type)
            .or_default()
            .entry(&e.res_name)
            .or_default()
            .insert(e.lang, e);
    }

    let dir_sz = size_of::<ResourceDirectory>();
    let ent_sz = size_of::<ResourceDirectoryEntry>();
    let data_ent_sz = size_of::<ResourceDataEntry>();

    // Compute exact section layout sizes first.
    let root_bytes = dir_sz + tree.len() * ent_sz;
    let mut level2_bytes = 0usize;
    let mut level3_bytes = 0usize;
    let mut leaf_count = 0usize;
    for names in tree.values() {
        level2_bytes += dir_sz + names.len() * ent_sz;
        for langs in names.values() {
            level3_bytes += dir_sz + langs.len() * ent_sz;
            leaf_count += langs.len();
        }
    }

    let data_entries_off = root_bytes + level2_bytes + level3_bytes;
    let strings_off = data_entries_off + leaf_count * data_ent_sz;

    let mut out = vec![0u8; strings_off];
    let mut string_offsets: BTreeMap<&Vec<u16>, u32> = BTreeMap::new();
    let intern_name = |name: &Vec<u16>, out: &mut Vec<u8>| -> u32 {
        let off = out.len() as u32;
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        for &u in name {
            out.extend_from_slice(&u.to_le_bytes());
        }
        off
    };

    // Emit directory headers and entries level by level.
    let write_dir_hdr = |buf: &mut [u8], off: usize, named: u16, ids: u16| {
        let hdr = ResourceDirectory {
            characteristics: U32::new(0),
            time_date_stamp: U32::new(timestamp),
            major_version: U16::new(0),
            minor_version: U16::new(0),
            number_of_named_entries: U16::new(named),
            number_of_id_entries: U16::new(ids),
        };
        hdr.write(&mut buf[off..off + dir_sz]);
    };

    let root_named = tree.keys().filter(|k| matches!(k, ResKey::Name(_))).count() as u16;
    let root_ids = (tree.len() as u16) - root_named;
    write_dir_hdr(&mut out, 0, root_named, root_ids);

    let mut l2_cursor = root_bytes;
    let mut l3_cursor = root_bytes + level2_bytes;
    let mut leaf_cursor = data_entries_off;

    // Collect `(key, entry_offset)` for string patching after we allocate strings cleanly.
    let mut name_patches: Vec<(usize, &Vec<u16>)> = Vec::new();
    let mut leaf_payloads: Vec<(usize, &ResourceEntry)> = Vec::with_capacity(leaf_count);

    for (i, (rtype, names)) in tree.iter().enumerate() {
        let r_ent_off = dir_sz + i * ent_sz;
        let name_or_id = match rtype {
            ResKey::Name(u) => {
                name_patches.push((r_ent_off, u));
                0x8000_0000
            }
            ResKey::Id(id) => u32::from(*id),
        };
        let ent = ResourceDirectoryEntry {
            name_or_id: U32::new(name_or_id),
            offset_to_data_or_subdir: U32::new(0x8000_0000 | (l2_cursor as u32)),
        };
        ent.write(&mut out[r_ent_off..r_ent_off + ent_sz]);

        let l2_named = names.keys().filter(|k| matches!(k, ResKey::Name(_))).count() as u16;
        let l2_ids = (names.len() as u16) - l2_named;
        write_dir_hdr(&mut out, l2_cursor, l2_named, l2_ids);

        for (j, (rname, langs)) in names.iter().enumerate() {
            let l2_ent_off = l2_cursor + dir_sz + j * ent_sz;
            let name_or_id = match rname {
                ResKey::Name(u) => {
                    name_patches.push((l2_ent_off, u));
                    0x8000_0000
                }
                ResKey::Id(id) => u32::from(*id),
            };
            let ent = ResourceDirectoryEntry {
                name_or_id: U32::new(name_or_id),
                offset_to_data_or_subdir: U32::new(0x8000_0000 | (l3_cursor as u32)),
            };
            ent.write(&mut out[l2_ent_off..l2_ent_off + ent_sz]);

            write_dir_hdr(&mut out, l3_cursor, 0, langs.len() as u16);
            for (k, (&lang, &entry)) in langs.iter().enumerate() {
                let l3_ent_off = l3_cursor + dir_sz + k * ent_sz;
                let ent = ResourceDirectoryEntry {
                    name_or_id: U32::new(u32::from(lang)),
                    offset_to_data_or_subdir: U32::new(leaf_cursor as u32),
                };
                ent.write(&mut out[l3_ent_off..l3_ent_off + ent_sz]);
                leaf_payloads.push((leaf_cursor, entry));
                leaf_cursor += data_ent_sz;
            }
            l3_cursor += dir_sz + langs.len() * ent_sz;
        }
        l2_cursor += dir_sz + names.len() * ent_sz;
    }

    for (ent_off, name_vec) in name_patches {
        let str_off = if let Some(&existing) = string_offsets.get(name_vec) {
            existing
        } else {
            let off = intern_name(name_vec, &mut out);
            string_offsets.insert(name_vec, off);
            off
        };
        write_ul32(&mut out[ent_off..ent_off + 4], 0x8000_0000 | str_off);
    }

    // Pad payloads to 4-byte alignment (or 8-byte) and write DataEntries.
    for (data_ent_off, entry) in leaf_payloads {
        while out.len() % 4 != 0 {
            out.push(0);
        }
        let payload_off = out.len() as u32;
        out.extend_from_slice(&entry.data);
        let de = ResourceDataEntry {
            data_rva: U32::new(rsrc_rva + payload_off),
            size: U32::new(entry.data.len() as u32),
            code_page: U32::new(entry.code_page),
            reserved: U32::new(0),
        };
        de.write(&mut out[data_ent_off..data_ent_off + data_ent_sz]);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_res_and_builds_rsrc_tree() {
        // Construct a minimal synthetic .res with 1 RCDATA(101) resource ("abc\0").
        let mut res = Vec::new();
        res.extend_from_slice(&RES_MAGIC_PREFIX);
        res.extend_from_slice(&[0u8; 16]);

        res.extend_from_slice(&4u32.to_le_bytes()); // DataSize = 4
        res.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize = 32
        res.extend_from_slice(&0xFFFFu16.to_le_bytes());
        res.extend_from_slice(&10u16.to_le_bytes()); // RT_RCDATA = 10
        res.extend_from_slice(&0xFFFFu16.to_le_bytes());
        res.extend_from_slice(&101u16.to_le_bytes()); // ID = 101
        res.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
        res.extend_from_slice(&0u16.to_le_bytes()); // MemoryFlags
        res.extend_from_slice(&1033u16.to_le_bytes()); // LanguageId
        res.extend_from_slice(&0u32.to_le_bytes()); // Version
        res.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
        res.extend_from_slice(b"abc\0");

        let mut entries = parse_res_bytes(Path::new("dummy.res"), &res);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].res_type, ResKey::Id(10));
        assert_eq!(entries[0].res_name, ResKey::Id(101));
        assert_eq!(entries[0].lang, 1033);
        assert_eq!(entries[0].data, b"abc\0");

        let manifest = build_manifest_xml(None, &[], None);
        entries.push(ResourceEntry {
            res_type: ResKey::Id(24),
            res_name: ResKey::Id(1),
            lang: 1033,
            data: manifest,
            code_page: 0,
        });

        let rsrc0 = build_rsrc_section(&entries, 0, 0);
        let rsrc = build_rsrc_section(&entries, 0x4000, 0);
        assert_eq!(rsrc0.len(), rsrc.len());
        // Root directory: 0 named, 2 ID entries (10 and 24).
        assert_eq!(u16::from_le_bytes(rsrc[12..14].try_into().unwrap()), 0);
        assert_eq!(u16::from_le_bytes(rsrc[14..16].try_into().unwrap()), 2);
    }
}
