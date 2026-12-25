//! cvtres encodes a resource directory in .rsrc$01 with relocations
//! pointing into .rsrc$02. Recover its resources so they can be merged
//! with resources from other objects, .res files and /manifest:embed.

use hashbrown::HashMap;

use mold_common::endian::{read_ul16, read_ul32};

use super::{Key, Resources, TAG};
use crate::coff::{
    CoffObject, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386, IMAGE_REL_AMD64_ADDR32NB,
    IMAGE_REL_ARM64_ADDR32NB, IMAGE_REL_I386_DIR32NB,
};

impl Resources {
    pub fn parse_coff(&mut self, obj: &CoffObject<'_>, filename: &str) -> Result<(), String> {
        let mut directory = None;
        let mut data = None;
        for (i, section) in obj.sections.iter().enumerate() {
            match obj.section_name(section)? {
                b".rsrc$01" => directory = Some(section),
                b".rsrc$02" => data = Some((i as i32 + 1, obj.section_data(section)?)),
                _ => {}
            }
        }
        let section = directory.ok_or("missing .rsrc$01 section")?;
        let tree = obj.section_data(section)?;
        let (data_section, data) = data.ok_or("missing .rsrc$02 section")?;

        let expected_reloc = match obj.machine {
            IMAGE_FILE_MACHINE_I386 => IMAGE_REL_I386_DIR32NB,
            IMAGE_FILE_MACHINE_ARM64 => IMAGE_REL_ARM64_ADDR32NB,
            _ => IMAGE_REL_AMD64_ADDR32NB,
        };
        // cvtres need not sort the relocations by offset.
        let mut offsets = HashMap::new();
        for rel in obj.relocations(section)? {
            if rel.ty.get() != expected_reloc {
                return Err("expected ADDR32NB relocation in .rsrc$01".to_owned());
            }
            let i = rel.symbol.get() as usize;
            let sym = obj.symbols.get(i).ok_or("invalid resource symbol")?;
            if sym.section_number() != data_section {
                return Err("resource relocation outside .rsrc$02".to_owned());
            }
            offsets.insert(rel.offset.get(), sym.value());
        }

        for (ty, names) in entries(tree, TAG)? {
            let ty = key(tree, ty)?;
            for (name, languages) in entries(tree, names)? {
                let name = key(tree, name)?;
                for (language, entry) in entries(tree, languages)? {
                    if entry & TAG != 0 {
                        return Err("expected a resource data entry".to_owned());
                    }
                    let desc = slice(tree, entry, 16)?;
                    let symbol = offsets.remove(&entry).ok_or("missing resource relocation")?;
                    let offset =
                        symbol.checked_add(read_ul32(desc)).ok_or("bad resource offset")?;
                    let bytes = slice(data, offset, read_ul32(&desc[4..]) as usize)?;
                    let codepage = read_ul32(&desc[8..]);
                    self.insert(
                        ty.clone(),
                        name.clone(),
                        key(tree, language)?,
                        bytes,
                        codepage,
                        filename,
                    )?;
                }
            }
        }
        if !offsets.is_empty() {
            return Err("unused relocations in .rsrc$01".to_owned());
        }
        Ok(())
    }
}

fn slice(bytes: &[u8], pos: u32, size: usize) -> Result<&[u8], &'static str> {
    bytes.get(pos as usize..).and_then(|b| b.get(..size)).ok_or("invalid resource range")
}

fn entries(
    tree: &[u8],
    offset: u32,
) -> Result<impl Iterator<Item = (u32, u32)> + '_, &'static str> {
    if offset & TAG == 0 {
        return Err("expected a resource subdirectory");
    }
    let pos = offset & !TAG;
    let header = slice(tree, pos, 16)?;
    let count = read_ul16(&header[12..]) as usize + read_ul16(&header[14..]) as usize;
    let entries = slice(tree, pos + 16, count * 8)?;
    Ok(entries.as_chunks::<8>().0.iter().map(|e| (read_ul32(e), read_ul32(&e[4..]))))
}

fn key(tree: &[u8], field: u32) -> Result<Key, &'static str> {
    if field & TAG == 0 {
        return Ok(Key::Id(field));
    }
    let pos = field & !TAG;
    let len = read_ul16(slice(tree, pos, 2)?);
    let name = slice(tree, pos + 2, 2 * len as usize)?;
    Ok(Key::Name(name.as_chunks::<2>().0.iter().map(|c| read_ul16(c)).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coff::{FileHeader, FileRecord, Reloc, SectionHeader, Symbol16, U16, U32};

    #[test]
    fn parses_rsrc_object_for_i386_and_arm64() {
        for (machine, reloc_ty) in [
            (IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB),
            (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB),
        ] {
            // Minimal 3-level tree: type 10 -> name 1 -> lang 0 -> data entry at offset 72.
            let mut tree = vec![0u8; 88];
            let dir = |buf: &mut [u8], off: usize, key: u32, target: u32| {
                buf[off + 14..off + 16].copy_from_slice(&1u16.to_le_bytes());
                buf[off + 16..off + 20].copy_from_slice(&key.to_le_bytes());
                buf[off + 20..off + 24].copy_from_slice(&target.to_le_bytes());
            };
            dir(&mut tree, 0, 10, TAG | 24);
            dir(&mut tree, 24, 1, TAG | 48);
            dir(&mut tree, 48, 0, 72);
            tree[76..80].copy_from_slice(&4u32.to_le_bytes()); // size = 4

            let payload = b"ABCD";
            let rel = Reloc { offset: U32::new(72), symbol: U32::new(0), ty: U16::new(reloc_ty) };
            let s1_off = size_of::<FileHeader>() + 2 * size_of::<SectionHeader>();
            let s2_off = s1_off + tree.len();
            let rel_off = s2_off + payload.len();
            let sym_off = rel_off + size_of::<Reloc>();
            let mut buf = Vec::new();
            buf.extend_from_slice(
                FileHeader {
                    machine: U16::new(machine),
                    num_sections: U16::new(2),
                    symbol_offset: U32::new(sym_off as u32),
                    num_symbols: U32::new(1),
                    ..Default::default()
                }
                .as_bytes(),
            );
            buf.extend_from_slice(
                SectionHeader {
                    name: *b".rsrc$01",
                    size: U32::new(tree.len() as u32),
                    data_offset: U32::new(s1_off as u32),
                    reloc_offset: U32::new(rel_off as u32),
                    num_relocs: U16::new(1),
                    ..Default::default()
                }
                .as_bytes(),
            );
            buf.extend_from_slice(
                SectionHeader {
                    name: *b".rsrc$02",
                    size: U32::new(payload.len() as u32),
                    data_offset: U32::new(s2_off as u32),
                    ..Default::default()
                }
                .as_bytes(),
            );
            buf.extend_from_slice(&tree);
            buf.extend_from_slice(payload);
            buf.extend_from_slice(rel.as_bytes());
            buf.extend_from_slice(
                Symbol16 { name: *b".rsrc$02", section_number: U16::new(2), ..Default::default() }
                    .as_bytes(),
            );
            buf.extend_from_slice(&4u32.to_le_bytes());

            let obj = CoffObject::parse(&buf).unwrap();
            let mut res = Resources::default();
            res.parse_coff(&obj, "res.obj").unwrap();
            assert!(res.size() > 0);
        }
    }
}
