//! PE debug directory and the CodeView data that refers to the PDB.
//! Type 20 carries the extended DLL characteristics (/cetcompat).
use mold_common::bytes::write_cstr;
use mold_common::endian::write_ul32;
use mold_common::output_file::OutputFile;
use rayon::prelude::*;

use crate::arch::{Address, Target};
use crate::chunks::headers;
use crate::chunks::{ChunkId, Location};
use crate::cmdline::Args;
use crate::coff::Reloc;
use crate::context::Context;
use crate::input_files::{FileId, InputFile};
use crate::input_sections::{InputSection, SectionId};
use crate::pdb::{self, Contribution, Module, Public};
use crate::symbol::Origin;

const ENTRY: u32 = 28;
const CODEVIEW: u32 = 2;
const EX_DLLCHARACTERISTICS: u32 = 20;
const REPRO_HASH_LEN: u32 = 32;
const REPRO_DATA_SIZE: u32 = 4 + REPRO_HASH_LEN;

fn codeview_size(args: &Args) -> u32 {
    args.pdb_alt_path.as_ref().map_or(0, |s| 25 + s.len() as u32)
}

pub fn directory_size(args: &Args) -> u32 {
    ENTRY
        * (u32::from(args.pdb_alt_path.is_some())
            + u32::from(args.cet_compat)
            + u32::from(args.brepro))
}

pub fn size(args: &Args) -> u32 {
    directory_size(args)
        + 4 * u32::from(args.cet_compat)
        + codeview_size(args)
        + REPRO_DATA_SIZE * u32::from(args.brepro)
}

pub fn write(args: &Args, loc: Location, buf: &mut [u8]) {
    let mut offset = directory_size(args) as usize;
    let mut entry = 0;
    let mut add = |buf: &mut [u8], ty: u32, off: usize, len: u32| {
        let e = &mut buf[entry..];
        write_ul32(&mut e[4..], args.timestamp);
        write_ul32(&mut e[12..], ty);
        write_ul32(&mut e[16..], len);
        write_ul32(&mut e[20..], loc.addr.rva + off as u32);
        write_ul32(&mut e[24..], loc.file_offset + off as u32);
        entry += ENTRY as usize;
    };
    if args.cet_compat {
        add(buf, EX_DLLCHARACTERISTICS, offset, 4);
        write_ul32(&mut buf[offset..], 1);
        offset += 4;
    }
    if let Some(path) = &args.pdb_alt_path {
        let cv = 25 + path.len() as u32;
        add(buf, CODEVIEW, offset, cv);
        buf[offset..offset + 4].copy_from_slice(b"RSDS");
        // Zero the field before hashing the image and PDB together.
        buf[offset + 4..offset + 20].fill(0);
        write_ul32(&mut buf[offset + 20..], 1);
        write_cstr(&mut buf[offset + 24..], path.as_bytes());
        offset += cv as usize;
    }
    if args.brepro {
        add(buf, crate::coff::IMAGE_DEBUG_TYPE_REPRO, offset, REPRO_DATA_SIZE);
        write_ul32(&mut buf[offset..], REPRO_HASH_LEN);
        // Zero until write_repro_hash runs after PDB GUID insertion.
        buf[offset + 4..offset + REPRO_DATA_SIZE as usize].fill(0);
    }
}

/// Fills the `/brepro` debug record with a deterministic BLAKE3 digest of the image.
/// Must run after `write_pdb` (so the RSDS GUID is present) and before PE checksum.
pub fn write_repro_hash<E: Target>(ctx: &Context<E>, image: &mut [u8]) {
    if !ctx.args.brepro {
        return;
    }
    let off = (ctx.chunk_location(ChunkId::Debug).file_offset
        + directory_size(&ctx.args)
        + 4 * u32::from(ctx.args.cet_compat)
        + codeview_size(&ctx.args)
        + 4) as usize;
    let hash = pdb::image_hash(image);
    image[off..off + REPRO_HASH_LEN as usize].copy_from_slice(&hash);
}

fn contribution(sec: &InputSection) -> Option<Contribution> {
    if sec.size == 0 {
        return None;
    }
    // Only sections placed in the image have their own address.
    // An ICF duplicate must not contribute its leader's range again.
    let addr = sec.assigned_addr()?;
    Some(Contribution {
        section: addr.section,
        offset: addr.offset,
        size: sec.size,
        characteristics: sec.flags,
    })
}

// Use the last live type stream. It is often near the end of the object.
fn module(file: &InputFile) -> Option<Module<'static>> {
    let types =
        file.sections.iter().rfind(|s| matches!(s.name, b".debug$T" | b".debug$P") && s.is_live());

    // A compiler can pass the linker a temporary object containing
    // only symbol references, e.g. rustc's symbols.o. Recording its
    // random path would change the PDB and its GUID on every build.
    let has_data =
        |s: &InputSection| (s.name == b".debug$S" && s.is_live()) || contribution(s).is_some();
    if types.is_none() && !file.sections.iter().any(has_data) {
        return None;
    }
    Some(Module {
        name: file.input.name,
        archive: file.input.archive,
        types: types.map(|s| s.data(file)),
        symbols: Vec::new(),
        contributions: Vec::new(),
    })
}

fn collect_symbols(module: &mut Module<'_>, id: FileId, file: &InputFile) {
    for (i, sec) in file.sections.iter().enumerate() {
        if sec.name == b".debug$S" && sec.is_live() {
            module.symbols.push(pdb::DebugSection::new(
                SectionId::new(id, i),
                sec.data(file),
                sec.relocs(file),
            ));
        } else if let Some(c) = contribution(sec) {
            module.contributions.push(c);
        }
    }
}

fn publics<E: Target>(ctx: &Context<E>) -> Vec<Public<'static>> {
    ctx.symbols
        .par_iter()
        .filter_map(|sym| {
            let addr = sym.addr?;
            if !addr.has_section() {
                return None;
            }
            let function = match sym.origin {
                Origin::Import(_, thunk) => thunk,
                Origin::Section(id, _) => {
                    ctx.section(id).flags & crate::coff::IMAGE_SCN_CNT_CODE != 0
                }
                _ => false,
            };
            Some(Public { name: sym.name, section: addr.section, offset: addr.offset, function })
        })
        .collect()
}

pub fn write_pdb<E: Target>(ctx: &Context<E>, image: &mut [u8]) -> Option<OutputFile> {
    let Some(path) = ctx.args.pdb.as_deref() else {
        if let Some(stripped_path) = &ctx.args.pdb_stripped {
            let guid: [u8; 16] = pdb::image_hash(image)[..16].try_into().unwrap();
            if ctx.args.pdb_alt_path.is_some() {
                let offset = ctx.chunk_location(ChunkId::Debug).file_offset
                    + directory_size(&ctx.args)
                    + 4 * u32::from(ctx.args.cet_compat)
                    + 4;
                image[offset as usize..][..16].copy_from_slice(&guid);
            }
            let stripped = pdb::write_stripped(
                stripped_path,
                E::MACHINE,
                guid,
                ctx.args.pdb_page_size,
                headers::section_headers::<E>(image, ctx.output_sections.len()),
                publics(ctx),
            )
            .unwrap_or_else(|e| mold_common::fatal!("{}: {e}", stripped_path.display()));
            stripped.close();
        }
        return None;
    };
    let timer = ctx.timer("prepare_pdb");
    let inputs = timer.child("pdb_inputs");
    let (ids, modules): (Vec<_>, Vec<_>) =
        ctx.par_objects().filter_map(|(id, file)| module(file).map(|m| (id, m))).unzip();
    drop(inputs);

    let relocate = |id: SectionId, rel: &Reloc, dst: &mut [u8]| {
        if rel.ty.get() != 0 {
            ctx.section(id).apply_relocation(ctx, id.file, id.index, Address::default(), rel, dst);
        }
    };
    let input = pdb::Input {
        machine: E::MACHINE,
        page_size: ctx.args.pdb_page_size,
        source_path: ctx.args.pdb_source_path.as_deref(),
        section_headers: headers::section_headers::<E>(image, ctx.output_sections.len()),
        natvis: &ctx.args.natvis,
        modules,
    };
    let collect = |modules: &mut [Module<'_>]| {
        modules.par_iter_mut().zip_eq(ids).for_each(|(m, id)| {
            collect_symbols(m, id, &ctx.files[id.index()]);
        });
        publics(ctx)
    };
    let pdb = pdb::build(path, input, collect, &relocate, &timer)
        .unwrap_or_else(|e| mold_common::fatal!("{}: {e}", path.display()));
    drop(timer);

    let timer = ctx.timer("write_pdb");
    let t = timer.child("open_file");
    let mut output = OutputFile::open(path, pdb.file_size(), 0o666, false, true);
    drop(t);
    // Both mappings remain open while hashing the PE and logical PDB
    // streams. Install their shared GUID before computing the PE checksum.
    let offset = ctx.chunk_location(ChunkId::Debug).file_offset
        + directory_size(&ctx.args)
        + 4 * u32::from(ctx.args.cet_compat)
        + 4;
    let guid = pdb
        .write(output.buf(), image, &timer)
        .unwrap_or_else(|e| mold_common::fatal!("{}: {e}", path.display()));
    image[offset as usize..][..16].copy_from_slice(&guid);
    if let Some(stripped_path) = &ctx.args.pdb_stripped {
        let stripped = pdb::write_stripped(
            stripped_path,
            E::MACHINE,
            guid,
            ctx.args.pdb_page_size,
            headers::section_headers::<E>(image, ctx.output_sections.len()),
            publics(ctx),
        )
        .unwrap_or_else(|e| mold_common::fatal!("{}: {e}", stripped_path.display()));
        stripped.close();
    }
    Some(output)
}
