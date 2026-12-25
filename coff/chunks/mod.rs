//! Synthetic pieces of PE output sections. For instance, the delay
//! import table, its writable IAT and its thunks need separate locations
//! because they have different protection requirements.

pub mod debug;
pub mod delay_imports;
pub mod guard;
pub mod headers;
pub mod imports;
pub mod output_section;
pub mod reloc;

use mold_common::endian::{write_ul32, write_ul64};
use mold_common::fatal;

use crate::arch::{Address, Target};
use crate::context::Context;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkId {
    LocalIat,
    Imports,
    ShortIdt,
    Thunks,
    Delay,
    DelayIat,
    DelayThunks,
    DelayPdata,
    Exports,
    Guard,
    Debug,
    Resources,
    MinGwCtorHead,
    MinGwCtorTail,
    MinGwDtorHead,
    MinGwDtorTail,
    MinGwPseudoRelocs,
    SafeSeh,
    Reloc,
}

#[derive(Clone, Copy, Default)]
pub struct Location {
    pub addr: Address,
    pub file_offset: u32,
    pub size: u32,
}

pub fn copy_buf<E: Target>(ctx: &Context<E>, id: ChunkId, buf: &mut [u8]) {
    let loc = ctx.chunk_location(id);
    let rva = loc.addr.rva;
    match id {
        ChunkId::LocalIat => {
            if E::IS_64 {
                for (&(_, target), slot) in ctx.local_imports.iter().zip(buf.chunks_mut(8)) {
                    let addr = ctx.symbol_addr(target).unwrap();
                    write_ul64(slot, ctx.image_base + u64::from(addr.rva));
                }
            } else {
                for (&(_, target), slot) in ctx.local_imports.iter().zip(buf.chunks_mut(4)) {
                    let addr = ctx.symbol_addr(target).unwrap();
                    write_ul32(slot, (ctx.image_base as u32).wrapping_add(addr.rva));
                }
            }
        }
        ChunkId::Imports => ctx.imports.write::<E>(buf, rva),
        ChunkId::ShortIdt => ctx.imports.write_descriptors(buf, ctx.chunk_rva(ChunkId::Imports)),
        ChunkId::Thunks => ctx.imports.write_thunks::<E>(
            buf,
            rva,
            ctx.chunk_rva(ChunkId::Imports),
            ctx.image_base,
        ),
        ChunkId::Delay => ctx.delay_imports.write(ctx, buf),
        ChunkId::DelayIat => ctx.delay_imports.write_data(ctx, buf),
        ChunkId::DelayThunks => ctx.delay_imports.write_thunks(ctx, buf),
        ChunkId::DelayPdata => ctx.delay_imports.write_pdata(ctx, buf),
        ChunkId::Exports => ctx.exports.write(ctx, buf).unwrap_or_else(|e| fatal!("{e}")),
        ChunkId::Guard => ctx.guard.write(buf),
        ChunkId::Debug => debug::write(&ctx.args, loc, buf),
        ChunkId::Resources => ctx.resources.write(buf, rva),
        ChunkId::MinGwCtorHead | ChunkId::MinGwDtorHead => buf.fill(0xff),
        ChunkId::MinGwCtorTail | ChunkId::MinGwDtorTail => buf.fill(0),
        ChunkId::MinGwPseudoRelocs => {
            buf.fill(0);
            if buf.len() >= 12 {
                write_ul32(&mut buf[8..12], 1); // MinGW pseudo-reloc v2
                for (i, &(imp_sym, sec_id, rel_off, bits)) in ctx.pseudo_relocs.iter().enumerate() {
                    let off = 12 + i * 12;
                    let imp_rva = ctx.symbol_addr(imp_sym).map_or(0, |a| a.rva);
                    let target_rva = ctx.section(sec_id).assigned_addr().map_or(0, |a| a.rva) + rel_off;
                    write_ul32(&mut buf[off..off + 4], imp_rva);
                    write_ul32(&mut buf[off + 4..off + 8], target_rva);
                    write_ul32(&mut buf[off + 8..off + 12], bits);
                }
            }
        }
        ChunkId::SafeSeh => {
            let mut rvas: Vec<u32> = ctx
                .safeseh_syms
                .iter()
                .filter_map(|&sym| match sym {
                    crate::context::SafesehSym::Global(id) => ctx.symbol_addr(id).map(|a| a.rva),
                    crate::context::SafesehSym::Local(fid, idx) => {
                        ctx.address(fid, idx).map(|a| a.rva)
                    }
                })
                .collect();
            rvas.sort_unstable();
            rvas.dedup();
            for (rva, slot) in rvas.into_iter().zip(buf.chunks_mut(4)) {
                write_ul32(slot, rva);
            }
        }
        ChunkId::Reloc => buf.copy_from_slice(&ctx.relocs),
    }
}
