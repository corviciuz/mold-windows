//! ARM64 (AArch64 / PE32+) COFF relocations and import thunks.

use mold_common::endian::{
    read_il32, read_ul32, read_ul64, write_il32, write_ul16, write_ul32, write_ul64,
};
use mold_common::fatal;
use rayon::prelude::*;

use crate::arch::{Address, Target};
use crate::coff::*;
use crate::context::Context;

#[derive(Clone, Copy)]
pub struct Arm64;

#[inline]
fn encode_adrp_into(insn: u32, p_va: u64, s_va: u64) -> u32 {
    let page_delta = (((s_va & !0xfff) as i64).wrapping_sub((p_va & !0xfff) as i64)) >> 12;
    let imm = page_delta as u32;
    let immlo = imm & 0x3;
    let immhi = (imm >> 2) & 0x7_ffff;
    (insn & 0x9f00_001f) | (immlo << 29) | (immhi << 5)
}

#[inline]
fn encode_adr_into(insn: u32, p_va: u64, s_va: u64) -> u32 {
    let imm = (s_va as i64).wrapping_sub(p_va as i64) as u32;
    let immlo = imm & 0x3;
    let immhi = (imm >> 2) & 0x7_ffff;
    (insn & 0x9f00_001f) | (immlo << 29) | (immhi << 5)
}

#[inline]
fn ldr_str_scale(insn: u32) -> u32 {
    let size = (insn >> 30) & 0x3;
    if size == 0 && ((insn >> 26) & 1) == 1 && ((insn >> 23) & 1) == 1 { 4 } else { size }
}

#[inline]
fn encode_branch26(insn: u32, p_va: u64, s_va: u64) -> Result<u32, &'static str> {
    let delta = (s_va as i64).wrapping_sub(p_va as i64);
    if !(-0x0800_0000..0x0800_0000).contains(&delta) {
        return Err("ARM64 BRANCH26 target out of range");
    }
    let imm26 = ((delta >> 2) as u32) & 0x03ff_ffff;
    Ok((insn & 0xfc00_0000) | imm26)
}

impl Target for Arm64 {
    const NAME: &'static str = "arm64";
    const MACHINE: u16 = IMAGE_FILE_MACHINE_ARM64;
    const IS_64: bool = true;
    const SECTION_RELOCATION: u16 = IMAGE_REL_ARM64_SECTION;
    const IMPORT_THUNK_SIZE: u32 = 12;
    const DELAY_THUNK_SIZE: u32 = 12;
    const DELAY_STUB_SIZE: u32 = 100;
    // PE32+ ARM64 .xdata: FuncLen=25 (100 B), Ver=0, X=0, E=0, EpilogCount=1, CodeWords=1;
    // epilog starts at insn 23 (`ldp x29, x30, [sp], #224`), index 0;
    // code 0x9b = save_fplr_x(224) (`stp/ldp x29, x30, [sp, #-224]!`), 0xe4 = end.
    const DELAY_UNWIND: &'static [u8] = &[
        0x19, 0x00, 0x40, 0x08, // header
        0x17, 0x00, 0x00, 0x00, // epilog scope (start offset 23, code index 0)
        0x9b, 0xe4, 0xe4, 0xe4, // unwind codes
    ];
    const RUNTIME_FUNCTION_SIZE: usize = 8;
    const RANGE_THUNK_SIZE: u32 = 12;
    const CV_MACHINE: u16 = CV_CFL_ARM64;
    const PADDING: u8 = 0x00;

    fn write_import_thunk(buf: &mut [u8], thunk_rva: u32, iat_rva: u32) {
        let adrp = encode_adrp_into(0x9000_0010, u64::from(thunk_rva), u64::from(iat_rva));
        let ldr = 0xf940_0210 | (((iat_rva & 0xfff) >> 3) << 10);
        write_ul32(&mut buf[0..4], adrp);
        write_ul32(&mut buf[4..8], ldr);
        write_ul32(&mut buf[8..12], 0xd61f_0200);
    }

    fn write_delay_thunk(buf: &mut [u8], rva: u32, slot: u32, tail: u32) {
        let adrp = encode_adrp_into(0x9000_0010, u64::from(rva), u64::from(slot));
        let add = 0x9100_0210 | ((slot & 0xfff) << 10);
        let b = encode_branch26(0x1400_0000, u64::from(rva + 8), u64::from(tail))
            .unwrap_or_else(|e| fatal!("{e}"));
        write_ul32(&mut buf[0..4], adrp);
        write_ul32(&mut buf[4..8], add);
        write_ul32(&mut buf[8..12], b);
    }

    fn write_delay_tail(buf: &mut [u8], rva: u32, desc: u32, stub: u32) {
        // Put &DelayLoadDescriptor in x17; the function thunk placed &IAT[i] in x16.
        let adrp = encode_adrp_into(0x9000_0011, u64::from(rva), u64::from(desc));
        let add = 0x9100_0231 | ((desc & 0xfff) << 10);
        let b = encode_branch26(0x1400_0000, u64::from(rva + 8), u64::from(stub))
            .unwrap_or_else(|e| fatal!("{e}"));
        write_ul32(&mut buf[0..4], adrp);
        write_ul32(&mut buf[4..8], add);
        write_ul32(&mut buf[8..12], b);
    }

    fn write_delay_stub(buf: &mut [u8], rva: u32, helper: u32) {
        // Save/restore x0-x7, q0-q7, and x8 (AAPCS64 indirect result pointer).
        let mut insns = [
            0xa9b2_7bfd, // stp x29, x30, [sp, #-224]!
            0xa901_07e0, // stp x0, x1, [sp, #16]
            0xa902_0fe2, // stp x2, x3, [sp, #32]
            0xa903_17e4, // stp x4, x5, [sp, #48]
            0xa904_1fe6, // stp x6, x7, [sp, #64]
            0xad02_87e0, // stp q0, q1, [sp, #80]
            0xad03_8fe2, // stp q2, q3, [sp, #112]
            0xad04_97e4, // stp q4, q5, [sp, #144]
            0xad05_9fe6, // stp q6, q7, [sp, #176]
            0xf900_6be8, // str x8, [sp, #208]
            0xaa10_03e1, // mov x1, x16
            0xaa11_03e0, // mov x0, x17
            0x9400_0000, // bl helper (patched below)
            0xaa00_03f0, // mov x16, x0
            0xf940_6be8, // ldr x8, [sp, #208]
            0xad42_87e0, // ldp q0, q1, [sp, #80]
            0xad43_8fe2, // ldp q2, q3, [sp, #112]
            0xad44_97e4, // ldp q4, q5, [sp, #144]
            0xad45_9fe6, // ldp q6, q7, [sp, #176]
            0xa941_07e0, // ldp x0, x1, [sp, #16]
            0xa942_0fe2, // ldp x2, x3, [sp, #32]
            0xa943_17e4, // ldp x4, x5, [sp, #48]
            0xa944_1fe6, // ldp x6, x7, [sp, #64]
            0xa8ce_7bfd, // ldp x29, x30, [sp], #224
            0xd61f_0200, // br x16
        ];
        insns[12] = encode_branch26(insns[12], u64::from(rva + 48), u64::from(helper))
            .unwrap_or_else(|e| fatal!("{e}"));
        for (i, w) in insns.iter().enumerate() {
            write_ul32(&mut buf[i * 4..i * 4 + 4], *w);
        }
    }

    fn write_delay_pdata(buf: &mut [u8], start: u32, unwind: u32) {
        write_ul32(buf, start);
        write_ul32(&mut buf[4..], unwind);
    }

    fn sort_pdata(buf: &mut [u8]) {
        let (entries, tail) = buf.as_chunks_mut::<{ Self::RUNTIME_FUNCTION_SIZE }>();
        if !tail.is_empty() {
            fatal!("invalid .pdata size: {}", buf.len());
        }
        entries.par_sort_by_key(|entry| read_ul32(entry));
    }

    fn is_range_extensible_reloc(ty: u16) -> bool {
        ty == IMAGE_REL_ARM64_BRANCH26
    }

    fn write_range_thunk(buf: &mut [u8], thunk_rva: u32, target_rva: u32) {
        let adrp = encode_adrp_into(0x9000_0010, u64::from(thunk_rva), u64::from(target_rva));
        let add = 0x9100_0210 | ((target_rva & 0xfff) << 10);
        write_ul32(&mut buf[0..4], adrp);
        write_ul32(&mut buf[4..8], add);
        write_ul32(&mut buf[8..12], 0xd61f_0200);
    }

    fn base_reloc(ty: u16) -> Option<u16> {
        match ty {
            IMAGE_REL_ARM64_ADDR64 => Some(IMAGE_REL_BASED_DIR64),
            IMAGE_REL_ARM64_ADDR32 => Some(IMAGE_REL_BASED_HIGHLOW),
            _ => None,
        }
    }

    fn reloc_width(ty: u16) -> Option<usize> {
        Some(match ty {
            IMAGE_REL_ARM64_ABSOLUTE => 0,
            IMAGE_REL_ARM64_ADDR64 => 8,
            IMAGE_REL_ARM64_SECTION => 2,
            IMAGE_REL_ARM64_ADDR32
            | IMAGE_REL_ARM64_ADDR32NB
            | IMAGE_REL_ARM64_BRANCH26
            | IMAGE_REL_ARM64_PAGEBASE_REL21
            | IMAGE_REL_ARM64_REL21
            | IMAGE_REL_ARM64_PAGEOFFSET_12A
            | IMAGE_REL_ARM64_PAGEOFFSET_12L
            | IMAGE_REL_ARM64_SECREL
            | IMAGE_REL_ARM64_SECREL_LOW12A
            | IMAGE_REL_ARM64_SECREL_HIGH12A
            | IMAGE_REL_ARM64_SECREL_LOW12L
            | IMAGE_REL_ARM64_BRANCH19
            | IMAGE_REL_ARM64_BRANCH14
            | IMAGE_REL_ARM64_REL32 => 4,
            _ => return None,
        })
    }

    #[inline]
    fn relocate(
        ctx: &Context<Self>,
        buf: &mut [u8],
        ty: u16,
        target: Address,
        place: Address,
    ) -> Result<(), &'static str> {
        let size = match Self::reloc_width(ty) {
            Some(0) => return Ok(()),
            Some(n) => n,
            None => return Err("unsupported ARM64 relocation"),
        };
        if buf.len() < size {
            return Err("relocation extends past end of section");
        }
        let image_base = ctx.image_base;
        let base = if target.section == 0 { 0 } else { image_base };
        let s_va = base.wrapping_add(u64::from(target.rva));
        let p_va = image_base.wrapping_add(u64::from(place.rva));
        match ty {
            IMAGE_REL_ARM64_ADDR64 => write_ul64(buf, s_va.wrapping_add(read_ul64(buf))),
            IMAGE_REL_ARM64_ADDR32 => {
                write_ul32(buf, s_va.wrapping_add(u64::from(read_ul32(buf))) as u32);
            }
            IMAGE_REL_ARM64_ADDR32NB => {
                let rva = (s_va.wrapping_sub(image_base) as i64).wrapping_add(i64::from(read_il32(buf)));
                write_il32(buf, rva as i32);
            }
            IMAGE_REL_ARM64_REL32 => {
                let disp = (s_va as i64)
                    .wrapping_add(i64::from(read_il32(buf)))
                    .wrapping_sub((p_va + 4) as i64);
                write_il32(buf, disp as i32);
            }
            IMAGE_REL_ARM64_BRANCH26 => {
                let patched = encode_branch26(read_ul32(buf), p_va, s_va)?;
                write_ul32(buf, patched);
            }
            IMAGE_REL_ARM64_BRANCH19 => {
                let insn = read_ul32(buf);
                let delta = (s_va as i64).wrapping_sub(p_va as i64);
                if !(-0x0010_0000..0x0010_0000).contains(&delta) {
                    return Err("ARM64 BRANCH19 target out of range");
                }
                let imm19 = ((delta >> 2) as u32) & 0x7_ffff;
                write_ul32(buf, (insn & 0xff00_001f) | (imm19 << 5));
            }
            IMAGE_REL_ARM64_BRANCH14 => {
                let insn = read_ul32(buf);
                let delta = (s_va as i64).wrapping_sub(p_va as i64);
                if !(-0x8000..0x8000).contains(&delta) {
                    return Err("ARM64 BRANCH14 target out of range");
                }
                let imm14 = ((delta >> 2) as u32) & 0x3fff;
                write_ul32(buf, (insn & 0xfff8_001f) | (imm14 << 5));
            }
            IMAGE_REL_ARM64_PAGEBASE_REL21 => {
                write_ul32(buf, encode_adrp_into(read_ul32(buf), p_va, s_va));
            }
            IMAGE_REL_ARM64_REL21 => {
                write_ul32(buf, encode_adr_into(read_ul32(buf), p_va, s_va));
            }
            IMAGE_REL_ARM64_PAGEOFFSET_12A => {
                let insn = read_ul32(buf);
                let addend = (insn >> 10) & 0xfff;
                let imm = (s_va as u32).wrapping_add(addend) & 0xfff;
                write_ul32(buf, (insn & 0xffc0_03ff) | (imm << 10));
            }
            IMAGE_REL_ARM64_PAGEOFFSET_12L => {
                let insn = read_ul32(buf);
                let scale = ldr_str_scale(insn);
                let addend = ((insn >> 10) & 0xfff) << scale;
                let imm = ((s_va as u32).wrapping_add(addend) & 0xfff) >> scale;
                write_ul32(buf, (insn & 0xffc0_03ff) | (imm << 10));
            }
            IMAGE_REL_ARM64_SECREL => {
                write_ul32(buf, target.offset.wrapping_add(read_ul32(buf)));
            }
            IMAGE_REL_ARM64_SECREL_LOW12A => {
                let insn = read_ul32(buf);
                let addend = (insn >> 10) & 0xfff;
                let imm = target.offset.wrapping_add(addend) & 0xfff;
                write_ul32(buf, (insn & 0xffc0_03ff) | (imm << 10));
            }
            IMAGE_REL_ARM64_SECREL_HIGH12A => {
                let insn = read_ul32(buf);
                let addend = ((insn >> 10) & 0xfff) << 12;
                let imm = (target.offset.wrapping_add(addend) >> 12) & 0xfff;
                write_ul32(buf, (insn & 0xffc0_03ff) | (imm << 10));
            }
            IMAGE_REL_ARM64_SECREL_LOW12L => {
                let insn = read_ul32(buf);
                let scale = ldr_str_scale(insn);
                let addend = ((insn >> 10) & 0xfff) << scale;
                let imm = (target.offset.wrapping_add(addend) & 0xfff) >> scale;
                write_ul32(buf, (insn & 0xffc0_03ff) | (imm << 10));
            }
            IMAGE_REL_ARM64_SECTION => {
                if target.section == 0 {
                    if place.section != 0 {
                        return Err("unsupported SECTION relocation to absolute symbol");
                    }
                    write_ul16(buf, (ctx.output_sections.len() + 1) as u16);
                } else {
                    write_ul16(buf, target.section);
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_arm64_relocs_and_thunk() {
        let ctx = Context::<Arm64>::new(Default::default());
        let target = Address { rva: 0x2048, section: 2, offset: 0x48 };
        let place = Address { rva: 0x1010, section: 1, offset: 0x10 };

        let mut adrp = 0x9000_0001u32.to_le_bytes();
        Arm64::relocate(&ctx, &mut adrp, IMAGE_REL_ARM64_PAGEBASE_REL21, target, place).unwrap();
        assert_eq!(u32::from_le_bytes(adrp), 0xb000_0001);

        let mut ldr = 0xf940_0021u32.to_le_bytes();
        Arm64::relocate(
            &ctx,
            &mut ldr,
            IMAGE_REL_ARM64_PAGEOFFSET_12L,
            target,
            Address { rva: 0x1014, section: 1, offset: 0x14 },
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(ldr), 0xf940_2421);

        let mut thunk = [0u8; 12];
        Arm64::write_import_thunk(&mut thunk, 0x1034, 0x2040);
        assert_eq!(u32::from_le_bytes(thunk[0..4].try_into().unwrap()), 0xb000_0010);
        assert_eq!(u32::from_le_bytes(thunk[4..8].try_into().unwrap()), 0xf940_2210);
        assert_eq!(u32::from_le_bytes(thunk[8..12].try_into().unwrap()), 0xd61f_0200);

        let mut tail = [0u8; 12];
        Arm64::write_delay_tail(&mut tail, 0x1040, 0x2080, 0x1100);
        assert_eq!(u32::from_le_bytes(tail[0..4].try_into().unwrap()), 0xb000_0011);
        assert_eq!(u32::from_le_bytes(tail[4..8].try_into().unwrap()), 0x9102_0231);
        assert_eq!(u32::from_le_bytes(tail[8..12].try_into().unwrap()), 0x1400_002e);

        let mut stub = [0u8; 100];
        Arm64::write_delay_stub(&mut stub, 0x1100, 0x1200);
        assert_eq!(u32::from_le_bytes(stub[36..40].try_into().unwrap()), 0xf900_6be8);
        assert_eq!(u32::from_le_bytes(stub[40..44].try_into().unwrap()), 0xaa10_03e1);
        assert_eq!(u32::from_le_bytes(stub[44..48].try_into().unwrap()), 0xaa11_03e0);
        assert_eq!(u32::from_le_bytes(stub[48..52].try_into().unwrap()), 0x9400_0034);
        assert_eq!(u32::from_le_bytes(stub[56..60].try_into().unwrap()), 0xf940_6be8);

        // Non-zero addends must be preserved in PAGEOFFSET_12A/12L and SECREL_* relocs.
        let mut add = (0x9100_0001u32 | (0x10 << 10)).to_le_bytes();
        Arm64::relocate(&ctx, &mut add, IMAGE_REL_ARM64_PAGEOFFSET_12A, target, place).unwrap();
        assert_eq!((u32::from_le_bytes(add) >> 10) & 0xfff, 0x58);

        let mut ldr_add = (0xf940_0021u32 | (2 << 10)).to_le_bytes(); // +16 bytes
        Arm64::relocate(&ctx, &mut ldr_add, IMAGE_REL_ARM64_PAGEOFFSET_12L, target, place).unwrap();
        assert_eq!((u32::from_le_bytes(ldr_add) >> 10) & 0xfff, (0x48 + 0x10) >> 3);

        let mut sec_hi = (0x9100_0001u32 | (1 << 10)).to_le_bytes();
        Arm64::relocate(
            &ctx,
            &mut sec_hi,
            IMAGE_REL_ARM64_SECREL_HIGH12A,
            Address { rva: 0x2500, section: 2, offset: 0x2500 },
            place,
        )
        .unwrap();
        assert_eq!((u32::from_le_bytes(sec_hi) >> 10) & 0xfff, 3);

        assert_eq!(Arm64::DELAY_UNWIND.len(), 12);
        let hdr = read_ul32(&Arm64::DELAY_UNWIND[0..4]);
        assert_eq!(hdr & 0x3ffff, Arm64::DELAY_STUB_SIZE / 4);
        assert_eq!(Arm64::DELAY_UNWIND[8], 0x9b);
    }
}
