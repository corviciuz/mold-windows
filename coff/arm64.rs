//! ARM64 (AArch64 / PE32+) target for PE/COFF.

use mold_common::endian::{
    read_il32, read_ul32, read_ul64, write_il32, write_ul16, write_ul32, write_ul64,
};

use crate::arch::Target;
use crate::pe::*;

#[derive(Clone, Copy, Default)]
pub struct Arm64;

#[inline]
fn encode_adrp_into(insn: u32, p_va: u64, s_va: u64) -> u32 {
    let page_delta = (((s_va & !0xFFF) as i64).wrapping_sub((p_va & !0xFFF) as i64)) >> 12;
    let imm = page_delta as u32;
    let immlo = imm & 0x3;
    let immhi = (imm >> 2) & 0x7_FFFF;
    (insn & 0x9F00_001F) | (immlo << 29) | (immhi << 5)
}

#[inline]
fn encode_adr_into(insn: u32, p_va: u64, s_va: u64) -> u32 {
    let imm = (s_va as i64).wrapping_sub(p_va as i64) as u32;
    let immlo = imm & 0x3;
    let immhi = (imm >> 2) & 0x7_FFFF;
    (insn & 0x9F00_001F) | (immlo << 29) | (immhi << 5)
}

#[inline]
fn ldr_str_scale(insn: u32) -> u32 {
    let size = (insn >> 30) & 0x3;
    if size == 0 && ((insn >> 26) & 1) == 1 && ((insn >> 23) & 1) == 1 {
        4
    } else {
        size
    }
}

#[inline]
fn encode_branch26(insn: u32, p_va: u64, s_va: u64) -> Result<u32, String> {
    let delta = (s_va as i64).wrapping_sub(p_va as i64);
    if !(-0x0800_0000..0x0800_0000).contains(&delta) {
        return Err(format!("ARM64 BRANCH26 target out of range: delta={delta}"));
    }
    let imm26 = ((delta >> 2) as u32) & 0x03FF_FFFF;
    Ok((insn & 0xFC00_0000) | imm26)
}

impl Target for Arm64 {
    const NAME: &'static str = "arm64";
    const MACHINE: u16 = IMAGE_FILE_MACHINE_ARM64;
    const IS_64: bool = true;
    const PAGE_SIZE: u64 = 4096;
    const DEFAULT_IMAGE_BASE: u64 = 0x1_4000_0000;
    const DEFAULT_DLL_IMAGE_BASE: u64 = 0x1_8000_0000;
    const IMPORT_THUNK_SIZE: u32 = 12;
    const IMPORT_THUNK_RELOC_OFFSET: Option<u32> = None;
    const PDATA_ENTRY_SIZE: usize = 8;
    const DELAY_THUNK_SIZE: u32 = 12;
    const DELAY_TAIL_MERGE_SIZE: u32 = 96;
    const RANGE_THUNK_SIZE: u32 = 12;

    fn reloc_width(reloc_type: u16) -> usize {
        match reloc_type {
            IMAGE_REL_ARM64_ADDR64 => 8,
            IMAGE_REL_ARM64_SECTION => 2,
            IMAGE_REL_ARM64_ABSOLUTE => 0,
            _ => 4,
        }
    }

    fn base_reloc_type(reloc_type: u16) -> Option<u16> {
        match reloc_type {
            IMAGE_REL_ARM64_ADDR64 => Some(IMAGE_REL_BASED_DIR64),
            IMAGE_REL_ARM64_ADDR32 => Some(IMAGE_REL_BASED_HIGHLOW),
            _ => None,
        }
    }

    fn is_range_extensible_reloc(reloc_type: u16) -> bool {
        reloc_type == IMAGE_REL_ARM64_BRANCH26
    }

    fn apply_reloc(
        reloc_type: u16,
        loc: &mut [u8],
        p_va: u64,
        s_va: u64,
        s_sec_va: u64,
        s_sec_idx: u16,
        image_base: u64,
    ) -> Result<(), String> {
        match reloc_type {
            IMAGE_REL_ARM64_ABSOLUTE => {}
            IMAGE_REL_ARM64_ADDR64 => {
                let addend = read_ul64(loc);
                write_ul64(loc, s_va.wrapping_add(addend));
            }
            IMAGE_REL_ARM64_ADDR32 => {
                let addend = read_ul32(loc) as u64;
                write_ul32(loc, s_va.wrapping_add(addend) as u32);
            }
            IMAGE_REL_ARM64_ADDR32NB => {
                let addend = read_il32(loc) as i64;
                let rva = (s_va.wrapping_sub(image_base) as i64).wrapping_add(addend);
                write_il32(loc, rva as i32);
            }
            IMAGE_REL_ARM64_REL32 => {
                let addend = read_il32(loc) as i64;
                let disp = (s_va as i64).wrapping_add(addend).wrapping_sub((p_va + 4) as i64);
                write_il32(loc, disp as i32);
            }
            IMAGE_REL_ARM64_BRANCH26 => {
                let insn = read_ul32(loc);
                let patched = encode_branch26(insn, p_va, s_va)?;
                write_ul32(loc, patched);
            }
            IMAGE_REL_ARM64_BRANCH19 => {
                let insn = read_ul32(loc);
                let delta = (s_va as i64).wrapping_sub(p_va as i64);
                if !(-0x0010_0000..0x0010_0000).contains(&delta) {
                    return Err(format!("ARM64 BRANCH19 target out of range: delta={delta}"));
                }
                let imm19 = ((delta >> 2) as u32) & 0x7_FFFF;
                write_ul32(loc, (insn & 0xFF00_001F) | (imm19 << 5));
            }
            IMAGE_REL_ARM64_BRANCH14 => {
                let insn = read_ul32(loc);
                let delta = (s_va as i64).wrapping_sub(p_va as i64);
                if !(-0x8000..0x8000).contains(&delta) {
                    return Err(format!("ARM64 BRANCH14 target out of range: delta={delta}"));
                }
                let imm14 = ((delta >> 2) as u32) & 0x3FFF;
                write_ul32(loc, (insn & 0xFFF8_001F) | (imm14 << 5));
            }
            IMAGE_REL_ARM64_PAGEBASE_REL21 => {
                let insn = read_ul32(loc);
                write_ul32(loc, encode_adrp_into(insn, p_va, s_va));
            }
            IMAGE_REL_ARM64_REL21 => {
                let insn = read_ul32(loc);
                write_ul32(loc, encode_adr_into(insn, p_va, s_va));
            }
            IMAGE_REL_ARM64_PAGEOFFSET_12A => {
                let insn = read_ul32(loc);
                let imm12 = (s_va as u32) & 0xFFF;
                write_ul32(loc, (insn & 0xFFC0_03FF) | (imm12 << 10));
            }
            IMAGE_REL_ARM64_PAGEOFFSET_12L => {
                let insn = read_ul32(loc);
                let scale = ldr_str_scale(insn);
                let imm12 = ((s_va as u32) & 0xFFF) >> scale;
                write_ul32(loc, (insn & 0xFFC0_03FF) | (imm12 << 10));
            }
            IMAGE_REL_ARM64_SECREL => {
                let addend = read_ul32(loc);
                write_ul32(loc, (s_va.wrapping_sub(s_sec_va) as u32).wrapping_add(addend));
            }
            IMAGE_REL_ARM64_SECREL_LOW12A => {
                let insn = read_ul32(loc);
                let imm12 = (s_va.wrapping_sub(s_sec_va) as u32) & 0xFFF;
                write_ul32(loc, (insn & 0xFFC0_03FF) | (imm12 << 10));
            }
            IMAGE_REL_ARM64_SECREL_HIGH12A => {
                let insn = read_ul32(loc);
                let imm12 = ((s_va.wrapping_sub(s_sec_va) as u32) >> 12) & 0xFFF;
                write_ul32(loc, (insn & 0xFFC0_03FF) | (imm12 << 10));
            }
            IMAGE_REL_ARM64_SECREL_LOW12L => {
                let insn = read_ul32(loc);
                let scale = ldr_str_scale(insn);
                let imm12 = ((s_va.wrapping_sub(s_sec_va) as u32) & 0xFFF) >> scale;
                write_ul32(loc, (insn & 0xFFC0_03FF) | (imm12 << 10));
            }
            IMAGE_REL_ARM64_SECTION => {
                write_ul16(loc, s_sec_idx);
            }
            _ => return Err(format!("unsupported ARM64 relocation type: 0x{reloc_type:04x}")),
        }
        Ok(())
    }

    fn write_import_thunk(buf: &mut [u8], thunk_va: u64, iat_va: u64) {
        // adrp x16, page(iat_va)
        // ldr  x16, [x16, #pageoff(iat_va)]
        // br   x16
        let adrp = encode_adrp_into(0x9000_0010, thunk_va, iat_va);
        let ldr = 0xF940_0210 | ((((iat_va as u32) & 0xFFF) >> 3) << 10);
        let br = 0xD61F_0200u32;
        write_ul32(&mut buf[0..4], adrp);
        write_ul32(&mut buf[4..8], ldr);
        write_ul32(&mut buf[8..12], br);
    }

    fn write_range_thunk(buf: &mut [u8], thunk_va: u64, target_va: u64) {
        // adrp x16, page(target_va)
        // add  x16, x16, #pageoff(target_va)
        // br   x16
        let adrp = encode_adrp_into(0x9000_0010, thunk_va, target_va);
        let add = 0x9100_0210 | (((target_va as u32) & 0xFFF) << 10);
        let br = 0xD61F_0200u32;
        write_ul32(&mut buf[0..4], adrp);
        write_ul32(&mut buf[4..8], add);
        write_ul32(&mut buf[8..12], br);
    }

    fn write_delay_thunk(buf: &mut [u8], thunk_va: u64, iat_va: u64, tail_merge_va: u64) {
        // adrp x16, page(iat_va)
        // add  x16, x16, #pageoff(iat_va)
        // b    tail_merge_va
        let adrp = encode_adrp_into(0x9000_0010, thunk_va, iat_va);
        let add = 0x9100_0210 | (((iat_va as u32) & 0xFFF) << 10);
        let b = encode_branch26(0x1400_0000, thunk_va + 8, tail_merge_va).unwrap_or(0x1400_0000);
        write_ul32(&mut buf[0..4], adrp);
        write_ul32(&mut buf[4..8], add);
        write_ul32(&mut buf[8..12], b);
    }

    fn write_delay_tail_merge(buf: &mut [u8], stub_va: u64, desc_va: u64, helper_va: u64) {
        let mut insns = [
            0xA9B3_7BFD, // stp x29, x30, [sp, #-208]!
            0xA901_07E0, // stp x0, x1, [sp, #16]
            0xA902_0FE2, // stp x2, x3, [sp, #32]
            0xA903_17E4, // stp x4, x5, [sp, #48]
            0xA904_1FE6, // stp x6, x7, [sp, #64]
            0xAD02_87E0, // stp q0, q1, [sp, #80]  (5 * 16 = 80 -> imm7=5)
            0xAD03_8FE2, // stp q2, q3, [sp, #112]
            0xAD04_97E4, // stp q4, q5, [sp, #144]
            0xAD05_9FE6, // stp q6, q7, [sp, #176]
            0xAA10_03E1, // mov x1, x16  (&DelayIAT[k])
            0x9000_0000, // adrp x0, desc_va @ +40
            0x9100_0000, // add x0, x0, #lo12(desc_va) @ +44
            0x9400_0000, // bl helper_va @ +48
            0xAA00_03F0, // mov x16, x0
            0xAD42_87E0, // ldp q0, q1, [sp, #80]
            0xAD43_8FE2, // ldp q2, q3, [sp, #112]
            0xAD44_97E4, // ldp q4, q5, [sp, #144]
            0xAD45_9FE6, // ldp q6, q7, [sp, #176]
            0xA941_07E0, // ldp x0, x1, [sp, #16]
            0xA942_0FE2, // ldp x2, x3, [sp, #32]
            0xA943_17E4, // ldp x4, x5, [sp, #48]
            0xA944_1FE6, // ldp x6, x7, [sp, #64]
            0xA8CD_7BFD, // ldp x29, x30, [sp], #208
            0xD61F_0200, // br x16
        ];
        insns[10] = encode_adrp_into(insns[10], stub_va + 40, desc_va);
        insns[11] = insns[11] | (((desc_va as u32) & 0xFFF) << 10);
        insns[12] = encode_branch26(insns[12], stub_va + 48, helper_va).unwrap_or(insns[12]);

        for (i, w) in insns.iter().enumerate() {
            write_ul32(&mut buf[i * 4..i * 4 + 4], *w);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_arm64_relocs_and_thunks() {
        let mut adrp = 0x9000_0001u32.to_le_bytes();
        Arm64::apply_reloc(
            IMAGE_REL_ARM64_PAGEBASE_REL21,
            &mut adrp,
            0x1_4000_1010,
            0x1_4000_2048,
            0x1_4000_2000,
            2,
            0x1_4000_0000,
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(adrp), 0xB000_0001);

        let mut ldr = 0xF940_0021u32.to_le_bytes();
        Arm64::apply_reloc(
            IMAGE_REL_ARM64_PAGEOFFSET_12L,
            &mut ldr,
            0x1_4000_1014,
            0x1_4000_2048,
            0x1_4000_2000,
            2,
            0x1_4000_0000,
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(ldr), 0xF940_2421);

        let mut thunk = [0u8; 12];
        Arm64::write_import_thunk(&mut thunk, 0x1_4000_1034, 0x1_4000_2040);
        assert_eq!(u32::from_le_bytes(thunk[0..4].try_into().unwrap()), 0xB000_0010);
        assert_eq!(u32::from_le_bytes(thunk[4..8].try_into().unwrap()), 0xF940_2210);
        assert_eq!(u32::from_le_bytes(thunk[8..12].try_into().unwrap()), 0xD61F_0200);
    }
}
