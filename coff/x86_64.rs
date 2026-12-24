//! x86-64 (AMD64 / x64) PE/COFF target.

use mold_common::endian::{read_il32, read_ul32, read_ul64, write_il32, write_ul16, write_ul32, write_ul64};

use crate::arch::Target;
use crate::pe::*;

#[derive(Clone, Copy, Default)]
pub struct X86_64;

impl Target for X86_64 {
    const NAME: &'static str = "x86_64";
    const MACHINE: u16 = IMAGE_FILE_MACHINE_AMD64;
    const IS_64: bool = true;
    const PAGE_SIZE: u64 = 4096;
    const DEFAULT_IMAGE_BASE: u64 = 0x1_4000_0000;
    const DEFAULT_DLL_IMAGE_BASE: u64 = 0x1_8000_0000;
    const IMPORT_THUNK_SIZE: u32 = 6;
    const IMPORT_THUNK_RELOC_OFFSET: Option<u32> = None;
    const PDATA_ENTRY_SIZE: usize = 12;
    const DELAY_THUNK_SIZE: u32 = 12;
    const DELAY_TAIL_MERGE_SIZE: u32 = 119;
    // UNWIND_INFO v1: prologue 24 bytes (after `sub rsp, 0x68`), 1 code: UWOP_ALLOC_SMALL(104).
    const DELAY_UNWIND: &'static [u8] = &[1, 24, 1, 0, 24, 0xC2, 0, 0];
    const RANGE_THUNK_SIZE: u32 = 0;

    fn reloc_width(reloc_type: u16) -> usize {
        match reloc_type {
            IMAGE_REL_AMD64_ADDR64 => 8,
            IMAGE_REL_AMD64_SECTION => 2,
            IMAGE_REL_AMD64_ABSOLUTE => 0,
            _ => 4,
        }
    }

    fn base_reloc_type(reloc_type: u16) -> Option<u16> {
        match reloc_type {
            IMAGE_REL_AMD64_ADDR64 => Some(IMAGE_REL_BASED_DIR64),
            IMAGE_REL_AMD64_ADDR32 => Some(IMAGE_REL_BASED_HIGHLOW),
            _ => None,
        }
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
            IMAGE_REL_AMD64_ABSOLUTE => {}
            IMAGE_REL_AMD64_ADDR64 => {
                let addend = read_ul64(loc);
                write_ul64(loc, s_va.wrapping_add(addend));
            }
            IMAGE_REL_AMD64_ADDR32 => {
                let addend = read_ul32(loc) as u64;
                write_ul32(loc, s_va.wrapping_add(addend) as u32);
            }
            IMAGE_REL_AMD64_ADDR32NB => {
                let addend = read_il32(loc) as i64;
                let rva = (s_va.wrapping_sub(image_base) as i64).wrapping_add(addend);
                write_il32(loc, rva as i32);
            }
            IMAGE_REL_AMD64_REL32
            | IMAGE_REL_AMD64_REL32_1
            | IMAGE_REL_AMD64_REL32_2
            | IMAGE_REL_AMD64_REL32_3
            | IMAGE_REL_AMD64_REL32_4
            | IMAGE_REL_AMD64_REL32_5 => {
                let extra = u64::from(reloc_type - IMAGE_REL_AMD64_REL32);
                let addend = read_il32(loc) as i64;
                let disp = (s_va as i64)
                    .wrapping_add(addend)
                    .wrapping_sub((p_va + 4 + extra) as i64);
                write_il32(loc, disp as i32);
            }
            IMAGE_REL_AMD64_SECTION => {
                write_ul16(loc, s_sec_idx);
            }
            IMAGE_REL_AMD64_SECREL => {
                let addend = read_ul32(loc);
                write_ul32(loc, (s_va.wrapping_sub(s_sec_va) as u32).wrapping_add(addend));
            }
            _ => return Err(format!("unsupported AMD64 relocation type: 0x{reloc_type:04x}")),
        }
        Ok(())
    }

    fn write_import_thunk(buf: &mut [u8], thunk_va: u64, iat_va: u64) {
        // jmp qword ptr [rip + disp32]
        buf[0] = 0xFF;
        buf[1] = 0x25;
        let disp = (iat_va as i64).wrapping_sub((thunk_va + 6) as i64) as i32;
        write_il32(&mut buf[2..6], disp);
    }

    fn write_delay_thunk(buf: &mut [u8], thunk_va: u64, iat_va: u64, tail_merge_va: u64) {
        // lea rax, [rip + disp32]
        buf[0] = 0x48;
        buf[1] = 0x8D;
        buf[2] = 0x05;
        let lea_disp = (iat_va as i64).wrapping_sub((thunk_va + 7) as i64) as i32;
        write_il32(&mut buf[3..7], lea_disp);
        // jmp rel32
        buf[7] = 0xE9;
        let jmp_disp = (tail_merge_va as i64).wrapping_sub((thunk_va + 12) as i64) as i32;
        write_il32(&mut buf[8..12], jmp_disp);
    }

    fn write_delay_tail_merge(buf: &mut [u8], stub_va: u64, desc_va: u64, helper_va: u64) {
        #[rustfmt::skip]
        const TEMPLATE: [u8; 119] = [
            0x48, 0x89, 0x4C, 0x24, 0x08,                         // mov [rsp+8], rcx
            0x48, 0x89, 0x54, 0x24, 0x10,                         // mov [rsp+16], rdx
            0x4C, 0x89, 0x44, 0x24, 0x18,                         // mov [rsp+24], r8
            0x4C, 0x89, 0x4C, 0x24, 0x20,                         // mov [rsp+32], r9
            0x48, 0x83, 0xEC, 0x68,                               // sub rsp, 0x68
            0x66, 0x0F, 0x7F, 0x44, 0x24, 0x20,                   // movdqa [rsp+0x20], xmm0
            0x66, 0x0F, 0x7F, 0x4C, 0x24, 0x30,                   // movdqa [rsp+0x30], xmm1
            0x66, 0x0F, 0x7F, 0x54, 0x24, 0x40,                   // movdqa [rsp+0x40], xmm2
            0x66, 0x0F, 0x7F, 0x5C, 0x24, 0x50,                   // movdqa [rsp+0x50], xmm3
            0x48, 0x8B, 0xD0,                                     // mov rdx, rax
            0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00,             // lea rcx, [rip + disp32] @ +54
            0xE8, 0x00, 0x00, 0x00, 0x00,                         // call rel32 @ +59
            0x66, 0x0F, 0x6F, 0x44, 0x24, 0x20,                   // movdqa xmm0, [rsp+0x20]
            0x66, 0x0F, 0x6F, 0x4C, 0x24, 0x30,                   // movdqa xmm1, [rsp+0x30]
            0x66, 0x0F, 0x6F, 0x54, 0x24, 0x40,                   // movdqa xmm2, [rsp+0x40]
            0x66, 0x0F, 0x6F, 0x5C, 0x24, 0x50,                   // movdqa xmm3, [rsp+0x50]
            0x48, 0x8B, 0x4C, 0x24, 0x70,                         // mov rcx, [rsp+0x70]
            0x48, 0x8B, 0x54, 0x24, 0x78,                         // mov rdx, [rsp+0x78]
            0x4C, 0x8B, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00,       // mov r8, [rsp+0x80]
            0x4C, 0x8B, 0x8C, 0x24, 0x88, 0x00, 0x00, 0x00,       // mov r9, [rsp+0x88]
            0x48, 0x83, 0xC4, 0x68,                               // add rsp, 0x68
            0xFF, 0xE0,                                           // jmp rax
        ];
        buf[..119].copy_from_slice(&TEMPLATE);
        let desc_disp = (desc_va as i64).wrapping_sub((stub_va + 58) as i64) as i32;
        write_il32(&mut buf[54..58], desc_disp);
        let call_disp = (helper_va as i64).wrapping_sub((stub_va + 63) as i64) as i32;
        write_il32(&mut buf[59..63], call_disp);
    }

    fn write_delay_pdata(buf: &mut [u8], stub_rva: u32, unwind_rva: u32) {
        write_il32(&mut buf[0..4], stub_rva as i32);
        write_il32(&mut buf[4..8], (stub_rva + Self::DELAY_TAIL_MERGE_SIZE) as i32);
        write_il32(&mut buf[8..12], unwind_rva as i32);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_amd64_relocations_and_thunk() {
        let mut buf8 = [0u8; 8];
        buf8[..8].copy_from_slice(&4u64.to_le_bytes());
        X86_64::apply_reloc(IMAGE_REL_AMD64_ADDR64, &mut buf8, 0x1000, 0x140002000, 0x140002000, 2, 0x140000000).unwrap();
        assert_eq!(u64::from_le_bytes(buf8), 0x140002004);

        let mut buf4 = [0u8; 4];
        X86_64::apply_reloc(IMAGE_REL_AMD64_ADDR32NB, &mut buf4, 0x1000, 0x140002050, 0x140002000, 2, 0x140000000).unwrap();
        assert_eq!(u32::from_le_bytes(buf4), 0x2050);

        buf4 = [0; 4];
        X86_64::apply_reloc(IMAGE_REL_AMD64_SECREL, &mut buf4, 0x1000, 0x140002050, 0x140002000, 2, 0x140000000).unwrap();
        assert_eq!(u32::from_le_bytes(buf4), 0x50);

        let mut buf2 = [0u8; 2];
        X86_64::apply_reloc(IMAGE_REL_AMD64_SECTION, &mut buf2, 0x1000, 0x140002050, 0x140002000, 3, 0x140000000).unwrap();
        assert_eq!(u16::from_le_bytes(buf2), 3);

        for extra in 0..=5u16 {
            let mut b = [0u8; 4];
            X86_64::apply_reloc(
                IMAGE_REL_AMD64_REL32 + extra,
                &mut b,
                0x140001000,
                0x140001100,
                0x140001000,
                1,
                0x140000000,
            )
            .unwrap();
            assert_eq!(i32::from_le_bytes(b), 0x100 - 4 - i32::from(extra));
        }

        let mut thunk = [0u8; 6];
        X86_64::write_import_thunk(&mut thunk, 0x140001000, 0x140003010);
        assert_eq!(&thunk[..2], &[0xFF, 0x25]);
        assert_eq!(i32::from_le_bytes(thunk[2..6].try_into().unwrap()), 0x200A);
    }
}
