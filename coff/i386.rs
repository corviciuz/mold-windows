//! x86-32 (i386 / PE32) target for PE/COFF.

use mold_common::endian::{
    read_il32, read_ul32, write_il32, write_ul16, write_ul32,
};

use crate::arch::Target;
use crate::pe::*;

#[derive(Clone, Copy, Default)]
pub struct I386;

impl Target for I386 {
    const NAME: &'static str = "i386";
    const MACHINE: u16 = IMAGE_FILE_MACHINE_I386;
    const IS_64: bool = false;
    const PAGE_SIZE: u64 = 4096;
    const DEFAULT_IMAGE_BASE: u64 = 0x0040_0000;
    const DEFAULT_DLL_IMAGE_BASE: u64 = 0x1000_0000;
    const IMPORT_THUNK_SIZE: u32 = 6;
    const IMPORT_THUNK_RELOC_OFFSET: Option<u32> = Some(2);
    const PDATA_ENTRY_SIZE: usize = 0;
    const DELAY_THUNK_SIZE: u32 = 10;
    const DELAY_TAIL_MERGE_SIZE: u32 = 17;
    const RANGE_THUNK_SIZE: u32 = 0;

    fn reloc_width(reloc_type: u16) -> usize {
        match reloc_type {
            IMAGE_REL_I386_SECTION => 2,
            IMAGE_REL_I386_ABSOLUTE => 0,
            _ => 4,
        }
    }

    fn base_reloc_type(reloc_type: u16) -> Option<u16> {
        match reloc_type {
            IMAGE_REL_I386_DIR32 => Some(IMAGE_REL_BASED_HIGHLOW),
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
            IMAGE_REL_I386_ABSOLUTE => {}
            IMAGE_REL_I386_DIR32 => {
                let addend = read_ul32(loc);
                write_ul32(loc, (s_va as u32).wrapping_add(addend));
            }
            IMAGE_REL_I386_DIR32NB => {
                let addend = read_il32(loc) as i64;
                let rva = (s_va.wrapping_sub(image_base) as i64).wrapping_add(addend);
                write_il32(loc, rva as i32);
            }
            IMAGE_REL_I386_REL32 => {
                let addend = read_il32(loc) as i64;
                let disp = (s_va as i64)
                    .wrapping_add(addend)
                    .wrapping_sub((p_va + 4) as i64);
                write_il32(loc, disp as i32);
            }
            IMAGE_REL_I386_SECTION => {
                write_ul16(loc, s_sec_idx);
            }
            IMAGE_REL_I386_SECREL => {
                let addend = read_ul32(loc);
                write_ul32(loc, (s_va.wrapping_sub(s_sec_va) as u32).wrapping_add(addend));
            }
            _ => return Err(format!("unsupported i386 relocation type: 0x{reloc_type:04x}")),
        }
        Ok(())
    }

    fn write_import_thunk(buf: &mut [u8], _thunk_va: u64, iat_va: u64) {
        // jmp dword ptr [iat_va]
        buf[0] = 0xFF;
        buf[1] = 0x25;
        write_ul32(&mut buf[2..6], iat_va as u32);
    }

    fn write_delay_thunk(buf: &mut [u8], thunk_va: u64, iat_va: u64, tail_merge_va: u64) {
        // mov eax, imm32 (iat_va)
        buf[0] = 0xB8;
        write_ul32(&mut buf[1..5], iat_va as u32);
        // jmp rel32
        buf[5] = 0xE9;
        let disp = (tail_merge_va as i64).wrapping_sub((thunk_va + 10) as i64) as i32;
        write_il32(&mut buf[6..10], disp);
    }

    fn write_delay_tail_merge(buf: &mut [u8], stub_va: u64, desc_va: u64, helper_va: u64) {
        buf[0] = 0x51; // push ecx
        buf[1] = 0x52; // push edx
        buf[2] = 0x50; // push eax (&DelayIAT[k])
        buf[3] = 0x68; // push imm32 (&ImgDelayDescr)
        write_ul32(&mut buf[4..8], desc_va as u32);
        buf[8] = 0xE8; // call __delayLoadHelper2 (__stdcall pops 2 args)
        let call_disp = (helper_va as i64).wrapping_sub((stub_va + 13) as i64) as i32;
        write_il32(&mut buf[9..13], call_disp);
        buf[13] = 0x5A; // pop edx
        buf[14] = 0x59; // pop ecx
        buf[15] = 0xFF; // jmp eax
        buf[16] = 0xE0;
    }

    fn delay_thunk_relocs(_thunk_rva: u32) -> &'static [u32] {
        &[1]
    }

    fn delay_tail_merge_relocs(_stub_rva: u32) -> &'static [u32] {
        &[4]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_i386_relocations_and_thunk() {
        let mut buf = [0u8; 4];
        write_ul32(&mut buf, 4);
        I386::apply_reloc(IMAGE_REL_I386_DIR32, &mut buf, 0x401000, 0x403000, 0x403000, 3, 0x400000)
            .unwrap();
        assert_eq!(u32::from_le_bytes(buf), 0x403004);

        buf = [0; 4];
        I386::apply_reloc(IMAGE_REL_I386_REL32, &mut buf, 0x401010, 0x401020, 0x401000, 1, 0x400000)
            .unwrap();
        assert_eq!(i32::from_le_bytes(buf), 0x0C);

        let mut thunk = [0u8; 6];
        I386::write_import_thunk(&mut thunk, 0x40100a, 0x402030);
        assert_eq!(thunk, [0xFF, 0x25, 0x30, 0x20, 0x40, 0x00]);
    }
}
