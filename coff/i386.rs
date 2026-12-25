//! x86-32 (i386 / PE32) COFF relocations and import thunks.

use mold_common::endian::{read_il32, read_ul32, write_il32, write_ul16, write_ul32};

use crate::arch::{Address, Target};
use crate::coff::*;
use crate::context::Context;

#[derive(Clone, Copy)]
pub struct I386;

impl Target for I386 {
    const NAME: &'static str = "i386";
    const MACHINE: u16 = IMAGE_FILE_MACHINE_I386;
    const IS_64: bool = false;
    const SECTION_RELOCATION: u16 = IMAGE_REL_I386_SECTION;
    const IMPORT_THUNK_SIZE: u32 = 6;
    const DELAY_THUNK_SIZE: u32 = 20;
    const DELAY_STUB_SIZE: u32 = 0;
    const DELAY_UNWIND: &'static [u8] = &[];
    const RUNTIME_FUNCTION_SIZE: usize = 0;
    const CV_MACHINE: u16 = CV_CFL_80686;
    const PADDING: u8 = 0xcc;

    fn write_import_thunk(buf: &mut [u8], _thunk_rva: u32, iat_rva: u32) {
        buf[..2].copy_from_slice(&[0xff, 0x25]);
        write_ul32(&mut buf[2..], iat_rva);
    }

    fn write_import_thunk_full(buf: &mut [u8], _thunk_rva: u32, iat_rva: u32, image_base: u64) {
        // jmp dword ptr [image_base + iat_rva]
        buf[..2].copy_from_slice(&[0xff, 0x25]);
        write_ul32(&mut buf[2..], (image_base as u32).wrapping_add(iat_rva));
    }

    fn write_delay_thunk(buf: &mut [u8], rva: u32, slot: u32, tail: u32) {
        Self::write_delay_thunk_full(buf, rva, slot, tail, 0);
    }

    fn write_delay_thunk_full(buf: &mut [u8], rva: u32, slot: u32, tail: u32, image_base: u64) {
        // mov eax, imm32 (image_base + slot)
        buf[0] = 0xb8;
        write_ul32(&mut buf[1..5], (image_base as u32).wrapping_add(slot));
        // jmp rel32
        buf[5] = 0xe9;
        let disp = (tail as i64).wrapping_sub((rva + 10) as i64) as i32;
        write_il32(&mut buf[6..10], disp);
    }

    fn write_delay_tail(buf: &mut [u8], rva: u32, desc: u32, stub: u32) {
        Self::write_delay_tail_full(buf, rva, desc, stub, 0);
    }

    fn write_delay_tail_full(buf: &mut [u8], rva: u32, desc: u32, helper: u32, image_base: u64) {
        // push ecx; push edx; push eax; push imm32 (&desc); call helper; pop edx; pop ecx; jmp eax
        buf[0] = 0x51;
        buf[1] = 0x52;
        buf[2] = 0x50;
        buf[3] = 0x68;
        write_ul32(&mut buf[4..8], (image_base as u32).wrapping_add(desc));
        buf[8] = 0xe8;
        let call_disp = (helper as i64).wrapping_sub((rva + 13) as i64) as i32;
        write_il32(&mut buf[9..13], call_disp);
        buf[13] = 0x5a;
        buf[14] = 0x59;
        buf[15] = 0xff;
        buf[16] = 0xe0;
    }

    fn write_delay_stub(_buf: &mut [u8], _rva: u32, _helper: u32) {}
    fn write_delay_pdata(_buf: &mut [u8], _start: u32, _unwind: u32) {}
    fn sort_pdata(_buf: &mut [u8]) {}

    fn delay_thunk_relocs() -> &'static [u32] {
        &[1]
    }

    fn delay_tail_relocs() -> &'static [u32] {
        &[4]
    }

    fn base_reloc(ty: u16) -> Option<u16> {
        match ty {
            IMAGE_REL_I386_DIR32 => Some(IMAGE_REL_BASED_HIGHLOW),
            _ => None,
        }
    }

    fn reloc_width(ty: u16) -> Option<usize> {
        Some(match ty {
            IMAGE_REL_I386_ABSOLUTE => 0,
            IMAGE_REL_I386_SECTION => 2,
            IMAGE_REL_I386_DIR32
            | IMAGE_REL_I386_DIR32NB
            | IMAGE_REL_I386_SECREL
            | IMAGE_REL_I386_REL32 => 4,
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
            None => return Err("unsupported i386 relocation"),
        };
        if buf.len() < size {
            return Err("relocation extends past end of section");
        }
        let image_base = ctx.image_base as u32;
        let va = if target.section == 0 {
            target.rva
        } else {
            image_base.wrapping_add(target.rva)
        };
        match ty {
            IMAGE_REL_I386_DIR32 => {
                write_ul32(buf, va.wrapping_add(read_ul32(buf)));
            }
            IMAGE_REL_I386_DIR32NB => {
                let rva = va.wrapping_sub(image_base).wrapping_add(read_ul32(buf));
                write_ul32(buf, rva);
            }
            IMAGE_REL_I386_REL32 => {
                let rva = va.wrapping_sub(image_base) as i64;
                let disp = rva.wrapping_add(i64::from(read_il32(buf))).wrapping_sub(i64::from(place.rva) + 4);
                write_il32(buf, disp as i32);
            }
            IMAGE_REL_I386_SECTION => {
                if target.section == 0 {
                    if place.section != 0 {
                        return Err("unsupported SECTION relocation to absolute symbol");
                    }
                    write_ul16(buf, (ctx.output_sections.len() + 1) as u16);
                } else {
                    write_ul16(buf, target.section);
                }
            }
            IMAGE_REL_I386_SECREL => {
                write_ul32(buf, target.offset.wrapping_add(read_ul32(buf)));
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mold_common::endian::read_ul32;

    #[test]
    fn relocations_and_thunk() {
        let ctx = Context::<I386>::new(Default::default());
        let target = Address { rva: 0x3000, section: 3, offset: 0x10 };
        let place = Address { rva: 0x1010, section: 1, offset: 0x10 };

        let mut buf = 4u32.to_le_bytes();
        I386::relocate(&ctx, &mut buf, IMAGE_REL_I386_DIR32, target, place).unwrap();
        assert_eq!(read_ul32(&buf), 0x403004);

        let mut buf = [0u8; 4];
        I386::relocate(
            &ctx,
            &mut buf,
            IMAGE_REL_I386_REL32,
            Address { rva: 0x1020, section: 1, offset: 0x20 },
            place,
        )
        .unwrap();
        assert_eq!(read_il32(&buf), 0x0c);

        let mut thunk = [0u8; 6];
        I386::write_import_thunk_full(&mut thunk, 0x100a, 0x2030, 0x400000);
        assert_eq!(thunk, [0xff, 0x25, 0x30, 0x20, 0x40, 0x00]);
    }
}
