#!/bin/bash
. "$(dirname "$0")/common.inc"

clang_bin=$(command -v clang || true)
readobj=$(command -v llvm-readobj || true)
py_bin=$(command -v python3 || command -v python || true)

[ -n "$clang_bin" ] || skip
[ -n "$readobj" ] || skip
[ -n "$py_bin" ] || skip

to_win() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    echo "$1"
  fi
}

win_t=$(to_win "$t")

# -----------------------------------------------------------------------------
# 1. Generated import library descriptors match target machine (i386 & arm64)
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/exp.c"
__declspec(dllexport) int demo_fn(int x) { return x + 1; }
EOF

if "$clang_bin" --target=i686-pc-windows-msvc -O2 -c "$win_t/exp.c" -o "$win_t/exp32.obj" 2>/dev/null; then
  "$LLD_LINK_MOLD" /nologo /dll /noentry /machine:x86 \
    "$win_t/exp32.obj" "/out:$win_t/exp32.dll" "/implib:$win_t/exp32.lib"
  "$py_bin" -c "
import struct, sys
def check_lib(path, exp_machine, exp_reloc, exp_slot):
    data = open(path, 'rb').read()
    assert data[:8] == b'!<arch>\n'
    pos = 8
    checked = 0
    while pos + 60 <= len(data):
        hdr = data[pos:pos+60]
        name = hdr[:16].rstrip()
        sz = int(hdr[48:58].strip())
        body = data[pos+60:pos+60+sz]
        pos += 60 + ((sz + 1) & ~1)
        if name in (b'/', b'//'):
            continue
        if len(body) >= 20 and body[:4] != b'\x00\x00\xff\xff':
            machine, nsec, _, _, _, _, _ = struct.unpack_from('<HHIIIHH', body, 0)
            assert machine == exp_machine, f'{hex(machine)} != {hex(exp_machine)}'
            for i in range(nsec):
                sh = body[20 + i*40:20 + (i+1)*40]
                sname = sh[:8].rstrip(b'\x00')
                vsize, _, rsize, doff, roff, _, nrel, _, _ = struct.unpack_from('<IIIIIIHHI', sh, 8)
                if sname in (b'.idata\$4', b'.idata\$5'):
                    assert rsize == exp_slot, f'{sname}: {rsize} != {exp_slot}'
                for r in range(nrel):
                    _, _, rty = struct.unpack_from('<IIH', body, roff + r*10)
                    assert rty == exp_reloc, f'reloc {rty} != {exp_reloc}'
            checked += 1
    assert checked == 3, f'expected 3 descriptor objects, got {checked}'
check_lib('$win_t/exp32.lib', 0x014c, 7, 4)
"
fi

if "$clang_bin" --target=aarch64-pc-windows-msvc -O2 -c "$win_t/exp.c" -o "$win_t/exp64a.obj" 2>/dev/null; then
  "$LLD_LINK_MOLD" /nologo /dll /noentry /machine:arm64 \
    "$win_t/exp64a.obj" "/out:$win_t/exp64a.dll" "/implib:$win_t/exp64a.lib"
  "$py_bin" -c "
import struct
def check_lib(path, exp_machine, exp_reloc, exp_slot):
    data = open(path, 'rb').read()
    assert data[:8] == b'!<arch>\n'
    pos = 8
    checked = 0
    while pos + 60 <= len(data):
        hdr = data[pos:pos+60]
        name = hdr[:16].rstrip()
        sz = int(hdr[48:58].strip())
        body = data[pos+60:pos+60+sz]
        pos += 60 + ((sz + 1) & ~1)
        if name in (b'/', b'//'):
            continue
        if len(body) >= 20 and body[:4] != b'\x00\x00\xff\xff':
            machine, nsec, _, _, _, _, _ = struct.unpack_from('<HHIIIHH', body, 0)
            assert machine == exp_machine, f'{hex(machine)} != {hex(exp_machine)}'
            for i in range(nsec):
                sh = body[20 + i*40:20 + (i+1)*40]
                sname = sh[:8].rstrip(b'\x00')
                vsize, _, rsize, doff, roff, _, nrel, _, _ = struct.unpack_from('<IIIIIIHHI', sh, 8)
                if sname in (b'.idata\$4', b'.idata\$5'):
                    assert rsize == exp_slot, f'{sname}: {rsize} != {exp_slot}'
                for r in range(nrel):
                    _, _, rty = struct.unpack_from('<IIH', body, roff + r*10)
                    assert rty == exp_reloc, f'reloc {rty} != {exp_reloc}'
            checked += 1
    assert checked == 3, f'expected 3 descriptor objects, got {checked}'
check_lib('$win_t/exp64a.lib', 0xaa64, 2, 8)
"
fi

# -----------------------------------------------------------------------------
# 2. /force:unresolved zeroes non-zero addend strictly to reloc_width
# -----------------------------------------------------------------------------
"$py_bin" -c "
import struct
# Minimal x64 COFF with .data containing 8-byte addend 0x1122334455667788 + sentinel 0xAABBCCDDEEFF0099
# and ADDR64 reloc at offset 0 pointing to undefined external 'missing_ptr', plus entry mainCRTStartup.
text = b'\x31\xc0\xc3' # xor eax, eax; ret
data = struct.pack('<QQ', 0x1122334455667788, 0xaabbccddeeff0099)
s1_off = 20 + 2 * 40
s2_off = s1_off + len(text)
rel_off = s2_off + len(data)
sym_off = rel_off + 10
strtab = b'mainCRTStartup\x00missing_ptr\x00'
buf = bytearray()
buf += struct.pack('<HHIIIHH', 0x8664, 2, 0, sym_off, 2, 0, 0)
buf += struct.pack('<8sIIIIIIHHI', b'.text\x00\x00\x00', 0, 0, len(text), s1_off, 0, 0, 0, 0, 0x60000020)
buf += struct.pack('<8sIIIIIIHHI', b'.data\x00\x00\x00', 0, 0, len(data), s2_off, rel_off, 0, 1, 0, 0xc0000040)
buf += text + data
buf += struct.pack('<IIH', 0, 1, 1) # IMAGE_REL_AMD64_ADDR64 at offset 0 -> sym 1
buf += struct.pack('<IIIhHBB', 0, 4, 0, 1, 0, 2, 0) # mainCRTStartup (sec 1)
buf += struct.pack('<IIIhHBB', 0, 4 + 15, 0, 0, 0, 2, 0) # missing_ptr (undef)
buf += struct.pack('<I', 4 + len(strtab)) + strtab
open('$win_t/fz.obj', 'wb').write(buf)
"
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /force:unresolved \
  "$win_t/fz.obj" "/out:$win_t/fz.exe" 2>/dev/null
"$py_bin" -c "
import struct
pe = open('$win_t/fz.exe', 'rb').read()
pe_off = struct.unpack_from('<I', pe, 60)[0]
nsec = struct.unpack_from('<H', pe, pe_off + 6)[0]
opt_sz = struct.unpack_from('<H', pe, pe_off + 20)[0]
sh_off = pe_off + 24 + opt_sz
found = False
for i in range(nsec):
    sh = pe[sh_off + i*40:sh_off + (i+1)*40]
    if sh[:8].rstrip(b'\x00') == b'.data':
        doff = struct.unpack_from('<I', sh, 20)[0]
        q0, q1 = struct.unpack_from('<QQ', pe, doff)
        assert q0 == 0, hex(q0)
        assert q1 == 0xaabbccddeeff0099, hex(q1)
        found = True
assert found
"
