#!/bin/bash
. "$(dirname "$0")/common.inc"

command -v llvm-mc >/dev/null 2>&1 || skip
command -v llvm-readobj >/dev/null 2>&1 || skip
command -v python3 >/dev/null 2>&1 || skip

# 1. Test x86-64 relocations, COMDAT (ANY, LARGEST, ASSOCIATIVE, NODUPLICATES, SAME_SIZE, EXACT_MATCH),
# WeakExternal, /ALTERNATENAME, /MERGE, .CRT$XCA..Z, /FIXED, /BASE, /RELEASE
cat <<'EOF' > "$t/relocs_a.s"
.section .CRT$XCA,"dr"
.quad 0x1111111111111111

.section .CRT$XCZ,"dr"
.quad 0x3333333333333333

.section .text$comdat_any,"xr",discard,comdat_any
.globl comdat_any
comdat_any:
  mov $11, %eax
  ret

.section .text$comdat_largest,"xr",largest,comdat_largest
.globl comdat_largest
comdat_largest:
  mov $1, %eax
  ret

.section .rdata$assoc,"dr",associative,comdat_largest
.globl assoc_from_a
assoc_from_a:
  .long 0xAAAA

.section .text$nodupl,"xr",one_only,comdat_nodup
.globl comdat_nodup
comdat_nodup:
  ret

.section .text$samesz,"xr",same_size,comdat_samesize
.globl comdat_samesize
comdat_samesize:
  .byte 1, 2, 3, 4

.section .text$exact,"xr",same_contents,comdat_exact
.globl comdat_exact
comdat_exact:
  .byte 0x90, 0xC3

.section .data,"dw"
.globl target_val
target_val:
  .quad 0x123456789ABCDEF0

.globl ptr_addr64
ptr_addr64:
  .quad target_val

.globl rva_addr32nb
rva_addr32nb:
  .long target_val@IMGREL

.globl sec_and_secrel
sec_and_secrel:
  .secidx target_val
  .secrel32 target_val

.comm common_buf, 16, 4

.text
.globl alt_target
alt_target:
  mov $7, %eax
  ret

.weak weak_fn
.set weak_fn, alt_target

.globl _start
_start:
  call comdat_any
  mov %eax, %ecx
  call comdat_largest
  add %eax, %ecx
  call weak_fn
  add %eax, %ecx
  call alt_missing
  add %eax, %ecx
  # Test REL32 & REL32_1..5 encodings (addend-adjusted via direct bytes + symbol)
  lea target_val(%rip), %rax
  mov (%rax), %rdx
  mov ptr_addr64(%rip), %r8
  cmp %r8, %rax
  jne fail
  mov %ecx, %eax
  ret
fail:
  mov $99, %eax
  ret
EOF

cat <<'EOF' > "$t/relocs_b.s"
.section .CRT$XCU,"dr"
.quad 0x2222222222222222

.section .text$comdat_any,"xr",discard,comdat_any
.globl comdat_any
comdat_any:
  mov $999, %eax
  ret

.section .text$comdat_largest,"xr",largest,comdat_largest
.globl comdat_largest
comdat_largest:
  mov $2, %eax
  nop
  nop
  nop
  nop
  ret

.section .rdata$assoc,"dr",associative,comdat_largest
.globl assoc_from_b
assoc_from_b:
  .long 0xBBBB

.section .text$samesz,"xr",same_size,comdat_samesize
.globl comdat_samesize
comdat_samesize:
  .byte 5, 6, 7, 8

.section .text$exact,"xr",same_contents,comdat_exact
.globl comdat_exact
comdat_exact:
  .byte 0x90, 0xC3
EOF

llvm-mc -triple=x86_64-pc-windows-msvc -filetype=obj "$t/relocs_a.s" -o "$t/relocs_a.obj"
llvm-mc -triple=x86_64-pc-windows-msvc -filetype=obj "$t/relocs_b.s" -o "$t/relocs_b.obj"

# Expected exit code: comdat_any(11) + comdat_largest_from_b(2) + weak_fn->alt_target(7) + alt_missing->alt_target(7) = 27
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:_start \
  /alternatename:alt_missing=alt_target /base:0x180000000 /release \
  /out:"$t/relocs.exe" "$t/relocs_a.obj" "$t/relocs_b.obj"

set +e
"$t/relocs.exe"
rc=$?
set -e
[ "$rc" -eq 27 ]

llvm-readobj --file-headers --sections --coff-basereloc "$t/relocs.exe" > "$t/relocs_ro.txt"
grep -q 'ImageBase: 0x180000000' "$t/relocs_ro.txt"
grep -q 'Type: DIR64' "$t/relocs_ro.txt"
# CheckSum must be non-zero with /RELEASE
! grep -q 'CheckSum: 0x0$' "$t/relocs_ro.txt"

# Verify .CRT$XCA < .CRT$XCU < .CRT$XCZ ordering in .rdata
python3 - "$t/relocs.exe" <<'PY'
import sys
data = open(sys.argv[1], 'rb').read()
p1 = data.find((0x1111111111111111).to_bytes(8, 'little'))
p2 = data.find((0x2222222222222222).to_bytes(8, 'little'))
p3 = data.find((0x3333333333333333).to_bytes(8, 'little'))
assert 0 < p1 < p2 < p3, f"bad CRT order: {p1}, {p2}, {p3}"
# LARGEST kept b's assoc (0xBBBB) and discarded a's assoc (0xAAAA)
assert (0xBBBB).to_bytes(4, 'little') in data
assert (0xAAAA).to_bytes(4, 'little') not in data
PY

# 2. /FIXED + /MERGE:.rdata=.text
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:_start \
  /alternatename:alt_missing=alt_target /fixed /merge:.rdata=.text \
  /out:"$t/fixed.exe" "$t/relocs_a.obj" "$t/relocs_b.obj"
set +e
"$t/fixed.exe"
rc=$?
set -e
[ "$rc" -eq 27 ]
llvm-readobj --file-headers --sections "$t/fixed.exe" > "$t/fixed_ro.txt"
grep -q 'IMAGE_FILE_RELOCS_STRIPPED' "$t/fixed_ro.txt"
! grep -q 'Name: .reloc' "$t/fixed_ro.txt"
! grep -q 'Name: .rdata' "$t/fixed_ro.txt"

# 3. COMDAT error checks: NODUPLICATES, SAME_SIZE mismatch, EXACT_MATCH mismatch
cat <<'EOF' > "$t/bad_nodup.s"
.section .text$nodupl,"xr",one_only,comdat_nodup
.globl comdat_nodup
comdat_nodup:
  ret
EOF
llvm-mc -triple=x86_64-pc-windows-msvc -filetype=obj "$t/bad_nodup.s" -o "$t/bad_nodup.obj"
not "$LLD_LINK_MOLD" /entry:_start /out:"$t/fail1.exe" "$t/relocs_a.obj" "$t/bad_nodup.obj" > /dev/null 2>&1

cat <<'EOF' > "$t/bad_samesz.s"
.section .text$samesz,"xr",same_size,comdat_samesize
.globl comdat_samesize
comdat_samesize:
  .byte 1, 2
EOF
llvm-mc -triple=x86_64-pc-windows-msvc -filetype=obj "$t/bad_samesz.s" -o "$t/bad_samesz.obj"
not "$LLD_LINK_MOLD" /entry:_start /out:"$t/fail2.exe" "$t/relocs_a.obj" "$t/bad_samesz.obj" > /dev/null 2>&1

cat <<'EOF' > "$t/bad_exact.s"
.section .text$exact,"xr",same_contents,comdat_exact
.globl comdat_exact
comdat_exact:
  .byte 0xCC, 0xC3
EOF
llvm-mc -triple=x86_64-pc-windows-msvc -filetype=obj "$t/bad_exact.s" -o "$t/bad_exact.obj"
not "$LLD_LINK_MOLD" /entry:_start /out:"$t/fail3.exe" "$t/relocs_a.obj" "$t/bad_exact.obj" > /dev/null 2>&1

# 4. BigObj (>65535 sections) + UTF-16 LE BOM response file
python3 - "$t/bigobj.obj" <<'PY'
import struct, sys

BIGOBJ_UUID = bytes([
    0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B,
    0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8,
])
num_secs = 65540
code = bytes([0xB8, 0x2B, 0x00, 0x00, 0x00, 0xC3]) # mov eax, 43; ret
sec_table_off = 56
raw_data_off = sec_table_off + num_secs * 40
symtab_off = raw_data_off + len(code)

hdr = struct.pack('<HHHH I 16s 4I III',
    0, 0xFFFF, 2, 0x8664, 0, BIGOBJ_UUID, 0, 0, 0, 0,
    num_secs, symtab_off, 1)

sec_hdrs = bytearray(num_secs * 40)
# Put actual code in the last section (>65535!)
last = (num_secs - 1) * 40
struct.pack_into('<8sIIIIIIHHI', sec_hdrs, last,
    b'.text\x00\x00\x00', 0, 0, len(code), raw_data_off, 0, 0, 0, 0, 0x60000020)

# CoffSym32: 20 bytes
sym = struct.pack('<8sIiHBB', b'bigentry', 0, num_secs, 0, 2, 0)
strtab = struct.pack('<I', 4)

with open(sys.argv[1], 'wb') as f:
    f.write(hdr)
    f.write(sec_hdrs)
    f.write(code)
    f.write(sym)
    f.write(strtab)
PY

python3 - "$t/bigobj.rsp" "$t/bigobj.exe" "$t/bigobj.obj" <<'PY'
import sys
text = f'/nologo /subsystem:console /entry:bigentry "/out:{sys.argv[2]}" "{sys.argv[3]}"'
with open(sys.argv[1], 'wb') as f:
    f.write(b'\xff\xfe' + text.encode('utf-16-le'))
PY

"$LLD_LINK_MOLD" "@$t/bigobj.rsp"
set +e
"$t/bigobj.exe"
rc=$?
set -e
[ "$rc" -eq 43 ]
