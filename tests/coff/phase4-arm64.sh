#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
lld_link_real=$(command -v lld-link || true)
mc_bin=$(command -v llvm-mc || true)
readobj=$(command -v llvm-readobj || true)
objdump=$(command -v llvm-objdump || true)

[ -n "$clang_bin" ] || skip
[ -n "$lld_link_real" ] || skip
[ -n "$mc_bin" ] || skip
[ -n "$readobj" ] || skip
[ -n "$objdump" ] || skip

# 1. ARM64 DLL, implib, GNU -m arm64pe, and /MACHINE:ARM64
cat <<'EOF' > "$t/arm64_dll.c"
__declspec(dllexport) int g_arm64_data = 77;
int arm64_mul(int a, int b) {
  return a * b;
}
EOF

"$clang_bin" --target=aarch64-pc-windows-msvc -O2 -c "$t/arm64_dll.c" -o "$t/arm64_dll.obj"
"$LLD_LINK_MOLD" /nologo /machine:arm64 /dll /noentry \
  /export:arm64_mul /export:g_arm64_data,DATA \
  "$t/arm64_dll.obj" "/out:$t/arm64_dll.dll" "/implib:$t/arm64_dll.lib"

"$readobj" --file-headers --coff-exports --coff-basereloc "$t/arm64_dll.dll" > "$t/arm64_dll.ro"
grep -q "Machine: IMAGE_FILE_MACHINE_ARM64" "$t/arm64_dll.ro"
grep -q "Magic: 0x20B" "$t/arm64_dll.ro"
grep -q "ImageBase: 0x180000000" "$t/arm64_dll.ro"
grep -q "Name: arm64_mul" "$t/arm64_dll.ro"
grep -q "Name: g_arm64_data" "$t/arm64_dll.ro"

# GNU -m arm64pe driver check
"$MOLD" -m arm64pe -shared --no-entry --export-all-symbols "$t/arm64_dll.obj" -o "$t/arm64_dll_gnu.dll"
"$readobj" --file-headers --coff-exports "$t/arm64_dll_gnu.dll" > "$t/arm64_dll_gnu.ro"
grep -q "Machine: IMAGE_FILE_MACHINE_ARM64" "$t/arm64_dll_gnu.ro"
grep -q "Magic: 0x20B" "$t/arm64_dll_gnu.ro"

# 2. ARM64 relocations (PAGEBASE_REL21, PAGEOFFSET_12A/12L, BRANCH26, BRANCH19, BRANCH14,
#    ADDR32NB, ADDR64, REL32, SECREL, SECTION), import thunk, delay-load thunk, and .pdata sorting
cat <<'EOF' > "$t/arm64_app.s"
  .text
  .p2align 2
  .globl _low_func
_low_func:
  mov w0, #12
  ret
_low_func_end:

  .globl mainCRTStartup
mainCRTStartup:
  stp x29, x30, [sp, #-16]!
  // Direct call via import thunk + delayload
  bl arm64_mul
  // BRANCH19 conditional branch
  cbnz w0, .Lnz
  // BRANCH14 test-and-branch
  tbz x0, #0, .Lnz
.Lnz:
  // PAGEBASE_REL21 + PAGEOFFSET_12A + PAGEOFFSET_12L
  adrp x1, .Ldata_val
  add x2, x1, :lo12:.Ldata_val
  adrp x3, __imp_g_arm64_data
  ldr x3, [x3, :lo12:__imp_g_arm64_data]
  // REL32 PC-relative word
  adr x4, _low_func
  bl _low_func
  ldp x29, x30, [sp], #16
  ret
_main_end:

  .section .rdata,"dr"
  .p2align 3
.Ldata_val:
  .quad mainCRTStartup
.Lrel32_ref:
  .word _low_func - .
.Lrva_ref:
  .rva _low_func
.Lsecrel_ref:
  .secrel32 _low_func
  .secidx _low_func

  // Intentionally emit unsorted 8-byte ARM64 .pdata entries (main before _low_func)
  .section .pdata,"dr"
  .p2align 2
  .rva mainCRTStartup
  .word 0x00000011
  .rva _low_func
  .word 0x00000022
EOF

"$mc_bin" -filetype=obj -triple=aarch64-pc-windows-msvc "$t/arm64_app.s" -o "$t/arm64_app.obj"

# Omit /MACHINE to test ARM64 COFF auto-detection
"$LLD_LINK_MOLD" /nologo /subsystem:console "$t/arm64_app.obj" "$t/arm64_dll.lib" "/out:$t/arm64_app.exe"
"$lld_link_real" /nologo /subsystem:console "$t/arm64_app.obj" "$t/arm64_dll.lib" "/out:$t/arm64_app_lld.exe"

"$readobj" --file-headers --coff-basereloc --unwind "$t/arm64_app.exe" > "$t/arm64_app.ro"
"$readobj" --file-headers --coff-basereloc --unwind "$t/arm64_app_lld.exe" > "$t/arm64_app_lld.ro"

grep -q "Machine: IMAGE_FILE_MACHINE_ARM64" "$t/arm64_app.ro"
grep -q "Type: DIR64" "$t/arm64_app.ro"

# Verify 8-byte .pdata entries were sorted ascending by StartAddress
mold_starts=$(awk '/StartAddress:/{print $2}' "$t/arm64_app.ro")
lld_starts=$(awk '/StartAddress:/{print $2}' "$t/arm64_app_lld.ro")
[ "$mold_starts" = "$lld_starts" ]

# Verify ARM64 import thunk uses adrp x16; ldr x16, [x16, ...]; br x16
"$objdump" -d --triple=aarch64-pc-windows-msvc "$t/arm64_app.exe" > "$t/arm64_app.dis"
grep -qE "adrp\s+x16" "$t/arm64_app.dis"
grep -qE "ldr\s+x16, \[x16" "$t/arm64_app.dis"
grep -qE "br\s+x16" "$t/arm64_app.dis"

# Also link with /DELAYLOAD:arm64_dll.dll (96-byte __tailMerge stub + 12-byte delay thunk)
cat <<'EOF' > "$t/delay64_helper.s"
  .text
  .p2align 2
  .globl mainCRTStartup
mainCRTStartup:
  stp x29, x30, [sp, #-16]!
  bl arm64_mul
  ldp x29, x30, [sp], #16
  ret

  .globl __delayLoadHelper2
__delayLoadHelper2:
  mov x0, xzr
  ret
EOF
"$mc_bin" -filetype=obj -triple=aarch64-pc-windows-msvc "$t/delay64_helper.s" -o "$t/delay64_helper.obj"
"$LLD_LINK_MOLD" /nologo /machine:arm64 /subsystem:console /delayload:arm64_dll.dll \
  "$t/delay64_helper.obj" "$t/arm64_dll.lib" "/out:$t/arm64_delay.exe"
"$readobj" --file-headers --coff-imports "$t/arm64_delay.exe" > "$t/arm64_delay.ro"
grep -q "DelayImport" "$t/arm64_delay.ro" || grep -q "DelayLoad" "$t/arm64_delay.ro"

# 3. >128 MiB .text ARM64 range-extension thunk test (forward and backward BRANCH26)
cat <<'EOF' > "$t/far_caller.s"
  .text
  .p2align 2
  .globl mainCRTStartup
mainCRTStartup:
  stp x29, x30, [sp, #-16]!
  bl far_callee
  ldp x29, x30, [sp], #16
  ret

  .globl far_back_target
far_back_target:
  mov w0, #99
  ret
EOF

cat <<'EOF' > "$t/far_spacer.s"
  .text
  .space 0x8000100
EOF

cat <<'EOF' > "$t/far_callee.s"
  .text
  .p2align 2
  .globl far_callee
far_callee:
  stp x29, x30, [sp, #-16]!
  bl far_back_target
  ldp x29, x30, [sp], #16
  ret
EOF

"$mc_bin" -filetype=obj -triple=aarch64-pc-windows-msvc "$t/far_caller.s" -o "$t/far_caller.obj"
"$mc_bin" -filetype=obj -triple=aarch64-pc-windows-msvc "$t/far_spacer.s" -o "$t/far_spacer.obj"
"$mc_bin" -filetype=obj -triple=aarch64-pc-windows-msvc "$t/far_callee.s" -o "$t/far_callee.obj"

"$LLD_LINK_MOLD" /nologo /subsystem:console "$t/far_caller.obj" "$t/far_spacer.obj" "$t/far_callee.obj" "/out:$t/far_mold.exe"
"$lld_link_real" /nologo /subsystem:console "$t/far_caller.obj" "$t/far_spacer.obj" "$t/far_callee.obj" "/out:$t/far_lld.exe"

"$readobj" --file-headers "$t/far_mold.exe" > "$t/far_mold.ro"
grep -q "Machine: IMAGE_FILE_MACHINE_ARM64" "$t/far_mold.ro"

"$objdump" -d --triple=aarch64-pc-windows-msvc \
  --start-address=0x140001000 --stop-address=0x140001080 "$t/far_mold.exe" > "$t/far_head.dis"
# Thunk island placed immediately after far_caller uses adrp x16 + add x16 + br x16
grep -qE "adrp\s+x16" "$t/far_head.dis"
grep -qE "add\s+x16, x16" "$t/far_head.dis"
grep -qE "br\s+x16" "$t/far_head.dis"

# Tail thunk island near far_callee also uses adrp x16 + add x16 + br x16
"$objdump" -d --triple=aarch64-pc-windows-msvc \
  --start-address=0x148001100 --stop-address=0x148001180 "$t/far_mold.exe" > "$t/far_tail.dis"
grep -qE "adrp\s+x16" "$t/far_tail.dis"
grep -qE "add\s+x16, x16" "$t/far_tail.dis"
grep -qE "br\s+x16" "$t/far_tail.dis"
