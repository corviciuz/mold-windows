#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
readobj=$(command -v llvm-readobj || true)
mc_bin=$(command -v llvm-mc || true)

[ -n "$clang_bin" ] || skip
[ -n "$readobj" ] || skip

to_win() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    echo "$1"
  fi
}

win_t=$(to_win "$t")

# -----------------------------------------------------------------------------
# 1. Weak externals + /ALTERNATENAME + fallback resolution
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/weak_fallback.c"
int fallback_fn(void) { return 42; }
int target_fn(void) { return 100; }
EOF

cat <<'EOF' > "$t/weak_main.c"
int sym_via_alt(void);
__attribute__((weak)) int weak_sym(void) { return 7; }
int weak_override_fn(void);
__attribute__((weak)) int weak_override_fn(void) { return 999; }

int main(void) {
  return (sym_via_alt() == 42 && weak_sym() == 7 && weak_override_fn() == 100) ? 0 : 1;
}
EOF

"$clang_bin" -target x86_64-pc-windows-msvc -O2 -c "$t/weak_fallback.c" -o "$t/weak_fallback.obj"
"$clang_bin" -target x86_64-pc-windows-msvc -O2 -c "$t/weak_main.c" -o "$t/weak_main.obj"
"$LLD_LINK_MOLD" /nologo /machine:x64 \
  /alternatename:sym_via_alt=fallback_fn \
  /alternatename:weak_override_fn=target_fn \
  /entry:main /subsystem:console \
  "/out:$win_t/weak.exe" "$win_t/weak_fallback.obj" "$win_t/weak_main.obj"
"$t/weak.exe"

# -----------------------------------------------------------------------------
# 2. COMDAT selections: ANY, NODUPLICATES, SAME_SIZE, LARGEST
# -----------------------------------------------------------------------------
if [ -n "$mc_bin" ]; then
  cat <<'EOF' > "$t/comdat_a.s"
  .section .text$dup_nodup,"xr",one_only,dup_nodup
  .globl dup_nodup
dup_nodup:
  movl $1, %eax
  ret

  .section .text$dup_largest,"xr",largest,dup_largest
  .globl dup_largest
dup_largest:
  movl $10, %eax
  ret
EOF

  cat <<'EOF' > "$t/comdat_b.s"
  .section .text$dup_nodup,"xr",one_only,dup_nodup
  .globl dup_nodup
dup_nodup:
  movl $2, %eax
  ret

  .section .text$dup_largest,"xr",largest,dup_largest
  .globl dup_largest
dup_largest:
  nop
  nop
  nop
  nop
  movl $22, %eax
  ret
EOF

  cat <<'EOF' > "$t/comdat_main.c"
int dup_largest(void);
int main(void) { return dup_largest() == 22 ? 0 : 1; }
EOF

  "$mc_bin" -triple=x86_64-pc-windows-msvc -filetype=obj "$t/comdat_a.s" -o "$t/comdat_a.obj"
  "$mc_bin" -triple=x86_64-pc-windows-msvc -filetype=obj "$t/comdat_b.s" -o "$t/comdat_b.obj"
  "$clang_bin" -target x86_64-pc-windows-msvc -O2 -c "$t/comdat_main.c" -o "$t/comdat_main.obj"

  # NODUPLICATES duplicate MUST fail with error (without panicking)
  not "$LLD_LINK_MOLD" /nologo /machine:x64 /entry:main /subsystem:console \
    "/out:$win_t/comdat_err.exe" "$win_t/comdat_a.obj" "$win_t/comdat_b.obj" "$win_t/comdat_main.obj" \
    2> "$t/nodup_err.txt"
  ! grep -q "panicked at" "$t/nodup_err.txt"

  # Test SAME_SIZE / LARGEST
  cat <<'EOF' > "$t/comdat_size_a.s"
  .section .text$sz,"xr",same_size,sz_sym
  .globl sz_sym
sz_sym:
  movl $5, %eax
  ret
EOF
  cat <<'EOF' > "$t/comdat_size_b.s"
  .section .text$sz,"xr",same_size,sz_sym
  .globl sz_sym
sz_sym:
  movl $1, %eax
  nop
  nop
  ret
EOF
  "$mc_bin" -triple=x86_64-pc-windows-msvc -filetype=obj "$t/comdat_size_a.s" -o "$t/comdat_size_a.obj"
  "$mc_bin" -triple=x86_64-pc-windows-msvc -filetype=obj "$t/comdat_size_b.s" -o "$t/comdat_size_b.obj"
  not "$LLD_LINK_MOLD" /nologo /machine:x64 /entry:main /subsystem:console \
    "/out:$win_t/comdat_sz.exe" "$win_t/comdat_size_a.obj" "$win_t/comdat_size_b.obj" "$win_t/comdat_main.obj" \
    2> "$t/sz_err.txt"
  ! grep -q "panicked at" "$t/sz_err.txt"
fi

# -----------------------------------------------------------------------------
# 3. /MERGE, /ALIGN, /FILEALIGN, /BASE, /FIXED
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/layout_test.c"
__attribute__((section(".myro"))) const int custom_val = 77;
int main(void) { return custom_val == 77 ? 0 : 1; }
EOF
"$clang_bin" -target x86_64-pc-windows-msvc -O2 -c "$t/layout_test.c" -o "$t/layout_test.obj"
"$LLD_LINK_MOLD" /nologo /machine:x64 /merge:.myro=.rdata \
  /align:8192 /filealign:1024 /base:0x140000000 /fixed \
  /entry:main /subsystem:console "/out:$win_t/layout.exe" "$win_t/layout_test.obj"
"$t/layout.exe"
"$readobj" --file-headers --sections "$t/layout.exe" > "$t/layout.ro"
grep -q "SectionAlignment: 8192" "$t/layout.ro"
grep -q "FileAlignment: 1024" "$t/layout.ro"
grep -q "IMAGE_FILE_RELOCS_STRIPPED" "$t/layout.ro"
! grep -q "Name: \.myro" "$t/layout.ro"

# -----------------------------------------------------------------------------
# 4. Corrupt / fuzz-crafted input resilience (fatal diagnostics, ZERO panics)
# -----------------------------------------------------------------------------
# 4a. Truncated COFF object
printf 'L\x86\x01\x00' > "$t/trunc.obj"
not "$LLD_LINK_MOLD" /nologo /machine:x64 /out:"$win_t/bad1.exe" "$win_t/trunc.obj" 2> "$t/bad1.err"
! grep -q "panicked at" "$t/bad1.err"

# 4b. COFF object with symbol table size integer overflow (`num_syms = 0x7FFFFFFF`)
python3 -c '
import struct, sys
# CoffFileHeader: machine=0x8664, nsec=0, ts=0, symtab_off=0x100, nsyms=0x7FFFFFFF, opthdr=0, chars=0
hdr = struct.pack("<HHIIIHH", 0x8664, 0, 0, 0x100, 0x7FFFFFFF, 0, 0)
open(sys.argv[1], "wb").write(hdr + b"\x00" * 64)
' "$t/ovf_sym.obj"
not "$LLD_LINK_MOLD" /nologo /machine:x64 /out:"$win_t/bad2.exe" "$win_t/ovf_sym.obj" 2> "$t/bad2.err"
! grep -q "panicked at" "$t/bad2.err"

# 4c. Truncated `.lib` archive
printf '!<arch>\n/               0           0     0     644     100       `\n\x00\x00\x00' > "$t/trunc.lib"
not "$LLD_LINK_MOLD" /nologo /machine:x64 /out:"$win_t/bad3.exe" "$win_t/layout_test.obj" "$win_t/trunc.lib" 2> "$t/bad3.err"
! grep -q "panicked at" "$t/bad3.err"

# 4d. Truncated `.res` resource file
printf '\x00\x00\x00\x00\x20\x00\x00\x00\xff\xff\x00\x00\xff\xff\x00\x00\x10\x00\x00\x00\x20\x00\x00\x00' > "$t/bad.res"
not "$LLD_LINK_MOLD" /nologo /machine:x64 /out:"$win_t/bad4.exe" "$win_t/layout_test.obj" "$win_t/bad.res" 2> "$t/bad4.err"
! grep -q "panicked at" "$t/bad4.err"

# -----------------------------------------------------------------------------
# 5. .text.startup and .text.exit ordering at the beginning of code
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/startup_order.c"
#include <stdio.h>

__attribute__((section(".text.startup.early")))
int startup_helper(void) { return 10; }

__attribute__((section(".text.exit.cleanup")))
int exit_helper(void) { return 20; }

int regular_helper(void) { return 30; }

int main(void) {
  uintptr_t s = (uintptr_t)&startup_helper;
  uintptr_t e = (uintptr_t)&exit_helper;
  uintptr_t r = (uintptr_t)&regular_helper;
  uintptr_t m = (uintptr_t)&main;
  printf("order:%d:%d:%d:%d\n", s < e, e < r, r < m || m < r, startup_helper() + exit_helper() + regular_helper());
  return (s < e && e < r && e < m) ? 0 : 1;
}
EOF
"$clang_bin" -O2 -c "$t/startup_order.c" -o "$t/startup_order.o"
"$clang_bin" -fuse-ld="$MOLD" "$t/startup_order.o" -o "$t/startup_order.exe"
"$t/startup_order.exe" | grep -q '^order:1:1:1:60$'
