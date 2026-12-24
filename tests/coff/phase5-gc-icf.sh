#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
clangxx_bin=$(command -v clang++ || true)
lld_link_real=$(command -v lld-link || true)
dlltool_bin=$(command -v llvm-dlltool || true)
readobj=$(command -v llvm-readobj || true)
objdump=$(command -v llvm-objdump || true)

[ -n "$clang_bin" ] || skip
[ -n "$lld_link_real" ] || skip
[ -n "$dlltool_bin" ] || skip
[ -n "$readobj" ] || skip

# Helper DLL whose import is only called by dead_func()
cat <<'EOF' > "$t/unused.def"
LIBRARY UNUSED_ONLY.dll
EXPORTS
  unused_dll_fn
EOF
"$dlltool_bin" -m i386:x86-64 -d "$t/unused.def" -l "$t/unused.lib"

cat <<'EOF' > "$t/k32.def"
LIBRARY KERNEL32.dll
EXPORTS
  ExitProcess
EOF
"$dlltool_bin" -m i386:x86-64 -d "$t/k32.def" -l "$t/k32.lib"

# 1. /OPT:REF vs /OPT:NOREF + /INCLUDE: + Safe ICF + comparison with lld-link
cat <<'EOF' > "$t/gc_icf.c"
#include <stdint.h>

extern void ExitProcess(uint32_t code);
extern int unused_dll_fn(int x);

__attribute__((noinline)) int dead_func(int x) {
  return unused_dll_fn(x) + 1234567;
}

__attribute__((noinline)) int included_func(int x) {
  return x * 17 + 9;
}

// Address-taken identical functions: MUST NOT fold under Safe ICF!
__attribute__((noinline)) int addr_fn_a(int x) {
  return x * 3 + 7;
}
__attribute__((noinline)) int addr_fn_b(int x) {
  return x * 3 + 7;
}

// Non-address-taken identical leaf/call functions: MUST fold under Safe ICF!
__attribute__((noinline)) int helper_1(int x) {
  return x * 11 + 5;
}
__attribute__((noinline)) int helper_2(int x) {
  return x * 11 + 5;
}
__attribute__((noinline)) int helper_3(int x) {
  return x * 11 + 5;
}
__attribute__((noinline)) int helper_4(int x) {
  return x * 11 + 5;
}

typedef int (*fn_t)(int);
static volatile fn_t g_p1 = addr_fn_a;
static volatile fn_t g_p2 = addr_fn_b;

int mainCRTStartup(void) {
  int r = helper_1(2) + helper_2(3) + helper_3(4) + helper_4(5);
  int expected = (2*11+5) + (3*11+5) + (4*11+5) + (5*11+5);
  if (r != expected) {
    ExitProcess(10);
  }
  fn_t p1 = g_p1;
  fn_t p2 = g_p2;
  if (p1 == p2) {
    ExitProcess(11);
  }
  if (p1(10) != 37 || p2(10) != 37) {
    ExitProcess(12);
  }
  ExitProcess(0);
  return 0;
}
EOF

"$clang_bin" --target=x86_64-pc-windows-msvc -O2 -ffunction-sections -fdata-sections \
  -fno-stack-protector -ffreestanding -c "$t/gc_icf.c" -o "$t/gc_icf.obj"

# A) /OPT:NOREF preserves dead_func + unused_only.dll import
"$LLD_LINK_MOLD" /nologo /subsystem:console /opt:noref /opt:noicf \
  "$t/gc_icf.obj" "$t/unused.lib" "$t/k32.lib" "/out:$t/noref.exe"
"$readobj" --sections --coff-imports "$t/noref.exe" > "$t/noref.ro"
grep -q "UNUSED_ONLY.dll" "$t/noref.ro"

# B) /OPT:REF /OPT:NOICF drops dead_func & UNUSED_ONLY.dll import
"$LLD_LINK_MOLD" /nologo /subsystem:console /opt:ref /opt:noicf \
  "$t/gc_icf.obj" "$t/unused.lib" "$t/k32.lib" "/out:$t/ref_noicf.exe"
"$t/ref_noicf.exe"
"$readobj" --sections --coff-imports "$t/ref_noicf.exe" > "$t/ref_noicf.ro"
not grep -q "UNUSED_ONLY.dll" "$t/ref_noicf.ro"

# C) /OPT:REF /OPT:ICF=safe (Safe ICF) folds helper_1..4, preserves addr_fn_a != addr_fn_b
"$LLD_LINK_MOLD" /nologo /subsystem:console /opt:ref,icf=safe \
  "$t/gc_icf.obj" "$t/unused.lib" "$t/k32.lib" "/out:$t/ref_icf.exe"
"$t/ref_icf.exe"

"$lld_link_real" /nologo /subsystem:console /opt:ref,icf \
  "$t/gc_icf.obj" "$t/unused.lib" "$t/k32.lib" "/out:$t/ref_icf_lld.exe"

text_vsize() {
  "$readobj" --sections "$1" | awk '/Name: \.text/{f=1; next} f && /VirtualSize:/{print $2; exit}'
}

sz_noref=$(($(text_vsize "$t/noref.exe")))
sz_ref=$(($(text_vsize "$t/ref_noicf.exe")))
sz_icf=$(($(text_vsize "$t/ref_icf.exe")))
sz_lld=$(($(text_vsize "$t/ref_icf_lld.exe")))

# GC must reduce .text vs NOREF, and Safe ICF must reduce .text vs NOICF, matching lld-link scale
[ "$sz_ref" -lt "$sz_noref" ]
[ "$sz_icf" -lt "$sz_ref" ]
[ "$sz_icf" -le $((sz_lld + 32)) ]

# D) /OPT:ICF=all folds addr_fn_a & addr_fn_b too (smaller than safe ICF)
"$LLD_LINK_MOLD" /nologo /subsystem:console /opt:ref,icf=all \
  "$t/gc_icf.obj" "$t/unused.lib" "$t/k32.lib" "/out:$t/ref_icf_all.exe"
sz_icf_all=$(($(text_vsize "$t/ref_icf_all.exe")))
[ "$sz_icf_all" -le "$sz_icf" ]

# E) /INCLUDE:included_func keeps unreferenced COMDAT alive under /OPT:REF
"$LLD_LINK_MOLD" /nologo /subsystem:console /opt:ref /opt:noicf /include:included_func \
  "$t/gc_icf.obj" "$t/unused.lib" "$t/k32.lib" "/out:$t/ref_inc.exe"
sz_inc=$(($(text_vsize "$t/ref_inc.exe")))
[ "$sz_inc" -gt "$sz_ref" ]

# 2. C++ exceptions + pointer comparison + MinGW --gc-sections --icf=safe
if [ -n "$clangxx_bin" ]; then
  cat <<'EOF' > "$t/eh_icf.cpp"
#include <stdexcept>
#include <cstdio>

__attribute__((noinline)) int identical_no_throw_1(int x) { return x + 42; }
__attribute__((noinline)) int identical_no_throw_2(int x) { return x + 42; }

__attribute__((noinline)) int throw_val(int v) {
  if (v < 0) throw std::runtime_error("neg");
  return v + 100;
}

__attribute__((noinline)) int ptr_target_a(int x) { return x ^ 0x55; }
__attribute__((noinline)) int ptr_target_b(int x) { return x ^ 0x55; }

__attribute__((noinline)) int unused_dead(int x) { return x * 99991; }

int main() {
  int (*volatile pa)(int) = ptr_target_a;
  int (*volatile pb)(int) = ptr_target_b;
  if (pa == pb) {
    return 20;
  }
  int sum = identical_no_throw_1(1) + identical_no_throw_2(2) + pa(3) + pb(4);
  int caught = 0;
  try {
    throw_val(-1);
  } catch (const std::runtime_error& e) {
    caught = (e.what()[0] == 'n') ? 1 : 0;
  }
  if (!caught) {
    return 21;
  }
  std::printf("eh-icf:%d:%d\n", sum, caught);
  return 0;
}
EOF

  "$clangxx_bin" -O2 -ffunction-sections -fdata-sections -c "$t/eh_icf.cpp" -o "$t/eh_icf.o"
  "$clangxx_bin" -fuse-ld="$MOLD" -Wl,--gc-sections,--icf=safe "$t/eh_icf.o" -o "$t/eh_icf.exe"
  "$t/eh_icf.exe" | grep -q '^eh-icf:'
fi
