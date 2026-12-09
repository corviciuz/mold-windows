#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
clangxx_bin=$(command -v clang++ || true)
pdbutil=$(command -v llvm-pdbutil || true)
readobj=$(command -v llvm-readobj || true)
symbolizer=$(command -v llvm-symbolizer || true)
rustc_bin=$(command -v rustc || true)

[ -n "$clang_bin" ] || skip
[ -n "$clangxx_bin" ] || skip
[ -n "$pdbutil" ] || skip
[ -n "$readobj" ] || skip
[ -n "$symbolizer" ] || skip

to_win() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    echo "$1"
  fi
}

win_t=$(to_win "$t")

# -----------------------------------------------------------------------------
# 1. Multi-TU C++ with CodeView GHash, structs, methods, locals, lines,
#    inline COMDATs, /OPT:REF,ICF dead stripping, /PDBALTPATH:%_PDB%, /PDBSTRIPPED:
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/common.h"
struct Point {
  int x;
  int y;
  int norm2() const { return x * x + y * y; }
};
template <typename T>
inline T dup_add(T a, T b) {
  return a + b;
}
EOF

cat <<'EOF' > "$t/pdb_a.cpp"
#include "common.h"
int g_scale = 3;
int calc_dot(Point p, int factor) {
  int acc = dup_add(p.x, p.y) + p.norm2();
  return acc * factor * g_scale;
}
int dead_unused(int z) {
  int dead_local = z * 11;
  return dead_local + 7;
}
EOF

cat <<'EOF' > "$t/pdb_b.cpp"
#include "common.h"
int calc_dot(Point p, int factor);
int main() {
  Point pt{3, 4};
  int val = calc_dot(pt, 2) + dup_add(1, 2);
  // (3+4 + 9+16) * 2 * 3 + 3 = 32 * 6 + 3 = 195
  return val == 195 ? 0 : 1;
}
EOF

"$clangxx_bin" -target x86_64-pc-windows-msvc -g -gcodeview -gcodeview-ghash -ffunction-sections -O0 -c "$t/pdb_a.cpp" -o "$t/pdb_a.obj"
"$clangxx_bin" -target x86_64-pc-windows-msvc -g -gcodeview -gcodeview-ghash -ffunction-sections -O0 -c "$t/pdb_b.cpp" -o "$t/pdb_b.obj"

"$LLD_LINK_MOLD" /nologo /machine:x64 /debug:ghash /opt:ref,icf \
  "/pdb:$win_t/app.pdb" \
  "/pdbaltpath:%_PDB%" \
  "/pdbstripped:$win_t/app.stripped.pdb" \
  /entry:main /subsystem:console \
  "/out:$win_t/app.exe" \
  "$win_t/pdb_a.obj" "$win_t/pdb_b.obj"

"$t/app.exe"

# Check PE RSDS Debug Directory
"$readobj" --coff-debug-directory "$t/app.exe" > "$t/debug_dir.txt"
grep -q "Type: CodeView" "$t/debug_dir.txt"
grep -q "PDBFileName: app\.pdb" "$t/debug_dir.txt"

# Full PDB dump & TPI/IPI hash validation
"$pdbutil" dump --all "$t/app.pdb" > "$t/pdb_all.txt"
! grep -q "our hash =" "$t/pdb_all.txt"
grep -q "Has Debug Info: true" "$t/pdb_all.txt"
grep -q "Has Types: true" "$t/pdb_all.txt"
grep -q "Has Globals: true" "$t/pdb_all.txt"
grep -q "Has Publics: true" "$t/pdb_all.txt"
grep -q "Is stripped: false" "$t/pdb_all.txt"
grep -q "calc_dot" "$t/pdb_all.txt"
grep -q "Point" "$t/pdb_all.txt"
grep -q "g_scale" "$t/pdb_all.txt"
grep -q "pdb_a\.cpp" "$t/pdb_all.txt"
grep -q "pdb_b\.cpp" "$t/pdb_all.txt"
! grep -q "S_GPROC32 .*dead_unused" "$t/pdb_all.txt"

# Stripped PDB check
"$pdbutil" dump --summary --publics "$t/app.stripped.pdb" > "$t/pdb_stripped.txt"
grep -q "Is stripped: true" "$t/pdb_stripped.txt"
grep -q "Has Publics: true" "$t/pdb_stripped.txt"
grep -q "main" "$t/pdb_stripped.txt"
grep -q "calc_dot" "$t/pdb_stripped.txt"

# -----------------------------------------------------------------------------
# 2. Native Windows dbghelp.dll + llvm-symbolizer verification
#    (symbol lookup, source lines, locals, and struct member layout)
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/dbg_verify.c"
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <string.h>

static DWORD g_point_type = 0;
static int g_found_locals = 0;

static BOOL CALLBACK enum_locals(PSYMBOL_INFO pSym, ULONG size, PVOID ctx) {
  (void)size; (void)ctx;
  if (strcmp(pSym->Name, "p") == 0) {
    g_found_locals++;
    g_point_type = pSym->TypeIndex;
  } else if (strcmp(pSym->Name, "factor") == 0 || strcmp(pSym->Name, "acc") == 0) {
    g_found_locals++;
  }
  return TRUE;
}

int main(int argc, char **argv) {
  if (argc < 3) return 1;
  HANDLE hProc = GetCurrentProcess();
  SymSetOptions(SYMOPT_LOAD_LINES | SYMOPT_EXACT_SYMBOLS);
  if (!SymInitialize(hProc, argv[2], FALSE)) return 2;
  DWORD64 base = SymLoadModuleEx(hProc, NULL, argv[1], NULL, 0x140000000ULL, 0, NULL, 0);
  if (!base) return 3;

  char buf[sizeof(SYMBOL_INFO) + 256];
  PSYMBOL_INFO sym = (PSYMBOL_INFO)buf;
  sym->SizeOfStruct = sizeof(SYMBOL_INFO);
  sym->MaxNameLen = 255;

  if (!SymFromName(hProc, "calc_dot", sym)) return 4;
  printf("CALC_ADDR=0x%llx\n", (unsigned long long)sym->Address);

  IMAGEHLP_LINE64 line = { sizeof(IMAGEHLP_LINE64) };
  DWORD disp = 0;
  if (!SymGetLineFromAddr64(hProc, sym->Address, &disp, &line)) return 5;
  printf("CALC_LINE=%lu:%s\n", (unsigned long)line.LineNumber, line.FileName);

  IMAGEHLP_STACK_FRAME sf = {0};
  sf.InstructionOffset = sym->Address + 16;
  SymSetContext(hProc, &sf, NULL);
  SymEnumSymbols(hProc, 0, NULL, enum_locals, NULL);
  if (g_found_locals < 3 || !g_point_type) return 6;

  DWORD cnt = 0;
  ULONG64 struct_sz = 0;
  SymGetTypeInfo(hProc, base, g_point_type, TI_GET_CHILDRENCOUNT, &cnt);
  SymGetTypeInfo(hProc, base, g_point_type, TI_GET_LENGTH, &struct_sz);
  if (cnt < 3 || struct_sz != 8) return 7;

  TI_FINDCHILDREN_PARAMS *fc = (TI_FINDCHILDREN_PARAMS*)calloc(
      1, sizeof(TI_FINDCHILDREN_PARAMS) + cnt * sizeof(ULONG));
  fc->Count = cnt;
  SymGetTypeInfo(hProc, base, g_point_type, TI_FINDCHILDREN, fc);
  int found_xy = 0;
  for (DWORD i = 0; i < cnt; ++i) {
    WCHAR *wname = NULL;
    SymGetTypeInfo(hProc, base, fc->ChildId[i], TI_GET_SYMNAME, &wname);
    if (wname) {
      if (wcscmp(wname, L"x") == 0 || wcscmp(wname, L"y") == 0) found_xy++;
      LocalFree(wname);
    }
  }
  if (found_xy != 2) return 8;

  if (!SymFromName(hProc, "g_scale", sym)) return 9;
  return 0;
}
EOF

"$clang_bin" "$t/dbg_verify.c" -ldbghelp -o "$t/dbg_verify.exe"
"$t/dbg_verify.exe" "$win_t/app.exe" "$win_t" > "$t/dbg_out.txt"
cat "$t/dbg_out.txt"
calc_addr=$(sed -n 's/^CALC_ADDR=\(0x[0-9a-fA-F]*\).*/\1/p' "$t/dbg_out.txt" | tr -d '\r')
"$symbolizer" --obj="$t/app.exe" "$calc_addr" > "$t/sym_out.txt"
grep -q "calc_dot" "$t/sym_out.txt"
grep -q "pdb_a\.cpp" "$t/sym_out.txt"

# -----------------------------------------------------------------------------
# 3. Deterministic /BREPRO PDB generation
# -----------------------------------------------------------------------------
"$LLD_LINK_MOLD" /nologo /machine:x64 /debug /brepro \
  "/pdb:$win_t/repro.pdb" /entry:main /subsystem:console \
  "/out:$win_t/repro.exe" "$win_t/pdb_a.obj" "$win_t/pdb_b.obj"
cp "$t/repro.pdb" "$t/repro1.pdb"
sleep 1
"$LLD_LINK_MOLD" /nologo /machine:x64 /debug /brepro \
  "/pdb:$win_t/repro.pdb" /entry:main /subsystem:console \
  "/out:$win_t/repro.exe" "$win_t/pdb_a.obj" "$win_t/pdb_b.obj"
cmp -s "$t/repro1.pdb" "$t/repro.pdb"

# -----------------------------------------------------------------------------
# 4. MinGW driver (`-fuse-ld=mold -Wl,--pdb=...`)
# -----------------------------------------------------------------------------
"$clangxx_bin" -g -gcodeview -fuse-ld="$MOLD" "-Wl,--pdb=$win_t/mingw_app.pdb" \
  "$t/pdb_a.cpp" "$t/pdb_b.cpp" -o "$t/mingw_app.exe"
"$t/mingw_app.exe"
"$readobj" --coff-debug-directory "$t/mingw_app.exe" | grep -q "Type: CodeView"
"$pdbutil" dump --summary --publics --globals "$t/mingw_app.pdb" | grep -q "calc_dot"

# -----------------------------------------------------------------------------
# 5. Rust (`rustc --edition 2024 -C debuginfo=2`) CodeView PDB integration
# -----------------------------------------------------------------------------
if [ -n "$rustc_bin" ]; then
  cat <<'EOF' > "$t/rs_mod.rs"
#![feature(no_core, lang_items)]
#![no_core]
#[lang = "pointee_sized"] pub trait PointeeSized {}
#[lang = "meta_sized"] pub trait MetaSized: PointeeSized {}
#[lang = "sized"] pub trait Sized: MetaSized {}
#[lang = "copy"] pub trait Copy {}
#[repr(C)]
pub struct RustPair { pub a: i32, pub b: i32 }
#[unsafe(no_mangle)]
pub extern "C" fn rust_sum(p: RustPair) -> i32 {
    let local_val = p.a;
    match local_val { 0 => p.b, _ => 0 }
}
#[unsafe(no_mangle)]
pub extern "C" fn main() -> i32 {
    let p = RustPair { a: 0, b: 0 };
    rust_sum(p)
}
EOF
  "$rustc_bin" --target x86_64-pc-windows-msvc --edition 2024 --crate-type lib \
    -C debuginfo=2 -C opt-level=0 --emit=obj "$t/rs_mod.rs" -o "$t/rs_mod.obj"
  "$LLD_LINK_MOLD" /nologo /machine:x64 /debug "/pdb:$win_t/rs_app.pdb" \
    /entry:main /subsystem:console "/out:$win_t/rs_app.exe" "$win_t/rs_mod.obj"
  "$t/rs_app.exe"
  "$pdbutil" dump --all "$t/rs_app.pdb" > "$t/rs_pdb.txt"
  grep -q "rust_sum" "$t/rs_pdb.txt"
  grep -q "RustPair" "$t/rs_pdb.txt"
  grep -q "rs_mod\.rs" "$t/rs_pdb.txt"
  ! grep -q "our hash =" "$t/rs_pdb.txt"
fi
