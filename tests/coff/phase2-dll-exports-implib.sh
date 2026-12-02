#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
readobj=$(command -v llvm-readobj || true)
lld_link=$(command -v lld-link || true)
llvm_nm=$(command -v llvm-nm || true)

[ -n "$clang_bin" ] || skip
[ -n "$readobj" ] || skip

# Helper DLL used as a forwarder target (`foo.dll` forwards `fwd_mul=helper_p2.helper_mul`).
cat <<'EOF' > "$t/helper.c"
int helper_mul(int a, int b) { return a * b; }
EOF

cat <<'EOF' > "$t/helper.def"
LIBRARY helper_p2
EXPORTS
  helper_mul
EOF

"$clang_bin" -O2 -c "$t/helper.c" -o "$t/helper.obj"
"$LLD_LINK_MOLD" /nologo /dll /noentry "/def:$t/helper.def" "$t/helper.obj" "/out:$t/helper_p2.dll" "/implib:$t/helper_p2.lib"

# Main DLL testing:
# - `.def` exports: normal name, alias (`fn_alias=fn_a`), `@5 NONAME`, `DATA`, `PRIVATE`, forwarder
# - `.drectve` `__declspec(dllexport)` export (`drectve_add`)
# - CLI `/EXPORT:` (`cli_sub`)
# - custom DllMain entry (`DllEntry`)
cat <<'EOF' > "$t/foo.c"
int g_shared_val = 100;
int fn_a(int x) { return x + 1; }
int fn_ord(int x) { return x * 2; }
int fn_priv(void) { return 77; }
int cli_sub(int a, int b) { return a - b; }
__declspec(dllexport) int drectve_add(int a, int b) { return a + b; }
int DllEntry(void *h, unsigned reason, void *reserved) {
  (void)h; (void)reason; (void)reserved;
  return 1;
}
EOF

cat <<'EOF' > "$t/foo.def"
LIBRARY foo_p2
EXPORTS
  fn_a
  fn_alias=fn_a
  fn_ord @5 NONAME
  g_shared_val DATA
  fn_priv PRIVATE
  fwd_mul=helper_p2.helper_mul
EOF

"$clang_bin" -O2 -c "$t/foo.c" -o "$t/foo.obj"
"$LLD_LINK_MOLD" /nologo /dll "/def:$t/foo.def" /entry:DllEntry /export:cli_sub "$t/foo.obj" "/out:$t/foo_p2.dll" "/implib:$t/foo_p2.lib"

# Verify PE headers and `.edata` with llvm-readobj
"$readobj" --file-headers --coff-exports "$t/foo_p2.dll" > "$t/foo_readobj.txt"
grep -q 'IMAGE_FILE_DLL' "$t/foo_readobj.txt"
grep -q 'ImageBase: 0x180000000' "$t/foo_readobj.txt"
grep -q 'Name: fn_a' "$t/foo_readobj.txt"
grep -q 'Name: fn_alias' "$t/foo_readobj.txt"
grep -q 'Name: drectve_add' "$t/foo_readobj.txt"
grep -q 'Name: cli_sub' "$t/foo_readobj.txt"
grep -q 'Name: fn_priv' "$t/foo_readobj.txt"
grep -q 'ForwardedTo: helper_p2.helper_mul' "$t/foo_readobj.txt"
grep -q 'Ordinal: 5' "$t/foo_readobj.txt"

# PRIVATE export must be in .edata above, but ABSENT from generated import library
if [ -n "$llvm_nm" ]; then
  "$llvm_nm" --print-armap "$t/foo_p2.lib" > "$t/foo_lib_armap.txt"
  grep -q 'fn_a in foo_p2.dll' "$t/foo_lib_armap.txt"
  grep -q '__imp_g_shared_val in foo_p2.dll' "$t/foo_lib_armap.txt"
  grep -q 'fn_ord in foo_p2.dll' "$t/foo_lib_armap.txt"
  ! grep -q 'fn_priv' "$t/foo_lib_armap.txt"
fi

# Consumer app testing normal, alias, @NONAME, DATA (__declspec(dllimport)),
# drectve, CLI /EXPORT, forwarder, and GetProcAddress("fn_priv").
cat <<'EOF' > "$t/app.c"
#include <windows.h>

extern int fn_a(int x);
extern int fn_alias(int x);
extern int fn_ord(int x);
extern int drectve_add(int a, int b);
extern int cli_sub(int a, int b);
extern int fwd_mul(int a, int b);
__declspec(dllimport) extern int g_shared_val;

int mainCRTStartup(void) {
  HMODULE h = GetModuleHandleA("foo_p2.dll");
  if (!h) return 10;
  int (*p_priv)(void) = (int (*)(void))(void *)GetProcAddress(h, "fn_priv");
  if (!p_priv || p_priv() != 77) return 11;

  int sum = fn_a(10)          // 11
          + fn_alias(1)       // 2
          + fn_ord(5)         // 10
          + g_shared_val      // 100
          + drectve_add(3, 4) // 7
          + cli_sub(9, 4)     // 5
          + fwd_mul(6, 7);    // 42 -> total 177
  return sum == 177 ? 0 : 12;
}
EOF

# Find system kernel32 implib (prefer clang64 libkernel32.a if no MSVC LIB env)
k32_arg=""
if [ -n "${LIB:-}" ] || [ -f "/c/Program Files (x86)/Windows Kits/10/Lib/"*"/um/x64/kernel32.lib" ]; then
  k32_arg="kernel32.lib"
else
  k32_dir=$(dirname "$clang_bin")/../lib
  if command -v cygpath >/dev/null 2>&1; then
    k32_dir=$(cygpath -m "$k32_dir")
  fi
  k32_arg="$k32_dir/libkernel32.a"
fi

"$clang_bin" -O2 -c "$t/app.c" -o "$t/app.obj"

# 1) Link consumer with mold using mold's generated foo_p2.lib
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup "$t/app.obj" "$t/foo_p2.lib" "$k32_arg" "/out:$t/app_mold.exe"
"$t/app_mold.exe"

# 2) Oracle check: link the EXACT same consumer with lld-link using mold-generated foo_p2.lib
if [ -n "$lld_link" ]; then
  "$lld_link" /nologo /subsystem:console /entry:mainCRTStartup "$t/app.obj" "$t/foo_p2.lib" "$k32_arg" "/out:$t/app_lld.exe"
  "$t/app_lld.exe"
fi

# 3) MinGW GNU mode: clang -shared -fuse-ld=mold + --out-implib + client exe
clang_triple=$("$clang_bin" -dumpmachine 2>/dev/null || true)
case "$clang_triple" in
  *windows-gnu*|*mingw*)
    cat <<'EOF' > "$t/mgw_dll.c"
__declspec(dllexport) int mgw_greet(int x) { return x + 100; }
EOF
    cat <<'EOF' > "$t/mgw_use.c"
#include <stdio.h>
int mgw_greet(int x);
int main(void) { printf("mgw:%d\n", mgw_greet(23)); return 0; }
EOF
    "$clang_bin" -O2 -shared -fuse-ld="$MOLD" -Wl,--out-implib,"$t/libmgw_dll.dll.a" "$t/mgw_dll.c" -o "$t/mgw_dll.dll"
    "$clang_bin" -O2 -fuse-ld="$MOLD" "$t/mgw_use.c" "$t/libmgw_dll.dll.a" -o "$t/mgw_use.exe"
    "$t/mgw_use.exe" > "$t/mgw.out"
    grep -q '^mgw:123$' "$t/mgw.out"
    ;;
esac
