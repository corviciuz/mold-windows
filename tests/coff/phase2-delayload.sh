#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
readobj=$(command -v llvm-readobj || true)

[ -n "$clang_bin" ] || skip
[ -n "$readobj" ] || skip

# Build delay-loaded target DLL using mold
cat <<'EOF' > "$t/delay_target.c"
__declspec(dllexport) int g_delay_data = 55;
int delay_calc(int x) { return x * 2 + 1; }
int delay_ord(int a, int b) { return a + b; }
EOF

cat <<'EOF' > "$t/delay_target.def"
LIBRARY delay_target
EXPORTS
  delay_calc
  delay_ord @7 NONAME
  g_delay_data DATA
EOF

"$clang_bin" -O2 -c "$t/delay_target.c" -o "$t/delay_target.obj"
"$LLD_LINK_MOLD" /nologo /dll /noentry "/def:$t/delay_target.def" "$t/delay_target.obj" "/out:$t/delay_target.dll" "/implib:$t/delay_target.lib"

# Self-contained consumer implementing __delayLoadHelper2 over LoadLibraryA/GetProcAddress
cat <<'EOF' > "$t/delay_app.c"
#include <stdint.h>
#include <windows.h>

extern char __ImageBase[];

typedef struct {
  uint32_t grAttrs;
  uint32_t rvaDLLName;
  uint32_t rvaHmod;
  uint32_t rvaIAT;
  uint32_t rvaINT;
  uint32_t rvaBoundIAT;
  uint32_t rvaUnloadIAT;
  uint32_t dwTimeStamp;
} ImgDelayDescr;

static int g_helper_calls = 0;

FARPROC WINAPI __delayLoadHelper2(const ImgDelayDescr *idd, FARPROC *iat_slot) {
  ++g_helper_calls;
  const uintptr_t base = (uintptr_t)__ImageBase;
  HMODULE *pmod = (HMODULE *)(base + idd->rvaHmod);
  HMODULE hmod = *pmod;
  if (!hmod) {
    hmod = LoadLibraryA((LPCSTR)(base + idd->rvaDLLName));
    *pmod = hmod;
  }
  size_t idx = (size_t)((uintptr_t)iat_slot - (base + idd->rvaIAT)) / sizeof(uint64_t);
  uint64_t int_entry = ((const uint64_t *)(base + idd->rvaINT))[idx];
  LPCSTR name;
  if (int_entry >> 63) {
    name = (LPCSTR)(uintptr_t)(int_entry & 0xFFFFu);
  } else {
    name = (LPCSTR)(base + (uint32_t)int_entry + 2);
  }
  FARPROC fn = GetProcAddress(hmod, name);
  *iat_slot = fn;
  return fn;
}

extern int delay_calc(int x);
__declspec(dllimport) extern int delay_ord(int a, int b);

int mainCRTStartup(void) {
  // Before any call to delay_target.dll, it must NOT be loaded yet.
  if (GetModuleHandleA("delay_target.dll") != NULL) {
    return 10;
  }

  // First call: triggers __tailMerge -> __delayLoadHelper2 (direct call via import thunk).
  int a = delay_calc(20); // 41
  if (a != 41 || g_helper_calls != 1) {
    return 11;
  }
  if (GetModuleHandleA("delay_target.dll") == NULL) {
    return 12;
  }

  // Second call to delay_calc: Delay IAT is already patched; helper must NOT run again.
  int b = delay_calc(10); // 21
  if (b != 21 || g_helper_calls != 1) {
    return 13;
  }

  // First call to @7 NONAME ordinal export via __imp_ pointer (__declspec(dllimport)).
  int c = delay_ord(15, 27); // 42
  if (c != 42 || g_helper_calls != 2) {
    return 14;
  }

  return 0;
}
EOF

k32_dir=$(dirname "$clang_bin")/../lib
if command -v cygpath >/dev/null 2>&1; then
  k32_dir=$(cygpath -m "$k32_dir")
fi
"$clang_bin" -O2 -c "$t/delay_app.c" -o "$t/delay_app.obj"
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /delayload:delay_target.dll "$t/delay_app.obj" "$t/delay_target.lib" "$k32_dir/libkernel32.a" "/out:$t/delay_app.exe"

# Run the delay-load executable!
"$t/delay_app.exe"

# Verify DelayImportDescriptor is emitted cleanly and delay_target.dll is NOT in eager IAT
"$readobj" --file-headers --coff-imports --coff-basereloc "$t/delay_app.exe" > "$t/delay_readobj.txt"
grep -q 'DelayImport {' "$t/delay_readobj.txt"
grep -q 'Name: delay_target.dll' "$t/delay_readobj.txt"
! grep -q 'DelayImportDescriptorRVA: 0x0$' "$t/delay_readobj.txt"

# Verify delay-loading a DATA import fails cleanly (like lld-link)
cat <<'EOF' > "$t/delay_data_bad.c"
__declspec(dllimport) extern int g_delay_data;
unsigned long long __delayLoadHelper2(void *d, void *i) { (void)d; (void)i; return 0; }
int mainCRTStartup(void) { return g_delay_data; }
EOF
"$clang_bin" -c "$t/delay_data_bad.c" -o "$t/delay_data_bad.obj"
not "$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /delayload:delay_target.dll "$t/delay_data_bad.obj" "$t/delay_target.lib" "/out:$t/bad.exe" 2> "$t/bad.err"
grep -qi 'cannot delay-load' "$t/bad.err"
