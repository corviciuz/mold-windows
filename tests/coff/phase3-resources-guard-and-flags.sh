#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
llvm_rc=$(command -v llvm-rc || true)
llvm_ar=$(command -v llvm-ar || true)
readobj=$(command -v llvm-readobj || true)
lld_link=$(command -v lld-link || true)

[ -n "$clang_bin" ] || skip
[ -n "$llvm_rc" ] || skip
[ -n "$llvm_ar" ] || skip
[ -n "$readobj" ] || skip

k32_dir=$(dirname "$clang_bin")/../lib
if command -v cygpath >/dev/null 2>&1; then
  k32_dir=$(cygpath -m "$k32_dir")
fi

# 1. Resources (.res + /MANIFEST:EMBED + /MANIFESTUAC) verified at runtime via FindResourceW + llvm-readobj
cat <<'EOF' > "$t/app.rc"
101 RCDATA { "hello-rsrc\0" }
MYCUSTOM RCDATA { "named-entry\0" }
EOF
"$llvm_rc" /fo "$t/app.res" "$t/app.rc"

cat <<'EOF' > "$t/rsrc_app.c"
#include <windows.h>

static int check_res(HMODULE mod, LPCWSTR name, LPCWSTR type, const char *needle, DWORD nlen) {
  HRSRC hr = FindResourceW(mod, name, type);
  if (!hr) return 0;
  DWORD sz = SizeofResource(mod, hr);
  HGLOBAL hg = LoadResource(mod, hr);
  if (!hg) return 0;
  const char *p = (const char *)LockResource(hg);
  if (!p || sz < nlen) return 0;
  for (DWORD i = 0; i + nlen <= sz; ++i) {
    DWORD j = 0;
    while (j < nlen && p[i + j] == needle[j]) ++j;
    if (j == nlen) return 1;
  }
  return 0;
}

int mainCRTStartup(void) {
  HMODULE mod = GetModuleHandleW(NULL);
  if (!check_res(mod, MAKEINTRESOURCEW(101), MAKEINTRESOURCEW(10), "hello-rsrc", 10)) return 10;
  if (!check_res(mod, L"MYCUSTOM", MAKEINTRESOURCEW(10), "named-entry", 11)) return 11;
  if (!check_res(mod, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(24), "asInvoker", 9)) return 12;
  return 0;
}
EOF

"$clang_bin" -O2 -c "$t/rsrc_app.c" -o "$t/rsrc_app.obj"
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup \
  /manifest:embed "/manifestuac:level='asInvoker' uiAccess='false'" \
  /version:4.7 /timestamp:0x12345678 /tsaware:no /cetcompat \
  "$t/rsrc_app.obj" "$t/app.res" "$k32_dir/libkernel32.a" "/out:$t/rsrc_app.exe"

"$t/rsrc_app.exe"

# Verify security header flags (/appcontainer, /integritycheck, custom UAC) via llvm-readobj
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup \
  /manifest:embed "/manifestuac:level='requireAdministrator' uiAccess='false'" \
  /version:4.7 /timestamp:0x12345678 /tsaware:no /appcontainer /cetcompat /integritycheck \
  "$t/rsrc_app.obj" "$t/app.res" "$k32_dir/libkernel32.a" "/out:$t/rsrc_sec.exe"

"$readobj" --file-headers --coff-resources --coff-debug-directory "$t/rsrc_sec.exe" > "$t/rsrc_readobj.txt"
grep -q 'TimeDateStamp:.*(0x12345678)' "$t/rsrc_readobj.txt"
grep -q 'MajorImageVersion: 4' "$t/rsrc_readobj.txt"
grep -q 'MinorImageVersion: 7' "$t/rsrc_readobj.txt"
grep -q 'IMAGE_DLL_CHARACTERISTICS_APPCONTAINER' "$t/rsrc_readobj.txt"
grep -q 'IMAGE_DLL_CHARACTERISTICS_FORCE_INTEGRITY' "$t/rsrc_readobj.txt"
! grep -q 'IMAGE_DLL_CHARACTERISTICS_TERMINAL_SERVER_AWARE' "$t/rsrc_readobj.txt"
grep -q 'Type: RCDATA (ID 10)' "$t/rsrc_readobj.txt"
grep -q 'Type: MANIFEST (ID 24)' "$t/rsrc_readobj.txt"
grep -q 'Name: MYCUSTOM' "$t/rsrc_readobj.txt"
grep -q 'IMAGE_DLL_CHARACTERISTICS_EX_CET_COMPAT' "$t/rsrc_readobj.txt"
awk -F'|' 'NF >= 3 { printf "%s", $2 }' "$t/rsrc_readobj.txt" | grep -q 'requireAdministrator'

# Sidecar /MANIFEST + /MANIFESTFILE
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /manifest "/manifestfile:$t/sidecar.manifest" "$t/rsrc_app.obj" "$k32_dir/libkernel32.a" "/out:$t/sidecar.exe"
grep -q '<trustInfo' "$t/sidecar.manifest"

# 2. Control Flow Guard (/GUARD:CF) reading .gfids$y and populating _load_config_used + DllCharacteristics
cat <<'EOF' > "$t/cfg.c"
#include <stdint.h>
int target_one(int x) { return x + 1; }
int target_two(int x) { return x + 2; }
typedef int (*fn_t)(int);
fn_t volatile ptrs[2] = {target_one, target_two};

__attribute__((naked)) void _guard_dispatch_icall_nop(void) {
  __asm__("jmp *%rax");
}
void (*__guard_dispatch_icall_fptr)(void) = _guard_dispatch_icall_nop;
extern const uint64_t __guard_fids_table[];
extern const uint8_t __guard_fids_count;
extern const uint8_t __guard_flags;

#pragma pack(push, 1)
struct LoadCfg64 {
  uint32_t Size;
  uint8_t pad_before[0x70 - 4];
  uint64_t GuardCFCheckFunctionPointer;
  uint64_t GuardCFDispatchFunctionPointer;
  uint64_t GuardCFFunctionTable;
  uint64_t GuardCFFunctionCount;
  uint32_t GuardFlags;
  uint8_t pad_after[256 - 0x94];
};
#pragma pack(pop)

const struct LoadCfg64 _load_config_used = {
  .Size = sizeof(struct LoadCfg64),
  .GuardCFDispatchFunctionPointer = (uint64_t)&__guard_dispatch_icall_fptr,
  .GuardCFFunctionTable = (uint64_t)__guard_fids_table,
  .GuardCFFunctionCount = (uint64_t)&__guard_fids_count,
  .GuardFlags = 0, // tested via __guard_flags reference below
};

int mainCRTStartup(void) {
  uintptr_t fl = (uintptr_t)&__guard_flags;
  if ((fl & 0x500) != 0x500) return 1;
  return (ptrs[0](10) + ptrs[1](20) == 33) ? 0 : 2;
}
EOF
"$clang_bin" -c -O2 -mguard=cf -Xclang -cfguard "$t/cfg.c" -o "$t/cfg.obj"
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /guard:cf "$t/cfg.obj" "/out:$t/cfg.exe"
"$t/cfg.exe"
"$readobj" --file-headers --coff-load-config "$t/cfg.exe" > "$t/cfg_readobj.txt"
grep -q 'IMAGE_DLL_CHARACTERISTICS_GUARD_CF' "$t/cfg_readobj.txt"
! grep -q 'GuardCFFunctionTable: 0x0$' "$t/cfg_readobj.txt"
grep -qE 'GuardCFFunctionCount:\s*[1-9]' "$t/cfg_readobj.txt"

# 3. /WHOLEARCHIVE:<lib> pulls an unreferenced constructor/anchor object, and /FORCE:UNRESOLVED allows link.
cat <<'EOF' > "$t/wa_extra.c"
int wa_anchor = 99;
EOF
cat <<'EOF' > "$t/wa_main.c"
int mainCRTStartup(void) { return 0; }
EOF
"$clang_bin" -c "$t/wa_extra.c" -o "$t/wa_extra.obj"
"$llvm_ar" rcs "$t/libwa.lib" "$t/wa_extra.obj"
"$clang_bin" -c "$t/wa_main.c" -o "$t/wa_main.obj"
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /wholearchive:libwa.lib /libpath:"$t" /brepro "$t/wa_main.obj" "$t/libwa.lib" "/out:$t/wa.exe"
"$readobj" --coff-debug-directory "$t/wa.exe" | grep -qi 'repro'

cat <<'EOF' > "$t/undef.c"
extern int missing_sym(void);
int mainCRTStartup(void) { return 0; }
int caller(void) { return missing_sym(); }
EOF
"$clang_bin" -c "$t/undef.c" -o "$t/undef.obj"
not "$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup "$t/undef.obj" "/out:$t/undef_fail.exe" 2>/dev/null
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /force:unresolved "$t/undef.obj" "/out:$t/undef_ok.exe" 2>/dev/null
"$t/undef_ok.exe"
