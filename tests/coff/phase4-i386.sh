#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
lld_link_real=$(command -v lld-link || true)
mc_bin=$(command -v llvm-mc || true)
dlltool_bin=$(command -v llvm-dlltool || true)
readobj=$(command -v llvm-readobj || true)

[ -n "$clang_bin" ] || skip
[ -n "$lld_link_real" ] || skip
[ -n "$mc_bin" ] || skip
[ -n "$dlltool_bin" ] || skip
[ -n "$readobj" ] || skip

# Build 32-bit kernel32 import library for WoW64 native execution without MSVC SDK.
cat <<'EOF' > "$t/kernel32.def"
LIBRARY KERNEL32.dll
EXPORTS
  ExitProcess@4
  GetModuleHandleA@4
  LoadLibraryA@4
  GetProcAddress@8
EOF
"$dlltool_bin" -m i386 -k -d "$t/kernel32.def" -l "$t/kernel32.lib"

# 1. Build 32-bit DLL and import library via mold (/DLL and GNU -m i386pe)
cat <<'EOF' > "$t/dll32.c"
__declspec(dllexport) int g_val32 = 35;
int __cdecl add32(int a, int b) {
  return a + b;
}
EOF
"$clang_bin" --target=i686-pc-windows-msvc -O2 -fno-stack-protector -c "$t/dll32.c" -o "$t/dll32.obj"

"$LLD_LINK_MOLD" /nologo /machine:x86 /dll /noentry /export:add32 /export:g_val32,DATA \
  "$t/dll32.obj" "/out:$t/dll32.dll" "/implib:$t/dll32.lib"

"$readobj" --file-headers --coff-exports --coff-basereloc "$t/dll32.dll" > "$t/dll32.ro"
grep -q "Machine: IMAGE_FILE_MACHINE_I386" "$t/dll32.ro"
grep -q "Magic: 0x10B" "$t/dll32.ro"
grep -q "OptionalHeaderSize: 224" "$t/dll32.ro"
grep -q "IMAGE_FILE_32BIT_MACHINE" "$t/dll32.ro"
grep -q "ImageBase: 0x10000000" "$t/dll32.ro"
grep -q "Name: add32" "$t/dll32.ro"
grep -q "Name: g_val32" "$t/dll32.ro"

# Verify GNU -m i386pe driver produces a valid 32-bit DLL too
"$MOLD" -m i386pe -shared --no-entry --export-all-symbols "$t/dll32.obj" -o "$t/dll32_gnu.dll"
"$readobj" --file-headers --coff-exports "$t/dll32_gnu.dll" > "$t/dll32_gnu.ro"
grep -q "Machine: IMAGE_FILE_MACHINE_I386" "$t/dll32_gnu.ro"
grep -q "Magic: 0x10B" "$t/dll32_gnu.ro"

# 2. Build 32-bit EXE calling DLL, reading __imp__g_val32, checking auto-detected machine & WoW64 execution
cat <<'EOF' > "$t/app32.c"
#include <stdint.h>

extern void __stdcall ExitProcess(uint32_t code);
extern int __cdecl add32(int a, int b);
__declspec(dllimport) extern int g_val32;
extern char __ImageBase[];

int mainCRTStartup(void) {
  int sum = add32(4, 3);
  int val = g_val32;
  if ((uintptr_t)__ImageBase == 0) {
    ExitProcess(10);
  }
  if (sum != 7 || val != 35) {
    ExitProcess(11);
  }
  ExitProcess(0);
  return 0;
}
EOF
"$clang_bin" --target=i686-pc-windows-msvc -O2 -fno-stack-protector -ffreestanding -c "$t/app32.c" -o "$t/app32.obj"

# Omit /MACHINE to verify PE32 auto-detection from input COFF object
"$LLD_LINK_MOLD" /nologo /subsystem:console "$t/app32.obj" "$t/dll32.lib" "$t/kernel32.lib" "/out:$t/app32.exe"
"$t/app32.exe"

"$LLD_LINK_MOLD" /nologo /machine:x86 /largeaddressaware /subsystem:console \
  "$t/app32.obj" "$t/dll32.lib" "$t/kernel32.lib" "/out:$t/app32_laa.exe"
"$t/app32_laa.exe"

"$MOLD" -m i386pe "$t/app32.obj" "$t/dll32.lib" "$t/kernel32.lib" -o "$t/app32_gnu.exe"
"$t/app32_gnu.exe"

"$lld_link_real" /nologo /subsystem:console "$t/app32.obj" "$t/dll32.lib" "$t/kernel32.lib" "/out:$t/app32_lld.exe"

"$readobj" --file-headers --coff-basereloc "$t/app32.exe" > "$t/app32.ro"
"$readobj" --file-headers "$t/app32_laa.exe" > "$t/app32_laa.ro"
"$readobj" --file-headers --coff-basereloc "$t/app32_lld.exe" > "$t/app32_lld.ro"

grep -q "Machine: IMAGE_FILE_MACHINE_I386" "$t/app32.ro"
grep -q "Magic: 0x10B" "$t/app32.ro"
grep -q "ImageBase: 0x400000" "$t/app32.ro"
grep -q "Type: HIGHLOW" "$t/app32.ro"
not grep -q "IMAGE_FILE_LARGE_ADDRESS_AWARE" "$t/app32.ro"
grep -q "IMAGE_FILE_LARGE_ADDRESS_AWARE" "$t/app32_laa.ro"
grep -q "Type: HIGHLOW" "$t/app32_lld.ro"

# 3. /SAFESEH, @feat.00, sorted SEHandlerTable, /SAFESEH:NO, and PE32 TLS directory (24 bytes)
cat <<'EOF' > "$t/safeseh_ok.s"
  .def @feat.00; .scl 3; .type 0; .endef
  .globl @feat.00
  .set @feat.00, 1

  .text
  .globl _mainCRTStartup
  .globl _handler_b
  .globl _handler_a
_handler_b:
  xorl %eax, %eax
  ret
_mainCRTStartup:
  xorl %eax, %eax
  ret
_handler_a:
  xorl %eax, %eax
  ret

  .safeseh _handler_b
  .safeseh _handler_a

  .section .rdata,"dr"
  .p2align 2
  .globl __load_config_used
__load_config_used:
  .long 72
  .fill 60, 1, 0
  .long ___safe_se_handler_table
  .long ___safe_se_handler_count

  .data
  .p2align 2
_tls_idx:
  .long 0
  .section .rdata,"dr"
  .p2align 2
  .globl __tls_used
__tls_used:
  .long 0
  .long 0
  .long _tls_idx
  .long 0
  .long 0
  .long 0x00100000
EOF

cat <<'EOF' > "$t/unsafe.s"
  .text
  .globl _unsafe_helper
_unsafe_helper:
  xorl %eax, %eax
  ret
EOF

"$mc_bin" -filetype=obj -triple=i686-pc-windows-msvc "$t/safeseh_ok.s" -o "$t/safeseh_ok.obj"
"$mc_bin" -filetype=obj -triple=i686-pc-windows-msvc "$t/unsafe.s" -o "$t/unsafe.obj"

"$LLD_LINK_MOLD" /nologo /machine:x86 /subsystem:console /safeseh "$t/safeseh_ok.obj" "/out:$t/safeseh.exe"
"$t/safeseh.exe"

"$lld_link_real" /nologo /machine:x86 /subsystem:console /safeseh "$t/safeseh_ok.obj" "/out:$t/safeseh_lld.exe"
"$readobj" --file-headers --coff-load-config "$t/safeseh.exe" > "$t/safeseh.ro"
"$readobj" --file-headers --coff-load-config "$t/safeseh_lld.exe" > "$t/safeseh_lld.ro"

grep -q "TLSTableSize: 0x18" "$t/safeseh.ro"
grep -q "SEHandlerCount: 2" "$t/safeseh.ro"
grep -q "SEHandlerCount: 2" "$t/safeseh_lld.ro"

# Verify SEHTable entries are in strictly ascending VA order (_handler_b comes before _handler_a in .text)
mold_handlers=$(awk '/SEHTable \[/{flag=1; next} flag && /\]/{flag=0} flag{print $1}' "$t/safeseh.ro")
lld_handlers=$(awk '/SEHTable \[/{flag=1; next} flag && /\]/{flag=0} flag{print $1}' "$t/safeseh_lld.ro")
set -- $mold_handlers
[ "$#" -eq 2 ]
[ $(( $1 )) -lt $(( $2 )) ]
[ "$mold_handlers" = "$lld_handlers" ]

# Object missing @feat.00 must be rejected with /SAFESEH, but accepted with /SAFESEH:NO
not "$LLD_LINK_MOLD" /nologo /machine:x86 /safeseh "$t/safeseh_ok.obj" "$t/unsafe.obj" "/out:$t/safeseh_bad.exe"
"$LLD_LINK_MOLD" /nologo /machine:x86 /safeseh:no "$t/safeseh_ok.obj" "$t/unsafe.obj" "/out:$t/safeseh_no.exe"
"$readobj" --coff-load-config "$t/safeseh_no.exe" > "$t/safeseh_no.ro"
grep -q "SEHandlerCount: 0" "$t/safeseh_no.ro"

# 4. 32-bit /DELAYLOAD end-to-end execution under WoW64
cat <<'EOF' > "$t/delay32_app.c"
#include <stdint.h>

typedef void *HMODULE;
typedef const char *LPCSTR;
typedef int (__stdcall *FARPROC)(void);

extern void __stdcall ExitProcess(uint32_t code);
extern HMODULE __stdcall GetModuleHandleA(LPCSTR name);
extern HMODULE __stdcall LoadLibraryA(LPCSTR name);
extern FARPROC __stdcall GetProcAddress(HMODULE mod, LPCSTR name);
extern int __cdecl add32(int a, int b);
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

static int g_delay_hits = 0;

FARPROC __stdcall __delayLoadHelper2(const ImgDelayDescr *idd, FARPROC *iat_slot) {
  ++g_delay_hits;
  const uint32_t base = (uint32_t)(uintptr_t)__ImageBase;
  HMODULE *pmod = (HMODULE *)(uintptr_t)(base + idd->rvaHmod);
  HMODULE hmod = *pmod;
  if (!hmod) {
    hmod = LoadLibraryA((LPCSTR)(uintptr_t)(base + idd->rvaDLLName));
    *pmod = hmod;
  }
  uint32_t idx = ((uint32_t)(uintptr_t)iat_slot - (base + idd->rvaIAT)) / sizeof(uint32_t);
  uint32_t int_entry = ((const uint32_t *)(uintptr_t)(base + idd->rvaINT))[idx];
  LPCSTR name = (int_entry & 0x80000000u)
      ? (LPCSTR)(uintptr_t)(int_entry & 0xFFFFu)
      : (LPCSTR)(uintptr_t)(base + int_entry + 2);
  FARPROC fn = GetProcAddress(hmod, name);
  *iat_slot = fn;
  return fn;
}

int mainCRTStartup(void) {
  if (GetModuleHandleA("dll32.dll") != 0) {
    ExitProcess(20);
  }
  if (add32(20, 21) != 41 || g_delay_hits != 1) {
    ExitProcess(21);
  }
  if (GetModuleHandleA("dll32.dll") == 0) {
    ExitProcess(22);
  }
  if (add32(1, 2) != 3 || g_delay_hits != 1) {
    ExitProcess(23);
  }
  ExitProcess(0);
  return 0;
}
EOF

"$clang_bin" --target=i686-pc-windows-msvc -O2 -fno-stack-protector -ffreestanding -c "$t/delay32_app.c" -o "$t/delay32_app.obj"
"$LLD_LINK_MOLD" /nologo /machine:x86 /delayload:dll32.dll \
  "$t/delay32_app.obj" "$t/dll32.lib" "$t/kernel32.lib" "/out:$t/delay32_app.exe"
"$t/delay32_app.exe"
