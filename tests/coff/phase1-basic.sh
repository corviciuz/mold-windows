#!/bin/bash
. "$(dirname "$0")/common.inc"

command -v clang >/dev/null 2>&1 || skip
command -v llvm-ar >/dev/null 2>&1 || skip
command -v llvm-readobj >/dev/null 2>&1 || skip

# Find kernel32 import library (from LIB or clang64)
K32_LIB=""
if [ -n "$LIB" ]; then
  IFS=';' read -ra LIB_DIRS <<< "$LIB"
  for d in "${LIB_DIRS[@]}"; do
    if [ -f "$d/kernel32.lib" ]; then
      K32_LIB="$d/kernel32.lib"
      break
    fi
  done
fi
if [ -z "$K32_LIB" ] && command -v clang >/dev/null 2>&1; then
  cand="$(dirname "$(command -v clang)")/../lib/libkernel32.a"
  if [ -f "$cand" ]; then
    K32_LIB="$cand"
  fi
fi
[ -n "$K32_LIB" ] || skip

# 1. Standalone Win32 C Hello World (multi-file + static archive)
cat <<'EOF' > "$t/lib.c"
int compute_answer(int x) {
  return x * 6 + 6;
}
EOF

cat <<'EOF' > "$t/main.c"
typedef unsigned long DWORD;
typedef void *HANDLE;
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) int __stdcall WriteFile(
    HANDLE hFile, const void *lpBuffer, DWORD nNumberOfBytesToWrite,
    DWORD *lpNumberOfBytesWritten, void *lpOverlapped);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int uExitCode);

int compute_answer(int x);

static const char prefix[] = "hello-win32:";

void mainCRTStartup(void) {
  int v = compute_answer(6);
  char buf[32];
  int i = 0;
  for (int j = 0; prefix[j]; ++j) buf[i++] = prefix[j];
  buf[i++] = (char)('0' + (v / 10));
  buf[i++] = (char)('0' + (v % 10));
  buf[i++] = '\n';
  DWORD written = 0;
  WriteFile(GetStdHandle((DWORD)-11), buf, (DWORD)i, &written, 0);
  ExitProcess(0);
}
EOF

clang --target=x86_64-pc-windows-msvc -c "$t/lib.c" -o "$t/lib.obj"
clang --target=x86_64-pc-windows-msvc -c "$t/main.c" -o "$t/main.obj"
llvm-ar rcs "$t/helper.lib" "$t/lib.obj"

"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup \
  /out:"$t/hello.exe" "$t/main.obj" "$t/helper.lib" "$K32_LIB"

out=$("$t/hello.exe")
[ "$out" = "hello-win32:42" ]

llvm-readobj --file-headers --sections --coff-imports --coff-basereloc "$t/hello.exe" > "$t/readobj_mold.txt"
grep -q 'Format: COFF-x86-64' "$t/readobj_mold.txt"
grep -q 'IMAGE_FILE_MACHINE_AMD64' "$t/readobj_mold.txt"
grep -qi 'KERNEL32.dll' "$t/readobj_mold.txt"
grep -q 'Symbol: ExitProcess' "$t/readobj_mold.txt"
grep -q 'Symbol: WriteFile' "$t/readobj_mold.txt"

# Compare against lld-link oracle
if command -v lld-link >/dev/null 2>&1; then
  lld-link /nologo /subsystem:console /entry:mainCRTStartup \
    /out:"$t/hello_lld.exe" "$t/main.obj" "$t/helper.lib" "$K32_LIB"
  lld_out=$("$t/hello_lld.exe")
  [ "$lld_out" = "$out" ]
  llvm-readobj --file-headers --sections --coff-imports --coff-basereloc "$t/hello_lld.exe" > "$t/readobj_lld.txt"
  grep -q 'IMAGE_FILE_MACHINE_AMD64' "$t/readobj_lld.txt"
fi

# 2. Direct call to imported DLL function without __declspec(dllimport) (import thunk)
cat <<'EOF' > "$t/thunk.c"
void ExitProcess(unsigned int uExitCode);
void mainCRTStartup(void) {
  ExitProcess(7);
}
EOF
clang --target=x86_64-pc-windows-msvc -c "$t/thunk.c" -o "$t/thunk.obj"
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup \
  /out:"$t/thunk.exe" "$t/thunk.obj" "$K32_LIB"
set +e
"$t/thunk.exe"
rc=$?
set -e
[ "$rc" -eq 7 ]
llvm-readobj --file-headers --sections --coff-imports "$t/thunk.exe" > "$t/thunk_ro.txt"
grep -q 'Symbol: ExitProcess' "$t/thunk_ro.txt"
