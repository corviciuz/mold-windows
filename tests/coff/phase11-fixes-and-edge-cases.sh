#!/bin/bash
. "$(dirname "$0")/common.inc"

clang_bin=$(command -v clang || true)
readobj=$(command -v llvm-readobj || true)
pdbutil=$(command -v llvm-pdbutil || true)
py_bin=$(command -v python3 || command -v python || true)

[ -n "$clang_bin" ] || skip
[ -n "$readobj" ] || skip
[ -n "$py_bin" ] || skip

to_win() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    echo "$1"
  fi
}

win_t=$(to_win "$t")
mold_fwd=$(to_win "$MOLD")
mold_dir=$(dirname "$MOLD")
mold_ar="${MOLD_AR:-$mold_dir/mold-ar$EXE_SUFFIX}"

if [ ! -f "$mold_ar" ]; then
  cp "$MOLD" "$t/mold-ar$EXE_SUFFIX"
  mold_ar="$t/mold-ar$EXE_SUFFIX"
fi

# -----------------------------------------------------------------------------
# 1. /brepro 36-byte BLAKE3 REPRO record + byte-for-byte determinism
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/repro.c"
int repro_val(void) { return 42; }
int mainCRTStartup(void) { return repro_val() == 42 ? 0 : 1; }
EOF
"$clang_bin" -O2 -c "$win_t/repro.c" -o "$win_t/repro.obj"
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /brepro \
  "$win_t/repro.obj" "/out:$win_t/brepro1.exe"
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /brepro \
  "$win_t/repro.obj" "/out:$win_t/brepro2.exe"
"$t/brepro1.exe"
cmp "$win_t/brepro1.exe" "$win_t/brepro2.exe"
"$readobj" --coff-debug-directory "$win_t/brepro1.exe" > "$t/brepro_dd.txt"
grep -q "Type: Repro (0x10)" "$t/brepro_dd.txt"
grep -A8 "Type: Repro (0x10)" "$t/brepro_dd.txt" | grep -q "SizeOfData: 0x24"
grep -A10 "Type: Repro (0x10)" "$t/brepro_dd.txt" | grep -q "0000: 20000000"

# -----------------------------------------------------------------------------
# 2. /pdbstripped without /pdb
# -----------------------------------------------------------------------------
if [ -n "$pdbutil" ]; then
  "$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup \
    "/pdbstripped:$win_t/only.stripped.pdb" "$win_t/repro.obj" "/out:$win_t/s.exe"
  "$pdbutil" dump --summary --publics "$win_t/only.stripped.pdb" > "$t/s_pdb.txt"
  grep -q "Is stripped: true" "$t/s_pdb.txt"
  grep -q "Has Publics: true" "$t/s_pdb.txt"
  grep -q "repro_val" "$t/s_pdb.txt"
fi

# -----------------------------------------------------------------------------
# 3. --fat-lto-objects (real clang -flto=thin -ffat-lto-objects when supported)
# -----------------------------------------------------------------------------
if "$clang_bin" -O2 -flto=thin -ffat-lto-objects -c "$win_t/repro.c" -o "$win_t/fat.obj" 2>/dev/null; then
  "$readobj" --sections "$win_t/fat.obj" | grep -qE "\.llvm\.lto|\.llvmbc"
  "$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup \
    "$win_t/fat.obj" "/out:$win_t/fat_native.exe"
  "$t/fat_native.exe"
  if "$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /fat-lto-objects \
    "$win_t/fat.obj" "/out:$win_t/fat_lto.exe" 2>"$t/fat_lto.err"; then
    "$t/fat_lto.exe"
  else
    # libLTO may be absent in minimal environments; only fail on unexpected errors.
    grep -qiE "LTO|libLTO" "$t/fat_lto.err"
  fi
fi

# /manifestinput merge via llvm-mt or mt.exe if present on PATH
mt_bin=$(command -v mt.exe || command -v llvm-mt.exe || command -v llvm-mt || true)
if [ -n "$mt_bin" ]; then
  cat <<'EOF' > "$t/extra.manifest"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <description>mold-manifest-merge</description>
</assembly>
EOF
  "$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup \
    /manifest:embed "/manifestinput:$win_t/extra.manifest" \
    "$win_t/repro.obj" "/out:$win_t/mi.exe"
  "$readobj" --coff-resources "$win_t/mi.exe" | grep -q "Type: MANIFEST (ID 24)"
fi

# -----------------------------------------------------------------------------
# 4. mold-ar flags: S, P, L, U, o, u, missing-member errors, corrupt COFF error
# -----------------------------------------------------------------------------
mkdir -p "$t/ar_sub" "$t/ar_ext"
cat <<'EOF' > "$t/ar_sub/a.c"
int ar_a(void) { return 1; }
EOF
cat <<'EOF' > "$t/ar_sub/b.c"
int ar_b(void) { return 2; }
EOF
cat <<'EOF' > "$t/ar_sub/a_new.c"
int ar_a(void) { return 99; }
EOF
"$clang_bin" -O2 -c "$win_t/ar_sub/a.c" -o "$win_t/ar_sub/a.o"
"$clang_bin" -O2 -c "$win_t/ar_sub/b.c" -o "$win_t/ar_sub/b.o"
"$clang_bin" -O2 -c "$win_t/ar_sub/a_new.c" -o "$win_t/ar_sub/a_new.o"

# rcS: no '/' symbol index member
"$mold_ar" rcS "$win_t/noindex.a" "$win_t/ar_sub/a.o" "$win_t/ar_sub/b.o"
"$py_bin" -c "
d = open('$win_t/noindex.a', 'rb').read(68)
assert d[:8] == b'!<arch>\n', d[:8]
assert d[8:24].rstrip() != b'/', d[8:24]
"

# rcP: full path stored
"$mold_ar" rcP "$win_t/fullpath.a" "$win_t/ar_sub/a.o"
"$mold_ar" t "$win_t/fullpath.a" | grep -q "ar_sub"

# rcL / qcL: flatten nested archive
"$mold_ar" rcs "$win_t/base.a" "$win_t/ar_sub/a.o" "$win_t/ar_sub/b.o"
"$mold_ar" rcL "$win_t/flat_r.a" "$win_t/base.a" "$win_t/ar_sub/b.o"
test "$("$mold_ar" t "$win_t/flat_r.a" | wc -l)" -eq 2
"$mold_ar" qcL "$win_t/flat_q.a" "$win_t/base.a" "$win_t/ar_sub/b.o"
test "$("$mold_ar" t "$win_t/flat_q.a" | wc -l)" -eq 3

# rcU + u + xo (mtime round-trip & update-only-if-newer)
"$py_bin" -c "
import os
os.utime('$win_t/ar_sub/a.o', (1700000100, 1700000100))
os.utime('$win_t/ar_sub/a_new.o', (1700000050, 1700000050))
"
"$mold_ar" rcU "$win_t/mtime.a" "$win_t/ar_sub/a.o"
cp "$win_t/ar_sub/a_new.o" "$t/ar_ext/a.o"
"$py_bin" -c "import os; os.utime('$win_t/ar_ext/a.o', (1700000050, 1700000050))"
"$mold_ar" ruU "$win_t/mtime.a" "$win_t/ar_ext/a.o"
"$mold_ar" p "$win_t/mtime.a" a.o > "$t/ar_kept.o"
cmp "$win_t/ar_kept.o" "$win_t/ar_sub/a.o"

"$py_bin" -c "import os; os.utime('$win_t/ar_ext/a.o', (1700000200, 1700000200))"
"$mold_ar" ruU "$win_t/mtime.a" "$win_t/ar_ext/a.o"
"$mold_ar" p "$win_t/mtime.a" a.o > "$t/ar_updated.o"
cmp "$win_t/ar_updated.o" "$win_t/ar_ext/a.o"

mkdir -p "$t/ar_xo"
abs_mtime=$(to_win "$(cd "$t" && pwd)/mtime.a")
(cd "$t/ar_xo" && "$mold_ar" xo "$abs_mtime" a.o)
"$py_bin" -c "
import os
mt = int(os.stat('$win_t/ar_xo/a.o').st_mtime)
assert mt == 1700000200, mt
"

# Missing member errors in t, p, x, d
not "$mold_ar" t "$win_t/base.a" nope.o 2>/dev/null
not "$mold_ar" p "$win_t/base.a" nope.o >/dev/null 2>&1
not "$mold_ar" x "$win_t/base.a" nope.o 2>/dev/null
not "$mold_ar" d "$win_t/base.a" nope.o 2>/dev/null

# Corrupt COFF object must fail instead of silently dropping symbols
"$py_bin" -c "
open('$win_t/corrupt.obj', 'wb').write(b'\x64\x86\x05\x00' + b'\x00' * 8)
"
not "$mold_ar" rcs "$win_t/corrupt.a" "$win_t/corrupt.obj" 2>/dev/null

# m / mb / ma positioning and -M MRI script
"$mold_ar" rcs "$win_t/mv.a" "$win_t/ar_sub/a.o" "$win_t/ar_sub/b.o"
"$mold_ar" mb a.o "$win_t/mv.a" b.o
test "$("$mold_ar" t "$win_t/mv.a" | head -n1 | tr -d '\r')" = "b.o"
"$mold_ar" ma a.o "$win_t/mv.a" b.o
test "$("$mold_ar" t "$win_t/mv.a" | head -n1 | tr -d '\r')" = "a.o"
cat <<EOF | "$mold_ar" -M
CREATE $win_t/mri.a
ADDMOD $win_t/ar_sub/a.o
ADDLIB $win_t/base.a
DELETE b.o
SAVE
END
EOF
test "$("$mold_ar" t "$win_t/mri.a" | wc -l)" -eq 2

# -----------------------------------------------------------------------------
# 5. /exclude-symbols in .drectve (MinGW DLL auto-export)
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/exdir.c"
int public_sym(void) { return 7; }
int hidden_sym(void) { return 8; }
__asm__(".section .drectve,\"yn\"\n.ascii \" /exclude-symbols:hidden_sym\"\n");
EOF
"$clang_bin" -O2 -c "$win_t/exdir.c" -o "$win_t/exdir.obj"
"$MOLD" -m i386pep -shared --export-all-symbols --no-entry \
  "$win_t/exdir.obj" -o "$win_t/exdir.dll"
"$readobj" --coff-exports "$win_t/exdir.dll" > "$t/exdir_exp.txt"
grep -q "Name: public_sym" "$t/exdir_exp.txt"
not grep -q "Name: hidden_sym" "$t/exdir_exp.txt"

# -----------------------------------------------------------------------------
# 6. /force:no resets /force
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/f_undef.c"
extern int missing_force_sym(void);
int mainCRTStartup(void) { return 0; }
int dead_caller(void) { return missing_force_sym(); }
EOF
"$clang_bin" -c "$win_t/f_undef.c" -o "$win_t/f_undef.obj"
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /force \
  "$win_t/f_undef.obj" "/out:$win_t/f_ok.exe" 2>/dev/null
not "$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /force /force:no \
  "$win_t/f_undef.obj" "/out:$win_t/f_fail.exe" 2>/dev/null

# -----------------------------------------------------------------------------
# 7. PE32 overflow guard on OptionalHeader32 + MinGW typo rejection
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/p32.c"
int mainCRTStartup(void) { return 0; }
EOF
if "$clang_bin" --target=i686-pc-windows-msvc -c "$win_t/p32.c" -o "$win_t/p32.obj" 2>/dev/null; then
  not "$LLD_LINK_MOLD" /nologo /subsystem:console /entry:_mainCRTStartup \
    /machine:x86 /base:0x140000000 "$win_t/p32.obj" "/out:$win_t/p32.exe" 2>"$t/p32.err"
  grep -qiE "4 GiB|32 bits" "$t/p32.err"
fi
not "$MOLD" -m i386pep --major-bogus=1 "$win_t/repro.obj" -o "$win_t/bogus.exe" 2>/dev/null

# -----------------------------------------------------------------------------
# 8. ARM64 delay-load DELAY_UNWIND + PAGEOFFSET_12A/12L addend
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/a64_dll.c"
__declspec(dllexport) int a64_add(int x) { return x + 1; }
EOF
cat <<'EOF' > "$t/a64_main.c"
extern int a64_add(int x);
struct Big { int a; int b; int c; int d; };
struct Big g_big = {1, 2, 3, 4};
void *__delayLoadHelper2(void *d, void *i) { (void)d; (void)i; return 0; }
int mainCRTStartup(void) { return a64_add(g_big.d); }
EOF
if "$clang_bin" --target=aarch64-pc-windows-msvc -c -O2 "$win_t/a64_dll.c" -o "$win_t/a64_dll.obj" 2>/dev/null; then
  "$clang_bin" --target=aarch64-pc-windows-msvc -c -O2 "$win_t/a64_main.c" -o "$win_t/a64_main.obj"
  "$LLD_LINK_MOLD" /nologo /dll /noentry /machine:arm64 \
    "$win_t/a64_dll.obj" "/out:$win_t/a64_dll.dll" "/implib:$win_t/a64_dll.lib"
  "$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /machine:arm64 \
    /delayload:a64_dll.dll "$win_t/a64_main.obj" "$win_t/a64_dll.lib" "/out:$win_t/a64_main.exe"
  "$readobj" --unwind "$win_t/a64_main.exe" > "$t/a64_unwind.txt"
  grep -q "FunctionLength: 112" "$t/a64_unwind.txt"
  grep -q "FrameSize: 224" "$t/a64_unwind.txt"
  grep -q "stp x29, lr, \[sp, #-224\]!" "$t/a64_unwind.txt"
fi

# -----------------------------------------------------------------------------
# 9. infer_machine from LLVM bitcode (aarch64 without explicit /machine:)
# -----------------------------------------------------------------------------
if "$clang_bin" --target=aarch64-pc-windows-msvc -flto=thin -c -O2 "$win_t/p32.c" -o "$win_t/a64.bc" 2>/dev/null; then
  if "$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup \
    "$win_t/a64.bc" "/out:$win_t/a64_bc.exe" 2>"$t/a64_bc.err"; then
    "$readobj" --file-headers "$win_t/a64_bc.exe" | grep -q "IMAGE_FILE_MACHINE_ARM64"
  else
    grep -qiE "LTO|libLTO" "$t/a64_bc.err"
  fi
fi
