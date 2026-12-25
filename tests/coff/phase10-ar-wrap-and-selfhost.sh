#!/bin/bash
. "$(dirname "$0")/common.inc"

clang_bin=$(command -v clang || true)
clangxx_bin=$(command -v clang++ || true)
gcc_bin=$(command -v gcc || command -v "$MINGW_TRIPLE-gcc" || true)
gpp_bin=$(command -v g++ || command -v "$MINGW_TRIPLE-g++" || true)
rustc_bin=$(command -v rustc || true)
readobj=$(command -v llvm-readobj || true)
nm_bin=$(command -v llvm-nm || command -v nm || true)
nvcc_bin=$(command -v nvcc || true)
py_bin=$(command -v python3 || command -v python || true)

[ -n "$clang_bin" ] || skip
[ -n "$clangxx_bin" ] || skip
[ -n "$readobj" ] || skip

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
mold_lib="${MOLD_LIB:-$mold_dir/mold-lib$EXE_SUFFIX}"

if [ ! -f "$mold_ar" ]; then
  cp "$MOLD" "$t/mold-ar$EXE_SUFFIX"
  mold_ar="$t/mold-ar$EXE_SUFFIX"
fi
if [ ! -f "$mold_lib" ]; then
  cp "$MOLD" "$t/mold-lib$EXE_SUFFIX"
  mold_lib="$t/mold-lib$EXE_SUFFIX"
fi

# -----------------------------------------------------------------------------
# 1. Real mold-ar drop-in (rcs, cq+s, t/tv, r, d, x, p, --thin) + clang/gcc/rustc
# -----------------------------------------------------------------------------
mkdir -p "$t/ar_src" "$t/ar_sub" "$t/ar_ext" "$t/gnu_ld"
cp "$MOLD" "$t/gnu_ld/ld$EXE_SUFFIX"
gnu_ld_win=$(to_win "$t/gnu_ld")

cat <<'EOF' > "$t/ar_src/very_long_math_add_unit.c"
int math_add(int a, int b) { return a + b; }
EOF
cat <<'EOF' > "$t/ar_src/very_long_math_mul_unit.c"
int math_mul(int a, int b) { return a * b; }
EOF
cat <<'EOF' > "$t/ar_src/extra_remove_me.c"
int extra_dead(void) { return -99; }
EOF
cat <<'EOF' > "$t/ar_sub/very_long_math_add_unit.c"
int math_add(int a, int b) { return a + b + 100; }
EOF
cat <<'EOF' > "$t/ar_src/main.c"
int math_add(int a, int b);
int math_mul(int a, int b);
int main(void) { return (math_add(3, 4) == 107 && math_mul(6, 7) == 42) ? 0 : 1; }
EOF

"$clang_bin" -O2 -c "$win_t/ar_src/very_long_math_add_unit.c" -o "$win_t/ar_src/very_long_math_add_unit.o"
"$clang_bin" -O2 -c "$win_t/ar_src/very_long_math_mul_unit.c" -o "$win_t/ar_src/very_long_math_mul_unit.o"
"$clang_bin" -O2 -c "$win_t/ar_src/extra_remove_me.c" -o "$win_t/ar_src/extra_remove_me.o"
"$clang_bin" -O2 -c "$win_t/ar_sub/very_long_math_add_unit.c" -o "$win_t/ar_sub/very_long_math_add_unit.o"

# Exact cc-rs flow: cq then s
"$mold_ar" cq "$win_t/libmath.a" \
  "$win_t/ar_src/very_long_math_add_unit.o" \
  "$win_t/ar_src/very_long_math_mul_unit.o" \
  "$win_t/ar_src/extra_remove_me.o"
"$mold_ar" s "$win_t/libmath.a"

# Replace add unit in place with ar r, delete extra with ar d
"$mold_ar" r "$win_t/libmath.a" "$win_t/ar_sub/very_long_math_add_unit.o"
"$mold_ar" d "$win_t/libmath.a" extra_remove_me.o

"$mold_ar" t "$win_t/libmath.a" > "$t/ar_list.txt"
grep -q "very_long_math_add_unit.o" "$t/ar_list.txt"
grep -q "very_long_math_mul_unit.o" "$t/ar_list.txt"
not grep -q "extra_remove_me.o" "$t/ar_list.txt"
"$mold_ar" tv "$win_t/libmath.a" | grep -q "rw-r--r--"

# Extract and print check
abs_lib=$(to_win "$(cd "$t" && pwd)/libmath.a")
(cd "$t/ar_ext" && "$mold_ar" x "$abs_lib" very_long_math_mul_unit.o)
cmp "$t/ar_ext/very_long_math_mul_unit.o" "$t/ar_src/very_long_math_mul_unit.o"
"$mold_ar" p "$win_t/libmath.a" very_long_math_mul_unit.o > "$t/ar_p.o"
cmp "$t/ar_p.o" "$t/ar_src/very_long_math_mul_unit.o"

if [ -n "$nm_bin" ]; then
  "$nm_bin" "$win_t/libmath.a" | grep -q "math_add"
fi

# Link with clang + mold
"$clang_bin" -O2 "-fuse-ld=$mold_fwd" "$win_t/ar_src/main.c" "$win_t/libmath.a" -o "$win_t/ar_clang.exe"
"$t/ar_clang.exe"

# Thin archive created by mold-ar --thin
"$mold_ar" rcs --thin "$win_t/libmath_thin.a" \
  "$win_t/ar_sub/very_long_math_add_unit.o" \
  "$win_t/ar_src/very_long_math_mul_unit.o"
"$clang_bin" -O2 "-fuse-ld=$mold_fwd" "$win_t/ar_src/main.c" "$win_t/libmath_thin.a" -o "$win_t/ar_thin.exe"
"$t/ar_thin.exe"

# Real gcc + mold-ar
if [ -x "$gcc_bin" ]; then
  "$gcc_bin" -O2 -c "$win_t/ar_sub/very_long_math_add_unit.c" -o "$win_t/ar_sub/g_add.o"
  "$gcc_bin" -O2 -c "$win_t/ar_src/very_long_math_mul_unit.c" -o "$win_t/ar_src/g_mul.o"
  "$mold_ar" rcs "$win_t/libmath_gcc.a" "$win_t/ar_sub/g_add.o" "$win_t/ar_src/g_mul.o"
  "$gcc_bin" -O2 "-B$gnu_ld_win" "$win_t/ar_src/main.c" "$win_t/libmath_gcc.a" -o "$win_t/ar_gcc.exe"
  "$t/ar_gcc.exe"
fi

# Real rustc linking static C library built by mold-ar
if [ -n "$rustc_bin" ]; then
  cat <<'EOF' > "$t/ar_rs.rs"
unsafe extern "C" {
    fn math_add(a: i32, b: i32) -> i32;
    fn math_mul(a: i32, b: i32) -> i32;
}
fn main() {
    let sum = unsafe { math_add(3, 4) };
    let prod = unsafe { math_mul(6, 7) };
    assert_eq!(sum, 107);
    assert_eq!(prod, 42);
}
EOF
  "$rustc_bin" --edition 2024 --target x86_64-pc-windows-gnullvm -O \
    -C "link-arg=-fuse-ld=$mold_fwd" \
    -L "native=$win_t" -l static=math \
    "$win_t/ar_rs.rs" -o "$win_t/ar_rs.exe"
  "$t/ar_rs.exe"
fi

# -----------------------------------------------------------------------------
# 2. mold-lib /REMOVE: and /EXTRACT:
# -----------------------------------------------------------------------------
"$mold_lib" /nologo "/out:$win_t/mlib.lib" \
  "$win_t/ar_sub/very_long_math_add_unit.o" \
  "$win_t/ar_src/very_long_math_mul_unit.o" \
  "$win_t/ar_src/extra_remove_me.o"
"$mold_lib" /nologo /remove:extra_remove_me.o "/out:$win_t/mlib_rm.lib" "$win_t/mlib.lib"
"$mold_lib" /nologo /list "$win_t/mlib_rm.lib" > "$t/mlib_list.txt"
grep -q "very_long_math_add_unit.o" "$t/mlib_list.txt"
not grep -q "extra_remove_me.o" "$t/mlib_list.txt"
"$mold_lib" /nologo /extract:very_long_math_mul_unit.o "/out:$win_t/mlib_ext.o" "$win_t/mlib_rm.lib"
cmp "$t/mlib_ext.o" "$t/ar_src/very_long_math_mul_unit.o"

# -----------------------------------------------------------------------------
# 3. --wrap=<sym> + __real_<sym> (clang and gcc)
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/wrap_real.c"
int compute_val(int x) { return x + 10; }
EOF
cat <<'EOF' > "$t/wrap_impl.c"
int __real_compute_val(int x);
int __wrap_compute_val(int x) { return __real_compute_val(x) * 2; }
EOF
cat <<'EOF' > "$t/wrap_main.c"
int compute_val(int x);
int main(void) { return compute_val(5) == 30 ? 0 : 1; }
EOF

"$clang_bin" -O2 "-fuse-ld=$mold_fwd" -Wl,--wrap=compute_val \
  "$win_t/wrap_real.c" "$win_t/wrap_impl.c" "$win_t/wrap_main.c" -o "$win_t/wrap_clang.exe"
"$t/wrap_clang.exe"

if [ -x "$gcc_bin" ]; then
  "$gcc_bin" -O2 "-B$gnu_ld_win" -Wl,--wrap=compute_val \
    "$win_t/wrap_real.c" "$win_t/wrap_impl.c" "$win_t/wrap_main.c" -o "$win_t/wrap_gcc.exe"
  "$t/wrap_gcc.exe"
fi

# -----------------------------------------------------------------------------
# 4. --sysroot + -L=/sub resolution
# -----------------------------------------------------------------------------
mkdir -p "$t/fake_sys/sub"
cp "$t/libmath.a" "$t/fake_sys/sub/libmath_sys.a"
"$clang_bin" -O2 "-fuse-ld=$mold_fwd" "-Wl,--sysroot=$win_t/fake_sys" "-Wl,-L=/sub" \
  "$win_t/ar_src/main.c" -lmath_sys -o "$win_t/sysroot_app.exe"
"$t/sysroot_app.exe"

# -----------------------------------------------------------------------------
# 5. --icf=all: 0 duplicate .pdata entries, no separate .ctors/.dtors,
#    C++ global ctor/dtor + exceptions
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/icf_pdata.cpp"
#include <stdexcept>
static int g_ctor = 0;
__attribute__((constructor)) static void c_ctor() { g_ctor += 10; }
struct Guard {
  Guard() { g_ctor += 32; }
  ~Guard() {}
} g_guard;
__attribute__((noinline)) int dup1(int x) { return x * 7 + 3; }
__attribute__((noinline)) int dup2(int x) { return x * 7 + 3; }
__attribute__((noinline)) int dup3(int x) { return x * 7 + 3; }
__attribute__((noinline)) int dup4(int x) { return x * 7 + 3; }
__attribute__((noinline)) int throws_fn(int x) {
  if (x > 0) throw std::runtime_error("ok");
  return 0;
}
int main() {
  int caught = 0;
  try {
    throws_fn(1);
  } catch (const std::runtime_error&) {
    caught = 1;
  }
  int s = dup1(1) + dup2(1) + dup3(1) + dup4(1);
  return (g_ctor == 42 && caught == 1 && s == 40) ? 0 : 1;
}
EOF

"$clangxx_bin" -O2 -ffunction-sections "-fuse-ld=$mold_fwd" -Wl,--icf=all \
  "$win_t/icf_pdata.cpp" -o "$win_t/icf_pdata.exe"
"$t/icf_pdata.exe"

"$readobj" --sections "$win_t/icf_pdata.exe" > "$t/icf_sections.txt"
not grep -qE "Name: \.(ctors|dtors)" "$t/icf_sections.txt"

if [ -n "$py_bin" ]; then
  "$py_bin" - "$win_t/icf_pdata.exe" "$t/icf_sections.txt" <<'PY'
import re, struct, sys
exe_path, sec_path = sys.argv[1], sys.argv[2]
txt = open(sec_path, 'r', encoding='utf-8').read()
m = re.search(r'Name: \.pdata.*?VirtualSize: (0x[0-9A-Fa-f]+).*?PointerToRawData: (0x[0-9A-Fa-f]+)', txt, re.S)
assert m, ".pdata section missing"
vsz, off = int(m.group(1), 16), int(m.group(2), 16)
with open(exe_path, 'rb') as f:
    f.seek(off)
    data = f.read(vsz)
entries = [struct.unpack_from('<III', data, i * 12) for i in range(len(data) // 12)]
uniq = len(set((b, e) for b, e, _ in entries))
overlaps = sum(1 for i in range(len(entries) - 1) if entries[i][1] > entries[i + 1][0])
assert len(entries) == uniq, f"duplicate .pdata records: total={len(entries)} unique={uniq}"
assert overlaps == 0, f"overlapping .pdata records: {overlaps}"
PY
fi

# -----------------------------------------------------------------------------
# 6. g++ real C++ exceptions + global ctor/dtor linked by mold
# -----------------------------------------------------------------------------
if [ -x "$gpp_bin" ]; then
  "$gpp_bin" -O2 -ffunction-sections "-B$gnu_ld_win" -Wl,--icf=all \
    "$win_t/icf_pdata.cpp" -o "$win_t/icf_pdata_gpp.exe"
  "$t/icf_pdata_gpp.exe"
fi

# -----------------------------------------------------------------------------
# 7. nvcc host-compiler check (only runs when cl.exe is installed; CUDA on
#    Windows requires MSVC cl.exe unless unsupported host compiler is allowed)
# -----------------------------------------------------------------------------
if [ -n "$nvcc_bin" ] && command -v cl >/dev/null 2>&1; then
  cat <<'EOF' > "$t/cuda_hello.cu"
#include <cstdio>
int main() { return 0; }
EOF
  "$nvcc_bin" -o "$win_t/cuda_hello.exe" "$win_t/cuda_hello.cu"
  "$t/cuda_hello.exe"
else
  echo "note: skipping nvcc link test (nvcc on Windows requires cl.exe, not installed)"
fi
