#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
clangxx_bin=$(command -v clang++ || true)
clangcl_bin=$(command -v clang-cl || true)
readobj=$(command -v llvm-readobj || true)
pdbutil=$(command -v llvm-pdbutil || true)
cmake_bin=$(command -v cmake || true)
ninja_bin=$(command -v ninja || true)
cargo_bin=$(command -v cargo || true)
gpp_bin=$(command -v g++ || command -v "$MINGW_TRIPLE-g++" || true)
dlltool_gnu=$(command -v dlltool || command -v "$MINGW_TRIPLE-dlltool" || true)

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

# -----------------------------------------------------------------------------
# 1. MinGW export flags (--output-def, --kill-at, --exclude-all-symbols,
#    --exclude-symbols, --exclude-libs, --icf all, i386pe & arm64pe parsing)
# -----------------------------------------------------------------------------
cat <<'EOF' > "$t/ex_a.c"
int pub_fn(int x) { return x + 1; }
int hidden_fn(int x) { return x * 2; }
int dup_a(int x) { return x + 42; }
int dup_b(int x) { return x + 42; }
int pub_var = 55;
EOF

cat <<'EOF' > "$t/ex_lib.c"
int lib_fn(int x) { return x + 9; }
EOF

"$clang_bin" -O2 -ffunction-sections -c "$t/ex_a.c" -o "$t/ex_a.o"
"$clang_bin" -O2 -c "$t/ex_lib.c" -o "$t/ex_lib.o"
llvm-ar rcs "$t/libexcluded.a" "$t/ex_lib.o"

# 1a. Auto-export + --output-def + --exclude-symbols + --exclude-libs + --icf all
"$MOLD" --flavor mingw -m i386pep -shared --no-entry \
  --export-all-symbols \
  --exclude-symbols=hidden_fn \
  --exclude-libs=libexcluded.a \
  --icf all --gc-sections \
  -u lib_fn \
  "--output-def=$win_t/gen.def" \
  "--out-implib=$win_t/libgen.dll.a" \
  "$win_t/ex_a.o" "$win_t/libexcluded.a" \
  -o "$win_t/gen.dll"

grep -q "pub_fn @" "$t/gen.def"
grep -q "pub_var @.* DATA" "$t/gen.def"
! grep -q "hidden_fn" "$t/gen.def"
! grep -q "lib_fn" "$t/gen.def"

# Check dup_a and dup_b folded to the same RVA via `--icf all`
"$readobj" --coff-exports "$t/gen.dll" > "$t/gen_exp.ro"
rva_a=$(awk '/Name: dup_a/{f=1} f && /RVA:/{print $2; exit}' "$t/gen_exp.ro")
rva_b=$(awk '/Name: dup_b/{f=1} f && /RVA:/{print $2; exit}' "$t/gen_exp.ro")
[ -n "$rva_a" ] && [ "$rva_a" = "$rva_b" ]

# 1b. --exclude-all-symbols disables auto-export, keeps explicit .def export
cat <<'EOF' > "$t/only_one.def"
LIBRARY only_one.dll
EXPORTS
  pub_fn
EOF
"$MOLD" --flavor mingw -m i386pep -shared --no-entry \
  --exclude-all-symbols \
  "$win_t/only_one.def" \
  "--output-def=$win_t/only_one_out.def" \
  "$win_t/ex_a.o" \
  -o "$win_t/only_one.dll"
grep -q "pub_fn @" "$t/only_one_out.def"
! grep -q "pub_var" "$t/only_one_out.def"

# 1c. i386pe (32-bit MinGW) --kill-at strips @<digits> stdcall suffix from export
cat <<'EOF' > "$t/std32.c"
__attribute__((stdcall)) int my_stdcall(int a, int b) { return a + b; }
EOF
"$clang_bin" -target i686-pc-windows-gnu -O2 -c "$t/std32.c" -o "$t/std32.o"
"$MOLD" --flavor mingw -m i386pe -shared --no-entry \
  --export-all-symbols --kill-at \
  "--output-def=$win_t/std32.def" \
  "$win_t/std32.o" \
  -o "$win_t/std32.dll"
grep -qE 'my_stdcall @[0-9]+' "$t/std32.def"
! grep -q '@8' "$t/std32.def"

# -----------------------------------------------------------------------------
# 2. GNU mingw64 gcc/g++ + classic GNU dlltool `.dll.a` (.idata$2..$7 + auto-import)
# -----------------------------------------------------------------------------
if [ -x "$gpp_bin" ] && [ -x "$dlltool_gnu" ]; then
  mkdir -p "$t/gcc_bin"
  cp "$MOLD" "$t/gcc_bin/ld.exe"
  gcc_bin_win=$(to_win "$t/gcc_bin")

  cat <<'EOF' > "$t/gnu_lib.cpp"
#include <string>
int gnu_add(int a, int b) { return a + b; }
std::string gnu_banner() { return "gnu_dlltool_ok"; }
int gnu_data = 88;
EOF

  "$gpp_bin" -O2 -shared "-B$gcc_bin_win" \
    "-Wl,--output-def=$win_t/gnu_lib.def" \
    "$win_t/gnu_lib.cpp" -o "$win_t/gnu_lib.dll"

  grep -q "_Z7gnu_addii" "$t/gnu_lib.def"
  grep -q "gnu_data @.* DATA" "$t/gnu_lib.def"
  ! grep -q "_CRT_INIT" "$t/gnu_lib.def"

  "$dlltool_gnu" -d "$win_t/gnu_lib.def" -D "gnu_lib.dll" -l "$win_t/libgnu_lib.dll.a"

  cat <<'EOF' > "$t/gnu_app.cpp"
#include <iostream>
#include <string>
int gnu_add(int a, int b);
std::string gnu_banner();
extern int gnu_data;
int main() {
  std::cout << gnu_banner() << " " << gnu_add(5, 6) << " " << gnu_data << "\n";
  return (gnu_add(5, 6) == 11 && gnu_data == 88) ? 0 : 1;
}
EOF

  "$gpp_bin" -O2 "-B$gcc_bin_win" -Wl,--gc-sections \
    "$win_t/gnu_app.cpp" "$win_t/libgnu_lib.dll.a" -o "$win_t/gnu_app.exe"

  "$t/gnu_app.exe" > "$t/gnu_out.txt"
  grep -q '^gnu_dlltool_ok 11 88$' "$t/gnu_out.txt"
fi

# -----------------------------------------------------------------------------
# 3. clang-cl + mold (lld-link flavor) with CodeView /Zi -> PDB
# -----------------------------------------------------------------------------
if [ -n "$clangcl_bin" ] && [ -n "$pdbutil" ]; then
  cat <<'EOF' > "$t/cl_test.cpp"
struct Box { int w; int h; };
int area(Box b) { return b.w * b.h; }
int main() { Box b{6, 7}; return area(b) == 42 ? 0 : 1; }
EOF
  "$clangcl_bin" /c /Zi /O2 "$win_t/cl_test.cpp" "/Fo$win_t/cl_test.obj" "/Fd$win_t/cl_vc.pdb" || \
  "$clangcl_bin" /c /Z7 /O2 "$win_t/cl_test.cpp" "/Fo$win_t/cl_test.obj"
  "$LLD_LINK_MOLD" /nologo /machine:x64 /debug "/pdb:$win_t/cl_test.pdb" \
    /entry:main /subsystem:console "/out:$win_t/cl_test.exe" "$win_t/cl_test.obj"
  "$t/cl_test.exe"
  "$pdbutil" dump --summary --publics "$t/cl_test.pdb" | grep -q "area"
fi

# -----------------------------------------------------------------------------
# 4. CMake + Ninja + clang++ (`WINDOWS_EXPORT_ALL_SYMBOLS ON`)
# -----------------------------------------------------------------------------
if [ -n "$cmake_bin" ] && [ -n "$ninja_bin" ]; then
  mkdir -p "$t/cm_src" "$t/cm_bld"
  cat <<'EOF' > "$t/cm_src/CMakeLists.txt"
cmake_minimum_required(VERSION 3.16)
project(mold_win_cmake LANGUAGES CXX)
add_library(cm_dll SHARED lib.cpp)
set_target_properties(cm_dll PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
add_executable(cm_app main.cpp)
target_link_libraries(cm_app PRIVATE cm_dll)
EOF
  echo 'int cm_calc(int x) { return x * 3 + 1; }' > "$t/cm_src/lib.cpp"
  echo 'int cm_calc(int x); int main() { return cm_calc(10) == 31 ? 0 : 1; }' > "$t/cm_src/main.cpp"
  "$cmake_bin" -S "$win_t/cm_src" -B "$win_t/cm_bld" -G Ninja \
    "-DCMAKE_CXX_COMPILER=$(to_win "$clangxx_bin")" \
    "-DCMAKE_SHARED_LINKER_FLAGS=-fuse-ld=$mold_fwd" \
    "-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=$mold_fwd" > "$t/cmake_cfg.txt"
  "$cmake_bin" --build "$win_t/cm_bld" > "$t/cmake_bld.txt"
  "$t/cm_bld/cm_app.exe"
fi

# -----------------------------------------------------------------------------
# 5. Cargo (`x86_64-pc-windows-gnullvm`) end-to-end build & run
# -----------------------------------------------------------------------------
if [ -n "$cargo_bin" ]; then
  mkdir -p "$t/cg_proj/src"
  cat <<'EOF' > "$t/cg_proj/Cargo.toml"
[package]
name = "mold_phase7_cargo"
version = "0.1.0"
edition = "2024"

[workspace]
EOF
  cat <<'EOF' > "$t/cg_proj/src/main.rs"
fn main() {
    let vals = vec![11, 13, 18];
    assert_eq!(vals.iter().sum::<i32>(), 42);
    println!("cargo_gnullvm_ok");
}
EOF
  RUSTFLAGS="-C link-arg=-fuse-ld=$mold_fwd" "$cargo_bin" run \
    --manifest-path "$win_t/cg_proj/Cargo.toml" | grep -q '^cargo_gnullvm_ok$'
fi
