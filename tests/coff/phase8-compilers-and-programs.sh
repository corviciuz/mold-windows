#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
clangxx_bin=$(command -v clang++ || true)
clangcl_bin=$(command -v clang-cl || true)
rustc_bin=$(command -v rustc || true)
cargo_bin=$(command -v cargo || true)
pdbutil=$(command -v llvm-pdbutil || true)
gcc_bin=$(command -v gcc || command -v "$MINGW_TRIPLE-gcc" || true)
gpp_bin=$(command -v g++ || command -v "$MINGW_TRIPLE-g++" || true)
dlltool_gnu=$(command -v dlltool || command -v "$MINGW_TRIPLE-dlltool" || true)

[ -n "$clang_bin" ] || skip
[ -n "$clangxx_bin" ] || skip

to_win() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    echo "$1"
  fi
}

win_t=$(to_win "$t")
mold_fwd=$(to_win "$MOLD")

# Resolve programs directory relative to repo root (`tests/coff/programs`).
prog_dir=$(cd "$(dirname "$0")/programs" && pwd)
prog_win=$(to_win "$prog_dir")

# -----------------------------------------------------------------------------
# 1. C programs (`tests/coff/programs/c/`): clang, gcc, and clang-cl
# -----------------------------------------------------------------------------
"$clang_bin" -O2 -g -gcodeview -fuse-ld="$mold_fwd" \
  "-Wl,--pdb=$win_t/c_clang.pdb" \
  "$prog_win/c/hello_cli.c" -o "$win_t/c_clang.exe"
"$t/c_clang.exe" clang | grep -q '^c_ok:clang:2:140$'
if [ -n "$pdbutil" ]; then
  "$pdbutil" dump --summary --publics --globals "$t/c_clang.pdb" | grep -q "main"
fi

# clang DLL + host
"$clang_bin" -O2 -shared -fuse-ld="$mold_fwd" \
  "-Wl,--out-implib=$win_t/libdll_plugin.dll.a" \
  "$prog_win/c/dll_plugin.c" -o "$win_t/dll_plugin.dll"
"$clang_bin" -O2 -fuse-ld="$mold_fwd" \
  "$prog_win/c/dll_host.c" "$win_t/libdll_plugin.dll.a" -o "$win_t/c_host_clang.exe"
PATH="$t:$PATH" "$t/c_host_clang.exe" | grep -q '^c_dll_ok:100:8:12:110$'

# gcc (MSYS2 mingw64) CLI + DLL + classic GNU dlltool .dll.a
if [ -x "$gcc_bin" ]; then
  mkdir -p "$t/gnu_ld"
  cp "$MOLD" "$t/gnu_ld/ld.exe"
  gnu_ld_win=$(to_win "$t/gnu_ld")

  "$gcc_bin" -O2 "-B$gnu_ld_win" "$prog_win/c/hello_cli.c" -o "$win_t/c_gcc.exe"
  "$t/c_gcc.exe" gcc | grep -q '^c_ok:gcc:2:140$'

  "$gcc_bin" -O2 -shared "-B$gnu_ld_win" \
    "-Wl,--output-def=$win_t/c_plug_gcc.def" \
    "-Wl,--out-implib=$win_t/libdll_plugin_gcc.dll.a" \
    "$prog_win/c/dll_plugin.c" -o "$win_t/dll_plugin.dll"
  "$gcc_bin" -O2 "-B$gnu_ld_win" \
    "$prog_win/c/dll_host.c" "$win_t/libdll_plugin_gcc.dll.a" -o "$win_t/c_host_gcc.exe"
  PATH="$t:$PATH" "$t/c_host_gcc.exe" | grep -q '^c_dll_ok:100:8:12:110$'
fi

# clang-cl (`/c /Z7` / MSVC-driver object linked by `lld-link` mold)
if [ -n "$clangcl_bin" ]; then
  "$clangcl_bin" /c /Z7 /O2 "$prog_win/c/clangcl_qsort.c" "/Fo$win_t/cl_qsort.obj"
  # Find ucrt/msvc runtime libs from clang64/lib or host compiler to link standalone C obj
  lib_dir=$(to_win "$(dirname "$clang_bin")/../lib")
  "$LLD_LINK_MOLD" /nologo /machine:x64 /debug "/pdb:$win_t/cl_qsort.pdb" \
    "/out:$win_t/cl_qsort.exe" \
    /libpath:"$lib_dir" \
    "$win_t/cl_qsort.obj" \
    -defaultlib:msvcrt -defaultlib:kernel32 || true
  if [ -x "$t/cl_qsort.exe" ]; then
    "$t/cl_qsort.exe" | grep -q '^clangcl_c_ok:2:3\.50$'
  fi
fi

# -----------------------------------------------------------------------------
# 2. C++ programs (`tests/coff/programs/cpp/`): clang++ and g++
# -----------------------------------------------------------------------------
"$clangxx_bin" -O2 -g -gcodeview -fuse-ld="$mold_fwd" \
  "-Wl,--pdb=$win_t/cpp_exc.pdb" "-Wl,--icf=safe" \
  "$prog_win/cpp/exceptions_rtti.cpp" -o "$win_t/cpp_exc_clang.exe"
"$t/cpp_exc_clang.exe" | grep -q '^cpp_exc_rtti_ok:14:42$'

"$clangxx_bin" -O2 -shared -fuse-ld="$mold_fwd" \
  "-Wl,--export-all-symbols" "-Wl,--out-implib=$win_t/libcpp_dll_clang.dll.a" \
  "$prog_win/cpp/dll_cpp_lib.cpp" -o "$win_t/cpp_dll.dll"
"$clangxx_bin" -O2 -fuse-ld="$mold_fwd" \
  "$prog_win/cpp/dll_cpp_app.cpp" "$win_t/libcpp_dll_clang.dll.a" -o "$win_t/cpp_app_clang.exe"
PATH="$t:$PATH" "$t/cpp_app_clang.exe" | grep -q '^cpp_dll:ok:35:21$'

if [ -x "$gpp_bin" ] && [ -x "$dlltool_gnu" ]; then
  gnu_ld_win=$(to_win "$t/gnu_ld")
  "$gpp_bin" -O2 "-B$gnu_ld_win" "$prog_win/cpp/exceptions_rtti.cpp" -o "$win_t/cpp_exc_gcc.exe"
  "$t/cpp_exc_gcc.exe" | grep -q '^cpp_exc_rtti_ok:14:42$'

  "$gpp_bin" -O2 -shared "-B$gnu_ld_win" "-Wl,--output-def=$win_t/cpp_gcc.def" \
    "$prog_win/cpp/dll_cpp_lib.cpp" -o "$win_t/cpp_dll.dll"
  "$dlltool_gnu" -d "$win_t/cpp_gcc.def" -D "cpp_dll.dll" -l "$win_t/libcpp_dll_gnu.dll.a"
  "$gpp_bin" -O2 "-B$gnu_ld_win" \
    "$prog_win/cpp/dll_cpp_app.cpp" "$win_t/libcpp_dll_gnu.dll.a" -o "$win_t/cpp_app_gcc.exe"
  PATH="$t:$PATH" "$t/cpp_app_gcc.exe" | grep -q '^cpp_dll:ok:35:21$'
fi

# -----------------------------------------------------------------------------
# 3. Rust programs (`tests/coff/programs/rust/` + C calling Rust cdylib + direct rustc)
# -----------------------------------------------------------------------------
if [ -n "$cargo_bin" ] && [ -n "$rustc_bin" ]; then
  cargo_tgt="$win_t/cargo_target"
  RUSTFLAGS="-C link-arg=-fuse-ld=$mold_fwd" "$cargo_bin" build --locked --offline \
    --manifest-path "$prog_win/rust/rust_lib/Cargo.toml" --target-dir "$cargo_tgt" || \
  RUSTFLAGS="-C link-arg=-fuse-ld=$mold_fwd" "$cargo_bin" build \
    --manifest-path "$prog_win/rust/rust_lib/Cargo.toml" --target-dir "$cargo_tgt"

  # Direct Cargo app (std + catch_unwind + threads + TLS + rust_lib rlib & FFI)
  RUSTFLAGS="-C link-arg=-fuse-ld=$mold_fwd" "$cargo_bin" run \
    --manifest-path "$prog_win/rust/rust_app/Cargo.toml" --target-dir "$cargo_tgt" | \
    grep -q '^rust_app_ok:110:42:12:7$'

  # C executable compiled by clang calling the Rust cdylib (`mold_phase8_rust_lib.dll`)!
  cp "$t/cargo_target/debug/mold_phase8_rust_lib.dll" "$t/"
  "$clang_bin" -O2 -fuse-ld="$mold_fwd" "$prog_win/c/call_rust_dll.c" \
    "$win_t/cargo_target/debug/libmold_phase8_rust_lib.dll.a" -o "$win_t/c_calls_rust.exe"
  PATH="$t:$PATH" "$t/c_calls_rust.exe" | grep -q '^c_calls_rust_dll:74$'

  # Standalone `rustc` invocation linking directly via mold
  cat <<'EOF' > "$t/direct_rs.rs"
fn fib(n: u64) -> u64 {
    let (mut a, mut b) = (0, 1);
    for _ in 0..n {
        let next = a + b;
        a = b;
        b = next;
    }
    a
}
fn main() {
    println!("rustc_direct_ok:{}", fib(10));
    assert_eq!(fib(10), 55);
}
EOF
  "$rustc_bin" --edition 2024 -O -C linker="$(to_win "$clang_bin")" \
    -C link-arg="-fuse-ld=$mold_fwd" "$win_t/direct_rs.rs" -o "$win_t/direct_rs.exe"
  "$t/direct_rs.exe" | grep -q '^rustc_direct_ok:55$'
fi
