#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
clangxx_bin=$(command -v clang++ || true)
lld_link_real=$(command -v lld-link || true)
llvm_ar=$(command -v llvm-ar || true)
[ -n "$llvm_ar" ] || llvm_ar=$(command -v llvm-lib || true)
dlltool_bin=$(command -v llvm-dlltool || true)
rustc_bin=$(command -v rustc || true)

[ -n "$clang_bin" ] || skip
[ -n "$lld_link_real" ] || skip
[ -n "$llvm_ar" ] || skip
[ -n "$dlltool_bin" ] || skip

# Ensure MSYS2 / Windows PATH resolves libLTO.dll
clang_dir=$(dirname "$clang_bin")
export PATH="$clang_dir:$PATH"
if [ -d "/clang64/bin" ]; then
  export PATH="/clang64/bin:$PATH"
fi

cat <<'EOF' > "$t/k32.def"
LIBRARY KERNEL32.dll
EXPORTS
  ExitProcess
EOF
"$dlltool_bin" -m i386:x86-64 -d "$t/k32.def" -l "$t/k32.lib"

# 1. Mixed ThinLTO + bitcode archive + native COFF + /LLD-LTO-CACHE
cat <<'EOF' > "$t/bc_mod.c"
int bc_helper(int a, int b) { return a * 10 + b; }
int bc_dead(int x) { return x * 99999; }
EOF

cat <<'EOF' > "$t/bc_ar.c"
int bc_from_archive(int v) { return v + 7; }
int bc_ar_unused(int v) { return v - 99; }
EOF

cat <<'EOF' > "$t/native_caller.c"
extern int bc_helper(int a, int b);
int native_bridge(int x) {
  return bc_helper(x, 3);
}
EOF

cat <<'EOF' > "$t/bc_main.c"
#include <stdint.h>
extern void ExitProcess(uint32_t code);
extern int native_bridge(int x);
extern int bc_from_archive(int v);

int mainCRTStartup(void) {
  int a = native_bridge(4);       // 43
  int b = bc_from_archive(5);     // 12
  if (a != 43 || b != 12) {
    ExitProcess(10);
  }
  ExitProcess(0);
  return 0;
}
EOF

"$clang_bin" --target=x86_64-pc-windows-msvc -O2 -flto=thin -fno-stack-protector -ffreestanding -c "$t/bc_mod.c" -o "$t/bc_mod.obj"
"$clang_bin" --target=x86_64-pc-windows-msvc -O2 -flto=thin -fno-stack-protector -ffreestanding -c "$t/bc_ar.c" -o "$t/bc_ar.obj"
"$clang_bin" --target=x86_64-pc-windows-msvc -O2 -flto=thin -fno-stack-protector -ffreestanding -c "$t/bc_main.c" -o "$t/bc_main.obj"
"$clang_bin" --target=x86_64-pc-windows-msvc -O2 -fno-stack-protector -ffreestanding -c "$t/native_caller.c" -o "$t/native_caller.obj"

rm -f "$t/bc_lib.lib"
case "$llvm_ar" in
  *llvm-lib*) "$llvm_ar" "/out:$t/bc_lib.lib" "$t/bc_ar.obj" ;;
  *) "$llvm_ar" rcs "$t/bc_lib.lib" "$t/bc_ar.obj" ;;
esac

thin_cache="$t/thin_cache"
thin_cache_arg="$thin_cache"
if command -v cygpath >/dev/null 2>&1; then
  thin_cache_arg=$(cygpath -m "$thin_cache")
fi

"$LLD_LINK_MOLD" /nologo /subsystem:console /ltcg "/lld-lto-cache:$thin_cache_arg" \
  "$t/bc_main.obj" "$t/bc_mod.obj" "$t/native_caller.obj" "$t/bc_lib.lib" "$t/k32.lib" \
  "/out:$t/thin_app.exe"
"$t/thin_app.exe"

# Verify ThinLTO cache populated
cache_count=$(ls -1 "$thin_cache" | wc -l)
[ "$cache_count" -ge 1 ]

# Second link hits ThinLTO cache and produces working binary too
"$LLD_LINK_MOLD" /nologo /subsystem:console /ltcg "/lto-cache:$thin_cache_arg" \
  "$t/bc_main.obj" "$t/bc_mod.obj" "$t/native_caller.obj" "$t/bc_lib.lib" "$t/k32.lib" \
  "/out:$t/thin_app2.exe"
"$t/thin_app2.exe"

# 2. Fat LTO (clang -flto=full) + full-LTO bitcode archive
"$clang_bin" --target=x86_64-pc-windows-msvc -O2 -flto=full -fno-stack-protector -ffreestanding -c "$t/bc_main.c" -o "$t/full_main.obj"
"$clang_bin" --target=x86_64-pc-windows-msvc -O2 -flto=full -fno-stack-protector -ffreestanding -c "$t/bc_mod.c" -o "$t/full_mod.obj"
"$clang_bin" --target=x86_64-pc-windows-msvc -O2 -flto=full -fno-stack-protector -ffreestanding -c "$t/bc_ar.c" -o "$t/full_ar.obj"
rm -f "$t/full_lib.lib"
case "$llvm_ar" in
  *llvm-lib*) "$llvm_ar" "/out:$t/full_lib.lib" "$t/full_ar.obj" ;;
  *) "$llvm_ar" rcs "$t/full_lib.lib" "$t/full_ar.obj" ;;
esac
"$LLD_LINK_MOLD" /nologo /subsystem:console /ltcg \
  "$t/full_main.obj" "$t/full_mod.obj" "$t/native_caller.obj" "$t/full_lib.lib" "$t/k32.lib" \
  "/out:$t/full_app.exe"
"$t/full_app.exe"

# 3. C++ with clang++ -flto=thin + try/catch through GNU/MinGW driver (clang -fuse-ld=mold)
if [ -n "$clangxx_bin" ]; then
  cat <<'EOF' > "$t/cpp_a.cpp"
#include <stdexcept>
int lto_throw_if_neg(int v) {
  if (v < 0) throw std::runtime_error("lto-boom");
  return v * 3;
}
EOF
  cat <<'EOF' > "$t/cpp_b.cpp"
#include <stdexcept>
#include <cstdio>
int lto_throw_if_neg(int v);
int main() {
  int c = 0;
  try {
    lto_throw_if_neg(-5);
  } catch (const std::runtime_error& e) {
    c = (e.what()[0] == 'l') ? 1 : 0;
  }
  std::printf("cpp-lto:%d:%d\n", lto_throw_if_neg(7), c);
  return 0;
}
EOF
  "$clangxx_bin" -O2 -flto=thin -c "$t/cpp_a.cpp" -o "$t/cpp_a.o"
  "$clangxx_bin" -O2 -flto=thin -c "$t/cpp_b.cpp" -o "$t/cpp_b.o"
  "$clangxx_bin" -fuse-ld="$MOLD" -Wl,"--thinlto-cache-dir=$thin_cache_arg" "$t/cpp_a.o" "$t/cpp_b.o" -o "$t/cpp_lto.exe"
  "$t/cpp_lto.exe" | grep -q '^cpp-lto:21:1$'
fi

# 4. Rust LTO (lto=thin and lto=fat, plus linker-plugin-lto when gnullvm)
if [ -n "$rustc_bin" ]; then
  host_triple=$("$rustc_bin" -vV | sed -n 's/^host: //p')
  case "$host_triple" in
    *windows-gnullvm*)
      cat <<'EOF' > "$t/rust_lto.rs"
fn compute(v: &[i32]) -> i32 {
    v.iter().map(|x| x * 2).sum()
}
fn main() {
    let data = [1, 2, 3, 4];
    let res = std::panic::catch_unwind(|| {
        if compute(&data) == 20 { panic!("rust-lto"); }
    });
    println!("rust-lto:{}:{}", compute(&data), res.is_err());
}
EOF
      clang_win="$clang_bin"
      mold_win="$MOLD"
      if command -v cygpath >/dev/null 2>&1; then
        clang_win=$(cygpath -w "$clang_bin")
        mold_win=$(cygpath -m "$MOLD")
      fi

      "$rustc_bin" -O -C lto=thin -C "linker=$clang_win" -C "link-arg=-fuse-ld=$mold_win" \
        "$t/rust_lto.rs" -o "$t/rust_thin.exe"
      "$t/rust_thin.exe" | grep -q '^rust-lto:20:true$'

      "$rustc_bin" -O -C lto=fat -C "linker=$clang_win" -C "link-arg=-fuse-ld=$mold_win" \
        "$t/rust_lto.rs" -o "$t/rust_fat.exe"
      "$t/rust_fat.exe" | grep -q '^rust-lto:20:true$'

      "$rustc_bin" -O -C linker-plugin-lto -C lto=thin -C "linker=$clang_win" -C "link-arg=-fuse-ld=$mold_win" \
        "$t/rust_lto.rs" -o "$t/rust_plugin_thin.exe"
      "$t/rust_plugin_thin.exe" | grep -q '^rust-lto:20:true$'
      ;;
  esac
fi

# 5. Clear error diagnostic when encountering MSVC /GL (LTCG/CIL) object
printf '\x00\x00\xff\xff\x01\x00\x64\x86\x00\x00\x00\x00\x38\xfe\xb3\x0c\xa5\xd9\xab\x4d\xac\x9b\xd6\xb6\x22\x26\x53\xc2' > "$t/msvc_gl.obj"
not "$LLD_LINK_MOLD" /nologo "$t/msvc_gl.obj" "/out:$t/gl_err.exe" > "$t/gl.out" 2>&1
grep -qi "MSVC /GL" "$t/gl.out"

# 6. LLVM FAT LTO objects (-ffat-lto-objects / .llvm.lto)
if "$clang_bin" -flto -ffat-lto-objects -c -xc /dev/null -o "$t/fat_probe.o" 2>/dev/null; then
  cat <<'EOF' > "$t/fat_a.c"
int fat_compute(int x) { return x * 10 + 7; }
int fat_unused_helper(int y) { return y + 123456; }
EOF

  cat <<'EOF' > "$t/fat_b.c"
#include <stdio.h>
int fat_compute(int x);
int main(void) {
  printf("fat-lto:%d\n", fat_compute(5));
  return 0;
}
EOF

  "$clang_bin" -O2 -flto -ffat-lto-objects -c "$t/fat_a.c" -o "$t/fat_a.o"
  "$clang_bin" -O2 -flto -ffat-lto-objects -c "$t/fat_b.c" -o "$t/fat_b.o"

  if command -v llvm-readobj >/dev/null 2>&1; then
    llvm-readobj --sections "$t/fat_a.o" | grep -q '\.llvm\.lto'
  fi

  # MinGW driver: -flto -ffat-lto-objects passes --fat-lto-objects, inlining fat_compute into main
  "$clang_bin" -fuse-ld="$MOLD" -O2 -flto -ffat-lto-objects "$t/fat_a.o" "$t/fat_b.o" -o "$t/fat_mingw1.exe"
  "$t/fat_mingw1.exe" | grep -q '^fat-lto:57$'
  ! llvm-objdump -d "$t/fat_mingw1.exe" | grep -q 'call.*fat_compute'

  # Without -flto (native COFF path) or with --no-fat-lto-objects: native code retained
  "$clang_bin" -fuse-ld="$MOLD" -O2 "$t/fat_a.o" "$t/fat_b.o" -o "$t/fat_mingw2.exe"
  "$t/fat_mingw2.exe" | grep -q '^fat-lto:57$'

  "$clang_bin" -fuse-ld="$MOLD" -O2 -flto -Wl,--no-fat-lto-objects "$t/fat_a.o" "$t/fat_b.o" -o "$t/fat_mingw3.exe"
  "$t/fat_mingw3.exe" | grep -q '^fat-lto:57$'
  if command -v llvm-nm >/dev/null 2>&1; then
    llvm-nm "$t/fat_mingw3.exe" 2>/dev/null | grep -q ' fat_compute$'
  fi

  # FAT LTO object pulled from an archive
  rm -f "$t/libfat.a"
  "$llvm_ar" rcs "$t/libfat.a" "$t/fat_a.o"
  "$clang_bin" -fuse-ld="$MOLD" -O2 -flto -ffat-lto-objects "$t/fat_b.o" "$t/libfat.a" -o "$t/fat_mingw_ar.exe"
  "$t/fat_mingw_ar.exe" | grep -q '^fat-lto:57$'

  # COFF /fat-lto-objects flag + freestanding COFF fat objects
  "$clang_bin" --target=x86_64-pc-windows-msvc -O2 -flto -ffat-lto-objects -fno-stack-protector -ffreestanding -c "$t/bc_mod.c" -o "$t/fat_mod.obj"
  "$clang_bin" --target=x86_64-pc-windows-msvc -O2 -flto -ffat-lto-objects -fno-stack-protector -ffreestanding -c "$t/bc_main.c" -o "$t/fat_main.obj"
  "$LLD_LINK_MOLD" /nologo /subsystem:console /fat-lto-objects \
    "$t/fat_main.obj" "$t/fat_mod.obj" "$t/native_caller.obj" "$t/bc_lib.lib" "$t/k32.lib" \
    "/out:$t/fat_coff.exe"
  "$t/fat_coff.exe"

  # ThinLTO + FAT LTO objects (-flto=thin -ffat-lto-objects) with ThinLTO cache policy
  "$clang_bin" -O2 -flto=thin -ffat-lto-objects -c "$t/fat_a.c" -o "$t/thinfat_a.o"
  "$clang_bin" -O2 -flto=thin -ffat-lto-objects -c "$t/fat_b.c" -o "$t/thinfat_b.o"
  thin_fat_cache="$t/thin_fat_cache"
  thin_fat_cache_arg="$thin_fat_cache"
  if command -v cygpath >/dev/null 2>&1; then
    thin_fat_cache_arg=$(cygpath -m "$thin_fat_cache")
  fi
  "$clang_bin" -fuse-ld="$MOLD" -O2 -flto=thin -ffat-lto-objects \
    "-Wl,--thinlto-cache-dir=$thin_fat_cache_arg,--thinlto-cache-policy=prune_interval=10m:prune_after=1h:cache_size=50%:cache_size_bytes=512m:cache_size_files=5000" \
    "$t/thinfat_a.o" "$t/thinfat_b.o" -o "$t/thinfat1.exe"
  "$t/thinfat1.exe" | grep -q '^fat-lto:57$'
  [ "$(ls -1 "$thin_fat_cache" | wc -l)" -ge 1 ]

  # Re-link without --fat-lto-objects (fresh cache dir must stay empty since native code is used)
  rm -rf "$thin_fat_cache"
  "$clang_bin" -fuse-ld="$MOLD" -O2 -flto=thin -ffat-lto-objects \
    "-Wl,--no-fat-lto-objects,--thinlto-cache-dir=$thin_fat_cache_arg" \
    "$t/thinfat_a.o" "$t/thinfat_b.o" -o "$t/thinfat2.exe"
  "$t/thinfat2.exe" | grep -q '^fat-lto:57$'
  [ ! -d "$thin_fat_cache" ] || [ "$(ls -1 "$thin_fat_cache" | wc -l)" -eq 0 ]
fi
