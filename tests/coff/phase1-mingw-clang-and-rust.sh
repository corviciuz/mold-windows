#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
clangxx_bin=$(command -v clang++ || true)
rustc_bin=$(command -v rustc || true)
readobj=$(command -v llvm-readobj || true)
llvm_ar=$(command -v llvm-ar || true)

[ -n "$clang_bin" ] || skip
[ -n "$clangxx_bin" ] || skip
[ -n "$readobj" ] || skip
[ -n "$llvm_ar" ] || skip

# Verify clang targets windows-gnu/gnullvm; skip on non-MinGW hosts.
clang_triple=$("$clang_bin" -dumpmachine 2>/dev/null || true)
case "$clang_triple" in
  *windows-gnu*|*mingw*) ;;
  *) skip ;;
esac

# 1. C multi-file + static archive via clang -fuse-ld=mold
cat <<'EOF' > "$t/lib.c"
int ext_mul(int a, int b) { return a * b; }
EOF

cat <<'EOF' > "$t/c_main.c"
#include <stdio.h>
int ext_mul(int a, int b);
extern int defsym_val(void);
__attribute__((constructor)) static void c_ctor(void) { printf("c-ctor\n"); }
__attribute__((destructor)) static void c_dtor(void) { printf("c-dtor\n"); }
int real_fn(void) { return 7; }
int main(void) {
  printf("c-main:%d:%d\n", ext_mul(6, 7), defsym_val());
  return 0;
}
EOF

"$clang_bin" -O2 -c "$t/lib.c" -o "$t/lib.o"
"$llvm_ar" rcs "$t/libfoo.a" "$t/lib.o"
"$clang_bin" -O2 -c "$t/c_main.c" -o "$t/c_main.o"

"$clang_bin" -fuse-ld="$MOLD" "$t/c_main.o" -L"$t" -lfoo -Wl,--defsym=defsym_val=real_fn -o "$t/c_app.exe"
"$t/c_app.exe" > "$t/c.out"
grep -q '^c-ctor$' "$t/c.out"
grep -q '^c-main:42:7$' "$t/c.out"
grep -q '^c-dtor$' "$t/c.out"

"$readobj" --file-headers --coff-imports --coff-basereloc "$t/c_app.exe" > "$t/c_readobj.txt"
grep -q 'IMAGE_FILE_MACHINE_AMD64' "$t/c_readobj.txt"
grep -q 'DIR64' "$t/c_readobj.txt"

# 2. C++ with std::cout/std::vector/std::string (auto-imported DATA via .refptr), global ctor, and SEH exceptions
cat <<'EOF' > "$t/cpp_main.cpp"
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

struct GlobalInit {
  GlobalInit() { std::cout << "cpp-ctor\n"; }
};
GlobalInit g_init;

int main() {
  std::vector<int> nums{10, 20, 30};
  std::string tag = "cpp-ok";
  int caught = 0;
  try {
    throw std::runtime_error("boom");
  } catch (const std::runtime_error& e) {
    caught = (e.what()[0] == 'b') ? 1 : 0;
  }
  std::cout << tag << ":" << nums.size() << ":" << nums[2] << ":" << caught << "\n";
  return 0;
}
EOF

"$clangxx_bin" -O2 -c "$t/cpp_main.cpp" -o "$t/cpp_main.o"
"$clangxx_bin" -fuse-ld="$MOLD" "$t/cpp_main.o" -o "$t/cpp_app.exe"
"$t/cpp_app.exe" > "$t/cpp.out"
grep -q '^cpp-ctor$' "$t/cpp.out"
grep -q '^cpp-ok:3:30:1$' "$t/cpp.out"

# 3. Direct mold -m i386pep invocation with response file + custom image base/subsystem
cat <<'EOF' > "$t/gui.c"
int __stdcall WinMainCRTStartup(void) { return 42; }
EOF
"$clang_bin" -c "$t/gui.c" -o "$t/gui.o"
printf '%s\n' "-m" "i386pep" "--subsystem" "windows:6.1" "--image-base=0x180000000" "-e" "WinMainCRTStartup" "$t/gui.o" "-o" "$t/gui.exe" > "$t/gui.rsp"
"$MOLD" "@$t/gui.rsp"
set +e
"$t/gui.exe"
rc=$?
set -e
[ "$rc" -eq 42 ]

"$readobj" --file-headers "$t/gui.exe" > "$t/gui_hdr.txt"
grep -q 'ImageBase: 0x180000000' "$t/gui_hdr.txt"
grep -q 'IMAGE_SUBSYSTEM_WINDOWS_GUI' "$t/gui_hdr.txt"

# 4. Rust std + thread_local! + panic::catch_unwind via gnullvm clang + mold
if [ -n "$rustc_bin" ]; then
  host_triple=$("$rustc_bin" -vV | sed -n 's/^host: //p')
  case "$host_triple" in
    *windows-gnullvm*)
      cat <<'EOF' > "$t/rust_std.rs"
use std::cell::Cell;
thread_local! { static TL: Cell<i32> = const { Cell::new(10) }; }
fn main() {
    TL.with(|c| c.set(c.get() + 32));
    let v: Vec<i32> = (1..=5).collect();
    let res = std::panic::catch_unwind(|| {
        if v.len() == 5 { panic!("boom"); }
    });
    println!("rust-ok:{}:tl={}:caught={}", v.iter().sum::<i32>(), TL.with(|c| c.get()), res.is_err());
}
EOF
      clang_win="$clang_bin"
      mold_win="$MOLD"
      if command -v cygpath >/dev/null 2>&1; then
        clang_win=$(cygpath -w "$clang_bin")
        mold_win=$(cygpath -m "$MOLD")
      fi
      "$rustc_bin" --edition=2024 "$t/rust_std.rs" -C linker="$clang_win" -C link-arg="-fuse-ld=$mold_win" -o "$t/rust_std.exe"
      "$t/rust_std.exe" > "$t/rust.out"
      grep -q '^rust-ok:15:tl=42:caught=true$' "$t/rust.out"
      "$readobj" --file-headers "$t/rust_std.exe" > "$t/rust_hdr.txt"
      grep -vq 'TLSTableRVA: 0x0$' "$t/rust_hdr.txt"
      grep -vq 'ExceptionTableRVA: 0x0$' "$t/rust_hdr.txt"
      ;;
  esac
fi
