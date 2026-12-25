#!/bin/bash
. "$(dirname "$0")/common.inc"

command -v rustc >/dev/null 2>&1 || skip
command -v llvm-ar >/dev/null 2>&1 || skip
command -v llvm-readobj >/dev/null 2>&1 || skip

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

# Compile two Rust crates targeting x86_64-pc-windows-msvc (#![no_std] so it works
# even without prebuilt msvc stdlib) and link with mold into a runnable .exe.
cat <<'EOF' > "$t/rlib.rs"
#![no_std]
#![crate_type = "lib"]

#[unsafe(no_mangle)]
pub extern "C" fn rust_compute(a: u32, b: u32) -> u32 {
    a.wrapping_mul(10).wrapping_add(b)
}
EOF

cat <<'EOF' > "$t/rmain.rs"
#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(n_std_handle: u32) -> *mut core::ffi::c_void;
    fn WriteFile(
        file: *mut core::ffi::c_void,
        buf: *const u8,
        len: u32,
        written: *mut u32,
        overlapped: *mut core::ffi::c_void,
    ) -> i32;
    fn ExitProcess(code: u32) -> !;
}

unsafe extern "C" {
    fn rust_compute(a: u32, b: u32) -> u32;
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let val = unsafe { rust_compute(4, 2) };
    let msg: [u8; 8] = [
        b'r', b'u', b's', b't', b':',
        b'0' + (val / 10) as u8,
        b'0' + (val % 10) as u8,
        b'\n',
    ];
    let mut written = 0u32;
    unsafe {
        let h = GetStdHandle((-11i32) as u32);
        WriteFile(h, msg.as_ptr(), msg.len() as u32, &mut written, core::ptr::null_mut());
        ExitProcess(0);
    }
}
EOF

# Use x86_64-pc-windows-msvc if its core crate is installed; otherwise use the
# host Windows COFF target (x86_64-pc-windows-gnullvm).
RUST_TARGET="x86_64-pc-windows-msvc"
if ! rustc --target "$RUST_TARGET" --print sysroot >/dev/null 2>&1 ||
   ! [ -d "$(rustc --target "$RUST_TARGET" --print sysroot)/lib/rustlib/$RUST_TARGET/lib" ]; then
  RUST_TARGET="$(rustc -vV | sed -n 's/^host: //p')"
fi

rustc --target "$RUST_TARGET" --edition 2024 -C panic=abort --emit=obj -O "$t/rlib.rs" -o "$t/rlib.obj"
rustc --target "$RUST_TARGET" --edition 2024 -C panic=abort --emit=obj -O "$t/rmain.rs" -o "$t/rmain.obj"
llvm-ar rcs "$t/rlib.lib" "$t/rlib.obj"

"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup \
  /out:"$t/rust_app.exe" "$t/rmain.obj" "$t/rlib.lib" "$K32_LIB"

out=$("$t/rust_app.exe")
[ "$out" = "rust:42" ]

llvm-readobj --file-headers --sections --coff-imports --coff-basereloc "$t/rust_app.exe" > "$t/rust_ro.txt"
grep -q 'Format: COFF-x86-64' "$t/rust_ro.txt"
grep -q 'Symbol: WriteFile' "$t/rust_ro.txt"
