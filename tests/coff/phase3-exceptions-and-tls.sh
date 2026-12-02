#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
clangxx_bin=$(command -v clang++ || true)
rustc_bin=$(command -v rustc || true)
readobj=$(command -v llvm-readobj || true)
llvm_mc=$(command -v llvm-mc || true)

[ -n "$clang_bin" ] || skip
[ -n "$clangxx_bin" ] || skip
[ -n "$readobj" ] || skip

k32_dir=$(dirname "$clang_bin")/../lib
if command -v cygpath >/dev/null 2>&1; then
  k32_dir=$(cygpath -m "$k32_dir")
fi

# 1. Verify .pdata is strictly sorted ascending by StartAddress even when .pdata records are reversed.
if [ -n "$llvm_mc" ]; then
  cat <<'EOF' > "$t/pdata_rev.s"
.text
.globl mainCRTStartup
mainCRTStartup:
  .seh_proc mainCRTStartup
  subq $40, %rsp
  .seh_stackalloc 40
  .seh_endprologue
  call fn_late
  addq $40, %rsp
  ret
  .seh_endproc

.globl fn_mid
fn_mid:
  subq $40, %rsp
  movl $1, %eax
  addq $40, %rsp
  ret

.globl fn_late
fn_late:
  subq $40, %rsp
  movl $2, %eax
  addq $40, %rsp
  ret

.section .xdata,"r"
.unwind_stub:
  .long 0x00040101
  .long 0x00004204

.section .pdata,"r"
  .rva fn_late, fn_late + 10, .unwind_stub
  .rva fn_mid,  fn_mid + 10,  .unwind_stub
EOF
  "$llvm_mc" -filetype=obj -triple=x86_64-pc-windows-msvc "$t/pdata_rev.s" -o "$t/pdata_rev.obj"
  "$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup "$t/pdata_rev.obj" "/out:$t/pdata_test.exe"
  "$readobj" --unwind "$t/pdata_test.exe" > "$t/unwind.txt"
  python3 - "$t/unwind.txt" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
starts = [int(m.group(1), 16) for m in re.finditer(r"StartAddress:.*?(0x[0-9a-fA-F]+)", text)]
assert len(starts) >= 3, f"expected >=3 RuntimeFunction entries, got {starts}"
assert starts == sorted(starts), f".pdata not sorted: {[hex(x) for x in starts]}"
PY
fi

# 2. SEH __try / __except (__C_specific_handler)
cat <<'EOF' > "$t/seh.c"
#include <windows.h>
int mainCRTStartup(void) {
  volatile int result = 0;
  __try {
    RaiseException(0xE0000001u, 0, 0, NULL);
  } __except (GetExceptionCode() == 0xE0000001u ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
    result = 42;
  }
  return result == 42 ? 0 : 1;
}
EOF
"$clang_bin" --driver-mode=cl -nologo /O2 /c "$t/seh.c" "/Fo$t/seh.obj"
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup "$t/seh.obj" "$k32_dir/libkernel32.a" "$k32_dir/libmsvcrt.a" "/out:$t/seh.exe"
"$t/seh.exe"

# 3. TLS (.tls$AAA..ZZZ, _tls_used, and .CRT$XLB callbacks for PROCESS_ATTACH + THREAD_ATTACH)
cat <<'EOF' > "$t/tls_test.c"
#include <stdint.h>
#include <windows.h>

extern uint8_t _tls_start[];
extern uint8_t _tls_end[];
extern uint32_t _tls_index;
extern void (*const __xl_a[])(PVOID, DWORD, PVOID);

__attribute__((section(".tls$AAA"))) uint8_t _tls_start[1] = {0};
__attribute__((section(".tls$ZZZ"))) uint8_t _tls_end[1] = {0};
__attribute__((section(".tls"))) __declspec(align(4)) int tls_seed = 77;
uint32_t _tls_index = 0;

static volatile LONG g_proc_attach = 0;
static volatile LONG g_thread_attach = 0;

static void NTAPI on_tls_callback(PVOID h, DWORD reason, PVOID reserved) {
  (void)h; (void)reserved;
  if (reason == DLL_PROCESS_ATTACH) InterlockedIncrement(&g_proc_attach);
  if (reason == DLL_THREAD_ATTACH) InterlockedIncrement(&g_thread_attach);
}

__attribute__((section(".CRT$XLA"))) void (*const __xl_a[1])(PVOID, DWORD, PVOID) = {0};
__attribute__((section(".CRT$XLB"))) void (*const p_tls_cb)(PVOID, DWORD, PVOID) = on_tls_callback;
__attribute__((section(".CRT$XLZ"))) void (*const __xl_z[1])(PVOID, DWORD, PVOID) = {0};

typedef struct {
  uint64_t StartAddressOfRawData;
  uint64_t EndAddressOfRawData;
  uint64_t AddressOfIndex;
  uint64_t AddressOfCallBacks;
  uint32_t SizeOfZeroFill;
  uint32_t Characteristics;
} IMAGE_TLS_DIRECTORY64_CUSTOM;

__attribute__((used))
const IMAGE_TLS_DIRECTORY64_CUSTOM _tls_used = {
  (uint64_t)_tls_start,
  (uint64_t)_tls_end,
  (uint64_t)&_tls_index,
  (uint64_t)(__xl_a + 1),
  0,
  0,
};

static DWORD WINAPI worker(LPVOID param) {
  (void)param;
  return 0;
}

int mainCRTStartup(void) {
  if (g_proc_attach != 1) return 10;
  HANDLE th = CreateThread(NULL, 0, worker, NULL, 0, NULL);
  if (!th) return 11;
  WaitForSingleObject(th, INFINITE);
  CloseHandle(th);
  return g_thread_attach >= 1 ? 0 : 12;
}
EOF
"$clang_bin" -O2 -c "$t/tls_test.c" -o "$t/tls_test.obj"
"$LLD_LINK_MOLD" /nologo /subsystem:console /entry:mainCRTStartup /include:p_tls_cb "$t/tls_test.obj" "$k32_dir/libkernel32.a" "/out:$t/tls_test.exe"
"$t/tls_test.exe"
"$readobj" --file-headers --coff-tls-directory "$t/tls_test.exe" > "$t/tls_readobj.txt"
! grep -q 'TLSTableRVA: 0x0$' "$t/tls_readobj.txt"

# 4. C++ try/catch and Rust std dynamic thread_local + Drop + catch_unwind
clang_triple=$("$clang_bin" -dumpmachine 2>/dev/null || true)
case "$clang_triple" in
  *windows-gnu*|*mingw*)
    if [ -n "$rustc_bin" ]; then
      host_triple=$("$rustc_bin" -vV | sed -n 's/^host: //p')
      case "$host_triple" in
        *windows-gnullvm*)
          cat <<'EOF' > "$t/rtls.rs"
use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

static DROPPED: AtomicUsize = AtomicUsize::new(0);
struct Watch(usize);
impl Drop for Watch {
    fn drop(&mut self) { DROPPED.fetch_add(self.0, Ordering::SeqCst); }
}

thread_local! {
    static VEC: RefCell<(Vec<i32>, Watch)> = RefCell::new((vec![1, 2, 3], Watch(10)));
}

fn main() {
    let h = std::thread::spawn(|| {
        VEC.with(|c| {
            let mut b = c.borrow_mut();
            b.0.push(4);
            assert_eq!(b.0.iter().sum::<i32>(), 10);
        });
    });
    h.join().unwrap();
    assert_eq!(DROPPED.load(Ordering::SeqCst), 10);
    let r = std::panic::catch_unwind(|| panic!("phase3"));
    assert!(r.is_err());
    println!("phase3-rust-tls-ok");
}
EOF
          clang_win=$(command -v cygpath >/dev/null 2>&1 && cygpath -w "$clang_bin" || echo "$clang_bin")
          mold_win=$(command -v cygpath >/dev/null 2>&1 && cygpath -m "$MOLD" || echo "$MOLD")
          "$rustc_bin" --edition=2024 "$t/rtls.rs" -C linker="$clang_win" -C link-arg="-fuse-ld=$mold_win" -o "$t/rtls.exe"
          "$t/rtls.exe" > "$t/rtls.out"
          grep -q '^phase3-rust-tls-ok$' "$t/rtls.out"
          ;;
      esac
    fi
    ;;
esac
