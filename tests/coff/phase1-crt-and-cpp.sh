#!/bin/bash
. "$(dirname "$0")/common.inc"

command -v clang-cl >/dev/null 2>&1 || skip
command -v llvm-readobj >/dev/null 2>&1 || skip

# Check that libcmt.lib and msvcrt.lib exist in LIB
HAS_LIBCMT=0
HAS_MSVCRT=0
if [ -n "$LIB" ]; then
  IFS=';' read -ra LIB_DIRS <<< "$LIB"
  for d in "${LIB_DIRS[@]}"; do
    [ -f "$d/libcmt.lib" ] && HAS_LIBCMT=1
    [ -f "$d/msvcrt.lib" ] && HAS_MSVCRT=1
  done
fi
[ "$HAS_LIBCMT" -eq 1 ] && [ "$HAS_MSVCRT" -eq 1 ] || skip

cat <<'EOF' > "$t/helper.cpp"
#include <stdio.h>
#include <vector>
#include <string>

static std::string make_tag() {
  std::vector<int> nums = {10, 20, 12};
  int sum = 0;
  for (int x : nums) sum += x;
  return "sum=" + std::to_string(sum);
}

struct OrderCheck {
  OrderCheck() { printf("ctor1:"); }
} g_order1;

std::string get_helper_msg() {
  return make_tag();
}
EOF

cat <<'EOF' > "$t/main.cpp"
#include <stdio.h>
#include <string>

std::string get_helper_msg();

struct MainInit {
  int value;
  MainInit() : value(77) { printf("ctor2:"); }
} g_main_init;

int main() {
  std::string msg = get_helper_msg();
  printf("%s:val=%d\n", msg.c_str(), g_main_init.value);
  return 0;
}
EOF

# 1. Static CRT (/MT -> libcmt.lib)
clang-cl /nologo /c /MT /EHsc "$t/helper.cpp" /Fo"$t/helper_mt.obj"
clang-cl /nologo /c /MT /EHsc "$t/main.cpp" /Fo"$t/main_mt.obj"

"$LLD_LINK_MOLD" /nologo /out:"$t/cpp_mt.exe" "$t/main_mt.obj" "$t/helper_mt.obj"
mt_out=$("$t/cpp_mt.exe")
echo "$mt_out" | grep -q 'ctor1:'
echo "$mt_out" | grep -q 'ctor2:'
echo "$mt_out" | grep -q 'sum=42:val=77'

llvm-readobj --file-headers --sections --coff-imports --coff-basereloc "$t/cpp_mt.exe" > "$t/mt_readobj.txt"
grep -q 'Format: COFF-x86-64' "$t/mt_readobj.txt"
grep -q 'Type: DIR64' "$t/mt_readobj.txt"

# 2. Dynamic CRT (/MD -> msvcrt.lib)
clang-cl /nologo /c /MD /EHsc "$t/helper.cpp" /Fo"$t/helper_md.obj"
clang-cl /nologo /c /MD /EHsc "$t/main.cpp" /Fo"$t/main_md.obj"

"$LLD_LINK_MOLD" /nologo /out:"$t/cpp_md.exe" "$t/main_md.obj" "$t/helper_md.obj"
md_out=$("$t/cpp_md.exe")
echo "$md_out" | grep -q 'ctor1:'
echo "$md_out" | grep -q 'ctor2:'
echo "$md_out" | grep -q 'sum=42:val=77'

llvm-readobj --file-headers --sections --coff-imports --coff-basereloc "$t/cpp_md.exe" > "$t/md_readobj.txt"
grep -q 'Format: COFF-x86-64' "$t/md_readobj.txt"
grep -q 'VCRUNTIME140\|ucrtbase\|api-ms-win-crt' "$t/md_readobj.txt"

# Oracle comparison with lld-link
if command -v lld-link >/dev/null 2>&1; then
  lld-link /nologo /out:"$t/cpp_mt_lld.exe" "$t/main_mt.obj" "$t/helper_mt.obj"
  [ "$("$t/cpp_mt_lld.exe")" = "$mt_out" ]
  lld-link /nologo /out:"$t/cpp_md_lld.exe" "$t/main_md.obj" "$t/helper_md.obj"
  [ "$("$t/cpp_md_lld.exe")" = "$md_out" ]
fi
