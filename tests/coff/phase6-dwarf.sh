#!/bin/bash
. $(dirname "$0")/common.inc

clangxx_bin=$(command -v clang++ || true)
readobj=$(command -v llvm-readobj || true)
dwarfdump=$(command -v llvm-dwarfdump || true)
symbolizer=$(command -v llvm-symbolizer || true)
nm_bin=$(command -v llvm-nm || true)

[ -n "$clangxx_bin" ] || skip
[ -n "$readobj" ] || skip
[ -n "$dwarfdump" ] || skip
[ -n "$symbolizer" ] || skip
[ -n "$nm_bin" ] || skip

cat <<'EOF' > "$t/dw_helper.cpp"
int dw_add(int a, int b) {
  int res = a + b;
  return res * 2;
}
EOF

cat <<'EOF' > "$t/dw_main.cpp"
#include <cstdio>
int dw_add(int a, int b);
int main() {
  int v = dw_add(3, 4);
  std::printf("dw=%d\n", v);
  return 0;
}
EOF

"$clangxx_bin" -g -gdwarf-4 -O0 -c "$t/dw_helper.cpp" -o "$t/dw_helper.o"
"$clangxx_bin" -g -gdwarf-4 -O0 -c "$t/dw_main.cpp" -o "$t/dw_main.o"
"$clangxx_bin" -fuse-ld="$MOLD" "$t/dw_helper.o" "$t/dw_main.o" -o "$t/dw_app.exe"

"$t/dw_app.exe" | grep -q '^dw=14$'

# 1. Verify full long section names (.debug_info, .debug_line, .debug_abbrev, .debug_str)
"$readobj" --sections --file-headers "$t/dw_app.exe" > "$t/dw_secs.ro"
grep -q "Name: \.debug_info" "$t/dw_secs.ro"
grep -q "Name: \.debug_line" "$t/dw_secs.ro"
grep -q "Name: \.debug_abbrev" "$t/dw_secs.ro"
grep -q "Name: \.debug_str" "$t/dw_secs.ro"
not grep -q "PointerToSymbolTable: 0x0$" "$t/dw_secs.ro"

# 2. Verify llvm-dwarfdump integrity
"$dwarfdump" --verify "$t/dw_app.exe" > "$t/dw_verify.txt"
"$dwarfdump" --debug-info --debug-line "$t/dw_app.exe" > "$t/dw_dump.txt"
grep -q "dw_add" "$t/dw_dump.txt"
grep -q "dw_helper.cpp" "$t/dw_dump.txt"

# 3. Verify llvm-symbolizer resolves VA -> function + file + line
addr=$("$dwarfdump" --debug-info "$t/dw_app.exe" | awk '
  /DW_TAG_subprogram/{in_sub=1; has_pc=0; is_dw_add=0; pc=""}
  /^[ \t\r]*$/{if (in_sub && has_pc && is_dw_add) {print pc; exit}; in_sub=0}
  in_sub && /DW_AT_low_pc/{pc=$NF; gsub(/[()]/, "", pc); has_pc=1}
  in_sub && /DW_AT_name.*"dw_add"/{is_dw_add=1}
  END{if (in_sub && has_pc && is_dw_add) print pc}
')
[ -n "$addr" ]
"$symbolizer" --obj="$t/dw_app.exe" "$addr" > "$t/dw_sym.txt"
grep -q "dw_add" "$t/dw_sym.txt"
grep -q "dw_helper.cpp" "$t/dw_sym.txt"

# 4. Verify -Wl,-S (--strip-debug) strips all .debug_* DWARF sections
"$clangxx_bin" -fuse-ld="$MOLD" -Wl,-S "$t/dw_helper.o" "$t/dw_main.o" -o "$t/dw_stripped.exe"
"$t/dw_stripped.exe" | grep -q '^dw=14$'
"$readobj" --sections "$t/dw_stripped.exe" > "$t/dw_stripped.ro"
not grep -q "Name: \.debug_info" "$t/dw_stripped.ro"
not grep -q "Name: \.debug_line" "$t/dw_stripped.ro"
