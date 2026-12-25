#!/bin/bash
. $(dirname "$0")/common.inc

clang_bin=$(command -v clang || true)
llvm_ar=$(command -v llvm-ar || true)
llvm_nm=$(command -v llvm-nm || true)
gcc_bin=$(command -v gcc || command -v "$MINGW_TRIPLE-gcc" || true)
gnu_ar=$(command -v ar || command -v "$MINGW_TRIPLE-ar" || true)

[ -n "$clang_bin" ] || skip

to_win() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    echo "$1"
  fi
}

win_t=$(to_win "$t")
mold_fwd=$(to_win "$MOLD")

# 1. mold /lib static archive (regular) with long member names + merge + dedup
mkdir -p "$t/obj" "$t/lib"
cat <<'EOF' > "$t/obj/very_long_first_member_name.c"
int add_pair(int a, int b) { return a + b; }
EOF
cat <<'EOF' > "$t/obj/very_long_second_member_name.c"
int mul_pair(int a, int b) { return a * b; }
EOF
cat <<'EOF' > "$t/main.c"
#include <stdio.h>
int add_pair(int, int);
int mul_pair(int, int);
int main(void) {
  printf("ar_ok:%d:%d\n", add_pair(20, 22), mul_pair(6, 7));
  return 0;
}
EOF

"$clang_bin" -O2 -c "$t/obj/very_long_first_member_name.c" -o "$t/obj/very_long_first_member_name.obj"
"$clang_bin" -O2 -c "$t/obj/very_long_second_member_name.c" -o "$t/obj/very_long_second_member_name.obj"

# Create first.lib, then merge into combined.lib with repeated input dedup
"$LLD_LINK_MOLD" /lib /nologo "/out:$win_t/lib/first.lib" \
  "$win_t/obj/very_long_first_member_name.obj"
"$LLD_LINK_MOLD" /lib /nologo "/out:$win_t/lib/combined.lib" \
  "$win_t/lib/first.lib" \
  "$win_t/obj/very_long_second_member_name.obj" \
  "$win_t/obj/very_long_second_member_name.obj"

# /list must display both long member names
"$LLD_LINK_MOLD" /lib /list "$win_t/lib/combined.lib" > "$t/list.txt"
grep -q "very_long_first_member_name.obj" "$t/list.txt"
grep -q "very_long_second_member_name.obj" "$t/list.txt"

# Interop with llvm-ar and llvm-nm if installed
if [ -n "$llvm_ar" ]; then
  "$llvm_ar" t "$t/lib/combined.lib" > "$t/ar_t.txt"
  grep -q "very_long_first_member_name.obj" "$t/ar_t.txt"
  grep -q "very_long_second_member_name.obj" "$t/ar_t.txt"
fi
if [ -n "$llvm_nm" ]; then
  "$llvm_nm" --print-armap "$t/lib/combined.lib" > "$t/armap.txt"
  grep -q "add_pair" "$t/armap.txt"
  grep -q "mul_pair" "$t/armap.txt"
fi

# Link mold-lib archive using clang + mold
"$clang_bin" -O2 -fuse-ld="$mold_fwd" "$t/main.c" "$t/lib/combined.lib" -o "$t/app_clang.exe"
"$t/app_clang.exe" | grep -q '^ar_ok:42:42$'

# 2. Thin archive relative path resolution and live member replacement
cat <<'EOF' > "$t/obj/swap_val.c"
int swap_val(void) { return 1; }
EOF
cat <<'EOF' > "$t/swap_main.c"
int swap_val(void);
int main(void) { return swap_val() == 42 ? 0 : 1; }
EOF
"$clang_bin" -O2 -c "$t/obj/swap_val.c" -o "$t/obj/swap_val.obj"
"$LLD_LINK_MOLD" /lib /nologo /llvmlibthin "/out:$win_t/lib/thin.lib" "$win_t/obj/swap_val.obj"
grep -qa '!<thin>' "$t/lib/thin.lib"
grep -qa '../obj/swap_val.obj' "$t/lib/thin.lib"

cat <<'EOF' > "$t/obj/swap_val.c"
int swap_val(void) { return 42; }
EOF
"$clang_bin" -O2 -c "$t/obj/swap_val.c" -o "$t/obj/swap_val.obj"
"$clang_bin" -O2 -fuse-ld="$mold_fwd" "$t/swap_main.c" "$t/lib/thin.lib" -o "$t/app_thin.exe"
"$t/app_thin.exe"

# 3. Link archive created by llvm-ar with mold
if [ -n "$llvm_ar" ]; then
  "$llvm_ar" rcs "$t/lib/from_llvm_ar.a" \
    "$t/obj/very_long_first_member_name.obj" \
    "$t/obj/very_long_second_member_name.obj"
  "$clang_bin" -O2 -fuse-ld="$mold_fwd" "$t/main.c" "$t/lib/from_llvm_ar.a" -o "$t/app_llvmar.exe"
  "$t/app_llvmar.exe" | grep -q '^ar_ok:42:42$'
fi

# 4. Link archive created by GNU ar with gcc + mold
if [ -x "$gcc_bin" ] && [ -x "$gnu_ar" ]; then
  mkdir -p "$t/gnu_ld"
  cp "$MOLD" "$t/gnu_ld/ld.exe"
  gnu_ld_win=$(to_win "$t/gnu_ld")

  "$gcc_bin" -O2 -c "$t/obj/very_long_first_member_name.c" -o "$t/obj/g1.o"
  "$gcc_bin" -O2 -c "$t/obj/very_long_second_member_name.c" -o "$t/obj/g2.o"
  "$gnu_ar" rcs "$t/lib/from_gnu_ar.a" "$t/obj/g1.o" "$t/obj/g2.o"
  "$gcc_bin" -O2 "-B$gnu_ld_win" "$win_t/main.c" "$win_t/lib/from_gnu_ar.a" -o "$t/app_gcc_ar.exe"
  "$t/app_gcc_ar.exe" | grep -q '^ar_ok:42:42$'

  # Also link mold-lib archive using gcc + mold
  "$LLD_LINK_MOLD" /lib /nologo "/out:$win_t/lib/mold_gcc.lib" "$win_t/obj/g1.o" "$win_t/obj/g2.o"
  "$gcc_bin" -O2 "-B$gnu_ld_win" "$win_t/main.c" "$win_t/lib/mold_gcc.lib" -o "$t/app_gcc_moldlib.exe"
  "$t/app_gcc_moldlib.exe" | grep -q '^ar_ok:42:42$'
fi

# 5. /llvmlibempty produces a valid empty archive
"$LLD_LINK_MOLD" /lib /nologo /llvmlibempty "/out:$win_t/lib/empty.lib"
grep -qa '^!<arch>' "$t/lib/empty.lib"
if [ -n "$llvm_ar" ]; then
  "$llvm_ar" t "$t/lib/empty.lib" > "$t/empty_t.txt"
  [ ! -s "$t/empty_t.txt" ]
fi

# 6. /lib /def: import libraries for x64, x86, and arm64 include descriptor members
cat <<'EOF' > "$t/prov.def"
LIBRARY real_prov.dll
EXPORTS
  prov_fn
  prov_data DATA
EOF
for arch in x64 x86 arm64; do
  "$LLD_LINK_MOLD" /lib /nologo "/machine:$arch" "/def:$win_t/prov.def" "/out:$win_t/lib/client_$arch.lib"
  if [ -n "$llvm_ar" ]; then
    "$llvm_ar" t "$t/lib/client_$arch.lib" > "$t/def_t_$arch.txt"
    grep -q "real_prov.dll" "$t/def_t_$arch.txt"
  fi
  if [ -n "$llvm_nm" ]; then
    "$llvm_nm" --print-armap "$t/lib/client_$arch.lib" > "$t/def_nm_$arch.txt"
    grep -q "__IMPORT_DESCRIPTOR_real_prov" "$t/def_nm_$arch.txt"
    grep -q "__NULL_IMPORT_DESCRIPTOR" "$t/def_nm_$arch.txt"
    grep -q "real_prov_NULL_THUNK_DATA" "$t/def_nm_$arch.txt"
    grep -q "prov_fn" "$t/def_nm_$arch.txt"
    if [ "$arch" = "x86" ]; then
      grep -q "__imp__prov_data" "$t/def_nm_$arch.txt"
    else
      grep -q "__imp_prov_data" "$t/def_nm_$arch.txt"
    fi
  fi
done
