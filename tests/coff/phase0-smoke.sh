#!/bin/bash
. "$(dirname "$0")/common.inc"

# 1. Flavor flag dispatch (--flavor=coff, -flavor link, /flavor:coff)
"$MOLD" --flavor=coff --version > "$t/ver1.txt"
grep -q '^mold-coff ' "$t/ver1.txt"

"$MOLD" -flavor link /VERSION > "$t/ver2.txt"
diff -u "$t/ver1.txt" "$t/ver2.txt"

"$MOLD" /flavor:COFF -version > "$t/ver3.txt"
diff -u "$t/ver1.txt" "$t/ver3.txt"

# 2. argv[0] dispatch (lld-link, mold-link)
"$LLD_LINK_MOLD" --version > "$t/ver4.txt"
diff -u "$t/ver1.txt" "$t/ver4.txt"

"$MOLD_LINK" /version > "$t/ver5.txt"
diff -u "$t/ver1.txt" "$t/ver5.txt"

# 3. Compare behavior against lld-link when available
if command -v lld-link >/dev/null 2>&1; then
  lld-link --version > "$t/lld_ver.txt"
  # Both exit 0 and emit a single-line version banner
  [ -s "$t/lld_ver.txt" ]
  lld-link "/?" > "$t/lld_help.txt"
  grep -q '/out:' "$t/lld_help.txt"
fi

# 4. Windows-style help, case-insensitive options, and response file
"$LLD_LINK_MOLD" "/?" > "$t/help1.txt"
grep -q '/out:<value>' "$t/help1.txt"
"$LLD_LINK_MOLD" /HELP > "$t/help2.txt"
diff -u "$t/help1.txt" "$t/help2.txt"

printf '/NOLOGO\n/MACHINE:X64\n/OUT:%s\n/VERSION\n' "$t/dummy.exe" > "$t/args.rsp"
"$MOLD" --flavor=coff "@$t/args.rsp" > "$t/ver_rsp.txt"
diff -u "$t/ver1.txt" "$t/ver_rsp.txt"

# 5. Error diagnostics on invalid machine / missing inputs
not "$LLD_LINK_MOLD" /MACHINE:bogus > /dev/null 2>&1
not "$LLD_LINK_MOLD" /NOLOGO > /dev/null 2>&1

# 6. Cross-linking ELF and Mach-O on Windows host (and overwrite existing output)
if command -v llvm-mc >/dev/null 2>&1 && command -v llvm-readobj >/dev/null 2>&1; then
  cat <<'EOF' > "$t/elf_start.s"
.globl _start
_start:
  ret
EOF
  llvm-mc -triple=x86_64-pc-linux-gnu -filetype=obj "$t/elf_start.s" -o "$t/elf_start.o"
  "$MOLD" -m elf_x86_64 "$t/elf_start.o" -o "$t/elf_out"
  llvm-readobj --file-headers "$t/elf_out" > "$t/elf_hdr.txt"
  grep -q 'EM_X86_64' "$t/elf_hdr.txt"
  # Verify replacing an existing output file on Windows succeeds
  "$MOLD" -m elf_x86_64 "$t/elf_start.o" -o "$t/elf_out"

  cat <<'EOF' > "$t/macho_start.s"
.globl _start
_start:
  ret
EOF
  llvm-mc -triple=x86_64-apple-darwin -filetype=obj "$t/macho_start.s" -o "$t/macho_start.o"
  "$LD64_MOLD" -arch x86_64 -platform_version macos 14.0 14.0 -static -e _start "$t/macho_start.o" -o "$t/macho_out"
  llvm-readobj --file-headers "$t/macho_out" > "$t/macho_hdr.txt"
  grep -q 'Mach-O 64-bit x86-64' "$t/macho_hdr.txt"
  grep -q 'Magic64 (0xFEEDFACF)' "$t/macho_hdr.txt"
  # Verify replacing an existing Mach-O output file succeeds
  "$LD64_MOLD" -arch x86_64 -platform_version macos 14.0 14.0 -static -e _start "$t/macho_start.o" -o "$t/macho_out"

  # Verify flavor override works in reverse (lld-link -flavor gnu)
  "$LLD_LINK_MOLD" -flavor gnu -m elf_x86_64 "$t/elf_start.o" -o "$t/elf_override_out"
  llvm-readobj --file-headers "$t/elf_override_out" | grep -q 'EM_X86_64'
fi

# 7. -run is explicitly rejected on Windows rather than silently invoking POSIX wrapper
not "$MOLD" -run true > /dev/null 2>&1
