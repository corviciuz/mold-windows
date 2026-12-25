# -*- mode: sh -*-
set -e
export LC_ALL=C
export MSYS2_ARG_CONV_EXCL="*"

if [ -z "$MACHINE" ]; then
  MACHINE=x86_64
fi

case "$MACHINE" in
  i386) MINGW_TRIPLE=i686-w64-mingw32 ;;
  arm64) MINGW_TRIPLE=aarch64-w64-mingw32 ;;
  *) MINGW_TRIPLE=x86_64-w64-mingw32 ;;
esac

TESTDIR="out/test/$MACHINE"
testname=$(basename "$0" .sh)
t="$TESTDIR/$testname"
rm -rf "$t"
mkdir -p "$t"

EXE_SUFFIX=
case "$(uname -s 2>/dev/null || echo Windows)" in
  MINGW*|MSYS*|CYGWIN*|Windows*) EXE_SUFFIX=.exe ;;
esac

MOLD="${MOLD:-./mold$EXE_SUFFIX}"
LLD_LINK_MOLD="${LLD_LINK_MOLD:-./lld-link$EXE_SUFFIX}"
MOLD_LINK="${MOLD_LINK:-./mold-link$EXE_SUFFIX}"
LD64_MOLD="${LD64_MOLD:-./ld64.mold$EXE_SUFFIX}"

not() {
  if "$@"; then
    echo "command unexpectedly succeeded: $*" >&2
    return 1
  fi
  return 0
}

skip() {
  echo "skipped"
  exit 0
}

on_exit() {
  rc=$?
  if [ $rc -eq 0 ]; then
    echo OK
  fi
}
trap on_exit EXIT
