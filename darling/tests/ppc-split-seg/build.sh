#!/bin/sh
# A ppc program that loads a split-segment dylib (__TEXT and __DATA 256 MB apart, as in the frameworks of Mac OS X
# 10.3 development tools). Run ./main in Darling: it prints PASS.
# Usage: build.sh <output dir> <ppc toolchain dir> <ld64> <Darling build dir> <Darling root, e.g. /usr/local/libexec/darling>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1 gcc=$2/bin/powerpc-apple-darwin8-gcc ld=$3 csu=$4/src/external/csu/ppc root=$5
mkdir -p "$out"
cd "$out"
"$gcc" -mcpu=G3 -O1 -mmacosx-version-min=10.4 -c "$here/lib.c" "$here/main.c"
"$ld" -arch ppc -dylib -macosx_version_min 10.4 -image_base 0x95000000 -segaddr __DATA 0xA5000000 \
	-install_name @loader_path/libsplit.dylib -o libsplit.dylib "$csu/dylib1.10.5.o" lib.o -syslibroot "$root" -lSystem
python3 -I "$here/make-split-seg.py" libsplit.dylib
"$ld" -arch ppc -macosx_version_min 10.4 -o main "$csu/crt1.10.5.o" main.o libsplit.dylib -syslibroot "$root" -lSystem
"$4/src/buildtools/adhoc-sign" libsplit.dylib main >/dev/null
