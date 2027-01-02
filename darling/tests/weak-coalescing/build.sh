#!/bin/sh
# Builds the test of weak symbols that several images share. Run <output dir>/main in Darling: it prints PASS.
# Usage: build.sh <output dir> <Darling root, e.g. /usr/local/libexec/darling> <macOS SDK, e.g. the one in Developer/>
# Needs clang, lld (whose weak binding tables are not sorted by name) and llvm-nm.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1 root=$2 sdk=$3
mkdir -p "$out"
cd "$out"
build() {
	clang -target x86_64-apple-macos11 -isysroot "$sdk" -O1 -c "$here/test.c" -o "$1.o" $2
}
link() {
	ld64.lld -arch x86_64 -platform_version macos 11.0 11.0 -syslibroot "$root" "$@" -lSystem
}
for part in 1 2 3; do
	build "part$part" "-DPART=$part"
	link -dylib -install_name "@loader_path/libpart$part.dylib" -o "libpart$part.dylib" "part$part.o"
	# the second pointer of the struct is the one to the library's own symbol
	struct=$(llvm-nm "libpart$part.dylib" | sed -n "s/ [A-Z] _part$part\$//p")
	python3 "$here/zero-pointer.py" "libpart$part.dylib" "$(printf '%x' $((0x$struct + 8)))"
done
build main ""
link -o main main.o libpart1.dylib libpart2.dylib libpart3.dylib
