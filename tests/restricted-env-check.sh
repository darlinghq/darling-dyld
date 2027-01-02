#!/bin/sh
# Guest-side check of restricted processes (darlinghq/darling-dyld#18). Run inside the guest with a compiler and the
# SDK: tests/restricted-env-check.sh <empty scratch directory> [compiler flags, e.g. -arch i386]
# A normal program must honour DYLD_INSERT_LIBRARIES and DYLD_LIBRARY_PATH. A set-user-ID, set-group-ID or
# __RESTRICT program must not, and the normal program it execs must not inherit the variables. Exit 1 on a difference.
# macOS differs for the u+s and g+s copies made here: xnu sets P_SUGID only when the file's owner differs from the
# caller, so a self-owned copy keeps its variables there. Darling's stat reports the caller as the owner, so dyld
# cannot tell and restricts on the bit alone.
set -eu
src=$(cd "$(dirname "$0")" && pwd)/restricted-env-guest.c
mkdir -p "$1"
D=$(cd "$1" && pwd)
shift
CC=${CC:-cc}

mkdir -p "$D/a" "$D/b"
# absolute install names: restricted processes do not expand @executable_path
"$CC" "$@" -dynamiclib -DWHICH_LIB='"a"' -install_name "$D/a/libwhich.dylib" -o "$D/a/libwhich.dylib" "$src"
"$CC" "$@" -dynamiclib -DWHICH_LIB='"b"' -install_name "$D/a/libwhich.dylib" -o "$D/b/libwhich.dylib" "$src"
"$CC" "$@" -dynamiclib -DINSERTED_LIB -o "$D/libinserted.dylib" "$src"
"$CC" "$@" -o "$D/normal" "$src" "$D/a/libwhich.dylib"
cp "$D/normal" "$D/setuid" && chmod u+s "$D/setuid"
cp "$D/normal" "$D/setgid" && chmod g+s "$D/setgid"
"$CC" "$@" -Wl,-sectcreate,__RESTRICT,__restrict,/dev/null -o "$D/restrict" "$src" "$D/a/libwhich.dylib"
for p in loader executable; do
	"$CC" "$@" -dynamiclib -DWHICH_LIB="\"$p\"" -install_name "@${p}_path/lib$p.dylib" -o "$D/lib$p.dylib" "$src"
	"$CC" "$@" -Wl,-sectcreate,__RESTRICT,__restrict,/dev/null -o "$D/$p" "$src" "$D/lib$p.dylib"
done

status=0
check() {   # program, expected output
	got=$(DYLD_INSERT_LIBRARIES="$D/libinserted.dylib" DYLD_LIBRARY_PATH="$D/b" "$D/$1" ${3:-} 2>&1) || got="$got
exit $?"
	if [ "$got" = "$2" ]; then
		echo "ok $1${3:+ then normal}"
	else
		echo "FAIL $1${3:+ then normal}: expected:"; echo "$2"; echo "got:"; echo "$got"
		status=1
	fi
}
check normal "inserted
program: library=b dyld_vars=2"
for p in setuid setgid restrict; do
	check "$p" "program: library=a dyld_vars=0"
	check "$p" "parent: library=a dyld_vars=0
program: library=a dyld_vars=0" "$D/normal"
done
# of the @ paths, macOS 26 lets a restricted program use only @loader_path
check loader "program: library=loader dyld_vars=0"
if got=$("$D/executable" 2>&1) || ! echo "$got" | grep -Eq 'unsafe use of @executable_path|does not allow @ path'; then
	echo "FAIL executable: expected a refusal of @executable_path, got:"; echo "$got"
	status=1
else
	echo "ok executable"
fi
exit $status
