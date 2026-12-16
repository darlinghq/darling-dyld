#!/bin/sh
# Builds and runs dyld's host-side unit tests with the host C compiler; no Darling build needed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root="$here/../.."
cc=${CC:-cc}
cxx=${CXX:-c++}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$cc" -O1 -Wall -Wextra -pthread -I "$root/src" "$here/dylib-arena.c" -o "$tmp/dylib-arena"
"$tmp/dylib-arena"
"$cc" -O1 -Wall -Wextra -I "$root/src" "$here/arm64-subtypes.c" -o "$tmp/arm64-subtypes"
"$tmp/arm64-subtypes"
"$cxx" -O2 -std=c++17 -Wall -Wextra -Werror "$root/tests/dyld-image-lookup-index.cpp" -o "$tmp/dyld-image-lookup-index"
"$tmp/dyld-image-lookup-index"
