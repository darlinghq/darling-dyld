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
"$cc" -O1 -Wall -Wextra -I "$root/dyld3/shared-cache" "$root/tests/tsd-rewrite.c" -o "$tmp/tsd-rewrite"
"$tmp/tsd-rewrite"
"$cxx" -O2 -std=c++17 -Wall -Wextra -Werror "$root/tests/dyld-image-lookup-index.cpp" -o "$tmp/dyld-image-lookup-index"
"$tmp/dyld-image-lookup-index"
"$cxx" -O2 -std=c++17 -Wall -Wextra -Werror "$root/tests/dyld-flat-export-index.cpp" -o "$tmp/dyld-flat-export-index"
"$tmp/dyld-flat-export-index"
"$cxx" -O2 -std=c++17 -Wall -Wextra -Werror -I "$root/dyld3/shared-cache" "$root/tests/split-cache-rebase.cpp" -o "$tmp/split-cache-rebase"
"$tmp/split-cache-rebase"
"$cxx" -O2 -std=c++17 -Wall -Wextra "$root/tests/dyld-free-pool-lookup.cpp" -o "$tmp/dyld-free-pool-lookup"
"$tmp/dyld-free-pool-lookup"
"$cxx" -O2 -std=c++17 -Wall -Wextra -DDYLD_MAX_TRACKED_POOLS=4 "$root/tests/dyld-free-pool-lookup.cpp" -o "$tmp/dyld-free-pool-lookup-overflow"
"$tmp/dyld-free-pool-lookup-overflow"
if command -v python3 >/dev/null 2>&1; then
	python3 -I "$root/tests/dyld-shared-cache-trie-host.py" "$root"
fi
if command -v ruby >/dev/null 2>&1; then
	ruby "$root/tests/dyld-fast-triewalk.rb" "$root"
	ruby "$root/tests/host-page-mapping.rb" "$root"
	ruby "$root/tests/dyld-objc-header-table.rb" "$root"
	ruby "$root/tests/dyld-throw-message.rb" "$root"
fi
