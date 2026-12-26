# Split cache: choosing the cache and its images

This page extends `doc/split-cache.md` (added by #43). It covers how dyld finds the cache files for a process and which one it uses.

## `DYLD_SHARED_CACHE_SPLIT_DIR`

`DYLD_SHARED_CACHE_SPLIT_DIR=<dir>` names a directory that holds a macOS split cache: the main file `dyld_shared_cache_<arch>` and its sub-caches. It must be an absolute path of fewer than 200 bytes with no control characters. An empty value counts as not set, and a set-user-ID process ignores the variable. Nothing is mapped unless it is set, or if the shared region is disabled (`DYLD_SHARED_REGION=avoid`). The path is seen from inside the Darling prefix (a host directory appears under `/Volumes/SystemRoot`). The variable is read from the process environment, so it must be set on the command inside the prefix (`darling shell env DYLD_SHARED_CACHE_SPLIT_DIR=/path/to/macos-cache /path/to/program`).

## Which file is used

dyld picks the main file from the architecture of the program being started:

- an arm64e program uses `dyld_shared_cache_arm64e`;
- a plain arm64 program tries `dyld_shared_cache_arm64`, then `dyld_shared_cache_arm64e`. macOS on Apple Silicon ships only the arm64e cache, which is why the fallback exists. Whether such a program can run the cache's arm64e code is a pointer authentication question that is not settled yet (see #56);
- x86_64 and i386 programs never use a split cache.

If the directory exists but has no main file for the program, dyld prints `dyld: DYLD_SHARED_CACHE_SPLIT_DIR has no split dyld cache file for this architecture, running without one` and starts the program without a cache. Because the variable reaches every child process, this is what lets one launcher start programs of several architectures. A bad directory or a cache that cannot be mapped stops the process. A directory error gives the reason only; a mapping error names the file, never the directory. A process whose `__DATA_CONST` is read-write (`DYLD_SHARED_REGION_DATA_CONST` or the boot arguments) also stops, because the cache is mapped read-only.

## Which images

Closures are off with a split cache. For each library, a file in the Darling prefix wins over the cache's copy, unless a policy (or the built-in list that #43 adds) says otherwise, and a library only the cache has is served from the cache. How to force a library to the cache is in `doc/split-cache.md` (policy file, added by #43) and `doc/split-cache-launch-control.md` (added by #50).

## Troubleshooting

- `DYLD_SHARED_CACHE_SPLIT_DIR: <reason>`: the directory is relative, too long or has a control character.
- `could not map the split dyld cache file '<file>'`: a cache file is damaged, a sub-cache is missing, or the directory cannot be read. Copy all of the files again.
- Add `DYLD_PRINT_SEGMENTS=1` to see the mapping, and that dyld ran without a mapper for the architecture.
