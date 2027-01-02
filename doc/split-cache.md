# Running with a macOS split dyld shared cache

Darling can load system libraries from a macOS dyld shared cache instead of from its own builds. This is useful for two things:

- running an application that needs libraries Darling does not have or does not implement well enough;
- bisecting a problem: serve one library from the cache, keep the rest from Darling, and see which side the failure is on.

The cache is a set of files, a main file plus sub-cache files (a "split cache", as shipped by macOS 13 and later). A policy file chooses, library by library, whether an image comes from the cache or from Darling. This page is the overview. The related pages are `doc/split-cache-selection.md` (added by #56), `doc/split-cache-got-override.md` (added by #44) and `doc/split-cache-launch-control.md` (added by #50).

## Status

- Mapping a split cache and signing its pointers is merged (#39, #54).
- Selecting the cache with `DYLD_SHARED_CACHE_SPLIT_DIR` and choosing cache or disk per image are in open PRs (#41, #42, #56).
- `DYLD_SHARED_CACHE_SPLIT_POLICY` and running without a cache for an architecture that has none are added by #43.
- Redirecting the cache's imports to Darling's libraries is added by #44, per-launch control by #50.

Until those merge, a variable described here may not exist in a given build.

## Requirements

- An arm64 Linux host with pointer authentication (the cache holds signed pointers, and dyld signs them with the process's own keys). dyld refuses to map a cache that has signed pointers on a host without it.
- A cache for the architecture of the program you run. macOS on Apple Silicon ships an arm64e cache, so run an arm64e program against it. A plain arm64 program looks only for `dyld_shared_cache_arm64` and otherwise runs without a cache; the fallback to the arm64e file is added by #56 (`doc/split-cache-selection.md`).
- The cache is private to the process: dyld maps the files itself, nothing is installed system wide.

## Getting a cache

Copy the cache files from a Mac you own, or from a macOS installation you are licensed to use. The dyld source names `/System/Library/dyld/` as the location; on recent macOS versions the files may instead be under a system volume path such as `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/`, so search for them if that directory is empty. Copy every file whose name starts with `dyld_shared_cache_arm64e` (or `dyld_shared_cache_arm64`, for an arm64 cache): the main file and all of its sub-cache files, whatever their suffixes. Put them together in one directory. dyld reads the main file's sub-cache list and looks for the sub-caches next to it. Do not redistribute the files.

Licensing: the macOS libraries in the cache are covered by Apple's license. Darling does not ship them and this repository does not contain them. Use only a cache you are entitled to use.

## Choosing the cache: `DYLD_SHARED_CACHE_SPLIT_DIR`

`DYLD_SHARED_CACHE_SPLIT_DIR=<dir>` names the directory with the cache files, as an absolute path seen from inside the Darling prefix (a host directory appears under `/Volumes/SystemRoot`). Without it no cache is used. File selection, the architecture rules and the error messages are described in `doc/split-cache-selection.md` (added by #56).

## Choosing the images: `DYLD_SHARED_CACHE_SPLIT_POLICY`

For each library, dyld picks one source:

1. If the library is on the policy list, it comes from the cache.
2. Otherwise, if a file for it exists in the Darling prefix, it comes from Darling.
3. Otherwise, if the cache has it, it comes from the cache.

A library the cache does not have always comes from Darling. Without a policy file the list is built in and has two entries, `/usr/lib/libz.1.dylib` and `/usr/lib/libexpat.1.dylib`. A policy file replaces that list completely, so list those two again if you still want them from the cache. Both variables take paths as seen from inside the Darling prefix.

`DYLD_SHARED_CACHE_SPLIT_POLICY=<file>` names the policy file (an absolute path to a regular file). The format:

```
darling-dyld-cache-policy 1
/usr/lib/libz.1.dylib
/usr/lib/libc++.1.dylib
/usr/lib/libc++abi.dylib
```

- The first line is exactly `darling-dyld-cache-policy 1`.
- Each further line is one absolute install name, matched exactly (no globs, no prefixes). Spaces are not stripped, so a trailing space makes a name that matches nothing; with `DYLD_PRINT_SEGMENTS=1` dyld reports names that are not an image of the cache.
- Every line, including the last, ends with a line feed (LF only; a file with CRLF line endings is refused).
- There are no comments and no blank lines: such a line is an error. Duplicates, control characters, lines over 1024 bytes, more than 4096 names and files over 256 KiB are errors too.
- A file with only the header is valid and serves nothing from the cache over a disk copy.

dyld does not guess at a damaged policy: any error stops the process, and the message names the file (not its directory), plus the line number when the error is on a particular line (not for a missing, empty or oversized file). The policy is read only by a process that maps a cache, once, at start up.

## Example

Run an arm64e program with libz, libc++ and libc++abi from the cache and everything else from Darling. The policy file and the cache directory are both on the host, so the guest reaches them through `/Volumes/SystemRoot`:

```
printf 'darling-dyld-cache-policy 1\n/usr/lib/libz.1.dylib\n/usr/lib/libc++.1.dylib\n/usr/lib/libc++abi.dylib\n' > /tmp/policy.txt
darling shell env \
    DYLD_SHARED_CACHE_SPLIT_DIR=/Volumes/SystemRoot/path/to/macos-cache \
    DYLD_SHARED_CACHE_SPLIT_POLICY=/Volumes/SystemRoot/tmp/policy.txt \
    /path/to/program
```

Set the variables on the command inside the prefix (after `env`), not on the `darling` launcher. Add `DYLD_PRINT_SEGMENTS=1` to see the cache being mapped and any policy entry that is not the install name of a cache image (such an entry is ignored).

## Troubleshooting

- Errors about `DYLD_SHARED_CACHE_SPLIT_DIR` or mapping the cache at start up: see `doc/split-cache-selection.md` (added by #56).
- `DYLD_SHARED_CACHE_SPLIT_POLICY '<file>': ... (line N)`: the policy breaks one of the rules above.
- The program runs but nothing comes from the cache: the directory has no file for its architecture, or the libraries you care about have a file in the prefix and are not on the policy list.
- Mixing Darling's CoreFoundation with cache images that call CoreFoundation functions Darling lacks can crash. See `doc/split-cache-got-override.md` (#44).
