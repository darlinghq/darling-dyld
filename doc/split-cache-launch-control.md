# Split cache: per-launch control

This page extends `doc/split-cache.md` (added by #43). Three variables decide, for one launch, whether the macOS split cache is used and where single images come from, so one runtime root can serve an app that needs the cache and an app that must not use it. Set them on the command inside the prefix (`darling shell env VAR=... /path/to/program`), not on the `darling` launcher. They are ignored in a set-user-ID process and when the process may not print dyld variables; a bad value stops the launch. The page `tests/README-cache-control.md` has the full detail and the host checks.

| Variable | Values | Effect |
|----------|--------|--------|
| `DARLING_DYLD_SHARED_CACHE` | `auto` (default; unset or empty), `on`, `off` (`1`/`0`, `yes`/`no`, `true`/`false`, any case) | `off`: no cache is mapped or probed and the policy file is not read, even if `DYLD_SHARED_CACHE_SPLIT_DIR` and `DYLD_SHARED_CACHE_SPLIT_POLICY` are set. `on`: stop if no cache was mapped. `auto`: map one if the split variables ask for it. |
| `DARLING_DYLD_FROM_DARLING` | colon-separated list | These images load from the Darling prefix even if the cache or the policy has them. An exact entry that has no file in the prefix, or is an alias of a cache image, stops the process at start up; a prefix or glob entry stops it at the first load of a matching image that has no file in the prefix. |
| `DARLING_DYLD_FROM_CACHE` | colon-separated list | These images must come from the cache even if the policy leaves them to the prefix. An entry the cache lacks, or any entry with no cache, stops the process at start up. |

A list entry is an absolute install name, a prefix ending in `/`, or a glob where `*` matches any run of characters. At most 512 entries, 1024 bytes each, 64 KiB in all.

## Which source wins

For one image of a split cache, the first rule that applies decides:

1. `DARLING_DYLD_FROM_DARLING`
2. `DARLING_DYLD_FROM_CACHE`
3. the policy file's list (`DYLD_SHARED_CACHE_SPLIT_POLICY`), or the built-in list when there is no policy file (a policy file replaces the built-in list); an image not on the list comes from the prefix if a file is there, else from the cache

The same answer decides whether a search path such as `DYLD_LIBRARY_PATH` may replace the image.

## Examples

```
darling shell env DARLING_DYLD_SHARED_CACHE=off /path/to/plain-program
darling shell env DYLD_SHARED_CACHE_SPLIT_DIR=/path/to/macos-cache DARLING_DYLD_SHARED_CACHE=on /path/to/program
darling shell env DYLD_SHARED_CACHE_SPLIT_DIR=/path/to/macos-cache DARLING_DYLD_FROM_DARLING=/usr/lib/libz.1.dylib /path/to/program
```

`DYLD_PRINT_LIBRARIES=1` prints the mode and one line per image these variables override.

## Limits

- Only a split cache is affected. For a process with no cache the lists change nothing, except that `on` and `DARLING_DYLD_FROM_CACHE` stop it.
- Name an image by its install name. An image loaded through an alias that has no file of its own in the prefix stops the process under `DARLING_DYLD_FROM_DARLING`, with a message naming both names.
- `on` and `DARLING_DYLD_FROM_CACHE` are inherited by child processes. An x86_64 or i386 child has no split cache mapper and stops.
