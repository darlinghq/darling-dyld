# Split cache: redirecting the cache's imports to Darling's libraries

This page extends `doc/split-cache.md` (added by #43). It describes what dyld does when a library comes from Darling while other libraries in the same process come from the macOS split cache.

## What the override does

Images in the cache import functions and data through a table the cache builder prepared. Those entries point at the cache's own copy of each library. If Darling provides a library from disk in place of the cache's copy, the cache's other images would still call Apple's copy, which is never loaded and never initialised.

So at the end of each link step dyld goes through the libraries Darling provides in place of cache images and points the cache's entries for them at the library actually loaded. For each symbol:

- if the loaded Darling library exports it, the entry now points there;
- if it does not, the cache's own definition stays (the entry is not redirected, and counted as missing).

This is automatic. It runs only when the process has a split cache with this kind of patch table and at least one cache image loaded. Libraries on the policy list (they come from the cache) are skipped. A damaged patch table stops the process with a message naming the library.

## Log lines

Most lines appear only with `DYLD_PRINT_SEGMENTS=1`.

- `dyld: patched <library> <symbol> -> <image>`: one symbol redirected.
- `dyld: split cache GOT override: <library> does not export <symbol>, the cache's pointer stays`: Darling lacks that symbol.
- `dyld: split cache GOT override: patched=N missing=N unexplained=N (slots, all exporters so far)`: the totals. Without the option it is printed only when this pass left slots it could not explain.
- `dyld: GOT slots of '<symbol>' have an export kind that is not understood, left as the cache's pointers` and `dyld: GOT slot of '<symbol>' has an encoding that cannot be explained (flags 0x<n>), left as the cache's pointer`: dyld met a table entry it does not handle and left it alone. Both appear only with `DYLD_PRINT_SEGMENTS=1`. Export kinds 1 (constant objects) and 8 (Objective-C classes) are the subject of #70 and #71 (both still open).

A high `missing` count is normal: it counts slots of symbols the cache's libraries use that Darling does not provide. The per-symbol lines name them.

## Troubleshooting

- A crash inside a cache image, or a call that lands in an image that was never loaded, usually means a cache image reaches a function that Darling's library lacks, so the cache's own copy runs uninitialised. Serve that library from the cache too (add it to the policy), or add the missing function to Darling.
- To list every symbol an application needs that nothing provides, run it with `DARLING_DYLD_COLLECT_MISSING=<file>` (already in the main branch, see `tests/README-collect-missing.md`). dyld appends one line per missing symbol to the file and keeps going; calling a missing function stops the program naming the symbol, and reading a missing data symbol faults.
