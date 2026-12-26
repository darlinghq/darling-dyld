# split-cache-replaced-cfstring

Guest test for the plain-patch of replaced cache images. In a split shared cache run, a cache image
that a Darling stand-in replaces (CoreGraphics, served from disk) still runs for the exports the
stand-in does not define. Its constant strings (`__cfstring`) have an isa field that points at the
cache's own `___CFConstantStringClassReference`, a class the Objective-C runtime never registered,
unless dyld repoints it as a plain patch location. Messages to such a string recurse in forwarding.

`split-cache-replaced-cfstring.c` does the following:

1. It loads CoreGraphics and proves it is the stand-in: the address of a public CoreGraphics function
   (`dladdr`) must lie outside the mapped cache range. If CoreGraphics is served from the cache, the
   old dyld already patches it, so the test prints `SKIP` instead of passing.
2. It finds the cache copy of CoreGraphics through the cache header (`_dyld_get_shared_cache_range`,
   `imagesOffsetSplit`/`imagesCountSplit`), applying the slide of the mapped cache.
3. It counts the cache copy's exports that the stand-in does not define (export trie). With none, the
   cache copy never runs and the test prints `SKIP`.
4. It checks that every `__cfstring` isa is Darling's `__NSCFConstantString`, then sends `length` to a
   sample of the strings, each in a forked child with `alarm(20)`, so a stack overflow shows as a signal.

The kept exports are bound only from cache images, so a disk program cannot call them; the test reads
the cache copy's strings directly instead.

Exit codes and last line: `PASS` 0, `FAIL` 1 (the bug), `ERROR` 2 (setup problem: no cache, not a split
cache, CoreGraphics did not load), `SKIP` 77.

Build for the guest (`-target aarch64-apple-darwin20`, link libSystem and libobjc) and run it with the
split-cache environment, with CoreGraphics left on disk by the policy file:

    DYLD_SHARED_CACHE_SPLIT_DIR=<split cache dir> DYLD_SHARED_CACHE_SPLIT_POLICY=<policy file> \
    ./split-cache-replaced-cfstring
