# split-cache-replaced-cfstring

Guest test for the plain-patch of replaced cache images. In split-cache mode, a cache image replaced
by a Darling stand-in (CoreGraphics, policy=disk) still runs for the exports the stand-in lacks.
Its `__cfstring` isa fields point at the cache's `___CFConstantStringClassReference`, which objc never
realized, unless dyld repoints them as plain patch locations.

`split-cache-replaced-cfstring.c` loads CoreGraphics, finds the cache copy of CoreGraphics through the
mapped cache header, and checks that every `__cfstring` isa is Darling's `__NSCFConstantString`. It
then sends `length` to a sample of the strings, each in a forked child with `alarm(20)`, so a stack
overflow in forwarding shows as a signal. It prints `PASS` or `FAIL`.

Build as an arm64 Darwin executable (`-target aarch64-apple-darwin20`, link libSystem and libobjc),
then run in a guest with the split-cache environment of the slot:

    DARLING_DISABLE_PTRAUTH=1 DARLING_DYLD_POLICY_LOG=1 \
    DYLD_SHARED_CACHE_SPLIT_DIR=<cache dir> DYLD_SHARED_CACHE_SPLIT_POLICY=<policy leaving CoreGraphics on disk> \
    ./split-cache-replaced-cfstring

Results in the xui-rmin slot (CoreGraphics on disk), same environment for both:

    dyld before the fix (dyld.pre-it54):
      cache CoreGraphics __cfstring: 1586 strings at 0x1eed1cd20, want isa 0x305b4daa0
      1586 of 1586 isa fields are not Darling's __NSCFConstantString (first isa 0x1ecf5e6f8)
      FAIL
    dyld with the fix (de43d40c):
      0 of 1586 isa fields are not Darling's __NSCFConstantString (first isa 0x305b4daa0)
      PASS

The kept exports cannot be called from a disk program (they are bound only from cache images), so the
test reads the cache copy's strings directly. With the old dyld the sampled `length` sends still
succeeded in this minimal process; the isa check is what fails.
