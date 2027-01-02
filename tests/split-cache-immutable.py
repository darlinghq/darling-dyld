#!/usr/bin/env python3
"""Host test of _dyld_is_memory_immutable on a split shared cache: the real mapSplitCachePrivate (dyld3/SharedCacheRuntime.cpp) maps
the synthetic split cache of tests/gen-split-cache-fixture.py, and the real DyldSharedCache::inCache / forEachRegion
(dyld3/shared-cache/DyldSharedCache.cpp) and _dyld_is_memory_immutable (src/dyldAPIs.cpp) answer for addresses in it.
Synthetic data only, no Apple content.

The functions are cut out of the sources and compiled with clang++ -fblocks against small stubs; tests/split-cache-immutable.cpp
is the test body. The image lookup is a stub that counts its calls, so a read-only cache address that is answered by the slow
path fails. The cache maps at its own address, which must be free in the test process, and the host page size must be at most 16 KiB.

Usage: python3 -I tests/split-cache-immutable.py [checkout]
"""
import os
import re
import subprocess
import sys
import tempfile

root = os.path.realpath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
runtime = open(f"{root}/dyld3/SharedCacheRuntime.cpp").read()
runtime_h = open(f"{root}/dyld3/SharedCacheRuntime.h").read()
cache_src = open(f"{root}/dyld3/shared-cache/DyldSharedCache.cpp").read()

reservation = re.search(r"^class DarlingCacheReservation \{.*?^\};", runtime, re.S | re.M)
mapper = re.search(r"^static const uint32_t kDyldSplitMaxFileMappings.*?(?=^#endif // DARLING$)", runtime, re.S | re.M)
stats = re.search(r"^struct SplitCacheMapStats \{.*?^\};", runtime_h, re.S | re.M)
auth_mode = re.search(r"^enum SplitCacheAuthMode \{.*?^\};", runtime_h, re.S | re.M)
helpers = re.search(r"^static const uint32_t kMaxSplitSubCaches.*?^static bool splitCacheTables\(.*?^\}", cache_src, re.S | re.M)
functions = [re.search(rf"^[^\n]*\bDyldSharedCache::{name}\(.*?^\}}", cache_src, re.S | re.M)
             for name in ("isSplitCache", "forEachRegion", "inCache")]
immutable = re.search(r"^bool _dyld_is_memory_immutable\(.*?^\}", open(f"{root}/src/dyldAPIs.cpp").read(), re.S | re.M)
if not (reservation and mapper and stats and auth_mode and helpers and all(functions) and immutable):
    sys.exit("FAIL: the code to test was not found in dyld3/SharedCacheRuntime.cpp or dyld3/shared-cache/DyldSharedCache.cpp")

prefix = r'''#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <string>
#include <vector>
#define DARLING 1
#define __offsetof offsetof
enum { VM_PROT_READ = 1, VM_PROT_WRITE = 2, VM_PROT_EXECUTE = 4 };
#include "dyld_cache_split.h"
#if !__GLIBC_PREREQ(2, 38)
static size_t strlcpy(char* d, const char* s, size_t n) { size_t l = strlen(s); if (n) { size_t c = l < n - 1 ? l : n - 1; memcpy(d, s, c); d[c] = 0; } return l; }
#endif
// The block runtime is not linked: these blocks are never copied or escaped.
extern "C" { void* _NSConcreteStackBlock[32]; void* _NSConcreteGlobalBlock[32];
             void _Block_object_assign(void*, const void*, const int) {}
             void _Block_object_dispose(const void*, const int) {} }
struct mach_header { uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags; };
struct Diagnostics { bool hasError() const { return false; } };
namespace dyld3 {
  // no export trie: a split cache without a dylib trie never reaches it, and the tests are made to show that
  struct MachOLoaded { static const uint8_t* trieWalk(Diagnostics&, const uint8_t*, const uint8_t*, const char*) { abort(); }
                       struct ChainedFixupPointerOnDisk { struct Arm64e { static uint64_t signPointer(uint64_t, void*, bool, uint16_t, uint8_t) { abort(); } }; }; };
  struct MachOFile { static uint64_t read_uleb128(Diagnostics&, const uint8_t*&, const uint8_t*) { abort(); } };
}
using dyld3::MachOLoaded;
struct DyldSharedCache {
  dyld_cache_header header;
  bool isSplitCache() const;
  void forEachRegion(void (^)(const void*, uint64_t, uint64_t, uint32_t, uint32_t, uint64_t)) const;
  bool inCache(const void*, size_t, bool&) const;
};
struct ImageLoader {
  bool inSharedCache() const { return false; }
  bool neverUnload() const { return false; }
  unsigned segmentCount() const { return 0; }
  uintptr_t segActualLoadAddress(unsigned) const { return 0; }
  uintptr_t segActualEndAddress(unsigned) const { return 0; }
  bool segWriteable(unsigned) const { return false; }
};
static const void* gCache;
static unsigned gFindImageCalls;
namespace dyld { static bool gLogAPIs = false; static void log(const char*, ...);
                 static const void* imMemorySharedCacheHeader() { return gCache; }
                 static ImageLoader* findImageContainingAddress(const void*) { ++gFindImageCalls; return nullptr; } }
''' + helpers.group(0) + "\n" + "\n".join(f.group(0) for f in functions) + "\n" + immutable.group(0) + r'''
namespace dyld { static void log(const char* format, ...) { va_list a; va_start(a, format); vprintf(format, a); va_end(a); } }
namespace dyld3 {
  struct SharedCacheLoadInfo { const DyldSharedCache* loadAddress; long slide; const char* errorMessage; char path[256]; };
  static int open(const char* path, int flags, int mode) { return ::open(path, flags, mode); }
  static inline bool cacheRangeContains(uint64_t s, uint64_t l, uint64_t a, uint64_t z) { return dyld_cache_range_contains(s, l, a, z); }
''' + auth_mode.group(0) + "\n" + stats.group(0) + "\n" + reservation.group(0) + "\n" + mapper.group(0) + r'''
}
using namespace dyld3;
'''

failures = 0


def check(ok, what):
    global failures
    print(("ok   " if ok else "FAIL ") + what)
    failures += not ok


def run_test(tmp, base):
    fixture = f"{tmp}/cache-at-{base}"
    subprocess.run([sys.executable, "-I", f"{root}/tests/gen-split-cache-fixture.py", fixture, "--base", base], check=True, capture_output=True)
    return subprocess.run([f"{tmp}/test", fixture], capture_output=True, text=True)


with tempfile.TemporaryDirectory(prefix="split-cache-immutable-") as tmp:
    open(f"{tmp}/split-cache-immutable-prefix.h", "w").write(prefix)
    build = subprocess.run(["clang++", "-std=c++17", "-fblocks", "-Wno-unused-value", "-fsanitize=address,undefined", f"-I{tmp}",
                            f"-I{root}/dyld3/shared-cache", f"{root}/tests/split-cache-immutable.cpp", "-o", f"{tmp}/test"], capture_output=True, text=True)
    if build.returncode != 0:
        sys.exit("FAIL: the extracted code does not compile:\n" + build.stderr)
    for base in ("0x180000000", "0x1c0000000"):
        out = run_test(tmp, base)
        check(out.returncode == 0 and out.stdout.endswith("RESULT ok\n"), f"_dyld_is_memory_immutable on the cache at {base} ({out.stdout.strip()[-200:] or out.stderr.strip()[-200:]})")

if failures:
    print(f"FAILED: {failures}")
    sys.exit(1)
print("PASS split-cache-immutable")
