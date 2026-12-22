#!/usr/bin/env python3
"""Host test of the DyldSharedCache members that a process with a split cache reaches and that must not trust the closure
image array, which a split cache does not have (dylibsImageArrayAddr is 0): objcOptROContent, objcOpt, objcOptPtrs, getObjCConstantRange,
changeDataConstPermissions and getIndexedImagePath. Synthetic data only, no Apple content.

The members are cut out of dyld3/shared-cache/DyldSharedCache.cpp and compiled with the host C++ compiler against a small
stand-in for the rest of the class, the closure types and the Mach-O analyzer. Blocks need a runtime that the host may not
have, so the harness supplies the few symbols a block that never escapes uses. For each member the test checks the split
cache (no image array: nothing is found, nothing is read through a null array, the legacy region walk is not entered) and
the same code on a cache that has an image array, so that a guard that blocks too much fails too.

Needs clang (blocks). Usage: python3 -I tests/split-cache-no-image-array.py [checkout]
"""
import os
import re
import subprocess
import sys
import tempfile

root = os.path.realpath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
src = open(f"{root}/dyld3/shared-cache/DyldSharedCache.cpp").read()
names = [
    r"const dyld_cache_image_info\* DyldSharedCache::imageTable\(",
    r"bool DyldSharedCache::isSplitCache\(",
    r"const dyld3::closure::ImageArray\* DyldSharedCache::cachedDylibsImageArray\(",
    r"const uint8_t\* DyldSharedCache::objcOptROContent\(",
    r"const objc_opt::objc_opt_t\* DyldSharedCache::objcOpt\(",
    r"const void\* DyldSharedCache::objcOptPtrs\(",
    r"std::pair<const void\*, uint64_t> DyldSharedCache::getObjCConstantRange\(",
    r"void DyldSharedCache::changeDataConstPermissions\(",
    r"\s*const char\* DyldSharedCache::getIndexedImagePath\(",
    r"const mach_header\* DyldSharedCache::getIndexedImageEntry\(",
]
apis = open(f"{root}/src/dyldAPIs.cpp").read()
loaded = re.search(r"^bool _dyld_is_preoptimized_objc_image_loaded\(.*?^\}", apis, re.S | re.M)
if not loaded:
    sys.exit("FAIL: _dyld_is_preoptimized_objc_image_loaded was not found in dyldAPIs.cpp")
members = []
for name in names:
    m = re.search(r"^" + name + r".*?^\}", src, re.S | re.M)
    if not m:
        sys.exit(f"FAIL: {name} was not found in DyldSharedCache.cpp")
    members.append(m.group(0))

harness = r'''
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <utility>
#include "dyld_cache_format.h"
#include "dyld_objc_queries.h"
#define TARGET_OS_OSX 1
#define VM_PROT_WRITE 2
#define VM_PROT_COPY 0x10
typedef uint32_t mach_port_t;
typedef uintptr_t vm_address_t;
typedef uintptr_t vm_size_t;
typedef int kern_return_t;
#define KERN_SUCCESS 0
struct mach_header { uint32_t magic; };
typedef void (*DataConstLogFunc)(const char* format, ...);
static int gProtectCalls;
static kern_return_t vm_protect(mach_port_t, vm_address_t, vm_size_t, bool, uint32_t) { ++gProtectCalls; return 0; }
extern "C" { void* _NSConcreteStackBlock[32]; void _Block_object_assign(void*, const void*, int) {} void _Block_object_dispose(const void*, int) {} }

namespace objc_opt { struct objc_opt_t { uint32_t version; }; static const uint32_t VERSION = 16; }
static objc_opt::objc_opt_t gOptContent = { objc_opt::VERSION };
static char gPointerSection[8], gRangesSection[16];
namespace dyld3 {
namespace closure {
struct Image { uint32_t offset; uint32_t cacheOffset() const { return offset; } };
struct ImageArray { Image image; const Image* imageForNum(uint32_t) const { return &image; } };
}
struct MachOAnalyzer {
    struct SegInfo { const char* segName; };
    struct SectionInfo { SegInfo segInfo; const char* sectName; uint64_t sectAddr; uint64_t sectSize; };
    int64_t getSlide() const { return 0; }
    uint32_t pointerSize() const { return 8; }
    void forEachSection(void (^handler)(const SectionInfo&, bool, bool&)) const {
        bool stop = false;
        SectionInfo ro = { { "__TEXT" }, "__objc_opt_ro", (uint64_t)(uintptr_t)&gOptContent, sizeof(gOptContent) };
        handler(ro, false, stop);
        SectionInfo ptrs = { { "__DATA" }, "__objc_opt_ptrs", (uint64_t)(uintptr_t)gPointerSection, 8 };
        handler(ptrs, false, stop);
    }
    const void* findSectionContent(const char*, const char*, uint64_t& size) const { size = sizeof(gRangesSection); return gRangesSection; }
};
}

static int gRegionWalks;
class DyldSharedCache;
static const DyldSharedCache* gMapped;
static const char* gLoadedPath;
static int gLoadedLookups;
namespace dyld {
const void* imMemorySharedCacheHeader() { return gMapped; }
const void* findLoadedImageByInstallPath(const char* path) { ++gLoadedLookups; return (gLoadedPath != nullptr && !strcmp(path, gLoadedPath)) ? path : nullptr; }
}
class DyldSharedCache {
public:
    dyld_cache_header header;
    const dyld_cache_image_info* imageTable(uint32_t& count) const;
    bool isSplitCache() const;
    const dyld3::closure::ImageArray* cachedDylibsImageArray() const;
    const uint8_t* objcOptROContent(size_t* sectionSize) const;
    const objc_opt::objc_opt_t* objcOpt() const;
    const void* objcOptPtrs() const;
    std::pair<const void*, uint64_t> getObjCConstantRange() const;
    void changeDataConstPermissions(mach_port_t machTask, uint32_t permissions, DataConstLogFunc logFunc) const;
    const char* getIndexedImagePath(uint32_t index) const;
    const mach_header* getIndexedImageEntry(uint32_t index, uint64_t& mTime, uint64_t& inode) const;
    bool hasImagePath(const char*, uint32_t& index) const { index = 0; return true; }   // the trie names every path image 0
    void forEachRegion(void (^handler)(const void*, uint64_t, uint64_t, uint32_t, uint32_t, uint64_t)) const {
        ++gRegionWalks;
        handler(this, 0x180000000ULL, 0x4000, 3, 3, DYLD_CACHE_MAPPING_CONST_DATA);
    }
};
''' + "\n\n".join(members) + "\n" + loaded.group(0) + r'''

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

struct Fixture {
    alignas(16) char bytes[0x2000];
    Fixture() { memset(bytes, 0, sizeof(bytes)); }
    DyldSharedCache* cache() { return (DyldSharedCache*)bytes; }
};

int main()
{
    // a split cache: images at imagesOffsetSplit, no image array
    {
        Fixture f;
        dyld_cache_header& h = f.cache()->header;
        h.mappingOffset = 0x1c8; h.imagesOffsetSplit = 0x400; h.imagesCountSplit = 2; h.dylibsImageArrayAddr = 0;
        CHECK(f.cache()->isSplitCache() && f.cache()->cachedDylibsImageArray() == nullptr);
        // libobjc is found through the image table (the image array is never read), and an index the table does not hold is refused
        CHECK(f.cache()->objcOpt() == &gOptContent);
        CHECK(f.cache()->objcOptPtrs() == gPointerSection);
        h.imagesCountSplit = 0;
        CHECK(f.cache()->objcOpt() == nullptr);
        CHECK(f.cache()->objcOptPtrs() == nullptr);
        h.imagesCountSplit = 2;
        std::pair<const void*, uint64_t> r = f.cache()->getObjCConstantRange();
        CHECK(r.first == nullptr && r.second == 0);
        gRegionWalks = gProtectCalls = 0;
        f.cache()->changeDataConstPermissions(0, 3, nullptr);
        f.cache()->changeDataConstPermissions(0, 1, nullptr);
        CHECK(gRegionWalks == 0 && gProtectCalls == 0);
        dyld_cache_image_info* t = (dyld_cache_image_info*)(f.bytes + 0x400);
        t[0].pathFileOffset = 0x800; t[1].pathFileOffset = 0x840;
        strcpy(f.bytes + 0x800, "/usr/lib/a.dylib"); strcpy(f.bytes + 0x840, "/usr/lib/b.dylib");
        CHECK(!strcmp(f.cache()->getIndexedImagePath(1), "/usr/lib/b.dylib"));
        CHECK(!strcmp(f.cache()->getIndexedImagePath(0), "/usr/lib/a.dylib"));
        // the fallback is bounded by header.imagesCount (the legacy image table), which is 0 on a split cache, so it answers false without a lookup
        gMapped = f.cache(); gLoadedPath = "/usr/lib/b.dylib"; gLoadedLookups = 0;
        CHECK(!_dyld_is_preoptimized_objc_image_loaded(0));
        CHECK(!_dyld_is_preoptimized_objc_image_loaded(1));
        CHECK(!_dyld_is_preoptimized_objc_image_loaded(2));
        CHECK(gLoadedLookups == 0);
    }
    // a cache with an image array: the same members read through it and walk the regions
    {
        Fixture f;
        dyld_cache_header& h = f.cache()->header;
        h.mappingOffset = 0x138; h.dylibsImageArrayAddr = 0x180000000ULL + 0x1000;
        dyld_cache_mapping_info* m = (dyld_cache_mapping_info*)(f.bytes + 0x138);
        m[0].address = 0x180000000ULL;
        h.imagesOffset = 0x400; h.imagesCount = 1;
        ((dyld_cache_image_info*)(f.bytes + 0x400))[0].pathFileOffset = 0x800;
        strcpy(f.bytes + 0x800, "/usr/lib/legacy.dylib");
        CHECK(!f.cache()->isSplitCache() && f.cache()->cachedDylibsImageArray() == (const dyld3::closure::ImageArray*)(f.bytes + 0x1000));
        CHECK(f.cache()->objcOpt() == &gOptContent);
        CHECK(f.cache()->objcOptPtrs() == gPointerSection);
        std::pair<const void*, uint64_t> r = f.cache()->getObjCConstantRange();
        CHECK(r.first == gRangesSection && r.second == sizeof(gRangesSection));
        gRegionWalks = gProtectCalls = 0;
        f.cache()->changeDataConstPermissions(0, 3, nullptr);
        CHECK(gRegionWalks == 1 && gProtectCalls == 1);
        CHECK(!strcmp(f.cache()->getIndexedImagePath(0), "/usr/lib/legacy.dylib"));
        gMapped = f.cache(); gLoadedPath = "/usr/lib/legacy.dylib"; gLoadedLookups = 0;
        CHECK(_dyld_is_preoptimized_objc_image_loaded(0));
        CHECK(gLoadedLookups == 1);
        CHECK(!_dyld_is_preoptimized_objc_image_loaded(1));
        CHECK(gLoadedLookups == 1);
        gMapped = nullptr;
        CHECK(!_dyld_is_preoptimized_objc_image_loaded(0));
        CHECK(gLoadedLookups == 1);
    }
    if ( failures == 0 )
        printf("split-cache-no-image-array: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    open(f"{tmp}/harness.cpp", "w").write(harness)
    build = subprocess.run([os.environ.get("CXX", "clang++"), "-std=c++17", "-fblocks", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                            f"-I{root}/dyld3/shared-cache", f"{tmp}/harness.cpp", "-o", f"{tmp}/harness"], capture_output=True, text=True)
    if build.returncode != 0:
        sys.exit("FAIL: the harness did not build\n" + build.stderr)
    run = subprocess.run([f"{tmp}/harness"], capture_output=True, text=True)
    sys.stdout.write(run.stdout)
    if run.returncode != 0:
        sys.stderr.write(run.stderr[-1500:])
        sys.exit("FAIL split-cache-no-image-array")
print("PASS split-cache-no-image-array")
