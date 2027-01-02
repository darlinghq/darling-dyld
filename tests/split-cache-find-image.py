#!/usr/bin/env python3
"""Host test of findInSharedCacheImage (dyld3/SharedCacheRuntime.cpp): the cache image index it reports, and that it reads the
image table of a split cache. Synthetic data only, no Apple content.

findInSharedCacheImage and DyldSharedCache::imageTable / isSplitCache are cut out of the sources and compiled with the host
C++ compiler against a small stand-in for the rest of DyldSharedCache and the closure types. The stand-in's hasImagePath is a
table of paths and aliases that the test fills: the real one walks the cache's path trie, which this test does not cover.
Each case builds a cache header and image table in memory: split (images at imagesOffsetSplit, the legacy table empty and
different, so that reading the wrong one gives another image), legacy without closures, and with a closure ImageArray.

Usage: python3 -I tests/split-cache-find-image.py [checkout]
"""
import os
import re
import subprocess
import sys
import tempfile

root = os.path.realpath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
runtime = open(f"{root}/dyld3/SharedCacheRuntime.cpp").read()
cache_cpp = open(f"{root}/dyld3/shared-cache/DyldSharedCache.cpp").read()
runtime_h = open(f"{root}/dyld3/SharedCacheRuntime.h").read()
find = re.search(r"^bool findInSharedCacheImage\(.*?^\}", runtime, re.S | re.M)
table = re.search(r"^const dyld_cache_image_info\* DyldSharedCache::imageTable\(.*?^\}", cache_cpp, re.S | re.M)
is_split = re.search(r"^bool DyldSharedCache::isSplitCache\(.*?^\}", cache_cpp, re.S | re.M)
results = re.search(r"^static const uint32_t kNoCacheImageIndex.*?^\};", runtime_h, re.S | re.M)
if not (find and table and is_split and results):
    sys.exit("FAIL: the code to test was not found in dyld3/SharedCacheRuntime.cpp, DyldSharedCache.cpp or SharedCacheRuntime.h")

prelude = r'''
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>
#include <utility>
#include "dyld_cache_format.h"
struct mach_header { uint32_t magic; };
namespace dyld3 { namespace closure {
static const uint32_t kFormatVersion = 7;
struct Image { uint32_t offset; const char* name; uint32_t cacheOffset() const { return offset; } const char* path() const { return name; } };
struct ImageArray { std::vector<Image> images; const Image* imageForNum(uint32_t n) const { return (n >= 1 && n <= images.size()) ? &images[n - 1] : nullptr; } };
} }
static std::vector<std::pair<std::string, uint32_t>> gTrie;   // what the path trie would answer: paths and aliases
static dyld3::closure::ImageArray gArray;
class DyldSharedCache {
public:
    dyld_cache_header header;
    const dyld_cache_image_info* imageTable(uint32_t& count) const;
    bool isSplitCache() const;
    bool hasImagePath(const char* path, uint32_t& index) const {
        for (auto& e : gTrie) if ( e.first == path ) { index = e.second; return true; }
        return false;
    }
    const dyld3::closure::ImageArray* cachedDylibsImageArray() const { return &gArray; }
};
namespace dyld3 {
struct SharedCacheLoadInfo { const DyldSharedCache* loadAddress; long slide; };
''' + results.group(0) + '''
}

''' + table.group(0) + '''

''' + is_split.group(0) + '''

namespace dyld3 {
''' + find.group(0) + '''
}
'''
harness = prelude + r'''
using dyld3::kNoCacheImageIndex;
static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

static const uint64_t kBase = 0x180000000ULL;
static const long kSlide = 0x4000;
struct Fixture {
    alignas(16) char bytes[0x2000];
    Fixture() { memset(bytes, 0, sizeof(bytes)); }
    DyldSharedCache* cache() { return (DyldSharedCache*)bytes; }
    // image i of the table at tableOffset: address kBase + 0x1000 * (i + 1), path stored at pathsOffset + 0x40 * i
    void images(uint32_t tableOffset, uint32_t pathsOffset, const std::vector<std::string>& paths) {
        dyld_cache_image_info* t = (dyld_cache_image_info*)(bytes + tableOffset);
        for (size_t i = 0; i != paths.size(); ++i) {
            t[i].address = kBase + 0x1000 * (i + 1);
            t[i].pathFileOffset = pathsOffset + 0x40 * (uint32_t)i;
            strcpy(bytes + pathsOffset + 0x40 * i, paths[i].c_str());
        }
    }
};

static dyld3::SharedCacheFindDylibResults fresh()
{
    dyld3::SharedCacheFindDylibResults r;
    memset(&r, 0x5a, sizeof(r));         // find must not leave any of this in a failed or a found result
    return r;
}

int main()
{
    // split cache: the image table is at imagesOffsetSplit, the legacy fields are zero
    {
        Fixture f;
        dyld_cache_header& h = f.cache()->header;
        h.mappingOffset = 0x1c8; h.imagesOffsetSplit = 0x400; h.imagesCountSplit = 3;
        h.dylibsTrieAddr = 0x1000; h.dylibsTrieSize = 8;
        h.mappingCount = 1;                  // main's alias route needs a first mapping that starts at file offset 0
        ((dyld_cache_mapping_info*)((char*)f.cache() + h.mappingOffset))->fileOffset = 0;
        CHECK(dyld_cache_header_is_split(h));
        f.images(0x400, 0x800, { "/usr/lib/libA.dylib", "/usr/lib/libB.dylib", "/usr/lib/libC.dylib" });
        gTrie = { { "/usr/lib/libA.dylib", 0 }, { "/usr/lib/libB.dylib", 1 }, { "/usr/lib/libC.dylib", 2 }, { "/usr/lib/libC.alias.dylib", 2 } };
        dyld3::SharedCacheLoadInfo info = { f.cache(), kSlide };
        for (uint32_t i = 0; i != 3; ++i) {
            dyld3::SharedCacheFindDylibResults r = fresh();
            const std::string path = std::string("/usr/lib/lib") + char('A' + i) + ".dylib";
            CHECK(dyld3::findInSharedCacheImage(info, path.c_str(), &r));
            CHECK(r.cacheImageIndex == i);
            CHECK(r.image == nullptr);
            CHECK(r.slideInCache == kSlide);
            CHECK(r.mhInCache == (const mach_header*)(kBase + 0x1000 * (i + 1) + kSlide));
            CHECK(std::string(r.pathInCache) == path);
        }
        // an alias reports the image it stands for and its canonical path, not the alias
        {
            dyld3::SharedCacheFindDylibResults r = fresh();
            CHECK(dyld3::findInSharedCacheImage(info, "/usr/lib/libC.alias.dylib", &r));
            CHECK(r.cacheImageIndex == 2 && std::string(r.pathInCache) == "/usr/lib/libC.dylib");
            CHECK(r.mhInCache == (const mach_header*)(kBase + 0x3000 + kSlide));
        }
        // not found: false, and the index is the marker (the result held other bytes before)
        {
            dyld3::SharedCacheFindDylibResults r = fresh();
            CHECK(!dyld3::findInSharedCacheImage(info, "/usr/lib/libD.dylib", &r));
            CHECK(r.cacheImageIndex == kNoCacheImageIndex);
        }
        // an image that is only in the table, not in the trie, is found by the scan, with its position
        // (main's alias route returns false on a trie miss when the first mapping starts at file offset 0, so the scan is reached
        // only when that guard does not hold; the guard is switched off here)
        h.mappingCount = 0;
        {
            gTrie.clear();
            dyld3::SharedCacheFindDylibResults r = fresh();
            CHECK(dyld3::findInSharedCacheImage(info, "/usr/lib/libB.dylib", &r));
            CHECK(r.cacheImageIndex == 1 && r.mhInCache == (const mach_header*)(kBase + 0x2000 + kSlide));
        }
        // a trie index past the table is not trusted; the scan then decides
        {
            gTrie = { { "/usr/lib/libB.dylib", 3 } };
            dyld3::SharedCacheFindDylibResults r = fresh();
            CHECK(dyld3::findInSharedCacheImage(info, "/usr/lib/libB.dylib", &r));
            CHECK(r.cacheImageIndex == 1);
        }
        // no cache loaded
        {
            dyld3::SharedCacheLoadInfo none = { nullptr, 0 };
            dyld3::SharedCacheFindDylibResults r = fresh();
            CHECK(!dyld3::findInSharedCacheImage(none, "/usr/lib/libA.dylib", &r));
            CHECK(r.cacheImageIndex == kNoCacheImageIndex);
        }
    }

    // a split cache whose legacy table is also filled still uses its split table
    {
        Fixture f;
        dyld_cache_header& h = f.cache()->header;
        h.mappingOffset = 0x1c8; h.imagesOffsetSplit = 0x400; h.imagesCountSplit = 1;
        h.imagesOffset = 0x600; h.imagesCount = 1;
        f.images(0x400, 0x800, { "/usr/lib/split.dylib" });
        f.images(0x600, 0x900, { "/usr/lib/legacy.dylib" });
        gTrie.clear();
        dyld3::SharedCacheLoadInfo info = { f.cache(), 0 };
        dyld3::SharedCacheFindDylibResults r = fresh();
        CHECK(dyld3::findInSharedCacheImage(info, "/usr/lib/split.dylib", &r) && r.cacheImageIndex == 0);
        r = fresh();
        CHECK(!dyld3::findInSharedCacheImage(info, "/usr/lib/legacy.dylib", &r) && r.cacheImageIndex == kNoCacheImageIndex);
    }

    // a split cache whose header also names a closure ImageArray is still read through its image table
    {
        Fixture f;
        dyld_cache_header& h = f.cache()->header;
        h.mappingOffset = 0x1c8; h.imagesOffsetSplit = 0x400; h.imagesCountSplit = 2;
        h.formatVersion = dyld3::closure::kFormatVersion; h.dylibsImageArrayAddr = 0x5000;
        f.images(0x400, 0x800, { "/usr/lib/s0.dylib", "/usr/lib/s1.dylib" });
        gArray.images.clear();
        gTrie.clear();
        dyld3::SharedCacheLoadInfo info = { f.cache(), 0 };
        dyld3::SharedCacheFindDylibResults r = fresh();
        CHECK(dyld3::findInSharedCacheImage(info, "/usr/lib/s1.dylib", &r) && r.cacheImageIndex == 1 && r.image == nullptr);
    }

    // a legacy cache without closures: the same lookup in its own table
    {
        Fixture f;
        dyld_cache_header& h = f.cache()->header;
        h.mappingOffset = 0x138; h.imagesOffset = 0x400; h.imagesCount = 2;
        CHECK(!dyld_cache_header_is_split(h));
        f.images(0x400, 0x800, { "/usr/lib/old0.dylib", "/usr/lib/old1.dylib" });
        gTrie.clear();
        dyld3::SharedCacheLoadInfo info = { f.cache(), 0 };
        dyld3::SharedCacheFindDylibResults r = fresh();
        CHECK(dyld3::findInSharedCacheImage(info, "/usr/lib/old1.dylib", &r) && r.cacheImageIndex == 1 && r.image == nullptr);
        r = fresh();
        CHECK(!dyld3::findInSharedCacheImage(info, "/usr/lib/old2.dylib", &r) && r.cacheImageIndex == kNoCacheImageIndex);
    }

    // a cache with a closure ImageArray: the index is the trie's, and the closure image is returned
    {
        Fixture f;
        dyld_cache_header& h = f.cache()->header;
        h.mappingOffset = 0x138; h.formatVersion = dyld3::closure::kFormatVersion; h.dylibsImageArrayAddr = 0x5000;
        gArray.images = { { 0x1000, "/usr/lib/c0.dylib" }, { 0x2000, "/usr/lib/c1.dylib" }, { 0x3000, "/usr/lib/c2.dylib" } };
        gTrie = { { "/usr/lib/c0.dylib", 0 }, { "/usr/lib/c1.dylib", 1 }, { "/usr/lib/c2.dylib", 2 } };
        dyld3::SharedCacheLoadInfo info = { f.cache(), kSlide };
        dyld3::SharedCacheFindDylibResults r = fresh();
        CHECK(dyld3::findInSharedCacheImage(info, "/usr/lib/c2.dylib", &r));
        CHECK(r.cacheImageIndex == 2 && r.image == &gArray.images[2]);
        CHECK(r.mhInCache == (const mach_header*)((uintptr_t)f.cache() + 0x3000));
        CHECK(std::string(r.pathInCache) == "/usr/lib/c2.dylib" && r.slideInCache == kSlide);
        r = fresh();
        CHECK(!dyld3::findInSharedCacheImage(info, "/usr/lib/c3.dylib", &r) && r.cacheImageIndex == kNoCacheImageIndex);
        // in the trie but without an image: not found, and no index is reported
        gTrie.push_back({ "/usr/lib/gone.dylib", 7 });
        r = fresh();
        CHECK(!dyld3::findInSharedCacheImage(info, "/usr/lib/gone.dylib", &r) && r.cacheImageIndex == kNoCacheImageIndex);
    }

    if ( failures == 0 )
        printf("split-cache-find-image: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    open(f"{tmp}/harness.cpp", "w").write(harness)
    cc = os.environ.get("CXX", "c++")
    build = subprocess.run([cc, "-std=c++17", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-I", f"{root}/dyld3/shared-cache",
                            f"{tmp}/harness.cpp", "-o", f"{tmp}/harness"], capture_output=True, text=True)
    if build.returncode != 0:
        sys.exit("FAIL: the harness did not build\n" + build.stderr)
    run = subprocess.run([f"{tmp}/harness"], capture_output=True, text=True)
    sys.stdout.write(run.stdout)
    if run.returncode != 0:
        sys.stderr.write(run.stderr)
        sys.exit("FAIL split-cache-find-image")
print("PASS split-cache-find-image")
