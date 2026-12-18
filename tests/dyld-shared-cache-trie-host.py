#!/usr/bin/env python3
"""Host runner for tests/dyld-shared-cache-trie.cpp, which needs the Apple SDK headers to build as it stands.

findInSharedCacheImage (dyld3/SharedCacheRuntime.cpp), DyldSharedCache::hasImagePath / imageTable / isSplitCache
(dyld3/shared-cache/DyldSharedCache.cpp) and MachOFile::read_uleb128 are cut out of the sources and compiled with the
host C++ compiler together with that test's main(). The trie walker is a stand-in that reads the test's one-level trie,
so the walker itself is not covered here (tests/dyld-fast-triewalk.rb covers it).

Usage: python3 -I tests/dyld-shared-cache-trie-host.py [checkout]
"""
import os
import re
import subprocess
import shutil
import sys
import tempfile
root = os.path.realpath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
runtime=open(f"{root}/dyld3/SharedCacheRuntime.cpp").read()
cache=open(f"{root}/dyld3/shared-cache/DyldSharedCache.cpp").read()
rh=open(f"{root}/dyld3/SharedCacheRuntime.h").read()
def grab(rx,t): 
    m=re.search(rx,t,re.S|re.M); assert m,rx; return m.group(0)
find=grab(r"^bool findInSharedCacheImage\(.*?^\}",runtime)
has=grab(r"^bool DyldSharedCache::hasImagePath\(.*?^\}",cache)
table=grab(r"^const dyld_cache_image_info\* DyldSharedCache::imageTable\(.*?^\}",cache)
split=grab(r"^bool DyldSharedCache::isSplitCache\(.*?^\}",cache)
res=grab(r"^static const uint32_t kNoCacheImageIndex.*?^\};",rh)
uleb=grab(r"^uint64_t MachOFile::read_uleb128\(.*?^\}",open(f"{root}/dyld3/MachOFile.cpp").read())
test=open(f"{root}/tests/dyld-shared-cache-trie.cpp").read()
body=test[test.index("static int gFailures;"):]
prelude=r'''
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dyld_cache_format.h"
struct mach_header { uint32_t magic; };
struct Diagnostics { bool err=false; void error(const char*, ...) { err=true; } bool hasError() const { return err; } };
namespace dyld3 { namespace closure { static const uint32_t kFormatVersion = 7; struct Image { uint32_t cacheOffset() const { return 0; } const char* path() const { return ""; } }; struct ImageArray { const Image* imageForNum(uint32_t) const { return nullptr; } }; } }
namespace dyld3 { struct MachOFile { static uint64_t read_uleb128(Diagnostics&, const uint8_t*&, const uint8_t*); };
 struct MachOLoaded { static const uint8_t* trieWalk(Diagnostics&, const uint8_t* start, const uint8_t* end, const char* symbol); }; }
class DyldSharedCache {
public:
    dyld_cache_header header;
    const dyld_cache_image_info* imageTable(uint32_t& count) const;
    bool isSplitCache() const;
    bool hasImagePath(const char* dylibPath, uint32_t& imageIndex) const;
    const dyld3::closure::ImageArray* cachedDylibsImageArray() const { return nullptr; }
};
// stand-in walker for the test's trie: a root with literal keys
const uint8_t* dyld3::MachOLoaded::trieWalk(Diagnostics&, const uint8_t* start, const uint8_t* end, const char* symbol) {
    const uint8_t* p = start; p++; unsigned n = *p++;
    for (unsigned i = 0; i < n; i++) { const char* k = (const char*)p; p += strlen(k) + 1; unsigned off = *p++;
        if (strcmp(k, symbol) == 0) { const uint8_t* leaf = start + off; return leaf + 1; } }
    return nullptr; }
''' + uleb.replace("MachOFile::read_uleb128","dyld3::MachOFile::read_uleb128") + '''
namespace dyld3 {
struct SharedCacheLoadInfo { const DyldSharedCache* loadAddress; long slide; };
''' + res + '''
}
''' + table + "\n" + split + "\n" + has + "\nnamespace dyld3 {\n" + find + "\n}\n"
body=body.replace("dyld3::SharedCacheLoadInfo info{};","dyld3::SharedCacheLoadInfo info{};")
src=prelude+"\nnamespace dyld { void log(const char*, ...) {} }\n"+body
d=tempfile.mkdtemp()
open(d+"/t.cpp","w").write(src)
r=subprocess.run([os.environ.get("CXX","c++"),"-std=c++17","-O0","-I",root+"/dyld3/shared-cache","-o",d+"/t",d+"/t.cpp"],capture_output=True,text=True)
if r.returncode != 0:
    shutil.rmtree(d)
    sys.exit("FAIL: the cut-out sources did not compile\n" + r.stderr[:3000])
run = subprocess.run([d + "/t"], capture_output=True, text=True)
sys.stdout.write(run.stdout)
sys.stderr.write(run.stderr)
shutil.rmtree(d)
sys.exit(run.returncode)
