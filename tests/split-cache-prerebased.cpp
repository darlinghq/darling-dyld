/*
 * Host test (runs anywhere): the pure format helpers of dyld_cache_prerebased.h, on synthetic keys and headers in
 * memory. No cache file is read or shipped.
 *
 * c++ -O2 -Wall -Wextra -std=c++17 -I dyld3/shared-cache tests/split-cache-prerebased.cpp -o t && ./t
 */
#include <stdio.h>
#include <string.h>
#include <vector>
#include <functional>
#include "dyld_cache_prerebased.h"

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)
#define CHECK_ERROR(call, text) do { const char* e_ = (call); if (e_ == nullptr || strcmp(e_, text) != 0) { printf("FAIL line %d: expected \"%s\", got \"%s\"\n", __LINE__, text, e_ ? e_ : "(no error)"); failures++; } } while (0)

static dyld_prerebased_key makeKey()
{
    dyld_prerebased_key k;
    dyld_prerebased_key_init(&k);
    memset(k.dyldUuid, 0xd1, 16);
    memset(k.mainUuid, 0xa1, 16);
    k.policyHash = 0x1234;
    k.regionStart = 0x180000000ULL;
    k.regionSize = 0x40000000ULL;
    k.pacMode = kDyldPrerebasedPacIdentity;
    k.hostPage = 16384;
    for (uint32_t i = 0; i != 2; ++i) {
        dyld_prerebased_source s;
        memset(&s, 0, sizeof s);
        memset(s.uuid, 0xb0 + i, 16);
        s.dev = 7; s.ino = 100 + i; s.size = 1 << 20; s.mtimeNs = 5000 + i; s.ctimeNs = 9000 + i;
        CHECK(dyld_prerebased_key_add_source(&k, s));
    }
    for (uint32_t i = 0; i != 3; ++i) {
        dyld_prerebased_map m;
        memset(&m, 0, sizeof m);
        m.address = k.regionStart + i * 0x100000ULL;
        m.size = 0x8000 + i * 0x4000;
        m.fileOffset = 0x4000 * i;
        m.slideInfoFileSize = 64 + i;
        m.valueAdd = k.regionStart;
        m.slideInfoHash = dyld_prerebased_fnv("slide", 5 + i);
        m.pageSize = 4096;
        m.file = i % 2;
        CHECK(dyld_prerebased_key_add_map(&k, m));
    }
    return k;
}

struct File {
    std::vector<uint8_t> bytes;     // header only is enough: validate never reads the data
    uint64_t size;
    dyld_prerebased_header* header() { return (dyld_prerebased_header*)bytes.data(); }
};

static File makeFile(const dyld_prerebased_key& k)
{
    File f;
    f.bytes.assign(kDyldPrerebasedHeaderBytes, 0);
    CHECK(dyld_prerebased_seal(f.header(), k));
    f.size = f.header()->totalSize;
    return f;
}

static const char* run(File& f, const dyld_prerebased_key& live) { return dyld_prerebased_validate(f.bytes.data(), f.bytes.size(), f.size, live); }

// Alter the header, then reseal the checksum so only the intended field is wrong.
static void reseal(File& f) { f.header()->checksum = dyld_prerebased_checksum(f.header()); }

int main()
{
    const dyld_prerebased_key key = makeKey();
    File good = makeFile(key);
    CHECK(run(good, key) == nullptr);
    CHECK(good.size == 16384 + 0x8000 + 0xc000 + 0x10000);
    CHECK(good.header()->extents[1].offset == 16384 + 0x8000);

    // each live key field differing from the stored key gives its own message
    struct { const char* name; std::function<void(dyld_prerebased_key&)> change; const char* text; } liveCases[] = {
        { "dyld uuid",     [](dyld_prerebased_key& k) { k.dyldUuid[15] ^= 1; },       "dyld UUID differs" },
        { "policy",        [](dyld_prerebased_key& k) { k.policyHash++; },            "policy hash differs" },
        { "main uuid",     [](dyld_prerebased_key& k) { k.mainUuid[0] ^= 1; },        "cache UUID differs" },
        { "region start",  [](dyld_prerebased_key& k) { k.regionStart += 0x4000; },   "shared region differs" },
        { "region size",   [](dyld_prerebased_key& k) { k.regionSize += 0x4000; },    "shared region differs" },
        { "pac mode",      [](dyld_prerebased_key& k) { k.pacMode = kDyldPrerebasedPacLeftAlone; }, "pointer authentication mode differs" },
        { "host page",     [](dyld_prerebased_key& k) { k.hostPage = 4096; },         "host page size differs" },
        { "source count",  [](dyld_prerebased_key& k) { k.sourceCount = 1; },         "source file count differs" },
        { "map count",     [](dyld_prerebased_key& k) { k.mapCount = 2; },            "slid mapping count differs" },
        { "source uuid",   [](dyld_prerebased_key& k) { k.sources[1].uuid[3] ^= 1; }, "source file UUID differs" },
        { "st_dev",        [](dyld_prerebased_key& k) { k.sources[0].dev++; },        "source file identity (device/inode) differs" },
        { "st_ino",        [](dyld_prerebased_key& k) { k.sources[1].ino++; },        "source file identity (device/inode) differs" },
        { "source size",   [](dyld_prerebased_key& k) { k.sources[0].size++; },       "source file size differs" },
        { "mtime",         [](dyld_prerebased_key& k) { k.sources[1].mtimeNs++; },    "source file mtime differs" },
        { "ctime",         [](dyld_prerebased_key& k) { k.sources[0].ctimeNs++; },    "source file ctime differs" },
        { "map address",   [](dyld_prerebased_key& k) { k.maps[2].address += 0x4000; }, "mapping geometry differs" },
        { "map offset",    [](dyld_prerebased_key& k) { k.maps[1].fileOffset += 0x4000; }, "mapping geometry differs" },
        { "map size",      [](dyld_prerebased_key& k) { k.maps[0].size += 0x4000; },  "mapping geometry differs" },
        { "map file",      [](dyld_prerebased_key& k) { k.maps[1].file ^= 1; },       "mapping geometry differs" },
        { "slide size",    [](dyld_prerebased_key& k) { k.maps[0].slideInfoFileSize++; }, "slide info header differs" },
        { "value_add",     [](dyld_prerebased_key& k) { k.maps[1].valueAdd++; },      "slide info header differs" },
        { "slide page",    [](dyld_prerebased_key& k) { k.maps[2].pageSize = 16384; }, "slide info header differs" },
        { "slide hash",    [](dyld_prerebased_key& k) { k.maps[1].slideInfoHash ^= 1; }, "slide info contents differ" },
        { "unused entry",  [](dyld_prerebased_key& k) { k.maps[63].file = 9; },       "key differs" },    // not covered by any field check
        { "unused source", [](dyld_prerebased_key& k) { k.sources[31].ino = 9; },     "key differs" },
    };
    for (auto& c : liveCases) {
        dyld_prerebased_key live = key;
        c.change(live);
        const char* e = run(good, live);
        if ( e == nullptr || strcmp(e, c.text) != 0 ) { printf("FAIL live key %s: got \"%s\"\n", c.name, e ? e : "(accepted)"); failures++; }
    }

    // damaged file
    { File f = makeFile(key); f.header()->magic[7] = '2'; reseal(f); CHECK_ERROR(run(f, key), "bad magic"); }
    { File f = makeFile(key); f.header()->version = kDyldPrerebasedVersion + 1; reseal(f); CHECK_ERROR(run(f, key), "version differs"); }
    { File f = makeFile(key); f.header()->headerBytes = 4096; reseal(f); CHECK_ERROR(run(f, key), "header size differs"); }
    { File f = makeFile(key); f.bytes[kDyldPrerebasedHeaderBytes - 1] ^= 1; CHECK_ERROR(run(f, key), "header checksum differs"); }   // last byte
    { File f = makeFile(key); f.bytes[sizeof(dyld_prerebased_header_fields) + 5] ^= 1; CHECK_ERROR(run(f, key), "header checksum differs"); }
    { File f = makeFile(key); f.header()->key.policyHash ^= 1; CHECK_ERROR(run(f, key), "header checksum differs"); }
    { File f = makeFile(key); f.header()->checksum ^= 1; CHECK_ERROR(run(f, key), "header checksum differs"); }
    { File f = makeFile(key); f.size -= 1; CHECK_ERROR(run(f, key), "file size is not the recorded size (truncated?)"); }
    { File f = makeFile(key); f.size += 1; CHECK_ERROR(run(f, key), "file size is not the recorded size (truncated?)"); }
    { File f = makeFile(key); f.size = 100; CHECK_ERROR(run(f, key), "file is smaller than its header"); }
    { File f = makeFile(key); CHECK_ERROR(dyld_prerebased_validate(f.bytes.data(), 4096, f.size, key), "file is smaller than its header"); }

    // extents
    { File f = makeFile(key); f.header()->extents[1].size += 0x4000; reseal(f); CHECK_ERROR(run(f, key), "extent size is not the mapping size"); }
    { File f = makeFile(key); f.header()->extents[0].offset += 4096; reseal(f); CHECK_ERROR(run(f, key), "extent is misaligned"); }
    { File f = makeFile(key); f.header()->extents[2].offset = f.size; reseal(f); CHECK_ERROR(run(f, key), "extent lies outside the file or overlaps another"); }
    { File f = makeFile(key); f.header()->extents[2].offset = UINT64_MAX - 0x3fff; reseal(f); CHECK_ERROR(run(f, key), "extent lies outside the file or overlaps another"); }
    { File f = makeFile(key); f.header()->extents[1].offset = f.header()->extents[0].offset; reseal(f); CHECK_ERROR(run(f, key), "extent lies outside the file or overlaps another"); }

    { dyld_prerebased_key k = makeKey(); k.maps[0].size = 0x5000; File f = makeFile(k);    // rounds up to the alignment
      CHECK(f.header()->extents[1].offset == 16384 + 0x8000); CHECK(f.size == 16384 + 0x8000 + 0xc000 + 0x10000); CHECK(run(f, k) == nullptr); }
    { File f = makeFile(key); f.header()->extents[1].size -= 0x4000; reseal(f); CHECK_ERROR(run(f, key), "extent size is not the mapping size"); }
    { File f = makeFile(key); f.header()->extents[1].offset = f.header()->extents[0].offset + 0x4000; reseal(f); CHECK_ERROR(run(f, key), "extent lies outside the file or overlaps another"); }
    { dyld_prerebased_key k = makeKey(); File f = makeFile(k); k.mapCount = 65; CHECK_ERROR(run(f, k), "key counts are out of range"); }
    { dyld_prerebased_key k = makeKey(); File f = makeFile(k); k.sourceCount = 34; CHECK_ERROR(run(f, k), "key counts are out of range"); }
    { const uint64_t edge = UINT64_MAX - 16384 - 16383;     // largest size seal can lay out after the header
      dyld_prerebased_key k = makeKey(); File f; f.bytes.assign(kDyldPrerebasedHeaderBytes, 0);
      k.mapCount = 1; k.maps[0].size = edge; CHECK(dyld_prerebased_seal(f.header(), k));
      f.bytes.assign(kDyldPrerebasedHeaderBytes, 0); k.maps[0].size = edge + 1; CHECK(!dyld_prerebased_seal(f.header(), k)); }

    // limits
    { dyld_prerebased_key k = makeKey(); dyld_prerebased_map m = k.maps[0];
      while (k.mapCount < kDyldPrerebasedMaxMaps) CHECK(dyld_prerebased_key_add_map(&k, m));
      CHECK(!dyld_prerebased_key_add_map(&k, m));
      dyld_prerebased_source s = k.sources[0];
      while (k.sourceCount < kDyldPrerebasedMaxSources) CHECK(dyld_prerebased_key_add_source(&k, s));
      CHECK(!dyld_prerebased_key_add_source(&k, s));
      File f = makeFile(k); CHECK(run(f, k) == nullptr); }
    { dyld_prerebased_key k = makeKey(); k.maps[0].size = UINT64_MAX - 100; File f; f.bytes.assign(kDyldPrerebasedHeaderBytes, 0);
      CHECK(!dyld_prerebased_seal(f.header(), k)); }
    CHECK(dyld_prerebased_fnv("a", 1) == 0xaf63dc4c8601ec8cULL);    // published FNV-1a 64 test vector

    printf(failures ? "FAILED: %d\n" : "all passed\n", failures);
    return failures != 0;
}
