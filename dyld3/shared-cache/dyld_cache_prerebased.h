// Dependency-free format of the pre-rebased split cache file: the slid mappings of a split cache after the eager
// rebase, stored whole so a later process can mmap them instead of rebasing. Host-testable with synthetic data:
// see tests/split-cache-prerebased.cpp.

#ifndef __DYLD_CACHE_PREREBASED__
#define __DYLD_CACHE_PREREBASED__

#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "dyld_cache_ranges.h"

static const uint32_t kDyldPrerebasedVersion = 2;
static const uint32_t kDyldPrerebasedMaxSources = 33;   // main file + 32 sub-caches (SharedCacheRuntime.cpp ties it)
static const uint32_t kDyldPrerebasedMaxMaps = 64;
// 16 KiB so the data after it is aligned for both 4 KiB and 16 KiB hosts.
static const uint64_t kDyldPrerebasedHeaderBytes = 16384;
static const uint64_t kDyldPrerebasedDataAlign = 16384;
static const uint32_t kDyldPrerebasedPacIdentity = 1;   // all four keys sign as the identity, probed
static const uint32_t kDyldPrerebasedPacLeftAlone = 2;  // auth entries left in on-disk form, host tests only

// A source cache file the mappings were read from. Any change makes the rebased bytes stale; st_dev/st_ino and the
// mtime and ctime catch restores that keep size and name; ctime also catches an in-place rewrite that restores mtime
// (cp -p, rsync --inplace -t), since only the kernel can set it.
struct dyld_prerebased_source {
    uint8_t     uuid[16];
    uint64_t    dev;
    uint64_t    ino;
    uint64_t    size;
    uint64_t    mtimeNs;
    uint64_t    ctimeNs;
};

// One slid mapping. slideInfoHash is FNV-1a of its slide info bytes: cp -p, touch -r and mtime-gated restores keep
// size and mtime, so the contents are hashed too.
struct dyld_prerebased_map {
    uint64_t    address;
    uint64_t    size;
    uint64_t    fileOffset;
    uint64_t    slideInfoFileSize;
    uint64_t    valueAdd;
    uint64_t    slideInfoHash;
    uint32_t    pageSize;               // slide info page size
    uint32_t    file;                   // index into sources
};

// Everything the rebased bytes depend on. The loader builds one from the live cache headers; it is compared to the
// stored one. Unused array entries must stay zero (dyld_prerebased_key_init).
struct dyld_prerebased_key {
    uint8_t     dyldUuid[16];           // a changed rebaser must never share a file
    uint8_t     mainUuid[16];
    uint64_t    policyHash;             // 0 when no policy is given
    uint64_t    regionStart;
    uint64_t    regionSize;
    uint32_t    pacMode;
    uint32_t    hostPage;
    uint32_t    sourceCount;
    uint32_t    mapCount;
    dyld_prerebased_source  sources[kDyldPrerebasedMaxSources];
    dyld_prerebased_map     maps[kDyldPrerebasedMaxMaps];
};

struct dyld_prerebased_extent {
    uint64_t    offset;                 // in the file, kDyldPrerebasedDataAlign aligned
    uint64_t    size;                   // the mapping's size
};

struct dyld_prerebased_header_fields {
    char        magic[8];
    uint32_t    version;
    uint32_t    headerBytes;
    uint64_t    checksum;               // FNV-1a over the header with this field zero
    uint64_t    totalSize;
    dyld_prerebased_key     key;
    dyld_prerebased_extent  extents[kDyldPrerebasedMaxMaps];    // one per key.maps entry
};

static_assert(sizeof(dyld_prerebased_header_fields) < kDyldPrerebasedHeaderBytes,
              "worst case key (33 sources, 64 mappings) and extents must fit the header");

struct dyld_prerebased_header : dyld_prerebased_header_fields {
    uint8_t     reserved[kDyldPrerebasedHeaderBytes - sizeof(dyld_prerebased_header_fields)];
};

static_assert(sizeof(dyld_prerebased_header) == kDyldPrerebasedHeaderBytes, "header size");
static_assert(sizeof(dyld_prerebased_source) == 56 && sizeof(dyld_prerebased_map) == 56, "key entries must have no padding");
static_assert(sizeof(dyld_prerebased_key) == 72 + kDyldPrerebasedMaxSources * 56 + 64 * 56, "key must have no padding: it is compared with memcmp");

static inline uint64_t dyld_prerebased_fnv(const void* data, uint64_t length, uint64_t hash = 0xcbf29ce484222325ULL)
{
    const uint8_t* p = (const uint8_t*)data;
    for (uint64_t i = 0; i != length; ++i)
        hash = (hash ^ p[i]) * 0x100000001b3ULL;
    return hash;
}

static inline void dyld_prerebased_key_init(dyld_prerebased_key* key) { memset(key, 0, sizeof *key); }

static inline bool dyld_prerebased_key_add_source(dyld_prerebased_key* key, const dyld_prerebased_source& s)
{
    if ( key->sourceCount >= kDyldPrerebasedMaxSources )
        return false;
    key->sources[key->sourceCount++] = s;
    return true;
}

static inline bool dyld_prerebased_key_add_map(dyld_prerebased_key* key, const dyld_prerebased_map& m)
{
    if ( key->mapCount >= kDyldPrerebasedMaxMaps )
        return false;
    key->maps[key->mapCount++] = m;
    return true;
}

static inline uint64_t dyld_prerebased_checksum(const dyld_prerebased_header* h)
{
    const uint8_t* bytes = (const uint8_t*)h;
    uint64_t at = (uint64_t)((const uint8_t*)&h->checksum - bytes);
    static const uint8_t zero[8] = {};
    uint64_t sum = dyld_prerebased_fnv(bytes, at);
    sum = dyld_prerebased_fnv(zero, sizeof zero, sum);
    return dyld_prerebased_fnv(bytes + at + 8, kDyldPrerebasedHeaderBytes - at - 8, sum);
}

// Fills h (which must be zeroed) for key: lays the whole mappings out after the header, each aligned, and seals it.
// False when a size overflows.
static inline bool dyld_prerebased_seal(dyld_prerebased_header* h, const dyld_prerebased_key& key)
{
    memcpy(h->magic, "DYSPRB01", 8);
    h->version = kDyldPrerebasedVersion;
    h->headerBytes = (uint32_t)kDyldPrerebasedHeaderBytes;
    h->key = key;
    uint64_t offset = kDyldPrerebasedHeaderBytes;
    for (uint32_t i = 0; i != key.mapCount; ++i) {
        uint64_t size = key.maps[i].size;
        if ( size > UINT64_MAX - offset - (kDyldPrerebasedDataAlign - 1) )
            return false;
        h->extents[i].offset = offset;
        h->extents[i].size = size;
        offset += (size + kDyldPrerebasedDataAlign - 1) & ~(kDyldPrerebasedDataAlign - 1);
    }
    h->totalSize = offset;
    h->checksum = dyld_prerebased_checksum(h);
    return true;
}

// Why the stored key is not the live key, or null when equal. One message per field so the loud log line says
// what changed; one memcmp decides a hit, and covers whatever the field checks do not name (unused entries).
static inline const char* dyld_prerebased_key_error(const dyld_prerebased_key& file, const dyld_prerebased_key& live)
{
    if ( live.sourceCount > kDyldPrerebasedMaxSources || live.mapCount > kDyldPrerebasedMaxMaps )  return "key counts are out of range";
    if ( memcmp(&file, &live, sizeof file) == 0 )         return nullptr;
    if ( memcmp(file.dyldUuid, live.dyldUuid, 16) != 0 )  return "dyld UUID differs";
    if ( file.policyHash != live.policyHash )             return "policy hash differs";
    if ( memcmp(file.mainUuid, live.mainUuid, 16) != 0 )  return "cache UUID differs";
    if ( file.regionStart != live.regionStart || file.regionSize != live.regionSize )  return "shared region differs";
    if ( file.pacMode != live.pacMode )                   return "pointer authentication mode differs";
    if ( file.hostPage != live.hostPage )                 return "host page size differs";
    if ( file.sourceCount != live.sourceCount )           return "source file count differs";
    if ( file.mapCount != live.mapCount )                 return "slid mapping count differs";
    for (uint32_t i = 0; i != live.sourceCount; ++i) {
        const dyld_prerebased_source& a = file.sources[i];
        const dyld_prerebased_source& b = live.sources[i];
        if ( memcmp(a.uuid, b.uuid, 16) != 0 )           return "source file UUID differs";
        if ( a.dev != b.dev || a.ino != b.ino )           return "source file identity (device/inode) differs";
        if ( a.size != b.size )                           return "source file size differs";
        if ( a.mtimeNs != b.mtimeNs )                     return "source file mtime differs";
        if ( a.ctimeNs != b.ctimeNs )                     return "source file ctime differs";
    }
    for (uint32_t i = 0; i != live.mapCount; ++i) {
        const dyld_prerebased_map& a = file.maps[i];
        const dyld_prerebased_map& b = live.maps[i];
        if ( a.address != b.address || a.size != b.size || a.fileOffset != b.fileOffset || a.file != b.file )
            return "mapping geometry differs";
        if ( a.slideInfoFileSize != b.slideInfoFileSize || a.valueAdd != b.valueAdd || a.pageSize != b.pageSize )
            return "slide info header differs";
        if ( a.slideInfoHash != b.slideInfoHash )         return "slide info contents differ";
    }
    return "key differs";
}

// Why a file whose first bufLen bytes are buf and whose size is fileSize cannot be mapped for the live key, or
// null when it can. Reads only the header; the data is trusted by size (files are written by rename after fsync,
// so a complete name means a complete file).
static inline const char* dyld_prerebased_validate(const void* buf, uint64_t bufLen, uint64_t fileSize,
                                                   const dyld_prerebased_key& live)
{
    if ( bufLen < kDyldPrerebasedHeaderBytes || fileSize < kDyldPrerebasedHeaderBytes )
        return "file is smaller than its header";
    const dyld_prerebased_header* h = (const dyld_prerebased_header*)buf;
    if ( memcmp(h->magic, "DYSPRB01", 8) != 0 )          return "bad magic";
    if ( h->version != kDyldPrerebasedVersion )          return "version differs";
    if ( h->headerBytes != kDyldPrerebasedHeaderBytes )  return "header size differs";
    if ( h->checksum != dyld_prerebased_checksum(h) )    return "header checksum differs";
    if ( h->totalSize != fileSize )                      return "file size is not the recorded size (truncated?)";
    const char* keyError = dyld_prerebased_key_error(h->key, live);
    if ( keyError != nullptr )
        return keyError;
    uint64_t end = kDyldPrerebasedHeaderBytes;
    for (uint32_t i = 0; i != live.mapCount; ++i) {
        const dyld_prerebased_extent& e = h->extents[i];
        if ( e.size != live.maps[i].size )               return "extent size is not the mapping size";
        if ( (e.offset % kDyldPrerebasedDataAlign) != 0 ) return "extent is misaligned";
        if ( e.offset < end || !dyld_cache_range_contains(0, fileSize, e.offset, e.size) )
            return "extent lies outside the file or overlaps another";
        end = e.offset + e.size;
    }
    return nullptr;
}

#endif // __DYLD_CACHE_PREREBASED__
