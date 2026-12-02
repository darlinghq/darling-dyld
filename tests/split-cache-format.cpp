/*
 * Host test (runs anywhere): the split-cache additions to dyld_cache_format.h against constants written down
 * independently of the header: struct sizes and field offsets of a macOS 13 and later split cache, the bit layout
 * of the version 5 slide pointers, and the test that tells the main file of a split cache from a legacy header.
 * No cache file is read or shipped.
 *
 * c++ -std=c++17 -I dyld3/shared-cache tests/split-cache-format.cpp -o t && ./t
 */
#include <stdio.h>
#include <string.h>
#include "dyld_cache_format.h"

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

int main()
{
    // sizes and offsets, as a real split cache lays them out
    CHECK(sizeof(dyld_cache_header) == 0x228);
    CHECK(offsetof(dyld_cache_header, uuid) == 0x58);
    CHECK(offsetof(dyld_cache_header, sharedRegionStart) == 0xe0);
    CHECK(offsetof(dyld_cache_header, sharedRegionSize) == 0xe8);
    CHECK(offsetof(dyld_cache_header, mappingWithSlideOffset) == 0x138);
    CHECK(offsetof(dyld_cache_header, mappingWithSlideCount) == 0x13c);
    CHECK(offsetof(dyld_cache_header, subCacheArrayOffset) == 0x188);
    CHECK(offsetof(dyld_cache_header, subCacheArrayCount) == 0x18c);
    CHECK(offsetof(dyld_cache_header, imagesOffsetSplit) == 0x1c0);
    CHECK(offsetof(dyld_cache_header, imagesCountSplit) == 0x1c4);
    CHECK(sizeof(dyld_cache_mapping_and_slide_info) == 56);
    CHECK(offsetof(dyld_cache_mapping_and_slide_info, slideInfoFileOffset) == 24);
    CHECK(offsetof(dyld_cache_mapping_and_slide_info, slideInfoFileSize) == 32);
    CHECK(offsetof(dyld_cache_mapping_and_slide_info, flags) == 40);
    CHECK(offsetof(dyld_cache_mapping_and_slide_info, maxProt) == 48);
    CHECK(offsetof(dyld_cache_mapping_and_slide_info, initProt) == 52);
    CHECK(sizeof(dyld_subcache_entry) == 56);
    CHECK(offsetof(dyld_subcache_entry, cacheVMOffset) == 16);
    CHECK(offsetof(dyld_subcache_entry, fileSuffix) == 24);
    CHECK(offsetof(dyld_cache_slide_info5, page_size) == 4);
    CHECK(offsetof(dyld_cache_slide_info5, page_starts_count) == 8);
    CHECK(offsetof(dyld_cache_slide_info5, value_add) == 16);
    CHECK(offsetof(dyld_cache_slide_info5, page_starts) == 24);
    CHECK(DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE == 0xFFFF);

    // version 5 slide pointers: plain = offset:34 high8:8 unused:10 next:11 auth:1,
    // authenticated = offset:34 diversity:16 addrDiv:1 key:1 next:11 auth:1
    const uint64_t offset = 0x2ABCDEF12ULL;            // needs all 34 bits (bit 33 set)
    dyld_cache_slide_pointer5 p;
    p.raw = offset | (0xA5ULL << 34) | (0x155ULL << 42) | (0x7FEULL << 52);
    CHECK(p.regular.runtimeOffset == offset);
    CHECK(p.regular.high8 == 0xA5);
    CHECK(p.regular.unused == 0x155);
    CHECK(p.regular.next == 0x7FE);
    CHECK(p.regular.auth == 0);
    p.raw = offset | (0xBEEFULL << 34) | (1ULL << 50) | (1ULL << 51) | (0x123ULL << 52) | (1ULL << 63);
    CHECK(p.auth.runtimeOffset == offset);
    CHECK(p.auth.diversity == 0xBEEF);
    CHECK(p.auth.addrDiv == 1);
    CHECK(p.auth.keyIsData == 1);
    CHECK(p.auth.next == 0x123);
    CHECK(p.auth.auth == 1);

    // the main file of a split cache lists its images in the split fields; a legacy header with a grown
    // mappingOffset has zeros there, and an old header ends before them
    dyld_cache_header h;
    memset(&h, 0, sizeof h);
    h.mappingOffset = sizeof(dyld_cache_header);
    h.imagesCountSplit = 5;
    CHECK(dyld_cache_header_is_split(h));
    h.imagesCountSplit = 0;
    CHECK(!dyld_cache_header_is_split(h));
    h.imagesCountSplit = 5;
    h.mappingOffset = offsetof(dyld_cache_header, imagesCountSplit);       // header ends before the field
    CHECK(!dyld_cache_header_is_split(h));
    h.mappingOffset = offsetof(dyld_cache_header, imagesCountSplit) + sizeof(h.imagesCountSplit);
    CHECK(dyld_cache_header_is_split(h));

    if (failures == 0)
        printf("PASS split-cache-format\n");
    return failures != 0;
}
