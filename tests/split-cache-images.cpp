// Host test body for tests/split-cache-images.py: maps a synthetic split cache with the real mapSplitCachePrivate and
// reads its images and regions through the real DyldSharedCache functions that tests/split-cache-images.py extracts from
// dyld3/shared-cache/DyldSharedCache.cpp. The prefix header comes from that script.
#include "split-cache-images-prefix.h"

static unsigned long long hex(const char* s) { return strtoull(s, nullptr, 16); }
static unsigned regionCount, seenImages;
static char seenName[128];
static uint64_t regionAddress[8];
static const void* regionContent[8];
static uint32_t regionProt[8];

static unsigned countRegions(const DyldSharedCache* cache)
{
    regionCount = 0;
    cache->forEachRegion(^(const void*, uint64_t, uint64_t, uint32_t, uint32_t, uint64_t) { ++regionCount; });
    return regionCount;
}

// Overwrites a word of a mapped header (private pages), checks that the region walk gives up, then restores it.
template <typename T> static void corruptAndCheck(const DyldSharedCache* cache, uint64_t address, T value, const char* what)
{
    const uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
    if ( mprotect((void*)(address & ~(page - 1)), page, PROT_READ | PROT_WRITE) != 0 ) {
        printf("FAIL cannot write %s\n", what);
        exit(1);
    }
    T saved = *(T*)address;
    *(T*)address = value;
    if ( countRegions(cache) != 0 ) {
        printf("FAIL the region walk accepted %s\n", what);
        exit(1);
    }
    *(T*)address = saved;
    if ( countRegions(cache) != 3 ) {
        printf("FAIL the region walk did not recover after %s\n", what);
        exit(1);
    }
}

#define REQUIRE(cond) do { if ( !(cond) ) { printf("FAIL line %d: %s\n", __LINE__, #cond); return 1; } } while (0)

int main(int argc, char** argv)
{
    REQUIRE(argc == 2);
    const std::string dir = argv[1];
    FILE* manifest = fopen((dir + "/manifest.txt").c_str(), "r");
    REQUIRE(manifest != nullptr);
    uint64_t base = 0, imageAddress = 0, regionSize = 0;
    char installName[128] = "", word[32], a[64], b[64];
    char line[256];
    while ( fgets(line, sizeof line, manifest) ) {
        if ( sscanf(line, "%31s %63s %63s", word, a, b) < 2 )
            continue;
        if ( !strcmp(word, "base") ) base = hex(a);
        else if ( !strcmp(word, "image") ) { imageAddress = hex(a); strcpy(installName, b); }
        else if ( !strcmp(word, "region") ) regionSize = hex(b);
    }
    fclose(manifest);

    SharedCacheLoadInfo result = {};
    SplitCacheMapStats stats;
    REQUIRE(mapSplitCachePrivate((dir + "/cache").c_str(), false, &result, &stats, kSplitCacheAuthLeaveAlone));
    const DyldSharedCache* cache = result.loadAddress;
    REQUIRE((uint64_t)cache == base);

    // images: the table a split cache has is the one at imagesOffsetSplit, and its paths are not aliases
    uint32_t tableCount = 0;
    REQUIRE(cache->isSplitCache() && cache->imageTable(tableCount) != nullptr && tableCount == 1);
    uint32_t index = 99;
    REQUIRE(cache->hasImagePath(installName, index) && index == 0);
    REQUIRE(!cache->hasImagePath("/usr/lib/libnothere.dylib", index));
    REQUIRE(strcmp(cache->getIndexedImagePath(0), installName) == 0);
    uint64_t mTime, inode;
    const mach_header* mh = cache->getIndexedImageEntry(0, mTime, inode);
    REQUIRE((uint64_t)mh == imageAddress && mh->magic == 0xFEEDFACF);
    uint32_t found = 99;
    REQUIRE(cache->findMachHeaderImageIndex(mh, found) && found == 0);
    cache->forEachImage(^(const mach_header* header, const char* name) {
        ++seenImages;
        strncpy(seenName, name, sizeof seenName - 1);
        if ( header != (const mach_header*)imageAddress )
            seenName[0] = '!';
    });
    REQUIRE(seenImages == 1 && strcmp(seenName, installName) == 0);

    // regions: the mappings of all three files, with their content at the mapped address, and the whole region's size
    REQUIRE(cache->mappedSize() == regionSize);
    cache->forEachRegion(^(const void* content, uint64_t address, uint64_t, uint32_t initProt, uint32_t, uint64_t) {
        regionAddress[regionCount] = address;
        regionContent[regionCount] = content;
        regionProt[regionCount++] = initProt;
    });
    REQUIRE(regionCount == 3);
    REQUIRE(regionAddress[0] == base && regionAddress[1] == base + 0x8000 && regionAddress[2] == base + 0x10000);
    for (unsigned i = 0; i < 3; ++i)
        REQUIRE(regionContent[i] == (const void*)regionAddress[i]);
    REQUIRE(regionProt[0] == 5 && regionProt[1] == 5 && regionProt[2] == 3);

    // The walk reads the mapped headers: a table that is not inside its header's first mapping, an entry that does not
    // point at a header, or a first mapping that does not start the file each make it enumerate nothing.
    REQUIRE(countRegions(cache) == 3);
    corruptAndCheck<uint32_t>(cache, base + 0x8000 + 0x138, 0x8000, ".01 table offset outside its first mapping");
    corruptAndCheck<uint32_t>(cache, base + 0x8000 + 0x138, 0x100000, ".01 table offset past the region");
    corruptAndCheck<uint32_t>(cache, base + 0x8000 + 0x13c, 0, ".01 mapping count 0");
    corruptAndCheck<uint32_t>(cache, base + 0x8000 + 0x13c, 21, ".01 mapping count too large");
    corruptAndCheck<uint32_t>(cache, base + 0x10000 + 0x138, 3, ".02 table offset misaligned");
    corruptAndCheck<uint64_t>(cache, base + 0x8000 + 0x280, base + 0x9000, ".01 first mapping elsewhere than its header");
    corruptAndCheck<uint32_t>(cache, base + 0x18c, 33, "a sub-cache count that is too large");
    corruptAndCheck<uint32_t>(cache, base + 0x188, 0x7ff8, "a sub-cache array outside the first mapping");
    corruptAndCheck<uint32_t>(cache, base + 0x188, 0x100000, "a sub-cache array far outside the first mapping");
    corruptAndCheck<uint64_t>(cache, base + 0x300 + 16, regionSize, "a sub-cache entry outside the region");
    corruptAndCheck<uint64_t>(cache, base + 0x280 + 16, 0x4000, "a main first mapping not at file offset 0");
    // more sub-caches than the walk allows, all of them well formed (entries pointing back at the main header)
    {
        uint8_t* entries = (uint8_t*)(base + 0x300);
        std::vector<uint8_t> saved(entries + 2 * 56, entries + 33 * 56);
        memset(entries + 2 * 56, 0, saved.size());
        corruptAndCheck<uint32_t>(cache, base + 0x18c, 33, "more sub-caches than the walk allows, all well formed");
        memcpy(entries + 2 * 56, saved.data(), saved.size());
        REQUIRE(countRegions(cache) == 3);
    }
    printf("RESULT ok\n");
    return 0;
}
