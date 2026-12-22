// Host test body for tests/split-cache-immutable.py: maps a synthetic split cache with the real mapSplitCachePrivate and asks the
// real _dyld_is_memory_immutable (src/dyldAPIs.cpp) about addresses in it. The prefix header comes from that script.
#include "split-cache-immutable-prefix.h"

static unsigned long long hex(const char* s) { return strtoull(s, nullptr, 16); }

static uint64_t addr[8], size[8];
static uint32_t prot[8];
static unsigned count;

#define REQUIRE(cond) do { if ( !(cond) ) { printf("FAIL line %d: %s\n", __LINE__, #cond); return 1; } } while (0)

// asks the real function; the stub image lookup counts how often the slow path was taken
static bool immutable(const void* cache, const void* addr, size_t length)
{
    gCache = cache;
    gFindImageCalls = 0;
    return _dyld_is_memory_immutable(addr, length);
}

int main(int argc, char** argv)
{
    REQUIRE(argc == 2);
    const std::string dir = argv[1];
    FILE* manifest = fopen((dir + "/manifest.txt").c_str(), "r");
    REQUIRE(manifest != nullptr);
    uint64_t base = 0;
    char word[32], a[64], b[64], line[256];
    while ( fgets(line, sizeof line, manifest) ) {
        if ( (sscanf(line, "%31s %63s %63s", word, a, b) >= 2) && !strcmp(word, "base") )
            base = hex(a);
    }
    fclose(manifest);

    SharedCacheLoadInfo result = {};
    SplitCacheMapStats stats;
    REQUIRE(mapSplitCachePrivate((dir + "/cache").c_str(), false, &result, &stats, kSplitCacheAuthLeaveAlone));
    const DyldSharedCache* cache = result.loadAddress;
    REQUIRE((uint64_t)cache == base && cache->isSplitCache());

    count = 0;
    cache->forEachRegion(^(const void*, uint64_t a0, uint64_t s0, uint32_t initProt, uint32_t, uint64_t) {
        addr[count] = a0; size[count] = s0; prot[count++] = initProt;
    });
    // main file text (r/x), sub-cache text (r/x), sub-cache data (r/w): the main file's first mapping is not the only r/o one
    REQUIRE(count == 3 && prot[0] == 5 && prot[1] == 5 && prot[2] == 3);

    // read-only mapping of a sub-cache: true without the image walk
    REQUIRE(immutable(cache, (void*)(addr[1] + 0x100), 16) == true && gFindImageCalls == 0);
    // read-only mapping of the main file
    REQUIRE(immutable(cache, (void*)(addr[0] + 0x100), 16) == true && gFindImageCalls == 0);
    // the last bytes of a mapping are inside it, one more is not
    REQUIRE(immutable(cache, (void*)(addr[1] + size[1] - 16), 16) == true && gFindImageCalls == 0);
    REQUIRE(immutable(cache, (void*)(addr[1] + size[1] - 16), 17) == false);
    // writable mapping
    REQUIRE(immutable(cache, (void*)(addr[2] + 0x100), 16) == false && gFindImageCalls == 0);
    // a read-only mapping that is writable at initProt (as __DATA_CONST is before it is protected) is not immutable
    {
        const uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
        uint32_t* initProt = (uint32_t*)(addr[1] + 0x280 + 52);       // the .01 file's only table entry, as in the images test
        REQUIRE(mprotect((void*)((uint64_t)initProt & ~(page - 1)), page, PROT_READ | PROT_WRITE) == 0);
        REQUIRE(*initProt == 5);
        *initProt = 3;
        bool dataConst = immutable(cache, (void*)(addr[1] + 0x100), 16);
        *initProt = 5;
        REQUIRE(dataConst == false);
        REQUIRE(immutable(cache, (void*)(addr[1] + 0x100), 16) == true);
    }
    // a range that starts in one mapping and ends in the next is not inside one region
    REQUIRE(immutable(cache, (void*)(addr[1] - 8), 16) == false);
    // heap and stack addresses fall through to the image lookup
    int onStack = 0;
    void* heap = malloc(64);
    REQUIRE(immutable(cache, heap, 16) == false && gFindImageCalls == 1);
    REQUIRE(immutable(cache, &onStack, sizeof onStack) == false && gFindImageCalls == 1);
    free(heap);
    // past the end of the region
    REQUIRE(immutable(cache, (void*)(base + 0x40000 + 0x100), 16) == false);

    // a legacy (not split) cache: a read-only mapping is immutable, a writable one is not
    {
        const size_t page = 0x4000;
        uint8_t* buf = (uint8_t*)mmap(nullptr, 4 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        REQUIRE(buf != MAP_FAILED);
        DyldSharedCache* legacy = (DyldSharedCache*)buf;
        memcpy(legacy->header.magic, "dyld_v1  arm64e", 15);
        legacy->header.mappingOffset = 0x100;
        legacy->header.mappingCount = 2;
        REQUIRE(!legacy->isSplitCache());
        dyld_cache_mapping_info* m = (dyld_cache_mapping_info*)(buf + 0x100);
        m[0] = { (uint64_t)buf, page, 0, 5, 5 };
        m[1] = { (uint64_t)buf + page, page, page, 3, 3 };
        REQUIRE(immutable(legacy, buf + 0x1000, 16) == true && gFindImageCalls == 0);
        REQUIRE(immutable(legacy, buf + page + 0x100, 16) == false);
        REQUIRE(immutable(legacy, buf + page - 8, 16) == false);
        REQUIRE(immutable(legacy, buf + 3 * page, 16) == false && gFindImageCalls == 1);
    }
    printf("RESULT ok\n");
    return 0;
}
