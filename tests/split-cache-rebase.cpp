/*
 * Host test (runs anywhere): the pure helpers of dyld_cache_split.h that decide whether the mappings of a split
 * cache may be used and rebase slide info version 5, run on synthetic mappings, slide info and chains in memory.
 * No cache file is read or shipped.
 *
 * c++ -std=c++17 -I dyld3/shared-cache tests/split-cache-rebase.cpp -o t && ./t
 */
#include <stdio.h>
#include <string.h>
#include <vector>
#include "dyld_cache_split.h"

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)
#define CHECK_ERROR(call, text) do { const char* e_ = (call); if (e_ == nullptr || strcmp(e_, text) != 0) { printf("FAIL line %d: expected \"%s\", got \"%s\"\n", __LINE__, text, e_ ? e_ : "(no error)"); failures++; } } while (0)

static const uint64_t kRegion = 0x180000000ULL, kRegionSize = 0x40000, kPage = 0x4000, kFile = 0x20000;

static dyld_cache_mapping_and_slide_info mapping(uint64_t address, uint64_t size, uint64_t fileOffset)
{
    dyld_cache_mapping_and_slide_info m;
    memset(&m, 0, sizeof m);
    m.address = address;
    m.size = size;
    m.fileOffset = fileOffset;
    m.maxProt = 3;
    m.initProt = 3;
    return m;
}

static uint64_t plain(uint64_t runtimeOffset, uint64_t high8, uint64_t next) { return runtimeOffset | (high8 << 34) | (next << 52); }
static uint64_t auth(uint64_t runtimeOffset, uint64_t diversity, uint64_t next) { return runtimeOffset | (diversity << 34) | (1ULL << 50) | (next << 52) | (1ULL << 63); }
static uint64_t authKey(uint64_t runtimeOffset, uint64_t diversity, uint64_t addrDiv, uint64_t keyIsData, uint64_t next)
{
    return runtimeOffset | (diversity << 34) | (addrDiv << 50) | (keyIsData << 51) | (next << 52) | (1ULL << 63);
}

// A signer that records its arguments and writes them into the result, so that a test can tell which ones it got.
struct SignCall { uint64_t target; void* location; bool addressDiversity; uint16_t diversity; bool dataKey; };
static SignCall gCalls[8];
static unsigned gCallCount;
static const char* recordingSigner(uint64_t target, void* location, bool addressDiversity, uint16_t diversity, bool dataKey, uint64_t* signedValue)
{
    if ( gCallCount < 8 )
        gCalls[gCallCount] = { target, location, addressDiversity, diversity, dataKey };
    ++gCallCount;
    *signedValue = 0x7000000000000000ULL | target;
    return nullptr;
}
static const char* refusingSigner(uint64_t, void*, bool, uint16_t, bool, uint64_t*) { ++gCallCount; return "signer refused"; }

// slide info for `starts.size()` pages
static std::vector<uint8_t> slideInfo(const std::vector<uint16_t>& starts, uint64_t valueAdd, uint32_t version = 5, uint32_t pageSize = kPage)
{
    std::vector<uint8_t> out(offsetof(dyld_cache_slide_info5, page_starts) + 2 * starts.size());
    dyld_cache_slide_info5 h;
    memset(&h, 0, sizeof h);
    h.version = version;
    h.page_size = pageSize;
    h.page_starts_count = (uint32_t)starts.size();
    h.value_add = valueAdd;
    memcpy(out.data(), &h, sizeof h);
    memcpy(out.data() + offsetof(dyld_cache_slide_info5, page_starts), starts.data(), 2 * starts.size());
    return out;
}

static uint64_t at(const std::vector<uint8_t>& content, uint64_t offset) { uint64_t v; memcpy(&v, content.data() + offset, 8); return v; }
static void put(std::vector<uint8_t>& content, uint64_t offset, uint64_t v) { memcpy(content.data() + offset, &v, 8); }

static const char* rebase(std::vector<uint8_t>& content, const std::vector<uint8_t>& info, dyld_split_rebase_stats* stats)
{
    memset(stats, 0, sizeof *stats);
    return dyld_split_rebase_v5(content.data(), content.size(), kRegion, kRegionSize, info.data(), info.size(), stats);
}

int main()
{
    // ---- mapping validation
    const dyld_cache_mapping_and_slide_info ok = mapping(kRegion + kPage, 2 * kPage, kPage);
    CHECK(dyld_split_mapping_error(ok, kFile, kRegion, kRegionSize, kPage, nullptr, 0) == nullptr);
    CHECK(dyld_split_mapping_error(mapping(kRegion, kRegionSize, 0), kRegionSize, kRegion, kRegionSize, kPage, nullptr, 0) == nullptr);   // the whole region
    dyld_cache_mapping_and_slide_info m;
    m = ok; m.size = 0;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping is empty or misaligned");
    m = ok; m.size = kPage + 1;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping is empty or misaligned");
    m = ok; m.address += 8;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping is empty or misaligned");
    m = ok; m.fileOffset += 8;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping is empty or misaligned");
    CHECK_ERROR(dyld_split_mapping_error(ok, kFile, kRegion, kRegionSize, 0, nullptr, 0), "split cache mapping is empty or misaligned");
    // inside the region: below it, one page past its end, and an address range that wraps
    m = ok; m.address = kRegion - kPage;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping lies outside the shared region");
    m = ok; m.address = kRegion + kRegionSize - kPage;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping lies outside the shared region");
    m = ok; m.address = 0xFFFFFFFFFFFE0000ULL; m.size = 0x20000;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping lies outside the shared region");
    // inside the file
    m = ok; m.fileOffset = kFile - kPage;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping lies outside its file");
    m = ok; m.fileOffset = 0xFFFFFFFFFFFFC000ULL;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping lies outside its file");
    // slide info: none, inside the file, outside it, too large
    m = ok; m.slideInfoFileOffset = kFile - 64; m.slideInfoFileSize = 64;
    CHECK(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0) == nullptr);
    m.slideInfoFileSize = 65;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache slide info lies outside its file");
    m = ok; m.slideInfoFileOffset = 0xFFFFFFFFFFFFFFF0ULL; m.slideInfoFileSize = 0x20;                          // the sum wraps
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache slide info lies outside its file");
    m = ok; m.slideInfoFileOffset = 0; m.slideInfoFileSize = kDyldSplitMaxSlideInfo;                            // exactly the cap
    CHECK(dyld_split_mapping_error(m, kDyldSplitMaxSlideInfo * 2, kRegion, kRegionSize, kPage, nullptr, 0) == nullptr);
    m = ok; m.slideInfoFileOffset = 0; m.slideInfoFileSize = kDyldSplitMaxSlideInfo + 1;
    CHECK_ERROR(dyld_split_mapping_error(m, kDyldSplitMaxSlideInfo * 2, kRegion, kRegionSize, kPage, nullptr, 0), "split cache slide info lies outside its file");
    // protections
    m = ok; m.initProt = 0;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping protections are invalid");
    m = ok; m.maxProt = 8;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping protections are invalid");
    m = ok; m.maxProt = 6;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping protections are invalid");
    m = ok; m.maxProt = 5; m.initProt = 1;
    CHECK(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0) == nullptr);
    m = ok; m.maxProt = 1; m.initProt = 3;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping protections are invalid");
    m = ok; m.maxProt = 5; m.initProt = 5; m.slideInfoFileOffset = 0; m.slideInfoFileSize = 64;
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0), "split cache mapping protections are invalid");
    m = ok; m.maxProt = 1; m.initProt = 1; m.slideInfoFileOffset = 0; m.slideInfoFileSize = 64;
    CHECK(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, nullptr, 0) == nullptr);
    // overlap with an earlier mapping of any file; adjacent is fine
    dyld_split_mapping earlier[2] = { { mapping(kRegion, kPage, 0), 0 }, { mapping(kRegion + 4 * kPage, kPage, 0), 1 } };
    CHECK(dyld_split_mapping_error(ok, kFile, kRegion, kRegionSize, kPage, earlier, 2) == nullptr);                   // starts where [0] ends
    m = mapping(kRegion + 3 * kPage, kPage, 0);
    CHECK(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, earlier, 2) == nullptr);                    // ends where [1] starts
    m = mapping(kRegion + 3 * kPage, 2 * kPage, 0);
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, earlier, 2), "split cache mappings overlap");
    m = mapping(kRegion, 2 * kPage, 0);
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, earlier, 2), "split cache mappings overlap");
    m = mapping(kRegion, 8 * kPage, 0);
    CHECK_ERROR(dyld_split_mapping_error(m, kFile, kRegion, kRegionSize, kPage, earlier, 2), "split cache mappings overlap");

    // ---- rebase: three pages, page 0 with a chain of plain and authenticated entries, page 1 without rebase, page 2 one entry
    const uint64_t valueAdd = kRegion + 0x100;       // like a real cache's value_add, offset so that ignoring it gives wrong targets
    dyld_split_rebase_stats stats;
    {
        std::vector<uint8_t> content(3 * kPage, 0xEE);
        put(content, 0x10, plain(0x5000, 0x12, 2));                  // next entry 16 bytes on
        put(content, 0x20, auth(0x6000, 0xBEEF, 1));
        put(content, 0x28, plain(0x7000, 0, 0));                     // end of chain
        put(content, 2 * kPage + (kPage - 8), plain(0x1000, 0xFF, 0)); // the last slot of the last page
        const std::vector<uint8_t> before = content;
        std::vector<uint8_t> info = slideInfo({ 0x10, DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE, (uint16_t)(kPage - 8) }, valueAdd);
        CHECK(rebase(content, info, &stats) == nullptr);
        CHECK(at(content, 0x10) == ((valueAdd + 0x5000) | (0x12ULL << 56)));
        CHECK(at(content, 0x20) == at(before, 0x20));                // authenticated: untouched
        CHECK(at(content, 0x28) == valueAdd + 0x7000);
        CHECK(at(content, 2 * kPage + (kPage - 8)) == ((valueAdd + 0x1000) | (0xFFULL << 56)));
        CHECK(stats.pagesWithChains == 2 && stats.plainRebased == 3 && stats.authLeftAlone == 1);
        bool others = true;                                          // nothing else changed
        for (uint64_t i = 0; i != content.size(); ++i)
            if ( content[i] != before[i] && !((i >= 0x10 && i < 0x18) || (i >= 0x28 && i < 0x30) || (i >= 3 * kPage - 8)) )
                others = false;
        CHECK(others);
    }
    // a chain may end exactly on the last slot of its page but not leave it
    {
        std::vector<uint8_t> content(kPage, 0);
        put(content, 0, plain(0x1000, 0, (kPage - 8) / 8));
        put(content, kPage - 8, plain(0x2000, 0, 0));
        CHECK(rebase(content, slideInfo({ 0 }, valueAdd), &stats) == nullptr && at(content, kPage - 8) == valueAdd + 0x2000);
        // from slot 1 the longest stride lands on the first slot of the next page: a mapping of two pages whose second
        // page is zero would accept that (and read or write there) if the bound were one slot too loose
        std::vector<uint8_t> two(2 * kPage, 0);
        put(two, 8, plain(0x1000, 0, 2047));
        CHECK_ERROR(rebase(two, slideInfo({ 8 }, valueAdd), &stats), "split cache slide info chain leaves its page");
        CHECK(at(two, kPage) == 0);
    }
    // slide info and chain errors
    {
        std::vector<uint8_t> content(2 * kPage, 0);
        put(content, 0, plain(0x1000, 0, 0));
        const std::vector<uint8_t> good = slideInfo({ 0, 0 }, valueAdd);
        CHECK(rebase(content, good, &stats) == nullptr);
        std::vector<uint8_t> truncated(good.begin(), good.begin() + 20);
        CHECK_ERROR(rebase(content, truncated, &stats), "split cache slide info is truncated");
        CHECK_ERROR(rebase(content, slideInfo({ 0, 0 }, valueAdd, 4), &stats), "split cache slide info has an unknown version");
        CHECK_ERROR(rebase(content, slideInfo({ 0, 0 }, valueAdd, 5, 0), &stats), "split cache slide info has an invalid page size");
        CHECK_ERROR(rebase(content, slideInfo({ 0, 0 }, valueAdd, 5, 4), &stats), "split cache slide info has an invalid page size");
        CHECK_ERROR(rebase(content, slideInfo({ 0, 0 }, valueAdd, 5, 0x3000), &stats), "split cache slide info has an invalid page size");
        CHECK_ERROR(rebase(content, slideInfo({ 0, 0 }, valueAdd, 5, 0x20000), &stats), "split cache slide info has an invalid page size");
        std::vector<uint8_t> lies = good;                            // page_starts_count larger than the table
        uint32_t count = 3;
        memcpy(lies.data() + offsetof(dyld_cache_slide_info5, page_starts_count), &count, 4);
        CHECK_ERROR(rebase(content, lies, &stats), "split cache slide info page_starts exceed the slide info");
        CHECK_ERROR(rebase(content, slideInfo({ 0, 0, 0 }, valueAdd), &stats), "split cache slide info covers more pages than its mapping");
        CHECK_ERROR(rebase(content, slideInfo({ 4, 0 }, valueAdd), &stats), "split cache slide info chain start is misaligned");
        CHECK_ERROR(rebase(content, slideInfo({ (uint16_t)kPage, 0 }, valueAdd), &stats), "split cache slide info chain starts outside its page");
        CHECK_ERROR(rebase(content, slideInfo({ (uint16_t)(kPage - 4), 0 }, valueAdd), &stats), "split cache slide info chain start is misaligned");
    }
    // targets: outside the region, and a sum that wraps
    {
        std::vector<uint8_t> content(kPage, 0);
        put(content, 0, plain(kRegionSize + 1, 0, 0));               // beyond the end of the region
        CHECK_ERROR(rebase(content, slideInfo({ 0 }, kRegion), &stats), "split cache slide info target lies outside the cache region");
        put(content, 0, plain(kRegionSize, 0, 0));                   // exactly the end: a pointer one past the last byte is allowed
        CHECK(rebase(content, slideInfo({ 0 }, kRegion), &stats) == nullptr && at(content, 0) == kRegion + kRegionSize);
        put(content, 0, plain(0x10, 0, 0));
        CHECK_ERROR(rebase(content, slideInfo({ 0 }, 0xFFFFFFFFFFFFFFF8ULL), &stats), "split cache slide info target overflows");
        put(content, 0, plain(0x1000, 0, 0));                        // value_add below the region
        CHECK_ERROR(rebase(content, slideInfo({ 0 }, kRegion - 0x2000), &stats), "split cache slide info target lies outside the cache region");
    }
    // an authenticated entry is never range-checked or changed here, and ends the walk like any other
    {
        std::vector<uint8_t> content(kPage, 0);
        put(content, 0, auth(0x3FFFFFFFFULL, 0, 0));
        const uint64_t before = at(content, 0);
        CHECK(rebase(content, slideInfo({ 0 }, valueAdd), &stats) == nullptr && at(content, 0) == before && stats.authLeftAlone == 1);
    }

    // with a signer, authenticated entries are signed in place: the target is checked like a plain entry's, the key,
    // address diversity bit and diversity reach the signer as the entry has them, and the slot's address is the one
    // the signature is for. Plain entries and the chain walk are unchanged.
    {
        std::vector<uint8_t> content(kPage, 0);
        put(content, 0x10, authKey(0x6000, 0xBEEF, 1, 0, 1));        // IA, address diversity
        put(content, 0x18, authKey(0x6040, 0xFFFF, 0, 1, 1));        // DA, no address diversity
        put(content, 0x20, plain(0x7000, 0, 1));
        put(content, 0x28, authKey(0x6080, 0, 0, 0, 0));
        gCallCount = 0;
        memset(&stats, 0, sizeof stats);
        CHECK(dyld_split_rebase_v5(content.data(), content.size(), kRegion, kRegionSize, slideInfo({ 0x10 }, valueAdd).data(),
                                   slideInfo({ 0x10 }, valueAdd).size(), &stats, recordingSigner) == nullptr);
        CHECK(stats.authSigned == 3 && stats.plainRebased == 1 && stats.authLeftAlone == 0 && gCallCount == 3);
        CHECK(gCalls[0].target == valueAdd + 0x6000 && gCalls[0].location == content.data() + 0x10 && gCalls[0].addressDiversity
              && gCalls[0].diversity == 0xBEEF && !gCalls[0].dataKey);
        CHECK(gCalls[1].target == valueAdd + 0x6040 && gCalls[1].location == content.data() + 0x18 && !gCalls[1].addressDiversity
              && gCalls[1].diversity == 0xFFFF && gCalls[1].dataKey);
        CHECK(gCalls[2].target == valueAdd + 0x6080 && !gCalls[2].addressDiversity && gCalls[2].diversity == 0 && !gCalls[2].dataKey);
        CHECK(at(content, 0x10) == (0x7000000000000000ULL | (valueAdd + 0x6000)) && at(content, 0x18) == (0x7000000000000000ULL | (valueAdd + 0x6040)));
        CHECK(at(content, 0x20) == valueAdd + 0x7000);               // the plain entry is not passed to the signer
        // the target of an authenticated entry is range-checked before the signer sees it, and nothing is written for it
        std::vector<uint8_t> outside(kPage, 0);
        put(outside, 0, authKey(kRegionSize + 1, 0, 0, 0, 0));
        gCallCount = 0;
        CHECK_ERROR(dyld_split_rebase_v5(outside.data(), outside.size(), kRegion, kRegionSize, slideInfo({ 0 }, kRegion).data(),
                                         slideInfo({ 0 }, kRegion).size(), &stats, recordingSigner), "split cache slide info target lies outside the cache region");
        CHECK(gCallCount == 0 && at(outside, 0) == authKey(kRegionSize + 1, 0, 0, 0, 0));
        // a signer that cannot sign stops the walk with its message and nothing is written for that entry
        std::vector<uint8_t> refused(kPage, 0);
        put(refused, 0, authKey(0x6000, 0, 0, 0, 1));
        put(refused, 8, plain(0x7000, 0, 0));
        gCallCount = 0;
        CHECK_ERROR(dyld_split_rebase_v5(refused.data(), refused.size(), kRegion, kRegionSize, slideInfo({ 0 }, valueAdd).data(),
                                         slideInfo({ 0 }, valueAdd).size(), &stats, refusingSigner), "signer refused");
        CHECK(gCallCount == 1 && at(refused, 0) == authKey(0x6000, 0, 0, 0, 1) && at(refused, 8) == plain(0x7000, 0, 0));
    }

    if ( failures == 0 )
        printf("PASS split-cache-rebase\n");
    return failures != 0;
}
