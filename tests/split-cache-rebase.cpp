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

static const char* rebase(std::vector<uint8_t>& content, const std::vector<uint8_t>& info, dyld_split_rebase_stats* stats,
                          const dyld_split_signer* signer = nullptr)
{
    memset(stats, 0, sizeof *stats);
    return dyld_split_rebase_v5(content.data(), content.size(), kRegion, kRegionSize, info.data(), info.size(), signer, stats);
}

// Not a signature: it records what the helper asked to have signed and returns a value that carries every argument, so
// the result of each call can be told apart from the others. Only a real PAC instruction signs, see tests/split-cache-mapper.py.
struct Call { uint64_t target; void* location; bool addrDiv; uint16_t diversity; uint8_t key; };
struct Recorder { std::vector<Call> calls; uint64_t failAtCall = ~0ULL; };
static uint64_t modelSigned(const Call& c)
{
    return c.target ^ ((uint64_t)c.key << 60) ^ ((uint64_t)c.addrDiv << 59) ^ ((uint64_t)c.diversity << 40) ^ (uint64_t)(uintptr_t)c.location;
}
static const char* record(void* context, uint64_t target, void* location, bool addrDiv, uint16_t diversity, uint8_t key, uint64_t* result)
{
    Recorder* r = (Recorder*)context;
    if ( r->calls.size() == r->failAtCall )
        return "recorder refused";
    r->calls.push_back({ target, location, addrDiv, diversity, key });
    *result = modelSigned(r->calls.back());
    return nullptr;
}

// raw authenticated entry with every field spelled out
static uint64_t authEntry(uint64_t runtimeOffset, uint64_t diversity, uint64_t addrDiv, uint64_t keyIsData, uint64_t next)
{
    return runtimeOffset | (diversity << 34) | (addrDiv << 50) | (keyIsData << 51) | (next << 52) | (1ULL << 63);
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
        CHECK(at(content, 0x20) == at(before, 0x20));                // authenticated, no signer: untouched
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
    // without a signer an authenticated entry is never range-checked or changed, and ends the walk like any other
    {
        std::vector<uint8_t> content(kPage, 0);
        put(content, 0, auth(0x3FFFFFFFFULL, 0, 0));
        const uint64_t before = at(content, 0);
        CHECK(rebase(content, slideInfo({ 0 }, valueAdd), &stats) == nullptr && at(content, 0) == before && stats.authLeftAlone == 1);
    }

    // ---- signing: a recording signer stands in for the PAC instructions
    {
        // all four combinations of key and address diversity, with the two extreme diversities, chained in one page
        struct Want { uint64_t diversity, addrDiv, keyIsData; uint8_t key; };
        const Want wants[8] = { { 0, 0, 0, 0 }, { 0xFFFF, 0, 0, 0 }, { 0, 1, 0, 0 }, { 0xFFFF, 1, 0, 0 },
                                { 0, 0, 1, 2 }, { 0xFFFF, 0, 1, 2 }, { 0, 1, 1, 2 }, { 0xFFFF, 1, 1, 2 } };
        std::vector<uint8_t> content(kPage, 0xEE);
        for (uint64_t i = 0; i != 8; ++i)
            put(content, 0x40 + 8 * i, authEntry(0x1000 * (i + 1), wants[i].diversity, wants[i].addrDiv, wants[i].keyIsData, i == 7 ? 0 : 1));
        Recorder r;
        const dyld_split_signer signer = { record, &r };
        CHECK(rebase(content, slideInfo({ 0x40 }, valueAdd), &stats, &signer) == nullptr);
        CHECK(r.calls.size() == 8 && stats.authSigned == 8 && stats.authLeftAlone == 0 && stats.plainRebased == 0 && stats.pagesWithChains == 1);
        for (uint64_t i = 0; i != r.calls.size(); ++i) {
            const Call& c = r.calls[i];
            CHECK(c.target == valueAdd + 0x1000 * (i + 1));                      // value_add + runtimeOffset
            CHECK(c.location == content.data() + 0x40 + 8 * i);                  // the slot itself, for the address blend
            CHECK(c.addrDiv == (wants[i].addrDiv != 0) && c.diversity == wants[i].diversity && c.key == wants[i].key);
            CHECK(at(content, 0x40 + 8 * i) == modelSigned(c));                  // what the signer returned is what is stored
        }
        CHECK(at(content, 0x38) == 0xEEEEEEEEEEEEEEEEULL && at(content, 0x80) == 0xEEEEEEEEEEEEEEEEULL);
    }
    // plain and authenticated entries mixed: each takes its own path and the chain continues past both; the fields of
    // an authenticated entry that sit where a plain one has high8 never reach a plain pointer or the key
    {
        std::vector<uint8_t> content(kPage, 0);
        put(content, 0x10, plain(0x5000, 0x12, 1));
        put(content, 0x18, authEntry(0x6000, 0xFFFF, 1, 1, 1));              // bits 34..51 all set: not a high8, not a next
        put(content, 0x20, plain(0x7000, 0xFF, 0));
        Recorder r;
        const dyld_split_signer signer = { record, &r };
        CHECK(rebase(content, slideInfo({ 0x10 }, valueAdd), &stats, &signer) == nullptr);
        CHECK(at(content, 0x10) == ((valueAdd + 0x5000) | (0x12ULL << 56)) && at(content, 0x20) == ((valueAdd + 0x7000) | (0xFFULL << 56)));
        CHECK(r.calls.size() == 1 && r.calls[0].target == valueAdd + 0x6000 && r.calls[0].key == 2 && r.calls[0].diversity == 0xFFFF && r.calls[0].addrDiv);
        CHECK(stats.plainRebased == 2 && stats.authSigned == 1);
    }
    // the largest runtimeOffset that still lies in the region, and the first one that does not: the signer is not asked
    {
        std::vector<uint8_t> content(kPage, 0);
        Recorder r;
        const dyld_split_signer signer = { record, &r };
        put(content, 0, authEntry(kRegionSize, 0, 0, 0, 0));                 // one past the end is allowed, like for a plain entry
        CHECK(rebase(content, slideInfo({ 0 }, kRegion), &stats, &signer) == nullptr && r.calls.size() == 1 && r.calls[0].target == kRegion + kRegionSize);
        r.calls.clear();
        put(content, 0, authEntry(kRegionSize + 1, 0, 0, 0, 0));
        CHECK_ERROR(rebase(content, slideInfo({ 0 }, kRegion), &stats, &signer), "split cache slide info target lies outside the cache region");
        CHECK(r.calls.empty() && at(content, 0) == authEntry(kRegionSize + 1, 0, 0, 0, 0));
        put(content, 0, authEntry(0x3FFFFFFFFULL, 0, 0, 0, 0));              // all 34 bits
        CHECK_ERROR(rebase(content, slideInfo({ 0 }, valueAdd), &stats, &signer), "split cache slide info target lies outside the cache region");
        put(content, 0, authEntry(0x10, 0, 0, 0, 0));
        CHECK_ERROR(rebase(content, slideInfo({ 0 }, 0xFFFFFFFFFFFFFFF8ULL), &stats, &signer), "split cache slide info target overflows");
        CHECK(r.calls.empty());
    }
    // a signer that refuses stops the walk at that entry: nothing after it is touched, the error is the signer's own
    {
        std::vector<uint8_t> content(kPage, 0);
        put(content, 0, authEntry(0x1000, 1, 0, 0, 1));
        put(content, 8, authEntry(0x2000, 2, 0, 0, 1));
        put(content, 16, plain(0x3000, 0, 0));
        Recorder r;
        r.failAtCall = 1;
        const dyld_split_signer signer = { record, &r };
        CHECK_ERROR(rebase(content, slideInfo({ 0 }, valueAdd), &stats, &signer), "recorder refused");
        CHECK(r.calls.size() == 1 && stats.authSigned == 1 && at(content, 8) == authEntry(0x2000, 2, 0, 0, 1) && at(content, 16) == plain(0x3000, 0, 0));
    }
    // without authenticated entries the signer is never called, and a null signer still counts them
    {
        std::vector<uint8_t> content(kPage, 0);
        put(content, 0, plain(0x1000, 0, 0));
        Recorder r;
        const dyld_split_signer signer = { record, &r };
        CHECK(rebase(content, slideInfo({ 0 }, valueAdd), &stats, &signer) == nullptr && r.calls.empty() && stats.authSigned == 0);
    }

    // ---- the host check on an auxiliary vector (AT_HWCAP = 16, HWCAP_PACA = bit 30)
    {
        const char* none = "split cache has authenticated pointers but the host has no pointer authentication (HWCAP_PACA is not set)";
        const char* missing = "split cache has authenticated pointers but the host auxiliary vector has no AT_HWCAP";
        const uint64_t paca[] = { 33, 0x1000, 16, 1ULL << 30, 0, 0 };
        const uint64_t others[] = { 16, ~(1ULL << 30), 0, 0 };
        const uint64_t bit29[] = { 16, 1ULL << 29, 0, 0 };
        const uint64_t late[] = { 0, 0, 16, 1ULL << 30 };                    // AT_NULL ends the vector before the entry
        const uint64_t beyond[] = { 33, 1, 16, 1ULL << 30 };                 // an entry past entryCount is never read
        CHECK(dyld_split_auxv_pointer_auth_error(paca, 3) == nullptr);
        CHECK_ERROR(dyld_split_auxv_pointer_auth_error(others, 2), none);
        CHECK_ERROR(dyld_split_auxv_pointer_auth_error(bit29, 2), none);
        CHECK_ERROR(dyld_split_auxv_pointer_auth_error(late, 2), missing);
        CHECK_ERROR(dyld_split_auxv_pointer_auth_error(beyond, 1), missing);
        CHECK_ERROR(dyld_split_auxv_pointer_auth_error(paca, 0), missing);
    }

    // ---- direct inline signer, fastRange edge cases, and stats accumulation/flush across pages and errors
    {
        // fastRange=false (value_add < regionStart) where value_add + runtimeOffset still lands inside [regionStart, regionStart + regionSize]
        std::vector<uint8_t> content(kPage, 0);
        put(content, 0, plain(0x2000, 0x05, 1));
        put(content, 8, authEntry(0x3000, 0x1234, 1, 1, 0));
        Recorder r;
        auto inlineSign = [&r](uint64_t target, void* location, bool addrDiv, uint16_t diversity, uint8_t key, uint64_t* result) -> const char* {
            return record(&r, target, location, addrDiv, diversity, key, result);
        };
        dyld_split_rebase_stats acc = { 10, 20, 30, 40 };
        std::vector<uint8_t> info = slideInfo({ 0 }, kRegion - 0x2000);
        CHECK(dyld_split_rebase_v5_with_signer<true>(content.data(), content.size(), kRegion, kRegionSize,
                                                     info.data(), info.size(), inlineSign, &acc) == nullptr);
        CHECK(at(content, 0) == (kRegion | (0x05ULL << 56)));
        CHECK(r.calls.size() == 1 && r.calls[0].target == kRegion + 0x1000 && r.calls[0].key == 2 && r.calls[0].addrDiv && r.calls[0].diversity == 0x1234);
        CHECK(acc.pagesWithChains == 11 && acc.plainRebased == 21 && acc.authSigned == 31 && acc.authLeftAlone == 40);

        // wrapped region (regionStart + regionSize > UINT64_MAX): fastRange must stay false and reject targets
        std::vector<uint8_t> wrapContent(kPage, 0);
        put(wrapContent, 0, plain(0x10, 0, 0));
        std::vector<uint8_t> wrapInfo = slideInfo({ 0 }, UINT64_MAX - 0x1000);
        memset(&stats, 0, sizeof stats);
        CHECK_ERROR(dyld_split_rebase_v5_with_signer<true>(wrapContent.data(), wrapContent.size(),
                                                           UINT64_MAX - 0x1000, 0x2000,
                                                           wrapInfo.data(), wrapInfo.size(), inlineSign, &stats),
                    "split cache slide info target lies outside the cache region");

        // partial stats flush on mid-second-page error: page 0 completed, page 1 fails after 1 plain entry
        std::vector<uint8_t> two(2 * kPage, 0);
        put(two, 0, plain(0x1000, 0, 0));
        put(two, kPage + 0, plain(0x2000, 0, 1));
        put(two, kPage + 8, authEntry(0x3000, 7, 0, 0, 0));
        r.calls.clear();
        r.failAtCall = 0;
        memset(&stats, 0, sizeof stats);
        std::vector<uint8_t> twoInfo = slideInfo({ 0, 0 }, valueAdd);
        CHECK_ERROR(dyld_split_rebase_v5_with_signer<true>(two.data(), two.size(), kRegion, kRegionSize,
                                                           twoInfo.data(), twoInfo.size(), inlineSign, &stats),
                    "recorder refused");
        CHECK(stats.pagesWithChains == 1 && stats.plainRebased == 2 && stats.authSigned == 0 && stats.authLeftAlone == 0);

        // kHasSigner=false with pre-populated stats
        std::vector<uint8_t> noSignBuf(kPage, 0);
        put(noSignBuf, 0, authEntry(0x3FFFFFFFFULL, 0, 0, 0, 0));
        auto noop = [](uint64_t, void*, bool, uint16_t, uint8_t, uint64_t*) -> const char* { return nullptr; };
        dyld_split_rebase_stats acc2 = { 1, 2, 3, 4 };
        CHECK(dyld_split_rebase_v5_with_signer<false>(noSignBuf.data(), noSignBuf.size(), kRegion, kRegionSize,
                                                      info.data(), info.size(), noop, &acc2) == nullptr);
        CHECK(acc2.pagesWithChains == 2 && acc2.plainRebased == 2 && acc2.authSigned == 3 && acc2.authLeftAlone == 5);

        // additional fastRange boundary cases: regionSize == 0, valueAdd == UINT64_MAX, non-overflowing valueAdd > region end
        std::vector<uint8_t> edge(kPage, 0);
        put(edge, 0, plain(0, 0, 0));
        std::vector<uint8_t> edgeInfo0 = slideInfo({ 0 }, kRegion);
        memset(&stats, 0, sizeof stats);
        CHECK(dyld_split_rebase_v5_with_signer<true>(edge.data(), edge.size(), kRegion, 0,
                                                     edgeInfo0.data(), edgeInfo0.size(), inlineSign, &stats) == nullptr
              && at(edge, 0) == kRegion && stats.plainRebased == 1);
        put(edge, 0, plain(1, 0, 0));
        CHECK_ERROR(dyld_split_rebase_v5_with_signer<true>(edge.data(), edge.size(), kRegion, 0,
                                                           edgeInfo0.data(), edgeInfo0.size(), inlineSign, &stats),
                    "split cache slide info target lies outside the cache region");
        put(edge, 0, plain(1, 0, 0));
        std::vector<uint8_t> edgeInfoMax = slideInfo({ 0 }, UINT64_MAX);
        CHECK_ERROR(dyld_split_rebase_v5_with_signer<true>(edge.data(), edge.size(), kRegion, kRegionSize,
                                                           edgeInfoMax.data(), edgeInfoMax.size(), inlineSign, &stats),
                    "split cache slide info target overflows");
        put(edge, 0, plain(0, 0, 0));
        std::vector<uint8_t> edgeInfoAbove = slideInfo({ 0 }, kRegion + kRegionSize + 0x10);
        CHECK_ERROR(dyld_split_rebase_v5_with_signer<true>(edge.data(), edge.size(), kRegion, kRegionSize,
                                                           edgeInfoAbove.data(), edgeInfoAbove.size(), inlineSign, &stats),
                    "split cache slide info target lies outside the cache region");

        // page-1 stride error flushes page-0 stats and the entry processed on page 1 before the bad stride
        std::vector<uint8_t> strideErr(2 * kPage, 0);
        put(strideErr, 0, plain(0x1000, 0, 0));
        put(strideErr, kPage + 8, plain(0x2000, 0, (kPage - 8) / 8));
        std::vector<uint8_t> strideInfo = slideInfo({ 0, 8 }, valueAdd);
        memset(&stats, 0, sizeof stats);
        CHECK_ERROR(dyld_split_rebase_v5_with_signer<true>(strideErr.data(), strideErr.size(), kRegion, kRegionSize,
                                                           strideInfo.data(), strideInfo.size(), inlineSign, &stats),
                    "split cache slide info chain leaves its page");
        CHECK(stats.pagesWithChains == 1 && stats.plainRebased == 2 && stats.authSigned == 0 && stats.authLeftAlone == 0);
    }

    if ( failures == 0 )
        printf("PASS split-cache-rebase\n");
    return failures != 0;
}
