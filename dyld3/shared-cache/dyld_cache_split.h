// Dependency-free helpers for validating and rebasing a split dyld shared cache (slide info v5).
// Host-testable with synthetic data: see tests/split-cache-rebase.cpp.

#ifndef __DYLD_CACHE_SPLIT__
#define __DYLD_CACHE_SPLIT__

#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "dyld_cache_format.h"
#include "dyld_cache_ranges.h"

// The largest slide info table a cache file may ask us to read into memory.
static const uint64_t kDyldSplitMaxSlideInfo = 64ULL * 1024 * 1024;

// Limits of the mapper and of the region walk of DyldSharedCache::forEachRegion.
static const uint32_t kDyldSplitMaxFileMappings = 16;
static const uint32_t kDyldSplitMaxMappings     = 64;
static const uint32_t kDyldSplitMaxSubCaches    = 32;

// One mapping of a split cache and the index of the file (0 = main file) that holds it.
struct dyld_split_mapping {
    dyld_cache_mapping_and_slide_info   info;
    uint32_t                            file;
};

// VM_PROT_READ=1, WRITE=2, EXECUTE=4: non-empty, nothing else, and never writable and executable at once.
static inline bool dyld_split_protection_is_valid(uint32_t prot)
{
    return prot != 0 && (prot & ~7u) == 0 && !((prot & 2) && (prot & 4));
}

// Why mapping m of a file of fileLength bytes cannot be used in a region [regionStart, +regionSize), or null when
// it can. earlier[0..earlierCount) are the mappings already accepted, of any file: no two may overlap.
static inline const char* dyld_split_mapping_error(const dyld_cache_mapping_and_slide_info& m, uint64_t fileLength,
                                                   uint64_t regionStart, uint64_t regionSize, uint64_t pageSize,
                                                   const dyld_split_mapping* earlier, uint32_t earlierCount)
{
    if ( m.size == 0 || pageSize == 0 || (m.size % pageSize) != 0 || (m.address % pageSize) != 0 || (m.fileOffset % pageSize) != 0 )
        return "split cache mapping is empty or misaligned";
    if ( !dyld_cache_range_contains(regionStart, regionSize, m.address, m.size) )
        return "split cache mapping lies outside the shared region";
    if ( !dyld_cache_range_contains(0, fileLength, m.fileOffset, m.size) )
        return "split cache mapping lies outside its file";
    if ( m.slideInfoFileSize != 0
      && (!dyld_cache_range_contains(0, fileLength, m.slideInfoFileOffset, m.slideInfoFileSize) || m.slideInfoFileSize > kDyldSplitMaxSlideInfo) )
        return "split cache slide info lies outside its file";
    if ( !dyld_split_protection_is_valid(m.maxProt) || !dyld_split_protection_is_valid(m.initProt)
      || (m.initProt & ~m.maxProt) != 0 || (m.slideInfoFileSize != 0 && (m.maxProt & 4) != 0) )
        return "split cache mapping protections are invalid";
    for (uint32_t i = 0; i != earlierCount; ++i) {
        if ( earlier[i].info.address < m.address + m.size && m.address < earlier[i].info.address + earlier[i].info.size )
            return "split cache mappings overlap";
    }
    return nullptr;
}

// What dyld_split_rebase_v5() did.
struct dyld_split_rebase_stats {
    uint64_t    pagesWithChains;
    uint64_t    plainRebased;
    uint64_t    authSigned;         // authenticated entries, turned into signed pointers
    uint64_t    authLeftAlone;      // authenticated entries, still in their on-disk form
};

// Signs one authenticated entry: target is the pointer to sign, location the real address of the slot it goes in
// (the address a signature with address diversity is bound to), key is 0 for IA and 2 for DA (the numbering of
// Arm64e::signPointer; the v5 key field is one bit, so IB and DB never occur). Returns null and sets *result, or says why it cannot. It must only execute the signing
// instruction: no key may be set, reset or disabled.
typedef const char* (*dyld_split_sign_fn)(void* context, uint64_t target, void* location, bool addrDiv,
                                          uint16_t diversity, uint8_t key, uint64_t* result);

struct dyld_split_signer {
    dyld_split_sign_fn  sign;
    void*               context;
};

// Why the AT_HWCAP of an auxiliary vector (entryCount {type, value} pairs of uint64_t) shows no pointer authentication
// on an arm64 host (HWCAP_PACA), or null when it does. The PAC instructions are undefined on a CPU without it and
// would raise SIGILL in the middle of the walk.
static inline const char* dyld_split_auxv_pointer_auth_error(const uint64_t* entries, uint64_t entryCount)
{
    static const uint64_t kAtNull = 0;
    static const uint64_t kAtHwcap = 16;
    static const uint64_t kHwcapPaca = 1ULL << 30;
    for (uint64_t i = 0; i != entryCount; ++i) {
        if ( entries[2 * i] == kAtNull )
            break;
        if ( entries[2 * i] == kAtHwcap )
            return ((entries[2 * i + 1] & kHwcapPaca) != 0) ? nullptr
                 : "split cache has authenticated pointers but the host has no pointer authentication (HWCAP_PACA is not set)";
    }
    return "split cache has authenticated pointers but the host auxiliary vector has no AT_HWCAP";
}

// The pointer a plain entry becomes. It must lie in the region; the address one past the region's last byte counts
// (an end-of-array pointer), anything beyond does not.
static inline bool dyld_split_slide_target(const dyld_cache_slide_info5& header, uint64_t runtimeOffset,
                                           uint64_t regionStart, uint64_t regionSize, uint64_t* target, const char** error)
{
    if ( header.value_add > UINT64_MAX - runtimeOffset ) {
        *error = "split cache slide info target overflows";
        return false;
    }
    *target = header.value_add + runtimeOffset;
    if ( !dyld_cache_range_contains(regionStart, regionSize, *target, 0) ) {
        *error = "split cache slide info target lies outside the cache region";
        return false;
    }
    return true;
}

static inline bool dyld_split_slide_target_fast(const dyld_cache_slide_info5& header, uint64_t runtimeOffset,
                                                uint64_t regionStart, uint64_t regionSize,
                                                bool fastRange, uint64_t valueAdd, uint64_t maxRuntimeOffset,
                                                uint64_t* target, const char** error)
{
    if ( __builtin_expect(fastRange && runtimeOffset <= maxRuntimeOffset, 1) ) {
        *target = valueAdd + runtimeOffset;
        return true;
    }
    return dyld_split_slide_target(header, runtimeOffset, regionStart, regionSize, target, error);
}

// Rebases the v5 entries of one mapping in place at its preferred address (slide 0), which is also the address of
// every slot; the caller guarantees mappingContent is that address when signing (mapSplitCachePrivate maps
// MAP_FIXED at the preferred address and refuses any other). Plain entries become pointers.
// When kHasSigner is true, authenticated entries are signed by signFn (target = value_add + runtimeOffset, key IA or
// DA by keyIsData, modifier = diversity, with the slot address blended in when addrDiv is set); when false they are
// left in their on-disk form and counted. Any structural error aborts before writing outside the page a chain started in.
template <bool kHasSigner, typename SignFn>
static inline const char* dyld_split_rebase_v5_with_signer(uint8_t* mappingContent, uint64_t mappingSize,
                                                           uint64_t regionStart, uint64_t regionSize,
                                                           const uint8_t* slideInfo, uint64_t slideInfoSize,
                                                           SignFn&& signFn, dyld_split_rebase_stats* stats)
{
    if ( slideInfoSize < sizeof(dyld_cache_slide_info5) )
        return "split cache slide info is truncated";
    dyld_cache_slide_info5 header;
    memcpy(&header, slideInfo, sizeof(header));
    if ( header.version != 5 )
        return "split cache slide info has an unknown version";
    const uint64_t pageSize = header.page_size;
    if ( pageSize < sizeof(uint64_t) || (pageSize & (pageSize - 1)) != 0 || pageSize > UINT16_MAX + 1ULL )
        return "split cache slide info has an invalid page size";
    if ( header.page_starts_count > (slideInfoSize - sizeof(header)) / sizeof(uint16_t) )
        return "split cache slide info page_starts exceed the slide info";
    if ( header.page_starts_count > mappingSize / pageSize )
        return "split cache slide info covers more pages than its mapping";

    // Accumulate counters in registers across the mapping and flush on every exit path (including errors).
    struct StatsFlush {
        dyld_split_rebase_stats* out;
        uint64_t pagesWithChains;
        uint64_t plainRebased;
        uint64_t authSigned;
        uint64_t authLeftAlone;
        ~StatsFlush() {
            if ( out != nullptr ) {
                out->pagesWithChains += pagesWithChains;
                out->plainRebased    += plainRebased;
                out->authSigned      += authSigned;
                out->authLeftAlone   += authLeftAlone;
            }
        }
    } localStats = { stats, 0, 0, 0, 0 };

    const uint64_t valueAdd = header.value_add;
    const bool fastRange = (regionSize <= UINT64_MAX - regionStart)
                        && (valueAdd >= regionStart)
                        && (valueAdd - regionStart <= regionSize);
    const uint64_t maxRuntimeOffset = fastRange ? (regionSize - (valueAdd - regionStart)) : 0;
    const uint64_t maxOffset = pageSize - sizeof(uint64_t);

    const uint8_t* pageStarts = slideInfo + offsetof(dyld_cache_slide_info5, page_starts);
    for (uint32_t page = 0; page != header.page_starts_count; ++page) {
        uint16_t start;
        memcpy(&start, pageStarts + page * sizeof(uint16_t), sizeof(start));
        if ( start == DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE )
            continue;
        if ( (start & 7) != 0 )
            return "split cache slide info chain start is misaligned";
        if ( start > maxOffset )
            return "split cache slide info chain starts outside its page";
        uint8_t* pageContent = mappingContent + (uint64_t)page * pageSize;
        uint64_t offset = start;
        for (;;) {
            uint64_t raw;
            memcpy(&raw, pageContent + offset, sizeof(raw));
            dyld_cache_slide_pointer5 pointer;
            pointer.raw = raw;
            if ( pointer.auth.auth ) {
                if ( !kHasSigner ) {
                    ++localStats.authLeftAlone;
                }
                else {
                    uint64_t target;
                    const char* error = nullptr;
                    if ( !dyld_split_slide_target_fast(header, pointer.auth.runtimeOffset, regionStart, regionSize,
                                                       fastRange, valueAdd, maxRuntimeOffset, &target, &error) )
                        return error;
                    if ( (error = signFn(target, pageContent + offset, pointer.auth.addrDiv != 0,
                                         (uint16_t)pointer.auth.diversity, pointer.auth.keyIsData ? 2 : 0, &raw)) != nullptr )
                        return error;
                    memcpy(pageContent + offset, &raw, sizeof(raw));
                    ++localStats.authSigned;
                }
            }
            else {
                uint64_t target;
                const char* error = nullptr;
                if ( !dyld_split_slide_target_fast(header, pointer.regular.runtimeOffset, regionStart, regionSize,
                                                   fastRange, valueAdd, maxRuntimeOffset, &target, &error) )
                    return error;
                raw = target | ((uint64_t)pointer.regular.high8 << 56);
                memcpy(pageContent + offset, &raw, sizeof(raw));
                ++localStats.plainRebased;
            }
            const uint64_t strides = pointer.regular.next;
            if ( strides == 0 )
                break;
            if ( strides * sizeof(uint64_t) > maxOffset - offset )
                return "split cache slide info chain leaves its page";
            offset += strides * sizeof(uint64_t);
        }
        ++localStats.pagesWithChains;
    }
    return nullptr;
}

static inline const char* dyld_split_rebase_v5(uint8_t* mappingContent, uint64_t mappingSize, uint64_t regionStart,
                                               uint64_t regionSize, const uint8_t* slideInfo, uint64_t slideInfoSize,
                                               const dyld_split_signer* signer, dyld_split_rebase_stats* stats)
{
    if ( signer == nullptr ) {
        auto noSign = [](uint64_t, void*, bool, uint16_t, uint8_t, uint64_t*) -> const char* { return nullptr; };
        return dyld_split_rebase_v5_with_signer<false>(mappingContent, mappingSize, regionStart, regionSize,
                                                       slideInfo, slideInfoSize, noSign, stats);
    }
    auto callSigner = [signer](uint64_t target, void* location, bool addrDiv, uint16_t diversity, uint8_t key, uint64_t* result) -> const char* {
        return signer->sign(signer->context, target, location, addrDiv, diversity, key, result);
    };
    return dyld_split_rebase_v5_with_signer<true>(mappingContent, mappingSize, regionStart, regionSize,
                                                  slideInfo, slideInfoSize, callSigner, stats);
}

#endif // __DYLD_CACHE_SPLIT__
