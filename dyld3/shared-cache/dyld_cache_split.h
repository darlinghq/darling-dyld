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
    uint64_t    authSigned;         // authenticated entries, signed by the caller's signer
    uint64_t    authLeftAlone;      // authenticated entries, still in their on-disk form
};

// Signs the pointer `target` for the slot at `location`: key IA (dataKey false) or DA, the 16-bit diversity blended
// with the slot address when addressDiversity is set. Stores the result in *signedValue and returns null, or returns
// why it cannot sign. Supplied by the caller, because only it may execute the PAC instructions.
typedef const char* (*dyld_split_sign_fn)(uint64_t target, void* location, bool addressDiversity, uint16_t diversity, bool dataKey,
                                          uint64_t* signedValue);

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

// Rebases the entries of one mapping in place at preferred address (slide 0). Plain entries become pointers.
// Authenticated entries are signed by `sign` (their target is checked like a plain one's first), or, when `sign` is
// null, left alone and counted. Any structural error aborts before writing outside the page a chain started in.
static inline const char* dyld_split_rebase_v5(uint8_t* mappingContent, uint64_t mappingSize, uint64_t regionStart,
                                               uint64_t regionSize, const uint8_t* slideInfo, uint64_t slideInfoSize,
                                               dyld_split_rebase_stats* stats, dyld_split_sign_fn sign = nullptr)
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
    const uint8_t* pageStarts = slideInfo + offsetof(dyld_cache_slide_info5, page_starts);
    for (uint32_t page = 0; page != header.page_starts_count; ++page) {
        uint16_t start;
        memcpy(&start, pageStarts + page * sizeof(uint16_t), sizeof(start));
        if ( start == DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE )
            continue;
        if ( (start & 7) != 0 )
            return "split cache slide info chain start is misaligned";
        if ( start > pageSize - sizeof(uint64_t) )
            return "split cache slide info chain starts outside its page";
        uint8_t* pageContent = mappingContent + (uint64_t)page * pageSize;
        uint64_t offset = start;
        for (;;) {
            uint64_t raw;
            memcpy(&raw, pageContent + offset, sizeof(raw));
            dyld_cache_slide_pointer5 pointer;
            pointer.raw = raw;
            if ( pointer.auth.auth && sign == nullptr ) {
                ++stats->authLeftAlone;
            }
            else if ( pointer.auth.auth ) {
                uint64_t target;
                const char* error = nullptr;
                if ( !dyld_split_slide_target(header, pointer.auth.runtimeOffset, regionStart, regionSize, &target, &error) )
                    return error;
                // keyIsData: 0 = IA, 1 = DA
                if ( (error = sign(target, pageContent + offset, pointer.auth.addrDiv != 0, (uint16_t)pointer.auth.diversity,
                                   pointer.auth.keyIsData != 0, &raw)) != nullptr )
                    return error;
                memcpy(pageContent + offset, &raw, sizeof(raw));
                ++stats->authSigned;
            }
            else {
                uint64_t target;
                const char* error = nullptr;
                if ( !dyld_split_slide_target(header, pointer.regular.runtimeOffset, regionStart, regionSize, &target, &error) )
                    return error;
                raw = target | ((uint64_t)pointer.regular.high8 << 56);
                memcpy(pageContent + offset, &raw, sizeof(raw));
                ++stats->plainRebased;
            }
            const uint64_t strides = pointer.regular.next;
            if ( strides == 0 )
                break;
            if ( strides * sizeof(uint64_t) > (pageSize - sizeof(uint64_t)) - offset )
                return "split cache slide info chain leaves its page";
            offset += strides * sizeof(uint64_t);
        }
        ++stats->pagesWithChains;
    }
    return nullptr;
}

#endif // __DYLD_CACHE_SPLIT__
