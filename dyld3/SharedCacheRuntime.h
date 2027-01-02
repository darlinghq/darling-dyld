/*
 * Copyright (c) 2017 Apple Inc. All rights reserved.
 *
 * @APPLE_LICENSE_HEADER_START@
 *
 * This file contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this file except in
 * compliance with the License. Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this
 * file.
 *
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE, QUIET ENJOYMENT OR NON-INFRINGEMENT.
 * Please see the License for the specific language governing rights and
 * limitations under the License.
 *
 * @APPLE_LICENSE_HEADER_END@
 */



#ifndef __DYLD_SHARED_CACHE_RUNTIME_H__
#define __DYLD_SHARED_CACHE_RUNTIME_H__

#include <string.h>
#include <stdint.h>

#include "DyldSharedCache.h"
#include "PointerAuth.h"
#if defined(DARLING)
#include "dyld_cache_split.h"
#include "dyld_cache_select.h"
#endif

namespace dyld3 {

struct SharedCacheOptions {
    const char*     cacheDirOverride;
    bool            forcePrivate;
    bool            useHaswell;
    bool            verbose;
    bool            disableASLR;
};

struct SharedCacheLoadInfo {
    typedef const DyldSharedCache* __ptrauth_dyld_address_auth DyldCachePtrType;
    DyldCachePtrType             loadAddress;
    long                         slide;
    const char*                  errorMessage;
    char                         path[256];
};

bool loadDyldCache(const SharedCacheOptions& options, SharedCacheLoadInfo* results);

#if defined(DARLING) && defined(__arm64__)
// Value of the loader's darling_rseq_cpu_offset= apple entry, or null: where
// the native rseq area keeps the CPU number, relative to the thread pointer.
// Set by dyld's _main before the cache is loaded.
extern const char* gDarlingRseqCpuOffset;
#endif

#if defined(DARLING)
// What mapSplitCachePrivate() does with authenticated slide-info entries.
enum SplitCacheAuthMode {
    kSplitCacheAuthSign,        // sign them with this process's own keys; fails when the host has no pointer authentication
    kSplitCacheAuthLeaveAlone,  // keep them in their on-disk form (host tests on machines without pointer authentication)
};

// What mapSplitCachePrivate() did.
struct SplitCacheMapStats {
    uint32_t                    files;
    uint32_t                    mappings;
    dyld_split_rebase_stats     rebase;
};

// Where a pre-rebased copy of the split cache may live (see dyld_cache_prerebased.h) and what its key needs from the caller.
struct SplitCacheRebasedOptions {
    const char* dir;
    uint64_t    policyHash;     // content hash of the image policy, 0 when no policy is given (as in dyld_prerebased_key)
    uint8_t     dyldUuid[16];   // dyld's own LC_UUID
    bool        optional;       // dir is a default nobody asked for: when it cannot be used, say nothing and rebase eagerly
};

// Maps a split cache (main file + sub-caches) privately at its preferred address. By default authenticated pointers
// are signed with the keys the running process already has: only the PAC instructions run, no key is set, reset or
// disabled. kSplitCacheAuthLeaveAlone leaves them unsigned (counted in rebase.authLeftAlone), so code must not run
// from a cache that has any.
bool mapSplitCachePrivate(const char* mainCachePath, bool verbose, SharedCacheLoadInfo* results, SplitCacheMapStats* stats,
                          SplitCacheAuthMode authMode = kSplitCacheAuthSign, const SplitCacheRebasedOptions* rebased = nullptr);

// Chooses the main file of the split cache that a process with this CPU type and subtype maps from dir (see
// dyld_cache_select.h) and writes its path into path. Returns why dir or the path cannot be used, else null with *result
// saying whether a file was chosen, none exists for this CPU in dir, or the CPU has no split cache. Only a file that is
// certainly missing counts as none: any other failure to reach it is left to mapSplitCachePrivate to report.
const char* splitCacheMainFile(const char* dir, uint32_t cputype, uint32_t cpusubtype, char* path, size_t pathSize,
                               dyld_select_file_result* result);
#endif


static const uint32_t kNoCacheImageIndex = 0xFFFFFFFF;

struct SharedCacheFindDylibResults {
    const mach_header*          mhInCache;
    const char*                 pathInCache;    // the canonical path: an alias resolves to it
    long                        slideInCache;
    const closure::Image*       image;          // null for a split cache and for a cache with an older image format
    uint32_t                    cacheImageIndex;// position in the cache's image table, kNoCacheImageIndex when not found
};

bool findInSharedCacheImage(const SharedCacheLoadInfo& loadInfo, const char* dylibPathToFind, SharedCacheFindDylibResults* results);

bool pathIsInSharedCacheImage(const SharedCacheLoadInfo& loadInfo, const char* dylibPathToFind);

void deallocateExistingSharedCache();

} // namespace dyld3

#endif // __DYLD_SHARED_CACHE_RUNTIME_H__


