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
// What mapSplitCachePrivate() does with authenticated slide-info entries. Signing is the production behaviour and the
// default; kSplitCacheAuthLeaveAlone exists for the host tests on machines without pointer authentication.
enum SplitCacheAuthMode {
    kSplitCacheAuthSign,        // sign them with this process's own keys; fails when the host has no pointer authentication
    kSplitCacheAuthLeaveAlone,  // keep them in their on-disk chain form
};

// What mapSplitCachePrivate() did.
struct SplitCacheMapStats {
    uint32_t                    files;
    uint32_t                    mappings;
    dyld_split_rebase_stats     rebase;
};

// Maps a split cache (main file + sub-caches) privately at its preferred address. Authenticated pointers are signed
// with this process's keys (rebase.authSigned), or left unsigned in the leave-alone mode (rebase.authLeftAlone), in
// which case code must not run from a cache that has any.
bool mapSplitCachePrivate(const char* mainCachePath, bool verbose, SharedCacheLoadInfo* results, SplitCacheMapStats* stats,
                          SplitCacheAuthMode authMode = kSplitCacheAuthSign);
#endif


struct SharedCacheFindDylibResults {
    const mach_header*          mhInCache;
    const char*                 pathInCache;
    long                        slideInCache;
    const closure::Image*       image;
};

bool findInSharedCacheImage(const SharedCacheLoadInfo& loadInfo, const char* dylibPathToFind, SharedCacheFindDylibResults* results);

bool pathIsInSharedCacheImage(const SharedCacheLoadInfo& loadInfo, const char* dylibPathToFind);

void deallocateExistingSharedCache();

} // namespace dyld3

#endif // __DYLD_SHARED_CACHE_RUNTIME_H__


