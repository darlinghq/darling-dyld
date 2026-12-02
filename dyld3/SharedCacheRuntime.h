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
// which case code must not run from a cache that has any. dyld calls it only when DYLD_SHARED_CACHE_SPLIT_DIR is set.
bool mapSplitCachePrivate(const char* mainCachePath, bool verbose, SharedCacheLoadInfo* results, SplitCacheMapStats* stats,
                          SplitCacheAuthMode authMode = kSplitCacheAuthSign);

// The architecture part of the split cache's main file name for a main executable (dyld_shared_cache_<name>), or
// nullptr when no cache exists for it. Subtype flag bits are ignored. x86_64 has a name but no split mapper.
const char* splitCacheArchName(uint32_t cputype, uint32_t cpusubtype);

// True when the split mapper can map a cache for this architecture. False for x86_64, which has a cache name but
// no mapper, and for architectures with no cache at all; a process of such an architecture runs without a cache.
bool splitCacheArchHasMapper(uint32_t cputype, uint32_t cpusubtype);

// nullptr when dir is usable as a cache directory (absolute, no control characters, short enough), else why not.
const char* splitCacheDirError(const char* dir);

// Writes the main cache file's path (dir, a separator unless dir ends in one, the cache name) into path.
// nullptr on success, else why it cannot be built: a bad dir, an architecture without a cache or
// without split mapper support, or a path longer than pathSize.
const char* splitCacheMainFilePath(const char* dir, uint32_t cputype, uint32_t cpusubtype, char* path, size_t pathSize);



// True only when dir is a directory and mainFilePath (the file splitCacheMainFilePath built) does not exist in it (not
// even as a dangling symbolic link): the directory has no cache for this architecture. Every other failure to use the file is left to mapSplitCachePrivate.
bool splitCacheMainFileIsMissing(const char* dir, const char* mainFilePath);

// Replaces the built-in allow-list with the policy file at path (DYLD_SHARED_CACHE_SPLIT_POLICY): the header line
// "darling-dyld-cache-policy 1", then one absolute install name per line. nullptr on success; otherwise why not,
// the allow-list is unchanged and *errorLine is the line at fault (0 when it is not about one line).
const char* loadSplitCachePolicy(const char* path, size_t* errorLine);
#endif


static const uint32_t kNoCacheImageIndex = 0xFFFFFFFF;

struct SharedCacheFindDylibResults {
    const mach_header*          mhInCache;
    const char*                 pathInCache;    // the canonical path: aliases resolve to it
    long                        slideInCache;
    const closure::Image*       image;          // null for split and old caches
    uint32_t                    cacheImageIndex;// index in the cache's image table, kNoCacheImageIndex when not found
};

bool findInSharedCacheImage(const SharedCacheLoadInfo& loadInfo, const char* dylibPathToFind, SharedCacheFindDylibResults* results);

bool pathIsInSharedCacheImage(const SharedCacheLoadInfo& loadInfo, const char* dylibPathToFind);

// Which copy of a library dyld loads when the cache and/or a file on disk can serve its path.
enum SharedCacheLoadSource {
    kSharedCacheLoadFromDisk,
    kSharedCacheLoadFromCache,
};

// Canonical cache paths that a split cache serves even when a file exists at the same path on disk. Exact
// string matches only: no globs and no environment override.
struct SharedCacheAllowList {
    const char* const*          paths;
    size_t                      count;
};

const SharedCacheAllowList& sharedCacheAllowList();

bool sharedCachePathIsAllowListed(const char* canonicalPath, const SharedCacheAllowList& allowList);

// A split cache image is found with no closure Image, so dyld cannot ask the cache whether a disk copy may
// override it. Old caches keep the rule that a file on disk wins; a split cache serves an allow-listed path from
// the cache and otherwise lets the disk win. canonicalPath is the path of the cache image, not the path asked for.
SharedCacheLoadSource chooseSharedCacheLoadSource(bool isSplitCache, bool inCache, bool existsOnDisk,
                                                  const char* canonicalPath, const SharedCacheAllowList& allowList);

// True when path (or an alias of it) is an allow-listed image of a split cache, so no search-path override
// may replace it either.
bool pathIsPinnedToSharedCache(const SharedCacheLoadInfo& loadInfo, const SharedCacheFindDylibResults& found);

void deallocateExistingSharedCache();

} // namespace dyld3

#endif // __DYLD_SHARED_CACHE_RUNTIME_H__


