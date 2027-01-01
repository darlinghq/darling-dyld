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



#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/param.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/syslog.h>
#include <sys/sysctl.h>
#include <sys/mman.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <mach/mach.h>
#include <mach-o/fat.h>
#include <stdlib.h>
#include <mach-o/loader.h>
#include <mach-o/ldsyms.h>
#include <mach/shared_region.h>
#include <mach/mach.h>
#include <Availability.h>
#include <TargetConditionals.h>

#include "dyld_cache_format.h"
#include "dyld_cache_ranges.h"
#include "dyld_cache_split.h"
#include "dyld_cache_prerebased.h"
#include "dyld_cache_select.h"
#include "SharedCacheRuntime.h"
#include "Loading.h"
#include "BootArgs.h"

#define ENABLE_DYLIBS_TO_OVERRIDE_CACHE_SIZE 1024

// should be in mach/shared_region.h
extern "C" int __shared_region_check_np(uint64_t* startaddress);
extern "C" int __shared_region_map_and_slide_np(int fd, uint32_t count, const shared_file_mapping_np mappings[], long slide, const dyld_cache_slide_info2* slideInfo, size_t slideInfoSize);
extern "C" int __shared_region_map_and_slide_2_np(uint32_t files_count, const shared_file_np files[], uint32_t mappings_count, const shared_file_mapping_slide_np mappings[]);

#ifndef VM_PROT_NOAUTH
#define VM_PROT_NOAUTH  0x40  /* must not interfere with normal prot assignments */
#endif

extern bool gEnableSharedCacheDataConst;

namespace dyld {
    extern void log(const char*, ...);
    extern void logToConsole(const char* format, ...);
#if defined(__x86_64__) && !TARGET_OS_SIMULATOR
    bool isTranslated();
#endif
}


namespace dyld3 {


struct CacheInfo
{
    shared_file_mapping_slide_np            mappings[DyldSharedCache::MaxMappings];
    uint32_t                                mappingsCount;
    // All mappings come from the same file
    int                                     fd               = 0;
    uint64_t                                sharedRegionStart;
    uint64_t                                sharedRegionSize;
    uint64_t                                maxSlide;
};




#if __i386__
    #define ARCH_NAME            "i386"
    #define ARCH_CACHE_MAGIC     "dyld_v1    i386"
#elif __x86_64__
    #define ARCH_NAME            "x86_64"
    #define ARCH_CACHE_MAGIC     "dyld_v1  x86_64"
    #define ARCH_NAME_H          "x86_64h"
    #define ARCH_CACHE_MAGIC_H   "dyld_v1 x86_64h"
#elif __ARM_ARCH_7K__
    #define ARCH_NAME            "armv7k"
    #define ARCH_CACHE_MAGIC     "dyld_v1  armv7k"
#elif __ARM_ARCH_7A__
    #define ARCH_NAME            "armv7"
    #define ARCH_CACHE_MAGIC     "dyld_v1   armv7"
#elif __ARM_ARCH_7S__
    #define ARCH_NAME            "armv7s"
    #define ARCH_CACHE_MAGIC     "dyld_v1  armv7s"
#elif __arm64e__
    #define ARCH_NAME            "arm64e"
    #define ARCH_CACHE_MAGIC     "dyld_v1  arm64e"
#elif __arm64__
    #if __LP64__
        #define ARCH_NAME            "arm64"
        #define ARCH_CACHE_MAGIC     "dyld_v1   arm64"
    #else
        #define ARCH_NAME            "arm64_32"
        #define ARCH_CACHE_MAGIC     "dyld_v1arm64_32"
    #endif
#endif


#if !TARGET_OS_SIMULATOR
static void rebaseChainV2(uint8_t* pageContent, uint16_t startOffset, uintptr_t slideAmount, const dyld_cache_slide_info2* slideInfo)
{
    const uintptr_t   deltaMask    = (uintptr_t)(slideInfo->delta_mask);
    const uintptr_t   valueMask    = ~deltaMask;
    const uintptr_t   valueAdd     = (uintptr_t)(slideInfo->value_add);
    const unsigned    deltaShift   = __builtin_ctzll(deltaMask) - 2;

    uint32_t pageOffset = startOffset;
    uint32_t delta = 1;
    while ( delta != 0 ) {
        uint8_t* loc = pageContent + pageOffset;
        uintptr_t rawValue = *((uintptr_t*)loc);
        delta = (uint32_t)((rawValue & deltaMask) >> deltaShift);
        uintptr_t value = (rawValue & valueMask);
        if ( value != 0 ) {
            value += valueAdd;
            value += slideAmount;
        }
        *((uintptr_t*)loc) = value;
        //dyld::log("         pageOffset=0x%03X, loc=%p, org value=0x%08llX, new value=0x%08llX, delta=0x%X\n", pageOffset, loc, (uint64_t)rawValue, (uint64_t)value, delta);
        pageOffset += delta;
    }
}
#endif

#if !__LP64__ && !TARGET_OS_SIMULATOR
static void rebaseChainV4(uint8_t* pageContent, uint16_t startOffset, uintptr_t slideAmount, const dyld_cache_slide_info4* slideInfo)
{
    const uintptr_t   deltaMask    = (uintptr_t)(slideInfo->delta_mask);
    const uintptr_t   valueMask    = ~deltaMask;
    const uintptr_t   valueAdd     = (uintptr_t)(slideInfo->value_add);
    const unsigned    deltaShift   = __builtin_ctzll(deltaMask) - 2;

    uint32_t pageOffset = startOffset;
    uint32_t delta = 1;
    while ( delta != 0 ) {
        uint8_t* loc = pageContent + pageOffset;
        uintptr_t rawValue = *((uintptr_t*)loc);
        delta = (uint32_t)((rawValue & deltaMask) >> deltaShift);
        uintptr_t value = (rawValue & valueMask);
        if ( (value & 0xFFFF8000) == 0 ) {
           // small positive non-pointer, use as-is
        }
        else if ( (value & 0x3FFF8000) == 0x3FFF8000 ) {
           // small negative non-pointer
           value |= 0xC0000000;
        }
        else {
            value += valueAdd;
            value += slideAmount;
        }
        *((uintptr_t*)loc) = value;
        //dyld::log("         pageOffset=0x%03X, loc=%p, org value=0x%08llX, new value=0x%08llX, delta=0x%X\n", pageOffset, loc, (uint64_t)rawValue, (uint64_t)value, delta);
        pageOffset += delta;
    }
}
#endif

#if TARGET_OS_OSX
bool getMacOSCachePath(char pathBuffer[], size_t pathBufferSize,
                       const char* cacheDir, bool useHaswell) {
    // Clear old attempts at finding a cache, if any
    pathBuffer[0] = '\0';

    // set cache dir
    strlcpy(pathBuffer, cacheDir, pathBufferSize);

    // append file component of cache file
    if ( pathBuffer[strlen(pathBuffer)-1] != '/' )
        strlcat(pathBuffer, "/", pathBufferSize);

#if __x86_64__
    if ( useHaswell ) {
        size_t len = strlen(pathBuffer);
        struct stat haswellStatBuf;
        strlcat(pathBuffer, DYLD_SHARED_CACHE_BASE_NAME ARCH_NAME_H, pathBufferSize);
        if ( dyld3::stat(pathBuffer, &haswellStatBuf) == 0 )
            return true;
        // no haswell cache file, use regular x86_64 cache
        pathBuffer[len] = '\0';
    }
#endif

    struct stat statBuf;
    strlcat(pathBuffer, DYLD_SHARED_CACHE_BASE_NAME ARCH_NAME, pathBufferSize);
    if ( dyld3::stat(pathBuffer, &statBuf) == 0 )
        return true;

    return false;
}
#endif // TARGET_OS_OSX

static void getCachePath(const SharedCacheOptions& options, size_t pathBufferSize, char pathBuffer[])
{
#if TARGET_OS_OSX

    if ( options.cacheDirOverride != nullptr ) {
        getMacOSCachePath(pathBuffer, pathBufferSize, options.cacheDirOverride, options.useHaswell);
    } else {
        getMacOSCachePath(pathBuffer, pathBufferSize, MACOSX_MRM_DYLD_SHARED_CACHE_DIR, options.useHaswell);
    }

#else // TARGET_OS_OSX

    // Non-macOS path
    if ( options.cacheDirOverride != nullptr ) {
        strlcpy(pathBuffer, options.cacheDirOverride, pathBufferSize);
    } else {
        strlcpy(pathBuffer, IPHONE_DYLD_SHARED_CACHE_DIR, sizeof(IPHONE_DYLD_SHARED_CACHE_DIR));
    }

    // append file component of cache file
    if ( pathBuffer[strlen(pathBuffer)-1] != '/' )
        strlcat(pathBuffer, "/", pathBufferSize);

    strlcat(pathBuffer, DYLD_SHARED_CACHE_BASE_NAME ARCH_NAME, pathBufferSize);

#if TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR
    // use .development cache if it exists
    if ( BootArgs::forceCustomerCache() ) {
        // The boot-arg always wins.  Use the customer cache if we are told to
        return;
    }
    if ( !dyld3::internalInstall() ) {
        // We can't use the development cache on customer installs
        return;
    }
    if ( BootArgs::forceDevelopmentCache() ) {
        // The boot-arg always wins.  Use the development cache if we are told to
        strlcat(pathBuffer, DYLD_SHARED_CACHE_DEVELOPMENT_EXT, pathBufferSize);
        return;
    }

    // If only one or the other caches exists, then use the one we have
    struct stat devCacheStatBuf;
    struct stat optCacheStatBuf;
    bool devCacheExists = (dyld3::stat(IPHONE_DYLD_SHARED_CACHE_DIR DYLD_SHARED_CACHE_BASE_NAME ARCH_NAME DYLD_SHARED_CACHE_DEVELOPMENT_EXT, &devCacheStatBuf) == 0);
    bool optCacheExists = (dyld3::stat(IPHONE_DYLD_SHARED_CACHE_DIR DYLD_SHARED_CACHE_BASE_NAME ARCH_NAME, &optCacheStatBuf) == 0);
    if ( !devCacheExists ) {
        // If the dev cache doesn't exist, then use the customer cache
        return;
    }
    if ( !optCacheExists ) {
        // If the customer cache doesn't exist, then use the development cache
        strlcat(pathBuffer, DYLD_SHARED_CACHE_DEVELOPMENT_EXT, pathBufferSize);
        return;
    }

    // Finally, check for the sentinels
    struct stat enableStatBuf;
    //struct stat sentinelStatBuf;
    bool enableFileExists = (dyld3::stat(IPHONE_DYLD_SHARED_CACHE_DIR "enable-dylibs-to-override-cache", &enableStatBuf) == 0);
    // FIXME: rdar://problem/59813537 Re-enable once automation is updated to use boot-arg
    bool sentinelFileExists = false;
    //bool sentinelFileExists = (dyld3::stat(MACOSX_MRM_DYLD_SHARED_CACHE_DIR "enable_development_mode", &sentinelStatBuf) == 0);
    if ( enableFileExists && (enableStatBuf.st_size < ENABLE_DYLIBS_TO_OVERRIDE_CACHE_SIZE) ) {
        // if the old enable file exists, use the development cache
        strlcat(pathBuffer, DYLD_SHARED_CACHE_DEVELOPMENT_EXT, pathBufferSize);
        return;
    }
    if ( sentinelFileExists ) {
        // If the new sentinel exists, then use the development cache
        strlcat(pathBuffer, DYLD_SHARED_CACHE_DEVELOPMENT_EXT, pathBufferSize);
        return;
    }
#endif

#endif //!TARGET_OS_OSX
}


int openSharedCacheFile(const SharedCacheOptions& options, SharedCacheLoadInfo* results)
{
    getCachePath(options, sizeof(results->path), results->path);
    return dyld3::open(results->path, O_RDONLY, 0);
}

static bool validMagic(const SharedCacheOptions& options, const DyldSharedCache* cache)
{
    if ( strcmp(cache->header.magic, ARCH_CACHE_MAGIC) == 0 )
        return true;

#if __x86_64__
    if ( options.useHaswell ) {
        if ( strcmp(cache->header.magic, ARCH_CACHE_MAGIC_H) == 0 )
            return true;
    }
#endif
    return false;
}


static bool validPlatform(const SharedCacheOptions& options, const DyldSharedCache* cache)
{
    // grandfather in old cache that does not have platform in header
    if ( cache->header.mappingOffset < 0xE0 )
        return true;

    if ( cache->header.platform != (uint32_t)MachOFile::currentPlatform() )
        return false;

#if TARGET_OS_SIMULATOR
    if ( cache->header.simulator == 0 )
        return false;
#else
    if ( cache->header.simulator != 0 )
        return false;
#endif

    return true;
}

#if !TARGET_OS_SIMULATOR
static void verboseSharedCacheMappings(const shared_file_mapping_slide_np mappings[DyldSharedCache::MaxMappings],
                                       uint32_t mappingsCount)
{
    for (int i=0; i < mappingsCount; ++i) {
        const char* mappingName = "";
        if ( mappings[i].sms_max_prot & VM_PROT_WRITE ) {
            if ( mappings[i].sms_max_prot & VM_PROT_NOAUTH ) {
                // __DATA*
                mappingName = "data";
            } else {
                // __AUTH*
                mappingName = "auth";
            }
        }
        uint32_t init_prot = mappings[i].sms_init_prot & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
        uint32_t max_prot = mappings[i].sms_max_prot & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
        dyld::log("        0x%08llX->0x%08llX init=%x, max=%x %s%s%s%s\n",
            mappings[i].sms_address, mappings[i].sms_address+mappings[i].sms_size-1,
            init_prot, max_prot,
            ((mappings[i].sms_init_prot & VM_PROT_READ) ? "read " : ""),
            ((mappings[i].sms_init_prot & VM_PROT_WRITE) ? "write " : ""),
            ((mappings[i].sms_init_prot & VM_PROT_EXECUTE) ? "execute " : ""),
            mappingName);
    }
}


static void verboseSharedCacheMappingsToConsole(const shared_file_mapping_slide_np mappings[DyldSharedCache::MaxMappings],
                                                uint32_t mappingsCount)
{
    for (int i=0; i < mappingsCount; ++i) {
        const char* mappingName = "";
        if ( mappings[i].sms_max_prot & VM_PROT_WRITE ) {
            if ( mappings[i].sms_max_prot & VM_PROT_NOAUTH ) {
                // __DATA*
                mappingName = "data";
            } else {
                // __AUTH*
                mappingName = "auth";
            }
        }
        uint32_t init_prot = mappings[i].sms_init_prot & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
        uint32_t max_prot = mappings[i].sms_max_prot & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
        dyld::logToConsole("dyld: mapping 0x%08llX->0x%08llX init=%x, max=%x %s%s%s%s\n",
                           mappings[i].sms_address, mappings[i].sms_address+mappings[i].sms_size-1,
                           init_prot, max_prot,
                           ((mappings[i].sms_init_prot & VM_PROT_READ) ? "read " : ""),
                           ((mappings[i].sms_init_prot & VM_PROT_WRITE) ? "write " : ""),
                           ((mappings[i].sms_init_prot & VM_PROT_EXECUTE) ? "execute " : ""),
                           mappingName);
    }
}
#endif

static inline bool cacheRangeContains(uint64_t start, uint64_t length, uint64_t address, uint64_t size)
{
    return dyld_cache_range_contains(start, length, address, size);
}

static bool preflightCacheFile(const SharedCacheOptions& options, SharedCacheLoadInfo* results, CacheInfo* info)
{
    
    // find and open shared cache file
    int fd = openSharedCacheFile(options, results);
    if ( fd == -1 ) {
        results->errorMessage = "shared cache file open() failed";
        return false;
    }

    struct stat cacheStatBuf;
    if ( dyld3::stat(results->path, &cacheStatBuf) != 0 ) {
        results->errorMessage = "shared cache file stat() failed";
        ::close(fd);
        return false;
    }
    size_t cacheFileLength = (size_t)(cacheStatBuf.st_size);

    // sanity check header and mappings
    uint8_t firstPage[0x4000];
    if ( ::pread(fd, firstPage, sizeof(firstPage), 0) != sizeof(firstPage) ) {
        results->errorMessage = "shared cache file pread() failed";
        ::close(fd);
        return false;
    }
    const DyldSharedCache* cache = (DyldSharedCache*)firstPage;
    if ( !validMagic(options, cache) ) {
        results->errorMessage = "shared cache file has wrong magic";
        ::close(fd);
        return false;
    }
    if ( !validPlatform(options, cache) ) {
        results->errorMessage = "shared cache file is for a different platform";
        ::close(fd);
        return false;
    }
    if ( (cache->header.mappingCount < 3) || (cache->header.mappingCount > DyldSharedCache::MaxMappings) || (cache->header.mappingOffset > 0x168) ) {
        results->errorMessage = "shared cache file mappings are invalid";
        ::close(fd);
        return false;
    }
    const dyld_cache_mapping_info* const fileMappings = (dyld_cache_mapping_info*)&firstPage[cache->header.mappingOffset];
    const dyld_cache_mapping_info* textMapping = &fileMappings[0];
    const dyld_cache_mapping_info* firstDataMapping = &fileMappings[1];
    const dyld_cache_mapping_info* linkeditMapping = &fileMappings[cache->header.mappingCount - 1];
    // Validate extents before the ordering/adjacency checks below add sizes.
    // Both VM ranges and file ranges come from the cache, not the kernel.
    for (uint32_t i = 0; i != cache->header.mappingCount; ++i) {
        if ( !cacheRangeContains(cache->header.sharedRegionStart, cache->header.sharedRegionSize,
                                 fileMappings[i].address, fileMappings[i].size)
          || !cacheRangeContains(0, cacheFileLength, fileMappings[i].fileOffset, fileMappings[i].size) ) {
            results->errorMessage = "shared cache mapping range is invalid";
            ::close(fd);
            return false;
        }
    }
    if (  (textMapping->fileOffset != 0)
      || ((fileMappings[0].address + fileMappings[0].size) > firstDataMapping->address)
      || ((fileMappings[0].fileOffset + fileMappings[0].size) != firstDataMapping->fileOffset)
      || (cache->header.codeSignatureOffset > cacheFileLength)
      || (cache->header.codeSignatureSize != cacheFileLength - cache->header.codeSignatureOffset)
      || (textMapping->maxProt != (VM_PROT_READ|VM_PROT_EXECUTE))
      || (linkeditMapping->maxProt != VM_PROT_READ) ) {
        results->errorMessage = "shared cache text/linkedit mappings are invalid";
        ::close(fd);
        return false;
    }

    // Check the __DATA mappings
    for (unsigned i = 1; i != (cache->header.mappingCount - 1); ++i) {
        if ( ((fileMappings[i].address + fileMappings[i].size) > fileMappings[i + 1].address)
          || ((fileMappings[i].fileOffset + fileMappings[i].size) != fileMappings[i + 1].fileOffset)
          || (fileMappings[i].maxProt != (VM_PROT_READ|VM_PROT_WRITE)) ) {
            results->errorMessage = "shared cache data mappings are invalid";
            ::close(fd);
            return false;
        }
    }

    if ( (textMapping->address != cache->header.sharedRegionStart) || ((linkeditMapping->address + linkeditMapping->size) > (cache->header.sharedRegionStart+cache->header.sharedRegionSize)) ) {
        results->errorMessage = "shared cache file mapping addressses invalid";
        ::close(fd);
        return false;
    }

    // Use the same format discriminator as the slide-table consumer below.
    // A modern header with zero entries must not bypass this validation.
    if ( cache->header.mappingOffset > __offsetof(dyld_cache_header, mappingWithSlideOffset) ) {
        if ( (cache->header.mappingWithSlideCount != cache->header.mappingCount)
          || (cache->header.mappingWithSlideOffset % alignof(dyld_cache_mapping_and_slide_info) != 0)
          || !cacheRangeContains(0, sizeof(firstPage), cache->header.mappingWithSlideOffset,
                                  uint64_t(cache->header.mappingWithSlideCount) * sizeof(dyld_cache_mapping_and_slide_info)) ) {
            results->errorMessage = "shared cache slide mappings are invalid";
            ::close(fd);
            return false;
        }
    }

    // register code signature of cache file
    fsignatures_t siginfo;
    siginfo.fs_file_start = 0;  // cache always starts at beginning of file
    siginfo.fs_blob_start = (void*)cache->header.codeSignatureOffset;
    siginfo.fs_blob_size  = (size_t)(cache->header.codeSignatureSize);
    int result = fcntl(fd, F_ADDFILESIGS_RETURN, &siginfo);
    if ( result == -1 ) {
        results->errorMessage = "code signature registration for shared cache failed";
        ::close(fd);
        return false;
    }

    // <rdar://problem/23188073> validate code signature covers entire shared cache
    uint64_t codeSignedLength = siginfo.fs_file_start;
    if ( codeSignedLength < cache->header.codeSignatureOffset ) {
        results->errorMessage = "code signature does not cover entire shared cache file";
        ::close(fd);
        return false;
    }
    void* mappedData = ::mmap(NULL, sizeof(firstPage), PROT_READ|PROT_EXEC, MAP_PRIVATE, fd, 0);
    if ( mappedData == MAP_FAILED ) {
        results->errorMessage = "first page of shared cache not mmap()able";
        ::close(fd);
        return false;
    }
    if ( memcmp(mappedData, firstPage, sizeof(firstPage)) != 0 ) {
        results->errorMessage = "first page of mmap()ed shared cache not valid";
        ::munmap(mappedData, sizeof(firstPage));
        ::close(fd);
        return false;
    }
    ::munmap(mappedData, sizeof(firstPage));

    // fill out results
    info->mappingsCount = cache->header.mappingCount;
    // We have to emit the mapping for the __LINKEDIT before the slid mappings
    // This is so that the kernel has already mapped __LINKEDIT in to its address space
    // for when it copies the slid info for each __DATA mapping
    for (int i=0; i < cache->header.mappingCount; ++i) {
        uint64_t    slideInfoFileOffset = 0;
        uint64_t    slideInfoFileSize   = 0;
        vm_prot_t   authProt            = 0;
        vm_prot_t   initProt            = fileMappings[i].initProt;
        if ( cache->header.mappingOffset <= __offsetof(dyld_cache_header, mappingWithSlideOffset) ) {
            // Old cache without the new slid mappings
            if ( i == 1 ) {
                // Add slide info to the __DATA mapping
                slideInfoFileOffset = cache->header.slideInfoOffsetUnused;
                slideInfoFileSize   = cache->header.slideInfoSizeUnused;
                // Don't set auth prot to anything interseting on the old mapppings
                authProt = 0;
            }
        } else {
            // New cache where each mapping has a corresponding slid mapping
            const dyld_cache_mapping_and_slide_info* slidableMappings = (const dyld_cache_mapping_and_slide_info*)&firstPage[cache->header.mappingWithSlideOffset];
            slideInfoFileOffset = slidableMappings[i].slideInfoFileOffset;
            slideInfoFileSize   = slidableMappings[i].slideInfoFileSize;
            if ( (slidableMappings[i].flags & DYLD_CACHE_MAPPING_AUTH_DATA) == 0 )
                authProt = VM_PROT_NOAUTH;
            if ( (slidableMappings[i].flags & DYLD_CACHE_MAPPING_CONST_DATA) != 0 ) {
                // The cache was built with __DATA_CONST being read-only.  We can override that
                // with a boot-arg
                if ( !gEnableSharedCacheDataConst )
                    initProt |= VM_PROT_WRITE;
            }
        }

        // Add a file for each mapping
        info->fd                        = fd;
        info->mappings[i].sms_address               = fileMappings[i].address;
        info->mappings[i].sms_size                  = fileMappings[i].size;
        info->mappings[i].sms_file_offset           = fileMappings[i].fileOffset;
        info->mappings[i].sms_slide_size            = 0;
        info->mappings[i].sms_slide_start           = 0;
        info->mappings[i].sms_max_prot              = fileMappings[i].maxProt;
        info->mappings[i].sms_init_prot             = initProt;
        if ( slideInfoFileSize != 0 ) {
            const dyld_cache_mapping_info* slideMapping = nullptr;
            for (uint32_t j = 0; j != cache->header.mappingCount; ++j) {
                if ( cacheRangeContains(fileMappings[j].fileOffset, fileMappings[j].size,
                                        slideInfoFileOffset, slideInfoFileSize) ) {
                    slideMapping = &fileMappings[j];
                    break;
                }
            }
            if ( slideMapping == nullptr ) {
                results->errorMessage = "shared cache slide info lies outside mappings";
                ::close(fd);
                return false;
            }
            uint64_t offsetInSlideRegion = slideInfoFileOffset - slideMapping->fileOffset;
            info->mappings[i].sms_slide_start   = (user_addr_t)(slideMapping->address + offsetInSlideRegion);
            info->mappings[i].sms_slide_size    = (user_addr_t)slideInfoFileSize;
            info->mappings[i].sms_init_prot    |= (VM_PROT_SLIDE | authProt);
            info->mappings[i].sms_max_prot     |= (VM_PROT_SLIDE | authProt);
        }
    }
    info->sharedRegionStart = cache->header.sharedRegionStart;
    info->sharedRegionSize  = cache->header.sharedRegionSize;
    info->maxSlide          = cache->header.maxSlide;
    return true;
}


#if !TARGET_OS_SIMULATOR

// update all __DATA pages with slide info
static bool rebaseDataPages(bool isVerbose, const dyld_cache_slide_info* slideInfo, const uint8_t *dataPagesStart,
                            uint64_t sharedRegionStart, SharedCacheLoadInfo* results)
{
    const dyld_cache_slide_info* slideInfoHeader = slideInfo;
    if ( slideInfoHeader != nullptr ) {
        if ( slideInfoHeader->version == 2 ) {
            const dyld_cache_slide_info2* slideHeader = (dyld_cache_slide_info2*)slideInfo;
            const uint32_t  page_size = slideHeader->page_size;
            const uint16_t* page_starts = (uint16_t*)((long)(slideInfo) + slideHeader->page_starts_offset);
            const uint16_t* page_extras = (uint16_t*)((long)(slideInfo) + slideHeader->page_extras_offset);
            for (int i=0; i < slideHeader->page_starts_count; ++i) {
                uint8_t* page = (uint8_t*)(long)(dataPagesStart + (page_size*i));
                uint16_t pageEntry = page_starts[i];
                //dyld::log("page[%d]: page_starts[i]=0x%04X\n", i, pageEntry);
                if ( pageEntry == DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE )
                    continue;
                if ( pageEntry & DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA ) {
                    uint16_t chainIndex = (pageEntry & 0x3FFF);
                    bool done = false;
                    while ( !done ) {
                        uint16_t pInfo = page_extras[chainIndex];
                        uint16_t pageStartOffset = (pInfo & 0x3FFF)*4;
                        //dyld::log("     chain[%d] pageOffset=0x%03X\n", chainIndex, pageStartOffset);
                        rebaseChainV2(page, pageStartOffset, results->slide, slideHeader);
                        done = (pInfo & DYLD_CACHE_SLIDE_PAGE_ATTR_END);
                        ++chainIndex;
                    }
                }
                else {
                    uint32_t pageOffset = pageEntry * 4;
                    //dyld::log("     start pageOffset=0x%03X\n", pageOffset);
                    rebaseChainV2(page, pageOffset, results->slide, slideHeader);
                }
            }
        }
#if __LP64__
        else if ( slideInfoHeader->version == 3 ) {
             const dyld_cache_slide_info3* slideHeader = (dyld_cache_slide_info3*)slideInfo;
             const uint32_t                pageSize    = slideHeader->page_size;
             for (int i=0; i < slideHeader->page_starts_count; ++i) {
                 uint8_t* page = (uint8_t*)(dataPagesStart + (pageSize*i));
                 uint64_t delta = slideHeader->page_starts[i];
                 //dyld::log("page[%d]: page_starts[i]=0x%04X\n", i, delta);
                 if ( delta == DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE )
                     continue;
                 delta = delta/sizeof(uint64_t); // initial offset is byte based
                 dyld_cache_slide_pointer3* loc = (dyld_cache_slide_pointer3*)page;
                 do {
                     loc += delta;
                     delta = loc->plain.offsetToNextPointer;
                     if ( loc->auth.authenticated ) {
#if __has_feature(ptrauth_calls)
                        uint64_t target = sharedRegionStart + loc->auth.offsetFromSharedCacheBase + results->slide;
                        MachOLoaded::ChainedFixupPointerOnDisk ptr;
                        ptr.raw64 = *((uint64_t*)loc);
                        loc->raw = ptr.arm64e.signPointer(loc, target);
#else
                        results->errorMessage = "invalid pointer kind in cache file";
                        return false;
#endif
                     }
                     else {
                        MachOLoaded::ChainedFixupPointerOnDisk ptr;
                        ptr.raw64 = *((uint64_t*)loc);
                        loc->raw = ptr.arm64e.unpackTarget() + results->slide;
                     }
                } while (delta != 0);
            }
        }
#else
        else if ( slideInfoHeader->version == 4 ) {
            const dyld_cache_slide_info4* slideHeader = (dyld_cache_slide_info4*)slideInfo;
            const uint32_t  page_size = slideHeader->page_size;
            const uint16_t* page_starts = (uint16_t*)((long)(slideInfo) + slideHeader->page_starts_offset);
            const uint16_t* page_extras = (uint16_t*)((long)(slideInfo) + slideHeader->page_extras_offset);
            for (int i=0; i < slideHeader->page_starts_count; ++i) {
                uint8_t* page = (uint8_t*)(long)(dataPagesStart + (page_size*i));
                uint16_t pageEntry = page_starts[i];
                //dyld::log("page[%d]: page_starts[i]=0x%04X\n", i, pageEntry);
                if ( pageEntry == DYLD_CACHE_SLIDE4_PAGE_NO_REBASE )
                    continue;
                if ( pageEntry & DYLD_CACHE_SLIDE4_PAGE_USE_EXTRA ) {
                    uint16_t chainIndex = (pageEntry & DYLD_CACHE_SLIDE4_PAGE_INDEX);
                    bool done = false;
                    while ( !done ) {
                        uint16_t pInfo = page_extras[chainIndex];
                        uint16_t pageStartOffset = (pInfo & DYLD_CACHE_SLIDE4_PAGE_INDEX)*4;
                        //dyld::log("     chain[%d] pageOffset=0x%03X\n", chainIndex, pageStartOffset);
                        rebaseChainV4(page, pageStartOffset, results->slide, slideHeader);
                        done = (pInfo & DYLD_CACHE_SLIDE4_PAGE_EXTRA_END);
                        ++chainIndex;
                    }
                }
                else {
                    uint32_t pageOffset = pageEntry * 4;
                    //dyld::log("     start pageOffset=0x%03X\n", pageOffset);
                    rebaseChainV4(page, pageOffset, results->slide, slideHeader);
                }
            }
        }
#endif // LP64
        else {
            results->errorMessage = "invalid slide info in cache file";
            return false;
        }
    }
    return true;
}

static bool reuseExistingCache(const SharedCacheOptions& options, SharedCacheLoadInfo* results)
{
    uint64_t cacheBaseAddress;
#if __i386__
    if ( syscall(294, &cacheBaseAddress) == 0 ) {
#else
    if ( __shared_region_check_np(&cacheBaseAddress) == 0 ) {
#endif
        const DyldSharedCache* existingCache = (DyldSharedCache*)cacheBaseAddress;
        if ( validMagic(options, existingCache) ) {
            const dyld_cache_mapping_info* const fileMappings = (dyld_cache_mapping_info*)(cacheBaseAddress + existingCache->header.mappingOffset);
            results->loadAddress = existingCache;
            results->slide = (long)(cacheBaseAddress - fileMappings[0].address);
            // we don't know the path this cache was previously loaded from, assume default
            getCachePath(options, sizeof(results->path), results->path);
            if ( options.verbose ) {
                const dyld_cache_mapping_and_slide_info* const mappings = (const dyld_cache_mapping_and_slide_info*)(cacheBaseAddress + existingCache->header.mappingWithSlideOffset);
                dyld::log("re-using existing shared cache (%s):\n", results->path);
                shared_file_mapping_slide_np slidMappings[DyldSharedCache::MaxMappings];
                for (int i=0; i < DyldSharedCache::MaxMappings; ++i) {
                    slidMappings[i].sms_address = mappings[i].address;
                    slidMappings[i].sms_size = mappings[i].size;
                    slidMappings[i].sms_file_offset = mappings[i].fileOffset;
                    slidMappings[i].sms_max_prot = mappings[i].maxProt;
                    slidMappings[i].sms_init_prot = mappings[i].initProt;
                    slidMappings[i].sms_address += results->slide;
                    if ( existingCache->header.mappingOffset > __offsetof(dyld_cache_header, mappingWithSlideOffset) ) {
                        // New caches have slide info on each new mapping
                        const dyld_cache_mapping_and_slide_info* const slidableMappings = (dyld_cache_mapping_and_slide_info*)(cacheBaseAddress + existingCache->header.mappingWithSlideOffset);
                        assert(existingCache->header.mappingWithSlideCount <= DyldSharedCache::MaxMappings);
                        if ( !(slidableMappings[i].flags & DYLD_CACHE_MAPPING_AUTH_DATA) ) {
                            slidMappings[i].sms_max_prot  |= VM_PROT_NOAUTH;
                            slidMappings[i].sms_init_prot |= VM_PROT_NOAUTH;
                        }
                        if ( (slidableMappings[i].flags & DYLD_CACHE_MAPPING_CONST_DATA) != 0 ) {
                            // The cache was built with __DATA_CONST being read-only.  We can override that
                            // with a boot-arg
                            if ( !gEnableSharedCacheDataConst )
                                slidMappings[i].sms_init_prot |= VM_PROT_WRITE;
                        }
                    }
                }
                verboseSharedCacheMappings(slidMappings, existingCache->header.mappingCount);
            }
        }
        else {
            results->errorMessage = "existing shared cache in memory is not compatible";
        }

        return true;
    }
    return false;
}

static long pickCacheASLRSlide(CacheInfo& info)
{
    // choose new random slide
#if TARGET_OS_IPHONE || (TARGET_OS_OSX && TARGET_CPU_ARM64)
    // <rdar://problem/20848977> change shared cache slide for 32-bit arm to always be 16k aligned
    long slide;
    if (info.maxSlide == 0)
        slide = 0;
    else
        slide = ((arc4random() % info.maxSlide) & (-16384));
#else
    long slide;
    if (info.maxSlide == 0)
        slide = 0;
    else
        slide = ((arc4random() % info.maxSlide) & (-4096));
#if defined(__x86_64__) && !TARGET_OS_SIMULATOR
    if (dyld::isTranslated()) {
        slide &= (-16384);
    }
#endif
#endif
    
    return slide;
}

static bool mapCacheSystemWide(const SharedCacheOptions& options, SharedCacheLoadInfo* results)
{
    CacheInfo info;
    if ( !preflightCacheFile(options, results, &info) )
        return false;

    int result = 0;
    if ( info.mappingsCount != 3 ) {
        uint32_t maxSlide = options.disableASLR ? 0 : (uint32_t)info.maxSlide;

        shared_file_np file;
        file.sf_fd = info.fd;
        file.sf_mappings_count = info.mappingsCount;
        // For the new syscall, this is actually the max slide.  The kernel now owns the actual slide
        file.sf_slide = maxSlide;
        result = __shared_region_map_and_slide_2_np(1, &file, info.mappingsCount, info.mappings);
    } else {
        // With the old syscall, dyld has to choose the slide
        results->slide = options.disableASLR ? 0 : pickCacheASLRSlide(info);

        // update mappings based on the slide we choose
        for (uint32_t i=0; i < info.mappingsCount; ++i) {
            info.mappings[i].sms_address += results->slide;
            if ( info.mappings[i].sms_slide_size != 0 )
                info.mappings[i].sms_slide_start += (uint32_t)results->slide;
        }

        // If we get here then we don't have the new kernel function, so use the old one
        const dyld_cache_slide_info2*   slideInfo       = nullptr;
        size_t                          slideInfoSize   = 0;
        shared_file_mapping_np mappings[3];
        for (unsigned i = 0; i != 3; ++i) {
            mappings[i].sfm_address         = info.mappings[i].sms_address;
            mappings[i].sfm_size            = info.mappings[i].sms_size;
            mappings[i].sfm_file_offset     = info.mappings[i].sms_file_offset;
            mappings[i].sfm_max_prot        = info.mappings[i].sms_max_prot;
            mappings[i].sfm_init_prot       = info.mappings[i].sms_init_prot;
            if ( info.mappings[i].sms_slide_size != 0 ) {
                slideInfo       = (dyld_cache_slide_info2*)info.mappings[i].sms_slide_start;
                slideInfoSize   = (size_t)info.mappings[i].sms_slide_size;
            }
        }
        result = __shared_region_map_and_slide_np(info.fd, 3, mappings, results->slide, slideInfo, slideInfoSize);
    }

    ::close(info.fd);
    if ( result == 0 ) {
        results->loadAddress = (const DyldSharedCache*)(info.mappings[0].sms_address);
        if ( info.mappingsCount != 3 ) {
            // We don't know our own slide any more as the kernel owns it, so ask for it again now
            if ( reuseExistingCache(options, results) ) {

                // update mappings based on the slide the kernel chose
                for (uint32_t i=0; i < info.mappingsCount; ++i) {
                    info.mappings[i].sms_address += results->slide;
                    if ( info.mappings[i].sms_slide_size != 0 )
                        info.mappings[i].sms_slide_start += (uint32_t)results->slide;
                }

                if ( options.verbose )
                    verboseSharedCacheMappingsToConsole(info.mappings, info.mappingsCount);
                return true;
            }
            // Uh oh, we mapped the kernel, but we didn't find the slide
            if ( options.verbose )
                dyld::logToConsole("dyld: error finding shared cache slide for system wide mapping\n");
            return false;
        }
    }
    else {
        // could be another process beat us to it
        if ( reuseExistingCache(options, results) )
            return true;
        // if cache does not exist, then really is an error
        if ( results->errorMessage == nullptr )
            results->errorMessage = "syscall to map cache into shared region failed";
        return false;
    }

    if ( options.verbose ) {
        dyld::log("mapped dyld cache file system wide: %s\n", results->path);
        verboseSharedCacheMappings(info.mappings, info.mappingsCount);
    }
    return true;
}
#endif // TARGET_OS_SIMULATOR

#if defined(DARLING)
// Reserve with a hint, never MAP_FIXED: a collision must not replace live code.
// Once acquired, the file mappings may safely replace our own reservation.
class DarlingCacheReservation {
    void* address = MAP_FAILED;
    size_t size = 0;
public:
    bool acquire(uint64_t start, uint64_t length) {
        if ( start == 0 || length == 0 || start > UINTPTR_MAX
          || length > SIZE_MAX || length > UINTPTR_MAX - start )
            return false;
        void* requested = (void*)(uintptr_t)start;
        void* mapped = ::mmap(requested, (size_t)length, PROT_NONE,
                              MAP_PRIVATE | MAP_ANON, -1, 0);
        if ( mapped == MAP_FAILED )
            return false;
        if ( mapped != requested ) {
            ::munmap(mapped, (size_t)length);
            return false;
        }
        address = mapped;
        size = (size_t)length;
        return true;
    }
    void keep() { address = MAP_FAILED; }
    ~DarlingCacheReservation() {
        if ( address != MAP_FAILED )
            ::munmap(address, size);
    }
};
#endif

#if defined(DARLING) && defined(__arm64__)
// A macOS arm64 cache reads the Darwin thread-specific data base from
// TPIDRRO_EL0, which a Linux process cannot set, and the CPU number from
// TPIDR_EL0, which is the Linux thread pointer here. After a private mapping,
// every such read in the cache's executable mappings is rewritten so that it
// yields the base from the native TLS slot libsystem_kernel fills, or the CPU
// number from the native rseq area (see dyld_tsd_rewrite.h for the veneers and
// their fallbacks).
//
// The rewrite writes into the process's private copy of the cache only. Pages
// are made writable (never writable and executable together) for the scan, the
// instruction cache is invalidated for the changed range before execute
// permission returns, and the veneers sit in a separate anonymous mapping that
// becomes read-only executable once filled. The cache is not code-signed or
// sealed by dyld, so nothing here fights those protections; every executable
// mapping is read once, which costs startup time proportional to the cache.
#include <libkern/OSCacheControl.h>
#include "dyld_tsd_rewrite.h"

extern "C" unsigned long sys_thread_get_native_tsd_slot_offset(void);

const char* gDarlingRseqCpuOffset = nullptr;

class DarlingTSDReadVeneers {
    uint32_t* memory = nullptr;
    size_t used = 0;
    unsigned long slot = 0;
    bool cpuFromRseq = false;
    long cpuOffset = 0;
    bool committed = false;
    static const size_t capacity = 1024 * 1024;

    // Reserves `words` of veneer for the instruction at `original` and stores
    // the branch to it; nullptr when no veneer can be placed or reached.
    uint32_t* reserve(size_t words, uintptr_t original, uint32_t* entryBranch) {
        uint32_t* code = (uint32_t*)((uintptr_t)memory + used);
        if (!memory || used + 4 * words > capacity
            || !dyld_tsd_branch(original, (uintptr_t)code, entryBranch))
            return nullptr;
        return code;
    }
public:
    DarlingTSDReadVeneers(uintptr_t cacheStart, unsigned long offset, bool rseqKnown, long rseqOffset)
        : slot(offset), cpuFromRseq(rseqKnown && dyld_cpu_offset_loadable(rseqOffset)), cpuOffset(rseqOffset) {
        if ((!dyld_tsd_slot_offset_valid(offset) && !cpuFromRseq) || cacheStart <= capacity)
            return;
        // Just below the cache, where a branch from its text can reach (+-128 MiB).
        void* desired = (void*)(cacheStart - capacity);
        void* mapped = ::mmap(desired, capacity, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (mapped != desired) {
            if (mapped != MAP_FAILED) ::munmap(mapped, capacity);
            return;
        }
        memory = (uint32_t*)mapped;
    }
    ~DarlingTSDReadVeneers() {
        if (memory && !committed) ::munmap(memory, capacity);
    }
    // The instruction that replaces `mrs Xd, TPIDRRO_EL0` at `original`: a
    // branch to a veneer when one can be placed and reached, else the trap.
    uint32_t translate(uint32_t reg, uintptr_t original) {
        if (reg == 31) return DYLD_A64_NOP; // MRS XZR has no observable result
        uint32_t entryBranch;
        uint32_t* code = dyld_tsd_slot_offset_valid(slot) ? reserve(DYLD_TSD_VENEER_WORDS, original, &entryBranch) : nullptr;
        if (!code || !dyld_tsd_build_veneer(code, (uintptr_t)code, original + 4, reg, slot))
            return DYLD_A64_UDF_TSD_TRAP | reg;
        used += 4 * DYLD_TSD_VENEER_WORDS;
        return entryBranch;
    }
    // The instruction that replaces `mrs Xd, TPIDR_EL0` at `original`: a
    // branch to a veneer that loads the CPU number, else CPU 0.
    uint32_t translateCPUNumber(uint32_t reg, uintptr_t original) {
        if (reg == 31) return DYLD_A64_NOP;
        uint32_t entryBranch;
        uint32_t* code = cpuFromRseq ? reserve(DYLD_CPU_VENEER_WORDS, original, &entryBranch) : nullptr;
        if (!code || !dyld_cpu_build_veneer(code, (uintptr_t)code, original + 4, reg, cpuOffset))
            return DYLD_A64_MOVZ_X | reg;
        used += 4 * DYLD_CPU_VENEER_WORDS;
        return entryBranch;
    }
    bool finish() {
        if (memory) {
            sys_icache_invalidate(memory, used);
            if (::mprotect(memory, capacity, PROT_READ | PROT_EXEC) != 0)
                return false;
        }
        committed = true;
        return true;
    }
};

static bool translateDarlingCacheTSD(const CacheInfo& info, const char** errorMessage)
{
    long rseqCpuOffset = 0;
    bool rseqCpuOffsetKnown = dyld_cpu_parse_rseq_offset(gDarlingRseqCpuOffset, &rseqCpuOffset);
    DarlingTSDReadVeneers veneers(info.mappings[0].sms_address,
                                 sys_thread_get_native_tsd_slot_offset(),
                                 rseqCpuOffsetKnown, rseqCpuOffset);
    for (uint32_t i = 0; i < info.mappingsCount; ++i) {
        const auto& mapping = info.mappings[i];
        if (!(mapping.sms_init_prot & VM_PROT_EXECUTE))
            continue;
        void* start = (void*)(uintptr_t)mapping.sms_address;
        size_t size = (size_t)mapping.sms_size;
        if (::mprotect(start, size, PROT_READ | PROT_WRITE) != 0) {
            *errorMessage = "could not make private cache text writable for TSD translation";
            return false;
        }
        uint32_t* instruction = (uint32_t*)start;
        uint32_t* end = instruction + size / sizeof(uint32_t);
        bool changed = false;
        for (; instruction < end; ++instruction) {
            instruction += dyld_tsd_find_masked(instruction, end, DYLD_A64_MRS_TPIDR_ANY_MASK, DYLD_A64_MRS_TPIDR_EL0) - instruction;
            if (instruction >= end)
                break;
            uint32_t reg;
            if (dyld_tsd_is_tpidrro_read(*instruction, &reg))
                *instruction = veneers.translate(reg, (uintptr_t)instruction);
            else if (dyld_cpu_is_tpidr_read(*instruction, &reg))
                *instruction = veneers.translateCPUNumber(reg, (uintptr_t)instruction);
            else
                continue;
            changed = true;
        }
        if (changed)
            sys_icache_invalidate(start, size);
        int protection = PROT_EXEC;
        if (mapping.sms_init_prot & VM_PROT_READ) protection |= PROT_READ;
        if (mapping.sms_init_prot & VM_PROT_WRITE) protection |= PROT_WRITE;
        if (::mprotect(start, size, protection) != 0) {
            *errorMessage = "could not restore private cache text protections";
            return false;
        }
    }
    if (!veneers.finish()) {
        *errorMessage = "could not protect private cache TSD veneers";
        return false;
    }
    return true;
}
#endif

static bool mapCachePrivate(const SharedCacheOptions& options, SharedCacheLoadInfo* results)
{
    // open and validate cache file
    CacheInfo info;
    if ( !preflightCacheFile(options, results, &info) )
        return false;

    // compute ALSR slide
    results->slide = 0;
#if !TARGET_OS_SIMULATOR
    results->slide = options.disableASLR ? 0 : pickCacheASLRSlide(info);
#endif

    // update mappings
    for (uint32_t i=0; i < info.mappingsCount; ++i) {
        info.mappings[i].sms_address += (uint32_t)results->slide;
        if ( info.mappings[i].sms_slide_size != 0 )
            info.mappings[i].sms_slide_start += (uint32_t)results->slide;
    }

    results->loadAddress = (const DyldSharedCache*)(info.mappings[0].sms_address);

#if defined(DARLING)
    // Linux-backed Darling has no replaceable system-wide shared region.
    // Validate the complete destination span before any destructive mappings.
    const uint64_t slide = (uint32_t)results->slide;
    const uint64_t start = info.sharedRegionStart;
    const uint64_t length = info.sharedRegionSize;
    bool valid = start <= UINT64_MAX - slide;
    const uint64_t destination = valid ? start + slide : 0;
    valid = valid && length != 0 && length <= UINT64_MAX - destination;
    for (uint32_t i = 0; valid && i < info.mappingsCount; ++i) {
        const uint64_t address = info.mappings[i].sms_address;
        const uint64_t size = info.mappings[i].sms_size;
        valid = address >= destination && address - destination <= length
             && size <= length - (address - destination);
    }
    DarlingCacheReservation reservation;
    if ( !valid || !reservation.acquire(destination, length) ) {
        results->loadAddress = nullptr;
        results->errorMessage = "could not reserve unoccupied private shared cache region";
        ::close(info.fd);
        return false;
    }
#else
    // deallocate any existing system wide shared cache
    deallocateExistingSharedCache();
#endif

#if TARGET_OS_SIMULATOR && TARGET_OS_WATCH && !defined(DARLING)
    // <rdar://problem/50887685> watchOS 32-bit cache does not overlap macOS dyld cache address range
    // mmap() of a file needs a vm_allocation behind it, so make one
    vm_address_t loadAddress = 0x40000000;
    ::vm_allocate(mach_task_self(), &loadAddress, 0x40000000, VM_FLAGS_FIXED);
#endif

    // map cache just for this process with mmap()
    for (int i=0; i < info.mappingsCount; ++i) {
        void* mmapAddress = (void*)(uintptr_t)(info.mappings[i].sms_address);
        size_t size = (size_t)(info.mappings[i].sms_size);
        //dyld::log("dyld: mapping address %p with size 0x%08lX\n", mmapAddress, size);
        int protection = 0;
        if ( info.mappings[i].sms_init_prot & VM_PROT_EXECUTE )
            protection   |= PROT_EXEC;
        if ( info.mappings[i].sms_init_prot & VM_PROT_READ )
            protection   |= PROT_READ;
        if ( info.mappings[i].sms_init_prot & VM_PROT_WRITE )
            protection   |= PROT_WRITE;
        off_t offset = info.mappings[i].sms_file_offset;
        if ( ::mmap(mmapAddress, size, protection, MAP_FIXED | MAP_PRIVATE, info.fd, offset) != mmapAddress ) {
            // failed to map some chunk of this shared cache file
            // clear shared region
#if !defined(DARLING)
            ::mmap((void*)((long)SHARED_REGION_BASE), SHARED_REGION_SIZE, PROT_NONE, MAP_FIXED | MAP_PRIVATE| MAP_ANON, 0, 0);
#endif
            // return failure
            results->loadAddress        = nullptr;
            results->errorMessage       = "could not mmap() part of dyld cache";
            ::close(info.fd);
            return false;
        }
    }
    ::close(info.fd);

#if TARGET_OS_SIMULATOR // simulator caches do not support sliding
#if defined(DARLING) && defined(__arm64__)
    if (!translateDarlingCacheTSD(info, &results->errorMessage)) {
        results->loadAddress = nullptr;
        return false;
    }
#endif
#if defined(DARLING)
    reservation.keep();
#endif
    return true;
#else

    // Change __DATA_CONST to read-write for this block
    DyldSharedCache::DataConstScopedWriter patcher(results->loadAddress, mach_task_self(), options.verbose ? &dyld::log : nullptr);

    __block bool success = true;
    for (int i=0; i < info.mappingsCount; ++i) {
        if ( info.mappings[i].sms_slide_size == 0 )
            continue;
        const dyld_cache_slide_info* slideInfoHeader = (const dyld_cache_slide_info*)info.mappings[i].sms_slide_start;
        const uint8_t* mappingPagesStart = (const uint8_t*)info.mappings[i].sms_address;
        success &= rebaseDataPages(options.verbose, slideInfoHeader, mappingPagesStart, info.sharedRegionStart, results);
    }

    if ( options.verbose ) {
        dyld::log("mapped dyld cache file private to process (%s):\n", results->path);
        verboseSharedCacheMappings(info.mappings, info.mappingsCount);
    }
#if defined(DARLING) && defined(__arm64__)
    if (success)
        success = translateDarlingCacheTSD(info, &results->errorMessage);
#endif
#if defined(DARLING)
    if ( success )
        reservation.keep();
    else
        results->loadAddress = nullptr;
#endif
    return success;
#endif
}


#if defined(DARLING)
// Maps a split cache (main file + sub-caches) privately at its preferred address and rebases its v5 entries: plain
// ones become pointers, authenticated ones are signed with this process's own keys (or left in on-disk form).
static const uint32_t kDyldSplitMaxFileMappings = 16;
static const uint32_t kDyldSplitMaxMappings     = 64;
static const uint32_t kDyldSplitMaxSubCaches    = 32;
static_assert(kDyldPrerebasedMaxSources == kDyldSplitMaxSubCaches + 1, "the key holds the main file and every sub-cache");

struct SplitCacheFiles {
    int         fds[kDyldSplitMaxSubCaches + 1];
    dyld_prerebased_source sources[kDyldSplitMaxSubCaches + 1];
    uint32_t    count = 0;
    ~SplitCacheFiles() {
        for (uint32_t i = 0; i != count; ++i)
            ::close(fds[i]);
    }
};

static bool splitPreadAll(int fd, uint64_t offset, void* buffer, size_t length)
{
    uint8_t* out = (uint8_t*)buffer;
    while ( length != 0 ) {
        ssize_t n = ::pread(fd, out, length, (off_t)offset);
        if ( n <= 0 )
            return false;
        out += n;
        offset += (uint64_t)n;
        length -= (size_t)n;
    }
    return true;
}

// Signs authenticated entries by executing the PAC instructions with the keys this process already has. dyld is a
// Darwin binary and has no getauxval(), so before the first signature the host kernel's auxiliary vector is asked
// whether the CPU has pointer authentication at all.
struct SplitPointerSigner {
    bool    verified = false;
};

// Cold helper so the 2 KiB auxv buffer and stack-canary setup stay out of the signing hot path.
static __attribute__((noinline, cold)) const char* splitVerifyPointerAuth(SplitPointerSigner* signer)
{
    // HWCAP_PACA only says the CPU can execute the PAC instructions, to avoid SIGILL. A process whose keys are disabled
    // gets the plain target back from them, which is what such a process needs, so that is not an error.
#if defined(__aarch64__) || defined(__arm64__)
    uint64_t auxv[256];
    const int fd = dyld3::open("/proc/self/auxv", O_RDONLY, 0);
    if ( fd == -1 )
        return "pointers must be signed but the host auxiliary vector cannot be opened to check pointer authentication";
    size_t length = 0;
    while ( length < sizeof(auxv) ) {
        const ssize_t n = ::pread(fd, (uint8_t*)auxv + length, sizeof(auxv) - length, (off_t)length);
        if ( n > 0 ) {
            length += (size_t)n;
            continue;
        }
        if ( (n < 0) && (errno == EINTR) )
            continue;
        break;
    }
    ::close(fd);
    if ( const char* error = dyld_split_auxv_pointer_auth_error(auxv, length / (2 * sizeof(uint64_t))) )
        return error;
    signer->verified = true;
    return nullptr;
#else
    (void)signer;
    return "pointers must be signed but pointer authentication needs an arm64 host";
#endif
}

static inline const char* splitSignPointerInline(SplitPointerSigner* signer, uint64_t target, void* location, bool addrDiv,
                                                 uint16_t diversity, uint8_t key, uint64_t* result)
{
    if ( __builtin_expect(!signer->verified, 0) ) {
        if ( const char* error = splitVerifyPointerAuth(signer) )
            return error;
    }
    *result = MachOLoaded::ChainedFixupPointerOnDisk::Arm64e::signPointer(target, location, addrDiv, diversity, key);
    return nullptr;
}

__attribute__((unused))
static const char* splitSignPointer(void* context, uint64_t target, void* location, bool addrDiv, uint16_t diversity,
                                    uint8_t key, uint64_t* result)
{
    return splitSignPointerInline((SplitPointerSigner*)context, target, location, addrDiv, diversity, key, result);
}

// Opens one file of the cache and reads its header; a sub-cache must match the main file's architecture and platform.
static const char* splitOpenFile(const char* path, SplitCacheFiles& files, int* fd, uint64_t* length,
                                 dyld_cache_header* header, const dyld_cache_header* mainHeader)
{
    if ( files.count > kDyldSplitMaxSubCaches )
        return "split cache has too many files";
    *fd = dyld3::open(path, O_RDONLY, 0);
    if ( *fd == -1 )
        return "split cache file open() failed";
    files.fds[files.count++] = *fd;
    struct stat statBuf;
    if ( ::fstat(*fd, &statBuf) != 0 )
        return "split cache file fstat() failed";
    *length = (uint64_t)statBuf.st_size;
#if defined(__APPLE__)
    const struct timespec mtime = statBuf.st_mtimespec;
    const struct timespec ctime = statBuf.st_ctimespec;
#else
    const struct timespec mtime = statBuf.st_mtim;
    const struct timespec ctime = statBuf.st_ctim;
#endif
    dyld_prerebased_source& source = files.sources[files.count - 1];
    source.dev = (uint64_t)statBuf.st_dev;
    source.ino = (uint64_t)statBuf.st_ino;
    source.size = *length;
    source.mtimeNs = (uint64_t)mtime.tv_sec * 1000000000ULL + (uint64_t)mtime.tv_nsec;
    source.ctimeNs = (uint64_t)ctime.tv_sec * 1000000000ULL + (uint64_t)ctime.tv_nsec;
    if ( (*length < sizeof(*header)) || !splitPreadAll(*fd, 0, header, sizeof(*header)) )
        return "split cache file header unreadable";
    if ( strncmp(header->magic, "dyld_v1", 7) != 0 )
        return "split cache file has wrong magic";
    memcpy(source.uuid, header->uuid, sizeof source.uuid);
    if ( (mainHeader != nullptr)
      && ((memcmp(header->magic, mainHeader->magic, sizeof(header->magic)) != 0) || (header->platform != mainHeader->platform)) )
        return "split cache sub-cache does not match the main file";
    return nullptr;
}

// Appends the mappings of one file to all[], each checked against the region, the file and the mappings before it.
static const char* splitLoadFileMappings(int fd, uint64_t fileLength, const dyld_cache_header& header, uint32_t fileIndex,
                                         uint64_t regionStart, uint64_t regionSize, dyld_split_mapping* all, uint32_t* total)
{
    const uint32_t count = header.mappingWithSlideCount;
    if ( (count == 0) || (count > kDyldSplitMaxFileMappings) || (*total + count > kDyldSplitMaxMappings) )
        return "split cache file has an invalid mapping count";
    if ( (header.mappingWithSlideOffset % alignof(dyld_cache_mapping_and_slide_info) != 0)
      || !cacheRangeContains(0, fileLength, header.mappingWithSlideOffset, uint64_t(count) * sizeof(dyld_cache_mapping_and_slide_info)) )
        return "split cache mapping table lies outside its file";
    for (uint32_t i = 0; i != count; ++i) {
        dyld_split_mapping& m = all[*total];
        if ( !splitPreadAll(fd, header.mappingWithSlideOffset + uint64_t(i) * sizeof(m.info), &m.info, sizeof(m.info)) )
            return "split cache mapping table unreadable";
        m.file = fileIndex;
        // Each file's header is read through its first mapping, so that one has to start the file.
        if ( (i == 0) && (m.info.fileOffset != 0) )
            return "split cache file does not start with its header";
        if ( const char* error = dyld_split_mapping_error(m.info, fileLength, regionStart, regionSize, (uint64_t)getpagesize(), all, *total) )
            return error;
        ++*total;
    }
    return nullptr;
}

static int splitMmapProtection(uint32_t vmProt)
{
    return ((vmProt & VM_PROT_READ) ? PROT_READ : 0) | ((vmProt & VM_PROT_WRITE) ? PROT_WRITE : 0) | ((vmProt & VM_PROT_EXECUTE) ? PROT_EXEC : 0);
}

static const uint64_t kSplitPrerebasedReserve = 1ULL << 30;   // free space that must stay after the file: /home is small
static const uint64_t kSplitWriteChunk        = 1ULL << 20;
// 16 KiB each, static: not on dyld's stack. Single threaded this early.
static dyld_prerebased_header sSplitSealed;
static dyld_prerebased_header sSplitExisting;

static bool splitWriteAll(int fd, const void* data, uint64_t length)
{
    const uint8_t* p = (const uint8_t*)data;
    while ( length != 0 ) {
        ssize_t n = ::write(fd, p, (size_t)(length < kSplitWriteChunk ? length : kSplitWriteChunk));
        if ( n < 0 && errno == EINTR )
            continue;
        if ( n <= 0 )
            return false;
        p += n;
        length -= (uint64_t)n;
    }
    return true;
}

// Under Darling stat and geteuid report the caller's own uid for every file (conversion/stat/common.c), so an owner check on them
// always passes. The real owner and the real euid come from the Linux kernel through libsystem_kernel's raw syscall entry. The
// Linux stat layouts differ per architecture; only st_uid is read.
#if defined(DARLING)
// the exact prototype of libsystem_kernel (emulation/src/common/base.c): a variadic declaration would pass the arguments on the stack
extern "C" int __linux_syscall(int nr, long a1, long a2, long a3, long a4, long a5, long a6);
#if defined(__aarch64__)
enum { kLinuxFstat = 80, kLinuxGeteuid = 175, kLinuxStatUidOffset = 24 };
#elif defined(__x86_64__)
enum { kLinuxFstat = 5, kLinuxGeteuid = 107, kLinuxStatUidOffset = 28 };
#else
// Darling also builds i386 slices, which have no layout here: report the owner as unknown, and the caller refuses the directory.
enum { kLinuxFstat = -1, kLinuxGeteuid = -1, kLinuxStatUidOffset = 0 };
#endif
static bool splitRealOwner(int fd, uid_t* owner)
{
    if ( kLinuxFstat < 0 )
        return false;
    alignas(8) uint8_t linuxStat[256] = {};
    if ( __linux_syscall(kLinuxFstat, (long)fd, (long)linuxStat, 0L, 0L, 0L, 0L) != 0 )
        return false;
    uint32_t uid;
    memcpy(&uid, linuxStat + kLinuxStatUidOffset, sizeof uid);
    *owner = (uid_t)uid;
    return true;
}
static uid_t splitRealEuid() { return kLinuxGeteuid < 0 ? (uid_t)-1 : (uid_t)__linux_syscall(kLinuxGeteuid, 0L, 0L, 0L, 0L, 0L, 0L); }
#else
static bool splitRealOwner(int fd, uid_t* owner)
{
    struct stat st;
    if ( ::fstat(fd, &st) != 0 )
        return false;
    *owner = st.st_uid;
    return true;
}
static uid_t splitRealEuid() { return ::geteuid(); }
#endif

// Opens the directory of the pre-rebased files, or returns -1 with the reason in *why. The directory must be ours and closed to
// group and others, or another user could plant a file there that every guest process would map as its shared-cache pointers.
// Every later open, unlink and rename is relative to the returned fd. That narrows a path swap but does not rule it out
// (Darling resolves *at calls through the fd's current path), so the ancestor directories must be trusted (see the doc).
static int splitOpenPrerebasedDir(const char* dir, const char** why)
{
    int fd = ::open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if ( fd < 0 ) {
        *why = "cannot be opened as a directory";
        return -1;
    }
    struct stat st;
    uid_t owner;
    *why = nullptr;
    if ( ::fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) )
        *why = "is not a directory";
    else if ( !splitRealOwner(fd, &owner) )
        *why = "owner is unknown";
    else if ( owner != splitRealEuid() )
        *why = "is owned by another user";
    else if ( (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 )
        *why = "is writable by group or others";
    if ( *why == nullptr )
        return fd;
    ::close(fd);
    return -1;
}

// Why an open file cannot be mapped for key, or null when it can: what every reader requires (a regular file of ours that
// nobody else can write, with a matching header), so the writer never calls a file done that a reader would refuse.
static const char* splitValidatePrerebasedFd(int fd, const dyld_prerebased_key& key)
{
    struct stat st;
    uid_t owner;
    if ( ::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) )
        return "not a regular file";
    if ( !splitRealOwner(fd, &owner) )
        return "owner is unknown";
    if ( owner != splitRealEuid() )
        return "owned by another user";
    if ( (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 )
        return "writable by group or others";
    if ( ::pread(fd, &sSplitExisting, sizeof sSplitExisting, 0) != (ssize_t)sizeof sSplitExisting )
        return "file is smaller than its header";
    return dyld_prerebased_validate(&sSplitExisting, sizeof sSplitExisting, (uint64_t)st.st_size, key);
}

// Called with the lock held. Null = done (written, or an equal valid file is already there).
static const char* splitWriteLocked(int dirFd, const char* finalPath, const char* tmpPath, const dyld_prerebased_key& key)
{
    // another winner may have finished while this one waited for the lock
    // O_NONBLOCK: a FIFO planted at the name must not block dyld before the regular-file check
    int existing = ::openat(dirFd, finalPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if ( existing >= 0 ) {
        const char* why = splitValidatePrerebasedFd(existing, key);
        ::close(existing);
        if ( why == nullptr )
            return nullptr;
        dyld::log("dyld: existing prerebased split cache is refused: %s, writing it again\n", why);
    }
    ::unlinkat(dirFd, tmpPath, 0);      // a crashed writer's leftover: under the lock no live writer owns it
    errno = 0;              // so the log line below shows only the failure's own errno
    int fd = ::openat(dirFd, tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if ( fd < 0 )
        return "cannot create the temporary file";
    const char* error = nullptr;
    static const uint8_t zeros[kDyldPrerebasedDataAlign] = {};
    if ( !splitWriteAll(fd, &sSplitSealed, sizeof sSplitSealed) )
        error = "write of the header failed";
    for (uint32_t i = 0; i != key.mapCount && error == nullptr; ++i) {
        uint64_t padded = (key.maps[i].size + kDyldPrerebasedDataAlign - 1) & ~(kDyldPrerebasedDataAlign - 1);
        if ( !splitWriteAll(fd, (const void*)(uintptr_t)key.maps[i].address, key.maps[i].size) || !splitWriteAll(fd, zeros, padded - key.maps[i].size) )
            error = "write of the data failed";
    }
    // the data must be on disk before the name exists, or a crash leaves a complete-looking file with a hole
    if ( error == nullptr && ::fsync(fd) != 0 )
        error = "fsync failed";
    ::close(fd);
    if ( error == nullptr && ::renameat(dirFd, tmpPath, dirFd, finalPath) != 0 )
        error = "rename failed";
    if ( error != nullptr )
        ::unlinkat(dirFd, tmpPath, 0);
    return error;
}

// Writes dir/name for key from the rebased mappings in memory (read in place at their addresses): one process at a time
// (flock; the others skip and keep their eager result). Never fatal: a failure is logged and leaves no file.
static bool splitWritePrerebased(const char* dir, const char* name, const dyld_prerebased_key& key)
{
    const char* error = nullptr;
    char tmpName[256], lockName[256];
    int lockFd = -1;
    errno = 0;
    memset(&sSplitSealed, 0, sizeof sSplitSealed);
    struct statfs fs;
    struct rlimit fsizeLimit;
    const char* dirWhy;
    const int dirFd = splitOpenPrerebasedDir(dir, &dirWhy);
    if ( dirFd < 0 ) {
        dyld::log("dyld: prerebased split cache '%s' not written: directory %s\n", name, dirWhy);
        return false;
    }
    if ( strlcpy(tmpName, name, sizeof tmpName) >= sizeof tmpName || strlcat(tmpName, ".tmp", sizeof tmpName) >= sizeof tmpName
      || strlcpy(lockName, name, sizeof lockName) >= sizeof lockName || strlcat(lockName, ".lock", sizeof lockName) >= sizeof lockName )
        error = "path is too long";
    else if ( !dyld_prerebased_seal(&sSplitSealed, key) )
        error = "mapping sizes overflow";
    else if ( ::getrlimit(RLIMIT_FSIZE, &fsizeLimit) != 0 || (fsizeLimit.rlim_cur != RLIM_INFINITY && fsizeLimit.rlim_cur < sSplitSealed.totalSize) )
        error = "RLIMIT_FSIZE is smaller than the file";
    else if ( ::fstatfs(dirFd, &fs) != 0 || (uint64_t)fs.f_bavail * (uint64_t)fs.f_bsize < sSplitSealed.totalSize + kSplitPrerebasedReserve )
        error = "not enough free space";
    else if ( (lockFd = ::openat(dirFd, lockName, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600)) < 0 )
        error = "cannot open the lock file";
    else if ( ::flock(lockFd, LOCK_EX | LOCK_NB) != 0 )
        error = (errno == EWOULDBLOCK) ? "another process is writing it" : "flock failed";
    else
        error = splitWriteLocked(dirFd, name, tmpName, key);
    if ( lockFd >= 0 )
        ::close(lockFd);
    ::close(dirFd);
    if ( error != nullptr )
        dyld::log("dyld: prerebased split cache '%s' not written: %s (errno %d)\n", name, error, errno);
    return error == nullptr;
}

static dyld_prerebased_key sSplitLive;
static char sSplitLiveName[160];
static uint8_t sSplitHashBuffer[16384];

static void splitHex(char* out, const void* bytes, size_t length)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i != length; ++i) {
        out[2 * i] = digits[((const uint8_t*)bytes)[i] >> 4];
        out[2 * i + 1] = digits[((const uint8_t*)bytes)[i] & 15];
    }
}

static char* splitAppendDecimal(char* p, uint32_t value)
{
    char digits[10];
    unsigned n = 0;
    do { digits[n++] = (char)('0' + value % 10); value /= 10; } while ( value != 0 );
    while ( n != 0 )
        *p++ = digits[--n];
    return p;
}

// <dyldUUID>-<policy>-<mainUUID>-pac<mode>-pg<host page>-v<kDyldPrerebasedVersion>.rebased; the key inside is what decides, the name only separates files.
static void splitPrerebasedName(const dyld_prerebased_key& key, char* name)
{
    uint8_t policy[8];
    for (unsigned i = 0; i != 8; ++i)
        policy[i] = (uint8_t)(key.policyHash >> (56 - 8 * i));
    char* p = name;
    splitHex(p, key.dyldUuid, 16);  p += 32;  *p++ = '-';
    splitHex(p, policy, 8);         p += 16;  *p++ = '-';
    splitHex(p, key.mainUuid, 16);  p += 32;
    memcpy(p, "-pac", 4);           p += 4;
    p = splitAppendDecimal(p, key.pacMode);
    memcpy(p, "-pg", 3);            p += 3;
    p = splitAppendDecimal(p, key.hostPage);
    memcpy(p, "-v", 2);             p += 2;
    p = splitAppendDecimal(p, kDyldPrerebasedVersion);
    strcpy(p, ".rebased");
}

// Signing is the identity only in a process whose keys are disabled (mldr does that when pointer authentication is turned
// off): then the rebased bytes do not depend on the process. Both keys, a nonzero target and address diversity, because
// signing 0 proves nothing and a single key can be left on. *mode is 0 when a key is live; the result is the signer's error.
static const char* splitProbePacMode(void* signerContext, uint32_t* mode)
{
    static uint64_t slot;
    const uint64_t target = 0x1234567890ULL;
    // all four keys: a process with only IB or DB live would write signatures tied to itself into a shared file
    for (uint8_t key = 0; key != 4; ++key) {
        uint64_t signedValue;
        if ( const char* error = splitSignPointer(signerContext, target, &slot, true, 0x4d2, key, &signedValue) )
            return error;
        if ( signedValue != target ) {
            *mode = 0;
            return nullptr;
        }
    }
    *mode = kDyldPrerebasedPacIdentity;
    return nullptr;
}

// Fills sSplitLive from what the mapper already read: the files' identity and every slid mapping with its slide info.
static const char* splitBuildLiveKey(const SplitCacheFiles& files, const dyld_split_mapping* mappings, uint32_t mappingCount,
                                     const dyld_cache_header& mainHeader, uint32_t pacMode, const SplitCacheRebasedOptions& options)
{
    dyld_prerebased_key& key = sSplitLive;
    dyld_prerebased_key_init(&key);
    memcpy(key.dyldUuid, options.dyldUuid, 16);
    memcpy(key.mainUuid, mainHeader.uuid, 16);
    key.policyHash = options.policyHash;
    key.regionStart = mainHeader.sharedRegionStart;
    key.regionSize = mainHeader.sharedRegionSize;
    key.pacMode = pacMode;
    key.hostPage = (uint32_t)getpagesize();
    for (uint32_t i = 0; i != files.count; ++i)
        if ( !dyld_prerebased_key_add_source(&key, files.sources[i]) )
            return "too many source files";
    for (uint32_t i = 0; i != mappingCount; ++i) {
        const dyld_cache_mapping_and_slide_info& info = mappings[i].info;
        if ( info.slideInfoFileSize == 0 )
            continue;
        dyld_cache_slide_info5 slide;
        const int fd = files.fds[mappings[i].file];
        if ( info.slideInfoFileSize < sizeof slide || !splitPreadAll(fd, info.slideInfoFileOffset, &slide, sizeof slide) )
            return "slide info unreadable";
        dyld_prerebased_map map;
        memset(&map, 0, sizeof map);
        map.address = info.address;
        map.size = info.size;
        map.fileOffset = info.fileOffset;
        map.slideInfoFileSize = info.slideInfoFileSize;
        map.valueAdd = slide.value_add;
        map.pageSize = slide.page_size;
        map.file = mappings[i].file;
        map.slideInfoHash = 0xcbf29ce484222325ULL;
        for (uint64_t done = 0; done != info.slideInfoFileSize; ) {
            const uint64_t n = (info.slideInfoFileSize - done < sizeof sSplitHashBuffer) ? info.slideInfoFileSize - done : sizeof sSplitHashBuffer;
            if ( !splitPreadAll(fd, info.slideInfoFileOffset + done, sSplitHashBuffer, (size_t)n) )
                return "slide info unreadable";
            map.slideInfoHash = dyld_prerebased_fnv(sSplitHashBuffer, n, map.slideInfoHash);
            done += n;
        }
        if ( !dyld_prerebased_key_add_map(&key, map) )
            return "too many slid mappings";
    }
    return nullptr;
}

// The validated file, kept open for the mapping that follows; closed on every way out of mapSplitCachePrivate.
static int sSplitPrerebasedFd = -1;
struct SplitPrerebasedFdGuard {
    ~SplitPrerebasedFdGuard() {
        if ( sSplitPrerebasedFd >= 0 )
            ::close(sSplitPrerebasedFd);
        sSplitPrerebasedFd = -1;
    }
};

// Decides and logs whether a valid pre-rebased file exists for this cache; maps nothing yet, so the result is the eager one.
// True when the file is missing or stale, which is the only case where this process writes it after its own rebase.
static bool splitCheckPrerebased(const SplitCacheFiles& files, const dyld_split_mapping* mappings, uint32_t mappingCount,
                                 const dyld_cache_header& mainHeader, bool signing, SplitPointerSigner& pointerSigner,
                                 const SplitCacheRebasedOptions& options, bool verbose)
{
    static const uint8_t noUuid[16] = {};
    if ( options.optional ) {
        // A default nobody asked for says nothing unless verbose: every process would print it
        const char* why;
        const int probe = splitOpenPrerebasedDir(options.dir, &why);
        if ( probe < 0 ) {
            if ( verbose )
                dyld::log("dyld: default prerebased split cache directory %s ignored: %s, rebasing eagerly\n", options.dir, why);
            return false;
        }
        ::close(probe);
    }
    uint32_t pacMode = kDyldPrerebasedPacLeftAlone;
    const char* error = signing ? splitProbePacMode(&pointerSigner, &pacMode) : nullptr;
    if ( error == nullptr && pacMode == 0 ) {
        if ( !options.optional )
            dyld::log("dyld: DYLD_SHARED_CACHE_SPLIT_REBASED_DIR set but pointer authentication is active; mapping eagerly\n");
        else if ( verbose )
            dyld::log("dyld: default prerebased split cache directory %s not used: pointer authentication is active; mapping eagerly\n", options.dir);
        return false;
    }
    if ( error == nullptr )
        error = (options.dir[0] == '\0') ? "empty directory"
              : (memcmp(options.dyldUuid, noUuid, sizeof noUuid) == 0) ? "dyld has no UUID"
              : splitBuildLiveKey(files, mappings, mappingCount, mainHeader, pacMode, options);
    int dirFd = -1;
    if ( error == nullptr ) {
        const char* dirWhy;
        if ( (dirFd = splitOpenPrerebasedDir(options.dir, &dirWhy)) < 0 ) {
            dyld::log("dyld: prerebased split cache not used: directory %s, rebasing eagerly\n", dirWhy);
            return false;
        }
        splitPrerebasedName(sSplitLive, sSplitLiveName);
    }
    if ( error != nullptr ) {
        if ( !options.optional || verbose )
            dyld::log("dyld: prerebased split cache not used: %s, rebasing eagerly\n", error);
        return false;
    }
    const int fd = ::openat(dirFd, sSplitLiveName, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    const int openErrno = errno;
    ::close(dirFd);
    if ( fd < 0 && openErrno == ENOENT ) {
        dyld::log("dyld: prerebased split cache '%s' missing, rebasing eagerly\n", sSplitLiveName);
        return true;
    }
    const char* why = (fd < 0) ? "cannot be opened" : splitValidatePrerebasedFd(fd, sSplitLive);
    if ( why == nullptr ) {
        sSplitPrerebasedFd = fd;
        if ( verbose )
            dyld::log("dyld: prerebased split cache '%s' is valid\n", sSplitLiveName);
        return false;
    }
    if ( fd >= 0 )
        ::close(fd);
    dyld::log("dyld: prerebased split cache '%s' is stale: %s, rebasing eagerly\n", sSplitLiveName, why);
    return true;
}

bool mapSplitCachePrivate(const char* mainCachePath, bool verbose, SharedCacheLoadInfo* results, SplitCacheMapStats* stats,
                          SplitCacheAuthMode authMode, const SplitCacheRebasedOptions* rebased)
{
    memset(stats, 0, sizeof(*stats));
    results->loadAddress = nullptr;
    results->slide = 0;
    results->errorMessage = nullptr;

    SplitPrerebasedFdGuard prerebasedFd;
    SplitPointerSigner pointerSigner;
    SplitCacheFiles files;
    dyld_split_mapping mappings[kDyldSplitMaxMappings];
    uint32_t mappingCount = 0;
    const char* error = nullptr;
    int mainFd;
    uint64_t mainLength;
    dyld_cache_header mainHeader;
    const size_t mainPathLength = strlen(mainCachePath);
    if ( mainPathLength >= sizeof(results->path) ) {
        results->errorMessage = "split cache path is too long";
        return false;
    }
    if ( (error = splitOpenFile(mainCachePath, files, &mainFd, &mainLength, &mainHeader, nullptr)) != nullptr ) {
        results->errorMessage = error;
        return false;
    }
    const uint64_t regionStart = mainHeader.sharedRegionStart;
    const uint64_t regionSize = mainHeader.sharedRegionSize;
    const uint32_t subCacheCount = mainHeader.subCacheArrayCount;
    const uint64_t pageSize = (uint64_t)getpagesize();
    if ( !dyld_cache_header_is_split(mainHeader) || (regionStart == 0) || (regionSize == 0) || (regionStart % pageSize != 0)
      || (regionSize % pageSize != 0) || (subCacheCount > kDyldSplitMaxSubCaches)
      || !cacheRangeContains(0, mainLength, mainHeader.subCacheArrayOffset, uint64_t(subCacheCount) * sizeof(dyld_subcache_entry)) ) {
        results->errorMessage = "split cache main file header is invalid";
        return false;
    }
    if ( (error = splitLoadFileMappings(mainFd, mainLength, mainHeader, 0, regionStart, regionSize, mappings, &mappingCount)) != nullptr ) {
        results->errorMessage = error;
        return false;
    }
    // DyldSharedCache reads the header and its tables through the first mapping of the main file, so that mapping
    // has to start the region and hold every table the header points to, and the legacy mapping array has to agree.
    const dyld_cache_mapping_and_slide_info& first = mappings[0].info;
    if ( (first.address != regionStart) || (mainHeader.mappingCount != mainHeader.mappingWithSlideCount)
      || !cacheRangeContains(0, first.size, mainHeader.mappingOffset, uint64_t(mainHeader.mappingCount) * sizeof(dyld_cache_mapping_info))
      || !cacheRangeContains(0, first.size, mainHeader.mappingWithSlideOffset, uint64_t(mainHeader.mappingWithSlideCount) * sizeof(dyld_cache_mapping_and_slide_info))
      || !cacheRangeContains(0, first.size, mainHeader.imagesOffsetSplit, uint64_t(mainHeader.imagesCountSplit) * sizeof(dyld_cache_image_info)) ) {
        results->errorMessage = "split cache main file does not map its header tables at the region start";
        return false;
    }
    for (uint32_t i = 0; i != mainHeader.mappingCount; ++i) {
        dyld_cache_mapping_info legacy;
        if ( !splitPreadAll(mainFd, mainHeader.mappingOffset + uint64_t(i) * sizeof(legacy), &legacy, sizeof(legacy))
          || (legacy.address != mappings[i].info.address) || (legacy.size != mappings[i].info.size)
          || (legacy.fileOffset != mappings[i].info.fileOffset) ) {
            results->errorMessage = "split cache main file mapping tables disagree";
            return false;
        }
    }

    for (uint32_t i = 0; i != subCacheCount; ++i) {
        dyld_subcache_entry entry;
        if ( !splitPreadAll(mainFd, mainHeader.subCacheArrayOffset + uint64_t(i) * sizeof(entry), &entry, sizeof(entry)) ) {
            results->errorMessage = "split cache sub-cache table unreadable";
            return false;
        }
        const size_t suffixLength = strnlen(entry.fileSuffix, sizeof(entry.fileSuffix));
        if ( (suffixLength == 0) || (suffixLength == sizeof(entry.fileSuffix)) || (memchr(entry.fileSuffix, '/', suffixLength) != nullptr)
          || (mainPathLength + suffixLength >= sizeof(results->path)) ) {
            results->errorMessage = "split cache sub-cache file suffix is invalid";
            return false;
        }
        char path[sizeof(results->path)];
        memcpy(path, mainCachePath, mainPathLength);
        memcpy(path + mainPathLength, entry.fileSuffix, suffixLength);
        path[mainPathLength + suffixLength] = '\0';

        int fd;
        uint64_t length;
        dyld_cache_header header;
        if ( (error = splitOpenFile(path, files, &fd, &length, &header, &mainHeader)) != nullptr ) {
            results->errorMessage = error;
            return false;
        }
        if ( memcmp(header.uuid, entry.uuid, sizeof(entry.uuid)) != 0 ) {
            results->errorMessage = "split cache sub-cache does not match the main file";
            return false;
        }
        const uint32_t firstMapping = mappingCount;
        if ( (error = splitLoadFileMappings(fd, length, header, i + 1, regionStart, regionSize, mappings, &mappingCount)) != nullptr ) {
            results->errorMessage = error;
            return false;
        }
        // The main file's table places the sub-cache; its own header names its first mapping as the region start.
        if ( mappings[firstMapping].info.address - regionStart != entry.cacheVMOffset ) {
            results->errorMessage = "split cache sub-cache vm offset does not match its first mapping";
            return false;
        }
    }

    bool generate = false;
    if ( (rebased != nullptr) && (rebased->dir != nullptr) )
        generate = splitCheckPrerebased(files, mappings, mappingCount, mainHeader, authMode == kSplitCacheAuthSign, pointerSigner, *rebased, verbose);

    // Reserve the whole region first so that a collision fails before any live mapping is replaced.
    DarlingCacheReservation reservation;
    if ( !reservation.acquire(regionStart, regionSize) ) {
        results->errorMessage = "could not reserve unoccupied private shared cache region";
        return false;
    }
    // A slid mapping comes from the pre-rebased file when there is a valid one, so there is nothing to read or rebase for it.
    // Every mmap happens before reservation.keep(), so a failure still releases the region.
    bool fromRebased[kDyldSplitMaxMappings] = {};
    uint32_t rebasedCount = 0;
    uint32_t slidIndex = 0;
    for (uint32_t i = 0; i != mappingCount; ++i) {
        const dyld_cache_mapping_and_slide_info& info = mappings[i].info;
        void* address = (void*)(uintptr_t)info.address;
        if ( (sSplitPrerebasedFd >= 0) && (info.slideInfoFileSize != 0) ) {
            const char* step = "mmap";
            int failedErrno = 0;
            if ( ::mmap(address, (size_t)info.size, PROT_READ, MAP_FIXED | MAP_PRIVATE, sSplitPrerebasedFd,
                        (off_t)sSplitExisting.extents[slidIndex].offset) != address ) {
                failedErrno = errno;
            }
            else if ( ::mprotect(address, (size_t)info.size, splitMmapProtection(info.initProt)) != 0 ) {
                step = "mprotect";
                failedErrno = errno;
            }
            ++slidIndex;
            if ( failedErrno == 0 ) {
                fromRebased[i] = true;
                ++rebasedCount;
                continue;
            }
            dyld::log("dyld: prerebased split cache '%s': %s of the mapping at 0x%llx failed (errno %d), rebasing this mapping eagerly\n",
                      sSplitLiveName, step, (unsigned long long)info.address, failedErrno);
        }
        if ( ::mmap(address, (size_t)info.size, PROT_READ, MAP_FIXED | MAP_PRIVATE,
                    files.fds[mappings[i].file], (off_t)info.fileOffset) != address ) {
            results->errorMessage = "could not mmap() part of split dyld cache";
            return false;
        }
    }
    if ( sSplitPrerebasedFd >= 0 ) {
        ::close(sSplitPrerebasedFd);
        sSplitPrerebasedFd = -1;
    }

    for (uint32_t i = 0; i != mappingCount; ++i) {
        const dyld_cache_mapping_and_slide_info& info = mappings[i].info;
        if ( (info.slideInfoFileSize == 0) || fromRebased[i] )
            continue;
        uint8_t* slideInfo = (uint8_t*)::malloc((size_t)info.slideInfoFileSize);
        if ( (slideInfo == nullptr) || !splitPreadAll(files.fds[mappings[i].file], info.slideInfoFileOffset, slideInfo, (size_t)info.slideInfoFileSize) ) {
            ::free(slideInfo);
            results->errorMessage = "split cache slide info unreadable";
            return false;
        }
        // The file mapping is private, so writing to it copies pages on demand and never touches the file.
        void* content = (void*)(uintptr_t)info.address;
        if ( ::mprotect(content, (size_t)info.size, PROT_READ | PROT_WRITE) != 0 )
            error = "could not make split cache data writable for rebasing";
        else if ( authMode == kSplitCacheAuthSign ) {
            // Keep verified in a non-escaped local so slot writes inside the loop cannot alias it.
            bool verified = pointerSigner.verified;
            auto signAuth = [&pointerSigner, &verified](uint64_t target, void* location, bool addrDiv, uint16_t diversity, uint8_t key, uint64_t* result) -> const char* {
                if ( __builtin_expect(!verified, 0) ) {
                    if ( const char* err = splitVerifyPointerAuth(&pointerSigner) )
                        return err;
                    verified = true;
                }
                *result = MachOLoaded::ChainedFixupPointerOnDisk::Arm64e::signPointer(target, location, addrDiv, diversity, key);
                return nullptr;
            };
            error = dyld_split_rebase_v5_with_signer<true>((uint8_t*)content, info.size, regionStart, regionSize, slideInfo, info.slideInfoFileSize, signAuth, &stats->rebase);
        }
        else {
            error = dyld_split_rebase_v5((uint8_t*)content, info.size, regionStart, regionSize, slideInfo, info.slideInfoFileSize, nullptr, &stats->rebase);
        }
        ::free(slideInfo);
        if ( error != nullptr ) {
            results->errorMessage = error;
            return false;
        }
    }

    // After the whole rebase and before any mapping is made read-only. The writer's failures are logged and not fatal: this
    // process keeps its own eager result either way.
    if ( generate )
        splitWritePrerebased(rebased->dir, sSplitLiveName, sSplitLive);

    for (uint32_t i = 0; i != mappingCount; ++i) {
        if ( fromRebased[i] )
            continue;
        if ( ::mprotect((void*)(uintptr_t)mappings[i].info.address, (size_t)mappings[i].info.size,
                        splitMmapProtection(mappings[i].info.initProt)) != 0 ) {
            results->errorMessage = "could not apply split cache mapping protections";
            return false;
        }
    }

    if ( verbose && (rebasedCount != 0) )
        dyld::log("dyld: prerebased split cache '%s' mapped (%u mappings)\n", sSplitLiveName, rebasedCount);
    stats->files = files.count;
    stats->mappings = mappingCount;
    results->loadAddress = (const DyldSharedCache*)(uintptr_t)regionStart;
    strlcpy(results->path, mainCachePath, sizeof(results->path));
    if ( verbose ) {
        // The path names the host's store; the log carries the file name only.
        const char* fileName = strrchr(results->path, '/');
        dyld::log("mapped split dyld cache private to process (%s): %u mappings in %u files, %llu plain pointers rebased, %llu authenticated pointers signed, %llu authenticated pointers left in on-disk form\n",
                  (fileName != nullptr) ? fileName + 1 : results->path, mappingCount, files.count, (unsigned long long)stats->rebase.plainRebased,
                  (unsigned long long)stats->rebase.authSigned, (unsigned long long)stats->rebase.authLeftAlone);
    }
    reservation.keep();
    return true;
}
#endif // DARLING


#if defined(DARLING)
static_assert(kDyldSelectCpuTypeArm64 == CPU_TYPE_ARM64, "dyld_cache_select.h CPU type");
static_assert(kDyldSelectCpuSubtypeMask == CPU_SUBTYPE_MASK, "dyld_cache_select.h subtype mask");
static_assert(kDyldSelectSubtypeArm64All == CPU_SUBTYPE_ARM64_ALL, "dyld_cache_select.h subtype");
static_assert(kDyldSelectSubtypeArm64V8 == CPU_SUBTYPE_ARM64_V8, "dyld_cache_select.h subtype");
static_assert(kDyldSelectSubtypeArm64E == CPU_SUBTYPE_ARM64E, "dyld_cache_select.h subtype");

// Only a file that is certainly missing from a directory that exists counts as missing: a directory that cannot be read
// is a mistake in the setup, and a file that cannot be looked at is for the mapper to report.
static bool splitCacheFileMayExist(const char* dir, const char* path)
{
    struct stat statBuf;
    if ( dyld3::stat(dir, &statBuf) != 0 )
        return true;
    return (dyld3::stat(path, &statBuf) == 0) || (errno != ENOENT);
}

const char* splitCacheMainFile(const char* dir, uint32_t cputype, uint32_t cpusubtype, char* path, size_t pathSize,
                               dyld_select_file_result* result)
{
    const char* names[2];
    const unsigned count = dyld_select_arch_names(cputype, cpusubtype, names);
    *result = (count == 0) ? kDyldSelectNoCacheForArch : kDyldSelectNoFile;
    for (unsigned i = 0; i != count; ++i) {
        if ( const char* error = dyld_select_main_file_path(dir, names[i], path, pathSize) )
            return error;
        if ( splitCacheFileMayExist(dir, path) ) {
            *result = kDyldSelectFile;
            break;
        }
    }
    return nullptr;
}
#endif // DARLING split cache file selection


bool loadDyldCache(const SharedCacheOptions& options, SharedCacheLoadInfo* results)
{
    results->loadAddress        = 0;
    results->slide              = 0;
    results->errorMessage       = nullptr;

#if TARGET_OS_SIMULATOR
    // simulator only supports mmap()ing cache privately into process
    return mapCachePrivate(options, results);
#else
    if ( options.forcePrivate ) {
        // mmap cache into this process only
        return mapCachePrivate(options, results);
    }
    else {
        // fast path: when cache is already mapped into shared region
        bool hasError = false;
        if ( reuseExistingCache(options, results) ) {
            hasError = (results->errorMessage != nullptr);
        } else {
            // slow path: this is first process to load cache
            hasError = mapCacheSystemWide(options, results);
        }
        return hasError;
    }
#endif
}


bool findInSharedCacheImage(const SharedCacheLoadInfo& loadInfo, const char* dylibPathToFind, SharedCacheFindDylibResults* results)
{
    results->cacheImageIndex = kNoCacheImageIndex;
    if ( loadInfo.loadAddress == nullptr )
        return false;

    if ( (loadInfo.loadAddress->header.formatVersion != dyld3::closure::kFormatVersion)
      || (loadInfo.loadAddress->header.dylibsImageArrayAddr == 0)
      || loadInfo.loadAddress->isSplitCache() ) {
        // support for older cache with a different Image* format, and for split caches, which have no closures
#if TARGET_OS_IPHONE
        uint64_t hash = 0;
        for (const char* s=dylibPathToFind; *s != '\0'; ++s)
                hash += hash*4 + *s;
#endif
        uint32_t imagesCount;
        const dyld_cache_image_info* const start = loadInfo.loadAddress->imageTable(imagesCount);
        const dyld_cache_image_info* const end = &start[imagesCount];
        // The path trie can outlive the dyld3 ImageArray format. Use recorded
        // aliases (including framework Current paths), not guessed versions.
        if ( loadInfo.loadAddress->header.mappingCount > 0
          && loadInfo.loadAddress->header.mappingOffset >= 0x118
          && loadInfo.loadAddress->header.mappingOffset <= 0x1000
          && loadInfo.loadAddress->header.dylibsTrieAddr != 0
          && loadInfo.loadAddress->header.dylibsTrieSize != 0 ) {
            const dyld_cache_mapping_info* mappings = (const dyld_cache_mapping_info*)((const char*)loadInfo.loadAddress + loadInfo.loadAddress->header.mappingOffset);
            if ( mappings[0].fileOffset == 0 ) {
                uint32_t aliasIndex = 0;
                if ( loadInfo.loadAddress->hasImagePath(dylibPathToFind, aliasIndex)
                  && aliasIndex < imagesCount ) {
                    const dyld_cache_image_info* p = &start[aliasIndex];
                    results->mhInCache = (const mach_header*)(p->address + loadInfo.slide);
                    results->pathInCache = (const char*)loadInfo.loadAddress + p->pathFileOffset;
                    results->slideInCache = loadInfo.slide;
                    results->image = nullptr;
                    results->cacheImageIndex = aliasIndex;
                    return true;
                }
                return false;
            }
        }
        for (const dyld_cache_image_info* p = start; p != end; ++p) {
#if TARGET_OS_IPHONE
            // on iOS, inode is used to hold hash of path
            if ( (p->modTime == 0) && (p->inode != hash) )
                continue;
#endif
            const char* aPath = (char*)loadInfo.loadAddress + p->pathFileOffset;
            if ( strcmp(aPath, dylibPathToFind) == 0 ) {
                results->mhInCache    = (const mach_header*)(p->address+loadInfo.slide);
                results->pathInCache  = aPath;
                results->slideInCache = loadInfo.slide;
                results->image        = nullptr;
                results->cacheImageIndex = (uint32_t)(p - start);
                return true;
            }
        }
        return false;
    }

    const dyld3::closure::ImageArray* images = loadInfo.loadAddress->cachedDylibsImageArray();
    results->image = nullptr;
    uint32_t imageIndex;
    if ( loadInfo.loadAddress->hasImagePath(dylibPathToFind, imageIndex) ) {
        results->image = images->imageForNum(imageIndex+1);
    }

    if ( results->image == nullptr )
        return false;

    results->mhInCache    = (const mach_header*)((uintptr_t)loadInfo.loadAddress + results->image->cacheOffset());
    results->pathInCache  = results->image->path();
    results->slideInCache = loadInfo.slide;
    results->cacheImageIndex = imageIndex;
    return true;
}


bool pathIsInSharedCacheImage(const SharedCacheLoadInfo& loadInfo, const char* dylibPathToFind)
{
    if ( (loadInfo.loadAddress == nullptr) )
        return false;

    uint32_t imageIndex;
    return loadInfo.loadAddress->hasImagePath(dylibPathToFind, imageIndex);
}

void deallocateExistingSharedCache()
{
#if TARGET_OS_SIMULATOR
    // dyld deallocated macOS shared cache before jumping into dyld_sim
#else
    // <rdar://problem/50773474> remove the shared region sub-map
    uint64_t existingCacheAddress = 0;
    if ( __shared_region_check_np(&existingCacheAddress) == 0 ) {
        ::mmap((void*)((long)SHARED_REGION_BASE), SHARED_REGION_SIZE, PROT_NONE, MAP_FIXED | MAP_PRIVATE| MAP_ANON, 0, 0);
    }
#endif

}

} // namespace dyld3
