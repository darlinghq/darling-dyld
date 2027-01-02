// Dependency-free helpers that decide which split dyld shared cache file a process maps.
// Host-testable: see tests/split-cache-select.cpp.

#ifndef __DYLD_CACHE_SELECT__
#define __DYLD_CACHE_SELECT__

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#include "dyld_cache_format.h"

// Mach-O CPU identifiers, written here so that the header needs no Darwin header.
// SharedCacheRuntime.cpp static_asserts that they equal the ones in <mach/machine.h>.
static const uint32_t kDyldSelectCpuTypeArm64      = 0x0100000C;
static const uint32_t kDyldSelectCpuSubtypeMask    = 0xFF000000;
static const uint32_t kDyldSelectSubtypeArm64All   = 0;
static const uint32_t kDyldSelectSubtypeArm64V8    = 1;
static const uint32_t kDyldSelectSubtypeArm64E     = 2;

// Architecture names (dyld_shared_cache_<name>) whose main cache file a main executable with this CPU type and
// subtype can use, best first. Returns how many (at most 2); 0 when there is no split cache or no split mapper for
// it (x86_64, i386, arm64_32). Subtype flag bits are ignored.
//
// A plain arm64 main executable lists arm64e second: macOS on Apple Silicon ships only an arm64e cache and runs
// arm64 programs against it. That is recalled from macOS and seen in guest runs, not checked against Apple's code.
// An arm64e main executable never falls back to arm64.
static inline unsigned dyld_select_arch_names(uint32_t cputype, uint32_t cpusubtype, const char* names[2])
{
    if ( cputype != kDyldSelectCpuTypeArm64 )
        return 0;
    const uint32_t subtype = cpusubtype & ~kDyldSelectCpuSubtypeMask;
    if ( subtype == kDyldSelectSubtypeArm64E ) {
        names[0] = "arm64e";
        return 1;
    }
    if ( (subtype == kDyldSelectSubtypeArm64All) || (subtype == kDyldSelectSubtypeArm64V8) ) {
        names[0] = "arm64";
        names[1] = "arm64e";
        return 2;
    }
    return 0;
}

enum dyld_select_file_result {
    kDyldSelectNoCacheForArch,  // no split cache or no split mapper for this CPU: the process runs without one
    kDyldSelectNoFile,          // the directory has no main file for this CPU
    kDyldSelectFile,            // path holds the main file to map
};

// The longest directory accepted: the main file name, an architecture name and a sub-cache suffix
// (dyld_subcache_entry::fileSuffix holds at most 31 characters) must still fit in the 256 bytes of SharedCacheLoadInfo::path.
static const size_t kDyldSelectMaxDirLength = 199;

// null when dir is usable as a cache directory (absolute, no control character, short enough), else why not.
static inline const char* dyld_select_dir_error(const char* dir)
{
    if ( dir == NULL )
        return "no directory given";
    const size_t length = strnlen(dir, kDyldSelectMaxDirLength + 1);
    if ( length == 0 )
        return "the directory is empty";
    if ( dir[0] != '/' )
        return "the directory is not an absolute path";
    if ( length > kDyldSelectMaxDirLength )
        return "the directory path is too long";
    for (size_t i = 0; i != length; ++i) {
        if ( ((unsigned char)dir[i] < 0x20) || (dir[i] == 0x7f) )
            return "the directory path contains a control character";
    }
    return NULL;
}

// Writes dir, a separator unless dir ends in one, and dyld_shared_cache_<archName> into path. null on success,
// else why not: a bad dir, or a path that does not fit in pathSize bytes.
static inline const char* dyld_select_main_file_path(const char* dir, const char* archName, char* path, size_t pathSize)
{
    if ( const char* error = dyld_select_dir_error(dir) )
        return error;
    const char* const parts[] = { dir, (dir[strlen(dir) - 1] == '/') ? "" : "/", DYLD_SHARED_CACHE_BASE_NAME, archName };
    size_t used = 0;
    for (const char* part : parts) {
        const size_t length = strlen(part);
        if ( length >= pathSize - used )
            return "the cache file path is too long";
        memcpy(path + used, part, length);
        used += length;
    }
    path[used] = '\0';
    return NULL;
}

#endif // __DYLD_CACHE_SELECT__
