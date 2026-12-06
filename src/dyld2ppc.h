/*
 * Copyright (C) 2026 Lubos Dolezel
 *
 * The 32-bit PowerPC dyld is dyld2 alone (no dyld3 closures, no shared cache), built by GCC, which has no
 * blocks and so cannot compile dyld3. This declares the few dyld3 helpers that dyld2 uses, which
 * dyld2ppc.cpp provides for the ppc slice.
 */
#ifndef __DYLD2_PPC_H__
#define __DYLD2_PPC_H__

#if __ppc__

#include <sys/stat.h>
#include <mach-o/loader.h>
#include <uuid/uuid.h>

namespace dyld3 {

// whether this is an Apple internal installation (dyld3's Loading.h)
bool internalInstall() __attribute__((visibility("hidden")));

// stat() and open() retried on EAGAIN and EINTR, as dyld3's wrappers (MachOFile.h)
int stat(const char* path, struct stat* buf) __attribute__((visibility("hidden")));
int open(const char* path, int flag, int other) __attribute__((visibility("hidden")));

}

namespace dyld {

// the UUID of the image whose header is mh (its LC_UUID), as dyld3's MachOFile::getUuid(); false and zeros if it has none
bool machHeaderUUID(const struct mach_header* mh, uuid_t uuid) __attribute__((visibility("hidden")));

}

#endif // __ppc__

#endif // __DYLD2_PPC_H__
