/*
 * Copyright (C) 2026 Lubos Dolezel
 *
 * The dyld3 helpers that the 32-bit PowerPC dyld (dyld2 alone) uses; see dyld2ppc.h.
 */
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <System/sys/csr.h>

#include "dyld2ppc.h"

extern "C" int stat_with_subsystem(const char* path, struct stat* buf);
extern "C" int open_with_subsystem(const char* path, int flag);

// Whether __DATA_CONST of the shared cache is kept read-only; there is no shared cache here
bool gEnableSharedCacheDataConst = false;

namespace dyld3 {

bool internalInstall()
{
	return ( csr_check(CSR_ALLOW_APPLE_INTERNAL) == 0 );
}

int stat(const char* path, struct stat* buf)
{
	int result;
	do {
		result = ::stat_with_subsystem(path, buf);
	} while ( (result == -1) && ((errno == EAGAIN) || (errno == EINTR)) );
	return result;
}

int open(const char* path, int flag, int other)
{
	int result;
	do {
		if ( flag & O_CREAT )
			result = ::open(path, flag, other);
		else
			result = ::open_with_subsystem(path, flag);
	} while ( (result == -1) && ((errno == EAGAIN) || (errno == EINTR)) );
	return result;
}

}

namespace dyld {

bool machHeaderUUID(const struct mach_header* mh, uuid_t uuid)
{
	const struct load_command* cmd = (const struct load_command*)((const char*)mh + sizeof(struct mach_header));
	for (uint32_t i = 0; i < mh->ncmds; ++i) {
		if ( cmd->cmd == LC_UUID ) {
			memcpy(uuid, ((const struct uuid_command*)cmd)->uuid, sizeof(uuid_t));
			return true;
		}
		cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
	}
	memset(uuid, 0, sizeof(uuid_t));
	return false;
}

}
