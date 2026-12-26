// What dyld needs from the process it runs in and does not get from the static libraries it links.
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <mach/mach.h>
#include <System/sys/codesign.h>
#include <libamfi.h>
#include <darling/emulation/linux_premigration/ext/for-sysconfig.h>

#include "die.h"

// The libc and libsystem_kernel code in dyld allocates rarely (dyld itself uses lsl::Allocator), so every
// allocation is its own mapping: thread safe without a lock, and free() returns the memory.
#define HEADER 16

void* malloc(size_t size)
{
	vm_address_t address = 0;
	size_t total;
	if (__builtin_add_overflow(size, (size_t)HEADER, &total) ||
		vm_allocate(mach_task_self(), &address, total, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
		errno = ENOMEM;
		return NULL;
	}
	*(size_t*)address = size;
	return (void*)(address + HEADER);
}

void free(void* pointer)
{
	if (pointer == NULL)
		return;
	vm_address_t address = (vm_address_t)pointer - HEADER;
	vm_deallocate(mach_task_self(), address, *(size_t*)address + HEADER);
}

void* calloc(size_t count, size_t size)
{
	size_t total;
	if (__builtin_mul_overflow(count, size, &total)) {
		errno = ENOMEM;
		return NULL;
	}
	// fresh mappings are zero filled
	return malloc(total);
}

void* realloc(void* pointer, size_t size)
{
	void* result = malloc(size);
	if (result != NULL && pointer != NULL) {
		size_t old = *(size_t*)((char*)pointer - HEADER);
		memcpy(result, pointer, old < size ? old : size);
		free(pointer);
	}
	return result;
}

// The answer of dyld 852.2 (src/dyld2.cpp) for the default code signing configuration. Its answers under the
// "enforce" policy and with image sealing need signature checks and sealing that dyld4 does not have yet.
int amfi_check_dyld_policy_self(uint64_t input_flags, uint64_t* output_flags)
{
	dserver_system_config_t config;
	if (__darling_get_system_config(&config) == 0 &&
		(config.code_signing_policy == dserver_code_signing_policy_enforce || config.seal_images))
		darling_dyld4_die("the enforce code signing policy and image sealing");

	// a program with a __RESTRICT section or a set-ID bit
	if (input_flags & AMFI_DYLD_INPUT_PROC_HAS_RESTRICT_SEG) {
		*output_flags = AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING | AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS;
		// library validation lets it use @ paths
		uint32_t flags = 0;
		if (csops(0, CS_OPS_STATUS, &flags, sizeof(flags)) == 0 && (flags & CS_REQUIRE_LV))
			*output_flags |= AMFI_DYLD_OUTPUT_ALLOW_AT_PATH;
		return 0;
	}
	*output_flags = AMFI_DYLD_OUTPUT_ALLOW_AT_PATH |
		AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS |
		AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE |
		AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS |
		AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS |
		AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION |
		AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING |
		AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS;
	return 0;
}

// Referenced by code that dyld links, on paths it is not expected to take. Reaching one is a bug to fix,
// so none of them returns.
#define UNREACHABLE(name) \
	void name(void) { darling_dyld4_die(#name); }

// libc localtime, reachable only through calls that ask for the local time zone
UNREACHABLE(notify_register_check)
UNREACHABLE(notify_monitor_file)
UNREACHABLE(notify_check)
UNREACHABLE(notify_cancel)
UNREACHABLE(pthread_key_init_np)
// libc's assertion failure report
UNREACHABLE(dlsym)
UNREACHABLE(dladdr)
// only used by a dyld that moved into the shared cache (dyldMain.cpp)
UNREACHABLE(proc_set_dyld_all_image_info)

// Page-in linking is a kernel service that Darling does not have. Both callers (Loader.cpp,
// SharedCacheRuntime.cpp) then apply the fixups in process.
int __map_with_linking_np(void)
{
	errno = ENOTSUP;
	return -1;
}
