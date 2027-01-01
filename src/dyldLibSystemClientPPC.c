/*
 * Copyright (C) 2026 Lubos Dolezel
 *
 * The client side of the dyld API in the ppc slice of libdyld: dlopen, dlsym and the _dyld_* image functions find the
 * implementations in the dyld executable through _dyld_func_lookup() (dyldLibSystemGlue.c), by the names that
 * dyldAPIs.cpp registers, as libSystem did before the dyld API moved into dyld3 (and still does on the architectures
 * of dyld2).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/dyld_priv.h>
#include <string.h>
#include <uuid/uuid.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <malloc/malloc.h>
#include <mach/mach.h>

#include "dyldLibSystemInterface.h"

extern int __cxa_atexit(void (*func)(void *), void *arg, void *dso);
extern void __cxa_finalize(const void *dso);
extern void __cxa_finalize_ranges(const struct __cxa_range_t ranges[], int count);

extern int _dyld_func_lookup(const char *dyld_func_name, void **address);

// the function registered under name, or NULL when no dyld has registered it
static void *dyld_function(const char *name, void **cache)
{
	if (*cache == NULL) {
		void *address = NULL;
		if (_dyld_func_lookup(name, &address) && address != NULL) {
			*cache = address;
		}
	}
	return *cache;
}

#define DYLD_FUNCTION(result, arguments, name) \
	static void *fn_cache; \
	result (*fn)arguments = (result (*)arguments)dyld_function(name, &fn_cache)

static const char *no_dyld_message = "dyld is not available";

void *dlopen(const char *path, int mode)
{
	DYLD_FUNCTION(void *, (const char *, int), "__dyld_dlopen");
	return fn ? fn(path, mode) : NULL;
}

int dlclose(void *handle)
{
	DYLD_FUNCTION(int, (void *), "__dyld_dlclose");
	return fn ? fn(handle) : -1;
}

void *dlsym(void *handle, const char *symbol)
{
	DYLD_FUNCTION(void *, (void *, const char *), "__dyld_dlsym");
	return fn ? fn(handle, symbol) : NULL;
}

char *dlerror(void)
{
	DYLD_FUNCTION(char *, (void), "__dyld_dlerror");
	return fn ? fn() : (char *)no_dyld_message;
}

int dladdr(const void *addr, Dl_info *info)
{
	DYLD_FUNCTION(int, (const void *, Dl_info *), "__dyld_dladdr");
	return fn ? fn(addr, info) : 0;
}

bool dlopen_preflight(const char *path)
{
	DYLD_FUNCTION(bool, (const char *), "__dyld_dlopen_preflight");
	return fn ? fn(path) : false;
}

uint32_t _dyld_image_count(void)
{
	DYLD_FUNCTION(uint32_t, (void), "__dyld_image_count");
	return fn ? fn() : 0;
}

const struct mach_header *_dyld_get_image_header(uint32_t image_index)
{
	DYLD_FUNCTION(const struct mach_header *, (uint32_t), "__dyld_get_image_header");
	return fn ? fn(image_index) : NULL;
}

intptr_t _dyld_get_image_vmaddr_slide(uint32_t image_index)
{
	DYLD_FUNCTION(intptr_t, (uint32_t), "__dyld_get_image_vmaddr_slide");
	return fn ? fn(image_index) : 0;
}

intptr_t _dyld_get_image_slide(const struct mach_header *mh)
{
	DYLD_FUNCTION(intptr_t, (const struct mach_header *), "__dyld_get_image_slide");
	return fn ? fn(mh) : 0;
}

const char *_dyld_get_image_name(uint32_t image_index)
{
	DYLD_FUNCTION(const char *, (uint32_t), "__dyld_get_image_name");
	return fn ? fn(image_index) : NULL;
}

int _NSGetExecutablePath(char *buf, uint32_t *bufsize)
{
	DYLD_FUNCTION(int, (char *, uint32_t *), "__dyld__NSGetExecutablePath");
	return fn ? fn(buf, bufsize) : -1;
}

const char *dyld_image_path_containing_address(const void *addr)
{
	DYLD_FUNCTION(const char *, (const void *), "__dyld_image_path_containing_address");
	return fn ? fn(addr) : NULL;
}

const char *_dyld_image_path_containing_address(const void *addr)
{
	return dyld_image_path_containing_address(addr);
}

bool dyld_process_is_restricted(void)
{
	DYLD_FUNCTION(bool, (void), "__dyld_process_is_restricted");
	return fn ? fn() : false;
}

void _dyld_register_func_for_add_image(void (*func)(const struct mach_header *mh, intptr_t vmaddr_slide))
{
	DYLD_FUNCTION(void, (void (*)(const struct mach_header *, intptr_t)), "__dyld_register_func_for_add_image");
	if (fn) fn(func);
}

void _dyld_register_func_for_remove_image(void (*func)(const struct mach_header *mh, intptr_t vmaddr_slide))
{
	DYLD_FUNCTION(void, (void (*)(const struct mach_header *, intptr_t)), "__dyld_register_func_for_remove_image");
	if (fn) fn(func);
}

/*
 * The NSModule and NSObjectFileImage interfaces and the other <mach-o/dyld.h> and <mach-o/dyld_priv.h> entries of dyld2:
 * each one forwards to the function the dyld executable registers under the same name, or fails the way the
 * interface reports a failure when there is no dyld.
 */
#define DYLD_API(result, name, params, call, table, failure) \
	result name params \
	{ \
		DYLD_FUNCTION(result, params, table); \
		return fn ? fn call : (failure); \
	}

#define DYLD_API_VOID(name, params, call, table) \
	void name params \
	{ \
		DYLD_FUNCTION(void, params, table); \
		if (fn) fn call; \
	}

DYLD_API(NSObjectFileImageReturnCode, NSCreateObjectFileImageFromFile, (const char *path, NSObjectFileImage *image), (path, image), "__dyld_NSCreateObjectFileImageFromFile", NSObjectFileImageFailure)
DYLD_API(NSObjectFileImageReturnCode, NSCreateObjectFileImageFromMemory, (const void *address, size_t size, NSObjectFileImage *image), (address, size, image), "__dyld_NSCreateObjectFileImageFromMemory", NSObjectFileImageFailure)
DYLD_API(bool, NSDestroyObjectFileImage, (NSObjectFileImage image), (image), "__dyld_NSDestroyObjectFileImage", false)
DYLD_API(uint32_t, NSSymbolDefinitionCountInObjectFileImage, (NSObjectFileImage image), (image), "__dyld_NSSymbolDefinitionCountInObjectFileImage", 0)
DYLD_API(const char *, NSSymbolDefinitionNameInObjectFileImage, (NSObjectFileImage image, uint32_t ordinal), (image, ordinal), "__dyld_NSSymbolDefinitionNameInObjectFileImage", NULL)
DYLD_API(uint32_t, NSSymbolReferenceCountInObjectFileImage, (NSObjectFileImage image), (image), "__dyld_NSSymbolReferenceCountInObjectFileImage", 0)
DYLD_API(const char *, NSSymbolReferenceNameInObjectFileImage, (NSObjectFileImage image, uint32_t ordinal, bool *tentative), (image, ordinal, tentative), "__dyld_NSSymbolReferenceNameInObjectFileImage", NULL)
DYLD_API(bool, NSIsSymbolDefinedInObjectFileImage, (NSObjectFileImage image, const char *name), (image, name), "__dyld_NSIsSymbolDefinedInObjectFileImage", false)
DYLD_API(void *, NSGetSectionDataInObjectFileImage, (NSObjectFileImage image, const char *segment, const char *section, size_t *size), (image, segment, section, size), "__dyld_NSGetSectionDataInObjectFileImage", NULL)
DYLD_API(const char *, NSNameOfModule, (NSModule module), (module), "__dyld_NSNameOfModule", NULL)
DYLD_API(const char *, NSLibraryNameForModule, (NSModule module), (module), "__dyld_NSLibraryNameForModule", NULL)
DYLD_API(NSModule, NSLinkModule, (NSObjectFileImage image, const char *name, uint32_t options), (image, name, options), "__dyld_NSLinkModule", NULL)
DYLD_API(bool, NSUnLinkModule, (NSModule module, uint32_t options), (module, options), "__dyld_unlink_module", false)
DYLD_API(bool, NSIsSymbolNameDefined, (const char *name), (name), "__dyld_NSIsSymbolNameDefined", false)
DYLD_API(bool, NSIsSymbolNameDefinedWithHint, (const char *name, const char *hint), (name, hint), "__dyld_NSIsSymbolNameDefinedWithHint", false)
DYLD_API(bool, NSIsSymbolNameDefinedInImage, (const struct mach_header *image, const char *name), (image, name), "__dyld_NSIsSymbolNameDefinedInImage", false)
DYLD_API(NSSymbol, NSLookupAndBindSymbol, (const char *name), (name), "__dyld_NSLookupAndBindSymbol", NULL)
DYLD_API(NSSymbol, NSLookupAndBindSymbolWithHint, (const char *name, const char *hint), (name, hint), "__dyld_NSLookupAndBindSymbolWithHint", NULL)
DYLD_API(NSSymbol, NSLookupSymbolInModule, (NSModule module, const char *name), (module, name), "__dyld_NSLookupSymbolInModule", NULL)
DYLD_API(NSSymbol, NSLookupSymbolInImage, (const struct mach_header *image, const char *name, uint32_t options), (image, name, options), "__dyld_NSLookupSymbolInImage", NULL)
DYLD_API(const char *, NSNameOfSymbol, (NSSymbol symbol), (symbol), "__dyld_NSNameOfSymbol", NULL)
DYLD_API(void *, NSAddressOfSymbol, (NSSymbol symbol), (symbol), "__dyld_NSAddressOfSymbol", NULL)
DYLD_API(NSModule, NSModuleForSymbol, (NSSymbol symbol), (symbol), "__dyld_NSModuleForSymbol", NULL)
DYLD_API_VOID(NSLinkEditError, (NSLinkEditErrors *c, int *errorNumber, const char **fileName, const char **errorString), (c, errorNumber, fileName, errorString), "__dyld_link_edit_error")
DYLD_API(bool, NSAddLibrary, (const char *path), (path), "__dyld_NSAddLibrary", false)
DYLD_API(bool, NSAddLibraryWithSearching, (const char *path), (path), "__dyld_NSAddLibraryWithSearching", false)
DYLD_API(const struct mach_header *, NSAddImage, (const char *name, uint32_t options), (name, options), "__dyld_NSAddImage", NULL)
DYLD_API(bool, _dyld_launched_prebound, (void), (), "__dyld_launched_prebound", false)
DYLD_API(bool, _dyld_all_twolevel_modules_prebound, (void), (), "__dyld_all_twolevel_modules_prebound", false)
DYLD_API(bool, _dyld_bind_fully_image_containing_address, (const void *address), (address), "__dyld_bind_fully_image_containing_address", false)
DYLD_API(bool, _dyld_image_containing_address, (const void *address), (address), "__dyld_image_containing_address", false)
DYLD_API_VOID(_dyld_lookup_and_bind, (const char *name, void **address, NSModule *module), (name, address, module), "__dyld_lookup_and_bind")
DYLD_API_VOID(_dyld_lookup_and_bind_with_hint, (const char *name, const char *hint, void **address, NSModule *module), (name, hint, address, module), "__dyld_lookup_and_bind_with_hint")
DYLD_API_VOID(_dyld_lookup_and_bind_fully, (const char *name, void **address, NSModule *module), (name, address, module), "__dyld_lookup_and_bind_fully")
DYLD_API(const struct mach_header *, _dyld_get_image_header_containing_address, (const void *address), (address), "__dyld_get_image_header_containing_address", NULL)
DYLD_API(const struct mach_header *, dyld_image_header_containing_address, (const void *address), (address), "__dyld_get_image_header_containing_address", NULL)
DYLD_API(bool, _dyld_is_memory_immutable, (const void *address, size_t length), (address, length), "__dyld_is_memory_immutable", false)
DYLD_API(bool, _dyld_find_unwind_sections, (void *address, struct dyld_unwind_sections *info), (address, info), "__dyld_find_unwind_sections", false)
DYLD_API_VOID(_dyld_images_for_addresses, (unsigned count, const void *addresses[], struct dyld_image_uuid_offset infos[]), (count, addresses, infos), "__dyld_images_for_addresses")

void _dyld_objc_notify_register(_dyld_objc_notify_mapped mapped, _dyld_objc_notify_unmapped unmapped, _dyld_objc_notify_init init)
{
	DYLD_FUNCTION(void, (_dyld_objc_notify_mapped, _dyld_objc_notify_unmapped, _dyld_objc_notify_init), "__dyld_objc_notify_register");
	if (fn) fn(mapped, unmapped, init);
}

// dyld is always there for a program of this slice (the interface is deprecated and always true)
bool _dyld_present(void)
{
	return true;
}

/*
 * What is recorded in the load commands of an image: the identity of the libraries a program is linked against, the SDK
 * it was built for and its UUID. These need no help from dyld.
 */
static const struct load_command *first_command(const struct mach_header *mh)
{
	return mh != NULL && mh->magic == MH_MAGIC ? (const struct load_command *)(mh + 1) : NULL;
}

static const struct load_command *next_command(const struct mach_header *mh, const struct load_command *lc, uint32_t *index)
{
	if (++*index >= mh->ncmds || lc->cmdsize == 0) {
		return NULL;
	}
	return (const struct load_command *)((const char *)lc + lc->cmdsize);
}

// A library is named by the name of its file, without the "lib" prefix, the version suffix and the extension.
static int library_matches(const char *installName, const char *libraryName)
{
	const char *base = strrchr(installName, '/');
	size_t length = strlen(libraryName);

	base = base ? base + 1 : installName;
	if (strncmp(base, "lib", 3) == 0 && strncmp(base + 3, libraryName, length) == 0) {
		base += 3;
	}
	return strncmp(base, libraryName, length) == 0 && (base[length] == '\0' || base[length] == '.' || base[length] == '-');
}

int32_t NSVersionOfRunTimeLibrary(const char *libraryName)
{
	uint32_t count = _dyld_image_count();

	for (uint32_t i = 0; i < count; i++) {
		const struct mach_header *mh = _dyld_get_image_header(i);
		uint32_t index = 0;

		for (const struct load_command *lc = first_command(mh); lc != NULL; lc = next_command(mh, lc, &index)) {
			if (lc->cmd == LC_ID_DYLIB) {
				const struct dylib_command *dc = (const struct dylib_command *)lc;
				if (library_matches((const char *)dc + dc->dylib.name.offset, libraryName)) {
					return (int32_t)dc->dylib.current_version;
				}
				break;
			}
		}
	}
	return -1;
}

int32_t NSVersionOfLinkTimeLibrary(const char *libraryName)
{
	const struct mach_header *mh = _dyld_get_image_header(0);
	uint32_t index = 0;

	for (const struct load_command *lc = first_command(mh); lc != NULL; lc = next_command(mh, lc, &index)) {
		if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB || lc->cmd == LC_REEXPORT_DYLIB || lc->cmd == LC_LOAD_UPWARD_DYLIB) {
			const struct dylib_command *dc = (const struct dylib_command *)lc;
			if (library_matches((const char *)dc + dc->dylib.name.offset, libraryName)) {
				return (int32_t)dc->dylib.current_version;
			}
		}
	}
	return -1;
}

bool _dyld_get_image_uuid(const struct mach_header *mh, uuid_t uuid)
{
	uint32_t index = 0;

	for (const struct load_command *lc = first_command(mh); lc != NULL; lc = next_command(mh, lc, &index)) {
		if (lc->cmd == LC_UUID) {
			memcpy(uuid, ((const struct uuid_command *)lc)->uuid, sizeof(uuid_t));
			return true;
		}
	}
	return false;
}

dyld_platform_t dyld_get_active_platform(void)
{
	return PLATFORM_MACOS;
}

/*
 * The SDK an image was built with is recorded in its LC_VERSION_MIN_MACOSX command. An image built by a linker that
 * does not write one (the tools of Mac OS X 10.4 and earlier) predates every SDK version a caller can ask about,
 * so it is taken to be built with the 10.4 SDK.
 */
static uint32_t sdk_version(const struct mach_header *mh)
{
	uint32_t index = 0;

	for (const struct load_command *lc = first_command(mh); lc != NULL; lc = next_command(mh, lc, &index)) {
		if (lc->cmd == LC_VERSION_MIN_MACOSX) {
			uint32_t sdk = ((const struct version_min_command *)lc)->sdk;
			return sdk != 0 ? sdk : ((const struct version_min_command *)lc)->version;
		}
	}
	return 0x000A0400;
}

bool dyld_sdk_at_least(const struct mach_header *mh, dyld_build_version_t version)
{
	return version.platform == PLATFORM_MACOS && sdk_version(mh) >= version.version;
}

bool dyld_program_sdk_at_least(dyld_build_version_t version)
{
	return dyld_sdk_at_least(_dyld_get_image_header(0), version);
}

uint32_t dyld_get_program_sdk_version(void)
{
	return sdk_version(_dyld_get_image_header(0));
}

/*
 * The minimum OS version an image records in its LC_VERSION_MIN_MACOSX command. An image without one (built by the
 * tools of Mac OS X 10.4 and earlier) is taken to need 10.4, as sdk_version() takes it to be built with the 10.4 SDK.
 */
static uint32_t min_os_version(const struct mach_header *mh)
{
	uint32_t index = 0;

	for (const struct load_command *lc = first_command(mh); lc != NULL; lc = next_command(mh, lc, &index)) {
		if (lc->cmd == LC_VERSION_MIN_MACOSX) {
			return ((const struct version_min_command *)lc)->version;
		}
	}
	return 0x000A0400;
}

uint32_t dyld_get_program_min_os_version(void)
{
	return min_os_version(_dyld_get_image_header(0));
}

static uint64_t version_token(uint32_t version)
{
	union { dyld_build_version_t build; uint64_t token; } u = { .build = { PLATFORM_MACOS, version } };
	return u.token;
}

uint64_t dyld_get_program_sdk_version_token(void)
{
	return version_token(dyld_get_program_sdk_version());
}

uint64_t dyld_get_program_minos_version_token(void)
{
	return version_token(dyld_get_program_min_os_version());
}

dyld_platform_t dyld_version_token_get_platform(uint64_t token)
{
	union { uint64_t token; dyld_build_version_t build; } u = { .token = token };
	return u.build.platform;
}

bool dyld_version_token_at_least(uint64_t token, dyld_build_version_t version)
{
	union { uint64_t token; dyld_build_version_t build; } u = { .token = token };
	// an empty token is at least nothing, not even {0, 0}
	return u.build.platform != 0 && u.build.platform == version.platform && u.build.version >= version.version;
}

/* dyld2 runs on the stack of the process and does not allocate a protected stack of its own: the range is empty */
void _dyld_stack_range(const void **stackBottom, const void **stackTop)
{
	if (stackBottom != NULL) {
		*stackBottom = NULL;
	}
	if (stackTop != NULL) {
		*stackTop = NULL;
	}
}

/*
 * The helpers libSystem gives dyld (dyldLibSystemInterface.h) once it is initialized: dyld runs the initializers of other
 * images only after it has them, and takes its global lock, the dlerror() buffers, malloc and the termination routines
 * from them.
 */
static pthread_mutex_t global_dyld_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER;

static void acquire_global_dyld_lock(void)
{
	pthread_mutex_lock(&global_dyld_lock);
}

static void release_global_dyld_lock(void)
{
	pthread_mutex_unlock(&global_dyld_lock);
}

// dlerror()'s message, one per thread, freed when the thread ends
struct dlerror_buffer {
	size_t size;
	char message[];
};
static pthread_key_t dlerror_key;
static bool dlerror_key_created;

// called with the global dyld lock held, so the key is created once
static char *thread_buffer_for_dlerror(size_t size_required)
{
	if (!dlerror_key_created) {
		pthread_key_create(&dlerror_key, free);
		dlerror_key_created = true;
	}
	const size_t size = size_required < 256 ? 256 : size_required;
	struct dlerror_buffer *buffer = pthread_getspecific(dlerror_key);
	if (buffer != NULL && buffer->size < size_required) {
		free(buffer);
		buffer = NULL;
	}
	if (buffer == NULL) {
		buffer = malloc(sizeof(*buffer) + size);
		if (buffer == NULL)
			return NULL;
		buffer->size = size;
		pthread_setspecific(dlerror_key, buffer);
	}
	return buffer->message;
}

static bool has_thread_buffer_for_dlerror(void)
{
	return dlerror_key_created && pthread_getspecific(dlerror_key) != NULL;
}

// whether launchd manages the process: the ppc slice of liblaunch has no vproc interface to ask, so no (as for DriverKit)
static bool is_launchd_owned(void)
{
	return false;
}

static void no_shared_cache(void)
{
	// there is no shared cache on ppc
}

static struct LibSystemHelpers helpers = {
	.version = 13,
	.acquireGlobalDyldLock = acquire_global_dyld_lock,
	.releaseGlobalDyldLock = release_global_dyld_lock,
	.getThreadBufferFor_dlerror = thread_buffer_for_dlerror,
	.malloc = malloc,
	.free = free,
	.cxa_atexit = __cxa_atexit,
	.dyld_shared_cache_missing = no_shared_cache,
	.dyld_shared_cache_out_of_date = no_shared_cache,
	.pthread_key_create = pthread_key_create,
	.pthread_setspecific = pthread_setspecific,
	.malloc_size = malloc_size,
	.pthread_getspecific = pthread_getspecific,
	.cxa_finalize = __cxa_finalize,
	// ppc programs start with LC_UNIXTHREAD: dyld jumps to their start, which calls exit() itself
	.startGlueToCallExit = NULL,
	.hasPerThreadBufferFor_dlerror = has_thread_buffer_for_dlerror,
	.isLaunchdOwned = is_launchd_owned,
	.vm_alloc = vm_allocate,
	.mmap = mmap,
	.cxa_finalize_ranges = __cxa_finalize_ranges,
};

/*
 * The parts of libSystem's initialization and fork sequence that are libdyld's: the initializer hands dyld the helpers
 * above. The forked child tells dyld, which resets its state for the new process.
 */
void _dyld_initializer(void)
{
	static void *cache;
	void (*register_helpers)(struct LibSystemHelpers *) =
		(void (*)(struct LibSystemHelpers *))dyld_function("__dyld_register_thread_helpers", &cache);
	if (register_helpers != NULL)
		register_helpers(&helpers);
}

void _dyld_atfork_prepare(void)
{
}

void _dyld_atfork_parent(void)
{
}

void _dyld_fork_child(void)
{
	static void *cache;
	void (*fork_child)(void) = (void (*)(void))dyld_function("__dyld_fork_child", &cache);
	if (fork_child != NULL)
		fork_child();
}
