/* -*- mode: C++; c-basic-offset: 4; tab-width: 4 -*-
 *
 * Copyright (c) 2004-2012 Apple Inc. All rights reserved.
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

#include <stddef.h>
#include <string.h>
#include <malloc/malloc.h>
#include <sys/mman.h>
#include <execinfo.h>

#include <TargetConditionals.h>
#include <System/sys/csr.h>
#include <crt_externs.h>
#include <Availability.h>
#if !TARGET_OS_DRIVERKIT
#include <vproc_priv.h>
#endif
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <System/sys/codesign.h>
#include <libc_private.h>

#include <mach-o/dyld_images.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_priv.h>
#include <mach-o/dyld_introspection.h>
#include <mach-o/loader.h>
#include <mach/mach_init.h>
#include <mach/vm_prot.h>

#include <ptrauth.h>

#include "dyld_cache_format.h"
#include "objc-shared-cache.h"

#include "ImageLoader.h"
#include "dyldLock.h"

#include "APIs.h"
#include "AllImages.h"
#include "StartGlue.h"
#include "Tracing.h"


// Only cache images whose header advertises TLV_Thunkv2 use its packed layout.
// Disk images and older caches retain the legacy descriptor representation.
extern "C" __attribute__((visibility("hidden"))) bool tlv_image_uses_cache_v2(const struct mach_header* mh)
{
	size_t cacheSize = 0;
	const struct dyld_cache_header* cache = (const struct dyld_cache_header*)_dyld_get_shared_cache_range(&cacheSize);
	const size_t prefixSize = offsetof(struct dyld_cache_header, sharedRegionStart);
	if ( cache == NULL || cacheSize < prefixSize || cache->mappingOffset < prefixSize )
		return false;
	uintptr_t image = (uintptr_t)mh;
	uintptr_t base = (uintptr_t)cache;
	return image >= base && image - base < cacheSize && cache->newFormatTLVs;
}

// this was in dyld_priv.h but it is no longer exported
extern "C" {
    const struct dyld_all_image_infos* _dyld_get_all_image_infos() __attribute__((visibility("hidden")));
}


extern "C" int  __cxa_atexit(void (*func)(void *), void *arg, void *dso);
extern "C" void __cxa_finalize(const void *dso);
extern "C" void __cxa_finalize_ranges(const struct __cxa_range_t ranges[], int count);

//
// private interface between libSystem.dylib and dyld
//
extern "C" int _dyld_func_lookup(const char* dyld_func_name, void **address);

template<typename T>
static void dyld_func_lookup_and_resign(const char *dyld_func_name, T *__ptrauth_dyld_function_ptr* address) {
    void *funcAsVoidPtr;
    int res = _dyld_func_lookup(dyld_func_name, &funcAsVoidPtr);
    (void)res;

    // If C function pointer discriminators are type-diverse this cast will be
    // an authenticate and resign operation.
    *address = reinterpret_cast<T *>(funcAsVoidPtr);
}

#if TARGET_OS_IOS && !TARGET_OS_SIMULATOR
namespace dyld3 {
    extern int compatFuncLookup(const char* name, void** address) __API_AVAILABLE(ios(13.0));
}
extern "C" void setLookupFunc(void*);
#endif


extern void* __ptrauth_dyld_address_auth gUseDyld3;


// <rdar://problem/61161069> libdyld.dylib should use abort_with_payload() for asserts
VIS_HIDDEN
void abort_report_np(const char* format, ...)
{
    va_list list;
    const char *str;
    _SIMPLE_STRING s = _simple_salloc();
    if ( s != NULL ) {
        va_start(list, format);
        _simple_vsprintf(s, format, list);
        va_end(list);
        str = _simple_string(s);
    }
    else {
        // _simple_salloc failed, but at least format may have useful info by itself
        str = format;
    }
    if ( gUseDyld3 ) {
        dyld3::halt(str);
    }
    else {
        typedef void (*funcType)(const char* msg) __attribute__((__noreturn__));
        static funcType __ptrauth_dyld_function_ptr p = NULL;
        dyld_func_lookup_and_resign("__dyld_halt", &p);
        p(str);
    }
    // halt() doesn't return, so we can't call _simple_sfree
}

// libc uses assert()
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Winvalid-noreturn"
VIS_HIDDEN
void __assert_rtn(const char* func, const char* file, int line, const char* failedexpr)
{
    if (func == NULL) {
        abort_report_np("Assertion failed: (%s), file %s, line %d.\n", failedexpr, file, line);
    } else {
        abort_report_np("Assertion failed: (%s), function %s, file %s, line %d.\n", failedexpr, func, file, line);
    }
}
#pragma clang diagnostic pop


// deprecated APIs are still availble on Mac OS X, but not on iPhone OS
#if TARGET_OS_OSX
	#define DEPRECATED_APIS_SUPPORTED 1
#else
	#define DEPRECATED_APIS_SUPPORTED 0
#endif

/*
 * names_match() takes an install_name from an LC_LOAD_DYLIB command and a
 * libraryName (which is -lx or -framework Foo argument passed to the static
 * link editor for the same library) and determines if they match.  This depends
 * on conventional use of names including major versioning.
 */
static
bool
names_match(
const char *install_name,
const char* libraryName)
{
    const char *basename;
    unsigned long n;

	/*
	 * Conventional install names have these forms:
	 *	/System/Library/Frameworks/AppKit.framework/Versions/A/Appkit
	 *	/Local/Library/Frameworks/AppKit.framework/Appkit
	 *	/lib/libsys_s.A.dylib
	 *	/usr/lib/libsys_s.dylib
	 */
	basename = strrchr(install_name, '/');
	if(basename == NULL)
	    basename = install_name;
	else
	    basename++;

	/*
	 * By checking the base name matching the library name we take care
	 * of the -framework cases.
	 */
	if(strcmp(basename, libraryName) == 0)
	    return true;

	/*
	 * Now check the base name for "lib" if so proceed to check for the
	 * -lx case dealing with a possible .X.dylib and a .dylib extension.
	 */
	if(strncmp(basename, "lib", 3) ==0){
	    n = strlen(libraryName);
	    if(strncmp(basename+3, libraryName, n) == 0){
		if(strncmp(basename+3+n, ".dylib", 6) == 0)
		    return true;
		if(basename[3+n] == '.' &&
		   basename[3+n+1] != '\0' &&
		   strncmp(basename+3+n+2, ".dylib", 6) == 0)
		    return true;
	    }
	}
	return false;
}

#if DEPRECATED_APIS_SUPPORTED

void NSInstallLinkEditErrorHandlers(
const NSLinkEditErrorHandlers* handlers)
{
	if ( gUseDyld3 )
		return dyld3::NSInstallLinkEditErrorHandlers(handlers);

	DYLD_LOCK_THIS_BLOCK;
	typedef void (*ucallback_t)(const char* symbol_name);
 	typedef NSModule (*mcallback_t)(NSSymbol s, NSModule old, NSModule newhandler);
	typedef void (*lcallback_t)(NSLinkEditErrors c, int errorNumber,
								const char* fileName, const char* errorString);
	typedef void (*funcType)(ucallback_t undefined, mcallback_t multiple, lcallback_t linkEdit);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_install_handlers", &p);
	mcallback_t m = handlers->multiple;
	p(handlers->undefined, m, handlers->linkEdit);
}

const char* 
NSNameOfModule(
NSModule module)
{
	if ( gUseDyld3 )
		return dyld3::NSNameOfModule(module);

	DYLD_LOCK_THIS_BLOCK;
    typedef const char* (*funcType)(NSModule module);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSNameOfModule", &p);
	return(p(module));
} 

const char* 
NSLibraryNameForModule(
NSModule module)
{
	if ( gUseDyld3 )
		return dyld3::NSLibraryNameForModule(module);

	DYLD_LOCK_THIS_BLOCK;
    typedef const char*  (*funcType)(NSModule module);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSLibraryNameForModule", &p);
	return(p(module));
}

bool
NSIsSymbolNameDefined(
const char* symbolName)
{
	if ( gUseDyld3 )
		return dyld3::NSIsSymbolNameDefined(symbolName);

	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(const char* symbolName);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSIsSymbolNameDefined", &p);
	return(p(symbolName));
}

bool
NSIsSymbolNameDefinedWithHint(
const char* symbolName,
const char* libraryNameHint)
{
	if ( gUseDyld3 )
		return dyld3::NSIsSymbolNameDefinedWithHint(symbolName, libraryNameHint);

	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(const char* symbolName,
                             const char* libraryNameHint);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSIsSymbolNameDefinedWithHint", &p);
	return(p(symbolName, libraryNameHint));
}

bool
NSIsSymbolNameDefinedInImage(
const struct mach_header *image,
const char* symbolName)
{
	if ( gUseDyld3 )
		return dyld3::NSIsSymbolNameDefinedInImage(image, symbolName);

	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(const struct mach_header *image,
                             const char* symbolName);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSIsSymbolNameDefinedInImage", &p);
	return(p(image, symbolName));
}

NSSymbol
NSLookupAndBindSymbol(
const char* symbolName)
{
	if ( gUseDyld3 )
		return dyld3::NSLookupAndBindSymbol(symbolName);

	DYLD_LOCK_THIS_BLOCK;
    typedef NSSymbol (*funcType)(const char* symbolName);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSLookupAndBindSymbol", &p);
	return(p(symbolName));
}

NSSymbol
NSLookupAndBindSymbolWithHint(
const char* symbolName,
const char* libraryNameHint)
{
	if ( gUseDyld3 )
		return dyld3::NSLookupAndBindSymbolWithHint(symbolName, libraryNameHint);

	DYLD_LOCK_THIS_BLOCK;
    typedef NSSymbol (*funcType)(const char* symbolName,
                                 const char* libraryNameHint);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSLookupAndBindSymbolWithHint", &p);
	return(p(symbolName, libraryNameHint));
}

NSSymbol
NSLookupSymbolInModule(
NSModule module,
const char* symbolName)
{
	if ( gUseDyld3 )
		return dyld3::NSLookupSymbolInModule(module, symbolName);

	DYLD_LOCK_THIS_BLOCK;
    typedef NSSymbol (*funcType)(NSModule module, const char* symbolName);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSLookupSymbolInModule", &p);
	return(p(module, symbolName));
}

NSSymbol
NSLookupSymbolInImage(
const struct mach_header *image,
const char* symbolName,
uint32_t options)
{
	if ( gUseDyld3 )
		return dyld3::NSLookupSymbolInImage(image, symbolName, options);

 	DYLD_LOCK_THIS_BLOCK;
    typedef NSSymbol (*funcType)(const struct mach_header *image,
                                 const char* symbolName,
                                 uint32_t options);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSLookupSymbolInImage", &p);
	return(p(image, symbolName, options));
}

const char* 
NSNameOfSymbol(
NSSymbol symbol)
{
	if ( gUseDyld3 )
		return dyld3::NSNameOfSymbol(symbol);

	DYLD_LOCK_THIS_BLOCK;
    typedef char * (*funcType)(NSSymbol symbol);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSNameOfSymbol",&p);
	return(p(symbol));
}

void *
NSAddressOfSymbol(
NSSymbol symbol)
{
	if ( gUseDyld3 )
		return dyld3::NSAddressOfSymbol(symbol);

	DYLD_LOCK_THIS_BLOCK;
    typedef void * (*funcType)(NSSymbol symbol);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSAddressOfSymbol", &p);
	return(p(symbol));
}

NSModule
NSModuleForSymbol(
NSSymbol symbol)
{
	if ( gUseDyld3 )
		return dyld3::NSModuleForSymbol(symbol);

	DYLD_LOCK_THIS_BLOCK;
    typedef NSModule (*funcType)(NSSymbol symbol);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSModuleForSymbol", &p);
	return(p(symbol));
}

bool
NSAddLibrary(
const char* pathName)
{
	if ( gUseDyld3 ) {
		bool result = dyld3::NSAddLibrary(pathName);
		__asm__ volatile("");
		return result;
	}

	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(const char* pathName);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSAddLibrary", &p);
	return(p(pathName));
}

bool
NSAddLibraryWithSearching(
const char* pathName)
{
	if ( gUseDyld3 ) {
		bool result = dyld3::NSAddLibrary(pathName);
		__asm__ volatile("");
		return result;
	}

	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(const char* pathName);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSAddLibraryWithSearching", &p);
	return(p(pathName));
}

const struct mach_header *
NSAddImage(
const char* image_name,
uint32_t options)
{
	if ( gUseDyld3 ) {
		const struct mach_header* result = dyld3::NSAddImage(image_name, options);
		__asm__ volatile("");
		return result;
	}

	DYLD_LOCK_THIS_BLOCK;
    typedef const struct mach_header * (*funcType)(const char* image_name,
                                                   uint32_t options);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSAddImage", &p);
	return(p(image_name, options));
}
#endif // DEPRECATED_APIS_SUPPORTED

/*
 * This routine returns the current version of the named shared library the
 * executable it was built with.  The libraryName parameter is the same as the
 * -lx or -framework Foo argument passed to the static link editor when building
 * the executable (with -lx it would be "x" and with -framework Foo it would be
 * "Foo").  If this the executable was not built against the specified library
 * it returns -1.  It should be noted that if this only returns the value the
 * current version of the named shared library the executable was built with
 * and not a list of current versions that dependent libraries and bundles the
 * program is using were built with.
 */
int32_t NSVersionOfLinkTimeLibrary(const char* libraryName)
{
	if ( gUseDyld3 )
		return dyld3::NSVersionOfLinkTimeLibrary(libraryName);

	// Lazily call _NSGetMachExecuteHeader() and cache result
#if __LP64__
    static mach_header_64* mh = NULL;
#else
    static mach_header* mh = NULL;
#endif
	if ( mh == NULL )
	    mh = _NSGetMachExecuteHeader();
#if __LP64__
	const load_command* lc = (load_command*)((char*)mh + sizeof(mach_header_64));
#else
	const load_command* lc = (load_command*)((char*)mh + sizeof(mach_header));
#endif
	for(uint32_t i = 0; i < mh->ncmds; i++){
		switch ( lc->cmd ) { 
			case LC_LOAD_DYLIB:
			case LC_LOAD_WEAK_DYLIB:
			case LC_LOAD_UPWARD_DYLIB:
				const dylib_command* dl = (dylib_command *)lc;
				const char* install_name = (char*)dl + dl->dylib.name.offset;
				if ( names_match(install_name, libraryName) )
					return dl->dylib.current_version;
				break;
		}
	    lc = (load_command*)((char*)lc + lc->cmdsize);
	}
	return (-1);
}

/*
 * This routine returns the current version of the named shared library the
 * program it is running against.  The libraryName parameter is the same as
 * would be static link editor using the -lx or -framework Foo flags (with -lx
 * it would be "x" and with -framework Foo it would be "Foo").  If the program
 * is not using the specified library it returns -1.
 */
int32_t NSVersionOfRunTimeLibrary(const char* libraryName)
{
	if ( gUseDyld3 )
		return dyld3::NSVersionOfRunTimeLibrary(libraryName);

	uint32_t n = _dyld_image_count();
	for(uint32_t i = 0; i < n; i++){
	    const mach_header* mh = _dyld_get_image_header(i);
		if ( mh == NULL )
			continue;
	    if ( mh->filetype != MH_DYLIB )
			continue;
#if __LP64__
	    const load_command* lc = (load_command*)((char*)mh + sizeof(mach_header_64));
#else
	    const load_command* lc = (load_command*)((char*)mh + sizeof(mach_header));
#endif
	    for(uint32_t j = 0; j < mh->ncmds; j++){
			if ( lc->cmd == LC_ID_DYLIB ) {
				const dylib_command* dl = (dylib_command*)lc;
				const char* install_name = (char *)dl + dl->dylib.name.offset;
				if ( names_match(install_name, libraryName) )
					return dl->dylib.current_version;
			}
			lc = (load_command*)((char*)lc + lc->cmdsize);
	    }
	}
	return (-1);
}

#if TARGET_OS_WATCH
uint32_t dyld_get_program_sdk_watch_os_version()
{
    if (gUseDyld3)
        return dyld3::dyld_get_program_sdk_watch_os_version();

    __block uint32_t retval = 0;
    __block bool versionFound = false;
    dyld3::dyld_get_image_versions((mach_header*)_NSGetMachExecuteHeader(), ^(dyld_platform_t platform, uint32_t sdk_version, uint32_t min_version) {
        if (versionFound) return;

        if (dyld_get_base_platform(platform) == PLATFORM_WATCHOS) {
            versionFound = true;
            retval = sdk_version;
        }
    });

    return retval;
}

uint32_t dyld_get_program_min_watch_os_version()
{
    if (gUseDyld3)
        return dyld3::dyld_get_program_min_watch_os_version();

    __block uint32_t retval = 0;
    __block bool versionFound = false;
    dyld3::dyld_get_image_versions((mach_header*)_NSGetMachExecuteHeader(), ^(dyld_platform_t platform, uint32_t sdk_version, uint32_t min_version) {
        if (versionFound) return;

        if (dyld_get_base_platform(platform) == PLATFORM_WATCHOS) {
            versionFound = true;
            retval = min_version;
        }
    });

    return retval;
}
#endif

#if TARGET_OS_BRIDGE
uint32_t dyld_get_program_sdk_bridge_os_version()
{
    if (gUseDyld3)
        return dyld3::dyld_get_program_sdk_bridge_os_version();

    __block uint32_t retval = 0;
    __block bool versionFound = false;
    dyld3::dyld_get_image_versions((mach_header*)_NSGetMachExecuteHeader(), ^(dyld_platform_t platform, uint32_t sdk_version, uint32_t min_version) {
        if (versionFound) return;

        if (dyld_get_base_platform(platform) == PLATFORM_BRIDGEOS) {
            versionFound = true;
            retval = sdk_version;
        }
    });

    return retval;
}

uint32_t dyld_get_program_min_bridge_os_version()
{
    if (gUseDyld3)
        return dyld3::dyld_get_program_min_bridge_os_version();

    __block uint32_t retval = 0;
    __block bool versionFound = false;
    dyld3::dyld_get_image_versions((mach_header*)_NSGetMachExecuteHeader(), ^(dyld_platform_t platform, uint32_t sdk_version, uint32_t min_version) {
        if (versionFound) return;

        if (dyld_get_base_platform(platform) == PLATFORM_BRIDGEOS) {
            versionFound = true;
            retval = min_version;
        }
    });

    return retval;
}
#endif

/*
 * Returns the sdk version (encode as nibble XXXX.YY.ZZ) the
 * specified binary was built against.
 *
 * First looks for LC_VERSION_MIN_* in binary and if sdk field is 
 * not zero, return that value.
 * Otherwise, looks for the libSystem.B.dylib the binary linked
 * against and uses a table to convert that to an sdk version.
 */
uint32_t dyld_get_sdk_version(const mach_header* mh)
{
    return dyld3::dyld_get_sdk_version(mh);
}

uint32_t dyld_get_program_sdk_version()
{
    return dyld3::dyld_get_sdk_version((mach_header*)_NSGetMachExecuteHeader());
}

uint32_t dyld_get_min_os_version(const struct mach_header* mh)
{
    return dyld3::dyld_get_min_os_version(mh);
}


uint32_t dyld_get_program_min_os_version()
{
    return dyld3::dyld_get_min_os_version((mach_header*)_NSGetMachExecuteHeader());
}


bool _dyld_get_image_uuid(const struct mach_header* mh, uuid_t uuid)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_get_image_uuid(mh, uuid);

	const load_command* startCmds = NULL;
	if ( mh->magic == MH_MAGIC_64 )
		startCmds = (load_command*)((char *)mh + sizeof(mach_header_64));
	else if ( mh->magic == MH_MAGIC )
		startCmds = (load_command*)((char *)mh + sizeof(mach_header));
	else
		return false;  // not a mach-o file, or wrong endianness

	const load_command* const cmdsEnd = (load_command*)((char*)startCmds + mh->sizeofcmds);
	const load_command* cmd = startCmds;
	for(uint32_t i = 0; i < mh->ncmds; ++i) {
	    const load_command* nextCmd = (load_command*)((char *)cmd + cmd->cmdsize);
		if ( (cmd->cmdsize < 8) || (nextCmd > cmdsEnd) || (nextCmd < startCmds)) {
			return false;
		}
		if ( cmd->cmd == LC_UUID ) {
			const uuid_command* uuidCmd = (uuid_command*)cmd;
			memcpy(uuid, uuidCmd->uuid, 16);
			return true;
		}
		cmd = nextCmd;
	}
	bzero(uuid, 16);
	return false;
}

dyld_platform_t dyld_get_active_platform(void) {
    if (gUseDyld3)
        return dyld3::dyld_get_active_platform();

    return (dyld_platform_t)_dyld_get_all_image_infos()->platform;
}

dyld_platform_t dyld_get_base_platform(dyld_platform_t platform) {
    return dyld3::dyld_get_base_platform(platform);
}

bool dyld_is_simulator_platform(dyld_platform_t platform) {
    return dyld3::dyld_is_simulator_platform(platform);
}

bool dyld_sdk_at_least(const struct mach_header* mh, dyld_build_version_t version) {
    return dyld3::dyld_sdk_at_least(mh, version);
}

bool dyld_minos_at_least(const struct mach_header* mh, dyld_build_version_t version) {
    return dyld3::dyld_minos_at_least(mh, version);
}

bool dyld_program_sdk_at_least(dyld_build_version_t version) {
    return dyld3::dyld_program_sdk_at_least(version);
}

bool dyld_program_minos_at_least(dyld_build_version_t version) {
    return dyld3::dyld_program_minos_at_least(version);
}

uint64_t dyld_get_program_sdk_version_token() {
    return dyld3::dyld_get_program_sdk_version_token();
}

uint64_t dyld_get_program_minos_version_token() {
    return dyld3::dyld_get_program_minos_version_token();
}

dyld_platform_t dyld_version_token_get_platform(uint64_t token) {
    return dyld3::dyld_version_token_get_platform(token);
}

bool dyld_version_token_at_least(uint64_t token, dyld_build_version_t version) {
    return dyld3::dyld_version_token_at_least(token, version);
}

// Function that walks through the load commands and calls the internal block for every version found
// Intended as a fallback for very complex (and rare) version checks, or for tools that need to
// print our everything for diagnostic reasons
void dyld_get_image_versions(const struct mach_header* mh, void (^callback)(dyld_platform_t platform, uint32_t sdk_version, uint32_t min_version)) {
    dyld3::dyld_get_image_versions(mh, callback);
}



#if DEPRECATED_APIS_SUPPORTED
/*
 * NSCreateObjectFileImageFromFile() creates an NSObjectFileImage for the
 * specified file name if the file is a correct Mach-O file that can be loaded
 * with NSloadModule().  For return codes of NSObjectFileImageFailure and
 * NSObjectFileImageFormat an error message is printed to stderr.  All
 * other codes cause no printing. 
 */
NSObjectFileImageReturnCode
NSCreateObjectFileImageFromFile(
const char* pathName,
NSObjectFileImage *objectFileImage)
{
	if ( gUseDyld3 )
		return dyld3::NSCreateObjectFileImageFromFile(pathName, objectFileImage);

	DYLD_LOCK_THIS_BLOCK;
    typedef NSObjectFileImageReturnCode (*funcType)(const char*, NSObjectFileImage*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSCreateObjectFileImageFromFile", &p);
	return p(pathName, objectFileImage);
}


/*
 * NSCreateObjectFileImageFromMemory() creates an NSObjectFileImage for the
 * object file mapped into memory at address of size length if the object file
 * is a correct Mach-O file that can be loaded with NSloadModule().  For return
 * codes of NSObjectFileImageFailure and NSObjectFileImageFormat an error
 * message is printed to stderr.  All other codes cause no printing. 
 */
NSObjectFileImageReturnCode
NSCreateObjectFileImageFromMemory(
const void* address,
size_t size, 
NSObjectFileImage *objectFileImage)
{
#ifndef DARLING
    // <rdar://problem/51812762> NSCreatObjectFileImageFromMemory fail opaquely if Hardened runtime is enabled
    uint32_t flags;
    if ( csops(0, CS_OPS_STATUS, &flags, sizeof(flags)) != -1 ) {
        if ( (flags & (CS_ENFORCEMENT|CS_KILL)) == (CS_ENFORCEMENT|CS_KILL) ) {
            //fprintf(stderr, "dyld: warning: NSCreatObjectFileImageFromMemory() cannot be used in harden process 0x%08X\n", flags);
            return NSObjectFileImageAccess;
        }
    }
#endif

	if ( gUseDyld3 )
		return dyld3::NSCreateObjectFileImageFromMemory(address, size, objectFileImage);

	DYLD_LOCK_THIS_BLOCK;
    typedef NSObjectFileImageReturnCode (*funcType)(const void*, size_t, NSObjectFileImage*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSCreateObjectFileImageFromMemory", &p);
	return p(address, size, objectFileImage);
}

#if OBSOLETE_DYLD_API
/*
 * NSCreateCoreFileImageFromFile() creates an NSObjectFileImage for the 
 * specified core file name if the file is a correct Mach-O core file.
 * For return codes of NSObjectFileImageFailure and NSObjectFileImageFormat
 * an error message is printed to stderr.  All other codes cause no printing. 
 */
NSObjectFileImageReturnCode
NSCreateCoreFileImageFromFile(
const char* pathName,
NSObjectFileImage *objectFileImage)
{
	DYLD_LOCK_THIS_BLOCK;
    typedef NSObjectFileImageReturnCode (*funcType)(const char*, NSObjectFileImage*) = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSCreateCoreFileImageFromFile", &p);
	return p(pathName, objectFileImage);
}
#endif

bool
NSDestroyObjectFileImage(
NSObjectFileImage objectFileImage)
{
	if ( gUseDyld3 )
		return dyld3::NSDestroyObjectFileImage(objectFileImage);

	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(NSObjectFileImage);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSDestroyObjectFileImage", &p);
	return p(objectFileImage);
}


NSModule
NSLinkModule(
NSObjectFileImage objectFileImage, 
const char* moduleName,
uint32_t options)
{
	if ( gUseDyld3 ) {
		NSModule result = dyld3::NSLinkModule(objectFileImage, moduleName, options);
		__asm__ volatile("");
		return result;
	}

	DYLD_LOCK_THIS_BLOCK;
    typedef NSModule (*funcType)(NSObjectFileImage, const char*, unsigned long);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSLinkModule", &p);
		
	return p(objectFileImage, moduleName, options);
}




/*
 * NSSymbolDefinitionCountInObjectFileImage() returns the number of symbol
 * definitions in the NSObjectFileImage.
 */
uint32_t
NSSymbolDefinitionCountInObjectFileImage(
NSObjectFileImage objectFileImage)
{
	if ( gUseDyld3 )
		return dyld3::NSSymbolDefinitionCountInObjectFileImage(objectFileImage);

	DYLD_LOCK_THIS_BLOCK;
    typedef uint32_t (*funcType)(NSObjectFileImage);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSSymbolDefinitionCountInObjectFileImage", &p);
		
	return p(objectFileImage);
}

/*
 * NSSymbolDefinitionNameInObjectFileImage() returns the name of the i'th
 * symbol definitions in the NSObjectFileImage.  If the ordinal specified is
 * outside the range [0..NSSymbolDefinitionCountInObjectFileImage], NULL will
 * be returned.
 */
const char* 
NSSymbolDefinitionNameInObjectFileImage(
NSObjectFileImage objectFileImage,
uint32_t ordinal)
{
	if ( gUseDyld3 )
		return dyld3::NSSymbolDefinitionNameInObjectFileImage(objectFileImage, ordinal);

	DYLD_LOCK_THIS_BLOCK;
    typedef const char*  (*funcType)(NSObjectFileImage, uint32_t);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSSymbolDefinitionNameInObjectFileImage", &p);
		
	return p(objectFileImage, ordinal);
}

/*
 * NSSymbolReferenceCountInObjectFileImage() returns the number of references
 * to undefined symbols the NSObjectFileImage.
 */
uint32_t
NSSymbolReferenceCountInObjectFileImage(
NSObjectFileImage objectFileImage)
{
	if ( gUseDyld3 )
		return dyld3::NSSymbolReferenceCountInObjectFileImage(objectFileImage);

	DYLD_LOCK_THIS_BLOCK;
    typedef uint32_t (*funcType)(NSObjectFileImage);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSSymbolReferenceCountInObjectFileImage", &p);
		
	return p(objectFileImage);
}

/*
 * NSSymbolReferenceNameInObjectFileImage() returns the name of the i'th
 * undefined symbol in the NSObjectFileImage. If the ordinal specified is
 * outside the range [0..NSSymbolReferenceCountInObjectFileImage], NULL will be
 * returned.
 */
const char* 
NSSymbolReferenceNameInObjectFileImage(
NSObjectFileImage objectFileImage,
uint32_t ordinal,
bool *tentative_definition) /* can be NULL */
{
	if ( gUseDyld3 )
		return dyld3::NSSymbolReferenceNameInObjectFileImage(objectFileImage, ordinal, tentative_definition);

	DYLD_LOCK_THIS_BLOCK;
    typedef const char*  (*funcType)(NSObjectFileImage, uint32_t, bool*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSSymbolReferenceNameInObjectFileImage", &p);
		
	return p(objectFileImage, ordinal, tentative_definition);
}

/*
 * NSIsSymbolDefinedInObjectFileImage() returns TRUE if the specified symbol
 * name has a definition in the NSObjectFileImage and FALSE otherwise.
 */
bool
NSIsSymbolDefinedInObjectFileImage(
NSObjectFileImage objectFileImage,
const char* symbolName)
{
	if ( gUseDyld3 )
		return dyld3::NSIsSymbolDefinedInObjectFileImage(objectFileImage, symbolName);

	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(NSObjectFileImage, const char*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSIsSymbolDefinedInObjectFileImage", &p);
		
	return p(objectFileImage, symbolName);
}

/*
 * NSGetSectionDataInObjectFileImage() returns a pointer to the section contents
 * in the NSObjectFileImage for the specified segmentName and sectionName if
 * it exists and it is not a zerofill section.  If not it returns NULL.  If
 * the parameter size is not NULL the size of the section is also returned
 * indirectly through that pointer.
 */
void *
NSGetSectionDataInObjectFileImage(
NSObjectFileImage objectFileImage,
const char* segmentName,
const char* sectionName,
unsigned long *size) /* can be NULL */
{
	if ( gUseDyld3 )
		return dyld3::NSGetSectionDataInObjectFileImage(objectFileImage, segmentName, sectionName, size);

	DYLD_LOCK_THIS_BLOCK;
    typedef void* (*funcType)(NSObjectFileImage, const char*, const char*, unsigned long*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_NSGetSectionDataInObjectFileImage", &p);
		
	return p(objectFileImage, segmentName, sectionName, size);
}


void
NSLinkEditError(
NSLinkEditErrors *c,
int *errorNumber, 
const char* *fileName,
const char* *errorString)
{
	if ( gUseDyld3 )
		return dyld3::NSLinkEditError(c, errorNumber, fileName, errorString);

	DYLD_LOCK_THIS_BLOCK;
    typedef void (*funcType)(NSLinkEditErrors *c,
                             int *errorNumber,
                             const char* *fileName,
                             const char* *errorString);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_link_edit_error", &p);
	if(p != NULL)
	    p(c, errorNumber, fileName, errorString);
}

bool
NSUnLinkModule(
NSModule module, 
uint32_t options)
{
	if ( gUseDyld3 )
		return dyld3::NSUnLinkModule(module, options);

	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(NSModule module, uint32_t options);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_unlink_module", &p);

	return p(module, options);
}

#if OBSOLETE_DYLD_API
NSModule
NSReplaceModule(
NSModule moduleToReplace,
NSObjectFileImage newObjectFileImage, 
uint32_t options)
{
	return(NULL);
}
#endif


#endif // DEPRECATED_APIS_SUPPORTED

/*
 *_NSGetExecutablePath copies the path of the executable into the buffer and
 * returns 0 if the path was successfully copied in the provided buffer. If the
 * buffer is not large enough, -1 is returned and the expected buffer size is
 * copied in *bufsize. Note that _NSGetExecutablePath will return "a path" to
 * the executable not a "real path" to the executable. That is the path may be
 * a symbolic link and not the real file. And with deep directories the total
 * bufsize needed could be more than MAXPATHLEN.
 */
int
_NSGetExecutablePath(
char *buf,
uint32_t *bufsize)
{
	if ( gUseDyld3 )
		return dyld3::_NSGetExecutablePath(buf, bufsize);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef int (*funcType)(char *buf, uint32_t *bufsize);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld__NSGetExecutablePath", &p);
	return(p(buf, bufsize));
}

#if DEPRECATED_APIS_SUPPORTED
void
_dyld_lookup_and_bind(
const char* symbol_name,
void** address,
NSModule* module)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_lookup_and_bind(symbol_name, address, module);

	DYLD_LOCK_THIS_BLOCK;
    typedef void (*funcType)(const char*, void** , NSModule*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_lookup_and_bind", &p);
	p(symbol_name, address, module);
}

void
_dyld_lookup_and_bind_with_hint(
const char* symbol_name,
const char* library_name_hint,
void** address,
NSModule* module)
{
	DYLD_LOCK_THIS_BLOCK;
    typedef void (*funcType)(const char*, const char*, void**, NSModule*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_lookup_and_bind_with_hint", &p);
	p(symbol_name, library_name_hint, address, module);
}

#if OBSOLETE_DYLD_API
void
_dyld_lookup_and_bind_objc(
const char* symbol_name,
void** address,
NSModule* module)
{
	DYLD_LOCK_THIS_BLOCK;
    typedef void (*funcType)(const char* , void**, NSModule*) = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_lookup_and_bind_objc", &p);
	p(symbol_name, address, module);
}
#endif

void
_dyld_lookup_and_bind_fully(
const char* symbol_name,
void** address,
NSModule* module)
{
	DYLD_LOCK_THIS_BLOCK;
    typedef void (*funcType)(const char*, void**, NSModule*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_lookup_and_bind_fully", &p);
	p(symbol_name, address, module);
}

bool
_dyld_bind_fully_image_containing_address(
const void* address)
{
	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(const void*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_bind_fully_image_containing_address", &p);
	return p(address);
}
#endif // DEPRECATED_APIS_SUPPORTED


/*
 * _dyld_register_func_for_add_image registers the specified function to be
 * called when a new image is added (a bundle or a dynamic shared library) to
 * the program.  When this function is first registered it is called for once
 * for each image that is currently part of the program.
 */
void
_dyld_register_func_for_add_image(
void (*func)(const struct mach_header *mh, intptr_t vmaddr_slide))
{
	if ( gUseDyld3 )
		return dyld3::_dyld_register_func_for_add_image(func);

	DYLD_LOCK_THIS_BLOCK;
	// Func must be a "void *" because dyld itself calls it. DriverKit
	// libdyld.dylib uses diversified C function pointers but its dyld (the
	// plain OS one) doesn't, so it must be resigned with 0 discriminator.
	typedef void (*funcType)(void *func);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_register_func_for_add_image", &p);
	p(reinterpret_cast<void *>(func));
}

/*
 * _dyld_register_func_for_remove_image registers the specified function to be
 * called when an image is removed (a bundle or a dynamic shared library) from
 * the program.
 */
void
_dyld_register_func_for_remove_image(
void (*func)(const struct mach_header *mh, intptr_t vmaddr_slide))
{
	if ( gUseDyld3 )
		return dyld3::_dyld_register_func_for_remove_image(func);

	DYLD_LOCK_THIS_BLOCK;
	// Func must be a "void *" because dyld itself calls it. DriverKit
	// libdyld.dylib uses diversified C function pointers but its dyld (the
	// plain OS one) doesn't, so it must be resigned with 0 discriminator.
	typedef void (*funcType)(void *func);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_register_func_for_remove_image", &p);
	p(reinterpret_cast<void *>(func));
}

#if OBSOLETE_DYLD_API
/*
 * _dyld_register_func_for_link_module registers the specified function to be
 * called when a module is bound into the program.  When this function is first
 * registered it is called for once for each module that is currently bound into
 * the program.
 */
void
_dyld_register_func_for_link_module(
void (*func)(NSModule module))
{
	DYLD_LOCK_THIS_BLOCK;
	// Func must be a "void *" because dyld itself calls it. DriverKit
	// libdyld.dylib uses diversified C function pointers but its dyld (the
	// plain OS one) doesn't, so it must be resigned with 0 discriminator.
	static void (*funcType)(void *func) = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_register_func_for_link_module", &p);
	p(reinterpret_cast<void *>(func));
}

/*
 * _dyld_register_func_for_unlink_module registers the specified function to be
 * called when a module is unbound from the program.
 */
void
_dyld_register_func_for_unlink_module(
void (*func)(NSModule module))
{
	DYLD_LOCK_THIS_BLOCK;
	// Func must be a "void *" because dyld itself calls it. DriverKit
	// libdyld.dylib uses diversified C function pointers but its dyld (the
	// plain OS one) doesn't, so it must be resigned with 0 discriminator.
	static void (*funcType)(void *func) = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_register_func_for_unlink_module", &p);
	p(reinterpret_cast<void *>(func));
}

/*
 * _dyld_register_func_for_replace_module registers the specified function to be
 * called when a module is to be replace with another module in the program.
 */
void
_dyld_register_func_for_replace_module(
void (*func)(NSModule oldmodule, NSModule newmodule))
{
	DYLD_LOCK_THIS_BLOCK;
	// Func must be a "void *" because dyld itself calls it. DriverKit
	// libdyld.dylib uses diversified C function pointers but its dyld (the
	// plain OS one) doesn't, so it must be resigned with 0 discriminator.
    typedef void (*funcType)(void *func) = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_register_func_for_replace_module", &p);
	p(reinterpret_cast<void *>(func));
}


/*
 * _dyld_get_objc_module_sect_for_module is passed a module and sets a 
 * pointer to the (__OBJC,__module) section and its size for the specified
 * module.
 */
void
_dyld_get_objc_module_sect_for_module(
NSModule module,
void **objc_module,
unsigned long *size)
{
	DYLD_LOCK_THIS_BLOCK;
    typedef void (*funcType)(NSModule module,
                             void **objc_module,
                             unsigned long *size) = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_get_objc_module_sect_for_module", &p);
	p(module, objc_module, size);
}

#endif

#if DEPRECATED_APIS_SUPPORTED
bool
_dyld_present(void)
{
	// this function exists for compatiblity only
	return true;
}
#endif

uint32_t
_dyld_image_count(void)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_image_count();

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef uint32_t (*funcType)(void);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_image_count", &p);
	return(p());
}

const struct mach_header *
_dyld_get_image_header(uint32_t image_index)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_get_image_header(image_index);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef struct mach_header * (*funcType)(uint32_t image_index);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_get_image_header", &p);
	return(p(image_index));
}

intptr_t
_dyld_get_image_vmaddr_slide(uint32_t image_index)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_get_image_vmaddr_slide(image_index);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef unsigned long (*funcType)(uint32_t image_index);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_get_image_vmaddr_slide", &p);
	return(p(image_index));
}

const char* 
_dyld_get_image_name(uint32_t image_index)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_get_image_name(image_index);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef const char*  (*funcType)(uint32_t image_index);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_get_image_name", &p);
	return(p(image_index));
}

// SPI in Mac OS X 10.6
intptr_t _dyld_get_image_slide(const struct mach_header* mh)
{
	// always use dyld3 version because it does better error handling
	return dyld3::_dyld_get_image_slide(mh);
}

const struct mach_header *
_dyld_get_prog_image_header()
{
    if ( gUseDyld3 )
        return dyld3::_dyld_get_prog_image_header();

    DYLD_LOCK_THIS_BLOCK;
    typedef const struct mach_header * (*funcType)(void);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

    if(p == NULL)
        dyld_func_lookup_and_resign("__dyld_get_prog_image_header", &p);
    return p();
}

#if DEPRECATED_APIS_SUPPORTED
bool
_dyld_image_containing_address(const void* address)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_image_containing_address(address);

	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(const void*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_image_containing_address", &p);
	return(p(address));
}

const struct mach_header *
_dyld_get_image_header_containing_address(
const void* address)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_get_image_header_containing_address(address);

	DYLD_LOCK_THIS_BLOCK;
    typedef const struct mach_header * (*funcType)(const void*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_get_image_header_containing_address", &p);
	return p(address);
}

bool _dyld_launched_prebound(void)
{
	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(void);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_launched_prebound", &p);
	return(p());
}

bool _dyld_all_twolevel_modules_prebound(void)
{
	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(void);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_all_twolevel_modules_prebound", &p);
	return(p());
}
#endif // DEPRECATED_APIS_SUPPORTED


#include <dlfcn_private.h>
#include <stddef.h>
#include <pthread.h>
#include <stdlib.h>
#include <mach-o/dyld.h>
#include "dyldLibSystemInterface.h"


// pthread key used to access per-thread dlerror message
static pthread_key_t dlerrorPerThreadKey;
static bool dlerrorPerThreadKeyInitialized = false;

// data kept per-thread
struct dlerrorPerThreadData
{
	size_t		sizeAllocated;
	char		message[1];
};

// function called by dyld to get buffer to store dlerror message
static char* getPerThreadBufferFor_dlerror(size_t sizeRequired)
{
	// ok to create key lazily because this function is called within dyld lock, so there is no race condition
	if (!dlerrorPerThreadKeyInitialized ) {
		// create key and tell pthread package to call free() on any data associated with key if thread dies
		pthread_key_create(&dlerrorPerThreadKey, &free);
		dlerrorPerThreadKeyInitialized = true;
	}

	const size_t size = (sizeRequired < 256) ? 256 : sizeRequired;
	dlerrorPerThreadData* data = (dlerrorPerThreadData*)pthread_getspecific(dlerrorPerThreadKey);
	if ( data == NULL ) {
		//int mallocSize = offsetof(dlerrorPerThreadData, message[size]);
		const size_t mallocSize = sizeof(dlerrorPerThreadData)+size;
		data = (dlerrorPerThreadData*)malloc(mallocSize);
		data->sizeAllocated = size;
		pthread_setspecific(dlerrorPerThreadKey, data);
	}
	else if ( data->sizeAllocated < sizeRequired ) {
		free(data);
		//int mallocSize = offsetof(dlerrorPerThreadData, message[size]);
		const size_t mallocSize = sizeof(dlerrorPerThreadData)+size;
		data = (dlerrorPerThreadData*)malloc(mallocSize);
		data->sizeAllocated = size;
		pthread_setspecific(dlerrorPerThreadKey, data);
	}
	return data->message;
}

// <rdar://problem/10595338> dlerror buffer leak
// Only allocate buffer if an actual error message needs to be set
static bool hasPerThreadBufferFor_dlerror()
{
	if (!dlerrorPerThreadKeyInitialized ) 
		return false;
		
	return (pthread_getspecific(dlerrorPerThreadKey) != NULL);
}

#if TARGET_OS_DRIVERKIT
static bool isLaunchdOwned()
{
    return false;
}
#else
// use non-lazy pointer to vproc_swap_integer so that lazy binding does not recurse
typedef vproc_err_t (*vswapproc)(vproc_t vp, vproc_gsk_t key,int64_t *inval, int64_t *outval);
static vswapproc swapProc = &vproc_swap_integer;

static bool isLaunchdOwned()
{
    static bool checked = false;
    static bool result = false;
    if ( !checked ) {
        checked = true;
	    int64_t val = 0;
	    (*swapProc)(NULL, VPROC_GSK_IS_MANAGED, NULL, &val);
	    result = ( val != 0 );
    }
    return result;
}
#endif

static void shared_cache_missing()
{
	// leave until dyld's that might call this are rare
}

static void shared_cache_out_of_date()
{
	// leave until dyld's that might call this are rare
}

// FIXME: This is a mess. Why can't Driverkit have its own dyld?
static int cxa_atexit_thunk(void (*func)(void *), void *arg, void *dso)
{
	// Func will have come from dyld and so be signed with 0 discriminator,
	// resign it appropriately before passing to the real __cxa_atexit.
	func = ptrauth_auth_and_resign(func, ptrauth_key_function_pointer, 0,
	    ptrauth_key_function_pointer,
	    ptrauth_function_pointer_type_discriminator(__typeof__(func)));
	return __cxa_atexit(func, arg, dso);
}

template<typename FTy> static FTy *resign_for_dyld(FTy *func) {
	return ptrauth_auth_and_resign(func, ptrauth_key_function_pointer,
	    ptrauth_function_pointer_type_discriminator(__typeof__(func)),
	    ptrauth_key_function_pointer, 0);
}


// the table passed to dyld containing thread helpers
static dyld::LibSystemHelpers sHelpers = { 13 };

static const objc_opt::objc_opt_t* gObjCOpt = nullptr;

// begin objc header table
// The cache libobjc's objc_opt_ro holds the objc header table that _dyld_is_preoptimized_objc_image_loaded indexes.
// DyldSharedCache::objcOpt() returns nullptr unless the version equals objc_opt::VERSION (15 here), which would
// hide the table of a version 16 cache, so the table is found through DyldSharedCache::objcOptROContent(), which
// has no version test; objcOpt() keeps its exact-version contract for selopt and clsopt. Versions 15 and 16 are
// both accepted, reading only version (byte 0) and headeropt_ro_offset (byte 12). That layout is confirmed in
// this tree for version 15 only (include/objc-shared-cache.h:752-760); version 16 is described nowhere here,
// so for 16 it is an assumption that one guest run settles (the guest test prints what it finds).
//
// The table is cache content: uint32 count, uint32 entsize, then count entries entsize apart. HeaderInfoOptimizer::init
// (dyld3/shared-cache/ObjC2Abstraction.hpp:1543-1545) writes entsize = sizeof(objc_header_info_ro_t), two pointers
// (ObjC2Abstraction.hpp:127-133): 16 on 64-bit, 8 on 32-bit. Each entry starts with a pointer-sized offset from the
// entry to the image's mach header (ObjC2Abstraction.hpp:136-137), so a 32-bit process reads its own cache's layout.
//
// The table is validated once, against the section it lives in (not the cache: _dyld_get_shared_cache_range spans
// only the main file of a split cache): entsize between two pointers and 64 (four times the known size, room for a
// larger entry), and the whole table inside the section. A table that fails is not used and the caller keeps the
// old delegation, so a guard can never turn into "false for every image". A lookup then only reads inside the
// validated table, and the mach header address it returns is compared by value, never dereferenced.
struct ObjCHeaderOptRO {
    uint32_t count;
    uint32_t entsize;
    uint8_t  entries[];
};

static bool objcRangeHolds(const void* p, size_t n, const void* base, size_t len)
{
    const uintptr_t a = (uintptr_t)p;
    const uintptr_t b = (uintptr_t)base;
    return (base != nullptr) && (a >= b) && (n <= len) && ((a - b) <= (len - n));
}

// opt, optLen: the cache libobjc's __TEXT,__objc_opt_ro and its size. nullptr unless it holds a usable table.
static const ObjCHeaderOptRO* objcHeaderTableFromOpt(const uint8_t* opt, size_t optLen)
{
    if ( (opt == nullptr) || (optLen < 16) )
        return nullptr;
    uint32_t version;
    int32_t  tableOffset;
    memcpy(&version, opt, sizeof(version));
    memcpy(&tableOffset, opt + 12, sizeof(tableOffset));
    if ( ((version != 15) && (version != 16)) || (tableOffset <= 0) )
        return nullptr;
    const ObjCHeaderOptRO* images = (const ObjCHeaderOptRO*)(opt + tableOffset);
    if ( !objcRangeHolds(images, sizeof(ObjCHeaderOptRO), opt, optLen) )
        return nullptr;
    const uint32_t entsize = images->entsize;
    if ( (entsize < 2 * sizeof(intptr_t)) || (entsize > 64) )
        return nullptr;
    if ( !objcRangeHolds(images, sizeof(ObjCHeaderOptRO) + (uint64_t)images->count * entsize, opt, optLen) )
        return nullptr;
    return images;
}

// The mach header address the entry for imageID names, or nullptr past count. Not dereferenced.
static const void* objcHeaderTableMachHeader(const ObjCHeaderOptRO* images, uint16_t imageID)
{
    if ( imageID >= images->count )
        return nullptr;
    const uint8_t* entry = images->entries + (uint64_t)imageID * images->entsize;
    intptr_t offset;
    memcpy(&offset, entry, sizeof(offset));
    return (const void*)((uintptr_t)entry + (uintptr_t)offset);
}

// Cache images are never unloaded, so a true answer is kept. A false answer is kept for the value of
// infoArrayChangeTimestamp it was computed at, which dyld sets on every add and every removal
// (dlclose, failed-load cleanup), so an unchanged stamp means an unchanged image list. Relaxed atomics are
// enough, a lost update only costs another walk.
static uint8_t sObjCImageSeenLoaded[65536/8];
static uint64_t sObjCImageFalseAtStamp[65536];

// stamp is read before imageCount, so a change during the walk makes the next call see a different stamp.
static bool objcImageIsLoaded(const ObjCHeaderOptRO* images, uint16_t imageID, uint64_t stamp, uint32_t imageCount,
                              const void* (*imageHeader)(uint32_t))
{
    const void* cacheHeader = objcHeaderTableMachHeader(images, imageID);
    if ( cacheHeader == nullptr )
        return false;
    const uint8_t bit = (uint8_t)(1u << (imageID & 7));
    if ( __atomic_load_n(&sObjCImageSeenLoaded[imageID >> 3], __ATOMIC_RELAXED) & bit )
        return true;
    if ( (stamp != 0) && (__atomic_load_n(&sObjCImageFalseAtStamp[imageID], __ATOMIC_RELAXED) == stamp) )
        return false;
    for ( uint32_t i = 0; i < imageCount; ++i ) {
        if ( imageHeader(i) == cacheHeader ) {
            __atomic_fetch_or(&sObjCImageSeenLoaded[imageID >> 3], bit, __ATOMIC_RELAXED);
            return true;
        }
    }
    __atomic_store_n(&sObjCImageFalseAtStamp[imageID], stamp, __ATOMIC_RELAXED);
    return false;
}
// end objc header table

static const ObjCHeaderOptRO* gObjCHeaderTable = nullptr;
//
// during initialization of libSystem this routine will run
// and call dyld, registering the helper functions.
//
extern "C" void tlv_initializer();
void _dyld_initializer()
{
    sHelpers.acquireGlobalDyldLock = resign_for_dyld(&dyldGlobalLockAcquire);
    sHelpers.releaseGlobalDyldLock = resign_for_dyld(&dyldGlobalLockRelease);
    sHelpers.getThreadBufferFor_dlerror = resign_for_dyld(&getPerThreadBufferFor_dlerror);
    sHelpers.malloc = resign_for_dyld(&malloc);
    sHelpers.free = resign_for_dyld(&free);
    sHelpers.cxa_atexit = resign_for_dyld(&cxa_atexit_thunk);
    sHelpers.dyld_shared_cache_missing = resign_for_dyld(&shared_cache_missing);
    sHelpers.dyld_shared_cache_out_of_date = resign_for_dyld(&shared_cache_out_of_date);
    sHelpers.acquireDyldInitializerLock = NULL;
    sHelpers.releaseDyldInitializerLock = NULL;
    sHelpers.pthread_key_create = resign_for_dyld(&pthread_key_create);
    sHelpers.pthread_setspecific = resign_for_dyld(&pthread_setspecific);
    sHelpers.malloc_size = resign_for_dyld(&malloc_size);
    sHelpers.pthread_getspecific = resign_for_dyld(&pthread_getspecific);
    sHelpers.cxa_finalize = resign_for_dyld(&__cxa_finalize);
    sHelpers.startGlueToCallExit = address_of_start;
    sHelpers.hasPerThreadBufferFor_dlerror = resign_for_dyld(&hasPerThreadBufferFor_dlerror);
    sHelpers.isLaunchdOwned = resign_for_dyld(&isLaunchdOwned);
    sHelpers.vm_alloc = resign_for_dyld(&vm_allocate);
    sHelpers.mmap = resign_for_dyld(&mmap);
    sHelpers.cxa_finalize_ranges = resign_for_dyld(&__cxa_finalize_ranges);

    typedef void (*funcType)(dyld::LibSystemHelpers*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

    // Get the optimized objc pointer now that the cache is loaded
    const dyld_all_image_infos* allInfo = _dyld_get_all_image_infos();
    if ( allInfo != nullptr  ) {
        const DyldSharedCache* cache = (const DyldSharedCache*)(allInfo->sharedCacheBaseAddress);
        if ( cache != nullptr ) {
            gObjCOpt = cache->objcOpt();
            size_t optLen = 0;
            const uint8_t* opt = cache->objcOptROContent(&optLen);
            gObjCHeaderTable = objcHeaderTableFromOpt(opt, optLen);
        }
    }

	if ( gUseDyld3 ) {
		dyld3::gAllImages.applyInitialImages();
#if TARGET_OS_IOS && !TARGET_OS_SIMULATOR
        // For binaries built before 13.0, set the lookup function if they need it
        if (dyld_get_program_sdk_version() < DYLD_PACKED_VERSION(13,0,0))
            setLookupFunc((void*)&dyld3::compatFuncLookup);
#endif
	}
	else {
		dyld_func_lookup_and_resign("__dyld_register_thread_helpers", &p);
		if(p != NULL)
			p(&sHelpers);
	}

	tlv_initializer();
}

int dladdr(const void* addr, Dl_info* info)
{
    dyld3::ScopedTimer timer(DBG_DYLD_TIMING_DLADDR, (uint64_t)addr, 0, 0);
    int result = 0;
    if ( gUseDyld3 ) {
        result = dyld3::dladdr(addr, info);
    } else {
        DYLD_LOCK_THIS_BLOCK;
        typedef int (*funcType)(const void* , Dl_info*);
        static funcType __ptrauth_dyld_function_ptr p = NULL;

        if(p == NULL)
            dyld_func_lookup_and_resign("__dyld_dladdr", &p);
        result = p(addr, info);
    }
    timer.setData4(result);
    timer.setData5(info != NULL ? info->dli_fbase : 0);
    timer.setData6(info != NULL ? info->dli_saddr : 0);
    return result;
}

#if !TARGET_OS_DRIVERKIT
char* dlerror()
{
	if ( gUseDyld3 )
		return dyld3::dlerror();

	DYLD_LOCK_THIS_BLOCK;
    typedef char* (*funcType)();
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_dlerror", &p);
	return(p());
}

int dlclose(void* handle)
{
    dyld3::ScopedTimer timer(DBG_DYLD_TIMING_DLCLOSE, (uint64_t)handle, 0, 0);
    int result = 0;
    if ( gUseDyld3 ) {
        timer.setData4(result);
		return dyld3::dlclose(handle);
    }

	DYLD_LOCK_THIS_BLOCK;
    typedef int (*funcType)(void* handle);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_dlclose", &p);
    result = p(handle);
    timer.setData4(result);
	return result;
}

static void* dlopen_internal(const char* path, int mode, void* callerAddress)
{
    dyld3::ScopedTimer timer(DBG_DYLD_TIMING_DLOPEN, path, mode, 0);
    void* result = nullptr;
    if ( gUseDyld3 ) {
        result = dyld3::dlopen_internal(path, mode, callerAddress);
        timer.setData4(result);
        return result;
    }

    // dlopen is special. locking is done inside dyld to allow initializer to run without lock
    DYLD_NO_LOCK_THIS_BLOCK;

    typedef void* (*funcType)(const char* path, int, void*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

    if(p == NULL)
        dyld_func_lookup_and_resign("__dyld_dlopen_internal", &p);
    result = p(path, mode, callerAddress);
    // use asm block to prevent tail call optimization
    // this is needed because dlopen uses __builtin_return_address() and depends on this glue being in the frame chain
    // <rdar://problem/5313172 dlopen() looks too far up stack, can cause crash>
    __asm__ volatile("");
    timer.setData4(result);

	return result;
}

void* dlopen(const char* path, int mode)
{
    void* result = dlopen_internal(path, mode, __builtin_return_address(0));
    if ( result )
        return result;


    return nullptr;
}

void* dlopen_from(const char* path, int mode, void* addressInCaller)
{
#if __has_feature(ptrauth_calls)
    addressInCaller = __builtin_ptrauth_strip(addressInCaller, ptrauth_key_asia);
#endif
    return dlopen_internal(path, mode, addressInCaller);
}

#if !__i386__
void* dlopen_audited(const char* path, int mode)
{
	return dlopen(path, mode);
}
#endif // !__i386__

bool dlopen_preflight(const char* path)
{
    dyld3::ScopedTimer timer(DBG_DYLD_TIMING_DLOPEN_PREFLIGHT, path, 0, 0);
    bool result = false;

    if ( gUseDyld3 ) {
        result = dyld3::dlopen_preflight_internal(path);
        timer.setData4(result);
        return result;
    }

    DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(const char* path, void* callerAddress);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

    if(p == NULL)
        dyld_func_lookup_and_resign("__dyld_dlopen_preflight_internal", &p);
    result = p(path, __builtin_return_address(0));
    timer.setData4(result);
    return result;
}

void* dlsym(void* handle, const char* symbol)
{
    dyld3::ScopedTimer timer(DBG_DYLD_TIMING_DLSYM, handle, symbol, 0);
    void* result = nullptr;

    if ( gUseDyld3 ) {
        result = dyld3::dlsym_internal(handle, symbol, __builtin_return_address(0));
        timer.setData4(result);
        return result;
    }

    DYLD_LOCK_THIS_BLOCK;
    typedef void* (*funcType)(void* handle, const char* symbol, void *callerAddress);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

    if(p == NULL)
        dyld_func_lookup_and_resign("__dyld_dlsym_internal", &p);
    result = p(handle, symbol, __builtin_return_address(0));
    timer.setData4(result);
    return result;
}
#endif // !TARGET_OS_DRIVERKIT


const struct dyld_all_image_infos* _dyld_get_all_image_infos()
{
	if ( gUseDyld3 )
		return dyld3::_dyld_get_all_image_infos();

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef struct dyld_all_image_infos* (*funcType)();
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_get_all_image_infos", &p);
	return p();
}

#if SUPPORT_ZERO_COST_EXCEPTIONS
bool _dyld_find_unwind_sections(void* addr, dyld_unwind_sections* info)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_find_unwind_sections(addr, info);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef void* (*funcType)(void*, dyld_unwind_sections*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_find_unwind_sections", &p);
	return p(addr, info);
}
#endif


#if __i386__ || __x86_64__ || __arm__ || __arm64__
__attribute__((visibility("hidden"))) 
void* _dyld_fast_stub_entry(void* loadercache, long lazyinfo)
{
	DYLD_NO_LOCK_THIS_BLOCK;
    typedef void* (*funcType)(void*, long);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_fast_stub_entry", &p);
	return p(loadercache, lazyinfo);
}
#endif


const char* dyld_image_path_containing_address(const void* addr)
{
	if ( gUseDyld3 )
		return dyld3::dyld_image_path_containing_address(addr);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef const char* (*funcType)(const void*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_image_path_containing_address", &p);
	return p(addr);
}

const struct mach_header* dyld_image_header_containing_address(const void* addr)
{
	if ( gUseDyld3 )
		return dyld3::dyld_image_header_containing_address(addr);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef const mach_header* (*funcType)(const void*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_get_image_header_containing_address", &p);
	return p(addr);
}


bool dyld_shared_cache_some_image_overridden()
{
	if ( gUseDyld3 )
		return dyld3::dyld_shared_cache_some_image_overridden();

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef bool (*funcType)();
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_shared_cache_some_image_overridden", &p);
	return p();
}

bool _dyld_get_shared_cache_uuid(uuid_t uuid)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_get_shared_cache_uuid(uuid);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(uuid_t);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_get_shared_cache_uuid", &p);
	return p(uuid);
}

const void* _dyld_get_shared_cache_range(size_t* length)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_get_shared_cache_range(length);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef const void* (*funcType)(size_t*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_get_shared_cache_range", &p);
	return p(length);
}

bool _dyld_shared_cache_optimized()
{
    if ( gUseDyld3 )
        return dyld3::_dyld_shared_cache_optimized();

    const dyld_all_image_infos* allInfo = _dyld_get_all_image_infos();
    if ( allInfo != nullptr  ) {
        const dyld_cache_header* cacheHeader = (dyld_cache_header*)(allInfo->sharedCacheBaseAddress);
        if ( cacheHeader != nullptr )
            return (cacheHeader->cacheType == kDyldSharedCacheTypeProduction);
    }
    return false;
}

// libobjc asks this for every entry of a relative list of lists, and skips the entry unless the answer is true.
// imageID indexes the cache's objc header table (dyld-1285.19 DyldAPIs.cpp:2504 reads the same index in headeropt_rw).
// Darling's libobjc keeps its own header_info and never sets the cache's loaded bit, so the answer is whether the mach
// header that entry names is an image of the process now. A cache image the policy serves from disk loads at another
// address, and one never loaded is not in the list: both are false. Only an index past the table is false for any
// other reason.

static const void* objcImageHeaderAt(uint32_t i)
{
    return _dyld_get_image_header(i);
}

// Known issue, predates this function: _dyld_get_image_header reads dyld's image array without its lock, so a
// concurrent dlopen that grows the array can be observed mid-update.
bool _dyld_is_preoptimized_objc_image_loaded(uint16_t imageID)
{
    if ( gObjCHeaderTable == nullptr ) {
        // No cache, an objc_opt version this code does not know, or a table that failed validation: keep the old
        // behaviour instead of answering false for every image.
        if ( gUseDyld3 )
            return dyld3::_dyld_is_preoptimized_objc_image_loaded(imageID);

        DYLD_NO_LOCK_THIS_BLOCK;
        typedef bool (*funcType)(uint16_t);
        static funcType __ptrauth_dyld_function_ptr p = NULL;

        if(p == NULL)
            dyld_func_lookup_and_resign("__dyld_is_preoptimized_objc_image_loaded", &p);
        return p(imageID);
    }
    const dyld_all_image_infos* allInfo = _dyld_get_all_image_infos();
    const uint64_t stamp = (allInfo != nullptr) ? (uint64_t)allInfo->infoArrayChangeTimestamp : 0;
    return objcImageIsLoaded(gObjCHeaderTable, imageID, stamp, _dyld_image_count(), &objcImageHeaderAt);
}

// The Swift runtime's other dyld SPIs. Darling serves none of the cache's Swift or objc preoptimization tables, so each
// lookup answers "not found" (NULL, false) and the version is 0, meaning "no optimizations". The Swift runtime then ignores
// the find_* answers and the shared cache range, and scans every conformance section, which does not depend on
// dyld_shared_cache_some_image_overridden() being true. The exports must exist: a missing one leaves the cache's GOT slot
// on the cache's own libdyld code, which runs against dyld state that does not exist here.
uint32_t _dyld_swift_optimizations_version(void)
{
    return 0;
}

bool _dyld_has_preoptimized_swift_protocol_conformances(const struct mach_header* mh)
{
    (void)mh;
    return false;
}

struct _dyld_protocol_conformance_result _dyld_find_protocol_conformance(const void* protocolDescriptor,
                                                                         const void* metadataType,
                                                                         const void* typeDescriptor)
{
    (void)protocolDescriptor; (void)metadataType; (void)typeDescriptor;
    return { _dyld_protocol_conformance_result_kind_not_found, NULL };
}

struct _dyld_protocol_conformance_result _dyld_find_foreign_type_protocol_conformance(const void* protocol,
                                                                                      const char* foreignTypeIdentityStart,
                                                                                      size_t foreignTypeIdentityLength)
{
    (void)protocol; (void)foreignTypeIdentityStart; (void)foreignTypeIdentityLength;
    return { _dyld_protocol_conformance_result_kind_not_found, NULL };
}

struct _dyld_protocol_conformance_result _dyld_find_protocol_conformance_on_disk(const void* protocolDescriptor,
                                                                                 const void* metadataType,
                                                                                 const void* typeDescriptor,
                                                                                 uint32_t flags)
{
    (void)protocolDescriptor; (void)metadataType; (void)typeDescriptor; (void)flags;
    return { _dyld_protocol_conformance_result_kind_not_found, NULL };
}

struct _dyld_protocol_conformance_result _dyld_find_foreign_type_protocol_conformance_on_disk(const void* protocol,
                                                                                              const char* foreignTypeIdentityStart,
                                                                                              size_t foreignTypeIdentityLength,
                                                                                              uint32_t flags)
{
    (void)protocol; (void)foreignTypeIdentityStart; (void)foreignTypeIdentityLength; (void)flags;
    return { _dyld_protocol_conformance_result_kind_not_found, NULL };
}

const void* _dyld_find_pointer_hash_table_entry(const void* table, const void* key1, size_t restKeysCount, const void** restKeys)
{
    (void)table; (void)key1; (void)restKeysCount; (void)restKeys;
    return NULL;
}

// ---- dyld introspection (dyld_introspection.h), begin ----
// CoreSymbolication, ktrace and the other symbolication libraries import these from libdyld. Darling answers them for the
// images of the current process only, from the image list that libdyld already keeps: a snapshot is a copy of that list, an image is
// a header, a path and a slide. The only shared cache it reports is the one this process mapped (handle = its mapped header), and
// no other task. The segment addresses are the runtime (slid) addresses of the loaded image.
struct dyld_image_s {
    const mach_header_64* mh;
    const char*           path;
    intptr_t              slide;
};

struct dyld_process_s {
    uint32_t placeholder;   // there is one process, the current one; the handle only has to be allocated and disposed
};

struct dyld_process_snapshot_s {
    uint32_t     count;
    dyld_image_s images[1];     // count entries, allocated together with the snapshot
};

static const load_command* introspectionFirstCommand(const dyld_image_s* image, uint32_t* ncmds)
{
    if ( image == nullptr )
        return nullptr;
    *ncmds = image->mh->ncmds;
    return (const load_command*)(image->mh + 1);
}

// calls handler for every command of the given kind until it returns false
template <typename Handler>
static void introspectionForEachCommand(const dyld_image_s* image, uint32_t kind, Handler handler)
{
    uint32_t ncmds = 0;
    const load_command* cmd = introspectionFirstCommand(image, &ncmds);
    for (uint32_t i = 0; (cmd != nullptr) && (i != ncmds); ++i) {
        if ( cmd->cmd == kind ) {
            if ( !handler(cmd) )
                return;
        }
        cmd = (const load_command*)((const char*)cmd + cmd->cmdsize);
    }
}

// the cache this process mapped (its header, which libdyld reports as the start of the range), or NULL when there is none
static const dyld_cache_header* introspectionMappedCache(size_t* length)
{
    size_t size = 0;
    const void* base = _dyld_get_shared_cache_range(&size);
    if ( length != nullptr )
        *length = size;
    return (const dyld_cache_header*)base;
}

static const dyld_cache_header* introspectionCacheOf(dyld_shared_cache_t cache, size_t* length)
{
    const dyld_cache_header* mapped = introspectionMappedCache(length);
    return ((cache != nullptr) && ((const void*)cache == (const void*)mapped)) ? mapped : nullptr;
}

dyld_process_t dyld_process_create_for_current_task(void)
{
    dyld_process_s* process = (dyld_process_s*)malloc(sizeof(dyld_process_s));
    if ( process != nullptr )
        process->placeholder = 0;
    return process;
}

dyld_process_t dyld_process_create_for_task(mach_port_t task, kern_return_t* kr)
{
    // A caller may hold a read port of its own task, whose name is not mach_task_self(). Darling reads no other task.
    // QUIRK: for a task the caller cannot read (MACH_PORT_NULL, or a port that names no task) the result is NULL and
    // KERN_FAILURE. dyld_introspection.h is SPI and documents no error codes. Evidence: black-box observation on
    // macOS 26.7.3 x86_64 (tier 2), the same for programs linked against the 10.13, 11.0 and 26 SDKs.
    // Test: tests/dyld-introspection.rb (create_for_task with MACH_PORT_NULL and with a bogus port).
    if ( !mach_task_is_self(task) ) {
        if ( kr != nullptr )
            *kr = KERN_FAILURE;
        return nullptr;
    }
    dyld_process_t process = dyld_process_create_for_current_task();
    if ( kr != nullptr )
        *kr = (process != nullptr) ? KERN_SUCCESS : KERN_RESOURCE_SHORTAGE;
    return process;
}

void dyld_process_dispose(dyld_process_t process)
{
    free(process);
}

dyld_process_snapshot_t dyld_process_snapshot_create_for_process(dyld_process_t process, kern_return_t* kr)
{
    if ( process == nullptr ) {
        if ( kr != nullptr )
            *kr = KERN_INVALID_ARGUMENT;
        return nullptr;
    }
    // the image list can change while it is read: ask for the count once and skip any slot that has gone
    const uint32_t imageCount = _dyld_image_count();
    dyld_process_snapshot_s* snapshot = (dyld_process_snapshot_s*)malloc(sizeof(dyld_process_snapshot_s) + imageCount * sizeof(dyld_image_s));
    if ( snapshot == nullptr ) {
        if ( kr != nullptr )
            *kr = KERN_RESOURCE_SHORTAGE;
        return nullptr;
    }
    snapshot->count = 0;
    for (uint32_t i = 0; i != imageCount; ++i) {
        const mach_header* mh = _dyld_get_image_header(i);
        if ( (mh == nullptr) || (mh->magic != MH_MAGIC_64) )
            continue;
        const char* path = _dyld_get_image_name(i);
        const intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        // each lookup takes the image list lock on its own, so a concurrent dlclose can shift the indices between them
        if ( _dyld_get_image_header(i) != mh )
            continue;
        dyld_image_s& image = snapshot->images[snapshot->count++];
        image.mh    = (const mach_header_64*)mh;
        image.path  = path;
        image.slide = slide;
    }
    if ( kr != nullptr )
        *kr = KERN_SUCCESS;
    return snapshot;
}

void dyld_process_snapshot_dispose(dyld_process_snapshot_t snapshot)
{
    free(snapshot);
}

void dyld_process_snapshot_for_each_image(dyld_process_snapshot_t snapshot, void (^block)(dyld_image_t image))
{
    if ( snapshot == nullptr )
        return;
    for (uint32_t i = 0; i != snapshot->count; ++i)
        block(&snapshot->images[i]);
}

dyld_shared_cache_t dyld_process_snapshot_get_shared_cache(dyld_process_snapshot_t snapshot)
{
    (void)snapshot;
    return (dyld_shared_cache_t)introspectionMappedCache(nullptr);
}

bool dyld_image_copy_uuid(dyld_image_t image, uuid_t* uuid)
{
    bool found = false;
    introspectionForEachCommand(image, LC_UUID, [&](const load_command* cmd) {
        memcpy(*uuid, ((const uuid_command*)cmd)->uuid, sizeof(uuid_t));
        found = true;
        return false;
    });
    return found;
}

const char* dyld_image_get_installname(dyld_image_t image)
{
    const char* name = nullptr;
    introspectionForEachCommand(image, LC_ID_DYLIB, [&](const load_command* cmd) {
        name = (const char*)cmd + ((const dylib_command*)cmd)->dylib.name.offset;
        return false;
    });
    return name;
}

const char* dyld_image_get_file_path(dyld_image_t image)
{
    return (image != nullptr) ? image->path : nullptr;
}

bool dyld_image_for_each_segment_info(dyld_image_t image, void (^block)(const char* segmentName, uint64_t vmAddr, uint64_t vmSize, int perm))
{
    bool any = false;
    introspectionForEachCommand(image, LC_SEGMENT_64, [&](const load_command* cmd) {
        const segment_command_64* seg = (const segment_command_64*)cmd;
        char name[sizeof(seg->segname) + 1];
        memcpy(name, seg->segname, sizeof(seg->segname));
        name[sizeof(seg->segname)] = '\0';
        block(name, seg->vmaddr + image->slide, seg->vmsize, seg->initprot);
        any = true;
        return true;
    });
    return any;
}

bool dyld_image_content_for_segment(dyld_image_t image, const char* segmentName, void (^contentReader)(const void* content, uint64_t vmAddr, uint64_t vmSize))
{
    bool found = false;
    // a name longer than a segname field must not match a segment whose 16 characters it merely starts with
    if ( (segmentName == nullptr) || (strnlen(segmentName, sizeof(segment_command_64::segname) + 1) > sizeof(segment_command_64::segname)) )
        return false;
    introspectionForEachCommand(image, LC_SEGMENT_64, [&](const load_command* cmd) {
        const segment_command_64* seg = (const segment_command_64*)cmd;
        if ( strncmp(seg->segname, segmentName, sizeof(seg->segname)) != 0 )
            return true;
        // a segment that is not readable (__PAGEZERO) has no content to hand out; a readable zero-fill segment does
        if ( !(seg->initprot & VM_PROT_READ) )
            return false;
        const uint64_t address = seg->vmaddr + image->slide;
        contentReader((const void*)(uintptr_t)address, address, seg->vmsize);
        found = true;
        return false;
    });
    return found;
}

// the handle is the mapped header itself, so it is stable for the process lifetime; any other handle (NULL included) is refused
void dyld_for_each_installed_shared_cache(void (^block)(dyld_shared_cache_t cache))
{
    // caches on disk that this process did not map are not enumerated
    if ( dyld_shared_cache_t cache = (dyld_shared_cache_t)introspectionMappedCache(nullptr) )
        block(cache);
}

void dyld_shared_cache_for_each_file(dyld_shared_cache_t cache, void (^block)(const char* filePath))
{
    // The backing files are not reported yet (dyld_shared_cache_file_path() could supply them).
    (void)cache;
    (void)block;
}

// The mapped cache is never unmapped, so its image objects are built once and stay valid for the process lifetime, as snapshot
// images do until their snapshot is disposed. DyldSharedCache::forEachImage walks the table; it reads only the legacy image table until
// the split-cache stack's fix lands, which covers split caches.
static dyld_image_s*  sCacheImages = nullptr;
static uint32_t       sCacheImageCount = 0;
static pthread_once_t sCacheImagesOnce = PTHREAD_ONCE_INIT;

static void introspectionBuildCacheImages(void)
{
    const dyld_cache_header* header = introspectionMappedCache(nullptr);
    if ( header == nullptr )
        return;
    const DyldSharedCache* cache = (const DyldSharedCache*)header;
    const intptr_t slide = (intptr_t)((uintptr_t)header - cache->unslidLoadAddress());
    __block uint32_t count = 0;
    cache->forEachImage(^(const mach_header* mh, const char*) {
        if ( mh->magic == MH_MAGIC_64 )
            ++count;
    });
    sCacheImages = (dyld_image_s*)malloc((count + 1) * sizeof(dyld_image_s));
    if ( sCacheImages == nullptr ) {
        _simple_dprintf(STDERR_FILENO, "dyld: cannot allocate the shared cache image list\n");
        return;
    }
    __block uint32_t filled = 0;
    cache->forEachImage(^(const mach_header* mh, const char* installName) {
        if ( (mh->magic == MH_MAGIC_64) && (filled < count) ) {
            sCacheImages[filled].mh    = (const mach_header_64*)mh;
            sCacheImages[filled].path  = installName;
            sCacheImages[filled].slide = slide;
            ++filled;
        }
    });
    sCacheImageCount = filled;
}

void dyld_shared_cache_for_each_image(dyld_shared_cache_t cache, void (^block)(dyld_image_t image))
{
    if ( introspectionCacheOf(cache, nullptr) == nullptr )
        return;
    pthread_once(&sCacheImagesOnce, &introspectionBuildCacheImages);
    for (uint32_t i = 0; i != sCacheImageCount; ++i)
        block(&sCacheImages[i]);
}

uint64_t dyld_shared_cache_get_base_address(dyld_shared_cache_t cache)
{
    return (uint64_t)(uintptr_t)introspectionCacheOf(cache, nullptr);
}

uint64_t dyld_shared_cache_get_mapped_size(dyld_shared_cache_t cache)
{
    size_t length = 0;
    return (introspectionCacheOf(cache, &length) != nullptr) ? length : 0;
}

// Darling maps the cache privately into every process
bool dyld_shared_cache_is_mapped_private(dyld_shared_cache_t cache)
{
    return introspectionCacheOf(cache, nullptr) != nullptr;
}

void dyld_shared_cache_copy_uuid(dyld_shared_cache_t cache, uuid_t* uuid)
{
    if ( (introspectionCacheOf(cache, nullptr) == nullptr) || !_dyld_get_shared_cache_uuid(*uuid) )
        memset(*uuid, 0, sizeof(uuid_t));
}
// ---- dyld introspection, end ----

// dyld4 returns nullptr when the cache has no Swift prespecialization data, which Darling's loader never has
const void* _dyld_get_swift_prespecialized_data(void)
{
    return NULL;
}

bool _dyld_shared_cache_is_locally_built()
{
    if ( gUseDyld3 )
        return dyld3::_dyld_shared_cache_is_locally_built();

    const dyld_all_image_infos* allInfo = _dyld_get_all_image_infos();
    if ( allInfo != nullptr  ) {
        const dyld_cache_header* cacheHeader = (dyld_cache_header*)(allInfo->sharedCacheBaseAddress);
        if ( cacheHeader != nullptr )
            return (cacheHeader->locallyBuiltCache == 1);
    }
    return false;
}

const char* _dyld_shared_cache_real_path(const char* path)
{
    const dyld_all_image_infos* allInfo = _dyld_get_all_image_infos();
    if ( allInfo != nullptr  ) {
        const DyldSharedCache* cache = (const DyldSharedCache*)(allInfo->sharedCacheBaseAddress);
        if ( cache != nullptr )
            return cache->getCanonicalPath(path);
    }
    return nullptr;
}

bool _dyld_shared_cache_contains_path(const char* path)
{
    return _dyld_shared_cache_real_path(path) != nullptr;
}


uint32_t _dyld_launch_mode()
{
    if ( gUseDyld3 )
        return dyld3::_dyld_launch_mode();

    // in dyld2 mode all flag bits are zero
    return 0;
}

void _dyld_images_for_addresses(unsigned count, const void* addresses[], struct dyld_image_uuid_offset infos[])
{
    if ( gUseDyld3 )
        return dyld3::_dyld_images_for_addresses(count, addresses, infos);

    DYLD_NO_LOCK_THIS_BLOCK;
    typedef const void (*funcType)(unsigned, const void*[], struct dyld_image_uuid_offset[]);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

    if(p == NULL)
        dyld_func_lookup_and_resign("__dyld_images_for_addresses", &p);
    return p(count, addresses, infos);
}

void _dyld_register_for_image_loads(void (*func)(const mach_header* mh, const char* path, bool unloadable))
{
    if ( gUseDyld3 )
        return dyld3::_dyld_register_for_image_loads(func);

    DYLD_NO_LOCK_THIS_BLOCK;
    typedef const void (*funcType)(void (*)(const mach_header* mh, const char* path, bool unloadable));
    static funcType __ptrauth_dyld_function_ptr p = NULL;

    if(p == NULL)
        dyld_func_lookup_and_resign("__dyld_register_for_image_loads", &p);
    return p(func);
}

void _dyld_register_for_bulk_image_loads(void (*func)(unsigned imageCount, const struct mach_header* mhs[], const char* paths[]))
{
    if ( gUseDyld3 )
        return dyld3::_dyld_register_for_bulk_image_loads(func);

    DYLD_NO_LOCK_THIS_BLOCK;
    typedef const void (*funcType)(void (*)(unsigned imageCount, const mach_header* mhs[], const char* paths[]));
    static funcType __ptrauth_dyld_function_ptr p = NULL;

    if(p == NULL)
        dyld_func_lookup_and_resign("__dyld_register_for_bulk_image_loads", &p);
    return p(func);
}

bool dyld_need_closure(const char* execPath, const char* dataContainerRootDir)
{
    return dyld3::dyld_need_closure(execPath, dataContainerRootDir);
}

bool dyld_process_is_restricted()
{
	if ( gUseDyld3 )
		return dyld3::dyld_process_is_restricted();

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef bool (*funcType)();
    static funcType __ptrauth_dyld_function_ptr p = NULL;
	
	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_process_is_restricted", &p);
	return p();
}

const char* dyld_shared_cache_file_path()
{
	if ( gUseDyld3 )
		return dyld3::dyld_shared_cache_file_path();

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef const char* (*funcType)();
    static funcType __ptrauth_dyld_function_ptr p = NULL;
	
	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_shared_cache_file_path", &p);
	return p();
}

bool dyld_has_inserted_or_interposing_libraries()
{
	if ( gUseDyld3 )
		return dyld3::dyld_has_inserted_or_interposing_libraries();

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef bool (*funcType)();
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if (p == NULL)
	    dyld_func_lookup_and_resign("__dyld_has_inserted_or_interposing_libraries", &p);
	return p();
}

bool _dyld_has_fix_for_radar(const char *rdar) {
    // There is no point in shimming this to dyld3, actual functionality can exist purely in libSystem for
    // both dyld2 and dyld3.
    return false;
}


void dyld_dynamic_interpose(const struct mach_header* mh, const struct dyld_interpose_tuple array[], size_t count)
{
	if ( gUseDyld3 )
		return dyld3::dyld_dynamic_interpose(mh, array, count);

	DYLD_LOCK_THIS_BLOCK;
    typedef void (*funcType)(const struct mach_header* mh, const struct dyld_interpose_tuple array[], size_t count);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if (p == NULL)
	    dyld_func_lookup_and_resign("__dyld_dynamic_interpose", &p);
	p(mh, array, count);
}

// SPI called __fork
void _dyld_atfork_prepare()
{
    if ( gUseDyld3 )
        return dyld3::_dyld_atfork_prepare();
#ifdef DARLING
    // Like dyld3 does with its loader lock: hold the global dyld lock across
    // fork(), so that no other thread holds it while the process is copied.
    // Otherwise the child inherits it locked by a thread that does not exist
    // there, and its first dlopen(), dlsym() or dladdr() waits forever.
    dyldGlobalLockAcquire();

    static void (* __ptrauth_dyld_function_ptr p)() = NULL;
    if ( p == NULL )
        dyld_func_lookup_and_resign("__dyld_darling_fork_prepare", &p);
    p();
#endif
}

// SPI called __fork
void _dyld_atfork_parent()
{
    if ( gUseDyld3 )
        return dyld3::_dyld_atfork_parent();
#ifdef DARLING
    dyldGlobalLockRelease();
#endif
}

// SPI called __fork
void _dyld_fork_child()
{
	if ( gUseDyld3 )
		return dyld3::_dyld_fork_child();

#ifdef DARLING
	dyldGlobalLockResetInForkChild();
#endif

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef void (*funcType)();
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_fork_child", &p);
	return p();
}



static void* mapStartOfCache(const char* path, size_t length)
{
	struct stat statbuf;
	if ( dyld3::stat(path, &statbuf) == -1 )
		return NULL;

	if ( (size_t)statbuf.st_size < length )
		return NULL;

	int cache_fd = dyld3::open(path, O_RDONLY, 0);
	if ( cache_fd < 0 )
		return NULL;

	void* result = ::mmap(NULL, length, PROT_READ, MAP_PRIVATE, cache_fd, 0);
	close(cache_fd);

	if ( result == MAP_FAILED )
		return NULL;

	return result;
}


static const dyld_cache_header* findCacheInDirAndMap(const uuid_t cacheUuid, const char* dirPath)
{
	DIR* dirp = ::opendir(dirPath);
	if ( dirp != NULL) {
		dirent entry;
		dirent* entp = NULL;
		char cachePath[PATH_MAX];
		while ( ::readdir_r(dirp, &entry, &entp) == 0 ) {
			if ( entp == NULL )
				break;
			if ( entp->d_type != DT_REG ) 
				continue;
			if ( strlcpy(cachePath, dirPath, PATH_MAX) >= PATH_MAX )
				continue;
			if ( strlcat(cachePath, "/", PATH_MAX) >= PATH_MAX )
				continue;
			if ( strlcat(cachePath, entp->d_name, PATH_MAX) >= PATH_MAX )
				continue;
			if ( const dyld_cache_header* cacheHeader = (dyld_cache_header*)mapStartOfCache(cachePath, 0x00100000) ) {
				if ( (::memcmp(cacheHeader, "dyld_", 5) != 0) || (::memcmp(cacheHeader->uuid, cacheUuid, 16) != 0) ) {
					// wrong uuid, unmap and keep looking
					::munmap((void*)cacheHeader, 0x00100000);
				}
				else {
					// found cache
					closedir(dirp);
					return cacheHeader;
				}
			}
		}
		closedir(dirp);
	}
	return NULL;
}

int dyld_shared_cache_find_iterate_text(const uuid_t cacheUuid, const char* extraSearchDirs[], void (^callback)(const dyld_shared_cache_dylib_text_info* info))
{
	if ( gUseDyld3 )
		return dyld3::dyld_shared_cache_find_iterate_text(cacheUuid, extraSearchDirs, callback);

	const dyld_cache_header* cacheHeader = NULL;
	bool needToUnmap = true;

	// get info from dyld about this process, to see if requested cache is already mapped into this process
	const dyld_all_image_infos* allInfo = _dyld_get_all_image_infos();
	if ( (allInfo != NULL) && (allInfo->sharedCacheBaseAddress != 0) && (memcmp(allInfo->sharedCacheUUID, cacheUuid, 16) == 0) ) {
		// requested cache is already mapped, just re-use it
		cacheHeader = (dyld_cache_header*)(allInfo->sharedCacheBaseAddress);
		needToUnmap = false;
	}
	else {
		// look first is default location for cache files
    #if TARGET_OS_IPHONE
		cacheHeader = findCacheInDirAndMap(cacheUuid, IPHONE_DYLD_SHARED_CACHE_DIR);
    #else
		cacheHeader = findCacheInDirAndMap(cacheUuid, MACOSX_MRM_DYLD_SHARED_CACHE_DIR);
    #endif
		// if not there, look in extra search locations
		if ( cacheHeader == NULL ) {
			for (const char** p = extraSearchDirs; *p != NULL; ++p) {
				cacheHeader = findCacheInDirAndMap(cacheUuid, *p);
				if ( cacheHeader != NULL )
					break;
			}
		}
	}

	if ( cacheHeader == NULL )
		return -1;
	
	if ( cacheHeader->mappingOffset <= __offsetof(dyld_cache_header, imagesTextOffset) ) {
		// old cache without imagesText array
		if ( needToUnmap )
			::munmap((void*)cacheHeader, 0x00100000);
		return -1;
	}

	// walk imageText table and call callback for each entry
	const dyld_cache_mapping_info* mappings = (dyld_cache_mapping_info*)((char*)cacheHeader + cacheHeader->mappingOffset);
	const uint64_t cacheUnslidBaseAddress = mappings[0].address;
	const dyld_cache_image_text_info* imagesText = (dyld_cache_image_text_info*)((char*)cacheHeader + cacheHeader->imagesTextOffset);
	const dyld_cache_image_text_info* imagesTextEnd = &imagesText[cacheHeader->imagesTextCount];
	for (const dyld_cache_image_text_info* p=imagesText; p < imagesTextEnd; ++p) {
		dyld_shared_cache_dylib_text_info dylibTextInfo;
		dylibTextInfo.version			= 2;
		dylibTextInfo.loadAddressUnslid = p->loadAddress;
		dylibTextInfo.textSegmentSize	= p->textSegmentSize;
		dylibTextInfo.path				= (char*)cacheHeader + p->pathOffset;
		::memcpy(dylibTextInfo.dylibUuid, p->uuid, 16);
		dylibTextInfo.textSegmentOffset = p->loadAddress - cacheUnslidBaseAddress;
		callback(&dylibTextInfo);
	}

	if ( needToUnmap )
		::munmap((void*)cacheHeader, 0x00100000);

	return 0;
}

int dyld_shared_cache_iterate_text(const uuid_t cacheUuid, void (^callback)(const dyld_shared_cache_dylib_text_info* info))
{
	if ( gUseDyld3 )
		return dyld3::dyld_shared_cache_iterate_text(cacheUuid, callback);

	const char* extraSearchDirs[] = { NULL };
	return dyld_shared_cache_find_iterate_text(cacheUuid, extraSearchDirs, callback);
}


bool _dyld_is_memory_immutable(const void* addr, size_t length)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_is_memory_immutable(addr, length);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(const void*, size_t);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_is_memory_immutable", &p);
	return p(addr, length);
}


void _dyld_objc_notify_register(_dyld_objc_notify_mapped    mapped,
                                _dyld_objc_notify_init      init,
                                _dyld_objc_notify_unmapped  unmapped)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_objc_notify_register(mapped, init, unmapped);

	DYLD_LOCK_THIS_BLOCK;
    typedef bool (*funcType)(_dyld_objc_notify_mapped, _dyld_objc_notify_init, _dyld_objc_notify_unmapped);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_objc_notify_register", &p);
	p(mapped, init, unmapped);
}

void _dyld_objc_register_callbacks(const struct _dyld_objc_callbacks* callbacks)
{
	if ( gUseDyld3 )
		return dyld3::_dyld_objc_register_callbacks(callbacks);

	DYLD_LOCK_THIS_BLOCK;
    typedef void (*funcType)(const struct _dyld_objc_callbacks*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_objc_register_callbacks", &p);
	p(callbacks);
}

// RTLD_SELF names the image that called this function, so it is answered here: forwarded to the loader,
// the return address would be this frame instead. Everything else the loader resolves.
const struct mach_header* _dyld_get_dlopen_image_header(void* handle)
{
	if ( handle == RTLD_SELF )
		return _dyld_get_image_header_containing_address(__builtin_return_address(0));
	if ( gUseDyld3 )
		return dyld3::_dyld_get_dlopen_image_header(handle);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef const struct mach_header* (*funcType)(void*);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_get_dlopen_image_header", &p);
	return p(handle);
}

void _dyld_missing_symbol_abort()
{
    return dyld3::_dyld_missing_symbol_abort();
}

struct _dyld_section_info_result _dyld_lookup_section_info(const struct mach_header* mh,
                                                            _dyld_section_location_info_t locationHandle,
                                                            enum _dyld_section_location_kind kind)
{
    // The image's own section list answers both loaders; the handle only saves that walk in dyld4.
    return dyld3::_dyld_lookup_section_info(mh, locationHandle, kind);
}

const char* _dyld_get_objc_selector(const char* selName)
{
    // Check the shared cache table if it exists.
    if ( gObjCOpt != nullptr ) {
        if ( const objc_opt::objc_selopt_t* selopt = gObjCOpt->selopt() ) {
            const char* name = selopt->get(selName);
            if (name != nullptr)
                return name;
        }
    }

    if ( gUseDyld3 )
        return dyld3::_dyld_get_objc_selector(selName);

    return nullptr;
}

const void* _dyld_for_objc_header_opt_ro(void)
{
    if ( gUseDyld3 )
        return dyld3::_dyld_for_objc_header_opt_ro();

    return (gObjCOpt != nullptr) ? gObjCOpt->headeropt_ro() : nullptr;
}

void* _dyld_for_objc_header_opt_rw(void)
{
    if ( gUseDyld3 )
        return dyld3::_dyld_for_objc_header_opt_rw();

    return (gObjCOpt != nullptr) ? gObjCOpt->headeropt_rw() : nullptr;
}

// The loader decides whether its objc tables fit the libobjc in the process, so the class count forwards to it
// like the enumerations below; libdyld's own copy of the cache's table (gObjCOpt) answers the header_opt SPIs and selectors.
uint32_t _dyld_objc_class_count(void)
{
    if ( gUseDyld3 )
        return dyld3::_dyld_objc_class_count();

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef uint32_t (*funcType)(void);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_objc_class_count", &p);
	return p();
}

// This dyld2 loader does not allocate a separate protected dyld stack.
extern "C" void _dyld_stack_range(const void** stackBottom, const void** stackTop)
{
    if (stackBottom != nullptr)
        *stackBottom = nullptr;
    if (stackTop != nullptr)
        *stackTop = nullptr;
}

void _dyld_for_each_objc_class(const char* className,
                           void (^callback)(void* classPtr, bool isLoaded, bool* stop)) {
    if ( gUseDyld3 )
        return dyld3::_dyld_for_each_objc_class(className, callback);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef void (*funcType)(const char*, void (^)(void*, bool, bool*));
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_for_each_objc_class", &p);
	p(className, callback);
}

void _dyld_for_each_objc_protocol(const char* protocolName,
                                  void (^callback)(void* protocolPtr, bool isLoaded, bool* stop)) {
    if ( gUseDyld3 )
        return dyld3::_dyld_for_each_objc_protocol(protocolName, callback);

	DYLD_NO_LOCK_THIS_BLOCK;
    typedef void (*funcType)(const char*, void (^)(void*, bool, bool*));
    static funcType __ptrauth_dyld_function_ptr p = NULL;

	if(p == NULL)
	    dyld_func_lookup_and_resign("__dyld_for_each_objc_protocol", &p);
	p(protocolName, callback);
}

void _dyld_register_driverkit_main(void (*mainFunc)(void))
{
    if ( gUseDyld3 )
        return dyld3::_dyld_register_driverkit_main(mainFunc);

    typedef bool (*funcType)(void *);
    static funcType __ptrauth_dyld_function_ptr p = NULL;

    if(p == NULL)
        dyld_func_lookup_and_resign("__dyld_register_driverkit_main", &p);
    p(reinterpret_cast<void *>(mainFunc));
}

// This is populated in the shared cache builder, so that the ranges are protected by __DATA_CONST
// If we have a root, we can find this range in the shared cache libdyld at runtime
typedef std::pair<const uint8_t*, const uint8_t*> ObjCConstantRange;

#if TARGET_OS_OSX
__attribute__((section(("__DATA, __objc_ranges"))))
#else
__attribute__((section(("__DATA_CONST, __objc_ranges"))))
#endif
__attribute__((used))
static ObjCConstantRange gSharedCacheObjCConstantRanges[dyld_objc_string_kind + 1];

static std::pair<const void*, uint64_t> getDyldCacheConstantRanges() {
    const dyld_all_image_infos* allInfo = _dyld_get_all_image_infos();
    if ( allInfo != nullptr  ) {
        const DyldSharedCache* cache = (const DyldSharedCache*)(allInfo->sharedCacheBaseAddress);
        if ( cache != nullptr ) {
            return cache->getObjCConstantRange();
        }
    }
    return { nullptr, 0 };
}

bool _dyld_is_objc_constant(DyldObjCConstantKind kind, const void* addr) {
    assert(kind <= dyld_objc_string_kind);
    // The common case should be that the value is in range, as this is a security
    // check, so first test against the values in the struct.  If we have a root then
    // we'll take the slow path later
    if ( (addr >= gSharedCacheObjCConstantRanges[kind].first) && (addr < gSharedCacheObjCConstantRanges[kind].second) ) {
        // Make sure that we are pointing at the start of a constant object, not in to the middle of it
        uint64_t offset = (uint64_t)addr - (uint64_t)gSharedCacheObjCConstantRanges[kind].first;
        return (offset % (uint64_t)DyldSharedCache::ConstantClasses::cfStringAtomSize) == 0;
    }

    // If we are in the shared cache, then the above check was sufficient, so this really isn't a valid constant address
    extern void* __dso_handle;
    const dyld3::MachOAnalyzer* ma = (const dyld3::MachOAnalyzer*)&__dso_handle;
    if ( ma->inDyldCache() )
        return false;

    // We now know we are a root, so use the pointers in the shared cache libdyld version of gSharedCacheObjCConstantRanges
    static std::pair<const void*, uint64_t> sharedCacheRanges = { nullptr, ~0ULL };

    // FIXME: Should we fold this in as an inititalizer above?
    // That would mean we need to link against somewhere to get ___cxa_guard_acquire/___cxa_guard_release
    if ( sharedCacheRanges.second == ~0ULL )
        sharedCacheRanges = getDyldCacheConstantRanges();

    // We have the range of the section in libdyld in the shared cache, now get an array of ranges from it
    uint64_t numRanges = sharedCacheRanges.second / sizeof(ObjCConstantRange);
    if ( kind >= numRanges )
        return false;

    const ObjCConstantRange* rangeArrayBase = (const ObjCConstantRange*)sharedCacheRanges.first;
    if ( (addr >= rangeArrayBase[kind].first) && (addr < rangeArrayBase[kind].second) ) {
        // Make sure that we are pointing at the start of a constant object, not in to the middle of it
        uint64_t offset = (uint64_t)addr - (uint64_t)rangeArrayBase[kind].first;
        return (offset % (uint64_t)DyldSharedCache::ConstantClasses::cfStringAtomSize) == 0;
    }
    return false;
}
