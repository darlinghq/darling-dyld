project(dyld-apple)

cmake_minimum_required(VERSION 3.13)

if(COMMAND cmake_policy)
    cmake_policy(SET CMP0003 NEW)
endif(COMMAND cmake_policy)

include (darling_exe)

# Dynamic loading, shared-cache ObjC/selector hash lookups (libdyld) and
# Mach-O trie/fixup processing (dyld) run on every process start and dlopen,
# and C++ templates/hash loops are several times slower at -O0. Keep
# -fno-strict-aliasing on all C/C++ builds (for legacy Mach-O/ObjC punning)
# and apply -O2 when no build type is set or in Debug builds (keeping -ggdb
# and excluding assembly). Explicit Release/RelWithDebInfo/MinSizeRel types
# keep their own optimization flags.
add_compile_options(
	"$<$<OR:$<COMPILE_LANGUAGE:C>,$<COMPILE_LANGUAGE:CXX>>:-fno-strict-aliasing>"
	"$<$<AND:$<OR:$<CONFIG:>,$<CONFIG:Debug>>,$<OR:$<COMPILE_LANGUAGE:C>,$<COMPILE_LANGUAGE:CXX>>>:-O2>"
)

# The documentation and the host tests are the same for both dylds
install(FILES
	doc/man/man1/dyld.1
	doc/man/man1/dyld_usage.1
	DESTINATION
	libexec/darling/usr/share/man/man1
)
install(FILES
	doc/man/man3/dladdr.3
	doc/man/man3/dlclose.3
	doc/man/man3/dlerror.3
	doc/man/man3/dlopen.3
	doc/man/man3/dlopen_preflight.3
	doc/man/man3/dlsym.3
	doc/man/man3/dyld.3
	DESTINATION
	libexec/darling/usr/share/man/man3
)

# Host-side unit tests, run with ctest; they need no Darling build.
enable_testing()
add_test(NAME dyld_host_tests COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/darling/tests/run-host-tests.sh)

option(DARLING_DYLD4 "Build dyld and libdyld from dyld4 (dyld-1378) instead of dyld 852.2" OFF)
if (DARLING_DYLD4)
	include(dyld4/darling/dyld4.cmake)
	return()
endif ()

if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang" AND NOT CMAKE_CXX_COMPILER_VERSION VERSION_LESS "18")
	# Apple files that use variable length arrays on purpose; other files keep the warning
	set_property(SOURCE
		dyld3/AllImages.cpp
		dyld3/APIs.cpp
		dyld3/ClosureBuilder.cpp
		dyld3/ClosureWriter.cpp
		dyld3/Loading.cpp
		dyld3/Logging.cpp
		dyld3/MachOAnalyzer.cpp
		dyld3/PathOverrides.cpp
		src/dyldAPIs.cpp
		src/dyld_debugger.cpp
		src/dyld_process_info_notify.cpp
		src/ImageLoader.cpp
		src/ImageLoaderMachO.cpp
		src/ImageLoaderMachOClassic.cpp
		APPEND PROPERTY COMPILE_OPTIONS -Wno-vla-cxx-extension)
endif()

add_definitions(-nostdinc)
add_definitions(-D_LIBCPP_NO_EXCEPTIONS=1)
# dyld has no aligned_alloc(): the libc++ headers must not refer to the aligned operators new and delete
add_definitions(-D_LIBCPP_HAS_NO_LIBRARY_ALIGNED_ALLOCATION=1)

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -std=c++17 -Wno-availability -include ${CMAKE_SOURCE_DIR}/src/duct/include/CrashReporterClient.h")
set(CMAKE_SHARED_LINKER_FLAGS_SAVED "${CMAKE_SHARED_LINKER_FLAGS}")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -nostdlib")

add_definitions(-DHAVE_STDINT_H=1)

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/launch-cache)
include_directories(${CMAKE_CURRENT_SOURCE_DIR})
# dserver_system_config_t, for the code signing configuration
include_directories(${CMAKE_SOURCE_DIR}/src/external/darlingserver/include)
include_directories(BEFORE ${CMAKE_CURRENT_SOURCE_DIR}/include
	${CMAKE_CURRENT_SOURCE_DIR}/include/mach-o
	${CMAKE_CURRENT_SOURCE_DIR}/dyld3/shared-cache
	${CMAKE_CURRENT_SOURCE_DIR}/dyld3
	${CMAKE_CURRENT_SOURCE_DIR}/src
)

set(DYLIB_INSTALL_NAME "/usr/lib/system/libdyld.dylib")
# The ppc slice (opt-in, see cmake/darling_ppc.cmake): the libdyld of Mac OS X 10.5 is the dyld2 glue, which finds the
# functions of the dyld executable through _dyld_func_lookup (dyldLibSystemClientPPC.c)
set(dyld_ppc_sources
	src/dyldLibSystemClientPPC.c
	src/dyldLibSystemGlue.c
)
set(dyld_ppc_options
	-DBUILDING_LIBDYLD=1 -DHAVE_STDINT_H=1 -fno-exceptions -fno-rtti
	-I${CMAKE_CURRENT_SOURCE_DIR}/launch-cache -I${CMAKE_CURRENT_SOURCE_DIR}
	-I${CMAKE_CURRENT_SOURCE_DIR}/include -I${CMAKE_CURRENT_SOURCE_DIR}/include/mach-o
	-I${CMAKE_CURRENT_SOURCE_DIR}/dyld3/shared-cache -I${CMAKE_CURRENT_SOURCE_DIR}/dyld3
	-I${CMAKE_CURRENT_SOURCE_DIR}/src -I${CMAKE_SOURCE_DIR}/src/external/darlingserver/include)
# libdyld has its own __dyld section and _dyld_func_lookup (dyldLibSystemGlue.c), and so no dylib1.o
set(DARLING_PPC_NO_START_FILE TRUE)
add_circular(system_dyld FAT PPC PPC_STRICT
	PPC_SOURCES ${dyld_ppc_sources}
	PPC_OPTIONS ${dyld_ppc_options}
	PPC_SIBLINGS system_c system_kernel system_malloc system_pthread platform compiler_rt
	SOURCES
	src/dyldAPIsInLibSystem.cpp
	src/dyld_stub_binder.S
	src/dyldLibSystemGlue.c
	src/threadLocalHelpers.S
	src/dyldLock.cpp
	src/threadLocalVariables.c
	src/dyld_process_info.cpp
	src/dyld_process_info_notify.cpp
	src/start_glue.S
	darling/src/macho_utils.c
	darling/src/macho_utils_slices.cpp
	dyld3/AllImages.cpp
	dyld3/APIs.cpp
	dyld3/APIs_macOS.cpp
	dyld3/ClosureBuilder.cpp
	dyld3/Closure.cpp
	dyld3/ClosureFileSystemPhysical.cpp
	#dyld3/ClosurePrinter.cpp
	dyld3/ClosureWriter.cpp
	dyld3/Diagnostics.cpp
	dyld3/shared-cache/DyldSharedCache.cpp
	#dyld3/JSONReader.mm
	dyld3/libdyldEntryVector.cpp
	dyld3/Loading.cpp
	dyld3/Logging.cpp
	dyld3/MachOAnalyzer.cpp
	dyld3/MachOAnalyzerSet.cpp
	dyld3/MachOFile.cpp
	dyld3/MachOLoaded.cpp
	dyld3/PathOverrides.cpp
	dyld3/RootsChecker.cpp
	dyld3/Tracing.cpp

	UPWARD
		system_c
		system_kernel
		system_malloc
		system_blocks
		system_pthread
		system_sandbox
		libdispatch_shared
		compiler_rt
		platform
		launch
)
unset(DARLING_PPC_NO_START_FILE)
set_target_properties(system_dyld PROPERTIES
	OUTPUT_NAME "dyld")
set_property(TARGET system_dyld_obj APPEND_STRING PROPERTY
	COMPILE_FLAGS " -fno-exceptions -fno-rtti -DBUILDING_LIBDYLD=1")
set_property(TARGET system_dyld APPEND_STRING PROPERTY
	LINK_FLAGS " -Wl,-compatibility_version,1.0.0 -Wl,-current_version,421.1.0")
# Stamp libdyld with the emulated macOS release as its minimum OS, the way the system libraries of a macOS release carry that
# release (observed: libdyld.dylib of macOS 26.7 has minos 26.7). Observed in guest runs: with the default stamp (the deployment
# target), the developer-tool front ends refuse tools that need a newer OS; with the emulated release stamped they run. The cause
# is not established (inference: the front end compares against this library's stamp). The release comes from the emulated
# kernel (libsystem_kernel, configured before this directory), as for SystemVersion.plist. The flag comes after the deployment
# target that the compiler flags carry, so that it wins.
get_property(DARLING_OS_PRODUCT_VERSION GLOBAL PROPERTY DARLING_OS_PRODUCT_VERSION)
if (NOT DARLING_OS_PRODUCT_VERSION)
	message(FATAL_ERROR "libsystem_kernel did not publish the emulated macOS version")
endif ()
set_property(TARGET system_dyld APPEND_STRING PROPERTY
	LINK_FLAGS " -mmacosx-version-min=${DARLING_OS_PRODUCT_VERSION}")
#target_link_libraries(system_dyld PRIVATE platform_static32 platform_static64 system_c system_kernel compiler_rt launch)

set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS_SAVED} -nostdlib")

add_executable(system_loader
	src/dyldStartup.S
	src/dyld2.cpp
	src/dyldAPIs.cpp
	src/dyld_debugger.cpp
	src/dyldInitialization.cpp
	src/dyldLock.cpp
	src/dyldNew.cpp
	src/ImageLoader.cpp
	src/ImageLoaderMachOClassic.cpp
	src/ImageLoaderMachOCompressed.cpp
	src/ImageLoaderMachO.cpp
	src/ImageLoaderMegaDylib.cpp
	src/dyldExceptions.c
	src/glue.c
	src/stub_binding_helper.S
	src/start_glue.S
	dyld3/BootArgs.cpp
	dyld3/ClosureBuilder.cpp
	dyld3/Closure.cpp
	dyld3/ClosureFileSystemNull.cpp
	dyld3/ClosureFileSystemPhysical.cpp
	#dyld3/ClosurePrinter.cpp
	dyld3/ClosureWriter.cpp
	dyld3/Tracing.cpp
	dyld3/Loading.cpp
	dyld3/Diagnostics.cpp
	dyld3/DarlingCollectMissing.cpp
	dyld3/DarlingArm64eAdapters.cpp
	dyld3/SharedCacheRuntime.cpp
	dyld3/shared-cache/DyldSharedCache.cpp
	#dyld3/shared-cache/FileUtils.cpp
	dyld3/MachOAnalyzer.cpp
	dyld3/MachOAnalyzerSet.cpp
	dyld3/MachOFile.cpp
	dyld3/MachOLoaded.cpp
	dyld3/PathOverrides.cpp
	dyld3/SharedCacheRuntime.cpp
	dyld3/RootsChecker.cpp
	darling/src/hell.c
	darling/src/sandbox-dummy.c
	version.c # Too make the .exp file work
)

use_ld64(system_loader)
dsym(system_loader)
set_target_properties(system_loader PROPERTIES OUTPUT_NAME "dyld")
set_property(TARGET system_loader APPEND_STRING PROPERTY
	COMPILE_FLAGS " -DBUILDING_DYLD=1 -DPRIVATE=1 -gfull -fPIC -fno-stack-check")
set_property(TARGET system_loader APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-dylinker -Wl,-dead_strip -Wl,-data_const -nostdlib -Wl,-e,__dyld_start -Wl,-fixup_chains -Wl,-image_base,0x1fe00000 -Wl,-exported_symbols_list,${CMAKE_CURRENT_SOURCE_DIR}/src/dyld.exp")
target_link_libraries(system_loader libc_static system_blocks_static
	cxx_static
	unwind_static system_m_static cxxabi_static
	keymgr_static system_duct_static
	pthread_static macho_static
	system_trace_static
	corecrypto_static
)

# One fat archive with every slice
target_link_libraries(system_loader compiler_rt_static platform_static)

if (BUILD_TARGET_32BIT)
	target_link_libraries(system_loader libc_static32 system_kernel_static32)
endif (BUILD_TARGET_32BIT)

if (BUILD_TARGET_64BIT)
	target_link_libraries(system_loader libc_static64 system_kernel_static64)
endif (BUILD_TARGET_64BIT)

make_fat(system_loader)

# The ppc slice (opt-in, see cmake/darling_ppc.cmake): dyld2 alone (src/dyld2ppc.h), built by GCC and linked with the
# static ppc libraries and the C++ runtime of the toolchain, at the address of the dyld of Mac OS X on PowerPC
if (DARLING_PPC)
	set(system_loader_ppc_sources
		src/dyldStartup.S
		src/dyld2.cpp
		src/dyld2ppc.cpp
		src/dyldAPIs.cpp
		src/dyld_debugger.cpp
		src/dyldInitialization.cpp
		src/dyldLock.cpp
		src/dyldNew.cpp
		src/ImageLoader.cpp
		src/ImageLoaderMachOClassic.cpp
		src/ImageLoaderMachO.cpp
		src/dyldExceptions.c
		src/glue.c
		src/stub_binding_helper.S
		src/start_glue.S
		dyld3/BootArgs.cpp
		dyld3/Tracing.cpp
		dyld3/DarlingCollectMissing.cpp
		darling/src/hell.c
		darling/src/sandbox-dummy.c
		version.c
	)
	foreach (source IN LISTS system_loader_ppc_sources)
		if (source MATCHES "\\.cpp$")
			set_property(SOURCE ${source} APPEND_STRING PROPERTY PPC_COMPILE_FLAGS
				" -std=gnu++17 -fexceptions -fno-use-cxa-atexit -include ${CMAKE_SOURCE_DIR}/src/duct/include/CrashReporterClient.h")
		endif ()
	endforeach ()
	set(system_loader_ppc_runtime "")
	foreach (archive libstdc++.a libsupc++.a libgcc_eh.a)
		execute_process(COMMAND "${DARLING_PPC_GXX}" -print-file-name=${archive}
			OUTPUT_VARIABLE archive_path OUTPUT_STRIP_TRAILING_WHITESPACE)
		list(APPEND system_loader_ppc_runtime "${archive_path}")
	endforeach ()
	darling_ppc_executable(system_loader
		SOURCES ${system_loader_ppc_sources}
		DEFINITIONS -DBUILDING_DYLD=1 -DPRIVATE=1 -D__block=
		LINK_OPTIONS -dylinker -dylinker_install_name /usr/lib/dyld -dead_strip -e __dyld_start
			-image_base 0x8fe00000 -exported_symbols_list ${CMAKE_CURRENT_SOURCE_DIR}/src/dyld.exp
		STATIC_LIBRARIES libc_static system_kernel_static platform_static pthread_static keymgr_static macho_static
		LINK_INPUTS ${system_loader_ppc_runtime}
		OUTPUT_NAME dyld)
	darling_ppc_merge(system_loader system_loader)
endif ()

install(TARGETS system_dyld DESTINATION libexec/darling/usr/lib/system)
install(TARGETS system_loader DESTINATION libexec/darling/usr/lib)
