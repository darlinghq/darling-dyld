# Build of /usr/lib/dyld and libdyld.dylib from dyld4 (Apple's dyld-1378) in place of dyld 852.2.
# Included by the CMakeLists.txt above when DARLING_DYLD4 is ON.

# dyld-1378 has no code for i386 or ppc; a fat file with the 852.2 slices is not wired up yet.
if (BUILD_TARGET_32BIT OR DARLING_PPC)
	message(FATAL_ERROR "DARLING_DYLD4 needs a build without i386 and ppc (-DTARGET_i386=OFF, DARLING_PPC=OFF)")
endif ()
if (TARGET_ARM64)
	message(FATAL_ERROR "DARLING_DYLD4 does not build for arm64 yet: libSystem's __dyld_get_tsd_base needs a replacement first")
endif ()

set(DYLD4 ${CMAKE_CURRENT_SOURCE_DIR}/dyld4)

add_definitions(-nostdinc)
add_definitions(-D_LIBCPP_NO_EXCEPTIONS=1)
# The library must not call the aligned operator new, but dyld needs the type std::align_val_t.
add_definitions(-D_LIBCPP_HAS_NO_ALIGNED_ALLOCATION=1)
add_definitions(-DHAVE_STDINT_H=1)
add_compile_options(
	-DDYLD_VERSION=1378
	-DDYLD_EXCLAVEKIT_UNAVAILABLE=
	-DCORECRYPTO_DONOT_USE_TRANSPARENT_UNION
	"$<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions;-fno-rtti>"
)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -std=c2x")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -std=c++20 -Wno-availability")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -nostdlib")

include_directories(${CMAKE_SOURCE_DIR}/src/external/darlingserver/include)
# One call per directory, last one first: include_directories(BEFORE) reverses a list, and darling/include has to come first.
foreach (dir other-tools cache_builder libdyld lsl mach_o common dyld include/mach-o include darling/include)
	include_directories(BEFORE ${DYLD4}/${dir})
endforeach ()

# The superproject enables ASM-ATT (the host's GNU as), which claims .s files; these are Darwin assembly
# that needs the preprocessor.
set_source_files_properties(
	${DYLD4}/dyld/dyldStartup.s
	${DYLD4}/libdyld/threadLocalHelpers.s
	${DYLD4}/lsl/ProtectedStack.s
	PROPERTIES LANGUAGE ASM)

add_darling_static_library(dyld4_mach_o_static FAT SOURCES
	${DYLD4}/mach_o/Architecture.cpp
	${DYLD4}/mach_o/Archive.cpp
	${DYLD4}/mach_o/BindOpcodes.cpp
	${DYLD4}/mach_o/ChainedFixups.cpp
	${DYLD4}/mach_o/CompactUnwind.cpp
	${DYLD4}/mach_o/DataInCode.cpp
	${DYLD4}/mach_o/DwarfDebug.cpp
	${DYLD4}/mach_o/Error.cpp
	${DYLD4}/mach_o/ExportsTrie.cpp
	${DYLD4}/mach_o/Fixups.cpp
	${DYLD4}/mach_o/FunctionStarts.cpp
	${DYLD4}/mach_o/FunctionVariants.cpp
	${DYLD4}/mach_o/GradedArchitectures.cpp
	${DYLD4}/mach_o/Image.cpp
	${DYLD4}/mach_o/Instructions.cpp
	${DYLD4}/mach_o/LazyLoadDylib.cpp
	${DYLD4}/mach_o/LinkerOptimizationHints.cpp
	${DYLD4}/mach_o/LoggingStub.cpp
	${DYLD4}/mach_o/Misc.cpp
	${DYLD4}/mach_o/NListSymbolTable.cpp
	${DYLD4}/mach_o/ObjC.cpp
	${DYLD4}/mach_o/Platform.cpp
	${DYLD4}/mach_o/Policy.cpp
	${DYLD4}/mach_o/RebaseOpcodes.cpp
	${DYLD4}/mach_o/SplitSeg.cpp
	${DYLD4}/mach_o/Symbol.cpp
	${DYLD4}/mach_o/Universal.cpp
	${DYLD4}/mach_o/UnsafeHeader.cpp
	${DYLD4}/mach_o/Version32.cpp
	${DYLD4}/mach_o/Version64.cpp
)

# --- libdyld.dylib --------------------------------------------------------------------------------
set(DYLIB_INSTALL_NAME "/usr/lib/system/libdyld.dylib")
add_circular(system_dyld FAT
	SOURCES
		${DYLD4}/libdyld/dyld_process_info.cpp
		${DYLD4}/libdyld/dyld_process_info_notify.cpp
		${DYLD4}/libdyld/libdyldGlue.cpp
		${DYLD4}/libdyld/LibSystemHelpers.cpp
		${DYLD4}/libdyld/ThreadLocalVariables.cpp
		${DYLD4}/libdyld/utils.cpp
		${DYLD4}/libdyld/threadLocalHelpers.s
		${DYLD4}/libdyld_introspection/dyld_introspection.cpp
		${DYLD4}/lsl/Allocator.cpp
		${DYLD4}/lsl/PVLEInt64.cpp
		${DYLD4}/common/CRC32c.cpp
		${DYLD4}/common/Diagnostics.cpp
		${DYLD4}/common/DyldSharedCache.cpp
		${DYLD4}/common/FileManager.cpp
		${DYLD4}/common/MachOFile.cpp
		${DYLD4}/common/MachOLayout.cpp
		${DYLD4}/common/MachOLoaded.cpp
		${DYLD4}/common/ProcessAtlas.cpp
		${DYLD4}/common/SafeVMPrimitives.cpp
		${DYLD4}/common/TargetPolicy.cpp
		${DYLD4}/common/Utilities.cpp
		${DYLD4}/darling/libdyld_compat.c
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
	STRONG_DEPENDENCIES
		dyld4_mach_o_static
)
set_target_properties(system_dyld PROPERTIES OUTPUT_NAME "dyld")
set_property(TARGET system_dyld_obj APPEND_STRING PROPERTY
	COMPILE_FLAGS " -DBUILDING_LIBDYLD=1 -DPRIVATE=1")
set_property(TARGET system_dyld APPEND_STRING PROPERTY
	LINK_FLAGS " -Wl,-compatibility_version,1.0.0 -Wl,-current_version,1378.0.0 -Wl,-no_inits -Wl,-data_const -Wl,-dead_strip -Wl,-not_for_dyld_shared_cache -Wl,-unexported_symbol,__ZNSt3*")
# The minimum OS of libdyld is the emulated macOS release, as for 852.2 (see the CMakeLists.txt above)
get_property(DARLING_OS_PRODUCT_VERSION GLOBAL PROPERTY DARLING_OS_PRODUCT_VERSION)
if (NOT DARLING_OS_PRODUCT_VERSION)
	message(FATAL_ERROR "libsystem_kernel did not publish the emulated macOS version")
endif ()
set_property(TARGET system_dyld APPEND_STRING PROPERTY
	LINK_FLAGS " -mmacosx-version-min=${DARLING_OS_PRODUCT_VERSION}")

# --- dyld -----------------------------------------------------------------------------------------
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS_SAVED} -nostdlib")

add_executable(system_loader
	${DYLD4}/dyld/DyldAPIs.cpp
	${DYLD4}/dyld/DyldDelegates.cpp
	${DYLD4}/dyld/dyldMain.cpp
	${DYLD4}/dyld/DyldProcessConfig.cpp
	${DYLD4}/dyld/DyldRuntimeState.cpp
	${DYLD4}/dyld/ExternallyViewableState.cpp
	${DYLD4}/dyld/JustInTimeLoader.cpp
	${DYLD4}/dyld/Loader.cpp
	${DYLD4}/dyld/PrebuiltLoader.cpp
	${DYLD4}/dyld/PrebuiltObjC.cpp
	${DYLD4}/dyld/PrebuiltSwift.cpp
	${DYLD4}/dyld/PremappedLoader.cpp
	${DYLD4}/dyld/RemoteNotificationResponder.cpp
	${DYLD4}/dyld/SharedCacheRuntime.cpp
	${DYLD4}/dyld/Tracing.cpp
	${DYLD4}/dyld/glue.c
	${DYLD4}/dyld/dyldStartup.s
	${DYLD4}/lsl/Allocator.cpp
	${DYLD4}/lsl/PVLEInt64.cpp
	${DYLD4}/lsl/ProtectedStack.s
	${DYLD4}/common/AAREncoder.cpp
	${DYLD4}/common/CachePatching.cpp
	${DYLD4}/common/CRC32c.cpp
	${DYLD4}/common/Diagnostics.cpp
	${DYLD4}/common/DyldSharedCache.cpp
	${DYLD4}/common/FileManager.cpp
	${DYLD4}/common/MachOAnalyzer.cpp
	${DYLD4}/common/MachOFile.cpp
	${DYLD4}/common/MachOLayout.cpp
	${DYLD4}/common/MachOLoaded.cpp
	${DYLD4}/common/MetadataVisitor.cpp
	${DYLD4}/common/MurmurHash.cpp
	${DYLD4}/common/ObjCVisitor.cpp
	${DYLD4}/common/OptimizerSwift.cpp
	${DYLD4}/common/PerfectHash.cpp
	${DYLD4}/common/ProcessAtlas.cpp
	${DYLD4}/common/PropertyList.cpp
	${DYLD4}/common/SwiftVisitor.cpp
	${DYLD4}/common/TargetPolicy.cpp
	${DYLD4}/common/Utilities.cpp
	${DYLD4}/libdyld_introspection/dyld_introspection.cpp
	${DYLD4}/darling/process.c
	darling/src/sandbox-dummy.c
)
use_ld64(system_loader)
dsym(system_loader)
set_target_properties(system_loader PROPERTIES OUTPUT_NAME "dyld")
set_property(TARGET system_loader APPEND_STRING PROPERTY
	COMPILE_FLAGS " -DBUILDING_DYLD=1 -DPRIVATE=1 -gfull -fPIC -fno-stack-check")
set_property(TARGET system_loader APPEND_STRING PROPERTY
	LINK_FLAGS " -Wl,-dylinker -Wl,-e,__dyld_start -Wl,-no_inits -Wl,-fixup_chains -Wl,-data_const -Wl,-dead_strip -nostdlib -Wl,-section_order,__TPRO_CONST,__data:__auth_got:__allocator -Wl,-exported_symbols_list,${DYLD4}/darling/dyld.exp")
# the libraries of the 852.2 dyld
target_link_libraries(system_loader dyld4_mach_o_static libc_static system_blocks_static
	cxx_static
	unwind_static system_m_static cxxabi_static
	keymgr_static system_duct_static
	pthread_static macho_static
	system_trace_static
	corecrypto_static
	compiler_rt_static platform_static
	libc_static64 system_kernel_static64
)
make_fat(system_loader)

install(TARGETS system_dyld DESTINATION libexec/darling/usr/lib/system)
install(TARGETS system_loader DESTINATION libexec/darling/usr/lib)
