/* -*- mode: C++; c-basic-offset: 4; tab-width: 4 -*-
 *
 * Copyright (c) 2003-2010 Apple Inc. All rights reserved.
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
#ifndef _MACH_O_DYLD_PRIV_H_
#define _MACH_O_DYLD_PRIV_H_

#include <assert.h>
#include <stdbool.h>
#include <unistd.h>
#include <Availability.h>
#include <TargetConditionals.h>
#include <mach-o/dyld.h>
#include <uuid/uuid.h>

#if __cplusplus
extern "C" {
#endif /* __cplusplus */



//
// private interface between libSystem.dylib and dyld
//
extern void _dyld_atfork_prepare(void);
extern void _dyld_atfork_parent(void);
extern void _dyld_fork_child(void);



typedef void (*_dyld_objc_notify_mapped)(unsigned count, const char* const paths[], const struct mach_header* const mh[]);
typedef void (*_dyld_objc_notify_init)(const char* path, const struct mach_header* mh);
typedef void (*_dyld_objc_notify_unmapped)(const char* path, const struct mach_header* mh);


//
// Note: only for use by objc runtime
// Register handlers to be called when objc images are mapped, unmapped, and initialized.
// Dyld will call back the "mapped" function with an array of images that contain an objc-image-info section.
// Those images that are dylibs will have the ref-counts automatically bumped, so objc will no longer need to
// call dlopen() on them to keep them from being unloaded.  During the call to _dyld_objc_notify_register(),
// dyld will call the "mapped" function with already loaded objc images.  During any later dlopen() call,
// dyld will also call the "mapped" function.  Dyld will call the "init" function when dyld would be called
// initializers in that image.  This is when objc calls any +load methods in that image.
//
void _dyld_objc_notify_register(_dyld_objc_notify_mapped    mapped,
                                _dyld_objc_notify_init      init,
                                _dyld_objc_notify_unmapped  unmapped);


//
// get slide for a given loaded mach_header  
// Mac OS X 10.6 and later
//
extern intptr_t _dyld_get_image_slide(const struct mach_header* mh);



struct dyld_unwind_sections
{
	const struct mach_header*		mh;
	const void*						dwarf_section;
	uintptr_t						dwarf_section_length;
	const void*						compact_unwind_section;
	uintptr_t						compact_unwind_section_length;
};


//
// Returns true iff some loaded mach-o image contains "addr".
//	info->mh							mach header of image containing addr
//  info->dwarf_section					pointer to start of __TEXT/__eh_frame section
//  info->dwarf_section_length			length of __TEXT/__eh_frame section
//  info->compact_unwind_section		pointer to start of __TEXT/__unwind_info section
//  info->compact_unwind_section_length	length of __TEXT/__unwind_info section
//
// Exists in Mac OS X 10.6 and later 
#if !__USING_SJLJ_EXCEPTIONS__
extern bool _dyld_find_unwind_sections(void* addr, struct dyld_unwind_sections* info);
#endif


//
// This is an optimized form of dladdr() that only returns the dli_fname field.
//
// Exists in Mac OS X 10.6 and later 
extern const char* dyld_image_path_containing_address(const void* addr);


//
// This is an optimized form of dladdr() that only returns the dli_fbase field.
// Return NULL, if address is not in any image tracked by dyld.
//
// Exists in Mac OS X 10.11 and later
extern const struct mach_header* dyld_image_header_containing_address(const void* addr);

//
// Return the mach header of the process
//
// Exists in Mac OS X 10.16 and later
extern const struct mach_header* _dyld_get_prog_image_header(void);

typedef uint32_t dyld_platform_t;

typedef struct {
    dyld_platform_t platform;
    uint32_t        version;
} dyld_build_version_t;

// Returns the active platform of the process
extern dyld_platform_t dyld_get_active_platform(void) __API_AVAILABLE(macos(10.14), ios(12.0), watchos(5.0), tvos(12.0), bridgeos(3.0));

// Base platforms are platforms that have version numbers (macOS, iOS, watchos, tvOS, bridgeOS)
// All other platforms are mapped to a base platform for version checks

// It is intended that most code in the OS will use the version set constants, which will correctly deal with secret and future
// platforms. For example:

//  if (dyld_program_sdk_at_least(dyld_fall_2018_os_versions)) {
//      New behaviour for programs built against the iOS 12, tvOS 12, watchOS 5, macOS 10.14, or bridgeOS 3 (or newer) SDKs
//  } else {
//      Old behaviour
//  }

// In cases where more precise control is required (such as APIs that were added to varions platforms in different years)
// the os specific values may be used instead. Unlike the version set constants, the platform specific ones will only ever
// return true if the running binary is the platform being testsed, allowing conditions to be built for specific platforms
// and releases that came out at different times. For example:

//  if (dyld_program_sdk_at_least(dyld_platform_version_iOS_12_0)
//      || dyld_program_sdk_at_least(dyld_platform_version_watchOS_6_0)) {
//      New behaviour for programs built against the iOS 12 (fall 2018), watchOS 6 (fall 2019) (or newer) SDKs
//  } else {
//      Old behaviour all other platforms, as well as older iOSes and watchOSes
//  }

extern dyld_platform_t dyld_get_base_platform(dyld_platform_t platform) __API_AVAILABLE(macos(10.14), ios(12.0), watchos(5.0), tvos(12.0), bridgeos(3.0));

// SPI to ask if a platform is a simulation platform
extern bool dyld_is_simulator_platform(dyld_platform_t platform) __API_AVAILABLE(macos(10.14), ios(12.0), watchos(5.0), tvos(12.0), bridgeos(3.0));

// Takes a version and returns if the image was built againt that SDK or newer
// In the case of multi_plaform mach-o's it tests against the active platform
extern bool dyld_sdk_at_least(const struct mach_header* mh, dyld_build_version_t version) __API_AVAILABLE(macos(10.14), ios(12.0), watchos(5.0), tvos(12.0), bridgeos(3.0));

// Takes a version and returns if the image was built with that minos version or newer
// In the case of multi_plaform mach-o's it tests against the active platform
extern bool dyld_minos_at_least(const struct mach_header* mh, dyld_build_version_t version) __API_AVAILABLE(macos(10.14), ios(12.0), watchos(5.0), tvos(12.0), bridgeos(3.0));

// Convenience versions of the previous two functions that run against the the main executable
extern bool dyld_program_sdk_at_least(dyld_build_version_t version) __API_AVAILABLE(macos(10.14), ios(12.0), watchos(5.0), tvos(12.0), bridgeos(3.0));
extern bool dyld_program_minos_at_least(dyld_build_version_t version) __API_AVAILABLE(macos(10.14), ios(12.0), watchos(5.0), tvos(12.0), bridgeos(3.0));

//
// The same checks on a version token: the platform and the version of the program in one value, so that a caller can
// keep it and compare it later.
//
// Exists in Mac OS X 15.0 and later
extern uint64_t dyld_get_program_sdk_version_token(void) __API_AVAILABLE(macos(15.0), ios(18.0), watchos(11.0), tvos(18.0), bridgeos(9.0));
extern uint64_t dyld_get_program_minos_version_token(void) __API_AVAILABLE(macos(15.0), ios(18.0), watchos(11.0), tvos(18.0), bridgeos(9.0));
extern dyld_platform_t dyld_version_token_get_platform(uint64_t token) __API_AVAILABLE(macos(15.0), ios(18.0), watchos(11.0), tvos(18.0), bridgeos(9.0));
extern bool dyld_version_token_at_least(uint64_t token, dyld_build_version_t version) __API_AVAILABLE(macos(15.0), ios(18.0), watchos(11.0), tvos(18.0), bridgeos(9.0));

// Function that walks through the load commands and calls the internal block for every version found
// Intended as a fallback for very complex (and rare) version checks, or for tools that need to
// print our everything for diagnostic reasons
#if __BLOCKS__ /* the interfaces that take a block; not available where there are no Blocks */
extern void dyld_get_image_versions(const struct mach_header* mh, void (^callback)(dyld_platform_t platform, uint32_t sdk_version, uint32_t min_version)) __API_AVAILABLE(macos(10.14), ios(12.0), watchos(5.0), tvos(12.0), bridgeos(3.0));
#endif /* __BLOCKS__ */

// Convienence constants for dyld version SPIs.

// Because we now have so many different OSes with different versions these version set values are intended to
// to provide a more convenient way to version check. They may be used instead of platform specific version in
// dyld_sdk_at_least(), dyld_minos_at_least(), dyld_program_sdk_at_least(), and dyld_program_minos_at_least().
// Since they are references into a lookup table they MUST NOT be used by any code that does not ship as part of
// the OS, as the values may change and the tables in older OSes may not have the necessary values for back
// deployed binaries. These values are future proof against new platforms being added, and any checks against
// platforms that did not exist at the epoch of a version set will return true since all versions of that platform
// are inherently newer.

#define DYLD_MACOSX_VERSION_10_0                0x000a0000
#define DYLD_MACOSX_VERSION_10_1                0x000a0100
#define DYLD_MACOSX_VERSION_10_2                0x000a0200
#define DYLD_MACOSX_VERSION_10_3                0x000a0300
#define DYLD_MACOSX_VERSION_10_4                0x000a0400
#define DYLD_MACOSX_VERSION_10_5                0x000a0500
#define DYLD_MACOSX_VERSION_10_6                0x000a0600
#define DYLD_MACOSX_VERSION_10_7                0x000a0700
#define DYLD_MACOSX_VERSION_10_8                0x000a0800
#define DYLD_MACOSX_VERSION_10_9                0x000a0900
#define DYLD_MACOSX_VERSION_10_10               0x000a0a00
#define DYLD_MACOSX_VERSION_10_10_2             0x000a0a02
#define DYLD_MACOSX_VERSION_10_10_3             0x000a0a03
#define DYLD_MACOSX_VERSION_10_11               0x000a0b00
#define DYLD_MACOSX_VERSION_10_11_2             0x000a0b02
#define DYLD_MACOSX_VERSION_10_11_3             0x000a0b03
#define DYLD_MACOSX_VERSION_10_11_4             0x000a0b04
#define DYLD_MACOSX_VERSION_10_12               0x000a0c00
#define DYLD_MACOSX_VERSION_10_12_1             0x000a0c01
#define DYLD_MACOSX_VERSION_10_12_2             0x000a0c02
#define DYLD_MACOSX_VERSION_10_12_4             0x000a0c04
#define DYLD_MACOSX_VERSION_10_13               0x000a0d00
#define DYLD_MACOSX_VERSION_10_13_1             0x000a0d01
#define DYLD_MACOSX_VERSION_10_13_2             0x000a0d02
#define DYLD_MACOSX_VERSION_10_13_4             0x000a0d04
#define DYLD_MACOSX_VERSION_10_14               0x000a0e00
#define DYLD_MACOSX_VERSION_10_14_1             0x000a0e01
#define DYLD_MACOSX_VERSION_10_14_4             0x000a0e04
#define DYLD_MACOSX_VERSION_10_14_5             0x000a0e05
#define DYLD_MACOSX_VERSION_10_14_6             0x000a0e06
#define DYLD_MACOSX_VERSION_10_15               0x000a0f00
#define DYLD_MACOSX_VERSION_10_15_1             0x000a0f01
#define DYLD_MACOSX_VERSION_10_16               0x000a1000
#define DYLD_MACOSX_VERSION_11_00               0x000b0000
#define DYLD_MACOSX_VERSION_11_1                0x000b0100
#define DYLD_MACOSX_VERSION_11_3                0x000b0300

#define DYLD_IOS_VERSION_2_0                    0x00020000
#define DYLD_IOS_VERSION_2_1                    0x00020100
#define DYLD_IOS_VERSION_2_2                    0x00020200
#define DYLD_IOS_VERSION_3_0                    0x00030000
#define DYLD_IOS_VERSION_3_1                    0x00030100
#define DYLD_IOS_VERSION_3_2                    0x00030200
#define DYLD_IOS_VERSION_4_0                    0x00040000
#define DYLD_IOS_VERSION_4_1                    0x00040100
#define DYLD_IOS_VERSION_4_2                    0x00040200
#define DYLD_IOS_VERSION_4_3                    0x00040300
#define DYLD_IOS_VERSION_5_0                    0x00050000
#define DYLD_IOS_VERSION_5_1                    0x00050100
#define DYLD_IOS_VERSION_6_0                    0x00060000
#define DYLD_IOS_VERSION_6_1                    0x00060100
#define DYLD_IOS_VERSION_7_0                    0x00070000
#define DYLD_IOS_VERSION_7_1                    0x00070100
#define DYLD_IOS_VERSION_8_0                    0x00080000
#define DYLD_IOS_VERSION_8_1                    0x00080100
#define DYLD_IOS_VERSION_8_2                    0x00080200
#define DYLD_IOS_VERSION_8_3                    0x00080300
#define DYLD_IOS_VERSION_8_4                    0x00080400
#define DYLD_IOS_VERSION_9_0                    0x00090000
#define DYLD_IOS_VERSION_9_1                    0x00090100
#define DYLD_IOS_VERSION_9_2                    0x00090200
#define DYLD_IOS_VERSION_9_3                    0x00090300
#define DYLD_IOS_VERSION_10_0                   0x000a0000
#define DYLD_IOS_VERSION_10_1                   0x000a0100
#define DYLD_IOS_VERSION_10_2                   0x000a0200
#define DYLD_IOS_VERSION_10_3                   0x000a0300
#define DYLD_IOS_VERSION_11_0                   0x000b0000
#define DYLD_IOS_VERSION_11_1                   0x000b0100
#define DYLD_IOS_VERSION_11_2                   0x000b0200
#define DYLD_IOS_VERSION_11_3                   0x000b0300
#define DYLD_IOS_VERSION_11_4                   0x000b0400
#define DYLD_IOS_VERSION_12_0                   0x000c0000
#define DYLD_IOS_VERSION_12_1                   0x000c0100
#define DYLD_IOS_VERSION_12_2                   0x000c0200
#define DYLD_IOS_VERSION_12_3                   0x000c0300
#define DYLD_IOS_VERSION_12_4                   0x000c0400
#define DYLD_IOS_VERSION_13_0                   0x000d0000
#define DYLD_IOS_VERSION_13_1                   0x000d0100
#define DYLD_IOS_VERSION_13_2                   0x000d0200
#define DYLD_IOS_VERSION_13_3                   0x000d0300
#define DYLD_IOS_VERSION_13_4                   0x000d0400
#define DYLD_IOS_VERSION_13_5                   0x000d0500
#define DYLD_IOS_VERSION_13_6                   0x000d0600
#define DYLD_IOS_VERSION_13_7                   0x000d0700
#define DYLD_IOS_VERSION_14_0                   0x000e0000
#define DYLD_IOS_VERSION_14_1                   0x000e0100
#define DYLD_IOS_VERSION_14_2                   0x000e0200
#define DYLD_IOS_VERSION_14_3                   0x000e0300
#define DYLD_IOS_VERSION_14_5                   0x000e0500

#define DYLD_WATCHOS_VERSION_1_0                0x00010000
#define DYLD_WATCHOS_VERSION_2_0                0x00020000
#define DYLD_WATCHOS_VERSION_2_1                0x00020100
#define DYLD_WATCHOS_VERSION_2_2                0x00020200
#define DYLD_WATCHOS_VERSION_3_0                0x00030000
#define DYLD_WATCHOS_VERSION_3_1                0x00030100
#define DYLD_WATCHOS_VERSION_3_1_1              0x00030101
#define DYLD_WATCHOS_VERSION_3_2                0x00030200
#define DYLD_WATCHOS_VERSION_4_0                0x00040000
#define DYLD_WATCHOS_VERSION_4_1                0x00040100
#define DYLD_WATCHOS_VERSION_4_2                0x00040200
#define DYLD_WATCHOS_VERSION_4_3                0x00040300
#define DYLD_WATCHOS_VERSION_5_0                0x00050000
#define DYLD_WATCHOS_VERSION_5_1                0x00050100
#define DYLD_WATCHOS_VERSION_5_2                0x00050200
#define DYLD_WATCHOS_VERSION_5_3                0x00050300
#define DYLD_WATCHOS_VERSION_6_0                0x00060000
#define DYLD_WATCHOS_VERSION_6_1                0x00060100
#define DYLD_WATCHOS_VERSION_6_2                0x00060200
#define DYLD_WATCHOS_VERSION_7_0                0x00070000
#define DYLD_WATCHOS_VERSION_7_1                0x00070100
#define DYLD_WATCHOS_VERSION_7_2                0x00070200
#define DYLD_WATCHOS_VERSION_7_4                0x00070400

#define DYLD_TVOS_VERSION_9_0                   0x00090000
#define DYLD_TVOS_VERSION_9_1                   0x00090100
#define DYLD_TVOS_VERSION_9_2                   0x00090200
#define DYLD_TVOS_VERSION_10_0                  0x000a0000
#define DYLD_TVOS_VERSION_10_0_1                0x000a0001
#define DYLD_TVOS_VERSION_10_1                  0x000a0100
#define DYLD_TVOS_VERSION_10_2                  0x000a0200
#define DYLD_TVOS_VERSION_11_0                  0x000b0000
#define DYLD_TVOS_VERSION_11_1                  0x000b0100
#define DYLD_TVOS_VERSION_11_2                  0x000b0200
#define DYLD_TVOS_VERSION_11_3                  0x000b0300
#define DYLD_TVOS_VERSION_11_4                  0x000b0400
#define DYLD_TVOS_VERSION_12_0                  0x000c0000
#define DYLD_TVOS_VERSION_12_1                  0x000c0100
#define DYLD_TVOS_VERSION_12_2                  0x000c0200
#define DYLD_TVOS_VERSION_12_3                  0x000c0300
#define DYLD_TVOS_VERSION_12_4                  0x000c0400
#define DYLD_TVOS_VERSION_13_0                  0x000d0000
#define DYLD_TVOS_VERSION_13_2                  0x000d0200
#define DYLD_TVOS_VERSION_13_3                  0x000d0300
#define DYLD_TVOS_VERSION_13_4                  0x000d0400
#define DYLD_TVOS_VERSION_14_0                  0x000e0000
#define DYLD_TVOS_VERSION_14_1                  0x000e0100
#define DYLD_TVOS_VERSION_14_2                  0x000e0200
#define DYLD_TVOS_VERSION_14_3                  0x000e0300
#define DYLD_TVOS_VERSION_14_5                  0x000e0500

#define DYLD_BRIDGEOS_VERSION_2_0               0x00020000
#define DYLD_BRIDGEOS_VERSION_3_0               0x00030000
#define DYLD_BRIDGEOS_VERSION_3_1               0x00030100
#define DYLD_BRIDGEOS_VERSION_3_4               0x00030400
#define DYLD_BRIDGEOS_VERSION_4_0               0x00040000
#define DYLD_BRIDGEOS_VERSION_4_1               0x00040100
#define DYLD_BRIDGEOS_VERSION_5_0               0x00050000
#define DYLD_BRIDGEOS_VERSION_5_1               0x00050100
#define DYLD_BRIDGEOS_VERSION_5_3               0x00050300

// dyld_fall_2011_os_versions => ios 5.0 / macos 10.7
#define dyld_fall_2011_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007db0901}; })

// dyld_fall_2012_os_versions => ios 6.0 / macos 10.8
#define dyld_fall_2012_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007dc0901}; })

// dyld_fall_2013_os_versions => ios 7.0 / macos 10.9
#define dyld_fall_2013_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007dd0901}; })

// dyld_fall_2014_os_versions => ios 8.0 / macos 10.10
#define dyld_fall_2014_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007de0901}; })

// dyld_fall_2015_os_versions => ios 9.0 / macos 10.11 / tvos 9.0 / watchos 2.0
#define dyld_fall_2015_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007df0901}; })

// dyld_fall_2016_os_versions => ios 10.0 / macos 10.12 / tvos 10.0 / watchos 3.0
#define dyld_fall_2016_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007e00901}; })

// dyld_fall_2017_os_versions => bridgeos 2.0 / ios 11.0 / macos 10.13 / tvos 11.0 / watchos 4.0
#define dyld_fall_2017_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007e10901}; })

// dyld_winter_2017_os_versions => bridgeos 2.0 / ios 11.2 / macos 10.13.2 / tvos 11.2 / watchos 4.2
#define dyld_winter_2017_os_versions                    ({ (dyld_build_version_t){0xffffffff, 0x007e11201}; })

// dyld_fall_2018_os_versions => bridgeos 3.0 / ios 12.0 / macos 10.14 / tvos 12.0 / watchos 5.0
#define dyld_fall_2018_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007e20901}; })

// dyld_late_fall_2018_os_versions => bridgeos 3.1 / ios 12.1 / macos 10.14.1 / tvos 12.1 / watchos 5.1
#define dyld_late_fall_2018_os_versions                 ({ (dyld_build_version_t){0xffffffff, 0x007e21015}; })

// dyld_spring_2019_os_versions => bridgeos 3.4 / ios 12.2 / macos 10.14.4 / tvos 12.2 / watchos 5.2
#define dyld_spring_2019_os_versions                    ({ (dyld_build_version_t){0xffffffff, 0x007e30301}; })

// dyld_summer_2019_os_versions => bridgeos 3.4 / ios 12.3 / macos 10.14.5 / tvos 12.3 / watchos 5.2
#define dyld_summer_2019_os_versions                    ({ (dyld_build_version_t){0xffffffff, 0x007e30601}; })

// dyld_late_summer_2019_os_versions => bridgeos 3.4 / ios 12.4 / macos 10.14.6 / tvos 12.4 / watchos 5.3
#define dyld_late_summer_2019_os_versions               ({ (dyld_build_version_t){0xffffffff, 0x007e30715}; })

// dyld_fall_2019_os_versions => bridgeos 4.0 / ios 13.0 / macos 10.15 / tvos 13.0 / watchos 6.0
#define dyld_fall_2019_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007e30901}; })

// dyld_autumn_2019_os_versions => bridgeos 4.0 / ios 13.1 / macos 10.15 / tvos 13.0 / watchos 6.0
#define dyld_autumn_2019_os_versions                    ({ (dyld_build_version_t){0xffffffff, 0x007e30902}; })

// dyld_late_fall_2019_os_versions => bridgeos 4.1 / ios 13.2 / macos 10.15.1 / tvos 13.2 / watchos 6.1
#define dyld_late_fall_2019_os_versions                 ({ (dyld_build_version_t){0xffffffff, 0x007e31015}; })

// dyld_winter_2019_os_versions => bridgeos 4.1 / ios 13.3 / macos 10.15.1 / tvos 13.3 / watchos 6.1
#define dyld_winter_2019_os_versions                    ({ (dyld_build_version_t){0xffffffff, 0x007e31201}; })

// dyld_spring_2020_os_versions => bridgeos 4.1 / ios 13.4 / macos 10.15.1 / tvos 13.4 / watchos 6.2
#define dyld_spring_2020_os_versions                    ({ (dyld_build_version_t){0xffffffff, 0x007e40301}; })

// dyld_late_spring_2020_os_versions => bridgeos 4.1 / ios 13.5 / macos 10.15.1 / tvos 13.4 / watchos 6.2
#define dyld_late_spring_2020_os_versions               ({ (dyld_build_version_t){0xffffffff, 0x007e40415}; })

// dyld_summer_2020_os_versions => bridgeos 4.1 / ios 13.6 / macos 10.15.1 / tvos 13.4 / watchos 6.2
#define dyld_summer_2020_os_versions                    ({ (dyld_build_version_t){0xffffffff, 0x007e40601}; })

// dyld_late_summer_2020_os_versions => bridgeos 4.1 / ios 13.7 / macos 10.15.1 / tvos 13.4 / watchos 6.2
#define dyld_late_summer_2020_os_versions               ({ (dyld_build_version_t){0xffffffff, 0x007e40715}; })

// dyld_fall_2020_os_versions => bridgeos 5.0 / ios 14.0 / macos 10.16 / tvos 14.0 / watchos 7.0
#define dyld_fall_2020_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007e40901}; })

// dyld_late_fall_2020_os_versions => bridgeos 5.0 / ios 14.2 / macos 10.16 / tvos 14.2 / watchos 7.1
#define dyld_late_fall_2020_os_versions                 ({ (dyld_build_version_t){0xffffffff, 0x007e41015}; })

// dyld_winter_2020_os_versions => bridgeos 5.1 / ios 14.3 / macos 11.1 / tvos 14.3 / watchos 7.2
#define dyld_winter_2020_os_versions                    ({ (dyld_build_version_t){0xffffffff, 0x007e41201}; })

// dyld_spring_2021_os_versions => bridgeos 5.3 / ios 14.5 / macos 11.3 / tvos 14.5 / watchos 7.4
#define dyld_spring_2021_os_versions                    ({ (dyld_build_version_t){0xffffffff, 0x007e50301}; })

// dyld_fall_2022_os_versions => bridgeos 7.0 / driverkit 22.0 / ios 16.0 / macos 13.0 / tvos 16.0 / watchos 9.0
#define dyld_fall_2022_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007e60901}; })

// dyld_fall_2023_os_versions => bridgeos 8.0 / driverkit 23.0 / ios 17.0 / macos 14.0 / tvos 17.0 / watchos 10.0
#define dyld_fall_2023_os_versions                      ({ (dyld_build_version_t){0xffffffff, 0x007e70901}; })


#define dyld_platform_version_macOS_10_0                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_0}; })
#define dyld_platform_version_macOS_10_1                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_1}; })
#define dyld_platform_version_macOS_10_2                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_2}; })
#define dyld_platform_version_macOS_10_3                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_3}; })
#define dyld_platform_version_macOS_10_4                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_4}; })
#define dyld_platform_version_macOS_10_5                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_5}; })
#define dyld_platform_version_macOS_10_6                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_6}; })
#define dyld_platform_version_macOS_10_7                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_7}; })
#define dyld_platform_version_macOS_10_8                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_8}; })
#define dyld_platform_version_macOS_10_9                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_9}; })
#define dyld_platform_version_macOS_10_10               ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_10}; })
#define dyld_platform_version_macOS_10_10_2             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_10_2}; })
#define dyld_platform_version_macOS_10_10_3             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_10_3}; })
#define dyld_platform_version_macOS_10_11               ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_11}; })
#define dyld_platform_version_macOS_10_11_2             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_11_2}; })
#define dyld_platform_version_macOS_10_11_3             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_11_3}; })
#define dyld_platform_version_macOS_10_11_4             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_11_4}; })
#define dyld_platform_version_macOS_10_12               ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_12}; })
#define dyld_platform_version_macOS_10_12_1             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_12_1}; })
#define dyld_platform_version_macOS_10_12_2             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_12_2}; })
#define dyld_platform_version_macOS_10_12_4             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_12_4}; })
#define dyld_platform_version_macOS_10_13               ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_13}; })
#define dyld_platform_version_macOS_10_13_1             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_13_1}; })
#define dyld_platform_version_macOS_10_13_2             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_13_2}; })
#define dyld_platform_version_macOS_10_13_4             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_13_4}; })
#define dyld_platform_version_macOS_10_14               ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_14}; })
#define dyld_platform_version_macOS_10_14_1             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_14_1}; })
#define dyld_platform_version_macOS_10_14_4             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_14_4}; })
#define dyld_platform_version_macOS_10_14_5             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_14_5}; })
#define dyld_platform_version_macOS_10_14_6             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_14_6}; })
#define dyld_platform_version_macOS_10_15               ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_15}; })
#define dyld_platform_version_macOS_10_15_1             ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_15_1}; })
#define dyld_platform_version_macOS_10_16               ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_10_16}; })
#define dyld_platform_version_macOS_11_00               ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_11_00}; })
#define dyld_platform_version_macOS_11_1                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_11_1}; })
#define dyld_platform_version_macOS_11_3                ({ (dyld_build_version_t){PLATFORM_MACOS, DYLD_MACOSX_VERSION_11_3}; })

#define dyld_platform_version_iOS_2_0                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_2_0}; })
#define dyld_platform_version_iOS_2_1                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_2_1}; })
#define dyld_platform_version_iOS_2_2                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_2_2}; })
#define dyld_platform_version_iOS_3_0                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_3_0}; })
#define dyld_platform_version_iOS_3_1                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_3_1}; })
#define dyld_platform_version_iOS_3_2                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_3_2}; })
#define dyld_platform_version_iOS_4_0                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_4_0}; })
#define dyld_platform_version_iOS_4_1                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_4_1}; })
#define dyld_platform_version_iOS_4_2                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_4_2}; })
#define dyld_platform_version_iOS_4_3                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_4_3}; })
#define dyld_platform_version_iOS_5_0                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_5_0}; })
#define dyld_platform_version_iOS_5_1                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_5_1}; })
#define dyld_platform_version_iOS_6_0                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_6_0}; })
#define dyld_platform_version_iOS_6_1                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_6_1}; })
#define dyld_platform_version_iOS_7_0                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_7_0}; })
#define dyld_platform_version_iOS_7_1                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_7_1}; })
#define dyld_platform_version_iOS_8_0                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_8_0}; })
#define dyld_platform_version_iOS_8_1                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_8_1}; })
#define dyld_platform_version_iOS_8_2                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_8_2}; })
#define dyld_platform_version_iOS_8_3                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_8_3}; })
#define dyld_platform_version_iOS_8_4                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_8_4}; })
#define dyld_platform_version_iOS_9_0                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_9_0}; })
#define dyld_platform_version_iOS_9_1                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_9_1}; })
#define dyld_platform_version_iOS_9_2                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_9_2}; })
#define dyld_platform_version_iOS_9_3                   ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_9_3}; })
#define dyld_platform_version_iOS_10_0                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_10_0}; })
#define dyld_platform_version_iOS_10_1                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_10_1}; })
#define dyld_platform_version_iOS_10_2                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_10_2}; })
#define dyld_platform_version_iOS_10_3                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_10_3}; })
#define dyld_platform_version_iOS_11_0                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_11_0}; })
#define dyld_platform_version_iOS_11_1                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_11_1}; })
#define dyld_platform_version_iOS_11_2                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_11_2}; })
#define dyld_platform_version_iOS_11_3                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_11_3}; })
#define dyld_platform_version_iOS_11_4                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_11_4}; })
#define dyld_platform_version_iOS_12_0                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_12_0}; })
#define dyld_platform_version_iOS_12_1                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_12_1}; })
#define dyld_platform_version_iOS_12_2                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_12_2}; })
#define dyld_platform_version_iOS_12_3                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_12_3}; })
#define dyld_platform_version_iOS_12_4                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_12_4}; })
#define dyld_platform_version_iOS_13_0                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_13_0}; })
#define dyld_platform_version_iOS_13_1                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_13_1}; })
#define dyld_platform_version_iOS_13_2                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_13_2}; })
#define dyld_platform_version_iOS_13_3                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_13_3}; })
#define dyld_platform_version_iOS_13_4                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_13_4}; })
#define dyld_platform_version_iOS_13_5                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_13_5}; })
#define dyld_platform_version_iOS_13_6                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_13_6}; })
#define dyld_platform_version_iOS_13_7                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_13_7}; })
#define dyld_platform_version_iOS_14_0                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_14_0}; })
#define dyld_platform_version_iOS_14_1                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_14_1}; })
#define dyld_platform_version_iOS_14_2                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_14_2}; })
#define dyld_platform_version_iOS_14_3                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_14_3}; })
#define dyld_platform_version_iOS_14_5                  ({ (dyld_build_version_t){PLATFORM_IOS, DYLD_IOS_VERSION_14_5}; })

#define dyld_platform_version_watchOS_1_0               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_1_0}; })
#define dyld_platform_version_watchOS_2_0               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_2_0}; })
#define dyld_platform_version_watchOS_2_1               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_2_1}; })
#define dyld_platform_version_watchOS_2_2               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_2_2}; })
#define dyld_platform_version_watchOS_3_0               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_3_0}; })
#define dyld_platform_version_watchOS_3_1               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_3_1}; })
#define dyld_platform_version_watchOS_3_1_1             ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_3_1_1}; })
#define dyld_platform_version_watchOS_3_2               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_3_2}; })
#define dyld_platform_version_watchOS_4_0               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_4_0}; })
#define dyld_platform_version_watchOS_4_1               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_4_1}; })
#define dyld_platform_version_watchOS_4_2               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_4_2}; })
#define dyld_platform_version_watchOS_4_3               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_4_3}; })
#define dyld_platform_version_watchOS_5_0               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_5_0}; })
#define dyld_platform_version_watchOS_5_1               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_5_1}; })
#define dyld_platform_version_watchOS_5_2               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_5_2}; })
#define dyld_platform_version_watchOS_5_3               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_5_3}; })
#define dyld_platform_version_watchOS_6_0               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_6_0}; })
#define dyld_platform_version_watchOS_6_1               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_6_1}; })
#define dyld_platform_version_watchOS_6_2               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_6_2}; })
#define dyld_platform_version_watchOS_7_0               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_7_0}; })
#define dyld_platform_version_watchOS_7_1               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_7_1}; })
#define dyld_platform_version_watchOS_7_2               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_7_2}; })
#define dyld_platform_version_watchOS_7_4               ({ (dyld_build_version_t){PLATFORM_WATCHOS, DYLD_WATCHOS_VERSION_7_4}; })

#define dyld_platform_version_tvOS_9_0                  ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_9_0}; })
#define dyld_platform_version_tvOS_9_1                  ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_9_1}; })
#define dyld_platform_version_tvOS_9_2                  ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_9_2}; })
#define dyld_platform_version_tvOS_10_0                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_10_0}; })
#define dyld_platform_version_tvOS_10_0_1               ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_10_0_1}; })
#define dyld_platform_version_tvOS_10_1                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_10_1}; })
#define dyld_platform_version_tvOS_10_2                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_10_2}; })
#define dyld_platform_version_tvOS_11_0                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_11_0}; })
#define dyld_platform_version_tvOS_11_1                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_11_1}; })
#define dyld_platform_version_tvOS_11_2                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_11_2}; })
#define dyld_platform_version_tvOS_11_3                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_11_3}; })
#define dyld_platform_version_tvOS_11_4                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_11_4}; })
#define dyld_platform_version_tvOS_12_0                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_12_0}; })
#define dyld_platform_version_tvOS_12_1                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_12_1}; })
#define dyld_platform_version_tvOS_12_2                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_12_2}; })
#define dyld_platform_version_tvOS_12_3                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_12_3}; })
#define dyld_platform_version_tvOS_12_4                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_12_4}; })
#define dyld_platform_version_tvOS_13_0                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_13_0}; })
#define dyld_platform_version_tvOS_13_2                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_13_2}; })
#define dyld_platform_version_tvOS_13_3                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_13_3}; })
#define dyld_platform_version_tvOS_13_4                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_13_4}; })
#define dyld_platform_version_tvOS_14_0                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_14_0}; })
#define dyld_platform_version_tvOS_14_1                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_14_1}; })
#define dyld_platform_version_tvOS_14_2                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_14_2}; })
#define dyld_platform_version_tvOS_14_3                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_14_3}; })
#define dyld_platform_version_tvOS_14_5                 ({ (dyld_build_version_t){PLATFORM_TVOS, DYLD_TVOS_VERSION_14_5}; })

#define dyld_platform_version_bridgeOS_2_0              ({ (dyld_build_version_t){PLATFORM_BRIDGEOS, DYLD_BRIDGEOS_VERSION_2_0}; })
#define dyld_platform_version_bridgeOS_3_0              ({ (dyld_build_version_t){PLATFORM_BRIDGEOS, DYLD_BRIDGEOS_VERSION_3_0}; })
#define dyld_platform_version_bridgeOS_3_1              ({ (dyld_build_version_t){PLATFORM_BRIDGEOS, DYLD_BRIDGEOS_VERSION_3_1}; })
#define dyld_platform_version_bridgeOS_3_4              ({ (dyld_build_version_t){PLATFORM_BRIDGEOS, DYLD_BRIDGEOS_VERSION_3_4}; })
#define dyld_platform_version_bridgeOS_4_0              ({ (dyld_build_version_t){PLATFORM_BRIDGEOS, DYLD_BRIDGEOS_VERSION_4_0}; })
#define dyld_platform_version_bridgeOS_4_1              ({ (dyld_build_version_t){PLATFORM_BRIDGEOS, DYLD_BRIDGEOS_VERSION_4_1}; })
#define dyld_platform_version_bridgeOS_5_0              ({ (dyld_build_version_t){PLATFORM_BRIDGEOS, DYLD_BRIDGEOS_VERSION_5_0}; })
#define dyld_platform_version_bridgeOS_5_1              ({ (dyld_build_version_t){PLATFORM_BRIDGEOS, DYLD_BRIDGEOS_VERSION_5_1}; })
#define dyld_platform_version_bridgeOS_5_3              ({ (dyld_build_version_t){PLATFORM_BRIDGEOS, DYLD_BRIDGEOS_VERSION_5_3}; })


//
// This finds the SDK version a binary was built against.
// Returns zero on error, or if SDK version could not be determined.
//
// Exists in Mac OS X 10.8 and later 
// Exists in iOS 6.0 and later
extern uint32_t dyld_get_sdk_version(const struct mach_header* mh);


//
// This finds the SDK version that the main executable was built against.
// Returns zero on error, or if SDK version could not be determined.
//
// Note on watchOS, this returns the equivalent iOS SDK version number
// (i.e an app built against watchOS 2.0 SDK returne 9.0).  To see the
// platform specific sdk version use dyld_get_program_sdk_watch_os_version().
//
// Exists in Mac OS X 10.8 and later 
// Exists in iOS 6.0 and later
extern uint32_t dyld_get_program_sdk_version(void);

#if TARGET_OS_WATCH
// watchOS only.
// This finds the Watch OS SDK version that the main executable was built against.
// Exists in Watch OS 2.0 and later
extern uint32_t dyld_get_program_sdk_watch_os_version(void) __API_AVAILABLE(watchos(2.0));


// watchOS only.
// This finds the Watch min OS version that the main executable was built to run on.
// Note: dyld_get_program_min_os_version() returns the iOS equivalent (e.g. 9.0)
//       whereas this returns the raw watchOS version (e.g. 2.0).
// Exists in Watch OS 3.0 and later
extern uint32_t dyld_get_program_min_watch_os_version(void) __API_AVAILABLE(watchos(3.0));
#endif

#if TARGET_OS_BRIDGE
// bridgeOS only.
// This finds the bridgeOS SDK version that the main executable was built against.
// Exists in bridgeOSOS 2.0 and later
extern uint32_t dyld_get_program_sdk_bridge_os_version(void) __API_AVAILABLE(bridgeos(2.0));

// bridgeOS only.
// This finds the Watch min OS version that the main executable was built to run on.
// Note: dyld_get_program_min_os_version() returns the iOS equivalent (e.g. 9.0)
//       whereas this returns the raw bridgeOS version (e.g. 2.0).
// Exists in bridgeOS 2.0 and later
extern uint32_t dyld_get_program_min_bridge_os_version(void) __API_AVAILABLE(bridgeos(2.0));
#endif

//
// This finds the min OS version a binary was built to run on.
// Returns zero on error, or if no min OS recorded in binary.
//
// Exists in Mac OS X 10.8 and later 
// Exists in iOS 6.0 and later
extern uint32_t dyld_get_min_os_version(const struct mach_header* mh);


//
// This finds the min OS version the main executable was built to run on.
// Returns zero on error, or if no min OS recorded in binary.
//
// Exists in Mac OS X 10.8 and later 
// Exists in iOS 6.0 and later
extern uint32_t dyld_get_program_min_os_version(void);




//
// Returns if any OS dylib has overridden its copy in the shared cache
//
// Exists in iPhoneOS 3.1 and later 
// Exists in Mac OS X 10.10 and later
extern bool dyld_shared_cache_some_image_overridden(void);


	
//
// Returns if the process is setuid or is code signed with entitlements.
// NOTE: It is safe to call this prior to malloc being initialized.  This function
// is guaranteed to not call malloc, or depend on its state.
//
// Exists in Mac OS X 10.9 and later
extern bool dyld_process_is_restricted(void);



//
// Returns path used by dyld for standard dyld shared cache file for the current arch.
//
// Exists in Mac OS X 10.11 and later
extern const char* dyld_shared_cache_file_path(void);



//
// Returns if there are any inserted (via DYLD_INSERT_LIBRARIES) or interposing libraries.
//
// Exists in Mac OS X 10.15 and later
extern bool dyld_has_inserted_or_interposing_libraries(void);

//
// Return true if dyld contains a fix for a specific identifier. Intended for staging breaking SPI
// changes
//
// Exists in macOS 10.16, iOS 14, tvOS14, watchOS 7 and later

extern bool _dyld_has_fix_for_radar(const char *rdar);


//
// <rdar://problem/13820686> for OpenGL to tell dyld it is ok to deallocate a memory based image when done.
//
// Exists in Mac OS X 10.9 and later
#define NSLINKMODULE_OPTION_CAN_UNLOAD                  0x20


//
// Update all bindings on specified image. 
// Looks for uses of 'replacement' and changes it to 'replacee'.
// NOTE: this is less safe than using static interposing via DYLD_INSERT_LIBRARIES
// because the running program may have already copy the pointer values to other
// locations that dyld does not know about.
//
struct dyld_interpose_tuple {
	const void* replacement;
	const void* replacee;
};
extern void dyld_dynamic_interpose(const struct mach_header* mh, const struct dyld_interpose_tuple array[], size_t count);


struct dyld_shared_cache_dylib_text_info {
	uint64_t		version;		// current version 2
	// following fields all exist in version 1
	uint64_t		loadAddressUnslid;
	uint64_t		textSegmentSize; 
	uuid_t			dylibUuid;
	const char*		path;			// pointer invalid at end of iterations
	// following fields all exist in version 2
	uint64_t        textSegmentOffset;  // offset from start of cache
};
typedef struct dyld_shared_cache_dylib_text_info dyld_shared_cache_dylib_text_info;


#ifdef __BLOCKS__
//
// Given the UUID of a dyld shared cache file, this function will attempt to locate the cache
// file and if found iterate all images, returning info about each one.  Returns 0 on success.
//
// Exists in Mac OS X 10.11 and later
//           iOS 9.0 and later
#if __BLOCKS__ /* the interfaces that take a block; not available where there are no Blocks */
extern int dyld_shared_cache_iterate_text(const uuid_t cacheUuid, void (^callback)(const dyld_shared_cache_dylib_text_info* info));
#endif /* __BLOCKS__ */


//
// Given the UUID of a dyld shared cache file, and a NULL terminated array of extra directory paths to search,
// this function will scan the standard and extra directories looking for a cache file that matches the UUID
// and if found iterate all images, returning info about each one.  Returns 0 on success.
//
// Exists in Mac OS X 10.12 and later
//           iOS 10.0 and later
#if __BLOCKS__ /* the interfaces that take a block; not available where there are no Blocks */
extern int dyld_shared_cache_find_iterate_text(const uuid_t cacheUuid, const char* extraSearchDirs[], void (^callback)(const dyld_shared_cache_dylib_text_info* info));
#endif /* __BLOCKS__ */
#endif /* __BLOCKS */


//
// Returns if the specified address range is in a dyld owned memory
// that is mapped read-only and will never be unloaded.
//
// Exists in Mac OS X 10.12 and later
//           iOS 10.0 and later
extern bool _dyld_is_memory_immutable(const void* addr, size_t length);


//
// Finds the UUID (from LC_UUID load command) of given image.
// Returns false if LC_UUID is missing or mach_header is malformed.
//
// Exists in Mac OS X 10.12 and later
// Exists in iOS 10.0 and later
extern bool _dyld_get_image_uuid(const struct mach_header* mh, uuid_t uuid);


//
// Gets the UUID of the dyld shared cache in the current process.
// Returns false if there is no dyld shared cache in use by the processes.
//
// Exists in Mac OS X 10.12 and later
// Exists in iOS 10.0 and later
extern bool _dyld_get_shared_cache_uuid(uuid_t uuid);


//
// Returns the start address of the dyld cache in the process and sets length to the size of the cache.
// Returns NULL if the process is not using a dyld shared cache
//
// Exists in Mac OS X 10.13 and later
// Exists in iOS 11.0 and later
extern const void* _dyld_get_shared_cache_range(size_t* length);


//
// Returns if the currently active dyld shared cache is optimized.
// Note: macOS does not use optimized caches and will always return false.
//
// Exists in Mac OS X 10.15 and later
// Exists in iOS 13.0 and later
extern bool _dyld_shared_cache_optimized(void);


//
// Returns if the currently active dyld shared cache was built locally.
//
// Exists in Mac OS X 10.15 and later
// Exists in iOS 13.0 and later
extern bool _dyld_shared_cache_is_locally_built(void);


//
// Used by libobjc: the number of classes in the shared cache's Objective-C
// class table, or 0 without a shared cache or such a table.
//
// Exists in Mac OS X 12.0 and later
extern uint32_t _dyld_objc_class_count(void);

//
// Used by libobjc: whether the shared-cache image identified by imageID, one
// with preoptimized categories, is loaded. imageID's meaning is private to
// dyld and libobjc.
//
// Exists in Mac OS X 14.0 and later
extern bool _dyld_is_preoptimized_objc_image_loaded(uint16_t imageID);

// The dyld SPIs that the Swift runtime queries for preoptimized protocol conformances. Darling serves no Swift
// optimizations; see the definitions in dyldAPIsInLibSystem.cpp.
enum _dyld_protocol_conformance_result_kind {
  _dyld_protocol_conformance_result_kind_found_descriptor,
  _dyld_protocol_conformance_result_kind_found_witness_table,
  _dyld_protocol_conformance_result_kind_not_found,
  _dyld_protocol_conformance_result_kind_definitive_failure
  // a caller treats a kind it does not know as a failure that is not final
};

struct _dyld_protocol_conformance_result {
    // one of _dyld_protocol_conformance_result_kind, stored as a pointer-sized integer
    uintptr_t kind;

    // the conformance descriptor for ..._found_descriptor, the witness table for ..._found_witness_table, else unused
    const void *value;
};

// Looks up a preoptimized conformance of a type to a protocol.
extern struct _dyld_protocol_conformance_result
_dyld_find_protocol_conformance(const void *protocolDescriptor,
                                const void *metadataType,
                                const void *typeDescriptor);

// The same, for a foreign type that is identified by its name.
extern struct _dyld_protocol_conformance_result
_dyld_find_foreign_type_protocol_conformance(const void *protocol,
                                             const char *foreignTypeIdentityStart,
                                             size_t foreignTypeIdentityLength);

// Version of the preoptimizations that are available; 0 when there are none.
extern uint32_t _dyld_swift_optimizations_version(void);

// Defined when the declarations above are available.
#define DYLD_FIND_PROTOCOL_CONFORMANCE_DEFINED 1

// Whether the on-disk image with this header carries preoptimized protocol conformances.
extern bool _dyld_has_preoptimized_swift_protocol_conformances(const struct mach_header* mh);

// The two lookups above, for conformances preoptimized for an image on disk.
extern struct _dyld_protocol_conformance_result
_dyld_find_protocol_conformance_on_disk(const void *protocolDescriptor,
                                        const void *metadataType,
                                        const void *typeDescriptor,
                                        uint32_t flags);

extern struct _dyld_protocol_conformance_result
_dyld_find_foreign_type_protocol_conformance_on_disk(const void *protocol,
                                                     const char *foreignTypeIdentityStart,
                                                     size_t foreignTypeIdentityLength,
                                                     uint32_t flags);

// Defined when the on-disk declarations above are available.
#define DYLD_FIND_PROTOCOL_ON_DISK_CONFORMANCE_DEFINED 1

// Looks a key up in a preoptimized pointer hash table; NULL when it is not there.
extern const void *_dyld_find_pointer_hash_table_entry(const void *table,
                                                       const void *key1,
                                                       size_t restKeysCount,
                                                       const void **restKeys);

// Defined when the lookup above is available.
#define DYLD_FIND_POINTER_HASH_TABLE_ENTRY_DEFINED 1
// Called only by the Swift runtime to find the shared cache's prespecialized metadata. NULL when there is none.
extern const void* _dyld_get_swift_prespecialized_data(void);
#define DYLD_GET_SWIFT_PRESPECIALIZED_DATA_DEFINED 1

//
// Returns if the given app needs a closure built.
//
// Exists in Mac OS X 10.15 and later
// Exists in iOS 13.0 and later
extern bool dyld_need_closure(const char* execPath, const char* dataContainerRootDir);


struct dyld_image_uuid_offset {
    uuid_t                      uuid;
	uint64_t                    offsetInImage;
    const struct mach_header*   image;
};

//
// Given an array of addresses, returns info about each address.
// Common usage is the array or addresses was produced by a stack backtrace.
// For each address, returns the where that image was loaded, the offset
// of the address in the image, and the image's uuid.  If a specified
// address is unknown to dyld, all fields will be returned a zeros.
//
// Exists in macOS 10.14 and later
// Exists in iOS 12.0 and later
extern void _dyld_images_for_addresses(unsigned count, const void* addresses[], struct dyld_image_uuid_offset infos[]);


//
// Lets you register a callback which is called each time an image is loaded and provides the mach_header*, path, and
// whether the image may be unloaded later.  During the call to _dyld_register_for_image_loads(), the callback is called
// once for each image currently loaded.
//
// Exists in macOS 10.14 and later
// Exists in iOS 12.0 and later
extern void _dyld_register_for_image_loads(void (*func)(const struct mach_header* mh, const char* path, bool unloadable));




//
// Lets you register a callback which is called for bulk notifications of images loaded. During the call to
// _dyld_register_for_bulk_image_loads(), the callback is called once with all images currently loaded.
// Then later during dlopen() the callback is called once with all newly images.
//
// Exists in macOS 10.15 and later
// Exists in iOS 13.0 and later
extern void _dyld_register_for_bulk_image_loads(void (*func)(unsigned imageCount, const struct mach_header* mhs[], const char* paths[]));


//
// DriverKit main executables do not have an LC_MAIN.  Instead DriverKit.framework's initializer calls
// _dyld_register_driverkit_main() with a function pointer that dyld should call into instead
// of using LC_MAIN.
//
extern void _dyld_register_driverkit_main(void (*mainFunc)(void));


//
// This is similar to _dyld_shared_cache_contains_path(), except that it returns the canonical
// shared cache path for the given path.
//
// Exists in macOS 10.16 and later
// Exists in iOS 14.0 and later
extern const char* _dyld_shared_cache_real_path(const char* path);


//
// Dyld has a number of modes. This function returns the mode for the current process.
// dyld2 is the classic "interpreter" way to run.
// dyld3 runs by compiling down and caching what dyld needs to do into a "closure".
//
// Exists in macOS 10.16 and later
// Exists in iOS 14.0 and later
//
#define DYLD_LAUNCH_MODE_USING_CLOSURE               0x00000001     // if 0, then running in classic dyld2 mode
#define DYLD_LAUNCH_MODE_BUILT_CLOSURE_AT_LAUNCH     0x00000002     // launch was slow, to build closure
#define DYLD_LAUNCH_MODE_CLOSURE_SAVED_TO_FILE       0x00000004     // next launch will be faster
#define DYLD_LAUNCH_MODE_CLOSURE_FROM_OS             0x00000008     // closure built into dyld cache
#define DYLD_LAUNCH_MODE_MINIMAL_CLOSURE             0x00000010     // closure does not contain fix ups
extern uint32_t _dyld_launch_mode(void);


//
// When dyld must terminate a process because of a required dependent dylib
// could not be loaded or a symbol is missing, dyld calls abort_with_reason()
// using one of the following error codes.
//
#define DYLD_EXIT_REASON_DYLIB_MISSING          1
#define DYLD_EXIT_REASON_DYLIB_WRONG_ARCH       2
#define DYLD_EXIT_REASON_DYLIB_WRONG_VERSION    3
#define DYLD_EXIT_REASON_SYMBOL_MISSING         4
#define DYLD_EXIT_REASON_CODE_SIGNATURE         5
#define DYLD_EXIT_REASON_FILE_SYSTEM_SANDBOX    6
#define DYLD_EXIT_REASON_MALFORMED_MACHO        7
#define DYLD_EXIT_REASON_OTHER                  9

//
// When it has more information about the termination, dyld will use abort_with_payload().
// The payload is a dyld_abort_payload structure.  The fixed fields are offsets into the
// payload for the corresponding string.  If the offset is zero, that string is not available.
//
struct dyld_abort_payload {
	uint32_t version;                   // first version is 1
	uint32_t flags;                     // 0x00000001 means dyld terminated at launch, backtrace not useful
	uint32_t targetDylibPathOffset;     // offset in payload of path string to dylib that could not be loaded
	uint32_t clientPathOffset;          // offset in payload of path string to image requesting dylib
	uint32_t symbolOffset;              // offset in payload of symbol string that could not be found
	// string data
};
typedef struct dyld_abort_payload dyld_abort_payload;


// These global variables are implemented in libdyld.dylib
// Old programs that used crt1.o also defined these globals.
// The ones in dyld are not used when an old program is run.
extern int          NXArgc;
extern const char** NXArgv;
extern       char** environ;       // POSIX says this not const, because it pre-dates const
extern const char*  __progname;


// called by libSystem_initializer only
extern void _dyld_initializer(void);

// never called from source code. Used by static linker to implement lazy binding
extern void dyld_stub_binder(void) __asm__("dyld_stub_binder");

// never call from source code.  Used by closure builder to bind missing lazy symbols to
extern void _dyld_missing_symbol_abort(void);

// Called only by objc to see if dyld has uniqued this selector.
// Returns the value if dyld has uniqued it, or nullptr if it has not.
// Note, this function must be called after _dyld_objc_notify_register.
//
// Exists in Mac OS X 10.15 and later
// Exists in iOS 13.0 and later
extern const char* _dyld_get_objc_selector(const char* selName);


// Called only by objc to see if dyld has pre-optimized classes with this name.
// The callback will be called once for each class with the given name where
// isLoaded is true if that class is in a binary which has been previously passed
// to the objc load notifier.
// Note you can set stop to true to stop iterating.
// Also note, this function must be called after _dyld_objc_notify_register.
//
// Exists in Mac OS X 10.15 and later
// Exists in iOS 13.0 and later
#if __BLOCKS__ /* the interfaces that take a block; not available where there are no Blocks */
extern void _dyld_for_each_objc_class(const char* className,
                                      void (^callback)(void* classPtr, bool isLoaded, bool* stop));
#endif /* __BLOCKS__ */


// Called only by objc to see if dyld has pre-optimized protocols with this name.
// The callback will be called once for each protocol with the given name where
// isLoaded is true if that protocol is in a binary which has been previously passed
// to the objc load notifier.
// Note you can set stop to true to stop iterating.
// Also note, this function must be called after _dyld_objc_notify_register.
//
// Exists in Mac OS X 10.15 and later
// Exists in iOS 13.0 and later
#if __BLOCKS__ /* the interfaces that take a block; not available where there are no Blocks */
extern void _dyld_for_each_objc_protocol(const char* protocolName,
                                         void (^callback)(void* protocolPtr, bool isLoaded, bool* stop));
#endif /* __BLOCKS__ */

// dyld4 section lookup SPI (Apple's dyld-1231.3 shape; Swift's runtime and the cache's libobjc import it).
// This copy of the header predates it. The kind order is part of the interface: dyld's
// SectionLocations::version bumps when it changes.
typedef struct _dyld_section_location_info_s* _dyld_section_location_info_t;

enum _dyld_section_location_kind {
    // TEXT:
    _dyld_section_location_text_swift5_protos                  = 0x0,
    _dyld_section_location_text_swift5_proto,
    _dyld_section_location_text_swift5_types,
    _dyld_section_location_text_swift5_replace,
    _dyld_section_location_text_swift5_replace2,
    _dyld_section_location_text_swift5_ac_funcs,

    // DATA*:
    _dyld_section_location_objc_image_info,
    _dyld_section_location_data_sel_refs,
    _dyld_section_location_data_msg_refs,
    _dyld_section_location_data_class_refs,
    _dyld_section_location_data_super_refs,
    _dyld_section_location_data_protocol_refs,
    _dyld_section_location_data_class_list,
    _dyld_section_location_data_non_lazy_class_list,
    _dyld_section_location_data_stub_list,
    _dyld_section_location_data_category_list,
    _dyld_section_location_data_category_list2,
    _dyld_section_location_data_non_lazy_category_list,
    _dyld_section_location_data_protocol_list,
    _dyld_section_location_data_objc_fork_ok,
    _dyld_section_location_data_raw_isa,

    // Note, always add new entries before this
    _dyld_section_location_count,
};

// found a section: { start_address_of_section, section_size }
// unknown section: { nullptr, -1 }
// not in dylib   : { nullptr, 0 }
struct _dyld_section_info_result {
    void*   buffer;
    size_t  bufferSize;
};

extern struct _dyld_section_info_result _dyld_lookup_section_info(const struct mach_header* mh,
                                                                  _dyld_section_location_info_t locationHandle,
                                                                  enum _dyld_section_location_kind kind);


// The cache's pre-optimized objc tables, null when the cache does not carry libobjc.
extern const void* _dyld_for_objc_header_opt_ro(void);
extern void* _dyld_for_objc_header_opt_rw(void);


// The dyld4 callback interface the shared cache's libobjc registers with, with dyld-1378's shapes.
// v1 is the shape _dyld_objc_notify_register takes; v4 carries callback pointers the arm64e libobjc
// ptrauth-signs (IB, diversity 1, a string discriminator) into plain fields, which Darling's plain
// arm64 loader authenticates and strips by hand (dyld3/DarlingObjCCallbacks.h). The plain field
// types below are what both loaders read; the signing is not the header's business.
// >>> Darling dyld4 objc callbacks
typedef void (*_dyld_objc_notify_patch_class)(const struct mach_header* originalMH, void* originalClass,
                                              const struct mach_header* replacementMH, const void* replacementClass);
struct _dyld_objc_notify_mapped_info {
    const struct mach_header*       mh;
    const char*                     path;
    _dyld_section_location_info_t   sectionLocationMetadata;
    uint32_t                        dyldObjCRefsOptimized   :  1,
                                    flags                   : 31;
};
typedef void (*_dyld_objc_notify_mapped2)(unsigned count, const struct _dyld_objc_notify_mapped_info infos[]);
typedef void (*_dyld_objc_notify_init2)(const struct _dyld_objc_notify_mapped_info* info);

#if __BLOCKS__
typedef void (^_dyld_objc_mark_image_mutable)(uint32_t objcImageIndex);
typedef void (*_dyld_objc_notify_mapped3)(unsigned count, const struct _dyld_objc_notify_mapped_info infos[],
                                          _dyld_objc_mark_image_mutable callback);
#endif /* __BLOCKS__ */

struct _dyld_objc_callbacks
{
    uintptr_t version;
};

struct _dyld_objc_callbacks_v2
{
    uintptr_t                       version; // == 2
    _dyld_objc_notify_mapped2       mapped;
    _dyld_objc_notify_init2         init;
    _dyld_objc_notify_unmapped      unmapped;
    _dyld_objc_notify_patch_class   patches;
};

// v3 and v4 take a block, so they exist only where the compiler has Blocks (the ppc slices build with GCC)
#if __BLOCKS__
struct _dyld_objc_callbacks_v3
{
    uintptr_t                       version; // == 3
    _dyld_objc_notify_mapped3       mapped;
    _dyld_objc_notify_init2         init;
    _dyld_objc_notify_unmapped      unmapped;
    _dyld_objc_notify_patch_class   patches;
};

struct _dyld_objc_callbacks_v4
{
    uintptr_t                       version; // == 4
    _dyld_objc_notify_mapped3       mapped;     // signed IB, "_dyld_objc_notify_mapped4"
    _dyld_objc_notify_init2         init;       // signed IB, "_dyld_objc_notify_init3"
    _dyld_objc_notify_unmapped      unmapped;   // signed IB, "_dyld_objc_notify_unmapped2"
    _dyld_objc_notify_patch_class   patches;    // signed IB, "_dyld_objc_notify_patch_class2"
};
#endif /* __BLOCKS__ */

// Exists in Mac OS X 13.0 and later; accepts versions 2 through 4 and halts on any other.
extern void _dyld_objc_register_callbacks(const struct _dyld_objc_callbacks*);
// <<< Darling dyld4 objc callbacks


// The mach header of the image a dlopen() handle names: RTLD_MAIN_ONLY for the main executable, a
// handle from dlopen otherwise, null when the handle is not a loaded image. RTLD_SELF is answered in
// libdyld, where the caller's return address is still visible.
extern const struct mach_header* _dyld_get_dlopen_image_header(void* handle);


// called by exit() before it calls cxa_finalize() so that thread_local
// objects are destroyed before global objects.
extern void _tlv_exit(void);

typedef enum {
    dyld_objc_string_kind
} DyldObjCConstantKind;

// CF constants such as CFString's can be moved in to a contiguous range of
// shared cache memory.  This returns true if the given pointer is to an object of
// the given kind.
//
// Exists in Mac OS X 10.16 and later
// Exists in iOS 14.0 and later
extern bool _dyld_is_objc_constant(DyldObjCConstantKind kind, const void* addr);


// temp exports to keep tapi happy, until ASan stops using dyldVersionNumber
extern double      dyldVersionNumber;
extern const char* dyldVersionString;

#if __cplusplus
}
#endif /* __cplusplus */

#endif /* _MACH_O_DYLD_PRIV_H_ */
