/* -*- mode: C++; c-basic-offset: 4; tab-width: 4 -*-
 *
 * Copyright (c) 2004-2008 Apple Inc. All rights reserved.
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

#define __STDC_LIMIT_MACROS
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <mach/mach.h>

#include "dyld2.h"
#include "dyldSyscallInterface.h"
#if __ppc__
#include <mach-o/loader.h>
#include <mach-o/reloc.h>
#else
#include "MachOAnalyzer.h"
#endif
#include "Tracing.h"

// from libc.a
#ifdef DARLING
extern "C" void mach_init(const char* apple[]);
#else
extern "C" void mach_init();
#endif
extern "C" void __guard_setup(const char* apple[]);
extern "C" void _subsystem_init(const char* apple[]);

// from dyld_debugger.cpp
extern void syncProcessInfo();

const dyld::SyscallHelpers* gSyscallHelpers = NULL;


//
//  Code to bootstrap dyld into a runnable state
//
//

namespace dyldbootstrap {


// currently dyld has no initializers, but if some come back, set this to non-zero
#define DYLD_INITIALIZER_SUPPORT  0


#if DYLD_INITIALIZER_SUPPORT

typedef void (*Initializer)(int argc, const char* argv[], const char* envp[], const char* apple[]);

extern const Initializer  inits_start  __asm("section$start$__DATA$__mod_init_func");
extern const Initializer  inits_end    __asm("section$end$__DATA$__mod_init_func");

//
// For a regular executable, the crt code calls dyld to run the executables initializers.
// For a static executable, crt directly runs the initializers.
// dyld (should be static) but is a dynamic executable and needs this hack to run its own initializers.
// We pass argc, argv, etc in case libc.a uses those arguments
//
static void runDyldInitializers(int argc, const char* argv[], const char* envp[], const char* apple[])
{
	for (const Initializer* p = &inits_start; p < &inits_end; ++p) {
		(*p)(argc, argv, envp, apple);
	}
}
#endif // DYLD_INITIALIZER_SUPPORT


#if __ppc__
//
// The ppc dyld is dyld2 alone, linked in the classic format: no chained fixups, and the pointers that must move with
// it are listed by its local relocations.
//
// the segment named `name`, or the first segment when it is NULL
static const struct segment_command* findSegment(const macho_header* mh, const char* name)
{
	const struct load_command* cmd = (const struct load_command*)((const char*)mh + sizeof(macho_header));
	for (uint32_t i = 0; i < mh->ncmds; ++i) {
		if ( cmd->cmd == LC_SEGMENT ) {
			const struct segment_command* seg = (const struct segment_command*)cmd;
			if ( (name == NULL) || (strcmp(seg->segname, name) == 0) )
				return seg;
		}
		cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
	}
	return NULL;
}

// how far the image is from the address it was linked at
static uintptr_t imageSlide(const macho_header* mh)
{
	const struct segment_command* text = findSegment(mh, SEG_TEXT);
	return (text != NULL) ? (uintptr_t)mh - text->vmaddr : 0;
}

static void rebaseDyld(const macho_header* dyldMH, const char* apple[])
{
	const uintptr_t slide = imageSlide(dyldMH);
	if ( slide != 0 ) {
		const struct segment_command* linkedit = findSegment(dyldMH, SEG_LINKEDIT);
		const struct dysymtab_command* dysymtab = NULL;
		const struct load_command* cmd = (const struct load_command*)((const char*)dyldMH + sizeof(macho_header));
		for (uint32_t i = 0; i < dyldMH->ncmds; ++i) {
			if ( cmd->cmd == LC_DYSYMTAB )
				dysymtab = (const struct dysymtab_command*)cmd;
			cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
		}
		if ( (linkedit != NULL) && (dysymtab != NULL) ) {
			// relocation addresses are offsets from the first segment (the classic format of 32-bit images)
			const struct segment_command* first = findSegment(dyldMH, NULL);
			const uintptr_t relocBase = first->vmaddr + slide;
			const struct relocation_info* relocs = (const struct relocation_info*)(linkedit->vmaddr + slide
				+ dysymtab->locreloff - linkedit->fileoff);
			for (uint32_t i = 0; i < dysymtab->nlocrel; ++i) {
				uint32_t address;
				uint32_t length;
				uint32_t type;
				if ( relocs[i].r_address & R_SCATTERED ) {
					const struct scattered_relocation_info* sreloc = (const struct scattered_relocation_info*)&relocs[i];
					address = sreloc->r_address;
					length = sreloc->r_length;
					type = sreloc->r_type;
				}
				else {
					address = relocs[i].r_address;
					length = relocs[i].r_length;
					type = relocs[i].r_type;
				}
				// a pointer (length 2: four bytes); dyld's code is position independent and has no other kind
				if ( (length == 2) && (type == GENERIC_RELOC_VANILLA) )
					*(uintptr_t*)(relocBase + address) += slide;
				else
					__builtin_trap();
			}
		}
	}

	// now that rebasing done, initialize mach/syscall layer
	mach_init(apple);
}
#else
//
// On disk, all pointers in dyld's DATA segment are chained together.
// They need to be fixed up to be real pointers to run.
//
#ifdef DARLING
static void rebaseDyld(const dyld3::MachOLoaded* dyldMH, const char* apple[])
#else
static void rebaseDyld(const dyld3::MachOLoaded* dyldMH)
#endif
{
    // walk all fixups chains and rebase dyld
    const dyld3::MachOAnalyzer* ma = (dyld3::MachOAnalyzer*)dyldMH;
    assert(ma->hasChainedFixups());
    uintptr_t slide = (long)ma; // all fixup chain based images have a base address of zero, so slide == load address
    __block Diagnostics diag;
    ma->withChainStarts(diag, 0, ^(const dyld_chained_starts_in_image* starts) {
        ma->fixupAllChainedFixups(diag, starts, slide, dyld3::Array<const void*>(), nullptr);
    });
    diag.assertNoError();

    // now that rebasing done, initialize mach/syscall layer
#ifdef DARLING
    mach_init(apple);
#else
    mach_init();
#endif

    // <rdar://47805386> mark __DATA_CONST segment in dyld as read-only (once fixups are done)
    ma->forEachSegment(^(const dyld3::MachOFile::SegmentInfo& info, bool& stop) {
        if ( info.readOnlyData ) {
            ::mprotect(((uint8_t*)(dyldMH))+info.vmAddr, (size_t)info.vmSize, VM_PROT_READ);
        }
    });
}
#endif // __ppc__

#if __ppc__
extern "C" void dyld_register_frames(const struct mach_header* dyldMH, intptr_t slide);
#endif
#ifdef DARLING
extern "C" void sigexc_setup(void);
#endif

//
//  This is code to bootstrap dyld.  This work in normally done for a program by dyld and crt.
//  In dyld we have to do this manually.
//
#if __ppc__
uintptr_t start(const macho_header* appsMachHeader, int argc, const char* argv[],
				const macho_header* dyldsMachHeader, uintptr_t* startGlue)
#else
uintptr_t start(const dyld3::MachOLoaded* appsMachHeader, int argc, const char* argv[],
				const dyld3::MachOLoaded* dyldsMachHeader, uintptr_t* startGlue)
#endif
{

    // Emit kdebug tracepoint to indicate dyld bootstrap has started <rdar://46878536>
    dyld3::kdebug_trace_dyld_marker(DBG_DYLD_TIMING_BOOTSTRAP_START, 0, 0, 0, 0);

#ifndef DARLING
	// if kernel had to slide dyld, we need to fix up load sensitive locations
	// we have to do this before using any global variables
    rebaseDyld(dyldsMachHeader);
#endif

	// kernel sets up env pointer to be just past end of agv array
	const char** envp = &argv[argc+1];
	
	// kernel sets up apple pointer to be just past end of envp array
	const char** apple = envp;
	while(*apple != NULL) { ++apple; }
	++apple;

#ifdef DARLING
    rebaseDyld(dyldsMachHeader, apple);
#endif
#if __ppc__
	// before anything in dyld throws
	dyld_register_frames((const struct mach_header*)dyldsMachHeader, imageSlide(dyldsMachHeader));
#endif

	// set up random value for stack canary
	__guard_setup(apple);

#ifdef DARLING
	sigexc_setup();
#endif
#if DYLD_INITIALIZER_SUPPORT
	// run all C++ initializers inside dyld
	runDyldInitializers(argc, argv, envp, apple);
#endif

	_subsystem_init(apple);

	// now that we are done bootstrapping dyld, call dyld's main
#if __ppc__
	uintptr_t appsSlide = imageSlide(appsMachHeader);
#else
	uintptr_t appsSlide = appsMachHeader->getSlide();
#endif
	return dyld::_main((macho_header*)appsMachHeader, appsSlide, argc, argv, envp, apple, startGlue);
}


#if TARGET_OS_SIMULATOR

extern "C" uintptr_t start_sim(int argc, const char* argv[], const char* envp[], const char* apple[],
							const dyld3::MachOLoaded* mainExecutableMH, const dyld3::MachOLoaded* dyldMH, uintptr_t dyldSlide,
							const dyld::SyscallHelpers*, uintptr_t* startGlue);
					

uintptr_t start_sim(int argc, const char* argv[], const char* envp[], const char* apple[],
					const dyld3::MachOLoaded* mainExecutableMH, const dyld3::MachOLoaded* dyldSimMH, uintptr_t dyldSlide,
					const dyld::SyscallHelpers* sc, uintptr_t* startGlue)
{
    // save table of syscall pointers
    gSyscallHelpers = sc;

	// dyld_sim uses chained rebases, so it always need to be fixed up
    rebaseDyld(dyldSimMH);

	// set up random value for stack canary
	__guard_setup(apple);

	// setup gProcessInfo to point to host dyld's struct
	dyld::gProcessInfo = (struct dyld_all_image_infos*)(sc->getProcessInfo());
	syncProcessInfo();

	// now that we are done bootstrapping dyld, call dyld's main
    uintptr_t appsSlide = mainExecutableMH->getSlide();
	return dyld::_main((macho_header*)mainExecutableMH, appsSlide, argc, argv, envp, apple, startGlue);
}
#endif


} // end of namespace




