/*
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Darling Developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

// Host test for the slice preference of a plain-arm64 dyld (src/DarlingArm64Subtypes.h). It checks each list exactly
// (content, order and terminator) and which slice of a universal file the lists pick, for an arm64 and an arm64e main
// binary, with the PAC keys on and off.

#include <stdbool.h>
#include <stdio.h>

// the values of <mach/machine.h> and of dyld2.cpp
typedef int cpu_type_t;
typedef int cpu_subtype_t;
#define CPU_TYPE_ARM64              ((cpu_type_t) 0x0100000C)
#define CPU_TYPE_X86_64             ((cpu_type_t) 0x01000007)
#define CPU_SUBTYPE_MASK            0xff000000
#define CPU_SUBTYPE_ARM64_ALL       ((cpu_subtype_t) 0)
#define CPU_SUBTYPE_ARM64_V8        ((cpu_subtype_t) 1)
#define CPU_SUBTYPE_ARM64E          ((cpu_subtype_t) 2)
#define CPU_SUBTYPE_X86_64_ALL      ((cpu_subtype_t) 3)
#define CPU_SUBTYPE_END_OF_LIST     ((cpu_subtype_t) -1)

#include "DarlingArm64Subtypes.h"

#define COUNT(a) ((int) (sizeof(a) / sizeof((a)[0])))

static int failures;

static void check(bool ok, const char* what)
{
	printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		failures++;
}

struct slice { cpu_type_t cputype; cpu_subtype_t subtype; };

// the slice dyld takes: the first subtype of the list that the file has for the cpu type, comparing the subtypes
// without CPU_SUBTYPE_MASK on both sides, as fatFindBestFromOrderedList() does (src/dyld2.cpp)
static cpu_subtype_t pick(const cpu_subtype_t* list, const struct slice* slices, int count)
{
	for (int i = 0; list[i] != CPU_SUBTYPE_END_OF_LIST; ++i) {
		for (int j = 0; j < count; ++j) {
			if (slices[j].cputype == CPU_TYPE_ARM64 &&
			    (list[i] & ~CPU_SUBTYPE_MASK) == (slices[j].subtype & ~CPU_SUBTYPE_MASK))
				return list[i];
		}
	}
	return CPU_SUBTYPE_END_OF_LIST;
}

// a list as a whole: the array has exactly the expected elements, the last being the terminator, and the helper returns it
static void check_list(const char* name, const cpu_subtype_t* actual, int actual_count,
                       const cpu_subtype_t* expected, int expected_count, const cpu_subtype_t* returned)
{
	char what[128];
	bool same = actual_count == expected_count;
	for (int i = 0; same && i < expected_count; ++i)
		same = actual[i] == expected[i];
	snprintf(what, sizeof(what), "%s is exactly the expected list, terminated", name);
	check(same && expected[expected_count - 1] == CPU_SUBTYPE_END_OF_LIST, what);
	snprintf(what, sizeof(what), "%s is what the helper returns", name);
	check(returned == actual, what);
}

#define SL(sub) { CPU_TYPE_ARM64, (sub) }

int main(void)
{
	const cpu_subtype_t want_arm64[]   = { CPU_SUBTYPE_ARM64_V8, CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_END_OF_LIST };
	const cpu_subtype_t want_arm64e[]  = { CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_ARM64_V8, CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_END_OF_LIST };
	const cpu_subtype_t want_fallback[] = { CPU_SUBTYPE_ARM64_V8, CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_END_OF_LIST };

	check_list("arm64 list (keys on)", kARM64, COUNT(kARM64), want_arm64, COUNT(want_arm64),
		darlingArm64SubtypePreference(false, false));
	check_list("arm64e main list (keys on)", kARM64eDarling, COUNT(kARM64eDarling), want_arm64e, COUNT(want_arm64e),
		darlingArm64SubtypePreference(true, false));
	check_list("arm64e main list (keys off)", kARM64eDarling, COUNT(kARM64eDarling), want_arm64e, COUNT(want_arm64e),
		darlingArm64SubtypePreference(true, true));
	check_list("arm64 fallback list (keys off)", kARM64ThenARM64eDarling, COUNT(kARM64ThenARM64eDarling), want_fallback,
		COUNT(want_fallback), darlingArm64SubtypePreference(false, true));

	const struct slice arm64_only[]   = { SL(CPU_SUBTYPE_ARM64_V8), { CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL } };
	const struct slice arm64_all[]    = { SL(CPU_SUBTYPE_ARM64_ALL) };
	const struct slice both[]         = { SL(CPU_SUBTYPE_ARM64E), SL(CPU_SUBTYPE_ARM64_V8) };
	const struct slice e_then_all[]   = { SL(CPU_SUBTYPE_ARM64E), SL(CPU_SUBTYPE_ARM64_ALL) };
	const struct slice all_then_e[]   = { SL(CPU_SUBTYPE_ARM64_ALL), SL(CPU_SUBTYPE_ARM64E) };
	const struct slice arm64e_only[]  = { SL(CPU_SUBTYPE_ARM64E), { CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL } };
	const struct slice x86_only[]     = { { CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL } };
	const struct slice masked_e[]     = { SL(CPU_SUBTYPE_ARM64E | 0x80000000) };

	for (int keysOff = 0; keysOff <= 1; ++keysOff) {
		const char* mode = keysOff ? "arm64 main, keys off" : "arm64 main, keys on";
		const cpu_subtype_t* list = darlingArm64SubtypePreference(false, keysOff);
		char what[128];

		snprintf(what, sizeof(what), "%s: arm64 slice taken", mode);
		check(pick(list, arm64_only, 2) == CPU_SUBTYPE_ARM64_V8, what);
		snprintf(what, sizeof(what), "%s: arm64 (ALL) slice taken", mode);
		check(pick(list, arm64_all, 1) == CPU_SUBTYPE_ARM64_ALL, what);
		snprintf(what, sizeof(what), "%s: arm64 slice wins over arm64e", mode);
		check(pick(list, both, 2) == CPU_SUBTYPE_ARM64_V8, what);
		snprintf(what, sizeof(what), "%s: arm64 (ALL) slice wins over arm64e, either order in the file", mode);
		check(pick(list, e_then_all, 2) == CPU_SUBTYPE_ARM64_ALL && pick(list, all_then_e, 2) == CPU_SUBTYPE_ARM64_ALL, what);
		snprintf(what, sizeof(what), "%s: no x86_64 slice taken", mode);
		check(pick(list, x86_only, 1) == CPU_SUBTYPE_END_OF_LIST, what);
	}

	check(pick(darlingArm64SubtypePreference(false, false), arm64e_only, 2) == CPU_SUBTYPE_END_OF_LIST,
		"arm64 main, keys on: an arm64e-only file is refused");
	check(pick(darlingArm64SubtypePreference(false, true), arm64e_only, 2) == CPU_SUBTYPE_ARM64E,
		"arm64 main, keys off: an arm64e-only file is taken");
	check(pick(darlingArm64SubtypePreference(false, true), masked_e, 1) == CPU_SUBTYPE_ARM64E,
		"arm64 main, keys off: the capability bits of a slice's subtype are ignored");

	for (int keysOff = 0; keysOff <= 1; ++keysOff) {
		const cpu_subtype_t* list = darlingArm64SubtypePreference(true, keysOff);
		check(pick(list, both, 2) == CPU_SUBTYPE_ARM64E, "arm64e main: arm64e slice preferred");
		check(pick(list, arm64_only, 2) == CPU_SUBTYPE_ARM64_V8, "arm64e main: arm64 slice accepted");
		check(pick(list, arm64_all, 1) == CPU_SUBTYPE_ARM64_ALL, "arm64e main: arm64 (ALL) slice accepted");
		check(pick(list, e_then_all, 2) == CPU_SUBTYPE_ARM64E, "arm64e main: arm64e slice preferred over arm64 (ALL)");
		check(pick(list, x86_only, 1) == CPU_SUBTYPE_END_OF_LIST, "arm64e main: no x86_64 slice taken");
	}

	return failures ? 1 : 0;
}
