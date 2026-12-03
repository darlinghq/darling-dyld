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

// Host test for the slice preference of a plain-arm64 dyld (src/DarlingArm64Subtypes.h): which slice of a universal
// file the preference list picks, for an arm64 and an arm64e main binary, with the PAC keys on and off.

#include <stdbool.h>
#include <stdio.h>

// the values of <mach/machine.h> and of dyld2.cpp
typedef int cpu_subtype_t;
#define CPU_SUBTYPE_ARM64_ALL       ((cpu_subtype_t) 0)
#define CPU_SUBTYPE_ARM64_V8        ((cpu_subtype_t) 1)
#define CPU_SUBTYPE_ARM64E          ((cpu_subtype_t) 2)
#define CPU_SUBTYPE_X86_64_ALL      ((cpu_subtype_t) 3)
#define CPU_SUBTYPE_END_OF_LIST     ((cpu_subtype_t) -1)

#include "DarlingArm64Subtypes.h"

static int failures;

static void check(bool ok, const char* what)
{
	printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		failures++;
}

// the slice dyld takes: the first subtype of the list that the file has, as fatFindBestFromOrderedList() does
static cpu_subtype_t pick(const cpu_subtype_t* list, const cpu_subtype_t* slices, int count)
{
	for (int i = 0; list[i] != CPU_SUBTYPE_END_OF_LIST; ++i) {
		for (int j = 0; j < count; ++j) {
			if (slices[j] == list[i])
				return list[i];
		}
	}
	return CPU_SUBTYPE_END_OF_LIST;
}

int main(void)
{
	const cpu_subtype_t arm64_only[]   = { CPU_SUBTYPE_ARM64_V8, CPU_SUBTYPE_X86_64_ALL };
	const cpu_subtype_t arm64_all[]    = { CPU_SUBTYPE_ARM64_ALL };
	const cpu_subtype_t both[]         = { CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_ARM64_V8 };
	const cpu_subtype_t arm64e_only[]  = { CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_X86_64_ALL };
	const cpu_subtype_t x86_only[]     = { CPU_SUBTYPE_X86_64_ALL };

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
		snprintf(what, sizeof(what), "%s: no x86_64 slice taken", mode);
		check(pick(list, x86_only, 1) == CPU_SUBTYPE_END_OF_LIST, what);
	}

	check(pick(darlingArm64SubtypePreference(false, false), arm64e_only, 2) == CPU_SUBTYPE_END_OF_LIST,
		"arm64 main, keys on: an arm64e-only file is refused");
	check(pick(darlingArm64SubtypePreference(false, true), arm64e_only, 2) == CPU_SUBTYPE_ARM64E,
		"arm64 main, keys off: an arm64e-only file is taken");

	for (int keysOff = 0; keysOff <= 1; ++keysOff) {
		const cpu_subtype_t* list = darlingArm64SubtypePreference(true, keysOff);
		check(pick(list, both, 2) == CPU_SUBTYPE_ARM64E, "arm64e main: arm64e slice preferred");
		check(pick(list, arm64_only, 2) == CPU_SUBTYPE_ARM64_V8, "arm64e main: arm64 slice accepted");
		check(pick(list, x86_only, 1) == CPU_SUBTYPE_END_OF_LIST, "arm64e main: no x86_64 slice taken");
	}

	return failures ? 1 : 0;
}
