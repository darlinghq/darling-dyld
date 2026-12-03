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

#ifndef DARLING_ARM64_SUBTYPES_H
#define DARLING_ARM64_SUBTYPES_H

/*
 * Which slices of a universal file a plain-arm64 Darling dyld accepts, most
 * preferred first. The includer declares cpu_subtype_t, the
 * CPU_SUBTYPE_ARM64* values and CPU_SUBTYPE_END_OF_LIST; the host test
 * declares them itself, with the values of <mach/machine.h>.
 */

// arm64 main binary
static const cpu_subtype_t kARM64[] = { CPU_SUBTYPE_ARM64_V8, CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_END_OF_LIST };
// arm64e main binary: prefer arm64e slices but accept arm64 ones (Darling's own libraries)
static const cpu_subtype_t kARM64eDarling[] = { CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_ARM64_V8, CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_END_OF_LIST };
// arm64 main binary with the PAC keys off: every PAC instruction is a no-op, so an arm64e slice runs in an arm64
// process. Take it only when the file has no arm64 slice (for example a library that ships only arm64e and x86_64 slices).
static const cpu_subtype_t kARM64ThenARM64eDarling[] = { CPU_SUBTYPE_ARM64_V8, CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_END_OF_LIST };

static inline const cpu_subtype_t* darlingArm64SubtypePreference(bool mainIsArm64e, bool ptrauthKeysDisabled)
{
	if ( mainIsArm64e )
		return kARM64eDarling;
	return ptrauthKeysDisabled ? kARM64ThenARM64eDarling : kARM64;
}

#endif
