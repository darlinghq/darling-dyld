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

#ifndef DARLING_DYLIB_ARENA_H
#define DARLING_DYLIB_ARENA_H

/*
 * The low-VA arena that arm64 Darling hands out to dylibs. Linux arm64 gives
 * out 48-bit addresses, but libobjc keeps only 47 bits of a class_rw_t
 * pointer, so every dylib has to stay below 2^47.
 *
 * This header has no dyld dependencies so that the slot allocation can be
 * tested on the host (darling/tests/dylib-arena.c).
 */

#include <stddef.h>
#include <stdint.h>

#define DARLING_DYLIB_ARENA_BASE     0x300000000ULL    /* 0x100/0x200 ranges are left for the exe and dyld */
#define DARLING_DYLIB_ARENA_GAP      0x100000ULL       /* 1 MiB between dylibs */
#define DARLING_DYLIB_ARENA_ALIGN    0x10000ULL        /* 64 KiB, the largest arm64 Linux page */
#define DARLING_DYLIB_ARENA_CEILING  0x800000000000ULL /* 2^47 */
#define DARLING_DYLIB_ARENA_ATTEMPTS 64

/* Maps size bytes at exactly addr; returns nonzero on success. */
typedef int (*darling_dylib_arena_map_fn)(uintptr_t addr, size_t size);

/*
 * Claims the next free slot from *cursor and maps it with map. Each slot is
 * claimed with an atomic fetch-add before it is mapped, so two loaders never
 * get the same slot. A slot that cannot be mapped (something outside the
 * arena already lives there) is skipped. size may be a multiple of the guest's
 * 4 KiB page only, so the stride is rounded up: a fixed mapping has to start on
 * a page of the host. Returns 0 when no slot below the ceiling could be mapped.
 */
static inline uintptr_t darling_dylib_arena_claim(uintptr_t* cursor, size_t size, darling_dylib_arena_map_fn map)
{
	const uintptr_t aligned = (size + DARLING_DYLIB_ARENA_ALIGN - 1) & ~(uintptr_t) (DARLING_DYLIB_ARENA_ALIGN - 1);
	const uintptr_t stride = aligned + DARLING_DYLIB_ARENA_GAP;
	for (unsigned attempt = 0; attempt < DARLING_DYLIB_ARENA_ATTEMPTS; ++attempt) {
		uintptr_t claimed = __atomic_fetch_add(cursor, stride, __ATOMIC_RELAXED);
		if (claimed + stride >= DARLING_DYLIB_ARENA_CEILING)
			break;
		if (map(claimed, size))
			return claimed;
	}
	return 0;
}

/*
 * System libraries (install names under /usr/lib/ and /System/Library/) get a
 * slot chosen from their install name instead of the next free one, so a
 * library sits at the same address in every process whatever was loaded
 * before it, like a library of the shared region on macOS. Translations of
 * its code (the arm64 emulator's persistent and ahead-of-time caches) are
 * then valid in every program.
 *
 * The window lies above the sequential arena and below the address dyld
 * itself is given (0x200000000000). Slots start on a 64 MiB boundary; a
 * library larger than that takes several consecutive units. A slot that is
 * taken (another library with a colliding name hash) is retried a few times
 * with another unit from the same hash; after that the library goes to the
 * sequential arena like any other.
 */
#define DARLING_SYSTEM_SLOT_BASE   0x40000000000ULL  /* 4 TiB */
#define DARLING_SYSTEM_SLOT_END    0x200000000000ULL /* 32 TiB */
#define DARLING_SYSTEM_SLOT_UNIT   0x4000000ULL      /* 64 MiB */
#define DARLING_SYSTEM_SLOT_PROBES 4

static inline int darling_dylib_is_system(const char* install_name)
{
	static const char* const prefixes[] = { "/usr/lib/", "/System/Library/" };
	if (!install_name)
		return 0;
	for (unsigned i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); ++i) {
		const char* p = prefixes[i];
		const char* n = install_name;
		while (*p && *p == *n)
			++p, ++n;
		if (!*p)
			return 1;
	}
	return 0;
}

/* FNV-1a over the install name, then mixed: FNV's low bits alone differ too little between similar names. */
static inline uint64_t darling_dylib_name_hash(const char* install_name)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	for (const unsigned char* p = (const unsigned char*) install_name; *p; ++p)
		h = (h ^ *p) * 0x100000001b3ULL;
	h ^= h >> 33;
	h *= 0xff51afd7ed558ccdULL;
	h ^= h >> 33;
	h *= 0xc4ceb9fe1a85ec53ULL;
	h ^= h >> 33;
	return h;
}

/* The address of a system library's slot for the given probe (0 = its first choice), or 0 when it cannot have one. */
static inline uintptr_t darling_dylib_system_slot(const char* install_name, size_t size, unsigned probe)
{
	const uint64_t units = (DARLING_SYSTEM_SLOT_END - DARLING_SYSTEM_SLOT_BASE) / DARLING_SYSTEM_SLOT_UNIT;
	const uint64_t span = (size + DARLING_SYSTEM_SLOT_UNIT - 1) / DARLING_SYSTEM_SLOT_UNIT;
	if (span == 0 || span > units)
		return 0;
	const uint64_t h = darling_dylib_name_hash(install_name);
	/* Double hashing: the step is odd, so the probes of one name differ. */
	const uint64_t index = h + probe * ((h >> 32) | 1);
	return (uintptr_t) (DARLING_SYSTEM_SLOT_BASE + (index % (units - span + 1)) * DARLING_SYSTEM_SLOT_UNIT);
}

/* Maps a system library's slot with map; returns 0 when none of its slots is free. */
static inline uintptr_t darling_dylib_system_claim(const char* install_name, size_t size, darling_dylib_arena_map_fn map)
{
	if (!darling_dylib_is_system(install_name))
		return 0;
	for (unsigned probe = 0; probe < DARLING_SYSTEM_SLOT_PROBES; ++probe) {
		const uintptr_t slot = darling_dylib_system_slot(install_name, size, probe);
		if (slot && map(slot, size))
			return slot;
	}
	return 0;
}

#endif
