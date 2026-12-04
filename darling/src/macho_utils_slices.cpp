/*
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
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

// The slice functions of <mach-o/utils.h>: macho_for_each_slice(), macho_best_slice() and their file descriptor
// variants. The architecture name functions of the same header are in macho_utils.c.
//
// The functions map the whole file read-only and walk its fat header (or look at its Mach-O header). What counts as a
// malformed universal header, and what makes a thin file loadable, is not documented; the QUIRK comments below record
// what was observed.

#include <mach-o/utils.h>
#include <mach-o/loader.h>
#include <mach-o/fat.h>
#include <libkern/OSByteOrder.h>
#include <sys/errno.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "MachOFile.h"

using dyld3::GradedArchs;

namespace {

// A mapped file. The slices are views into it.
struct MappedFile {
	const uint8_t* base;
	uint64_t       size;
	uint64_t       mappedSize; // size rounded up to whole pages; the tail of the last page reads as zero
};

struct SliceInfo {
	uint64_t offset;
	uint64_t size;
	uint32_t cputype;
	uint32_t cpusubtype;
};

// The most slices a universal file may declare. A real universal file has a handful.
const unsigned kMaxSlices = 256;

// Slice offsets in a universal file need not be aligned for the type, so loads from the file go through memcpy.
inline uint32_t native32(const uint8_t* p)
{
	uint32_t v;
	memcpy(&v, p, sizeof(v));
	return v;
}

inline uint32_t be32(const uint8_t* p)
{
	return OSSwapBigToHostInt32(native32(p));
}

inline uint64_t be64(const uint8_t* p)
{
	uint64_t v;
	memcpy(&v, p, sizeof(v));
	return OSSwapBigToHostInt64(v);
}

// A slice that starts with a Mach-O magic number and has room for a 32-bit header.
bool sliceIsMachO(const MappedFile& file, const SliceInfo& slice)
{
	if (slice.size < sizeof(struct mach_header))
		return false;
	const uint32_t magic = native32(file.base + slice.offset);
	return magic == MH_MAGIC || magic == MH_MAGIC_64;
}

// QUIRK: besides what a file maps to, three header rules decide what is a valid universal file. (1) The file must be
// large enough for the slice table plus one more table entry (the 32-bit table also reads one entry past the
// count), and a 64-bit table needs room for at least one entry. (2) Two slices with the same CPU type and subtype
// (ignoring the capability bits), slices that overlap, and slices that extend past the end of the file are errors.
// (3) A slice that starts with a Mach-O magic must repeat the CPU type and subtype of its table entry and sit at a
// page aligned offset (16 KB for arm64 and arm64_32, 4 KB otherwise); a slice that starts with anything else is
// passed through to the callback unchecked. All of these make the whole file EBADMACHO before any callback runs.
// Not documented. Evidence: black-box observation of macOS 26.7.3 (tier 2), table-size thresholds measured by
// file size; the Mach-O parts are the standard consistency rules of universal files.
// Test: test_quirk_universal_header_validation in macho-utils-slices.c
int parseFat(const MappedFile& file, SliceInfo* slices, unsigned* count)
{
	const bool is64 = be32(file.base) == FAT_MAGIC_64;
	const uint64_t entrySize = is64 ? sizeof(struct fat_arch_64) : sizeof(struct fat_arch);
	const uint32_t n = be32(file.base + 4);
	const uint64_t tableEntries = is64 ? (n > 1 ? n : 1) : (uint64_t)n + 1;
	if (n > kMaxSlices || sizeof(struct fat_header) + tableEntries * entrySize > file.size)
		return EBADMACHO;

	for (unsigned i = 0; i < n; i++) {
		const uint8_t* e = file.base + sizeof(struct fat_header) + i * entrySize;
		SliceInfo& s = slices[i];
		s.cputype = be32(e);
		s.cpusubtype = be32(e + 4);
		s.offset = is64 ? be64(e + 8) : be32(e + 8);
		s.size = is64 ? be64(e + 16) : be32(e + 12);
		if (s.offset > file.size || s.size > file.size - s.offset)
			return EBADMACHO;
		if (sliceIsMachO(file, s)) {
			const uint8_t* mh = file.base + s.offset;
			if (native32(mh + offsetof(struct mach_header, cputype)) != s.cputype
					|| native32(mh + offsetof(struct mach_header, cpusubtype)) != s.cpusubtype)
				return EBADMACHO;
			const bool pages16K = s.cputype == CPU_TYPE_ARM64 || s.cputype == CPU_TYPE_ARM64_32
					|| (s.cputype == CPU_TYPE_ARM && (s.cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM_V7K);
			if ((s.offset & (pages16K ? 0x3FFF : 0xFFF)) != 0)
				return EBADMACHO;
		}
	}

	for (unsigned i = 0; i < n; i++) {
		for (unsigned j = i + 1; j < n; j++) {
			if (slices[i].cputype == slices[j].cputype
					&& (slices[i].cpusubtype & ~CPU_SUBTYPE_MASK) == (slices[j].cpusubtype & ~CPU_SUBTYPE_MASK))
				return EBADMACHO;
			if (slices[i].size != 0 && slices[j].size != 0
					&& slices[i].offset < slices[j].offset + slices[j].size
					&& slices[j].offset < slices[i].offset + slices[i].size)
				return EBADMACHO;
		}
	}
	*count = n;
	return 0;
}

// Classifies the file. Returns 0 and fills in the slices, EFTYPE if it is neither universal nor Mach-O, or
// EBADMACHO. A thin file has one slice that spans the whole file.
int findSlices(const MappedFile& file, SliceInfo* slices, unsigned* count, bool* isFat)
{
	*count = 0;
	*isFat = false;
	if (file.size >= sizeof(struct fat_header)) {
		const uint32_t magic = be32(file.base);
		if (magic == FAT_MAGIC || magic == FAT_MAGIC_64) {
			*isFat = true;
			return parseFat(file, slices, count);
		}
	}
	if (file.size >= sizeof(struct mach_header)) {
		const uint32_t magic = *(const uint32_t*)file.base;
		if (magic == MH_MAGIC || magic == MH_MAGIC_64) {
			slices[0].offset = 0;
			slices[0].size = file.size;
			slices[0].cputype = ((const struct mach_header*)file.base)->cputype;
			slices[0].cpusubtype = ((const struct mach_header*)file.base)->cpusubtype;
			*count = 1;
			return 0;
		}
	}
	return EFTYPE;
}

// The platforms that a thin Mach-O file declares, in load command order, as the platform numbers of
// LC_BUILD_VERSION. The older minimum version commands give the platform that they imply for the CPU type.
// The walk stops silently at the first load command that does not fit, and never reads past the mapped pages.
unsigned declaredPlatforms(const MappedFile& file, uint32_t* platforms, unsigned maxPlatforms)
{
	const uint8_t* base = file.base;
	const uint32_t magic = *(const uint32_t*)base;
	const uint64_t headerSize = (magic == MH_MAGIC_64) ? sizeof(struct mach_header_64) : sizeof(struct mach_header);
	const struct mach_header* mh = (const struct mach_header*)base;
	const bool intel = mh->cputype == CPU_TYPE_X86_64 || mh->cputype == CPU_TYPE_I386;
	unsigned found = 0;

	if (headerSize > file.mappedSize)
		return 0;
	const uint64_t cmdsEnd = headerSize + mh->sizeofcmds < file.mappedSize ? headerSize + mh->sizeofcmds : file.mappedSize;
	uint64_t pos = headerSize;
	for (uint32_t i = 0; i < mh->ncmds && found < maxPlatforms; i++) {
		if (pos + sizeof(struct load_command) > cmdsEnd)
			break;
		const struct load_command* lc = (const struct load_command*)(base + pos);
		if (lc->cmdsize < sizeof(struct load_command) || lc->cmdsize > cmdsEnd - pos)
			break;
		switch (lc->cmd) {
			case LC_BUILD_VERSION:
				if (lc->cmdsize >= sizeof(struct build_version_command))
					platforms[found++] = ((const struct build_version_command*)lc)->platform;
				break;
			case LC_VERSION_MIN_MACOSX:
				platforms[found++] = PLATFORM_MACOS;
				break;
			case LC_VERSION_MIN_IPHONEOS:
				platforms[found++] = intel ? PLATFORM_IOSSIMULATOR : PLATFORM_IOS;
				break;
			case LC_VERSION_MIN_TVOS:
				platforms[found++] = intel ? PLATFORM_TVOSSIMULATOR : PLATFORM_TVOS;
				break;
			case LC_VERSION_MIN_WATCHOS:
				platforms[found++] = intel ? PLATFORM_WATCHOSSIMULATOR : PLATFORM_WATCHOS;
				break;
		}
		pos += lc->cmdsize;
	}
	return found;
}

// QUIRK: a thin file (and only a thin file; the slices of a universal file are chosen by architecture alone) must also
// be built for a platform that this process can load. Observed on an Intel Mac:
//  - a file without any platform load command is loadable if it is a library-like type, and not loadable if it is
//    an executable, a relocatable object, a preloaded executable or a kext bundle; for the old Intel binaries
//    without a platform command the CPU type must be x86_64 or i386.
//  - an executable is loadable if its first platform is macOS, iOS or Mac Catalyst.
//  - every other file type is loadable if its first platform is macOS, or if the platforms start with Mac Catalyst
//    followed by macOS; any other platform, and the platform number 0, is not loadable.
// The rules are probed for two platform commands at most. Not documented. Evidence: black-box observation of
// macOS 26.7.3 (tier 2) with generated thin files for every file type and platform number.
// Test: test_quirk_thin_platform_rules in macho-utils-slices.c
bool thinFileIsLoadable(const MappedFile& file)
{
	const struct mach_header* mh = (const struct mach_header*)file.base;
	uint32_t platforms[8];
	const unsigned count = declaredPlatforms(file, platforms, 8);

	if (count == 0) {
		switch (mh->filetype) {
			case MH_OBJECT:
			case MH_EXECUTE:
			case MH_PRELOAD:
			case MH_KEXT_BUNDLE:
				return false;
		}
		return mh->cputype == CPU_TYPE_X86_64 || mh->cputype == CPU_TYPE_I386;
	}

	if (mh->filetype == MH_EXECUTE)
		return platforms[0] == PLATFORM_MACOS || platforms[0] == PLATFORM_IOS || platforms[0] == PLATFORM_MACCATALYST;

	for (unsigned i = 0; i < count; i++) {
		if (platforms[i] == PLATFORM_MACOS)
			return true;
		if (platforms[i] != PLATFORM_MACCATALYST)
			return false;
	}
	return false;
}

// The architectures this process can run. A Haswell host also prefers x86_64h slices.
const GradedArchs& processArchs()
{
	return GradedArchs::forCurrentOS(false, false);
}

int mapFd(int fd, MappedFile* file)
{
	struct stat st;
	if (fstat(fd, &st) != 0)
		return errno;
	if (!S_ISREG(st.st_mode) || st.st_size <= 0)
		return EINVAL;
	if ((uint64_t)st.st_size > (uint64_t)SIZE_MAX / 2)
		return ENOMEM;
	void* p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED)
		return errno;
	const uint64_t page = (uint64_t)getpagesize();
	file->base = (const uint8_t*)p;
	file->size = (uint64_t)st.st_size;
	file->mappedSize = (file->size + page - 1) & ~(page - 1);
	return 0;
}

void unmapFile(const MappedFile& file)
{
	munmap((void*)file.base, (size_t)file.size);
}

int forEachSliceInFd(int fd, void (^callback)(const struct mach_header* slice, uint64_t sliceFileOffset, size_t size, bool* stop))
{
	MappedFile file;
	int err = mapFd(fd, &file);
	if (err != 0)
		return err;

	SliceInfo slices[kMaxSlices];
	unsigned count;
	bool isFat;
	err = findSlices(file, slices, &count, &isFat);
	if (err == 0 && callback != NULL) {
		bool stop = false;
		for (unsigned i = 0; i < count && !stop; i++)
			callback((const struct mach_header*)(file.base + slices[i].offset), slices[i].offset, (size_t)slices[i].size, &stop);
	}
	unmapFile(file);
	return err;
}

int bestSliceInFd(int fd, void (^callback)(const struct mach_header* slice, uint64_t sliceFileOffset, size_t sliceSize))
{
	MappedFile file;
	int err = mapFd(fd, &file);
	if (err != 0)
		return err;

	SliceInfo slices[kMaxSlices];
	unsigned count;
	bool isFat;
	err = findSlices(file, slices, &count, &isFat);
	if (err == 0) {
		const GradedArchs& archs = processArchs();
		int bestGrade = 0;
		int best = -1;
		for (unsigned i = 0; i < count; i++) {
			if (!sliceIsMachO(file, slices[i]))
				continue;
			const struct mach_header* mh = (const struct mach_header*)(file.base + slices[i].offset);
			const int grade = archs.grade(mh->cputype, mh->cpusubtype, false);
			if (grade > bestGrade) {
				bestGrade = grade;
				best = (int)i;
			}
		}
		if (best < 0 || (!isFat && !thinFileIsLoadable(file)))
			err = EBADARCH;
		else if (callback != NULL)
			callback((const struct mach_header*)(file.base + slices[best].offset), slices[best].offset, (size_t)slices[best].size);
	}
	unmapFile(file);
	return err;
}

int openForMapping(const char* path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	return fd;
}

} // namespace

extern "C" int macho_for_each_slice_in_fd(int fd, void (^ _Nullable callback)(const struct mach_header* _Nonnull slice, uint64_t sliceFileOffset, size_t size, bool* _Nonnull stop) __MACHO_NOESCAPE)
{
	return forEachSliceInFd(fd, callback);
}

extern "C" int macho_for_each_slice(const char* _Nonnull path, void (^ _Nullable callback)(const struct mach_header* _Nonnull slice, uint64_t sliceFileOffset, size_t size, bool* _Nonnull stop) __MACHO_NOESCAPE)
{
	const int fd = openForMapping(path);
	if (fd < 0)
		return errno;
	const int err = forEachSliceInFd(fd, callback);
	close(fd);
	return err;
}

extern "C" int macho_best_slice_in_fd(int fd, void (^ _Nullable bestSlice)(const struct mach_header* _Nonnull slice, uint64_t sliceFileOffset, size_t sliceSize) __MACHO_NOESCAPE)
{
	return bestSliceInFd(fd, bestSlice);
}

extern "C" int macho_best_slice(const char* _Nonnull path, void (^ _Nullable bestSlice)(const struct mach_header* _Nonnull slice, uint64_t sliceFileOffset, size_t sliceSize) __MACHO_NOESCAPE)
{
	const int fd = openForMapping(path);
	if (fd < 0)
		return errno;
	const int err = bestSliceInFd(fd, bestSlice);
	close(fd);
	return err;
}
