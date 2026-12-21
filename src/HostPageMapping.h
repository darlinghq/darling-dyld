/*
 * Mapping the segments of an image whose pages are smaller than the host's.
 *
 * Linux requires the address and the file offset of a MAP_FIXED file mapping to be multiples of the host page size.
 * A ppc Mach-O is laid out in 4K pages (the second segment of a dylib starts at vmaddr 0x2000, fileoff 0x2000), so on a
 * host with 16K pages (Asahi aarch64) a segment mapped by itself fails with EINVAL, even when only its file offset is
 * misaligned. This header holds the alternative, kept free of ImageLoader state so that tests/host-page-mapping.rb can run it.
 *
 * The image's whole page-rounded address range is backed by ONE anonymous mapping, the bytes of each segment are
 * pread() into place, and every host page then gets the OR of the protections of all segments that overlap it.
 * Accepted costs of running 4K images on 16K pages, with no way around them:
 *   - a page shared by two segments gets the more permissive union of the two protections, which is the weaker
 *     protection of the pair (the tail of __TEXT and the start of __DATA share a page that is writable and executable);
 *   - the image is anonymous private memory, not file-backed, so its text is no longer shared through the page cache.
 * The gate looks at the file offset including the offset of a fat slice, so a 4K-aligned slice at an offset that is not
 * host-page-aligned moves even an arm64 or x86_64 image onto this path (a plain mmap would fail on it too). Only thin or
 * host-page-aligned slices are guaranteed to take the one-mmap-per-segment path as before.
 *
 * The address range handed to mmap(MAP_FIXED) is rounded out to host pages and must lie inside what dyld reserved for the
 * image. When rounding the lowest address down would leave the reservation (a non-PIE executable with __TEXT at 0x1000 behind
 * its __PAGEZERO) the mapping is REFUSED: backing that page would replace the NULL page, which is exactly what __PAGEZERO is for.
 * The same holds at the top: the rounded end must not pass the end of the reservation (rounded up to a host page, which is what
 * vm_allocate does to the length it is given and the one thing assumed here), or the neighbouring memory would be replaced.
 * A PIE executable is accepted: its __PAGEZERO page is inside the reservation and is not address 0, so a null dereference still
 * faults, but that page shares its host page with __TEXT and ends up with the union protection (rwx), so it no longer guards.
 */
#ifndef HostPageMapping_h
#define HostPageMapping_h

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

struct DyldHostPageSegment {
	const char*	name;
	uint64_t	address;	// final address, slide included
	uint64_t	vmSize;
	uint64_t	fileOffset;	// in the file, slice offset included
	uint64_t	fileSize;	// 0 for a zero-fill segment
	int			prot;		// PROT_* of the segment, 0 for an unaccessible one
};

// which step of dyldMapSegmentsOnHostPages failed, for the caller to name in its error
enum DyldHostPageFailureKind { kDyldHostPageOther, kDyldHostPageMmap, kDyldHostPageBelowReservation, kDyldHostPageAboveReservation };
struct DyldHostPageFailure {
	DyldHostPageFailureKind kind;
	uint64_t	reservedLow;	// kDyldHostPageBelowReservation: the lowest address dyld reserved
	uint64_t	reservedHigh;	// kDyldHostPageAboveReservation: the end of the reservation, rounded up to a host page
	const char*	step;
	int			err;		// errno, or 0 for a short read
	int			segment;	// index into the array, -1 when no single segment is at fault
	uint64_t	address;
	uint64_t	size;
};

// Zero-fill and unaccessible segments with no file bytes (__PAGEZERO) take no part in the backing: dyld already reserved
// their addresses and there is nothing to put there.
static inline bool dyldHostPageSegmentIsBacked(const DyldHostPageSegment& s)
{
	return (s.prot != 0 || s.fileSize != 0) && (s.vmSize != 0 || s.fileSize != 0);
}

static inline uint64_t dyldHostPageSegmentExtent(const DyldHostPageSegment& s)
{
	return (s.fileSize > s.vmSize) ? s.fileSize : s.vmSize;
}

// The gate. True when some segment's file bytes cannot be mapped straight from the file because its address or its file
// offset is not a multiple of the host page size (pageMask is vm_page_size-1). Every segment of an arm64 or x86_64
// image is host-page-aligned, so for those this is false and the one-mmap-per-segment path runs exactly as before.
static inline bool dyldSegmentsNeedHostPageBacking(const DyldHostPageSegment* segs, unsigned count, uint64_t pageMask)
{
	for (unsigned i = 0; i < count; ++i) {
		if ( (segs[i].fileSize != 0) && (((segs[i].address | segs[i].fileOffset) & pageMask) != 0) )
			return true;
	}
	return false;
}

// The protection of one host page [pageStart, pageStart+pageSize): the bitwise OR of the protections of every segment
// that overlaps it. Pure function of its arguments.
static inline int dyldHostPageProtection(const DyldHostPageSegment* segs, unsigned count, uint64_t pageStart, uint64_t pageSize)
{
	int prot = 0;
	for (unsigned i = 0; i < count; ++i) {
		if ( !dyldHostPageSegmentIsBacked(segs[i]) )
			continue;
		const uint64_t begin = segs[i].address;
		const uint64_t end = begin + dyldHostPageSegmentExtent(segs[i]);
		if ( (begin < pageStart + pageSize) && (end > pageStart) )
			prot |= segs[i].prot;
	}
	return prot;
}

static inline bool dyldHostPageFail(DyldHostPageFailure* f, const char* step, int err, int segment, uint64_t address, uint64_t size)
{
	f->kind = kDyldHostPageOther;
	f->reservedLow = 0;
	f->reservedHigh = 0;
	f->step = step;
	f->err = err;
	f->segment = segment;
	f->address = address;
	f->size = size;
	return false;
}

// a failure after the anonymous mapping exists: report it (errno first), then take the mapping down so nothing leaks
static inline bool dyldHostPageFailUnmap(DyldHostPageFailure* f, uint64_t base, uint64_t length, const char* step, int err, int segment, uint64_t address, uint64_t size)
{
	dyldHostPageFail(f, step, err, segment, address, size);
	munmap((void*)(uintptr_t)base, (size_t)length);
	return false;
}

typedef void* (*DyldHostPageMmapFn)(void* addr, size_t len, int prot, int flags, int fd, off_t offset);

// The granularity the kernel enforces for the file offset of a mapping, MEASURED: mmap() of one byte at offset 4096, 8192, ... up
// to 256 KiB, the first offset it accepts is the answer (offsets are multiples of the page size, so the smallest accepted
// power of two is the page size). An advertised value (vm_page_size, host_page_size()) is not used: in a ppc guest on a 16K
// host vm_page_size reads 4096, which made the gate see 4K-granular segments as aligned and the fix dead code.
// Returns 0 when nothing can be concluded and then *reason says why: EINVAL when even 256 KiB is refused, 0 when the first
// accepted offset is not below fileLen (the file is too short to tell a real acceptance from one beyond its end), else the
// errno of a failure other than EINVAL, which makes the probe itself unreliable. *probes counts the offsets tried.
static inline uint64_t dyldMeasureHostPageSize(int fd, uint64_t fileLen, DyldHostPageMmapFn mapFn, unsigned* probes, int* reason)
{
	*probes = 0;
	*reason = EINVAL;
	for (uint64_t candidate = 4096; candidate <= 262144; candidate <<= 1) {
		++*probes;
		void* p = mapFn(NULL, 1, PROT_READ, MAP_PRIVATE, fd, (off_t)candidate);
		if ( p != MAP_FAILED ) {
			munmap(p, 1);
			if ( candidate < fileLen )
				return candidate;
			*reason = 0;
			return 0;
		}
		if ( errno != EINVAL ) {
			*reason = errno;
			return 0;
		}
	}
	return 0;
}

// Backs the segments with anonymous memory, fills them from fd and applies the page protections. pageSize is the host's.
// reservedLow is the lowest address dyld reserved for the image and reservedHigh the end of what it reserved (both from
// the segments' vmsize, as assignSegmentAddresses sizes it); the page-rounded range must lie inside, reservedHigh itself
// being rounded up to a host page here. A failure leaves nothing mapped.
// mapFn is what the anonymous mapping goes through (dyld passes xmmap). On success *mappedBase and *mappedLength are the
// range now backed, for the caller to unmap in one piece. Returns false and fills *failure when any call fails, a short read
// included.
static inline bool dyldMapSegmentsOnHostPages(int fd, const DyldHostPageSegment* segs, unsigned count, uint64_t pageSize,
											  uint64_t reservedLow, uint64_t reservedHigh, DyldHostPageMmapFn mapFn,
											  uint64_t* mappedBase, uint64_t* mappedLength, DyldHostPageFailure* failure)
{
	const uint64_t pageMask = pageSize - 1;
	uint64_t low = UINT64_MAX;
	uint64_t high = 0;
	for (unsigned i = 0; i < count; ++i) {
		if ( !dyldHostPageSegmentIsBacked(segs[i]) )
			continue;
		const uint64_t end = segs[i].address + dyldHostPageSegmentExtent(segs[i]);
		if ( end < segs[i].address )
			return dyldHostPageFail(failure, "segment address range wraps", EOVERFLOW, (int)i, segs[i].address, dyldHostPageSegmentExtent(segs[i]));
		if ( segs[i].address < low )
			low = segs[i].address;
		if ( end > high )
			high = end;
	}
	if ( low == UINT64_MAX )
		return dyldHostPageFail(failure, "no segment to back", EINVAL, -1, 0, 0);
	low &= ~pageMask;
	high = (high + pageMask) & ~pageMask;
	if ( low < reservedLow ) {
		dyldHostPageFail(failure, "the page-rounded base is below the reserved range", 0, -1, low, high - low);
		failure->kind = kDyldHostPageBelowReservation;
		failure->reservedLow = reservedLow;
		return false;
	}
	const uint64_t reservedHighRounded = (reservedHigh + pageMask) & ~pageMask;
	if ( high > reservedHighRounded ) {
		dyldHostPageFail(failure, "the page-rounded end is above the reserved range", 0, -1, high, high - low);
		failure->kind = kDyldHostPageAboveReservation;
		failure->reservedHigh = reservedHighRounded;
		return false;
	}

	// Read/write for now: pread() into a PROT_NONE mapping fails with EFAULT. The real protections go on last. A fresh
	// anonymous mapping is zero, which is what the part of every segment past its file bytes has to be.
	void* region = mapFn((void*)(uintptr_t)low, (size_t)(high - low), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	if ( region == MAP_FAILED ) {
		const int err = errno;
		dyldHostPageFail(failure, "mmap() of anonymous memory", err, -1, low, high - low);
		failure->kind = kDyldHostPageMmap;
		return false;
	}

	for (unsigned i = 0; i < count; ++i) {
		if ( !dyldHostPageSegmentIsBacked(segs[i]) || (segs[i].fileSize == 0) )
			continue;
		uint8_t* dest = (uint8_t*)(uintptr_t)segs[i].address;
		uint64_t done = 0;
		while ( done < segs[i].fileSize ) {
			const ssize_t n = pread(fd, dest + done, (size_t)(segs[i].fileSize - done), (off_t)(segs[i].fileOffset + done));
			if ( n < 0 ) {
				if ( errno == EINTR )
					continue;
				return dyldHostPageFailUnmap(failure, low, high - low, "pread()", errno, (int)i, segs[i].address, segs[i].fileSize);
			}
			if ( n == 0 )
				return dyldHostPageFailUnmap(failure, low, high - low, "pread() hit the end of the file", 0, (int)i, segs[i].address, segs[i].fileSize);
			done += (uint64_t)n;
		}
	}

	// one mprotect() per run of host pages with the same protection
	for (uint64_t runStart = low; runStart < high; ) {
		const int prot = dyldHostPageProtection(segs, count, runStart, pageSize);
		uint64_t runEnd = runStart + pageSize;
		while ( (runEnd < high) && (dyldHostPageProtection(segs, count, runEnd, pageSize) == prot) )
			runEnd += pageSize;
		if ( mprotect((void*)(uintptr_t)runStart, (size_t)(runEnd - runStart), prot) != 0 )
			return dyldHostPageFailUnmap(failure, low, high - low, "mprotect()", errno, -1, runStart, runEnd - runStart);
		runStart = runEnd;
	}
	*mappedBase = low;
	*mappedLength = high - low;
	return true;
}

#endif // HostPageMapping_h
