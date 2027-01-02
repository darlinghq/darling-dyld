// Driver of tests/host-page-mapping.rb: a unit test of the mapping PRIMITIVE of src/HostPageMapping.h, with synthetic 4K-granular
// segments. It does not run ImageLoaderMachO::mapSegments; that this primitive is called, with the right arguments, is proven only
// by a ppc guest run.
#include "HostPageMapping.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <cstring>
#include <string>
#include <vector>

static void* plainMmap(void* a, size_t l, int p, int f, int fd, off_t o) { return mmap(a, l, p, f, fd, o); }
static int mmapCalls = 0;
static void* countingMmap(void* a, size_t l, int p, int f, int fd, off_t o) { ++mmapCalls; return mmap(a, l, p, f, fd, o); }
static void* epermMmap(void*, size_t, int, int, int, off_t) { errno = EPERM; return MAP_FAILED; }
// a 16K host on any host with pages above 4K: only the offset alignment is modelled
static void* sixteenKMmap(void* a, size_t l, int p, int f, int, off_t o)
{
	if ( (o % 0x4000) != 0 ) { errno = EINVAL; return MAP_FAILED; }
	return mmap(a, l, p, f | MAP_ANONYMOUS, -1, 0);
}

// the wrapper every case goes through: the lowest address of the image is what dyld reserved
static bool mapImage(int fd, const DyldHostPageSegment* segs, unsigned count, uint64_t pageSize, uint64_t reservedLow, DyldHostPageFailure* fail,
                     DyldHostPageMmapFn fn = plainMmap, uint64_t* base = nullptr, uint64_t* length = nullptr, uint64_t reservedHigh = UINT64_MAX / 2)
{
	uint64_t b = 0, l = 0;
	const bool ok = dyldMapSegmentsOnHostPages(fd, segs, count, pageSize, reservedLow, reservedHigh, fn, &b, &l, fail);
	if ( base ) *base = b;
	if ( length ) *length = l;
	return ok;
}

static int failures = 0;
#define CHECK(desc, cond) do { const bool ok_ = (cond); printf("%s %s\n", ok_ ? "CHECK ok  " : "FAIL      ", desc); if ( !ok_ ) ++failures; } while (0)

static const uint64_t kFat = 0x1000;	// the slice starts this far into the file, as in a fat file

// the protection the kernel reports for the page at addr, from /proc/self/maps, as a PROT_* mask; -1 if unmapped
static int mappedProt(uintptr_t addr)
{
	FILE* f = fopen("/proc/self/maps", "r");
	if ( f == nullptr )
		return -2;
	char line[512];
	int result = -1;
	while ( fgets(line, sizeof(line), f) ) {
		unsigned long lo, hi;
		char perms[8];
		if ( sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3 )
			continue;
		if ( (addr >= lo) && (addr < hi) ) {
			result = ((perms[0] == 'r') ? PROT_READ : 0) | ((perms[1] == 'w') ? PROT_WRITE : 0) | ((perms[2] == 'x') ? PROT_EXEC : 0);
			break;
		}
	}
	fclose(f);
	return result;
}

static std::string describe(int prot)
{
	if ( prot < 0 )
		return "unmapped";
	std::string s;
	s += (prot & PROT_READ) ? 'r' : '-';
	s += (prot & PROT_WRITE) ? 'w' : '-';
	s += (prot & PROT_EXEC) ? 'x' : '-';
	return s;
}

static uint8_t patternByte(uint64_t fileOffset) { return (uint8_t)((fileOffset * 131 + 7) ^ (fileOffset >> 8)); }

// a file of 0x10000 bytes of pattern, after kFat bytes of something else
static int makeFile(std::string& path)
{
	const char* dir = getenv("TMPDIR");
	std::string t = std::string((dir != nullptr) ? dir : "/tmp") + "/host-page-mapping-XXXXXX";
	std::vector<char> buf(t.begin(), t.end());
	buf.push_back('\0');
	int fd = mkstemp(&buf[0]);
	if ( fd < 0 ) {
		perror("mkstemp");
		exit(2);
	}
	path = &buf[0];
	unlink(path.c_str());
	std::vector<uint8_t> bytes(0x10000);
	for (size_t i = 0; i < bytes.size(); ++i)
		bytes[i] = patternByte(i);
	if ( write(fd, &bytes[0], bytes.size()) != (ssize_t)bytes.size() ) {
		perror("write");
		exit(2);
	}
	return fd;
}

// the address range of the image, as dyld's assignSegmentAddresses hands it out: reserved, host-page-aligned, filled with 0xAA here
// so that bytes a mapping does not overwrite with zeros are noticed
static uintptr_t reserve(size_t length, uint64_t pageSize)
{
	void* p = mmap(nullptr, length + pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if ( p == MAP_FAILED ) {
		perror("mmap reserve");
		exit(2);
	}
	uintptr_t base = ((uintptr_t)p + pageSize - 1) & ~(uintptr_t)(pageSize - 1);
	memset((void*)base, 0xAA, length);
	return base;
}

static bool bytesMatchFile(int fd, const DyldHostPageSegment& s)
{
	std::vector<uint8_t> expect((size_t)s.fileSize);
	if ( pread(fd, expect.empty() ? nullptr : &expect[0], expect.size(), (off_t)s.fileOffset) != (ssize_t)expect.size() )
		return false;
	return memcmp((void*)(uintptr_t)s.address, expect.empty() ? (const void*)"" : (const void*)&expect[0], expect.size()) == 0;
}

static bool restIsZero(const DyldHostPageSegment& s)
{
	const uint8_t* p = (const uint8_t*)(uintptr_t)s.address;
	for (uint64_t i = s.fileSize; i < s.vmSize; ++i)
		if ( p[i] != 0 )
			return false;
	return true;
}

int main()
{
	const uint64_t pageSize = (uint64_t)sysconf(_SC_PAGESIZE);
	if ( pageSize <= 4096 ) {
		printf("SKIP host page size is %llu: no segment of a 4K-granular image is misaligned here, nothing to test\n", (unsigned long long)pageSize);
		printf("RESULT skip\n");
		return 0;
	}
	printf("host page size %llu\n", (unsigned long long)pageSize);
	const uint64_t mask = pageSize - 1;

	std::string path;
	const int fd = makeFile(path);

	// a dylib as the ppc toolchain lays it out: __DATA at 0x3000 and __LINKEDIT at file offset 0x4800, neither on a 16K page
	// the premise: one MAP_FIXED file mapping per segment, what mapSegments did, fails on this host
	{
		const uintptr_t base = reserve(0x10000, pageSize);
		void* data = mmap((void*)(base + 0x4000), 0x1000, PROT_READ, MAP_FIXED | MAP_PRIVATE, fd, (off_t)(kFat + 0x1000));
		CHECK("premise: a MAP_FIXED file mapping at a 16K-aligned address with a 4K file offset fails with EINVAL", (data == MAP_FAILED) && (errno == EINVAL));
		munmap((void*)base, 0x10000);
	}

	DyldHostPageSegment dylib[3] = {
		{ "__TEXT",     0, 0x3000, kFat + 0x0000, 0x3000, PROT_READ | PROT_EXEC },
		{ "__DATA",     0, 0x3000, kFat + 0x3000, 0x1800, PROT_READ | PROT_WRITE },
		{ "__LINKEDIT", 0, 0x1000, kFat + 0x4800, 0x1000, PROT_READ },
	};
	dylib[0].address = 0x0000; dylib[1].address = 0x3000; dylib[2].address = 0x6000;

	CHECK("gate: a 4K-granular image needs the host-page path", dyldSegmentsNeedHostPageBacking(dylib, 3, mask));
	{
		DyldHostPageSegment aligned[2] = {
			{ "__TEXT", 0x0000, 0x4000, 0x0000, 0x4000, PROT_READ | PROT_EXEC },
			{ "__DATA", 0x4000, 0x4000, 0x4000, 0x4000, PROT_READ | PROT_WRITE },
		};
		CHECK("gate: a host-page-aligned image (arm64, x86_64) does not", !dyldSegmentsNeedHostPageBacking(aligned, 2, mask));
		DyldHostPageSegment offsetOnly[2] = {
			{ "__TEXT", 0x0000, 0x4000, 0x0000, 0x4000, PROT_READ | PROT_EXEC },
			{ "__DATA", 0x4000, 0x4000, 0x1000, 0x4000, PROT_READ | PROT_WRITE },
		};
		CHECK("gate: aligned addresses with a misaligned file offset need it too", dyldSegmentsNeedHostPageBacking(offsetOnly, 2, mask));
		DyldHostPageSegment zerofill[2] = {
			{ "__TEXT", 0x0000, 0x4000, 0x0000, 0x4000, PROT_READ | PROT_EXEC },
			{ "__BSS",  0x5000, 0x4000, 0x0000, 0x0000, PROT_READ | PROT_WRITE },
		};
		CHECK("gate: a misaligned zero-fill segment has no file bytes to map and does not", !dyldSegmentsNeedHostPageBacking(zerofill, 2, mask));
	}

	// the page union, as a pure function, against an independent count of the pages each segment touches
	{
		const uint64_t P = pageSize;
		if ( P == 16384 ) {
			CHECK("union: page 0 holds __TEXT (r-x) and the start of __DATA (rw-): rwx", dyldHostPageProtection(dylib, 3, 0, P) == (PROT_READ | PROT_WRITE | PROT_EXEC));
			CHECK("union: page 1 holds the rest of __DATA and __LINKEDIT: rw-", dyldHostPageProtection(dylib, 3, P, P) == (PROT_READ | PROT_WRITE));
		}
		CHECK("union: a page no segment overlaps has none", dyldHostPageProtection(dylib, 3, 0x100000, P) == 0);
		CHECK("union: segments that end at the page start do not count", dyldHostPageProtection(dylib, 3, 0x7000, 0x1000) == 0);
	}

	// the real mapping
	{
		const uintptr_t base = reserve(0x10000, pageSize);
		DyldHostPageSegment segs[3];
		memcpy(segs, dylib, sizeof(segs));
		for (int i = 0; i < 3; ++i)
			segs[i].address += base;
		DyldHostPageFailure fail = {};
		const bool mapped = mapImage(fd, segs, 3, pageSize, segs[0].address, &fail);
		if ( !mapped )
			printf("  failed: %s errno=%d segment=%d\n", fail.step, fail.err, fail.segment);
		CHECK("a 4K-granular dylib maps onto host pages", mapped);
		if ( mapped ) {
			for (int i = 0; i < 3; ++i) {
				char desc[128];
				snprintf(desc, sizeof(desc), "%s: the mapped bytes are the file's (memcmp)", segs[i].name);
				CHECK(desc, bytesMatchFile(fd, segs[i]));
				snprintf(desc, sizeof(desc), "%s: the rest of vmsize is zero", segs[i].name);
				CHECK(desc, restIsZero(segs[i]));
			}
			const int p0 = mappedProt(base);
			const int p1 = mappedProt(base + pageSize);
			printf("  page 0 is %s, page 1 is %s\n", describe(p0).c_str(), describe(p1).c_str());
			CHECK("page 0 (__TEXT and the start of __DATA) is the union rwx", p0 == (PROT_READ | PROT_WRITE | PROT_EXEC));
			CHECK("page 1 (the rest of __DATA, __LINKEDIT) is rw- (unmapped on a host whose pages hold the whole image)", (pageSize >= 0x7000) ? p1 == -1 || p1 == (PROT_READ | PROT_WRITE) : p1 == (PROT_READ | PROT_WRITE));
			// the union page is really writable and its bytes are private: write through __DATA, then re-read the file
			*(volatile uint8_t*)(uintptr_t)segs[1].address = 0x5A;
			uint8_t onDisk = 0;
			CHECK("a write to __DATA reaches only memory", (pread(fd, &onDisk, 1, (off_t)segs[1].fileOffset) == 1) && (onDisk == patternByte(segs[1].fileOffset)));
		}
		munmap((void*)base, 0x10000);
	}

	// an executable: __PAGEZERO (no access, no bytes) first, __TEXT at 0x1000
	{
		// __PAGEZERO may span far more than the image; whatever lies in it, here a sentinel, must not be replaced
		const uintptr_t base = reserve(0x40000, pageSize);
		memset((void*)(base + 0x20000), 0x5C, 0x4000);
		DyldHostPageSegment segs[3] = {
			{ "__PAGEZERO", base + 0x0000, 0x30000, 0x0000, 0x0000, 0 },
			{ "__TEXT",     base + 0x1000, 0x2000, kFat + 0x0000, 0x2000, PROT_READ | PROT_EXEC },
			{ "__DATA",     base + 0x3000, 0x1000, kFat + 0x2000, 0x0800, PROT_READ | PROT_WRITE },
		};
		DyldHostPageFailure fail = {};
		const bool mapped = mapImage(fd, segs, 3, pageSize, segs[0].address, &fail);
		CHECK("a slidable executable (reservation starts at __PAGEZERO) maps", mapped);
		if ( mapped ) {
			CHECK("executable __TEXT matches the file", bytesMatchFile(fd, segs[1]));
			CHECK("executable __DATA matches the file", bytesMatchFile(fd, segs[2]) && restIsZero(segs[2]));
			CHECK("executable page 0 is the union rwx", mappedProt(base) == (PROT_READ | PROT_WRITE | PROT_EXEC));
			bool sentinel = true;
			for (int i = 0; i < 0x4000; ++i)
				sentinel = sentinel && (((uint8_t*)(base + 0x20000))[i] == 0x5C);
			CHECK("__PAGEZERO is not backed: memory inside it is left alone", sentinel);
		}
		munmap((void*)base, 0x40000);
	}

	// a non-PIE executable: dyld reserved from __TEXT up, __PAGEZERO is not its to back; rounding down would map the NULL page
	{
		const uintptr_t base = reserve(0x40000, pageSize);
		memset((void*)base, 0x5C, pageSize);
		DyldHostPageSegment segs[3] = {
			{ "__PAGEZERO", base + 0x0000, 0x1000, 0x0000, 0x0000, 0 },
			{ "__TEXT",     base + 0x1000, 0x2000, kFat + 0x0000, 0x2000, PROT_READ | PROT_EXEC },
			{ "__DATA",     base + 0x3000, 0x1000, kFat + 0x2000, 0x0800, PROT_READ | PROT_WRITE },
		};
		DyldHostPageFailure fail = {};
		const bool mapped = mapImage(fd, segs, 3, pageSize, base + 0x1000, &fail);
		CHECK("a non-PIE executable whose rounded base is below the reservation is refused", !mapped && (fail.kind == kDyldHostPageBelowReservation));
		CHECK("the refusal reports the rounded base and the reserved base", (fail.address == base) && (fail.reservedLow == base + 0x1000));
		bool untouched = true;
		for (uint64_t i = 0; i < pageSize; ++i)
			untouched = untouched && (((uint8_t*)base)[i] == 0x5C);
		CHECK("the refusal maps nothing: the page under __PAGEZERO is untouched", untouched);
		munmap((void*)base, 0x40000);
	}

	// the anonymous mapping goes through the caller's mmap, and its EPERM is told apart from other failures
	{
		const uintptr_t base = reserve(0x10000, pageSize);
		DyldHostPageSegment segs[3];
		memcpy(segs, dylib, sizeof(segs));
		for (int i = 0; i < 3; ++i)
			segs[i].address += base;
		DyldHostPageFailure fail = {};
		uint64_t b = 0, l = 0;
		mmapCalls = 0;
		CHECK("the mapping goes through the caller's mmap, once", mapImage(fd, segs, 3, pageSize, base, &fail, countingMmap, &b, &l) && (mmapCalls == 1));
		CHECK("the mapped range is reported for one munmap", (b == base) && (l == ((0x7000 + pageSize - 1) & ~(pageSize - 1))));
		CHECK("an EPERM from the caller's mmap is reported as such", !mapImage(fd, segs, 3, pageSize, base, &fail, epermMmap) && (fail.kind == kDyldHostPageMmap) && (fail.err == EPERM));
		munmap((void*)base, 0x10000);
	}

	// the measurement of the page size; the premise check above already shows 4096 is refused here
	{
		unsigned probes = 0;
		int reason = -1;
		const uint64_t measured = dyldMeasureHostPageSize(fd, plainMmap, &probes, &reason);
		if ( pageSize < 0x10000 ) {
			CHECK("the measured page size is the kernel's", measured == pageSize);
			CHECK("one probe per doubling from 4096 was made", probes == __builtin_ctzll(pageSize) - 11);
		}
		// the size of a thin ppc umbrella dylib, shorter than a 16K page
		std::string shortPath;
		const int shortFd = makeFile(shortPath);
		if ( ftruncate(shortFd, 12932) != 0 ) {
			perror("ftruncate");
			exit(2);
		}
		CHECK("a file shorter than a page still tells the kernel's page size", dyldMeasureHostPageSize(shortFd, plainMmap, &probes, &reason) == pageSize);
		CHECK("a short file on a 16K host measures 16K in three probes", (dyldMeasureHostPageSize(shortFd, sixteenKMmap, &probes, &reason) == 0x4000) && (probes == 3));
		close(shortFd);
		CHECK("a failure other than EINVAL stops the probe: size 0, that errno", (dyldMeasureHostPageSize(fd, epermMmap, &probes, &reason) == 0) && (reason == EPERM) && (probes == 1));
		CHECK("a descriptor that cannot be mapped is not read as a size", (dyldMeasureHostPageSize(-1, plainMmap, &probes, &reason) == 0) && (reason == EBADF));
		// NOT covered: that mapSegments calls it with its own fd, the cache, and the log; a ppc guest run proves those
	}

	// the top of the reservation: dyld sizes it from vmsize, a file size past it must not reach the neighbour
	{
		const uintptr_t base = reserve(0x20000, pageSize);
		memset((void*)(base + pageSize), 0x5C, pageSize);
		// ends at 0x4800 in vmsize (reservation: 0x5000, a host page), but the file size runs on to 0x4800 + a page
		DyldHostPageSegment segs[2] = {
			{ "__TEXT", base + 0x0000, 0x4800, kFat + 0x0000, 0x4800, PROT_READ | PROT_EXEC },
			{ "__DATA", base + 0x4800, 0x0100, kFat + 0x4800, 0x0100 + pageSize, PROT_READ | PROT_WRITE },
		};
		DyldHostPageFailure fail = {};
		const uint64_t reservedEnd = 0x4900;
		CHECK("a file size that runs past the reservation is refused", !mapImage(fd, segs, 2, pageSize, base, &fail, plainMmap, nullptr, nullptr, base + reservedEnd) && (fail.kind == kDyldHostPageAboveReservation));
		bool untouched = true;
		for (uint64_t i = 0; i < pageSize; ++i)
			untouched = untouched && (((uint8_t*)(base + pageSize))[i] == 0x5C);
		CHECK("the refusal maps nothing: the neighbouring host page is intact", untouched);
		DyldHostPageSegment fits[1] = { { "__TEXT", base, 0x4800, kFat, 0x4800, PROT_READ } };
		CHECK("an image that ends inside the reservation is accepted (the end is rounded up to a host page)", mapImage(fd, fits, 1, pageSize, base, &fail, plainMmap, nullptr, nullptr, base + 0x4800));
		munmap((void*)base, 0x20000);
	}

	// a failure after the mapping exists takes the mapping down again
	{
		const uintptr_t base = reserve(0x10000, pageSize);
		DyldHostPageSegment past[1] = { { "__TEXT", base, 0x2000, 0x10000 - 0x800, 0x1000, PROT_READ } };
		DyldHostPageFailure fail = {};
		CHECK("a pread() failure leaves nothing mapped", !mapImage(fd, past, 1, pageSize, base, &fail) && (mappedProt(base) == -1));
		munmap((void*)base, 0x10000);
	}

	// failures are reported, not swallowed
	{
		const uintptr_t base = reserve(0x10000, pageSize);
		DyldHostPageSegment past[1] = { { "__TEXT", base, 0x2000, 0x10000 - 0x800, 0x1000, PROT_READ } };
		DyldHostPageFailure fail = {};
		CHECK("a segment that runs past the end of the file is an error, not a partial read",
			!mapImage(fd, past, 1, pageSize, past[0].address, &fail) && (fail.segment == 0) && (strstr(fail.step, "pread") != nullptr));
		DyldHostPageSegment ok[1] = { { "__TEXT", base, 0x1000, 0, 0x1000, PROT_READ } };
		CHECK("a bad file descriptor is an error naming EBADF", !mapImage(-1, ok, 1, pageSize, ok[0].address, &fail) && (fail.err == EBADF));
		DyldHostPageSegment wrap[1] = { { "__TEXT", UINT64_MAX - 0x100, 0x1000, 0, 0x1000, PROT_READ } };
		CHECK("a segment whose address range wraps is an error", !mapImage(fd, wrap, 1, pageSize, 0, &fail));
		munmap((void*)base, 0x10000);
	}

	close(fd);
	printf("RESULT %s\n", failures == 0 ? "ok" : "failed");
	return failures == 0 ? 0 : 1;
}
