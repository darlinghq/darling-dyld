/*
 * Host test (runs anywhere): verifies dyldNew.cpp dynamic pool range tracking, binary search,
 * bounds rejection, gap forwarding to gLibSystemHelpers->free, and overflow fallback.
 *
 * c++ -O2 -std=c++17 tests/dyld-free-pool-lookup.cpp -o /tmp/t && /tmp/t
 * c++ -O2 -std=c++17 -DDYLD_MAX_TRACKED_POOLS=4 tests/dyld-free-pool-lookup.cpp -o /tmp/t && /tmp/t
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

static int gFailures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); ++gFailures; } } while (0)

typedef uintptr_t vm_address_t;
typedef size_t vm_size_t;
typedef int kern_return_t;
enum { KERN_SUCCESS = 0, VM_FLAGS_ANYWHERE = 1 };
static inline int mach_task_self() { return 0; }

extern "C" void* __dso_handle;

struct FakeLibSystemHelpers {
	uint32_t version;
	void* (*dyld_test_malloc)(size_t size);
	void (*dyld_test_free)(void* p);
	size_t (*malloc_size)(const void* p);
	int (*vm_alloc)(int task, vm_address_t* addr, vm_size_t size, int flags);
	void* (*mmap)(void* addr, size_t len, int prot, int flags, int fd, off_t offset);
};

struct FakeProcessInfo {
	bool libSystemInitialized;
};

static std::vector<void*> gFreedPtrs;
static size_t gFakeMallocSize = 0;
static void fake_libsystem_free(void* p) { gFreedPtrs.push_back(p); }
static void* fake_libsystem_malloc(size_t sz) { return ::malloc(sz); }
static size_t fake_libsystem_malloc_size(const void*) { return gFakeMallocSize; }

// Non-monotonic simulated chunk table so insertion sorting + gap checks + overflow are exercised.
static std::vector<uint8_t*> gChunks;
static std::vector<size_t> gChunkOrder;
static size_t gNextChunkIdx = 0;

static kern_return_t vm_allocate(int, vm_address_t* addr, vm_size_t size, uint32_t)
{
	if ( gNextChunkIdx >= gChunkOrder.size() )
		return 1;
	size_t slot = gChunkOrder[gNextChunkIdx++];
	if ( gChunks[slot] == nullptr || size == 0 )
		return 1;
	*addr = (vm_address_t)gChunks[slot];
	return KERN_SUCCESS;
}

namespace dyld {
	static FakeLibSystemHelpers sHelpers = { 12, fake_libsystem_malloc, fake_libsystem_free, fake_libsystem_malloc_size, nullptr, nullptr };
	static FakeLibSystemHelpers* gLibSystemHelpers = nullptr;
	static FakeProcessInfo sProcInfo = { false };
	static FakeProcessInfo* gProcessInfo = &sProcInfo;
	static void log(const char*, ...) {}
	__attribute__((noreturn)) static void halt(const char* msg) { printf("HALT: %s\n", msg); abort(); }
}

#define DARLING 1
#define DYLD_NEW_HOST_TEST 1
#define malloc dyld_test_malloc
#define free dyld_test_free
#define calloc dyld_test_calloc
#define realloc dyld_test_realloc
#include "../src/dyldNew.cpp"
#undef malloc
#undef free
#undef calloc
#undef realloc

int main()
{
	// Allocate a single contiguous slab with 64-byte leading/trailing margins carved into alternating
	// pools and external gap slots: [lead][pool0][gap0]...[pool9][gap9][tail], handed out in scrambled order.
	const size_t kNumPools = 10;
	const size_t kStride = DYLD_POOL_CHUNK_SIZE * 2;
	const size_t kLeadPad = 64;
	uint8_t* slabBase = (uint8_t*)::aligned_alloc(16, kLeadPad + kNumPools * kStride + 64);
	CHECK(slabBase != nullptr);
	memset(slabBase, 0, kLeadPad + kNumPools * kStride + 64);
	uint8_t* slab = slabBase + kLeadPad;

	gChunks.resize(kNumPools);
	for (size_t i = 0; i < kNumPools; ++i)
		gChunks[i] = slab + i * kStride;

	// Scrambled order exercises both sorted insertion (before overflow) and overflow list walk.
	gChunkOrder = { 5, 1, 8, 3, 9, 0, 6, 2, 7, 4 };

	// Pre-libSystem phase: fill initialPool, test realloc on initialPoolContent (grow + shrink + zero), then force kNumPools dynamic pool allocations.
	uint8_t* initPtr = (uint8_t*)dyld_test_malloc(32);
	CHECK(initPtr != nullptr);
	for (size_t i = 0; i < 32; ++i)
		initPtr[i] = (uint8_t)(0x40 + i);
	uint8_t* initGrown = (uint8_t*)dyld_test_realloc(initPtr, 64);
	CHECK(initGrown != nullptr && memcmp(initGrown, initPtr, 32) == 0);
	uint8_t* initShrunk = (uint8_t*)dyld_test_realloc(initPtr, 16);
	CHECK(initShrunk != nullptr && memcmp(initShrunk, initPtr, 16) == 0);
	void* zeroPtr = dyld_test_malloc(0);
	CHECK(dyld_test_realloc(zeroPtr, 0) == zeroPtr);
	void* fillPtr = dyld_test_malloc(DYLD_POOL_CHUNK_SIZE - 256);
	CHECK(fillPtr != nullptr);

	std::vector<void*> dynPtrs;
	for (size_t i = 0; i < kNumPools; ++i) {
		void* p = dyld_test_malloc(DYLD_POOL_CHUNK_SIZE - 64);
		CHECK(p != nullptr);
		dynPtrs.push_back(p);
	}
	CHECK(sDynamicPoolCount == (kNumPools < DYLD_MAX_TRACKED_POOLS ? kNumPools : (size_t)DYLD_MAX_TRACKED_POOLS));

	// Transition to post-libSystem state where free() delegates non-pool pointers to gLibSystemHelpers->free.
	dyld::gLibSystemHelpers = &dyld::sHelpers;
	dyld::sProcInfo.libSystemInitialized = true;

	// 1. NULL, initialPool pointers, and returned dynamic allocation pointers must never reach libSystem free().
	gFreedPtrs.clear();
	dyld_test_free(nullptr);
	dyld_test_free(initPtr);
	dyld_test_free(fillPtr);
	for (void* p : dynPtrs)
		dyld_test_free(p);
	CHECK(gFreedPtrs.empty());

	// 2. Boundary checks on every dynamic pool: pool->pool, interior, end-1 ignored; start-1 & end forwarded.
	for (size_t i = 0; i < kNumPools; ++i) {
		uint8_t* base = gChunks[i];
		dyld_static_pool* hdr = (dyld_static_pool*)base;
		void* pStart = (void*)hdr->pool;
		void* pMid = (void*)(hdr->pool + 128);
		void* pLast = (void*)(hdr->end - 1);
		dyld_test_free(pStart);
		dyld_test_free(pMid);
		dyld_test_free(pLast);
		CHECK(gFreedPtrs.empty());

		void* beforeStart = (void*)(hdr->pool - 1);
		void* atEnd = (void*)hdr->end;
		dyld_test_free(beforeStart);
		dyld_test_free(atEnd);
		CHECK(gFreedPtrs.size() == 2);
		CHECK(gFreedPtrs[0] == beforeStart);
		CHECK(gFreedPtrs[1] == atEnd);
		gFreedPtrs.clear();
	}

	// 3. Verify external pointers below min, inside every inter-pool gap, and above max all forward to libSystem free().
	void* lowExt = (void*)(slab - 16);
	void* highExt = (void*)(slab + kNumPools * kStride + 16);
	dyld_test_free(lowExt);
	dyld_test_free(highExt);
	CHECK(gFreedPtrs.size() == 2);
	CHECK(gFreedPtrs[0] == lowExt);
	CHECK(gFreedPtrs[1] == highExt);
	gFreedPtrs.clear();

	for (size_t i = 0; i < kNumPools; ++i) {
		void* gapMid = (void*)(gChunks[i] + DYLD_POOL_CHUNK_SIZE + 64);
		dyld_test_free(gapMid);
		CHECK(gFreedPtrs.size() == 1);
		CHECK(gFreedPtrs[0] == gapMid);
		gFreedPtrs.clear();
	}

	// 4. realloc(NULL, n) allocates cleanly; post-libSystem realloc clamps read via malloc_size (grow & shrink) and frees old pointer once.
	CHECK(dyld_test_realloc(nullptr, 32) != nullptr);
	{
		const long rawPageSz = sysconf(_SC_PAGESIZE);
		const size_t pageSz = (rawPageSz > 0) ? (size_t)rawPageSz : 16384;
		uint8_t* guarded = (uint8_t*)::mmap(nullptr, pageSz * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		CHECK(guarded != MAP_FAILED);
		CHECK(::mprotect(guarded + pageSz, pageSz, PROT_NONE) == 0);
		uint8_t* src = guarded + pageSz - 24;
		for (size_t i = 0; i < 24; ++i)
			src[i] = (uint8_t)(0xA0 + i);
		gFakeMallocSize = 24;
		gFreedPtrs.clear();
		uint8_t* grown = (uint8_t*)dyld_test_realloc(src, 128);
		CHECK(grown != nullptr);
		CHECK(memcmp(grown, src, 24) == 0);
		CHECK(gFreedPtrs.size() == 1 && gFreedPtrs[0] == src);
		gFreedPtrs.clear();
		uint8_t* shrunk = (uint8_t*)dyld_test_realloc(src, 8);
		CHECK(shrunk != nullptr && memcmp(shrunk, src, 8) == 0);
		CHECK(gFreedPtrs.size() == 1 && gFreedPtrs[0] == src);
		gFreedPtrs.clear();
		::munmap(guarded, pageSz * 2);
	}
	// Post-libSystem realloc on a dynamic-pool pointer must stay in the pool branch and never call libSystem free().
	{
		uint8_t* poolPtr = (uint8_t*)dynPtrs[0];
		for (size_t i = 0; i < 16; ++i)
			poolPtr[i] = (uint8_t)(0x20 + i);
		gFakeMallocSize = 0;
		gFreedPtrs.clear();
		uint8_t* copied = (uint8_t*)dyld_test_realloc(poolPtr, 64);
		CHECK(copied != nullptr && memcmp(copied, poolPtr, 16) == 0);
		CHECK(gFreedPtrs.empty());
	}

	// 5. Dynamic-pool realloc must not read past pool->end into an adjacent PROT_NONE guard page.
	{
		const long rawPageSz = sysconf(_SC_PAGESIZE);
		const size_t pageSz = (rawPageSz > 0) ? (size_t)rawPageSz : 16384;
		const size_t poolMapSz = ((size_t)DYLD_POOL_CHUNK_SIZE + pageSz - 1) & ~(pageSz - 1);
		const size_t guardSz = pageSz * 4;
		uint8_t* poolWithGuard = (uint8_t*)::mmap(nullptr, poolMapSz + guardSz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		uint8_t* nextPool = (uint8_t*)::mmap(nullptr, poolMapSz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		CHECK(poolWithGuard != MAP_FAILED && nextPool != MAP_FAILED);
		CHECK(::mprotect(poolWithGuard + poolMapSz, guardSz, PROT_NONE) == 0);
		dyld::gLibSystemHelpers = nullptr;
		dyld::sProcInfo.libSystemInitialized = false;
		gChunks.push_back(poolWithGuard);
		gChunkOrder.push_back(gChunks.size() - 1);
		gChunks.push_back(nextPool);
		gChunkOrder.push_back(gChunks.size() - 1);
		// Force allocation into poolWithGuard right before pool->end.
		void* pad = dyld_test_malloc(120 * 1024);
		CHECK(pad != nullptr);
		uint8_t* nearEnd = (uint8_t*)dyld_test_malloc(64 * 1024);
		CHECK(nearEnd != nullptr);
		for (size_t i = 0; i < 64 * 1024; ++i)
			nearEnd[i] = (uint8_t)(i & 0xFF);
		uint8_t* relocated = (uint8_t*)dyld_test_realloc(nearEnd, 128 * 1024);
		CHECK(relocated != nullptr);
		CHECK(memcmp(relocated, nearEnd, 64 * 1024) == 0);
		::munmap(poolWithGuard, poolMapSz + guardSz);
		::munmap(nextPool, poolMapSz);
	}

	::free(slabBase);
	if (gFailures == 0)
		printf("PASS dyld-free-pool-lookup (DYLD_MAX_TRACKED_POOLS=%d, pools=%zu)\n", DYLD_MAX_TRACKED_POOLS, kNumPools);
	else
		printf("FAIL dyld-free-pool-lookup (failures=%d, DYLD_MAX_TRACKED_POOLS=%d)\n", gFailures, DYLD_MAX_TRACKED_POOLS);
	return gFailures ? 1 : 0;
}
