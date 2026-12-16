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
	int (*vm_alloc)(int task, vm_address_t* addr, vm_size_t size, int flags);
	void* (*mmap)(void* addr, size_t len, int prot, int flags, int fd, off_t offset);
};

struct FakeProcessInfo {
	bool libSystemInitialized;
};

static std::vector<void*> gFreedPtrs;
static void fake_libsystem_free(void* p) { gFreedPtrs.push_back(p); }
static void* fake_libsystem_malloc(size_t sz) { return ::malloc(sz); }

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
	static FakeLibSystemHelpers sHelpers = { 12, fake_libsystem_malloc, fake_libsystem_free, nullptr, nullptr };
	static FakeLibSystemHelpers* gLibSystemHelpers = nullptr;
	static FakeProcessInfo sProcInfo = { false };
	static FakeProcessInfo* gProcessInfo = &sProcInfo;
	static void log(const char*, ...) {}
	__attribute__((noreturn)) static void halt(const char* msg) { printf("HALT: %s\n", msg); abort(); }
}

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

	// Pre-libSystem phase: fill initialPool, then force kNumPools dynamic pool allocations.
	void* initPtr = dyld_test_malloc(32);
	CHECK(initPtr != nullptr);
	void* fillPtr = dyld_test_malloc(DYLD_POOL_CHUNK_SIZE - 64);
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

	::free(slabBase);
	if (gFailures == 0)
		printf("PASS dyld-free-pool-lookup (DYLD_MAX_TRACKED_POOLS=%d, pools=%zu)\n", DYLD_MAX_TRACKED_POOLS, kNumPools);
	else
		printf("FAIL dyld-free-pool-lookup (failures=%d, DYLD_MAX_TRACKED_POOLS=%d)\n", gFailures, DYLD_MAX_TRACKED_POOLS);
	return gFailures ? 1 : 0;
}
