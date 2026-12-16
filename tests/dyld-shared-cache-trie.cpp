/*
 * Regression test for dyld3::findInSharedCacheImage and DyldSharedCache::hasImagePath:
 * verifies trie hit, alias resolution, immediate false return on valid trie miss
 * (without scanning the legacy dyld_cache_image_info array), fallback for legacy
 * mappingOffset < 0x118, mappingCount == 0 guard, mappings[0].fileOffset != 0
 * handling, and >64-bit overflow ULEB128 rejection.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../dyld3/SharedCacheRuntime.h"
#include "../dyld3/shared-cache/DyldSharedCache.h"

namespace dyld {
	void log(const char*, ...) {}
	void logToConsole(const char*, ...) {}
}

static int gFailures;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); ++gFailures; } } while (0)

/*
 * Builds a minimal Mach-O export trie with at most 2 literal string keys pointing
 * directly to terminal leaf nodes:
 *   root: [terminal_size=0, edge_count=N, key1\0, off1, key2\0, off2]
 *   leaf: [terminal_size=uleb_len, value_uleb, child_count=0]
 */
static size_t buildSimpleTrie(uint8_t* dst, const char* k1, const uint8_t* v1, size_t v1len,
                              const char* k2, const uint8_t* v2, size_t v2len)
{
	size_t n1 = strlen(k1) + 1;
	size_t n2 = k2 ? (strlen(k2) + 1) : 0;
	uint8_t count = k2 ? 2 : 1;

	size_t rootSize = 2 + (n1 + 1) + (k2 ? (n2 + 1) : 0);
	size_t leaf1Off = rootSize;

	uint8_t* p = dst;
	*p++ = 0; /* root terminal size */
	*p++ = count;
	memcpy(p, k1, n1); p += n1;
	*p++ = (uint8_t)leaf1Off;
	if (k2) {
		size_t leaf2Off = leaf1Off + (1 + v1len + 1);
		memcpy(p, k2, n2); p += n2;
		*p++ = (uint8_t)leaf2Off;
	}

	*p++ = (uint8_t)v1len;
	memcpy(p, v1, v1len); p += v1len;
	*p++ = 0; /* child count */

	if (k2) {
		*p++ = (uint8_t)v2len;
		memcpy(p, v2, v2len); p += v2len;
		*p++ = 0;
	}
	return (size_t)(p - dst);
}

static void initCacheLayout(uint8_t* buf, size_t bufSize, uint64_t baseAddr, uint32_t mappingOff)
{
	const uint32_t imagesOff = 0x300;
	const uint32_t str0Off = 0x500;
	const uint32_t str1Off = 0x580;

	memset(buf, 0, bufSize);
	dyld_cache_header* hdr = (dyld_cache_header*)buf;
	memcpy(hdr->magic, "dyld_v1  arm64e", 15);
	hdr->mappingOffset = mappingOff;
	hdr->mappingCount = 1;
	hdr->imagesOffset = imagesOff;
	hdr->imagesCount = 2;
	hdr->formatVersion = 0; /* exercises non-ImageArray branch in findInSharedCacheImage */

	dyld_cache_mapping_info* map = (dyld_cache_mapping_info*)(buf + mappingOff);
	map[0].address = baseAddr;
	map[0].size = bufSize;
	map[0].fileOffset = 0;

	strcpy((char*)(buf + str0Off), "/usr/lib/libFoo.dylib");
	strcpy((char*)(buf + str1Off), "/System/Library/Frameworks/Bar.framework/Versions/A/Bar");

	dyld_cache_image_info* imgs = (dyld_cache_image_info*)(buf + imagesOff);
	imgs[0].address = baseAddr + 0x1000;
	imgs[0].pathFileOffset = str0Off;
	imgs[1].address = baseAddr + 0x2000;
	imgs[1].pathFileOffset = str1Off;
}

int main()
{
	alignas(16) static uint8_t buf[0x4000];
	alignas(16) static uint8_t legBuf[0x4000];

	const uint64_t baseAddr = 0x180000000ULL;
	const uint32_t trieOff = 0x800;

	initCacheLayout(buf, sizeof(buf), baseAddr, 0x228);
	dyld_cache_header* hdr = (dyld_cache_header*)buf;
	dyld_cache_mapping_info* map = (dyld_cache_mapping_info*)(buf + 0x228);

	/* Trie indexes canonical /usr/lib/libFoo.dylib -> 0 and alias Bar.framework/Bar -> 1,
	   deliberately omitting Bar.framework/Versions/A/Bar so a miss is observable if it
	   ever fell through to the linear imagesOffset array. */
	const uint8_t v0[] = { 0 };
	const uint8_t v1[] = { 1 };
	size_t trieSize = buildSimpleTrie(buf + trieOff,
	    "/usr/lib/libFoo.dylib", v0, sizeof(v0),
	    "/System/Library/Frameworks/Bar.framework/Bar", v1, sizeof(v1));
	hdr->dylibsTrieAddr = baseAddr + trieOff;
	hdr->dylibsTrieSize = trieSize;

	const intptr_t slide = (intptr_t)((uintptr_t)buf - baseAddr);
	dyld3::SharedCacheLoadInfo info{};
	info.loadAddress = (const DyldSharedCache*)buf;
	info.slide = slide;

	dyld3::SharedCacheFindDylibResults res{};
	/* 1. Canonical hit via trie */
	CHECK(dyld3::findInSharedCacheImage(info, "/usr/lib/libFoo.dylib", &res));
	CHECK((uintptr_t)res.mhInCache == (uintptr_t)(buf + 0x1000));
	CHECK(strcmp(res.pathInCache, "/usr/lib/libFoo.dylib") == 0);

	/* 2. Alias hit resolves canonical pathFileOffset */
	memset(&res, 0, sizeof(res));
	CHECK(dyld3::findInSharedCacheImage(info, "/System/Library/Frameworks/Bar.framework/Bar", &res));
	CHECK((uintptr_t)res.mhInCache == (uintptr_t)(buf + 0x2000));
	CHECK(strcmp(res.pathInCache, "/System/Library/Frameworks/Bar.framework/Versions/A/Bar") == 0);

	/* 3. Trie miss must return false immediately without scanning imgs[1] */
	CHECK(!dyld3::findInSharedCacheImage(info, "/System/Library/Frameworks/Bar.framework/Versions/A/Bar", &res));
	CHECK(!dyld3::findInSharedCacheImage(info, "/missing/libBaz.dylib", &res));

	/* 4. Isolated legacy cache (mappingOffset < 0x118): trie disabled -> linear scan finds imgs[1] */
	initCacheLayout(legBuf, sizeof(legBuf), baseAddr, 0x100);
	dyld3::SharedCacheLoadInfo legInfo{};
	legInfo.loadAddress = (const DyldSharedCache*)legBuf;
	legInfo.slide = (intptr_t)((uintptr_t)legBuf - baseAddr);
	uint32_t outIdx = 99;
	CHECK(legInfo.loadAddress->hasImagePath("/System/Library/Frameworks/Bar.framework/Versions/A/Bar", outIdx) && outIdx == 1);
	CHECK(dyld3::findInSharedCacheImage(legInfo, "/System/Library/Frameworks/Bar.framework/Versions/A/Bar", &res));

	/* 5. mappingCount == 0 guard: never read mappings[0] */
	hdr->mappingCount = 0;
	CHECK(!info.loadAddress->hasImagePath("/usr/lib/libFoo.dylib", outIdx));
	CHECK(dyld3::findInSharedCacheImage(info, "/usr/lib/libFoo.dylib", &res));
	hdr->mappingCount = 1;

	/* 6. mappings[0].fileOffset != 0 fallback (dylibsTrieAddr still intact on buf) */
	map[0].fileOffset = 0x1000;
	CHECK(!info.loadAddress->hasImagePath("/usr/lib/libFoo.dylib", outIdx));
	CHECK(dyld3::findInSharedCacheImage(info, "/System/Library/Frameworks/Bar.framework/Versions/A/Bar", &res));
	map[0].fileOffset = 0;

	/* 7. Overlong >64-bit ULEB128 (11 continuation bytes) sets diag error in read_uleb128 */
	const uint8_t badUleb[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 };
	hdr->dylibsTrieSize = buildSimpleTrie(buf + trieOff, "/bad/uleb", badUleb, sizeof(badUleb), nullptr, nullptr, 0);
	outIdx = 77;
	CHECK(!info.loadAddress->hasImagePath("/bad/uleb", outIdx));
	CHECK(outIdx == 77);

	/* 8. Valid ULEB128 > UINT32_MAX (2^32) must not wrap to image 0 */
	const uint8_t u32Overflow[] = { 0x80, 0x80, 0x80, 0x80, 0x10 };
	hdr->dylibsTrieSize = buildSimpleTrie(buf + trieOff, "/big/idx", u32Overflow, sizeof(u32Overflow), nullptr, nullptr, 0);
	outIdx = 88;
	CHECK(!info.loadAddress->hasImagePath("/big/idx", outIdx));
	CHECK(outIdx == 88);

	printf(gFailures ? "FAIL (%d failures)\n" : "PASS\n", gFailures);
	return gFailures ? 1 : 0;
}
