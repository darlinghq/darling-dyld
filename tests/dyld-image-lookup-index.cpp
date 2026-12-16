/*
 * Host test (runs anywhere): verifies ImagePathIndex correctness and O(1) scaling
 * against linear sAllImages loadPhase5check semantics across duplicates, @rpath/,
 * mustBeDylib, late setMatchInstallPath/setPath, heavy tombstone churn, and clear().
 *
 * c++ -O2 -std=c++17 -Wall -Wextra -Werror tests/dyld-image-lookup-index.cpp -o /tmp/t && /tmp/t
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <vector>
#include <string>

#include "../src/ImagePathIndex.h"

static int gFailures;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); ++gFailures; } } while (0)

struct FakeImage {
	std::string pathStr;
	std::string installStr;
	bool hasPath = false;
	bool hasInstall = false;
	uint32_t pathHash = 0;
	bool isDylibFlag = true;
	bool matchInstallFlag = false;

	const char* getPath() const { return hasPath ? pathStr.c_str() : nullptr; }
	uint32_t getPathHash() const { return pathHash; }
	const char* getInstallPath() const { return hasInstall ? installStr.c_str() : nullptr; }
	bool isDylib() const { return isDylibFlag; }
	bool matchInstallPath() const { return matchInstallFlag; }
};

struct FakeLoadContext {
	bool matchByInstallName = false;
	bool mustBeDylib = true;
};

static uint32_t imageHash(const char* s)
{
	uint32_t h = 0;
	for (const char* p = s; *p != '\0'; ++p)
		h = h * 5 + *p;
	return h;
}

static double elapsed_ms(struct timespec a, struct timespec b)
{
	return (b.tv_sec - a.tv_sec) * 1000.0 + (b.tv_nsec - a.tv_nsec) / 1e6;
}

struct ImageTable {
	std::vector<FakeImage*> all;
	std::vector<uint64_t> orders;
	ImagePathIndex<FakeImage> byPath;
	ImagePathIndex<FakeImage> byInstall;
	uint64_t nextOrder = 0;

	void add(FakeImage* img)
	{
		uint64_t ord = ++nextOrder;
		if (img->hasPath)
			img->pathHash = imageHash(img->pathStr.c_str());
		all.push_back(img);
		orders.push_back(ord);
		if (img->getPath() != nullptr)
			byPath.insert(img->getPathHash(), ord, img);
		if (const char* ip = img->getInstallPath())
			byInstall.insert(imageHash(ip), ord, img);
	}

	void setLatePath(FakeImage* img, const char* path)
	{
		img->pathStr = path;
		img->hasPath = true;
		img->pathHash = imageHash(path);
		for (size_t i = 0; i < all.size(); ++i) {
			if (all[i] == img) {
				byPath.insert(img->getPathHash(), orders[i], img);
				break;
			}
		}
	}

	void remove(FakeImage* img)
	{
		for (size_t i = 0; i < all.size(); ++i) {
			if (all[i] == img) {
				all.erase(all.begin() + i);
				orders.erase(orders.begin() + i);
				break;
			}
		}
		byPath.remove(img->getPath() != nullptr ? img->getPathHash() : 0, img);
		const char* ip = img->getInstallPath();
		byInstall.remove(ip != nullptr ? imageHash(ip) : 0, img);
	}

	void clear()
	{
		all.clear();
		orders.clear();
		byPath.clear();
		byInstall.clear();
		nextOrder = 0;
	}

	FakeImage* linearCheck(const char* path, const char* orgPath, const FakeLoadContext& ctx) const
	{
		const uint32_t hash = imageHash(path);
		for (FakeImage* anImage : all) {
			if (anImage->getPathHash() == hash && anImage->getPath() != nullptr) {
				if (strcmp(path, anImage->getPath()) == 0) {
					if (!ctx.mustBeDylib || anImage->isDylib())
						return anImage;
				}
			}
			if (ctx.matchByInstallName || anImage->matchInstallPath()) {
				const char* installPath = anImage->getInstallPath();
				if (installPath != nullptr && strcmp(path, installPath) == 0) {
					if (!ctx.mustBeDylib || anImage->isDylib())
						return anImage;
				}
			}
			if (orgPath != nullptr && orgPath[0] == '@' && strncmp(orgPath, "@rpath/", 7) == 0) {
				const char* installPath = anImage->getInstallPath();
				if (installPath != nullptr && (!ctx.mustBeDylib || anImage->isDylib())) {
					if (strcmp(orgPath, installPath) == 0)
						return anImage;
				}
			}
		}
		return nullptr;
	}

	FakeImage* indexedCheck(const char* path, const char* orgPath, const FakeLoadContext& ctx) const
	{
		const uint32_t hash = imageHash(path);
		const bool orgIsRPath = (orgPath != nullptr) && (orgPath[0] == '@') && (strncmp(orgPath, "@rpath/", 7) == 0);
		uint64_t bestOrder = UINT64_MAX;
		FakeImage* bestImage = nullptr;

		byPath.findEarliest(hash, bestOrder, bestImage, [&](FakeImage* img) {
			const char* p = img->getPath();
			return p != nullptr && strcmp(path, p) == 0 && (!ctx.mustBeDylib || img->isDylib());
		});
		byInstall.findEarliest(hash, bestOrder, bestImage, [&](FakeImage* img) {
			if (!ctx.matchByInstallName && !img->matchInstallPath())
				return false;
			const char* ip = img->getInstallPath();
			return ip != nullptr && strcmp(path, ip) == 0 && (!ctx.mustBeDylib || img->isDylib());
		});
		if (orgIsRPath) {
			const uint32_t orgHash = imageHash(orgPath);
			byInstall.findEarliest(orgHash, bestOrder, bestImage, [&](FakeImage* img) {
				if (ctx.mustBeDylib && !img->isDylib())
					return false;
				const char* ip = img->getInstallPath();
				return ip != nullptr && strcmp(orgPath, ip) == 0;
			});
		}
		return bestImage;
	}
};

static uint32_t rngNext(uint32_t& state)
{
	state = state * 1664525u + 1013904223u;
	return state;
}

int main()
{
	ImageTable tbl;
	std::vector<FakeImage> pool(2500);

	/* 1. Differential & tie-breaking across all 3 clauses, bundles, NULL paths, late flags */
	pool[0] = { "/app/Bundle.bundle", "/r/Bundle", true, true, 0, false, false };
	pool[1] = { "/app/DylibA.dylib", "@rpath/Shared.framework/Shared", true, true, 0, true, false };
	pool[2] = { "/app/DylibB.dylib", "@rpath/Shared.framework/Shared", true, true, 0, true, true };
	pool[3] = { "/app/MatchEarlierByInstall.dylib", "/app/Overlap.dylib", true, true, 0, true, true };
	pool[4] = { "/app/Overlap.dylib", "/other/Install.dylib", true, true, 0, true, false };
	pool[5] = { "", "/app/MemMod.dylib", false, true, 0, true, false };
	for (int i = 0; i <= 5; ++i)
		tbl.add(&pool[i]);

	FakeLoadContext cDylib{ false, true }, cAny{ false, false }, cMatch{ true, true };
	CHECK(tbl.indexedCheck("/app/Bundle.bundle", "/app/Bundle.bundle", cDylib) == nullptr);
	CHECK(tbl.indexedCheck("/app/Bundle.bundle", "/app/Bundle.bundle", cAny) == &pool[0]);
	CHECK(tbl.indexedCheck("/other/Path.dylib", "@rpath/Shared.framework/Shared", cDylib) == &pool[1]);
	CHECK(tbl.indexedCheck("/app/Overlap.dylib", "/app/Overlap.dylib", cDylib) == &pool[3]);
	CHECK(tbl.indexedCheck("/other/Path.dylib", "@executable_path/Foo", cMatch) == nullptr);

	/* Toggle matchInstallPath dynamically, set late path, test update/absent remove/NULL */
	pool[1].matchInstallFlag = true;
	CHECK(tbl.indexedCheck("@rpath/Shared.framework/Shared", "none", cDylib) == &pool[1]);
	tbl.setLatePath(&pool[5], "/app/MemModLate.dylib");
	CHECK(tbl.indexedCheck("/app/MemModLate.dylib", "/app/MemModLate.dylib", cDylib) == &pool[5]);

	/* Hash-update and absent/nullptr edge cases on ImagePathIndex directly */
	CHECK(!tbl.byPath.insert(0, 999, nullptr));
	{
		FakeImage absent = { "/absent/NotInTable.dylib", "", true, false, 0, true, false };
		CHECK(!tbl.byPath.remove(imageHash("/absent/NotInTable.dylib"), &absent));
		uint32_t hOld = pool[5].pathHash;
		pool[5].pathStr = "/app/MemModUpdated.dylib";
		pool[5].pathHash = imageHash(pool[5].pathStr.c_str());
		CHECK(tbl.byPath.update(hOld, pool[5].pathHash, tbl.orders[5], &pool[5]));
		CHECK(tbl.indexedCheck("/app/MemModLate.dylib", nullptr, cDylib) == nullptr);
		CHECK(tbl.indexedCheck("/app/MemModUpdated.dylib", nullptr, cDylib) == &pool[5]);
	}

	/* Same-hash collision pairs under ImageLoader::hash */
	const char* c1 = "/app/Af.dylib";
	const char* c2 = "/app/Ba.dylib";
	const char* c3 = "/app/C\\.dylib";
	CHECK(imageHash(c1) == imageHash(c2) && imageHash(c2) == imageHash(c3));

	/* 2. Remove, tombstone compaction (capacity invariant), collision retention, and clear */
	tbl.remove(&pool[1]);
	CHECK(tbl.indexedCheck("/other/Path.dylib", "@rpath/Shared.framework/Shared", cDylib) == &pool[2]);
	tbl.clear();
	CHECK(tbl.indexedCheck("/app/Overlap.dylib", "/app/Overlap.dylib", cDylib) == nullptr);
	CHECK(tbl.byPath.size() == 0 && tbl.byInstall.size() == 0);

	/* Explicit tombstone compaction check: 950 inserts -> cap 2048; remove 900 -> count 50, tombs 900;
	   then 800 churn pairs cross (count+tombs+1)*2 >= 2048 while (count+1)*2 < 2048,
	   forcing in-place rehash compaction (tombstones() resets to 0 while capacity stays 2048). */
	for (int i = 0; i < 950; ++i) {
		pool[i] = FakeImage{ "/comp/Img" + std::to_string(i) + ".dylib", "", true, false, 0, true, false };
		tbl.add(&pool[i]);
	}
	/* Insert 3 colliding-hash images at slots 950..952 (count=953 < 1024 -> cap=2048) */
	pool[950] = FakeImage{ c1, "", true, false, 0, true, false };
	pool[951] = FakeImage{ c2, "", true, false, 0, true, false };
	pool[952] = FakeImage{ c3, "", true, false, 0, true, false };
	tbl.add(&pool[950]); tbl.add(&pool[951]); tbl.add(&pool[952]);
	CHECK(tbl.byPath.capacity() == 2048);
	for (int i = 0; i < 900; ++i)
		tbl.remove(&pool[i]);
	tbl.remove(&pool[950]);
	tbl.remove(&pool[951]);
	CHECK(tbl.byPath.size() == 51 && tbl.byPath.tombstones() == 902);
	int compacted = 0;
	for (int step = 0; step < 800; ++step) {
		int slot = 1000 + step;
		pool[slot] = FakeImage{ "/comp/Churn" + std::to_string(step) + ".dylib", "", true, false, 0, true, false };
		tbl.add(&pool[slot]);
		if (tbl.byPath.tombstones() == 0)
			compacted++;
		tbl.remove(&pool[slot]);
	}
	CHECK(compacted > 0);
	CHECK(tbl.byPath.capacity() == 2048);
	CHECK(tbl.indexedCheck(c1, nullptr, cDylib) == nullptr);
	CHECK(tbl.indexedCheck(c2, nullptr, cDylib) == nullptr);
	CHECK(tbl.indexedCheck(c3, nullptr, cDylib) == &pool[952]);
	tbl.clear();

	/* 3. Randomized differential test over 1,200 images and heavy churn */
	uint32_t rng = 0x12345678u;
	std::vector<std::string> candidatePaths;
	for (int i = 0; i < 60; ++i)
		candidatePaths.push_back("/System/Library/Frameworks/F" + std::to_string(i) + ".framework/F" + std::to_string(i));
	for (int i = 0; i < 30; ++i)
		candidatePaths.push_back("@rpath/Lib" + std::to_string(i) + ".framework/Lib" + std::to_string(i));
	candidatePaths.push_back("/missing/Probe.dylib");

	for (int i = 0; i < 1200; ++i) {
		pool[i] = FakeImage{};
		pool[i].pathStr = "/Xcode/PlugIns/P" + std::to_string(i % 400) + ".framework/P" + std::to_string(i);
		if ((i % 7) == 0)
			pool[i].pathStr = candidatePaths[rngNext(rng) % 60];
		pool[i].hasPath = ((i % 29) != 0);
		if ((i % 3) == 0) {
			pool[i].hasInstall = true;
			pool[i].installStr = candidatePaths[60 + (rngNext(rng) % 30)];
		} else if ((i % 5) == 0) {
			pool[i].hasInstall = true;
			pool[i].installStr = candidatePaths[rngNext(rng) % 60];
		}
		pool[i].isDylibFlag = ((i % 11) != 0);
		pool[i].matchInstallFlag = ((i % 13) == 0);
		tbl.add(&pool[i]);
	}

	/* Churn: remove and re-insert 800 times to exercise tombstone compaction */
	for (int step = 0; step < 800; ++step) {
		int idx = (int)(rngNext(rng) % 1200);
		tbl.remove(&pool[idx]);
		if (step & 1) {
			pool[idx].isDylibFlag = !pool[idx].isDylibFlag;
			pool[idx].matchInstallFlag = !pool[idx].matchInstallFlag;
			tbl.add(&pool[idx]);
		}
		if ((step % 50) == 0) {
			for (int q = 0; q < 10; ++q) {
				const char* p = candidatePaths[rngNext(rng) % candidatePaths.size()].c_str();
				const char* org = candidatePaths[rngNext(rng) % candidatePaths.size()].c_str();
				FakeLoadContext ctx{ (rngNext(rng) & 1) != 0, (rngNext(rng) & 2) != 0 };
				FakeImage* ref = tbl.linearCheck(p, org, ctx);
				FakeImage* got = tbl.indexedCheck(p, org, ctx);
				CHECK(ref == got);
			}
		}
	}

	/* Exhaustive differential check across all candidate probes */
	for (int c = 0; c < 4; ++c) {
		FakeLoadContext ctx{ (c & 1) != 0, (c & 2) != 0 };
		for (const auto& p : candidatePaths) {
			for (size_t j = 0; j < candidatePaths.size(); j += 7) {
				FakeImage* ref = tbl.linearCheck(p.c_str(), candidatePaths[j].c_str(), ctx);
				FakeImage* got = tbl.indexedCheck(p.c_str(), candidatePaths[j].c_str(), ctx);
				CHECK(ref == got);
			}
		}
	}

	/* 4. Microbenchmark: 1,200 loaded images, 20,000 probes (mostly misses + @rpath hits) */
	tbl.clear();
	for (int i = 0; i < 1200; ++i) {
		pool[i].pathStr = "/Applications/Xcode.app/Contents/PlugIns/Plugin" + std::to_string(i) + ".framework/Plugin" + std::to_string(i);
		pool[i].installStr = "@rpath/Plugin" + std::to_string(i) + ".framework/Plugin" + std::to_string(i);
		pool[i].hasPath = true;
		pool[i].hasInstall = true;
		pool[i].isDylibFlag = true;
		pool[i].matchInstallFlag = false;
		tbl.add(&pool[i]);
	}
	std::vector<std::string> queries(200);
	for (int i = 0; i < 200; ++i) {
		if ((i % 10) == 0)
			queries[i] = pool[i * 5].pathStr;
		else
			queries[i] = "/Volumes/SystemRoot/usr/lib/probe_missing_" + std::to_string(i) + ".dylib";
	}

	volatile uintptr_t sink = 0;
	struct timespec t0, t1, t2;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (int iter = 0; iter < 20000; ++iter) {
		const char* q = queries[iter % 200].c_str();
		sink ^= (uintptr_t)tbl.linearCheck(q, "@rpath/Missing.framework/Missing", cDylib);
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	for (int iter = 0; iter < 20000; ++iter) {
		const char* q = queries[iter % 200].c_str();
		sink ^= (uintptr_t)tbl.indexedCheck(q, "@rpath/Missing.framework/Missing", cDylib);
	}
	clock_gettime(CLOCK_MONOTONIC, &t2);
	(void)sink;

	printf("dyld-image-lookup-bench linear-20k=%.3f ms indexed-20k=%.3f ms speedup=%.2fx failures=%d\n",
	    elapsed_ms(t0, t1), elapsed_ms(t1, t2), elapsed_ms(t0, t1) / (elapsed_ms(t1, t2) + 1e-9), gFailures);
	printf(gFailures ? "FAIL\n" : "PASS\n");
	return gFailures ? 1 : 0;
}
