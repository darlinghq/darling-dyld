/*
 * Host unit tests for dyld's FlatExportIndex (src/FlatExportIndex.h).
 * Covers trie indexing, unique vs multi-image collisions, synthetic 48-bit tag
 * collisions, rehash growth, reset/fallback transitions, and malformed tries.
 */
#include "../src/FlatExportIndex.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <map>
#include <random>
#include <string>
#include <vector>
#ifdef DYLD_FLAT_LOOKUP_WIRING
#include <functional>
#include <memory>
#include <utility>
#endif

namespace {

static void appendUleb(std::vector<uint8_t>& out, uint64_t val)
{
	do {
		uint8_t byte = static_cast<uint8_t>(val & 0x7fu);
		val >>= 7;
		if (val != 0)
			byte |= 0x80u;
		out.push_back(byte);
	} while (val != 0);
}

struct TrieNode {
	bool terminal = false;
	std::vector<std::pair<std::string, size_t>> children;
};

static std::vector<uint8_t> buildTrie(const std::vector<std::string>& symbols)
{
	std::vector<TrieNode> nodes(1);
	for (const std::string& sym : symbols) {
		size_t cur = 0;
		size_t pos = 0;
		while (pos < sym.size()) {
			bool matched = false;
			for (auto& edge : nodes[cur].children) {
				if (edge.first[0] == sym[pos]) {
					size_t k = 0;
					while (k < edge.first.size() && pos + k < sym.size() && edge.first[k] == sym[pos + k])
						++k;
					if (k == edge.first.size()) {
						cur = edge.second;
						pos += k;
						matched = true;
						break;
					}
					// Split edge at k.
					size_t mid = nodes.size();
					nodes.push_back(TrieNode{});
					nodes[mid].children.push_back({ edge.first.substr(k), edge.second });
					edge.first.resize(k);
					edge.second = mid;
					cur = mid;
					pos += k;
					matched = true;
					break;
				}
			}
			if (!matched) {
				size_t child = nodes.size();
				nodes.push_back(TrieNode{});
				nodes[cur].children.push_back({ sym.substr(pos), child });
				cur = child;
				pos = sym.size();
			}
		}
		nodes[cur].terminal = true;
	}

	// Fixed-point serialize offsets so ULEB128 child offsets converge.
	std::vector<uint64_t> offsets(nodes.size(), 0);
	std::vector<uint8_t> buf;
	for (int iter = 0; iter < 8; ++iter) {
		std::vector<uint64_t> nextOffsets(nodes.size(), 0);
		buf.clear();
		for (size_t i = 0; i < nodes.size(); ++i) {
			nextOffsets[i] = buf.size();
			if (nodes[i].terminal) {
				buf.push_back(2); // terminalSize = 2 bytes (flags=0, addr=0)
				buf.push_back(0);
				buf.push_back(0);
			} else {
				buf.push_back(0);
			}
			assert(nodes[i].children.size() <= 255);
			buf.push_back(static_cast<uint8_t>(nodes[i].children.size()));
			for (const auto& edge : nodes[i].children) {
				for (char c : edge.first)
					buf.push_back(static_cast<uint8_t>(c));
				buf.push_back(0);
				appendUleb(buf, offsets[edge.second]);
			}
		}
		if (nextOffsets == offsets)
			break;
		offsets = nextOffsets;
	}
	return buf;
}

static void testEmptyAndBasic()
{
	FlatExportIndex idx;
	uint16_t out = 0x1234;
	assert(idx.lookup("_missing", out) == FlatExportIndex::LookupResult::NotFound);
	assert(idx.lookup(nullptr, out) == FlatExportIndex::LookupResult::Fallback);

	// Empty trie [nullptr, nullptr) is valid and adds nothing.
	assert(idx.indexTrie(nullptr, nullptr, 0));
	assert(idx.size() == 0);
	assert(idx.lookup("_missing", out) == FlatExportIndex::LookupResult::NotFound);

	std::vector<uint8_t> t0 = buildTrie({ "_alpha", "_beta", "_gamma", "_$s11SwiftUICore4ViewP" });
	std::vector<uint8_t> t1 = buildTrie({ "_delta", "_beta", "_epsilon" });

	assert(idx.indexTrie(t0.data(), t0.data() + t0.size(), 3));
	assert(idx.indexTrie(t1.data(), t1.data() + t1.size(), 7));

	assert(idx.lookup("_alpha", out) == FlatExportIndex::LookupResult::Unique && out == 3);
	assert(idx.lookup("_gamma", out) == FlatExportIndex::LookupResult::Unique && out == 3);
	assert(idx.lookup("_$s11SwiftUICore4ViewP", out) == FlatExportIndex::LookupResult::Unique && out == 3);
	assert(idx.lookup("_delta", out) == FlatExportIndex::LookupResult::Unique && out == 7);
	assert(idx.lookup("_epsilon", out) == FlatExportIndex::LookupResult::Unique && out == 7);
	assert(idx.lookup("_beta", out) == FlatExportIndex::LookupResult::Multi);
	assert(idx.lookup("_absent", out) == FlatExportIndex::LookupResult::NotFound);

	// Re-indexing the same symbol from the same image keeps Unique.
	assert(idx.indexTrie(t0.data(), t0.data() + t0.size(), 3));
	assert(idx.lookup("_alpha", out) == FlatExportIndex::LookupResult::Unique && out == 3);
}

static void testLargeRehashAndHighImageIndex()
{
	FlatExportIndex idx;
	std::vector<std::string> symsA;
	std::vector<std::string> symsB;
	for (int i = 0; i < 3000; ++i) {
		char buf[64];
		snprintf(buf, sizeof(buf), "_$s11SwiftUICore%d_symbol_%04d", i % 17, i);
		symsA.emplace_back(buf);
	}
	for (int i = 2900; i < 5000; ++i) {
		char buf[64];
		snprintf(buf, sizeof(buf), "_$s11SwiftUICore%d_symbol_%04d", i % 17, i);
		symsB.emplace_back(buf);
	}
	std::vector<uint8_t> tA = buildTrie(symsA);
	std::vector<uint8_t> tB = buildTrie(symsB);

	assert(idx.indexTrie(tA.data(), tA.data() + tA.size(), 12));
	assert(idx.indexTrie(tB.data(), tB.data() + tB.size(), 420));
	assert(idx.capacity() >= 8192);
	assert(idx.size() == 5000);

	uint16_t out = 0;
	for (int i = 0; i < 5000; ++i) {
		char buf[64];
		snprintf(buf, sizeof(buf), "_$s11SwiftUICore%d_symbol_%04d", i % 17, i);
		auto r = idx.lookup(buf, out);
		if (i < 2900) {
			assert(r == FlatExportIndex::LookupResult::Unique && out == 12);
		} else if (i < 3000) {
			assert(r == FlatExportIndex::LookupResult::Multi);
		} else {
			assert(r == FlatExportIndex::LookupResult::Unique && out == 420);
		}
	}

	// Exact max single image index stays Unique; one past promotes to Multi.
	std::vector<uint8_t> tMax = buildTrie({ "_at_65534" });
	assert(idx.indexTrie(tMax.data(), tMax.data() + tMax.size(), FlatExportIndex::kMaxSingleIndex));
	assert(idx.lookup("_at_65534", out) == FlatExportIndex::LookupResult::Unique && out == FlatExportIndex::kMaxSingleIndex);

	std::vector<uint8_t> tHigh = buildTrie({ "_over_65534" });
	assert(idx.indexTrie(tHigh.data(), tHigh.data() + tHigh.size(), FlatExportIndex::kMaxSingleIndex + 1));
	assert(idx.lookup("_over_65534", out) == FlatExportIndex::LookupResult::Multi);

	// Synthetic 48-bit tag collision between two images promotes to Multi.
	const uint64_t tag = FlatExportIndex::tagForName("_synthetic_collide");
	assert(idx.insertTag(tag, 5));
	assert(idx.lookup("_synthetic_collide", out) == FlatExportIndex::LookupResult::Unique && out == 5);
	assert(idx.insertTag(tag, 9));
	assert(idx.lookup("_synthetic_collide", out) == FlatExportIndex::LookupResult::Multi);

	// markFallback() releases storage immediately; reset() restores clean state.
	idx.markFallback();
	assert(idx.isFallback() && idx.size() == 0 && idx.capacity() == 0);
	assert(idx.lookup("_alpha", out) == FlatExportIndex::LookupResult::Fallback);
	idx.reset();
	assert(!idx.isFallback() && idx.size() == 0 && idx.capacity() == 0);
	assert(idx.lookup("_alpha", out) == FlatExportIndex::LookupResult::NotFound);
}

static void testRootTerminalAndMalformedTries()
{
	uint16_t out = 0;

	// Root terminal (empty string symbol "") is valid.
	{
		FlatExportIndex idx;
		const uint8_t rootTerm[] = { 1, 0x00, 0 }; // terminalSize=1, 1 byte info, 0 children
		assert(idx.indexTrie(rootTerm, rootTerm + sizeof(rootTerm), 2));
		assert(idx.lookup("", out) == FlatExportIndex::LookupResult::Unique && out == 2);
	}

	// Multi-byte ULEB128 terminalSize (>127), empty edge label "", and non-ASCII edge bytes >= 0x80.
	{
		FlatExportIndex idx;
		std::vector<uint8_t> t;
		// Offset 0: root, 2 children: "" -> offset 8, "\x80\xff" -> offset 11
		t.push_back(0);
		t.push_back(2);
		t.push_back(0);
		t.push_back(8);
		t.push_back(0x80);
		t.push_back(0xff);
		t.push_back(0);
		t.push_back(11);
		assert(t.size() == 8);
		// Offset 8: node for "" (terminalSize=1, payload=0, 0 children)
		t.push_back(1);
		t.push_back(0);
		t.push_back(0);
		assert(t.size() == 11);
		// Offset 11: node for "\x80\xff" with terminalSize=130 (>127)
		appendUleb(t, 130);
		t.insert(t.end(), 130, 0x42);
		t.push_back(0);

		assert(idx.indexTrie(t.data(), t.data() + t.size(), 19));
		assert(idx.lookup("", out) == FlatExportIndex::LookupResult::Unique && out == 19);
		const char nonAscii[] = { static_cast<char>(0x80), static_cast<char>(0xff), '\0' };
		assert(idx.lookup(nonAscii, out) == FlatExportIndex::LookupResult::Unique && out == 19);
	}

	// 1. Exact boundary: terminalSize == end - p (leaves 0 bytes for childCount) must fail.
	{
		FlatExportIndex idx;
		const uint8_t bad[] = { 2, 0, 0 };
		assert(!idx.indexTrie(bad, bad + sizeof(bad), 0));
	}

	// 1b. terminalSize > remaining bytes
	{
		FlatExportIndex idx;
		const uint8_t bad[] = { 5, 0, 0 };
		assert(!idx.indexTrie(bad, bad + sizeof(bad), 0));
	}

	// 2. unterminated edge label
	{
		FlatExportIndex idx;
		const uint8_t bad[] = { 0, 1, '_', 'a', 'b' };
		assert(!idx.indexTrie(bad, bad + sizeof(bad), 0));
	}

	// 3. truncated child offset ULEB128
	{
		FlatExportIndex idx;
		const uint8_t bad[] = { 0, 1, '_', 0, 0x80 };
		assert(!idx.indexTrie(bad, bad + sizeof(bad), 0));
	}

	// 4. ULEB128 shift overflow (>64 bits)
	{
		FlatExportIndex idx;
		const uint8_t bad[] = {
			0, 1, '_', 0,
			0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02
		};
		assert(!idx.indexTrie(bad, bad + sizeof(bad), 0));
	}

	// 5. childOffset == 0 (self-loop to root)
	{
		FlatExportIndex idx;
		const uint8_t bad[] = { 0, 1, '_', 0, 0 };
		assert(!idx.indexTrie(bad, bad + sizeof(bad), 0));
	}

	// 6. childOffset == end - start (exact OOB boundary) and > end - start
	{
		FlatExportIndex idx;
		const uint8_t exactOob[] = { 0, 1, '_', 0, 5 };
		assert(!idx.indexTrie(exactOob, exactOob + sizeof(exactOob), 0));
		const uint8_t bad[] = { 0, 1, '_', 0, 99 };
		assert(!idx.indexTrie(bad, bad + sizeof(bad), 0));
	}

	// 7. 2-node cycle (node 0 -> node 5 -> node 5)
	{
		FlatExportIndex idx;
		const uint8_t bad[] = {
			0, 1, 'a', 0, 5,   // offset 0: child 'a' -> offset 5
			0, 1, 'b', 0, 5,   // offset 5: child 'b' -> offset 5 (cycle!)
		};
		assert(!idx.indexTrie(bad, bad + sizeof(bad), 0));
	}

	// 7b. Non-cyclic diamond DAG that exceeds nodeBudget (2^10 = 1024 paths in ~100 bytes).
	{
		FlatExportIndex idx;
		std::vector<uint8_t> dag;
		const size_t layers = 10;
		// Each layer node: term=0, childCount=2, "a\0" + off, "b\0" + off (8 bytes when off < 128).
		for (size_t i = 0; i < layers; ++i) {
			uint8_t nextOff = static_cast<uint8_t>((i + 1) * 8);
			dag.push_back(0);
			dag.push_back(2);
			dag.push_back('a'); dag.push_back(0); dag.push_back(nextOff);
			dag.push_back('b'); dag.push_back(0); dag.push_back(nextOff);
		}
		dag.push_back(0); // sink leaf: term=0, 0 children
		dag.push_back(0);
		assert(dag.size() == 82);
		assert(!idx.indexTrie(dag.data(), dag.data() + dag.size(), 0));
	}

	// 8. depth > kMaxTrieDepth (chain of 520 nodes)
	{
		FlatExportIndex idx;
		std::vector<uint8_t> deep;
		const size_t n = FlatExportIndex::kMaxTrieDepth + 5;
		// Each internal node is 5 bytes when offset < 128, or more with ULEB128; compute offsets cleanly.
		std::vector<uint64_t> offs(n + 1, 0);
		for (int iter = 0; iter < 6; ++iter) {
			std::vector<uint64_t> next(n + 1, 0);
			deep.clear();
			for (size_t i = 0; i < n; ++i) {
				next[i] = deep.size();
				deep.push_back(0); // terminalSize=0
				deep.push_back(1); // 1 child
				deep.push_back('x');
				deep.push_back(0);
				appendUleb(deep, offs[i + 1]);
			}
			next[n] = deep.size();
			deep.push_back(0); // leaf terminalSize=0
			deep.push_back(0); // 0 children
			if (next == offs)
				break;
			offs = next;
		}
		assert(!idx.indexTrie(deep.data(), deep.data() + deep.size(), 0));
	}
}

static void testReserveAndBatchInsert()
{
	// reserve() boundary powers of two: 2047 fits in 4096 (load < 0.5), 2048 grows to 8192.
	{
		FlatExportIndex b;
		b.reserve(0);
		assert(b.capacity() == 0);
		b.reserve(2047);
		assert(b.capacity() == 4096);
		b.reserve(2048);
		assert(b.capacity() == 8192);
		b.markFallback();
		b.reserve(5000);
		assert(b.isFallback() && b.capacity() == 0);
	}

	// reserve() pre-sizes once so subsequent bulk indexTrie does not trigger growth.
	FlatExportIndex idx;
	idx.reserve(5000);
	assert(idx.capacity() == 16384);
	const size_t capBefore = idx.capacity();
	std::vector<std::string> names;
	names.reserve(5000);
	for (size_t i = 0; i < 5000; ++i)
		names.push_back("_res_sym_" + std::to_string(i));
	auto trie = buildTrie(names);
	assert(idx.indexTrie(trie.data(), trie.data() + trie.size(), 3));
	assert(idx.size() == 5000);
	assert(idx.capacity() == capBefore);

	for (size_t i = 0; i < 5000; ++i) {
		uint16_t img = 0;
		assert(idx.lookup(names[i].c_str(), img) == FlatExportIndex::LookupResult::Unique);
		assert(img == 3);
	}

	// Exact kBatchSize - 1, kBatchSize, and kBatchSize + 1 boundaries, plus multi-image promotion.
	for (size_t n : { FlatExportIndex::kBatchSize - 1, FlatExportIndex::kBatchSize, FlatExportIndex::kBatchSize + 1 }) {
		FlatExportIndex bi;
		std::vector<std::string> syms;
		for (size_t i = 0; i < n; ++i)
			syms.push_back("_b_" + std::to_string(n) + "_" + std::to_string(i));
		auto bt = buildTrie(syms);
		assert(bi.indexTrie(bt.data(), bt.data() + bt.size(), 4));
		assert(bi.size() == n);
		for (const auto& s : syms) {
			uint16_t img = 0;
			assert(bi.lookup(s.c_str(), img) == FlatExportIndex::LookupResult::Unique && img == 4);
		}
		// Re-indexing same trie for the same image stays Unique; another image promotes to Multi.
		assert(bi.indexTrie(bt.data(), bt.data() + bt.size(), 4));
		uint16_t img = 0;
		assert(bi.lookup(syms[0].c_str(), img) == FlatExportIndex::LookupResult::Unique && img == 4);
		assert(bi.indexTrie(bt.data(), bt.data() + bt.size(), 5));
		assert(bi.lookup(syms[0].c_str(), img) == FlatExportIndex::LookupResult::Multi);
	}

	// reserve() caps at kMaxReserveCap without entering OOM/fallback even for huge estimates.
	FlatExportIndex capped;
	capped.reserve(SIZE_MAX);
	assert(!capped.isFallback());
	assert(capped.capacity() == 0 || capped.capacity() == FlatExportIndex::kMaxReserveCap);
}

struct FakeImage {
	int id = 0;
	std::map<std::string, bool> exports; // name -> weak definition
	std::vector<uint8_t> trie;
	bool isHidden = false;
	bool hasTrie = true;
};

struct FakeImages {
	std::vector<FakeImage> list;
	size_t size() const { return list.size(); }
	bool hidden(size_t i) const { return list[i].isHidden; }
	bool exportTrie(size_t i, const uint8_t*& start, const uint8_t*& end) const
	{
		start = list[i].trie.data();
		end = start + list[i].trie.size();
		return list[i].hasTrie;
	}
};

static FakeImage makeImage(int id, const std::map<std::string, bool>& exports)
{
	FakeImage image;
	image.id = id;
	image.exports = exports;
	std::vector<std::string> names;
	for (const auto& e : exports)
		names.push_back(e.first);
	image.trie = buildTrie(names);
	return image;
}

// Enough trie bytes that the probes of one bind run cannot pay for them.
static std::vector<std::string> manyNames()
{
	std::vector<std::string> names;
	for (int i = 0; i < 20000; ++i)
		names.push_back("_big_symbol_" + std::to_string(i));
	return names;
}

// A bind phase at launch: a run of lookups with no new image indexes what probes have not paid for.
static void testLookupRunIndexesOnlyBeforeTheFirstBuild()
{
	FakeImages images;
	images.list.push_back(makeImage(0, {}));
	std::map<std::string, bool> big;
	for (const std::string& name : manyNames())
		big[name] = false;
	images.list.push_back(makeImage(1, big));

	FlatLookupCache cache;
	for (size_t i = 1; i < FlatLookupCache::kBindRun; ++i)
		assert(cache.candidates("_absent", images, 0).indexed == 0);
	images.list.push_back(makeImage(2, {})); // a new image starts the run over
	for (size_t i = 1; i < FlatLookupCache::kBindRun; ++i)
		assert(cache.candidates("_absent", images, 0).indexed == 0);
	assert(cache.candidates("_absent", images, 0).indexed == 3);

	// After an unload, only the probes pay for the rebuild.
	cache.reset();
	for (size_t i = 0; i < 2 * FlatLookupCache::kBindRun; ++i)
		assert(cache.candidates("_absent", images, 0).indexed == 0);
	size_t lookups = 0;
	while (cache.candidates("_absent", images, 0).indexed == 0)
		++lookups;
	assert(lookups < images.list[1].trie.size() / FlatLookupCache::kProbeCostBytes);
}

static void testIndexingIsPaidForByLinearWork()
{
	const size_t kImages = 400;
	FakeImages images;
	size_t trieBytes = 0;
	auto grow = [&]() {
		trieBytes = 0;
		for (size_t i = 0; i < kImages; ++i) {
			std::map<std::string, bool> exports;
			for (int s = 0; s < 30; ++s)
				exports["_image" + std::to_string(images.size()) + "_symbol" + std::to_string(s)] = false;
			images.list.push_back(makeImage(static_cast<int>(images.size()), exports));
			trieBytes += images.list.back().trie.size();
		}
	};

	FlatLookupCache cache;
	for (size_t built = 0; built < 2; ++built) {
		grow();
		const size_t perLookup = kImages * FlatLookupCache::kProbeCostBytes;
		const size_t needed = (trieBytes + perLookup - 1) / perLookup;
		assert(needed > 5 && needed < FlatLookupCache::kBindRun);
		for (size_t i = 1; i < needed; ++i)
			assert(cache.candidates("_absent", images, 0).indexed == built * kImages);
		assert(cache.candidates("_absent", images, 0).indexed == images.size());
	}

	// A trie that cannot be read leaves every image to the linear walk.
	images.list.push_back(makeImage(-2, {}));
	images.list.back().hasTrie = false;
	const FlatLookupCache::Candidates c = cache.candidates("_absent", images, 0);
	assert(c.mayExport(0) && c.mayExport(images.size() - 1));
}

#ifdef DYLD_FLAT_LOOKUP_WIRING
// Just enough of dyld2.cpp's surroundings to run its flat lookup and removeImage() code.
struct mach_header;

struct ImageLoader {
	struct Symbol { bool weak; };
	typedef void (*CoalesceNotifier)(const Symbol*, const ImageLoader*, const mach_header*);
	static constexpr unsigned kWeakDefinition = 1;
	static uint32_t hideGen;

	std::map<std::string, Symbol> exports;
	std::vector<uint8_t> trie;
	bool isHidden = false;
	bool hasTrie = true;

	static uint32_t hideExportsGeneration() { return hideGen; }
	static uint32_t hash(const char*) { return 0; }
	bool hasHiddenExports() const { return isHidden; }
	bool hasCoalescedExports() const { return true; }
	bool getExportTrie(const uint8_t*& start, const uint8_t*& end) const
	{
		start = trie.data();
		end = start + trie.size();
		return hasTrie;
	}
	const Symbol* findExportedSymbol(const char* name, bool, const ImageLoader** foundIn) const
	{
		auto it = exports.find(name);
		if (it == exports.end())
			return nullptr;
		*foundIn = this;
		return &it->second;
	}
	unsigned getExportedSymbolInfo(const Symbol* sym) const { return sym->weak ? kWeakDefinition : 0; }
	const mach_header* machHeader() const { return nullptr; }
	const char* getPath() const { return nullptr; }
	const char* getInstallPath() const { return nullptr; }
	uint32_t getPathHash() const { return 0; }
};
uint32_t ImageLoader::hideGen = 0;

struct NoPathIndex { void remove(uint32_t, ImageLoader*) {} };

static std::vector<std::unique_ptr<ImageLoader>> sOwned;
static std::vector<ImageLoader*> sAllImages;
static std::vector<uint64_t> sAllImageOrders;
static NoPathIndex sImagesByPath, sImagesByInstallPath;
static size_t sInsertedDylibCount = 0;
static FlatLookupCache sFlatLookupCache;
static std::function<void()> sAfterUnlock;

static void allImagesLock() {}
static void allImagesUnlock()
{
	if (sAfterUnlock)
		std::exchange(sAfterUnlock, nullptr)();
}

#include "extracted_prod.inc"

static ImageLoader* addImage(const std::map<std::string, bool>& exports)
{
	sOwned.push_back(std::make_unique<ImageLoader>());
	ImageLoader* image = sOwned.back().get();
	std::vector<std::string> names;
	for (const auto& e : exports) {
		image->exports[e.first] = { e.second };
		names.push_back(e.first);
	}
	image->trie = buildTrie(names);
	sAllImages.push_back(image);
	sAllImageOrders.push_back(sOwned.size());
	return image;
}

static void resetImages()
{
	sAllImages.clear();
	sAllImageOrders.clear();
	sOwned.clear();
	sInsertedDylibCount = 0;
	sFlatLookupCache.reset();
}

static const ImageLoader* flatFind(const std::string& name)
{
	const ImageLoader::Symbol* sym = nullptr;
	const ImageLoader* image = nullptr;
	return flatFindExportedSymbol(name.c_str(), &sym, &image) ? image : nullptr;
}

// Plain linear search, written independently of dyld2.cpp.
static const ImageLoader* linearFind(const std::string& name)
{
	std::vector<ImageLoader*> order(sAllImages);
	if (sInsertedDylibCount > 0) {
		order.erase(order.begin());
		order.insert(order.begin() + static_cast<long>(sInsertedDylibCount), sAllImages[0]);
	}
	const ImageLoader* firstWeak = nullptr;
	for (const ImageLoader* image : order) {
		auto it = image->exports.find(name);
		if (image->isHidden || it == image->exports.end())
			continue;
		if (!it->second.weak)
			return image;
		if (firstWeak == nullptr)
			firstWeak = image;
	}
	return firstWeak;
}

static void testRandomisedAgainstLinearSearch()
{
	std::mt19937 rng(1);
	auto below = [&rng](size_t n) { return static_cast<size_t>(rng() % n); };

	for (int trial = 0; trial < 300; ++trial) {
		resetImages();
		int nextId = 0;
		auto append = [&]() {
			std::map<std::string, bool> exports;
			for (size_t n = below(6); n > 0; --n)
				exports["_shared" + std::to_string(below(12))] = below(3) == 0;
			exports["_own" + std::to_string(nextId++)] = below(3) == 0;
			// A big trie now and then keeps a tail unindexed for a while.
			for (int n = below(8) == 0 ? 300 : 0; n > 0; --n)
				exports["_filler" + std::to_string(n)] = false;
			ImageLoader* image = addImage(exports);
			image->hasTrie = !(trial % 10 == 0 && below(40) == 0);
		};
		const size_t inserted = below(4);
		for (size_t n = inserted + 1 + below(8); n > 0; --n)
			append();
		sInsertedDylibCount = inserted;

		for (int step = 0; step < 200; ++step) {
			const size_t op = below(20);
			if (op == 0) {
				for (size_t n = 1 + below(6); n > 0; --n)
					append();
			} else if (op == 1 && sAllImages.size() > inserted + 1) {
				removeImage(sAllImages[inserted + 1 + below(sAllImages.size() - inserted - 1)]);
			} else if (op == 2) {
				ImageLoader* image = sAllImages[below(sAllImages.size())];
				image->isHidden = !image->isHidden;
				++ImageLoader::hideGen;
			}
			const std::string name = below(2) ? "_shared" + std::to_string(below(14))
											  : "_own" + std::to_string(below(static_cast<size_t>(nextId) + 1));
			assert(flatFind(name) == linearFind(name));
		}
	}
}

// Another thread's dlclose between the index answer and the walk.
static void testRemovalDuringLookup()
{
	resetImages();
	addImage({});
	ImageLoader* first = addImage({});
	ImageLoader* second = addImage({});
	ImageLoader* wanted = addImage({ { "_wanted", false } });
	addImage({});
	for (size_t i = 0; i < FlatLookupCache::kBindRun; ++i)
		assert(flatFind("_wanted") == wanted);

	// The whole list is indexed: the index names a position that the image then leaves.
	sAfterUnlock = [first] { removeImage(first); };
	assert(flatFind("_wanted") == wanted);

	for (size_t i = 0; i < FlatLookupCache::kBindRun; ++i)
		assert(flatFind("_wanted") == wanted);
	// With an unindexed tail that has the same name, a later image must not answer instead.
	std::map<std::string, bool> big = { { "_wanted", false } };
	for (const std::string& name : manyNames())
		big[name] = false;
	addImage({}); // keeps the big image past the index after the removal
	addImage(big);
	sAfterUnlock = [second] { removeImage(second); };
	assert(flatFind("_wanted") == wanted);
}
#endif

} // namespace

int main()
{
	testEmptyAndBasic();
	testLargeRehashAndHighImageIndex();
	testRootTerminalAndMalformedTries();
	testReserveAndBatchInsert();
	testLookupRunIndexesOnlyBeforeTheFirstBuild();
	testIndexingIsPaidForByLinearWork();
#ifdef DYLD_FLAT_LOOKUP_WIRING
	testRandomisedAgainstLinearSearch();
	testRemovalDuringLookup();
#endif
	printf("dyld-flat-export-index: PASS\n");
	return 0;
}
