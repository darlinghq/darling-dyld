// Host tests for extracted production trieWalk, read_uleb128, and re-export caching.
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <functional>
#include <map>
#include <string>
#include <utility>
#include <vector>

static int gFailures = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); ++gFailures; } } while (0)

struct ThrowException {};
namespace dyld {
static int logCount = 0;
inline void log(const char*, ...) { ++logCount; }
[[noreturn]] inline void throwf(const char*, ...) { throw ThrowException{}; }
}

struct Diagnostics { bool err = false; void error(const char*, ...) { err = true; } bool hasError() const { return err; } };
template <typename T, int Cap> struct OverflowArrayStub { std::vector<T> v; void push_back(const T& x) { v.push_back(x); } auto begin() const { return v.begin(); } auto end() const { return v.end(); } };
#define STACK_ALLOC_OVERFLOW_SAFE_ARRAY(T, name, cap) OverflowArrayStub<T, cap> name

struct ImageLoader {
	struct Symbol { const char* name; };
	struct ReExportInfo { unsigned int libIndex; ImageLoader* image; const char* path; };
	struct ExportLookup { const ImageLoader* image; const char* name; const ExportLookup* parent; bool searchReExports; };
	static constexpr unsigned kMaxReExportDepth = 16;
	static uintptr_t fgSymbolTrieSearchs;
	const char* fPath = "/mock.dylib";
	virtual ~ImageLoader() {}
	virtual unsigned int libraryCount() const = 0;
	virtual ImageLoader* libImage(unsigned int) const = 0;
	virtual bool libReExported(unsigned int) const = 0;
	virtual const char* libPath(unsigned int) const = 0;
	virtual bool getCachedReExports(const ReExportInfo*& e, unsigned int& n) const { e = nullptr; n = 0; return false; }
	virtual const Symbol* findExportedSymbol(const char* name, bool searchReExports, const char* thisPath, const ImageLoader** foundIn, const ExportLookup* parent = nullptr) const = 0;
	const char* getPath() const { return fPath; }
	static const uint8_t* trieWalk(const uint8_t* start, const uint8_t* end, const char* s);
	static uintptr_t read_uleb128(const uint8_t*& p, const uint8_t* end);
	void forEachReExportDependent(const std::function<void(const ImageLoader*, bool&)>& callback) const;
};
uintptr_t ImageLoader::fgSymbolTrieSearchs = 0;

struct ImageLoaderMachO : public ImageLoader {
	static constexpr unsigned kMaxReExportDepth = ImageLoader::kMaxReExportDepth;
	const Symbol* findExportedSymbol(const char* name, bool searchReExports, const char* thisPath, const ImageLoader** foundIn, const ExportLookup* parent = nullptr) const override;
	virtual const Symbol* findShallowExportedSymbol(const char* name, const ImageLoader** foundIn, const ExportLookup* parent = nullptr) const = 0;
};

struct ImageLoaderMachOCompressed : public ImageLoaderMachO {
	static constexpr uint16_t kInlineReExportCap = 2;
	unsigned int fSegmentsCount = 1;
	uint8_t* fMachOData = nullptr;
	uint16_t fReExportCount = 0;
	uint16_t fReExportCapacity = kInlineReExportCap;
	bool fReExportOverflow = false;
	ReExportInfo* fDynamicReExports = nullptr;
	ReExportInfo fInlineReExports[kInlineReExportCap] = {};

	unsigned int fLibCount = 0;
	std::vector<const char*> fPaths;
	std::map<std::string, Symbol> fExports;

	static ImageLoaderMachOCompressed* create(unsigned int segCount, unsigned int libCount) {
		void* mem = calloc(1, sizeof(ImageLoaderMachOCompressed) + segCount * sizeof(uint32_t) + libCount * sizeof(uintptr_t));
		return new (mem) ImageLoaderMachOCompressed(segCount, libCount);
	}
	static void destroyObj(ImageLoaderMachOCompressed* p) { p->~ImageLoaderMachOCompressed(); free(p); }
	ImageLoaderMachOCompressed(unsigned int segCount, unsigned int libCount) : fSegmentsCount(segCount), fLibCount(libCount), fPaths(libCount, nullptr) {
		static uint8_t dummyMacho = 1; fMachOData = &dummyMacho;
	}
	~ImageLoaderMachOCompressed() override { free(fDynamicReExports); }
	unsigned int libraryCount() const override { return fLibCount; }
	const uintptr_t* imgsPtr() const { return (const uintptr_t*)((const uint8_t*)this + sizeof(ImageLoaderMachOCompressed) + fSegmentsCount * sizeof(uint32_t)); }
	ImageLoader* libImage(unsigned int i) const override { return (ImageLoader*)(imgsPtr()[i] & ~(uintptr_t)3); }
	bool libReExported(unsigned int i) const override { return (imgsPtr()[i] & 1u) != 0; }
	const char* libPath(unsigned int i) const override { return (i < fPaths.size()) ? fPaths[i] : nullptr; }
	void setLibImage(unsigned int libIndex, ImageLoader* image, bool reExported, bool upward);
	bool getCachedReExports(const ReExportInfo*& entries, unsigned int& count) const override;
	const Symbol* findShallowExportedSymbol(const char* name, const ImageLoader** foundIn, const ExportLookup*) const override {
		auto it = fExports.find(name);
		if ( it == fExports.end() ) return nullptr;
		if ( foundIn ) *foundIn = this;
		return &it->second;
	}
};

struct MachOFile { static uint64_t read_uleb128(Diagnostics& diag, const uint8_t*& p, const uint8_t* end); };
struct MachOLoaded {
	static const uint8_t* trieWalk(Diagnostics& diag, const uint8_t* start, const uint8_t* end, const char* symbol);
	static uint64_t read_uleb128(Diagnostics& d, const uint8_t*& p, const uint8_t* e) { return MachOFile::read_uleb128(d, p, e); }
};

#include <extracted_prod.inc>

struct Guarded {
	uint8_t* base;
	size_t total;
	const uint8_t* start;
	const uint8_t* end;
	explicit Guarded(const std::vector<uint8_t>& b) {
		size_t pg = (size_t)sysconf(_SC_PAGESIZE); total = 2 * pg;
		base = (uint8_t*)mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		mprotect(base + pg, pg, PROT_NONE);
		uint8_t* at = base + pg - b.size();
		if ( !b.empty() ) memcpy(at, b.data(), b.size());
		start = at; end = at + b.size();
	}
	~Guarded() { munmap(base, total); }
};

static uint64_t readUlebRef(const uint8_t*& p, const uint8_t* end, bool& ok) {
	uint64_t r = 0; int bit = 0;
	for (;;) {
		if ( p >= end || bit > 63 ) { ok = false; return 0; }
		uint8_t b = *p++; r |= ((uint64_t)(b & 0x7fu) << bit);
		if ( (b & 0x80u) == 0 ) { ok = true; return r; }
		bit += 7;
	}
}
static const uint8_t* walkRef(const uint8_t* start, const uint8_t* end, const char* s, bool& threw) {
	threw = false;
	if ( !start || !end || start >= end || !s ) return nullptr;
	const uint8_t* p = start; uintptr_t left = (uintptr_t)(end - start);
	while ( p ) {
		if ( left-- == 0 ) return nullptr;
		uint64_t ts = *p++;
		if ( ts > 127 ) { const uint8_t* ep = p - 1; bool ok = true; ts = readUlebRef(ep, end, ok); if ( !ok ) { threw = true; return nullptr; } p = ep; }
		if ( !*s && ts ) return p;
		if ( ts >= (uint64_t)(end - p) ) return nullptr;
		const uint8_t* ch = p + (size_t)ts; uint8_t n = *ch++; p = ch; uint64_t noff = 0;
		for (; n > 0; --n) {
			const char* ss = s; bool bad = false;
			while ( p < end && *p ) { if ( !bad ) { if ( (char)*p != *ss ) bad = true; ++ss; } ++p; }
			if ( p >= end ) return nullptr;
			if ( bad ) { ++p; while ( p < end && (*p & 0x80u) ) ++p; if ( p >= end ) return nullptr; ++p; }
			else { ++p; bool ok2 = true; noff = readUlebRef(p, end, ok2); if ( !ok2 ) { threw = true; return nullptr; } if ( !noff || noff >= (uint64_t)(end - start) ) return nullptr; s = ss; break; }
		}
		p = noff ? &start[(size_t)noff] : nullptr;
	}
	return nullptr;
}
static void appendUleb(std::vector<uint8_t>& out, uint64_t v) {
	do { uint8_t b = (uint8_t)(v & 0x7fu); v >>= 7; if ( v ) b |= 0x80u; out.push_back(b); } while ( v );
}
struct Node { bool exp = false; std::vector<uint8_t> pay; std::map<std::string, Node> ch; };
static std::vector<uint8_t> buildTrie(const std::vector<std::pair<std::string, std::vector<uint8_t>>>& syms) {
	Node root;
	for (const auto& sp : syms) {
		Node* c = &root;
		for (char x : sp.first) c = &c->ch[std::string(1, x)];
		c->exp = true; c->pay = sp.second;
	}
	auto cmp = [&](auto& self, Node& nd) -> void {
		for (auto& kv : nd.ch) self(self, kv.second);
		std::map<std::string, Node> nxt;
		for (auto& kv : nd.ch) {
			std::string e = kv.first; Node ch = std::move(kv.second);
			while ( !ch.exp && ch.ch.size() == 1 ) {
				e += ch.ch.begin()->first;
				Node grand = std::move(ch.ch.begin()->second);
				ch = std::move(grand);
			}
			nxt.emplace(std::move(e), std::move(ch));
		}
		nd.ch = std::move(nxt);
	};
	cmp(cmp, root);
	std::vector<const Node*> nodes;
	auto col = [&](auto& self, const Node* n) -> void { nodes.push_back(n); for (const auto& kv : n->ch) self(self, &kv.second); };
	col(col, &root);
	std::map<const Node*, uint32_t> off; for (auto* n : nodes) off[n] = 1;
	for (int p = 0; p < 8; ++p) {
		std::vector<uint8_t> out; std::map<const Node*, uint32_t> nxt;
		for (auto* n : nodes) {
			nxt[n] = (uint32_t)out.size();
			if ( n->exp ) { appendUleb(out, n->pay.size()); out.insert(out.end(), n->pay.begin(), n->pay.end()); } else out.push_back(0);
			out.push_back((uint8_t)n->ch.size());
			for (const auto& kv : n->ch) { out.insert(out.end(), kv.first.begin(), kv.first.end()); out.push_back(0); appendUleb(out, off[&kv.second]); }
		}
		if ( nxt == off ) return out;
		off.swap(nxt);
	}
	return {};
}
static const uint8_t* callImg(const uint8_t* a, const uint8_t* b, const char* s, bool& th) { th = false; try { return ImageLoader::trieWalk(a, b, s); } catch (const ThrowException&) { th = true; return nullptr; } }
static const uint8_t* callMo(const uint8_t* a, const uint8_t* b, const char* s, bool& err) { Diagnostics d; const uint8_t* r = MachOLoaded::trieWalk(d, a, b, s); err = d.hasError(); return r; }

static void runTrieAndUlebTests() {
	// read_uleb128: valid max 10-byte, 10-byte 2^64 wrap (matches upstream), 11-byte overflow, past-end p > end
	const uint8_t max10[] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
	const uint8_t wrap10[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02 };
	const uint8_t over11[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 };
	bool th = false, rth = false; Diagnostics d;
	const uint8_t* p = max10; CHECK(ImageLoader::read_uleb128(p, max10 + 10) == (uintptr_t)UINT64_MAX && p == max10 + 10);
	p = max10; CHECK(MachOFile::read_uleb128(d, p, max10 + 10) == UINT64_MAX && !d.hasError());
	p = wrap10; CHECK(ImageLoader::read_uleb128(p, wrap10 + 10) == 0 && p == wrap10 + 10);
	p = over11; th = false; try { ImageLoader::read_uleb128(p, over11 + 11); } catch (const ThrowException&) { th = true; } CHECK(th && p == over11 + 10);
	p = over11; d.err = false; MachOFile::read_uleb128(d, p, over11 + 11); CHECK(d.hasError() && p == over11 + 10);
	p = max10 + 10; th = false; try { ImageLoader::read_uleb128(p, max10 + 8); } catch (const ThrowException&) { th = true; } CHECK(th);

	// 10-byte max and 11-byte overflow in terminalSize and nodeOffset
	std::vector<uint8_t> termOver = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x00 };
	CHECK(callImg(termOver.data(), termOver.data() + termOver.size(), "a", th) == nullptr && th);
	CHECK(callMo(termOver.data(), termOver.data() + termOver.size(), "a", th) == nullptr && th);
	std::vector<uint8_t> offBig32 = { 0x00, 0x01, 'a', 0x00, 0x88, 0x80, 0x80, 0x80, 0x10, 0x00 }; // 0x100000008 > 32-bit!
	CHECK(callImg(offBig32.data(), offBig32.data() + offBig32.size(), "a", th) == nullptr && !th);
	CHECK(callMo(offBig32.data(), offBig32.data() + offBig32.size(), "a", th) == nullptr && th);

	// Unsorted children + empty edge "" + partial edge misses + large (>127) terminal
	std::vector<uint8_t> emptyEdge = { 0x00, 0x02, 'b', 0x00, 0x07, 0x00, 0x0b, 0x02, 0x00, 0x77, 0x00, 0x00, 0x01, 'x', 0x00, 0x10, 0x02, 0x00, 0x88, 0x00 };
	Guarded gEmpty(emptyEdge);
	for (const char* q : { "", "b", "bx", "x", "y" }) {
		CHECK(callImg(gEmpty.start, gEmpty.end, q, th) == walkRef(gEmpty.start, gEmpty.end, q, rth) && th == rth && !th);
		bool de = false; CHECK(callMo(gEmpty.start, gEmpty.end, q, de) == walkRef(gEmpty.start, gEmpty.end, q, rth) && !de);
	}
	std::vector<std::pair<std::string, std::vector<uint8_t>>> syms = {
		{"_abc", std::vector<uint8_t>(200, 0x41)}, {"_ab", {0, 2}}, {"_a", {0, 1}}, {"_z_one", {0, 3}}, {"_z_two", {0, 4}}
	};
	Guarded gTrie(buildTrie(syms));
	for (const auto& s : syms) {
		CHECK(callImg(gTrie.start, gTrie.end, s.first.c_str(), th) == walkRef(gTrie.start, gTrie.end, s.first.c_str(), rth) && !th);
		bool de = false; CHECK(callMo(gTrie.start, gTrie.end, s.first.c_str(), de) == walkRef(gTrie.start, gTrie.end, s.first.c_str(), rth) && !de);
	}
	for (const char* miss : { "", "_abX", "_abcX", "_ax", "_z_t", "_q" }) {
		CHECK(callImg(gTrie.start, gTrie.end, miss, th) == nullptr && !th);
		CHECK(callMo(gTrie.start, gTrie.end, miss, th) == nullptr && !th);
	}

	// Cycles and PROT_NONE guard-page truncations must never throw in ImageLoader or read past end
	std::vector<uint8_t> cyc = { 0x00, 0x01, 'a', 0x00, 0x06, 0x00, 0x00, 0x01, 'b', 0x00, 0x06 };
	Guarded gCyc(cyc);
	CHECK(callImg(gCyc.start, gCyc.end, "abbb", th) == nullptr && !th);
	CHECK(callMo(gCyc.start, gCyc.end, "abbb", th) == nullptr && th);
	std::vector<uint8_t> fullTrie(gTrie.start, gTrie.end);
	for (size_t len = 1; len < fullTrie.size(); ++len) {
		Guarded gTrunc(std::vector<uint8_t>(fullTrie.begin(), fullTrie.begin() + len));
		for (const auto& s : syms) {
			const uint8_t* ref = walkRef(gTrunc.start, gTrunc.end, s.first.c_str(), rth);
			const uint8_t* ir = callImg(gTrunc.start, gTrunc.end, s.first.c_str(), th);
			bool de = false;
			CHECK(ir == ref && th == rth && callMo(gTrunc.start, gTrunc.end, s.first.c_str(), de) == (de ? nullptr : ref));
		}
	}
}

static void runReExportProductionTests() {
	auto* root = ImageLoaderMachOCompressed::create(2, 16);
	auto* dep1 = ImageLoaderMachOCompressed::create(2, 0);
	auto* dep5 = ImageLoaderMachOCompressed::create(2, 0);
	dep1->fExports["_sym1"] = { "_sym1" };
	dep5->fExports["_sym5"] = { "_sym5" };
	root->fPaths[1] = "/usr/lib/d1";
	root->fPaths[5] = "/usr/lib/d5";
	root->setLibImage(5, dep5, true, false);
	root->setLibImage(1, dep1, true, false); // out-of-order insert must keep ascending libIndex!

	const ImageLoader::ReExportInfo* ent = nullptr; unsigned int cnt = 99;
	CHECK(root->getCachedReExports(ent, cnt) && cnt == 2 && ent[0].libIndex == 1 && ent[1].libIndex == 5);
	std::vector<const ImageLoader*> visited;
	root->forEachReExportDependent([&](const ImageLoader* im, bool& stop) { visited.push_back(im); stop = true; });
	CHECK(visited.size() == 1 && visited[0] == dep1);
	const ImageLoader* foundIn = nullptr;
	CHECK(root->findExportedSymbol("_sym5", true, root->getPath(), &foundIn) != nullptr && foundIn == dep5);
	CHECK(root->findExportedSymbol("_sym1", false, root->getPath(), &foundIn) == nullptr);

	// Grow dynamically >2, remove one, then verify fReExportOverflow fallback
	std::vector<ImageLoaderMachOCompressed*> extras;
	for (unsigned int i = 6; i < 15; ++i) { auto* ex = ImageLoaderMachOCompressed::create(2, 0); extras.push_back(ex); root->fPaths[i] = "/usr/lib/extra"; root->setLibImage(i, ex, true, false); }
	CHECK(root->getCachedReExports(ent, cnt) && cnt == 11);
	for (unsigned int i = 1; i < cnt; ++i) CHECK(ent[i - 1].libIndex < ent[i].libIndex);
	root->setLibImage(1, dep1, false, false);
	CHECK(root->findExportedSymbol("_sym1", true, root->getPath(), &foundIn) == nullptr);
	root->fReExportOverflow = true;
	CHECK(!root->getCachedReExports(ent, cnt));
	CHECK(root->findExportedSymbol("_sym5", true, root->getPath(), &foundIn) != nullptr && foundIn == dep5);
	for (auto* ex : extras) ImageLoaderMachOCompressed::destroyObj(ex);
	ImageLoaderMachOCompressed::destroyObj(dep5); ImageLoaderMachOCompressed::destroyObj(dep1); ImageLoaderMachOCompressed::destroyObj(root);
}

static void walkCollect(const uint8_t* st, const uint8_t* en, const uint8_t* nd, std::string& pfx, std::vector<std::string>& out, int dep) {
	if ( !nd || nd < st || nd >= en || dep > 128 ) return;
	bool ok = true; const uint8_t* p = nd; uint64_t term = readUlebRef(p, en, ok);
	if ( !ok || term >= (uint64_t)(en - p) ) return;
	if ( term ) out.push_back(pfx);
	p += term; uint8_t n = *p++;
	for (uint8_t i = 0; i < n && p < en; ++i) {
		size_t old = pfx.size();
		while ( p < en && *p ) pfx.push_back((char)*p++);
		if ( p >= en ) { pfx.resize(old); return; }
		++p; uint64_t off = readUlebRef(p, en, ok);
		if ( ok && off > 0 && off < (uint64_t)(en - st) ) walkCollect(st, en, st + off, pfx, out, dep + 1);
		pfx.resize(old);
	}
}

static void checkMachoFile(const char* path) {
	FILE* f = fopen(path, "rb"); CHECK(f != nullptr); if ( !f ) return;
	fseek(f, 0, SEEK_END); size_t sz = (size_t)ftell(f); fseek(f, 0, SEEK_SET);
	std::vector<uint8_t> buf(sz); CHECK(fread(buf.data(), 1, sz, f) == sz); fclose(f);
	auto r32 = [](const uint8_t* p) { return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24); };
	const uint8_t* mh = buf.data(); CHECK(sz >= 32 && r32(mh) == 0xfeedfacfu);
	uint32_t ncmds = r32(mh + 16), toff = 0, tsz = 0; const uint8_t* c = mh + 32;
	for (uint32_t i = 0; i < ncmds && c + 8 <= buf.data() + sz; ++i) {
		uint32_t ct = r32(c), cs = r32(c + 4);
		if ( (ct == 0x22u || ct == 0x80000022u) && cs >= 48 ) { toff = r32(c + 40); tsz = r32(c + 44); }
		else if ( ct == 0x80000033u && cs >= 16 ) { toff = r32(c + 8); tsz = r32(c + 12); }
		c += cs;
	}
	CHECK(tsz > 0 && toff + tsz <= sz);
	const uint8_t* st = buf.data() + toff; const uint8_t* en = st + tsz;
	std::vector<std::string> syms; std::string pfx; walkCollect(st, en, st, pfx, syms, 0); CHECK(!syms.empty());
	bool th = false, rth = false, de = false;
	for (const auto& s : syms) {
		const uint8_t* ref = walkRef(st, en, s.c_str(), rth); std::string m = s + "_MISS";
		CHECK(ref != nullptr && !rth && callImg(st, en, s.c_str(), th) == ref && !th && callMo(st, en, s.c_str(), de) == ref && !de);
		CHECK(callImg(st, en, m.c_str(), th) == nullptr && !th && callMo(st, en, m.c_str(), de) == nullptr && !de);
	}
	printf("MACH_O_PARITY %s: syms=%zu PASS\n", path, syms.size());
}

int main(int argc, char** argv) {
	runTrieAndUlebTests();
	runReExportProductionTests();
	for (int i = 1; i < argc; ++i) checkMachoFile(argv[i]);
	if ( gFailures ) { fprintf(stderr, "FAST_TRIEWALK_FAIL=%d\n", gFailures); return 1; }
	printf("ALL_FAST_TRIEWALK_TESTS_PASS\n");
	return 0;
}
