/*
 * Open-addressed 48-bit-tag flat export index for dyld's flatFindExportedSymbol.
 *
 * Maps a symbol name's 48-bit finalized FNV-1a hash to the unique sAllImages
 * index whose export trie contains that hash, or kMultiImage when two or more
 * images share the hash (falling back to the exact linear scan to preserve
 * load order, DYLD_INSERT_LIBRARIES precedence, and weak/non-weak resolution).
 */
#ifndef __DYLD_FLAT_EXPORT_INDEX_H__
#define __DYLD_FLAT_EXPORT_INDEX_H__

#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>

#ifndef MAP_ANON
#define MAP_ANON MAP_ANONYMOUS
#endif

class FlatExportIndex {
public:
	enum class LookupResult : uint8_t {
		NotFound = 0,
		Unique,
		Multi,
		Fallback,
	};

	static constexpr uint16_t kMultiImage = 0xFFFFu;
	static constexpr size_t kMaxSingleIndex = 0xFFFEu;
	static constexpr size_t kMaxTrieDepth = 512;
	static constexpr size_t kBatchSize = 64;
	static constexpr size_t kMaxReserveCap = size_t(1) << 23;

	constexpr FlatExportIndex() = default;

	~FlatExportIndex()
	{
		releaseStorage();
	}

	FlatExportIndex(const FlatExportIndex&) = delete;
	FlatExportIndex& operator=(const FlatExportIndex&) = delete;

	void reset()
	{
		releaseStorage();
		_fallback = false;
		_oom = false;
	}

	void markFallback()
	{
		_fallback = true;
		releaseStorage();
	}

	bool isFallback() const { return _fallback || _oom; }
	size_t size() const { return _count; }
	size_t capacity() const { return _capacity; }

	static inline uint64_t fnvInit() { return 0xcbf29ce484222325ULL; }

	static inline uint64_t fnvStep(uint64_t h, uint8_t b)
	{
		return (h ^ static_cast<uint64_t>(b)) * 0x100000001b3ULL;
	}

	static inline uint64_t finalizeHash(uint64_t h)
	{
		h ^= h >> 30;
		h *= 0xbf58476d1ce4e5b9ULL;
		h ^= h >> 27;
		h *= 0x94d049bb133111ebULL;
		h ^= h >> 31;
		return h;
	}

	static inline uint64_t makeTag(uint64_t finalizedHash)
	{
		uint64_t tag = finalizedHash >> 16;
		return (tag == 0) ? 1ULL : tag;
	}

	static inline uint64_t tagForName(const char* name)
	{
		uint64_t h = fnvInit();
		for (const unsigned char* p = reinterpret_cast<const unsigned char*>(name); *p != 0; ++p)
			h = fnvStep(h, *p);
		return makeTag(finalizeHash(h));
	}

	// Pre-sizes the table for expectedEntries so bulk indexing avoids repeated rehashes.
	// Reserve failure is non-fatal; inserts still grow on demand if possible.
	void reserve(size_t expectedEntries)
	{
		if (_fallback || _oom || expectedEntries == 0)
			return;
		size_t cap = (_capacity == 0) ? 4096 : _capacity;
		while ((cap >> 1) <= expectedEntries && cap < kMaxReserveCap)
			cap <<= 1;
		if (cap > _capacity)
			(void)rehash(cap);
	}

	bool insertTag(uint64_t tag, uint16_t imgIndex)
	{
		return insertBatch(&tag, 1, imgIndex);
	}

	// Iteratively indexes all terminal nodes in a Mach-O compressed export trie.
	// Returns false on a malformed trie, excessive depth, or OOM.
	bool indexTrie(const uint8_t* start, const uint8_t* end, size_t rawImgIndex)
	{
		if (_fallback || _oom)
			return false;
		if (start == end)
			return true;
		if (start == nullptr || end == nullptr || start > end)
			return false;

		const uint16_t imgIdx = (rawImgIndex <= kMaxSingleIndex)
			? static_cast<uint16_t>(rawImgIndex)
			: kMultiImage;

		struct Frame {
			const uint8_t* childPtr;
			uint64_t hash;
			uint8_t childrenLeft;
		};

		Frame stack[kMaxTrieDepth];
		size_t depth = 0;
		size_t nodeBudget = static_cast<size_t>(end - start);

		const uint8_t* nodePtr = start;
		uint64_t nodeHash = fnvInit();
		uint64_t pending[kBatchSize];
		size_t pendingCount = 0;

		for (;;) {
			if (nodeBudget == 0 || nodePtr < start || nodePtr >= end)
				return false;
			--nodeBudget;

			const uint8_t* p = nodePtr;
			uint64_t terminalSize = *p++;
			if (terminalSize > 127) {
				--p;
				if (!decodeUleb128(p, end, terminalSize))
					return false;
			}
			if (terminalSize >= static_cast<uint64_t>(end - p))
				return false;

			if (terminalSize != 0) {
				pending[pendingCount++] = makeTag(finalizeHash(nodeHash));
				if (pendingCount == kBatchSize) {
					if (!insertBatch(pending, pendingCount, imgIdx))
						return false;
					pendingCount = 0;
				}
			}

			const uint8_t* children = p + static_cast<size_t>(terminalSize);
			const uint8_t childCount = *children++;
			if (childCount > 0) {
				if (depth >= kMaxTrieDepth)
					return false;
				stack[depth++] = { children, nodeHash, childCount };
			}

			bool haveNext = false;
			while (depth > 0) {
				Frame& top = stack[depth - 1];
				if (top.childrenLeft == 0) {
					--depth;
					continue;
				}
				--top.childrenLeft;

				const uint8_t* cp = top.childPtr;
				uint64_t ch = top.hash;
				while (cp < end && *cp != 0) {
					ch = fnvStep(ch, *cp);
					++cp;
				}
				if (cp >= end)
					return false;
				++cp;

				uint64_t childOffset = 0;
				if (!decodeUleb128(cp, end, childOffset))
					return false;
				if (childOffset == 0 || childOffset >= static_cast<uint64_t>(end - start))
					return false;

				top.childPtr = cp;
				nodePtr = start + static_cast<size_t>(childOffset);
				nodeHash = ch;
				haveNext = true;
				break;
			}

			if (!haveNext)
				break;
		}

		return insertBatch(pending, pendingCount, imgIdx);
	}

	LookupResult lookup(const char* name, uint16_t& outImgIndex) const
	{
		if (_fallback || _oom || name == nullptr)
			return LookupResult::Fallback;
		if (_capacity == 0 || _count == 0)
			return LookupResult::NotFound;

		const uint64_t tag = tagForName(name);
		const size_t mask = _capacity - 1;
		size_t idx = bucketForTag(tag, mask);
		for (;;) {
			const uint64_t entry = _slots[idx];
			if (entry == 0)
				return LookupResult::NotFound;
			if ((entry >> 16) == tag) {
				const uint16_t imgIdx = static_cast<uint16_t>(entry);
				if (imgIdx == kMultiImage)
					return LookupResult::Multi;
				outImgIndex = imgIdx;
				return LookupResult::Unique;
			}
			idx = (idx + 1) & mask;
		}
	}

private:
	bool insertBatch(const uint64_t* tags, size_t count, uint16_t imgIndex)
	{
		if (_fallback || _oom)
			return false;
		if (count == 0)
			return true;
		if (tags == nullptr)
			return false;
		if (count > (SIZE_MAX / 2) - _count) {
			_oom = true;
			releaseStorage();
			return false;
		}
		if ((_count + count) * 2 >= _capacity) {
			size_t nextCap = (_capacity == 0) ? 4096 : _capacity;
			while ((_count + count) * 2 >= nextCap) {
				if (nextCap > SIZE_MAX / 2) {
					_oom = true;
					releaseStorage();
					return false;
				}
				nextCap *= 2;
			}
			if (!rehash(nextCap)) {
				_oom = true;
				releaseStorage();
				return false;
			}
		}
		const size_t mask = _capacity - 1;
		if (count > 1) {
			for (size_t i = 0; i < count; ++i)
				__builtin_prefetch(&_slots[bucketForTag(tags[i], mask)], 1, 1);
		}
		for (size_t i = 0; i < count; ++i) {
			const uint64_t tag = tags[i];
			size_t idx = bucketForTag(tag, mask);
			for (;;) {
				uint64_t entry = _slots[idx];
				if (entry == 0) {
					_slots[idx] = (tag << 16) | static_cast<uint64_t>(imgIndex);
					++_count;
					break;
				}
				if ((entry >> 16) == tag) {
					if (static_cast<uint16_t>(entry) != imgIndex)
						_slots[idx] = (tag << 16) | static_cast<uint64_t>(kMultiImage);
					break;
				}
				idx = (idx + 1) & mask;
			}
		}
		return true;
	}

	static inline size_t bucketForTag(uint64_t tag, size_t mask)
	{
		return static_cast<size_t>(tag ^ (tag >> 24)) & mask;
	}

	static inline bool decodeUleb128(const uint8_t*& p, const uint8_t* end, uint64_t& out)
	{
		uint64_t result = 0;
		unsigned shift = 0;
		for (;;) {
			if (p >= end)
				return false;
			uint8_t byte = *p++;
			if (shift >= 64 || (shift == 63 && byte > 1))
				return false;
			result |= static_cast<uint64_t>(byte & 0x7fu) << shift;
			if ((byte & 0x80u) == 0) {
				out = result;
				return true;
			}
			shift += 7;
		}
	}

	void releaseStorage()
	{
		if (_slots != nullptr) {
			munmap(_slots, _capacity * sizeof(uint64_t));
			_slots = nullptr;
		}
		_capacity = 0;
		_count = 0;
	}

	bool rehash(size_t newCap)
	{
		if (newCap > SIZE_MAX / sizeof(uint64_t))
			return false;
		// Use mmap instead of calloc/malloc so large growth works before libSystem initializes
		// (dyld's early pool halts above DYLD_POOL_CHUNK_SIZE) and returns pages on munmap.
		void* mem = mmap(nullptr, newCap * sizeof(uint64_t), PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
		if (mem == MAP_FAILED)
			return false;
		uint64_t* next = static_cast<uint64_t*>(mem);
		const size_t nextMask = newCap - 1;
		for (size_t i = 0; i < _capacity; ++i) {
			const uint64_t entry = _slots[i];
			if (entry != 0) {
				size_t idx = bucketForTag(entry >> 16, nextMask);
				while (next[idx] != 0)
					idx = (idx + 1) & nextMask;
				next[idx] = entry;
			}
		}
		if (_slots != nullptr)
			munmap(_slots, _capacity * sizeof(uint64_t));
		_slots = next;
		_capacity = newCap;
		return true;
	}

	uint64_t* _slots = nullptr;
	size_t _capacity = 0;
	size_t _count = 0;
	bool _fallback = false;
	bool _oom = false;
};

// sAllImages index at a position of the flat search order: inserted libraries come before
// the main executable, which is image 0.
static inline size_t flatSearchIndex(size_t position, size_t inserted)
{
	if ( inserted > 0 ) {
		if ( position < inserted )
			return position + 1;
		if ( position == inserted )
			return 0;
	}
	return position;
}

// A FlatExportIndex over a growing image list: it answers for a prefix of the list and the
// caller walks the rest, until lookups have paid for indexing it or show a bind phase.
class FlatLookupCache {
public:
	// Probing one image for a name costs about as much as indexing this many trie bytes.
	static constexpr size_t kProbeCostBytes = 32;
	// Until the first build, this many lookups with no new image are taken as binding.
	static constexpr size_t kBindRun = 64;

	struct Candidates {
		size_t							indexed;
		FlatExportIndex::LookupResult	found;
		size_t							unique;
		uint32_t						generation;

		bool mayExport(size_t i) const
		{
			if ( i >= indexed )
				return true;
			if ( found == FlatExportIndex::LookupResult::Unique )
				return i == unique;
			return found != FlatExportIndex::LookupResult::NotFound;
		}

		// Narrows the search positions [first, end) when the index covers all count images.
		void narrow(size_t count, size_t inserted, size_t& first, size_t& end) const
		{
			if ( count > indexed )
				return;
			if ( found == FlatExportIndex::LookupResult::NotFound ) {
				end = first;
			}
			else if ( found == FlatExportIndex::LookupResult::Unique ) {
				first = (inserted == 0 || unique > inserted) ? unique : (unique == 0) ? inserted : unique - 1;
				end = (unique < count) ? first + 1 : first;
			}
		}
	};

	constexpr FlatLookupCache() = default;

	void reset()
	{
		_index.reset();
		_indexed = 0;
		_probes = 0;
		_run = 0;
		++_generation;
	}

	// Changes whenever images may have moved under an earlier Candidates.
	uint32_t generation() const { return _generation; }

	// Images has size(), hidden(i) and exportTrie(i, start, end).
	template <typename Images>
	Candidates candidates(const char* name, const Images& images, uint32_t hideGen)
	{
		const size_t count = images.size();
		if ( _hideGen != hideGen || _indexed > count ) {
			reset();
			_hideGen = hideGen;
		}
		if ( count != _seenCount ) {
			_seenCount = count;
			_run = 0;
		}
		++_run;
		if ( !_index.isFallback() && _indexed < count )
			extendIfPaidFor(images, count);

		Candidates result = { _indexed, FlatExportIndex::LookupResult::Fallback, 0, _generation };
		uint16_t imgIdx = 0;
		result.found = _index.lookup(name, imgIdx);
		if ( result.found == FlatExportIndex::LookupResult::Unique ) {
			if ( imgIdx < count && !images.hidden(imgIdx) )
				result.unique = imgIdx;
			else
				result.found = FlatExportIndex::LookupResult::Fallback;
		}
		return result;
	}

private:
	template <typename Images>
	void extendIfPaidFor(const Images& images, size_t count)
	{
		size_t pendingTrieBytes = 0;
		for ( size_t i = _indexed; i < count; ++i ) {
			if ( !images.hidden(i) ) {
				const uint8_t* start = nullptr;
				const uint8_t* end = nullptr;
				if ( !images.exportTrie(i, start, end) ) {
					_index.markFallback();
					return;
				}
				if ( start != nullptr && end != nullptr && end > start )
					pendingTrieBytes += static_cast<size_t>(end - start);
				++_probes; // an upper bound: a hit in the prefix ends the walk before the tail
			}
		}
		if ( (_built || _run < kBindRun) && _probes * kProbeCostBytes < pendingTrieBytes )
			return;
		_built = true;
		_probes = 0;
		_index.reserve(_index.size() + pendingTrieBytes / 24);
		while ( _indexed < count ) {
			const size_t idx = _indexed++;
			if ( !images.hidden(idx) ) {
				const uint8_t* start = nullptr;
				const uint8_t* end = nullptr;
				if ( !images.exportTrie(idx, start, end) || !_index.indexTrie(start, end, idx) ) {
					_index.markFallback();
					return;
				}
			}
		}
	}

	FlatExportIndex	_index;
	size_t			_indexed = 0;
	size_t			_probes = 0;
	size_t			_run = 0;
	// Survives reset(): after an unload, a run of lookups must not pay for a whole rebuild.
	bool			_built = false;
	size_t			_seenCount = 0;
	uint32_t		_generation = 0;
	uint32_t		_hideGen = 0;
};

#endif /* __DYLD_FLAT_EXPORT_INDEX_H__ */
