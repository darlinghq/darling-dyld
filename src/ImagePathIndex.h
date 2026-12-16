/*
 * Open-addressed index for loaded dyld ImageLoader paths and install names.
 * Preserves first-in-sAllImages insertion order without per-lookup scans.
 */
#ifndef __DYLD_IMAGE_PATH_INDEX_H__
#define __DYLD_IMAGE_PATH_INDEX_H__

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

template <typename ImageT>
class ImagePathIndex {
public:
	struct Slot {
		uint64_t order;
		ImageT* image;
		uint32_t hash;
	};

	constexpr ImagePathIndex() = default;

	~ImagePathIndex()
	{
		free(_slots);
	}

	ImagePathIndex(const ImagePathIndex&) = delete;
	ImagePathIndex& operator=(const ImagePathIndex&) = delete;

	void clear()
	{
		if (_slots != nullptr)
			memset(_slots, 0, _capacity * sizeof(Slot));
		_count = 0;
		_tombstones = 0;
	}

	size_t size() const { return _count; }
	size_t capacity() const { return _capacity; }
	size_t tombstones() const { return _tombstones; }

	// Precondition: each live ImageT* has at most one entry (call update() or
	// remove() first if the hash changes).
	bool insert(uint32_t hash, uint64_t order, ImageT* image)
	{
		if (image == nullptr || image == tombstone())
			return false;
		if ((_count + _tombstones + 1) * 2 >= _capacity) {
			size_t nextCap = (_capacity == 0) ? 128 : (((_count + 1) * 2 >= _capacity) ? _capacity * 2 : _capacity);
			if (!rehash(nextCap))
				return false;
		}
		const size_t mask = _capacity - 1;
		size_t idx = mixHash(hash) & mask;
		size_t firstTomb = (size_t)-1;
		for (;;) {
			Slot& s = _slots[idx];
			if (s.image == nullptr) {
				size_t target = (firstTomb != (size_t)-1) ? firstTomb : idx;
				if (firstTomb != (size_t)-1)
					--_tombstones;
				_slots[target] = { order, image, hash };
				++_count;
				return true;
			}
			if (s.image == tombstone()) {
				if (firstTomb == (size_t)-1)
					firstTomb = idx;
			} else if (s.image == image) {
				if (s.hash == hash) {
					s.order = order;
					return true;
				}
				// Re-hashed onto same probe chain: retire stale slot immediately.
				s.image = tombstone();
				--_count;
				++_tombstones;
				if (firstTomb == (size_t)-1)
					firstTomb = idx;
			}
			idx = (idx + 1) & mask;
		}
	}

	bool update(uint32_t oldHash, uint32_t newHash, uint64_t order, ImageT* image)
	{
		remove(oldHash, image);
		return insert(newHash, order, image);
	}

	bool remove(uint32_t hash, const ImageT* image)
	{
		if (_capacity == 0 || image == nullptr)
			return false;
		const size_t mask = _capacity - 1;
		size_t idx = mixHash(hash) & mask;
		for (;;) {
			Slot& s = _slots[idx];
			if (s.image == nullptr)
				break;
			if (s.image == image) {
				s.image = tombstone();
				--_count;
				++_tombstones;
				return true;
			}
			idx = (idx + 1) & mask;
		}
		// Fallback if image was indexed under an older hash before removal.
		for (size_t i = 0; i < _capacity; ++i) {
			if (_slots[i].image == image) {
				_slots[i].image = tombstone();
				--_count;
				++_tombstones;
				return true;
			}
		}
		return false;
	}

	template <typename Pred>
	void findEarliest(uint32_t hash, uint64_t& bestOrder, ImageT*& bestImage, Pred&& pred) const
	{
		if (_capacity == 0 || _count == 0)
			return;
		const size_t mask = _capacity - 1;
		size_t idx = mixHash(hash) & mask;
		for (;;) {
			const Slot& s = _slots[idx];
			if (s.image == nullptr)
				break;
			if (s.image != tombstone() && s.hash == hash && s.order < bestOrder) {
				if (pred(s.image)) {
					bestOrder = s.order;
					bestImage = s.image;
				}
			}
			idx = (idx + 1) & mask;
		}
	}

private:
	static ImageT* tombstone()
	{
		return reinterpret_cast<ImageT*>(uintptr_t(1));
	}

	static uint32_t mixHash(uint32_t h)
	{
		h ^= h >> 16;
		h *= 0x85ebca6bu;
		h ^= h >> 13;
		return h;
	}

	bool rehash(size_t newCap)
	{
		Slot* next = static_cast<Slot*>(calloc(newCap, sizeof(Slot)));
		if (next == nullptr)
			return false;
		const size_t nextMask = newCap - 1;
		for (size_t i = 0; i < _capacity; ++i) {
			const Slot& old = _slots[i];
			if (old.image != nullptr && old.image != tombstone()) {
				size_t idx = mixHash(old.hash) & nextMask;
				while (next[idx].image != nullptr)
					idx = (idx + 1) & nextMask;
				next[idx] = old;
			}
		}
		free(_slots);
		_slots = next;
		_capacity = newCap;
		_tombstones = 0;
		return true;
	}

	Slot* _slots = nullptr;
	size_t _capacity = 0;
	size_t _count = 0;
	size_t _tombstones = 0;
};

#endif /* __DYLD_IMAGE_PATH_INDEX_H__ */
