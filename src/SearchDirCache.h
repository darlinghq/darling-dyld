/*
 * Clean-room directory entry index for dyld search-path probing.
 * Avoids repeated failed stat/realpath lookups across unchanged search
 * directories during image loading, while invalidating across runtime load
 * epochs whenever directory metadata (dev, ino, mtime, ctime) changes.
 */
#ifndef __DYLD_SEARCH_DIR_CACHE_H__
#define __DYLD_SEARCH_DIR_CACHE_H__

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if defined(__has_include)
#if __has_include(<TargetConditionals.h>)
#include <TargetConditionals.h>
#endif
#endif

struct SearchDirPosixOps {
	static int statDir(const char* path, struct stat* st)
	{
		int rc;
		do {
			rc = ::stat(path, st);
		} while (rc == -1 && (errno == EINTR || errno == EAGAIN));
		return rc;
	}

	static DIR* openDir(const char* path) { return ::opendir(path); }
	static int closeDir(DIR* dirp) { return ::closedir(dirp); }

	static int readDirEntry(DIR* dirp, struct dirent* entry, struct dirent** result)
	{
#if defined(__APPLE__)
		return ::readdir_r(dirp, entry, result);
#else
		(void)entry;
		errno = 0;
		struct dirent* next = ::readdir(dirp);
		*result = next;
		return (next == nullptr) ? errno : 0;
#endif
	}

	static bool realPathDir(const char* path, char* out, size_t outSize)
	{
#if !defined(TARGET_OS_SIMULATOR) || !TARGET_OS_SIMULATOR
		if (outSize < PATH_MAX)
			return false;
		return ::realpath(path, out) != nullptr;
#else
		(void)path;
		(void)out;
		(void)outSize;
		return false;
#endif
	}
};

template <typename Ops = SearchDirPosixOps>
class SearchDirCache {
public:
	static constexpr size_t kMaxCachedDirs = 128;
	static constexpr size_t kMaxEntriesPerDir = 4096;
	static constexpr size_t kMaxArenaBytes = 128 * 1024;

	constexpr SearchDirCache() = default;
	~SearchDirCache() { clear(); }

	SearchDirCache(const SearchDirCache&) = delete;
	SearchDirCache& operator=(const SearchDirCache&) = delete;

	void clear()
	{
		for (size_t i = 0; i < _dirCount; ++i)
			freeRecord(_dirs[i]);
		_dirCount = 0;
		_epoch = 1;
	}

	void nextEpoch()
	{
		if (++_epoch == 0)
			_epoch = 1;
	}

	uint64_t epoch() const { return _epoch; }
	size_t cachedDirCount() const { return _dirCount; }

	static bool extractFirstComponent(const char* relPath, const char*& comp, size_t& len, bool& hasSlash)
	{
		if (relPath == nullptr || relPath[0] == '\0' || relPath[0] == '/')
			return false;
		const char* slash = strchr(relPath, '/');
		hasSlash = (slash != nullptr);
		len = hasSlash ? (size_t)(slash - relPath) : strlen(relPath);
		if (len == 0)
			return false;
		if (relPath[0] == '.' && (len == 1 || (len == 2 && relPath[1] == '.')))
			return false;
		comp = relPath;
		return true;
	}

	bool mayContain(const char* dir, const char* comp, size_t compLen)
	{
		const char* realDir = nullptr;
		return mayContainWithRealDir(dir, comp, compLen, false, realDir);
	}

	// Returns false only when `dir` was proven ENOENT or completely indexed without
	// `comp[0..compLen)`. Returns true (fail-open) on any error or uncertainty.
	bool mayContainWithRealDir(const char* dir, const char* comp, size_t compLen, bool needRealDir, const char*& outRealDir)
	{
		outRealDir = nullptr;
		if (!isValidComponent(comp, compLen))
			return true;
		size_t normLen = 0;
		if (!normalizedDirLen(dir, normLen))
			return true;

		const uint32_t dHash = fnv1a(dir, normLen);
		DirRecord* rec = findDir(dir, normLen, dHash);
		if (rec == nullptr) {
			if (_dirCount >= kMaxCachedDirs)
				return true;
			rec = allocDir(dir, normLen, dHash);
			if (rec == nullptr)
				return true;
		}

		if (rec->validatedEpoch != _epoch)
			refreshDir(*rec);

		if (!rec->exists)
			return false;
		if (!rec->complete)
			return true;
		if (containsEntry(*rec, comp, compLen))
			return true;

		if (needRealDir && !rec->realDirChecked)
			updateRealDir(*rec);
		outRealDir = rec->realDirPath;
		return false;
	}

private:
	struct Slot {
		uint32_t hash;
		uint32_t offsetPlusOne; // 0 = empty; otherwise 1 + byte offset in arena
		uint32_t len;
	};

	struct DirRecord {
		char* dirPath; char* realDirPath; size_t dirLen; uint32_t dirHash; uint64_t validatedEpoch;
		bool exists; bool complete; bool realDirChecked;
		dev_t dev; ino_t ino; int64_t mtimeSec, mtimeNsec, ctimeSec, ctimeNsec;
		char* arena; size_t arenaUsed, arenaCap;
		Slot* slots; size_t slotsCap, entryCount;
	};

	DirRecord _dirs[kMaxCachedDirs] = {};
	size_t _dirCount = 0;
	uint64_t _epoch = 1;

	static uint32_t fnv1a(const char* s, size_t len)
	{
		uint32_t h = 2166136261u;
		for (size_t i = 0; i < len; ++i)
			h = (h ^ (uint8_t)s[i]) * 16777619u;
		return h;
	}

	static bool isValidComponent(const char* comp, size_t len)
	{
		if (comp == nullptr || len == 0)
			return false;
		if (comp[0] == '.' && (len == 1 || (len == 2 && comp[1] == '.')))
			return false;
		for (size_t i = 0; i < len; ++i) {
			if (comp[i] == '/')
				return false;
		}
		return true;
	}

	static bool normalizedDirLen(const char* dir, size_t& outLen)
	{
		if (dir == nullptr || dir[0] != '/')
			return false;
		size_t len = strlen(dir);
		while (len > 1 && dir[len - 1] == '/')
			--len;
		outLen = len;
		return true;
	}

	static void statTimes(const struct stat& st, int64_t& mSec, int64_t& mNsec, int64_t& cSec, int64_t& cNsec)
	{
#if defined(__APPLE__)
		mSec = (int64_t)st.st_mtimespec.tv_sec;
		mNsec = (int64_t)st.st_mtimespec.tv_nsec;
		cSec = (int64_t)st.st_ctimespec.tv_sec;
		cNsec = (int64_t)st.st_ctimespec.tv_nsec;
#else
		mSec = (int64_t)st.st_mtim.tv_sec;
		mNsec = (int64_t)st.st_mtim.tv_nsec;
		cSec = (int64_t)st.st_ctim.tv_sec;
		cNsec = (int64_t)st.st_ctim.tv_nsec;
#endif
	}

	static void freeEntries(DirRecord& rec)
	{
		free(rec.arena); rec.arena = nullptr; rec.arenaUsed = 0; rec.arenaCap = 0;
		free(rec.slots); rec.slots = nullptr; rec.slotsCap = 0; rec.entryCount = 0;
	}

	static void resetRealDir(DirRecord& rec) { free(rec.realDirPath); rec.realDirPath = nullptr; rec.realDirChecked = false; }

	static void freeRecord(DirRecord& rec) { freeEntries(rec); resetRealDir(rec); free(rec.dirPath); rec.dirPath = nullptr; rec.dirLen = 0; }

	DirRecord* findDir(const char* dir, size_t normLen, uint32_t dHash)
	{
		for (size_t i = 0; i < _dirCount; ++i) {
			DirRecord& rec = _dirs[i];
			if (rec.dirHash == dHash && rec.dirLen == normLen && memcmp(rec.dirPath, dir, normLen) == 0)
				return &rec;
		}
		return nullptr;
	}

	DirRecord* allocDir(const char* dir, size_t normLen, uint32_t dHash)
	{
		char* copy = (char*)malloc(normLen + 1);
		if (copy == nullptr) return nullptr;
		memcpy(copy, dir, normLen);
		copy[normLen] = '\0';
		DirRecord& rec = _dirs[_dirCount++];
		memset(&rec, 0, sizeof(rec));
		rec.dirPath = copy;
		rec.dirLen = normLen;
		rec.dirHash = dHash;
		return &rec;
	}

	static bool insertEntry(DirRecord& rec, const char* name, size_t len)
	{
		if (len == 0 || len > 65535 || rec.entryCount >= kMaxEntriesPerDir)
			return false;
		if (rec.arenaUsed + len + 1 > rec.arenaCap) {
			if (len + 1 > kMaxArenaBytes || rec.arenaUsed > kMaxArenaBytes - (len + 1))
				return false;
			size_t nextCap = rec.arenaCap == 0 ? 512 : rec.arenaCap * 2;
			while (nextCap < rec.arenaUsed + len + 1)
				nextCap *= 2;
			if (nextCap > kMaxArenaBytes)
				nextCap = kMaxArenaBytes;
			char* nextArena = (char*)malloc(nextCap);
			if (nextArena == nullptr)
				return false;
			if (rec.arena != nullptr && rec.arenaUsed != 0)
				memcpy(nextArena, rec.arena, rec.arenaUsed);
			free(rec.arena);
			rec.arena = nextArena;
			rec.arenaCap = nextCap;
		}
		if ((rec.entryCount + 1) * 2 > rec.slotsCap) {
			size_t nextSlotsCap = rec.slotsCap == 0 ? 32 : rec.slotsCap * 2;
			Slot* nextSlots = (Slot*)calloc(nextSlotsCap, sizeof(Slot));
			if (nextSlots == nullptr)
				return false;
			const size_t mask = nextSlotsCap - 1;
			for (size_t i = 0; i < rec.slotsCap; ++i) {
				if (rec.slots[i].offsetPlusOne == 0)
					continue;
				size_t idx = rec.slots[i].hash & mask;
				while (nextSlots[idx].offsetPlusOne != 0)
					idx = (idx + 1) & mask;
				nextSlots[idx] = rec.slots[i];
			}
			free(rec.slots);
			rec.slots = nextSlots;
			rec.slotsCap = nextSlotsCap;
		}
		const uint32_t h = fnv1a(name, len);
		const size_t mask = rec.slotsCap - 1;
		size_t idx = h & mask;
		while (rec.slots[idx].offsetPlusOne != 0) {
			const Slot& s = rec.slots[idx];
			if (s.hash == h && s.len == len && memcmp(rec.arena + (s.offsetPlusOne - 1), name, len) == 0)
				return true;
			idx = (idx + 1) & mask;
		}
		const size_t offset = rec.arenaUsed;
		memcpy(rec.arena + offset, name, len);
		rec.arena[offset + len] = '\0';
		rec.arenaUsed += len + 1;
		rec.slots[idx] = { h, (uint32_t)(offset + 1), (uint32_t)len };
		++rec.entryCount;
		return true;
	}

	static bool containsEntry(const DirRecord& rec, const char* name, size_t len)
	{
		if (rec.slotsCap == 0 || rec.entryCount == 0)
			return false;
		const uint32_t h = fnv1a(name, len);
		const size_t mask = rec.slotsCap - 1;
		for (size_t idx = h & mask;; idx = (idx + 1) & mask) {
			const Slot& s = rec.slots[idx];
			if (s.offsetPlusOne == 0)
				return false;
			if (s.hash == h && s.len == len && memcmp(rec.arena + (s.offsetPlusOne - 1), name, len) == 0)
				return true;
		}
	}

	static void updateRealDir(DirRecord& rec)
	{
		resetRealDir(rec);
		rec.realDirChecked = true;
		char resolved[PATH_MAX];
		if (Ops::realPathDir(rec.dirPath, resolved, sizeof(resolved))) {
			size_t rLen = strlen(resolved);
			while (rLen > 1 && resolved[rLen - 1] == '/')
				--rLen;
			if (rLen != rec.dirLen || memcmp(resolved, rec.dirPath, rLen) != 0) {
				rec.realDirPath = (char*)malloc(rLen + 1);
				if (rec.realDirPath != nullptr) {
					memcpy(rec.realDirPath, resolved, rLen);
					rec.realDirPath[rLen] = '\0';
				}
			}
		}
	}

	void refreshDir(DirRecord& rec)
	{
		struct stat st;
		if (Ops::statDir(rec.dirPath, &st) != 0) {
			const int err = errno;
			freeEntries(rec);
			resetRealDir(rec);
			// Only cache non-existence for ENOENT; EPERM/EACCES/ENOTDIR/etc. fail open so loadPhase5load reports exact diagnostics.
			rec.exists = (err != ENOENT);
			rec.complete = (err == ENOENT);
			rec.validatedEpoch = _epoch;
			return;
		}
		if (!S_ISDIR(st.st_mode)) {
			freeEntries(rec);
			resetRealDir(rec);
			rec.exists = true;
			rec.complete = false;
			rec.validatedEpoch = _epoch;
			return;
		}
		int64_t mSec = 0, mNsec = 0, cSec = 0, cNsec = 0;
		statTimes(st, mSec, mNsec, cSec, cNsec);
		if (rec.exists && rec.complete && rec.dev == st.st_dev && rec.ino == st.st_ino
			&& rec.mtimeSec == mSec && rec.mtimeNsec == mNsec
			&& rec.ctimeSec == cSec && rec.ctimeNsec == cNsec) {
			rec.validatedEpoch = _epoch;
			return;
		}
		freeEntries(rec); resetRealDir(rec);
		rec.exists = true; rec.complete = false;
		rec.dev = st.st_dev; rec.ino = st.st_ino;
		rec.mtimeSec = mSec; rec.mtimeNsec = mNsec; rec.ctimeSec = cSec; rec.ctimeNsec = cNsec;
		DIR* dirp = Ops::openDir(rec.dirPath);
		if (dirp == nullptr) { rec.validatedEpoch = _epoch; return; }
		bool ok = true; struct dirent entry; struct dirent* entp = nullptr;
		while (true) {
			if (Ops::readDirEntry(dirp, &entry, &entp) != 0) { ok = false; break; }
			if (entp == nullptr) break;
			const char* name = entp->d_name;
			if (name[0] == '\0' || (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0')))) continue;
			if (!insertEntry(rec, name, strlen(name))) { ok = false; break; }
		}
		Ops::closeDir(dirp);
		if (!ok) { freeEntries(rec); rec.complete = false; } else { rec.complete = true; }
		rec.validatedEpoch = _epoch;
	}
};

#endif // __DYLD_SEARCH_DIR_CACHE_H__
