// Clean-room host unit & microbenchmark tests for SearchDirCache.
#include "SearchDirCache.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <unordered_map>
#include <vector>

namespace {

struct MockDir {
	bool exists = false, isDir = true, failOpen = false, failRead = false;
	int statErrno = ENOENT;
	dev_t dev = 1; ino_t ino = 1;
	int64_t mtimeSec = 1000, mtimeNsec = 0, ctimeSec = 1000, ctimeNsec = 0;
	std::string realPath;
	std::vector<std::string> entries;
};

struct MockState {
	std::unordered_map<std::string, MockDir> dirs;
	size_t statCalls = 0, openCalls = 0, readCalls = 0, closeCalls = 0, realpathCalls = 0;
	void resetCounts() { statCalls = openCalls = readCalls = closeCalls = realpathCalls = 0; }
};

static MockState* gMock = nullptr;

struct MockDirHandle {
	const MockDir* dir = nullptr;
	size_t idx = 0;
};

struct MockOps {
	static int statDir(const char* path, struct stat* st)
	{
		++gMock->statCalls;
		auto it = gMock->dirs.find(path);
		if (it == gMock->dirs.end() || !it->second.exists) {
			errno = (it != gMock->dirs.end()) ? it->second.statErrno : ENOENT;
			return -1;
		}
		memset(st, 0, sizeof(*st));
		st->st_dev = it->second.dev;
		st->st_ino = it->second.ino;
		st->st_mode = it->second.isDir ? (S_IFDIR | 0755) : (S_IFREG | 0644);
#if defined(__APPLE__)
		st->st_mtimespec.tv_sec = (time_t)it->second.mtimeSec;
		st->st_mtimespec.tv_nsec = (long)it->second.mtimeNsec;
		st->st_ctimespec.tv_sec = (time_t)it->second.ctimeSec;
		st->st_ctimespec.tv_nsec = (long)it->second.ctimeNsec;
#else
		st->st_mtim.tv_sec = (time_t)it->second.mtimeSec;
		st->st_mtim.tv_nsec = (long)it->second.mtimeNsec;
		st->st_ctim.tv_sec = (time_t)it->second.ctimeSec;
		st->st_ctim.tv_nsec = (long)it->second.ctimeNsec;
#endif
		return 0;
	}

	static DIR* openDir(const char* path)
	{
		++gMock->openCalls;
		auto it = gMock->dirs.find(path);
		if (it == gMock->dirs.end() || !it->second.exists || !it->second.isDir || it->second.failOpen)
			return nullptr;
		auto* h = new MockDirHandle{&it->second, 0};
		return reinterpret_cast<DIR*>(h);
	}

	static int readDirEntry(DIR* dirp, struct dirent* entry, struct dirent** result)
	{
		++gMock->readCalls;
		auto* h = reinterpret_cast<MockDirHandle*>(dirp);
		if (h->dir->failRead) {
			*result = nullptr;
			return EIO;
		}
		if (h->idx >= h->dir->entries.size()) {
			*result = nullptr;
			return 0;
		}
		const std::string& name = h->dir->entries[h->idx++];
		memset(entry, 0, sizeof(*entry));
		snprintf(entry->d_name, sizeof(entry->d_name), "%s", name.c_str());
		*result = entry;
		return 0;
	}

	static int closeDir(DIR* dirp)
	{
		++gMock->closeCalls;
		delete reinterpret_cast<MockDirHandle*>(dirp);
		return 0;
	}

	static bool realPathDir(const char* path, char* out, size_t outSize)
	{
		++gMock->realpathCalls;
		auto it = gMock->dirs.find(path);
		if (it == gMock->dirs.end() || !it->second.exists)
			return false;
		const std::string& rp = it->second.realPath.empty() ? it->first : it->second.realPath;
		if (rp.size() + 1 > outSize)
			return false;
		memcpy(out, rp.c_str(), rp.size() + 1);
		return true;
	}
};

static double nowMs() { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6; }
static void rmTree(const std::string& p) {
	DIR* d = opendir(p.c_str());
	if (!d) { unlink(p.c_str()); rmdir(p.c_str()); return; }
	struct dirent* e;
	while ((e = readdir(d)) != nullptr) {
		if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
		rmTree(p + "/" + e->d_name);
	}
	closedir(d); rmdir(p.c_str());
}
static void touchFile(const std::string& p) { int fd = open(p.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0644); assert(fd >= 0); close(fd); }

static void testExtractFirstComponent()
{
	const char* comp = nullptr;
	size_t len = 0;
	bool hasSlash = false;

	assert(SearchDirCache<>::extractFirstComponent("Foo.framework/Versions/A/Foo", comp, len, hasSlash));
	assert(hasSlash);
	assert(len == 13 && memcmp(comp, "Foo.framework", 13) == 0);

	assert(SearchDirCache<>::extractFirstComponent("libfoo.dylib", comp, len, hasSlash));
	assert(!hasSlash);
	assert(len == 12 && memcmp(comp, "libfoo.dylib", 12) == 0);

	assert(!SearchDirCache<>::extractFirstComponent(nullptr, comp, len, hasSlash));
	assert(!SearchDirCache<>::extractFirstComponent("", comp, len, hasSlash));
	assert(!SearchDirCache<>::extractFirstComponent("/abs/path", comp, len, hasSlash));
	assert(!SearchDirCache<>::extractFirstComponent(".", comp, len, hasSlash));
	assert(!SearchDirCache<>::extractFirstComponent("..", comp, len, hasSlash));
	assert(!SearchDirCache<>::extractFirstComponent("./libfoo.dylib", comp, len, hasSlash));
	assert(!SearchDirCache<>::extractFirstComponent("../Frameworks/Foo", comp, len, hasSlash));
	printf("PASS testExtractFirstComponent\n");
}

static void testMockBehavior()
{
	MockState st;
	gMock = &st;
	SearchDirCache<MockOps> cache;

	// 1. Missing directory: 1 stat, 0 opendir across repeated lookups in same epoch
	for (int i = 0; i < 20; ++i)
		assert(!cache.mayContain("/missing/dir", "Foo.framework", 13));
	assert(st.statCalls == 1);
	assert(st.openCalls == 0);

	// 2. Populated directory: 100 lookups -> 1 stat + 1 opendir
	st.resetCounts();
	MockDir d1;
	d1.exists = true;
	d1.ino = 42;
	d1.entries = {".", "..", "CoreUI.framework", "libfoo.dylib", "DanglingLink"};
	st.dirs["/overlay/fw"] = d1;

	for (int i = 0; i < 100; ++i) {
		assert(cache.mayContain("/overlay/fw", "CoreUI.framework", 16));
		assert(cache.mayContain("/overlay/fw/", "libfoo.dylib", 12)); // trailing slash normalized
		assert(cache.mayContain("/overlay/fw", "DanglingLink", 12));
		assert(!cache.mayContain("/overlay/fw", "Absent.framework", 16));
	}
	assert(cache.cachedDirCount() == 2); // "/missing/dir" + "/overlay/fw"
	assert(st.statCalls == 1);
	assert(st.openCalls == 1);
	assert(st.closeCalls == 1);

	// 3. Epoch bump with unchanged metadata: 1 stat, 0 opendir
	st.resetCounts();
	cache.nextEpoch();
	assert(cache.mayContain("/overlay/fw", "CoreUI.framework", 16));
	assert(!cache.mayContain("/overlay/fw", "Absent.framework", 16));
	assert(st.statCalls == 1);
	assert(st.openCalls == 0);

	// 4. Epoch bump with file added + mtime change: re-scans and finds New.framework
	st.resetCounts();
	st.dirs["/overlay/fw"].entries.push_back("New.framework");
	st.dirs["/overlay/fw"].mtimeNsec += 1;
	cache.nextEpoch();
	assert(cache.mayContain("/overlay/fw", "New.framework", 13));
	assert(st.statCalls == 1);
	assert(st.openCalls == 1);

	// 5. Epoch bump with file removed + ctime change: re-scans and returns false
	st.resetCounts();
	st.dirs["/overlay/fw"].entries.pop_back();
	st.dirs["/overlay/fw"].ctimeSec += 1;
	cache.nextEpoch();
	assert(!cache.mayContain("/overlay/fw", "New.framework", 13));
	assert(st.statCalls == 1);
	assert(st.openCalls == 1);

	// 6. realDir resolution is lazy (only when needRealDir=true and item absent)
	st.resetCounts();
	MockDir symDir;
	symDir.exists = true;
	symDir.ino = 77;
	symDir.realPath = "/System/Library/Frameworks";
	symDir.entries = {"OnlyOnDisk.framework"};
	st.dirs["/var/symfw"] = symDir;

	const char* realDir = nullptr;
	assert(cache.mayContainWithRealDir("/var/symfw", "OnlyOnDisk.framework", 20, true, realDir));
	assert(st.realpathCalls == 0);
	assert(!cache.mayContainWithRealDir("/var/symfw", "CacheOnly.framework", 19, true, realDir));
	assert(realDir != nullptr && strcmp(realDir, "/System/Library/Frameworks") == 0);
	assert(st.realpathCalls == 1);
	// Cached on repeat miss in same or unchanged epoch
	assert(!cache.mayContainWithRealDir("/var/symfw", "OtherCache.framework", 20, true, realDir));
	assert(realDir != nullptr && strcmp(realDir, "/System/Library/Frameworks") == 0);
	assert(st.realpathCalls == 1);

	// 7. Fail-open cases: relative dir, root dir, invalid comp, opendir failure, readdir failure
	assert(cache.mayContain("rel/dir", "Absent.framework", 16));
	assert(cache.mayContain("/overlay/fw", ".", 1));
	assert(cache.mayContain("/overlay/fw", "..", 2));
	assert(cache.mayContain("/overlay/fw", "a/b", 3));
	assert(cache.mayContain("/overlay/fw", "", 0));
	assert(cache.mayContain(nullptr, "a", 1));

	MockDir rootD;
	rootD.exists = true;
	rootD.ino = 2;
	rootD.entries = {"usr"};
	st.dirs["/"] = rootD;
	assert(cache.mayContain("/", "usr", 3));
	assert(!cache.mayContain("/", "missing_root_entry", 18));

	MockDir errOpen;
	errOpen.exists = true;
	errOpen.ino = 99;
	errOpen.failOpen = true;
	st.dirs["/err/open"] = errOpen;
	assert(cache.mayContain("/err/open", "Anything", 8));

	MockDir errRead;
	errRead.exists = true;
	errRead.ino = 100;
	errRead.failRead = true;
	errRead.entries = {"A"};
	st.dirs["/err/read"] = errRead;
	assert(cache.mayContain("/err/read", "Anything", 8));

	MockDir permErr; permErr.exists = false; permErr.statErrno = EPERM;
	st.dirs["/err/eperm"] = permErr;
	assert(cache.mayContain("/err/eperm", "Anything", 8));
	MockDir notDir; notDir.exists = true; notDir.isDir = false; notDir.ino = 102;
	st.dirs["/not/a/dir"] = notDir;
	assert(cache.mayContain("/not/a/dir", "Anything", 8));

	// 8. Cap overflow >4096 entries -> complete=false -> returns true
	MockDir bigDir;
	bigDir.exists = true;
	bigDir.ino = 101;
	for (size_t i = 0; i <= SearchDirCache<MockOps>::kMaxEntriesPerDir; ++i)
		bigDir.entries.push_back("f_" + std::to_string(i));
	st.dirs["/big/dir"] = bigDir;
	assert(cache.mayContain("/big/dir", "definitely_not_present", 22));

	// 9. >128 distinct cached dirs -> returns true conservatively
	char dpath[64];
	for (size_t i = 0; i < SearchDirCache<MockOps>::kMaxCachedDirs + 5; ++i) {
		snprintf(dpath, sizeof(dpath), "/many/dir_%zu", i);
		MockDir md;
		md.exists = false;
		st.dirs[dpath] = md;
		bool r = cache.mayContain(dpath, "Missing", 7);
		if (cache.cachedDirCount() == SearchDirCache<MockOps>::kMaxCachedDirs && i >= SearchDirCache<MockOps>::kMaxCachedDirs) {
			// New overflow dir must fail open (return true)
			assert(r);
		}
	}
	assert(cache.cachedDirCount() == SearchDirCache<MockOps>::kMaxCachedDirs);

	printf("PASS testMockBehavior\n");
}

	// Bench: 11 search dirs, 600 lookups each = 6,600 probes

static void testPosixRealFsAndBench()
{
	char tmpl[] = "/tmp/search_dir_cache_test_XXXXXX";
	char* root = mkdtemp(tmpl);
	assert(root != nullptr);
	std::string base(root);

	std::string fwDir = base + "/Frameworks";
	assert(mkdir(fwDir.c_str(), 0755) == 0);
	std::string presentFw = fwDir + "/Real.framework";
	assert(mkdir(presentFw.c_str(), 0755) == 0);
	std::string linkDir = base + "/LinkFrameworks";
	assert(symlink(fwDir.c_str(), linkDir.c_str()) == 0);

	SearchDirCache<> cache;
	assert(cache.mayContain(fwDir.c_str(), "Real.framework", 14));
	assert(!cache.mayContain(fwDir.c_str(), "Ghost.framework", 15));

	const char* realDir = nullptr;
	assert(!cache.mayContainWithRealDir(linkDir.c_str(), "Ghost.framework", 15, true, realDir));
	assert(realDir != nullptr && strcmp(realDir, fwDir.c_str()) == 0);

	// Create a new file on disk (force distinct ns timestamp so instant creates within same tick also invalidate or bump epoch)
	std::string addedFw = fwDir + "/Added.framework";
	assert(mkdir(addedFw.c_str(), 0755) == 0);
	struct timespec times[2] = {{2000000000, 123456}, {2000000000, 123456}};
	assert(utimensat(AT_FDCWD, fwDir.c_str(), times, 0) == 0);
	cache.nextEpoch();
	assert(cache.mayContain(fwDir.c_str(), "Added.framework", 15));

	// Microbenchmark: 11 search dirs (some missing, some sparse, one with 40 files), 600 lookups each = 6,600 probes
	std::vector<std::string> searchDirs;
	for (int d = 0; d < 11; ++d) {
		std::string sd = base + "/search_" + std::to_string(d);
		searchDirs.push_back(sd);
		if (d < 8) {
			assert(mkdir(sd.c_str(), 0755) == 0);
			int nFiles = (d == 0) ? 40 : ((d < 4) ? 5 : 0);
			for (int f = 0; f < nFiles; ++f)
				touchFile(sd + "/Item_" + std::to_string(f) + ".dylib");
		}
	}
	std::vector<std::string> probes;
	probes.reserve(600);
	for (int i = 0; i < 600; ++i)
		probes.push_back("ProbeLib_" + std::to_string(i) + ".dylib");

	volatile int dummy = 0;
	struct stat st;
	double t0 = nowMs();
	for (const auto& sd : searchDirs) {
		for (const auto& p : probes) {
			std::string full = sd + "/" + p;
			if (::stat(full.c_str(), &st) == 0)
				dummy += 1;
		}
	}
	double tRawMs = nowMs() - t0;

	SearchDirCache<> benchCache;
	double t1 = nowMs();
	for (const auto& sd : searchDirs) {
		for (const auto& p : probes) {
			if (benchCache.mayContain(sd.c_str(), p.c_str(), p.size())) {
				std::string full = sd + "/" + p;
				if (::stat(full.c_str(), &st) == 0)
					dummy += 1;
			}
		}
	}
	double tCachedMs = nowMs() - t1;
	(void)dummy;

	printf("PASS testPosixRealFsAndBench: 6600 probes raw_stat=%.3f ms cached=%.3f ms (%.2fx)\n",
	       tRawMs, tCachedMs, tCachedMs > 0.0 ? tRawMs / tCachedMs : 0.0);

	rmTree(base);
}

} // namespace

int main()
{
	testExtractFirstComponent();
	testMockBehavior();
	testPosixRealFsAndBench();
	printf("ALL SearchDirCache TESTS PASS\n");
	return 0;
}
