#!/usr/bin/env python3
"""Host test of mapSplitCachePrivate (dyld3/SharedCacheRuntime.cpp) on the synthetic split caches of
tests/gen-split-cache-fixture.py. Synthetic data only, no Apple content.

The function is cut out of the source file, wrapped in a few stubs for the Darwin pieces it uses, compiled with the host
C++ compiler and run on each variant of the generator and on a few edits of the valid cache. A valid cache must map, with
the counts, every slot value and the protections the generator's manifest lists, the load address and the path; every
malformed one must be refused with the expected message; so must a region that is already occupied. The cache maps at its
own address (0x180000000), which must be free in the test process, and the host page size must be at most 16 KiB.

Authenticated entries are tested in both modes. Left alone (kSplitCacheAuthLeaveAlone) they must keep their on-disk word. Signed
(the default) every authenticated slot is checked by a forked child that authenticates it with the PAC instructions (autia/autda,
with a modifier built here from the manifest, not by the code under test) and must get back exactly the target; wrong modifiers and
wrong keys must be rejected. That part runs only on an arm64 host whose CPU has pointer authentication, and says SKIP otherwise.
The host check of the auxiliary vector is run on fabricated vectors. No key is ever set or changed.

The writer of the pre-rebased file (splitWritePrerebased) is run on synthetic mappings with its syscalls (write, fsync, rename, unlink,
statfs, flock) behind stubs that log the call order and inject ENOSPC, a kill, a low free-space report or a planted temp file.

Usage: python3 -I tests/split-cache-mapper.py [checkout]
"""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

root = os.path.realpath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
src = open(f"{root}/dyld3/SharedCacheRuntime.cpp").read()
generator = open(f"{root}/tests/gen-split-cache-fixture.py").read()
reservation = re.search(r"^class DarlingCacheReservation \{.*?^\};", src, re.S | re.M)
mapper = re.search(r"^static const uint32_t kDyldSplitMaxFileMappings.*?(?=^#endif // DARLING$)", src, re.S | re.M)
stats = re.search(r"^enum SplitCacheAuthMode \{.*?^struct SplitCacheMapStats \{.*?^\};.*?^struct SplitCacheRebasedOptions \{.*?^\};", open(f"{root}/dyld3/SharedCacheRuntime.h").read(), re.S | re.M)
sign_pointer = re.search(r"^#if !__has_feature\(ptrauth_calls\).*?^uint64_t MachOLoaded::ChainedFixupPointerOnDisk::Arm64e::signPointer\(uint64_t unsignedAddr.*?^\}", open(f"{root}/dyld3/MachOLoaded.cpp").read(), re.S | re.M)
prerebased_version = int(re.search(r"kDyldPrerebasedVersion = (\d+);", open(f"{root}/dyld3/shared-cache/dyld_cache_prerebased.h").read()).group(1))
variants = re.search(r"^VARIANTS = \[(.*?)\]", generator, re.S | re.M)
if not (reservation and mapper and stats and variants and sign_pointer):
    sys.exit("FAIL: the code to test was not found in dyld3/SharedCacheRuntime.cpp, dyld3/MachOLoaded.cpp or tests/gen-split-cache-fixture.py")

# What a variant of the generator must do: None = map, else a part of the error message. The variants that only break what
# the legacy preflight checks (the code signature) are not looked at by this function and map.
EXPECT = {
    "valid": None, "data_second_mapping": None, "two_slid_mappings": None, "bad_codesig": None, "sig_before_eof": None, "sig_inside_mapping": None,
    "bad_uuid": "sub-cache does not match the main file",
    "bad_vm_offset": "sub-cache vm offset does not match its first mapping",
    "main_overlap": "mappings overlap", "sub_overlap": "mappings overlap",
    "short_sub_file": "mapping lies outside its file",
    "suffix_slash": "sub-cache file suffix is invalid",
    "main_not_split": "main file header is invalid",
    "bad_mapping_offset": "main file mapping tables disagree",
    "main_mapping_offset": "file does not start with its header",
    "sub_first_mapping_offset": "file does not start with its header",
    "main_wrong_start": "does not map its header tables at the region start",
    "image_table_outside": "does not map its header tables at the region start",
    "main_count_mismatch": "does not map its header tables at the region start",
    "bad_alignment": "mapping is empty or misaligned",
    "sub_bad_magic": "sub-cache does not match the main file", "sub_bad_platform": "sub-cache does not match the main file",
    "sub_wx_prot": "mapping protections are invalid", "sub_bad_prot_bits": "mapping protections are invalid",
    "main_wx": "mapping protections are invalid",
    "slide_outside_file": "slide info lies outside its file",
    "sub_outside_region": "mapping lies outside the shared region",
    "chain_start_unaligned": "chain start is misaligned",
    "page_starts_range": "covers more pages than its mapping",
    "page_starts_truncated": "page_starts exceed the slide info",
    "chain_leaves_page": "chain leaves its page",
    "chain_start_outside": "chain starts outside its page",
    "unknown_slide_version": "unknown version",
    "target_outside_region": "target lies outside the cache region",
    "bad_page_size": "invalid page size",
}
# Refused only when authenticated entries are signed: leaving them alone never computes their target.
EXPECT_SIGNING = {"auth_target_outside_region": "target lies outside the cache region"}
EXPECT["auth_target_outside_region"] = None
if set(EXPECT) != set(re.findall(r'"([a-z_0-9]+)"', variants.group(1))):
    sys.exit("FAIL: EXPECT and the generator's VARIANTS differ")

# Edits of the valid cache: (name, file, function that edits the bytes, message). Offsets match the generator's
# header: mappingWithSlide 0x138/0x13c, subCacheArray 0x188/0x18c, sharedRegion 0xe0/0xe8, magic 0.
def put32(off, value): return lambda b: b.__setitem__(slice(off, off + 4), struct.pack("<I", value))
def add64(off, delta): return lambda b: b.__setitem__(slice(off, off + 8), struct.pack("<Q", struct.unpack_from("<Q", b, off)[0] + delta))
def first_suffix(data): return struct.unpack_from("<I", data, 0x188)[0] + 24
TAMPER = [
    ("region_size_unaligned", "cache", add64(0xE8, 1), "main file header is invalid"),
    ("region_start_unaligned", "cache", add64(0xE0, 8), "main file header is invalid"),
    ("region_start_zero", "cache", lambda b: b.__setitem__(slice(0xE0, 0xE8), bytes(8)), "main file header is invalid"),
    ("region_size_zero", "cache", lambda b: b.__setitem__(slice(0xE8, 0xF0), bytes(8)), "main file header is invalid"),
    ("main_wrong_magic", "cache", lambda b: b.__setitem__(slice(0, 7), b"xyld_v1"), "file has wrong magic"),
    ("sub_cache_count_33", "cache", put32(0x18C, 33), "main file header is invalid"),
    ("sub_cache_table_outside", "cache", put32(0x188, 0x7FFFFFF0), "main file header is invalid"),
    ("mapping_count_zero", "cache", put32(0x13C, 0), "invalid mapping count"),
    ("mapping_count_17", "cache", put32(0x13C, 17), "invalid mapping count"),
    ("mapping_table_outside", "cache", put32(0x138, 0x7FFFFFF8), "mapping table lies outside its file"),
    ("mapping_table_misaligned", "cache", lambda b: put32(0x138, struct.unpack_from("<I", b, 0x138)[0] + 4)(b), "mapping table lies outside its file"),
    ("suffix_empty", "cache", lambda b: b.__setitem__(slice(first_suffix(b), first_suffix(b) + 32), bytes(32)), "sub-cache file suffix is invalid"),
    ("suffix_not_terminated", "cache", lambda b: b.__setitem__(slice(first_suffix(b), first_suffix(b) + 32), b"A" * 32), "sub-cache file suffix is invalid"),
    ("main_too_small", "cache", lambda b: b.__delitem__(slice(100, None)), "file header unreadable"),
    ("init_exceeds_max_prot", "cache.01", put32(0x280 + 48, 1), "mapping protections are invalid"),
    ("exec_with_slide_info", "cache.02.dylddata", lambda b: b.__setitem__(slice(0x280 + 48, 0x280 + 56), struct.pack("<II", 5, 1)), "mapping protections are invalid"),
]

# Function-like, so the struct tag statfs and the harness's own helpers are untouched; defined after every system header.
macros = """#define write(...) stub_write(__VA_ARGS__)
#define fsync(...) stub_fsync(__VA_ARGS__)
#define renameat(...) stub_renameat(__VA_ARGS__)
#define flock(...) stub_flock(__VA_ARGS__)
#define unlinkat(...) stub_unlinkat(__VA_ARGS__)
#define fstatfs(...) stub_fstatfs(__VA_ARGS__)
#define mmap(...) stub_mmap(__VA_ARGS__)
#define mprotect(...) stub_mprotect(__VA_ARGS__)
"""

harness = r'''
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#if defined(__aarch64__)
#include <sys/auxv.h>
#endif
#include <assert.h>
#include <errno.h>
#include <dirent.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/resource.h>
#if defined(__aarch64__)
#include <sys/prctl.h>
#endif
#include "dyld_cache_split.h"
#include "dyld_cache_prerebased.h"
#ifndef __has_feature
#define __has_feature(x) 0
#endif
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define DARLING 1
struct DyldSharedCache { dyld_cache_header header; };
namespace dyld { void log(const char* format, ...) __attribute__((format(printf, 1, 2))); void log(const char* format, ...) { va_list a; va_start(a, format); vprintf(format, a); va_end(a); } }

// Syscall stubs for the writer: STUB_TRACE gets one "pid op" line per call; STUB_KILL_AFTER / STUB_ENOSPC_AFTER act once that many
// bytes were written, STUB_DELAY_MS pauses at the first write, STUB_FREE is the free bytes statfs reports (default: plenty),
// STUB_SHORT makes writes short (half) and interrupted once, STUB_ZERO makes them return 0,
// STUB_EUID is the real euid the writer sees (every owner check compares against it), STUB_DIR_UID / STUB_FILE_UID the real owner of a directory / of any other file (the
// Linux fstat and geteuid it makes through __linux_syscall, which the stub runs on the host kernel: so its syscall numbers and the
// offset of st_uid are checked against the host's own struct stat),
// STUB_PLANT recreates the temp file right after it was unlinked.
static void stubTrace(const char* op) { const char* t = getenv("STUB_TRACE"); if ( !t ) return; int fd = ::open(t, O_WRONLY | O_APPEND | O_CREAT, 0600); char b[64]; int n = snprintf(b, sizeof b, "%d %s\n", (int)getpid(), op); (void)!::write(fd, b, n); ::close(fd); }
static long long stubEnv(const char* n) { const char* v = getenv(n); return v ? atoll(v) : -1; }
static ssize_t stub_write(int fd, const void* p, size_t n) { stubTrace("write"); static long long total = -1; if ( total < 0 ) { total = 0; if ( stubEnv("STUB_DELAY_MS") > 0 ) usleep(stubEnv("STUB_DELAY_MS") * 1000); }
    if ( stubEnv("STUB_KILL_AFTER") >= 0 && total >= stubEnv("STUB_KILL_AFTER") ) raise(SIGKILL);
    if ( stubEnv("STUB_ENOSPC_AFTER") >= 0 && total >= stubEnv("STUB_ENOSPC_AFTER") ) { errno = ENOSPC; return -1; }
    static bool interrupted = false; if ( getenv("STUB_SHORT") && !interrupted ) { interrupted = true; errno = EINTR; return -1; }
    if ( getenv("STUB_ZERO") ) return 0;
    if ( getenv("STUB_SHORT") && n > 1 ) n = n / 2;
    ssize_t w = ::write(fd, p, n); if ( w > 0 ) total += w; return w; }
extern "C" int __linux_syscall(int nr, long a1, long a2, long a3, long a4, long a5, long a6) {
    if ( nr == SYS_geteuid && stubEnv("STUB_EUID") >= 0 ) return (int)stubEnv("STUB_EUID");
    long r = ::syscall(nr, a1, a2, a3, a4, a5, a6);
    if ( r != 0 || nr != SYS_fstat ) return r == -1 ? -errno : (int)r;
    struct stat* st = (struct stat*)a2; const char* uid = getenv(S_ISDIR(st->st_mode) ? "STUB_DIR_UID" : "STUB_FILE_UID");
    if ( uid ) st->st_uid = (uid_t)atoi(uid);
    return 0; }
static int stub_fsync(int fd) { stubTrace("fsync"); return ::fsync(fd); }
static int stub_renameat(int da, const char* a, int db, const char* b) { stubTrace("rename"); return ::renameat(da, a, db, b); }
// STUB_NOGEN=1 makes the lock busy while the mapper runs (so a miss does not generate a file; the harness's own write after it is
// unaffected), STUB_FLOCK_DELAY_MS pauses before taking the lock, so another process can finish its file first.
static bool mapperRunning = false;
static int stub_flock(int fd, int op) { stubTrace("flock"); if ( stubEnv("STUB_FLOCK_DELAY_MS") > 0 ) usleep(stubEnv("STUB_FLOCK_DELAY_MS") * 1000);
    if ( mapperRunning && stubEnv("STUB_NOGEN") == 1 ) { errno = EWOULDBLOCK; return -1; }
    return ::flock(fd, op); }
static int stub_unlinkat(int d, const char* p, int f) { stubTrace("unlink"); int r = ::unlinkat(d, p, f); if ( getenv("STUB_PLANT") && strstr(p, ".tmp") ) close(::openat(d, p, O_WRONLY | O_CREAT, 0644)); return r; }
static int stub_fstatfs(int d, struct statfs* s) { stubTrace("statfs"); int r = ::fstatfs(d, s); s->f_bsize = 4096; s->f_bavail = (stubEnv("STUB_FREE") >= 0 ? (fsblkcnt_t)stubEnv("STUB_FREE") : (fsblkcnt_t)1 << 40) / 4096; return r; }
// Failure injection for the pre-rebased mappings: STUB_FAIL_MAP is the address of the mapping to fail (hex), STUB_FAIL_KIND "mmap"
// refuses the mmap of the file there, "mprotect" refuses the mprotect of that file mapping (a slid mapping is never EXEC: the validator
// rejects slide info with EXEC, so a noexec refusal cannot happen); STUB_FAIL_SOURCE also refuses the mmap of the source file at that address.
static bool backedByRebased(const void* address, char* perms = nullptr) { FILE* f = fopen("/proc/self/maps", "r"); char l[512]; bool r = false; unsigned long long s, e; char p[8] = "";
    while ( f && fgets(l, sizeof l, f) ) if ( sscanf(l, "%llx-%llx %7s", &s, &e, p) == 3 && (unsigned long long)(uintptr_t)address >= s && (unsigned long long)(uintptr_t)address < e ) { r = strstr(l, ".rebased") != nullptr; if ( perms ) strcpy(perms, p); }
    if ( f ) { fclose(f); }
    return r; }
static bool failTarget(const void* a) { const char* t = getenv("STUB_FAIL_MAP"); return t && strtoull(t, nullptr, 16) == (unsigned long long)(uintptr_t)a; }
static void* stub_mmap(void* a, size_t n, int prot, int flags, int fd, off_t off) {
    if ( fd >= 0 && failTarget(a) ) { char link[64], path[256]; snprintf(link, sizeof link, "/proc/self/fd/%d", fd); ssize_t k = readlink(link, path, sizeof path - 1); path[k > 0 ? k : 0] = 0;
        const bool rebased = strstr(path, ".rebased") != nullptr; const char* kind = getenv("STUB_FAIL_KIND");
        if ( (rebased && kind && strcmp(kind, "mmap") == 0) || (!rebased && getenv("STUB_FAIL_SOURCE")) ) { errno = rebased ? ENOMEM : EIO; return MAP_FAILED; } }
    return ::mmap(a, n, prot, flags, fd, off); }
static int stub_mprotect(void* a, size_t n, int prot) {
    const char* kind = getenv("STUB_FAIL_KIND");
    if ( kind && failTarget(a) && backedByRebased(a) && strcmp(kind, "mprotect") == 0 ) { errno = EPERM; return -1; }
    return ::mprotect(a, n, prot); }
namespace dyld3 {
struct SharedCacheLoadInfo { const DyldSharedCache* loadAddress; long slide; const char* errorMessage; char path[256]; };
// SPLIT_TEST_AUXV stands in for the host's auxiliary vector, so that hosts with and without pointer authentication can be simulated.
static inline int open(const char* p, int f, int m) { const char* fake = getenv("SPLIT_TEST_AUXV"); return ::open((fake != nullptr && strcmp(p, "/proc/self/auxv") == 0) ? fake : p, f, m); }
static inline bool cacheRangeContains(uint64_t s, uint64_t l, uint64_t a, uint64_t z) { return dyld_cache_range_contains(s, l, a, z); }
struct MachOLoaded { struct ChainedFixupPointerOnDisk { struct Arm64e { static uint64_t signPointer(uint64_t, void*, bool, uint16_t, uint8_t); }; }; };
''' + sign_pointer.group(0) + r'''
''' + macros + stats.group(0) + "\n" + reservation.group(0) + "\n" + mapper.group(0) + r'''
bool mapSplitCachePrivate(const char*, bool, SharedCacheLoadInfo*, SplitCacheMapStats*, SplitCacheAuthMode, const SplitCacheRebasedOptions*);
}

static unsigned openFdCount() { unsigned n = 0; DIR* d = opendir("/proc/self/fd"); while ( readdir(d) ) ++n; closedir(d); return n; }

#if defined(__aarch64__)
// AUTIA / AUTDA x0, x1 as raw words, written here and not taken from the code under test. Without FPAC a wrong signature
// gives a poisoned pointer, with FPAC the instruction traps: the child process turns both into "rejected".
static bool authenticates(uint64_t value, uint64_t modifier, bool data, uint64_t expected)
{
    fflush(stdout);
    const pid_t child = fork();
    if ( child == 0 ) {
        register uint64_t r0 __asm__("x0") = value;
        register uint64_t r1 __asm__("x1") = modifier;
        if ( data )
            __asm__ volatile(".inst 0xDAC11820" : "+r"(r0) : "r"(r1));
        else
            __asm__ volatile(".inst 0xDAC11020" : "+r"(r0) : "r"(r1));
        _exit(r0 == expected ? 0 : 1);
    }
    int status = 0;
    waitpid(child, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
#endif

// The pre-rebased decision: REB_DIR gives the option (REB_POLICY, REB_UUID the byte dyld's UUID is filled with), REB_WRITE writes
// the file from the eager result with the key the mapper built, REB_NOPAC disables the PAC keys first (as mldr does), and the
// memory of the region is hashed so that runs can be compared.
// argv: cache path, manifest path, mode, optional "occupy" (something already lives in the region). The modes: "leave" maps
// with kSplitCacheAuthLeaveAlone, "sign" with the default, "probe" only prints whether this CPU has pointer authentication
// (asked of the kernel here, not of the code under test). Prints "error=<message>" and whether the region is still free, or the
// counts, the load address and path, the permissions of the mappings in the region, the number of words checked and wrong,
// and, when signing, how many authenticated slots accepted their own modifier and how many wrong ones were rejected.
int main(int argc, char** argv)
{
    if ( strcmp(argv[3], "probe") == 0 ) {
#if defined(__aarch64__)
        printf("pac=%d\n", (getauxval(AT_HWCAP) & (1UL << 30)) != 0);
#else
        printf("pac=0\n");
#endif
        return 0;
    }
    if ( strcmp(argv[3], "write") == 0 ) {
        // argv: dir, file name, "write", optional RLIMIT_FSIZE. Three synthetic mappings (the middle one not 16 KiB aligned) filled with
        // a pattern the test recomputes; prints whether the writer reported success and whether the memory is still the pattern.
        signal(SIGXFSZ, SIG_IGN);
        if ( argc > 4 ) { rlimit r = { (rlim_t)atoll(argv[4]), (rlim_t)atoll(argv[4]) }; setrlimit(RLIMIT_FSIZE, &r); }
        static const uint64_t sizes[3] = { 0x8000, 0x5000, 0x4000 };
        dyld_prerebased_key key;
        dyld_prerebased_key_init(&key);
        memset(key.dyldUuid, 0xd1, 16); memset(key.mainUuid, 0xa1, 16);
        key.regionStart = 0x190000000ULL; key.regionSize = 0x1000000; key.pacMode = kDyldPrerebasedPacIdentity; key.hostPage = 16384;
        if ( getenv("WRITE_POLICY") ) key.policyHash = atoll(getenv("WRITE_POLICY"));
        dyld_prerebased_source source; memset(&source, 0, sizeof source); source.size = 1;
        dyld_prerebased_key_add_source(&key, source);
        for (unsigned i = 0; i != 3; ++i) {
            const uint64_t address = 0x190000000ULL + i * 0x100000ULL;
            uint8_t* m = (uint8_t*)mmap((void*)address, sizes[i], PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0);
            if ( m == MAP_FAILED ) return 2;
            for (uint64_t j = 0; j != sizes[i]; ++j) m[j] = (uint8_t)(j * 131 + i * 7);
            dyld_prerebased_map map; memset(&map, 0, sizeof map);
            map.address = address; map.size = sizes[i]; map.valueAdd = key.regionStart; map.pageSize = 4096;
            dyld_prerebased_key_add_map(&key, map);
        }
        auto openFds = [] { unsigned n = 0; DIR* d = opendir("/proc/self/fd"); while ( readdir(d) ) ++n; closedir(d); return n; };
        const unsigned fdsBefore = openFds();
        const bool ok = dyld3::splitWritePrerebased(argv[1], argv[2], key);
        const bool fdsSame = openFds() == fdsBefore;
        bool intact = true;
        for (unsigned i = 0; i != 3; ++i)
            for (uint64_t j = 0; j != sizes[i]; ++j) intact &= ((const uint8_t*)(0x190000000ULL + i * 0x100000ULL))[j] == (uint8_t)(j * 131 + i * 7);
        printf("written=%d memory_intact=%d fds_same=%d\n", ok, intact, fdsSame);
        return 0;
    }
    const bool signing = strcmp(argv[3], "sign") == 0;
    if ( argc > 4 && mmap((void*)0x180000000ULL, 0x4000, PROT_READ, MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0) == MAP_FAILED )
        return 2;
    dyld3::SharedCacheLoadInfo info;
    dyld3::SplitCacheMapStats stats;
    dyld3::SplitCacheRebasedOptions rebased = {};
    if ( const char* dir = getenv("REB_DIR") ) {
        rebased.dir = dir;
        rebased.optional = getenv("REB_OPTIONAL") != nullptr;
        rebased.policyHash = getenv("REB_POLICY") ? strtoull(getenv("REB_POLICY"), nullptr, 0) : 0;
        memset(rebased.dyldUuid, getenv("REB_UUID") ? atoi(getenv("REB_UUID")) : 0xd1, 16);
    }
#if defined(__aarch64__)
    if ( getenv("REB_NOPAC") && prctl(PR_PAC_SET_ENABLED_KEYS, strcmp(getenv("REB_NOPAC"), "ia") == 0 ? 1 : strcmp(getenv("REB_NOPAC"), "da") == 0 ? 4 : strcmp(getenv("REB_NOPAC"), "iada") == 0 ? 5 : atoi(getenv("REB_NOPAC")) > 1 ? atoi(getenv("REB_NOPAC")) : 15, 0, 0, 0) != 0 ) return 2;
#endif
    const unsigned fdsBefore = openFdCount();
    mapperRunning = true;
    const bool mapped = dyld3::mapSplitCachePrivate(argv[1], !getenv("REB_QUIET"), &info, &stats, signing ? dyld3::kSplitCacheAuthSign : dyld3::kSplitCacheAuthLeaveAlone, rebased.dir ? &rebased : nullptr);
    mapperRunning = false;
    printf("fds_same=%d\n", openFdCount() == fdsBefore);
    if ( !mapped ) {
        printf("error=%s\n", info.errorMessage ? info.errorMessage : "(none)");
        if ( signing || rebased.dir ) {
            void* probe = mmap((void*)0x180000000ULL, 0x4000, PROT_READ, MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0);
            printf("region_free=%d\n", probe != MAP_FAILED);
        }
        return 1;
    }
    printf("stats files=%u mappings=%u pages=%llu plain=%llu auth=%llu\n", stats.files, stats.mappings, (unsigned long long)stats.rebase.pagesWithChains,
           (unsigned long long)stats.rebase.plainRebased, (unsigned long long)(stats.rebase.authLeftAlone + stats.rebase.authSigned));
    printf("auth signed=%llu left=%llu\n", (unsigned long long)stats.rebase.authSigned, (unsigned long long)stats.rebase.authLeftAlone);
    printf("load=%p path=%s\n", (const void*)info.loadAddress, info.path);
    FILE* maps = fopen("/proc/self/maps", "r");
    char line[512];
    uint64_t memHash = 0xcbf29ce484222325ULL;
    while ( fgets(line, sizeof line, maps) ) {
        unsigned long long start, end;
        char perms[8];
        if ( sscanf(line, "%llx-%llx %7s", &start, &end, perms) == 3 && start >= 0x180000000ULL && start < 0x180040000ULL ) {
            printf("maps %llx %s\n", start, perms);
            if ( perms[0] == 'r' ) memHash = dyld_prerebased_fnv((const void*)start, end - start, memHash);
        }
    }
    printf("memhash=%016llx\n", (unsigned long long)memHash);
    if ( const char* probe = getenv("REB_PROBE") ) {      // which of these mapping addresses are backed by the pre-rebased file
        for (const char* p = probe; *p; ) {
            char* end; const unsigned long long a = strtoull(p, &end, 16); const unsigned long long n = strtoull(end + 1, &end, 16);
            char perms[8] = ""; const bool rebased = backedByRebased((const void*)(uintptr_t)a, perms);
            printf("backing %llx %s %016llx %s\n", a, rebased ? "rebased" : "source", (unsigned long long)dyld_prerebased_fnv((const void*)(uintptr_t)a, n), perms);
            p = *end ? end + 1 : end;
        }
    }
    if ( rebased.dir && dyld3::sSplitLiveName[0] ) {
        // what the mapper put in its key, for the test to compare with what it computes from the fixture files
        const dyld_prerebased_key& k = dyld3::sSplitLive;
        printf("live host=%u region=%llx/%llx main=", k.hostPage, (unsigned long long)k.regionStart, (unsigned long long)k.regionSize);
        for (unsigned i = 0; i != 16; ++i) printf("%02x", k.mainUuid[i]);
        printf("\n");
        for (unsigned i = 0; i != k.sourceCount; ++i) {
            printf("live src %u dev=%llu ino=%llu size=%llu mtime=%llu ctime=%llu uuid=", i, (unsigned long long)k.sources[i].dev, (unsigned long long)k.sources[i].ino, (unsigned long long)k.sources[i].size, (unsigned long long)k.sources[i].mtimeNs, (unsigned long long)k.sources[i].ctimeNs);
            for (unsigned j = 0; j != 16; ++j) printf("%02x", k.sources[i].uuid[j]);
            printf("\n");
        }
        for (unsigned i = 0; i != k.mapCount; ++i)
            printf("live map file=%u addr=%llx size=%llx off=%llx slide=%llx value_add=%llx page=%u hash=%016llx\n", k.maps[i].file, (unsigned long long)k.maps[i].address, (unsigned long long)k.maps[i].size,
                   (unsigned long long)k.maps[i].fileOffset, (unsigned long long)k.maps[i].slideInfoFileSize, (unsigned long long)k.maps[i].valueAdd, k.maps[i].pageSize, (unsigned long long)k.maps[i].slideInfoHash);
    }
    if ( rebased.dir && getenv("REB_WRITE") && dyld3::sSplitLiveName[0] )
        printf("written=%d\n", dyld3::splitWritePrerebased(rebased.dir, dyld3::sSplitLiveName, dyld3::sSplitLive));
    FILE* f = fopen(argv[2], "r");
    char kind[16];
    unsigned long long address, value, target;
    unsigned addrDiv, keyIsData, diversity;
    unsigned wrong = 0, checked = 0, accepted = 0, own = 0, rejected = 0, wrongTrials = 0;
    while ( fgets(line, sizeof line, f) ) {
        if ( sscanf(line, "%15s %llx %llx", kind, &address, &value) == 3 && (strcmp(kind, "expect") == 0 || strcmp(kind, "untouched") == 0) ) {
            ++checked;
            wrong += *(const uint64_t*)address != value;
        }
        else if ( sscanf(line, "auth %llx %llx %llx %u %u %x", &address, &value, &target, &addrDiv, &keyIsData, &diversity) == 6 ) {
            ++checked;
            if ( !signing ) {
                wrong += *(const uint64_t*)address != value;
                continue;
            }
#if defined(__aarch64__)
            const uint64_t signedValue = *(const uint64_t*)address;
            // the modifier, built here: the diversity, with the slot address below it when address diversity is on
            const uint64_t slot = (address & 0x0000FFFFFFFFFFFFULL) | ((uint64_t)diversity << 48);
            const uint64_t modifier = addrDiv ? slot : diversity;
            ++own;
            if ( authenticates(signedValue, modifier, keyIsData, target) )
                ++accepted;
            else
                ++wrong;
            // each of these must be refused: another diversity, the blend the entry did not ask for or the one it asked
            // for left out, the slot's neighbour, the other key
            const uint64_t blendedWrong = addrDiv ? (uint64_t)diversity : slot;
            const uint64_t trials[4][2] = { { modifier ^ 0x5A5A, keyIsData }, { blendedWrong, keyIsData },
                                            { addrDiv ? (((address + 8) & 0x0000FFFFFFFFFFFFULL) | ((uint64_t)diversity << 48)) : modifier ^ 1, keyIsData },
                                            { modifier, !keyIsData } };
            for (const auto& trial : trials) {
                ++wrongTrials;
                rejected += !authenticates(signedValue, trial[0], trial[1] != 0, target);
            }
#else
            ++wrong;
#endif
        }
    }
    printf("words checked=%u wrong=%u\n", checked, wrong);
    if ( signing )
        printf("pac own accepted=%u/%u wrong rejected=%u/%u\n", accepted, own, rejected, wrongTrials);
    return wrong != 0;
}
'''

failures = 0


def check(ok, what):
    global failures
    print(("ok   " if ok else "FAIL ") + what)
    failures += not ok


def generate(directory, *args):
    subprocess.run([sys.executable, "-I", f"{root}/tests/gen-split-cache-fixture.py", directory, *args], check=True, capture_output=True)


def run(tmp, fixture, *extra, mode="leave", env=None):
    return subprocess.run([f"{tmp}/harness", f"{fixture}/cache", f"{fixture}/manifest.txt", mode, *extra], capture_output=True, text=True,
                          env={**os.environ, **(env or {})})


# The protections the valid variants must end up with, by mapping start (the generator's pages are 16 KiB): the main
# file's mapping is read+execute, and the data file's mapping read+write after the rebase made it writable.
PERMS = {"valid": {0x180000000: "r-xp", 0x180010000: "rw-p"}, "data_second_mapping": {0x180000000: "r-xp", 0x180010000: "r--p", 0x180014000: "rw-p"}}

with tempfile.TemporaryDirectory(prefix="split-cache-mapper-") as tmp:
    open(f"{tmp}/harness.cpp", "w").write(harness)
    build = subprocess.run(["c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror=format", "-Wno-unused-function", "-I", f"{root}/dyld3/shared-cache",
                            f"{tmp}/harness.cpp", "-o", f"{tmp}/harness"], capture_output=True, text=True)
    if build.returncode != 0:
        sys.exit("FAIL: the extracted mapper does not compile:\n" + build.stderr)
    if build.stderr:
        print("warnings:\n" + build.stderr)
        failures += 1

    for variant, message in EXPECT.items():
        fixture = f"{tmp}/{variant}"
        try:
            generate(fixture, "--variant", variant)
        except subprocess.CalledProcessError as e:
            check(False, f"{variant}: the generator failed: {e.stderr.decode().strip()}")
            continue
        manifest = open(f"{fixture}/manifest.txt").read()
        out = run(tmp, fixture)
        if message is not None:
            check(out.returncode == 1 and "error=split cache" in out.stdout and message in out.stdout, f"{variant}: refused with '{message}' ({out.stdout.strip()})")
            continue
        expected_words = len(re.findall(r"^(?:expect|untouched|auth) ", manifest, re.M))
        expected_stats = re.search(r"^stats (.*)$", manifest, re.M).group(1)
        maps = dict((int(a, 16), p) for a, p in re.findall(r"^maps ([0-9a-f]+) (\S+)$", out.stdout, re.M))
        ok = (out.returncode == 0 and f"stats {expected_stats}\n" in out.stdout and f"words checked={expected_words} wrong=0\n" in out.stdout and expected_words > 0
              and f"load=0x180000000 path={fixture}/cache\n" in out.stdout and "mapped split dyld cache private to process (cache)" in out.stdout)
        check(ok, f"{variant}: maps, with the counts, the load address, the path and all {expected_words} words of the manifest")
        for start, perms in PERMS.get(variant, {}).items():
            check(maps.get(start) == perms, f"{variant}: the mapping at {start:#x} ends up {perms} (is {maps.get(start)})")

    for name, file, edit, message in TAMPER:
        fixture = f"{tmp}/{name}"
        generate(fixture)
        data = bytearray(open(f"{fixture}/{file}", "rb").read())
        edit(data)
        open(f"{fixture}/{file}", "wb").write(data)
        out = run(tmp, fixture)
        check(out.returncode == 1 and message in out.stdout, f"{name}: refused with '{message}' ({out.stdout.strip()})")

    # the field of the main file's legacy mapping array (at header.mappingOffset) that disagrees with the mapping tables
    for name, field in {"legacy_address": 0, "legacy_size": 8, "legacy_file_offset": 16}.items():
        fixture = f"{tmp}/{name}"
        generate(fixture)
        data = bytearray(open(f"{fixture}/cache", "rb").read())
        add64(struct.unpack_from("<I", data, 0x10)[0] + field, 0x4000)(data)
        open(f"{fixture}/cache", "wb").write(data)
        out = run(tmp, fixture)
        check(out.returncode == 1 and "main file mapping tables disagree" in out.stdout, f"{name}: refused ({out.stdout.strip()})")

    # the protections applied are initProt, not maxProt: the text sub-cache's mapping (read+execute at most) is made read-only
    fixture = f"{tmp}/init_prot"
    generate(fixture)
    data = bytearray(open(f"{fixture}/cache.01", "rb").read())
    data[0x280 + 52:0x280 + 56] = struct.pack("<I", 1)
    open(f"{fixture}/cache.01", "wb").write(data)
    out = run(tmp, fixture)
    maps = dict((int(a, 16), p) for a, p in re.findall(r"^maps ([0-9a-f]+) (\S+)$", out.stdout, re.M))
    check(out.returncode == 0 and maps.get(0x180008000) == "r--p", f"initProt 1 under maxProt 5 maps read-only (is {maps.get(0x180008000)})")

    # path lengths: the main path must fit the result's 256 bytes, and so must each sub-cache path (main path + suffix)
    for name, length, message in (("path_too_long", 256, "path is too long"), ("sub_path_too_long", 254, "sub-cache file suffix is invalid")):
        fixture = f"{tmp}/{name}"
        generate(fixture)
        long_dir = f"{tmp}/" + "d" * (length - len(f"{tmp}/") - len("/cache"))
        os.makedirs(long_dir)
        for f in os.listdir(fixture):
            shutil.copy(f"{fixture}/{f}", long_dir)
        out = subprocess.run([f"{tmp}/harness", f"{long_dir}/cache", f"{fixture}/manifest.txt", "leave"], capture_output=True, text=True)
        check(out.returncode == 1 and message in out.stdout, f"{name} ({length} characters) is refused ({out.stdout.strip()})")

    fixture = f"{tmp}/sub_missing"
    generate(fixture)
    os.remove(f"{fixture}/cache.01")
    out = run(tmp, fixture)
    check(out.returncode == 1 and "file open() failed" in out.stdout, f"a missing sub-cache file is refused ({out.stdout.strip()})")

    fixture = f"{tmp}/region_occupied"
    generate(fixture)
    out = run(tmp, fixture, "occupy")
    check(out.returncode == 1 and "could not reserve unoccupied private shared cache region" in out.stdout, f"an occupied region is refused ({out.stdout.strip()})")

    # ---- signing the authenticated entries with this process's own keys
    pac = "pac=1" in subprocess.run([f"{tmp}/harness", "-", "-", "probe"], capture_output=True, text=True).stdout
    arm64 = os.uname().machine in ("aarch64", "arm64")
    print(f"host: {os.uname().machine}, pointer authentication {'present' if pac else 'absent'}")

    # a target outside the region is refused before anything is signed, on every host
    for variant, message in EXPECT_SIGNING.items():
        fixture = f"{tmp}/sign_{variant}"
        generate(fixture, "--variant", variant)
        out = run(tmp, fixture, mode="sign")
        check(out.returncode == 1 and message in out.stdout and "region_free=1" in out.stdout, f"signing {variant}: refused with '{message}', region released ({out.stdout.strip()})")

    # the host check, on fabricated auxiliary vectors (AT_HWCAP is 16, HWCAP_PACA bit 30); arm64 hosts only, as elsewhere signing is refused outright
    def auxv(name, *words):
        path = f"{tmp}/{name}.auxv"
        open(path, "wb").write(struct.pack(f"<{len(words)}Q", *words))
        return path
    fixture = f"{tmp}/sign_valid"
    generate(fixture)
    if arm64:
        no_pac = "host has no pointer authentication (HWCAP_PACA is not set)"
        for name, env, message in (
            ("auxv without PACA", {"SPLIT_TEST_AUXV": auxv("nopac", 33, 0x1000, 16, 0xFF | (1 << 29), 0, 0)}, no_pac),
            ("auxv without AT_HWCAP", {"SPLIT_TEST_AUXV": auxv("nohwcap", 33, 0x1000, 0, 0)}, "host auxiliary vector has no AT_HWCAP"),
            ("empty auxv", {"SPLIT_TEST_AUXV": auxv("empty")}, "host auxiliary vector has no AT_HWCAP"),
            ("auxv cut inside an entry", {"SPLIT_TEST_AUXV": auxv("cut", 33, 0x1000, 16)}, "host auxiliary vector has no AT_HWCAP"),
            ("missing auxv", {"SPLIT_TEST_AUXV": f"{tmp}/nonexistent.auxv"}, "host auxiliary vector cannot be opened"),
        ):
            out = run(tmp, fixture, mode="sign", env=env)
            check(out.returncode == 1 and f"error=pointers must be signed but the {message}" in out.stdout and "region_free=1" in out.stdout,
                  f"{name}: signing is refused and the region released ({out.stdout.strip()})")
        # leaving them alone needs no pointer authentication, whatever the vector says
        out = run(tmp, fixture, mode="leave", env={"SPLIT_TEST_AUXV": auxv("nopac2", 16, 0)})
        check(out.returncode == 0 and "wrong=0" in out.stdout, "leaving authenticated entries alone ignores the host's pointer authentication")
    else:
        out = run(tmp, fixture, mode="sign")
        check(out.returncode == 1 and "pointer authentication needs an arm64 host" in out.stdout and "region_free=1" in out.stdout, f"signing is refused on a host that is not arm64 ({out.stdout.strip()})")

    if not pac:
        print("SKIP signing tests that execute the PAC instructions: this host has no pointer authentication")
        if arm64:
            out = run(tmp, fixture, mode="sign")
            check(out.returncode == 1 and "HWCAP_PACA is not set" in out.stdout, f"signing is refused on this arm64 host without pointer authentication ({out.stdout.strip()})")
    for variant in ("valid", "data_second_mapping") if pac else ():
        fixture = f"{tmp}/sign_{variant}"
        generate(fixture, "--variant", variant)
        manifest = open(f"{fixture}/manifest.txt").read()
        expected_words = len(re.findall(r"^(?:expect|untouched|auth) ", manifest, re.M))
        expected_auth = len(re.findall(r"^auth ", manifest, re.M))
        out = run(tmp, fixture, mode="sign")
        stats_ok = re.search(r"^stats (.*)$", manifest, re.M).group(1) + "\n" in out.stdout and f"auth signed={expected_auth} left=0\n" in out.stdout
        check(out.returncode == 0 and stats_ok and f"words checked={expected_words} wrong=0\n" in out.stdout,
              f"signing {variant}: maps, every plain word is as expected and all {expected_auth} authenticated slots authenticate to their target ({out.stdout.strip().splitlines()[-2:]})")
        own = re.search(r"own accepted=(\d+)/(\d+) wrong rejected=(\d+)/(\d+)", out.stdout)
        # a PAC is a truncated MAC, so a wrong modifier or key is accepted with a small probability (about 1 in 128 for a data key
        # with top-byte tagging): the wrong trials are pooled and need a clear majority, the right ones must all pass
        check(own is not None and own.group(1) == own.group(2) == str(expected_auth) and int(own.group(4)) == 4 * expected_auth and int(own.group(3)) >= 0.9 * int(own.group(4)),
              f"signing {variant}: every authenticated slot accepts its own modifier and key, and wrong ones are rejected ({own.group(0) if own else out.stdout})")

    # ---- the writer of the pre-rebased file: syscalls behind stubs (see the harness), synthetic mappings
    def write_run(name, env=None, limit=None, wait=True):
        d = f"{tmp}/w_{name}"
        os.makedirs(d, exist_ok=True)
        e = {**os.environ, "STUB_TRACE": f"{d}.trace", **(env or {})}
        proc = subprocess.Popen([f"{tmp}/harness", d, "f.rebased", "write", *([str(limit)] if limit else [])], stdout=subprocess.PIPE, text=True, env=e)
        if not wait:
            return d, proc
        try:
            return d, proc.communicate(timeout=20)[0], proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            return d, "hung", -1

    def trace_ops(d):
        return [l.split()[1] for l in open(f"{d}.trace").read().splitlines()] if os.path.exists(f"{d}.trace") else []

    def expected_file():     # header (not compared: the format test owns it), then each mapping padded to 16 KiB
        out = b""
        for i, size in enumerate((0x8000, 0x5000, 0x4000)):
            out += bytes((j * 131 + i * 7) & 255 for j in range(size)) + bytes(-size % 16384)
        return out

    def final_ok(d):
        data = open(f"{d}/f.rebased", "rb").read() if os.path.exists(f"{d}/f.rebased") else b""
        return len(data) == 16384 + len(expected_file()) and data[:8] == b"DYSPRB01" and data[16384:] == expected_file()

    def no_tmp(d): return not os.path.exists(f"{d}/f.rebased.tmp")

    d, out, rc = write_run("clean")
    ops = trace_ops(d)
    check(rc == 0 and "written=1 memory_intact=1 fds_same=1" in out and final_ok(d) and no_tmp(d), f"writer: the file's data is the rebased memory, padded, no .tmp left ({out.strip()})")
    check(ops.count("rename") == 1 and "fsync" in ops and ops.index("fsync") < ops.index("rename"), f"writer: fsync of the data strictly before the rename ({ops})")
    check(os.stat(f"{d}/f.rebased.lock").st_mode & 0o777 == 0o600 and os.stat(f"{d}/f.rebased").st_mode & 0o777 == 0o600, "writer: lock file and result are mode 0600")

    inode = os.stat(f"{d}/f.rebased").st_ino
    os.remove(f"{d}.trace")
    _, out, rc = write_run("clean")
    check("written=1" in out and "write" not in trace_ops(d) and os.stat(f"{d}/f.rebased").st_ino == inode, "writer: a valid file already there is re-validated under the lock and left alone")

    d = f"{tmp}/w_stale"
    os.makedirs(d)
    open(f"{d}/f.rebased.tmp", "wb").write(b"junk from a killed writer" * 1000)
    open(f"{d}/f.rebased", "wb").write(b"not a cache file")
    _, out, rc = write_run("stale")
    check("written=1 memory_intact=1 fds_same=1" in out and final_ok(d) and no_tmp(d), "writer: a stale .tmp is replaced and a stale final file is rewritten, no descriptor leaks")

    d, p1 = write_run("race", {"STUB_DELAY_MS": "600"}, wait=False)
    time.sleep(0.2)
    _, p2 = write_run("race", {"STUB_DELAY_MS": "600"}, wait=False)
    out1, out2 = p1.communicate()[0], p2.communicate()[0]
    check(trace_ops(d).count("rename") == 1 and final_ok(d) and no_tmp(d) and "another process is writing it" in out1 + out2,
          f"writer: two racing generators produce exactly one final file; the loser skips loudly ({trace_ops(d)})")

    d, out, rc = write_run("short", {"STUB_SHORT": "1"})
    check("written=1" in out and final_ok(d) and no_tmp(d), f"writer: short and interrupted writes still produce the whole file ({out.strip()})")
    d, out, rc = write_run("zero", {"STUB_ZERO": "1"})
    check("written=0" in out and not os.path.exists(f"{d}/f.rebased") and no_tmp(d), f"writer: a write returning 0 fails instead of looping ({out.strip()})")

    # a final file every reader would refuse is rewritten: other key, other size, group-writable
    d, out, rc = write_run("reread", {"WRITE_POLICY": "1"})
    for what, damage in (("another key", lambda f: None), ("another size", lambda f: open(f, "ab").write(b"x")), ("mode 0620", lambda f: os.chmod(f, 0o620)),
                         ("wrong owner", lambda f: None), ("a FIFO", lambda f: (os.remove(f), os.mkfifo(f)))):
        damage(f"{d}/f.rebased")
        before = os.stat(f"{d}/f.rebased").st_ino
        _, out, rc = write_run("reread", {"STUB_FILE_UID": str(os.getuid() + 1)} if what == "wrong owner" else None)
        if what in ("wrong owner", "a FIFO"):
            check("owned by another user" in out if what == "wrong owner" else "not a regular file" in out, f"writer: {what} is refused by name ({out.strip()[:90]})")     # after the first round the file holds this key
        st = os.stat(f"{d}/f.rebased")
        check("written=1" in out and st.st_ino != before and st.st_mode & 0o777 == 0o600 and final_ok(d) and no_tmp(d), f"writer: a final file with {what} is rewritten")

    d, out, rc = write_run("kill", {"STUB_KILL_AFTER": "20000"})
    check(rc == -9 and not os.path.exists(f"{d}/f.rebased") and os.path.exists(f"{d}/f.rebased.tmp"), "writer: SIGKILL mid-write leaves no final file")
    os.remove(f"{d}.trace")
    _, out, rc = write_run("kill")
    check("written=1" in out and final_ok(d) and no_tmp(d), "writer: the next run recovers from the killed writer")

    for name, env, limit, text, wrote in (("enospc", {"STUB_ENOSPC_AFTER": "20000"}, None, "write of the data failed", True),
                                          ("lowfree", {"STUB_FREE": "1000000"}, None, "not enough free space", False),
                                          ("fsize", {}, 50000, "RLIMIT_FSIZE is smaller than the file", False)):
        d, out, rc = write_run(name, env, limit)
        check("written=0 memory_intact=1 fds_same=1" in out and f"not written: {text}" in out and not os.path.exists(f"{d}/f.rebased") and no_tmp(d) and (("write" in trace_ops(d)) == wrote),
              f"writer: {name} leaves no final file and no .tmp, keeps the memory, logs loudly, {'tries' if wrote else 'never starts'} writing ({out.strip()})")

    d = f"{tmp}/w_lock"
    os.makedirs(d)
    open(f"{d}/elsewhere", "w").close()
    os.symlink(f"{d}/elsewhere", f"{d}/f.rebased.lock")
    _, out, rc = write_run("lock")
    check("written=0" in out and "fds_same=1" in out and "cannot open the lock file" in out and not os.path.exists(f"{d}/f.rebased"), "writer: a lock file that is a symlink means no generation")

    d, out, rc = write_run("plant", {"STUB_PLANT": "1"})
    check("written=0" in out and "cannot create the temporary file" in out and "rename" not in trace_ops(d) and not os.path.exists(f"{d}/f.rebased"),
          "writer: a temp file created after the unlink is not written through (O_EXCL)")

    # the directory must be ours (real owner) and closed to group and others, or nothing is read or written there
    for what, env, mode, text in (("owned by another user", {"STUB_DIR_UID": str(os.getuid() + 1)}, None, "directory is owned by another user"),
                                  ("group-writable", None, 0o775, "directory is writable by group or others"),
                                  ("other-writable", None, 0o777, "directory is writable by group or others")):
        d = f"{tmp}/w_dir"
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        if mode: os.chmod(d, mode)
        d, out, rc = write_run("dir", env)
        check("written=0" in out and text in out and os.listdir(d) == [] and "write" not in trace_ops(d), f"writer: a directory {what} is refused and nothing is written ({out.strip()[:100]})")
    os.symlink(f"{tmp}/w_dirok_real", f"{tmp}/w_dirlink"); os.makedirs(f"{tmp}/w_dirok_real", exist_ok=True)
    proc = subprocess.run([f"{tmp}/harness", f"{tmp}/w_dirlink", "f.rebased", "write"], capture_output=True, text=True)
    check("written=0" in proc.stdout and "directory cannot be opened as a directory" in proc.stdout and os.listdir(f"{tmp}/w_dirok_real") == [], f"writer: a symlinked directory is refused and nothing is written ({proc.stdout.strip()[:100]})")
    d, out, rc = write_run("dirok")
    check("written=1" in out and os.stat(f"{d}/f.rebased").st_mode & 0o777 == 0o600, "writer: a directory of ours with mode 0755 is used")

    # ---- the pre-rebased decision: the file is only judged and logged, the mapping stays the eager one in every case
    def reb_run(fixture, rdir, env=None, mode="leave"):
        # generation is off unless a test asks (STUB_NOGEN=0): the lock is reported busy, and that line is dropped here
        out = run(tmp, fixture, mode=mode, env={"REB_DIR": rdir, "STUB_NOGEN": "1", **(env or {})})
        out.stdout = "".join(l + "\n" for l in out.stdout.splitlines() if "not written: another process is writing it" not in l or env and env.get("STUB_NOGEN") == "0")
        return out

    def reb_lines(out): return [l for l in out.stdout.splitlines() if l.startswith("dyld: ") and "prerebased split cache" in l or l.startswith("dyld: DYLD_SHARED_CACHE_SPLIT_REBASED_DIR")]
    def reb_name(out): return (re.search(r"prerebased split cache '([^']+)'", out.stdout) or [None, None])[1]
    def eager(out): return "\n".join(l for l in out.stdout.splitlines() if l not in reb_lines(out) and not l.startswith(("written=", "live ")))
    def result(out):     # what a hit may not change: memory, protections, load address, checked words, descriptors (not the rebase counts)
        return [l for l in eager(out).splitlines() if not l.startswith(("maps ", "stats ", "auth signed", "mapped split dyld cache", "backing "))]
    def fnv(data):
        h = 0xcbf29ce484222325
        for b in data:
            h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
        return h

    FILES = ("cache", "cache.01", "cache.02.dylddata")
    def slid_mappings(fixture):     # (file index, address, size, file offset, slide info offset, slide info size) in the mapper's order
        out = []
        for idx, f in enumerate(FILES):
            data = open(f"{fixture}/{f}", "rb").read()
            table, count = struct.unpack_from("<II", data, 0x138)
            for j in range(count):
                address, size, offset, slide_at, slide_size = struct.unpack_from("<5Q", data, table + 56 * j)
                if slide_size:
                    out.append((idx, address, size, offset, slide_at, slide_size))
        return out

    def live_lines(fixture):    # the key the mapper must have built, computed here from the fixture files and os.stat
        main = open(f"{fixture}/cache", "rb").read()
        lines = [f"live host={os.sysconf('SC_PAGE_SIZE')} region={struct.unpack_from('<Q', main, 0xE0)[0]:x}/{struct.unpack_from('<Q', main, 0xE8)[0]:x} main={main[0x58:0x68].hex()}"]
        for idx, f in enumerate(FILES):
            st = os.stat(f"{fixture}/{f}")
            lines.append(f"live src {idx} dev={st.st_dev} ino={st.st_ino} size={st.st_size} mtime={st.st_mtime_ns} ctime={st.st_ctime_ns} uuid={open(f'{fixture}/{f}', 'rb').read()[0x58:0x68].hex()}")
        for idx, address, size, offset, slide_at, slide_size in slid_mappings(fixture):
            info = open(f"{fixture}/{FILES[idx]}", "rb").read()[slide_at:slide_at + slide_size]
            lines.append(f"live map file={idx} addr={address:x} size={size:x} off={offset:x} slide={slide_size:x} value_add={struct.unpack_from('<Q', info, 16)[0]:x} page={struct.unpack_from('<I', info, 4)[0]} hash={fnv(info):016x}")
        return lines

    def patch_header(path, edits):    # (offset in the header, bytes); the checksum (FNV-1a over the header, field zero) is redone
        data = bytearray(open(path, "rb").read())
        for off, value in edits:
            data[off:off + len(value)] = value
        data[16:24] = bytes(8)
        data[16:24] = struct.pack("<Q", fnv(bytes(data[:16384])))
        open(path, "wb").write(data)

    KEY, SRC, MAP = 32, 32 + 72, 32 + 72 + 33 * 56      # header offsets of the key, its sources and its mappings
    def keep_mtimes(fixture, edit):
        files = [f"{fixture}/{f}" for f in os.listdir(fixture)]
        times = {f: os.stat(f).st_mtime_ns for f in files}
        edit()
        for f, t in times.items():
            if os.stat(f).st_mtime_ns != t:     # an untouched file must keep its ctime too
                os.utime(f, ns=(t, t))
    def edit_file(fixture, name, change):    # size, inode and mtime stay as they were unless the change grows the file
        def go():
            data = bytearray(open(f"{fixture}/{name}", "rb").read())
            change(data)
            open(f"{fixture}/{name}", "wb").write(data)
        return lambda: keep_mtimes(fixture, go)
    edit_sub = lambda fixture, change: edit_file(fixture, "cache.01", change)
    def touch_ctime_only(fixture):      # chmod to the same mode moves only ctime: the case of cp -p or rsync --inplace -t over a source
        def go():
            p = f"{fixture}/cache.01"
            before = os.stat(p)
            os.chmod(p, before.st_mode & 0o7777)
            after = os.stat(p)
            assert after.st_ctime_ns != before.st_ctime_ns and (after.st_mtime_ns, after.st_size, after.st_ino) == (before.st_mtime_ns, before.st_size, before.st_ino)
        return go
    def replace_inode(fixture):
        def go():
            shutil.copy2(f"{fixture}/cache.01", f"{fixture}/new")
            os.replace(f"{fixture}/new", f"{fixture}/cache.01")
        return go
    def edit_slide(fixture):    # a word the rebase does not read, so the cache still maps
        idx, _, _, _, at, _ = slid_mappings(fixture)[0]
        return edit_file(fixture, FILES[idx], lambda d: d.__setitem__(slice(at + 12, at + 16), b"\1\0\0\0"))

    # (name, edit of the fixture after the file was built, edits of the file's header, env of the checked run, reason)
    CASES = [
        ("dyld UUID", None, [], {"REB_UUID": "210"}, "dyld UUID differs"),
        ("policy hash", None, [], {"REB_POLICY": "7"}, "policy hash differs"),
        ("source UUID", None, [(SRC + 56, bytes([0x77]) * 16)], {}, "source file UUID differs"),
        ("source inode", replace_inode, [], {}, "source file identity (device/inode) differs"),
        ("source device", None, [(SRC + 16, struct.pack("<Q", 12345))], {}, "source file identity (device/inode) differs"),
        ("source mtime", lambda fx: (lambda: os.utime(f"{fx}/cache.01", ns=(1, os.stat(f"{fx}/cache.01").st_mtime_ns + 1))), [], {}, "source file mtime differs"),
        ("source ctime", touch_ctime_only, [], {}, "source file ctime differs"),
        ("slide info bytes", edit_slide, [], {}, "source file ctime differs"),     # the rewrite that keeps mtime moves ctime first
        ("source size", lambda fx: edit_sub(fx, lambda d: d.extend(b"x" * 16)), [], {}, "source file size differs"),
        ("slide info word", None, [(MAP + 32, struct.pack("<Q", 0x180000008))], {}, "slide info header differs"),
        ("slide info hash", None, [(MAP + 40, struct.pack("<Q", 1))], {}, "slide info contents differ"),
        ("pac mode", None, [(KEY + 56, struct.pack("<I", 1))], {}, "pointer authentication mode differs"),
        ("host page", None, [(KEY + 60, struct.pack("<I", 4096))], {}, "host page size differs"),
        ("truncated", "truncate", [], {}, "file size is not the recorded size (truncated?)"),
        ("group-writable", "chmod", [], {}, "writable by group or others"),
        ("wrong owner", None, [], {"STUB_FILE_UID": str(os.getuid() + 1)}, "owned by another user"),
    ]

    def reb_fixture(name):
        fixture = f"{tmp}/reb_{name}"
        generate(fixture)
        return fixture

    fixture = reb_fixture("valid")
    base = run(tmp, fixture)
    check(base.returncode == 0 and not reb_lines(base), "prerebased: without the option nothing is logged and the cache maps")
    os.makedirs(f"{tmp}/reb_empty")
    miss = reb_run(fixture, f"{tmp}/reb_empty")
    name = reb_name(miss)
    check(miss.returncode == 0 and reb_lines(miss) == [f"dyld: prerebased split cache '{name}' missing, rebasing eagerly"] and eager(miss) == eager(base) and name is not None
          and re.fullmatch(r"(?:d1){16}-0{16}-[0-9a-f]{32}-pac2-pg\d+-v" + str(prerebased_version) + r"\.rebased", name) is not None,
          f"prerebased: a missing file is logged by name and the mapping is the eager one ({reb_lines(miss)})")

    def build(fixture, rdir, env=None, mode="leave"):
        os.makedirs(rdir, exist_ok=True)
        out = reb_run(fixture, rdir, {"REB_WRITE": "1", **(env or {})}, mode)
        return out, f"{rdir}/{reb_name(out)}"

    built, path = build(fixture, f"{tmp}/reb_valid_dir")
    check("written=1" in built.stdout and os.path.exists(path), f"prerebased: the harness builds a file from an eager run ({reb_lines(built)})")
    hit = reb_run(fixture, f"{tmp}/reb_valid_dir")
    check(reb_lines(hit) == [f"dyld: prerebased split cache '{name}' is valid", f"dyld: prerebased split cache '{name}' mapped (1 mappings)"] and result(hit) == result(base),
          f"prerebased: a valid file is logged valid and mapped, and the memory is the eager one ({reb_lines(hit)})")

    # the key is checked against values computed from the fixture itself, so a field wrong on both sides of a comparison shows
    keys = [l for l in hit.stdout.splitlines() if l.startswith("live ")]
    check(keys == live_lines(fixture) and f"-{open(f'{fixture}/cache', 'rb').read()[0x58:0x68].hex()}-pac" in name and "fds_same=1" in hit.stdout,
          f"prerebased: the live key holds the fixture's own values ({[k for k in keys if k not in live_lines(fixture)][:2]})")

    other = f"{tmp}/reb_second"      # nonzero file offsets and a mapping that follows another in its file
    generate(other, "--variant", "data_second_mapping")
    os.makedirs(f"{tmp}/reb_second_dir")
    out = reb_run(other, f"{tmp}/reb_second_dir")
    check([l for l in out.stdout.splitlines() if l.startswith("live ")] == live_lines(other) and any(" off=0 " not in l for l in live_lines(other) if "map" in l),
          "prerebased: the live key holds the values of a fixture with file offsets")

    # lines that say why no file is looked at, and the ways the name itself can be unusable
    def one_line(what, out, text):
        check(out.returncode == 0 and len(reb_lines(out)) == 1 and text in reb_lines(out)[0] and eager(out) == eager(base) and "fds_same=1" in out.stdout, f"prerebased: {what} ({reb_lines(out)})")
    one_line("a zero dyld UUID is refused loudly", reb_run(fixture, f"{tmp}/reb_empty", {"REB_UUID": "0"}), "not used: dyld has no UUID")
    one_line("an empty directory is refused loudly", reb_run(fixture, ""), "not used: empty directory")
    long_dir = f"{tmp}/reb_empty"
    while len(long_dir) < 520:
        long_dir += "/" + "d" * 200
    os.makedirs(long_dir)
    one_line("a long directory path is no problem: files are opened relative to the directory", reb_run(fixture, long_dir), "missing, rebasing eagerly")
    os.symlink(f"{tmp}/reb_valid_dir", f"{tmp}/reb_link")      # holds a valid file: a symlinked directory must not be followed
    one_line("a symlinked directory is refused loudly", reb_run(fixture, f"{tmp}/reb_link"), "not used: directory cannot be opened as a directory")
    # a default directory nobody asked for: whatever keeps it from being used is silent, and the mapping is the eager one
    def silent(what, out):
        check(out.returncode == 0 and not [l for l in out.stdout.splitlines() if l.startswith("dyld: ")] and "words checked" in out.stdout and "fds_same=1" in out.stdout, f"prerebased default: {what}")
    silent("a missing directory logs nothing", reb_run(fixture, f"{tmp}/reb_no_such", {"REB_OPTIONAL": "1", "REB_QUIET": "1"}))
    silent("a symlinked directory logs nothing", reb_run(fixture, f"{tmp}/reb_link", {"REB_OPTIONAL": "1", "REB_QUIET": "1"}))
    for what, env, mode in (("a directory owned by another user", {"STUB_DIR_UID": str(os.getuid() + 1)}, 0o755), ("a directory open to others", {}, 0o777)):
        os.makedirs(f"{tmp}/reb_opt_bad", exist_ok=True)
        os.chmod(f"{tmp}/reb_opt_bad", mode)
        silent(what + " logs nothing", reb_run(fixture, f"{tmp}/reb_opt_bad", {"REB_OPTIONAL": "1", "REB_QUIET": "1", **env}))
    check(reb_lines(reb_run(fixture, f"{tmp}/reb_empty", {"REB_OPTIONAL": "1"})) == [f"dyld: prerebased split cache '{name}' missing, rebasing eagerly"]
          and reb_lines(reb_run(fixture, f"{tmp}/reb_valid_dir", {"REB_OPTIONAL": "1"}))[:1] == [f"dyld: prerebased split cache '{name}' is valid"],
          "prerebased default: a usable directory is treated as an explicit one (a miss is logged, a hit is mapped)")
    # the same with verbose mapping: one line says why the default was ignored
    for what, d, env, text in (("missing", f"{tmp}/reb_no_such", {}, "cannot be opened as a directory"), ("open to group", f"{tmp}/reb_opt_bad", {}, "is writable by group or others")):
        if what != "missing": os.chmod(d, 0o775)
        v = [l for l in reb_run(fixture, d, {"REB_OPTIONAL": "1"}).stdout.splitlines() if l.startswith("dyld: ")]
        check(len(v) == 1 and f"default prerebased split cache directory {d} ignored: {text}, rebasing eagerly" in v[0], f"prerebased default verbose: a {what} directory says why ({v})")
    check(reb_lines(reb_run(fixture, f"{tmp}/reb_no_such")) == ["dyld: prerebased split cache not used: directory cannot be opened as a directory, rebasing eagerly"],
          "prerebased default: an explicit missing directory still logs")
    for what, env, mode, text in (("owned by another user", {"STUB_DIR_UID": str(os.getuid() + 1)}, 0o755, "not used: directory is owned by another user"),
                                  ("group-writable", {}, 0o775, "not used: directory is writable by group or others"),
                                  ("other-writable", {}, 0o777, "not used: directory is writable by group or others")):
        ddir = f"{tmp}/reb_dir_{mode:o}{len(env)}"
        shutil.copytree(f"{tmp}/reb_valid_dir", ddir)      # holds a valid file: it must not be used
        os.chmod(ddir, mode)
        before = sorted(os.listdir(ddir))
        out = reb_run(fixture, ddir, env)
        one_line(f"a directory {what} is refused loudly", out, text)
        check(sorted(os.listdir(ddir)) == before and "mapped (" not in out.stdout, f"prerebased: a directory {what} is neither used nor written to")
    for what, plant, reason in (("a FIFO", lambda f: os.mkfifo(f), "is stale: not a regular file"), ("a symlink", lambda f: os.symlink(path, f), "is stale: cannot be opened"),
                                ("an unreadable file", lambda f: (shutil.copy(path, f), os.chmod(f, 0)), "is stale: cannot be opened")):
        if os.getuid() == 0 and what == "an unreadable file":
            continue
        d = f"{tmp}/reb_odd_{what.split()[-1]}"
        os.makedirs(d)
        plant(f"{d}/{name}")
        out = reb_run(fixture, d)
        one_line(f"{what} at the name is stale, with no descriptor left open", out, reason)

    for case, edit, header_edits, env, reason in CASES:
        fixture = reb_fixture(case.replace(" ", "_"))
        rdir = f"{tmp}/reb_dir_{case.replace(' ', '_')}"
        _, path = build(fixture, rdir)
        if header_edits:
            patch_header(path, header_edits)
        if edit == "truncate":
            os.truncate(path, os.path.getsize(path) - 16384)
        elif edit == "chmod":
            os.chmod(path, 0o620)
        elif edit is not None:
            edit(fixture)()
        probe = reb_run(fixture, f"{tmp}/reb_empty", env)      # the name this run looks for
        os.replace(path, f"{rdir}/{reb_name(probe)}")
        out = reb_run(fixture, rdir, env)
        reference = run(tmp, fixture, env={k: v for k, v in env.items() if k.startswith("STUB")})
        lines = reb_lines(out)
        check(len(lines) == 1 and lines[0].endswith(f"is stale: {reason}, rebasing eagerly"),
              f"prerebased stale ({case}): logged with its reason ({lines})")
        check(out.returncode == 0 and eager(out) == eager(reference) and "fds_same=1" in out.stdout, f"prerebased stale ({case}): the mapping equals the run without the option, no descriptor left open")

    # ---- the hit: every slid mapping comes from the file, nothing is rebased, the rest is unchanged; failures fall back per mapping
    def mappings(fixture):     # (address, size, slid) of every mapping of the fixture
        out = []
        for f in FILES:
            data = open(f"{fixture}/{f}", "rb").read()
            table, count = struct.unpack_from("<II", data, 0x138)
            out += [(a, z, bool(sl)) for a, z, _, _, sl in (struct.unpack_from("<5Q", data, table + 56 * j) for j in range(count))]
        return out
    def backing(out): return {int(l.split()[1], 16): l.split()[2:] for l in out.stdout.splitlines() if l.startswith("backing ")}
    def probed(fixture, rdir, env=None):
        return reb_run(fixture, rdir, {"REB_PROBE": ",".join(f"{a:x}:{z:x}" for a, z, _ in mappings(fixture)), **(env or {})})
    def totals(out): return [int(v) for v in re.search(r"pages=(\d+) plain=(\d+) auth=(\d+)", out.stdout).groups()]

    for variant in ("valid", "data_second_mapping", "two_slid_mappings", "bad_codesig", "sig_before_eof", "sig_inside_mapping"):
        fixture = f"{tmp}/hit_{variant}"
        generate(fixture, *(["--variant", variant] if variant != "valid" else []))
        rdir = f"{tmp}/hit_dir_{variant}"
        build(fixture, rdir)
        ref = probed(fixture, f"{tmp}/reb_empty")
        hit = probed(fixture, rdir)
        slid = [m for m in mappings(fixture) if m[2]]
        rname = reb_name(hit)
        want = [f"dyld: prerebased split cache '{rname}' is valid", f"dyld: prerebased split cache '{rname}' mapped ({len(slid)} mappings)"]
        check(hit.returncode == 0 and reb_lines(hit) == want and result(hit) == result(ref), f"prerebased hit ({variant}): memory, protections, load address and descriptors equal the eager run ({reb_lines(hit)})")
        got, exp = backing(hit), backing(ref)
        check(got and all(got[a][0] == ("rebased" if slid_ else "source") and got[a][1:] == exp[a][1:] for a, _, slid_ in mappings(fixture)),
              f"prerebased hit ({variant}): slid mappings come from the file, unslid ones from the source, each mapping byte-identical to the eager one ({got})")
        check(totals(hit) == [0, 0, 0] and totals(ref)[1] > 0 and "0 plain pointers rebased" in hit.stdout, f"prerebased hit ({variant}): no slot is rebased ({totals(hit)} against {totals(ref)})")

    quiet = reb_run(f"{tmp}/hit_valid", f"{tmp}/hit_dir_valid", {"REB_QUIET": "1", "REB_PROBE": "180010000:10000"})
    check(quiet.returncode == 0 and reb_lines(quiet) == [] and "dyld:" not in quiet.stdout and backing(quiet)[0x180010000][0] == "rebased",
          f"prerebased hit without verbose: the file is used and no line is logged ({quiet.stdout.strip().splitlines()[:2]})")
    # every fallback line stays on with verbose off
    def quiet_lines(out): return [l for l in out.stdout.splitlines() if l.startswith("dyld: ")]
    q = reb_run(f"{tmp}/hit_valid", f"{tmp}/reb_empty", {"REB_QUIET": "1"})
    check(len(quiet_lines(q)) == 1 and quiet_lines(q)[0].endswith("missing, rebasing eagerly"), f"prerebased quiet: a missing file is still logged ({quiet_lines(q)})")
    q = reb_run(f"{tmp}/hit_valid", f"{tmp}/reb_empty", {"REB_QUIET": "1", "REB_UUID": "0"})
    check(len(quiet_lines(q)) == 1 and "not used: dyld has no UUID" in quiet_lines(q)[0], f"prerebased quiet: 'not used' is still logged ({quiet_lines(q)})")
    stale_fx = f"{tmp}/hit_valid"
    os.utime(f"{stale_fx}/cache.01", ns=(1, os.stat(f"{stale_fx}/cache.01").st_mtime_ns + 1))
    q = reb_run(stale_fx, f"{tmp}/hit_dir_valid", {"REB_QUIET": "1"})
    check(len(quiet_lines(q)) == 1 and "is stale: source file mtime differs" in quiet_lines(q)[0], f"prerebased quiet: a stale file is still logged ({quiet_lines(q)})")
    generate(stale_fx)      # a fresh fixture for the valid file the next tests use
    build(stale_fx, f"{tmp}/hit_dir_valid")
    q = reb_run(stale_fx, f"{tmp}/hit_dir_valid", {"REB_QUIET": "1", "STUB_FAIL_MAP": "180010000", "STUB_FAIL_KIND": "mmap"})
    check(q.returncode == 0 and len(quiet_lines(q)) == 1 and "mmap of the mapping at 0x180010000 failed (errno 12)" in quiet_lines(q)[0], f"prerebased quiet: a per-mapping fallback is still logged ({quiet_lines(q)})")
    for variant in ("valid", "two_slid_mappings"):
        fixture = f"{tmp}/hit_{variant}"
        rdir = f"{tmp}/hit_dir_{variant}"
        ref = probed(fixture, f"{tmp}/reb_empty")
        rname = reb_name(ref)
        maps = mappings(fixture)
        slid = [m for m in maps if m[2]]
        for kind, errno_ in (("mmap", 12), ("mprotect", 1)):
            for address, _, _ in slid:
                out = probed(fixture, rdir, {"STUB_FAIL_MAP": f"{address:x}", "STUB_FAIL_KIND": kind})
                loud = f"dyld: prerebased split cache '{rname}': {kind} of the mapping at 0x{address:x} failed (errno {errno_}), rebasing this mapping eagerly"
                got, exp = backing(out), backing(ref)
                check(out.returncode == 0 and reb_lines(out)[1:] == [loud] + ([f"dyld: prerebased split cache '{rname}' mapped ({len(slid) - 1} mappings)"] if len(slid) > 1 else []) and result(out) == result(ref)
                      and all(got[a][0] == ("rebased" if s_ and a != address else "source") and got[a][1:] == exp[a][1:] for a, _, s_ in maps) and 0 < totals(out)[1] <= totals(ref)[1] and (len(slid) == 1 or totals(out)[1] < totals(ref)[1]),
                      f"prerebased fallback ({variant}, {kind} of {address:x}): only that mapping is rebased from the source, loud, memory identical ({reb_lines(out)[1:]})")
        # the source fails too: the process stops, as without the file, and the region is released
        out = probed(fixture, rdir, {"STUB_FAIL_MAP": f"{slid[0][0]:x}", "STUB_FAIL_KIND": "mmap", "STUB_FAIL_SOURCE": "1"})
        check(out.returncode == 1 and "error=could not mmap() part of split dyld cache" in out.stdout and "region_free=1" in out.stdout and "fds_same=1" in out.stdout,
              f"prerebased fallback ({variant}): a failing source mmap halts and releases the region ({out.stdout.strip().splitlines()[-3:]})")

    # ---- generation (STUB_NOGEN=0): a miss or a stale file is written by the process that rebased, after its rebase; nothing else is
    def finals(d): return sorted(f for f in os.listdir(d) if f.endswith(".rebased"))
    def tidy(d): return not any(f.endswith(".tmp") for f in os.listdir(d))
    def gen(fixture, rdir, env=None, mode="leave"):
        os.makedirs(rdir, exist_ok=True)
        return probed(fixture, rdir, {"STUB_NOGEN": "0", "STUB_TRACE": f"{rdir}.trace", **(env or {})}) if mode == "leave" else reb_run(fixture, rdir, {"STUB_NOGEN": "0", "STUB_TRACE": f"{rdir}.trace", **(env or {})}, mode)
    def quiet_ns(out): return SimpleNamespace(stdout="".join(l + "\n" for l in out.stdout.splitlines() if "not written: another process" not in l))
    def is_hit(out, ref, fixture):
        got, exp = backing(out), backing(ref)
        return (out.returncode == 0 and result(out) == result(ref) and totals(out) == [0, 0, 0]
                and all(got[a][0] == ("rebased" if s_ else "source") and got[a][1:] == exp[a][1:] for a, _, s_ in mappings(fixture)))

    for variant in ("valid", "data_second_mapping", "two_slid_mappings", "bad_codesig", "sig_before_eof", "sig_inside_mapping"):
        fixture = f"{tmp}/gen_{variant}"
        generate(fixture, *(["--variant", variant] if variant != "valid" else []))
        rdir = f"{tmp}/gen_dir_{variant}"
        ref = probed(fixture, f"{tmp}/reb_empty")
        run1 = gen(fixture, rdir)
        name = reb_name(run1)
        check(run1.returncode == 0 and reb_lines(run1) == [f"dyld: prerebased split cache '{name}' missing, rebasing eagerly"] and result(run1) == result(ref) and backing(run1) == backing(ref)
              and totals(run1) == totals(ref) and finals(rdir) == [name] and tidy(rdir) and trace_ops(rdir).count("rename") == 1 and "fds_same=1" in run1.stdout,
              f"generate ({variant}): a miss maps eagerly like the run without the option, writes the file, leaves no .tmp ({reb_lines(run1)})")
        run2 = gen(fixture, rdir)
        check(is_hit(run2, ref, fixture) and reb_lines(run2)[-1].endswith("mapped (%d mappings)" % len([m for m in mappings(fixture) if m[2]])) and trace_ops(rdir).count("rename") == 1,
              f"generate ({variant}): the next run hits, with memory, protections and load address equal to the eager run, and writes nothing ({reb_lines(run2)})")

    fixture = f"{tmp}/gen_valid"
    rdir = f"{tmp}/gen_dir_valid"
    ref = probed(fixture, f"{tmp}/reb_empty")
    only = finals(rdir)[0]
    # a hit that falls back for one mapping does not generate: the file was valid
    before = (os.stat(f"{rdir}/{only}").st_ino, trace_ops(rdir).count("flock"))
    fb = gen(fixture, rdir, {"STUB_FAIL_MAP": "180010000", "STUB_FAIL_KIND": "mmap"})
    check(fb.returncode == 0 and result(fb) == result(ref) and (os.stat(f"{rdir}/{only}").st_ino, trace_ops(rdir).count("flock")) == before and "missing" not in fb.stdout,
          "generate: a per-mapping fallback after a hit does not take the lock or write")
    # a stale file is rewritten (same name, new key), then hits
    os.utime(f"{fixture}/cache.01", ns=(1, os.stat(f"{fixture}/cache.01").st_mtime_ns + 1))
    stale = gen(fixture, rdir)
    check(stale.returncode == 0 and "is stale: source file mtime differs" in "".join(reb_lines(stale)) and result(stale) == result(ref) and os.stat(f"{rdir}/{only}").st_ino != before[0]
          and finals(rdir) == [only] and tidy(rdir), f"generate: a stale file is rewritten ({reb_lines(stale)})")
    check(is_hit(gen(fixture, rdir), ref, fixture), "generate: the run after the rewrite hits")
    # another policy is another name: a miss, a second file, and the first still hits
    second = gen(fixture, rdir, {"REB_POLICY": "7"})
    check(second.returncode == 0 and result(second) == result(ref) and len(finals(rdir)) == 2 and "missing" in "".join(reb_lines(second)) and tidy(rdir)
          and is_hit(gen(fixture, rdir, {"REB_POLICY": "7"}), ref, fixture) and is_hit(gen(fixture, rdir), ref, fixture),
          f"generate: a policy change is a miss under its own name, a second file, and both hit ({finals(rdir)})")

    # nothing is written when no file would be used
    for what, env in (("a zero dyld UUID", {"REB_UUID": "0"}),):
        d = f"{tmp}/gen_none"
        out = gen(fixture, d, env)
        check(out.returncode == 0 and result(out) == result(ref) and os.listdir(d) == [], f"generate: {what} writes nothing ({os.listdir(d)})")

    # eight processes on an empty directory: one writer, no .tmp, every process mapped right; half of them reach the lock after the
    # winner is done, which only the re-validation under the lock keeps from writing again
    rdir = f"{tmp}/gen_race"
    os.makedirs(rdir)
    procs = [subprocess.Popen([f"{tmp}/harness", f"{fixture}/cache", f"{fixture}/manifest.txt", "leave"], stdout=subprocess.PIPE, text=True,
                              env={**os.environ, "REB_DIR": rdir, "STUB_NOGEN": "0", "STUB_TRACE": f"{rdir}.trace", "STUB_DELAY_MS": "300", **({"STUB_FLOCK_DELAY_MS": "1500"} if i >= 4 else {})}) for i in range(8)]
    outs = [(p.communicate(timeout=60)[0], p.returncode) for p in procs]
    exp_words = len(re.findall(r"^(?:expect|untouched|auth) ", open(f"{fixture}/manifest.txt").read(), re.M))
    check(all(rc == 0 and f"words checked={exp_words} wrong=0\n" in o and "fds_same=1" in o for o, rc in outs) and len(finals(rdir)) == 1 and tidy(rdir)
          and trace_ops(rdir).count("rename") == 1 and any("another process is writing it" in o for o, _ in outs) and len({"\n".join(l for l in o.splitlines() if l.startswith("memhash")) for o, _ in outs}) == 1,
          f"generate: eight racing processes leave one file and no .tmp, each mapped correctly ({finals(rdir)}, {trace_ops(rdir).count('rename')} renames)")
    check(is_hit(gen(fixture, rdir), ref, fixture), "generate: the file the race left is hit")

    # the writer fails: the process keeps its eager result and exits cleanly
    for what, env, text in (("ENOSPC", {"STUB_ENOSPC_AFTER": "16384"}, "write of the data failed"), ("low free space", {"STUB_FREE": "1000"}, "not enough free space")):
        d = f"{tmp}/gen_fail_{what.split()[0]}"
        out = gen(fixture, d, env)
        check(out.returncode == 0 and result(out) == result(ref) and backing(out) == backing(ref) and f"not written: {text}" in out.stdout and finals(d) == [] and tidy(d),
              f"generate: {what} leaves the process mapped eagerly and correct, no file, no .tmp, a loud line")

    # pointer authentication: keys that are live mean no file; disabled keys (as mldr does) mean the file is built and used
    if pac:
        fixture = reb_fixture("pac")
        rdir = f"{tmp}/reb_pac_dir"
        os.makedirs(rdir)
        out = reb_run(fixture, rdir, mode="sign")
        reference = run(tmp, fixture, mode="sign")
        check(out.returncode == 0 and reb_lines(out) == ["dyld: DYLD_SHARED_CACHE_SPLIT_REBASED_DIR set but pointer authentication is active; mapping eagerly"]
              and "written" not in out.stdout and out.stdout.count("words checked") == 1 and "pac own accepted" in out.stdout and eager(out).split("memhash")[0] == eager(reference).split("memhash")[0],
              f"prerebased: live PAC keys log that no file is used ({reb_lines(out)})")
        # a default directory that exists, with live keys: no line without verbose, one line naming the directory with it
        dq = reb_run(fixture, rdir, {"REB_OPTIONAL": "1", "REB_QUIET": "1"}, "sign")
        check(not quiet_lines(dq) and dq.returncode == 0 and "words checked" in dq.stdout, f"prerebased default: live PAC keys log nothing without verbose ({quiet_lines(dq)})")
        dv = [l for l in reb_run(fixture, rdir, {"REB_OPTIONAL": "1"}, "sign").stdout.splitlines() if l.startswith("dyld: ")]
        check(dv == [f"dyld: default prerebased split cache directory {rdir} not used: pointer authentication is active; mapping eagerly"], f"prerebased default: live PAC keys with verbose name the directory ({dv})")
        q = reb_run(fixture, rdir, {"REB_QUIET": "1"}, "sign")
        check(len(quiet_lines(q)) == 1 and "pointer authentication is active" in quiet_lines(q)[0], f"prerebased quiet: the PAC-active line is still logged ({quiet_lines(q)})")
        one = reb_run(fixture, rdir, {"REB_NOPAC": "ia"}, "sign")      # only the IA key off: the DA key still signs
        check(reb_lines(one) == ["dyld: DYLD_SHARED_CACHE_SPLIT_REBASED_DIR set but pointer authentication is active; mapping eagerly"],
              f"prerebased: one live key is enough to refuse the file ({reb_lines(one)})")
        da_only = reb_run(fixture, rdir, {"REB_NOPAC": "da"}, "sign")     # only the DA key off: the IA key still signs
        check(reb_lines(da_only) == reb_lines(one), f"prerebased: a live IA key alone is enough to refuse the file ({reb_lines(da_only)})")
        built, path = build(fixture, rdir, {"REB_NOPAC": "1"}, "sign")
        check("-pac1-" in path and "written=1" in built.stdout, f"prerebased: with disabled keys the mode is 1 ({path})")
        # generation: live keys write nothing; disabled keys (the identity child) generate a pac1 file that the next run hits
        d = f"{tmp}/gen_pac"
        live = gen(fixture, d, mode="sign")
        check(live.returncode == 0 and os.listdir(d) == [] and "pointer authentication is active" in live.stdout, f"generate: live PAC keys write nothing ({os.listdir(d)})")
        ibdb = gen(fixture, f"{d}_ibdb", {"REB_NOPAC": "iada"}, "sign")      # IB and DB still live: not the identity
        check(ibdb.returncode == 0 and os.listdir(f"{d}_ibdb") == [] and "pointer authentication is active" in ibdb.stdout, f"generate: live IB and DB keys alone write nothing ({os.listdir(f'{d}_ibdb')})")
        for mask in (14, 13, 11, 7):      # the keys to disable (IA 1, IB 2, DA 4, DB 8): each leaves exactly one key live
            dm = f"{d}_m{mask}"
            one_live = gen(fixture, dm, {"REB_NOPAC": str(mask)}, "sign")
            check(one_live.returncode == 0 and os.listdir(dm) == [] and "pointer authentication is active" in one_live.stdout, f"generate: one live key (disabled mask {mask}) writes nothing ({os.listdir(dm)})")
        idc = gen(fixture, d, {"REB_NOPAC": "1"}, "sign")
        check(idc.returncode == 0 and len(finals(d)) == 1 and "-pac1-" in finals(d)[0] and tidy(d), f"generate: disabled keys generate a pac1 file ({finals(d)})")
        reference = run(tmp, fixture, mode="sign", env={"REB_DIR": f"{tmp}/reb_empty", "REB_NOPAC": "1", "STUB_NOGEN": "1"})
        again = gen(fixture, d, {"REB_NOPAC": "1"}, "sign")
        check(again.returncode == 0 and reb_lines(again)[-1].endswith("mapped (1 mappings)") and result(again) == result(reference) and trace_ops(d).count("rename") == 1, "generate: the pac1 file is hit")
        hit = reb_run(fixture, rdir, {"REB_NOPAC": "1"}, "sign")
        reference = run(tmp, fixture, mode="sign", env={"REB_DIR": f"{tmp}/reb_empty", "REB_NOPAC": "1"})
        check(len(reb_lines(hit)) == 2 and reb_lines(hit)[0].endswith("is valid") and reb_lines(hit)[1].endswith("mapped (1 mappings)") and result(hit) == result(reference), f"prerebased: the identity-mode file is valid ({reb_lines(hit)})")
    if arm64:     # a signer that cannot run is not "leave alone": no file is used and the host's error is logged
        rdir = f"{tmp}/reb_noauxv_dir"
        os.makedirs(rdir)
        out = reb_run(reb_fixture("noauxv"), rdir, {"SPLIT_TEST_AUXV": auxv("reb_nopac", 33, 0x1000, 16, 0xFF | (1 << 29), 0, 0)}, "sign")
        check(len(reb_lines(out)) == 1 and "not used: " in reb_lines(out)[0] and "HWCAP_PACA is not set" in reb_lines(out)[0] and not os.listdir(rdir),
              f"prerebased: a host whose signer cannot run uses no file ({reb_lines(out)})")
    if not pac:
        print("SKIP prerebased PAC probe tests: this host has no pointer authentication")

if failures:
    print(f"FAILED: {failures}")
    sys.exit(1)
print("PASS split-cache-mapper")
