#!/usr/bin/env python3
"""Host test of mapSplitCachePrivate (dyld3/SharedCacheRuntime.cpp) on the synthetic split caches of
tests/gen-split-cache-fixture.py. Synthetic data only, no Apple content.

The function is cut out of the source file, wrapped in a few stubs for the Darwin pieces it uses, compiled with the host
C++ compiler and run on each variant of the generator and on a few edits of the valid cache. A valid cache must map, with
the counts, every slot value and the protections the generator's manifest lists, the load address and the path; every
malformed one must be refused with the expected message; so must a region that is already occupied. Authenticated entries are checked with the PAC instructions themselves (autia/autda with the process's own
keys), so the signing scenarios need an arm64 Linux host with pointer authentication and are skipped without one; every
other scenario maps with the authenticated entries left alone. The cache maps at its own address (0x180000000), which must
be free in the test process, and the host page size must be at most 16 KiB.

Usage: python3 -I tests/split-cache-mapper.py [checkout]
"""
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile

root = os.path.realpath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
src = open(f"{root}/dyld3/SharedCacheRuntime.cpp").read()
generator = open(f"{root}/tests/gen-split-cache-fixture.py").read()
reservation = re.search(r"^class DarlingCacheReservation \{.*?^\};", src, re.S | re.M)
mapper = re.search(r"^static const uint32_t kDyldSplitMaxFileMappings.*?(?=^#endif // DARLING$)", src, re.S | re.M)
header = open(f"{root}/dyld3/SharedCacheRuntime.h").read()
stats = re.search(r"^struct SplitCacheMapStats \{.*?^\};", header, re.S | re.M)
auth_mode = re.search(r"^enum SplitCacheAuthMode \{.*?^\};", header, re.S | re.M)
macholoaded = open(f"{root}/dyld3/MachOLoaded.cpp").read()
signer = re.search(r"^(?:#if !__has_feature\(ptrauth_calls\)[^\n]*\n__attribute__[^\n]*\n#endif\n)?uint64_t MachOLoaded::ChainedFixupPointerOnDisk::Arm64e::signPointer\(uint64_t unsignedAddr.*?^\}", macholoaded, re.S | re.M)
variants = re.search(r"^VARIANTS = \[(.*?)\]", generator, re.S | re.M)
if not (reservation and mapper and stats and auth_mode and variants and signer):
    sys.exit("FAIL: the code to test was not found in dyld3/SharedCacheRuntime.cpp, dyld3/MachOLoaded.cpp or tests/gen-split-cache-fixture.py")

# What a variant of the generator must do: None = map, else a part of the error message. The variants that only break what
# the legacy preflight checks (the code signature) are not looked at by this function and map.
EXPECT = {
    "valid": None, "data_second_mapping": None, "auth_target_outside_region": None, "no_auth": None, "patch": None, "patch_high": None, "bad_codesig": None, "sig_before_eof": None, "sig_inside_mapping": None,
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
#include "dyld_cache_split.h"
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define DARLING 1
#ifndef __has_feature
#define __has_feature(x) 0
#endif
struct DyldSharedCache { dyld_cache_header header; };
// The real signer of dyld3/MachOLoaded.cpp, which signs with the PAC instructions on the host.
struct MachOLoaded { struct ChainedFixupPointerOnDisk { struct Arm64e { static uint64_t signPointer(uint64_t unsignedAddr, void* loc, bool addrDiv, uint16_t diversity, uint8_t key); }; }; };

namespace dyld { void log(const char* format, ...) __attribute__((format(printf, 1, 2))); void log(const char* format, ...) { va_list a; va_start(a, format); vprintf(format, a); va_end(a); } }
#include <assert.h>
#include <sys/wait.h>
// The auxiliary vector the mapper asks about pointer authentication: the file named by SPLIT_TEST_AUXV stands in for the host's.
static inline int openMaybeFabricated(const char* p, int f, int m) { return ::open(strcmp(p, "/proc/self/auxv") == 0 && getenv("SPLIT_TEST_AUXV") ? getenv("SPLIT_TEST_AUXV") : p, f, m); }
namespace dyld3 {
struct SharedCacheLoadInfo { const DyldSharedCache* loadAddress; long slide; const char* errorMessage; char path[256]; };
static inline int open(const char* p, int f, int m) { return openMaybeFabricated(p, f, m); }
static inline bool cacheRangeContains(uint64_t s, uint64_t l, uint64_t a, uint64_t z) { return dyld_cache_range_contains(s, l, a, z); }
''' + auth_mode.group(0) + "\n" + stats.group(0) + "\n" + reservation.group(0) + "\n" + mapper.group(0) + r'''
bool mapSplitCachePrivate(const char*, bool, SharedCacheLoadInfo*, SplitCacheMapStats*, SplitCacheAuthMode);
}
// The signer, compiled into the harness as it is in dyld3/MachOLoaded.cpp.
''' + signer.group(0) + r'''

// The PAC instructions that authenticate a signed value, written here and not shared with the mapper: AUTIA/AUTIB/AUTDA/AUTDB
// x0, x1. A hardware that traps on a failed authentication (FPAC) kills the child, which counts as a rejection.
__attribute__((target("arch=armv8.3-a"))) static uint64_t authenticate(int key, uint64_t value, uint64_t modifier)
{
    register uint64_t r0 __asm__("x0") = value;
    register uint64_t r1 __asm__("x1") = modifier;
    switch ( key ) {
        case 0: __asm__(".inst 0xDAC11020" : "+r"(r0) : "r"(r1)); break;   // AUTIA
        case 1: __asm__(".inst 0xDAC11420" : "+r"(r0) : "r"(r1)); break;   // AUTIB
        case 2: __asm__(".inst 0xDAC11820" : "+r"(r0) : "r"(r1)); break;   // AUTDA
        default: __asm__(".inst 0xDAC11C20" : "+r"(r0) : "r"(r1)); break; // AUTDB
    }
    return r0;
}
static bool authenticates(int key, uint64_t value, uint64_t modifier, uint64_t target)
{
    fflush(stdout);
    pid_t pid = fork();
    if ( pid == 0 )
        _exit(authenticate(key, value, modifier) == target ? 0 : 1);
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// argv: cache path, manifest path, "sign" or "leave" (what to do with authenticated entries), optional "occupy" (something already
// lives in the region). Prints "error=<message>", or the counts, the load address and path, the permissions of the mappings in the
// region, the number of words checked and wrong and, in the signing mode, the number of authenticated slots that gave back their target.
int main(int argc, char** argv)
{
    const bool sign = strcmp(argv[3], "sign") == 0;
    if ( argc > 4 && mmap((void*)0x180000000ULL, 0x4000, PROT_READ, MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0) == MAP_FAILED )
        return 2;
    dyld3::SharedCacheLoadInfo info;
    dyld3::SplitCacheMapStats stats;
    if ( !dyld3::mapSplitCachePrivate(argv[1], true, &info, &stats, sign ? dyld3::kSplitCacheAuthSign : dyld3::kSplitCacheAuthLeaveAlone) ) {
        printf("error=%s\n", info.errorMessage ? info.errorMessage : "(none)");
        return 1;
    }
    printf("stats files=%u mappings=%u pages=%llu plain=%llu auth=%llu\n", stats.files, stats.mappings, (unsigned long long)stats.rebase.pagesWithChains,
           (unsigned long long)stats.rebase.plainRebased, (unsigned long long)(stats.rebase.authSigned + stats.rebase.authLeftAlone));
    printf("authenticated signed=%llu left=%llu\n", (unsigned long long)stats.rebase.authSigned, (unsigned long long)stats.rebase.authLeftAlone);
    printf("load=%p path=%s\n", (const void*)info.loadAddress, info.path);
    FILE* maps = fopen("/proc/self/maps", "r");
    char line[512];
    while ( fgets(line, sizeof line, maps) ) {
        unsigned long long start, end;
        char perms[8];
        if ( sscanf(line, "%llx-%llx %7s", &start, &end, perms) == 3 && start >= 0x180000000ULL && start < 0x180040000ULL )
            printf("maps %llx %s\n", start, perms);
    }
    FILE* f = fopen(argv[2], "r");
    char kind[16];
    unsigned long long address, value;
    unsigned wrong = 0, checked = 0, authChecked = 0, authWrong = 0, trials = 0, rejected = 0;
    while ( fgets(line, sizeof line, f) ) {
        if ( sscanf(line, "%15s %llx %llx", kind, &address, &value) == 3 && (strcmp(kind, "expect") == 0 || strcmp(kind, "untouched") == 0) ) {
            ++checked;
            wrong += *(const uint64_t*)address != value;
        }
        unsigned long long target, raw;
        unsigned keyIsData, addrDiv, diversity;
        if ( sscanf(line, "auth %llx %llx %u %u %x %llx", &address, &target, &keyIsData, &addrDiv, &diversity, &raw) == 6 ) {
            const uint64_t slot = *(const uint64_t*)address;
            if ( !sign ) {                        // left alone: the on-disk chain entry
                ++authChecked;
                authWrong += slot != raw;
                continue;
            }
            // The modifier from the slide info's fields: the diversity, with the slot address (its low 48 bits) blended in
            // above it when the entry says so.
            const uint64_t blend = (address & 0x0000FFFFFFFFFFFFULL) | ((uint64_t)diversity << 48);
            const uint64_t modifier = addrDiv ? blend : diversity;
            ++authChecked;
            authWrong += !authenticates(keyIsData ? 2 : 0, slot, modifier, target);
            // A PAC is a truncated MAC, so one wrong guess can pass by chance: these trials are pooled and need a clear majority.
            for (unsigned bit = 0; bit != 16; ++bit) { ++trials; rejected += !authenticates(keyIsData ? 2 : 0, slot, modifier ^ (1ULL << bit), target); }
            ++trials; rejected += !authenticates(keyIsData ? 3 : 1, slot, modifier, target);                    // the other key of the pair
            ++trials; rejected += !authenticates(keyIsData ? 2 : 0, slot, addrDiv ? diversity : blend, target); // address blend omitted or added
        }
    }
    printf("words checked=%u wrong=%u\n", checked, wrong);
    printf("authenticated checked=%u wrong=%u\n", authChecked, authWrong);
    if ( sign )
        printf("rejected trials=%u rejected=%u\n", trials, rejected);
    return wrong != 0 || authWrong != 0;
}
'''

failures = 0


def check(ok, what):
    global failures
    print(("ok   " if ok else "FAIL ") + what)
    failures += not ok


def generate(directory, *args):
    subprocess.run([sys.executable, "-I", f"{root}/tests/gen-split-cache-fixture.py", directory, *args], check=True, capture_output=True)


def run(tmp, fixture, mode="leave", *extra, auxv=None):
    env = dict(os.environ)
    if auxv is not None:
        env["SPLIT_TEST_AUXV"] = auxv
    return subprocess.run([f"{tmp}/harness", f"{fixture}/cache", f"{fixture}/manifest.txt", mode, *extra], capture_output=True, text=True, env=env)


def first_line(out):
    return out.stdout.splitlines()[0] if out.stdout else out.stderr.strip()


def host_has_pac():
    if platform.machine() not in ("aarch64", "arm64"):
        return False
    data = open("/proc/self/auxv", "rb").read()
    words = struct.unpack(f"<{len(data) // 8}Q", data)
    return any(t == 16 and v & (1 << 30) for t, v in zip(words[::2], words[1::2]))


def fabricated_auxv(path, *pairs):
    open(path, "wb").write(b"".join(struct.pack("<QQ", t, v) for t, v in (*pairs, (0, 0))))


# The protections the valid variants must end up with, by mapping start (the generator's pages are 16 KiB): the main
# file's mapping is read+execute, and the data file's mapping read+write after the rebase made it writable.
PERMS = {"valid": {0x180000000: "r-xp", 0x180010000: "rw-p"}, "data_second_mapping": {0x180000000: "r-xp", 0x180010000: "r--p", 0x180014000: "rw-p"}}

with tempfile.TemporaryDirectory(prefix="split-cache-mapper-") as tmp:
    open(f"{tmp}/harness.cpp", "w").write(harness)
    build = subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror=format", "-Wno-unused-function", "-I", f"{root}/dyld3/shared-cache",
                            f"{tmp}/harness.cpp", "-o", f"{tmp}/harness"], capture_output=True, text=True)
    if build.returncode != 0:
        sys.exit("FAIL: the extracted mapper does not compile:\n" + build.stderr)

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
        expected_words = len(re.findall(r"^(?:expect|untouched) ", manifest, re.M))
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
    out = run(tmp, fixture, "leave", "occupy")
    check(out.returncode == 1 and "could not reserve unoccupied private shared cache region" in out.stdout, f"an occupied region is refused ({out.stdout.strip()})")

    # --- authenticated entries: left alone on request, and signed with the process's own keys
    fixture = f"{tmp}/leave_alone"
    generate(fixture, "--variant", "valid")
    auth_n = len(re.findall(r"^auth ", open(f"{fixture}/manifest.txt").read(), re.M))
    out = run(tmp, fixture, "leave")
    check(out.returncode == 0 and f"authenticated signed=0 left={auth_n}\n" in out.stdout and f"authenticated checked={auth_n} wrong=0\n" in out.stdout,
          f"leave-alone mode keeps the {auth_n} authenticated entries in their on-disk form ({first_line(out)})")

    fabricated_auxv(f"{tmp}/auxv-no-paca", (16, 3))
    fabricated_auxv(f"{tmp}/auxv-no-hwcap", (6, 16384))
    fabricated_auxv(f"{tmp}/auxv-pacg-only", (16, 1 << 31))      # PACG (generic authentication) is not PACA
    open(f"{tmp}/auxv-truncated", "wb").write(struct.pack("<Q", 16))
    for name, auxv, message in (("no_pac_fails", f"{tmp}/auxv-no-paca", "has no pointer authentication"),
                                ("pacg_only_fails", f"{tmp}/auxv-pacg-only", "has no pointer authentication"),
                                ("no_hwcap_fails", f"{tmp}/auxv-no-hwcap", "has no AT_HWCAP"),
                                ("auxv_truncated_fails", f"{tmp}/auxv-truncated", "auxiliary vector is unreadable"),
                                ("auxv_missing_fails", f"{tmp}/does-not-exist", "cannot be opened")):
        fixture = f"{tmp}/{name}"
        generate(fixture, "--variant", "valid")
        out = run(tmp, fixture, "sign", auxv=auxv)
        check(out.returncode == 1 and message in out.stdout, f"{name}: refused with '{message}' ({first_line(out)})")
    fixture = f"{tmp}/no_pac_without_auth_entries"
    generate(fixture, "--variant", "no_auth")
    out = run(tmp, fixture, "sign", auxv=f"{tmp}/auxv-no-paca")
    check(out.returncode == 0 and "authenticated signed=0 left=0\n" in out.stdout, f"a cache without authenticated entries maps on a host without pointer authentication ({first_line(out)})")

    if not host_has_pac():
        print("skip the signing scenarios (the host has no pointer authentication)")
    else:
        fixture = f"{tmp}/sign_host"
        generate(fixture, "--variant", "valid")
        manifest = open(f"{fixture}/manifest.txt").read()
        auth_n = len(re.findall(r"^auth ", manifest, re.M))
        out = run(tmp, fixture, "sign")
        check(out.returncode == 0 and f"authenticated signed={auth_n} left=0\n" in out.stdout, f"sign: every authenticated entry is signed ({first_line(out)})")
        check(f"authenticated checked={auth_n} wrong=0\n" in out.stdout, f"sign: all {auth_n} signed slots authenticate to their target with the key, diversity and slot address of their entry")
        trials = re.search(r"rejected trials=(\d+) rejected=(\d+)", out.stdout)
        check(trials is not None and int(trials.group(1)) >= 18 * auth_n and int(trials.group(2)) >= 0.9 * int(trials.group(1)),
              f"sign: a wrong modifier, key or address blend is rejected ({trials.group(0) if trials else out.stdout.strip()})")
        fixture = f"{tmp}/sign_outside"
        generate(fixture, "--variant", "auth_target_outside_region")
        out = run(tmp, fixture, "sign")
        check(out.returncode == 1 and "target lies outside the cache region" in out.stdout, f"sign: an authenticated target outside the region is refused ({first_line(out)})")

if failures:
    print(f"FAILED: {failures}")
    sys.exit(1)
print("PASS split-cache-mapper")
