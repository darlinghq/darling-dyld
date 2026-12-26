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

Usage: python3 -I tests/split-cache-mapper.py [checkout]
"""
import os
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
stats = re.search(r"^enum SplitCacheAuthMode \{.*?^struct SplitCacheMapStats \{.*?^\};", open(f"{root}/dyld3/SharedCacheRuntime.h").read(), re.S | re.M)
sign_pointer = re.search(r"^#if !__has_feature\(ptrauth_calls\).*?^uint64_t MachOLoaded::ChainedFixupPointerOnDisk::Arm64e::signPointer\(uint64_t unsignedAddr.*?^\}", open(f"{root}/dyld3/MachOLoaded.cpp").read(), re.S | re.M)
variants = re.search(r"^VARIANTS = \[(.*?)\]", generator, re.S | re.M)
if not (reservation and mapper and stats and variants and sign_pointer):
    sys.exit("FAIL: the code to test was not found in dyld3/SharedCacheRuntime.cpp, dyld3/MachOLoaded.cpp or tests/gen-split-cache-fixture.py")

# What a variant of the generator must do: None = map, else a part of the error message. The variants that only break what
# the legacy preflight checks (the code signature) are not looked at by this function and map.
EXPECT = {
    "valid": None, "objc": None, "objc_no_ro": None, "objc_no_ptrs": None, "objc_short_ro": None, "objc_mid_ro": None, "objc_edge_ro": None, "data_second_mapping": None, "auth_target_outside_region": None, "patch": None, "patch_high": None, "bad_codesig": None, "sig_before_eof": None, "sig_inside_mapping": None,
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
#include "dyld_cache_split.h"
#ifndef __has_feature
#define __has_feature(x) 0
#endif
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define DARLING 1
struct DyldSharedCache { dyld_cache_header header; };
namespace dyld { void log(const char* format, ...) __attribute__((format(printf, 1, 2))); void log(const char* format, ...) { va_list a; va_start(a, format); vprintf(format, a); va_end(a); } }
namespace dyld3 {
struct SharedCacheLoadInfo { const DyldSharedCache* loadAddress; long slide; const char* errorMessage; char path[256]; };
// SPLIT_TEST_AUXV stands in for the host's auxiliary vector, so that hosts with and without pointer authentication can be simulated.
static inline int open(const char* p, int f, int m) { const char* fake = getenv("SPLIT_TEST_AUXV"); return ::open((fake != nullptr && strcmp(p, "/proc/self/auxv") == 0) ? fake : p, f, m); }
static inline bool cacheRangeContains(uint64_t s, uint64_t l, uint64_t a, uint64_t z) { return dyld_cache_range_contains(s, l, a, z); }
struct MachOLoaded { struct ChainedFixupPointerOnDisk { struct Arm64e { static uint64_t signPointer(uint64_t, void*, bool, uint16_t, uint8_t); }; }; };
''' + sign_pointer.group(0) + r'''
''' + stats.group(0) + "\n" + reservation.group(0) + "\n" + mapper.group(0) + r'''
bool mapSplitCachePrivate(const char*, bool, SharedCacheLoadInfo*, SplitCacheMapStats*, SplitCacheAuthMode);
}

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
    const bool signing = strcmp(argv[3], "sign") == 0;
    if ( argc > 4 && mmap((void*)0x180000000ULL, 0x4000, PROT_READ, MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0) == MAP_FAILED )
        return 2;
    dyld3::SharedCacheLoadInfo info;
    dyld3::SplitCacheMapStats stats;
    if ( !dyld3::mapSplitCachePrivate(argv[1], true, &info, &stats, signing ? dyld3::kSplitCacheAuthSign : dyld3::kSplitCacheAuthLeaveAlone) ) {
        printf("error=%s\n", info.errorMessage ? info.errorMessage : "(none)");
        if ( signing ) {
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
    while ( fgets(line, sizeof line, maps) ) {
        unsigned long long start, end;
        char perms[8];
        if ( sscanf(line, "%llx-%llx %7s", &start, &end, perms) == 3 && start >= 0x180000000ULL && start < 0x180040000ULL )
            printf("maps %llx %s\n", start, perms);
    }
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
            check(out.returncode == 1 and f"error=split cache has authenticated pointers but the {message}" in out.stdout and "region_free=1" in out.stdout,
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

if failures:
    print(f"FAILED: {failures}")
    sys.exit(1)
print("PASS split-cache-mapper")
