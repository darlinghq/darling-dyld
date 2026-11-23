#!/usr/bin/env python3
"""Host test of mapSplitCachePrivate (dyld3/SharedCacheRuntime.cpp) on the synthetic split caches of
tests/gen-split-cache-fixture.py. Synthetic data only, no Apple content.

The function is cut out of the source file, wrapped in a few stubs for the Darwin pieces it uses, compiled with the host
C++ compiler and run on each variant of the generator and on a few edits of the valid cache. A valid cache must map, with
the counts, every slot value and the protections the generator's manifest lists, the load address and the path; every
malformed one must be refused with the expected message; so must a region that is already occupied. The cache maps at its
own address (0x180000000), which must be free in the test process, and the host page size must be at most 16 KiB.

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
stats = re.search(r"^struct SplitCacheMapStats \{.*?^\};", open(f"{root}/dyld3/SharedCacheRuntime.h").read(), re.S | re.M)
variants = re.search(r"^VARIANTS = \[(.*?)\]", generator, re.S | re.M)
if not (reservation and mapper and stats and variants):
    sys.exit("FAIL: the code to test was not found in dyld3/SharedCacheRuntime.cpp or tests/gen-split-cache-fixture.py")

# What a variant of the generator must do: None = map, else a part of the error message. The variants that only break what
# the legacy preflight checks (the code signature) are not looked at by this function and map.
EXPECT = {
    "valid": None, "data_second_mapping": None, "bad_codesig": None, "sig_before_eof": None, "sig_inside_mapping": None,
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
struct DyldSharedCache { dyld_cache_header header; };
namespace dyld { void log(const char* format, ...) __attribute__((format(printf, 1, 2))); void log(const char* format, ...) { va_list a; va_start(a, format); vprintf(format, a); va_end(a); } }
namespace dyld3 {
struct SharedCacheLoadInfo { const DyldSharedCache* loadAddress; long slide; const char* errorMessage; char path[256]; };
static inline int open(const char* p, int f, int m) { return ::open(p, f, m); }
static inline bool cacheRangeContains(uint64_t s, uint64_t l, uint64_t a, uint64_t z) { return dyld_cache_range_contains(s, l, a, z); }
''' + stats.group(0) + "\n" + reservation.group(0) + "\n" + mapper.group(0) + r'''
bool mapSplitCachePrivate(const char*, bool, SharedCacheLoadInfo*, SplitCacheMapStats*);
}
// argv: cache path, manifest path, optional "occupy" (something already lives in the region). Prints "error=<message>", or the
// counts, the load address and path, the permissions of the mappings in the region and the number of words checked and wrong.
int main(int argc, char** argv)
{
    if ( argc > 3 && mmap((void*)0x180000000ULL, 0x4000, PROT_READ, MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0) == MAP_FAILED )
        return 2;
    dyld3::SharedCacheLoadInfo info;
    dyld3::SplitCacheMapStats stats;
    if ( !dyld3::mapSplitCachePrivate(argv[1], true, &info, &stats) ) {
        printf("error=%s\n", info.errorMessage ? info.errorMessage : "(none)");
        return 1;
    }
    printf("stats files=%u mappings=%u pages=%llu plain=%llu auth=%llu\n", stats.files, stats.mappings, (unsigned long long)stats.rebase.pagesWithChains,
           (unsigned long long)stats.rebase.plainRebased, (unsigned long long)stats.rebase.authLeftAlone);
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
    unsigned wrong = 0, checked = 0;
    while ( fgets(line, sizeof line, f) ) {
        if ( sscanf(line, "%15s %llx %llx", kind, &address, &value) == 3 && (strcmp(kind, "expect") == 0 || strcmp(kind, "untouched") == 0) ) {
            ++checked;
            wrong += *(const uint64_t*)address != value;
        }
    }
    printf("words checked=%u wrong=%u\n", checked, wrong);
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


def run(tmp, fixture, *extra):
    return subprocess.run([f"{tmp}/harness", f"{fixture}/cache", f"{fixture}/manifest.txt", *extra], capture_output=True, text=True)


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
        out = subprocess.run([f"{tmp}/harness", f"{long_dir}/cache", f"{fixture}/manifest.txt"], capture_output=True, text=True)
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

if failures:
    print(f"FAILED: {failures}")
    sys.exit(1)
print("PASS split-cache-mapper")
