#!/usr/bin/env python3
"""Host test of splitCacheMainFile (dyld3/SharedCacheRuntime.cpp): which main cache file a process gets from a directory,
checked against real files in temporary directories. Synthetic empty files only, no Apple content.

The function and its probe are cut out of the source and compiled with the host C++ compiler; dyld3::stat is the host's stat.
The CPU constants of <mach/machine.h> are written here from the Mach-O definitions, since the host has no such header.

Usage: python3 -I tests/split-cache-main-file.py [checkout]
"""
import os
import re
import subprocess
import sys
import tempfile

root = os.path.realpath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
src = open(f"{root}/dyld3/SharedCacheRuntime.cpp").read()
code = re.search(r"^static bool splitCacheFileMayExist.*?^\}\n(?=#endif // DARLING split cache file selection)", src, re.S | re.M)
if not code:
    sys.exit("FAIL: splitCacheMainFile was not found in dyld3/SharedCacheRuntime.cpp")

harness = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include "dyld_cache_select.h"
namespace dyld3 { static inline int stat(const char* path, struct stat* buffer) { return ::stat(path, buffer); } }
namespace dyld3 {
''' + code.group(0) + r'''
}
int main(int argc, char** argv)
{
    // dir cputype subtype pathSize
    char path[512] = "untouched";
    dyld_select_file_result result = (dyld_select_file_result)99;
    const char* error = dyld3::splitCacheMainFile(argv[1][0] == '-' ? nullptr : argv[1], (uint32_t)strtoul(argv[2], nullptr, 0), (uint32_t)strtoul(argv[3], nullptr, 0), path, (size_t)atoi(argv[4]), &result);
    printf("result=%d path=%s error=%s\n", (int)result, path, error ? error : "none");
    return 0;
}
'''
NO_CACHE, NO_FILE, FILE = 0, 1, 2
ARM64, X86_64, I386 = 0x0100000C, 0x01000007, 7
ALL, V8, E = 0, 1, 2

failures = 0
def check(ok, what):
    global failures
    print(("ok   " if ok else "FAIL ") + what)
    failures += 0 if ok else 1

with tempfile.TemporaryDirectory() as tmp:
    open(f"{tmp}/harness.cpp", "w").write(harness)
    build = subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                            f"-I{root}/dyld3/shared-cache",
                            f"{tmp}/harness.cpp", "-o", f"{tmp}/harness"], capture_output=True, text=True)
    if build.returncode != 0:
        sys.exit("FAIL: the harness did not build\n" + build.stderr)

    def run(directory, cputype, subtype, size=256):
        out = subprocess.run([f"{tmp}/harness", directory if directory is not None else "-", str(cputype), str(subtype), str(size)], capture_output=True, text=True)
        m = re.match(r"result=(\d+) path=(.*) error=(.*)\n$", out.stdout)
        if out.returncode != 0 or not m:
            sys.exit("FAIL: the harness crashed\n" + out.stderr + out.stdout)
        return int(m.group(1)), m.group(2), m.group(3)

    def directory(name, *archs):
        d = f"{tmp}/{name}"
        os.mkdir(d)
        for a in archs:
            open(f"{d}/dyld_shared_cache_{a}", "w").close()
        return d

    only_e = directory("only_e", "arm64e")
    both = directory("both", "arm64", "arm64e")
    only_64 = directory("only_64", "arm64")
    empty = directory("empty")
    other = directory("other", "x86_64", "arm64e_extra")

    check(run(only_e, ARM64, E) == (FILE, f"{only_e}/dyld_shared_cache_arm64e", "none"), "arm64e program, arm64e file")
    check(run(both, ARM64, E) == (FILE, f"{both}/dyld_shared_cache_arm64e", "none"), "arm64e program takes the arm64e file even when an arm64 file exists")
    check(run(only_64, ARM64, E)[0] == NO_FILE, "arm64e program does not fall back to an arm64 file")
    check(run(both, ARM64, ALL) == (FILE, f"{both}/dyld_shared_cache_arm64", "none"), "arm64 program prefers the arm64 file")
    check(run(both, ARM64, V8) == (FILE, f"{both}/dyld_shared_cache_arm64", "none"), "arm64 (v8) program prefers the arm64 file")
    check(run(only_e, ARM64, ALL) == (FILE, f"{only_e}/dyld_shared_cache_arm64e", "none"), "arm64 program falls back to the arm64e file")
    check(run(only_e, ARM64, 0x80000000 | ALL) == (FILE, f"{only_e}/dyld_shared_cache_arm64e", "none"), "a subtype flag bit does not matter")
    check(run(only_64, ARM64, ALL) == (FILE, f"{only_64}/dyld_shared_cache_arm64", "none"), "arm64 program, arm64 file only")
    check(run(empty, ARM64, ALL)[0] == NO_FILE and run(empty, ARM64, E)[0] == NO_FILE, "an empty directory has no file for either program")
    check(run(other, ARM64, E)[0] == NO_FILE, "files with a longer name or another architecture are not taken")
    check(run(only_e + "/", ARM64, ALL) == (FILE, f"{only_e}/dyld_shared_cache_arm64e", "none"), "a trailing slash is not doubled")
    # a program of an architecture with no split mapper never touches the directory, whatever it holds or is
    for cpu in (X86_64, I386):
        check(run(only_e, cpu, 3)[0] == NO_CACHE and run(f"{tmp}/missing", cpu, 3) == (NO_CACHE, "untouched", "none") and run("relative", cpu, 3) == (NO_CACHE, "untouched", "none"),
              f"cputype {cpu:#x} gets no cache and no error, even from a bad directory")
    # a directory that cannot be reached is for the mapper to report: the first name is chosen, not "no cache"
    check(run(f"{tmp}/missing", ARM64, E) == (FILE, f"{tmp}/missing/dyld_shared_cache_arm64e", "none"), "a missing directory is not a missing architecture")
    check(run(f"{tmp}/missing", ARM64, ALL) == (FILE, f"{tmp}/missing/dyld_shared_cache_arm64", "none"), "a missing directory: an arm64 program names the arm64 file")
    notdir = f"{tmp}/notdir"
    open(notdir, "w").close()
    check(run(notdir, ARM64, ALL) == (FILE, f"{notdir}/dyld_shared_cache_arm64", "none"), "a file given as the directory is left to the mapper")
    if os.geteuid() != 0:
        locked = directory("locked", "arm64e")
        os.chmod(locked, 0)
        check(run(locked, ARM64, ALL) == (FILE, f"{locked}/dyld_shared_cache_arm64", "none"), "a directory whose files cannot be looked at is left to the mapper")
        os.chmod(locked, 0o700)
    else:
        print("SKIP the unreadable directory case: running as root")
    # errors of the directory and path
    check(run("relative", ARM64, ALL)[2] == "the directory is not an absolute path", "a relative directory is an error")
    check(run(None, ARM64, ALL)[2] == "no directory given", "no directory is an error")
    check(run(only_e, ARM64, E, 10)[2] == "the cache file path is too long", "a buffer that is too small is an error")
    check(run(only_e, ARM64, ALL, 10)[2] == "the cache file path is too long", "... also for the first of two names")
    exact = len(f"{only_e}/dyld_shared_cache_arm64e") + 1
    check(run(only_e, ARM64, E, exact) == (FILE, f"{only_e}/dyld_shared_cache_arm64e", "none"), "a buffer that fits exactly works")
    # plain arm64 with a buffer that fits "arm64" but not "arm64e": the first name is a miss, the second cannot be built
    fits_arm64 = len(f"{only_e}/dyld_shared_cache_arm64") + 1
    check(run(only_e, ARM64, ALL, fits_arm64)[2] == "the cache file path is too long", "the fallback name that does not fit is reported, not skipped")

if failures:
    print(f"FAILED: {failures}")
    sys.exit(1)
print("PASS split-cache-main-file")
