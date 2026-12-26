#!/usr/bin/env python3
"""Host test of how src/dyld2.cpp takes DYLD_SHARED_CACHE_SPLIT_REBASED_DIR. The environment parse branch is cut out of the
source and compiled with stubs: the variable must be read only when the same gates as DYLD_SHARED_CACHE_SPLIT_DIR allow it
(not setuid, allowEnvVarsSharedCache and allowEnvVarsPath), an empty value is no value. The directory checks are those of
dyld_select_dir_error, run on a relative, a long and a control character path. Source checks: the whole feature is DARLING-only
and the mapper call sits in mapSplitSharedCache before installSharedCacheGlobalState.

Usage: python3 -I tests/split-cache-rebased-env.py [checkout]   (the checkout holds src/dyld2.cpp; default: this one)
"""
import os, re, subprocess, sys, tempfile

root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
src = open(os.path.join(root, 'src/dyld2.cpp')).read()
failures = []

def check(cond, what):
    if not cond:
        failures.append(what)
        print('FAIL', what)

# the DARLING block that holds the env parse branches
m = re.search(r'#ifdef DARLING\n(?:\t//[^\n]*\n)+\telse if \( \(strcmp\(key, "DYLD_SHARED_CACHE_SPLIT_DIR"\).*?\n#endif\n(?=\telse if \( strcmp\(key, "DYLD_USE_CLOSURES"\))', src, re.S)
check(m is not None, 'the DARLING parse block is found')
block = m.group(0) if m else ''
branch = re.search(r'\telse if \( \(strcmp\(key, "DYLD_SHARED_CACHE_SPLIT_REBASED_DIR"\).*?\n\t\}\n', block, re.S)
check(branch is not None and block.count('SPLIT_REBASED_DIR") == 0') == 1, 'the variable is parsed inside the DARLING-only block')

check('#if !__ppc__\n\telse if ( (strcmp(key, "DYLD_SHARED_CACHE_SPLIT_REBASED_DIR")' in block and branch is not None and block.split(branch.group(0))[1].startswith('#endif\n'), 'the parse branch is under !__ppc__')

HARNESS = r'''
#include <stdio.h>
#include <string.h>
#include "dyld_cache_select.h"
static struct { bool allowEnvVarsSharedCache, allowEnvVarsPath; } gLinkContext;
static bool setugid;
static bool issetugid() { return setugid; }
static const char* sSharedCacheRebasedDirOut;
#define sSharedCacheSplitRebasedDir sSharedCacheRebasedDirOut
static void parse(const char* key, const char* value) { if ( 0 ) {} %BRANCH% }
static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %%d: %%s\n", __LINE__, #c); failures++; } } while (0)
static const char* run(const char* v, bool sug, bool sc, bool path) {
    sSharedCacheRebasedDirOut = nullptr; setugid = sug; gLinkContext.allowEnvVarsSharedCache = sc; gLinkContext.allowEnvVarsPath = path;
    parse("DYLD_SHARED_CACHE_SPLIT_REBASED_DIR", v); return sSharedCacheRebasedDirOut;
}
int main() {
    CHECK(run("/dev/shm/r", false, true, true) && !strcmp(run("/dev/shm/r", false, true, true), "/dev/shm/r"));
    CHECK(run("", false, true, true) == nullptr);
    CHECK(run("/dev/shm/r", true, true, true) == nullptr);
    CHECK(run("/dev/shm/r", false, false, true) == nullptr);
    CHECK(run("/dev/shm/r", false, true, false) == nullptr);
    sSharedCacheRebasedDirOut = nullptr; parse("DYLD_SHARED_CACHE_SPLIT_DIR", "/x"); CHECK(sSharedCacheRebasedDirOut == nullptr);
    // what mapSplitSharedCache then does with the value
    CHECK(dyld_select_dir_error("/dev/shm/r") == nullptr);
    CHECK(!strcmp(dyld_select_dir_error("rel/dir"), "the directory is not an absolute path"));
    char longDir[300]; memset(longDir, 'a', sizeof longDir); longDir[0] = '/'; longDir[299] = 0;
    CHECK(!strcmp(dyld_select_dir_error(longDir), "the directory path is too long"));
    CHECK(!strcmp(dyld_select_dir_error("/a\nb"), "the directory path contains a control character"));
    CHECK(!strcmp(dyld_select_dir_error("/a\x7f"), "the directory path contains a control character"));
    printf(failures ? "FAILED\n" : "OK\n");
    return failures != 0;
}
'''

def compile_run(branch_text):
    with tempfile.TemporaryDirectory() as t:
        cpp = os.path.join(t, 'h.cpp')
        open(cpp, 'w').write(HARNESS.replace('%BRANCH%', branch_text.replace('\n', ' ')).replace('%%', '%'))
        exe = os.path.join(t, 'h')
        r = subprocess.run(['c++', '-O2', '-Wall', '-Wextra', '-std=c++17', '-I', os.path.join(root, 'dyld3/shared-cache'), cpp, '-o', exe], capture_output=True, text=True)
        if r.returncode:
            return 'compile error: ' + r.stderr
        r = subprocess.run([exe], capture_output=True, text=True, timeout=60)
        return r.stdout + r.stderr

if branch:
    out = compile_run(branch.group(0))
    check(out.strip().endswith('OK'), 'parse harness: ' + out.strip())

# the call: in mapSplitSharedCache, under DARLING, before installSharedCacheGlobalState
fn = re.search(r'#if defined\(DARLING\) && !__ppc__[^\n]*\n(?://[^\n]*\n)+static bool mapSplitSharedCache\(.*?\n\}\n#endif\n', src, re.S)
check(fn is not None, 'mapSplitSharedCache is DARLING-only (not ppc) and found')
body = fn.group(0) if fn else ''
call = body.find('dyld3::mapSplitCachePrivate(')
install = body.find('installSharedCacheGlobalState(')
check(0 <= call < install, 'mapSplitCachePrivate is called before installSharedCacheGlobalState')
check('strncmp(key, "DYLD_SHARED_CACHE' not in src, 'no prefix match shadows the variable')
check(len(re.findall(r'sSharedCacheSplitRebasedDir', src)) == len(re.findall(r'sSharedCacheSplitRebasedDir', block + body)) + 2, 'no other use of the variable')
blk = re.search(r'\tdyld3::SplitCacheRebasedOptions rebased;\n.*?halt\(mkstringf\("could not map[^\n]*\n', body, re.S)
check(blk is not None, 'the options block and the mapper call are found')
H2 = r'''
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "dyld_cache_select.h"
static const char* sSharedCacheSplitRebasedDir; static const char* sSharedCacheSplitDir = "/split";
static struct { bool verboseMapping; } gLinkContext;
namespace dyld { static int logs; static char logLine[256]; static void log(const char* f, ...) { logs++; __builtin_va_list a; __builtin_va_start(a, f); vsnprintf(logLine, sizeof logLine, f, a); __builtin_va_end(a); } }
static int halted;
static void halt(const char*) { halted++; }
static const char* mkstringf(const char*, ...) { return ""; }
static const char* baseName(const char* p) { return p; }
#define basename baseName
struct macho_header { char c; };
static macho_header dsoHandle, mainMH;
#define __dso_handle dsoHandle
static macho_header* mainExecutableMH = &mainMH;
namespace dyld3 {
struct MachOFile { bool getUuid(uint8_t* u) const { memset(u, this == (const MachOFile*)&dsoHandle ? 0xD1 : 0xAA, 16); return true; } };
struct SharedCacheLoadInfo {}; struct SplitCacheMapStats {};
enum SplitCacheAuthMode { kSplitCacheAuthSign, kSplitCacheAuthLeaveAlone };
struct SplitCacheRebasedOptions { const char* dir; uint64_t policyHash; uint8_t dyldUuid[16]; bool optional; };
static int calls; static bool gotOptions;  static SplitCacheRebasedOptions got; static SplitCacheAuthMode gotMode;
static bool mapSplitCachePrivate(const char*, bool, SharedCacheLoadInfo*, SplitCacheMapStats*, SplitCacheAuthMode m, const SplitCacheRebasedOptions* r) {
    calls++; gotMode = m; gotOptions = r != nullptr; if ( r ) got = *r; return true; }
}
static SharedCacheLoadInfoStub;
'''
H2 = H2.replace('static SharedCacheLoadInfoStub;\n', '')
H2 += r'''
static const char* const kSplitRebasedDefaultDir = "%DEFAULT%";
static dyld3::SharedCacheLoadInfo sSharedCacheLoadInfo;
static char path[] = "/split/dyld_shared_cache_arm64e";
static void body() { dyld3::SplitCacheMapStats stats; %BLOCK% }
static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)
int main() {
    // not set: the default directory, marked optional so that a missing or unusable one stays silent
    sSharedCacheSplitRebasedDir = nullptr; body();
    CHECK(dyld3::calls == 1 && dyld3::gotOptions && !strcmp(dyld3::got.dir, kSplitRebasedDefaultDir) && dyld3::got.optional && dyld3::gotMode == dyld3::kSplitCacheAuthSign && !dyld::logs);
    // set: the explicit directory wins and is not optional, so a bad one is still logged by the mapper
    sSharedCacheSplitRebasedDir = "/dev/shm/r"; body();
    CHECK(dyld3::calls == 2 && dyld3::gotOptions && !strcmp(dyld3::got.dir, "/dev/shm/r") && !dyld3::got.optional && dyld3::got.policyHash == 0);
    uint8_t want[16]; memset(want, 0xD1, 16);
    CHECK(!memcmp(dyld3::got.dyldUuid, want, 16) && dyld3::gotMode == dyld3::kSplitCacheAuthSign && !dyld::logs && !halted);
    sSharedCacheSplitRebasedDir = "rel"; body();
    CHECK(dyld3::calls == 3 && !dyld3::gotOptions && !halted && dyld::logs == 1);
    CHECK(strstr(dyld::logLine, "DYLD_SHARED_CACHE_SPLIT_REBASED_DIR: ") && strstr(dyld::logLine, "not an absolute path") && strstr(dyld::logLine, "rebasing eagerly"));
    // off: no file, no line, whether it replaces the default or an explicit directory
    dyld::logs = 0; sSharedCacheSplitRebasedDir = "off"; body();
    CHECK(dyld3::calls == 4 && !dyld3::gotOptions && !dyld::logs && !halted);
    printf(failures ? "FAILED\n" : "OK\n");
    return failures != 0;
}
'''
if blk:
    with tempfile.TemporaryDirectory() as t:
        cpp = os.path.join(t, 'b.cpp')
        dflt = re.search(r'kSplitRebasedDefaultDir = "(/[^"]*)"', src)
        check(dflt is not None and dflt.group(1) == '/private/var/db/dyld/split-rebased', 'the default directory is under /private/var/db')
        open(cpp, 'w').write(H2.replace('%BLOCK%', blk.group(0)).replace('%DEFAULT%', dflt.group(1) if dflt else '/x'))
        exe = os.path.join(t, 'b')
        r = subprocess.run(['c++', '-O2', '-Wall', '-Wextra', '-Wno-unused-function', '-std=c++17', '-I', os.path.join(root, 'dyld3/shared-cache'), cpp, '-o', exe], capture_output=True, text=True)
        out = ('compile error: ' + r.stderr) if r.returncode else subprocess.run([exe], capture_output=True, text=True, timeout=60).stdout
        check(out.strip().endswith('OK'), 'options block harness: ' + out.strip())
print('FAILED' if failures else 'OK')
sys.exit(1 if failures else 0)
