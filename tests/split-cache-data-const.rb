# A split cache is mapped with __DATA_CONST read-only, but libobjc writes to a cache image's __DATA_CONST when it registers
# the image after launch, so dyld must leave it writable. Extracts the split-cache block of _main
# from src/dyld2.cpp, together with the real __DATA_CONST policy block that precedes them (RO boot-arg, DYLD_SHARED_REGION_DATA_CONST),
# runs them against stubs as an arm64 process, and checks the final __DATA_CONST protection.
# Usage: ruby tests/split-cache-data-const.rb [checkout]
require 'tmpdir'
require 'open3'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
src = File.read("#{root}/src/dyld2.cpp")
policy = src[/^\tbool dataConstReadOnlyRequested = false;\n.*?^\tif \( dyld3::internalInstall\(\) \) \{\n\t\tif \(const char\* dataConst.*?^\t\}\n/m] or abort 'DATA_CONST policy block of _main missing'
block = src[/^\tif \( sSharedCacheSplitDir != nullptr \) \{\n.*?^\t\}\n/m] or abort 'split cache block of _main missing'

Dir.mktmpdir('split-cache-data-const-') do |dir|
  File.write("#{dir}/t.cpp", <<~CPP)
    #include <stdint.h>
    #include <stdio.h>
    #include <string.h>
    #define VM_PROT_READ 1
    #define VM_PROT_WRITE 2
    struct Cache { template<class F> void changeDataConstPermissions(int, uint32_t perms, F) { last = perms; calls++; } uint32_t last = 0; int calls = 0; };
    static Cache cache;
    static struct { Cache* loadAddress = &cache; } sSharedCacheLoadInfo;
    struct ImageLoader { enum { kUseSharedRegion, kUsePrivateSharedRegion, kDontUseSharedRegion }; };
    static struct { bool verboseMapping = false; int sharedRegionMode = ImageLoader::kUseSharedRegion; } gLinkContext;
    namespace dyld3 { struct MachOLoaded; }
    static void checkSharedRegionDisable(const dyld3::MachOLoaded*, uintptr_t) {}
    static const uintptr_t mainExecutableSlide = 0;
    namespace dyld { static void log(const char*, ...) {} }
    static int mach_task_self() { return 0; }
    // the default of a process that did not ask for a different state
    bool gEnableSharedCacheDataConst = true;
    static const char* sSharedCacheSplitDir = "/split";
    enum class ClosureMode { Off }; static ClosureMode sClosureMode;
    static bool mapSplitSharedCache(const void*) { return true; }
    // an arm64 process; the policy block asks the stubs below for a boot-arg and an environment
    #define __arm64__ 1
    #define __LP64__ 1
    static bool bootRO = false, bootRW = false, internal = true; static const char* envDataConst = nullptr;
    namespace dyld3 { struct BootArgs { static bool forceReadWriteDataConst() { return bootRW; } static bool forceReadOnlyDataConst() { return bootRO; } };
                      static bool internalInstall() { return internal; } }
    namespace dyld { static void warn(const char*, ...) {} }
    static const char* _simple_getenv(const char**, const char*) { return envDataConst; }
    static int run(bool ro, const char* env) {
      cache.calls = 0; cache.last = 0; bootRO = ro; envDataConst = env;
      const char** envp = nullptr;
      const void* mainExecutableMH = nullptr;
      #{policy}
      #{block}
      return 0;
    }
    int main() {
      int bad = 0;
      run(false, nullptr);
      if ( cache.calls != 1 || cache.last != (VM_PROT_READ | VM_PROT_WRITE) ) {
        printf("FAIL: default: protection requests=%d last=%u, want 1 request for read-write\\n", cache.calls, cache.last); bad = 1;
      }
      run(true, nullptr);
      if ( cache.calls != 0 ) { printf("FAIL: RO boot-arg but %d protection requests\\n", cache.calls); bad = 1; }
      run(false, "RO");
      if ( cache.calls != 0 ) { printf("FAIL: DYLD_SHARED_REGION_DATA_CONST=RO but %d protection requests\\n", cache.calls); bad = 1; }
      if ( !bad ) printf("ok: split cache __DATA_CONST is made writable unless read-only was requested\\n");
      return bad;
    }
  CPP
  out, ok = Open3.capture2e('clang++', '-std=c++17', '-Wno-everything', "#{dir}/t.cpp", '-o', "#{dir}/t")
  abort out unless ok.success?
  out, ok = Open3.capture2e("#{dir}/t")
  puts out
  abort 'split cache data const test failed' unless ok.success?
end
