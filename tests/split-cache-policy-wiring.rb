# How dyld2.cpp wires DYLD_SHARED_CACHE_SPLIT_POLICY into a process: the environment branch of processDyldEnvironmentVariable
# (who may set it, issetugid included) and mapSplitSharedCache (when the policy file is read, what a refusal halts with, and that a refused policy
# maps nothing). Both are cut out of src/dyld2.cpp and compiled against stubs of their collaborators, so deleting either one
# makes a check fail. The policy parser itself is tests/split-cache-policy.rb.
# Usage: ruby tests/split-cache-policy-wiring.rb [checkout]
require 'tmpdir'
require 'open3'

root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
dyld2 = File.read("#{root}/src/dyld2.cpp")
branch = dyld2[/^\telse if \( \(strcmp\(key, "DYLD_SHARED_CACHE_SPLIT_POLICY"\) == 0\).*?^\t\}/m] or abort 'policy environment branch missing'
abort 'processDyldEnvironmentVariable does not hold the policy branch' unless dyld2[/^void processDyldEnvironmentVariable\(.*?^\}/m].to_s.include?(branch)
base = dyld2[/^static const char\* basename\(.*?^\}/m] or abort 'basename missing'
mapper = dyld2[/^static bool mapSplitSharedCache\(.*?^\}/m] or abort 'mapSplitSharedCache missing'

Dir.mktmpdir('split-cache-policy-wiring-') do |dir|
  File.write("#{dir}/t.cpp", <<~CPP)
    #include <stdint.h>
    #include <stddef.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <stdarg.h>
    #include <string.h>
    #include <string>
    #include <vector>
    #define DARLING 1
    #define basename dyld_basename   // glibc declares its own
    #include "dyld_cache_select.h"
    static int failures = 0;
    #define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\\n", __LINE__, #cond); ++failures; } } while (0)

    static struct { bool allowEnvVarsSharedCache, allowEnvVarsPath, verboseMapping; } gLinkContext;
    static bool gSetugid;
    static bool issetugid() { return gSetugid; }
    static const char* sSharedCacheSplitDir;
    static const char* sSharedCacheSplitPolicy;
    bool gEnableSharedCacheDataConst = true;
    struct macho_header { uint32_t cputype, cpusubtype; };
    struct SharedCacheLoadInfo { char path[256]; };
    static SharedCacheLoadInfo sSharedCacheLoadInfo;
    static std::vector<std::string> logs;
    namespace dyld { static void log(const char* format, ...) { char b[512]; va_list a; va_start(a, format); vsnprintf(b, sizeof(b), format, a); va_end(a); logs.push_back(b); } }
    static const char* mkstringf(const char* format, ...) { static char b[512]; va_list a; va_start(a, format); vsnprintf(b, sizeof(b), format, a); va_end(a); return b; }
    static void halt(const char* message) { throw std::string(message); }
    namespace dyld3 {
      struct SplitCacheMapStats {};
      struct SharedCacheFindDylibResults { const char* pathInCache; };
      struct SharedCacheAllowList { const char* const* paths; size_t count; };
      static const SharedCacheAllowList& sharedCacheAllowList() { static const SharedCacheAllowList l = { nullptr, 0 }; return l; }
      static bool findInSharedCacheImage(const SharedCacheLoadInfo&, const char*, SharedCacheFindDylibResults*) { return false; }
      static struct { const char* error = nullptr; dyld_select_file_result result = kDyldSelectFile; int calls = 0; } selection;
      static const char* splitCacheMainFile(const char*, uint32_t, uint32_t, char* path, size_t pathSize, dyld_select_file_result* result)
      { ++selection.calls; snprintf(path, pathSize, "%s", "/cache/dyld_shared_cache_arm64e"); *result = selection.result; return selection.error; }
      static struct { const char* error = nullptr; size_t line = 0; int calls = 0; std::string path; } policy;
      static const char* loadSplitCachePolicy(const char* path, size_t* line) { ++policy.calls; policy.path = path; *line = policy.line; return policy.error; }
      static struct { bool ok = true; int calls = 0; } mapper;
      static bool mapSplitCachePrivate(const char*, bool, SharedCacheLoadInfo*, SplitCacheMapStats*) { ++mapper.calls; return mapper.ok; }
    }
    static int installCalls;
    static void installSharedCacheGlobalState(bool) { ++installCalls; }

    #{base}
    #{mapper}

    static void process(const char* key, const char* value) {
      if ( false ) {}
      #{branch}
    }

    // the message a mapping attempt halts with, empty when it returned; *mapped says whether it returned true
    static std::string attempt(const char* dir, const char* policyPath, bool* mapped = nullptr) {
      sSharedCacheSplitDir = dir; sSharedCacheSplitPolicy = policyPath;
      dyld3::policy.calls = 0; dyld3::mapper.calls = 0; dyld3::selection.calls = 0; installCalls = 0; logs.clear();
      macho_header mh = { kDyldSelectCpuTypeArm64, kDyldSelectSubtypeArm64E };
      try { bool r = mapSplitSharedCache(&mh); if ( mapped ) *mapped = r; } catch (const std::string& m) { return m; }
      return "";
    }

    int main() {
      // --- who may set it: the same two permissions as DYLD_SHARED_CACHE_SPLIT_DIR, and no other spelling ---
      const char* kPolicy = "/some/policy";
      struct Case { bool shared, path; bool stored; } cases[] = { { true, true, true }, { true, false, false }, { false, true, false }, { false, false, false } };
      for (const Case& c : cases) {
        sSharedCacheSplitPolicy = nullptr; sSharedCacheSplitDir = nullptr;
        gLinkContext.allowEnvVarsSharedCache = c.shared; gLinkContext.allowEnvVarsPath = c.path;
        process("DYLD_SHARED_CACHE_SPLIT_POLICY", kPolicy);
        CHECK((sSharedCacheSplitPolicy == kPolicy) == c.stored);
        CHECK(sSharedCacheSplitDir == nullptr);                    // the policy variable never sets the directory
      }
      gLinkContext.allowEnvVarsSharedCache = true; gLinkContext.allowEnvVarsPath = true;
      sSharedCacheSplitPolicy = nullptr;
      process("DYLD_SHARED_CACHE_SPLIT_POLICY_X", kPolicy); process("dyld_shared_cache_split_policy", kPolicy); process("DYLD_SHARED_CACHE_SPLIT_DIR", kPolicy);
      CHECK(sSharedCacheSplitPolicy == nullptr);
      process("DYLD_SHARED_CACHE_SPLIT_POLICY", "");              // an empty value is no value, as for the directory
      CHECK(sSharedCacheSplitPolicy == nullptr);
      gSetugid = true;                                            // a setuid process cannot choose the policy, as for the directory
      process("DYLD_SHARED_CACHE_SPLIT_POLICY", kPolicy);
      CHECK(sSharedCacheSplitPolicy == nullptr);
      gSetugid = false;
      process("DYLD_SHARED_CACHE_SPLIT_POLICY", kPolicy);
      CHECK(sSharedCacheSplitPolicy == kPolicy);

      // --- when it is read ---
      bool mapped = false;
      std::string m = attempt("/cache", nullptr, &mapped);       // no variable: the loader is not called, the built-in list stays
      CHECK(m.empty() && mapped && dyld3::policy.calls == 0 && dyld3::mapper.calls == 1);
      m = attempt("/cache", "/launcher/dyld-cache.policy", &mapped);
      CHECK(m.empty() && mapped && dyld3::policy.calls == 1 && dyld3::policy.path == "/launcher/dyld-cache.policy" && dyld3::mapper.calls == 1 && installCalls == 1);
      // a process that maps no cache has no use for the policy, so a bad one cannot halt it
      dyld3::policy.error = "the install name is listed twice";
      dyld3::selection.result = kDyldSelectNoCacheForArch;
      m = attempt("/cache", "/launcher/dyld-cache.policy", &mapped);
      CHECK(m.empty() && !mapped && dyld3::policy.calls == 0 && dyld3::mapper.calls == 0);
      dyld3::selection.result = kDyldSelectNoFile;
      m = attempt("/cache", "/launcher/dyld-cache.policy", &mapped);
      CHECK(m.empty() && !mapped && dyld3::policy.calls == 0 && dyld3::mapper.calls == 0);
      dyld3::selection.result = kDyldSelectFile;
      // a bad directory is reported before the policy is read
      dyld3::selection.error = "the directory is not an absolute path";
      m = attempt("cache", "/launcher/dyld-cache.policy");
      CHECK(m.find("DYLD_SHARED_CACHE_SPLIT_DIR") != std::string::npos && dyld3::policy.calls == 0);
      dyld3::selection.error = nullptr;

      // --- a refusal halts with the file's name (not its directory), the reason and the line, and nothing is mapped ---
      dyld3::policy.line = 7;
      m = attempt("/cache", "/secret/host/dir/dyld-cache.policy");
      CHECK(m.find("DYLD_SHARED_CACHE_SPLIT_POLICY") != std::string::npos && m.find("'dyld-cache.policy'") != std::string::npos
            && m.find("listed twice") != std::string::npos && m.find("(line 7)") != std::string::npos && m.find("secret") == std::string::npos);
      CHECK(dyld3::mapper.calls == 0 && installCalls == 0);
      dyld3::policy.line = 0;
      m = attempt("/cache", "/secret/host/dir/dyld-cache.policy");
      CHECK(m.find("listed twice") != std::string::npos && m.find("(line") == std::string::npos && dyld3::mapper.calls == 0);
      dyld3::policy.error = nullptr;

      if ( failures ) { printf("%d failure(s)\\n", failures); return 1; }
      puts("PASS DYLD_SHARED_CACHE_SPLIT_POLICY: who may set it, when mapSplitSharedCache reads it, what a refusal halts with");
      return 0;
    }
  CPP
  out, ok = Open3.capture2e('clang++', '-std=c++17', '-fsanitize=address,undefined', '-Wno-everything', "-I#{root}/dyld3/shared-cache", "#{dir}/t.cpp", '-o', "#{dir}/t")
  abort out unless ok.success?
  out, ok = Open3.capture2e("#{dir}/t")
  puts out
  abort 'split cache policy wiring test failed' unless ok.success?
end
