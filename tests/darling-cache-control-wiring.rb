# How src/dyld2.cpp wires DARLING_DYLD_SHARED_CACHE, DARLING_DYLD_FROM_DARLING and DARLING_DYLD_FROM_CACHE: the actual
# processDarlingCacheControlVariable, applyCacheModeOff and checkCacheControlAgainstCache (extracted from the source, their
# collaborators stubbed, the real dyld3/DarlingCacheControl.cpp behind them), plus pins on where the calls sit. The decision
# per image is exercised through the real loadPhase5load in tests/shared-cache-precedence-wiring.rb. Each probe edits a
# scratch copy of src/dyld2.cpp and must make this test or that one fail.
# Usage: ruby tests/darling-cache-control-wiring.rb [checkout] [--no-probes]
require 'tmpdir'
require 'open3'
require 'fileutils'

root = File.realpath(ARGV.reject { |a| a.start_with?('--') }.fetch(0, File.expand_path('..', __dir__)))

def extract(dyld2)
  {
    parse: dyld2[/^static void processDarlingCacheControlVariable\(.*?^\}/m] || abort('processDarlingCacheControlVariable missing'),
    checks: dyld2[/^static void applyCacheModeOff\(\).*?^static void checkCacheControlAgainstCache\(\).*?^\}/m] || abort('cache control checks missing'),
  }
end

def pins(dyld2)
  errors = []
  loop_call = dyld2[/static void checkEnvironmentVariables\(.*?^\}/m] || ''
  errors << 'checkEnvironmentVariables does not hand DARLING_DYLD_ variables to processDarlingCacheControlVariable inside DARLING' unless
    loop_call =~ /#ifdef DARLING\n(?:(?!#endif)[^\n]*\n)*?\t\telse if \( strncmp\(keyEqualsValue, "DARLING_DYLD_", 13\) == 0 \)\n\t\t\tprocessDarlingCacheControlVariable\(&keyEqualsValue\[13\]\);\n#endif/
  errors << 'applyCacheModeOff is not called before the cache block' unless
    dyld2 =~ /#if defined\(DARLING\) && !__ppc__\n\tapplyCacheModeOff\(\);\n#endif\n#ifndef DARLING\n\t\/\/ While the shared cache code/
  errors << 'checkCacheControlAgainstCache is not called right after the cache block' unless
    dyld2 =~ /#endif \/\/ !DARLING\n#if defined\(DARLING\) && !__ppc__\n\tcheckCacheControlAgainstCache\(\);\n#endif\n/
  errors << 'halt() still names the missing cache under =off' unless
    dyld2 =~ /if \( dyld3::darling::cacheControl\(\)\.mode == dyld3::darling::CacheMode::Off \)\n\t\t\t\terror_string\[0\] = '\\0';\n\t\t\telse\n\t\t\t\tstrlcpy\(error_string, "dyld: No shared cache present\\n"/
  errors << 'only a split cache may be overridden' unless
    dyld2.include?('decideImageSource(splitCache ? dyld3::darling::cacheControl() : noOverrides,')
  errors << 'the search-path pin does not go through cacheImageIsPinned' unless
    dyld2.include?("|| cacheImageIsPinned(path);")
  errors
end

def run_checks(root, dir, name, dyld2)
  work = File.join(dir, name)
  FileUtils.mkdir_p(work)
  parts = extract(dyld2)
  File.write("#{work}/test.cpp", <<~CPP)
    #include <stdint.h>
    #include <stddef.h>
    #include <stdarg.h>
    #include <stdio.h>
    #include <string.h>
    #include <stdlib.h>
    #include <unistd.h>
    #include <sys/stat.h>
    #include <limits.h>
    #include <string>
    #include <vector>
    #include "#{root}/dyld3/DarlingCacheControl.cpp"
    static int failures = 0;
    #define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\\n", __LINE__, #cond); ++failures; } } while (0)
    static bool gSetugid = false;
    static int issetugid() { return gSetugid ? 1 : 0; }
    static struct { bool allowEnvVarsPrint = true; bool verboseLoading = false; const char** rootPaths = nullptr; } gLinkContext;
    static const char* sSharedCacheSplitDir;
    static const char* sSharedCacheSplitPolicy;
    static std::vector<std::string> logged;
    struct DyldSharedCache {
      std::vector<std::string> paths;
      const void* imageTable(uint32_t& count) const { count = (uint32_t)paths.size(); return nullptr; }
      const char* getIndexedImagePath(uint32_t index) const { return paths[index].c_str(); }
    };
    namespace dyld3 {
      struct SharedCacheLoadInfo { const DyldSharedCache* loadAddress = nullptr; };
      struct SharedCacheFindDylibResults { const char* pathInCache = nullptr; };
      static std::vector<std::pair<std::string, std::string>> gAliases;     // alias => canonical name
      static SharedCacheLoadInfo* gInfo;
      bool findInSharedCacheImage(const SharedCacheLoadInfo& info, const char* path, SharedCacheFindDylibResults* results) {
        for (const std::string& p : info.loadAddress->paths) if ( p == path ) { results->pathInCache = p.c_str(); return true; }
        for (auto& a : gAliases) if ( a.first == path ) { results->pathInCache = a.second.c_str(); return true; }
        return false;
      }
      static int stat(const char* path, struct stat* buf) { return ::stat(path, buf); }
    }
    namespace dyld {
      static std::string gHalted;
      static void halt(const char* message) { throw std::string(message); }
      static const char* mkstringf(const char* format, ...) { static char buffer[2048]; va_list a; va_start(a, format); vsnprintf(buffer, sizeof buffer, format, a); va_end(a); return buffer; }
      static void log(const char* format, ...) { char buffer[1024]; va_list a; va_start(a, format); vsnprintf(buffer, sizeof buffer, format, a); va_end(a); logged.push_back(buffer); }
      static dyld3::SharedCacheLoadInfo sSharedCacheLoadInfo;
      #{parts[:parse]}
      #{parts[:checks]}
      // the dispatcher of checkEnvironmentVariables, as one DARLING_DYLD_ entry reaches it
      static void env(const char* keyEqualsValue) {
        if ( strncmp(keyEqualsValue, "DARLING_DYLD_", 13) == 0 ) processDarlingCacheControlVariable(&keyEqualsValue[13]);
      }
    }
    static void reset() {
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();
      gSetugid = false; gLinkContext.rootPaths = nullptr; gLinkContext.allowEnvVarsPrint = true; gLinkContext.verboseLoading = false;
      sSharedCacheSplitDir = nullptr; sSharedCacheSplitPolicy = nullptr; logged.clear();
      dyld::sSharedCacheLoadInfo.loadAddress = nullptr; dyld3::gAliases.clear();
    }
    // the text of the halt, or "" when nothing halts
    template <class F> static std::string haltOf(F f) { try { f(); } catch (const std::string& m) { return m; } return ""; }
    static bool has(const std::string& text, const char* part) { return text.find(part) != std::string::npos; }

    int main() {
      using dyld3::darling::CacheMode;
      // ---- reading the three variables ----
      reset();
      CHECK(haltOf([] { dyld::env("DARLING_DYLD_SHARED_CACHE=off"); }) == "");
      CHECK(dyld3::darling::cacheControl().mode == CacheMode::Off);
      dyld::env("DARLING_DYLD_SHARED_CACHE=1"); CHECK(dyld3::darling::cacheControl().mode == CacheMode::On);
      dyld::env("DARLING_DYLD_SHARED_CACHE=auto"); CHECK(dyld3::darling::cacheControl().mode == CacheMode::Auto);
      std::string e = haltOf([] { dyld::env("DARLING_DYLD_SHARED_CACHE=sometimes"); });
      CHECK(has(e, "DARLING_DYLD_SHARED_CACHE:") && has(e, "expected auto, on, off") && !has(e, "sometimes"));   // the value is not echoed
      reset();
      CHECK(haltOf([] { dyld::env("DARLING_DYLD_FROM_DARLING=/a:/b/"); dyld::env("DARLING_DYLD_FROM_CACHE=/c*"); }) == "");
      CHECK(dyld3::darling::cacheControl().fromDarling.count == 2 && dyld3::darling::cacheControl().fromCache.count == 1);
      e = haltOf([] { dyld::env("DARLING_DYLD_FROM_DARLING=/a::/b"); });
      CHECK(has(e, "DARLING_DYLD_FROM_DARLING:") && has(e, "empty"));
      e = haltOf([] { dyld::env("DARLING_DYLD_FROM_CACHE=rel/x"); });
      CHECK(has(e, "DARLING_DYLD_FROM_CACHE:") && has(e, "absolute"));
      // other DARLING_DYLD_ names, and the names without '=', are not ours
      reset();
      CHECK(haltOf([] { dyld::env("DARLING_DYLD_COLLECT_MISSING=/tmp/x"); dyld::env("DARLING_DYLD_SHARED_CACHEX=off"); dyld::env("DARLING_DYLD_FROM_CACHEX=/a"); dyld::env("DARLING_DYLD_SHARED_CACHE"); }) == "");
      CHECK(dyld3::darling::cacheControl().mode == CacheMode::Auto && dyld3::darling::cacheControl().fromCache.count == 0);
      // gated like DARLING_DYLD_COLLECT_MISSING: a process that may not print, or a setuid one, ignores all three (and does not abort on a bad value)
      reset(); gSetugid = true;
      CHECK(haltOf([] { dyld::env("DARLING_DYLD_SHARED_CACHE=off"); dyld::env("DARLING_DYLD_FROM_DARLING=/a"); dyld::env("DARLING_DYLD_FROM_CACHE=nonsense"); }) == "");
      CHECK(dyld3::darling::cacheControl().mode == CacheMode::Auto && dyld3::darling::cacheControl().fromDarling.count == 0 && dyld3::darling::cacheControl().fromCache.count == 0);
      reset(); gLinkContext.allowEnvVarsPrint = false;
      CHECK(haltOf([] { dyld::env("DARLING_DYLD_SHARED_CACHE=off"); dyld::env("DARLING_DYLD_FROM_DARLING=nonsense"); }) == "");
      CHECK(dyld3::darling::cacheControl().mode == CacheMode::Auto);

      // ---- =off: the split cache variables are dropped before the cache block sees them ----
      reset(); sSharedCacheSplitDir = "/d"; sSharedCacheSplitPolicy = "/p";
      dyld::applyCacheModeOff();
      CHECK(sSharedCacheSplitDir != nullptr && sSharedCacheSplitPolicy != nullptr);          // auto: untouched
      dyld3::darling::cacheControl().mode = CacheMode::On; dyld::applyCacheModeOff();
      CHECK(sSharedCacheSplitDir != nullptr && sSharedCacheSplitPolicy != nullptr);          // on: untouched
      dyld3::darling::cacheControl().mode = CacheMode::Off; dyld::applyCacheModeOff();
      CHECK(sSharedCacheSplitDir == nullptr && sSharedCacheSplitPolicy == nullptr);

      // ---- after the cache block ----
      std::string path = std::string("/tmp/cache-control-wiring-") + std::to_string(getpid());
      { FILE* fp = fopen(path.c_str(), "w"); fputs("x", fp); fclose(fp); }
      DyldSharedCache cache; cache.paths = { "/usr/lib/libz.1.dylib", "/usr/lib/libobjc.A.dylib", "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit" };
      auto after = [&] { dyld::checkCacheControlAgainstCache(); };
      // nothing set, no cache: nothing happens, nothing is printed
      reset(); CHECK(haltOf(after) == "" && logged.empty());
      // =on without a cache: aborts, and says why
      reset(); dyld3::darling::cacheControl().mode = CacheMode::On;
      e = haltOf(after); CHECK(has(e, "DARLING_DYLD_SHARED_CACHE=on") && has(e, "DYLD_SHARED_CACHE_SPLIT_DIR is not set"));
      sSharedCacheSplitDir = "/d"; e = haltOf(after);
      CHECK(has(e, "DARLING_DYLD_SHARED_CACHE=on") && has(e, "architecture") && !has(e, "is not set"));
      // =on with a cache: fine
      dyld::sSharedCacheLoadInfo.loadAddress = &cache; CHECK(haltOf(after) == "");
      // =auto and =off without a cache are fine, and =off prints that no cache is mapped or probed when asked to
      reset(); gLinkContext.verboseLoading = true; dyld3::darling::cacheControl().mode = CacheMode::Off;
      CHECK(haltOf(after) == "" && logged.size() == 1 && has(logged[0], "DARLING_DYLD_SHARED_CACHE=off") && has(logged[0], "no shared cache is mapped or probed"));
      reset(); gLinkContext.verboseLoading = true; CHECK(haltOf(after) == "" && logged.size() == 1 && has(logged[0], "DARLING_DYLD_SHARED_CACHE=auto"));
      reset(); dyld::sSharedCacheLoadInfo.loadAddress = &cache; gLinkContext.verboseLoading = true;
      CHECK(haltOf(after) == "" && logged.size() == 1 && has(logged[0], "a shared cache is mapped"));
      reset(); CHECK(haltOf(after) == "" && logged.empty());                                  // quiet unless asked
      // FROM_CACHE without a cache (off or none mapped): aborts naming the variable
      reset(); dyld3::darling::cacheControl().mode = CacheMode::Off; dyld3::darling::parseImageSelectors("/usr/lib/libz.1.dylib", &dyld3::darling::cacheControl().fromCache);
      e = haltOf(after); CHECK(has(e, "DARLING_DYLD_FROM_CACHE") && has(e, "DARLING_DYLD_SHARED_CACHE=off"));
      dyld3::darling::cacheControl().mode = CacheMode::Auto;
      e = haltOf(after); CHECK(has(e, "DARLING_DYLD_FROM_CACHE") && has(e, "none is mapped"));
      // FROM_CACHE entries must be satisfiable
      reset(); dyld::sSharedCacheLoadInfo.loadAddress = &cache; dyld3::gAliases.push_back({ "/usr/lib/libz.dylib", "/usr/lib/libz.1.dylib" });
      auto fromCache = [&](const char* list) { dyld3::darling::cacheControl().fromCache = dyld3::darling::ImageSelectors(); CHECK(dyld3::darling::parseImageSelectors(list, &dyld3::darling::cacheControl().fromCache) == nullptr); return haltOf(after); };
      CHECK(fromCache("/usr/lib/libz.1.dylib") == "");
      CHECK(fromCache("/usr/lib/libz.1.dylib:/usr/lib/libobjc.A.dylib:/System/Library/Frameworks/") == "");
      CHECK(fromCache("/usr/lib/lib*") == "");
      e = fromCache("/usr/lib/libnone.dylib"); CHECK(has(e, "DARLING_DYLD_FROM_CACHE") && has(e, "/usr/lib/libnone.dylib") && has(e, "not an image"));
      e = fromCache("/usr/lib/libz.dylib"); CHECK(has(e, "alias") && has(e, "/usr/lib/libz.1.dylib"));
      e = fromCache("/usr/lib/libz.1.dylib:/Applications/"); CHECK(has(e, "'/Applications/' matches no image"));
      e = fromCache("/usr/lib/libx*"); CHECK(has(e, "'/usr/lib/libx*' matches no image"));
      // FROM_DARLING exact entries must exist in the prefix; a prefix or glob is not looked up
      reset(); dyld::sSharedCacheLoadInfo.loadAddress = &cache;
      auto fromDarling = [&](const std::string& list) { dyld3::darling::cacheControl().fromDarling = dyld3::darling::ImageSelectors(); CHECK(dyld3::darling::parseImageSelectors(list.c_str(), &dyld3::darling::cacheControl().fromDarling) == nullptr); return haltOf(after); };
      CHECK(fromDarling(path) == "");
      CHECK(fromDarling("/nonexistent-dir/:/nonexistent-dir/*") == "");
      e = fromDarling(path + "-gone"); CHECK(has(e, "DARLING_DYLD_FROM_DARLING") && has(e, (path + "-gone").c_str()) && has(e, "not in the Darling prefix"));
      e = fromDarling(path + ":" + path + "-gone"); CHECK(has(e, "-gone"));
      // an alias of a cache image would never match the cache's own name: refused, like FROM_CACHE does
      reset(); dyld::sSharedCacheLoadInfo.loadAddress = &cache; dyld3::gAliases.push_back({ "/usr/lib/libz.dylib", "/usr/lib/libz.1.dylib" });
      e = fromDarling("/usr/lib/libz.dylib"); CHECK(has(e, "DARLING_DYLD_FROM_DARLING") && has(e, "alias") && has(e, "/usr/lib/libz.1.dylib"));
      // ... and without a cache they are not looked at, since every image comes from the prefix anyway
      reset(); CHECK(fromDarling(path + "-gone") == "");
      // under DYLD_ROOT_PATH the file has to be in the prefix: the load looks at <root><name> first
      {
        std::string rootDir = path + "-root";
        system(("mkdir -p '" + rootDir + "/usr/lib' && touch '" + rootDir + "/usr/lib/libprefix.dylib'").c_str());
        const char* roots[2] = { rootDir.c_str(), nullptr };
        reset(); dyld::sSharedCacheLoadInfo.loadAddress = &cache; gLinkContext.rootPaths = roots;
        CHECK(fromDarling("/usr/lib/libprefix.dylib") == "");               // only the prefix has it
        e = fromDarling(path); CHECK(has(e, "not in the Darling prefix"));   // a file outside the prefix does not count
        // several roots: only the first one is looked at, since a file missing there aborts the load
        const char* roots2[3] = { "/nonexistent-root", rootDir.c_str(), nullptr };
        gLinkContext.rootPaths = roots2;
        e = fromDarling("/usr/lib/libprefix.dylib"); CHECK(has(e, "not in the Darling prefix"));
        gLinkContext.rootPaths = roots;
        gLinkContext.rootPaths = nullptr;
        e = fromDarling("/usr/lib/libprefix.dylib"); CHECK(has(e, "not in the Darling prefix"));   // and without a root the prefix's tree is not looked at
        system(("rm -r '" + rootDir + "'").c_str());
      }
      remove(path.c_str());

      if (failures) { printf("%d failure(s)\\n", failures); return 1; }
      puts("RESULT ok");
      return 0;
    }
  CPP
  out, st = Open3.capture2e('clang++', '-std=c++17', '-fsanitize=address,undefined', '-Wno-everything', '-I', "#{root}/dyld3",
                            "#{work}/test.cpp", '-o', "#{work}/test")
  return [:build_failed, out] unless st.success?
  out, st = Open3.capture2e({ 'ASAN_OPTIONS' => 'detect_leaks=0' }, "#{work}/test")
  [st.success? && out.include?('RESULT ok') ? :pass : :fail, out]
end

# the real loadPhase5load matrix, run against a scratch checkout whose src/dyld2.cpp is the probed text
def run_precedence(root, dir, name, dyld2, script = 'shared-cache-precedence-wiring.rb')
  scratch = File.join(dir, name)
  FileUtils.mkdir_p("#{scratch}/src")
  Dir.children("#{root}/src").each { |f| FileUtils.ln_s("#{root}/src/#{f}", "#{scratch}/src/#{f}") unless f == 'dyld2.cpp' }
  FileUtils.ln_s("#{root}/dyld3", "#{scratch}/dyld3")
  File.write("#{scratch}/src/dyld2.cpp", dyld2)
  out, st = Open3.capture2e('ruby', "#{root}/tests/#{script}", scratch)
  [st.success? ? :pass : :fail, out]
end

# [why, text in dyld2.cpp, replacement, which test must notice: :wiring (this file) or :precedence (shared-cache-precedence-wiring)]
PROBES = [
  ['SHARED_CACHE is not read', 'strncmp(keyEqualsValue, "SHARED_CACHE=", 13) == 0', 'false', :wiring],
  ['a bad mode value is ignored', "halt(mkstringf(\"DARLING_DYLD_SHARED_CACHE: %s\\n\", error));", ';', :wiring],
  ['a bad FROM_DARLING list is ignored', "halt(mkstringf(\"DARLING_DYLD_FROM_DARLING: %s\\n\", error));", ';', :wiring],
  ['a bad FROM_CACHE list is ignored', "halt(mkstringf(\"DARLING_DYLD_FROM_CACHE: %s\\n\", error));", ';', :wiring],
  ['FROM_CACHE is read as FROM_DARLING', '&keyEqualsValue[11], &control.fromCache', '&keyEqualsValue[11], &control.fromDarling', :wiring],
  ['setuid processes read the variables', "if ( !gLinkContext.allowEnvVarsPrint || issetugid() )\n\t\treturn;", "if ( !gLinkContext.allowEnvVarsPrint )\n\t\treturn;", :wiring],
  ['a process that may not print reads the variables', "if ( !gLinkContext.allowEnvVarsPrint || issetugid() )\n\t\treturn;", "if ( issetugid() )\n\t\treturn;", :wiring],
  ['off keeps the split directory', "\tsSharedCacheSplitDir = nullptr;\n\tsSharedCacheSplitPolicy = nullptr;\n}", "\tsSharedCacheSplitPolicy = nullptr;\n}", :wiring],
  ['off keeps the policy', "\tsSharedCacheSplitDir = nullptr;\n\tsSharedCacheSplitPolicy = nullptr;\n}", "\tsSharedCacheSplitDir = nullptr;\n}", :wiring],
  ['auto drops the split directory too', "if ( dyld3::darling::cacheControl().mode != dyld3::darling::CacheMode::Off )\n\t\treturn;", "if ( false )\n\t\treturn;", :wiring],
  ['on without a cache runs on', "if ( (cache == nullptr) && (control.mode == dyld3::darling::CacheMode::On) ) {", "if ( false ) {", :wiring],
  ['on names the wrong reason', '? "DYLD_SHARED_CACHE_SPLIT_DIR is not set"', '? "this process\'s architecture has no split cache or the directory has no cache file for it"', :wiring],
  ['FROM_CACHE without a cache runs on', "if ( control.fromCache.count != 0 ) {\n\t\t\thalt", "if ( false ) {\n\t\t\thalt", :wiring],
  ['a FROM_CACHE exact name need not be in the cache', "if ( !dyld3::findInSharedCacheImage(sSharedCacheLoadInfo, entry, &found) )", "if ( false )", :wiring],
  ['a FROM_CACHE alias is accepted', "if ( strcmp(found.pathInCache, entry) != 0 )", "if ( false )", :wiring],
  ['a FROM_CACHE pattern may match nothing', "if ( !any )", "if ( false )", :wiring],
  ['the start-up check ignores the root', "const char* root = ( gLinkContext.rootPaths != NULL ) ? gLinkContext.rootPaths[0] : \"\";", "const char* root = \"\";", :wiring],
  ['a FROM_DARLING alias is accepted', "(strcmp(found.pathInCache, entry) != 0) )\n\t\t\thalt(mkstringf(\"DARLING_DYLD_FROM_DARLING: '%s' is an alias", "false )\n\t\t\thalt(mkstringf(\"DARLING_DYLD_FROM_DARLING: '%s' is an alias", :wiring],
  ['a FROM_DARLING prefix entry is looked up', "if ( (strchr(entry, '*') != nullptr) || (entry[strlen(entry) - 1] == '/') )\n\t\t\tcontinue;\n\t\t// the cache decides", "if ( (strchr(entry, '*') != nullptr) )\n\t\t\tcontinue;\n\t\t// the cache decides", :wiring],
  ['the pin looks up the rooted path', "const char* path = pathWithoutRoot(rootedPath);", "const char* path = rootedPath;", :precedence],
  ['a FROM_DARLING exact name need not exist', "(dyld3::stat(rooted, &statBuf) != 0)", "false", :wiring],
  ['the debug line is always printed', "\tif ( gLinkContext.verboseLoading ) {\n\t\tdyld::log(\"dyld: DARLING_DYLD_SHARED_CACHE=%s", "\tif ( true ) {\n\t\tdyld::log(\"dyld: DARLING_DYLD_SHARED_CACHE=%s", :wiring],
  ['the debug line is never printed', "\tif ( gLinkContext.verboseLoading ) {\n\t\tdyld::log(\"dyld: DARLING_DYLD_SHARED_CACHE=%s", "\tif ( false ) {\n\t\tdyld::log(\"dyld: DARLING_DYLD_SHARED_CACHE=%s", :wiring],
  ['the override line is always printed', "if ( gLinkContext.verboseLoading && (overrideKind != dyld3::darling::ImageOverride::None) )", "if ( true )", :precedence],
  ['the override line ignores DYLD_PRINT_LIBRARIES', "if ( gLinkContext.verboseLoading && (overrideKind != dyld3::darling::ImageOverride::None) )", "if ( overrideKind != dyld3::darling::ImageOverride::None )", :precedence],
  ['the override is never consulted', 'decideImageSource(splitCache ? dyld3::darling::cacheControl() : noOverrides,', 'decideImageSource(noOverrides,', :precedence],
  ['an old cache is overridden too', 'decideImageSource(splitCache ? dyld3::darling::cacheControl() : noOverrides,', 'decideImageSource(dyld3::darling::cacheControl(),', :precedence],
  ['a missing FROM_DARLING file falls back to the cache', "\tif ( source == dyld3::darling::ImageSource::DarlingFileMissing )\n\t\thalt(", "\tif ( false )\n\t\thalt(", :precedence],
  ['the search-path pin ignores the lists', "return dyld3::darling::imageIsPinnedToCache(dyld3::darling::cacheControl(), found.pathInCache, policyPins);", "return policyPins;", :precedence],
  ['the search-path pin looks at old caches too', "if ( !sSharedCacheLoadInfo.loadAddress->isSplitCache() || !dyld3::findInSharedCacheImage(", "if ( !dyld3::findInSharedCacheImage(", :precedence],
  ['loadPhase1 ignores the lists', "|| cacheImageIsPinned(path);", "|| dyld3::pathIsPinnedToSharedCache(sSharedCacheLoadInfo, path);", :precedence],
].freeze

original = File.read("#{root}/src/dyld2.cpp")
failed = false
Dir.mktmpdir('cache-control-wiring-') do |dir|
  status, out = run_checks(root, dir, 'base', original)
  puts out.lines.grep(/^(FAIL|RESULT)/).join
  if status != :pass
    puts "FAIL: the unmodified source does not pass (#{status})"
    puts out unless out.include?('RESULT')
    exit 1
  end
  problems = pins(original)
  problems.each { |p| puts "FAIL pin: #{p}" }
  exit 1 unless problems.empty?
  puts 'PASS darling-cache-control wiring checks'
  unless ARGV.include?('--no-probes')
    PROBES.each_with_index do |(why, from, to, where), i|
      abort "probe '#{why}' does not apply: the text it replaces is gone" unless original.include?(from)
      mutated = original.sub(from) { to }
      status = :pass
      status, = (case where
                    when :wiring then run_checks(root, dir, "probe#{i}", mutated)
                    else run_precedence(root, dir, "probe#{i}", mutated)
                    end)
      if status == :pass && pins(mutated).empty?
        puts "FAIL probe survived: #{why}"
        failed = true
      else
        puts "ok probe caught (#{status == :pass ? 'pin' : status}): #{why}"
      end
    end
    # the call sites are pinned textually: dropping one must be noticed
    { 'the off hook is not called' => "#if defined(DARLING) && !__ppc__\n\tapplyCacheModeOff();\n#endif\n",
      'the check after the cache block is not called' => "#if defined(DARLING) && !__ppc__\n\tcheckCacheControlAgainstCache();\n#endif\n",
      'the variables are not handed over' => "\t\telse if ( strncmp(keyEqualsValue, \"DARLING_DYLD_\", 13) == 0 )\n\t\t\tprocessDarlingCacheControlVariable(&keyEqualsValue[13]);\n",
      'halt() names the missing cache under off' => "\t\t\tif ( dyld3::darling::cacheControl().mode == dyld3::darling::CacheMode::Off )\n\t\t\t\terror_string[0] = '\\0';\n\t\t\telse\n\t\t\t\t",
    }.each do |why, text|
      abort "pin probe '#{why}' does not apply" unless original.include?(text)
      if pins(original.sub(text) { '' }).empty?
        puts "FAIL pin probe survived: #{why}"
        failed = true
      else
        puts "ok pin caught: #{why}"
      end
    end
  end
end
exit(failed ? 1 : 0)
