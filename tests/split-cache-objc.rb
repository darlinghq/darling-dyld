# Split-cache objcOpt()/objcOptPtrs(): both accessors find libobjc through the split cache's image
# table and never the dyld3 image array (which a split cache lacks), and each returns null when its
# section is absent. Runs the real accessors, extracted from DyldSharedCache.cpp, against the
# synthetic split cache from tests/gen-split-cache-fixture.py. No Apple cache content is used.
# Requires Linux (MAP_FIXED, /proc/self/maps), Ruby, python3 and clang++.
# A mutant of the section-size check must be killed (--probes).
# Usage: ruby tests/split-cache-objc.rb [checkout] [base-address] [--probes]
require 'tmpdir'
require 'open3'
args = ARGV.reject { |a| a == '--probes' }
RUN_PROBES = ARGV.include?('--probes')
root = File.realpath(args.fetch(0, File.expand_path('..', __dir__)))
base = args.fetch(1, '0x180000000')
require_relative 'split-cache-harness'

cache_src = File.read("#{root}/dyld3/shared-cache/DyldSharedCache.cpp")
objc_ro_fn = cache_src[/^const uint8_t\* DyldSharedCache::objcOptROContent\(size_t\* sectionSize\) const \{.*?^\}/m] or abort 'objcOptROContent missing'
objc_opt_fn = cache_src[/^const objc_opt::objc_opt_t\* DyldSharedCache::objcOpt\(\) const \{.*?^\}/m] or abort 'objcOpt missing'
objc_ptrs_fn = cache_src[/^const void\* DyldSharedCache::objcOptPtrs\(\) const \{.*?^\}/m] or abort 'objcOptPtrs missing'

test_source = lambda do |opt_fn|
  <<~CPP
    #{SplitCacheHarness.prefix(root, objc: true, real_trie: true)}
    // Stand-in for the export-trie walker: understands only the one-edge trie this test builds
    // (root without terminal info, one child edge, child offset after the edge string).
    namespace dyld3 {
    const uint8_t* MachOLoaded::trieWalk(Diagnostics&, const uint8_t* start, const uint8_t* end, const char* path) {
      if ( end - start < 3 || start[0] != 0 || start[1] != 1 ) return nullptr;
      size_t len = strlen(path);
      if ( (size_t)(end - start) < 2 + len + 2 || strcmp((const char*)start + 2, path) != 0 ) return nullptr;
      return start + start[2 + len + 1] + 1;   // past the terminal-size byte, at the terminal info
    }
    }
    #{objc_ro_fn}
    #{opt_fn}
    #{objc_ptrs_fn}

    static int failures = 0;
    #define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\\n", __LINE__, #cond); ++failures; } } while (0)

    int main(int argc, char **argv) {
      assert(argc >= 2);
      std::string dir = argv[1];
      FILE *manifest = fopen((dir + "/manifest.txt").c_str(), "r"); assert(manifest);
      uint64_t base = 0, objcAddr = 0, roAddr = 0, ptrsAddr = 0, regionSize = 0;
      char word[32], a[64], b[64], c[64], d[64], line[256];
      while (fgets(line, sizeof line, manifest)) {
        if (sscanf(line, "%31s %63s %63s %63s %63s", word, a, b, c, d) < 1) continue;
        if (!strcmp(word, "base")) base = strtoull(a, nullptr, 16);
        else if (!strcmp(word, "region")) regionSize = strtoull(b, nullptr, 16);
        else if (!strcmp(word, "objc")) {
          objcAddr = strtoull(a, nullptr, 16);
          roAddr = strtoull(b, nullptr, 16);
          ptrsAddr = strtoull(c, nullptr, 16);
        }
      }
      fclose(manifest);
      assert(objcAddr != 0 && regionSize != 0);

      SharedCacheLoadInfo result = {}; SplitCacheMapStats stats;
      std::string mainFile = dir + "/cache";
      bool ok = mapSplitCachePrivate(mainFile.c_str(), true, &result, &stats, kSplitCacheAuthLeaveAlone);
      assert(ok && result.errorMessage == nullptr);
      const DyldSharedCache *cache = result.loadAddress;
      assert(cache != nullptr && (uintptr_t)cache == base);
      CHECK(cache->isSplitCache());

      // By construction the split fixture has no dyld3 image array: reaching it would return null and
      // crash the accessor, so the call count after both accessors is the proof they did not read it.
      CHECK(cache->cachedDylibsImageArray() == nullptr);
      gCachedDylibsImageArrayCalls = 0;
      const objc_opt::objc_opt_t *opt = cache->objcOpt();
      const void *ptrs = cache->objcOptPtrs();
      CHECK(gCachedDylibsImageArrayCalls == 0);

      // libobjc is image 1 of the split image table, found by path
      uint32_t index = 0;
      CHECK(cache->hasImagePath("/usr/lib/libobjc.A.dylib", index) && index == 1);

      if (roAddr != 0) {
        CHECK(opt != nullptr);
        CHECK((uintptr_t)opt == roAddr);
        CHECK(opt != nullptr && opt->version == objc_opt::VERSION);
      } else {
        CHECK(opt == nullptr);
      }
      if (ptrsAddr != 0) {
        CHECK(ptrs == (const void *)ptrsAddr);
      } else {
        CHECK(ptrs == nullptr);
      }

      // hasImagePath decodes the index from the dylibs trie, which is cache content. Point the trie at a
      // one-path trie that names libobjc as the first index past the image table, and make the table
      // entry past its end a copy of libobjc's own: an accessor that skips the range check would read it
      // and find the real tables, so both must give null.
      uint32_t tableCount = 0;
      const dyld_cache_image_info* table = cache->imageTable(tableCount);
      assert(tableCount > 1 && tableCount < 0x80);
      const uintptr_t pastEnd = (uintptr_t)&table[tableCount];
      const uintptr_t pageStart = pastEnd & ~(uintptr_t)0xfff;
      assert(mprotect((void*)pageStart, 0x2000, PROT_READ | PROT_WRITE) == 0);
      memcpy((void*)pastEnd, &table[1], sizeof(table[1]));
      static const char trieEdge[] = "/usr/lib/libobjc.A.dylib";
      static uint8_t trie[64];
      size_t n = 0;
      trie[n++] = 0x00;                         // root: no terminal info
      trie[n++] = 0x01;                         // one child
      memcpy(trie + n, trieEdge, sizeof(trieEdge)); n += sizeof(trieEdge);
      trie[n++] = (uint8_t)(n + 1);             // child node starts right after this offset byte
      trie[n++] = 0x01;                         // terminal info is one byte: uleb128(index)
      trie[n++] = (uint8_t)tableCount;
      trie[n++] = 0x00;                         // no children
      assert(mprotect((void*)cache, 0x1000, PROT_READ | PROT_WRITE) == 0);
      DyldSharedCache* writable = (DyldSharedCache*)cache;
      const dyld_cache_mapping_info* mappings = (const dyld_cache_mapping_info*)((const char*)cache + cache->header.mappingOffset);
      writable->header.dylibsTrieAddr = (uint64_t)(uintptr_t)trie - ((uintptr_t)cache - (uintptr_t)mappings[0].address);
      writable->header.dylibsTrieSize = n;
      CHECK(cache->hasImagePath("/usr/lib/libobjc.A.dylib", index) && index == tableCount);
      CHECK(cache->objcOpt() == nullptr);
      CHECK(cache->objcOptPtrs() == nullptr);

      if (failures) { printf("%d failure(s)\\n", failures); return 1; }
      printf("RESULT ok ro=%s ptrs=%s\\n", opt ? "present" : "absent", ptrs ? "present" : "absent");
      return 0;
    }
  CPP
end

COMPILE_FLAGS = ["-I#{root}/include", '-fsanitize=address,undefined'].freeze

# Generates the variant's fixture and runs the compiled accessors over it; [passed, output line].
run_variant = lambda do |dir, variant|
  fixture = "#{dir}/#{variant}"
  out, st = Open3.capture2e('python3', '-I', "#{root}/tests/gen-split-cache-fixture.py", fixture, '--base', base, '--variant', variant)
  abort out unless st.success?
  out, st = Open3.capture2e("#{dir}/test", fixture)
  [st.success? && out.include?('RESULT ok'), out]
end

Dir.mktmpdir('split-cache-objc-') do |dir|
  File.write("#{dir}/test.cpp", test_source.call(objc_opt_fn))
  failed_build = SplitCacheHarness.compile(root, dir, COMPILE_FLAGS)
  abort failed_build if failed_build
  failures = 0
  # Both sections present, then each section absent alone (absent, or too short to hold objc_opt_t):
  # the accessor is null only for its own section.
  %w[objc objc_no_ro objc_no_ptrs objc_short_ro objc_mid_ro objc_edge_ro].each do |variant|
    good, out = run_variant.call(dir, variant)
    puts "#{good ? 'ok  ' : 'FAIL'} #{variant} (#{out[/^RESULT .*$/] || out.lines.last&.strip})"
    unless good
      failures += 1
      puts out.lines.last(10).join
    end
  end
  abort "#{failures} split-cache objc scenario(s) failed" unless failures.zero?
  puts 'PASS split-cache objcOpt/objcOptPtrs find libobjc through the image table, never the image array, and null per absent section'

  if RUN_PROBES
    # [description, text to replace, replacement, the variant that must notice]
    probes = [
      ['the size check is the old version-15 size, not the whole struct',
       'objcROSize < sizeof(objc_opt::objc_opt_t)', 'objcROSize < 32', 'objc_mid_ro'],
      ['the size check is one byte short of the struct',
       'objcROSize < sizeof(objc_opt::objc_opt_t)', 'objcROSize < 47', 'objc_edge_ro'],
      ['the section size is not checked', 'objcROSize < sizeof(objc_opt::objc_opt_t)', 'false', 'objc_short_ro'],
      ['a short section is not read past its end', 'objcROSize < sizeof(objc_opt::objc_opt_t)', 'objcROSize < 1', 'objc_short_ro'],
    ]
    probes.each do |name, from, to, variant|
      abort "probe text not found: #{name}" unless objc_opt_fn.include?(from)
      probe_dir = "#{dir}/probe"
      Dir.mkdir(probe_dir) unless Dir.exist?(probe_dir)
      File.write("#{probe_dir}/test.cpp", test_source.call(objc_opt_fn.sub(from) { to }))
      failed_build = SplitCacheHarness.compile(root, probe_dir, COMPILE_FLAGS)
      abort "probe does not compile: #{name}\n#{failed_build}" if failed_build
      good, = run_variant.call(probe_dir, variant)
      if good
        failures += 1
        puts "SURVIVED #{name}"
      else
        puts "killed   #{name}"
      end
    end
    abort "#{failures} probe(s) survived" unless failures.zero?
  end
end
