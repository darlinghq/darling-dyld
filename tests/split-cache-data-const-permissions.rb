# changeDataConstPermissions of DyldSharedCache on the synthetic patch cache (tests/gen-split-cache-fixture.py
# --variant patch): for a split cache it must vm_protect the DATA_CONST mapping of every sub-cache, and leave a mapping
# that is writable from the start alone. dyld2 calls it to make the cache's DATA_CONST writable and then clears
# gEnableSharedCacheDataConst, which the GOT override reads as "already writable"; a no-op here is a SIGBUS on the first slot write.
# The harness's vm_protect is the host's mprotect, so the permissions are read back from /proc/self/maps.
# Usage: ruby tests/split-cache-data-const-permissions.rb [checkout] [base-address]
# Sources: this repo. No Apple binary or private source was read.
require 'tmpdir'
require 'open3'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
base = ARGV.fetch(1, '0x180000000')
require_relative 'split-cache-harness'
require_relative 'patch-fixture-program'

cache_src = File.read("#{root}/dyld3/shared-cache/DyldSharedCache.cpp")
change = cache_src[/^void DyldSharedCache::changeDataConstPermissions\(.*?^\}/m] or abort 'changeDataConstPermissions missing'

MAIN = <<~CPP
  static std::string permissions(uint64_t address) {
    FILE *maps = fopen("/proc/self/maps", "r"); assert(maps);
    char line[512]; std::string perms = "unmapped";
    while (fgets(line, sizeof line, maps)) {
      unsigned long long start, end; char p[8];
      if (sscanf(line, "%llx-%llx %7s", &start, &end, p) == 3 && address >= start && address < end) { perms = p; break; }
    }
    fclose(maps); return perms;
  }
  static void poke(uint64_t address, unsigned bytes, uint64_t value) {
    const uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
    assert(mprotect((void *)(address & ~(page - 1)), 2 * page, PROT_READ | PROT_WRITE) == 0);
    memcpy((void *)address, &value, bytes);
  }
  static void quiet(const char *, ...) {}
  int main(int argc, char **argv) {
    assert(argc >= 2);
    const Fixture f = loadManifest(argv[1]);
    const DyldSharedCache *cache = mapFixture(argv[1]);
    CHECK(cache->isSplitCache());
    // the .02 sub-cache's mapping becomes a second DATA_CONST mapping; its initProt (+52 in the mapping info) is writable (3)
    const uint64_t other = 0x180000000ull + 0x10000, otherProt = other + 0x280 + 52;
    poke(other + 0x280 + 40, 8, 5);
    assert(mprotect((void *)other, 4 * 0x4000, PROT_READ) == 0);
    CHECK(permissions(f.gotMapAddr) == "r--p" && permissions(other) == "r--p");
    // mappings that are not DATA_CONST (the main file's first mapping, the .01 sub-cache's text) must never change
    const uint64_t plainMaps[] = {0x180000000ull, 0x180000000ull + 0x8000};
    std::string plainBefore[2];
    for (int i = 0; i < 2; ++i) plainBefore[i] = permissions(plainMaps[i]);
    CHECK(plainBefore[1] == "r-xp");
    auto plainUntouched = [&]() { for (int i = 0; i < 2; ++i) CHECK(permissions(plainMaps[i]) == plainBefore[i]); };

    // a writable request: the read-only DATA_CONST mapping of the .03 sub-cache is made writable, the writable-from-the-start one is not touched
    cache->changeDataConstPermissions(mach_task_self(), VM_PROT_READ | VM_PROT_WRITE, quiet);
    CHECK(permissions(f.gotMapAddr) == "rw-p");
    CHECK(permissions(other) == "r--p");
    plainUntouched();
    cache->changeDataConstPermissions(mach_task_self(), VM_PROT_READ, quiet);
    CHECK(permissions(f.gotMapAddr) == "r--p" && permissions(other) == "r--p");
    plainUntouched();

    // once the second mapping is read-only from the start too, both follow the request
    poke(otherProt, 4, 1);
    assert(mprotect((void *)other, 4 * 0x4000, PROT_READ) == 0);
    cache->changeDataConstPermissions(mach_task_self(), VM_PROT_READ | VM_PROT_WRITE, quiet);
    CHECK(permissions(f.gotMapAddr) == "rw-p" && permissions(other) == "rw-p");
    plainUntouched();
    cache->changeDataConstPermissions(mach_task_self(), VM_PROT_READ, quiet);
    CHECK(permissions(f.gotMapAddr) == "r--p" && permissions(other) == "r--p");
    plainUntouched();
    printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
    return failures != 0;
  }
CPP

Dir.mktmpdir('split-cache-data-const-permissions-') do |dir|
  File.write("#{dir}/test.cpp", "#{SplitCacheHarness.prefix(root)}\n#{PatchFixtureProgram::PREFIX}\n#{change}\n#{MAIN}")
  failed_build = SplitCacheHarness.compile(root, dir)
  abort failed_build if failed_build
  out, st = Open3.capture2e('python3', '-I', "#{root}/tests/gen-split-cache-fixture.py", "#{dir}/fx", '--variant', 'patch', '--base', base)
  abort out unless st.success?
  out, st = Open3.capture2e("#{dir}/test", "#{dir}/fx")
  puts out
  abort 'split cache DATA_CONST permissions test failed' unless st.success? && out.include?('RESULT ok')
  puts 'PASS split cache DATA_CONST permissions: every sub-cache DATA_CONST mapping follows the request, a mapping writable from the start is left alone'
end
