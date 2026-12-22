# realpathMemoizingDir (src/dyld2.cpp, extracted) gives exactly realpath(3)'s answer, errno included, for symlinked
# directories, a symlinked leaf, "..", ".", a trailing slash, a missing file, a file used as a directory and the root,
# on the first call and on the cache hit; and it resolves a directory once for any number of leaves in it.
# The fixture tree is real, in a temporary directory. Usage: ruby tests/split-cache-realpath-memo.rb [checkout]
require 'tmpdir'
require 'open3'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
dyld2 = File.read("#{root}/src/dyld2.cpp")
memo = dyld2[/^static const unsigned kRealpathDirMemoMax.*?^static char\* realpathMemoizingDir\(.*?^\}/m] or abort 'realpathMemoizingDir missing'
src = ENV['MEMO_SOURCE_OVERRIDE'] ? File.read(ENV['MEMO_SOURCE_OVERRIDE']) : memo

Dir.mktmpdir('realpath-memo-') do |dir|
  File.write("#{dir}/test.cpp", <<~CPP)
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #include <errno.h>
    #include <unistd.h>
    #include <limits.h>
    #include <sys/stat.h>
    #include <string>
    #include <vector>
    static int gRealpathCalls = 0, gLstatCalls = 0;
    static char* countedRealpath(const char* p, char* r) { ++gRealpathCalls; return ::realpath(p, r); }
    static int countedLstat(const char* p, struct stat* s) { ++gLstatCalls; return ::lstat(p, s); }
    #define realpath countedRealpath
    #define lstat countedLstat
    #{src}
    #undef realpath
    #undef lstat
    static int failures = 0;
    #define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\\n", __LINE__, #cond); ++failures; } } while (0)
    static void same(const std::string& p) {
      for (int pass = 0; pass < 2; ++pass) {   // pass 1 is the cache hit
        char want[PATH_MAX], got[PATH_MAX];
        memset(want, 0, sizeof want); memset(got, 0, sizeof got);
        errno = 0; char* w = ::realpath(p.c_str(), want); int we = errno;
        errno = 0; char* g = realpathMemoizingDir(p.c_str(), got); int ge = errno;
        bool ok = ((w == NULL) == (g == NULL)) && (w == NULL ? we == ge : strcmp(want, got) == 0 && g == got);
        if (!ok) { printf("FAIL pass %d %s: realpath=%s (errno %d) memo=%s (errno %d)\\n", pass, p.c_str(), w ? want : "NULL", we, g ? got : "NULL", ge); ++failures; }
      }
    }
    int main(int, char** argv) {
      std::string t = realpath(argv[1], NULL);
      std::vector<std::string> paths = {
        t + "/real/a", t + "/real/b", t + "/real/sub/c", t + "/linkdir/a", t + "/linkdir/sub/c", t + "/linkdir/linkleaf",
        t + "/real/linkleaf", t + "/real/linkdirleaf", t + "/real/dangling", t + "/real/missing", t + "/nodir/missing",
        t + "/real/../real/a", t + "/real/sub/../a", t + "/real/./a", t + "/real/a/", t + "/real/sub", t + "/real/sub/.",
        t + "/real/sub/..", t + "/real//a", t + "/real/a/x", t + "/linkdir/..", "/", "/etc", "/etc/", "//", "/missing-at-root",
        t + "/loop/a", "relative/path", "", t + "/real/a/..", t + "/linkdir2/a",
        "/./etc", t + "/rootlink/etc", t + "/rootlink/etc/passwd", t + "/rootlink/missing"
      };
      for (auto& p : paths) same(p);
      for (auto& p : paths) same(p);
      // N leaves in one directory resolve the directory once, then not at all; each leaf costs one lstat
      gRealpathCalls = 0; gLstatCalls = 0;
      char out[PATH_MAX];
      std::string d = t + "/many";
      for (int i = 0; i < 50; ++i) CHECK(realpathMemoizingDir((d + "/f" + std::to_string(i)).c_str(), out) != NULL);
      CHECK(gRealpathCalls == 1);
      CHECK(gLstatCalls == 50);
      gRealpathCalls = 0;
      for (int i = 0; i < 50; ++i) CHECK(realpathMemoizingDir((d + "/f" + std::to_string(i)).c_str(), out) != NULL);
      CHECK(gRealpathCalls == 0);
      // the memo is bounded: past its capacity directories still resolve correctly
      for (int i = 0; i < 300; ++i) same(t + "/dirs/d" + std::to_string(i) + "/f");
      CHECK(sRealpathDirMemoCount <= kRealpathDirMemoMax);
      if (failures) { printf("%d failure(s)\\n", failures); return 1; }
      puts("PASS realpathMemoizingDir equals realpath(3) for every path, first call and cache hit, and resolves a directory once");
      return 0;
    }
  CPP
  t = "#{dir}/tree"
  %w[real/sub many nodir_parent].each { |d| Dir.mkdir("#{t}") unless Dir.exist?(t); system('mkdir', '-p', "#{t}/#{d}") }
  File.write("#{t}/real/a", 'a'); File.write("#{t}/real/b", 'b'); File.write("#{t}/real/sub/c", 'c')
  File.symlink("#{t}/real", "#{t}/linkdir"); File.symlink('real', "#{t}/linkdir2"); File.symlink('/', "#{t}/rootlink")
  File.symlink('a', "#{t}/real/linkleaf"); File.symlink('sub', "#{t}/real/linkdirleaf")
  File.symlink('nowhere', "#{t}/real/dangling"); File.symlink('loop', "#{t}/loop")
  50.times { |i| File.write("#{t}/many/f#{i}", '') }
  300.times { |i| system('mkdir', '-p', "#{t}/dirs/d#{i}"); File.write("#{t}/dirs/d#{i}/f", '') }
  out, ok = Open3.capture2e('clang++', '-std=c++14', '-fsanitize=address,undefined', '-Wno-everything', "#{dir}/test.cpp", '-o', "#{dir}/test")
  abort out unless ok.success?
  out, ok = Open3.capture2e({ 'ASAN_OPTIONS' => 'detect_leaks=0' }, "#{dir}/test", t)
  puts out
  abort 'realpath memo test failed' unless ok.success?
end
