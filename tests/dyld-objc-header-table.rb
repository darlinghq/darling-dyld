# The lookup behind _dyld_is_preoptimized_objc_image_loaded: validating the cache libobjc's objc header table from its
# objc_opt_ro (versions 15 and 16 only) against the section it lives in, resolving an imageID to the mach header address its
# entry names, and the loaded / not-loaded caching. The cache content is untrusted, so a table that does not fit its section or
# has an entsize outside the bounds must be rejected (the caller then keeps the old delegation). This test cuts the block between
# the "begin objc header table" and "end objc header table" markers out of src/dyldAPIsInLibSystem.cpp, builds it natively and
# runs it over a SYNTHETIC cache held in memory (no guest, no Darling build), for the host's pointer size and, when the toolchain
# has 32-bit headers, with -m32 (skipped loudly otherwise). Mutants of the block must each fail the driver. The synthetic layout
# is the one this tree's writer produces, so it proves the code agrees with that layout, not that a real cache has it.
# usage: ruby tests/dyld-objc-header-table.rb [checkout]
require 'tmpdir'
require 'open3'

ROOT = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
$failures = 0
def check(desc, ok, detail = nil)
  if ok
    puts "PASS #{desc}"
  else
    $failures += 1
    puts "FAIL #{desc}#{detail ? ": #{detail}" : ''}"
  end
end

WRAPPERS = File.read("#{ROOT}/src/dyldAPIsInLibSystem.cpp")
from = WRAPPERS.index("// begin objc header table\n") or abort 'begin marker not found'
to = WRAPPERS.index("// end objc header table\n", from) or abort 'end marker not found'
BLOCK = WRAPPERS[from...to].freeze
check 'the block is defined once', WRAPPERS.scan("// begin objc header table\n").size == 1
%w[objcRangeHolds objcHeaderTableFromOpt objcHeaderTableMachHeader objcImageIsLoaded].each do |fn|
  check "the extracted block defines #{fn}", BLOCK.match?(/^static [^\n]*\b#{fn}\(/)
end

DRIVER = <<~'CPP'
  #include <stdio.h>
  #define EXPECT(cond) do { if ( !(cond) ) { printf("FAIL line %d: %s\n", __LINE__, #cond); ++failures; } } while (0)
  static int failures;
  static const uint32_t PTR = sizeof(intptr_t);   // the entry is two pointers: 16 on 64-bit, 8 on 32-bit

  // the synthetic cache: the objc_opt_ro section is cache[0x100, 0x700), the table at 0x200, mach headers at 0x800 + 0x40 * i
  // (outside the section: the table's headers need not lie in it)
  alignas(16) static uint8_t cache[0x2000];
  static const size_t SECT_LEN = 0x600;
  static uint8_t* const OPT = cache + 0x100;
  static ObjCHeaderOptRO* const TABLE = (ObjCHeaderOptRO*)(cache + 0x200);
  static uint8_t* header(unsigned i) { return cache + 0x800 + 0x40 * i; }

  static void build(uint32_t version, uint32_t count, uint32_t entsize)
  {
    memset(cache, 0, sizeof(cache));
    memcpy(OPT, &version, 4);
    int32_t off = (int32_t)((uint8_t*)TABLE - OPT);
    memcpy(OPT + 12, &off, 4);
    TABLE->count = count;
    TABLE->entsize = entsize;
    for ( unsigned i = 0; i < 10; ++i ) {
      uint8_t* entry = TABLE->entries + (uint64_t)i * entsize;
      if ( entry + sizeof(intptr_t) > OPT + SECT_LEN ) break;
      intptr_t o = (intptr_t)(header(i) - entry);
      memcpy(entry, &o, sizeof(o));
    }
  }
  static const ObjCHeaderOptRO* table() { return objcHeaderTableFromOpt(OPT, SECT_LEN); }

  // a fake process image list
  static const void* gImages[4];
  static uint32_t gLookups;
  static const void* imageAt(uint32_t i) { ++gLookups; return gImages[i]; }
  static void resetCaches() { memset(sObjCImageSeenLoaded, 0, sizeof(sObjCImageSeenLoaded)); memset(sObjCImageFalseAtStamp, 0, sizeof(sObjCImageFalseAtStamp)); gLookups = 0; }

  int main()
  {
    build(16, 8, 2 * PTR);
    EXPECT(table() == TABLE);
    EXPECT(objcHeaderTableMachHeader(TABLE, 0) == header(0));
    EXPECT(objcHeaderTableMachHeader(TABLE, 5) == header(5));
    EXPECT(objcHeaderTableMachHeader(TABLE, 7) == header(7));
    EXPECT(objcHeaderTableMachHeader(TABLE, 8) == nullptr);        // index == count
    EXPECT(objcHeaderTableMachHeader(TABLE, 9) == nullptr);        // past count, though the entry exists
    EXPECT(objcHeaderTableMachHeader(TABLE, 0xffff) == nullptr);

    // section: the table must fit inside the objc_opt_ro section, not just start in it
    EXPECT(objcHeaderTableFromOpt(OPT, 0x100) == nullptr);                          // table header past the section end
    EXPECT(objcHeaderTableFromOpt(OPT, 0x100 + 8 + 8 * 2 * PTR - 1) == nullptr);    // last entry cut off
    EXPECT(objcHeaderTableFromOpt(OPT, 0x100 + 8 + 8 * 2 * PTR) == TABLE);          // fits exactly
    EXPECT(objcHeaderTableFromOpt(OPT, 15) == nullptr);
    EXPECT(objcHeaderTableFromOpt(nullptr, SECT_LEN) == nullptr);
    build(16, 0xffff, 64);                                                          // 4 MB of entries in a 1.5 KB section
    EXPECT(table() == nullptr);
    build(16, 0xffffffffu, 64);                                                     // count * entsize overflows 32 bits
    EXPECT(table() == nullptr);

    // versions
    build(15, 8, 2 * PTR);
    EXPECT(table() == TABLE);
    for ( uint32_t v : { 0u, 14u, 17u, 0xffffffffu } ) {
      build(v, 8, 2 * PTR);
      EXPECT(table() == nullptr);
    }
    build(16, 8, 2 * PTR);
    int32_t zero = 0;
    memcpy(OPT + 12, &zero, 4);
    EXPECT(table() == nullptr);                                                     // no table
    int32_t negative = -4;
    memcpy(OPT + 12, &negative, 4);
    EXPECT(table() == nullptr);                                                     // table before the section

    // entsize: below the two-pointer entry, at the 64 bound, above it
    build(16, 8, 2 * PTR - 1);
    EXPECT(table() == nullptr);
    build(16, 8, PTR);
    EXPECT(table() == nullptr);
    build(16, 8, 0);
    EXPECT(table() == nullptr);
    build(16, 8, 24);                  // a larger entry of a newer cache still resolves
    EXPECT(table() == TABLE && objcHeaderTableMachHeader(TABLE, 3) == header(3));
    build(16, 8, 64);
    EXPECT(table() == TABLE && objcHeaderTableMachHeader(TABLE, 2) == header(2));
    build(16, 8, 65);
    EXPECT(table() == nullptr);
    build(16, 8, 0xffffffffu);
    EXPECT(table() == nullptr);

    // a wild offset only gives a wild address that is compared, never read
    build(16, 8, 2 * PTR);
    intptr_t wild = (intptr_t)1 << (8 * sizeof(intptr_t) - 2);
    memcpy(TABLE->entries + 2 * 2 * PTR, &wild, sizeof(wild));
    EXPECT(objcHeaderTableMachHeader(TABLE, 2) == (const void*)((uintptr_t)(TABLE->entries + 2 * 2 * PTR) + (uintptr_t)wild));

    // loaded or not, against a fake image list
    build(16, 8, 2 * PTR);
    resetCaches();
    gImages[0] = &failures;
    gImages[1] = header(3);
    gImages[2] = &PTR;
    EXPECT(!objcImageIsLoaded(TABLE, 0, 100, 3, imageAt));       // not in the list
    EXPECT(objcImageIsLoaded(TABLE, 3, 100, 3, imageAt));        // is in the list
    EXPECT(!objcImageIsLoaded(TABLE, 4, 100, 3, imageAt));
    EXPECT(!objcImageIsLoaded(TABLE, 8, 100, 3, imageAt));       // past count
    EXPECT(!objcImageIsLoaded(TABLE, 0xffff, 100, 3, imageAt));
    gLookups = 0;
    EXPECT(!objcImageIsLoaded(TABLE, 0, 100, 3, imageAt));
    EXPECT(gLookups == 0);                                       // false answer kept for the same stamp
    EXPECT(objcImageIsLoaded(TABLE, 3, 100, 3, imageAt));
    EXPECT(gLookups == 0);                                       // true answer kept
    gImages[2] = header(0);                                      // the image list changed, and so did the stamp
    EXPECT(objcImageIsLoaded(TABLE, 0, 101, 3, imageAt));
    EXPECT(objcImageIsLoaded(TABLE, 3, 102, 3, imageAt));        // a loaded cache image never unloads
    resetCaches();
    EXPECT(!objcImageIsLoaded(TABLE, 1, 0, 3, imageAt));         // stamp 0 is never cached
    gLookups = 0;
    EXPECT(!objcImageIsLoaded(TABLE, 1, 0, 3, imageAt));
    EXPECT(gLookups == 3);

    if ( failures == 0 )
      printf("ok\n");
    return failures != 0;
  }
CPP

def build_run(dir, block, flags = [])
  File.write("#{dir}/run.cpp", "#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n#include <stdlib.h>\n#include <initializer_list>\n#{block}\n#{DRIVER}")
  out, status = Open3.capture2e('clang++', '-std=c++17', '-Wall', '-Wno-unused-function', *flags, "#{dir}/run.cpp", '-o', "#{dir}/run")
  return [false, "build failed:\n#{out}"] unless status.success?
  out, status = Open3.capture2e("#{dir}/run")
  [status.success? && out.include?('ok'), out]
end

Dir.mktmpdir('dyld-objc-header-table-') do |dir|
  ok, out = build_run(dir, BLOCK)
  check 'the lookup validates, resolves and caches correctly (host pointer size)', ok, out

  ok, out = build_run(dir, BLOCK, ['-m32'])
  if !ok && out.start_with?('build failed') && out =~ /file not found|cannot find|No such file|unable to find/
    puts 'SKIP the 32-bit run (-m32): the toolchain has no 32-bit headers or libraries here, so 32-bit entsize 8 is NOT exercised'
  else
    check 'the same driver passes as a 32-bit build (entsize 8)', ok, out
  end

  # probes: each mutant must make the driver fail
  mutants = {
    'an index past count is accepted' => ['imageID >= images->count', 'false'],
    'the entsize lower bound is dropped' => ['(entsize < 2 * sizeof(intptr_t)) || ', ''],
    'the entsize upper bound is dropped' => [' || (entsize > 64)', ''],
    'the whole table is not checked against the section' => ['!objcRangeHolds(images, sizeof(ObjCHeaderOptRO) + (uint64_t)images->count * entsize, opt, optLen)', 'false'],
    'version 16 is rejected' => ['(version != 15) && (version != 16)', '(version != 15)'],
    'version 15 is rejected' => ['(version != 15) && (version != 16)', '(version != 16)'],
    'any version is accepted' => ['((version != 15) && (version != 16)) || ', ''],
    'the table offset is read at byte 8' => ['opt + 12', 'opt + 8'],
    'the offset is taken from the table instead of the entry' => ['(uintptr_t)entry + (uintptr_t)offset', '(uintptr_t)images + (uintptr_t)offset'],
    'a true answer is not used' => ['__atomic_load_n(&sObjCImageSeenLoaded[imageID >> 3], __ATOMIC_RELAXED) & bit', '0'],
    'a true answer is not recorded' => ['__atomic_fetch_or(&sObjCImageSeenLoaded[imageID >> 3], bit, __ATOMIC_RELAXED);', '(void)bit;'],
    'a false answer is not used' => ['(stamp != 0) && (__atomic_load_n', 'false && (__atomic_load_n'],
    'a false answer is not recorded' => ['__atomic_store_n(&sObjCImageFalseAtStamp[imageID], stamp, __ATOMIC_RELAXED);', ';'],
    'stamp 0 is cached' => ['(stamp != 0) && (__atomic_load_n', '(__atomic_load_n'],
    'the image comparison is inverted' => ['imageHeader(i) == cacheHeader', 'imageHeader(i) != cacheHeader'],
  }
  mutants.each do |name, (text, with)|
    abort "probe text not found: #{name}" unless BLOCK.scan(text).size == 1
    ok, out = build_run(dir, BLOCK.sub(text) { with })
    abort "probe does not compile: #{name}\n#{out}" if out.start_with?('build failed')
    check "probe killed: #{name}", !ok
  end
  puts "#{mutants.size} mutants run"
end

abort 'tests failed' if $failures != 0
puts 'ALL PASS'
