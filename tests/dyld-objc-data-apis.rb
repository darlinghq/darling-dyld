# The dyld4 data SPIs the shared cache's libobjc imports (_dyld_for_objc_header_opt_ro/rw, _dyld_objc_class_count,
# _dyld_lookup_section_info) and the Swift prespecialized data SPI (answers NULL): the class-count row in dyldAPIs.cpp's lookup table, the declarations, the definitions, and
# the behaviour of the real function bodies against a synthetic objc_opt_t, with mutants that must fail. The section
# lookup itself is main's _dyld_lookup_section_info, replayed against hand-built mach headers by
# tests/dyld-section-info.rb.
# Usage: ruby tests/dyld-objc-data-apis.rb [checkout]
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

APIS = File.read("#{ROOT}/src/dyldAPIs.cpp")
WRAPPERS = File.read("#{ROOT}/src/dyldAPIsInLibSystem.cpp")
DYLDPRIV = File.read("#{ROOT}/gen/usr/local/include/mach-o/dyld_priv.h")
D3APIS = File.read("#{ROOT}/dyld3/APIs.cpp")
D3HDR = File.read("#{ROOT}/dyld3/APIs.h")

# --- the lookup table ---------------------------------------------------------------------------
table = APIS[/static const struct dyld_func dyld_funcs\[\] = \{(.*?)\n\};/m, 1]
abort 'dyld_funcs table not found' unless table
rows = table.scan(/^\s*\{"([^"]+)",\s*\(void\*\)([A-Za-z0-9_:]+)\s*\},?\s*$/)
            .to_h
SIGNATURES = {
  '__dyld_for_objc_header_opt_ro' => 'const void* _dyld_for_objc_header_opt_ro(void)',
  '__dyld_for_objc_header_opt_rw' => 'void* _dyld_for_objc_header_opt_rw(void)',
  '__dyld_objc_class_count'       => 'uint32_t _dyld_objc_class_count(void)',
  '__dyld_lookup_section_info'    => 'struct _dyld_section_info_result _dyld_lookup_section_info(',
}
SIGNATURES.each do |name, sig|
  impl = sig[/_dyld_[a-z0-9_]+\(/]&.delete_suffix('(') or abort "no implementation name in #{sig}"
  next if name.start_with?('__dyld_for_objc_header_opt_')
  check("table row #{name} -> #{impl}", rows[name] == impl, rows[name].inspect)
end
# libSystem answers the header_opt SPIs itself (dyld3 or gObjCOpt); nothing looks them up by name.
check('no table rows for the header_opt SPIs', rows.keys.none? { |n| n.start_with?('__dyld_for_objc_header_opt_') })
check('unknown name is not in the table', !rows.key?('__dyld_no_such_api'))
check('lookup reports an unknown name as absent',
      APIS.match?(/int _dyld_func_lookup\(const char\* name, void\*\* address\)\n\{\n\tfor \(.*?\) \{\n.*?\*address = 0;\n\treturn false;/m))

# --- declarations and the section-kind enum -----------------------------------------------------
SIGNATURES.each do |_name, sig|
  check("dyld_priv.h declares #{sig}", DYLDPRIV.match?(/^extern #{Regexp.escape(sig)}/m))
end
check('dyld_priv.h declares _dyld_lookup_section_info with the result struct',
      DYLDPRIV.match?(/^extern struct _dyld_section_info_result _dyld_lookup_section_info\(const struct mach_header\* mh,\n\s+_dyld_section_location_info_t locationHandle,\n\s+enum _dyld_section_location_kind kind\);/))
check('result struct carries buffer then bufferSize',
      DYLDPRIV.match?(/struct _dyld_section_info_result \{\n\s+void\*   buffer;\n\s+size_t  bufferSize;\n\};/))
KINDS = %w[
  _dyld_section_location_text_swift5_protos _dyld_section_location_text_swift5_proto
  _dyld_section_location_text_swift5_types _dyld_section_location_text_swift5_replace
  _dyld_section_location_text_swift5_replace2 _dyld_section_location_text_swift5_ac_funcs
  _dyld_section_location_objc_image_info _dyld_section_location_data_sel_refs
  _dyld_section_location_data_msg_refs _dyld_section_location_data_class_refs
  _dyld_section_location_data_super_refs _dyld_section_location_data_protocol_refs
  _dyld_section_location_data_class_list _dyld_section_location_data_non_lazy_class_list
  _dyld_section_location_data_stub_list _dyld_section_location_data_category_list
  _dyld_section_location_data_category_list2 _dyld_section_location_data_non_lazy_category_list
  _dyld_section_location_data_protocol_list _dyld_section_location_data_objc_fork_ok
  _dyld_section_location_data_raw_isa
].freeze
enum_body = DYLDPRIV[/enum _dyld_section_location_kind \{(.*?)\n\};/m, 1]
abort 'section kind enum not found' unless enum_body
declared = enum_body.scan(/_dyld_section_location_[a-z0-9_]+/).reject { |k| k == '_dyld_section_location_count' }
check('section kinds are in dyld order', declared == KINDS, declared.inspect)
check('_dyld_section_location_count follows the kinds', enum_body.match?(/_dyld_section_location_data_raw_isa,\s*\n\s*\/\/[^\n]*\n\s*_dyld_section_location_count,/))
SIGNATURES.each do |_name, sig|
  check("libsystem defines #{sig}", WRAPPERS.match?(/^#{Regexp.escape(sig)}/m))
end
check('libsystem defines _dyld_lookup_section_info with its three parameters',
      WRAPPERS.match?(/^struct _dyld_section_info_result _dyld_lookup_section_info\(const struct mach_header\* mh,\n\s+_dyld_section_location_info_t locationHandle,\n\s+enum _dyld_section_location_kind kind\)\n\{/))
check('dyld3/APIs.h declares the dyld3 branch',
      SIGNATURES.values.all? { |sig| D3HDR.match?(/\b#{Regexp.escape(sig[/\b_dyld_[a-z0-9_]+\(/])}/) })

# Both images define these, and neither links the other's translation unit: libdyld builds dyld3/APIs.cpp
# and the dyld executable builds src/dyldAPIs.cpp, so each needs the definitions and the shared helper.
check('dyld3/APIs.cpp includes the shared section helper', D3APIS.match?(/^#include "ObjCSectionInfo\.h"/))
check('dyld3/APIs.cpp defines the lookup', D3APIS.match?(/^struct _dyld_section_info_result _dyld_lookup_section_info\(/m))
check('dyldAPIs.cpp includes the shared section helper', APIS.match?(/^#include "ObjCSectionInfo\.h"/))
check('dyldAPIs.cpp defines _dyld_objc_class_count', APIS.match?(/^uint32_t _dyld_objc_class_count\(\)/))
check('dyldAPIs.cpp defines _dyld_lookup_section_info', APIS.match?(/^struct _dyld_section_info_result _dyld_lookup_section_info\(/))

# --- the Swift prespecialized data SPI the cache's libswiftCore calls during Foundation init -----------------
# dyld4 answers nullptr when the cache has no prespecialization data, and Darling's loader never has any.
check('dyld_priv.h declares _dyld_get_swift_prespecialized_data once',
      DYLDPRIV.scan(/^extern const void\* _dyld_get_swift_prespecialized_data\(void\);/).size == 1)
SWIFT_SIG = 'const void* _dyld_get_swift_prespecialized_data(void)'
check('libsystem defines _dyld_get_swift_prespecialized_data once', WRAPPERS.scan(/^#{Regexp.escape(SWIFT_SIG)}\n\{/).size == 1)
swift_from = WRAPPERS.index("#{SWIFT_SIG}\n{") or abort 'libsystem _dyld_get_swift_prespecialized_data not found'
SWIFT_FUNCTION = WRAPPERS[swift_from..(WRAPPERS.index("\n}\n", swift_from) + 2)]
SWIFT_SOURCE = <<~'CPP' + SWIFT_FUNCTION + <<~'CPP2'
  #include <stdio.h>
  #include <stddef.h>
  bool gUseDyld3 = false;
CPP
  int main()
  {
    int failures = 0;
    for ( int dyld3 = 0; dyld3 < 2; ++dyld3 ) {
      gUseDyld3 = dyld3 != 0;
      if ( _dyld_get_swift_prespecialized_data() != nullptr ) {
        printf("FAIL non-NULL answer with gUseDyld3=%d\n", dyld3);
        ++failures;
      }
    }
    if ( failures == 0 )
      printf("ok NULL in the dyld2 and the dyld3 path\n");
    return failures != 0;
  }
CPP2

# The exported symbol, as the object file of an arm64 Mach-O translation unit has it: the header's prototype in C linkage
# followed by the definition, so a hidden visibility on either, or a lost C linkage, shows. Swift guards its use of the
# SPI with the define that upstream dyld_priv.h puts next to the prototype.
check('dyld_priv.h defines DYLD_GET_SWIFT_PRESPECIALIZED_DATA_DEFINED next to the prototype',
      DYLDPRIV.include?("extern const void* _dyld_get_swift_prespecialized_data(void);\n#define DYLD_GET_SWIFT_PRESPECIALIZED_DATA_DEFINED 1\n"))
SWIFT_PROTOTYPE = DYLDPRIV[/^extern const void\* _dyld_get_swift_prespecialized_data\(void\);$/] or abort 'swift prototype not found'
SWIFT_SYMBOL = '__dyld_get_swift_prespecialized_data'

def build_swift_source(dir, source)
  exe = "#{dir}/swift_spi"
  File.write("#{dir}/swift_spi.cpp", source)
  out, status = Open3.capture2e('clang++', '-std=c++17', '-O1', '-Wall', '-Werror', '-o', exe, "#{dir}/swift_spi.cpp")
  return [false, "build failed:\n#{out}"] unless status.success?
  out, status = Open3.capture2e(exe)
  [status.success?, out]
end

def swift_symbol_listing(dir, prototype, function)
  File.write("#{dir}/swift_symbol.cpp", "#include <stddef.h>\nextern \"C\" {\n#{prototype}\n}\n#{function}")
  out, status = Open3.capture2e('clang++', '-std=c++17', '-target', 'aarch64-apple-darwin20', '-c', "#{dir}/swift_symbol.cpp", '-o', "#{dir}/swift_symbol.o")
  return [false, "build failed:\n#{out}"] unless status.success?
  out, status = Open3.capture2e('llvm-nm', '-m', "#{dir}/swift_symbol.o")
  return [false, "llvm-nm failed:\n#{out}"] unless status.success?
  [out.lines.any? { |l| l =~ /\(__TEXT,__text\) external #{SWIFT_SYMBOL}$/ }, out]
end

# --- behaviour: the real function bodies against a synthetic objc_opt_t ----------------------------
# The bodies are cut out of dyld3/APIs.cpp (libdyld) and src/dyldAPIsInLibSystem.cpp and compiled against
# stubs for the loader state they read.
def extract_fn(text, signature)
  from = text.index(signature) or abort "#{signature} not found"
  to = text.index("\n}\n", from) or abort "end of #{signature} not found"
  text[from..to + 2]
end
D3_FNS = ['const void* _dyld_for_objc_header_opt_ro()', 'void* _dyld_for_objc_header_opt_rw()',
          'uint32_t _dyld_objc_class_count()'].map { |sig| extract_fn(D3APIS, sig) }.join("\n")
SYS_FNS = ['const void* _dyld_for_objc_header_opt_ro(void)', 'void* _dyld_for_objc_header_opt_rw(void)',
           'uint32_t _dyld_objc_class_count(void)'].map { |sig| extract_fn(WRAPPERS, sig) }.join("\n")

BEHAVIOUR_DRIVER = <<~'CPP'
  #include <stdio.h>
  #include <stdint.h>
  #include <string.h>
  #include <stdlib.h>
  #include <stddef.h>
  #include <optional>
  #include "objc-shared-cache.h"
  #define log_apis(...) do { } while (0)
  static const objc_opt::objc_opt_t* gCurrentOpt = nullptr;
  struct AllImagesStub { const objc_opt::objc_opt_t* dyldCacheObjCOpt() const { return gCurrentOpt; } } gAllImages;
  static const objc_opt::objc_opt_t* gObjCOpt = nullptr;
  static bool gUseDyld3 = false;
  #define DYLD_NO_LOCK_THIS_BLOCK
  #define __ptrauth_dyld_function_ptr
  // The loader's answer for the class count: what the dyld2 branch of libSystem must report, whatever its own table says.
  static uint32_t gLoaderCount = 0;
  static uint32_t loaderCount() { return gLoaderCount; }
  static void dyld_func_lookup_and_resign(const char* name, uint32_t (**address)(void))
  {
    if ( strcmp(name, "__dyld_objc_class_count") != 0 ) abort();
    *address = loaderCount;
  }
  namespace dyld3 {
  @@D3@@
  }
  @@SYS@@

  static int failures = 0;
  #define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\n", __LINE__, #cond); ++failures; } } while (0)

  int main()
  {
    // 48-byte version-16 objc_opt_t at the front, the headeropt_ro at +0x100, headeropt_rw at +0x200 and a
    // class table at +0x400 with occupied 3 and 7 duplicates (classCount 10).
    alignas(8) static uint8_t buf[4096];
    memset(buf, 0, sizeof buf);
    *(uint32_t*)(buf + 0) = 16;         // version
    *(int32_t*)(buf + 12) = 0x100;      // headeropt_ro_offset
    *(int32_t*)(buf + 24) = 0x200;      // headeropt_rw_offset
    *(int32_t*)(buf + 32) = 0x400;      // largeSharedCachesClassOffset
    uint8_t* table = buf + 0x400;
    *(uint32_t*)(table + 4) = 4;        // capacity
    *(uint32_t*)(table + 8) = 3;        // occupied
    *(uint32_t*)(table + 16) = 3;       // mask
    uint8_t* tab = table + 32 + 1024;
    uint8_t* checkbytes = tab + 4;
    int32_t* offsets = (int32_t*)(checkbytes + 4);
    *(uint32_t*)((uint8_t*)(offsets + 4) + 4 * 8) = 7;   // duplicate count after objectOffsets[capacity]
    const objc_opt::objc_opt_t* opt = (const objc_opt::objc_opt_t*)buf;
    CHECK((const uint8_t*)opt->headeropt_ro() == buf + 0x100);
    CHECK(opt->classOpt() != nullptr && opt->classOpt()->classCount() == 10);

    // libdyld, with a cache
    gCurrentOpt = opt;
    CHECK(dyld3::_dyld_for_objc_header_opt_ro() == buf + 0x100);
    CHECK(dyld3::_dyld_for_objc_header_opt_rw() == buf + 0x200);
    CHECK(dyld3::_dyld_objc_class_count() == 10);
    // libdyld, no cache
    gCurrentOpt = nullptr;
    CHECK(dyld3::_dyld_for_objc_header_opt_ro() == nullptr);
    CHECK(dyld3::_dyld_for_objc_header_opt_rw() == nullptr);
    CHECK(dyld3::_dyld_objc_class_count() == 0);

    // libSystem forwards to libdyld under dyld3 ...
    gUseDyld3 = true;
    gCurrentOpt = opt;
    CHECK(_dyld_for_objc_header_opt_ro() == buf + 0x100);
    CHECK(_dyld_for_objc_header_opt_rw() == buf + 0x200);
    CHECK(_dyld_objc_class_count() == 10);
    // ... and under dyld2 reads its own copy of the table for the header_opt SPIs, while the class count
    // is the loader's answer, which is 0 for a libobjc that is not the cache's whatever the copy holds
    gUseDyld3 = false;
    gCurrentOpt = nullptr;
    gObjCOpt = opt;
    CHECK(_dyld_for_objc_header_opt_ro() == buf + 0x100);
    CHECK(_dyld_for_objc_header_opt_rw() == buf + 0x200);
    gLoaderCount = 0;
    CHECK(_dyld_objc_class_count() == 0);
    gLoaderCount = 77;
    CHECK(_dyld_objc_class_count() == 77);
    gObjCOpt = nullptr;
    CHECK(_dyld_for_objc_header_opt_ro() == nullptr);
    CHECK(_dyld_for_objc_header_opt_rw() == nullptr);
    CHECK(_dyld_objc_class_count() == 77);
    if ( failures != 0 )
      return 1;
    printf("all objc data SPI cases pass\n");
    return 0;
  }
CPP

def run_behaviour(dir, d3_fns, sys_fns)
  src = BEHAVIOUR_DRIVER.sub('@@D3@@') { d3_fns }.sub('@@SYS@@') { sys_fns }
  File.write("#{dir}/spi.cpp", src)
  out, status = Open3.capture2e('clang++', '-std=c++17', '-O1', '-Wall', "-I#{ROOT}/include", '-o', "#{dir}/spi", "#{dir}/spi.cpp")
  return [false, "build failed:\n#{out}"] unless status.success?
  out, status = Open3.capture2e("#{dir}/spi")
  [status.success?, out]
end

Dir.mktmpdir('dyld-objc-data-apis-') do |dir|
  ok, out = run_behaviour(dir, D3_FNS, SYS_FNS)
  check('SPI bodies against a synthetic objc_opt_t', ok, out)
  next unless ok
  # Each mutant must fail the same driver.
  mutants = [
    ['libSystem _dyld_objc_class_count answers from its own table', :sys, '_dyld_objc_class_count(void)', /return p\(\);/, 'return (gObjCOpt != nullptr) ? gObjCOpt->classOpt()->classCount() : 0;'],
    ['libSystem _dyld_objc_class_count asks the wrong loader row', :sys, '_dyld_objc_class_count(void)', /"__dyld_objc_class_count"/, '"__dyld_objc_class_countx"'],
    ['libdyld _dyld_for_objc_header_opt_rw returns null', :d3, '_dyld_for_objc_header_opt_rw()', /return \(opt != nullptr\) \? opt->headeropt_rw\(\) : nullptr;/, 'return nullptr;'],
    ['libdyld _dyld_for_objc_header_opt_ro returns null', :d3, '_dyld_for_objc_header_opt_ro()', /return \(opt != nullptr\) \? opt->headeropt_ro\(\) : nullptr;/, 'return nullptr;'],
  ]
  mutants.each do |name, which, sig, from, to|
    fns = which == :sys ? SYS_FNS : D3_FNS
    fn_start = fns.index(sig) or abort "mutant target #{sig} missing"
    mutated = fns[0...fn_start] + fns[fn_start..].sub(from, to)
    abort "mutant text not found: #{name}" if mutated == fns
    ok, out = which == :sys ? run_behaviour(dir, D3_FNS, mutated) : run_behaviour(dir, mutated, SYS_FNS)
    abort "mutant does not compile: #{name}\n#{out}" if out.start_with?('build failed')
    check("mutant killed: #{name}", !ok)
  end

  ok, out = build_swift_source(dir, SWIFT_SOURCE)
  check('the Swift prespecialized data SPI answers NULL', ok, out)
  ok, out = swift_symbol_listing(dir, SWIFT_PROTOTYPE, SWIFT_FUNCTION)
  check('the Swift prespecialized data SPI is an external, defined symbol with C linkage', ok, out)
  [
    ['the Swift prespecialized data SPI answers NULL', 'return NULL;', 'return (const void*)0x1;'],
    ['the dyld3 path of the Swift SPI answers NULL', 'return NULL;', 'return gUseDyld3 ? (const void*)0x1 : NULL;'],
  ].each do |name, from, to|
    abort "mutant text not found: #{name}" unless SWIFT_SOURCE.include?(from)
    ok, out = build_swift_source(dir, SWIFT_SOURCE.sub(from, to))
    abort "mutant does not compile: #{name}\n#{out}" if out.start_with?('build failed')
    check("mutant killed: #{name}", !ok)
  end
  [
    ['a hidden prototype hides the Swift SPI', SWIFT_PROTOTYPE.sub('extern ', 'extern __attribute__((visibility("hidden"))) '), SWIFT_FUNCTION],
    ['a hidden definition hides the Swift SPI', SWIFT_PROTOTYPE, SWIFT_FUNCTION.sub('const void*', '__attribute__((visibility("hidden"))) const void*')],
    ['the Swift SPI needs its C linkage', '', SWIFT_FUNCTION],
  ].each do |name, prototype, function|
    ok, out = swift_symbol_listing(dir, prototype, function)
    abort "mutant does not compile: #{name}\n#{out}" if out.start_with?('build failed') || out.start_with?('llvm-nm failed')
    check("mutant killed: #{name}", !ok)
  end
end

abort 'tests failed' if $failures != 0
