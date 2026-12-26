# The version token SPI of dyld4 (dyld_get_program_sdk_version_token and its three companions), which libdyld did not
# have. This test cuts the token functions and the version set mapping out of dyld3/APIs.cpp, runs them natively against
# stand-ins for the image's version and the platform, and checks that the wrappers and dyld_priv.h name all four.
# Mutants of the functions must each fail.
# usage: ruby tests/dyld-version-tokens.rb [checkout]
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

APIS = File.read("#{ROOT}/dyld3/APIs.cpp", encoding: 'UTF-8')
WRAPPERS = File.read("#{ROOT}/src/dyldAPIsInLibSystem.cpp", encoding: 'UTF-8')
DYLDPRIV = File.read("#{ROOT}/gen/usr/local/include/mach-o/dyld_priv.h", encoding: 'UTF-8')

NAMES = %w[dyld_get_program_sdk_version_token dyld_get_program_minos_version_token
           dyld_version_token_get_platform dyld_version_token_at_least].freeze
NAMES.each do |name|
  check("dyld_priv.h declares #{name} once", DYLDPRIV.scan(/^extern [^\n(]*\b#{name}\(/).size == 1)
  check("libdyld exports #{name}, forwarding to dyld3",
        WRAPPERS.match?(/^[^\n]*\b#{name}\([^\n]*\{\n    return dyld3::#{name}\(/))
end

def definition(text, head)
  from = text.index(head) or abort "#{head} not found in dyld3/APIs.cpp"
  to = text.index("\n}\n", from) or abort "end of #{head} not found"
  text[from..(to + 2)]
end
CODE = ['bool dyld_sdk_at_least(', 'bool dyld_minos_at_least(', 'static uint64_t programVersionToken(', 'uint64_t dyld_get_program_sdk_version_token()',
        'uint64_t dyld_get_program_minos_version_token()', 'dyld_platform_t dyld_version_token_get_platform(',
        'bool dyld_version_token_at_least('].map { |head| definition(APIS, head) }.join("\n")
# the host compiler has no blocks: the same code with a lambda
def lambdas(code)
  code.gsub('__block ', '').gsub(/\^\(([^)]*)\) \{/, '[&](\1) {')
end
MAPPING = definition(APIS, "static\ndyld_build_version_t mapFromVersionSet(")

PRELUDE = <<~'CPP'
  #include <stdint.h>
  #include <string.h>
  #include <stdio.h>
  #include <assert.h>
  #include <algorithm>
  #include <iterator>
  typedef uint32_t dyld_platform_t;
  typedef struct { dyld_platform_t platform; uint32_t version; } dyld_build_version_t;
  struct mach_header {};
  enum { PLATFORM_MACOS = 1, PLATFORM_IOS = 2, PLATFORM_TVOS = 3, PLATFORM_WATCHOS = 4, PLATFORM_BRIDGEOS = 5 };
  struct VersionSetEntry {
      uint32_t set, macos, ios, watchos, tvos, bridgeos;
      bool operator<(const uint32_t& other) const { return set < other; }
  };
  // made-up tvOS versions, so that every column differs
  static const VersionSetEntry sVersionMap[] = {
      { 0x007e60901, 0x000d0000, 0x00100000, 0x00090000, 0x00200000, 0x00070000 },
      { 0x007e70901, 0x000e0000, 0x00110000, 0x000a0000, 0x00210000, 0x00080000 } };
  static dyld_platform_t sActive = PLATFORM_MACOS;
  static uint32_t sImagePlatform = PLATFORM_MACOS, sImageSdk = 0x000f0400, sImageMinOS = 0x000c0000;
  static struct mach_header sMain;
  dyld_platform_t dyld_get_active_platform() { return sActive; }
  struct mach_header* _NSGetMachExecuteHeader() { return &sMain; }
  namespace dyld3 {
  dyld_platform_t dyld_get_base_platform(dyld_platform_t p) { return p == 6 ? (dyld_platform_t)PLATFORM_IOS : p; }
  template<class F> void dyld_get_image_versions(const struct mach_header* mh, F callback) {
      assert(mh == &sMain);
      callback((dyld_platform_t)sImagePlatform, sImageSdk, sImageMinOS);
  }
CPP

DRIVER = <<~'CPP'
  }
  #define EXPECT(cond) do { if ( !(cond) ) { printf("FAIL line %d: %s\n", __LINE__, #cond); ++failures; } } while (0)
  int main()
  {
      int failures = 0;
      using namespace dyld3;
      uint64_t sdk = dyld_get_program_sdk_version_token();
      uint64_t minos = dyld_get_program_minos_version_token();
      EXPECT(dyld_version_token_get_platform(sdk) == PLATFORM_MACOS);
      EXPECT(dyld_version_token_get_platform(minos) == PLATFORM_MACOS);
      EXPECT(dyld_version_token_at_least(sdk, (dyld_build_version_t){PLATFORM_MACOS, 0x000f0400}));
      EXPECT(!dyld_version_token_at_least(sdk, (dyld_build_version_t){PLATFORM_MACOS, 0x000f0500}));
      EXPECT(dyld_version_token_at_least(minos, (dyld_build_version_t){PLATFORM_MACOS, 0x000c0000}));
      EXPECT(!dyld_version_token_at_least(minos, (dyld_build_version_t){PLATFORM_MACOS, 0x000c0100}));
      EXPECT(!dyld_version_token_at_least(sdk, (dyld_build_version_t){PLATFORM_IOS, 0x00010000}));
      // a version set: macOS 15.4 is after fall 2023 (macOS 14.0), macOS 12.0 is before fall 2022 (13.0)
      EXPECT(dyld_version_token_at_least(sdk, (dyld_build_version_t){0xffffffff, 0x007e70901}));
      EXPECT(!dyld_version_token_at_least(minos, (dyld_build_version_t){0xffffffff, 0x007e60901}));
      // a set is mapped with the token's platform: a Catalyst 17.0 token in this macOS process has fall 2023 (iOS 17.0)
      uint64_t catalyst = 6 | ((uint64_t)0x00110000 << 32);
      EXPECT(dyld_version_token_at_least(catalyst, (dyld_build_version_t){0xffffffff, 0x007e70901}));
      uint64_t olderCatalyst = 6 | ((uint64_t)0x00100900 << 32);
      EXPECT(!dyld_version_token_at_least(olderCatalyst, (dyld_build_version_t){0xffffffff, 0x007e70901}));
      // DriverKit is not mapped, although the table has a column for it: it meets every set
      uint64_t driverKit = 10 | ((uint64_t)0x00130000 << 32);
      EXPECT(dyld_version_token_at_least(driverKit, (dyld_build_version_t){0xffffffff, 0x007e70901}));
      EXPECT(!dyld_version_token_at_least(driverKit, (dyld_build_version_t){0xffffffff, 0x007e80901}));
      // the older checks still map with the process's platform: SDK 15.4 is after fall 2023, minimum 12.0 is not
      EXPECT(dyld_sdk_at_least(&sMain, (dyld_build_version_t){0xffffffff, 0x007e70901}));
      EXPECT(!dyld_minos_at_least(&sMain, (dyld_build_version_t){0xffffffff, 0x007e60901}));
      // a set newer than the table is not met, and does not abort
      EXPECT(!dyld_version_token_at_least(sdk, (dyld_build_version_t){0xffffffff, 0x007e80901}));
      EXPECT(!dyld_sdk_at_least(&sMain, (dyld_build_version_t){0xffffffff, 0x007e80901}));
      EXPECT(!dyld_minos_at_least(&sMain, (dyld_build_version_t){0xffffffff, 0x007e80901}));
      // the older checks in a Catalyst process compare with the iOS column
      sActive = 6; sImagePlatform = 6; sImageSdk = 0x00110000; sImageMinOS = 0x00100000;
      EXPECT(dyld_sdk_at_least(&sMain, (dyld_build_version_t){0xffffffff, 0x007e70901}));
      EXPECT(!dyld_minos_at_least(&sMain, (dyld_build_version_t){0xffffffff, 0x007e70901}));
      EXPECT(dyld_minos_at_least(&sMain, (dyld_build_version_t){0xffffffff, 0x007e60901}));
      sActive = PLATFORM_MACOS;
      // a program without a version for the active platform is at least nothing
      sImagePlatform = PLATFORM_IOS;
      uint64_t none = dyld_get_program_sdk_version_token();
      EXPECT(dyld_version_token_get_platform(none) == PLATFORM_MACOS);
      EXPECT(!dyld_version_token_at_least(none, (dyld_build_version_t){PLATFORM_MACOS, 0x000a0000}));
      EXPECT(!dyld_version_token_at_least(0, (dyld_build_version_t){PLATFORM_MACOS, 0}));
      return failures != 0;
  }
CPP

# the PowerPC client's checks, compiled as C
PPC = File.read("#{ROOT}/src/dyldLibSystemClientPPC.c", encoding: 'UTF-8')
PPC_DRIVER = <<~'C'
  int main(void)
  {
      if (dyld_version_token_at_least(0, (dyld_build_version_t){0, 0})) { puts("FAIL: the zero token meets {0,0}"); return 1; }
      union { dyld_build_version_t build; uint64_t token; } u = { .build = { PLATFORM_MACOS, 0x000a0500 } };
      if (!dyld_version_token_at_least(u.token, u.build)) { puts("FAIL: 10.5"); return 1; }
      return 0;
  }
C
Dir.mktmpdir do |dir|
  File.write("#{dir}/t.c", "#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\n" \
             "typedef uint32_t dyld_platform_t;\ntypedef struct { dyld_platform_t platform; uint32_t version; } dyld_build_version_t;\n" \
             "enum { PLATFORM_MACOS = 1 };\n" + definition(PPC, 'bool dyld_version_token_at_least(') + PPC_DRIVER)
  out, status = Open3.capture2e(ENV.fetch('CC', 'cc'), '-std=gnu11', "#{dir}/t.c", '-o', "#{dir}/t")
  out, status = Open3.capture2e("#{dir}/t") if status.success?
  check('the PowerPC client answers an empty token as dyld4 does', status.success?, out)
end

def run(mapping, code)
  Dir.mktmpdir do |dir|
    # the real table is a std::array
    File.write("#{dir}/t.cpp", PRELUDE + mapping.gsub(/sVersionMap\.(begin|end)\(\)/, 'std::\1(sVersionMap)') + lambdas(code) + DRIVER)
    out, status = Open3.capture2e(ENV.fetch('CXX', 'c++'), '-std=c++17', "#{dir}/t.cpp", '-o', "#{dir}/t")
    return [false, out] unless status.success?
    out, status = Open3.capture2e("#{dir}/t")
    [status.success?, out]
  end
end

ok, out = run(MAPPING, CODE)
check('the token functions answer as dyld4 does', ok, out)

MUTANTS = {
  'the sdk token carries the minimum OS' => ['return programVersionToken(false);', 'return programVersionToken(true);'],
  'any platform of the image is taken' => ['if (platform == token.platform)', 'if (platform != 0)'],
  'a newer requirement is met' => ['tokenVersion.version >= version.version', 'tokenVersion.version != 0'],
  'version sets are not mapped' => ['version = mapFromVersionSet(version, tokenVersion.platform);', ''],
  "a token's set is mapped for the process" => ['mapFromVersionSet(version, tokenVersion.platform)',
                                               'mapFromVersionSet(version, ::dyld_get_active_platform())'],
  'iOS is mapped from the tvOS column' => ['i->ios', 'i->tvos'],
  'iOS is mapped from the watchOS column' => ['i->ios', 'i->watchos'],
  'a platform that is not mapped meets no set' => ['.platform = dyld3::dyld_get_base_platform(platform), .version = 0', '.platform = 0, .version = 0'],
  'the SDK check maps for macOS only' => ["retval = false;\n    version = mapFromVersionSet(version, ::dyld_get_active_platform());",
                                          "retval = false;\n    version = mapFromVersionSet(version, PLATFORM_MACOS);"],
  'the platform is not compared' => ['dyld3::dyld_get_base_platform(tokenVersion.platform) == version.platform', 'true'],
}.freeze
MUTANTS.each do |desc, (from, to)|
  abort "mutant '#{desc}' matches nothing" unless (MAPPING + CODE).include?(from)
  ok, out = run(MAPPING.sub(from, to), CODE.sub(from, to))
  # it must build and then fail an expectation, not fail to compile
  check("mutant fails: #{desc}", !ok && out.include?('FAIL line'), out)
end

exit($failures.zero? ? 0 : 1)
