# The ppc dyld is built by GCC from src/dyld2.cpp without dyld3/DarlingArm64eAdapters.{h,cpp}, so no adapter
# name may reach it. dyld2.cpp's includes are dropped and its conditionals resolved the way each build sees
# them; the ppc view must name nothing from the adapters, the arm64 view must, and the ppc view must name them
# once the ppc guards are removed (so the check can fail).
# Usage: ruby tests/darling-arm64e-adapters-ppc.rb [checkout]
require 'tmpdir'
require 'open3'

ROOT = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
DYLD2 = File.read("#{ROOT}/src/dyld2.cpp")
ADAPTER_NAMES = %w[setAdapterMode AdapterMode adaptedTarget cpusubtypeIsArm64e]

$failures = 0
def check(desc, ok, detail = nil)
  if ok
    puts "PASS #{desc}"
  else
    $failures += 1
    puts "FAIL #{desc}#{detail ? ": #{detail}" : ''}"
  end
end

def preprocessed(text, ppc)
  Dir.mktmpdir('dyld2-ppc-view-') do |dir|
    src = File.join(dir, 'dyld2.cpp')
    # includes go (names only matter here) and so do #error lines, which test macros the dropped headers define
    File.write(src, text.gsub(/^[ \t]*#[ \t]*(include|error)\b.*$/, ''))
    # -undef drops the host's own target macros, so each view sees only its target's
    target = ppc ? %w[-D__ppc__=1 -D__BIG_ENDIAN__=1 -D__BIG_ENDIAN=1] : %w[-D__arm64__=1 -D__aarch64__=1 -D__LP64__=1 -D__LITTLE_ENDIAN__=1]
    out, status = Open3.capture2e('g++', '-E', '-P', '-undef', '-x', 'c++', '-std=gnu++17', '-DDARLING', '-D__APPLE__=1',
                                  '-D__MACH__=1', '-D__GNUC__=4', *target, src)
    abort "preprocessing failed:\n#{out}" unless status.success?
    out
  end
end

arm = preprocessed(DYLD2, false)
check('the arm64 view of dyld2.cpp uses the adapters', ADAPTER_NAMES.all? { |n| arm.include?(n) },
      ADAPTER_NAMES.reject { |n| arm.include?(n) }.inspect)
ppc = preprocessed(DYLD2, true)
check('the ppc view of dyld2.cpp names nothing from the adapters', ADAPTER_NAMES.none? { |n| ppc.include?(n) },
      ADAPTER_NAMES.select { |n| ppc.include?(n) }.inspect)
unguarded = DYLD2.gsub(/^#if !__ppc__\b.*$/, '#if 1')
check('the ppc check sees the adapters when the ppc guards are removed',
      ADAPTER_NAMES.any? { |n| preprocessed(unguarded, true).include?(n) })

puts $failures.zero? ? 'ALL PASS' : "#{$failures} FAILED"
exit($failures.zero? ? 0 : 1)
