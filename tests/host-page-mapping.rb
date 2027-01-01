# Unit test of the mapping PRIMITIVE of src/HostPageMapping.h, nothing more. A ppc Mach-O is 4K-granular, an Asahi aarch64 host
# has 16K pages, and Linux refuses a MAP_FIXED file mapping whose address or file offset is not host-page-aligned (EINVAL), so
# mapping each segment by itself (what ImageLoaderMachO::mapSegments did) cannot load any ppc program there. The primitive backs
# the image with one anonymous mapping, preads the segments in and applies the union of the protections per host page.
# This suite builds tests/host-page-mapping-host.cpp against that header and maps synthetic 4K-granular segments from a fixture
# file: bytes equal the file's, the rest of each segment is zero, each host page has the union protection, a base below the
# reservation is refused, errors are reported. Probes: each mutant of the header must make the driver fail.
# It does NOT test that ImageLoaderMachO::mapSegments calls the primitive, the gate wiring, the host page size helper or
# UnmapSegments: dyld cannot be built here, and the proof of that integration is a ppc guest run, not this suite.
# On a host with 4K pages it prints SKIP and exits 0 without claiming a pass.
# usage: ruby tests/host-page-mapping.rb [checkout] [--no-probes]
require 'tmpdir'
require 'open3'
require 'fileutils'

Encoding.default_external = Encoding::UTF_8
root = File.realpath(ARGV.reject { |a| a.start_with?('--') }.fetch(0, File.expand_path('..', __dir__)))
header = File.read("#{root}/src/HostPageMapping.h")
failed = false

def build_and_run(root, dir, name, header_text)
  work = File.join(dir, name)
  FileUtils.mkdir_p(work)
  File.write(File.join(work, 'HostPageMapping.h'), header_text)
  exe = File.join(work, 'host')
  out, st = Open3.capture2e(ENV.fetch('CXX', 'c++'), '-std=gnu++17', '-Wall', '-Wextra', '-O1', '-I', work,
                            "#{root}/tests/host-page-mapping-host.cpp", '-o', exe)
  return [:build_failed, out] unless st.success?
  out, st = Open3.capture2e({ 'TMPDIR' => work }, 'timeout', '30', exe, rlimit_core: 0)
  return [:skip, out] if st.success? && out.include?('RESULT skip')
  [st.success? && out.include?('RESULT ok') ? :pass : :fail, out]
end

# what each probe puts back, and why the driver has to notice
PROBES = [
  ['a page takes the protection of the last segment on it, not the union', 'prot |= segs[i].prot;', 'prot = segs[i].prot;'],
  ['the reservation is PROT_NONE (pread() fails with EFAULT)', 'PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED', 'PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED'],
  ['the file offset of the read ignores the slice offset of a fat file', '(off_t)(segs[i].fileOffset + done)', '(off_t)(segs[i].fileOffset - 0x1000 + done)'],
  ['a short read (end of file) is taken as complete', 'return dyldHostPageFailUnmap(failure, low, high - low, "pread() hit the end of the file", 0, (int)i, segs[i].address, segs[i].fileSize);', 'done = segs[i].fileSize;'],
  ['a pread() error is not reported', 'return dyldHostPageFailUnmap(failure, low, high - low, "pread()", errno, (int)i, segs[i].address, segs[i].fileSize);', 'break;'],
  ['the gate looks at addresses only (a misaligned file offset goes unnoticed)', '((segs[i].address | segs[i].fileOffset) & pageMask) != 0', '(segs[i].address & pageMask) != 0'],
  ['the gate is always true (aligned images take the new path)', '((segs[i].address | segs[i].fileOffset) & pageMask) != 0', 'true'],
  ['the protections are never applied', 'if ( mprotect((void*)(uintptr_t)runStart, (size_t)(runEnd - runStart), prot) != 0 )', 'if ( false )'],
  ['the first page starts at the first segment, not at its page', 'low &= ~pageMask;', ''],
  ['the measurement starts at the largest offset, not 4096', 'for (uint64_t candidate = 4096;', 'for (uint64_t candidate = 262144;'],
  ['a failure other than EINVAL is read as a refusal', 'if ( errno != EINVAL ) {', 'if ( false ) {'],
  ['an acceptance beyond the end of the file is discarded', 'return candidate;', 'return (lseek(fd, 0, SEEK_END) > (off_t)candidate) ? candidate : 0;'],
  ['a base below the reservation is mapped anyway', 'if ( low < reservedLow ) {', 'if ( false ) {'],
  ['a top beyond the reservation is mapped anyway', 'if ( high > reservedHighRounded ) {', 'if ( false ) {'],
  ['a failure after the mapping exists leaves it mapped', "\tmunmap((void*)(uintptr_t)base, (size_t)length);\n", ''],
  ['the anonymous mapping bypasses the caller\'s mmap', 'void* region = mapFn(', 'void* region = mmap('],
  ['__PAGEZERO is backed too', 'return (s.prot != 0 || s.fileSize != 0) && (s.vmSize != 0 || s.fileSize != 0);', 'return true;'],
  ['the zero fill is skipped (the reservation is not cleared)', 'MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);', 'MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);'],
].freeze

Dir.mktmpdir('host-page-mapping-') do |dir|
  status, out = build_and_run(root, dir, 'base', header)
  puts out.lines.grep(/^(host|CHECK|FAIL|SKIP|RESULT|  )/).join
  if status == :skip
    puts 'SKIP host-page-mapping: this host has 4K pages, the code under test never runs here'
    exit(failed ? 1 : 0)
  end
  if status != :pass
    puts "FAIL: the unmodified header does not pass (#{status})"
    puts out unless out.include?('RESULT')
    exit 1
  end
  puts 'PASS host-page-mapping primitive checks (integration into mapSegments is NOT covered: ppc guest run)'
  unless ARGV.include?('--no-probes')
    PROBES.each_with_index do |(why, from, to), i|
      abort "probe '#{why}' does not apply: the text it replaces is not there exactly once" unless header.scan(from).size == 1
      status, out = build_and_run(root, dir, "probe#{i}", header.sub(from) { to })
      if status == :pass
        puts "FAIL probe survived: #{why}"
        failed = true
      else
        first = out.lines.grep(/^FAIL/).first.to_s.strip
        puts "ok probe caught (#{status}#{first.empty? ? '' : ": #{first}"}): #{why}"
      end
    end
  end
end
exit(failed ? 1 : 0)
