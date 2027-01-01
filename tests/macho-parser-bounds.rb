# The bounds checks of dyld's Mach-O parsers that a malformed image can reach: ImageLoader::trieWalk (export tries) and the
# import table checks of MachOAnalyzer::forEachChainedFixupTarget. The functions are extracted from the sources and run
# natively over malformed inputs placed against a PROT_NONE page, so a read past the data is a crash. Not the loader: the
# bind opcode scanners of src/ImageLoaderMachO*.cpp are not extracted and are covered by review only. Each probe edits the
# extracted copy back to the unchecked form and must make the driver fail.
# usage: ruby tests/macho-parser-bounds.rb [checkout] [--no-probes]
# MACHO_BOUNDS_CXXFLAGS=-m32 runs the same checks with 32-bit pointers.
require 'tmpdir'
require 'open3'
require 'fileutils'

# the sources hold UTF-8 text; do not depend on the caller locale (a POSIX locale reads them as US-ASCII)
Encoding.default_external = Encoding::UTF_8

root = File.realpath(ARGV.reject { |a| a.start_with?('--') }.fetch(0, File.expand_path('..', __dir__)))

def extract(source, pattern, name)
  source[/^#{pattern}\(.*?^\}/m] or abort "#{name} not found"
end

loader = File.read("#{root}/src/ImageLoader.cpp")
analyzer = File.read("#{root}/dyld3/MachOAnalyzer.cpp")
extracted = [
  File.read("#{root}/src/TrieWalkInline.h"),
  extract(loader, '__attribute__\(\(noinline, cold\)\) static void throwMalformedUleb128', 'throwMalformedUleb128'),
  extract(loader, 'uintptr_t ImageLoader::read_uleb128', 'read_uleb128'),
  extract(loader, 'const uint8_t\* ImageLoader::trieWalk', 'trieWalk'),
  extract(analyzer, 'static bool chainedImportNameInPool', 'chainedImportNameInPool'),
  extract(analyzer, 'static bool chainedImportsFit', 'chainedImportsFit'),
].join("\n\n")

# What each probe puts back, and why the checks have to notice.
PROBES = [
  ['a node whose terminal size wraps the pointer', 'if ( terminalSize >= (uint64_t)(end - p) ) {', 'if ( p + (size_t)terminalSize > end ) {'],
  ['an edge string is scanned past the trie', "while ( (p < end) && (*p != '\\0') ) {", "while ( *p != '\\0' ) {"],
  ['an edge that runs to the end of the trie is accepted', "if ( p >= end ) {\n\t\t\t\t\tdyld::log", "if ( false ) {\n\t\t\t\t\tdyld::log"],
  ['the uleb128 after a wrong edge is scanned past the trie', 'while ( (p < end) && ((*p & 0x80u) != 0) )', 'while ( (*p & 0x80u) != 0 )'],
  ['a child offset is compared as a pointer', '(nodeOffset >= (uint64_t)(end - start))', '(&start[(size_t)nodeOffset] > end)'],
  ['a child offset of zero is followed', '(nodeOffset == 0) || ', ''],
  ['a trie whose nodes form a cycle is walked forever', 'if ( nodesLeft-- == 0 ) {', 'if ( false ) {'],
  ['a child offset equal to the trie size is accepted', '(nodeOffset >= (uint64_t)(end - start))', '(nodeOffset > (uint64_t)(end - start))'],
  ['a node at the end of the trie is accepted', 'terminalSize >= (uint64_t)(end - p)', 'terminalSize > (uint64_t)(end - p)'],
  ['an import name is scanned past the pool', 'i < poolSize; ++i', 'i < poolSize + 1; ++i'],
  ['an import name offset past the pool is accepted', 'return false;', 'return true;'],
  ['the import count is not checked against the data', 'return (uint64_t)header->imports_offset + entrySize * header->imports_count <= dataSize;', 'return header->imports_offset <= dataSize;'],
  ['the import table size wraps 32 bits', '(uint64_t)header->imports_offset + entrySize * header->imports_count <= dataSize', '(uint32_t)(header->imports_offset + entrySize * header->imports_count) <= dataSize'],
].freeze

def build_and_run(root, dir, name, text)
  work = File.join(dir, name)
  FileUtils.mkdir_p(work)
  File.write(File.join(work, 'extracted.inc'), text)
  exe = File.join(work, 'host')
  out, st = Open3.capture2e(ENV.fetch('CXX', 'c++'), *ENV.fetch('MACHO_BOUNDS_CXXFLAGS', '').split, '-std=gnu++17', '-Wall', '-Wno-unused-function', '-O1', '-I', work,
                            "#{root}/tests/macho-parser-bounds-host.cpp", '-o', exe)
  return [:build_failed, out] unless st.success?
  out, st = Open3.capture2e('timeout', '60', exe, rlimit_core: 0)
  [st.success? && out.include?('RESULT ok') ? :pass : :fail, out]
end

failed = false
Dir.mktmpdir('macho-bounds-') do |dir|
  status, out = build_and_run(root, dir, 'base', extracted)
  puts out.lines.grep(/^(CHECK|FAIL|RESULT|  )/).join
  if status != :pass
    puts "FAIL: the unmodified sources do not pass (#{status})"
    puts out unless out.include?('RESULT')
    exit 1
  end
  puts 'PASS macho-parser-bounds checks'
  unless ARGV.include?('--no-probes')
    PROBES.each_with_index do |(why, from, to), i|
      abort "probe '#{why}' does not apply: the text it replaces is not there exactly once" unless extracted.scan(from).size == 1
      status, = build_and_run(root, dir, "probe#{i}", extracted.sub(from) { to })
      if status == :pass
        puts "FAIL probe survived: #{why}"
        failed = true
      else
        puts "ok probe caught (#{status}): #{why}"
      end
    end
  end
end
exit(failed ? 1 : 0)
