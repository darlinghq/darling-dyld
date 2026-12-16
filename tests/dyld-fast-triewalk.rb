# Extracts the production trieWalk, read_uleb128, and re-export cache routines
# from the checkout, compiles tests/dyld-fast-triewalk-host.cpp, and runs it.
# usage: ruby tests/dyld-fast-triewalk.rb [checkout] [dylib...]
require 'tmpdir'
require 'fileutils'

# the sources hold UTF-8 text; do not depend on the caller locale (a POSIX locale reads them as US-ASCII)
Encoding.default_external = Encoding::UTF_8

here = __dir__
root = File.realpath(ARGV[0] && File.directory?(ARGV[0]) ? ARGV.shift : File.expand_path('..', here))

def extract_fn(source, pattern, name)
  source[/^#{pattern}\b.*?^\}/m] or abort "#{name} not found"
end

loader = File.read("#{root}/src/ImageLoader.cpp")
macho = File.read("#{root}/src/ImageLoaderMachO.cpp")
comp = File.read("#{root}/src/ImageLoaderMachOCompressed.cpp")
mfile = File.read("#{root}/dyld3/MachOFile.cpp")
mloaded = File.read("#{root}/dyld3/MachOLoaded.cpp")

foreach_reexport = extract_fn(loader, 'void ImageLoader::forEachReExportDependent', 'forEachReExportDependent')
  .sub('void (^callback)(const ImageLoader*, bool& stop)', 'const std::function<void(const ImageLoader*, bool&)>& callback')

extracted = [
  File.read("#{root}/src/TrieWalkInline.h"),
  extract_fn(mfile, 'uint64_t MachOFile::read_uleb128', 'MachOFile::read_uleb128'),
  extract_fn(mloaded, '__attribute__\(\(noinline, cold\)\) static void reportTrieUleb128Error', 'reportTrieUleb128Error'),
  extract_fn(mloaded, 'const uint8_t\* MachOLoaded::trieWalk', 'MachOLoaded::trieWalk'),
  extract_fn(loader, '__attribute__\(\(noinline, cold\)\) static void throwMalformedUleb128', 'throwMalformedUleb128'),
  extract_fn(loader, 'const uint8_t\* ImageLoader::trieWalk', 'ImageLoader::trieWalk'),
  extract_fn(loader, 'uintptr_t ImageLoader::read_uleb128', 'ImageLoader::read_uleb128'),
  foreach_reexport,
  extract_fn(macho, 'const ImageLoader::Symbol\* ImageLoaderMachO::findExportedSymbol', 'ImageLoaderMachO::findExportedSymbol'),
  extract_fn(comp, 'void ImageLoaderMachOCompressed::setLibImage', 'ImageLoaderMachOCompressed::setLibImage'),
  extract_fn(comp, 'bool ImageLoaderMachOCompressed::getCachedReExports', 'ImageLoaderMachOCompressed::getCachedReExports'),
].join("\n\n")

Dir.mktmpdir('dyld-fast-triewalk-') do |dir|
  File.write(File.join(dir, 'extracted_prod.inc'), extracted)
  exe = File.join(dir, 'host')
  cxx = ENV.fetch('CXX', 'c++')
  cxxflags = ENV.fetch('CXXFLAGS', '-O2').split
  cmd = [cxx, *cxxflags, '-std=c++17', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function', '-Wno-unused-parameter',
         '-I', dir, "#{here}/dyld-fast-triewalk-host.cpp", '-o', exe]
  system(*cmd) or abort "compile failed: #{cmd.join(' ')}"
  system(exe, *ARGV) or abort 'host test failed'
end
