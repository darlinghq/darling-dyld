# Extracts the flat lookup and the list removal of removeImage() from src/dyld2.cpp and
# runs tests/dyld-flat-export-index.cpp against them.
# usage: ruby tests/dyld-flat-lookup-wiring.rb [checkout]
require 'tmpdir'

Encoding.default_external = Encoding::UTF_8

root = File.realpath(ARGV.shift || File.expand_path('..', __dir__))
dyld2 = File.read("#{root}/src/dyld2.cpp")
extract = lambda do |pattern|
  dyld2[pattern] or abort "not found in src/dyld2.cpp: #{pattern.source}"
end
code = [
  extract[/^static bool findExportedSymbol\(.*?^\}/m],
  extract[/^struct FlatImages \{.*?^\};/m],
  extract[/^bool flatFindExportedSymbol\(.*?^\}/m],
  "static void removeImage(ImageLoader* image)\n{",
  extract[%r{// remove from master list\n\s*allImagesLock\(\);.*?allImagesUnlock\(\);}m],
  "}\n",
]

Dir.mktmpdir('dyld-flat-lookup-') do |dir|
  File.write(File.join(dir, 'extracted_prod.inc'), code.join("\n"))
  exe = File.join(dir, 'host')
  cmd = [ENV.fetch('CXX', 'c++'), *ENV.fetch('CXXFLAGS', '-O2').split, '-std=c++17', '-Wall', '-Wextra', '-Werror',
         '-DDYLD_FLAT_LOOKUP_WIRING', '-I', dir, "#{root}/tests/dyld-flat-export-index.cpp", '-o', exe]
  system(*cmd) or abort "compile failed: #{cmd.join(' ')}"
  system(exe) or abort 'host test failed'
end
