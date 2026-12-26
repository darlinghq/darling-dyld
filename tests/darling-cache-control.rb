# DARLING_DYLD_SHARED_CACHE, DARLING_DYLD_FROM_DARLING and DARLING_DYLD_FROM_CACHE: the mode parser, the list parser, the
# matcher and the precedence rules of dyld3/DarlingCacheControl.cpp, compiled natively as they are (no stubs, no dyld).
# The hooks in src/dyld2.cpp are proven by tests/darling-cache-control-wiring.rb and the guest test (tests/README-cache-control.md).
# Each probe edits a scratch copy of the source and must make the checks fail.
# usage: ruby tests/darling-cache-control.rb [checkout] [--no-probes]
require 'tmpdir'
require 'open3'
require 'fileutils'

root = File.realpath(ARGV.reject { |a| a.start_with?('--') }.fetch(0, File.expand_path('..', __dir__)))
SOURCE = 'dyld3/DarlingCacheControl.cpp'.freeze

PROBES = [
  ['"yes" is not an on spelling', '"on", "1", "yes", "true"', '"on", "1", "true"'],
  ['the mode is case sensitive', 'if ( lowered(*value) != *lowerCaseWord )', 'if ( *value != *lowerCaseWord )'],
  ['a prefix of a spelling is accepted', 'return (*value == \'\0\') && (*lowerCaseWord == \'\0\');', 'return *lowerCaseWord == \'\0\';'],
  ['an empty mode is refused', "\tif ( value[0] == '\\0' ) {\n\t\t*mode = CacheMode::Auto;", "\tif ( false ) {\n\t\t*mode = CacheMode::Auto;"],
  ['an unknown mode is accepted as auto', 'return "expected auto, on, off, 1, 0, yes, no, true or false";', "*mode = CacheMode::Auto;\n\treturn nullptr;"],
  ['a prefix entry has no slash boundary', 'return strncmp(path, entry, length) == 0;', 'return strncmp(path, entry, length - 1) == 0;'],
  ['an exact entry matches as a prefix', "\treturn strcmp(path, entry) == 0;\n}", "\treturn strncmp(path, entry, strlen(entry)) == 0;\n}"],
  ['a glob does not backtrack', 'else if ( starPattern != nullptr ) {', 'else if ( false ) {'],
  ['a glob ignores trailing stars', "\twhile ( *pattern == '*' )\n\t\t++pattern;\n", ''],
  ['a star does not cross a slash', 'else if ( starPattern != nullptr ) {', 'else if ( (starPattern != nullptr) && (*starText != \'/\') ) {'],
  ['a relative entry is accepted', "if ( entry[0] != '/' )", 'if ( false )'],
  ['an entry may be one byte too long', 'length > kMaxImageSelectorLength', 'length > kMaxImageSelectorLength + 1'],
  ['an entry has to be shorter than the cap', 'length > kMaxImageSelectorLength', 'length >= kMaxImageSelectorLength'],
  ['the count cap is one low', 'count == kMaxImageSelectors', 'count == kMaxImageSelectors - 1'],
  ['no cap on the whole value', 'valueLength > kMaxImageSelectorList', 'false'],
  ['a DEL is accepted in an entry', ' || (*c == 0x7f)', ''],
  ['a tab is accepted in an entry', '((unsigned char)*c < 0x20)', '((unsigned char)*c < 0x01)'],
  ['a refused list is half stored', "free(text);\n\t\tfree(entries);\n\t\treturn error;", "out->count = count;\n\t\tfree(text);\n\t\tfree(entries);\n\t\treturn error;"],
  ['a null path is not handled', "\tif ( canonicalPath == nullptr )\n\t\treturn false;\n", ''],
  ['the matching entry is not reported', "\t\t\tif ( matched != nullptr )\n\t\t\t\t*matched = list.entries[i];\n", ''],
  ['FROM_CACHE is looked at before FROM_DARLING',
   "\tif ( imageSelectorsMatch(control.fromDarling, canonicalPath, matched) )\n\t\treturn ImageOverride::FromDarling;\n\tif ( imageSelectorsMatch(control.fromCache, canonicalPath, matched) )\n\t\treturn ImageOverride::FromCache;",
   "\tif ( imageSelectorsMatch(control.fromCache, canonicalPath, matched) )\n\t\treturn ImageOverride::FromCache;\n\tif ( imageSelectorsMatch(control.fromDarling, canonicalPath, matched) )\n\t\treturn ImageOverride::FromDarling;"],
  ['a missing Darling file falls back to the disk', 'return existsOnDisk ? ImageSource::Disk : ImageSource::DarlingFileMissing;', 'return ImageSource::Disk;'],
  ['a missing Darling file falls back to the cache', 'return existsOnDisk ? ImageSource::Disk : ImageSource::DarlingFileMissing;', 'return existsOnDisk ? ImageSource::Disk : ImageSource::Cache;'],
  ['FROM_DARLING loads from the disk without the file check', 'return existsOnDisk ? ImageSource::Disk : ImageSource::DarlingFileMissing;', 'return ImageSource::DarlingFileMissing;'],
  ['FROM_CACHE yields to a file on the disk', "case ImageOverride::FromCache:\n\t\t\treturn ImageSource::Cache;", "case ImageOverride::FromCache:\n\t\t\treturn existsOnDisk ? ImageSource::Disk : ImageSource::Cache;"],
  ['the policy is ignored without an override', 'return policyServesFromCache ? ImageSource::Cache : ImageSource::Disk;', 'return ImageSource::Disk;'],
  ['the policy is always the cache without an override', 'return policyServesFromCache ? ImageSource::Cache : ImageSource::Disk;', 'return ImageSource::Cache;'],
  ['the reason is not reported', "\tif ( why != nullptr )\n\t\t*why = which;\n", ''],
  ['FROM_DARLING keeps the policy pin', "case ImageOverride::FromDarling:\n\t\t\treturn false;", "case ImageOverride::FromDarling:\n\t\t\treturn policyPins;"],
  ['FROM_CACHE does not pin', "case ImageOverride::FromCache:\n\t\t\treturn true;", "case ImageOverride::FromCache:\n\t\t\treturn policyPins;"],
  ['no override leaves the image unpinned', "\t}\n\treturn policyPins;", "\t}\n\treturn false;"],
].freeze

def build_and_run(root, dir, name, source_text)
  work = File.join(dir, name)
  FileUtils.mkdir_p(work)
  File.write(File.join(work, 'DarlingCacheControl.cpp'), source_text)
  exe = File.join(work, 'host')
  out, st = Open3.capture2e('clang++', '-std=gnu++17', '-Wall', '-Wno-unused-function', '-fsanitize=address,undefined',
                            '-I', "#{root}/dyld3", "#{root}/tests/darling-cache-control-host.cpp",
                            File.join(work, 'DarlingCacheControl.cpp'), '-o', exe)
  return [:build_failed, out] unless st.success?
  out, st = Open3.capture2e({ 'ASAN_OPTIONS' => 'detect_leaks=0' }, 'timeout', '120', exe, chdir: work)
  [st.success? && out.include?('RESULT ok') ? :pass : :fail, out]
end

original = File.read("#{root}/#{SOURCE}")
failed = false
Dir.mktmpdir('cache-control-') do |dir|
  status, out = build_and_run(root, dir, 'base', original)
  puts out.lines.grep(/^(FAIL|RESULT)/).join
  if status != :pass
    puts "FAIL: the unmodified source does not pass (#{status})"
    puts out unless out.include?('RESULT')
    exit 1
  end
  puts 'PASS darling-cache-control checks'
  unless ARGV.include?('--no-probes')
    PROBES.each_with_index do |(why, from, to), i|
      abort "probe '#{why}' does not apply: the text it replaces is gone" unless original.include?(from)
      status, = build_and_run(root, dir, "probe#{i}", original.gsub(from) { to })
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
