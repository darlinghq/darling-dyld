# Extracts the production policy, restriction and pruning functions from src/dyld2.cpp, compiles them with
# tests/restricted-env-host.cpp and runs it.
# usage: ruby tests/restricted-env.rb [checkout]
require 'tmpdir'

Encoding.default_external = Encoding::UTF_8

here = __dir__
root = File.realpath(ARGV.fetch(0, File.expand_path('..', here)))
source = File.read("#{root}/src/dyld2.cpp")

def extract(source, pattern)
  source[pattern] or abort "not found: #{pattern.inspect}"
end

extracted = [
  extract(source, /^\tenum \{\n\t\tAMFI_DYLD_INPUT.*?AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING = [^\n]*\n\t\};\n/m),
  extract(source, /^int amfi_check_dyld_policy_self\(.*?^\}\n/m),
  extract(source, /^static bool darlingHasSetIDBit\(.*?^\}\n/m),
  extract(source, /^static void configureProcessRestrictions\(.*?^\}\n/m),
  # only the refusals at the start of the simulator hand-over
  extract(source, /^static const char\* useSimulatorDyld\(.*?(?=\t\/\/ get file size of dyld_sim)/m) + "\treturn nullptr;\n}\n",
  extract(source, /^static void pruneEnvironmentVariables\(.*?^\}\n/m),
].join("\n")

Dir.mktmpdir('restricted-env-') do |dir|
  File.write(File.join(dir, 'extracted_prod.inc'), extracted)
  exe = File.join(dir, 'host')
  cmd = [ENV.fetch('CXX', 'c++'), '-std=c++17', '-O1', '-I', dir, "#{here}/restricted-env-host.cpp", '-o', exe]
  system(*cmd) or abort "compile failed: #{cmd.join(' ')}"
  system(exe) or abort 'host test failed'
end
