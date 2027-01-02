# With code signing off, ImageLoader does not register an image's signature with darlingserver. Runs
# tests/skip-off-signature-host.cpp against the production code, checks that the configuration is read before the
# first image is loaded and that loadCodeSignature changes only for Darling, and requires every mutant of that code to fail.
# usage: ruby tests/skip-off-signature.rb [checkout]
require 'tmpdir'

Encoding.default_external = Encoding::UTF_8

ROOT = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
DYLD2 = File.read("#{ROOT}/src/dyld2.cpp").delete("\r")
LOADER = File.read("#{ROOT}/src/ImageLoaderMachO.cpp").delete("\r")

def cut(text, pattern, what)
  text[pattern] or abort "#{what} not found"
end

SOURCES = {
  'signing_state.inc' => cut(DYLD2, /^static struct \{\n(?:(?!^\}).)*?^\} sDarlingCodeSigning;\n/m, 'sDarlingCodeSigning'),
  'policy_self.inc' => cut(DYLD2, /^int amfi_check_dyld_policy_self\(uint64_t.*?^\}\n\nnamespace dyld \{\n.*?^\}\n/m, 'amfi_check_dyld_policy_self'),
  'load_code_signature.inc' => cut(LOADER, /^void ImageLoaderMachO::loadCodeSignature\(.*?^\}\n/m, 'loadCodeSignature')
}.freeze

# builds and runs the host test; returns [passed, output]
def run(sources)
  Dir.mktmpdir('skip-off-signature-') do |dir|
    sources.each { |name, text| File.write(File.join(dir, name), text) }
    exe = File.join(dir, 'host')
    cmd = [ENV.fetch('CXX', 'c++'), '-std=c++17', '-Wall', '-Wno-unused-function', '-Wno-unused-parameter', '-Werror',
           '-I', dir, "#{__dir__}/skip-off-signature-host.cpp", '-o', exe]
    system(*cmd) or abort "compile failed: #{cmd.join(' ')}"
    output = IO.popen([exe], &:read)
    [$?.success?, output]
  end
end

# the configuration must be read before _main loads anything
def read_before_images?(dyld2)
  main = dyld2[/^_main\(const macho_header\* mainExecutableMH.*?^\}\n/m] or return false
  restrictions = dyld2[/^static void configureProcessRestrictions\(.*?^\}\n/m] or return false
  read = main.index(/^\s*configureProcessRestrictions\(/)
  loads = [/\binstantiateFromLoadedImage\(/, /\bloadInsertedDylib\(/, /\blink\(sMainExecutable\b/].map { |call| main.index(call) }
  !read.nil? && loads.all? { |at| !at.nil? && read < at } && restrictions.include?('amfi_check_dyld_policy_self(')
end

# builds of dyld without DARLING must keep registering every signature
def only_for_darling?(loader)
  loader.match?(/^#ifdef DARLING\n(?:(?!^#).)*\|\| dyld::darlingSkipsCodeSignatures\(\)\n#endif/m)
end

failures = 0
check = lambda do |description, ok, detail = nil|
  failures += 1 unless ok
  puts "#{ok ? 'PASS' : 'FAIL'} #{description}#{!ok && detail ? "\n#{detail}" : ''}"
end

passed, output = run(SOURCES)
check.call('the production code registers signatures exactly when it should', passed, output)
check.call('the configuration is read before the first image is loaded', read_before_images?(DYLD2))
check.call('the skip is compiled only for Darling', only_for_darling?(SOURCES['load_code_signature.inc']))

MUTANTS = [
  ['never skips', 'load_code_signature.inc', '|| dyld::darlingSkipsCodeSignatures()', ''],
  ['skips under warn', 'policy_self.inc', '(config.code_signing_policy == dserver_code_signing_policy_off)',
   '(config.code_signing_policy != dserver_code_signing_policy_enforce)'],
  ['ignores the configured policy', 'policy_self.inc', '(config.code_signing_policy == dserver_code_signing_policy_off) && ', ''],
  ['ignores sealing', 'policy_self.inc', ' && !config.seal_images;', ';'],
  ['ignores the process policy', 'policy_self.inc', ' && (cs_own_policy() == dserver_code_signing_policy_off)', ''],
  ['trusts a failed read', 'policy_self.inc', "if ( __darling_get_system_config(&config) != 0 )\n\t\treturn 0;",
   "if ( __darling_get_system_config(&config) != 0 )\n\t\tconfig = {};"],
  ['skips before the read', 'signing_state.inc', 'bool signingOff;', 'bool signingOff = true;']
].freeze

MUTANTS.each do |name, file, from, to|
  abort "mutant '#{name}' does not apply" unless SOURCES[file].include?(from)
  mutant = SOURCES.merge(file => SOURCES[file].sub(from, to))
  check.call("mutant fails: #{name}", !run(mutant).first)
end

call = DYLD2[/^[ \t]*configureProcessRestrictions\(mainExecutableMH,.*\n/] or abort 'call of configureProcessRestrictions not found'
late = DYLD2.sub(call, '').sub(/^.*sMainExecutable = instantiateFromLoadedImage\(.*\n/) { |load| load + call }
abort "mutant 'read too late' does not apply" unless late.index(call) > late.index('sMainExecutable = instantiateFromLoadedImage(')
check.call('mutant fails: the configuration is read after the main executable', !read_before_images?(late))

unguarded = SOURCES['load_code_signature.inc'].sub(/^#ifdef DARLING(?=\n(?:(?!^#).)*darlingSkipsCodeSignatures)/m, '#if 1')
abort "mutant 'not only for Darling' does not apply" if unguarded == SOURCES['load_code_signature.inc']
check.call('mutant fails: the skip is compiled everywhere', !only_for_darling?(unguarded))

exit(failures.zero? ? 0 : 1)
