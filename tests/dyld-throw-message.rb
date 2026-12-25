# Extracts the production dyld::throwMessage function from src/dyld2.cpp,
# compiles tests/dyld-throw-message-host.cpp, and runs it.
# usage: ruby tests/dyld-throw-message.rb [checkout]
require 'tmpdir'

Encoding.default_external = Encoding::UTF_8

here = __dir__
arg = ARGV.shift
root = if arg
         abort "not a directory: #{arg}" unless File.directory?(arg)
         File.realpath(arg)
       else
         File.realpath(File.expand_path('..', here))
       end

dyld2 = File.read("#{root}/src/dyld2.cpp")
throw_msg = dyld2[/^void throwMessage\(const char\* message\)\n\{.*?^\}/m] or abort 'throwMessage not found in src/dyld2.cpp'

Dir.mktmpdir('dyld-throw-message-') do |dir|
  File.write(File.join(dir, 'extracted_prod.inc'), throw_msg + "\n")
  exe = File.join(dir, 'host')
  cxx = ENV.fetch('CXX', 'c++')
  cxxflags = ENV.fetch('CXXFLAGS', '-O2').split
  cmd = [cxx, *cxxflags, '-std=c++17', '-Wall', '-Wextra', '-Werror', '-I', dir,
         "#{here}/dyld-throw-message-host.cpp", '-o', exe]
  system(*cmd) or abort "compile failed: #{cmd.join(' ')}"
  system(exe) or abort 'host test failed'
end
