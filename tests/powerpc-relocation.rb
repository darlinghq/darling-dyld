# Compiles tests/powerpc-relocation-host.cpp with src/PowerPCRelocation.h and runs it.
# usage: ruby tests/powerpc-relocation.rb [checkout]
require 'tmpdir'

root = File.realpath(ARGV.shift || File.expand_path('..', __dir__))
Dir.mktmpdir('powerpc-relocation-') do |dir|
  exe = File.join(dir, 'host')
  cmd = [ENV.fetch('CXX', 'c++'), '-O2', '-std=c++17', '-Wall', '-Wextra', '-Werror', '-I', "#{root}/src",
         "#{__dir__}/powerpc-relocation-host.cpp", '-o', exe]
  system(*cmd) or abort "compile failed: #{cmd.join(' ')}"
  system(exe) or abort 'host test failed'
end
