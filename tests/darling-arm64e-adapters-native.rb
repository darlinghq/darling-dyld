# Builds tests/darling-arm64e-adapters-host.cpp against the real dyld3/DarlingArm64eAdapters.cpp for this host and runs
# its checks. The module is copied next to stubs of MachOLoaded.h and mach/machine.h, since its quoted include would
# otherwise find the real MachOLoaded.h; signPointer is extracted from dyld3/MachOLoaded.cpp. Needs an arm64 host with
# PAC (paca in /proc/cpuinfo); anywhere else it prints SKIP. Every row of SPEC, which is written from the public
# prototypes and not from the table, must also be in the `rows` output as SPEC has it.
# usage: ruby tests/darling-arm64e-adapters-native.rb [checkout]
require 'tmpdir'
require 'open3'

Encoding.default_external = Encoding::UTF_8

root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))

cpuinfo = File.exist?('/proc/cpuinfo') ? File.read('/proc/cpuinfo') : ''
unless RUBY_PLATFORM.start_with?('aarch64') && cpuinfo.match?(/^Features\s*:.*\bpaca\b/)
  puts 'SKIP darling-arm64e-adapters-native: needs an arm64 host with PAC'
  exit 0
end

# symbol => auth mask, block arg + 1, struct arg + 1, return fix (0 none, 1 signal, 2 Block_copy), argc, status (0 probed, 1 shape only)
SPEC = {
  '___cxa_atexit' => [0x1, 0, 0, 0, 3, 0],                 # int __cxa_atexit(void (*)(void*), void*, void*)
  '_atexit' => [0x1, 0, 0, 0, 1, 0],                       # int atexit(void (*)(void))
  '_pthread_key_create' => [0x2, 0, 0, 0, 2, 0],           # int pthread_key_create(pthread_key_t*, void (*)(void*))
  '_pthread_create' => [0x4, 0, 0, 0, 4, 0],               # int pthread_create(pthread_t*, const pthread_attr_t*, void* (*)(void*), void*)
  '_pthread_once' => [0x2, 0, 0, 0, 2, 0],                 # int pthread_once(pthread_once_t*, void (*)(void))
  '_qsort' => [0x8, 0, 0, 0, 4, 0],                        # void qsort(void*, size_t, size_t, int (*)(const void*, const void*))
  '__dyld_register_func_for_add_image' => [0x1, 0, 0, 0, 1, 0], # void (void (*)(const struct mach_header*, intptr_t))
  '_dispatch_async' => [0x0, 2, 0, 0, 2, 0],               # void dispatch_async(dispatch_queue_t, dispatch_block_t)
  '_dispatch_once' => [0x0, 2, 0, 0, 2, 0],                # void dispatch_once(dispatch_once_t*, dispatch_block_t)
  '_sigaction' => [0x0, 0, 2, 0, 3, 0],                    # int sigaction(int, const struct sigaction*, struct sigaction*)
  '_signal' => [0x2, 0, 0, 1, 2, 0],                       # void (*signal(int, void (*)(int)))(int)
  '__Block_copy' => [0x0, 0, 0, 2, 1, 0],                  # void* _Block_copy(const void*)
  '__tlv_atexit' => [0x1, 0, 0, 0, 2, 1],                  # void _tlv_atexit(void (*)(void*), void*)
}.freeze

loaded = File.read("#{root}/dyld3/MachOLoaded.cpp")
sign = loaded[/^#if !__has_feature\(ptrauth_calls\)[^\n]*\n__attribute__[^\n]*\n#endif\nuint64_t MachOLoaded::ChainedFixupPointerOnDisk::Arm64e::signPointer\(uint64_t .*?^\}/m] or
  abort 'FAIL: signPointer(uint64_t, ...) not found in dyld3/MachOLoaded.cpp'

MACHO_LOADED = <<~H.freeze
  #pragma once
  #include <assert.h>
  #include <stdint.h>
  namespace dyld3 {
  struct MachOLoaded {
  	union ChainedFixupPointerOnDisk {
  		union Arm64e {
  			static uint64_t signPointer(uint64_t unsignedPtr, void* loc, bool addrDiv, uint16_t diversity, uint8_t key);
  		};
  	};
  };
  }
H

MACHINE = <<~H.freeze
  #pragma once
  typedef int cpu_subtype_t;
  #define CPU_SUBTYPE_MASK 0xff000000
  #define CPU_SUBTYPE_ARM64E 2
H

Dir.mktmpdir('arm64e-adapters-') do |dir|
  Dir.mkdir("#{dir}/mach")
  %w[DarlingArm64eAdapters.cpp DarlingArm64eAdapters.h DarlingArm64eAdapterRows.inc].each do |f|
    File.write("#{dir}/#{f}", File.read("#{root}/dyld3/#{f}"))
  end
  File.write("#{dir}/MachOLoaded.h", MACHO_LOADED)
  File.write("#{dir}/mach/machine.h", MACHINE)
  File.write("#{dir}/sign.cpp", "#include \"MachOLoaded.h\"\n#ifndef __has_feature\n#define __has_feature(x) 0\n#endif\nnamespace dyld3 {\n#{sign}\n}\n")
  exe = "#{dir}/host"
  out, st = Open3.capture2e('timeout', '300', ENV.fetch('CXX', 'c++'), '-std=gnu++17', '-O1', '-I', dir,
                            "#{root}/tests/darling-arm64e-adapters-host.cpp", "#{dir}/DarlingArm64eAdapters.cpp", "#{dir}/sign.cpp",
                            '-o', exe)
  unless st.success?
    puts "FAIL darling-arm64e-adapters-native: the driver does not build\n#{out}"
    exit 1
  end
  rows, = Open3.capture2e('timeout', '60', exe, 'rows')
  table = rows.lines.grep(/^ROW /).to_h { |l| f = l.split; [f[1], f[2..7].map(&:to_i)] }
  wrong = SPEC.reject { |k, v| table[k] == v }
  unless wrong.empty?
    wrong.each { |k, v| puts "FAIL row #{k}: table #{table[k].inspect}, prototype #{v.inspect}" }
    puts 'FAIL darling-arm64e-adapters-native: the table does not match the prototypes'
    exit 1
  end
  out, st = Open3.capture2e('timeout', '120', exe)
  if st.success? && out.lines.last.to_s.start_with?('PASS ')
    puts "PASS darling-arm64e-adapters-native: #{out.lines.last.strip}"
  else
    puts out
    puts "FAIL darling-arm64e-adapters-native (exit #{st.exitstatus.inspect})"
    exit 1
  end
end
