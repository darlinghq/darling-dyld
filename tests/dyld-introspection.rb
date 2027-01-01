# The dyld introspection SPI (dyld_process_*, dyld_image_*, dyld_shared_cache_*) that CoreSymbolication, SymbolicationDT and ktrace
# import from libdyld. This test cuts the typedefs and prototypes out of include/mach-o/dyld_introspection.h and the definitions out
# of src/dyldAPIsInLibSystem.cpp (between the "dyld introspection" begin and end markers), then
#   - builds the UNMODIFIED text as an arm64 Mach-O object (blocks are accepted by -c without a runtime) and checks that exactly the
#     18 functions are exported with C names;
#   - builds the same text natively on the host and runs a driver over synthetic 64-bit Mach-O images held in memory. The host has no
#     BlocksRuntime, so for the native build only, every block parameter `void (^name)(args)` is rewritten to
#     `std::function<void(args)> name` (see BLOCK_PARAM); the code of the definitions is otherwise untouched;
#   - applies mutants of the definitions that must each make the driver fail.
# The Mach-O types the definitions use are declared by hand in the prelude (layouts per <mach-o/loader.h>); the shared cache structs
# come from dyld3/shared-cache/dyld_cache_format.h of this checkout. The four image-list functions and the two shared cache functions
# of libdyld are faked by the driver (tests/dyld-introspection-host.cpp), which builds a synthetic cache in memory.
# usage: ruby tests/dyld-introspection.rb [checkout]
require 'tmpdir'
require 'open3'
require 'fileutils'

ROOT = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
$failures = 0
def check(desc, ok, detail = nil)
  if ok
    puts "PASS #{desc}"
  else
    $failures += 1
    puts "FAIL #{desc}#{detail ? ": #{detail}" : ''}"
  end
end

WRAPPERS = File.read("#{ROOT}/src/dyldAPIsInLibSystem.cpp")
HEADER = File.read("#{ROOT}/include/mach-o/dyld_introspection.h")

FUNCTIONS = %w[
  dyld_process_create_for_current_task dyld_process_create_for_task dyld_process_dispose
  dyld_process_snapshot_create_for_process dyld_process_snapshot_dispose dyld_process_snapshot_for_each_image
  dyld_process_snapshot_get_shared_cache dyld_image_copy_uuid dyld_image_get_installname dyld_image_get_file_path
  dyld_image_for_each_segment_info dyld_image_content_for_segment dyld_for_each_installed_shared_cache
  dyld_shared_cache_for_each_file dyld_shared_cache_for_each_image dyld_shared_cache_get_base_address dyld_shared_cache_get_mapped_size
  dyld_shared_cache_is_mapped_private dyld_shared_cache_copy_uuid
].freeze

# the typedefs and prototypes, as one block, cut out of the header
header_from = HEADER.index('typedef struct dyld_process_s*') or abort 'first typedef not found in dyld_introspection.h'
header_to = HEADER.index("#if __cplusplus\n}", header_from) or abort 'end of the prototypes not found in dyld_introspection.h'
HEADER_BLOCK = HEADER[header_from...header_to]
FUNCTIONS.each { |f| check "dyld_introspection.h declares #{f} once", HEADER_BLOCK.scan(/\b#{f}\(/).size == 1 }

# the definitions, cut out between the markers
def_from = WRAPPERS.index('// ---- dyld introspection (dyld_introspection.h), begin ----') or abort 'begin marker not found'
def_to = WRAPPERS.index('// ---- dyld introspection, end ----', def_from) or abort 'end marker not found'
DEFINITIONS = WRAPPERS[def_from...def_to]
FUNCTIONS.each { |f| check "libdyld defines #{f} once", DEFINITIONS.scan(/^[^\n]*\b#{f}\([^\n]*\n\{/).size == 1 }

# Mach-O types and constants, spelled out from <mach-o/loader.h>, <mach/kern_return.h> and <uuid/uuid.h>
MACHO_TYPES = <<~'CPP'
  typedef int kern_return_t;
  typedef unsigned int mach_port_t;
  typedef unsigned char uuid_t[16];
  #define KERN_SUCCESS 0
  #define KERN_INVALID_ARGUMENT 4
  #define KERN_RESOURCE_SHORTAGE 6
  #define KERN_FAILURE 5
  #define VM_PROT_READ 1
  #define STDERR_FILENO 2
  typedef int boolean_t;
  #define MH_MAGIC 0xfeedface
  #define MH_MAGIC_64 0xfeedfacf
  #define LC_ID_DYLIB 0xd
  #define LC_UUID 0x1b
  #define LC_SEGMENT_64 0x19
  struct mach_header { uint32_t magic; int cputype; int cpusubtype; uint32_t filetype; uint32_t ncmds; uint32_t sizeofcmds; uint32_t flags; };
  struct mach_header_64 { uint32_t magic; int cputype; int cpusubtype; uint32_t filetype; uint32_t ncmds; uint32_t sizeofcmds; uint32_t flags; uint32_t reserved; };
  struct load_command { uint32_t cmd; uint32_t cmdsize; };
  union lc_str { uint32_t offset; };
  struct dylib { union lc_str name; uint32_t timestamp; uint32_t current_version; uint32_t compatibility_version; };
  struct dylib_command { uint32_t cmd; uint32_t cmdsize; struct dylib dylib; };
  struct uuid_command { uint32_t cmd; uint32_t cmdsize; uint8_t uuid[16]; };
  struct segment_command_64 { uint32_t cmd; uint32_t cmdsize; char segname[16]; uint64_t vmaddr; uint64_t vmsize; uint64_t fileoff; uint64_t filesize; int maxprot; int initprot; uint32_t nsects; uint32_t flags; };
  extern "C" {
    mach_port_t mach_task_self(void);
    boolean_t mach_task_is_self(mach_port_t task);
    uint32_t _dyld_image_count(void);
    const struct mach_header* _dyld_get_image_header(uint32_t index);
    const char* _dyld_get_image_name(uint32_t index);
    intptr_t _dyld_get_image_vmaddr_slide(uint32_t index);
    const void* _dyld_get_shared_cache_range(size_t* length);
    bool _dyld_get_shared_cache_uuid(uuid_t uuid);
    int _simple_dprintf(int fd, const char* format, ...);
  }
CPP

# the Mach-O object has no libc headers: the few libc names the definitions use are declared by hand
PRELUDE_BARE = <<~'CPP'
  #include <stddef.h>
  typedef __SIZE_TYPE__ size_t;
  typedef __UINTPTR_TYPE__ uintptr_t;
  typedef __INTPTR_TYPE__ intptr_t;
  typedef __UINT64_TYPE__ uint64_t;
  typedef __UINT32_TYPE__ uint32_t;
  typedef __UINT8_TYPE__ uint8_t;
  typedef __UINT16_TYPE__ uint16_t;
  extern "C" {
    void* malloc(size_t);
    void free(void*);
    void* memcpy(void*, const void*, size_t);
    void* memset(void*, int, size_t);
    int strncmp(const char*, const char*, size_t);
    size_t strnlen(const char*, size_t);
  }
CPP
# bare Mach-O object: Darwin's pthread_once_t, spelled out
PRELUDE_BARE << <<~'CPP'
  struct pthread_once_t { long __sig; char __opaque[8]; };
  #define PTHREAD_ONCE_INIT { 0x30B1BCBA, { 0 } }
  extern "C" int pthread_once(pthread_once_t*, void (*)(void));
CPP
PRELUDE_NATIVE = "#include <pthread.h>\n#include <functional>\n#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"

# The host has no BlocksRuntime: for the native build only, `void (^name)(args)` becomes `std::function<void(args)> name`.
# The arguments of every block in these files hold no parentheses, so [^()]* spans them (newlines included).
BLOCK_PARAM = /void \(\^(\w+)\)\(([^()]*)\)/
def no_blocks(text)
  text.gsub(BLOCK_PARAM) { "std::function<void(#{$2})> #{$1}" }
end

# What the definitions use of DyldSharedCache (dyld3/shared-cache/DyldSharedCache.cpp, linked into libdyld, not cut out here). It is
# declared here and, for the native build only, stands in in the driver with the legacy table semantics of the real forEachImage.
DYLD_SHARED_CACHE_DECL = <<~'CPP'
  class DyldSharedCache {
  public:
    dyld_cache_header header;
    void forEachImage(void (^handler)(const mach_header* mh, const char* installName)) const;
    uint64_t unslidLoadAddress() const;
  };
CPP

def no_blocks_if(native, text) = native ? no_blocks(text) : text

# native: the header and the definitions with std::function; macho: both unmodified, for -fblocks
def source(kind, definitions, driver = '', c_linkage: true)
  header = HEADER_BLOCK
  if kind == :native
    header = no_blocks(header)
    # a block literal becomes a lambda, and __block (a plain capture by reference) is dropped
    definitions = no_blocks(definitions).gsub(/\^\(([^()]*)\)\s*\{/) { "[&](#{$1}) {" }.gsub('__block ', '')
  end
  prelude = (kind == :native ? PRELUDE_NATIVE : PRELUDE_BARE) + MACHO_TYPES + "#include <dyld_cache_format.h>\n"
  prelude += no_blocks_if(kind == :native, DYLD_SHARED_CACHE_DECL)
  wrapped = c_linkage ? "extern \"C\" {\n#{header}}\n" : header
  "#{prelude}\n#{wrapped}\n#{definitions}\n#{driver}"
end

# dyld_cache_format.h includes <uuid/uuid.h>, which the prelude's own uuid_t replaces: an empty stand-in keeps the host's out
STUBS = Dir.mktmpdir('dyld-introspection-stubs-')
Dir.mkdir("#{STUBS}/uuid")
File.write("#{STUBS}/uuid/uuid.h", "")
at_exit { FileUtils.remove_entry(STUBS) }
# the Mach-O object has no libc headers either: an empty stdint.h too (the prelude spells out the types)
Dir.mkdir("#{STUBS}/bare")
File.write("#{STUBS}/bare/stdint.h", "")
INCLUDES = ['-I', STUBS, '-I', "#{ROOT}/dyld3/shared-cache"].freeze
INCLUDES_MACHO = ['-I', "#{STUBS}/bare", *INCLUDES].freeze

DRIVER = File.read("#{ROOT}/tests/dyld-introspection-host.cpp")

def build_run(dir, definitions)
  File.write("#{dir}/run.cpp", source(:native, definitions, DRIVER))
  out, status = Open3.capture2e('clang++', '-std=c++17', '-O2', *INCLUDES, '-Wall', '-Wno-unused-function', '-fsanitize=address,undefined', '-fno-sanitize-recover=undefined', "#{dir}/run.cpp", '-o', "#{dir}/run")
  return [false, "build failed:\n#{out}"] unless status.success?
  out, status = Open3.capture2e("#{dir}/run")
  [status.success? && out.include?("ok\n"), out]
end

# the symbols an arm64 Mach-O object exports: global, in __TEXT,__text, not weak and not hidden
def exported(dir, definitions, c_linkage: true)
  File.write("#{dir}/sym.cpp", source(:macho, definitions, c_linkage: c_linkage))
  out, status = Open3.capture2e('clang++', '-std=c++17', '-O2', '-fblocks', '-target', 'aarch64-apple-darwin20', *INCLUDES_MACHO, '-c', "#{dir}/sym.cpp", '-o', "#{dir}/sym.o")
  return [nil, "build failed:\n#{out}"] unless status.success?
  out, status = Open3.capture2e('llvm-nm', '-m', "#{dir}/sym.o")
  return [nil, "llvm-nm failed:\n#{out}"] unless status.success?
  [out.lines.filter_map { |l| l[/\(__TEXT,__text\) external (\S+)$/, 1] }, out]
end

Dir.mktmpdir('dyld-introspection-') do |dir|
  ok, out = build_run(dir, DEFINITIONS)
  puts out.lines.grep(/^(PASS|FAIL)/)
  $failures += out.lines.grep(/^FAIL/).size
  check 'the definitions pass the driver (synthetic images and shared cache, foreign tasks refused)', ok, out
  syms, out = exported(dir, DEFINITIONS)
  check 'the unmodified definitions build as an arm64 Mach-O object with -fblocks', !syms.nil?, out
  want = FUNCTIONS.map { |n| "_#{n}" }
  check "exactly the #{want.size} functions are exported with C names", syms && syms.sort == want.sort,
        "missing #{(want - (syms || [])).inspect}, extra #{((syms || []) - want).inspect}"
  syms, = exported(dir, DEFINITIONS, c_linkage: false)
  check 'probe killed: without the header\'s C linkage the names are mangled', syms.nil? || (want - syms).any?

  # probes: each mutant of the definitions must make the driver fail; the first failing check is shown
  mutants = {
    'perm is maxprot, not initprot' => ['seg->vmsize, seg->initprot)', 'seg->vmsize, seg->maxprot)'],
    'segment info does not add the slide' => ['block(name, seg->vmaddr + image->slide,', 'block(name, seg->vmaddr,'],
    'segment name is not NUL-terminated' => ['block(name, seg->vmaddr', 'block(seg->segname, seg->vmaddr'],
    'uuid copies 8 bytes' => ['((const uuid_command*)cmd)->uuid, sizeof(uuid_t));', '((const uuid_command*)cmd)->uuid, 8);'],
    'install name returns the load command itself' => ['name = (const char*)cmd + ((const dylib_command*)cmd)->dylib.name.offset;', 'name = (const char*)cmd;'],
    'content_for_segment ignores readability (hands out __PAGEZERO)' => ['if ( !(seg->initprot & VM_PROT_READ) )', 'if ( false )'],
    'content_for_segment refuses a zero-fill segment by its file size' => ['if ( !(seg->initprot & VM_PROT_READ) )', 'if ( seg->filesize == 0 )'],
    'content_for_segment passes the file size as the size' => ['contentReader((const void*)(uintptr_t)address, address, seg->vmsize);', 'contentReader((const void*)(uintptr_t)address, address, seg->filesize);'],
    'content_for_segment takes a longer name for a 16-character segment name' => ['if ( (segmentName == nullptr) || (strnlen(segmentName, sizeof(segment_command_64::segname) + 1) > sizeof(segment_command_64::segname)) )', 'if ( segmentName == nullptr )'],
    'content_for_segment dereferences a NULL name' => ['if ( (segmentName == nullptr) || (strnlen', 'if ( (false) || (strnlen'],
    'install name is read at a fixed offset of 24' => ['name = (const char*)cmd + ((const dylib_command*)cmd)->dylib.name.offset;', 'name = (const char*)cmd + sizeof(dylib_command);'],
    'install name is the last LC_ID_DYLIB, not the first' => ["name = (const char*)cmd + ((const dylib_command*)cmd)->dylib.name.offset;\n        return false;", "name = (const char*)cmd + ((const dylib_command*)cmd)->dylib.name.offset;\n        return true;"],
    'uuid is the last LC_UUID, not the first' => ["found = true;\n        return false;\n    });\n    return found;\n}\n\nconst char* dyld_image_get_installname", "found = true;\n        return true;\n    });\n    return found;\n}\n\nconst char* dyld_image_get_installname"],
    'the snapshot takes the slide of image 0' => ['const intptr_t slide = _dyld_get_image_vmaddr_slide(i);', 'const intptr_t slide = _dyld_get_image_vmaddr_slide(0);'],
    'the snapshot takes the path of image 0' => ['const char* path = _dyld_get_image_name(i);', 'const char* path = _dyld_get_image_name(0);'],
    'the snapshot does not recheck the header after the lookups' => ['if ( _dyld_get_image_header(i) != mh )', 'if ( false )'],
    'the snapshot stops before the last image' => ['for (uint32_t i = 0; i != imageCount; ++i) {', 'for (uint32_t i = 0; i + 1 < imageCount; ++i) {'],
    'the snapshot allocates no room for its count' => ['malloc(sizeof(dyld_process_snapshot_s) + imageCount * sizeof(dyld_image_s))', 'malloc(imageCount * sizeof(dyld_image_s))'],
    'the snapshot is never disposed (a leak)' => ["void dyld_process_snapshot_dispose(dyld_process_snapshot_t snapshot)\n{\n    free(snapshot);", "void dyld_process_snapshot_dispose(dyld_process_snapshot_t snapshot)\n{\n    (void)snapshot;"],
    'the process is never disposed (a leak)' => ["void dyld_process_dispose(dyld_process_t process)\n{\n    free(process);", "void dyld_process_dispose(dyld_process_t process)\n{\n    (void)process;"],
    'content_for_segment passes the unslid address' => ['const uint64_t address = seg->vmaddr + image->slide;', 'const uint64_t address = seg->vmaddr;'],
    'content_for_segment matches a name prefix' => ['strncmp(seg->segname, segmentName, sizeof(seg->segname)) != 0', 'strncmp(seg->segname, segmentName, 5) != 0'],
    'for_each_installed_shared_cache calls the block with no cache mapped' => ["if ( dyld_shared_cache_t cache = (dyld_shared_cache_t)introspectionMappedCache(nullptr) )\n        block(cache);", "dyld_shared_cache_t cache = (dyld_shared_cache_t)introspectionMappedCache(nullptr);\n    block(cache);"],
    'for_each_installed_shared_cache calls the block twice' => ["        block(cache);\n}", "        { block(cache); block(cache); }\n}"],
    'snapshot_get_shared_cache returns NULL' => ["return (dyld_shared_cache_t)introspectionMappedCache(nullptr);\n}\n\nbool dyld_image_copy_uuid", "return nullptr;\n}\n\nbool dyld_image_copy_uuid"],
    'a handle that is not the mapped cache is accepted' => ['((const void*)cache == (const void*)mapped)', 'true'],
    'cache images do not carry the cache slide' => ['sCacheImages[filled].slide = slide;', 'sCacheImages[filled].slide = 0;'],
    'the cache slide is the header address' => ['(intptr_t)((uintptr_t)header - cache->unslidLoadAddress())', '(intptr_t)((uintptr_t)header)'],
    'a 32-bit cache image is visited' => ["if ( (mh->magic == MH_MAGIC_64) && (filled < count) ) {", "if ( filled < count ) {"],
    'the last cache image is dropped' => ['sCacheImageCount = filled;', 'sCacheImageCount = filled ? filled - 1 : 0;'],
    'every cache image has the path of the first' => ['sCacheImages[filled].path  = installName;', 'sCacheImages[filled].path  = filled ? sCacheImages[0].path : installName;'],
    'cache images are built for each call and freed after the block' => ["    pthread_once(&sCacheImagesOnce, &introspectionBuildCacheImages);\n    for (uint32_t i = 0; i != sCacheImageCount; ++i)\n        block(&sCacheImages[i]);", "    pthread_once(&sCacheImagesOnce, &introspectionBuildCacheImages);\n    dyld_image_s copy[8];\n    for (uint32_t i = 0; i != sCacheImageCount && i < 8; ++i) {\n        copy[i] = sCacheImages[i];\n        block(&copy[i]);\n        copy[i].mh = nullptr;\n        copy[i].path = nullptr;\n    }"],
    'the cache mapped size is a constant' => ['return (introspectionCacheOf(cache, &length) != nullptr) ? length : 0;', 'return (introspectionCacheOf(cache, &length) != nullptr) ? 0x4000 : 0;'],
    'the cache base address ignores the handle' => ['return (uint64_t)(uintptr_t)introspectionCacheOf(cache, nullptr);', 'return (uint64_t)(uintptr_t)introspectionMappedCache(nullptr);'],
    'the cache mapped size is 0' => ['? length : 0;', '? 0 : 0;'],
    'the cache mapped size ignores the handle' => ['return (introspectionCacheOf(cache, &length) != nullptr) ? length : 0;', "introspectionMappedCache(&length);\n    return length;"],
    'the cache is never mapped private' => ['return introspectionCacheOf(cache, nullptr) != nullptr;', 'return false;'],
    'a NULL cache is mapped private' => ['return introspectionCacheOf(cache, nullptr) != nullptr;', 'return true;'],
    'the cache uuid is never copied' => ['if ( (introspectionCacheOf(cache, nullptr) == nullptr) || !_dyld_get_shared_cache_uuid(*uuid) )', 'if ( true )'],
    'the cache uuid is not zeroed without a cache' => ['if ( (introspectionCacheOf(cache, nullptr) == nullptr) || !_dyld_get_shared_cache_uuid(*uuid) )', 'if ( !_dyld_get_shared_cache_uuid(*uuid) )'],
    'create_for_task ignores the task argument' => ['if ( !mach_task_is_self(task) ) {', 'if ( false ) {'],
    'create_for_task compares the task with mach_task_self() (refuses a read port of the own task)' => ['if ( !mach_task_is_self(task) ) {', 'if ( task != mach_task_self() ) {'],
    'create_for_task reports the wrong error' => ['*kr = KERN_FAILURE;', '*kr = KERN_INVALID_ARGUMENT;'],
    'the 32-bit image is not skipped' => ['if ( (mh == nullptr) || (mh->magic != MH_MAGIC_64) )', 'if ( mh == nullptr )'],
    'the file path is NULL' => ['return (image != nullptr) ? image->path : nullptr;', 'return nullptr;'],
    'the shared cache uuid is not zeroed' => ['memset(*uuid, 0, sizeof(uuid_t));', '(void)uuid;'],
  }
  mutants.each do |name, (from, to)|
    abort "probe text not found exactly once: #{name}" unless DEFINITIONS.scan(from).size == 1
    ok, out = build_run(dir, DEFINITIONS.sub(from) { to })
    abort "probe does not compile: #{name}\n#{out}" if out.start_with?('build failed')
    first = out.lines.grep(/^FAIL/).first.to_s.strip
    check "probe killed: #{name}#{first.empty? ? '' : " (#{first})"}", !ok
  end
end

abort 'tests failed' if $failures != 0
puts 'ALL PASS'
