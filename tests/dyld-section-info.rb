# _dyld_lookup_section_info (Apple's dyld-1231.3 DyldAPIs.cpp:2981-3016, which Swift's runtime and the cache's
# libobjc import): its row in dyldAPIs.cpp's lookup table, its declarations, the section-kind enum in dyld's order,
# libdyld's wrapper, and the section lookup itself, whose text is cut out of dyld3/ObjCSectionInfo.h and replayed
# against hand-built mach headers (a NULL handle reads the image's own sections). Five mutants of the lookup must
# each fail.
# Usage: ruby tests/dyld-section-info.rb [checkout]
require 'tmpdir'
require 'open3'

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

APIS = File.read("#{ROOT}/src/dyldAPIs.cpp")
WRAPPERS = File.read("#{ROOT}/src/dyldAPIsInLibSystem.cpp")
DYLDPRIV = File.read("#{ROOT}/gen/usr/local/include/mach-o/dyld_priv.h")
D3APIS = File.read("#{ROOT}/dyld3/APIs.cpp")
D3HDR = File.read("#{ROOT}/dyld3/APIs.h")
SECTION_INFO = File.read("#{ROOT}/dyld3/ObjCSectionInfo.h")

# --- the lookup table ---------------------------------------------------------------------------
table = APIS[/static const struct dyld_func dyld_funcs\[\] = \{(.*?)\n\};/m, 1]
abort 'dyld_funcs table not found' unless table
rows = table.scan(/^\s*\{"([^"]+)",\s*\(void\*\)([A-Za-z0-9_:]+)\s*\},?\s*$/)
            .to_h
SIGNATURES = {
  '__dyld_lookup_section_info'    => 'struct _dyld_section_info_result _dyld_lookup_section_info(',
}
SIGNATURES.each do |name, sig|
  impl = sig[/_dyld_[a-z0-9_]+\(/]&.delete_suffix('(') or abort "no implementation name in #{sig}"
  check("table row #{name} -> #{impl}", rows[name] == impl, rows[name].inspect)
end
check('unknown name is not in the table', !rows.key?('__dyld_no_such_api'))
check('lookup reports an unknown name as absent',
      APIS.match?(/int _dyld_func_lookup\(const char\* name, void\*\* address\)\n\{\n\tfor \(.*?\) \{\n.*?\*address = 0;\n\treturn false;/m))

# --- declarations and the section-kind enum -----------------------------------------------------
SIGNATURES.each do |_name, sig|
  check("dyld_priv.h declares #{sig}", DYLDPRIV.match?(/^extern #{Regexp.escape(sig)}/m))
end
check('dyld_priv.h declares _dyld_lookup_section_info with the result struct',
      DYLDPRIV.match?(/^extern struct _dyld_section_info_result _dyld_lookup_section_info\(const struct mach_header\* mh,\n\s+_dyld_section_location_info_t locationHandle,\n\s+enum _dyld_section_location_kind kind\);/))
check('result struct carries buffer then bufferSize',
      DYLDPRIV.match?(/struct _dyld_section_info_result \{\n\s+void\*   buffer;\n\s+size_t  bufferSize;\n\};/))
KINDS = %w[
  _dyld_section_location_text_swift5_protos _dyld_section_location_text_swift5_proto
  _dyld_section_location_text_swift5_types _dyld_section_location_text_swift5_replace
  _dyld_section_location_text_swift5_replace2 _dyld_section_location_text_swift5_ac_funcs
  _dyld_section_location_objc_image_info _dyld_section_location_data_sel_refs
  _dyld_section_location_data_msg_refs _dyld_section_location_data_class_refs
  _dyld_section_location_data_super_refs _dyld_section_location_data_protocol_refs
  _dyld_section_location_data_class_list _dyld_section_location_data_non_lazy_class_list
  _dyld_section_location_data_stub_list _dyld_section_location_data_category_list
  _dyld_section_location_data_category_list2 _dyld_section_location_data_non_lazy_category_list
  _dyld_section_location_data_protocol_list _dyld_section_location_data_objc_fork_ok
  _dyld_section_location_data_raw_isa
].freeze
enum_body = DYLDPRIV[/enum _dyld_section_location_kind \{(.*?)\n\};/m, 1]
abort 'section kind enum not found' unless enum_body
declared = enum_body.scan(/_dyld_section_location_[a-z0-9_]+/).reject { |k| k == '_dyld_section_location_count' }
check('section kinds are in dyld order', declared == KINDS, declared.inspect)
check('_dyld_section_location_count follows the kinds', enum_body.match?(/_dyld_section_location_data_raw_isa,\s*\n\s*\/\/[^\n]*\n\s*_dyld_section_location_count,/))
SIGNATURES.each do |_name, sig|
  check("libsystem defines #{sig}", WRAPPERS.match?(/^#{Regexp.escape(sig)}/m))
end
check('libsystem defines _dyld_lookup_section_info with its three parameters',
      WRAPPERS.match?(/^struct _dyld_section_info_result _dyld_lookup_section_info\(const struct mach_header\* mh,\n\s+_dyld_section_location_info_t locationHandle,\n\s+enum _dyld_section_location_kind kind\)\n\{/))
check('dyld3/APIs.h declares the dyld3 branch',
      SIGNATURES.values.all? { |sig| D3HDR.match?(/\b#{Regexp.escape(sig[/\b_dyld_[a-z0-9_]+\(/])}/) })

# Both images define these, and neither links the other's translation unit: libdyld builds dyld3/APIs.cpp
# and the dyld executable builds src/dyldAPIs.cpp, so each needs the definitions and the shared helper.
check('dyld3/APIs.cpp includes the shared section helper', D3APIS.match?(/^#include "ObjCSectionInfo\.h"/))
check('dyld3/APIs.cpp defines the lookup', D3APIS.match?(/^struct _dyld_section_info_result _dyld_lookup_section_info\(/m))
check('dyldAPIs.cpp includes the shared section helper', APIS.match?(/^#include "ObjCSectionInfo\.h"/))
SIGNATURES.each do |_name, sig|
  check("dyldAPIs.cpp defines #{sig}", APIS.match?(/^#{Regexp.escape(sig)}/m))
end

# --- replay of the section lookup ---------------------------------------------------------------
START = 'static const char* const kObjCSectionNames[] = {'
STOP = "\n#endif // __OBJC_SECTION_INFO_H__"
def lookup_source(text)
  from = text.index(START) or abort 'kObjCSectionNames not found'
  to = text.index(STOP, from) or abort 'the header guard after the helper not found'
  text[from...to]
end

PRELUDE = <<~'CPP'
  #include <stdint.h>
  #include <stddef.h>
  #include <string.h>
  #include <stdio.h>
  #include <stdlib.h>

  enum { LC_SEGMENT_64 = 0x19, MH_MAGIC_64 = 0xfeedfacf };

  struct mach_header {
    uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags;
  };
  struct mach_header_64 {
    uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved;
  };
  struct load_command { uint32_t cmd, cmdsize; };
  struct segment_command_64 {
    uint32_t cmd, cmdsize; char segname[16];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    int32_t maxprot, initprot; uint32_t nsects, flags;
  };
  struct section_64 {
    char sectname[16], segname[16];
    uint64_t addr, size;
    uint32_t offset, align, reloff, nreloc, flags, reserved1, reserved2, reserved3;
  };
  enum _dyld_section_location_kind {
    _dyld_section_location_text_swift5_protos = 0x0,
    _dyld_section_location_text_swift5_proto,
    _dyld_section_location_text_swift5_types,
    _dyld_section_location_text_swift5_replace,
    _dyld_section_location_text_swift5_replace2,
    _dyld_section_location_text_swift5_ac_funcs,
    _dyld_section_location_objc_image_info,
    _dyld_section_location_data_sel_refs,
    _dyld_section_location_data_msg_refs,
    _dyld_section_location_data_class_refs,
    _dyld_section_location_data_super_refs,
    _dyld_section_location_data_protocol_refs,
    _dyld_section_location_data_class_list,
    _dyld_section_location_data_non_lazy_class_list,
    _dyld_section_location_data_stub_list,
    _dyld_section_location_data_category_list,
    _dyld_section_location_data_category_list2,
    _dyld_section_location_data_non_lazy_category_list,
    _dyld_section_location_data_protocol_list,
    _dyld_section_location_data_objc_fork_ok,
    _dyld_section_location_data_raw_isa,
    _dyld_section_location_count,
  };
  struct _dyld_section_info_result { void* buffer; size_t bufferSize; };
  typedef struct _dyld_section_location_info_s* _dyld_section_location_info_t;
CPP

DRIVER = <<~'CPP'

  static int failures;
  // Section and segment names are 16-byte fields with no terminator when they fill it, like the real ones.
  static void setName(char* field, const char* name) { memset(field, 0, 16); memcpy(field, name, strlen(name)); }
  static void expect(const char* what, struct _dyld_section_info_result got, const void* buffer, size_t size)
  {
    if ( got.buffer == buffer && got.bufferSize == size )
      return;
    ++failures;
    printf("FAIL %s: {%p, %zu}, expected {%p, %zu}\n", what, got.buffer, got.bufferSize, buffer, size);
  }

  int main()
  {
    // One image: __TEXT mapped from file offset 0 at 0x100000000, __DATA_CONST 0x100 past it.
    static uint8_t image[0x400];
    struct mach_header_64* mh = (struct mach_header_64*)image;
    const uint64_t base = 0x100000000ull;
    mh->magic = 0xfeedfacf; mh->ncmds = 2;
    struct segment_command_64* text = (struct segment_command_64*)(image + sizeof(*mh));
    text->cmd = 0x19; text->cmdsize = sizeof(*text) + sizeof(struct section_64);
    setName(text->segname, "__TEXT"); text->vmaddr = base; text->fileoff = 0; text->nsects = 1;
    struct section_64* textSect = (struct section_64*)(text + 1);
    setName(textSect->sectname, "__text"); setName(textSect->segname, "__TEXT");
    textSect->addr = base; textSect->size = 0x100;
    struct segment_command_64* data = (struct segment_command_64*)((uint8_t*)text + text->cmdsize);
    data->cmd = 0x19; data->cmdsize = sizeof(*data) + 2 * sizeof(struct section_64);
    setName(data->segname, "__DATA_CONST"); data->vmaddr = base + 0x100; data->fileoff = 0x100; data->nsects = 2;
    struct section_64* sects = (struct section_64*)(data + 1);
    setName(sects[0].sectname, "__objc_classlist"); setName(sects[0].segname, "__DATA_CONST");
    sects[0].addr = base + 0x110; sects[0].size = 0x28;
    setName(sects[1].sectname, "__objc_selrefs"); setName(sects[1].segname, "__DATA_CONST");
    sects[1].addr = base + 0x138; sects[1].size = 0x10;
    mh->sizeofcmds = text->cmdsize + data->cmdsize;

    expect("data_class_list", lookupObjCSectionInfo((const struct mach_header*)mh, _dyld_section_location_data_class_list),
           image + 0x110, 0x28);
    expect("data_sel_refs", lookupObjCSectionInfo((const struct mach_header*)mh, _dyld_section_location_data_sel_refs),
           image + 0x138, 0x10);
    expect("absent section", lookupObjCSectionInfo((const struct mach_header*)mh, _dyld_section_location_text_swift5_protos),
           NULL, 0);
    expect("absent kind at the end", lookupObjCSectionInfo((const struct mach_header*)mh, _dyld_section_location_data_raw_isa),
           NULL, 0);
    expect("kind past the enum", lookupObjCSectionInfo((const struct mach_header*)mh, _dyld_section_location_count),
           NULL, (size_t)-1);

    mh->ncmds = 1;
    data->cmd = 0;
    expect("no data segment", lookupObjCSectionInfo((const struct mach_header*)mh, _dyld_section_location_data_class_list),
           NULL, 0);

    // A cache-shaped image: file offsets are offsets into the cache file, so nothing sits at 0, and a
    // __TEXT_EXEC segment precedes __TEXT at another address.
    static uint8_t cacheImage[0x400];
    struct mach_header_64* ch = (struct mach_header_64*)cacheImage;
    const uint64_t cacheBase = 0x180000000ull;
    ch->magic = 0xfeedfacf; ch->ncmds = 3;
    struct segment_command_64* execSeg = (struct segment_command_64*)(cacheImage + sizeof(*ch));
    execSeg->cmd = 0x19; execSeg->cmdsize = sizeof(*execSeg);
    setName(execSeg->segname, "__TEXT_EXEC"); execSeg->vmaddr = cacheBase + 0x4000; execSeg->fileoff = 0x1c4000;
    struct segment_command_64* cacheText = (struct segment_command_64*)((uint8_t*)execSeg + execSeg->cmdsize);
    cacheText->cmd = 0x19; cacheText->cmdsize = sizeof(*cacheText);
    setName(cacheText->segname, "__TEXT"); cacheText->vmaddr = cacheBase; cacheText->fileoff = 0x1cb000;
    struct segment_command_64* cacheData = (struct segment_command_64*)((uint8_t*)cacheText + cacheText->cmdsize);
    cacheData->cmd = 0x19; cacheData->cmdsize = sizeof(*cacheData) + sizeof(struct section_64);
    setName(cacheData->segname, "__DATA_CONST"); cacheData->vmaddr = cacheBase + 0x200; cacheData->fileoff = 0x1cb200; cacheData->nsects = 1;
    struct section_64* cacheSect = (struct section_64*)(cacheData + 1);
    setName(cacheSect->sectname, "__objc_classlist"); setName(cacheSect->segname, "__DATA_CONST");
    cacheSect->addr = cacheBase + 0x230; cacheSect->size = 0x28;
    ch->sizeofcmds = execSeg->cmdsize + cacheText->cmdsize + cacheData->cmdsize;
    expect("cache image class list", lookupObjCSectionInfo((const struct mach_header*)ch, _dyld_section_location_data_class_list),
           cacheImage + 0x230, 0x28);
    expect("cache image absent section", lookupObjCSectionInfo((const struct mach_header*)ch, _dyld_section_location_data_sel_refs),
           NULL, 0);

    // No __TEXT segment at all, whatever sits at file offset 0.
    static uint8_t noTextImage[0x200];
    struct mach_header_64* nt = (struct mach_header_64*)noTextImage;
    nt->magic = 0xfeedfacf; nt->ncmds = 2;
    struct segment_command_64* noTextExec = (struct segment_command_64*)(noTextImage + sizeof(*nt));
    noTextExec->cmd = 0x19; noTextExec->cmdsize = sizeof(*noTextExec);
    setName(noTextExec->segname, "__TEXT_EXEC"); noTextExec->vmaddr = base; noTextExec->fileoff = 0;
    struct segment_command_64* noTextData = (struct segment_command_64*)((uint8_t*)noTextExec + noTextExec->cmdsize);
    noTextData->cmd = 0x19; noTextData->cmdsize = sizeof(*noTextData) + sizeof(struct section_64);
    setName(noTextData->segname, "__DATA_CONST"); noTextData->vmaddr = base + 0x100; noTextData->fileoff = 0x100; noTextData->nsects = 1;
    struct section_64* noTextSect = (struct section_64*)(noTextData + 1);
    setName(noTextSect->sectname, "__objc_classlist"); noTextSect->addr = base + 0x110; noTextSect->size = 0x28;
    nt->sizeofcmds = noTextExec->cmdsize + noTextData->cmdsize;
    expect("no __TEXT segment", lookupObjCSectionInfo((const struct mach_header*)nt, _dyld_section_location_data_class_list),
           NULL, 0);

    // Malformed headers: a real image supplies none of these, and none may read past what the header declares.
    // The bytes after each short or lying command spell a section the walk must not believe in.
    static uint8_t shortImage[0x200];
    struct mach_header_64* sh = (struct mach_header_64*)shortImage;
    sh->magic = 0xfeedfacf; sh->ncmds = 1;
    struct segment_command_64* shortSeg = (struct segment_command_64*)(shortImage + sizeof(*sh));
    shortSeg->cmd = 0x19; shortSeg->cmdsize = sizeof(struct load_command);
    setName(shortSeg->segname, "__TEXT"); shortSeg->vmaddr = base; shortSeg->fileoff = 0; shortSeg->nsects = 1;
    struct section_64* shortSect = (struct section_64*)((uint8_t*)shortSeg + sizeof(struct segment_command_64));
    setName(shortSect->sectname, "__objc_classlist"); shortSect->addr = base; shortSect->size = 0x30;
    sh->sizeofcmds = sizeof(struct load_command);
    expect("command shorter than a segment", lookupObjCSectionInfo((const struct mach_header*)sh, _dyld_section_location_data_class_list),
           NULL, 0);

    static uint8_t overrunImage[0x200];
    struct mach_header_64* oh = (struct mach_header_64*)overrunImage;
    oh->magic = 0xfeedfacf; oh->ncmds = 1;
    struct segment_command_64* overrunSeg = (struct segment_command_64*)(overrunImage + sizeof(*oh));
    overrunSeg->cmd = 0x19; overrunSeg->cmdsize = 0x100;
    setName(overrunSeg->segname, "__TEXT"); overrunSeg->vmaddr = base; overrunSeg->fileoff = 0; overrunSeg->nsects = 1;
    struct section_64* overrunSect = (struct section_64*)(overrunSeg + 1);
    setName(overrunSect->sectname, "__objc_classlist"); overrunSect->addr = base; overrunSect->size = 0x30;
    oh->sizeofcmds = sizeof(struct load_command);
    expect("command longer than the command area", lookupObjCSectionInfo((const struct mach_header*)oh, _dyld_section_location_data_class_list),
           NULL, 0);

    static uint8_t nsectsImage[0x200];
    struct mach_header_64* nh = (struct mach_header_64*)nsectsImage;
    nh->magic = 0xfeedfacf; nh->ncmds = 1;
    struct segment_command_64* nsectsSeg = (struct segment_command_64*)(nsectsImage + sizeof(*nh));
    nsectsSeg->cmd = 0x19; nsectsSeg->cmdsize = sizeof(struct segment_command_64) + sizeof(struct section_64);
    setName(nsectsSeg->segname, "__TEXT"); nsectsSeg->vmaddr = base; nsectsSeg->fileoff = 0; nsectsSeg->nsects = 2;
    struct section_64* nsectsSect = (struct section_64*)(nsectsSeg + 1);
    setName(nsectsSect->sectname, "__objc_classlist"); nsectsSect->addr = base; nsectsSect->size = 0x30;
    nh->sizeofcmds = nsectsSeg->cmdsize;
    expect("section table larger than the command", lookupObjCSectionInfo((const struct mach_header*)nh, _dyld_section_location_data_class_list),
           NULL, 0);

    static uint8_t lyingImage[0x200];
    struct mach_header_64* lh = (struct mach_header_64*)lyingImage;
    lh->magic = 0xfeedfacf; lh->ncmds = 0x10000;
    struct segment_command_64* lyingSeg = (struct segment_command_64*)(lyingImage + sizeof(*lh));
    lyingSeg->cmd = 0x19; lyingSeg->cmdsize = sizeof(struct segment_command_64);
    setName(lyingSeg->segname, "__TEXT"); lyingSeg->vmaddr = base; lyingSeg->fileoff = 0; lyingSeg->nsects = 0;
    lh->sizeofcmds = sizeof(struct segment_command_64);
    expect("ncmds larger than the command area", lookupObjCSectionInfo((const struct mach_header*)lh, _dyld_section_location_data_class_list),
           NULL, 0);


    // Swift sections (names are 16 bytes: __swift5_replac2 and __swift5_acfuncs) live in __TEXT.
    static uint8_t swiftImage[0x600];
    struct mach_header_64* sw = (struct mach_header_64*)swiftImage;
    sw->magic = 0xfeedfacf; sw->ncmds = 2;
    struct segment_command_64* swText = (struct segment_command_64*)(swiftImage + sizeof(*sw));
    swText->cmd = 0x19; swText->cmdsize = sizeof(*swText) + 5 * sizeof(struct section_64);
    setName(swText->segname, "__TEXT"); swText->vmaddr = base; swText->fileoff = 0; swText->nsects = 5;
    struct section_64* swSects = (struct section_64*)(swText + 1);
    const char* swNames[5] = { "__swift5_types", "__swift5_replace", "__swift5_replac2", "__swift5_acfuncs", "__swift5_protos" };
    for (int i = 0; i < 5; i++) {
      setName(swSects[i].sectname, swNames[i]); setName(swSects[i].segname, "__TEXT");
      swSects[i].addr = base + 0x200 + 0x10 * i; swSects[i].size = 0x10 + i;
    }
    struct segment_command_64* swData = (struct segment_command_64*)((uint8_t*)swText + swText->cmdsize);
    swData->cmd = 0x19; swData->cmdsize = sizeof(*swData) + 2 * sizeof(struct section_64);
    setName(swData->segname, "__DATA"); swData->vmaddr = base + 0x300; swData->fileoff = 0x300; swData->nsects = 2;
    struct section_64* swDataSects = (struct section_64*)(swData + 1);
    setName(swDataSects[0].sectname, "__swift5_proto"); swDataSects[0].addr = base + 0x310; swDataSects[0].size = 8;
    setName(swDataSects[1].sectname, "__objc_classlist"); swDataSects[1].addr = base + 0x320; swDataSects[1].size = 0x18;
    sw->sizeofcmds = swText->cmdsize + swData->cmdsize;
    const struct mach_header* swh = (const struct mach_header*)sw;
    expect("swift5_types", lookupObjCSectionInfo(swh, _dyld_section_location_text_swift5_types), swiftImage + 0x200, 0x10);
    expect("swift5_replace is not swift5_replac2", lookupObjCSectionInfo(swh, _dyld_section_location_text_swift5_replace), swiftImage + 0x210, 0x11);
    expect("swift5_replace2 is __swift5_replac2", lookupObjCSectionInfo(swh, _dyld_section_location_text_swift5_replace2), swiftImage + 0x220, 0x12);
    expect("swift5_ac_funcs is __swift5_acfuncs", lookupObjCSectionInfo(swh, _dyld_section_location_text_swift5_ac_funcs), swiftImage + 0x230, 0x13);
    expect("swift5_protos", lookupObjCSectionInfo(swh, _dyld_section_location_text_swift5_protos), swiftImage + 0x240, 0x14);
    expect("a swift section outside __TEXT is not found", lookupObjCSectionInfo(swh, _dyld_section_location_text_swift5_proto), NULL, 0);
    expect("an objc section in a __DATA segment", lookupObjCSectionInfo(swh, _dyld_section_location_data_class_list), swiftImage + 0x320, 0x18);
    setName(swData->segname, "__TEXT_X");   // an objc section is not found in a segment that is not __DATA*
    expect("an objc section outside __DATA* is not found", lookupObjCSectionInfo(swh, _dyld_section_location_data_class_list), NULL, 0);
    setName(swData->segname, "__DATA");
    sw->magic = 0xfeedface;
    expect("a header that is not a 64-bit Mach-O", lookupObjCSectionInfo(swh, _dyld_section_location_text_swift5_types), NULL, 0);

    if ( failures != 0 )
      return 1;
    printf("all section lookup cases pass\n");
    return 0;
  }
CPP

def build_and_run(dir, source)
  exe = "#{dir}/objc_data_apis_test"
  File.write("#{dir}/test.cpp", PRELUDE + source + DRIVER)
  out, status = Open3.capture2e('clang++', '-std=c++17', '-O1', '-Wall', '-Werror', '-o', exe, "#{dir}/test.cpp")
  return [false, "build failed:\n#{out}"] unless status.success?
  out, status = Open3.capture2e(exe)
  [status.success?, out]
end

# --- run it, and two mutants -------------------------------------------------------------------
Dir.mktmpdir do |dir|
  ok, out = build_and_run(dir, lookup_source(SECTION_INFO))
  check('section lookup replay', ok, out)
  mutants = [
    ['kind bound removed', '(unsigned)kind >= (unsigned)_dyld_section_location_count', 'false'],
    ['section address not made image relative', 'sect[s].addr - imageVMBase', 'sect[s].addr'],
    ['17-character swift names', '"__swift5_replac2", "__swift5_acfuncs"', '"__swift5_replace2", "__swift5_ac_funcs"'],
    ['segment not checked', 'if ( !segmentMatches )', 'if ( false )'],
    ['magic not checked', 'if ( hdr->magic != MH_MAGIC_64 )', 'if ( false )'],
  ]
  mutants.each do |name, from, to|
    src = lookup_source(SECTION_INFO)
    unless src.include?(from)
      check("mutant #{name} applies", false)
      next
    end
    ok, = build_and_run(dir, src.sub(from, to))
    check("mutant #{name} fails the replay", !ok)
  end
end

puts($failures.zero? ? 'ALL PASS' : "#{$failures} FAILED")
exit($failures.zero? ? 0 : 1)
