# _dyld_objc_register_callbacks with version 2 callbacks (the struct of Apple's published dyld-1378 dyld_priv.h,
# as objc4-951.7 passes it). The declarations, libdyld's wrapper, dyld's adapters, the old registration and dyld2's
# notification code are cut out of the sources and run on the host against fake images. Each deliberate fault
# below must make that run fail. Needs clang++.
# Usage: ruby tests/dyld-objc-callbacks.rb [checkout]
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

SOURCES = {
  header: File.read("#{ROOT}/gen/usr/local/include/mach-o/dyld_priv.h"),
  apis: File.read("#{ROOT}/src/dyldAPIs.cpp"),
  libsystem: File.read("#{ROOT}/src/dyldAPIsInLibSystem.cpp"),
  dyld2: File.read("#{ROOT}/src/dyld2.cpp"),
}.freeze

def cut(text, pattern)
  text[pattern] or abort "not found in the sources: #{pattern.inspect}"
end

# The statement starting at `pattern`, through the brace that closes its block.
def block(text, pattern)
  from = text.index(pattern) or abort "not found in the sources: #{pattern.inspect}"
  depth = 0
  (from...text.length).each do |i|
    depth += 1 if text[i] == '{'
    next unless text[i] == '}'
    depth -= 1
    return text[from..i] if depth.zero?
  end
  abort "unbalanced block at #{pattern.inspect}"
end

def program(src)
  header = src[:header]
  dyld2 = src[:dyld2]
  old_types = header.scan(/^typedef void \(\*_dyld_objc_notify_(?:mapped|init|unmapped)\)\(.*$/).join("\n")
  location = cut(header, /^typedef struct _dyld_section_location_info_s\* _dyld_section_location_info_t;$/)
  new_types = cut(header, /^#if __BLOCKS__ \/\* the Objective-C runtime that.*?^#endif \/\* __BLOCKS__ \*\/$/m)
  statics = dyld2.scan(/^static _dyld_objc_notify_\w+\s+sNotifyObjC\w+;$/).join("\n")
  registration = cut(src[:apis], /^void _dyld_objc_notify_register\(.*?^#endif \/\/ __BLOCKS__$/m)
  wrapper = block(src[:libsystem], 'void _dyld_objc_register_callbacks(')
  table = cut(src[:apis], /^static const struct dyld_func dyld_funcs\[\] = \{.*?^\};$/m)
  row = table.lines[1...-1].grep(/^\s*#|"__dyld_objc_register_callbacks"/).join

  <<~CPP
    #include <stdint.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #include <string>
    #include <vector>
    #include <algorithm>

    struct mach_header { uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags; };
    #define MH_HAS_OBJC 0x00800000
    #{location}
    #{old_types}
    #{new_types}
    void _dyld_objc_notify_register(_dyld_objc_notify_mapped, _dyld_objc_notify_init, _dyld_objc_notify_unmapped);

    struct Halt { std::string message; };
    enum dyld_image_states { dyld_image_state_dependents_mapped = 20, dyld_image_state_bound = 40,
                             dyld_image_state_dependents_initialized = 45, dyld_image_state_initialized = 50 };
    struct dyld_image_info { const mach_header* imageLoadAddress; const char* imageFilePath; uintptr_t imageFileModDate; };
    typedef const char* (*dyld_image_state_change_handler)(dyld_image_states, uint32_t, const dyld_image_info[]);
    typedef void (*LoadImageBulkCallback)(unsigned, const mach_header*[], const char*[]);
    enum { DBG_DYLD_TIMING_OBJC_MAP, DBG_DYLD_TIMING_OBJC_INIT, DBG_DYLD_TIMING_FUNC_FOR_ADD_IMAGE };
    static uint64_t mach_absolute_time() { return 0; }
    namespace dyld3 {
      struct ScopedTimer { ScopedTimer(int, uint64_t, int, int) {} };
      [[noreturn]] void halt(const char* message) { throw Halt{std::string("dyld3: ") + message}; }
    }

    struct ImageLoader {
      mach_header mh = {}; std::string path; int depth = 0; dyld_image_states state = dyld_image_state_bound;
      bool objc = true, notified = false;
      static uint64_t fgTotalObjCSetupTime;
      dyld_image_states getState() const { return state; }
      const mach_header* machHeader() const { return &mh; }
      const char* getRealPath() const { return path.c_str(); }
      const char* getShortName() const { return path.c_str(); }
      uintptr_t lastModified() const { return 0; }
      bool notifyObjC() const { return objc; }
      bool objCMappedNotified() const { return notified; }
      void setObjCMappedNotified() { notified = true; }
      bool madeDataReadOnly() const { return false; }
      void setReadOnlyDataWritable(bool) {}
      int compare(const ImageLoader* o) const { return o->depth - depth; }
    };
    uint64_t ImageLoader::fgTotalObjCSetupTime;
    struct InitializerTimingList { void addTime(const char*, uint64_t) {} };

    namespace dyld {
      [[noreturn]] void halt(const char* message) { throw Halt{message}; }
      void throwMessage(const char* message) { throw message; }
      static std::vector<ImageLoader*> sAllImages;
      static ImageLoader* sBundleBeingLoaded;
      static std::vector<LoadImageBulkCallback> sAddBulkLoadImageCallbacks;
      static int sBatchHandlers;
      static std::vector<dyld_image_state_change_handler>* stateToHandlers(dyld_image_states, int) { return nullptr; }
      static void allImagesLock() {}
      static void allImagesUnlock() {}
      static size_t allImagesCount() { return sAllImages.size(); }
      static void notifyKernel(const ImageLoader&, bool) {}
      static bool notifyAddImageCallbacks(ImageLoader*) { return false; }
      static void notifyMonitoringDyld(bool, unsigned, const mach_header*[], const char*[]) {}
      static ImageLoader* findImageByMachHeader(const mach_header* mh) {
        for (ImageLoader* i : sAllImages) if ( i->machHeader() == mh ) return i;
        return nullptr;
      }
      #{statics}
      #{cut(dyld2, /^static int imageSorter\(.*?^\}$/m)}
      #{cut(dyld2, /^static void notifyBatchPartial\(.*?^\}$/m)}
      #{cut(dyld2, /^void registerObjCNotifiers\(.*?^\}$/m)}
      static void initializing(const ImageLoader* image, InitializerTimingList* timingInfo) {
        const dyld_image_states state = dyld_image_state_dependents_initialized;
        #{block(dyld2, 'if ( (state == dyld_image_state_dependents_initialized) && (sNotifyObjCInit != NULL) && image->notifyObjC() ) {')}
      }
      static void initializingFromCache(const mach_header* mh, const char* path) {
        const dyld_image_states state = dyld_image_state_dependents_initialized;
        #{block(dyld2, 'if ( (state == dyld_image_state_dependents_initialized) && (sNotifyObjCInit != NULL) && (mh->flags & MH_HAS_OBJC) ) {')}
      }
      static void removing(const ImageLoader* image) {
        #{cut(dyld2, /if \( sNotifyObjCUnmapped !=  NULL && image->notifyObjC\(\) \)\n.*?;$/m)}
      }
    }

    #{registration}

    struct Row { const char* name; void* address; };
    static const Row table[] = {
    #{row}
      { nullptr, nullptr }
    };

    static int lockDepth;
    struct LockGuard { LockGuard() { ++lockDepth; } ~LockGuard() { --lockDepth; } };

    namespace libsystem {
      static bool gUseDyld3 = false;
      #define DYLD_LOCK_THIS_BLOCK LockGuard lockGuard
      #define __ptrauth_dyld_function_ptr
      template <typename T> static void dyld_func_lookup_and_resign(const char* name, T* p) {
        for (const Row* r = table; r->name; ++r) if ( strcmp(r->name, name) == 0 ) { *p = (T)r->address; return; }
        throw Halt{std::string("no table row ") + name};
      }
      #{wrapper}
    }
  CPP
end

DRIVER = <<~'CPP'

  static int failures;
  static void expect(bool ok, const char* what) { if ( !ok ) { ++failures; printf("FAIL %s\n", what); } }

  static std::vector<std::string> events;
  static int mappedCalls, patchCalls, mappedLockDepth;
  static unsigned lastCount;
  static void event(const char* kind, const char* path, const mach_header* mh) {
    char buf[200];
    snprintf(buf, sizeof(buf), "%s %s %p", kind, path ? path : "(null)", (const void*)mh);
    events.push_back(buf);
  }

  static void mapped1(unsigned count, const char* const paths[], const mach_header* const mh[]) {
    ++mappedCalls; lastCount = count;
    for (unsigned i = 0; i < count; ++i) event("mapped", paths[i], mh[i]);
  }
  static void init1(const char* path, const mach_header* mh) { event("init", path, mh); }
  static void unmapped(const char* path, const mach_header* mh) { event("unmapped", path, mh); }

  static void checkInfo(const _dyld_objc_notify_mapped_info& info) {
    ImageLoader* image = dyld::findImageByMachHeader(info.mh);
    expect(image != nullptr, "info.mh is an image");
    expect(image && info.path == image->getRealPath(), "info.path is that image's path");
    expect(info.sectionLocationMetadata == nullptr, "info.sectionLocationMetadata is NULL");
    expect(info.dyldObjCRefsOptimized == 0, "info.dyldObjCRefsOptimized is 0");
    expect(info.flags == 0, "info.flags is 0");
  }
  static void mapped2(unsigned count, const _dyld_objc_notify_mapped_info infos[]) {
    ++mappedCalls; lastCount = count; mappedLockDepth = lockDepth;
    for (unsigned i = 0; i < count; ++i) { checkInfo(infos[i]); event("mapped", infos[i].path, infos[i].mh); }
  }
  static void init2(const _dyld_objc_notify_mapped_info* info) { checkInfo(*info); event("init", info->path, info->mh); }
  static void patches(const mach_header*, void*, const mach_header*, const void*) { ++patchCalls; }

  static void staleMapped(unsigned, const _dyld_objc_notify_mapped_info[]) { expect(false, "caller's struct read later"); }
  static void staleInit(const _dyld_objc_notify_mapped_info*) { expect(false, "caller's struct read later"); }

  static ImageLoader images[200];
  // 0..69 are objc images, the first 20 already initialized and 20..24 initializing; 70..72 have no objc.
  static void reset() {
    dyld::sAllImages.clear();
    for (int i = 0; i < 200; ++i) {
      images[i] = ImageLoader();
      images[i].path = "/image" + std::to_string(i);
      images[i].depth = (i * 7) % 13;
      images[i].state = i < 20 ? dyld_image_state_initialized
                      : i < 25 ? dyld_image_state_dependents_initialized : dyld_image_state_bound;
      images[i].objc = i < 70 || i >= 73;
      images[i].mh.flags = images[i].objc ? MH_HAS_OBJC : 0;
      if ( i < 73 ) dyld::sAllImages.push_back(&images[i]);
    }
    dyld::sNotifyObjCMapped = nullptr; dyld::sNotifyObjCInit = nullptr; dyld::sNotifyObjCUnmapped = nullptr;
    events.clear(); mappedCalls = patchCalls = 0; lastCount = 0;
  }

  static void lifeAfterRegistration() {
    // a later load of 66 objc images
    for (int i = 100; i < 166; ++i) dyld::sAllImages.push_back(&images[i]);
    mappedCalls = 0;
    dyld::notifyBatchPartial(dyld_image_state_bound, false, NULL, false, false);
    expect(mappedCalls == 1 && lastCount == 66, "one mapped call for a later batch of 66");
    InitializerTimingList timing;
    size_t before = events.size();
    dyld::initializing(&images[100], &timing);
    dyld::initializing(&images[70], &timing);
    dyld::initializingFromCache(&images[101].mh, images[101].getRealPath());
    expect(events.size() == before + 2, "init for objc images only, as they initialize");
    dyld::removing(&images[100]);
    dyld::removing(&images[70]);
    expect(events.size() == before + 3 && events.back().rfind("unmapped /image100 ", 0) == 0, "unmapped for the objc image");
  }

  static const _dyld_objc_callbacks_v2 callbacks = { 2, mapped2, init2, unmapped, patches };
  static const _dyld_objc_callbacks* asCallbacks = (const _dyld_objc_callbacks*)&callbacks;

  // objc4 reads the word after sectionLocationMetadata: bit 0 is dyldObjCRefsOptimized, bit 1 the first of flags.
  static uint32_t bits(unsigned optimized, unsigned flags) {
    _dyld_objc_notify_mapped_info info = {};
    info.dyldObjCRefsOptimized = optimized;
    info.flags = flags;
    uint32_t word;
    memcpy(&word, &info.sectionLocationMetadata + 1, sizeof(word));
    return word;
  }

  static void run() {
    expect(bits(1, 0) == 1 && bits(0, 1) == 2, "dyldObjCRefsOptimized is bit 0, flags start at bit 1");
    reset();
    _dyld_objc_notify_register(mapped1, init1, unmapped);
    expect(mappedCalls == 1 && lastCount == 70, "old registration: one mapped call for 70 images");
    expect(events.size() == 90, "old registration: init for the 20 initialized images");
    lifeAfterRegistration();
    std::vector<std::string> old = events;

    reset();
    _dyld_objc_callbacks_v2 onStack = callbacks;   // as objc4's is: gone once the call returns
    libsystem::_dyld_objc_register_callbacks((const _dyld_objc_callbacks*)&onStack);
    onStack = { 0, staleMapped, staleInit, nullptr, nullptr };
    expect(mappedCalls == 1 && lastCount == 70, "one mapped call for 70 images");
    expect(mappedLockDepth == 1 && lockDepth == 0, "registration runs under dyld's lock, then releases it");
    expect(events.size() == 90, "init for the 20 initialized images");
    for (size_t i = 0; i < events.size(); ++i)
      expect(events[i].rfind(i < 70 ? "mapped " : "init ", 0) == 0, "mapped comes before init");
    lifeAfterRegistration();
    expect(events == old, "version 2 is called as the old callbacks are: same images, same order");
    expect(patchCalls == 0, "patches is never called");

    for (uintptr_t version : { 0, 1, 3, 4 }) {
      reset();
      _dyld_objc_callbacks_v2 other = callbacks;
      other.version = version;
      std::string message;
      try { libsystem::_dyld_objc_register_callbacks((const _dyld_objc_callbacks*)&other); }
      catch (const Halt& h) { message = h.message; }
      expect(message.find("only version 2") != std::string::npos, "another version halts with a message");
      expect(events.empty() && dyld::sNotifyObjCMapped == nullptr, "another version registers nothing");
    }

    reset();
    libsystem::gUseDyld3 = true;
    std::string message;
    try { libsystem::_dyld_objc_register_callbacks(asCallbacks); }
    catch (const Halt& h) { message = h.message; }
    libsystem::gUseDyld3 = false;
    expect(message.find("not supported in dyld3 mode") != std::string::npos, "dyld3 mode halts with a message");
    expect(events.empty(), "dyld3 mode registers nothing");
  }

  int main() {
    try { run(); }
    catch (const Halt& h) { printf("FAIL unexpected halt: %s\n", h.message.c_str()); return 1; }
    if ( failures != 0 ) return 1;
    printf("all callback cases pass\n");
    return 0;
  }
CPP

def build_and_run(dir, sources, flags = ['-fblocks'])
  File.write("#{dir}/test.cpp", program(sources) + DRIVER)
  out, status = Open3.capture2e('clang++', '-std=c++17', '-O1', '-w', *flags, '-o', "#{dir}/test", "#{dir}/test.cpp")
  return [false, false, "build failed:\n#{out}"] unless status.success?
  out, status = Open3.capture2e('timeout', '20', "#{dir}/test", rlimit_core: 0)
  [true, status.success?, out]
end

FAULTS = [
  ['version not checked', :apis, 'callbacks->version != 2', 'false'],
  ['batch cut at 64', :apis, '(*sObjCMapped2)(count, infos);', '(*sObjCMapped2)(count > 64 ? 64 : count, infos);'],
  ['wrong path', :apis, 'mh[i], paths[i], NULL, 0, 0', 'mh[i], paths[0], NULL, 0, 0'],
  ['wrong header', :apis, 'mh[i], paths[i], NULL, 0, 0', 'mh[0], paths[i], NULL, 0, 0'],
  ['section metadata set', :apis, 'mh[i], paths[i], NULL, 0, 0',
   'mh[i], paths[i], (_dyld_section_location_info_t)mh[i], 0, 0'],
  ['refs claimed optimized', :apis, 'mh[i], paths[i], NULL, 0, 0', 'mh[i], paths[i], NULL, 1, 0'],
  ['TPRO claimed', :apis, 'mh[i], paths[i], NULL, 0, 0', 'mh[i], paths[i], NULL, 0, 1'],
  ['init without path', :apis, '{ mh, path, NULL, 0, 0 }', '{ mh, NULL, NULL, 0, 0 }'],
  ['unmapped dropped', :apis, 'objcInit2, v2->unmapped', 'objcInit2, NULL'],
  ['patches called', :apis, 'sObjCMapped2	= v2->mapped;',
   'v2->patches(NULL, NULL, NULL, NULL); sObjCMapped2 = v2->mapped;'],
  ['old registration changed', :apis, 'dyld::registerObjCNotifiers(mapped, init, unmapped);',
   'dyld::registerObjCNotifiers(mapped, init, NULL);'],
  ['dyld3 mode ignores the call', :libsystem,
   'dyld3::halt("_dyld_objc_register_callbacks is not supported in dyld3 mode");', 'return;'],
  ['call not forwarded', :libsystem, 'p(callbacks);', ';'],
  ['lock deleted', :libsystem, "DYLD_LOCK_THIS_BLOCK;\n    typedef void (*funcType)(const _dyld_objc_callbacks*);",
   'typedef void (*funcType)(const _dyld_objc_callbacks*);'],
  ['table row compiled out', :apis, %(#if __BLOCKS__\n    {"__dyld_objc_register_callbacks"),
   %(#if 0\n    {"__dyld_objc_register_callbacks")],
  ["caller's struct kept", :apis,
   'static _dyld_objc_notify_init2		sObjCInit2;',
   'static _dyld_objc_notify_init2 sObjCInit2; static const struct _dyld_objc_callbacks_v2* sKept;',
   '(*sObjCMapped2)(count, infos);', '(*sKept->mapped)(count, infos);',
   '(*sObjCInit2)(&info);', '(*sKept->init)(&info);',
   'sObjCMapped2	= v2->mapped;', 'sKept = v2; sObjCMapped2 = v2->mapped;'],
  ['bitfields swapped', :header,
   "dyldObjCRefsOptimized   :  1,\n                                    flags                   : 31;",
   "flags : 31,\n                                    dyldObjCRefsOptimized : 1;"],
].freeze

Dir.mktmpdir do |dir|
  built, ok, out = build_and_run(dir, SOURCES)
  check('callbacks run', built && ok, out)
  FAULTS.each do |name, file, *edits|
    unless edits.each_slice(2).all? { |from, _| SOURCES[file].include?(from) }
      check("fault '#{name}' applies", false)
      next
    end
    faulty = edits.each_slice(2).reduce(SOURCES[file]) { |text, (from, to)| text.sub(from, to) }
    built, ok, out = build_and_run(dir, SOURCES.merge(file => faulty))
    check("fault '#{name}' is caught", built && !ok, built ? nil : out)
  end
  # PowerPC builds include the header with a compiler that has no Blocks.
  guarded = cut(SOURCES[:header], /^#if __BLOCKS__ \/\* the Objective-C runtime that.*?^#endif \/\* __BLOCKS__ \*\/$/m)
  File.write("#{dir}/guarded.h", guarded)
  { '-fblocks' => true, '-fno-blocks' => false }.each do |flag, visible|
    out, status = Open3.capture2e('clang++', '-E', '-P', '-x', 'c++', flag, "#{dir}/guarded.h")
    check("version 2 declarations #{visible ? 'visible' : 'hidden'} with #{flag}",
          status.success? && out.include?('_dyld_objc_register_callbacks') == visible, out)
  end
end

puts($failures.zero? ? 'ALL PASS' : "#{$failures} FAILED")
exit($failures.zero? ? 0 : 1)
