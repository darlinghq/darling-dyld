# How dyld2.cpp applies the patch info override: the actual overrideSplitCacheGotSlots (extracted from src/dyld2.cpp,
# with the cache, the images and halt stubbed, and the real allow-list code of SharedCacheRuntime.cpp behind it).
# Checks that the exporters are the disk images that loadPhase5 recorded as standing in for a cache image (and not an
# allow-listed one), that nothing runs without a cache, without version 4 patch info, without records or without a cache
# image in the process, that the symbols are looked up in the loaded image with dyld's own export lookup, that a second
# pass counts nothing twice, that a reader error halts with the exporter's name, and that exactly one summary line is
# printed per pass (always for an anomaly, otherwise only with the verbose mapping option) and that the verbose option adds one line per patched symbol. It also
# checks where the hook sits: in the bound notification that link() sends (under dyld's lock), before the add-image callbacks, and in neither initializer pass (those
# run after dlopen has released the lock). The reader and the signing are tested in tests/patch-info-v4-override.rb.
# Usage: ruby tests/patch-info-v4-wiring.rb [checkout]
require 'tmpdir'
require 'open3'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
dyld2 = File.read("#{root}/src/dyld2.cpp")
dyld2_h = File.read("#{root}/src/dyld2.h")
runtime = File.read("#{root}/dyld3/SharedCacheRuntime.cpp")
runtime_h = File.read("#{root}/dyld3/SharedCacheRuntime.h")
override_fn = dyld2[/^static struct \{[^}]*\} sSplitCachePatchTotals;.*?^static void overrideSplitCacheGotSlots\(\).*?^\}/m] or abort 'overrideSplitCacheGotSlots missing'
record_struct = dyld2_h[/^\tstruct DiskOverrideOfCacheImage \{.*?^\t\};/m] or abort 'DiskOverrideOfCacheImage missing'
verdicts_decl = dyld2[/^struct GotOverrideVerdicts \{.*?^static std::unordered_map<const ImageLoader\*, GotOverrideVerdicts>& gotOverrideVerdicts\(\)\n\{.*?\n\}/m] or abort 'GotOverrideVerdicts missing'
remove_fn = dyld2[/^void removeImage\(ImageLoader\* image\)\n\{.*?^\}/m] or abort 'removeImage missing'
verdicts_clear = remove_fn[/^\tif \( sGotOverrideVerdicts != nullptr \)\n\t\tsGotOverrideVerdicts->clear\(\);/] or abort 'removeImage does not clear the GOT override verdicts'
allow_list = runtime[/^static const char\* const kSharedCacheServedOverDisk\[\].*?^bool sharedCachePathIsAllowListed\(.*?^\}/m] or abort 'allow-list code missing'
allow_decl = runtime_h[/^struct SharedCacheAllowList \{.*?^\};/m] or abort 'SharedCacheAllowList missing'

# The hook: in the bound notification that ImageLoader::link() sends once the closure is bound, before any callback runs (add-image callbacks and
# objc's mapped callback read and write the cache images' data), and not at the end of link(), after the callbacks.
link_fn = dyld2[/^void link\(ImageLoader\* image, bool forceLazysBound.*?^\}/m] or abort 'link missing'
notify_fn = dyld2[/^static void notifyBatch\(dyld_image_states state, bool preflightOnly\)\n\{.*?^\}/m] or abort 'notifyBatch missing'
# a dlopen's link() sends the bound notification; the links of the launch (linkingMainExecutable) send none, so they run the override at their end
abort 'link() runs the override after the bound notification has gone out' unless link_fn.scan('overrideSplitCacheGotSlots').size == 1 && link_fn =~ /if \( gLinkContext\.linkingMainExecutable \)\s*\n\s*overrideSplitCacheGotSlots\(\);/
hook = notify_fn.index('overrideSplitCacheGotSlots();') or abort 'the bound notification does not run the override'
abort 'the override is not before the callbacks' unless hook < notify_fn.index('notifyBatchPartial(')
abort 'the override is not limited to the bound notification' unless notify_fn[0...hook] =~ /state == dyld_image_state_bound\) && !preflightOnly/
abort 'notifyBatch: the call is not under #ifdef DARLING' unless notify_fn[0...hook].rindex('#ifdef DARLING') && notify_fn[hook..].index('#endif') < notify_fn.index('notifyBatchPartial(')
loader = File.read("#{root}/src/ImageLoader.cpp")
loader_link = loader[/^void ImageLoader::link\(.*?^\}/m] or abort 'ImageLoader::link missing'
steps = ['recursiveBindWithAccounting(', 'this->weakBind(', 'recursiveApplyInterposing(', 'recursiveMakeDataReadOnly(', 'notifyBatch(dyld_image_state_bound'].map { |t| loader_link.index(t) or abort "ImageLoader::link: #{t} missing" }
abort 'ImageLoader::link does not send the bound notification after the binds, weak binds and interposing' unless steps == steps.sort
init_main = dyld2[/^void initializeMainExecutable\(\)\n\{.*?^\}/m] or abort 'initializeMainExecutable missing'
run_init = dyld2[/^void runInitializers\(ImageLoader\* image\)\n\{.*?^\}/m] or abort 'runInitializers missing'
[['initializeMainExecutable', init_main], ['runInitializers', run_init]].each do |name, body|
  abort "#{name} calls overrideSplitCacheGotSlots without dyld's lock (dlopen releases it before the initializers)" if body.include?('overrideSplitCacheGotSlots')
end
# dyld runs no static constructors (DYLD_INITIALIZER_SUPPORT=0), so a file-scope map or set must be a pointer allocated at its first write.
static_maps = dyld2.scan(/^(?:static\s+)?std::(?:unordered_)?(?:map|set)<[^;]*;/m).reject { |d| d.match?(/\)\s*(?:const\s*)?\{/) }
by_value = static_maps.reject { |d| d.match?(/\*\s*s\w+\s*=\s*nullptr\s*;/) }
abort "file-scope std map or set by value in dyld2.cpp: #{by_value.inspect}" unless by_value.empty?
abort 'expected the sSplitCacheClassVerdicts pointer declaration' unless static_maps.any? { |d| d.include?('sSplitCacheClassVerdicts') }
abort 'expected the sGotOverrideVerdicts pointer declaration' unless static_maps.any? { |d| d.include?('sGotOverrideVerdicts') }
puts 'ok   the override runs in the bound notification, before the callbacks, at launch from the links of the main program, and in neither initializer pass'

Dir.mktmpdir('patch-info-v4-wiring-') do |dir|
  File.write("#{dir}/test.cpp", <<~CPP)
    #include <stdint.h>
    #include <stddef.h>
    #include <stdarg.h>
    #include <string.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string>
    #include <vector>
    #include <map>
    #include <unordered_map>
    #include <set>
    #include <unordered_set>
    #include <stdexcept>
    extern "C" { void *_NSConcreteStackBlock[32]; void *_NSConcreteGlobalBlock[32];
                 void _Block_object_assign(void*, const void*, const int) {}
                 void _Block_object_dispose(const void*, const int) {} }
    static int failures = 0;
    #define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\\n", __LINE__, #cond); ++failures; } } while (0)
    struct DyldSharedCache;
    namespace dyld3 {
      #{allow_decl}
      #{allow_list}
      struct SharedCacheLoadInfo { const struct ::DyldSharedCache* loadAddress; };
    }
    struct mach_header { uint32_t cacheIndex = 0; };   // cacheIndex: where the cache lists the image, for the images that are in it
    // The cache: which images it has, whether it has version 4 patch info, and what overridePatchGotSlots does.
    struct DyldSharedCache {
      struct PatchOverrideStats { uint64_t exports, slots, patched, unexplained, missingExports, missingSlots, nilClasses, plainSlots, plainPatched, plainUnexplained, plainMissing, plainClientsRunning; bool alreadyApplied; };
      enum { kPlainClientIgnore = 0, kPlainClientPatch = 1, kPlainClientRunning = 2 };
      typedef void (*DataConstLogFunc)(const char*, ...);
      bool patchInfo = true;
      std::vector<std::string> images = {"/usr/lib/libSystem.B.dylib", "/usr/lib/system/libsystem_kernel.dylib", "/usr/lib/system/libsystem_c.dylib", "/usr/lib/libz.1.dylib", "/usr/lib/system/libsystem_malloc.dylib", "/usr/lib/system/libsystem_platform.dylib"};
      mutable std::vector<uint32_t> calls; mutable std::set<uint32_t> applied;
      const char *error = nullptr;                 // what overridePatchGotSlots returns for index 2
      bool hasPatchInfoV4() const { return patchInfo; }
      const char *getIndexedImagePath(uint32_t i) const { return images[i].c_str(); }
      bool findMachHeaderImageIndex(const mach_header *mh, uint32_t &index) const { index = mh->cacheIndex; return true; }
      // Every image of the cache is a client of every exporter, with one plain location per symbol. Symbols the exporter has in its GOT: two the loaded
      // image defines and one it does not; index 4 has two unexplained slots, and index 5 only a refused plain location, per client to patch.
      const char *overridePatchGotSlots(uint32_t index, bool (^resolve)(const char *symbol, uint64_t *address), int (^clientAction)(uint32_t), DataConstLogFunc logFunc, PatchOverrideStats *s) const {
        calls.push_back(index); logOn.push_back(logFunc != nullptr); actionNull.push_back(clientAction == nullptr);
        memset(s, 0, sizeof *s);
        const bool wasApplied = applied.count(index) != 0;
        if (wasApplied) { s->alreadyApplied = true; if (!clientAction) return nullptr; }
        else { if (index == 2 && error) return error; applied.insert(index); }
        uint64_t patchClients = 0;
        if (clientAction) for (uint32_t c = 0; c < images.size(); ++c) { const int a = clientAction(c); patchClients += a == kPlainClientPatch; if (a == kPlainClientRunning && !wasApplied) ++s->plainClientsRunning; }
        patchedClients.push_back(patchClients);
        if (index == 5) { if (!wasApplied) { s->exports = 1; s->slots = 1; s->patched = 1; } s->plainSlots = 2 * patchClients; s->plainPatched = patchClients; s->plainUnexplained = patchClients; return nullptr; }
        if (index == 4) { if (!wasApplied) { s->exports = 1; s->slots = 2; s->unexplained = 2; } s->plainSlots = patchClients; s->plainUnexplained = patchClients; return nullptr; }
        // the real reader hands out the same pointer into the cache's string table for an export on every call
        std::vector<const char *> names;
        if (extraFirst) for (const std::string &extra : extraNames) names.push_back(extra.c_str());
        for (const char *base : {"_open", "_close", "_nosuchsymbol"}) names.push_back(base);
        if (!extraFirst) for (const std::string &extra : extraNames) names.push_back(extra.c_str());
        for (const char *name : names) {
          uint64_t address = 0;
          if (wasApplied && patchClients == 0) break;
          const bool found = resolve(name, &address);
          if (found) lastAddress[name] = address; else failed.push_back(name);
          if (!wasApplied) { ++s->exports; s->slots += 2; if (found) s->patched += 2; else { ++s->missingExports; s->missingSlots += 2; } }
          s->plainSlots += patchClients; (found ? s->plainPatched : s->plainMissing) += patchClients;
        }
        return nullptr;
      }
      bool extraFirst = false; std::vector<std::string> extraNames; mutable std::vector<std::string> failed; bool failedHas(const char *n) const { for (const std::string &f : failed) if (f == n) return true; return false; } mutable std::map<std::string, uint64_t> lastAddress; mutable std::vector<bool> logOn, actionNull; mutable std::vector<uint64_t> patchedClients;
    };
    struct ImageLoader {
      struct LinkContext { bool verboseMapping = false; bool linkingMainExecutable = false; };
      std::string install, path; bool inCache = false; bool neverUnload = false; mach_header header;
      const mach_header *machHeader() const { return &header; }
      std::map<std::string, uintptr_t> exports;
      void setNeverUnload() { neverUnload = true; }
      std::vector<const ImageLoader*> reExports;
      void forEachReExportDependent(void (^callback)(const ImageLoader*, bool&)) const { bool stop = false; for (const ImageLoader* d : reExports) { callback(d, stop); if (stop) break; } }
      const char *getInstallPath() const { return install.c_str(); }
      const char *getPath() const { return path.c_str(); }
      bool inSharedCache() const { return inCache; }
      // the real lookup is ImageLoader::findExportedSymbolAddress (searchReExports, resolvers run for a GOT pointer)
      bool findExportedSymbolAddress(const LinkContext &, const char *name, const ImageLoader *requestor, int ordinal, bool runResolver, const ImageLoader **foundIn, uintptr_t *address) const {
        if (requestor != nullptr || ordinal != -1 || !runResolver) return false;
        auto it = exports.find(name); if (it == exports.end()) return false;
        *foundIn = this; *address = it->second; return true;
      }
    };
    namespace dyld {
      #{record_struct}
      ImageLoader::LinkContext gLinkContext;
      dyld3::SharedCacheLoadInfo sSharedCacheLoadInfo = {nullptr};
      std::vector<ImageLoader*> sAllImages;
      void* sNotifyObjCMapped = nullptr;
      ImageLoader* sMainExecutable = nullptr;
      std::vector<DiskOverrideOfCacheImage> sDiskOverridesOfCacheImages;
      std::vector<std::string> logged;
      struct { bool libSystemInitialized = false; } processInfo; auto* gProcessInfo = &processInfo;   // false: the launch, where no verdict is kept
      #{verdicts_decl}
      static void removeImageVerdicts() { #{verdicts_clear} }   // the statement of removeImage, from its own text
      void log(const char *format, ...) { char buffer[512]; va_list a; va_start(a, format); vsnprintf(buffer, sizeof buffer, format, a); va_end(a); logged.push_back(buffer); }
      const char *mkstringf(const char *format, ...) { static char buffer[512]; va_list a; va_start(a, format); vsnprintf(buffer, sizeof buffer, format, a); va_end(a); return buffer; }
      void halt(const char *message) { throw std::runtime_error(message); }
      #{override_fn}
    }
    using namespace dyld;

    static ImageLoader *image(const char *install, bool inCache = false) {
      ImageLoader *i = new ImageLoader; i->install = install; i->path = std::string("/prefix") + install; i->inCache = inCache;
      for (uint32_t n = 0; n != DyldSharedCache().images.size(); ++n) if (DyldSharedCache().images[n] == install) i->header.cacheIndex = n;
      i->exports = {{"_open", 0x1000}, {"_close", 0x2000}}; return i;   // _nosuchsymbol is not exported
    }
    // a disk image standing in for cache image `index`, as loadPhase5 records it
    static void shadow(const char *install, uint32_t index) { ImageLoader *i = image(install); sAllImages.push_back(i); sDiskOverridesOfCacheImages.push_back({i, index}); }
    static void reset(DyldSharedCache &cache) { sAllImages.clear(); sDiskOverridesOfCacheImages.clear(); cache.calls.clear(); cache.applied.clear(); cache.lastAddress.clear(); cache.failed.clear(); cache.extraNames.clear(); cache.extraFirst = false; delete sSplitCacheClassVerdicts; sSplitCacheClassVerdicts = nullptr; delete sGotOverrideVerdicts; sGotOverrideVerdicts = nullptr; processInfo.libSystemInitialized = false; gLinkContext.linkingMainExecutable = false; sNotifyObjCMapped = nullptr; cache.logOn.clear(); cache.actionNull.clear(); cache.patchedClients.clear(); sCacheImagesSeen.clear(); sCacheExportersDone.clear(); cache.error = nullptr; cache.patchInfo = true; logged.clear(); }
    static unsigned summaries() { unsigned n = 0; for (const std::string &l : logged) n += l.find("split cache GOT override: patched=") != std::string::npos; return n; }

    int main() {
      DyldSharedCache cache;
      // --- no cache, no patch info, no records, no cache image in the process: nothing is touched, not even a lookup ---
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1); sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      overrideSplitCacheGotSlots();
      CHECK(cache.calls.empty() && logged.empty());
      sSharedCacheLoadInfo.loadAddress = &cache;
      cache.patchInfo = false;
      overrideSplitCacheGotSlots();
      CHECK(cache.calls.empty() && logged.empty());
      cache.patchInfo = true;
      sDiskOverridesOfCacheImages.clear();
      overrideSplitCacheGotSlots();
      CHECK(cache.calls.empty() && logged.empty());                       // nothing is shadowed
      reset(cache); shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls.empty() && logged.empty());                       // no image of the cache is loaded: nothing to fix, no mapping is touched

      // --- the exporters are the recorded disk images; an allow-listed cache path is never overridden ---
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/libz.1.dylib", 3);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls == std::vector<uint32_t>{1});
      CHECK(cache.lastAddress.size() == 2 && cache.lastAddress["_open"] == 0x1000 && cache.lastAddress["_close"] == 0x2000);   // the loaded image's addresses
      CHECK(logged.empty());                                              // a symbol Darling lacks is normal: no line without the verbose mapping option

      // --- a second pass (the next link) does not count the same exporter twice, a new one is added ---
      shadow("/usr/lib/libSystem.B.dylib", 0);
      overrideSplitCacheGotSlots();
      CHECK((cache.calls == std::vector<uint32_t>{1, 1, 0}));
      CHECK(logged.empty());

      // --- an anomaly (slots refused for their encoding or kind) is always reported, once, with the cumulative totals ---
      shadow("/usr/lib/system/libsystem_malloc.dylib", 4);
      overrideSplitCacheGotSlots();
      // libz was seen by the first pass: a stand-in that appears later leaves its plain locations alone (libSystem and malloc patch none)
      CHECK(summaries() == 1 && logged.size() == 1 && logged[0].find("patched=8 missing=4 unexplained=2 nilClasses=0 plain-patched=2 plain-missing=1 plain-unexplained=0") != std::string::npos);
      logged.clear();
      overrideSplitCacheGotSlots();
      CHECK(logged.empty());                                              // nothing new, nothing to say
      CHECK(cache.actionNull.back());                                     // an exporter that is done and no new client: not even the plain check is asked for
      // a dlopen loads a cache image (libsystem_c, index 2) and a stand-in for libsystem_platform (index 5): the new image is patched for every
      // exporter, the old ones included, before it runs; a plain location refused for its encoding is an anomaly too, even when no GOT slot is
      cache.calls.clear(); cache.patchedClients.clear(); cache.actionNull.clear();
      sAllImages.push_back(image("/usr/lib/system/libsystem_c.dylib", true));
      shadow("/usr/lib/system/libsystem_platform.dylib", 5);
      overrideSplitCacheGotSlots();
      CHECK((cache.calls == std::vector<uint32_t>{1, 0, 4, 5}) && (cache.patchedClients == std::vector<uint64_t>{1, 1, 1, 1}));   // exactly one client to patch each: libsystem_c
      CHECK(summaries() == 1 && logged.size() == 1 && logged[0].find("patched=9 missing=4 unexplained=2 nilClasses=0 plain-patched=7 plain-missing=3 plain-unexplained=2") != std::string::npos);
      logged.clear();
      // the images seen are not patched again, however many passes
      cache.calls.clear(); cache.actionNull.clear();
      overrideSplitCacheGotSlots();
      CHECK((cache.actionNull == std::vector<bool>{true, true, true, true}) && logged.empty());
      // under the verbose mapping option a stand-in that comes after the images ran says how many keep the cache's pointers
      gLinkContext.verboseMapping = true; logged.clear();
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      sDiskOverridesOfCacheImages.pop_back(); sDiskOverridesOfCacheImages.erase(sDiskOverridesOfCacheImages.begin());   // keep only a new exporter: libSystem.B
      cache.applied.erase(0);
      sCacheExportersDone[0] = false;
      overrideSplitCacheGotSlots();
      { unsigned running = 0; for (const std::string &l : logged) running += l.find("2 cache image(s) in the process have run already") != std::string::npos; CHECK(running == 1); }
      gLinkContext.verboseMapping = false;

      // --- a launch with an inserted library: nothing has run between its passes, so a stand-in that a later link() brings in patches the
      // plain locations of the images that an earlier pass saw (after the launch the same pass leaves them alone), and the exporter
      // that is done is not entered again for them ---
      for (bool launching : {true, false}) {
        reset(cache); gLinkContext.linkingMainExecutable = launching;
        sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
        overrideSplitCacheGotSlots();                                      // link(main): libz is loaded, exporter 1 is new
        cache.calls.clear(); cache.patchedClients.clear(); cache.actionNull.clear();
        shadow("/usr/lib/system/libsystem_c.dylib", 2);
        overrideSplitCacheGotSlots();                                      // link(inserted library) brings in exporter 2
        CHECK(cache.calls == (std::vector<uint32_t>{1, 2}));
        CHECK(cache.patchedClients == (launching ? std::vector<uint64_t>{1} : std::vector<uint64_t>{0}));
        CHECK(cache.actionNull == (std::vector<bool>{true, false}));
        gLinkContext.linkingMainExecutable = false;
      }

      // --- while launching, an exporter that is done is entered only for the images that are new ---
      reset(cache); gLinkContext.linkingMainExecutable = true;
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      overrideSplitCacheGotSlots();
      cache.patchedClients.clear();
      sAllImages.push_back(image("/usr/lib/system/libsystem_c.dylib", true));        // a later link() of the launch loads a second cache image
      overrideSplitCacheGotSlots();
      CHECK(cache.patchedClients == (std::vector<uint64_t>{1}));
      gLinkContext.linkingMainExecutable = false;

      // --- a class that the launch pass found in another image stays there for a client that a dlopen brings in after objc registered ---
      reset(cache); gLinkContext.linkingMainExecutable = true;
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      ImageLoader *definer = image("/usr/lib/libdefiner.dylib"); definer->exports["_OBJC_CLASS_$_Moved"] = 0x4000; sAllImages.push_back(definer);
      cache.extraNames = {"_OBJC_CLASS_$_Moved"};
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress.count("_OBJC_CLASS_$_Moved") && !cache.failedHas("_OBJC_CLASS_$_Moved"));
      gLinkContext.linkingMainExecutable = false; sNotifyObjCMapped = (void *)1;
      sAllImages.push_back(image("/usr/lib/system/libsystem_c.dylib", true));      // the dlopen's new client
      cache.lastAddress.clear(); cache.patchedClients.clear(); cache.failed.clear();
      overrideSplitCacheGotSlots();
      CHECK(cache.patchedClients == (std::vector<uint64_t>{1}));                       // the done exporter is entered for the one new client
      CHECK(cache.lastAddress.count("_OBJC_CLASS_$_Moved") && !cache.failedHas("_OBJC_CLASS_$_Moved"));
      sNotifyObjCMapped = nullptr;

      // --- the verdict is per exporter: two stand-ins asked for the same class name (the same pointer), one defines it, one does not ---
      reset(cache); sNotifyObjCMapped = (void *)1;                                    // no fallback to other images: each answer is the stand-in's own
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      ImageLoader *definesIt = image("/usr/lib/system/libsystem_kernel.dylib"); definesIt->exports["_OBJC_CLASS_$_Shared"] = 0x5000;
      sAllImages.push_back(definesIt); sDiskOverridesOfCacheImages.push_back({definesIt, 1});
      shadow("/usr/lib/system/libsystem_c.dylib", 2);
      cache.extraNames = {"_OBJC_CLASS_$_Shared"};
      overrideSplitCacheGotSlots();
      { unsigned failures2 = 0; for (const std::string &f : cache.failed) failures2 += f == "_OBJC_CLASS_$_Shared"; CHECK(failures2 == 1 && cache.lastAddress.count("_OBJC_CLASS_$_Shared")); }
      sNotifyObjCMapped = nullptr;

      // --- the summary counts each class without a definer once, however many passes and clients meet it ---
      reset(cache); gLinkContext.verboseMapping = true;
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      ImageLoader *definer2 = image("/usr/lib/libdefiner.dylib"); definer2->exports["_OBJC_CLASS_$_Found"] = 0x4000; sAllImages.push_back(definer2);
      cache.extraNames = {"_OBJC_CLASS_$_Found", "_OBJC_CLASS_$_Gone"};
      overrideSplitCacheGotSlots();
      CHECK(summaries() == 1 && logged.back().find("nilClasses=1 ") != std::string::npos);
      logged.clear();
      gLinkContext.linkingMainExecutable = false;
      sAllImages.push_back(image("/usr/lib/system/libsystem_c.dylib", true));
      overrideSplitCacheGotSlots();
      CHECK(summaries() == 1 && logged.back().find("nilClasses=1 ") != std::string::npos);
      gLinkContext.verboseMapping = false;

      // --- the verbose mapping option: one line per patched symbol and the summary; none without it ---
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      ImageLoader *kernel = image("/usr/lib/system/libsystem_kernel.dylib"); kernel->exports["_nosuchsymbol"] = 0x3000;
      sAllImages.push_back(kernel); sDiskOverridesOfCacheImages.push_back({kernel, 1});
      overrideSplitCacheGotSlots();
      CHECK(logged.empty() && cache.calls.size() == 1);
      cache.applied.clear(); gLinkContext.verboseMapping = true;
      overrideSplitCacheGotSlots();
      unsigned patchedLines = 0; bool sawOpen = false;
      for (const std::string &l : logged) { patchedLines += l.rfind("dyld: patched ", 0) == 0; sawOpen |= l == "dyld: patched /usr/lib/system/libsystem_kernel.dylib _open -> /prefix/usr/lib/system/libsystem_kernel.dylib\\n"; }
      CHECK(patchedLines == 3 && sawOpen && summaries() == 1 && logged.size() == 4);
      logged.clear(); cache.applied.clear(); kernel->exports.erase("_nosuchsymbol");
      overrideSplitCacheGotSlots();
      bool sawMissing = false; patchedLines = 0;
      for (const std::string &l : logged) { sawMissing |= l.find("_nosuchsymbol") != std::string::npos && l.find("does not export") != std::string::npos; patchedLines += l.rfind("dyld: patched ", 0) == 0; }
      CHECK(sawMissing && patchedLines == 2 && summaries() == 1);
      gLinkContext.verboseMapping = false;

      // --- an objc class the stand-in lacks is looked for in other images only until objc has registered: then a cache image's uses must not move ---
      for (int registered = 0; registered < 2; ++registered) {
        reset(cache); sNotifyObjCMapped = registered ? (void *)1 : nullptr;
        sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
        ImageLoader *classDefiner = image("/usr/lib/libdefiner.dylib"); classDefiner->exports["_OBJC_CLASS_$_Moved"] = 0x4000; sAllImages.push_back(classDefiner);
        cache.extraNames = {"_OBJC_CLASS_$_Moved"};
        overrideSplitCacheGotSlots();
        if (registered) CHECK(cache.lastAddress.count("_OBJC_CLASS_$_Moved") == 0 && cache.failedHas("_OBJC_CLASS_$_Moved") && cache.lastAddress.count("_open") == 1);   // the class stays (nil or the cache's)
        else CHECK(cache.lastAddress["_OBJC_CLASS_$_Moved"] == 0x4000);                                                                                                  // before registration it moves to the definer
      }
      sNotifyObjCMapped = nullptr;

      // --- an export that is not in the stand-in is taken from the siblings that its umbrella re-exports (Darling's reallocf is in libsystem_c, not libsystem_malloc) ---
      // the stand-in (cache image 1) lacks _close; libSystem.B re-exports it, a sibling defining _close, and a sibling that does not
      auto familyCase = [&](bool umbrellaInCache, ImageLoader *sibling, ImageLoader *other) {
        reset(cache);
        sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        ImageLoader *standIn = image("/usr/lib/system/libsystem_malloc.dylib"); standIn->exports.erase("_close"); other->exports.clear();
        ImageLoader *umbrella = image("/usr/lib/libSystem.B.dylib"); umbrella->inCache = umbrellaInCache;
        umbrella->reExports = {other, standIn, sibling};
        sAllImages.push_back(sibling); sAllImages.push_back(other); sAllImages.push_back(umbrella); sAllImages.push_back(standIn);
        sDiskOverridesOfCacheImages.push_back({standIn, 1});
        overrideSplitCacheGotSlots();
      };
      auto sibling = [&](const char *install, uintptr_t close) { ImageLoader *i = image(install); i->exports = {{"_close", close}}; return i; };
      familyCase(false, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
      CHECK(cache.lastAddress.size() == 2 && cache.lastAddress["_open"] == 0x1000);
      CHECK(cache.lastAddress["_close"] == 0x5000);                                           // the sibling's definition
      CHECK(logged.empty());
      gLinkContext.verboseMapping = true;
      familyCase(false, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
      bool sawSibling = false; for (const std::string &l : logged) sawSibling |= l == "dyld: patched /usr/lib/system/libsystem_malloc.dylib _close -> /prefix/usr/lib/system/libsystem_c.dylib\\n";
      CHECK(sawSibling);                                                                      // the line names the image that defines it
      gLinkContext.verboseMapping = false;
      // the stand-in's own definition wins over a sibling's
      { familyCase(false, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
        sAllImages.back()->exports["_close"] = 0x2222; cache.applied.clear(); cache.lastAddress.clear(); overrideSplitCacheGotSlots();
        CHECK(cache.lastAddress["_close"] == 0x2222); }
      // two siblings define the symbol: the first in the umbrella's re-export order wins, as in dyld's own override
      { familyCase(false, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
        ImageLoader *umbrella = nullptr, *first = nullptr; for (ImageLoader *i : sAllImages) { if (i->install == "/usr/lib/libSystem.B.dylib") umbrella = i; if (i->install == "/usr/lib/system/libsystem_info.dylib") first = i; }
        first->exports["_close"] = 0x6000; cache.applied.clear(); cache.lastAddress.clear(); overrideSplitCacheGotSlots();
        CHECK(cache.lastAddress["_close"] == 0x6000);                                         // libsystem_info is listed before libsystem_c
        std::swap(umbrella->reExports[0], umbrella->reExports[2]); cache.applied.clear(); cache.lastAddress.clear(); overrideSplitCacheGotSlots();
        CHECK(cache.lastAddress["_close"] == 0x5000); }
      // only an umbrella that re-exports the stand-in counts: with the umbrella no longer re-exporting it, nothing is borrowed
      familyCase(false, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
      cache.applied.clear(); cache.lastAddress.clear();
      for (ImageLoader *i : sAllImages) if (i->install == "/usr/lib/libSystem.B.dylib") i->reExports.erase(i->reExports.begin() + 1);
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress.size() == 1 && cache.lastAddress.count("_close") == 0);         // the cache keeps its pointer
      // a sibling or an umbrella that is a cache image is never a source (the cache's own definition is what is already there)
      { ImageLoader *c = sibling("/usr/lib/system/libsystem_c.dylib", 0x5000); c->inCache = true; familyCase(false, c, image("/usr/lib/system/libsystem_info.dylib")); }
      CHECK(cache.lastAddress.count("_close") == 0);
      familyCase(true, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
      CHECK(cache.lastAddress.count("_close") == 0);

      // --- one pass, two stand-ins: the siblings found for the first are not the second's (it has no umbrella) ---
      { reset(cache); sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        ImageLoader *standA = image("/usr/lib/system/libsystem_malloc.dylib"); standA->exports.erase("_close");
        ImageLoader *standB = image("/usr/lib/system/libsystem_c.dylib"); standB->exports.erase("_close");
        ImageLoader *sib = sibling("/usr/lib/system/libsystem_info.dylib", 0x5000);
        ImageLoader *umbrella = image("/usr/lib/libSystem.B.dylib"); umbrella->reExports = {standA, sib};
        for (ImageLoader *i : {sib, umbrella, standA, standB}) sAllImages.push_back(i);
        sDiskOverridesOfCacheImages.push_back({standA, 1}); sDiskOverridesOfCacheImages.push_back({standB, 2});
        gLinkContext.verboseMapping = true;
        overrideSplitCacheGotSlots();
        gLinkContext.verboseMapping = false;
        bool aGotClose = false, bGotClose = false;
        for (const std::string &l : logged) { aGotClose |= l.find("libsystem_malloc.dylib _close ->") != std::string::npos; bGotClose |= l.find("libsystem_c.dylib _close ->") != std::string::npos; }
        CHECK(aGotClose && !bGotClose); }

      // --- two umbrellas re-export the same stand-in: the siblings of the one that comes first in sAllImages win ---
      auto twoUmbrellas = [&](bool firstUmbrellaFirst, uintptr_t closeOfS1, uintptr_t closeOfS2) {
        reset(cache); sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        ImageLoader *standIn = image("/usr/lib/system/libsystem_malloc.dylib"); standIn->exports.erase("_close");
        ImageLoader *s1 = sibling("/usr/lib/system/libsystem_info.dylib", closeOfS1), *s2 = sibling("/usr/lib/system/libsystem_c.dylib", closeOfS2);
        if (closeOfS1 == 0) s1->exports.clear();
        if (closeOfS2 == 0) s2->exports.clear();
        ImageLoader *u1 = image("/usr/lib/libSystem.B.dylib"), *u2 = image("/usr/lib/libSystem.C.dylib");
        u1->reExports = {standIn, s1}; u2->reExports = {standIn, s2};
        for (ImageLoader *i : {s1, s2}) sAllImages.push_back(i);
        if (firstUmbrellaFirst) { sAllImages.push_back(u1); sAllImages.push_back(u2); } else { sAllImages.push_back(u2); sAllImages.push_back(u1); }
        sAllImages.push_back(standIn); sDiskOverridesOfCacheImages.push_back({standIn, 1});
        overrideSplitCacheGotSlots();
      };
      twoUmbrellas(true, 0x5000, 0x7000);  CHECK(cache.lastAddress["_close"] == 0x5000);
      twoUmbrellas(false, 0x5000, 0x7000); CHECK(cache.lastAddress["_close"] == 0x7000);
      twoUmbrellas(true, 0, 0x7000);       CHECK(cache.lastAddress["_close"] == 0x7000);   // only the later umbrella's sibling defines it
      twoUmbrellas(true, 0x5000, 0);       CHECK(cache.lastAddress["_close"] == 0x5000);   // only the earlier umbrella's sibling defines it

      // --- the verdicts of a stand-in are kept across passes once libSystem is initialized: the stand-in's exports are changed between the passes to tell a
      // remembered answer from a new lookup (a real image's exports never change) ---
      auto memoCase = [&](ImageLoader *&standIn, ImageLoader *&umbrella, ImageLoader *&sib) {
        reset(cache); processInfo.libSystemInitialized = true;
        sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        standIn = image("/usr/lib/system/libsystem_malloc.dylib");
        sib = sibling("/usr/lib/system/libsystem_c.dylib", 0x5000);
        umbrella = image("/usr/lib/libSystem.B.dylib"); umbrella->reExports = {standIn, sib};
        for (ImageLoader *i : {sib, umbrella, standIn}) sAllImages.push_back(i);
        sDiskOverridesOfCacheImages.push_back({standIn, 1});
        overrideSplitCacheGotSlots();                                  // _open, _close: the stand-in's; _nosuchsymbol: nobody's
        CHECK(cache.lastAddress["_open"] == 0x1000 && cache.failedHas("_nosuchsymbol"));
        cache.applied.clear(); cache.lastAddress.clear(); cache.failed.clear();
      };
      ImageLoader *m1, *m2, *m3;
      // a hit is remembered: the second pass does not look again
      memoCase(m1, m2, m3);
      m1->exports["_open"] = 0x9999;
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_open"] == 0x1000 && gotOverrideVerdicts().size() == 1);
      // a miss is remembered too
      memoCase(m1, m2, m3);
      m1->exports["_nosuchsymbol"] = 0x3000;
      overrideSplitCacheGotSlots();
      CHECK(cache.failedHas("_nosuchsymbol") && cache.lastAddress.count("_nosuchsymbol") == 0);
      // a sibling that comes or goes drops the verdicts of that stand-in, the hits (an earlier definer) and the misses alike
      memoCase(m1, m2, m3);
      m1->exports["_nosuchsymbol"] = 0x3000;
      ImageLoader *earlier = sibling("/usr/lib/system/libsystem_info.dylib", 0x6000); earlier->exports["_open"] = 0x7000;
      sAllImages.push_back(earlier); m2->reExports = {m1, earlier, m3};
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_nosuchsymbol"] == 0x3000 && !cache.failedHas("_nosuchsymbol") && cache.lastAddress["_open"] == 0x1000);
      cache.applied.clear(); cache.lastAddress.clear(); m2->reExports = {m1, m3};   // and back: still re-resolved
      m1->exports.erase("_open");
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress.count("_open") == 0 && cache.failedHas("_open"));
      // the other siblings change nothing for a stand-in they do not belong to: a second stand-in keeps its own verdicts
      memoCase(m1, m2, m3);
      ImageLoader *other = image("/usr/lib/system/libsystem_kernel.dylib"); other->exports.clear(); sAllImages.push_back(other); sDiskOverridesOfCacheImages.push_back({other, 2});
      m1->exports["_open"] = 0x9999;                                  // a changed export tells a kept verdict from a new lookup
      overrideSplitCacheGotSlots();
      CHECK(gotOverrideVerdicts().size() == 2);
      CHECK(cache.lastAddress["_open"] == 0x1000 && gotOverrideVerdicts()[m1].hits.size() == 2);   // m1's own verdicts survive
      // unloading an image clears every verdict
      cache.applied.clear(); cache.lastAddress.clear(); m1->exports["_open"] = 0x9999;
      removeImageVerdicts();
      CHECK(gotOverrideVerdicts().empty());
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_open"] == 0x9999);
      // while launching (libSystem not initialized) nothing is kept: the next pass looks again
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      ImageLoader *launched = image("/usr/lib/system/libsystem_malloc.dylib"); sAllImages.push_back(launched); sDiskOverridesOfCacheImages.push_back({launched, 1});
      overrideSplitCacheGotSlots();
      CHECK(gotOverrideVerdicts().empty());
      launched->exports["_open"] = 0x9999; cache.applied.clear();
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_open"] == 0x9999);

      // a class queried before a non-class symbol still invalidates verdicts when siblings change
      memoCase(m1, m2, m3);
      ImageLoader *newSib = sibling("/usr/lib/system/libsystem_info.dylib", 0x6000); newSib->exports["_nosuchsymbol"] = 0x8000;
      sAllImages.push_back(newSib); m2->reExports = {m1, newSib, m3};
      cache.extraFirst = true; cache.extraNames = {"_OBJC_CLASS_$_BeforeMiss"};
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_nosuchsymbol"] == 0x8000 && !cache.failedHas("_nosuchsymbol") && newSib->neverUnload);
      // another image supplying a class before objc registers must also be pinned neverUnload
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      ImageLoader *clsProv = image("/usr/lib/libdefiner.dylib"); clsProv->exports["_OBJC_CLASS_$_Pinned"] = 0x4200; sAllImages.push_back(clsProv);
      cache.extraNames = {"_OBJC_CLASS_$_Pinned"};
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_OBJC_CLASS_$_Pinned"] == 0x4200 && clsProv->neverUnload);

      // --- a reader error halts, naming the exporter and the reason ---
      reset(cache);
      cache.error = "patch info is damaged";
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/system/libsystem_c.dylib", 2);
      bool threw = false;
      try { overrideSplitCacheGotSlots(); } catch (const std::runtime_error &e) { threw = true; CHECK(strstr(e.what(), "libsystem_c.dylib") && strstr(e.what(), "patch info is damaged")); }
      CHECK(threw);
      printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
      return failures != 0;
    }
  CPP
  out, st = Open3.capture2e('clang++', '-std=c++17', '-fblocks', '-Wno-everything', "#{dir}/test.cpp", '-o', "#{dir}/test")
  abort out unless st.success?
  out, st = Open3.capture2e("#{dir}/test")
  puts out
  abort 'patch info v4 wiring test failed' unless st.success? && out.include?('RESULT ok')
  puts 'PASS patch info override wiring in dyld2.cpp'
end
