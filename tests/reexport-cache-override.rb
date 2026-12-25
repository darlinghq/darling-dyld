# Host test for the non-split (v1/v2) cached LC_REEXPORT_DYLIB override walk in
# src/ImageLoaderMachOCompressed.cpp. Extracts cachedImageHasDiskOverride,
# collectCachedReExportChildren, and the override block in doBind verbatim, then
# compiles and runs them against minimal stubs.
# Usage: ruby tests/reexport-cache-override.rb [checkout]
require 'tmpdir'
require 'open3'

root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
src = File.read("#{root}/src/ImageLoaderMachOCompressed.cpp")

has_override_fn = src[/^static bool cachedImageHasDiskOverride\(uint32_t cacheImageNum\)\n\{.*?^\}/m] or
  abort 'cachedImageHasDiskOverride missing'
collect_fn = src[/^static void collectCachedReExportChildren\(.*?^\}/m] or
  abort 'collectCachedReExportChildren missing'
dobind_block = src[/^\t\/\/ See if this dylib overrides something in the dyld cache\n.*?\n\t\}\n\n\t\/\/ set up dyld entry points in image/m] or
  abort 'doBind cache override block missing'
dobind_block = dobind_block.sub(/\n\n\t\/\/ set up dyld entry points in image\z/, '')

Dir.mktmpdir('reexport-cache-override-') do |dir|
  File.write("#{dir}/test.cpp", <<~CPP)
    #include <stdint.h>
    #include <stddef.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string>
    #include <vector>
    #include <map>
    #include <set>
    #include <tuple>
    extern "C" {
      void* _NSConcreteStackBlock[32];
      void* _NSConcreteGlobalBlock[32];
      void _Block_object_assign(void*, const void*, const int) {}
      void _Block_object_dispose(const void*, const int) {}
    }

    static int failures = 0;
    #define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\\n", __LINE__, #cond); ++failures; } } while (0)

    typedef int mach_port_t;
    static mach_port_t mach_task_self() { return 0; }

    namespace dyld3 {
      namespace closure {
        typedef uint32_t ImageNum;
        struct Image {
          enum class LinkKind { regular = 0, weak = 1, upward = 2, reExport = 3 };
          struct Dep { LinkKind kind; ImageNum num; };
          ImageNum num = 0;
          std::vector<Dep> deps;
          ImageNum imageNum() const { return num; }
          void forEachDependentImage(void (^handler)(uint32_t, LinkKind, ImageNum, bool&)) const {
            bool stop = false;
            for (uint32_t i = 0; i < deps.size() && !stop; ++i)
              handler(i, deps[i].kind, deps[i].num, stop);
          }
        };
        struct ImageArray {
          uint32_t start = 1;
          std::vector<Image*> images;
          size_t startImageNum() const { return start; }
          uint32_t imageCount() const { return (uint32_t)images.size(); }
          const Image* imageForNum(ImageNum num) const {
            if (num < start || (num - start) >= images.size()) return nullptr;
            return images[num - start];
          }
        };
      }
    }

    struct DyldSharedCache {
      struct Header { bool builtFromChainedFixups = true; } header;
      typedef void (*DataConstLogFunc)(const char*, ...);
      struct DataConstLazyScopedWriter {
        DataConstLazyScopedWriter(const DyldSharedCache*, mach_port_t, DataConstLogFunc) {}
      };
      dyld3::closure::ImageArray* array = nullptr;
      std::map<uint32_t, std::vector<std::pair<uint32_t, std::string>>> exportsByIndex;
      const dyld3::closure::ImageArray* cachedDylibsImageArray() const { return array; }
      void forEachPatchableExport(uint32_t imageIndex, void (^handler)(uint32_t, const char*)) const {
        auto it = exportsByIndex.find(imageIndex);
        if (it == exportsByIndex.end()) return;
        for (const auto& entry : it->second)
          handler(entry.first, entry.second.c_str());
      }
    };

    struct ImageLoader {
      struct LinkContext {
        const DyldSharedCache* dyldCache = nullptr;
        bool verboseMapping = false;
      };
      uint32_t overrideNum = 0;
      std::map<std::string, uintptr_t> exports;
      std::vector<const ImageLoader*> reExportDeps;
      bool overridesCachedDylib(uint32_t& num) const { num = overrideNum; return num != 0; }
      bool findExportedSymbolAddress(const LinkContext&, const char* name, const ImageLoader*, int, bool,
                                     const ImageLoader** foundIn, uintptr_t* addr) const {
        auto it = exports.find(name);
        if (it == exports.end()) return false;
        if (foundIn) *foundIn = this;
        if (addr) *addr = it->second;
        return true;
      }
      void forEachReExportDependent(void (^handler)(const ImageLoader*, bool&)) const {
        bool stop = false;
        for (const ImageLoader* dep : reExportDeps) {
          handler(dep, stop);
          if (stop) break;
        }
      }
      void runOverride(const LinkContext& context, const ImageLoader* reExportParent);
    };

    namespace dyld {
      static std::vector<ImageLoader*> sImages;
      void log(const char*, ...) {}
      uint32_t getImageCount() { return (uint32_t)sImages.size(); }
      ImageLoader* getIndexedImage(uint32_t i) { return (i < sImages.size()) ? sImages[i] : nullptr; }
    }

    static std::vector<std::tuple<uint32_t, uint32_t, std::string, uintptr_t>> gPatched;
    static void patchCacheUsesOf(const ImageLoader::LinkContext&, const dyld3::closure::Image* overriddenImage,
                                 uint32_t cacheOffsetOfImpl, const char* symbolName, uintptr_t newImpl,
                                 DyldSharedCache::DataConstLazyScopedWriter&) {
      gPatched.emplace_back(overriddenImage->imageNum(), cacheOffsetOfImpl, symbolName, newImpl);
    }

    #{has_override_fn}
    #{collect_fn}

    void ImageLoader::runOverride(const LinkContext& context, const ImageLoader* reExportParent) {
    #{dobind_block}
    }

    using dyld3::closure::Image;
    using dyld3::closure::ImageArray;
    using LinkKind = Image::LinkKind;

    struct Harness {
      DyldSharedCache cache;
      ImageArray array;
      std::vector<Image> imgs;
      ImageLoader::LinkContext ctx;
      void setup(uint32_t start, size_t count) {
        gPatched.clear();
        dyld::sImages.clear();
        cache = DyldSharedCache{};
        array = ImageArray{};
        array.start = start;
        imgs.assign(count, Image{});
        for (size_t i = 0; i < count; ++i) {
          imgs[i].num = start + (uint32_t)i;
          array.images.push_back(&imgs[i]);
        }
        cache.array = &array;
        ctx.dyldCache = &cache;
      }
      uintptr_t cacheAddr(uint32_t off) const { return (uintptr_t)&cache + off; }
    };

    int main() {
      // 1. Direct parent + 1-level re-export child; regular/weak/upward dependents ignored
      {
        Harness h; h.setup(1, 5);
        h.imgs[0].deps = {
          {LinkKind::reExport, 2},
          {LinkKind::regular, 3},
          {LinkKind::weak, 4},
          {LinkKind::upward, 5},
        };
        h.cache.exportsByIndex[0] = {{0x100, "_parentSym"}};
        h.cache.exportsByIndex[1] = {{0x200, "_childSym"}, {0x210, "_missingSym"}};
        h.cache.exportsByIndex[2] = {{0x300, "_regularSym"}};
        h.cache.exportsByIndex[3] = {{0x400, "_weakSym"}};
        h.cache.exportsByIndex[4] = {{0x500, "_upwardSym"}};

        ImageLoader diskParent;
        diskParent.overrideNum = 1;
        diskParent.exports = {
          {"_parentSym", 0x1111},
          {"_childSym", 0x2222},
          {"_regularSym", 0x3333},
          {"_weakSym", 0x4444},
          {"_upwardSym", 0x5555},
        };
        dyld::sImages.push_back(&diskParent);
        diskParent.runOverride(h.ctx, nullptr);

        CHECK(gPatched.size() == 2);
        CHECK(gPatched[0] == std::make_tuple(1u, 0x100u, std::string("_parentSym"), (uintptr_t)0x1111));
        CHECK(gPatched[1] == std::make_tuple(2u, 0x200u, std::string("_childSym"), (uintptr_t)0x2222));
      }

      // 2. Transitive re-export chain (1 -> 2 -> 3)
      {
        Harness h; h.setup(10, 3);
        h.imgs[0].deps = {{LinkKind::reExport, 11}};
        h.imgs[1].deps = {{LinkKind::reExport, 12}};
        h.cache.exportsByIndex[0] = {{0x100, "_a"}};
        h.cache.exportsByIndex[1] = {{0x200, "_b"}};
        h.cache.exportsByIndex[2] = {{0x300, "_c"}};

        ImageLoader diskParent;
        diskParent.overrideNum = 10;
        diskParent.exports = {{"_a", 0xA}, {"_b", 0xB}, {"_c", 0xC}};
        dyld::sImages.push_back(&diskParent);
        diskParent.runOverride(h.ctx, nullptr);

        CHECK(gPatched.size() == 3);
        CHECK(gPatched[0] == std::make_tuple(10u, 0x100u, std::string("_a"), (uintptr_t)0xA));
        CHECK(gPatched[1] == std::make_tuple(11u, 0x200u, std::string("_b"), (uintptr_t)0xB));
        CHECK(gPatched[2] == std::make_tuple(12u, 0x300u, std::string("_c"), (uintptr_t)0xC));
      }

      // 3. Cycles (self-loop, 2-cycle) and diamond (1 -> 2,3; 2,3 -> 4) terminate and patch once
      {
        Harness h; h.setup(1, 4);
        h.imgs[0].deps = {{LinkKind::reExport, 1}, {LinkKind::reExport, 2}, {LinkKind::reExport, 3}};
        h.imgs[1].deps = {{LinkKind::reExport, 1}, {LinkKind::reExport, 4}, {LinkKind::reExport, 2}};
        h.imgs[2].deps = {{LinkKind::reExport, 4}, {LinkKind::reExport, 2}};
        h.imgs[3].deps = {{LinkKind::reExport, 1}, {LinkKind::reExport, 3}};
        for (uint32_t i = 0; i < 4; ++i)
          h.cache.exportsByIndex[i] = {{0x100u + i * 0x10u, "_s" + std::to_string(i)}};

        ImageLoader diskParent;
        diskParent.overrideNum = 1;
        diskParent.exports = {{"_s0", 0x10}, {"_s1", 0x20}, {"_s2", 0x30}, {"_s3", 0x40}};
        dyld::sImages.push_back(&diskParent);
        diskParent.runOverride(h.ctx, nullptr);

        CHECK(gPatched.size() == 4);
        std::set<uint32_t> patchedNums;
        for (const auto& entry : gPatched)
          patchedNums.insert(std::get<0>(entry));
        CHECK((patchedNums == std::set<uint32_t>{1u, 2u, 3u, 4u}));
      }

      // 4. Child with its own disk override is skipped and its subtree is not hijacked
      {
        Harness h; h.setup(1, 3);
        h.imgs[0].deps = {{LinkKind::reExport, 2}};
        h.imgs[1].deps = {{LinkKind::reExport, 3}};
        h.cache.exportsByIndex[0] = {{0x100, "_p"}};
        h.cache.exportsByIndex[1] = {{0x200, "_c"}};
        h.cache.exportsByIndex[2] = {{0x300, "_g"}};

        ImageLoader diskParent, diskChild;
        diskParent.overrideNum = 1;
        diskParent.exports = {{"_p", 0x11}, {"_c", 0x22}, {"_g", 0x33}};
        diskChild.overrideNum = 2;
        diskChild.exports = {{"_c", 0x220}, {"_g", 0x330}};
        dyld::sImages.push_back(nullptr);
        dyld::sImages.push_back(&diskParent);
        dyld::sImages.push_back(&diskChild);

        diskParent.runOverride(h.ctx, nullptr);
        CHECK(gPatched.size() == 1);
        CHECK(gPatched[0] == std::make_tuple(1u, 0x100u, std::string("_p"), (uintptr_t)0x11));

        gPatched.clear();
        diskChild.runOverride(h.ctx, nullptr);
        CHECK(gPatched.size() == 2);
        CHECK(gPatched[0] == std::make_tuple(2u, 0x200u, std::string("_c"), (uintptr_t)0x220));
        CHECK(gPatched[1] == std::make_tuple(3u, 0x300u, std::string("_g"), (uintptr_t)0x330));
      }

      // 5. Out-of-range child ImageNum (including exact upper fencepost start + imgCount) is ignored; self-cache address skips patchCacheUsesOf
      {
        Harness h; h.setup(5, 2);
        h.imgs[0].deps = {{LinkKind::reExport, 4}, {LinkKind::reExport, 7}, {LinkKind::reExport, 99}, {LinkKind::reExport, 6}};
        h.cache.exportsByIndex[0] = {{0x100, "_self"}};
        h.cache.exportsByIndex[1] = {{0x200, "_childReal"}, {0x240, "_childSelf"}};

        ImageLoader diskParent;
        diskParent.overrideNum = 5;
        diskParent.exports = {
          {"_self", h.cacheAddr(0x100)},
          {"_childSelf", h.cacheAddr(0x240)},
          {"_childReal", 0xCAFE},
        };
        dyld::sImages.push_back(&diskParent);
        diskParent.runOverride(h.ctx, nullptr);

        CHECK(gPatched.size() == 1);
        CHECK(gPatched[0] == std::make_tuple(6u, 0x200u, std::string("_childReal"), (uintptr_t)0xCAFE));
      }

      // 6. reExportParent sibling fallback works on direct parent and child (skips self-cache address; else-if skips sibling when this exports at self-cache address)
      {
        Harness h; h.setup(1, 2);
        h.imgs[0].deps = {{LinkKind::reExport, 2}};
        h.cache.exportsByIndex[0] = {{0x100, "_parentSib"}, {0x120, "_thisSelfNoFallback"}};
        h.cache.exportsByIndex[1] = {{0x200, "_sib"}, {0x220, "_sibSelf"}};

        ImageLoader diskParent, sibling, umbrella;
        diskParent.overrideNum = 1;
        diskParent.exports = {{"_thisSelfNoFallback", h.cacheAddr(0x120)}};
        sibling.exports = {
          {"_parentSib", 0xABCD},
          {"_thisSelfNoFallback", 0xDEAD},
          {"_sib", 0xBEEF},
          {"_sibSelf", h.cacheAddr(0x220)},
        };
        umbrella.reExportDeps = {&diskParent, &sibling};
        dyld::sImages.push_back(&diskParent);
        dyld::sImages.push_back(&sibling);
        diskParent.runOverride(h.ctx, &umbrella);

        CHECK(gPatched.size() == 2);
        CHECK(gPatched[0] == std::make_tuple(1u, 0x100u, std::string("_parentSib"), (uintptr_t)0xABCD));
        CHECK(gPatched[1] == std::make_tuple(2u, 0x200u, std::string("_sib"), (uintptr_t)0xBEEF));
      }

      // 7. cachedDylibsImageArray() == nullptr, dyldCache == nullptr, and builtFromChainedFixups == false do not crash or patch
      {
        Harness h; h.setup(1, 1);
        h.cache.array = nullptr;
        h.cache.exportsByIndex[0] = {{0x100, "_p"}};
        ImageLoader diskParent;
        diskParent.overrideNum = 1;
        diskParent.exports = {{"_p", 0x1234}};
        dyld::sImages.push_back(&diskParent);
        diskParent.runOverride(h.ctx, nullptr);
        CHECK(gPatched.empty());

        Harness h2; h2.setup(1, 1);
        h2.cache.exportsByIndex[0] = {{0x100, "_p"}};
        h2.ctx.dyldCache = nullptr;
        dyld::sImages.push_back(&diskParent);
        diskParent.runOverride(h2.ctx, nullptr);
        CHECK(gPatched.empty());

        Harness h3; h3.setup(1, 1);
        h3.cache.exportsByIndex[0] = {{0x100, "_p"}};
        h3.cache.header.builtFromChainedFixups = false;
        dyld::sImages.push_back(&diskParent);
        diskParent.runOverride(h3.ctx, nullptr);
        CHECK(gPatched.empty());
      }

      printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
      return failures != 0;
    }
  CPP

  out, st = Open3.capture2e('clang++', '-std=c++17', '-fblocks', '-Wall', '-Wextra', '-Werror', "#{dir}/test.cpp", '-o', "#{dir}/test")
  abort out unless st.success?
  out, st = Open3.capture2e("#{dir}/test")
  puts out
  abort 'reexport-cache-override test failed' unless st.success? && out.include?('RESULT ok')
  puts 'PASS reexport-cache-override'
end
