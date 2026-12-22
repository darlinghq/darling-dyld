// Guest test for _dyld_is_preoptimized_objc_image_loaded (libdyld), run against a libobjc that decodes the cache's
// relative lists of lists. imageID is an index into the cache's objc header table (the libobjc image's
// __TEXT,__objc_opt_ro headeropt_ro). The test finds that table in the cache, so it needs a cache whose libobjc
// carries one, and a policy that serves CoreUI from the cache.
//   1. for every index, the answer is true exactly when that table entry's mach header is an image of the process;
//   2. CoreUI's index answers false before dlopen and true after; an index past the table answers false;
//   3. at least one table image resolves as loaded (libobjc itself is), so a wrong layout cannot pass by answering false
//      on both sides;
//   4. the dlopen'ed CUICatalog keeps its own base method -initWithName:fromBundle:error: (libobjc skips every
//      entry of a cache class's relative lists while the answer is false).
// Build: clang -arch arm64 -x c dyld-objc-image-loaded.c -lobjc. Prints "image: <libdyld path>" for the caller to check.
#if !__LP64__
// The test parses 64-bit mach headers (LC_SEGMENT_64) and 16-byte table entries, so it has nothing to check on a 32-bit build.
#include <stdio.h>
int main(void) { printf("SKIP: objc-image-loaded needs a 64-bit build\n"); return 0; }
#else
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern const void *_dyld_get_shared_cache_range(size_t *length);
extern void *objc_getClass(const char *name);
extern void *sel_registerName(const char *name);
extern void *class_getInstanceMethod(void *cls, void *sel);
extern void **class_copyMethodList(void *cls, unsigned *count);

static int failures;
#define CHECK(cond, ...) do { if ( cond ) printf("PASS %s\n", #cond); else { ++failures; printf("FAIL %s: ", #cond); printf(__VA_ARGS__); printf("\n"); } } while (0)

struct cache_image { uint64_t address, modTime, inode; uint32_t pathFileOffset, pad; };

// The mach header the cache holds for an install name (the split cache keeps its image table in the main file).
static const struct mach_header_64 *cache_image(const uint8_t *cache, const char *path)
{
    uint32_t mappingOffset = *(const uint32_t *)(cache + 0x10);
    uint32_t off = *(const uint32_t *)(cache + 0x18), n = *(const uint32_t *)(cache + 0x1c);
    if ( off == 0 && mappingOffset >= 0x1c8 ) {
        off = *(const uint32_t *)(cache + 0x1c0);
        n = *(const uint32_t *)(cache + 0x1c4);
    }
    intptr_t slide = (intptr_t)cache - (intptr_t)*(const uint64_t *)(cache + mappingOffset);
    const struct cache_image *images = (const struct cache_image *)(cache + off);
    for ( uint32_t i = 0; i < n; ++i ) {
        if ( strcmp((const char *)cache + images[i].pathFileOffset, path) == 0 )
            return (const struct mach_header_64 *)(images[i].address + slide);
    }
    return NULL;
}

static const uint8_t *section_in_memory(const struct mach_header_64 *mh, const char *segname, const char *sectname)
{
    intptr_t slide = 0;
    const struct load_command *lc = (const struct load_command *)(mh + 1);
    for ( uint32_t i = 0; i < mh->ncmds; ++i, lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize) ) {
        if ( lc->cmd == LC_SEGMENT_64 && strcmp(((const struct segment_command_64 *)lc)->segname, "__TEXT") == 0 )
            slide = (intptr_t)mh - (intptr_t)((const struct segment_command_64 *)lc)->vmaddr;
    }
    lc = (const struct load_command *)(mh + 1);
    for ( uint32_t i = 0; i < mh->ncmds; ++i, lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize) ) {
        if ( lc->cmd != LC_SEGMENT_64 )
            continue;
        const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
        const struct section_64 *sect = (const struct section_64 *)(seg + 1);
        for ( uint32_t s = 0; s < seg->nsects; ++s ) {
            if ( strcmp(sect[s].segname, segname) == 0 && strcmp(sect[s].sectname, sectname) == 0 )
                return (const uint8_t *)(sect[s].addr + slide);
        }
    }
    return NULL;
}

static bool image_of_process(const void *mh)
{
    for ( uint32_t i = 0, n = _dyld_image_count(); i < n; ++i ) {
        if ( (const void *)_dyld_get_image_header(i) == mh )
            return true;
    }
    return false;
}

struct table { uint32_t count, entsize; const uint8_t *entries; };

static const void *table_header(const struct table *t, uint32_t i)
{
    const uint8_t *entry = t->entries + (uint64_t)i * t->entsize;
    return entry + *(const int64_t *)entry;
}

static void check_every_index(bool (*isLoaded)(uint16_t), const struct table *t, const char *when)
{
    unsigned wrong = 0, loaded = 0;
    for ( uint32_t i = 0; i < t->count; ++i ) {
        bool want = image_of_process(table_header(t, i));
        loaded += want;
        if ( isLoaded((uint16_t)i) != want )
            ++wrong;
    }
    printf("%s: %u of %u table images are loaded\n", when, loaded, t->count);
    CHECK(loaded > 0, "%s: no table image resolves as loaded, so the layout is unproven", when);
    CHECK(wrong == 0, "%s: %u of %u indexes disagree with the image list", when, wrong, t->count);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    bool (*isLoaded)(uint16_t) = (bool (*)(uint16_t))dlsym(RTLD_DEFAULT, "_dyld_is_preoptimized_objc_image_loaded");
    CHECK(isLoaded != NULL, "not exported");
    if ( isLoaded == NULL )
        return 1;
    Dl_info info;
    if ( dladdr((void *)isLoaded, &info) )
        printf("image: %s\n", info.dli_fname);

    size_t cacheSize = 0;
    const uint8_t *cache = (const uint8_t *)_dyld_get_shared_cache_range(&cacheSize);
    CHECK(cache != NULL, "no shared cache");
    if ( cache == NULL )
        return 1;
    const struct mach_header_64 *objc = cache_image(cache, "/usr/lib/libobjc.A.dylib");
    const uint8_t *opt = objc ? section_in_memory(objc, "__TEXT", "__objc_opt_ro") : NULL;
    CHECK(opt != NULL && (*(const uint32_t *)opt == 15 || *(const uint32_t *)opt == 16), "the cache's libobjc has no version 15 or 16 objc_opt_ro");
    if ( opt == NULL || (*(const uint32_t *)opt != 15 && *(const uint32_t *)opt != 16) )
        return 1;
    // Version 15's layout (version at byte 0, headeropt_ro_offset at byte 12) is known from the tree; version 16's is an
    // assumption, so print what this cache has.
    printf("objc_opt version %u, headeropt_ro_offset %d\n", *(const uint32_t *)opt, *(const int32_t *)(opt + 12));
    const uint8_t *ro = opt + *(const int32_t *)(opt + 12);
    struct table t = { ((const uint32_t *)ro)[0], ((const uint32_t *)ro)[1], ro + 8 };
    CHECK(t.entsize >= 2 * sizeof(void *) && t.count > 0 && t.count < 0xffff, "table count %u entsize %u", t.count, t.entsize);
    if ( t.entsize < 2 * sizeof(void *) )
        return 1;

    const char *coreUIPath = "/System/Library/PrivateFrameworks/CoreUI.framework/Versions/A/CoreUI";
    const void *coreUI = cache_image(cache, coreUIPath);
    uint32_t coreUIIndex = t.count;
    for ( uint32_t i = 0; coreUI != NULL && i < t.count; ++i ) {
        if ( table_header(&t, i) == coreUI )
            coreUIIndex = i;
    }
    CHECK(coreUIIndex < t.count, "CoreUI is not in the cache's objc header table");
    if ( coreUIIndex >= t.count )
        return 1;
    printf("CoreUI is table index %u\n", coreUIIndex);

    CHECK(!image_of_process(coreUI), "CoreUI is already loaded");
    CHECK(!isLoaded((uint16_t)coreUIIndex), "an unloaded cache image answers true");
    CHECK(!isLoaded((uint16_t)t.count), "an index past the table answers true");
    CHECK(!isLoaded(0xffff), "index 0xffff answers true");
    check_every_index(isLoaded, &t, "before dlopen");

    void *handle = dlopen(coreUIPath, RTLD_NOW);
    CHECK(handle != NULL, "dlopen: %s", dlerror());
    if ( handle == NULL )
        return 1;
    CHECK(image_of_process(coreUI), "CoreUI was not loaded from the cache");
    CHECK(isLoaded((uint16_t)coreUIIndex), "a loaded cache image answers false");
    check_every_index(isLoaded, &t, "after dlopen");

    void *catalog = objc_getClass("CUICatalog");
    CHECK(catalog != NULL, "CUICatalog is not registered");
    if ( catalog != NULL ) {
        unsigned methods = 0;
        free(class_copyMethodList(catalog, &methods));
        printf("CUICatalog has %u instance methods\n", methods);
        CHECK(class_getInstanceMethod(catalog, sel_registerName("initWithName:fromBundle:error:")) != NULL,
              "CUICatalog lost -initWithName:fromBundle:error:");
    }
    printf("objc-image-loaded test: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
#endif
