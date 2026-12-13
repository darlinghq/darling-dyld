// Guest regression test: the constant CFStrings in the __cfstring section of a cache image
// that a Darling stand-in replaces (CoreGraphics, policy=disk) must have Darling's
// __NSCFConstantString as their class. The cache copy of such an image keeps running for
// the exports the stand-in lacks, so strings it hands out must be messageable. Those exports
// are bound only from cache images, not from a disk program, so this test reads the cache
// copy's __cfstring section directly (the cache stays mapped) and sends messages to a sample
// of its strings, each in a forked child so a forwarding recursion shows as a signal.
// Needs DYLD_SHARED_CACHE_SPLIT_DIR and a policy that leaves CoreGraphics on disk, and
// CoreGraphics loaded (dlopen below) so that dyld replaces the cache image.
#include <dlfcn.h>
#include <mach-o/loader.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <objc/message.h>
#include <objc/runtime.h>

extern const void *_dyld_get_shared_cache_range(size_t *length);

#define CG_PATH "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics"
#define PTR_MASK 0x0000007fffffffffULL  // drops any authentication/tag bits of a cache pointer

struct cfstr { uint64_t isa, flags, chars, len; };

static const uint8_t *cache_image_header(const uint8_t *cache, const char *path) {
    // dyld_cache_header: imagesOffset @0x1c0, imagesCount @0x1c4; image info is 32 bytes,
    // {address, modTime, inode, pathFileOffset, pad}; the header is mapped at the cache start.
    uint32_t off = *(const uint32_t *)(cache + 0x1c0), n = *(const uint32_t *)(cache + 0x1c4);
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *e = cache + off + 32 * (size_t)i;
        if (!strcmp((const char *)cache + *(const uint32_t *)(e + 24), path))
            return (const uint8_t *)(uintptr_t)*(const uint64_t *)e;
    }
    return NULL;
}

static const struct cfstr *cfstring_section(const uint8_t *img, size_t *count) {
    const struct mach_header_64 *mh = (const void *)img;
    const uint8_t *lc = img + sizeof *mh;
    for (uint32_t i = 0; i < mh->ncmds; i++, lc += ((const struct load_command *)lc)->cmdsize) {
        if (((const struct load_command *)lc)->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *sg = (const void *)lc;
        const struct section_64 *s = (const void *)(sg + 1);
        for (uint32_t k = 0; k < sg->nsects; k++, s++)
            if (!strncmp(s->sectname, "__cfstring", 16)) {
                *count = s->size / sizeof(struct cfstr);
                return (const struct cfstr *)(uintptr_t)s->addr;
            }
    }
    return NULL;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!dlopen(CG_PATH, RTLD_NOW)) { printf("FAIL: dlopen CoreGraphics: %s\n", dlerror()); return 1; }
    size_t len = 0, n = 0;
    const uint8_t *cache = _dyld_get_shared_cache_range(&len);
    if (!cache) { printf("FAIL: no shared cache mapped\n"); return 1; }
    const uint8_t *img = cache_image_header(cache, CG_PATH);
    const struct cfstr *s = img ? cfstring_section(img, &n) : NULL;
    if (!s || !n) { printf("FAIL: no cache CoreGraphics __cfstring (img=%p)\n", (const void *)img); return 1; }
    uint64_t want = (uint64_t)(uintptr_t)objc_lookUpClass("__NSCFConstantString") & PTR_MASK;
    printf("cache CoreGraphics __cfstring: %zu strings at %p, want isa %#llx\n", n, (const void *)s,
           (unsigned long long)want);
    size_t wrong = 0;
    for (size_t i = 0; i < n; i++) if ((s[i].isa & PTR_MASK) != want) wrong++;
    printf("  %zu of %zu isa fields are not Darling's __NSCFConstantString (first isa %#llx)\n", wrong, n,
           (unsigned long long)s[0].isa);
    int bad = wrong != 0 || !want;
    for (size_t i = 0; i < n; i += n / 5 + 1) {
        pid_t pid = fork();
        if (pid == 0) {
            alarm(20);
            id o = (id)(uintptr_t)&s[i];
            unsigned long l = ((unsigned long (*)(id, SEL))objc_msgSend)(o, sel_registerName("length"));
            printf("  string %zu: class %s length %lu\n", i, class_getName(object_getClass(o)), l);
            _exit(l == s[i].len ? 0 : 1);
        }
        int st = 0;
        waitpid(pid, &st, 0);
        if (WIFSIGNALED(st)) { printf("  string %zu: child killed by signal %d\n", i, WTERMSIG(st)); bad = 1; }
        else if (WEXITSTATUS(st)) { printf("  string %zu: child exit %d\n", i, WEXITSTATUS(st)); bad = 1; }
    }
    puts(bad ? "FAIL" : "PASS");
    return bad;
}
