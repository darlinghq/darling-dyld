/* Clean-room correctness test and microbenchmark for libdyld runtime APIs. */
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int failures;
static volatile uintptr_t g_bench_sink;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); \
        failures++; \
    } \
} while (0)

typedef const char *(*sel_lookup_fn)(const char *name);

static double mono_ms(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        CHECK(0);
        return 0.0;
    }
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static void test_dyld_images(void) {
    uint32_t count = _dyld_image_count();
    CHECK(count > 0);
    const struct mach_header *mh0 = _dyld_get_image_header(0);
    CHECK(mh0 != NULL);
    if (mh0 != NULL) {
        CHECK(mh0->magic == MH_MAGIC_64 || mh0->magic == MH_MAGIC ||
              mh0->magic == MH_CIGAM_64 || mh0->magic == MH_CIGAM);
    }
    const char *name0 = _dyld_get_image_name(0);
    CHECK(name0 != NULL && name0[0] != '\0');
    (void)_dyld_get_image_vmaddr_slide(0);

    uint32_t oob = (count <= UINT32_MAX - 10u) ? (count + 10u) : UINT32_MAX;
    CHECK(_dyld_get_image_header(oob) == NULL);
    CHECK(_dyld_get_image_name(oob) == NULL);
    CHECK(_dyld_get_image_vmaddr_slide(oob) == 0);
}

static void test_dladdr_and_dlsym(void) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    int ok_local = dladdr((const void *)&test_dyld_images, &info);
    CHECK(ok_local != 0);
    CHECK(info.dli_fname != NULL && info.dli_fbase != NULL);

    memset(&info, 0, sizeof(info));
    int ok_libc = dladdr((const void *)&strlen, &info);
    CHECK(ok_libc != 0);
    CHECK(info.dli_fname != NULL && info.dli_fbase != NULL);

    Dl_info null_info;
    memset(&null_info, 0, sizeof(null_info));
    CHECK(dladdr(NULL, &null_info) == 0);

    (void)dlerror();
    void *sym = dlsym(RTLD_DEFAULT, "strlen");
    CHECK(sym != NULL);
    CHECK(sym == (void *)&strlen);
    CHECK(dlerror() == NULL);

    (void)dlerror();
    void *missing = dlsym(RTLD_DEFAULT, "__darling_nonexistent_sym_perf_probe__");
    const char *err = dlerror();
    CHECK(missing == NULL);
    CHECK(err != NULL && err[0] != '\0');
    CHECK(dlerror() == NULL);

    /* Exercise NSAddImage (resolved via dlsym to avoid deprecation -Werror). */
    typedef const struct mach_header *(*nsaddimage_fn)(const char *, uint32_t);
    nsaddimage_fn add_img = (nsaddimage_fn)dlsym(RTLD_DEFAULT, "NSAddImage");
    CHECK(add_img != NULL);
    CHECK(dlerror() == NULL);
    if (add_img != NULL && info.dli_fname != NULL) {
        /* 0x1 == NSADDIMAGE_OPTION_RETURN_ON_ERROR */
        const struct mach_header *mh = add_img(info.dli_fname, 1u);
        CHECK(mh != NULL);
        CHECK(mh == (const struct mach_header *)info.dli_fbase);
        if (mh != NULL) {
            CHECK(mh->magic == MH_MAGIC_64 || mh->magic == MH_MAGIC ||
                  mh->magic == MH_CIGAM_64 || mh->magic == MH_CIGAM);
        }
        /* Exercise @loader_path (relies on non-tail-call frame preservation). */
        CHECK(add_img("@loader_path/__perf_missing__.dylib", 1u) == NULL);
    }
}

static sel_lookup_fn resolve_sel_lookup(void) {
    return (sel_lookup_fn)dlsym(RTLD_DEFAULT, "_dyld_get_objc_selector");
}

static void test_objc_selector_spi(void) {
    sel_lookup_fn fn = resolve_sel_lookup();
    if (fn == NULL)
        return;

    static const char *const kSelectors[] = {
        "init",
        "alloc",
        "dealloc",
        "retain",
        "release",
        "description",
        "count",
        "objectAtIndex:"
    };
    for (size_t i = 0; i < sizeof(kSelectors) / sizeof(kSelectors[0]); i++) {
        const char *res = fn(kSelectors[i]);
        if (res != NULL)
            CHECK(strcmp(res, kSelectors[i]) == 0);
    }
    const char *miss = fn("__darling_nonexistent_sel_perf_probe_12345__");
    CHECK(miss == NULL);
}

static void run_benchmarks(void) {
    sel_lookup_fn sel_fn = resolve_sel_lookup();
    if (sel_fn != NULL) {
        static const char *const kSelTable[64] = {
            "init", "alloc", "dealloc", "retain", "release", "autorelease", "copy", "mutableCopy",
            "description", "hash", "isEqual:", "self", "class", "superclass", "respondsToSelector:", "performSelector:",
            "count", "objectAtIndex:", "objectForKey:", "setObject:forKey:", "removeObjectForKey:", "allKeys", "allValues", "addObject:",
            "removeAllObjects", "insertObject:atIndex:", "containsObject:", "enumerateObjectsUsingBlock:", "length", "characterAtIndex:", "UTF8String", "stringWithUTF8String:",
            "initWithFormat:", "stringByAppendingString:", "hasPrefix:", "hasSuffix:", "isEqualToString:", "componentsSeparatedByString:", "bytes", "dataWithBytes:length:",
            "frame", "setFrame:", "bounds", "setBounds:", "addSubview:", "removeFromSuperview", "superview", "subviews",
            "window", "setNeedsDisplay:", "setNeedsLayout:", "layoutSubtreeIfNeeded", "drawRect:", "hitTest:", "viewDidMoveToWindow", "intrinsicContentSize",
            "__perf_miss_0__", "__perf_miss_1__", "__perf_miss_2__", "__perf_miss_3__",
            "__perf_miss_4__", "__perf_miss_5__", "__perf_miss_6__", "__perf_miss_7__"
        };
        double t0 = mono_ms();
        uintptr_t acc = 0;
        size_t hits = 0;
        for (int i = 0; i < 50000; i++) {
            const char *s = kSelTable[i & 63];
            const char *r = sel_fn(s);
            if (r != NULL)
                hits++;
            acc ^= (uintptr_t)r;
        }
        double elapsed = mono_ms() - t0;
        g_bench_sink ^= acc;
        fprintf(stderr, "BENCH objc_sel_lookup=%.3f ms hits=%zu\n", elapsed, hits);
    } else {
        fprintf(stderr, "BENCH objc_sel_lookup_skip=1\n");
    }

    const void *const kAddrs[8] = {
        (const void *)&test_dyld_images,
        (const void *)&test_dladdr_and_dlsym,
        (const void *)&mono_ms,
        (const void *)&run_benchmarks,
        (const void *)&strlen,
        (const void *)&strcmp,
        (const void *)&malloc,
        (const void *)&free
    };
    double t1 = mono_ms();
    uintptr_t acc1 = 0;
    for (int i = 0; i < 20000; i++) {
        Dl_info info;
        if (dladdr(kAddrs[i & 7], &info) != 0)
            acc1 += (uintptr_t)info.dli_fbase;
    }
    double dladdr_ms = mono_ms() - t1;
    g_bench_sink ^= acc1;
    fprintf(stderr, "BENCH dladdr_lookup=%.3f ms\n", dladdr_ms);

    double t2 = mono_ms();
    uintptr_t acc2 = 0;
    for (int i = 0; i < 2000; i++) {
        uint32_t n = _dyld_image_count();
        acc2 += n;
        for (uint32_t j = 0; j < n; j++) {
            const struct mach_header *mh = _dyld_get_image_header(j);
            const char *nm = _dyld_get_image_name(j);
            intptr_t slide = _dyld_get_image_vmaddr_slide(j);
            acc2 ^= (uintptr_t)mh ^ (uintptr_t)nm ^ (uintptr_t)slide;
        }
    }
    double scan_ms = mono_ms() - t2;
    g_bench_sink ^= acc2;
    fprintf(stderr, "BENCH dyld_image_scan=%.3f ms\n", scan_ms);

    static const char *const kSyms[8] = {
        "strlen", "strcmp", "memcpy", "memset",
        "malloc", "free", "calloc", "realloc"
    };
    double t3 = mono_ms();
    uintptr_t acc3 = 0;
    for (int i = 0; i < 5000; i++) {
        void *p = dlsym(RTLD_DEFAULT, kSyms[i & 7]);
        acc3 ^= (uintptr_t)p;
    }
    double dlsym_ms = mono_ms() - t3;
    g_bench_sink ^= acc3;
    fprintf(stderr, "BENCH dlsym_lookup=%.3f ms\n", dlsym_ms);
}

int main(int argc, char **argv) {
    int do_bench = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bench") == 0)
            do_bench = 1;
    }

    test_dyld_images();
    test_dladdr_and_dlsym();
    test_objc_selector_spi();
    if (do_bench)
        run_benchmarks();

    if (failures == 0)
        fprintf(stderr, "ALL_LIBDYLD_TESTS_PASS\n");
    else
        fprintf(stderr, "RESULT failures=%d\n", failures);
    return failures ? 1 : 0;
}
