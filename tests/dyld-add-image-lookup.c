// Guest regression for a flat lookup inside a bound-image notification.
// clang -dynamiclib -DFIXTURE dyld-add-image-lookup.c -o fixture.dylib
// clang dyld-add-image-lookup.c -o lookup
// ./lookup ./fixture.dylib
#ifdef FIXTURE
int fixture(void) { return 1; }
#else
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <unistd.h>

static int loading, seen, failed;

static void added(const struct mach_header *header, intptr_t slide)
{
    (void)header;
    (void)slide;
    if (!loading) // Ignore images reported at registration.
        return;

    ++seen;
    // Exercise both sides of the flat export index's warm-up threshold.
    for (int i = 0; i < 32; ++i) {
        if (!dlsym(RTLD_DEFAULT, "malloc") || dlsym(RTLD_DEFAULT, "dyld_nonexistent_test_symbol"))
            failed = 1;
    }
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    _dyld_register_func_for_add_image(added);
    alarm(10); // Bound a regression that would otherwise spin forever.
    loading = 1;
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    loading = 0;
    alarm(0);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        return 1;
    }
    dlclose(handle);
    if (!seen || failed) {
        fprintf(stderr, "callbacks=%d lookup_failed=%d\n", seen, failed);
        return 1;
    }
    return 0;
}
#endif
