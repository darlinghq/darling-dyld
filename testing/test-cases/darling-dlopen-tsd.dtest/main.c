
// BUILD:  $CC foo.c -dynamiclib -o $BUILD_DIR/libtsd.dylib -install_name $RUN_DIR/libtsd.dylib
// BUILD:  $CC main.c -o $BUILD_DIR/darling-dlopen-tsd.exe -DRUN_DIR="$RUN_DIR"

// RUN:  ./darling-dlopen-tsd.exe

#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

// Plain stdio instead of test_support, so the BUILD lines also work by hand in a Darling shell.
#define FAIL(...) do { printf("[FAIL] darling-dlopen-tsd: "); printf(__VA_ARGS__); printf("\n"); exit(1); } while (0)

typedef uintptr_t (*ReadFn)(void);
static ReadFn sSameReg;
static ReadFn sOtherReg;

// In the main executable, which mldr rewrites under Darling.
static uintptr_t mainTsdBase(void)
{
    uintptr_t base = 0;
#if __arm64__
    __asm__ volatile("mrs %0, TPIDRRO_EL0\n\tand %0, %0, #~7" : "=r"(base));
#endif
    return base;
}

static void* check(void* unused)
{
    const uintptr_t expected = mainTsdBase();
#if __arm64__
    if ( expected == 0 )
        FAIL("main executable reads TSD base 0");
#endif
    if ( sSameReg() != expected )
        FAIL("dylib reads TSD base %p, main executable %p", (void*)sSameReg(), (void*)expected);
    if ( sOtherReg() != expected )
        FAIL("dylib reads TSD base %p into another register, main executable %p", (void*)sOtherReg(), (void*)expected);
    return NULL;
}

int main(void)
{
    void* handle = dlopen(RUN_DIR "/libtsd.dylib", RTLD_LAZY);
    if ( handle == NULL )
        FAIL("dlopen: %s", dlerror());
    sSameReg = (ReadFn)dlsym(handle, "tsdBaseSameReg");
    sOtherReg = (ReadFn)dlsym(handle, "tsdBaseOtherReg");
    if ( (sSameReg == NULL) || (sOtherReg == NULL) )
        FAIL("dlsym failed");

    check(NULL);
    pthread_t thread;
    if ( (pthread_create(&thread, NULL, check, NULL) != 0) || (pthread_join(thread, NULL) != 0) )
        FAIL("cannot run the second thread");
    printf("[PASS] darling-dlopen-tsd\n");
    return 0;
}
