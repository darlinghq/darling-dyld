#include <stdint.h>

// The TSD base read of libsyscall's os/tsd.h, into the same and into another register.
uintptr_t tsdBaseSameReg(void)
{
    uintptr_t base = 0;
#if __arm64__
    __asm__ volatile("mrs %0, TPIDRRO_EL0\n\tand %0, %0, #~7" : "=r"(base));
#endif
    return base;
}

uintptr_t tsdBaseOtherReg(void)
{
    uintptr_t base = 0;
#if __arm64__
    uintptr_t raw;
    __asm__ volatile("mrs %0, TPIDRRO_EL0\n\tand %1, %0, #~7" : "=&r"(raw), "=&r"(base));
#endif
    return base;
}
