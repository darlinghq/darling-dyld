// Exports of Darling's dyld 852.2 libdyld that dyld4's libdyld does not have.
#include <stddef.h>
#include <string.h>

#include "die.h"

#if defined(__aarch64__) || defined(__arm64__)
// Exported by libsystem_kernel (xnu tls.c), linked upward by libdyld.dylib.
__attribute__((visibility("default"))) extern unsigned long __darling_tsd_slot_offset;
#endif

void _dyld_missing_symbol_abort(void)
{
	darling_dyld4_die("_dyld_missing_symbol_abort: a symbol that was missing at load time was called");
}

// libSystem hands this to libsystem_kernel, which asks for three functions of dyld by name.
int _dyld_func_lookup(const char* name, void** address)
{
	*address = NULL;
	// The table of maximum protections is opt-in (DARLING_ENFORCE_MAX_PROTECTION) and dyld4 does not
	// record it yet: "not found" is libsystem_kernel's answer for a dyld without one.
	if (strcmp(name, "__dyld_get_maxprot_table") == 0)
		return 0;
	// On arm64, libsystem_kernel asks for __dyld_get_tsd_base during init (xnu lkm.c).
	// Invariant: mldr passes darling_tsd_slot_offset= in the apple vector, so dyld's static copy of
	// libsystem_kernel publishes the main thread's TSD base into the native TLS slot before libSystem
	// runs, and libsystem_kernel.dylib reads it from that slot instead of needing dyld's table.
	// Answering "not found" is safe only when that slot is configured.
	if (strcmp(name, "__dyld_get_tsd_base") == 0) {
#if defined(__aarch64__) || defined(__arm64__)
		if (__atomic_load_n(&__darling_tsd_slot_offset, __ATOMIC_RELAXED) == ~0UL)
			darling_dyld4_die("__dyld_get_tsd_base: native TSD slot offset unset (missing mldr darling_tsd_slot_offset=)");
#endif
		return 0;
	}
	// __dyld_get_elfcalls is only asked for when mldr passed no elf_calls=.
	darling_dyld4_die(name);
}
