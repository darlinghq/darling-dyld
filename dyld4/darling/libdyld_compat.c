// Exports of Darling's dyld 852.2 libdyld that dyld4's libdyld does not have.
#include <stddef.h>
#include <string.h>

#include "die.h"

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
	// __dyld_get_elfcalls is only asked for when mldr passed no elf_calls=, and __dyld_get_tsd_base
	// only on arm64.
	darling_dyld4_die(name);
}
