// Guest fixture for DARLING_DYLD_COLLECT_MISSING: a program whose two libraries (collect-missing-absent.c), one required and one
// weak, are not there at run time.
//   mode off: dyld ends the launch at the required one ("Library not loaded: ..."), as before.
//   mode on:  both libraries and their symbols are recorded and main runs; "call" then halts at the missing function.
//   "preflight" and "dlopen" take the program's own bundle collect-missing-nolib.bundle (this file with -DBUNDLE), which needs
//   the required library: a preflight still says no, a dlopen goes on.
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

extern int collectAbsentFunction(void);
extern long kCollectAbsentData;
extern int collectAbsentWeakFunction(void) __attribute__((weak_import));

#ifdef BUNDLE
int bundleEntry(void) { return collectAbsentFunction() + (int)kCollectAbsentData; }
#else
int main(int argc, char** argv)
{
	setbuf(stdout, NULL);
	const char* what = (argc > 1) ? argv[1] : "present";
	const char* bundle = "@executable_path/collect-missing-nolib.bundle";
	printf("REACHED main %s\n", what);
	if ( strcmp(what, "present") == 0 )
		return collectAbsentWeakFunction ? 7 : 0;
	if ( strcmp(what, "call") == 0 )
		return collectAbsentFunction();
	if ( strcmp(what, "data") == 0 )
		return (int)kCollectAbsentData;
	if ( strcmp(what, "preflight") == 0 )
		return dlopen_preflight(bundle) ? 7 : 0;
	if ( strcmp(what, "dlopen") == 0 )
		return dlopen(bundle, RTLD_NOW) ? 0 : 7;
	return 4;
}
#endif
