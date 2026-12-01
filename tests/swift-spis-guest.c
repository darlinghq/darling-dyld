// Copyright (C) 2026 Lubos Dolezel
//
// The dyld SPIs of the Swift runtime exist in libdyld and answer "no preoptimizations" (shared-cache-less answers).
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <mach-o/loader.h>

struct result { uintptr_t kind; const void* value; };
enum { kFoundDescriptor, kFoundWitnessTable, kNotFound, kDefinitiveFailure };

static int failures;
static void* sym(const char* name)
{
	void* p = dlsym(RTLD_DEFAULT, name);
	if ( p == NULL ) { printf("FAIL %s is not exported\n", name); ++failures; }
	return p;
}
static void check(bool ok, const char* what)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	if ( !ok ) ++failures;
}

int main(void)
{
	int dummy = 0;
	const char* name = "Foo";
	const void* rest[2] = { &dummy, &dummy };
	uint32_t (*version)(void) = sym("_dyld_swift_optimizations_version");
	bool (*has)(const struct mach_header*) = sym("_dyld_has_preoptimized_swift_protocol_conformances");
	struct result (*find)(const void*, const void*, const void*) = sym("_dyld_find_protocol_conformance");
	struct result (*foreign)(const void*, const char*, size_t) = sym("_dyld_find_foreign_type_protocol_conformance");
	struct result (*findDisk)(const void*, const void*, const void*, uint32_t) = sym("_dyld_find_protocol_conformance_on_disk");
	struct result (*foreignDisk)(const void*, const char*, size_t, uint32_t) = sym("_dyld_find_foreign_type_protocol_conformance_on_disk");
	const void* (*hash)(const void*, const void*, size_t, const void**) = sym("_dyld_find_pointer_hash_table_entry");
	if ( failures )
		return 1;
	check(version() == 0, "version is 0 (no optimizations)");
	check(!has((const struct mach_header*)&dummy), "no preoptimized conformances for an image");
	struct result r = find(&dummy, &dummy, &dummy);
	check(r.kind == kNotFound && r.value == NULL, "find_protocol_conformance: not_found, NULL");
	r = foreign(&dummy, name, 3);
	check(r.kind == kNotFound && r.value == NULL, "find_foreign_type_protocol_conformance: not_found, NULL");
	r = findDisk(&dummy, &dummy, &dummy, 0xffffffffu);
	check(r.kind == kNotFound && r.value == NULL, "find_protocol_conformance_on_disk: not_found, NULL");
	r = foreignDisk(&dummy, name, 3, 1);
	check(r.kind == kNotFound && r.value == NULL, "find_foreign_type_protocol_conformance_on_disk: not_found, NULL");
	check(hash(&dummy, &dummy, 2, rest) == NULL && hash(NULL, NULL, 0, NULL) == NULL, "find_pointer_hash_table_entry: NULL");
	printf(failures ? "FAILED\n" : "ALL PASSED\n");
	return failures != 0;
}
