// Host unit test for the production dyld::throwMessage extracted from src/dyld2.cpp.
// Run via: ruby tests/dyld-throw-message.rb
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static int gFailures = 0;
#define CHECK(cond) do { \
	if ( !(cond) ) { \
		fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #cond); \
		gFailures++; \
	} \
} while (0)

static bool gLogThrownErrors = false;
static std::string gLogged;

namespace dyld {

static void log(const char* format, ...) __attribute__((format(printf, 1, 2)));
static void log(const char* format, ...)
{
	char buf[256];
	va_list list;
	va_start(list, format);
	int n = vsnprintf(buf, sizeof(buf), format, list);
	va_end(list);
	CHECK(n >= 0 && static_cast<size_t>(n) < sizeof(buf));
	gLogged.append(buf);
}

#include "extracted_prod.inc"

} // namespace dyld

int main()
{
	const char* lit = "mach-o, but wrong architecture";

	// Logging disabled: nothing logged, exact pointer thrown.
	gLogThrownErrors = false;
	gLogged.clear();
	try {
		dyld::throwMessage(lit);
		CHECK(false && "unreachable");
	} catch (const char* caught) {
		CHECK(caught == lit);
		CHECK(gLogged.empty());
	}

	// Logging enabled, literal message.
	gLogThrownErrors = true;
	gLogged.clear();
	try {
		dyld::throwMessage(lit);
		CHECK(false && "unreachable");
	} catch (const char* caught) {
		CHECK(caught == lit);
		CHECK(gLogged == "dyld: throw: mach-o, but wrong architecture\n");
	}

	// Logging enabled, heap-allocated message.
	char* heap = strdup("no suitable image found");
	CHECK(heap != NULL);
	gLogged.clear();
	try {
		dyld::throwMessage(heap);
		CHECK(false && "unreachable");
	} catch (const char* caught) {
		CHECK(caught == heap);
		CHECK(gLogged == "dyld: throw: no suitable image found\n");
		free(const_cast<char*>(caught));
	}

	// Logging enabled, dynamic string containing format specifiers.
	const char* pct = "bad %s %n path";
	gLogged.clear();
	try {
		dyld::throwMessage(pct);
		CHECK(false && "unreachable");
	} catch (const char* caught) {
		CHECK(caught == pct);
		CHECK(gLogged == "dyld: throw: bad %s %n path\n");
	}

	// Logging enabled, NULL message must not crash.
	gLogged.clear();
	try {
		dyld::throwMessage(NULL);
		CHECK(false && "unreachable");
	} catch (const char* caught) {
		CHECK(caught == NULL);
		CHECK(gLogged == "dyld: throw: (null)\n");
	}

	if ( gFailures != 0 ) {
		fprintf(stderr, "FAIL dyld-throw-message-host (%d failures)\n", gFailures);
		return 1;
	}
	puts("PASS dyld-throw-message-host");
	return 0;
}
