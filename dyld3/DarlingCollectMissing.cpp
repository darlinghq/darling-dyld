#include "DarlingCollectMissing.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

namespace dyld {
	extern void halt(const char* message) __attribute__((noreturn));
}

// Design (DARLING_DYLD_COLLECT_MISSING):
//  - One line per (referring image, symbol), TAB separated, appended to the file as it is found, so an abort or a crash
//    leaves a complete file: referrer, symbol, expected library, ordinal, strong|weak, lazy|nonlazy|chained, zero|trap|guard, slot, pid.
//    A library that cannot be loaded has a line too: referrer, "(library)", its path, ordinal, strong|weak, -, absent|unusable, -, pid.
//    The pid attributes lines when children inherit the variable; a relative path resolves against the cwd at each write.
//    Ordinals are signed as in the bind opcodes: 0 self, -1 main executable, -2 flat lookup, -3 weak lookup. The expected-library
//    column is the install name as the image records it (so it may start with @), the referrer falls back to the path.
//    A symbol shared by several referrers has one thunk or guard slot; the trap names the first referrer that met it.
//    Names only. Lines starting with '#' give the pid and the bases of our own two regions, so a fault in a guard maps to its slot.
//  - Functions bind to a 16-byte thunk of ours. arm64: movz x0,#slot; ldr x16,<trap>; br x16. x86_64: mov edi,#slot;
//    jmp [rip+<trap>] (edi is the trap's first argument). i386: push #slot; call <trap> (the call completes the trap's cdecl
//    frame: return address, then the slot). The region is read-write while an entry is written and read-execute while it
//    runs, never both. dyld signs the address like any resolved one, so an arm64e importer's authenticated call works and
//    reaches the trap. The trap halts with the symbol's name.
//  - Data binds to a slot in a PROT_NONE region: a read faults in that slot. A guard slot is 256 bytes and the bound address
//    is its middle, so a read a little before or after the symbol (a field, a value witness pointer at -8) stays in it.
//    Only -128 to +127 do: a read far into a large witness table or class metadata names a neighbour.
//    Slot = (fault address - guard base) / 256. A bind records no type, so "data" is read
//    off the name: from the mangling for a Swift symbol, else by a guess (see collectMissingNameLooksLikeData). A data
//    symbol it misses gets a thunk: a read returns instruction bytes and the app fails soon after, not at the read.
//  - No printf family: dyld's _main runs before libc's locale state is usable (it crashed in localeconv_l).
namespace dyld3 {
namespace darling {

static const size_t kStride = 16;			// one thunk
static const size_t kGuardStride = 256;	// one guard slot, bound at its middle
static const size_t kSlotsPerKind = 8192;
static const size_t kThunkRegionBytes = 0x30000;	// the trap address, then kSlotsPerKind entries, rounded to 64 KiB
static const size_t kGuardRegionBytes = kSlotsPerKind * kGuardStride;

static const char* sOutputPath = nullptr;
static uint8_t* sThunks = nullptr;
static uint8_t* sGuards = nullptr;

struct SymbolInfo { const char* symbol; const char* referrer; const char* expectedIn; };
// Mapped by makeRegions, so a process that never turns the mode on carries no static storage for them.
static SymbolInfo* sThunkSlots = nullptr;
static SymbolInfo* sGuardSlots = nullptr;
static size_t sThunkCount = 0;
static size_t sGuardCount = 0;

// Open addressing maps of strdup'ed keys: lines already written, and the slot already handed out for a symbol.
struct KeyMap {
	const char** keys = nullptr;
	uint32_t*	 values = nullptr;
	size_t		 capacity = 0;
	size_t		 used = 0;
};

static uint64_t hashKey(const char* key)
{
	uint64_t h = 1469598103934665603ULL;
	for (; *key != '\0'; ++key)
		h = (h ^ (uint8_t)*key) * 1099511628211ULL;
	return h;
}

static void growMap(KeyMap& map)
{
	const size_t newCapacity = map.capacity ? map.capacity * 2 : 1024;
	const char** keys = (const char**)calloc(newCapacity, sizeof(const char*));
	uint32_t* values = (uint32_t*)calloc(newCapacity, sizeof(uint32_t));
	if ( (keys == nullptr) || (values == nullptr) )
		dyld::halt("DARLING_DYLD_COLLECT_MISSING: out of memory");
	for (size_t i = 0; i != map.capacity; ++i) {
		if ( map.keys[i] == nullptr )
			continue;
		size_t j = hashKey(map.keys[i]) & (newCapacity - 1);
		while ( keys[j] != nullptr )
			j = (j + 1) & (newCapacity - 1);
		keys[j] = map.keys[i];
		values[j] = map.values[i];
	}
	free(map.keys);
	free(map.values);
	map.keys = keys;
	map.values = values;
	map.capacity = newCapacity;
}

// Returns the slot where `key` is (found=true) or was just inserted with `value` (found=false).
static uint32_t mapInsert(KeyMap& map, const char* key, uint32_t value, bool& found)
{
	if ( (map.used + 1) * 2 > map.capacity )
		growMap(map);
	size_t i = hashKey(key) & (map.capacity - 1);
	while ( map.keys[i] != nullptr ) {
		if ( strcmp(map.keys[i], key) == 0 ) {
			found = true;
			return map.values[i];
		}
		i = (i + 1) & (map.capacity - 1);
	}
	char* copy = strdup(key);
	if ( copy == nullptr )
		dyld::halt("DARLING_DYLD_COLLECT_MISSING: out of memory");
	map.keys[i] = copy;
	map.values[i] = value;
	++map.used;
	found = false;
	return value;
}

static KeyMap sLines;		// "referrer TAB symbol" or "referrer TAB library path"
static KeyMap sThunkMap;	// symbol
static KeyMap sGuardMap;	// symbol

static size_t appendStr(char* out, size_t at, const char* s)
{
	const size_t n = strlen(s);
	memcpy(out + at, s, n);
	return at + n;
}

static size_t appendDec(char* out, size_t at, uint64_t v)
{
	char tmp[24];
	size_t n = 0;
	do { tmp[n++] = (char)('0' + v % 10); v /= 10; } while ( v != 0 );
	while ( n != 0 )
		out[at++] = tmp[--n];
	return at;
}

static size_t appendHex(char* out, size_t at, uint64_t v)
{
	out[at++] = '0';
	out[at++] = 'x';
	bool started = false;
	for (int shift = 60; shift >= 0; shift -= 4) {
		const unsigned d = (unsigned)((v >> shift) & 0xF);
		if ( (d != 0) || started || (shift == 0) ) {
			out[at++] = "0123456789abcdef"[d];
			started = true;
		}
	}
	return at;
}

// One write(2) per line. The file is opened per line, so no descriptor stays open in the process for the app to see.
static void writeLine(const char* line, size_t length)
{
	const int fd = open(sOutputPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0644);
	if ( fd < 0 )
		dyld::halt("DARLING_DYLD_COLLECT_MISSING: cannot open the output file");
	const ssize_t written = write(fd, line, length);
	close(fd);
	if ( (written < 0) || ((size_t)written != length) )
		dyld::halt("DARLING_DYLD_COLLECT_MISSING: cannot write the output file");
}

static void writeRegionHeader()
{
	char line[160];
	size_t n = appendStr(line, 0, "# process pid=");
	n = appendDec(line, n, (uint64_t)getpid());
	n = appendStr(line, n, " regions thunk=");
	n = appendHex(line, n, (uint64_t)(uintptr_t)sThunks);
	n = appendStr(line, n, " guard=");
	n = appendHex(line, n, (uint64_t)(uintptr_t)sGuards);
	n = appendStr(line, n, " stride=16 guard-stride=256\n");
	writeLine(line, n);
}

// What the thunks branch to. The slot arrives in the first argument (x0, edi, or the stack on i386); a thunk is entered in place of the missing function, so the caller's
// frame and link register are intact and the trap is the first thing that runs.
#if defined(__i386__)
// the thunk's push and call leave the stack 8 bytes off the alignment that a call from compiled code gives, so realign on entry
#define COLLECT_MISSING_TRAP_ATTRIBUTES __attribute__((noreturn, force_align_arg_pointer))
#else
#define COLLECT_MISSING_TRAP_ATTRIBUTES __attribute__((noreturn))
#endif
static void collectedMissingTrap(uintptr_t slot) COLLECT_MISSING_TRAP_ATTRIBUTES;
static void collectedMissingTrap(uintptr_t slot)
{
	const SymbolInfo* info = (slot < sThunkCount) ? &sThunkSlots[slot] : nullptr;
	const char* symbol = info ? info->symbol : "?";
	const char* referrer = info ? info->referrer : "?";
	const char* expectedIn = info ? info->expectedIn : "?";
	const size_t need = strlen(symbol) + strlen(referrer) + strlen(expectedIn) + 128;
	char* msg = (char*)malloc(need);
	if ( msg == nullptr )
		dyld::halt("a collected missing symbol was called");
	size_t n = appendStr(msg, 0, "a collected missing symbol was called: ");
	n = appendStr(msg, n, symbol);
	n = appendStr(msg, n, " (referenced from ");
	n = appendStr(msg, n, referrer);
	n = appendStr(msg, n, ", expected in ");
	n = appendStr(msg, n, expectedIn);
	n = appendStr(msg, n, ")");
	msg[n] = '\0';
	dyld::halt(msg);
}

static void makeRegions()
{
	if ( sThunks != nullptr )
		return;
	void* thunks = mmap(nullptr, kThunkRegionBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	void* guards = mmap(nullptr, kGuardRegionBytes, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
	void* slots = mmap(nullptr, 2 * kSlotsPerKind * sizeof(SymbolInfo), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if ( (thunks == MAP_FAILED) || (guards == MAP_FAILED) || (slots == MAP_FAILED) )
		dyld::halt("DARLING_DYLD_COLLECT_MISSING: cannot map its regions");
	sThunkSlots = (SymbolInfo*)slots;
	sGuardSlots = sThunkSlots + kSlotsPerKind;
	sThunks = (uint8_t*)thunks;
	sGuards = (uint8_t*)guards;
#if !defined(__i386__)
	const uint64_t trap = (uint64_t)(uintptr_t)&collectedMissingTrap;
	memcpy(sThunks, &trap, sizeof(trap));	// the literal the thunks load; the first entry follows it at kStride
#endif
	if ( mprotect(sThunks, kThunkRegionBytes, PROT_READ | PROT_EXEC) != 0 )
		dyld::halt("DARLING_DYLD_COLLECT_MISSING: cannot protect its thunk region");
	writeRegionHeader();
}

static uintptr_t newThunk(const MissingImport& import)
{
	bool found;
	const uint32_t slot = mapInsert(sThunkMap, import.symbol, (uint32_t)sThunkCount, found);
	if ( !found ) {
		if ( sThunkCount == kSlotsPerKind )
			dyld::halt("DARLING_DYLD_COLLECT_MISSING: more than 8192 missing functions");
		sThunkSlots[sThunkCount] = { strdup(import.symbol), strdup(import.referrer), strdup(import.expectedIn) };
		uint32_t* entry = (uint32_t*)(sThunks + kStride + kStride * slot);
		if ( mprotect(sThunks, kThunkRegionBytes, PROT_READ | PROT_WRITE) != 0 )
			dyld::halt("DARLING_DYLD_COLLECT_MISSING: cannot write its thunk region");
#if defined(__x86_64__)
		const int32_t literalOffset = -(int32_t)(kStride + kStride * slot + 11);	// from the end of the jmp to the literal at the region start
		uint8_t* code = (uint8_t*)entry;
		code[0] = 0xBF;															// mov edi, #slot
		memcpy(code + 1, &slot, 4);
		code[5] = 0xFF;															// jmp [rip+<literal>]
		code[6] = 0x25;
		memcpy(code + 7, &literalOffset, 4);
		memset(code + 11, 0xCC, 5);												// int3 padding
#elif defined(__i386__)
		uint8_t* code = (uint8_t*)entry;
		const int32_t callOffset = (int32_t)((uint32_t)(uintptr_t)&collectedMissingTrap - (uint32_t)((uintptr_t)code + 10));	// 32-bit wraparound, as the hardware computes it
		code[0] = 0x68;															// push #slot
		memcpy(code + 1, &slot, 4);
		code[5] = 0xE8;															// call <trap>
		memcpy(code + 6, &callOffset, 4);
		memset(code + 10, 0xCC, 6);												// int3 padding
#else
		const int64_t literalOffset = -(int64_t)(kStride + kStride * slot + 4);	// from the ldr to the literal at the region start
		entry[0] = 0xD2800000u | (slot << 5);							// movz x0, #slot
		entry[1] = 0x58000010u | ((uint32_t)((literalOffset / 4) & 0x7FFFF) << 5);	// ldr x16, <literal>
		entry[2] = 0xD61F0200u;											// br x16
		entry[3] = 0xD503201Fu;											// nop
#endif
		// Linux arm64 syncs the instruction cache for a page when it first becomes executable, not for later rewrites of it
		__builtin___clear_cache((char*)entry, (char*)(entry + 4));
		if ( mprotect(sThunks, kThunkRegionBytes, PROT_READ | PROT_EXEC) != 0 )
			dyld::halt("DARLING_DYLD_COLLECT_MISSING: cannot protect its thunk region");
		++sThunkCount;
	}
	return (uintptr_t)(sThunks + kStride + kStride * slot);
}

static uintptr_t newGuard(const MissingImport& import)
{
	bool found;
	const uint32_t slot = mapInsert(sGuardMap, import.symbol, (uint32_t)sGuardCount, found);
	if ( !found ) {
		if ( sGuardCount == kSlotsPerKind )
			dyld::halt("DARLING_DYLD_COLLECT_MISSING: more than 8192 missing data symbols");
		sGuardSlots[sGuardCount] = { strdup(import.symbol), strdup(import.referrer), strdup(import.expectedIn) };
		++sGuardCount;
	}
	return (uintptr_t)(sGuards + kGuardStride * slot + kGuardStride / 2);
}

static bool startsWith(const char* s, const char* prefix)
{
	return strncmp(s, prefix, strlen(prefix)) == 0;
}

static bool endsWith(const char* s, const char* suffix)
{
	const size_t n = strlen(s), m = strlen(suffix);
	return (n >= m) && (strcmp(s + n - m, suffix) == 0);
}

// A mangled Swift name ends in the operator that says what it is. These are the data endings we know, from the grammar in
// docs/ABI/Mangling.rst of swiftlang/swift; "MV" (property descriptor) is not listed there and comes from that repository's
// compiler (IRGenMangler::manglePropertyDescriptor in lib/IRGen/IRGenMangler.h). Every other ending is taken for code.
// Before adding one: a function ends in "F" after any type, so an ending like "HF" or "MF" also matches a function whose
// last type is a substitution ("AHF").
static bool swiftNameIsData(const char* symbol)
{
	static const char* const endings[] = {
		// descriptors: nominal type, opaque type, protocol, self and normal conformance, module, extension, anonymous
		// context, method, requirements base, associated type, associated and base conformance, property
		"Mn", "MQ", "Mp", "MS", "Mc", "MXM", "MXE", "MXX", "MXY", "Tq", "TL", "Tl", "Tn", "Tb", "MV",
		// type metadata, class metaclass, member base offset, ObjC resilient class stub
		"N", "Mm", "Mo", "Ms",
		// value and protocol witness tables and patterns, field offset, enum tag index
		"WV", "WP", "WS", "Wp", "Wvd", "WC",
		// async and coroutine function pointers (a record, not code), variable storage
		"Tu", "Twc", "vp", "vpZ",
	};
	if ( endsWith(symbol, "TN") )	// default associated conformance witness accessor, a function that would match "N"
		return false;
	for (const char* ending : endings) {
		if ( endsWith(symbol, ending) )
			return true;
	}
	return false;
}

// For every other name it is a GUESS, no Apple fact behind it: Cocoa-style constants end in Key/Identifier/AttributeName/...,
// Objective-C class and exception-type symbols are data by construction, and `k` constants are a naming convention. A
// function that happens to end the same way (_NSAccessibilityPostNotification) is vetoed by a verb followed by a capital
// anywhere in the name.
bool collectMissingNameLooksLikeData(const char* symbol)
{
	// before the verb veto: Swift names contain Get, Set and Add
	if ( startsWith(symbol, "_$s") || startsWith(symbol, "_$S") )
		return swiftNameIsData(symbol);
	if ( startsWith(symbol, "_OBJC_CLASS_$_") || startsWith(symbol, "_OBJC_METACLASS_$_") || startsWith(symbol, "_OBJC_EHTYPE_$_") )
		return true;
	if ( (symbol[0] == '_') && (symbol[1] == 'k') && (symbol[2] >= 'A') && (symbol[2] <= 'Z') )
		return true;
	static const char* const verbs[] = { "Copy", "Create", "Get", "Set", "Post", "Add", "Remove", "Register", "Release", "Retain" };
	for (const char* verb : verbs) {
		for (const char* at = strstr(symbol, verb); at != nullptr; at = strstr(at + 1, verb)) {
			const char next = at[strlen(verb)];
			if ( (next >= 'A') && (next <= 'Z') )
				return false;
		}
	}
	static const char* const suffixes[] = { "Key", "Keys", "Identifier", "Identifiers", "AttributeName", "Notification", "Domain", "Zero", "PboardType" };
	for (const char* suffix : suffixes) {
		if ( endsWith(symbol, suffix) )
			return true;
	}
	return false;
}

void collectMissingEnable(const char* outputPath)
{
	if ( (outputPath == nullptr) || (outputPath[0] == '\0') )
		return;
#if !defined(__aarch64__) && !defined(__x86_64__) && !defined(__i386__)
	// the thunks are machine code of those three slices: on any other one they would be garbage, so refuse instead of binding them
	dyld::halt("DARLING_DYLD_COLLECT_MISSING is not supported on this architecture");
#endif
	sOutputPath = strdup(outputPath);
}

bool collectMissingEnabled()
{
	return sOutputPath != nullptr;
}

// one line per referrer and name
static bool alreadyRecorded(const char* referrer, const char* name)
{
	char* key = (char*)malloc(strlen(referrer) + strlen(name) + 2);
	if ( key == nullptr )
		dyld::halt("DARLING_DYLD_COLLECT_MISSING: out of memory");
	size_t k = appendStr(key, 0, referrer);
	key[k++] = '\t';
	k = appendStr(key, k, name);
	key[k] = '\0';
	bool found;
	mapInsert(sLines, key, 0, found);
	free(key);
	return found;
}

void collectMissingLibrary(const char* referrer, const char* library, long ordinal, bool weak, bool notFound)
{
	if ( sOutputPath == nullptr )
		return;
	makeRegions();
	if ( alreadyRecorded(referrer, library) )
		return;
	char* line = (char*)malloc(strlen(referrer) + strlen(library) + 128);
	if ( line == nullptr )
		dyld::halt("DARLING_DYLD_COLLECT_MISSING: out of memory");
	size_t n = appendStr(line, 0, referrer);
	n = appendStr(line, n, "\t(library)\t");
	n = appendStr(line, n, library);
	line[n++] = '\t';
	n = appendDec(line, n, (uint64_t)ordinal);
	n = appendStr(line, n, weak ? "\tweak\t-\t" : "\tstrong\t-\t");
	n = appendStr(line, n, notFound ? "absent\t-\t" : "unusable\t-\t");
	n = appendDec(line, n, (uint64_t)getpid());
	line[n++] = '\n';
	writeLine(line, n);
	free(line);
}

uintptr_t collectMissingBind(const MissingImport& import)
{
	if ( sOutputPath == nullptr )
		return 0;
	makeRegions();
	const char* binding = "zero";
	uintptr_t address = 0;
	size_t slot = 0;
	if ( !import.weak ) {
		const bool data = (import.kind != BindKind::Lazy) && collectMissingNameLooksLikeData(import.symbol);
		binding = data ? "guard" : "trap";
		address = data ? newGuard(import) : newThunk(import);
		slot = data ? (size_t)(address - (uintptr_t)sGuards) / kGuardStride : (size_t)(address - (uintptr_t)sThunks) / kStride - 1;
	}
	if ( alreadyRecorded(import.referrer, import.symbol) )
		return address;
	const size_t lineBytes = strlen(import.referrer) + strlen(import.symbol) + strlen(import.expectedIn) + 128;
	char* line = (char*)malloc(lineBytes);
	if ( line == nullptr )
		dyld::halt("DARLING_DYLD_COLLECT_MISSING: out of memory");
	size_t n = appendStr(line, 0, import.referrer);
	line[n++] = '\t';
	n = appendStr(line, n, import.symbol);
	line[n++] = '\t';
	n = appendStr(line, n, import.expectedIn);
	line[n++] = '\t';
	if ( import.ordinal < 0 ) {
		line[n++] = '-';
		n = appendDec(line, n, (uint64_t)(-import.ordinal));
	}
	else {
		n = appendDec(line, n, (uint64_t)import.ordinal);
	}
	line[n++] = '\t';
	n = appendStr(line, n, import.weak ? "weak" : "strong");
	line[n++] = '\t';
	n = appendStr(line, n, (import.kind == BindKind::Lazy) ? "lazy" : (import.kind == BindKind::NonLazy) ? "nonlazy" : "chained");
	line[n++] = '\t';
	n = appendStr(line, n, binding);
	line[n++] = '\t';
	if ( import.weak ) {
		line[n++] = '-';
	}
	else {
		line[n++] = (strcmp(binding, "guard") == 0) ? 'G' : 'T';
		n = appendDec(line, n, slot);
	}
	line[n++] = '\t';
	n = appendDec(line, n, (uint64_t)getpid());
	line[n++] = '\n';
	writeLine(line, n);
	free(line);
	return address;
}

} // namespace darling
} // namespace dyld3
