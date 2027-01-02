// DARLING arm64e compat: see DarlingArm64eAdapters.h.
#include "DarlingArm64eAdapters.h"

#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "MachOLoaded.h"

namespace dyld {
	extern void warn(const char* format, ...) __attribute__((format(printf, 1, 2)));
}

namespace dyld3 {
namespace darling {

#if defined(__aarch64__) || defined(__arm64__)

using AdapterSign = dyld3::MachOLoaded::ChainedFixupPointerOnDisk::Arm64e;

static constexpr AdapterRow kRows[] = {
#include "DarlingArm64eAdapterRows.inc"
};

static constexpr ReverseRow kReverseRows[] = {
#include "DarlingArm64eReverseRows.inc"
};

static constexpr uint32_t fnv1aHash(const char* s)
{
	uint32_t h = 2166136261u;
	for (const char* p = s; *p != '\0'; ++p) {
		h ^= static_cast<uint8_t>(*p);
		h *= 16777619u;
	}
	return h;
}

// Compile-time open-addressed index with a 256-bit symbol[1] reject mask (zero runtime init).
template <typename Row, size_t N, size_t TableSize>
struct SymbolIndex {
	static_assert(TableSize > 0 && (TableSize & (TableSize - 1)) == 0, "TableSize must be a power of two");
	static_assert(N * 2 <= TableSize, "TableSize must keep load factor <= 50%");
	static_assert(N <= 32767, "slot index must fit in int16_t");

	uint64_t secondCharMask[4] = { 0, 0, 0, 0 };
	int16_t slots[TableSize] = {};

	constexpr explicit SymbolIndex(const Row (&rows)[N])
	{
		for (size_t i = 0; i < TableSize; ++i)
			slots[i] = -1;
		for (size_t i = 0; i < N; ++i) {
			const char* sym = rows[i].symbol;
			if ( (sym == nullptr) || (sym[0] != '_') )
				continue;
			const unsigned char c1 = static_cast<unsigned char>(sym[1]);
			secondCharMask[c1 >> 6] |= (1ULL << (c1 & 63));
			size_t idx = fnv1aHash(sym) & (TableSize - 1);
			while ( slots[idx] != -1 )
				idx = (idx + 1) & (TableSize - 1);
			slots[idx] = static_cast<int16_t>(i);
		}
	}

	const Row* lookup(const Row (&rows)[N], const char* symbol) const
	{
		if ( (symbol == nullptr) || (symbol[0] != '_') )
			return nullptr;
		const unsigned char c1 = static_cast<unsigned char>(symbol[1]);
		if ( (secondCharMask[c1 >> 6] & (1ULL << (c1 & 63))) == 0 )
			return nullptr;
		size_t idx = fnv1aHash(symbol) & (TableSize - 1);
		while ( slots[idx] != -1 ) {
			const Row* row = &rows[slots[idx]];
			if ( strcmp(row->symbol, symbol) == 0 )
				return row;
			idx = (idx + 1) & (TableSize - 1);
		}
		return nullptr;
	}
};

static constexpr SymbolIndex<AdapterRow, sizeof(kRows) / sizeof(kRows[0]), 512> kRowIndex(kRows);
static constexpr SymbolIndex<ReverseRow, sizeof(kReverseRows) / sizeof(kReverseRows[0]), 256> kReverseRowIndex(kReverseRows);

// A Block_literal_1. flags: 1<<24 BLOCK_NEEDS_FREE (heap), 1<<28 BLOCK_IS_GLOBAL.
struct BlockLiteral {
	void*		isa;
	int32_t		flags;
	int32_t		reserved;
	void*		invoke;
	void*		descriptor;
};
static_assert(sizeof(BlockLiteral) == 32, "block literal layout");
static const int32_t kBlockSmallDescriptor = 1 << 22;
static const int32_t kBlockNeedsFree = 1 << 24;
static const int32_t kBlockHasCopyDispose = 1 << 25;
static const int32_t kBlockIsGlobal  = 1 << 28;

// The plain arm64 assembler of this build refuses the PAC mnemonics, so these are .inst words on x17 and x16.
// XPACI is only used to tell a pointer that authenticated (canonical, so stripping changes nothing) from one that did not.
static inline uint64_t stripCode(uint64_t pointer)
{
	uint64_t stripped;
	__asm__("mov x17, %1\n\t.inst 0xDAC143F1\n\tmov %0, x17" : "=r"(stripped) : "r"(pointer) : "x17");	// xpaci x17
	return stripped;
}

static inline uint64_t stripData(uint64_t pointer)
{
	uint64_t stripped;
	__asm__("mov x17, %1\n\t.inst 0xDAC147F1\n\tmov %0, x17" : "=r"(stripped) : "r"(pointer) : "x17");	// xpacd x17
	return stripped;
}

// AUTIA with the modifier in a register. Without FPAC a failed authentication returns a pointer with error bits and
// the later call through it faults; with FPAC the instruction itself faults.
static inline uint64_t authenticateIA(uint64_t pointer, uint64_t modifier)
{
	uint64_t result;
	__asm__("mov x17, %1\n\tmov x16, %2\n\t.inst 0xDAC11211\n\tmov %0, x17" : "=r"(result) : "r"(pointer), "r"(modifier) : "x16", "x17");	// autia x17, x16
	return result;
}

static inline bool authenticated(uint64_t result)
{
	return result == stripCode(result);
}

// AUTDA: a small block descriptor's pointer is signed with key DA and blend(&descriptor, 0xC0BB) (libclosure's
// _Block_get_descriptor), which signPointer(..., true, kDescriptorDiscriminator, 2) makes
static const uint16_t kDescriptorDiscriminator = 0xC0BB;
static inline uint64_t authenticateDA(uint64_t pointer, uint64_t modifier)
{
	uint64_t result;
	__asm__("mov x17, %1\n\tmov x16, %2\n\t.inst 0xDAC11A11\n\tmov %0, x17" : "=r"(result) : "r"(pointer), "r"(modifier) : "x16", "x17");	// autda x17, x16
	return result;
}

static inline bool isSpecialHandler(uint64_t value)
{
	// NULL, SIG_IGN, SIG_ERR: never signed, never authenticated
	return (value == 0) || (value == 1) || (value == ~0ULL);
}

static AdapterMode sMode = AdapterMode::On;

void setAdapterMode(AdapterMode mode)
{
	sMode = mode;
}

const AdapterRow* adapterRows(size_t* count)
{
	*count = sizeof(kRows) / sizeof(kRows[0]);
	return kRows;
}

const AdapterRow* findAdapterRow(const char* symbol)
{
	return kRowIndex.lookup(kRows, symbol);
}

const char* validateAdapterRows(const AdapterRow* rows, size_t count)
{
	for (size_t i = 0; i != count; ++i) {
		const AdapterRow& r = rows[i];
		if ( (r.symbol == nullptr) || (r.symbol[0] != '_') )
			return "a symbol is missing the Mach-O underscore";
		for (size_t j = 0; j != i; ++j) {
			if ( strcmp(rows[j].symbol, r.symbol) == 0 )
				return "a symbol has two rows";
		}
		if ( (r.evidence == nullptr) || (r.evidence[0] == '\0') )
			return "a row has no evidence";
		const bool acts = (r.authMask != 0) || (r.blockArg != 0) || (r.structArg != 0) || (r.ret != ReturnFix::None);
		if ( (r.status == AdapterStatus::Unsupported) || (r.status == AdapterStatus::HandledElsewhere) ) {
			if ( acts )
				return "a row without an adapter has an action";
			continue;
		}
		if ( !acts )
			return "a row does nothing";
		if ( (r.argCount == 0) || (r.argCount > 8) )
			return "a row takes no register argument or more than eight";
		if ( (r.authMask >> r.argCount) != 0 )
			return "an auth mask names an argument the row does not have";
		if ( (r.blockArg > r.argCount) || (r.structArg >= r.argCount) )
			return "a block argument is out of range, or a struct argument has no old-action argument after it";
		if ( (r.blockArg != 0) && (r.structArg != 0) )
			return "a row has both a block and a struct argument";
		if ( (r.blockArg != 0) && ((r.authMask >> (r.blockArg - 1)) & 1) )
			return "the block argument is also in the auth mask";
		if ( (r.structArg != 0) && ((r.authMask >> (r.structArg - 1)) & 1) )
			return "the struct argument is also in the auth mask";
	}
	return nullptr;
}

// ------------------------------------------------------------------------------------------ thunks

static void putLiteral(uint32_t* words, uint64_t value)
{
	words[0] = (uint32_t)value;
	words[1] = (uint32_t)(value >> 32);
}

// For each masked argument: leave 0, 1 and -1 alone, else autiza xN (key IA, zero discriminator); then a tail branch. No
// frame, no stack, the link register stays the caller's. x16 and the flags are scratch at a call boundary.
size_t emitAuthThunk(uint32_t* words, uint8_t authMask, uint64_t real)
{
	size_t n = 0;
	for (unsigned i = 0; i != 8; ++i) {
		if ( ((authMask >> i) & 1) == 0 )
			continue;
		words[n++] = 0x91000410 | (i << 5);		// add x16, xi, #1: 0, -1 and 1 become 1, 0 and 2
		words[n++] = 0xF1000A1F;				// cmp x16, #2
		words[n++] = 0x54000049;				// b.ls +8
		words[n++] = 0xDAC133E0 | i;			// autiza xi
	}
	words[n++] = 0x58000050;	// ldr x16, #8
	words[n++] = 0xD61F0200;	// br x16
	putLiteral(&words[n], real);	// 4 words per argument and two more: the literal is 8 aligned
	return n + 2;
}

static uint64_t callRow(uint64_t* regs, const AdapterRow* row, uint64_t real);

uint64_t callThunkHelperAddress()
{
	return (uint64_t)&callRow;
}

// Saves x0-x7 below a frame record, then helper(regs, row, real, aux) does the work and returns the result in x0. Both
// directions use this template; the row is whichever table the helper reads, and aux is the reverse direction's entry
// predicate (0 forward, where the helper does not read x3).
static size_t emitCallThunkWith(uint32_t* words, const void* row, uint64_t real, uint64_t aux, uint64_t helper)
{
	static const uint32_t kTemplate[14] = {
		0xA9BB7BFD,		// stp x29, x30, [sp, #-80]!
		0x910003FD,		// mov x29, sp
		0xA90107E0,		// stp x0, x1, [sp, #16]
		0xA9020FE2,		// stp x2, x3, [sp, #32]
		0xA90317E4,		// stp x4, x5, [sp, #48]
		0xA9041FE6,		// stp x6, x7, [sp, #64]
		0x910043E0,		// add x0, sp, #16
		0x580000E1,		// ldr x1, row
		0x58000102,		// ldr x2, real
		0x58000123,		// ldr x3, aux
		0x58000150,		// ldr x16, helper
		0xD63F0200,		// blr x16
		0xA8C57BFD,		// ldp x29, x30, [sp], #80
		0xD65F03C0,		// ret
	};
	memcpy(words, kTemplate, sizeof(kTemplate));
	putLiteral(&words[14], (uint64_t)row);
	putLiteral(&words[16], real);
	putLiteral(&words[18], aux);
	putLiteral(&words[20], helper);
	return 22;
}

size_t emitCallThunk(uint32_t* words, const AdapterRow* row, uint64_t real)
{
	return emitCallThunkWith(words, row, real, 0, callThunkHelperAddress());
}

// The same save and helper call, but the helper only rewrites the saved arguments; the thunk then reloads them, pops its
// frame and branches to the real function with the caller's link register. The thunk page has no unwind information, so
// a C++ exception thrown by the real function (___cxa_throw throws by design) must not find the thunk's frame on the stack:
// after the branch there is none.
static size_t emitTailCallThunkWith(uint32_t* words, const void* row, uint64_t real, uint64_t aux, uint64_t helper)
{
	static const uint32_t kTemplate[20] = {
		0xA9BB7BFD,		// stp x29, x30, [sp, #-80]!
		0x910003FD,		// mov x29, sp
		0xA90107E0,		// stp x0, x1, [sp, #16]
		0xA9020FE2,		// stp x2, x3, [sp, #32]
		0xA90317E4,		// stp x4, x5, [sp, #48]
		0xA9041FE6,		// stp x6, x7, [sp, #64]
		0x910043E0,		// add x0, sp, #16
		0x580001A1,		// ldr x1, row
		0x580001C2,		// ldr x2, real
		0x580001E3,		// ldr x3, aux
		0x58000210,		// ldr x16, helper
		0xD63F0200,		// blr x16
		0xA94107E0,		// ldp x0, x1, [sp, #16]
		0xA9420FE2,		// ldp x2, x3, [sp, #32]
		0xA94317E4,		// ldp x4, x5, [sp, #48]
		0xA9441FE6,		// ldp x6, x7, [sp, #64]
		0xA8C57BFD,		// ldp x29, x30, [sp], #80
		0x580000B0,		// ldr x16, real
		0xD61F0200,		// br x16
		0xD503201F,		// nop: the literals are 8 aligned
	};
	memcpy(words, kTemplate, sizeof(kTemplate));
	putLiteral(&words[20], (uint64_t)row);
	putLiteral(&words[22], real);
	putLiteral(&words[24], aux);
	putLiteral(&words[26], helper);
	return 28;
}

static uint64_t callReverseRow(uint64_t* regs, const ReverseRow* row, uint64_t real, FunctionEntryPredicate isEntry);
static uint64_t signReverseArguments(uint64_t* regs, const ReverseRow* row, uint64_t real, FunctionEntryPredicate isEntry);

// A row with nothing to do after the call (no handler or out argument to authenticate on the way back, no struct copy that
// must outlive the helper) is a tail call, so exceptions cross it.
static bool reverseRowIsTailCall(const ReverseRow* row)
{
	return !row->authReturn && (row->structArg == 0) && (row->outCodeArg == 0);
}

size_t emitReverseThunk(uint32_t* words, const ReverseRow* row, uint64_t real, FunctionEntryPredicate isEntry)
{
	if ( reverseRowIsTailCall(row) )
		return emitTailCallThunkWith(words, row, real, (uint64_t)isEntry, (uint64_t)&signReverseArguments);
	return emitCallThunkWith(words, row, real, (uint64_t)isEntry, (uint64_t)&callReverseRow);
}

// Thunks are never in a page that is writable and executable at once. Each new thunk gets its own page: mapped read-write,
// filled, flushed and sealed read-execute, and never written again. Thunks are made as images bind, so one shared page
// would have to be reopened for writing while other threads may already be running thunks in it. The cost is one page
// per distinct adapted symbol and target (at most one per table row in practice). The pool is the cache below, which
// holds the lock; it only ever grows, and a hit reads an entry that is complete and a sealed page.
static const size_t kThunkPageSize = 16384;		// the largest page size of the hosts (Asahi has 16 KiB)

// row is a row of either table; the two tables are distinct arrays, so the pointer alone tells them apart. aux is the
// reverse direction's entry predicate, part of the key because the thunk carries it: a thunk made for one predicate is
// never reused for another.
struct ThunkEntry { const void* row; uint64_t real; uint64_t aux; uint64_t thunk; };
static ThunkEntry sThunks[128];
static size_t sThunkCount;
// Thunks are made by a bind or by dlsym, neither of which is async-signal-safe, so no signal handler can arrive on a thread
// that holds this lock and make one; it keeps concurrent binds and dlsym calls on other threads out of the cache. The
// calls that run through a thunk never touch it.
static volatile int sThunkLock;

static void flushInstructionCache(void* start, size_t length)
{
	uint64_t ctr;
	__asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
	const uintptr_t dline = 4UL << ((ctr >> 16) & 0xf);
	const uintptr_t iline = 4UL << (ctr & 0xf);
	const uintptr_t first = (uintptr_t)start, last = first + length;
	for (uintptr_t a = first & ~(dline - 1); a < last; a += dline)
		__asm__ volatile("dc cvau, %0" : : "r"(a) : "memory");
	__asm__ volatile("dsb ish" : : : "memory");
	for (uintptr_t a = first & ~(iline - 1); a < last; a += iline)
		__asm__ volatile("ic ivau, %0" : : "r"(a) : "memory");
	__asm__ volatile("dsb ish\n\tisb" : : : "memory");
}

bool sealExecutablePage(void* page, size_t length)
{
	flushInstructionCache(page, length);
	return mprotect(page, length, PROT_READ | PROT_EXEC) == 0;
}

enum class Direction : uint8_t { ArmToPlain, PlainToArm };

// 0 when no page can be had
static uint64_t emitThunkLocked(const void* row, Direction direction, uint64_t real, uint64_t aux)
{
	for (size_t i = 0; i != sThunkCount; ++i) {
		if ( (sThunks[i].row == row) && (sThunks[i].real == real) && (sThunks[i].aux == aux) )
			return sThunks[i].thunk;
	}
	if ( sThunkCount == sizeof(sThunks) / sizeof(sThunks[0]) )
		return 0;
	uint32_t words[40];
	size_t count;
	if ( direction == Direction::PlainToArm ) {
		count = emitReverseThunk(words, (const ReverseRow*)row, real, (FunctionEntryPredicate)aux);
	}
	else {
		const AdapterRow* adapterRow = (const AdapterRow*)row;
		const bool simple = (adapterRow->blockArg == 0) && (adapterRow->structArg == 0) && (adapterRow->ret == ReturnFix::None);
		count = simple ? emitAuthThunk(words, adapterRow->authMask, real) : emitCallThunk(words, adapterRow, real);
	}
	void* page = mmap(nullptr, kThunkPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if ( page == MAP_FAILED )
		return 0;
	memcpy(page, words, count * sizeof(uint32_t));
	if ( !sealExecutablePage(page, kThunkPageSize) ) {
		munmap(page, kThunkPageSize);
		return 0;
	}
	sThunks[sThunkCount++] = { row, real, aux, (uint64_t)page };
	return (uint64_t)page;
}

static uint64_t emitThunk(const void* row, Direction direction, uint64_t real, uint64_t aux)
{
	while ( __sync_lock_test_and_set(&sThunkLock, 1) ) { }
	const uint64_t thunk = emitThunkLocked(row, direction, real, aux);
	__sync_lock_release(&sThunkLock);
	return thunk;
}

// ------------------------------------------------------------------------------------------ the call thunk's work

// The mirror of a global block: its literal can be read-only, so plain code gets a copy with the invoke authenticated
// and the descriptor pointer and isa stripped (arm64e signs the isa with a data key: libclosure's
// __ptrauth_objc_isa_pointer, which Darling's plain libclosure defines empty). A global block's literal never changes while its image is loaded, so each mirror
// is built once, completely, before the table publishes it, and never written again: plain code may be running or
// copying it on another thread when the same block is passed again. An entry also keeps the literal's signed invoke and
// descriptor pointer: a different block at the same address (its image was unloaded and another one loaded there) gets a
// new mirror, and the old one is leaked, since a worker may still hold it. The mirrors never move; only the array of
// entries grows, so a published mirror stays valid.
struct Mirror { const BlockLiteral* original; const void* invoke; const void* descriptor; BlockLiteral* copy; };
static Mirror* sMirrors;
static size_t sMirrorCount;
static size_t sMirrorCapacity;
static volatile int sMirrorLock;

static BlockLiteral* mirrorOfGlobalBlock(const BlockLiteral* block, uint64_t plainInvoke)
{
	while ( __sync_lock_test_and_set(&sMirrorLock, 1) ) { }
	Mirror* entry = nullptr;
	for (size_t i = 0; i != sMirrorCount; ++i) {
		if ( sMirrors[i].original == block ) {
			entry = &sMirrors[i];
			break;
		}
	}
	if ( (entry != nullptr) && (entry->invoke == block->invoke) && (entry->descriptor == block->descriptor) ) {
		BlockLiteral* published = entry->copy;
		__sync_lock_release(&sMirrorLock);
		return published;
	}
	if ( (entry == nullptr) && (sMirrorCount == sMirrorCapacity) ) {
		const size_t capacity = sMirrorCapacity ? 2 * sMirrorCapacity : 64;
		Mirror* grown = (Mirror*)realloc(sMirrors, capacity * sizeof(Mirror));
		if ( grown == nullptr ) {
			dyld::warn("arm64e adapters: no memory for the mirrors of %lu global blocks\n", (unsigned long)capacity);
			__builtin_trap();
		}
		sMirrors = grown;
		sMirrorCapacity = capacity;
	}
	BlockLiteral* copy = (BlockLiteral*)malloc(sizeof(BlockLiteral));
	if ( copy == nullptr ) {
		dyld::warn("arm64e adapters: no memory for the mirror of a global block\n");
		__builtin_trap();
	}
	*copy = *block;
	copy->invoke = (void*)plainInvoke;
	copy->descriptor = (void*)stripData((uint64_t)block->descriptor);
	copy->isa = (void*)stripData((uint64_t)block->isa);
	if ( entry == nullptr )
		entry = &sMirrors[sMirrorCount++];
	*entry = { block, block->invoke, block->descriptor, copy };
	__sync_lock_release(&sMirrorLock);
	return copy;
}

// The tables below are lock free: sigaction() is async-signal-safe, so a handler that calls signal() or sigaction() on a
// thread that is inside an adapter must not meet a lock that thread holds. Every slot is one aligned word, read and
// written with relaxed atomics, and a stale or lost entry only makes a pointer come back unsigned or be refused.

// The handler that each signal was last given through a signal or sigaction row, as plain code has it, and only when
// that handler really authenticated (a signature that arm64e code made); 0 when the last install was anything else. It
// is the one thing signal() signs on the way back.
//
// Every value this module signs gets signed by one of two paths, and each needs a real signature first:
//   1. signal() result R: signed only when R equals the table entry of its signal, which only a successful
//      authentication ever wrote (so R is a pointer that arm64e code signed itself, re-signed for the same code);
//   2. _Block_copy copy: its invoke is signed from the original's invoke, only when that authenticated at the original's
//      own address.
// A pointer that the ring below accepted (plain code's own value) is never recorded, so it is never signed. dlsym, the GOT
// override and the fixups sign or bind addresses that dyld itself resolved, not values that a caller supplies.
static const int32_t kSignalCount = 32;
static uint64_t sInstalledHandlers[kSignalCount];

// A signal number is an int: the upper half of its register is not part of it
static inline int32_t signalNumber(uint64_t reg)
{
	return (int32_t)reg;
}

static inline bool validSignal(int32_t sig)
{
	return (sig > 0) && (sig < kSignalCount);
}

// plainHandler is 0 for an install that did not authenticate (a ring-accepted value, SIG_DFL, SIG_IGN, garbage): the
// handler that was recorded before is no longer the installed one
static void recordInstalledHandler(int32_t sig, uint64_t plainHandler)
{
	if ( validSignal(sig) )
		__atomic_store_n(&sInstalledHandlers[sig], plainHandler, __ATOMIC_RELAXED);
}

static bool wasInstalledHere(int32_t sig, uint64_t handler)
{
	return validSignal(sig) && (__atomic_load_n(&sInstalledHandlers[sig], __ATOMIC_RELAXED) == handler);
}

// The plain handlers this module handed out unsigned (signal() results and sigaction old actions that arm64e code did
// not install through an adapter). Arm64e code that saves one and restores it passes it back as it got it, which does not
// authenticate; an exact match is accepted, nothing else that fails is, so this is no way to make a forged pointer pass.
// A ring: when it is full the oldest entry goes, and that handler can no longer be restored.
//
// The ring is lock free: one aligned word per slot, read and written with relaxed atomics. The two directions each keep their own.
static const unsigned kRingCount = 64;
struct PointerRing {
	uint64_t	slots[kRingCount];
	uint32_t	next;
};

static bool ringHolds(const PointerRing& ring, uint64_t pointer)
{
	if ( pointer == 0 )
		return false;
	for (unsigned i = 0; i != kRingCount; ++i) {
		if ( __atomic_load_n(&ring.slots[i], __ATOMIC_RELAXED) == pointer )
			return true;
	}
	return false;
}

static void ringAdd(PointerRing& ring, uint64_t pointer)
{
	const uint32_t slot = __atomic_fetch_add(&ring.next, 1, __ATOMIC_RELAXED) % kRingCount;
	__atomic_store_n(&ring.slots[slot], pointer, __ATOMIC_RELAXED);
}

static PointerRing sHandedOut;

static bool wasHandedOut(uint64_t pointer)
{
	return ringHolds(sHandedOut, pointer);
}

static void recordHandedOut(uint64_t plainHandler)
{
	if ( isSpecialHandler(plainHandler) || wasHandedOut(plainHandler) )
		return;
	ringAdd(sHandedOut, plainHandler);
}

// A handler argument: key IA, discriminator 0 (what paciza makes, and the compiler for a C function pointer). What does
// not authenticate stays unusable unless it is exactly a plain handler handed out above. genuine says that the signature
// was real: only then may the handler be remembered as one that arm64e code installed.
struct HandlerArg { uint64_t value; bool genuine; };

static HandlerArg authenticateHandler(uint64_t pointer)
{
	if ( isSpecialHandler(pointer) )
		return { pointer, false };
	const uint64_t result = authenticateIA(pointer, 0);
	if ( authenticated(result) )
		return { result, true };
	if ( wasHandedOut(pointer) )
		return { pointer, false };
	return { result, false };
}

// An arm64e image signs a block's copy and dispose helpers (IA, address diversified) and the plain blocks runtime calls
// them unsigned, and rewriting a shared block would corrupt it for its other users; the proxy block that would serve both
// needs an arm64e compiled shim: until then the call stops here, with the reason.
static void refuseBlock(const AdapterRow* row, const char* what)
{
	dyld::warn("arm64e adapters: %s was passed %s by an arm64e image; plain code cannot call it and rewriting it in place would corrupt it for its other users: this needs the arm64e shim (decision Q3 option B)\n", row->symbol, what);
	__builtin_trap();
}

// Only an arm64e image signs a block's invoke, its descriptor pointer and its helpers. A block that plain code made
// (Foundation's completion handlers) has none of them signed, and plain code can call it as it is. An invoke whose signature
// happens to be zero looks unsigned, so a block also counts as arm64e-made when its descriptor pointer carries signature
// bits (data key; an arm64e small descriptor always has them) or, in the classic layout, when its copy helper does. A small
// descriptor's helpers are relative offsets, which carry no signature, so its copy field is not read.
struct BlockDescriptorWithHelpers { uint64_t reserved; uint64_t size; uint64_t copy; uint64_t dispose; };
static bool blockMadeByArm64e(const BlockLiteral* block)
{
	if ( stripCode((uint64_t)block->invoke) != (uint64_t)block->invoke )
		return true;
	const uint64_t descriptor = (uint64_t)block->descriptor;
	if ( stripData(descriptor) != descriptor )
		return true;
	if ( ((block->flags & kBlockHasCopyDispose) == 0) || (descriptor == 0) || (block->flags & kBlockSmallDescriptor) )
		return false;
	const uint64_t copyHelper = ((const BlockDescriptorWithHelpers*)descriptor)->copy;
	return stripCode(copyHelper) != copyHelper;
}

// Plain libclosure reads the descriptor pointer as it is (no ptrauth: _Block_get_descriptor), in either layout, so plain
// code gets it stripped. The arm64e Block_copy keeps a classic descriptor pointer as it is in the copy and re-signs a
// small one for the copy's address after authenticating it; this does the same for what the plain Block_copy made.
static uint64_t descriptorOfCopy(const BlockLiteral* original, uint64_t descriptor, BlockLiteral* copy)
{
	if ( (original->flags & kBlockSmallDescriptor) == 0 )
		return descriptor;
	const uint64_t modifier = ((uint64_t)&original->descriptor & 0x0000FFFFFFFFFFFFULL) | ((uint64_t)kDescriptorDiscriminator << 48);
	const uint64_t plain = authenticateDA(descriptor, modifier);
	if ( plain != stripData(plain) )
		return plain;	// failed: unusable, as the invoke of a block that fails authentication
	return AdapterSign::signPointer(plain, &copy->descriptor, true, kDescriptorDiscriminator, 2);
}

typedef uint64_t (*Call8)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

static uint64_t callRow(uint64_t* regs, const AdapterRow* row, uint64_t real)
{
	uint64_t a[8];
	memcpy(a, regs, sizeof(a));
	uint8_t genuine = 0;	// bit i: argument i was a real signature
	for (unsigned i = 0; i != 8; ++i) {
		if ( (row->authMask >> i) & 1 ) {
			const HandlerArg arg = authenticateHandler(a[i]);
			a[i] = arg.value;
			genuine |= (uint8_t)(arg.genuine << i);
		}
	}

	// An address-diversified invoke is authenticated with the address of its own field. A stack block is rewritten for the
	// call only (the callee copies it or runs it before it returns) and gets its signature back afterwards. A heap block
	// is shared: plain code needs its invoke unsigned and arm64e code needs it signed, and no rewrite serves both, so it
	// is refused. So is any block with copy or dispose helpers, whose pointers arm64e signs and plain code calls unsigned.
	// A block that plain code made goes through as it is, and an invoke that fails authentication is never written into the
	// caller's block: it stays signed, so plain code that calls it faults. The descriptor pointer is stripped and restored with
	// the invoke.
	void** restoreSlot = nullptr;
	void* restoreValue = nullptr;
	void* restoreDescriptor = nullptr;
	if ( (row->blockArg != 0) && (a[row->blockArg - 1] != 0) && blockMadeByArm64e((const BlockLiteral*)a[row->blockArg - 1]) ) {
		BlockLiteral* block = (BlockLiteral*)a[row->blockArg - 1];
		// refused before any authentication, which with FPAC would stop the process without the message
		if ( ((block->flags & kBlockIsGlobal) == 0) && (block->flags & kBlockHasCopyDispose) )
			refuseBlock(row, "a block with copy and dispose helpers");
		if ( ((block->flags & kBlockIsGlobal) == 0) && (block->flags & kBlockNeedsFree) )
			refuseBlock(row, "a heap block");
		const uint64_t plainInvoke = authenticateIA((uint64_t)block->invoke, (uint64_t)&block->invoke);
		if ( block->flags & kBlockIsGlobal ) {
			a[row->blockArg - 1] = (uint64_t)mirrorOfGlobalBlock(block, plainInvoke);
		}
		else {
			if ( authenticated(plainInvoke) ) {
				restoreSlot = &block->invoke;
				restoreValue = block->invoke;
				restoreDescriptor = block->descriptor;
				block->invoke = (void*)plainInvoke;
				block->descriptor = (void*)stripData((uint64_t)block->descriptor);
			}
		}
	}

	// The callee gets private copies of both structs: the caller's can be read-only, and another thread can write to the
	// caller's memory while the call runs, so nothing is read from it again after the copy. The old action goes back to
	// the caller only when the call succeeded (a failed call leaves it as it was). The copies are plain memcpy: under
	// Darling an invalid act or old action faults in the caller's own sigaction too (libplatform's sigaction.c reads
	// act->sa_handler, the emulated syscall writes the old action directly), so there is no EFAULT to preserve.
	uint64_t structCopy[2];
	uint64_t oldCopy[2];
	bool actCopied = false, structGenuine = false;
	void* callerOld = nullptr;
	if ( (row->structArg != 0) && (a[row->structArg - 1] != 0) ) {
		memcpy(structCopy, (const void*)a[row->structArg - 1], sizeof(structCopy));
		const HandlerArg arg = authenticateHandler(structCopy[0]);
		structCopy[0] = arg.value;
		structGenuine = arg.genuine;
		actCopied = true;
		a[row->structArg - 1] = (uint64_t)structCopy;
	}
	if ( (row->structArg != 0) && (a[row->structArg] != 0) ) {
		callerOld = (void*)a[row->structArg];
		oldCopy[0] = oldCopy[1] = 0;
		a[row->structArg] = (uint64_t)oldCopy;
	}

	// Block_copy: the original's signature is checked before anything is signed for the copy
	uint64_t originalBlock = 0, originalInvoke = 0, originalDescriptor = 0;
	// (a block that plain code made is copied by the plain Block_copy as it is: nothing is authenticated or signed)
	if ( (row->ret == ReturnFix::ResignCopiedBlock) && (a[0] != 0) && blockMadeByArm64e((const BlockLiteral*)a[0]) ) {
		BlockLiteral* block = (BlockLiteral*)a[0];
		if ( (block->flags & kBlockHasCopyDispose) && ((block->flags & kBlockIsGlobal) == 0) )
			refuseBlock(row, "a block with copy and dispose helpers");
		originalBlock = a[0];
		originalInvoke = authenticateIA((uint64_t)block->invoke, (uint64_t)&block->invoke);
		// the plain Block_copy reads the descriptor of a stack block only (it retains a heap block, returns a global one)
		if ( (block->flags & (kBlockIsGlobal | kBlockNeedsFree)) == 0 ) {
			originalDescriptor = (uint64_t)block->descriptor;
			block->descriptor = (void*)stripData(originalDescriptor);
		}
	}
	else if ( (row->ret == ReturnFix::ResignCopiedBlock) && (a[0] != 0) ) {
		// An arm64e block without helpers whose invoke signature at its own address is zero looks plain; its copy still needs
		// a signature for the copy's address. Signing never faults, and arm64e code holds the copy that Block_copy returns.
		const BlockLiteral* block = (const BlockLiteral*)a[0];
		const uint64_t invoke = (uint64_t)block->invoke;
		if ( ((block->flags & kBlockHasCopyDispose) == 0) && (AdapterSign::signPointer(invoke, (void*)&block->invoke, true, 0, 0) == invoke) ) {
			originalBlock = a[0];
			originalInvoke = invoke;
		}
	}

	// the handler that signal() replaces is looked up before this call records the new one
	uint64_t result = ((Call8)real)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);

	if ( restoreSlot != nullptr ) {
		*restoreSlot = restoreValue;
		((BlockLiteral*)a[row->blockArg - 1])->descriptor = restoreDescriptor;
	}
	if ( originalDescriptor != 0 )
		((BlockLiteral*)originalBlock)->descriptor = (void*)originalDescriptor;
	const int32_t sig = signalNumber(a[0]);
	if ( (row->structArg != 0) && ((int)result == 0) ) {
		// sigaction succeeded. The old action holds the handler that was installed before. Like signal(), it is signed
		// only when it is the one that arm64e code installed with a real signature; any other (plain code's) goes back as it
		// is, and is remembered so that arm64e code can pass it back. This looks at the table before the new handler is
		// recorded in it.
		if ( callerOld != nullptr ) {
			if ( !isSpecialHandler(oldCopy[0]) ) {
				if ( wasInstalledHere(sig, oldCopy[0]) )
					oldCopy[0] = AdapterSign::signPointer(oldCopy[0], nullptr, false, 0, 0);
				else
					recordHandedOut(oldCopy[0]);
			}
			memcpy(callerOld, oldCopy, sizeof(oldCopy));
		}
		// the handler in act is the one installed, remembered only when its signature was real
		if ( actCopied )
			recordInstalledHandler(sig, structGenuine ? structCopy[0] : 0);
	}
	switch ( row->ret ) {
		case ReturnFix::None:
			break;
		case ReturnFix::SignInstalledHandler: {
			const bool failed = (result == ~0ULL);
			if ( !isSpecialHandler(result) ) {
				if ( wasInstalledHere(sig, result) )
					result = AdapterSign::signPointer(result, nullptr, false, 0, 0);
				else
					recordHandedOut(result);
			}
			if ( !failed )
				recordInstalledHandler(sig, ((genuine >> 1) & 1) ? a[1] : 0);
			break;
		}
		case ReturnFix::ResignCopiedBlock:
			// a copy was made when the result is another block than the argument (a global or heap block comes back as it is, and is not written); a failed authentication signs nothing
			if ( (originalBlock != 0) && (result != 0) && (result != originalBlock) && authenticated(originalInvoke) ) {
				BlockLiteral* copy = (BlockLiteral*)result;
				copy->invoke = (void*)AdapterSign::signPointer(originalInvoke, &copy->invoke, true, 0, 0);
				if ( originalDescriptor != 0 )
					copy->descriptor = (void*)descriptorOfCopy((const BlockLiteral*)originalBlock, originalDescriptor, copy);
			}
			break;
	}
	return result;
}

// ------------------------------------------------------------------------------------------ bind time

// report mode: a symbol is named once per direction, by a 64-bit FNV-1a hash (a name pointer may not outlive its image; a
// collision only loses a line of a diagnostic). dlsym reaches this without dyld's lock, so the list is guarded by the
// thunk cache's lock.
static uint64_t sReported[2048];
static unsigned sReportedCount;

static bool firstReport(uint64_t hash)
{
	for (unsigned i = 0; i != sReportedCount; ++i) {
		if ( sReported[i] == hash )
			return false;
	}
	if ( sReportedCount == sizeof(sReported) / sizeof(sReported[0]) )
		return false;
	sReported[sReportedCount++] = hash;
	return true;
}

static void reportMissingRow(const char* symbol, const char* binder, const char* bound)
{
	uint64_t hash = 1469598103934665603ULL;
	for (const char* c = binder; *c != '\0'; ++c)
		hash = (hash ^ (uint8_t)*c) * 1099511628211ULL;
	for (const char* c = symbol; *c != '\0'; ++c)
		hash = (hash ^ (uint8_t)*c) * 1099511628211ULL;
	while ( __sync_lock_test_and_set(&sThunkLock, 1) ) { }
	const bool first = firstReport(hash);
	__sync_lock_release(&sThunkLock);
	if ( !first )
		return;
	dyld::warn("arm64e adapters: %s is bound by %s to %s and has no row\n", symbol, binder, bound);
}

uint64_t adaptedTarget(const char* symbol, uint64_t target, bool targetIsArm64e)
{
	if ( (sMode == AdapterMode::Off) || targetIsArm64e )
		return target;
	const AdapterRow* row = findAdapterRow(symbol);
	if ( row == nullptr ) {
		if ( sMode == AdapterMode::Report )
			reportMissingRow(symbol, "an arm64e image", "a plain function");
		return target;
	}
	if ( row->status == AdapterStatus::HandledElsewhere )
		return target;
	if ( row->status == AdapterStatus::Unsupported ) {
		dyld::warn("arm64e adapters: %s is imported by an arm64e image and has no adapter (%s); calls with a signed pointer fault\n",
				   symbol, row->evidence);
		return target;
	}
	const uint64_t thunk = emitThunk(row, Direction::ArmToPlain, target, 0);
	if ( thunk == 0 ) {
		dyld::warn("arm64e adapters: no room for a thunk for %s; it is bound unadapted and calls with a signed pointer fault\n", symbol);
		return target;
	}
	return thunk;
}

// ------------------------------------------------------------------------------------------ the opposite direction

// The handlers that this module authenticated and handed back raw to plain code (the results of get_terminate and of the old
// handler of set_terminate). Plain code that passes one back gets it signed again: arm64e code signed it first, so this
// restores a signature that was verified and creates no new one. Only a value that authenticated is ever recorded. A lost
// entry only makes a restore fail closed.
static PointerRing sHandedBack;

static bool wasHandedBack(uint64_t pointer)
{
	return ringHolds(sHandedBack, pointer);
}

static void recordHandedBack(uint64_t plainHandler)
{
	if ( wasHandedBack(plainHandler) )
		return;
	ringAdd(sHandedBack, plainHandler);
}

bool functionStartsContain(const uint8_t* blob, size_t size, uint64_t offset)
{
	uint64_t address = 0;
	size_t i = 0;
	while ( i < size ) {
		uint64_t delta = 0;
		unsigned shift = 0;
		bool more;
		do {
			if ( (i >= size) || (shift > 63) )
				return false;
			const uint8_t byte = blob[i++];
			delta |= (uint64_t)(byte & 0x7f) << shift;
			shift += 7;
			more = (byte & 0x80) != 0;
		} while ( more );
		if ( delta == 0 )
			break;
		if ( delta > UINT64_MAX - address )
			return false;
		address += delta;
		if ( address == offset )
			return true;
		if ( address > offset )
			return false;
	}
	return false;
}

const ReverseRow* reverseRows(size_t* count)
{
	*count = sizeof(kReverseRows) / sizeof(kReverseRows[0]);
	return kReverseRows;
}

const ReverseRow* findReverseRow(const char* symbol)
{
	return kReverseRowIndex.lookup(kReverseRows, symbol);
}

const char* validateReverseRows(const ReverseRow* rows, size_t count)
{
	for (size_t i = 0; i != count; ++i) {
		const ReverseRow& r = rows[i];
		if ( (r.symbol == nullptr) || (r.symbol[0] != '_') )
			return "a symbol is missing the Mach-O underscore";
		for (size_t j = 0; j != i; ++j) {
			if ( strcmp(rows[j].symbol, r.symbol) == 0 )
				return "a symbol has two reverse rows";
		}
		if ( (r.evidence == nullptr) || (r.evidence[0] == '\0') )
			return "a row has no evidence";
		const bool acts = (r.signMask != 0) || r.authReturn || (r.structArg != 0) || (r.outCodeArg != 0);
		if ( (r.structArg == 0) && ((r.structWords != 0) || (r.structSignMask != 0) || (r.structLastWordVersion != 0)) )
			return "a row without a struct argument describes a struct";
		if ( r.status == AdapterStatus::Unsupported ) {
			if ( acts )
				return "a row without an adapter has an action";
			continue;
		}
		if ( r.status == AdapterStatus::HandledElsewhere )
			return "the opposite direction has no HandledElsewhere rows";
		if ( r.indirectResult || r.fpArgs )
			return "a reverse thunk does not keep x8 or v0-v7 across its helper call";
		if ( (r.fpReturn || r.wideReturn) && !reverseRowIsTailCall(&r) )
			return "the call thunk returns only x0, so a result in v0 or x0:x1 needs a row that tail-calls";
		if ( !acts )
			return "a row does nothing";
		if ( r.argCount > 8 )
			return "a row takes more than eight register arguments";
		if ( (r.argCount < 8) && ((r.signMask >> r.argCount) != 0) )
			return "a sign mask names an argument the row does not have";
		if ( (r.outCodeArg > r.argCount) || (r.outCodeArg == r.structArg && r.outCodeArg != 0) || ((r.outCodeArg != 0) && ((r.signMask >> (r.outCodeArg - 1)) & 1)) )
			return "an out argument is out of range, is the struct argument, or is also in the sign mask";
		if ( r.structArg != 0 ) {
			if ( r.structArg > r.argCount )
				return "a struct argument is out of range";
			if ( (r.structWords == 0) || (r.structWords > 8) || (r.structSignMask == 0) || ((r.structSignMask >> r.structWords) != 0) )
				return "a struct has no words, more than eight, or a sign mask outside them";
			if ( (r.structLastWordVersion != 0) && (r.structWords < 2) )
				return "a versioned struct has no word besides its version";
			if ( (r.signMask >> (r.structArg - 1)) & 1 )
				return "the struct argument is also in the sign mask";
		}
	}
	return nullptr;
}

// Plain code is the source of every masked argument, so a signature is made only for what the predicate vouches for (a
// function entry of a plain image) or for a handler that was authenticated and handed back before. Everything else goes through
// unchanged and the arm64e callee that authenticates it fails. Without a predicate only handed-back handlers are signed. A
// handler that comes back must authenticate under IA/0: one that does not stops the process. The non-hint authentication is
// fine here: a reverse thunk only exists in a process that has an arm64e cache image, which runs on PAC hardware.
//
// isEntry is the predicate the caller of reverseAdaptedTarget gave when this thunk was made; it travels in the thunk's own
// literals, so two predicates never see each other's thunks.
static uint64_t signPlainCode(uint64_t value, FunctionEntryPredicate isEntry)
{
	if ( (value != 0) && (((isEntry != nullptr) && isEntry(value)) || wasHandedBack(value)) )
		return AdapterSign::signPointer(value, nullptr, false, 0, 0);
	return value;
}

// signs the masked arguments in place; the tail-call thunk reloads them from regs
static uint64_t signReverseArguments(uint64_t* regs, const ReverseRow* row, uint64_t, FunctionEntryPredicate isEntry)
{
	for (unsigned i = 0; i != 8; ++i) {
		if ( (row->signMask >> i) & 1 )
			regs[i] = signPlainCode(regs[i], isEntry);
	}
	return 0;
}

// A code pointer that comes back must authenticate under IA/0: one that does not stops the process. The non-hint authentication
// is fine here: a reverse thunk only exists in a process that has an arm64e cache image, which runs on PAC hardware.
static uint64_t authenticateForPlain(const ReverseRow* row, uint64_t value)
{
	const uint64_t authenticatedValue = authenticateIA(value, 0);
	if ( !authenticated(authenticatedValue) ) {
		dyld::warn("arm64e adapters: %s returned a code pointer that does not authenticate (IA, discriminator 0); it is not handed to plain code\n", row->symbol);
		__builtin_trap();
	}
	return authenticatedValue;
}

static uint64_t callReverseRow(uint64_t* regs, const ReverseRow* row, uint64_t real, FunctionEntryPredicate isEntry)
{
	uint64_t a[8];
	memcpy(a, regs, sizeof(a));
	signReverseArguments(a, row, real, isEntry);
	uint64_t calleeStruct[8] = {};
	if ( (row->structArg != 0) && (a[row->structArg - 1] != 0) ) {
		// a plain memcpy: the callee reads the same struct itself, so a pointer that cannot be read faults there anyway
		const uint64_t* callerStruct = (const uint64_t*)a[row->structArg - 1];
		// an older caller's struct ends before the word its version does not have yet: reading it would read past its end
		const bool shortStruct = (row->structLastWordVersion != 0) && (callerStruct[0] < row->structLastWordVersion);
		const unsigned words = shortStruct ? row->structWords - 1u : row->structWords;
		memcpy(calleeStruct, callerStruct, words * sizeof(uint64_t));
		for (unsigned i = 0; i != words; ++i) {
			if ( (row->structSignMask >> i) & 1 )
				calleeStruct[i] = signPlainCode(calleeStruct[i], isEntry);
		}
		a[row->structArg - 1] = (uint64_t)calleeStruct;
	}
	uint64_t result = ((Call8)real)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
	if ( row->authReturn && !isSpecialHandler(result) ) {
		result = authenticateForPlain(row, result);
		recordHandedBack(result);
	}
	if ( (row->outCodeArg != 0) && ((int)result != 0) && (a[row->outCodeArg - 1] != 0) ) {
		uint64_t* out = (uint64_t*)a[row->outCodeArg - 1];
		if ( !isSpecialHandler(*out) )
			*out = authenticateForPlain(row, *out);
	}
	return result;
}

// The table is validated once, before the first reverse thunk is bound. A table that fails binds no reverse row at all, and
// one warning names the first bad row and the reason; the process goes on with the raw targets.
static bool reverseTableIsUsable()
{
	static enum { Unchecked, Usable, Refused } sState = Unchecked;
	if ( sState == Unchecked ) {
		size_t count = 0;
		const ReverseRow* rows = reverseRows(&count);
		const char* error = validateReverseRows(rows, count);
		sState = (error == nullptr) ? Usable : Refused;
		if ( error != nullptr ) {
			size_t bad = 1;
			while ( (bad < count) && (validateReverseRows(rows, bad) == nullptr) )
				++bad;
			const char* symbol = rows[bad - 1].symbol;
			dyld::warn("arm64e adapters: the reverse table is refused at %s (%s); no reverse row is bound\n", (symbol != nullptr) ? symbol : "a row with no symbol", error);
		}
	}
	return sState == Usable;
}

uint64_t reverseAdaptedTarget(const char* symbol, uint64_t target, bool targetIsArm64e, FunctionEntryPredicate isEntry)
{
	if ( (sMode == AdapterMode::Off) || !targetIsArm64e )
		return target;
	if ( !reverseTableIsUsable() )
		return target;
	const ReverseRow* row = findReverseRow(symbol);
	if ( row == nullptr ) {
		if ( sMode == AdapterMode::Report )
			reportMissingRow(symbol, "a plain image", "an arm64e function");
		return target;
	}
	if ( row->status == AdapterStatus::Unsupported ) {
		dyld::warn("arm64e adapters: %s is bound by a plain image to an arm64e image and has no adapter (%s); a code pointer it passes or receives is not converted\n",
				   symbol, row->evidence);
		return target;
	}
	const uint64_t thunk = emitThunk(row, Direction::PlainToArm, target, (uint64_t)isEntry);
	if ( thunk == 0 ) {
		dyld::warn("arm64e adapters: no room for a thunk for %s; it is bound unadapted\n", symbol);
		return target;
	}
	return thunk;
}

#else // not arm64: arm64e importers do not exist, so nothing is ever adapted

static const AdapterRow kRows[] = { { "_unused", 0, 0, 0, ReturnFix::None, 0, AdapterStatus::Unsupported, "not arm64" } };
void setAdapterMode(AdapterMode) { }
const AdapterRow* adapterRows(size_t* count) { *count = 0; return kRows; }
const AdapterRow* findAdapterRow(const char*) { return nullptr; }
const char* validateAdapterRows(const AdapterRow*, size_t) { return nullptr; }
uint64_t adaptedTarget(const char*, uint64_t target, bool) { return target; }
static const ReverseRow kReverseRows[] = { { "_unused", 0, false, 0, AdapterStatus::Unsupported, "not arm64" } };
const ReverseRow* reverseRows(size_t* count) { *count = 0; return kReverseRows; }
const ReverseRow* findReverseRow(const char*) { return nullptr; }
const char* validateReverseRows(const ReverseRow*, size_t) { return nullptr; }
uint64_t reverseAdaptedTarget(const char*, uint64_t target, bool, FunctionEntryPredicate) { return target; }
bool functionStartsContain(const uint8_t*, size_t, uint64_t) { return false; }
size_t emitReverseThunk(uint32_t*, const ReverseRow*, uint64_t, FunctionEntryPredicate) { return 0; }
size_t emitAuthThunk(uint32_t*, uint8_t, uint64_t) { return 0; }
size_t emitCallThunk(uint32_t*, const AdapterRow*, uint64_t) { return 0; }
uint64_t callThunkHelperAddress() { return 0; }

#endif

} // namespace darling
} // namespace dyld3
