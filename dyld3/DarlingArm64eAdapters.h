// DARLING arm64e compat: callback-taking exports of Darling's plain arm64 libraries, as seen by arm64e importers.
//
// An arm64e image hands PAC-signed code pointers to a plain callee, which calls them with a plain BLR and faults. The
// loader knows at bind time that the importer is arm64e and that the resolved target is a plain image, so it binds a
// small thunk instead: it authenticates the signature on
// the way in (a pointer that does not authenticate stays unusable) and, for the few exports that hand a pointer back, signs
// it on the way out. A table of rows says which.
#ifndef DarlingArm64eAdapters_h
#define DarlingArm64eAdapters_h

#include <stddef.h>
#include <stdint.h>
#include <mach/machine.h>

namespace dyld3 {
namespace darling {

enum class AdapterStatus : uint8_t {
	Probed,				// an L2 ABI probe check runs this shape
	ShapeOnly,			// the prototype has the same shape as a probed row; not run itself
	HandledElsewhere,	// no thunk: the pointer is handled by another patch (evidence says which); no warning
	Unsupported			// the shape is known to matter and is not adapted; evidence says why
};

enum class ReturnFix : uint8_t {
	None,
	// signal(): argument 0 is the signal number. The handler installed through an adapter row is remembered per signal; the
	// result is signed IA, discriminator 0, only when it is that handler. SIG_DFL, SIG_IGN and SIG_ERR come back as they
	// are, and so does any other value (plain code installed it), so that a later authenticated call faults instead of
	// running a forged pointer. A handler that came back unsigned is accepted again when arm64e code passes it back.
	SignInstalledHandler,
	// _Block_copy(): when a copy was made, its invoke is signed for the copy's own address (IA, address diversified,
	// discriminator 0) from the original's invoke, which is authenticated first; a failed authentication leaves the copy as is.
	// A block with copy and dispose helpers that an arm64e image made (not a global one) is refused with a message and a
	// trap: arm64e signs the helpers and the plain blocks runtime calls them unsigned. A block that plain code made has an
	// invoke with no signature bits and plain helpers, and is copied. The plain Block_copy gets an arm64e stack block's
	// descriptor pointer stripped; the copy gets it back as the arm64e Block_copy would leave it (a classic one as it was,
	// a small one authenticated and re-signed for the copy's address).
	// Accepted trade-off: an arm64e block without helpers whose invoke signature is zero looks plain, so its copy is signed
	// whenever signing the invoke at the original's address gives it back unchanged. A block that plain code made meets that
	// test too, by chance (one in 2^n for an n-bit signature, about 1/256), and plain code that calls its copy then faults.
	ResignCopiedBlock
};

// Known limits of the block rows. A longjmp or a C++ exception out of the callee (a dispatch_once body, say) skips the
// restore after the call, so a stack block keeps its authenticated invoke and stripped descriptor pointer, and arm64e code
// that calls it again faults. The heap copy that the Block_copy row hands back has the arm64e shape (signed invoke and
// descriptor pointer), so plain code that reaches it outside the rows (_Block_signature, Block_size) reads a signed
// descriptor pointer and faults.

// Argument numbers are counts from 0, one integer register each. Code pointers that arm64e code passes were signed with
// key IA and discriminator 0 by its compiler (L2 README: the pointers `hand` records, and check 19 calling one it signed
// that way): they are authenticated, so that a corrupted or unsigned pointer faults. 0, 1 and -1 pass unchanged (NULL
// destructors, SIG_DFL, SIG_IGN, SIG_ERR). The thunk path only exists for arm64e importers, which run on PAC hardware.
struct AdapterRow {
	const char*		symbol;			// Mach-O name, with the leading underscore
	uint8_t			authMask;		// bit i: argument i is a code pointer to authenticate
	uint8_t			blockArg;		// argument number + 1 of a block pointer whose invoke is authenticated (its descriptor pointer stripped), 0 for none (see Blocks below)
	uint8_t			structArg;		// argument number + 1 of a pointer to a struct whose first word is a signal handler, followed by the out struct of the old one (sigaction), 0 for none
	ReturnFix		ret;
	uint8_t			argCount;		// register arguments up to the last one the row touches; at most 8 (a call thunk takes no FP or stack arguments)
	AdapterStatus	status;
	const char*		evidence;		// the probe check or the reason; never empty
};

// Blocks. A stack block with plain captures and a global block run, with the descriptor pointer stripped for plain code.
// A heap block, and any block with copy and dispose helpers (arm64e signs those pointers with the address of the
// descriptor field, and plain code calls them unsigned), make
// the adapter stop with SIGTRAP and a message naming the symbol and the arm64e shim. So dispatch_async or dispatch_once of
// a block that captures an object or a __block variable, or of a heap block, stops here; most Objective-C dispatch_async
// calls are in that group, and so is a heap block that the adapted _Block_copy made and that is then dispatched. That is
// deliberate: rewriting a shared block corrupts it for its other users, and a proxy block needs code compiled for arm64e.
// It is the concrete evidence that the arm64e shim (decision Q3 option B) is needed from L5.
//
// SIG_HOLD (5) is not special: only sigset takes it, and sigset has no adapter (an unsupported row).

inline bool cpusubtypeIsArm64e(cpu_subtype_t subtype)
{
	return (subtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E;
}

const AdapterRow* adapterRows(size_t* count);
const AdapterRow* findAdapterRow(const char* symbol);

// Why a table is malformed, or nullptr. Used on the built-in table by the host test and on synthetic ones.
const char* validateAdapterRows(const AdapterRow* rows, size_t count);

// What an arm64e importer should bind for `symbol` when the resolved target is at `target`: a thunk when the table has
// a row for it and the target is a plain image, otherwise `target`. An Unsupported row binds the target and warns.
// The caller has checked that the importer is arm64e. Interposing: an interposer's own address is not wrapped (the hook
// compares it with the target image); the replacee of an interpose tuple in an arm64e image binds to the same thunk as
// every other arm64e importer's reference to that symbol, so those match each other, but a plain image's direct reference
// is the raw function and is not interposed by an arm64e interposer (not tested under a guest). Safe to call from several threads (the thunk cache and the report-mode list share one lock).
uint64_t adaptedTarget(const char* symbol, uint64_t target, bool targetIsArm64e);

// ------------------------------------------------------------------------------------------ the opposite direction
//
// A PLAIN importer (Darling's libobjc, any non-arm64e image) binding an export of an ARM64E image (the shared cache's
// libc++ and libc++abi). The arm64e callee authenticates or re-signs the function pointers it is given (key IA, discriminator
// 0: the schema of a C function pointer, which the open-source libc++abi's re-sign into its __ptrauth fields authenticates its
// source with) and hands handlers back signed; plain code signs nothing and calls what it gets with a plain BLR. libobjc's
// std::set_terminate(&_objc_terminate) at init stored an unsigned pointer that __cxa_init_primary_exception then failed to
// authenticate, so every throw trapped. Only these binds get a thunk (the hooks in ImageLoaderMachOCompressed.cpp check that the
// importer is plain and the exporter arm64e; an arm64e importer binds the arm64e export directly, and an interposer's own
// address is never wrapped). It is on in the same cases as the forward direction: DYLD_DARLING_ARM64E_ADAPTERS=off turns it
// off and report names the exports with no row, and that variable is honoured only where the other loader environment
// variables that choose the shared cache are (dyld2.cpp).
//
// Result: a handler that comes back is AUTHENTICATED (IA, 0) and handed to plain code raw. One that does not authenticate stops
// the process with a message naming the symbol; 0, 1 and -1 pass. A signature is never stripped without being authenticated.
//
// Argument: a code pointer is signed (IA, 0) only when the predicate says it is a function entry of a loaded PLAIN image, or it
// is exactly a handler this module handed back before (a round trip: set_terminate(get_terminate())). 0, an address in an arm64e
// or cache image, a mid-function address, data and a value that already carries a signature are passed as they are, so the
// arm64e callee fails to authenticate them. An image with no function-starts table signs nothing.
//
// Residual trust. (1) A plain caller of a bound thunk can get any function entry of a plain image installed as a handler (a
// terminate handler, a destructor of a thrown object): it could call that entry itself, so this gives it no new reach, but the
// thunk is not a check that the entry is a sensible handler. (2) The entry check reads the image's mapped LINKEDIT without
// dyld's lock, like dladdr: a dlclose of that image during the call is a race. The lock is not taken: dladdr, which reads the
// same image list and LINKEDIT, takes none, and a thunk is called from arbitrary library code, where taking dyld's lock could
// deadlock a thread that already holds it.
//
// Not covered by a register thunk, and so not by this table: (a) vtables and typeinfo of plain code handed to the arm64e
// libc++abi (a plain image throwing a class through the cache's __cxa_throw: the cache's catch matching calls through plain,
// unsigned vtables; that needs a design decision, not a row); (b) plain code reading or writing the handler data exports
// (___cxa_terminate_handler, ___cxa_unexpected_handler, ___cxa_new_handler) directly; (c) dlsym by a plain caller, which returns
// the raw address; (d) arguments beyond register 8 or on the stack; (e) structs other than the read-only callback tables the
// struct rows below copy (money_get::__do_get, whose deleter lives in a struct the callee keeps, is an unsupported row); (f) C++ exceptions through a thunk that keeps its
// frame during the call. The thunk page has no unwind information, so an unwinder that meets the thunk's frame stops there and
// calls std::terminate. A row with nothing to do after the call (___cxa_throw, __call_once, the stream manipulators,
// strstreambuf, register_callback) signs its arguments and branches to the real function with no frame left, so exceptions
// cross it; a row that authenticates its result (set_terminate, set_unexpected, set_new_handler and the getters) keeps its
// frame, and an exception thrown from the real function through it terminates. Those functions are noexcept or do not throw.
// (g) A struct returned through x8 or floating-point and SIMD arguments in v0-v7: the thunks save only x0-x7 across the helper
// call, which may clobber x8 and v0-v7, so the validator refuses a supported row that declares either. A result in v0 or in
// x0:x1 crosses only the tail-call thunk: the call thunk hands back x0 alone, so a row that needs it (one that authenticates
// its result) and declares such a result is refused too. dyld validates the table before it binds the first reverse thunk and,
// when it fails, binds no reverse row and says which row and why. These flags are declared per row by hand: neither the
// mangled names nor the sweep of Darling's builds checks them.
// A refused table warns and runs unadapted, so a plain code pointer that reaches an arm64e callee still traps there later;
// that is deliberate, and trapping at the first bind is the alternative. The forward table (validateAdapterRows) is still
// validated only in the tests, and the forward call thunk also returns x0 alone: the same check at first use and the v0 and
// x0:x1 refusal there are a known follow-up, left out of this change because it would re-stack every branch from the table up.
struct ReverseRow {
	const char*		symbol;			// Mach-O name, with the leading underscore
	uint8_t			signMask;		// bit i: argument i is a code pointer to sign (IA, discriminator 0)
	bool			authReturn;		// the result is a handler: authenticate it (IA, 0) and hand plain code the raw pointer
	uint8_t			argCount;		// register arguments up to the last one the row touches, at most 8; 0 for a getter
	AdapterStatus	status;			// Probed, ShapeOnly or Unsupported (HandledElsewhere does not exist in this direction)
	const char*		evidence;		// never empty
	// A pointer to a struct that holds code pointers (a read-only table of callbacks that plain code passes at init). The callee
	// gets a private copy with those words signed, as for a masked argument; the original is never written. The copy lives for
	// the call only, so this is for structs whose pointers the callee copies out. An unreadable struct goes through as it is.
	uint8_t			structArg = 0;		// argument number + 1, 0 for none
	uint8_t			structWords = 0;	// size of the struct in 8-byte words, 1 to 8
	uint8_t			structSignMask = 0;	// bit i: word i is a code pointer to sign (IA, discriminator 0)
	// A `void**` out parameter that the callee fills with a code pointer signed (IA, discriminator 0) and that plain code calls
	// with a plain BLR (the arm64e libdyld's __dyld_func_lookup). When the call returns non-zero as an int, which says that the
	// callee wrote it, the pointer is authenticated and stored back raw; one that does not authenticate stops the process like a
	// handler result does. 0, 1 and -1 stay as they are.
	uint8_t			outCodeArg = 0;		// argument number + 1, 0 for none
	// Nonzero when word 0 is a version and the last word exists only from this version on: an older struct has structWords - 1
	// words, and its copy reads no further (struct _libc_functions: Darling's version 2 adds atfork_failed after version 1's five).
	uint8_t			structLastWordVersion = 0;
	bool			indirectResult = false;	// the function returns a struct through x8 (refused, note (g))
	bool			fpArgs = false;			// the function takes floating-point or SIMD arguments in v0-v7 (refused, note (g))
	bool			fpReturn = false;		// the function returns in v0 (only through the tail-call thunk, note (g))
	bool			wideReturn = false;		// the function returns 128 bits in x0:x1 (only through the tail-call thunk, note (g))
};

// true when `address` may be signed for an arm64e callee: a function entry of a loaded plain image
typedef bool (*FunctionEntryPredicate)(uint64_t address);

const ReverseRow* reverseRows(size_t* count);
const ReverseRow* findReverseRow(const char* symbol);
const char* validateReverseRows(const ReverseRow* rows, size_t count);

// Whether `offset` (from the mach header of the image) is one of the function starts in an LC_FUNCTION_STARTS blob (ULEB128
// deltas from 0, ended by a zero delta). A malformed or truncated blob never matches what it does not plainly list.
bool functionStartsContain(const uint8_t* blob, size_t size, uint64_t offset);

// What a plain importer should bind for `symbol` when the resolved target is at `target` and the exporter is arm64e or not: a
// thunk when there is a supported row, otherwise `target` (an Unsupported row warns). isEntry is the predicate the thunk
// consults; it is carried in the thunk's own literals and is part of its key, so two predicates never share a thunk.
uint64_t reverseAdaptedTarget(const char* symbol, uint64_t target, bool targetIsArm64e, FunctionEntryPredicate isEntry);

// DYLD_DARLING_ARM64E_ADAPTERS: off binds the raw targets, as before the adapters existed. report also warns, once per
// symbol, for every plain function an arm64e image binds that has no row at all (the way to find a callback-taking import
// that the table does not know; a symbol with a row never warns here).
enum class AdapterMode : uint8_t { Off, On, Report };
void setAdapterMode(AdapterMode mode);

// Flushes the instruction cache over the page and makes it read-execute. False when the protection change failed.
// Thunk pages are only ever writable before this and never after it.
bool sealExecutablePage(void* page, size_t length);

// The thunk bytes, exposed so a test can compare them with an assembler. All return the number of words written.
size_t emitAuthThunk(uint32_t* words, uint8_t authMask, uint64_t real);
size_t emitCallThunk(uint32_t* words, const AdapterRow* row, uint64_t real);
size_t emitReverseThunk(uint32_t* words, const ReverseRow* row, uint64_t real, FunctionEntryPredicate isEntry);
uint64_t callThunkHelperAddress();

} // namespace darling
} // namespace dyld3

#endif
