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

// DYLD_DARLING_ARM64E_ADAPTERS: off binds the raw targets, as before the adapters existed. report also warns, once per
// symbol, for every plain function an arm64e image binds that has no row at all (the way to find a callback-taking import
// that the table does not know; a symbol with a row never warns here).
enum class AdapterMode : uint8_t { Off, On, Report };
void setAdapterMode(AdapterMode mode);

// Flushes the instruction cache over the page and makes it read-execute. False when the protection change failed.
// Thunk pages are only ever writable before this and never after it.
bool sealExecutablePage(void* page, size_t length);

// The thunk bytes, exposed so a test can compare them with an assembler. Both return the number of words written.
size_t emitAuthThunk(uint32_t* words, uint8_t authMask, uint64_t real);
size_t emitCallThunk(uint32_t* words, const AdapterRow* row, uint64_t real);
uint64_t callThunkHelperAddress();

} // namespace darling
} // namespace dyld3

#endif
