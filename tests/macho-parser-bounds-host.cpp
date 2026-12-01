// Native driver of tests/macho-parser-bounds.rb: runs ImageLoader::trieWalk and the chained-fixups import checks, extracted
// from the sources, over malformed inputs. Every input is placed so that it ends at the last byte of a page whose successor
// is PROT_NONE, so a read past the end of the data is a crash, and every case runs in a child process so a crash is a
// reported failure. Exit 0 when every check passed, 1 when one failed.
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <vector>
#include <functional>

namespace dyld {
	static int logCount;
	void log(const char* format, ...)
	{
		(void)format;
		++logCount;
	}
	__attribute__((noreturn)) void throwf(const char* format, ...)
	{
		static char message[256];
		va_list args;
		va_start(args, format);
		vsnprintf(message, sizeof(message), format, args);
		va_end(args);
		throw (const char*)message;
	}
}

struct ImageLoader {
	static uint64_t fgSymbolTrieSearchs;
	static const uint8_t* trieWalk(const uint8_t* start, const uint8_t* end, const char* s);
	static uintptr_t read_uleb128(const uint8_t*& p, const uint8_t* end);
};
uint64_t ImageLoader::fgSymbolTrieSearchs;

struct dyld_chained_fixups_header { uint32_t fixups_version, starts_offset, imports_offset, symbols_offset, imports_count, imports_format, symbols_format; };

#include <extracted.inc>

static int failures;
#define CHECK(condition) do { if ( !(condition) ) { printf("FAIL line %d: %s\n", __LINE__, #condition); ++failures; } } while (0)

// Copies the bytes to the end of a readable page that is followed by an inaccessible one.
struct Guarded {
	const uint8_t* start;
	const uint8_t* end;
	explicit Guarded(const std::vector<uint8_t>& bytes)
	{
		const size_t page = (size_t)sysconf(_SC_PAGESIZE);
		uint8_t* base = (uint8_t*)mmap(nullptr, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if ( base == MAP_FAILED ) { perror("mmap"); exit(2); }
		mprotect(base + page, page, PROT_NONE);
		uint8_t* at = base + page - bytes.size();
		memcpy(at, bytes.data(), bytes.size());
		start = at;
		end = at + bytes.size();
	}
};

// Runs the check in a child; true when it returned true and did not crash.
static bool survives(const char* what, const std::function<bool()>& check)
{
	fflush(stdout);
	const pid_t child = fork();
	if ( child < 0 ) { perror("fork"); exit(2); }
	if ( child == 0 ) {
		alarm(5);   // a walk that never ends is a failure, not a hang
		bool ok = false;
		try { ok = check(); } catch (const char*) { ok = false; }
		_exit(ok ? 0 : 1);
	}
	int status = 0;
	waitpid(child, &status, 0);
	if ( WIFSIGNALED(status) )
		printf("  %s: killed by signal %d\n", what, WTERMSIG(status));
	return WIFEXITED(status) && (WEXITSTATUS(status) == 0);
}

#define CASE(what, ...) do { if ( !survives(what, [&]() -> bool { __VA_ARGS__ }) ) { printf("FAIL %s\n", what); ++failures; } else printf("CHECK %s\n", what); } while (0)

// A trie of one symbol, "_foo": the root has the edge "_foo" to the node at offset 8, which is a terminal node.
static std::vector<uint8_t> wellFormedTrie()
{
	return { 0x00, 0x01, '_', 'f', 'o', 'o', 0x00, 0x08, 0x02, 0x00, 0x10, 0x00 };
}

// trieWalk rejects the input: it returns NULL and says why.
static bool rejects(const std::vector<uint8_t>& bytes, const char* symbol)
{
	const Guarded trie(bytes);
	dyld::logCount = 0;
	return (ImageLoader::trieWalk(trie.start, trie.end, symbol) == nullptr) && (dyld::logCount == 1);
}

int main()
{
	// well-formed tries still work
	CASE("a symbol of a well-formed trie is found", {
		const Guarded trie(wellFormedTrie());
		const uint8_t* node = ImageLoader::trieWalk(trie.start, trie.end, "_foo");
		return (node == trie.start + 9) && (node[0] == 0x00) && (node[1] == 0x10);
	});
	CASE("a missing symbol of a well-formed trie is not found", {
		const Guarded trie(wellFormedTrie());
		dyld::logCount = 0;
		return (ImageLoader::trieWalk(trie.start, trie.end, "_fox") == nullptr) && (ImageLoader::trieWalk(trie.start, trie.end, "_fo") == nullptr)
			&& (ImageLoader::trieWalk(trie.start, trie.end, "_fooo") == nullptr) && (dyld::logCount == 0);
	});

	// an edge string that ends the trie
	CASE("an unterminated edge matching the symbol", { return rejects({ 0x00, 0x01, '_', 'f', 'o', 'o' }, "_foo"); });
	CASE("an unterminated edge that is not the symbol", { return rejects({ 0x00, 0x01, '_', 'f', 'o', 'o' }, "_bar"); });
	// the uleb128 after an edge that does not match runs off the trie
	CASE("an unterminated uleb after a wrong edge", { return rejects({ 0x00, 0x01, 'a', 0x00, 0x80 }, "b"); });
	// a node or a child at the end of the trie
	CASE("the child count byte at the end of the trie", { return rejects({ 0x00 }, "a"); });
	CASE("a terminal size that leaves no child count byte", { return rejects({ 0x02, 0x00, 0x10 }, "a"); });
	CASE("a child offset equal to the trie size", { return rejects({ 0x00, 0x01, 'a', 0x00, 0x05 }, "a"); });
	CASE("a child offset past the trie", { return rejects({ 0x00, 0x01, 'a', 0x00, 0x7f }, "a"); });
	CASE("a child offset of zero", { return rejects({ 0x00, 0x01, 'a', 0x00, 0x00 }, "a"); });
	// a child that is its own node
	CASE("an empty edge to its own node", { return rejects({ 0x00, 0x01, 0x00, 0x04, 0x00, 0x01, 0x00, 0x04 }, "a"); });
	// 64-bit values from the file that wrap a pointer
	CASE("a terminal size that wraps the node pointer", {
		return rejects({ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00 }, "a");
	});
	CASE("a child offset that wraps the trie pointer", {
		return rejects({ 0x00, 0x01, 'a', 0x00, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 }, "a");
	});

	// the chained fixups import table
	CASE("an import name that ends inside the pool", {
		const char pool[] = "\0_a\0_b";
		return chainedImportNameInPool(pool, 4, 1) && chainedImportNameInPool(pool, 6, 4) == false && chainedImportNameInPool(pool, 4, 0);
	});
	CASE("an import name without a terminator before the end of the pool", {
		const Guarded pool({ 'a', 'b', 'c' });
		return !chainedImportNameInPool((const char*)pool.start, 3, 0) && !chainedImportNameInPool((const char*)pool.start, 3, 2)
			&& !chainedImportNameInPool((const char*)pool.start, 3, 3);
	});
	CASE("a name offset at or past the end of the pool", {
		const Guarded pool({ 'a', 0 });
		return !chainedImportNameInPool((const char*)pool.start, 2, 2) && !chainedImportNameInPool((const char*)pool.start, 2, 0xffffffffu)
			&& chainedImportNameInPool((const char*)pool.start, 2, 1);
	});
	CASE("an import table that fits the fixups data", {
		dyld_chained_fixups_header header = {};
		header.imports_offset = 28;
		header.imports_count = 3;
		return chainedImportsFit(&header, 28 + 3 * 4, 4) && chainedImportsFit(&header, 28 + 3 * 8, 8) && !chainedImportsFit(&header, 28 + 3 * 4 - 1, 4);
	});
	CASE("an import count that does not fit, however large", {
		dyld_chained_fixups_header header = {};
		header.imports_offset = 0xfffffff0u;
		header.imports_count = 0xffffffffu;
		return !chainedImportsFit(&header, 0xffffffffu, 8) && !chainedImportsFit(&header, 0xffffffffu, 4) && !chainedImportsFit(&header, 0x1000, 16);
	});

	if ( failures == 0 )
		printf("RESULT ok\n");
	else
		printf("RESULT %d failed\n", failures);
	return failures == 0 ? 0 : 1;
}
