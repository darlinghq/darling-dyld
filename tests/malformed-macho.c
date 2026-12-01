// Copyright (C) 2026 Lubos Dolezel
//
// Malformed Mach-O images against the dyld2 loader: damaged export tries and bind opcodes must be rejected or
// answered with "not found", never crash, never loop. The test copies the image given as argv[1] (built from
// malformed-macho-lib.c), damages the copy in memory, writes it to a temporary directory and loads it with dlopen
// in a child process, so a crash or a hang is a reported failure and not the end of the test.
//
// usage: malformed-macho <path of malformed-macho-lib.dylib> [case name]
// A case name runs only that case, for the cases that end the whole process on a loader without the bounds checks.
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/loader.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__LP64__)
typedef struct mach_header_64 header_t;
#define HEADER_MAGIC MH_MAGIC_64
#else
typedef struct mach_header header_t;
#define HEADER_MAGIC MH_MAGIC
#endif

#define CHILD_LOADED   10	// dlopen succeeded
#define CHILD_REFUSED  11	// dlopen failed
#define CHILD_FOUND    12	// dlopen succeeded and dlsym("exported_fn") found it
#define CHILD_NOTFOUND 13	// dlopen succeeded and dlsym("exported_fn") returned NULL

static uint8_t* gOriginal;
static size_t gSize;
static const char* gDir;
static int gFailures;
static const char* gOnly;

static struct dyld_info_command* findDyldInfo(uint8_t* image)
{
	header_t* header = (header_t*)image;
	uint8_t* p = image + sizeof(header_t);
	for (uint32_t i = 0; i < header->ncmds; ++i) {
		struct load_command* lc = (struct load_command*)p;
		if ( (lc->cmd == LC_DYLD_INFO) || (lc->cmd == LC_DYLD_INFO_ONLY) )
			return (struct dyld_info_command*)lc;
		p += lc->cmdsize;
	}
	return NULL;
}

// Runs in the child: load the image and look the function up.
static void childLoad(const char* path, int lookup)
{
	alarm(20);	// a loop in the loader ends here, with SIGALRM
	void* handle = dlopen(path, RTLD_NOW);
	if ( handle == NULL ) {
		fprintf(stderr, "    dlopen: %s\n", dlerror());
		_exit(CHILD_REFUSED);
	}
	if ( !lookup )
		_exit(CHILD_LOADED);
	void* fn = dlsym(handle, "exported_fn");
	if ( fn == NULL )
		fprintf(stderr, "    dlsym: %s\n", dlerror());
	_exit(fn != NULL ? CHILD_FOUND : CHILD_NOTFOUND);
}

// expectation: the exit code the child must end with, or 0 for "any exit code, as long as it ends normally"
static void runCase(const char* name, const uint8_t* image, int lookup, int expectation, int allowedAlternative)
{
	if ( (gOnly != NULL) && (strcmp(gOnly, name) != 0) )
		return;
	char path[1024];
	snprintf(path, sizeof(path), "%s/%s.dylib", gDir, name);
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	if ( (fd < 0) || (write(fd, image, gSize) != (ssize_t)gSize) ) {
		printf("FAIL %s: cannot write %s\n", name, path);
		++gFailures;
		return;
	}
	close(fd);
	fflush(stdout);
	pid_t pid = fork();
	if ( pid == 0 )
		childLoad(path, lookup);
	int status = 0;
	waitpid(pid, &status, 0);
	unlink(path);
	if ( !WIFEXITED(status) ) {
		printf("FAIL %s: the loader died or hung (signal %d)\n", name, WIFSIGNALED(status) ? WTERMSIG(status) : -1);
		++gFailures;
		return;
	}
	int code = WEXITSTATUS(status);
	if ( (code == expectation) || (code == allowedAlternative) ) {
		printf("PASS %s (exit %d)\n", name, code);
		return;
	}
	printf("FAIL %s: exit %d, expected %d\n", name, code, expectation);
	++gFailures;
}

static uint8_t* copyOriginal(void)
{
	uint8_t* copy = malloc(gSize);
	memcpy(copy, gOriginal, gSize);
	return copy;
}

// Replaces the export trie by `trie`, which must not be longer than the original one, and sets the size to its length.
static uint8_t* withTrie(const uint8_t* trie, size_t length, const char* name)
{
	uint8_t* copy = copyOriginal();
	struct dyld_info_command* info = findDyldInfo(copy);
	if ( (info == NULL) || (info->export_size < length) ) {
		printf("SKIP %s: the image has no export trie large enough\n", name);
		free(copy);
		return NULL;
	}
	memset(copy + info->export_off, 0, info->export_size);
	memcpy(copy + info->export_off, trie, length);
	info->export_size = (uint32_t)length;
	return copy;
}

// The first SET_SYMBOL opcode of a bind stream: where a symbol name starts. Returns the offset of its first character.
static int firstSymbolName(const uint8_t* ops, uint32_t size)
{
	uint32_t i = 0;
	while ( i < size ) {
		uint8_t opcode = ops[i] & BIND_OPCODE_MASK;
		if ( opcode == BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM )
			return (int)i + 1;
		++i;
		// opcodes that carry a uleb128 or sleb128 operand
		if ( (opcode == BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB) || (opcode == BIND_OPCODE_SET_ADDEND_SLEB)
		  || (opcode == BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB) ) {
			while ( (i < size) && (ops[i] & 0x80) )
				++i;
			++i;
		}
		else if ( (opcode != BIND_OPCODE_SET_DYLIB_ORDINAL_IMM) && (opcode != BIND_OPCODE_SET_DYLIB_SPECIAL_IMM)
		       && (opcode != BIND_OPCODE_SET_TYPE_IMM) )
			return -1;
	}
	return -1;
}

int main(int argc, char** argv)
{
	if ( (argc != 2) && (argc != 3) ) {
		fprintf(stderr, "usage: %s <malformed-macho-lib.dylib> [case]\n", argv[0]);
		return 2;
	}
	if ( argc == 3 )
		gOnly = argv[2];
	// the lazy binds are only walked when the loader binds them at launch
	if ( getenv("DYLD_BIND_AT_LAUNCH") == NULL ) {
		setenv("DYLD_BIND_AT_LAUNCH", "1", 1);
		execv(argv[0], argv);
		perror("execv");
		return 2;
	}
	int fd = open(argv[1], O_RDONLY);
	struct stat st;
	if ( (fd < 0) || (fstat(fd, &st) != 0) ) {
		perror(argv[1]);
		return 2;
	}
	gSize = (size_t)st.st_size;
	gOriginal = malloc(gSize);
	if ( read(fd, gOriginal, gSize) != (ssize_t)gSize ) {
		perror("read");
		return 2;
	}
	close(fd);
	if ( (gSize < sizeof(header_t)) || (((header_t*)gOriginal)->magic != HEADER_MAGIC) || (findDyldInfo(gOriginal) == NULL) ) {
		fprintf(stderr, "%s must be a thin image of this architecture with LC_DYLD_INFO\n", argv[1]);
		return 2;
	}
	char dirTemplate[] = "/tmp/malformed-macho.XXXXXX";
	gDir = mkdtemp(dirTemplate);
	if ( gDir == NULL ) {
		perror("mkdtemp");
		return 2;
	}

	// 1. the unchanged copy loads and answers
	runCase("unchanged", gOriginal, 1, CHILD_FOUND, 0);

	uint8_t* copy;

	// 2. a trie that goes in a circle: the root has an edge "_" to node 6, whose only edge is empty and leads back to node 6.
	//    Looking up "_exported_fn" never consumes the rest of the name, so an unbounded walk never ends.
	{
		static const uint8_t trie[] = {
			0x00, 0x01, '_', 0x00, 0x06,	// root: no terminal info, one child
			0x00,							// padding, node offsets are 6
			0x00, 0x01, 0x00, 0x06			// node 6: no terminal info, one empty edge to node 6
		};
		if ( (copy = withTrie(trie, sizeof(trie), "trie-cycle")) != NULL ) {
			runCase("trie-cycle", copy, 1, CHILD_NOTFOUND, 0);
			free(copy);
		}
	}

	// 3. a child offset that is exactly the end of the trie, and one far beyond it
	{
		static const uint8_t atEnd[] = { 0x00, 0x01, '_', 0x00, 0x07, 0x00, 0x00 };
		if ( (copy = withTrie(atEnd, sizeof(atEnd), "trie-child-at-end")) != NULL ) {
			runCase("trie-child-at-end", copy, 1, CHILD_NOTFOUND, 0);
			free(copy);
		}
		static const uint8_t beyond[] = { 0x00, 0x01, '_', 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x00 };
		if ( (copy = withTrie(beyond, sizeof(beyond), "trie-child-beyond")) != NULL ) {
			runCase("trie-child-beyond", copy, 1, CHILD_NOTFOUND, 0);
			free(copy);
		}
	}

	// 4. a terminal size that wraps a pointer (a 10-byte uleb128 for 2^64-1 on a 64-bit loader, the low 32 bits on a 32-bit one)
	//    and one that reaches past the end
	{
		static const uint8_t wrap[] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x00 };
		if ( (copy = withTrie(wrap, sizeof(wrap), "trie-terminal-wraps")) != NULL ) {
			runCase("trie-terminal-wraps", copy, 1, CHILD_NOTFOUND, 0);
			free(copy);
		}
		static const uint8_t past[] = { 0x40, 0x01, '_', 0x00 };
		if ( (copy = withTrie(past, sizeof(past), "trie-terminal-past-end")) != NULL ) {
			runCase("trie-terminal-past-end", copy, 1, CHILD_NOTFOUND, 0);
			free(copy);
		}
	}

	// 5. an edge string that is not terminated inside the trie
	{
		static const uint8_t unterminated[] = { 0x00, 0x01, '_', 'e', 'x' };
		if ( (copy = withTrie(unterminated, sizeof(unterminated), "trie-edge-unterminated")) != NULL ) {
			runCase("trie-edge-unterminated", copy, 1, CHILD_NOTFOUND, 0);
			free(copy);
		}
	}

	// A re-export whose imported name has no terminator inside the trie ends the process with a loader exception, as other
	// malformed tries that are reached through dlsym do (a truncated uleb128, for one), so it cannot be a case of its own here.

	// 6. bind opcodes that end inside a symbol name, for the bind and the lazy bind streams: the loader refuses the image
	for (int lazy = 0; lazy < 2; ++lazy) {
		const char* name = lazy ? "lazy-bind-name-unterminated" : "bind-name-unterminated";
		copy = copyOriginal();
		struct dyld_info_command* info = findDyldInfo(copy);
		uint32_t off = lazy ? info->lazy_bind_off : info->bind_off;
		uint32_t* sizeField = lazy ? &info->lazy_bind_size : &info->bind_size;
		int at = (*sizeField != 0) ? firstSymbolName(copy + off, *sizeField) : -1;
		if ( at < 0 ) {
			printf("SKIP %s: no symbol name in the bind opcodes\n", name);
		}
		else {
			*sizeField = (uint32_t)at + 2;	// two characters of the name remain
			runCase(name, copy, 0, CHILD_REFUSED, 0);
		}
		free(copy);
	}

	// 8. an unchanged image still loads after all of this
	runCase("unchanged-again", gOriginal, 1, CHILD_FOUND, 0);

	rmdir(gDir);
	printf(gFailures ? "FAILED %d\n" : "ALL PASSED\n", gFailures);
	return gFailures != 0;
}
