// Guest check that dyld ignores and removes DYLD_* variables in restricted processes. Built and run by
// tests/restricted-env-check.sh, which documents the variants.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(WHICH_LIB)
const char* which(void) { return WHICH_LIB; }
#elif defined(INSERTED_LIB)
__attribute__((constructor)) static void inserted(void)
{
	printf("inserted\n");
	fflush(stdout);
}
#else
extern const char* which(void);
extern char** environ;

// usage: guest [program]; with a program, run it afterwards to show what a child inherits
int main(int argc, char** argv)
{
	int count = 0;
	for (char** e = environ; *e != NULL; ++e) {
		if (strncmp(*e, "DYLD_", 5) == 0)
			++count;
	}
	printf("%s: library=%s dyld_vars=%d\n", argc > 1 ? "parent" : "program", which(), count);
	fflush(stdout);
	if (argc > 1) {
		execl(argv[1], argv[1], (char*)NULL);
		perror("execl");
		return 1;
	}
	return 0;
}
#endif
