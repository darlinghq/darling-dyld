// Ends the process with a message, for paths that dyld4 on Darling does not implement.
#pragma once
#include <string.h>
#include <sys/reason.h>
#include <unistd.h>

static __attribute__((noreturn)) void darling_dyld4_die(const char* message)
{
	static const char prefix[] = "dyld4: not implemented in Darling: ";
	write(2, prefix, sizeof(prefix) - 1);
	write(2, message, strlen(message));
	write(2, "\n", 1);
	abort_with_reason(OS_REASON_DYLD, 0, message, 0);
}
