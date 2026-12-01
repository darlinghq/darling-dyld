// Copyright (C) 2026 Lubos Dolezel
//
// The image that malformed-macho.c copies and damages: one exported function, a non-lazy import (stdout) and a lazy
// import (fputs), so that the image carries export, bind and lazy bind information.
#include <stdio.h>

int exported_value = 42;

int exported_fn(void)
{
	fputs("", stdout);
	return exported_value;
}
