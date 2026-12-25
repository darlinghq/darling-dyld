#include <stdio.h>
#include <stdlib.h>
extern int split_value(void);
int main(void)
{
	int a = split_value(), b = split_value();
	int ok = a == 42 && b == 43;
	puts(ok ? "PASS" : "FAIL");
	exit(!ok);
}
