// Built three times as a library (PART=1, 2, 3) and once as the program, see build.sh. Prints PASS.
// - A weak symbol that several images define is one object for all of them: C++ type information (dynamic_cast, catch) and
//   inline variables depend on it.
// - A weak symbol that only one image defines is bound to that definition, also where the linker left 0 in the pointer.
// - The libraries have 8000 more weak symbols that are not in the order of their names, more than fits dyld's pool to sort.
#include <stdio.h>

#define WEAK __attribute__((weak, visibility("default")))
WEAK int b_shared = 1;
WEAK int d_shared = 2;
struct pointers { int *b, *c, *d; };

#ifdef PART
#define ONE(p) WEAK int p = 1; static __attribute__((used)) int *use_##p = &p;
#define TEN(m, p) m(p##9) m(p##8) m(p##7) m(p##6) m(p##5) m(p##4) m(p##3) m(p##2) m(p##1) m(p##0)
#define ONES(p) ONE(p##9) ONE(p##8) ONE(p##7) ONE(p##6) ONE(p##5) ONE(p##4) ONE(p##3) ONE(p##2) ONE(p##1) ONE(p##0)
#define TENS(p) ONES(p##9) ONES(p##8) ONES(p##7) ONES(p##6) ONES(p##5) ONES(p##4) ONES(p##3) ONES(p##2) ONES(p##1) ONES(p##0)
TEN(TENS, many_1) TEN(TENS, many_0) TEN(TENS, many_3) TEN(TENS, many_2)
TEN(TENS, many_5) TEN(TENS, many_4) TEN(TENS, many_7) TEN(TENS, many_6)
#define JOIN2(a, b) a##b
#define JOIN(a, b) JOIN2(a, b)
WEAK int JOIN(c_own_, PART) = PART;
struct pointers JOIN(part, PART) = { &b_shared, &JOIN(c_own_, PART), &d_shared };
#else
extern struct pointers part1, part2, part3;
extern int c_own_1, c_own_2, c_own_3;

int main(void)
{
	struct pointers *parts[] = { &part1, &part2, &part3 };
	int *own[] = { &c_own_1, &c_own_2, &c_own_3 }, failures = 0;
	for (int i = 0; i < 3; i++) {
		if (parts[i]->b != &b_shared || parts[i]->d != &d_shared) {
			printf("FAIL: library %d has its own copy of a shared weak symbol\n", i + 1);
			failures++;
		}
		if (parts[i]->c != own[i]) {
			printf("FAIL: library %d is not bound to its own weak symbol\n", i + 1);
			failures++;
		}
	}
	puts(failures ? "FAIL" : "PASS");
	return failures != 0;
}
#endif
