// The two libraries of collect-missing-nolib.c, only linked against and never installed next to the program: a required one, and
// with -DWEAK the one the program links weakly.
#ifdef WEAK
int collectAbsentWeakFunction(void) { return 13; }
#else
int collectAbsentFunction(void) { return 11; }
long kCollectAbsentData = 12;
#endif
