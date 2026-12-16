#ifndef __DYLD_TRIEWALK_INLINE_H__
#define __DYLD_TRIEWALK_INLINE_H__

#include <stddef.h>
#include <stdint.h>

struct TrieUlebDecodeResult {
	const uint8_t*	next;
	uint64_t		value;
};

static inline TrieUlebDecodeResult trieDecodeUleb128Inline(const uint8_t* p, const uint8_t* end)
{
	if ( p < end ) {
		uint8_t b = *p;
		if ( b < 0x80u ) {
			return { p + 1, (uint64_t)b };
		}
	}
	uint64_t result = 0;
	int bit = 0;
	for (;;) {
		if ( (p >= end) || (bit > 63) )
			return { nullptr, 0 };
		uint8_t byte = *p++;
		result |= ((uint64_t)(byte & 0x7fu) << bit);
		if ( (byte & 0x80u) == 0 )
			return { p, result };
		bit += 7;
	}
}

static inline const uint8_t* trieSkipEdgeAndUleb(const uint8_t* p, const uint8_t* end)
{
	while ( (p < end) && (*p != '\0') )
		++p;
	if ( p >= end )
		return nullptr;
	++p; // skip '\0'
	while ( (p < end) && ((*p & 0x80u) != 0) )
		++p;
	if ( p >= end )
		return nullptr;
	return p + 1;
}

#endif // __DYLD_TRIEWALK_INLINE_H__
