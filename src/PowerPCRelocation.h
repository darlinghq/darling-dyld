// Copyright (C) 2026 Lubos Dolezel
//
// Local relocations of PowerPC instructions, which code that is not position independent has in __TEXT.

#ifndef _DYLD_POWERPC_RELOCATION_H_
#define _DYLD_POWERPC_RELOCATION_H_

#include <stdint.h>

// The values of <mach-o/ppc/reloc.h>.
enum DyldPowerPCHalf {
	kDyldPowerPCHigh = 4,			// PPC_RELOC_HI16
	kDyldPowerPCLow = 5,			// PPC_RELOC_LO16
	kDyldPowerPCHighAdjusted = 6,	// PPC_RELOC_HA16
	kDyldPowerPCLowWord = 7			// PPC_RELOC_LO14
};

// A pair of instructions (lis and addi, or a load) carries an address, one half in each. The relocation names the
// instruction with one of the halves, the PAIR entry after it holds the other half. Returns the instruction with its half
// of the address moved by slide. The high half of HA16 is adjusted for a low half that is added as a signed number.
static inline uint32_t dyldSlidePowerPCHalf(uint32_t instruction, uint32_t type, uint32_t otherHalf, uint32_t slide)
{
	const uint32_t half = instruction & 0xffff;
	uint32_t result = half;
	otherHalf &= 0xffff;
	switch ( type ) {
		case kDyldPowerPCHigh:
			result = (((half << 16) | otherHalf) + slide) >> 16;
			break;
		case kDyldPowerPCHighAdjusted:
			result = ((half << 16) + (uint32_t)(int32_t)(int16_t)otherHalf + slide + 0x8000) >> 16;
			break;
		case kDyldPowerPCLow:
			result = (half + slide) & 0xffff;
			break;
		case kDyldPowerPCLowWord:
			// the two low bits belong to the opcode
			result = (((half & 0xfffc) + slide) & 0xfffc) | (half & 3);
			break;
	}
	return (instruction & 0xffff0000) | result;
}

#endif
