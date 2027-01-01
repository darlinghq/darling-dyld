// The arithmetic of the local relocations of PowerPC instructions: whatever the address and the slide, the pair of
// instructions carries the moved address afterwards.
#include "PowerPCRelocation.h"
#include <cstdio>

static int failures = 0;
static void check(bool ok, const char* what, uint32_t address, uint32_t slide)
{
	if ( ok )
		return;
	++failures;
	printf("FAILED: %s, address 0x%08x, slide 0x%08x\n", what, address, slide);
}

int main()
{
	const uint32_t LIS = 0x3c600000, ADDI = 0x38630000, ORI = 0x60630000, STD = 0xf8830000;
	const uint32_t addresses[] = { 0, 0x1000, 0x7ffc, 0x8000, 0x8004, 0xfffc, 0x10000, 0x12347ff0, 0x1234fff0, 0xfffffff0 };
	const uint32_t slides[] = { 0, 0x1000, 0x7000, 0x8000, 0x9000, 0xf000, 0x10000, 0x8fe00000, 0xfffff000, 0xffff8000 };
	for ( uint32_t address : addresses ) {
		for ( uint32_t slide : slides ) {
			const uint32_t wanted = address + slide;
			const uint32_t low = address & 0xffff;

			// lis and ori: the halves are put together as they are
			const uint32_t high = dyldSlidePowerPCHalf(LIS | (address >> 16), kDyldPowerPCHigh, low, slide);
			const uint32_t ori = dyldSlidePowerPCHalf(ORI | low, kDyldPowerPCLow, address >> 16, slide);
			check(((high << 16) | (ori & 0xffff)) == wanted, "HI16 and LO16", address, slide);

			// lis and addi: the low half is added as a signed number
			const uint32_t adjusted = dyldSlidePowerPCHalf(LIS | ((address + 0x8000) >> 16), kDyldPowerPCHighAdjusted, low, slide);
			const uint32_t addi = dyldSlidePowerPCHalf(ADDI | low, kDyldPowerPCLow, (address + 0x8000) >> 16, slide);
			check((adjusted << 16) + (uint32_t)(int32_t)(int16_t)(addi & 0xffff) == wanted, "HA16 and LO16", address, slide);

			// std has two bits of the opcode below the half
			const uint32_t std = dyldSlidePowerPCHalf(STD | low | 1, kDyldPowerPCLowWord, (address + 0x8000) >> 16, slide);
			check((adjusted << 16) + (uint32_t)(int32_t)(int16_t)(std & 0xfffc) == wanted, "HA16 and LO14", address, slide);
			check((std & 3) == 1, "the low bits of the opcode", address, slide);

			check(((high ^ LIS) >> 16) == 0 && ((addi ^ ADDI) >> 16) == 0 && ((std ^ STD) >> 16) == 0, "the opcode", address, slide);
		}
	}
	if ( failures == 0 )
		puts("PASS");
	return failures != 0;
}
