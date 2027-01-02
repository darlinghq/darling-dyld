/*
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Darling Developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef DARLING_ARM64E_SIGN_H
#define DARLING_ARM64E_SIGN_H

/*
 * Inline ARM64e pointer signing and stripping for Darling's plain-arm64 dyld.
 *
 * Built with a plain arm64 toolchain (no ptrauth_calls), PAC-capable Linux
 * ARM64 hosts (HWCAP_PACA) execute PACIA/PACIB/PACDA/PACDB and XPACI natively.
 * Raw .inst encodings let baseline arm64 callers inline signing without
 * target("arch=armv8.3-a") barriers. When hardware PAC keys are disabled,
 * these instructions are no-ops.
 */

#include <stdbool.h>
#include <stdint.h>

static inline uint64_t darling_arm64e_sign_pointer(uint64_t unsignedAddr, void* loc, bool addrDiv, uint16_t diversity, uint8_t key)
{
	if ( unsignedAddr == 0 )
		return 0;
#if defined(__aarch64__) || defined(__arm64__)
	// Modifier: blend(p, d) = (p & 0x0000_FFFF_FFFF_FFFF) | (d << 48).
	uint64_t mod = diversity;
	if ( addrDiv )
		mod = ((uintptr_t)loc & 0x0000FFFFFFFFFFFFULL) | (((uint64_t)diversity & 0xFFFF) << 48);
	// ARMv8.3 PAC encoding with Xd=x0 and Xn=x1:
	//   PACIA x0,x1 = 0xDAC10020   PACIB x0,x1 = 0xDAC10420
	//   PACDA x0,x1 = 0xDAC10820   PACDB x0,x1 = 0xDAC10C20
	register uint64_t r0 __asm__("x0") = unsignedAddr;
	register uint64_t r1 __asm__("x1") = mod;
	switch ( key ) {
		case 0: __asm__ volatile(".inst 0xDAC10020" : "+r"(r0) : "r"(r1)); return r0;
		case 1: __asm__ volatile(".inst 0xDAC10420" : "+r"(r0) : "r"(r1)); return r0;
		case 2: __asm__ volatile(".inst 0xDAC10820" : "+r"(r0) : "r"(r1)); return r0;
		case 3: __asm__ volatile(".inst 0xDAC10C20" : "+r"(r0) : "r"(r1)); return r0;
	}
	return unsignedAddr;
#else
	(void)loc; (void)addrDiv; (void)diversity; (void)key;
	return unsignedAddr;
#endif
}

static inline uint64_t darling_arm64e_strip_insn_pointer(uint64_t ptr)
{
	if ( ptr == 0 )
		return 0;
#if defined(__aarch64__) || defined(__arm64__)
	// XPACI x0 = 0xDAC143E0 (strips instruction PAC; no-op when keys are off).
	register uint64_t r0 __asm__("x0") = ptr;
	__asm__ volatile(".inst 0xDAC143E0" : "+r"(r0));
	return r0;
#else
	return ptr;
#endif
}

#endif
