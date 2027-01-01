#!/usr/bin/env python3
"""Turn a ppc dylib linked with __DATA away from __TEXT into a split-segment one (current ld64 cannot make them):
set MH_SPLIT_SEGS and count the relocation addresses from the first writable segment, as that format does."""
import struct
import sys

path = sys.argv[1]
d = bytearray(open(path, "rb").read())
u = lambda o: struct.unpack_from(">I", d, o)[0]
magic, ncmds = u(0), u(16)
assert magic == 0xFEEDFACE
base, writable, tables, o = None, None, [], 28
for _ in range(ncmds):
    cmd, size = u(o), u(o + 4)
    if cmd == 1:  # LC_SEGMENT
        vmaddr, initprot = u(o + 24), u(o + 44)
        base = vmaddr if base is None else base
        if writable is None and initprot & 2:
            writable = vmaddr
    elif cmd == 0xB:  # LC_DYSYMTAB
        tables = [(u(o + 64), u(o + 68)), (u(o + 72), u(o + 76))]
    o += size
for offset, count in tables:
    for i in range(count):
        entry = offset + 8 * i
        assert not u(entry) & 0x80000000, "scattered relocation"
        struct.pack_into(">i", d, entry, struct.unpack_from(">i", d, entry)[0] - (writable - base))
struct.pack_into(">I", d, 24, u(24) | 0x20)
open(path, "wb").write(d)
