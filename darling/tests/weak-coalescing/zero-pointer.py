#!/usr/bin/env python3
"""zero-pointer.py <x86_64 Mach-O file> <address>: write 0 to the pointer at the address, as some linkers leave it."""
import struct
import sys

path, address = sys.argv[1], int(sys.argv[2], 16)
with open(path, "r+b") as file:
    data = file.read()
    offset = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        command, size = struct.unpack_from("<II", data, offset)
        if command == 0x19:  # LC_SEGMENT_64
            start, _, file_offset, file_size = struct.unpack_from("<4Q", data, offset + 24)
            if start <= address < start + file_size:
                file.seek(file_offset + address - start)
                file.write(bytes(8))
                sys.exit()
        offset += size
sys.exit("no segment has the address")
