"""allow_emulator.py -- REHEARSAL ONLY (M8), a build step of rehearsal-build.yml, never of a release:

    python -I -B updater/rehearsal/allow_emulator.py dist/ColmiRingUpdater-REHEARSAL/ColmiRingUpdater-REHEARSAL.exe

PyInstaller's program file asks Windows for Control Flow Guard. The CPU emulator (unicorn) leaves its translated code
with longjmp, which that guard ends with 0xC0000409; python.exe does not ask for the guard, so the same code runs from
source. This clears the one flag (IMAGE_DLLCHARACTERISTICS_GUARD_CF) in the rehearsal's file. A release has no
emulator and keeps the guard. Exit 0 done, 2 refused.
"""
import os
import struct
import sys

GUARD_CF = 0x4000


def clear(data):
    """The PE file `data` (bytes) without the Control Flow Guard flag."""
    b = bytearray(data)
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    if b[:2] != b"MZ" or b[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", b, pe + 24)[0] != 0x20B:
        raise ValueError("not a 64-bit Windows program")
    at = pe + 24 + 70                                       # OptionalHeader.DllCharacteristics (PE32+)
    struct.pack_into("<H", b, at, struct.unpack_from("<H", b, at)[0] & ~GUARD_CF)
    return bytes(b)


def main(argv):
    if len(argv) != 1 or not os.path.basename(argv[0]).endswith("-REHEARSAL.exe"):
        print("usage: allow_emulator.py PATH-REHEARSAL.exe (never a release file)", file=sys.stderr)
        return 2
    with open(argv[0], "rb") as f:
        data = f.read()
    try:
        out = clear(data)
    except (ValueError, struct.error) as ex:
        print(f"refused: {ex}", file=sys.stderr)
        return 2
    with open(argv[0], "wb") as f:
        f.write(out)
    print("Control Flow Guard flag:", "cleared" if out != data else "was not set")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
