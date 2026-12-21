"""Shared helpers for the static firmware audit. Reads bytes only; never executes firmware."""
import struct

OUTER_HDR = 0x50          # QRing/vendor OTA wrapper size
RTK_HDR = 0x50            # file offset of the nested Realtek image header
RTK_HDR_SIZE = 0x400      # Realtek image header size
PAYLOAD = RTK_HDR + RTK_HDR_SIZE   # 0x450, first code byte


def load(path):
    with open(path, "rb") as f:
        return f.read()


def u8(d, o):  return d[o]
def u16(d, o): return struct.unpack_from("<H", d, o)[0]
def u32(d, o): return struct.unpack_from("<I", d, o)[0]


def image_base(d):
    """Flash address of the Realtek header (file offset 0x50). Read from header field +0x28."""
    return u32(d, RTK_HDR + 0x28)


def off2addr(d, off):
    return off - RTK_HDR + image_base(d)


def addr2off(d, addr):
    return addr - image_base(d) + RTK_HDR


def in_image(d, addr):
    a = addr & ~1
    return image_base(d) <= a < image_base(d) + len(d) - RTK_HDR


def cstr(d, o, n):
    return d[o:o + n].split(b"\0", 1)[0].decode("ascii", "replace")
