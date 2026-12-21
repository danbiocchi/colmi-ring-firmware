"""fwinfo.py <firmware.bin> -- parse the QRing OTA wrapper + nested Realtek image header.
Static read only. Run:  python -I fwinfo.py <fw>"""
import sys, os, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # -I drops script dir; add our own (trusted) dir
from fwlib import *


def main(path):
    d = load(path)
    n = len(d)
    print(f"file            {path}")
    print(f"size            {n} (0x{n:x})   sha256 {hashlib.sha256(d).hexdigest()}")
    print("\n== Outer QRing OTA wrapper (0x00..0x4f) ==")
    magic = d[0:4]
    print(f"0x00 magic      {magic.hex(' ')}  {'OK' if magic == bytes.fromhex('e5c3bd81') else 'UNEXPECTED'}")
    l1, l2 = u32(d, 4), u32(d, 8)
    print(f"0x04 body_len   0x{l1:x} ({l1})  expect file-0x50 = 0x{n-0x50:x}  {'OK' if l1 == n-0x50 else 'MISMATCH'}")
    print(f"0x08 body_len2  0x{l2:x} ({l2})  {'OK' if l2 == l1 else 'MISMATCH'}")
    ck = u32(d, 0xc); calc = sum(d[0x50:]) & 0xffffffff
    print(f"0x0c sum32      0x{ck:08x}  calc byte-sum(file[0x50:]) = 0x{calc:08x}  {'OK' if ck == calc else 'MISMATCH'}")
    print(f"0x10 fw_ver     '{cstr(d, 0x10, 0x20)}'")
    print(f"0x30 hw_ver     '{cstr(d, 0x30, 0x20)}'")
    rest = d[0x10 + len(cstr(d, 0x10, 0x20)):0x30].strip(b"\0") + d[0x30 + len(cstr(d, 0x30, 0x20)):0x50].strip(b"\0")
    print(f"     other wrapper bytes non-zero: {'none' if not rest else rest.hex()}")

    h = RTK_HDR
    print(f"\n== Nested Realtek image header (file 0x{h:x}..0x{h+RTK_HDR_SIZE-1:x}) ==")
    ic, secv, flag, imgid, crc, plen = d[h], d[h+1], u16(d, h+2), u16(d, h+4), u16(d, h+6), u32(d, h+8)
    print(f"0x{h+0:03x} ic_type        0x{ic:02x}")
    print(f"0x{h+1:03x} secure_version 0x{secv:02x}")
    bits = []
    print(f"0x{h+2:03x} ctrl_flag      0x{flag:04x}  bit7(not_ready, per Nosh118: 0x0981->0x0901 makes bootable) = {(flag>>7)&1}")
    print(f"           ctrl_flag bits set: {[b for b in range(16) if flag >> b & 1]}")
    print(f"0x{h+4:03x} image_id       0x{imgid:04x}")
    print(f"0x{h+6:03x} crc16          0x{crc:04x}  ({'unused/zero' if crc == 0 else 'set'})")
    print(f"0x{h+8:03x} payload_len    0x{plen:x} ({plen})  header(0x400)+payload ends at file 0x{h+0x400+plen:x}  {'OK=EOF' if h+0x400+plen == n else 'MISMATCH'}")
    print(f"0x{h+0xc:03x} uuid           {d[h+0xc:h+0x1c].hex(' ')}")
    names = ["exe_base", "load_base", "load_len", "image_base(hdr addr)"]
    for i, nm in enumerate(names):
        o = h + 0x1c + 4*i
        print(f"0x{o:03x} {nm:<15}0x{u32(d, o):08x}")
    ib = image_base(d)
    print(f"     => file 0x{h:x} maps to 0x{ib:08x}; payload (file 0x{PAYLOAD:x}) maps to 0x{off2addr(d, PAYLOAD):08x}")
    # any other non-zero bytes in the header
    print("     other non-zero runs in Realtek header:")
    o = h + 0x2c
    while o < h + RTK_HDR_SIZE:
        if d[o]:
            e = o
            while e < h + RTK_HDR_SIZE and any(d[e:e+8]):
                e += 1
            seg = d[o:e]
            asc = ''.join(chr(c) if 32 <= c < 127 else '.' for c in seg)
            print(f"       file 0x{o:03x} (+0x{o-h:03x}) len {e-o:3d}: {seg.hex(' ')}  |{asc}|")
            o = e
        else:
            o += 1
    sha = d[0x1c4:0x1e4]
    print(f"0x1c4 sha256?        {sha.hex()}  (Nosh118: 'payload SHA-256' field)")
    for nm, rng in [("payload", d[PAYLOAD:]), ("hdr+payload", d[h:])]:
        print(f"     sha256({nm}) = {hashlib.sha256(rng).hexdigest()}  match={hashlib.sha256(rng).digest() == sha}")
    print("\n== Entry stub at exe_base ==")
    eo = addr2off(d, u32(d, h+0x1c))
    print(f"file 0x{eo:x}: {d[eo:eo+8].hex(' ')}  (ldr r0,[pc,#0]; bx r0) literal -> 0x{u32(d, eo+4):08x}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
