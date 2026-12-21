"""branchcheck.py IMG... [--vendor FW] -- static preflight for RT09CR2_3.00.03 images: refuse an image in which code
branches into flash that the image does not contain. Reads bytes only; never executes, emulates or uploads anything.

    python -I branchcheck.py out/test-images/X.bin --vendor STOCK/RT09CR2_3.00.03_260929.bin

Why it exists: `fwbuild.py build` applies patch files BEFORE it appends blobs, and it does not know which patch lines
call appended code. A hook line such as `bl 0x847e0c` therefore builds without its blob, and the image passes every
fwbuild and fwupdate preflight check, but the BL runs whatever is in flash past the image end (erased flash or stale
bytes). Confirmed in emulation for the old h1-de5b-rx-bound.patch built alone: the ring could no longer be updated.

Two checks (exit 0 = no problem in any image):
  D (always)       every BL (the only 32-bit branch of ARMv6-M) on the halfword grid of the payload whose target is in
                   flash at or past the payload end (end .. 0x8fffff) is DANGLING. The RAM-copied block 0x846fb0..
                   0x847e0b (.data parts 1 and 2 -> 0x207c00, BootOnce 0x847d44 -> 0x20e73c, doc 01 2.5 / 4) is
                   decoded with its RAM address. On the vendor image this scan finds nothing (test_branchcheck.py).
  V (--vendor FW)  in every byte that differs from the vendor payload: each BL / B.W pattern overlapping it must land
                   in the mask ROM 0..0x7ffff, in RAM 0x200000..0x21ffff or in the app code 0x826400..payload end, and
                   each 16-bit B / Bcc in it must land in the app code (or, inside the RAM-copied block, in RAM).
What it cannot see: a blob that is present but wrong (wrong order, wrong build). build_h1.py checks that.
"""
import sys, os, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fwbuild

BASE, WRAP, PAY = 0x826000, 0x50, 0x450
CODE0 = 0x826400                       # exe_base: first payload byte
FLASH_TOP = 0x900000                   # 1 MB part (doc 04): anything in flash up to here
ROM = (0x0, 0x80000)
RAM = (0x200000, 0x220000)
# flash block -> RAM address it runs at (data_bss_init 0x826450 and overlay_load(0), doc 01 2.5 / 4)
RAM_COPIES = [(0x846FB0, 0x847D44, 0x207C00),       # .data part 1 (0x8b0, code) + part 2 (0x4e4, data)
              (0x847D44, 0x847E0C, 0x20E73C)]       # BootOnce overlay, 200 bytes


def run_pc(a):
    """Address the instruction at flash address a executes at."""
    for lo, hi, ram in RAM_COPIES:
        if lo <= a < hi:
            return ram + (a - lo)
    return a


def wide(b, o, pc):
    """(target, kind) of a BL / B.W bit pattern at file offset o executing at pc, else None."""
    if o < 0 or o + 4 > len(b):
        return None
    hi, lo = struct.unpack_from("<HH", b, o)
    if hi & 0xF800 != 0xF000 or (lo & 0xD000) not in (0xD000, 0x9000):
        return None
    s = (hi >> 10) & 1
    i1, i2 = 1 - (((lo >> 13) & 1) ^ s), 1 - (((lo >> 11) & 1) ^ s)
    off = (s << 24) | (i1 << 23) | (i2 << 22) | ((hi & 0x3FF) << 12) | ((lo & 0x7FF) << 1)
    if s:
        off -= 1 << 25
    return pc + 4 + off, ("bl" if lo & 0xD000 == 0xD000 else "b.w")


def narrow(b, o, pc):
    """(target, kind) of a 16-bit B / Bcc at file offset o executing at pc, else None."""
    if o < 0 or o + 2 > len(b):
        return None
    h = struct.unpack_from("<H", b, o)[0]
    if h & 0xF800 == 0xE000:
        imm = (h & 0x7FF) << 1
        return pc + 4 + (imm - 0x1000 if imm & 0x800 else imm), "b"
    if h & 0xF000 == 0xD000 and (h >> 8) & 0xF < 0xE:
        imm = (h & 0xFF) << 1
        return pc + 4 + (imm - 0x200 if imm & 0x100 else imm), "bcc"
    return None


def payload_end(data):
    img = fwbuild.Image(data)
    return CODE0 + len(img.payload)        # payload_len bytes: what the ROM copies and runs


def dangling(data):
    """Check D: [(addr, kind, target, why)] for BLs into flash at or past the payload end."""
    end = payload_end(data)
    out = []
    for o in range(PAY, len(data) - 3, 2):
        a = o - WRAP + BASE
        r = wide(data, o, run_pc(a))
        if r and r[1] == "bl" and end <= r[0] < FLASH_TOP:
            out.append((a, "bl", r[0], f"BL into flash past the payload end {end:#x} (erased or stale flash)"))
    return out


def changed(data, vendor):
    """Check V: [(addr, kind, target, why)] for branches in bytes that differ from the vendor payload."""
    end = payload_end(data)
    n = min(len(data), len(vendor))
    diff = [o for o in range(PAY, n) if data[o] != vendor[o]]
    seen, out = set(), []
    for o in diff:
        for w in {(o & ~1) - 2, o & ~1}:           # 32-bit windows overlapping the changed byte
            if w < PAY or (w, 4) in seen:
                continue
            seen.add((w, 4))
            a = w - WRAP + BASE
            pc = run_pc(a)
            r = wide(data, w, pc)
            if not r:
                continue
            t, k = r
            if not (ROM[0] <= t < ROM[1] or RAM[0] <= t < RAM[1] or CODE0 <= t < end):
                out.append((a, k, t, f"{k} in a changed region lands outside ROM, RAM and the app code "
                                     f"{CODE0:#x}..{end:#x}"))
        h = o & ~1
        if (h, 2) in seen:
            continue
        seen.add((h, 2))
        a = h - WRAP + BASE
        pc = run_pc(a)
        r = narrow(data, h, pc)
        if not r:
            continue
        t, k = r
        ok = RAM[0] <= t < RAM[1] if pc != a else CODE0 <= t < end
        if not ok:
            out.append((a, k, t, f"{k} in a changed region lands outside the app code {CODE0:#x}..{end:#x}"))
    return out


def problems(data, vendor=None):
    """Every problem of both checks, sorted by address (empty list = fine)."""
    p = dangling(data)
    if vendor is not None:
        have = {(a, t) for a, _, t, _ in p}
        p += [x for x in changed(data, vendor) if (x[0], x[2]) not in have]
    return sorted(p)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    vendor = None
    if "--vendor" in argv:
        i = argv.index("--vendor")
        vendor = open(argv[i + 1], "rb").read()
        del argv[i:i + 2]
    if not argv:
        sys.exit(__doc__)
    bad = 0
    for path in argv:
        data = open(path, "rb").read()
        try:
            p = problems(data, vendor)
        except ValueError as e:
            print(f"{path}: not a parsable image ({e})")
            bad += 1
            continue
        print(f"{path}: payload end {payload_end(data):#x}, checks D" + ("+V" if vendor is not None else "")
              + (f": {len(p)} problem(s)" if p else ": OK"))
        for a, k, t, why in p:
            print(f"  REFUSE {a:#x} {k} -> {t:#x}: {why}")
        bad += bool(p)
    print("RESULT: " + ("FAIL" if bad else "PASS"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
