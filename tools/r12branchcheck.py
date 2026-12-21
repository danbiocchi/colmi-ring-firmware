"""r12branchcheck.py IMG... [--vendor FW] [--refs LO HI]... -- branchcheck.py's checks D and V for R12 (RT11CR) images,
with the R12's RAM-copy table, plus refs_into(): every reference into a flash range. Static: reads bytes only; never
executes, emulates or uploads anything.

    python -I -B r12branchcheck.py out\\r12\\images\\X.bin --vendor ..\\..\\data\\firmware\\RT11CR_1.00.08_250514.bin
    python -I -B r12branchcheck.py ..\\..\\data\\firmware\\RT11CR_1.00.08_250514.bin --refs 0x82f61c 0x82f61d

Why a new file (R4 PLAN section 2): branchcheck.py decodes the R09's RAM-copied block (0x846fb0..0x847e0c) with its RAM
address. On the R12 vendor file that table reports one false problem, `0x84843a bl -> 0x848ee6`: 0x84843a lies in the
R12's .data copy 2, which is data. branchcheck.py stays unchanged; this file imports its decoders `wide`, `narrow` and
`payload_end` and runs the same two checks with the R12 table (doc 19 section 2):
    0x8478e0..0x848190 -> 0x207c00   .data copy 1 (holds code that runs from RAM)
    0x848190..0x8486bc -> 0x2084b0   .data copy 2 (data)
    0x8486bc..0x848784 -> 0x20e5a0   BootOnce overlay
  D (always)       every BL on the halfword grid of the payload, decoded at the address it RUNS at, whose target is in
                   flash at or past the payload end (end .. 0x8fffff) is DANGLING (a hook without its blob).
  V (--vendor FW)  in every byte that differs from the vendor payload: each BL / B.W overlapping it must land in the
                   mask ROM, in RAM or in the app code 0x826400..payload end; each 16-bit B / Bcc in it must land in the
                   app code (or, inside a RAM-run block, in RAM).
  refs_into(lo, hi) (--refs LO HI, end exclusive; repeatable): every way the image can reach flash bytes lo..hi-1:
                   (1) each halfword of the payload decoded at its FLASH address: BL, B.W, B, Bcc, CBZ/CBNZ, ADR, the
                   address and the value of an LDR literal, and armcc `ldr rX,[pc,#i]` + `add rX,pc` pairs;
                   (2) the three RAM-run blocks decoded again at their RAM address (a target in a RAM copy counts for
                   the flash bytes it was copied from); (3) every 32-bit word at any byte offset of the image (header
                   included, Thumb bit ignored), except words that start inside lo..hi itself.
                   Empty = nothing in the image refers into the range (the dead-code proof of R5 step 1, PLAN 3.2).
Exit 0 = no D/V problem in any image (refs are reported, not judged, on the command line).
"""
import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fwbuild                                              # noqa: E402
from branchcheck import wide, narrow, payload_end           # noqa: E402  (imported unchanged)

BASE, WRAP, PAY = 0x826000, 0x50, 0x450
CODE0 = 0x826400
FLASH_TOP = 0x900000
ROM = (0x0, 0x80000)
RAM = (0x200000, 0x220000)
R12_RAM_COPIES = [(0x8478E0, 0x848190, 0x207C00),           # .data copy 1 (0x8b0 bytes; code that runs from RAM)
                  (0x848190, 0x8486BC, 0x2084B0),           # .data copy 2 (0x52c bytes; data)
                  (0x8486BC, 0x848784, 0x20E5A0)]           # BootOnce overlay (0xc8 bytes)


def run_pc(a):
    """Address the instruction at flash address a executes at (R12 table)."""
    for lo, hi, ram in R12_RAM_COPIES:
        if lo <= a < hi:
            return ram + (a - lo)
    return a


def ram_to_flash(t):
    """The flash address a RAM address inside one of the copies was copied from, else None."""
    for lo, hi, ram in R12_RAM_COPIES:
        if ram <= t < ram + (hi - lo):
            return lo + (t - ram)
    return None


def dangling(data):
    """Check D: [(addr, kind, target, why)] for BLs (decoded at their run address) into flash past the payload end."""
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
        for w in {(o & ~1) - 2, o & ~1}:
            if w < PAY or (w, 4) in seen:
                continue
            seen.add((w, 4))
            a = w - WRAP + BASE
            r = wide(data, w, run_pc(a))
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


# ------------------------------------------------------------------------------------------------ refs_into
def _u16(data, a):
    o = a - BASE + WRAP
    if o < WRAP or o + 2 > len(data):
        return None
    return struct.unpack_from("<H", data, o)[0]


def _u32(data, a):
    o = a - BASE + WRAP
    if o < WRAP or o + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, o)[0]


def _decode16(data, a, pc):
    """16-bit forms of the halfword at flash address a executing at pc: [(kind, target)]. LDR literal gives its
    literal address and the loaded value (Thumb bit cleared); armcc `ldr rX,[pc]` + `add rX,pc` gives its target."""
    h = _u16(data, a)
    if h is None:
        return []
    out = []
    r = narrow(data, a - BASE + WRAP, pc)
    if r:
        out.append((r[1], r[0]))
    if h & 0xF500 == 0xB100:                                  # cbz / cbnz
        out.append(("cbz/cbnz", pc + 4 + ((((h >> 9) & 1) << 6) | (((h >> 3) & 0x1F) << 1))))
    elif h & 0xF800 == 0xA000:                                # adr
        out.append(("adr", ((pc + 4) & ~3) + (h & 0xFF) * 4))
    elif h & 0xF800 == 0x4800:                                # ldr rX, [pc, #imm]
        la = ((pc + 4) & ~3) + (h & 0xFF) * 4
        out.append(("ldr-literal address", la))
        fa = la if la >= BASE else ram_to_flash(la)          # a literal in a RAM copy is read from its flash bytes
        v = _u32(data, fa) if fa is not None else None
        if v is not None:
            out.append(("ldr-literal value", v & ~1))
            rd = (h >> 8) & 7
            for k in range(1, 9):                             # armcc PC-relative function pointer: add rd, pc
                h2 = _u16(data, a + 2 * k)
                if h2 is None:
                    break
                if h2 & 0xFF78 == 0x4478 and ((h2 & 7) | ((h2 >> 4) & 8)) == rd:
                    out.append(("ldr+add pc", (v + pc + 2 * k + 4) & 0xFFFFFFFF & ~1))
                    break
    return out


def refs_into(data, lo, hi, exclude=None):
    """Every reference into flash lo..hi-1 (end exclusive): [(source flash address, run pc, kind, target)].
    exclude=(a, b): ignore sources inside flash a..b-1 (e.g. the function that owns the range)."""
    end = payload_end(data)
    out = []

    def inside(t):
        if lo <= t < hi:
            return True
        f = ram_to_flash(t)
        return f is not None and lo <= f < hi

    def skip(a):
        return exclude is not None and exclude[0] <= a < exclude[1]

    passes = [("flash", a, a) for a in range(CODE0, end - 1, 2)]
    for blo, bhi, ram in R12_RAM_COPIES:                       # the RAM-run blocks again, at their RAM address
        passes += [("ram", a, ram + (a - blo)) for a in range(blo, min(bhi, end) - 1, 2)]
    for where, a, pc in passes:
        if skip(a):
            continue
        if a + 4 <= end:
            r = wide(data, a - BASE + WRAP, pc)
            if r and inside(r[0]):
                out.append((a, pc, f"{r[1]} ({where} pc)", r[0]))
        for kind, t in _decode16(data, a, pc):
            if inside(t):
                out.append((a, pc, f"{kind} ({where} pc)", t))
    body = data[WRAP:]
    for o in range(0, len(body) - 3):                          # 32-bit words at any byte offset
        a = BASE + o
        if lo <= a < hi or skip(a):
            continue
        v = struct.unpack_from("<I", body, o)[0] & ~1
        if inside(v):
            out.append((a, a, "word", v))
    return sorted(set(out))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    vendor, refs = None, []
    if "--vendor" in argv:
        i = argv.index("--vendor")
        vendor = open(argv[i + 1], "rb").read()
        del argv[i:i + 2]
    while "--refs" in argv:
        i = argv.index("--refs")
        refs.append((int(argv[i + 1], 0), int(argv[i + 2], 0)))
        del argv[i:i + 3]
    if not argv:
        sys.exit(__doc__)
    bad = 0
    for path in argv:
        data = open(path, "rb").read()
        name = os.path.basename(path)
        try:
            fwbuild.Image(data)
            p = problems(data, vendor)
        except ValueError as e:
            print(f"{name}: not a parsable image ({e})")
            bad += 1
            continue
        print(f"{name}: payload end {payload_end(data):#x}, R12 RAM-copy table, checks D" +
              ("+V" if vendor is not None else "") + (f": {len(p)} problem(s)" if p else ": 0 problems"))
        for a, k, t, why in p:
            print(f"  REFUSE {a:#x} {k} -> {t:#x}: {why}")
        bad += bool(p)
        for lo, hi in refs:
            r = refs_into(data, lo, hi)
            print(f"  refs_into(0x{lo:x}, 0x{hi:x}): {len(r)}" + ("" if r else " (none)"))
            for a, pc, k, t in r:
                print(f"    from 0x{a:x} (runs at 0x{pc:x}) {k} -> 0x{t:x}")
    print("RESULT: " + ("FAIL" if bad else "PASS"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
