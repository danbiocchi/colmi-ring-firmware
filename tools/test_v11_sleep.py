"""test_v11_sleep.py -- static checks and emulator tests of three R09 1.1 fixes (doc 20 §2.3; backlog B-002, B-001,
B-008): patches/v11/v11-b002-sleep-bound.patch, v11-b001-sensor-fault-hr.patch, v11-b008-hr-30.patch.

    python -I -B test_v11_sleep.py [--out out/v11/test_v11_sleep-run.txt] [--image FILE]

The 1.1 image is built in memory only: the 1.0 full image (sha256 12e265b2...) + these three patch files (no other
file from patches/v11/), header recomputed. Nothing is written to disk except the optional log. Firmware code runs
only inside emu.py (README rule 1, R09 1.1 entry); no ring, no Bluetooth, no network.

Groups
  S  static: S1 the build differs from 1.0 only in the patched bytes and the header digest; S2 nothing outside the old
     sleep_stage_generate_random enters its dead body 0x844ad8-0x844be7 (B/Bcc, BL, LDR literal, ADR, aligned words);
     S2b in 1.1 the only references into the helpers are the patched sites; S3 no branch lands inside replaced bytes
     except at the kept entries.
  N  normal nights (count stays < 40): 1.1 gives byte-identical RAM 0x20cd00-0x20d000 to 1.0 after every call.
  B  count bound: sleep_fill_minutes / sleep_record_add at counts 37-45, long gaps (several x 255 min): no RAM write
     outside the record fields the code writes (0x20ce08-0x20ce6f, 0x20cdcc), count <= 40, arrays equal a model of
     the 1.1 rule, minute total preserved up to the 255 saturation of minutes[39]. 1.0 is run on the same inputs to
     show the overrun (informational).
  H  B-001: hr_module_start with the chip-ID probe failing clears hr_bpm/rr/last; chip present is unchanged.
  R  B-008: writer / 0x15 reader keep 30..220; the awake automatic tick passes 30-39 to the writer.
"""
import sys, os, struct, hashlib, random, argparse
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fwbuild
from fwbuild import Image, PAY
from emu import Emu
from unicorn.arm_const import UC_ARM_REG_SP

V1 = os.path.join(os.path.dirname(HERE), "out", "test-images", "RT09CR2_3.00.03_260929-v1.0.bin")
SHA_V1 = "12e265b220c1a8adb86c6eccbd74d73ec51f92fe4d4c96e978aeb903a5c58ba1"
PATCHES = [os.path.join(HERE, "patches", "v11", n) for n in
           ("v11-b002-sleep-bound.patch", "v11-b001-sensor-fault-hr.patch", "v11-b008-hr-30.patch")]
BASE = 0x826000

REC = 0x20CE08
CNT = REC + 0x13
TYP = REC + 0x14
MIN = REC + 0x3C
REM = 0x20CE6C
COPY = 0x20CDCC
WIN = (0x20CD00, 0x20D000)
ALLOWED = set(range(REC, REM + 4)) | {COPY}
FILL, ADD = 0x844C80, 0x844D0C
DAY = 0x840EF4

out_lines = []
FAILS = []


def log(s=""):
    print(s)
    out_lines.append(s)


def check(tid, ok, msg):
    log(("PASS " if ok else "FAIL ") + f"{tid}: {msg}")
    if not ok:
        FAILS.append(tid)


def fo(a):
    return a - BASE + 0x50


# ------------------------------------------------------------------------------------------------ build
def build():
    v1 = open(V1, "rb").read()
    if hashlib.sha256(v1).hexdigest() != SHA_V1:
        raise SystemExit("refused: the 1.0 input is not 12e265b2...")
    pl = []
    for p in PATCHES:
        pl += fwbuild.parse_patch_file(p)
    img, plog = fwbuild.apply_patches(Image(v1), pl)
    img.recompute()
    b = img.build()
    return v1, b, pl


# ------------------------------------------------------------------------------------------------ static scan
def refs(d, lo, hi):
    """Every (source address, kind, target) in image d whose target is in [lo, hi)."""
    hits = []
    end = len(d)
    for o in range(PAY, end - 1, 2):
        a = o - 0x50 + BASE
        h = struct.unpack_from("<H", d, o)[0]
        t = None
        if (h & 0xF800) == 0xE000:
            imm = h & 0x7FF
            imm -= 0x800 if imm & 0x400 else 0
            t, k = a + 4 + imm * 2, "b"
        elif (h & 0xF000) == 0xD000 and ((h >> 8) & 0xF) < 0xE:
            imm = h & 0xFF
            imm -= 0x100 if imm & 0x80 else 0
            t, k = a + 4 + imm * 2, "bcc"
        elif (h & 0xF800) == 0x4800:
            t, k = ((a + 4) & ~3) + (h & 0xFF) * 4, "ldr"
        elif (h & 0xF800) == 0xA000:
            t, k = ((a + 4) & ~3) + (h & 0xFF) * 4, "adr"
        if t is not None and lo <= t < hi:
            hits.append((a, k, t))
        if o + 4 <= end:
            h2 = struct.unpack_from("<H", d, o + 2)[0]
            if (h & 0xF800) == 0xF000 and (h2 & 0xD000) == 0xD000:
                tt = fwbuild.bl_decode(a, d[o:o + 4])
                if tt is not None and lo <= tt < hi:
                    hits.append((a, "bl", tt))
            if o % 4 == 0:
                w = struct.unpack_from("<I", d, o)[0]
                if lo <= (w & ~1) < hi:
                    hits.append((a, "word", w))
    return hits


def static(v1, v11, pl):
    ranges = []
    for where, old, new, src in pl:
        a = int(where, 0)
        ranges.append((a, a + len(old)))
    diffs = [o for o in range(len(v1)) if v1[o] != v11[o]]
    body = [o - 0x50 + BASE for o in diffs if o >= PAY]
    hdr = [o for o in diffs if o < PAY]
    check("S1", len(v11) == len(v1) and all(any(lo <= a < hi for lo, hi in ranges) for a in body)
          and all(o < 0x10 or 0x1C4 <= o < 0x1E4 for o in hdr),
          f"payload differs only inside the {len(ranges)} patch ranges ({len(body)} bytes); header bytes "
          f"{[hex(o) for o in hdr][:8]} (wrapper sum / digest only)")

    dead_lo, dead_hi = 0x844AD8, 0x844BE8
    h = [x for x in refs(v1, dead_lo, dead_hi) if not dead_lo <= x[0] < dead_hi]
    check("S2", not h, f"1.0: no reference into the dead body 0x844ad8-0x844be7 from outside it {h[:6]}")
    lit = struct.unpack_from("<I", v1, fo(0x844BE8))[0]
    rd = [x for x in refs(v1, 0x844BE8, 0x844BEC) if x[1] == "ldr" and not dead_lo <= x[0] < dead_hi]
    check("S2a", lit == REC and [x[0] for x in rd] == [0x844ACC],
          f"literal 0x844be8 = {lit:#x} kept; live readers in 1.0: {[hex(x[0]) for x in rd]} (T2-2 stub)")
    rd11 = sorted(x[0] for x in refs(v11, 0x844BE8, 0x844BEC) if x[1] == "ldr")
    check("S2a'", rd11 == [0x844ACC, 0x844ADA, 0x844AF0, 0x844B0C],
          f"1.1 readers of 0x844be8: {[hex(a) for a in rd11]}")
    h11 = sorted((a, k, t) for a, k, t in refs(v11, dead_lo, 0x844B40) if not dead_lo <= a < dead_hi)
    exp = [(0x835AE4, "bl", 0x844B30), (0x844CB8, "bl", 0x844B0C), (0x844D74, "bl", 0x844AEE),
           (0x844DDE, "bl", 0x844AEE), (0x844E58, "bl", 0x844AEE)]
    check("S2b", h11 == exp, f"1.1: references into the helpers 0x844ad8-0x844b3f from outside: "
          f"{[(hex(a), k, hex(t)) for a, k, t in h11]}")

    sites = [(0x844CB8, 0x844CBC, {0x844CB8}), (0x844D72, 0x844D84, {0x844D72}),
             (0x844DDA, 0x844DF6, {0x844DDA}), (0x844E54, 0x844E6A, {0x844E54}), (0x835AE4, 0x835AEA, {0x835AE4})]
    bad = []
    for lo, hi, ok_entries in sites:
        for a, k, t in refs(v1, lo, hi):
            if k in ("b", "bcc", "bl") and not any(l2 <= a < h2 for l2, h2, _ in sites) and t not in ok_entries:
                bad.append((hex(a), k, hex(t)))
    check("S3", not bad, f"no branch from outside lands inside replaced bytes except at the kept entries {bad}")


# ------------------------------------------------------------------------------------------------ sleep model
class Model:
    """The 1.1 rule for the arrays, count and remaining word (doc: v11-b002-sleep-bound.patch)."""

    def __init__(self, c, types, mins, rem):
        self.c, self.t, self.m, self.rem = c, list(types), list(mins), rem
        self.sat_loss = 0
        self.trunc_loss = 0          # 1.0 behaviour kept below 40: site D stores the low byte of r4

    def sat(self, n):
        s = self.m[39] + n
        self.sat_loss += max(0, s - 255)
        self.m[39] = min(255, s)

    def put(self, typ, n):
        if self.c < 40:
            self.t[self.c] = typ
            self.m[self.c] = n & 0xFF
            self.trunc_loss += n - (n & 0xFF)
            self.c += 1
        else:
            self.sat(n)

    def fill(self, n):
        while n:
            if self.rem == 0:
                if self.c >= 40:
                    self.sat(n)
                    return
                self.rem = 255
                self.put(2, 0)
            elif self.rem >= n:
                self.rem -= n
                self.m[self.c - 1] = (self.m[self.c - 1] + n) & 0xFF
                return
            else:
                self.m[self.c - 1] = (self.m[self.c - 1] + self.rem) & 0xFF
                n -= self.rem
                self.rem = 0

    def add(self, gap, n, typ):
        if gap:
            g, k = gap, (5 if gap < 120 else 0)
            while g:
                p = 255 if g > 255 else g
                self.put(k, p)
                g -= p
            self.rem = 0
            self.fill(n)
        elif typ == 5:
            self.put(5, n)
            self.rem = 0
        else:
            self.fill(n)


def set_record(e, c, rem, last=600):
    e.reset_ram()
    e.w32(REC, 20000)            # day
    e.w8(REC + 4, 1)             # engine state: asleep phase (gap path allowed, end checks skipped)
    e.w16(REC + 6, 100)          # minutes so far (>= 90: gap path)
    e.w16(REC + 0xE, 300)
    e.w16(REC + 0x10, last)      # last end minute
    e.w8(CNT, c)
    k = min(c, 40)
    e.mem_write(TYP, bytes([2 if i % 3 else 5 for i in range(k)]) + bytes(40 - k))
    e.mem_write(MIN, bytes([10 + i for i in range(k)]) + bytes(40 - k))
    e.w32(REM, rem)


def rec_state(e):
    return e.u8(CNT), list(e.mem_read(TYP, 40)), list(e.mem_read(MIN, 40)), e.u32(REM)


STUBS = {DAY: lambda e: 20000}


def run_case(e, kind, c, rem, n, gap=0, typ=2):
    set_record(e, c, rem)
    before = e.mem_read(*[WIN[0], WIN[1] - WIN[0]])
    st0 = rec_state(e)
    if kind == "fill":
        r = e.call(FILL, n, stubs=STUBS)
    else:
        t = (600 + gap) % 1440
        r = e.call(ADD, t, n, typ, stubs=STUBS)
    return r, st0, before


def group_b(e10, e11):
    cases = []
    for c in range(37, 46):
        for n in (1, 254, 255, 256, 600, 1300):
            for rem in ((0, 100) if c <= 40 else (0,)):
                cases.append(("fill", c, rem, n, 0, 2))
        for gap in (50, 119, 120, 255, 256, 600, 1020, 1300, 1439):
            for n in (1, 300):
                cases.append(("add", c, 0, n, gap, 2))
        for n in (1, 30, 300):
            cases.append(("add", c, 0, n, 0, 5))      # contiguous awake (site D)
            cases.append(("add", c, 0, n, 0, 2))      # contiguous asleep (fill)
    bad, sats, over10 = [], 0, 0
    for kind, c, rem, n, gap, typ in cases:
        r, st0, _ = run_case(e11, kind, c, rem, n, gap, typ)
        st1 = rec_state(e11)
        m = Model(*st0)
        if kind == "fill":
            m.fill(n)
        else:
            m.add(gap, n, typ)
        outside = sorted(a for a in r.ram_writes if a not in ALLOWED)
        k0 = min(st0[0], 40)
        added = n + (gap if kind == "add" else 0)
        tot0, tot1 = sum(st0[2][:k0]), sum(st1[2][:min(st1[0], 40)])
        errs = []
        if r.fault:
            errs.append(r.fault)
        if outside:
            errs.append(f"writes outside {[hex(a) for a in outside[:6]]}")
        if c <= 40 and st1[0] > 40:
            errs.append(f"count {st1[0]}")
        if c > 40 and st1[0] != c:
            errs.append(f"count changed {c}->{st1[0]}")
        if (st1[0], st1[1], st1[2]) != (m.c, m.t, m.m):
            errs.append(f"model differs: count {st1[0]}/{m.c}")
        if (st1[3] & 0xFF) != (m.rem & 0xFF):
            errs.append(f"rem {st1[3]:#x}/{m.rem:#x}")
        if c <= 40 and tot1 != tot0 + added - m.sat_loss - m.trunc_loss:
            errs.append(f"total {tot1} != {tot0}+{added}-{m.sat_loss}-{m.trunc_loss}")
        if m.sat_loss:
            sats += 1
        if errs:
            bad.append((kind, c, rem, n, gap, typ, errs))
        r0, _, _ = run_case(e10, kind, c, rem, n, gap, typ)
        if r0.fault or any(a not in ALLOWED for a in r0.ram_writes):
            over10 += 1
    check("B1", not bad, f"1.1, {len(cases)} cases at counts 37-45 (fill N up to 1300, gaps up to 1439 = 5x255+164, "
          f"contiguous awake/asleep): no write outside the record fields, count <= 40, arrays = model, total "
          f"preserved up to saturation ({sats} cases saturate minutes[39]) {bad[:3]}")
    log(f"     1.0 on the same {len(cases)} cases: {over10} write outside the record or fault (the bug being fixed)")


def group_b_long(e10, e11):
    """Long nights from an empty record: one call after another until the record is full, then keep adding."""
    bad, maxc = [], 0
    for seed in range(30):
        rng = random.Random(seed)
        set_record(e11, 0, 0)
        e11.w16(REC + 6, 0)           # empty: first call takes the reset path
        t = 600
        m = None
        for step in range(400):
            e11.w8(REC + 4, 1)
            if step:
                e11.w16(REC + 6, max(e11.u16(REC + 6), 100))   # >= 90 minutes: a gap takes the gap path
            kind = rng.random()
            if kind < 0.5:
                gap, n, typ = 0, rng.randint(1, 40), 2
            elif kind < 0.7:
                gap, n, typ = 0, rng.randint(1, 5), 5
            else:
                gap, n, typ = rng.choice([rng.randint(1, 119), rng.randint(120, 1439)]), rng.randint(1, 30), 2
            st0 = rec_state(e11)
            last = e11.u16(REC + 0x10)
            r = e11.call(ADD, (last + gap) % 1440, n, typ, stubs=STUBS)
            st1 = rec_state(e11)
            if step > 0:
                m = Model(*st0)
                m.add(gap, n, typ)
                if (st1[0], st1[1], st1[2]) != (m.c, m.t, m.m):
                    bad.append((seed, step, "model"))
            if r.fault or any(a not in ALLOWED for a in r.ram_writes) or st1[0] > 40:
                bad.append((seed, step, r.fault, st1[0]))
                break
            maxc = max(maxc, st1[0])
    check("B2", not bad and maxc == 40, f"1.1, 30 random nights x 400 calls (gaps up to 1439 min): the record fills "
          f"to count 40 and stays there, no write outside, arrays = model {bad[:3]}")


def group_n(e10, e11):
    """Normal nights: same random call sequences on 1.0 and 1.1 while 1.0 stays inside the record."""
    calls, diff = 0, []
    for seed in range(40):
        rng = random.Random(1000 + seed)
        for e in (e10, e11):
            set_record(e, 0, 0)
            e.w16(REC + 6, 0)
        for step in range(200):
            gap = 0
            kind = rng.random()
            if kind < 0.5:
                n, typ = rng.randint(1, 60), 2
            elif kind < 0.7:
                n, typ = rng.randint(1, 5), 5
            else:
                gap, n, typ = rng.choice([rng.randint(1, 119), rng.randint(120, 1439)]), rng.randint(1, 30), 2
            res = []
            for e in (e10, e11):
                e.w8(REC + 4, 1)
                if step:
                    e.w16(REC + 6, max(e.u16(REC + 6), 100))
                last = e.u16(REC + 0x10)
                r = e.call(ADD, (last + gap) % 1440, n, typ, stubs=STUBS)
                res.append((r, e.mem_read(WIN[0], WIN[1] - WIN[0])))
            (r0, w0), (r1, w1) = res
            if r0.fault or any(a not in ALLOWED for a in r0.ram_writes) or e10.u8(CNT) > 40:
                break                      # 1.0 left the record: not a normal night any more
            calls += 1
            if w0 != w1 or r1.fault or r0.ret != r1.ret:
                diff.append((seed, step))
                break
        # direct fill calls from count 0 (T2-2 D1 inputs)
    for N in (1, 254, 255, 256, 600):
        for pre in (False, True):
            ws = []
            for e in (e10, e11):
                set_record(e, 1 if pre else 0, 0)
                r = e.call(FILL, N, stubs=STUBS)
                ws.append((r.fault, e.mem_read(WIN[0], WIN[1] - WIN[0])))
            calls += 1
            if ws[0] != ws[1]:
                diff.append(("fill", N, pre))
    check("N1", not diff and calls > 1000, f"{calls} calls of normal nights (count < 40, plus fill N 1-600 from "
          f"count 0/1): RAM 0x20cd00-0x20cfff byte-identical to 1.0 {diff[:3]}")


# ------------------------------------------------------------------------------------------------ B-001
HRB = 0x20C024


def group_h(e10, e11):
    res = {}
    for lab, e in (("1.0", e10), ("1.1", e11)):
        for chip in (0, 1):
            for user in (0x01, 0x80, 0x4000):
                e.reset_ram()
                e.w16(HRB, 0)                 # cold: no user
                e.w8(HRB + 2, 72); e.w8(HRB + 3, 0); e.w8(HRB + 4, 2)
                e.w16(HRB + 6, 800); e.w8(HRB + 0xC, 72); e.w8(HRB + 0xD, 1)
                r = e.call(0x835A76, user, stubs={0x835A20: (lambda v: (lambda e: v))(chip)})
                g = e.call(0x8359A6)
                res[(lab, chip, user)] = (r.fault, r.ret, e.mem_read(HRB, 0x10), g.ret,
                                          e.mem_read(0x20C000, 0x1000), dict(r.ram_writes))
    bad = []
    for user in (0x01, 0x80, 0x4000):
        f, ret, hr, gb, _, _ = res[("1.1", 0, user)]
        exp = (hr[2], hr[3], hr[4], hr[6] | hr[7] << 8, hr[0xC], hr[0xD], hr[0] | hr[1] << 8)
        if f or ret != 3 or exp != (0, 1, 3, 0, 0, 0, 0) or gb != 0:
            bad.append(("fail", user, f, ret, exp, gb))
        f0, ret0, hr0, _, _, _ = res[("1.0", 0, user)]
        if hr0[0xC] != 72:
            bad.append(("1.0 should keep 72", user))
        # every other RAM byte as in 1.0
        a0, a1 = res[("1.0", 0, user)][5], res[("1.1", 0, user)][5]
        extra = {a for a in set(a0) | set(a1) if a0.get(a) != a1.get(a)} - {HRB + 2, HRB + 6, HRB + 7, HRB + 0xC,
                                                                             HRB + 0xD}
        if extra:
            bad.append(("other writes", user, sorted(hex(a) for a in extra)[:5]))
        if res[("1.0", 1, user)][:5] != res[("1.1", 1, user)][:5] or res[("1.1", 1, user)][0]:
            bad.append(("chip present differs", user))
    check("H1", not bad, f"hr_module_start, chip-ID probe fails: 1.1 clears hr_bpm, hr_rr, hr_last_bpm, 0x20c031, "
          f"sets not-worn 1, state 3, returns 3, nothing else differs from 1.0; chip present: identical {bad[:3]}")


# ------------------------------------------------------------------------------------------------ B-008
VALS = (0, 1, 29, 30, 31, 35, 39, 40, 41, 120, 219, 220, 221, 255)


def group_r(e10, e11):
    bad = []
    for lab, e, lo in (("1.0", e10, 40), ("1.1", e11, 30)):
        for v in VALS:
            e.reset_ram()
            got = []

            def store(e, got=got):
                sp = e.uc.reg_read(UC_ARM_REG_SP)
                got.append(e.u8(e.u32(sp)))
                return 0
            r = e.call(0x834558, 86400 * 3 + 900, v, stubs={0x829892: store, 0x82C6DA: lambda e: 0})
            want = [v] if lo <= v <= 220 else []
            if r.fault or got != want:
                bad.append(("R1", lab, v, got, r.fault))
    # reader
    for lab, e, lo in (("1.0", e10, 40), ("1.1", e11, 30)):
        e.reset_ram()
        src, dst = 0x218400, 0x218000
        e.mem_write(src, bytes(4) + bytes(i & 0xFF for i in range(288)))
        r = e.call(0x834596, 86400 * 3, dst, stubs={0x82993A: lambda e: src})
        out = e.mem_read(dst + 4, 288)
        want = bytes((i & 0xFF) if lo <= (i & 0xFF) <= 220 else 0 for i in range(288))
        if r.fault or r.ret != 1 or out != want:
            bad.append(("R2", lab, r.fault, r.ret))
    # automatic tick at tick 50, locked, awake / asleep
    for lab, e, lo in (("1.0", e10, 40), ("1.1", e11, 30)):
        for asleep in (0, 1):
            for v in VALS:
                e.reset_ram()
                e.w16(0x20C0D8, 49)
                e.w8(0x20C0C8, 1)
                got = []
                stubs = {0x8359A0: lambda e: 2, 0x8359A6: (lambda v: lambda e: v)(v),
                         0x831A16: (lambda s: lambda e: s)(asleep), 0x834558: lambda e: got.append(e.r(1)),
                         0x8347EC: lambda e: 0, 0x831788: lambda e: 0}
                r = e.call(0x8345F8, stubs=stubs)
                if asleep:
                    want = [v] if v < 70 else []          # asleep: < 70 goes to the writer; >= 70 retries first
                else:
                    want = [v] if v >= lo else []
                if r.fault or got != want:
                    bad.append(("R3", lab, asleep, v, got, r.fault))
    check("R", not bad, f"B-008: writer stores 30..220 (1.0: 40..220), 0x15 reader keeps 30..220, awake auto tick "
          f"passes >= 30 to the writer (1.0: >= 40), asleep path unchanged {bad[:4]}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--image")
    a = ap.parse_args()
    v1, v11, pl = build()
    log(f"1.0 input {SHA_V1[:12]}; 1.1 in-memory build = 1.0 + {', '.join(os.path.basename(p) for p in PATCHES)} "
        f"({len(pl)} patch lines); sha256 {hashlib.sha256(v11).hexdigest()} (not written)")
    static(v1, v11, pl)
    if a.image:        # run the emulator groups on a written 1.1 file (README-listed v11 build) instead
        from v1emu_ring import checked_image
        b, lab = checked_image(a.image)
        same = all(b[fo(int(w, 0)):fo(int(w, 0)) + len(new)] == new for w, old, new, _ in pl)
        check("S4", lab.startswith("v11") and same and len(b) == len(v11),
              f"{os.path.basename(a.image)} is README-listed ({lab}) and carries these {len(pl)} patch lines' bytes")
        v11 = b
    e10, e11 = Emu(v1), Emu(v11)
    group_n(e10, e11)
    group_b(e10, e11)
    group_b_long(e10, e11)
    group_h(e10, e11)
    group_r(e10, e11)
    log(f"RESULT: {'PASS' if not FAILS else 'FAIL ' + ','.join(FAILS)}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write("\n".join(out_lines) + "\n")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
