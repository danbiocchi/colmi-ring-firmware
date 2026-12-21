"""test_v11_spo2.py -- emulator tests of the R09 1.1 SpO2 / HRV / stress fix (out/v11/spo2-fix.md).

    python -I -B test_v11_spo2.py [--image out/test-images/RT09CR2_3.00.03_260929-v1.1.bin]

Builds 1.1-spo2 in memory = the 1.0 full image (12e265b2...) + patches/v11/v11-spo2-01-curve-sign.patch +
patches/v11/v11-hrv-01-hrv-stress-wait.patch only (README rule 1, R09 1.1 note), and runs it next to 1.0 and h1.
Firmware code runs only inside emu.py through v1emu_ring.py (no ring, no Bluetooth, no network, no path out).
Signals are synthetic: a pulse wave (systolic peak + dicrotic wave, 70 +- 3 bpm, 25 Hz) on two channels with a set
ratio of ratios R = (AC1/DC1)/(AC0/DC0), slot 1 = first library argument. No recorded red/IR data exists (B-108).

  D  build: only the intended bytes change (plus the header digest), old bytes = 1.0's, no overlap with 0x844ad8-0x844be7
  L  SpO2 library 0x83aca0 called directly, 60 s per R: h1 gives only its picks 96-99 whatever R; 1.0 gives only
     values > 100 (the wrapper drops them); 1.1 gives values <= 100 that fall as R rises, none for R >= 2.0
  A  automatic SpO2 run end to end (spo2_auto_start, its 1 s tick, hr_module_start/stop, hr_process, the wrapper,
     the real library and its reset): good signal -> 1.0 stores nothing, 1.1 stores one value near the curve;
     off the finger, worn with no pulse, R beyond the curve -> nothing on both; every run ends with user 0x80 closed
     and its timer stopped; no rand
  H  automatic stress / HRV ticks: a library value arriving at tick k is stored for k <= 51 / 60 on 1.0 and
     k <= 100 on 1.1; nothing after; the run stops by tick 100 and closes its user; not worn: stop at tick 4
  T  HRV library 0x8401ec timing (unchanged code): first output after HR lock at 55-110 bpm, same on 1.0 and 1.1
"""
import sys, os, math, random, struct, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fwbuild
from fwbuild import Image
from v1emu_ring import Ring
import test_v1_emu as T

V10 = os.path.join(os.path.dirname(HERE), "out", "test-images", "RT09CR2_3.00.03_260929-v1.0.bin")
H1 = os.path.join(os.path.dirname(HERE), "out", "test-images", "RT09CR2_3.00.03_260929-h1-security.bin")
SHA_V10 = "12e265b220c1a8adb86c6eccbd74d73ec51f92fe4d4c96e978aeb903a5c58ba1"
SHA_H1 = "4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada"
PATCHES = [os.path.join(HERE, "patches", "v11", n) for n in
           ("v11-spo2-01-curve-sign.patch", "v11-hrv-01-hrv-stress-wait.patch")]
RANGES = [(0x83AF8E, 0x83AFA2), (0x834B26, 0x834B2C), (0x834CAE, 0x834CB0)]
RESERVED = (0x844AD8, 0x844BE8)
WRAP, PAY, BASE = 0x50, 0x450, 0x826000 - 0x50
LIB, RESET, SPO2_START, SPO2_TICK, SPO2_STORE, SPO2_TIMER = 0x83ACA0, 0x83AB4C, 0x8343DC, 0x834378, 0x83433A, 0x20C0B4

FAILS = []


def ok(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def s32(v):
    return v - (1 << 32) if v & 0x80000000 else v


def curve(R):
    """The library's curve with the 1.1 sign: 150 - 59.6 R + 14 R^2 (constants 0x2580789/2^18, 30525/512, 7160/512)."""
    return (0x2580789 - 30525 * R * 512 + 7160 * (R * 512) ** 2 / 512) / 262144


def ppg(n, R, hr=70, dc1=20000, dc0=30000, pi0=0.003, pulse=True, seed=3):
    """(slot1, slot0) pairs at 25 Hz. Light falls at systole on both channels; slot 1 AC/DC = R * slot 0 AC/DC."""
    rng = random.Random(seed)
    t = bt = 0.0
    per = 60.0 / hr
    for _ in range(n):
        ph = (t - bt) / per
        if ph >= 1:
            bt += per
            per = 60.0 / (hr + rng.uniform(-3, 3))
            ph = (t - bt) / per
        s = (math.exp(-((ph - 0.2) / 0.08) ** 2) + 0.35 * math.exp(-((ph - 0.5) / 0.1) ** 2)) if pulse else 0.0
        yield int(dc1 * (1 - pi0 * R * s)), int(dc0 * (1 - pi0 * s))
        t += 0.04


# ---------------------------------------------------------------------------------------------------------- build
def build():
    v10 = open(V10, "rb").read()
    ok(hashlib.sha256(v10).hexdigest() == SHA_V10, f"D0 base is the 1.0 full image ({SHA_V10[:12]})")
    pts = []
    for p in PATCHES:
        pts += fwbuild.parse_patch_file(p)
    img, log = fwbuild.apply_patches(Image(v10), pts)          # raises if an old byte is not 1.0's
    img.recompute()
    b = img.build()
    ok(len(b) == len(v10), f"D1 length unchanged ({len(b)})")
    body = [o for o in range(PAY, len(b)) if b[o] != v10[o]]
    inr = lambda a: any(lo <= a < hi for lo, hi in RANGES)
    ok(all(inr(o + BASE) for o in body), f"D2 payload differs only in {[(hex(l), hex(h)) for l, h in RANGES]} "
       f"({len(body)} bytes)")
    ok(not any(RESERVED[0] <= o + BASE < RESERVED[1] for o in body), "D3 nothing in 0x844ad8-0x844be7 (reserved)")
    hdr = sorted({o for o in range(PAY) if b[o] != v10[o]})
    ok(all(0x1C4 <= o < 0x1E4 or o < 0x10 for o in hdr), f"D4 header/wrapper: only the digest and wrapper sum "
       f"({len(hdr)} bytes)")
    others = sorted(f for f in os.listdir(os.path.join(HERE, "patches", "v11"))
                    if f.endswith(".patch") and os.path.join(HERE, "patches", "v11", f) not in PATCHES)
    clash = []
    for f in others:                       # read only: report an address clash with another agent's v11 files
        for where, old, new, src in fwbuild.parse_patch_file(os.path.join(HERE, "patches", "v11", f)):
            a = int(where, 0)
            if any(lo < a + len(old) and a < hi for lo, hi in RANGES):
                clash.append(src)
    ok(not clash, f"D5 no address overlap with the other v11 patch files {others}: {clash}")
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    for lo, hi in RANGES:
        for i in md.disasm(b[lo - BASE:hi - BASE], lo):
            print(f"      {i.address:08x}  {i.bytes.hex(' '):12s} {i.mnemonic} {i.op_str}")
    print(f"      1.1-spo2 in-memory build sha256 {hashlib.sha256(b).hexdigest()} (not written to disk)")
    return v10, b


# ---------------------------------------------------------------------------------------------------------- L
def lib_run(R_, Rr, secs=60):
    Rr.reset()
    Rr.call(RESET, drain=False)
    outs = []
    for a, b in ppg(25 * secs, R_):
        v = s32(Rr.call(LIB, a, b, 1, drain=False).ret)
        if v != -1:
            outs.append(v)
    return outs


def test_library(rings):
    print("\nL  SpO2 library on a pulse wave, 60 s per ratio R (outputs other than -1: count, first, last)")
    res = {}
    for R_ in (0.5, 1.1, 1.3, 1.5, 1.8, 2.5):
        for l, Rr in rings.items():
            o = lib_run(R_, Rr)
            res[(l, R_)] = o
            print(f"      R={R_:<4} {l:5s} n={len(o):2d} first={o[:4]} last={o[-3:]} rand={len(Rr.rand_calls)} "
                  f"faults={Rr.faults[:1]}")
    h1 = [v for (l, _), o in res.items() if l == "h1" for v in o]
    ok(h1 and set(h1) <= {96, 97, 98, 99}, f"L1 h1: every output is a pick 96-99 whatever R ({sorted(set(h1))})")
    v10 = [v for (l, _), o in res.items() if l == "1.0" for v in o]
    ok(v10 and min(v10) > 100, f"L2 1.0: every output is > 100 (min {min(v10) if v10 else None}): the wrapper "
       "drops all, nothing is ever stored")
    fin = {R_: res[("1.1", R_)][-1] for R_ in (1.3, 1.5, 1.8)}
    ok(all(85 <= v <= 100 for v in fin.values()) and fin[1.3] > fin[1.5] > fin[1.8]
       and all(abs(fin[R_] - curve(R_)) <= 2 for R_ in fin),
       f"L3 1.1: settled values {fin} fall as R rises and match the curve "
       f"{ {R_: round(curve(R_), 1) for R_ in fin} } within 2")
    ok(min(res[("1.1", 0.5)]) > 100, f"L4 1.1: R=0.5 (curve {curve(0.5):.0f} %) gives only > 100: no value")
    ok(res[("1.1", 2.5)] == [], "L5 1.1: R=2.5 (past the curve's turning point) gives no output at all")
    ok(not any(Rr.faults or Rr.rand_calls for Rr in rings.values()), "L6 no faults, no rand")


# ---------------------------------------------------------------------------------------------------------- A
def block(Rr, pairs, status):
    e = Rr.e
    e.mem_write(T.BUF, bytes(0x300))
    e.w8(T.BUF + 0xA6, len(pairs))                    # slot 0 count (the wrapper's loop count)
    e.w8(T.BUF + 0x232, len(pairs))                   # slot 1 count (hr_process checks <= 40)
    for i, (a, b) in enumerate(pairs):
        e.w16(T.BUF + 0xA8 + 2 * i, b)                # slot 0 = second library argument
        e.w16(T.BUF + 0x234 + 2 * i, a)               # slot 1 = first library argument
    e.w32(T.CTX + 0xC, T.BUF)
    e.w8(T.SYS + 3, 0)
    ex = {0x83719E: lambda e: 0, 0x83714E: lambda e: status, 0x837200: lambda e: 1, 0x8371F2: lambda e: 1,
          0x8350C4: lambda e: 0, 0x835224: lambda e: 0, 0x82A76A: lambda e: 0, 0x838720: lambda e: 0,
          0x82C836: lambda e: 0, 0x840454: lambda e: 0, 0x83F404: lambda e: 0, 0x83526C: lambda e: 0,
          0x835362: lambda e: 0}                    # as test_v1_emu.hrproc, but the real library 0x83aca0 and reset
    Rr.call(0x83557C, 0, 0, extra=ex)


def auto_run(Rr, gen, status=2, limit=100):
    Rr.reset()
    T.auto_env(Rr)
    stores, resets = [], []
    Rr.extra[SPO2_STORE] = T.recorder(stores, "store")
    Rr.extra[RESET] = T.recorder(resets, "reset")
    Rr.call(SPO2_START)
    it = iter(gen)
    n = 0
    while SPO2_TIMER in Rr.timers and n < limit:
        n += 1
        if Rr.mask:
            block(Rr, [next(it) for _ in range(25)], status)
        Rr.call(SPO2_TICK)
    return [x[1] for x in stores if x[1]], n, len(resets)


def test_auto(rings):
    print("\nA  automatic SpO2 run end to end (real library and reset; one 25-sample block per tick)")
    cases = [("good R=1.4", lambda: ppg(25 * 120, 1.4), 2), ("off finger", lambda: ppg(25 * 120, 1.4), 3),
             ("worn, no pulse", lambda: ppg(25 * 120, 1.4, pulse=False), 2),
             ("R=2.5 past turn", lambda: ppg(25 * 120, 2.5), 2)]
    got = {}
    for name, g, st in cases:
        for l in ("1.0", "1.1"):
            Rr = rings[l]
            s, n, nres = auto_run(Rr, g(), st)
            closed = SPO2_TIMER not in Rr.timers and not (Rr.mask & 0x80)
            got[(name, l)] = (s, n, closed, len(Rr.rand_calls), Rr.faults[:1], nres)
            print(f"      {name:16s} {l:4s} stored={s} end tick={n} closed={closed} library resets={nres} "
                  f"rand={len(Rr.rand_calls)} faults={Rr.faults[:1]}")
    s10, s11 = got[("good R=1.4", "1.0")][0], got[("good R=1.4", "1.1")][0]
    ok(s10 == [], "A1 1.0, good signal: nothing stored (the day-1 result)")
    ok(len(s11) == 1 and abs(s11[0] - curve(1.4)) <= 2 and 70 <= s11[0] <= 100,
       f"A2 1.1, good signal: one value stored {s11} (curve {curve(1.4):.1f})")
    ok(all(got[(c, l)][0] == [] for c in ("off finger", "worn, no pulse", "R=2.5 past turn") for l in ("1.0", "1.1")),
       "A3 off the finger / worn with no pulse / R past the curve's turn: nothing stored on 1.0 and 1.1")
    ok(all(v[2] for v in got.values()), "A4 every run ends with user 0x80 closed and its timer stopped")
    ok(not any(v[3] or v[4] for v in got.values()), "A5 no rand, no faults")
    ok(all(v[5] >= 1 for v in got.values()), "A6 the library reset ran at every SpO2 start (count starts at 0)")


# ---------------------------------------------------------------------------------------------------------- H
def test_ticks(rings):
    print("\nH  automatic stress / HRV ticks: value arriving at tick k (library setter), stored or not")
    kinds = {"stress": (0x834B36, 0x834AB0, 0x834A30, 0x200, 51), "hrv": (0x834CCC, 0x834C3C, 0x834BBC, 0x100, 60)}
    bad = []
    for kind, (start, setter, store, user, dl10) in kinds.items():
        for l in ("1.0", "1.1"):
            Rr = rings[l]
            dl = dl10 if l == "1.0" else 100
            for worn in (1, 0):
                for v in (0, 40):
                    for k in (45, 51, 52, 60, 61, 75, 99, 100, 101):
                        Rr.reset()
                        T.auto_env(Rr)
                        log = []
                        Rr.extra[store] = T.recorder(log, "store")
                        Rr.call(start)
                        Rr.set_hr(worn=worn)

                        def pt(Rr, n, v=v, k=k):
                            if n == k:
                                Rr.call(setter, v)
                        n = T.run_timers(Rr, 150, pt)
                        vals = [x[1] & 0xFF for x in log]
                        want = [v] if (worn and v and k <= dl) else []
                        end = 4 if not worn else (max(k, 51) if want else dl)   # values are read from tick 51
                        if vals != want or n != end or Rr.mask & user or Rr.rand_calls or Rr.faults:
                            bad.append((kind, l, worn, v, k, vals, n, hex(Rr.mask)))
            print(f"      {kind:6s} {l}: deadline tick {dl}")
    ok(not bad, f"H1 stored iff worn, value != 0 and it arrives by the deadline (1.0: 51 / 60, 1.1: 100); stop at the "
       f"store (read from tick 51) or the deadline (not worn: tick 4); user closed; no rand: {bad[:6]}")


# ---------------------------------------------------------------------------------------------------------- T
def test_hrv_timing(rings):
    print("\nT  HRV library 0x8401ec: first HRV / stress output, seconds after a valid HR (HR +-1 bpm each second)")
    OUT, IN, CFG = 0x218300, 0x218340, 0x218380
    res = {}
    for l in ("1.0", "1.1"):
        Rr = rings[l]
        for base in (55, 65, 90, 110):
            Rr.reset()
            rng = random.Random(base)
            hr, first = base, {}
            for k in range(25 * 120):
                if k % 25 == 0:
                    hr = base + rng.choice((-1, 0, 0, 1))
                Rr.e.mem_write(OUT, bytes(20))
                Rr.e.mem_write(IN, struct.pack("<5i", 100, 200, 300,
                                               int(1000 + 500 * math.sin(k / 25 * 2 * math.pi * hr / 60)), 0))
                Rr.e.mem_write(CFG, struct.pack("<2i", hr, 100))
                Rr.call(0x8401EC, OUT, IN, CFG, 3, drain=False)
                o = struct.unpack("<5i", Rr.e.mem_read(OUT, 20))
                for i, nm in ((4, "hrv"), (3, "stress")):
                    if o[i] and nm not in first:
                        first[nm] = (round(k / 25, 1), o[i])
            res[(l, base)] = first
            print(f"      {l} HR ~{base}: {first}")
    ok(all(res[("1.0", b)] == res[("1.1", b)] for b in (55, 65, 90, 110)), "T1 library unchanged: same on 1.0 and 1.1")
    lock = 16
    late = [b for b in (55, 65, 90, 110) if res[("1.1", b)].get("hrv", (999,))[0] + lock > 60]
    ok(set(late) >= {55, 65}, f"T2 at rest (55, 65 bpm) the first value comes after tick 60 (with ~{lock} s HR lock): "
       f"1.0 never reads it; late at {late}")
    ok(all(res[("1.1", b)]["hrv"][0] + lock <= 100 for b in (55, 65, 90, 110)),
       "T3 every first value comes by tick 100 (the 1.1 deadline)")


def use_image(path, b_mem):
    """--image: run on a written 1.1 file (README-listed v11 build) instead of the in-memory build. The D checks above
    ran on the in-memory build; here the file must carry exactly the same bytes in this fix's ranges."""
    from v1emu_ring import checked_image
    b, lab = checked_image(path)
    ok(lab.startswith("v11"), f"D7 {os.path.basename(path)} is a README-listed 1.1 build ({lab})")
    same = all(b[lo - BASE:hi - BASE] == b_mem[lo - BASE:hi - BASE] for lo, hi in RANGES)
    ok(same and len(b) == len(b_mem), "D8 the file has this fix's bytes in every range")
    return b, lab


def main():
    v10, b11 = build()
    lab11 = "1.1-spo2"
    if "--image" in sys.argv:
        b11, lab11 = use_image(sys.argv[sys.argv.index("--image") + 1], b11)
    h1 = open(H1, "rb").read()
    ok(hashlib.sha256(h1).hexdigest() == SHA_H1, "D6 h1 image for comparison")
    rings = {"h1": Ring(h1, "h1"), "1.0": Ring(v10, "1.0"), "1.1": Ring(b11, lab11)}
    test_library(rings)
    test_auto(rings)
    test_ticks(rings)
    test_hrv_timing(rings)
    print("\nRESULT:", "PASS" if not FAILS else f"FAIL ({len(FAILS)})")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
