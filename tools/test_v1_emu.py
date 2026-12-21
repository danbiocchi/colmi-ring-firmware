"""test_v1_emu.py -- emulator tests of R09 firmware 1.0, doc 20 revision 2 (docs/20-r09-1.0-changes.md §2, §6.2).

    python -I test_v1_emu.py [--only A,B,...] [--json OUT] [--v11]

Runs every test on three images and compares each result with what the test expects of that image:
  h1     out/test-images/RT09CR2_3.00.03_260929-h1-security.bin   (4d8cf779..., the base; vendor bugs are expected)
  full   out/test-images/RT09CR2_3.00.03_260929-v1.0.bin          (12e265b2..., Tier 1 + T2-2 + T2-3; third fix round)
  tier1  out/test-images/RT09CR2_3.00.03_260929-v1.0-tier1.bin    (c674b7ab..., Tier 1 only; third fix round)
An image runs only if its sha256 is h1's or a listed 1.0 / 1.1 build (v1emu_ring.readme_builds, README rule 1).
A bug-showing test must FAIL on h1 and PASS on 1.0 (tier1 FAILs a Tier 2 item's test, by design). The suite result
is PASS only when every image gives the expected result for every test.

Firmware code runs only inside emu.py (rule 1), through the harness v1emu_ring.py: rand 0x8267cc is recorded on every
call of every test (the count is printed per test and image), hub messages run the firmware's own hr_module_start /
hr_module_stop, so the HR user mask 0x20c024 after a session is the firmware's own value. No ring, no Bluetooth, no
network. Each test names its doc 20 item.

Groups: A `69`/`6a` commands (T1-10, R2-10..R2-18, R2-20, R2-7..R2-9 live); B automatic ticks (T1-2, T1-6, T1-8,
R2-1..R2-6, T2-3) and the automatic-hour run; C T1-1 (stale HR) incl. the sleep-engine read sites; D T2-2 sleep
stages; E libraries (R2-3 SpO2 picks, R2-6, R2-19, BP/BS formulas); F T1-9 version text; G app cadence; H R2-2
second fix round (SpO2 value only after 14 smoother updates since the last library reset, with a stand-in library that
does the smoother arithmetic); W the update counter's RAM bytes 0x20df0d-0x20df0f watched over every test run before it.

Second fix round (fix-log-rev2b): hrproc() sets the R2-2 counter byte 0x20df0d to 14 ("the smoother has had 14 updates
since its last reset") before each block unless settled=False, because hrproc stubs the reset 0x83ab4c and feeds one
library output per block; h1 never touches 0x20df0d (group W), so the write changes nothing on h1. The count itself is
tested in group H with the real reset and a stand-in library.

Third fix round (fix-log-rev2b §7, recheck-rev2b S1/S2): H2c (a live 69 03 that settled, then one mid-run reset with
contact back: no value until 14 new updates), H2d (contact lost for good: the session still closes), B2f (the first
c5 frame of a temperature run started through the firmware's own hr_module_start carries 0, not the previous run's
read).
"""
import sys, os, json, time, struct, random, argparse, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from v1emu_ring import Ring, checked_image, frame_ok, caller, RAND, HR, S69, T69
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE        # only for the group W watch (inside emu.py's Uc)
from unicorn.arm_const import UC_ARM_REG_PC

IMGDIR = os.path.join(os.path.dirname(HERE), "out", "test-images")
IMAGES = [("h1", "RT09CR2_3.00.03_260929-h1-security.bin"), ("full", "RT09CR2_3.00.03_260929-v1.0.bin"),
          ("tier1", "RT09CR2_3.00.03_260929-v1.0-tier1.bin")]
LABELS = [l for l, _ in IMAGES]

RESULTS = []          # dicts: id, item, desc, got {label: bool}, expect {label: bool}, rand {label: n}, detail


def expect_bug(tier2=False):
    return {"h1": False, "full": True, "tier1": not tier2}


def expect_all():
    return {"h1": True, "full": True, "tier1": True}


def judge(tid, item, desc, got, expect, rand=None, detail=None):
    expect = {**expect, **{l: expect["full"] for l in got if l not in expect}}   # --v11: 1.1 is held to 1.0's result
    ok = all(bool(got[l][0] if isinstance(got[l], tuple) else got[l]) == expect[l] for l in got)
    g = {l: bool(got[l][0] if isinstance(got[l], tuple) else got[l]) for l in got}
    det = {l: (got[l][1] if isinstance(got[l], tuple) and len(got[l]) > 1 else "") for l in got}
    RESULTS.append({"id": tid, "item": item, "desc": desc, "got": g, "expect": expect, "rand": rand or {},
                    "detail": detail or det, "ok": ok})
    cells = "  ".join(f"{l}={'pass' if g[l] else 'FAIL'}{'' if g[l] == expect[l] else '(!)'}"
                      f"{'' if not rand or l not in rand else f' rand={rand[l]}'}" for l in g)
    print(f"[{'OK ' if ok else 'BAD'}] {tid} [{item}] {desc}\n      {cells}")
    if not ok:
        for l in g:
            if g[l] != expect[l]:
                print(f"      {l}: {str(det[l])[:900]}")
    return ok


def per_image(rings, fn):
    """fn(R) -> (bool, detail); returns got, rand counts."""
    got, rnd = {}, {}
    for l, R in rings.items():
        R.reset()
        res = fn(R)
        got[l] = res
        rnd[l] = R.total_rand if hasattr(R, "total_rand") else 0
    return got, rnd


# ===================================================================================================== helpers
STALE = {"last": 72, "spo2": 97, "stress": 51, "hrv": 41, "temp": 161, "bs": 91, "rr": 800}
V_SPO2, V_STRESS, V_HRV, V_TEMP, V_BS = 0x20C0B0, 0x20C0EC, 0x20C103, 0x20C108, 0x20C104


def prefill_stale(R):
    e = R.e
    R.set_hr(last=STALE["last"], bpm=STALE["last"], rr=STALE["rr"])
    e.w8(HR + 0xD, 1)
    e.w8(V_SPO2, STALE["spo2"])
    e.w8(V_STRESS, STALE["stress"])
    e.w8(V_HRV, STALE["hrv"])
    e.w8(V_TEMP, STALE["temp"])
    e.w8(V_BS, STALE["bs"])
    e.w32(0x208568, STALE["spo2"])        # SpO2 wrapper replay word ctx+0x18


def bound69(t, b2, b3=0):
    """Ticks within which a 69 session of type t must have stopped its timer (doc 20 §2.1, rev2-sites §4)."""
    if t in (0x0A, 0x0C):
        return 121
    if t in (0x0D, 0x0E):
        return 2 * max(10, ((b3 & 0x7F) << 8) | b2) + 1
    if t == 0x06:
        return 2 * 60 + 30
    return 61


class Session:
    """Run one 69 session tick by tick. sensor(R, tick) sets the sensor state before each tick."""

    def __init__(self, R, t, b2=1, b3=0, sensor=None, limit=None, on_tick=None):
        self.R, self.t = R, t
        self.start_frames = R.send(R.frame(0x69, t, b2, b3))
        self.started = R.running69()
        self.frames = []          # (tick, frame)
        self.end_tick = None
        n = 0
        lim = limit or bound69(t, b2, b3) + 40
        while R.running69() and n < lim:
            n += 1
            if sensor:
                sensor(R, n)
            if on_tick and on_tick(R, n) == "stop":
                break
            for f in R.tick69():
                self.frames.append((n, f))
        self.ticks = n
        self.still_running = R.running69()


def refusal(frames):
    return [f for f in frames if f[0] != 0x69]


# ===================================================================================================== group A
def sensor_nolock(R, n):
    R.set_hr(state=1, bpm=0, worn=True)


def sensor_lock_novalue(R, n):
    R.set_hr(state=2 if n >= 10 else 1, bpm=0, worn=True)


def a1_all_types(rings):
    """T1-10 rev 2, R2-10..R2-18, R2-20: every 69 type 00-ff x byte 2 {00,01,02,03,ff}, from idle, stale values left
    in RAM by earlier runs, with (a) no HR lock and (b) a lock but no value. Checks per session: no refusal frame, no
    rand call, no stale value in any frame, timer stopped within the type's bound, user mask back to 0, valid
    checksums, and status 03 at the end tick when the value is 0 (types with a value; 06/0d/0e are streams and 09 is
    a formula that is never 0)."""
    out = {}
    for scen_name, sensor in (("no lock", sensor_nolock), ("lock, no value", sensor_lock_novalue)):
        got, rnd, det = {}, {}, {}
        for l, R in rings.items():
            bad = {"refusal": [], "rand": [], "stale": [], "bound": [], "mask": [], "cksum": [], "no03": [],
                   "fault": []}
            nrand = 0
            for t in range(256):
                for b2 in (0x00, 0x01, 0x02, 0x03, 0xFF):
                    R.reset()
                    prefill_stale(R)
                    s = Session(R, t, b2, 0, sensor=sensor)
                    frames = s.start_frames + [f for _, f in s.frames]
                    key = (hex(t), hex(b2))
                    if refusal(frames):
                        bad["refusal"].append(key)
                    if R.rand_calls:
                        bad["rand"].append((key, sorted({hex(a) for a in R.rand_calls})))
                        nrand += len(R.rand_calls)
                    if R.faults:
                        bad["fault"].append((key, R.faults[:1]))
                    if s.still_running or (s.started and s.ticks > bound69(t, b2)):
                        bad["bound"].append((key, s.ticks))
                    if R.mask != 0:
                        bad["mask"].append((key, hex(R.mask)))
                    if not all(frame_ok(f) for f in frames):
                        bad["cksum"].append(key)
                    for tick, f in s.frames:
                        vals = [f[3]] if t not in (0x0C,) else [f[3], f[4], f[5], f[8]]
                        st = {STALE["last"], STALE["spo2"], STALE["stress"], STALE["hrv"], STALE["temp"]}
                        if t == 0x09:
                            st = set()                       # blood sugar: formula from profile + last SpO2
                        if t in (0x0D, 0x0E):
                            continue
                        if any(v in st for v in vals if v) or struct.unpack_from("<H", f, 6)[0] == STALE["rr"]:
                            bad["stale"].append((key, tick, f.hex()))
                            break
                    if s.started and t not in (0x06, 0x0D, 0x0E, 0x09):
                        endt = 121 if t in (0x0A, 0x0C) else 60
                        fin = [f for tk, f in s.frames if tk == endt]
                        if not (fin and fin[0][2] == 3 and fin[0][3] == 0):
                            bad["no03"].append((key, [(tk, f.hex()) for tk, f in s.frames[-2:]]))
            ok = not any(bad.values())
            got[l] = (ok, {k: (len(v), v[:4]) for k, v in bad.items() if v})
            rnd[l] = nrand
        judge(f"A1 {scen_name}", "T1-10, R2-10..R2-18, R2-20",
              f"every 69 type 00-ff x byte 2 {{00,01,02,03,ff}} from idle ({scen_name}): no refusal, no rand, no "
              "stale value, ends within bound, mask back to 0, checksums, status 03 when no value",
              got, expect_bug(), rnd)


def a2_duration(rings):
    """R2-20: 0d/0e with byte 3 in {00,7f,80,ff} x byte 2 in {00,05,ff}: ends when tick = 2*max(10, dur),
    dur = (b3 & 0x7f)*256 + b2. Fast-forward: the 0d/0e tick only tests the end, wear and charging (0x82a1d2-0x82a1fa,
    0x82a0da-0x82a0f2), so after 30 real ticks the tick counter is moved to 20 ticks before the end (h1 with
    b3 >= 0x80: to 65,530, to show the u16 tick wraps and the session never ends)."""
    got, rnd = {}, {}
    for l, R in rings.items():
        bad, n = [], 0
        for t in (0x0D, 0x0E):
            for b3 in (0x00, 0x7F, 0x80, 0xFF):
                for b2 in (0x00, 0x05, 0xFF):
                    R.reset()
                    R.send(R.frame(0x69, t, b2, b3))
                    dur = ((b3 & 0x7F) << 8) | b2
                    want = 2 * max(10, dur)
                    stopped_at = None
                    for k in range(1, 31):
                        R.tick69()
                        if not R.running69():
                            stopped_at = R.e.u16(S69 + 0xC)
                            break
                    if stopped_at is None:
                        jump = want - 20 if want - 20 > 30 else None
                        if R.e.u16(S69 + 0xA) * 2 >= 65536:
                            jump = 65530
                        if jump:
                            R.e.w16(S69 + 0xC, jump)
                        for k in range(80):
                            R.tick69()
                            if not R.running69():
                                stopped_at = R.e.u16(S69 + 0xC)
                                break
                    n += len(R.rand_calls)
                    if stopped_at != want or R.mask != 0:
                        bad.append((hex(t), hex(b3), hex(b2), "end", stopped_at, "want", want, "mask", hex(R.mask)))
        got[l] = (not bad, bad[:6])
        rnd[l] = n
    judge("A2", "R2-20", "69 0d/0e byte 3 {00,7f,80,ff} x byte 2 {00,05,ff}: ends at tick 2*max(10, (b3&0x7f)*256+b2), "
          "users closed (h1: byte 3 >= 0x80 never ends)", got, expect_bug(), rnd)


def start_running(R, rt):
    """Bring the ring into 'type rt running at tick 5' (rt = 0: idle)."""
    if rt == 0:
        return
    R.send(R.frame(0x69, rt, 1, 0))
    for _ in range(5):
        R.set_hr(state=1, worn=True)
        R.tick69()


def a3_stub_grid(rings):
    """T1-10 (b)(c)(d)(e): types {00..10, 7f, ff} x byte 2 {00,01,02,03,04,ff} x running type {0,01,03,06,0c,0e}:
    cmd_69_measure_start 0x82b2a8 is entered exactly when expected (not for a keep-alive 69 t 03 with t not in
    {06,0d,0e}); a keep-alive changes no RAM (outside the stack) and sends nothing; 0x20c0b0 = 0 after a passing 69 03;
    no 0x1300 bit after a 69 that arrives while 0c runs; S+5 = 0 after every 69 06."""
    types = list(range(0x11)) + [0x7F, 0xFF]
    checks = {"start": [], "keepalive_ram": [], "keepalive_frames": [], "spo2_clear": [], "c_close": [], "s5": []}
    res = {}
    OPENS = {0x03: 0x20, 0x08: 0x200, 0x09: 0x400, 0x0A: 0x100, 0x0B: 0x1000, 0x0C: 0x1301, 0x0E: 0x20}
    for l, R in rings.items():
        bad = {k: [] for k in checks}
        n = 0
        # RAM the stage-1 dispatcher writes for every frame before its opcode switch (0x82e126 sets 0x20a670): an
        # unknown opcode's writes; a keep-alive may write only these
        R.reset()
        R.e.mem_write(0x218200, R.frame(0x99, 1))
        common = set(R.call(0x82B8A4, 0x218200).ram_writes)
        for rt in (0, 0x01, 0x03, 0x06, 0x0C, 0x0E):
            for t in types:
                for b2 in (0x00, 0x01, 0x02, 0x03, 0x04, 0xFF):
                    R.reset()
                    start_running(R, rt)
                    R.e.w8(0x20C0B0, 97)
                    R.e.w8(S69 + 5, 33)
                    entered = []
                    R.extra = {0x82B2A8: lambda e, en=entered: (en.append(1), "run")[1]}
                    keep = b2 == 3 and t not in (0x06, 0x0D, 0x0E)
                    before = R.e.mem_read(0x200000, 0x10000)
                    nf = len(R.frames)
                    R.e.mem_write(0x218200, R.frame(0x69, t, b2, 0))
                    r1 = R.call(0x82B8A4, 0x218200, max_steps=500_000)
                    after = R.e.mem_read(0x200000, 0x10000)
                    n += len(R.rand_calls)
                    key = (hex(rt), hex(t), hex(b2))
                    want_entered = not keep
                    if bool(entered) != want_entered:
                        bad["start"].append(key)
                    if keep and l != "h1":
                        diff = [0x200000 + i for i in range(0x10000) if before[i] != after[i]
                                and not (0x201000 <= 0x200000 + i < 0x203800) and 0x200000 + i not in common]
                        if diff:
                            bad["keepalive_ram"].append((key, [hex(a) for a in diff[:4]]))
                        if len(R.frames) != nf:
                            bad["keepalive_frames"].append(key)
                    if t == 0x03 and not keep and R.e.u8(0x20C0B0) != 0:
                        bad["spo2_clear"].append(key)
                    if rt == 0x0C and not keep and R.mask & 0x1300 & ~OPENS.get(t, 0):
                        bad["c_close"].append((key, hex(R.mask)))
                    if t == 0x06 and R.e.u8(S69 + 5) != 0:
                        bad["s5"].append((key, R.e.u8(S69 + 5)))
                    R.extra = {}
        res[l] = (bad, n)
    for k, desc, item in (("start", "keep-alive 69 t 03 (t not 06/0d/0e) does not enter the start; every other frame "
                                    "does (h1: every frame restarts the session)", "T1-10b"),
                          ("keepalive_ram", "a keep-alive changes no RAM outside the stack except what the dispatcher writes for "
                           "every frame (0x20a670, also written for an unknown opcode)", "T1-10b"),
                          ("keepalive_frames", "a keep-alive sends nothing", "T1-10b"),
                          ("spo2_clear", "0x20c0b0 = 0 after a passing 69 03 (old 97 cleared)", "T1-10c"),
                          ("c_close", "no 0x1300 user bit after a 69 that arrives while 0c runs", "T1-10d"),
                          ("s5", "S+5 (type-06 frame budget) = 0 after every 69 06", "T1-10e/R2-18")):
        got = {l: (not res[l][0][k], res[l][0][k][:5]) for l in rings}
        exp = expect_bug() if k in ("start", "spo2_clear", "c_close", "s5") else expect_all()
        judge(f"A3 {k}", item, f"stub grid 19 types x 6 byte-2 x 6 running types: {desc}", got, exp,
              {l: res[l][1] for l in rings})


def run_to_end(R, sensor=sensor_nolock, limit=400):
    n = 0
    while R.running69() and n < limit:
        n += 1
        sensor(R, n)
        R.tick69()
    return n


def a4_values(rings):
    """R2-10..R2-15 (and T1-6c for 0b): types {01,02,03,05,08,09,0a,0b,0c,07,20} x HR state {0,2} x value
    {0,1,29,30,50,51,65,66,149,150,255}, every tick to the end: no rand; status 03 only at tick 60 (0a/0c: 121) and
    only when the value is 0; with no lock a frame at each tick 51-60 (not 0a/0c); the value in the frames is the
    value (HR types: 40-220 kept, else 0 -> 03; 09 is the blood-sugar formula); session closed by 61 (0a/0c: 121);
    mask back to 0; checksums valid."""
    VALS = (0, 1, 29, 30, 50, 51, 65, 66, 149, 150, 255)
    TYPES = (0x01, 0x02, 0x03, 0x05, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x07, 0x20)
    got, rnd = {}, {}
    for l, R in rings.items():
        bad, n = [], 0
        for t in TYPES:
            for state in (0, 2):
                for v in VALS:
                    R.reset()
                    R.send(R.frame(0x69, t, 1, 0))

                    def sensor(R, k, t=t, v=v, state=state):
                        R.set_hr(state=2 if state == 2 else 1, bpm=v if state == 2 else 0, worn=True)
                        e = R.e
                        if t in (0x03,):
                            e.w8(V_SPO2, v if state == 2 else 0)
                        if t in (0x08, 0x0C):
                            e.w8(V_STRESS, v)
                        if t in (0x0A, 0x0C):
                            e.w8(V_HRV, v)
                        if t in (0x0B, 0x0C):
                            e.w8(V_TEMP, v)
                    frames = []
                    k = 0
                    while R.running69() and k < 200:
                        k += 1
                        sensor(R, k)
                        for f in R.tick69():
                            frames.append((k, f))
                    n += len(R.rand_calls)
                    key = (hex(t), state, v)
                    hr_type = t in (0x01, 0x02, 0x05, 0x07, 0x20)
                    if t == 0x03:
                        val = v if state == 2 else 0
                    elif hr_type:
                        val = v if (state == 2 and 40 <= v <= 220) else 0
                    elif t == 0x0C:
                        val = v if (state == 2 and 40 <= v <= 220) else 0
                    else:
                        val = v
                    endt = 121 if t in (0x0A, 0x0C) else 60
                    errs = []
                    if R.rand_calls:
                        errs.append(("rand", sorted({hex(a) for a in R.rand_calls})))
                    if R.running69() or k > (121 if t in (0x0A, 0x0C) else 61):
                        errs.append(("bound", k))
                    if R.mask:
                        errs.append(("mask", hex(R.mask)))
                    if not all(frame_ok(f) for _, f in frames):
                        errs.append("cksum")
                    st03 = [tk for tk, f in frames if f[2] == 3]
                    if t == 0x0C:
                        zero = (state != 2) or not (40 <= v <= 220) or v == 0
                        # 0c: HR 0 -> progress only (no status 03 at 60); late phase: 03 at 121 if HRV or stress 0
                        exp03 = [121] if v == 0 else []
                        late = [f for tk, f in frames if tk >= 61]
                        if v != 0 and not late:
                            errs.append(("0c no late frame", [(tk, f.hex()) for tk, f in frames[-2:]]))
                        for f in late:
                            if f[4] != v or f[5] != v:
                                errs.append(("0c fields", f.hex()))
                                break
                    elif t == 0x09:
                        exp03 = []
                    elif t == 0x0A:
                        exp03 = [121] if v == 0 else []
                    else:
                        exp03 = [60] if val == 0 else []
                    if st03 != exp03:
                        errs.append(("status03 at", st03, "want", exp03))
                    if t not in (0x0A, 0x0C):
                        got5160 = sorted({tk for tk, f in frames if 51 <= tk <= 60})
                        if got5160 != list(range(51, 61)):
                            errs.append(("frames 51-60", got5160))
                        if t != 0x09:
                            vv = {f[3] for tk, f in frames if 51 <= tk <= 60}
                            if vv != {val}:
                                errs.append(("value", sorted(vv), "want", val))
                    elif t == 0x0A:
                        late = [f for tk, f in frames if tk >= 51 and f[3]]
                        if v and not (late and late[0][3] == v):
                            errs.append(("0a value", [f.hex() for f in late[:2]]))
                    if errs:
                        bad.append((key, errs[:3]))
        got[l] = (not bad, (len(bad), bad[:8]))
        rnd[l] = n
    judge("A4", "R2-10..R2-15, T1-6c", "69 value grid: 11 types x state {0,2} x 11 values, every tick to the end: "
          "no rand, status 03 only at the end tick and only for value 0, frames 51-60 also without a lock, values as "
          "measured, closed within bound, mask 0", got, expect_bug(), rnd)


# ----------------------------------------------------------------------------------------------- A5: 6a, leaks
def frames_of(R, fn):
    n0 = len(R.frames)
    fn()
    return R.frames[n0:]


def a5_leaks(rings):
    """R2-16/R2-17 (critique M4, M5) and the re-type window: user mask after each case; 6a reply value bytes."""
    cases = {}

    def case(name, item, fn, exp=None):
        got, rnd = {}, {}
        for l, R in rings.items():
            R.reset()
            res = fn(R)
            got[l] = res
            rnd[l] = len(R.rand_calls)
        judge(name, item, fn.__doc__.strip(), got, exp or expect_bug(), rnd)

    def c1(R):
        """69 0e, not worn from tick 8: user mask 0 after the not-worn end (h1 leaves 0x20 on)"""
        R.send(R.frame(0x69, 0x0E, 30, 0))
        run_to_end(R, lambda R, n: R.set_hr(worn=n < 8))
        return (R.mask == 0 and not R.running69(), hex(R.mask))
    case("A5 0e not worn", "R2-16", c1)

    def c2(R):
        """69 0e running, then 69 01 run to its end: mask 0 (h1 leaves 0x20 on)"""
        R.send(R.frame(0x69, 0x0E, 30, 0))
        run_to_end(R, limit=10)
        R.send(R.frame(0x69, 0x01, 1, 0))
        run_to_end(R)
        return (R.mask == 0 and not R.running69(), hex(R.mask))
    case("A5 0e then 69 01", "R2-16", c2)

    def c3(R):
        """69 0e running, then 6a 0e: mask 0, timer stopped (h1 leaves 0x20 on)"""
        R.send(R.frame(0x69, 0x0E, 30, 0))
        run_to_end(R, limit=10)
        R.send(R.frame(0x6A, 0x0E))
        return (R.mask == 0 and not R.running69(), hex(R.mask))
    case("A5 0e then 6a 0e", "R2-17", c3)

    def c4(R):
        """69 01 session, 6a 01 at tick {10, 55, 60, 61, 70}: timer stopped, mask 0, reply value 0"""
        bad = []
        for at in (10, 55, 60, 61, 70):
            R.reset()
            R.set_hr(last=88)
            R.send(R.frame(0x69, 0x01, 1, 0))
            for k in range(at):
                R.set_hr(state=2, bpm=75, worn=True)
                R.tick69()
            fr = R.send(R.frame(0x6A, 0x01))
            if R.running69() or R.mask or any(f[2:15] != bytes(13) for f in fr):
                bad.append((at, hex(R.mask), R.running69(), [f.hex() for f in fr]))
        return (not bad, bad)
    case("A5 6a 01 ticks", "R2-17 (M5)", c4)

    def c5(R):
        """re-type window: 6a 06 / 6a 0a / 6a 0c between tick 60 and 61 of a running 69 01: the session stops, mask
        0, no timer, nothing sent afterwards (h1: re-types at 0x82b188 without a timer stop and runs on)"""
        bad = []
        for x in (0x06, 0x0A, 0x0C):
            R.reset()
            R.send(R.frame(0x69, 0x01, 1, 0))
            for k in range(60):
                R.set_hr(state=2, bpm=75, worn=True)
                R.tick69()
            R.send(R.frame(0x6A, x))
            n = 0
            after = []
            while R.running69() and n < 400:
                n += 1
                R.set_hr(state=2, bpm=75, worn=True)
                after += R.tick69()
            if n or R.mask or after or R.rand_calls:
                bad.append((hex(x), "ticks after", n, "mask", hex(R.mask), "frames", len(after),
                            "rand", len(R.rand_calls)))
        return (not bad, bad)
    case("A5 re-type window", "R2-17", c5)

    def c6(R):
        """0e running + 6a X for X in {08,09,0a,0b,0c} at tick 10 and at tick 60, and 0d + 6a 08: mask 0 (0x20
        closed, critique M4)"""
        bad = []
        for run, xs in ((0x0E, (0x08, 0x09, 0x0A, 0x0B, 0x0C)), (0x0D, (0x08,))):
            for x in xs:
                for at in (10, 60):
                    R.reset()
                    R.send(R.frame(0x69, run, 200, 0))
                    for k in range(at):
                        R.set_hr(worn=True)
                        R.tick69()
                    R.send(R.frame(0x6A, x))
                    run_to_end(R)
                    if R.mask or R.running69():
                        bad.append((hex(run), hex(x), at, hex(R.mask)))
        return (not bad, bad)
    case("A5 0d/0e + 6a X", "R2-17 (M4)", c6)

    def c7(R):
        """6a t for every t at ticks {0, 49, 50, 70} after a session of another type that left values (HR 88,
        SpO2 97, stress 51, HRV 41, temp 161): reply byte 2 and bytes 3-10 are 0 (critique M5), mask 0"""
        bad = []
        for prev in (0x01, 0x03, 0x08, 0x0A, 0x0B, 0x0C):
            for t in list(range(0x10)) + [0x7F, 0xFF]:
                for at in (0, 49, 50, 70):
                    R.reset()
                    R.send(R.frame(0x69, prev, 1, 0))
                    k = 0
                    while R.running69() and k < 200:
                        k += 1
                        R.set_hr(state=2, bpm=88, worn=True)
                        for a, v in ((V_SPO2, 97), (V_STRESS, 51), (V_HRV, 41), (V_TEMP, 161)):
                            R.e.w8(a, v)
                        R.tick69()
                    if at:
                        R.send(R.frame(0x69, (t if t not in (0x06, 0x0D, 0x0E) else 0x01), 1, 0))
                        for k in range(at):
                            R.set_hr(state=1, worn=True)
                            R.tick69()
                    fr = R.send(R.frame(0x6A, t))
                    run_to_end(R)
                    for f in fr:
                        if f[0] == 0x6A and f[2:11] != bytes(9):
                            bad.append((hex(prev), hex(t), at, f.hex()))
                    if R.mask:
                        bad.append((hex(prev), hex(t), at, "mask", hex(R.mask)))
        return (not bad, (len(bad), bad[:6]))
    case("A5 6a reply values", "R2-17 (M5)", c7)

    def c8(R):
        """6a stop path for every type 00-ff (69 t 01 started, 6a t at tick 10, 55 and 60): timer stopped, mask 0,
        no rand, reply (if any) value 0, nothing sent afterwards"""
        bad = []
        for t in range(256):
            for at in (10, 55, 60):
                R.reset()
                R.send(R.frame(0x69, t, 1, 0))
                for k in range(at):
                    if not R.running69():
                        break
                    R.set_hr(state=2, bpm=75, worn=True)
                    R.tick69()
                fr = R.send(R.frame(0x6A, t))
                after = []
                k = 0
                while R.running69() and k < 50:
                    k += 1
                    after += R.tick69()
                if R.running69() or R.mask or after or any(f[0] == 0x6A and f[2:11] != bytes(9) for f in fr):
                    bad.append((hex(t), at, hex(R.mask), R.running69(), len(after), [f.hex() for f in fr]))
        return (not bad, (len(bad), bad[:6]))
    case("A5 6a every type", "R2-17", c8)


def a6_type06(rings):
    """R2-18: type 06 sub {1,2,3,4,0,5} x worn pattern x state {0,2} x bpm {0,72}: no rand, values bpm or 0, at most 60
    counted frames then 69 06 02, user 1 closed, timer stopped, mask back to its start value."""
    pats = {"always": lambda n: True, "never": lambda n: False, "off@10": lambda n: n < 10,
            "off@25-then-on": lambda n: not (25 <= n < 40), "toggle3": lambda n: (n // 3) % 2 == 0}
    got, rnd = {}, {}
    for l, R in rings.items():
        bad, nr = [], 0
        for sub in (1, 2, 3, 4, 0, 5):
            for pn, pat in pats.items():
                for state in (0, 2):
                    for bpm in (0, 72):
                        R.reset()
                        R.set_hr(last=99)
                        R.send(R.frame(0x69, 0x06, sub, 0))
                        frames = []
                        k = 0
                        while R.running69() and k < 2000:
                            k += 1
                            R.set_hr(state=state if state == 2 else 1, bpm=bpm, worn=pat(k))
                            for f in R.tick69():
                                frames.append((k, f))
                        nr += len(R.rand_calls)
                        vals = {f[3] for _, f in frames}
                        counted = [f for _, f in frames if f[2] in (0,)]
                        errs = []
                        if R.rand_calls:
                            errs.append("rand")
                        if R.running69():
                            errs.append(("runs", k))
                        if not vals <= {0, bpm}:
                            errs.append(("values", sorted(vals)))
                        if len(counted) > 60:
                            errs.append(("counted", len(counted)))
                        if R.mask:
                            errs.append(("mask", hex(R.mask)))
                        if errs:
                            bad.append(((sub, pn, state, bpm), errs))
        got[l] = (not bad, (len(bad), bad[:6]))
        rnd[l] = nr
    judge("A6 grid", "R2-18", "type 06: 6 subs x 5 worn patterns x state x bpm: no rand, values bpm or 0, <= 60 "
          "counted frames, ends, mask back", got, expect_bug(), rnd)

    def m6(R):
        R.send(R.frame(0x69, 0x00, 1, 0))
        for k in range(10):
            R.set_hr(state=1, worn=True)
            R.tick69()
        R.send(R.frame(0x69, 0x06, 0x00, 0))
        k = 0
        while R.running69() and k < 500:
            k += 1
            R.set_hr(state=1, worn=True)
            R.tick69()
        return (not R.running69(), f"timer running after {k} ticks: {R.running69()}, mask {hex(R.mask)}")
    got, rnd = per_image(rings, m6)
    judge("A6 69 00 + 69 06 00", "R2-18 (M6)", "69 00, then 69 06 00 at tick 10: timer stopped (h1: still running at "
          "tick 500)", got, expect_bug(), {l: len(R.rand_calls) for l, R in rings.items()})

    def m6b(R):
        R.send(R.frame(0x69, 0x00, 1, 0))
        for k in range(10):
            R.tick69()
        R.send(R.frame(0x69, 0x03, 1, 0))
        run_to_end(R)
        return (R.mask == 0x01 and not R.running69(), hex(R.mask))
    got, _ = per_image(rings, m6b)
    judge("A6 69 00 + 69 03", "R2-18 (named residual §8.6)", "69 00, then 69 03 to its end: the only user left open "
          "is user 1 (the named 69 00 residual, same on every image)", got, expect_all(),
          {l: len(R.rand_calls) for l, R in rings.items()})


def a7_audit(rings):
    """§6.2 user-mask audit: for every 69 type 00-0f and 10/7f/ff, every end path (value, no value, not worn at 20,
    charging at 20, new 69 01 at 20, 6a t at 20), the HR user mask after the session (and the follow-up) equals the
    mask before it (0)."""
    paths = ("value", "novalue", "notworn", "charging", "new69", "6a")
    got, rnd = {}, {}
    for l, R in rings.items():
        bad, nr = [], 0
        for t in list(range(0x10)) + [0x10, 0x7F, 0xFF]:
            for p in paths:
                R.reset()
                R.send(R.frame(0x69, t, 30, 0))

                def sensor(R, k, p=p):
                    worn = not (p == "notworn" and k >= 20)
                    R.set_hr(state=2 if p == "value" else 1, bpm=75 if p == "value" else 0, worn=worn)
                    if p == "value":
                        for a in (V_SPO2, V_STRESS, V_HRV, V_TEMP):
                            R.e.w8(a, 77)
                    if p == "charging" and k == 20:
                        R.charging(True)
                k = 0
                while R.running69() and k < 200:
                    k += 1
                    sensor(R, k)
                    if k == 20 and p == "new69":
                        R.send(R.frame(0x69, 0x01, 1, 0))
                    if k == 20 and p == "6a":
                        R.send(R.frame(0x6A, t))
                        continue
                    R.tick69()
                R.charging(False)
                nr += len(R.rand_calls)
                if R.mask or R.running69():
                    bad.append((hex(t), p, hex(R.mask), R.running69()))
        got[l] = (not bad, (len(bad), bad[:10]))
        rnd[l] = nr
    judge("A7", "§6.2 audit (R2-16, R2-17, T1-10d)", "user-mask audit: 19 types x 6 end paths, mask after = mask "
          "before (0)", got, expect_bug(), rnd)


def a8_formulas_live(rings):
    """R2-7..R2-9 live: 69 02 and 69 05 with HR {0, 60, 100, 180} and 69 09, each run twice with different rand
    states: identical frames (no noise); 69 0c with no lock to tick 125 leaves the BP helper state as it was."""
    def run(R, t, hr, seed):
        R.reset(seed)
        R.send(R.frame(0x69, t, 1, 0))
        fr = []
        k = 0
        while R.running69() and k < 200:
            k += 1
            R.set_hr(state=2 if hr else 1, bpm=hr, worn=True)
            fr += R.tick69()
        return [f.hex() for f in fr]
    got, rnd = {}, {}
    for l, R in rings.items():
        bad, nr = [], 0
        for t, hrs in ((0x02, (0, 60, 100, 180)), (0x05, (0, 60, 100, 180)), (0x09, (0, 70))):
            for hr in hrs:
                a = run(R, t, hr, 1)
                n1 = len(R.rand_calls)
                b = run(R, t, hr, 2)
                nr += n1 + len(R.rand_calls)
                if a != b:
                    bad.append((hex(t), hr, "differs"))
        got[l] = (not bad, bad)
        rnd[l] = nr
    judge("A8 formulas", "R2-7..R2-9", "69 02/05 (BP) and 69 09 (blood sugar) run twice with different rand seeds: "
          "identical frames", got, expect_bug(), rnd)

    def bpstate(R):
        R.e.w8(0x208548, 0)
        R.call(0x834982, 70, 0x218300, 0x218301)          # a first BP with HR 70 sets the helper state
        snap = R.e.mem_read(0x20C0E0, 0xC) + R.e.mem_read(0x208548, 4)     # base, average, previous HR, marker
        # (0x20c0dc/dd is the last output pair, not helper state: 1.0 sets it to (0,0) = no value)
        R.send(R.frame(0x69, 0x0C, 1, 0))
        k = 0
        while R.running69() and k < 200:
            k += 1
            R.set_hr(state=1, bpm=0, last=0, worn=True)
            R.tick69()
        now = R.e.mem_read(0x20C0E0, 0xC) + R.e.mem_read(0x208548, 4)
        return (now == snap and k <= 125, f"ticks {k} state {snap.hex()} -> {now.hex()}")
    got, _ = per_image(rings, bpstate)
    judge("A8 0c no lock BP state", "R2-8 (S3)", "69 0c with no lock to its end leaves the BP helper state as it was "
          "(HR 0 does not update it)", got, expect_bug(), {l: len(R.rand_calls) for l, R in rings.items()})


# ===================================================================================================== group B
CTX, BUF = 0x208550, 0x218400              # hr_process context; scratch sensor-block buffer (outside image RAM use)
SYS = 0x208C48                             # +0 system state (3 = running), +2 clock valid, +3 raw-stream flag
SLEEPB = 0x20BD48                          # byte read by 0x831a16 (1 = LOCKOUT, 2 = asleep)
HRT = 0x20C0CC                             # hr_auto_tick timer handle; store flag 0x20c0c8, retry 0x20c0c9
TIMER_CB = {0x20C0CC: 0x8345F8, 0x20C0B4: 0x834378, 0x20C0F0: 0x834ACA, 0x20C0F8: 0x834C54, 0x20C10C: 0x834EC8}
GATE_STUBS = {0x827722: 1, 0x827766: 1, 0x827772: 1, 0x82787C: 1, 0x82789A: 1, 0x828696: 1, 0x827A8E: 1000}


def auto_env(R, sleep=0):
    """Gates of the automatic starters open: clock valid, system running, not LOCKOUT, not charging, enabled."""
    R.e.w8(SYS, 3)
    R.e.w8(SYS + 2, 1)
    R.e.w8(SYS + 3, 0)
    R.e.w8(SLEEPB, sleep)
    R.charging(False)
    for a, v in GATE_STUBS.items():
        R.extra[a] = (lambda v: lambda e: v)(v)


def recorder(log, name):
    """Stub that logs (name, r0, r1) and lets the firmware function run."""
    def f(e):
        log.append((name, e.r(0), e.r(1)))
        return "run"
    return f


CNT, N_SETTLE = 0x20DF0D, 14             # R2-2 second fix round: update counter (byte after the flag 0x20df0c)


def hrproc(R, mode=None, status=2, hr=0, hrv=None, stress=None, temp=None, lib=None, libmodes=None, settled=True):
    """One sensor block through hr_process 0x83557c. Stand-ins: block status (0x83714e; 2 = worn and valid),
    hr_run_algorithms 0x83526c (returns hr, writes the HRV word ctx+0x1c and stress ctx+0x20), the temperature read
    0x835362 (ctx+0x34), the SpO2 library 0x83aca0 (lib; called by the firmware's own wrapper 0x835b9a with one
    sample). mode None = the mode hr_module_start chose (ctx+9). settled: counter 0x20df0d = 14 first (see the module
    docstring; unused by h1)."""
    e = R.e
    if settled:
        e.w8(CNT, N_SETTLE)
    e.mem_write(BUF, bytes(0x300))
    e.w8(BUF + 0x9C + 0xA, 1)                  # one SpO2 sample for the wrapper loop
    e.w32(CTX + 0xC, BUF)
    if mode is not None:
        e.w8(CTX + 9, mode)
    e.w8(SYS + 3, 0)

    def alg(e):
        if hrv is not None:
            e.w32(CTX + 0x1C, hrv & 0xFFFFFFFF)
        if stress is not None:
            e.w32(CTX + 0x20, stress & 0xFFFFFFFF)
        return hr

    def tmp(e):
        e.w32(CTX + 0x34, (temp or 0) & 0xFFFFFFFF)
        return 0

    def libf(e):
        if libmodes is not None:
            libmodes.append(e.r(2))
        return (lib if lib is not None else -1) & 0xFFFFFFFF
    ex = {0x83719E: lambda e: 0, 0x83714E: lambda e: status, 0x837200: lambda e: 1, 0x8371F2: lambda e: 1,
          0x8350C4: lambda e: 0, 0x835224: lambda e: 0, 0x82A76A: lambda e: 0, 0x838720: lambda e: 0,
          0x82C836: lambda e: 0, 0x840454: lambda e: 0, 0x83F404: lambda e: 0, 0x83AB4C: lambda e: 0,
          0x83526C: alg, 0x835362: tmp, 0x83ACA0: libf}
    return R.call(0x83557C, 0, 0, extra=ex)


def run_timers(R, limit=400, per_tick=None):
    """Call every running automatic timer's callback once per emulated second until none runs (or limit)."""
    n = 0
    while n < limit:
        live = [h for h in TIMER_CB if h in R.timers]
        if not live:
            break
        n += 1
        if per_tick:
            per_tick(R, n)
        for h in live:
            if h in R.timers:
                R.call(TIMER_CB[h])
    return n


B1_VALUES = (0, 1, 39, 40, 41, 69, 70, 120, 121, 200, 220, 221, 255)


def hr_run(R, store, sleep, retry, steps, sport, worn, state, v, arrive, log):
    """One automatic HR run (store 1: hr_auto_start 0x834694; store 0: the sleep engine's 0x834790)."""
    R.reset()
    auto_env(R, sleep)
    R.e.w8(0x20BC64, sport)
    R.e.w8(0x20C0C8, 0)
    tick = [0]
    reads = []

    def st(e):
        return state if tick[0] >= arrive else 1

    def bpm(e):
        reads.append(tick[0])
        return v
    R.extra.update({0x8359A0: st, 0x8359A6: bpm, 0x831788: lambda e: steps, 0x834558: recorder(log, "hist")})
    R.call(0x834694 if store else 0x834790)
    started = HRT in R.timers
    R.e.w8(0x20C0C9, retry)
    R.set_hr(worn=worn)
    n = 0
    while HRT in R.timers and n < 200:
        n += 1
        tick[0] = n
        R.call(0x8345F8)
    return started, n, reads


def b1_hr_auto_tick(rings):
    """T1-2: hr_auto_tick grid: lock arrival tick 1-60 (state 2) x state {0,1,2,3} x value {0..255 picks} x sleep byte
    {0,2} x retry {0,1} x steps {29,30} x sport {0,2} x worn {0,1} x store flag {0,1}: hr_hist_write only with the
    measured value and only when the store flag is 1, no rand, the timer stops and user 0x10 closes in every path."""
    got, rnd = {}, {}
    for l, R in rings.items():
        bad, nr, runs = [], 0, 0
        for store in (1, 0):
            for sleep in (0, 2):
                for retry in (0, 1):
                    for steps in (29, 30):
                        for sport in (0, 2):
                            for worn in (1, 0):
                                for state in (0, 1, 2, 3):
                                    for v in B1_VALUES:
                                        for arrive in (range(1, 61) if state == 2 and worn else (1,)):
                                            log = []
                                            started, n, reads = hr_run(R, store, sleep, retry, steps, sport, worn,
                                                                       state, v, arrive, log)
                                            runs += 1
                                            nr += len(R.rand_calls)
                                            hist = [x[2] & 0xFF for x in log]
                                            why = []
                                            if not started:
                                                why.append("did not start")
                                            if R.rand_calls:
                                                why.append(f"rand x{len(R.rand_calls)}")
                                            if any(h != v for h in hist):
                                                why.append(f"stored {hist} (measured {v})")
                                            if hist and not store:
                                                why.append("stored with store flag 0")
                                            if HRT in R.timers:
                                                why.append("timer still running")
                                            if R.mask & 0x10:
                                                why.append(f"user 0x10 open (mask {R.mask:#x})")
                                            if R.faults:
                                                why.append(f"fault {R.faults[0]}")
                                            if why:
                                                bad.append((store, sleep, retry, steps, sport, worn, state, v,
                                                            arrive, n, why) if len(bad) < 12 else None)
        got[l] = (not bad, f"{len(bad)} of {runs} runs wrong; first: {[b for b in bad if b][:6]}")
        rnd[l] = nr
        print(f"      B1 {l}: {runs} runs, {len(bad)} wrong, rand {nr}")
    judge("B1 hr_auto_tick grid", "T1-2", "automatic HR tick, full grid (both store flags): store only the measured "
          "value, no rand, timer stops, user closes", got, expect_bug(), rnd)


def b1b_settle(rings):
    """T2-3: first read at tick 30 (state 2 first at 20 -> read at 30; at 35 -> read at 35; never -> 50; not worn at
    tick 4-29 -> stop, no read), for both store flags."""
    got, rnd = {}, {}
    for l, R in rings.items():
        bad, nr = [], 0
        for store in (1, 0):
            for arrive, want in ((20, 30), (35, 35), (999, 50), (1, 30)):
                log = []
                _, n, reads = hr_run(R, store, 0, 0, 30, 0, 1, 2, 72, arrive, log)
                nr += len(R.rand_calls)
                if not reads or reads[0] != want:
                    bad.append((store, arrive, "first read", reads[:2], "want", want))
            for off in (4, 15, 29):
                R.reset()
                auto_env(R)
                R.e.w8(0x20C0C8, 0)
                reads = []
                R.extra.update({0x8359A0: lambda e: 2, 0x8359A6: lambda e: (reads.append(1), 72)[1]})
                R.call(0x834694 if store else 0x834790)
                n = 0
                while HRT in R.timers and n < 200:
                    n += 1
                    R.set_hr(worn=n < off)
                    R.call(0x8345F8)
                nr += len(R.rand_calls)
                if reads or n != off:
                    bad.append((store, "off at", off, "stopped at", n, "reads", len(reads)))
        got[l] = (not bad, bad)
        rnd[l] = nr
    judge("B1b settle window", "T2-3", "first HR read at tick 30; not worn in ticks 4-29 stops with no read",
          got, expect_bug(tier2=True), rnd)


def b2_temperature(rings):
    """T1-6: (a) hr_process temperature branch T10 in {0..0xffff picks}: stored byte = T-200 for 201-449, else 0.
    (b) meas_temp_tick: value at tick 10-49 stored once; none by 50: stop, no store, no rand. (c) 69 0b with byte
    {0,1,149,150,249} set during the session: first value frame byte 3 = byte (0: status 03), ended by tick 61."""
    TS = (0, 100, 101, 200, 201, 250, 330, 359, 360, 370, 449, 450, 0xFFFF)

    def a(R):
        bad = []
        for T in TS:
            R.reset()
            R.e.w8(V_TEMP, 0)                  # the temperature start clears it (0x834f64)
            R.e.w16(HR, 0x1000)
            hrproc(R, mode=0, status=2, hr=70, temp=T)
            want = T - 200 if 201 <= T <= 449 else 0
            if R.e.u8(V_TEMP) != want or R.rand_calls:
                bad.append((T, R.e.u8(V_TEMP), want))
        return (not bad, bad)
    got, _ = per_image(rings, a)
    judge("B2a temp branch", "T1-6 (a)", "hr_process temperature: byte = T-200 for 201-449, else 0 (no remap, no "
          "34.5 floor)", got, expect_bug(), {l: len(R.rand_calls) for l, R in rings.items()})

    def b(R):
        bad, nr = [], 0
        for arrive in list(range(10, 50)) + [None]:
            R.reset()
            auto_env(R)
            R.e.w8(V_TEMP, 77)
            log = []
            R.extra[0x834DF0] = recorder(log, "store")
            R.call(0x834F32)
            if 0x20C10C not in R.timers or R.e.u8(V_TEMP) != 0:
                bad.append((arrive, "start", R.e.u8(V_TEMP)))
                continue

            def pt(R, n, arrive=arrive):
                if n == arrive:
                    R.call(0x834EAA, 330)
            n = run_timers(R, 200, pt)
            nr += len(R.rand_calls)
            vals = [x[1] & 0xFF for x in log]
            want = [130] if arrive else []
            if vals != want or R.rand_calls or (arrive is None and n != 50) or R.mask & 0x1000:
                bad.append((arrive, vals, n, len(R.rand_calls), hex(R.mask)))
        R.total_rand = nr
        return (not bad, bad)
    got, rnd = per_image(rings, b)
    judge("B2b meas_temp_tick", "T1-6 (b)", "value at tick 10-49 stored once; none by 50: stop, no store, no rand",
          got, expect_bug(), rnd)

    def c(R):
        bad = []
        for byte in (0, 1, 149, 150, 249):
            R.reset()

            def tk(R, n, byte=byte):
                R.set_hr(state=2, bpm=70, worn=True)
                if n == 5:
                    R.e.w8(V_TEMP, byte)
            s = Session(R, 0x0B, 1, 0, sensor=tk)
            res = [f for n, f in s.frames if f[2] or f[3]]
            first = res[0] if res else None
            want_status = 3 if byte == 0 else 0
            if first is None or first[3] != byte or first[2] != want_status or s.still_running or s.ticks > 61:
                bad.append((byte, first.hex() if first is not None else None, s.ticks))
        return (not bad, bad)
    got, _ = per_image(rings, c)
    judge("B2c 69 0b bytes", "T1-6 (c), R2-10", "69 0b sends the stored byte as is (0 -> status 03 at tick 60), ends "
          "by tick 61", got, expect_bug(), {l: len(R.rand_calls) for l, R in rings.items()})


def b3_spo2_front(rings):
    """T1-8: spo2_set_result for all 256 inputs (<= 69 -> 0, 70-100 -> itself; > 100 -> 100 is h1's clamp, kept, and
    unreachable from the wrapper, which drops > 100 at 0x835bde); hr_process gate {69,70,90,91,100}; auto tick at 65
    with value 0: close 0x80, stop, nothing stored."""
    def a(R):
        bad = []
        for x in range(256):
            R.call(0x834308, x)
            want = 0 if x <= 69 else (x if x <= 100 else 100)
            if R.e.u8(V_SPO2) != want:
                bad.append((x, R.e.u8(V_SPO2)))
        bad += [("rand", len(R.rand_calls))] if R.rand_calls else []
        return (not bad, bad[:12])
    got, _ = per_image(rings, a)
    judge("B3a spo2_set_result", "T1-8", "all 256 inputs: <= 69 -> 0, 70-100 -> itself, no rand", got, expect_bug(),
          {l: len(R.rand_calls) for l, R in rings.items()})

    def g(R):
        bad = []
        for v in (69, 70, 90, 91, 100):
            R.reset()
            R.e.w16(HR, 0x80)
            log = []
            R.extra[0x834308] = recorder(log, "set")
            R.e.w32(CTX + 0x18, 0)
            hrproc(R, mode=1, status=2, lib=v)
            if bool(log) != (v >= 70):
                bad.append((v, log))
        return (not bad, bad)
    got, _ = per_image(rings, g)
    judge("B3b SpO2 gate", "T1-8", "hr_process mode 1 passes 70-100 to the setter (69 not)", got, expect_bug(),
          {l: len(R.rand_calls) for l, R in rings.items()})

    def t65(R):
        auto_env(R)
        log = []
        R.extra[0x83433A] = recorder(log, "store")
        R.call(0x8343DC)
        n = 0
        while 0x20C0B4 in R.timers and n < 100:
            n += 1
            R.e.w8(V_SPO2, 0)
            R.call(0x834378)
        ok = n == 65 and not [x for x in log if x[1]] and not (R.mask & 0x80) and not R.rand_calls
        return (ok, f"stopped at {n}, stores {log}, mask {R.mask:#x}, rand {len(R.rand_calls)}")
    got, _ = per_image(rings, t65)
    judge("B3c SpO2 tick 65", "T1-8", "automatic SpO2 with no value: stop at 65, close 0x80, nothing stored",
          got, expect_bug(), {l: len(R.rand_calls) for l, R in rings.items()})


def spo2_run(R, valid_tick, v, worn, flag=0, limit=100):
    """Automatic SpO2 run, one sensor block per second through hr_process (mode chosen by hr_module_start) and the
    wrapper; the library gives v at valid_tick and -1 otherwise. Returns (stores, end tick, replay-word ticks, modes)."""
    R.reset()
    auto_env(R)
    R.e.w8(0x20C11A, flag)
    stores, modes, word_bad = [], [], []
    R.extra[0x83433A] = recorder(stores, "store")
    R.call(0x8343DC)
    n = 0
    while 0x20C0B4 in R.timers and n < limit:
        n += 1
        if R.mask:
            hrproc(R, status=2 if worn else 3, lib=v if n == valid_tick else -1, libmodes=modes)
        R.call(0x834378)
        if 3 <= n <= 30 and 0x20C0B4 in R.timers and R.e.u32(CTX + 0x18) != 0:
            word_bad.append(n)
    return [x[1] for x in stores if x[1]], n, word_bad, modes


def b4_spo2_auto(rings):
    """R2-1..R2-3 test (2) and (3): automatic SpO2 ticks 1-70 x worn {1,0} x one valid library output (96) at tick
    {5,12,20,30,31,50,64}, -1 for every other block, driven through hr_process and the wrapper: stored only if the
    valid output came after tick 30; ctx+0x18 = 0 after each clear (ticks 3-30); close 0x80 and timer stop on every
    end; nothing stored when not worn. (3) the library mode argument is 1 with 0x20c11a = 0 and != 0."""
    def f(R):
        bad, nr = [], 0
        for worn in (1, 0):
            for k in (5, 12, 20, 30, 31, 50, 64):
                st, n, wb, modes = spo2_run(R, k, 96, worn)
                nr += len(R.rand_calls)
                want = [96] if (worn and k > 30) else []
                why = []
                if st != want:
                    why.append(f"stored {st} want {want}")
                if wb:
                    why.append(f"ctx+0x18 not 0 at ticks {wb[:3]}")
                if 0x20C0B4 in R.timers or R.mask & 0x80:
                    why.append(f"not ended (mask {R.mask:#x})")
                if R.rand_calls:
                    why.append(f"rand x{len(R.rand_calls)}")
                if why:
                    bad.append((worn, k, n, why))
        for flag in (0, 1):
            st, n, wb, modes = spo2_run(R, 40, 96, 1, flag=flag)
            nr += len(R.rand_calls)
            if not modes or set(modes) != {1}:
                bad.append(("mode", flag, sorted(set(modes))))
        R.total_rand = nr
        return (not bad, bad)
    got, rnd = per_image(rings, f)
    judge("B4 SpO2 automatic", "R2-1..R2-3, T1-8", "automatic SpO2 through hr_process and the wrapper: stored only "
          "after tick 30, replay word cleared, mode 1, ends and closes", got, expect_bug(), rnd)


def b5_stress(rings):
    """R2-4: stress tick 1-52 x worn x value {0,1,19,20,65,66,100,101,255} arriving at tick 1-52 (setter 0x834ab0):
    stored = value for 1-100 if it arrived by tick 51, else nothing; stop at 51 on every path (not worn: at 4)."""
    def f(R):
        bad, nr = [], 0
        for worn in (1, 0):
            for v in (0, 1, 19, 20, 65, 66, 100, 101, 255):
                for arrive in range(1, 53):
                    R.reset()
                    auto_env(R)
                    log = []
                    R.extra[0x834A30] = recorder(log, "store")
                    R.call(0x834B36)
                    R.set_hr(worn=worn)

                    def pt(R, n, v=v, arrive=arrive):
                        if n == arrive:
                            R.call(0x834AB0, v)
                    n = run_timers(R, 120, pt)
                    nr += len(R.rand_calls)
                    vals = [x[1] & 0xFF for x in log]
                    want = [v] if (worn and 1 <= v <= 100 and arrive <= 51) else []
                    end = 51 if worn else 4
                    if vals != want or n != end or R.mask & 0x200 or R.rand_calls:
                        bad.append((worn, v, arrive, vals, n, hex(R.mask), len(R.rand_calls)) if len(bad) < 10
                                   else None)
        R.total_rand = nr
        return (not bad, f"{len(bad)} wrong; {[b for b in bad if b][:6]}")
    got, rnd = per_image(rings, f)
    judge("B5 stress automatic", "R2-4", "automatic stress: store 1-100 as measured, otherwise nothing; stop at 51",
          got, expect_bug(), rnd)


def b6_hrv(rings):
    """R2-5: HRV tick 1-61 x worn x value {0,1,29,30,50,51,200,254,255} arriving at tick {45,55,59,60}: stored =
    value for 1-254; stop by 60. R2-6: hr_process with the HRV word {-1,0,1,254,255,256,300,0x7fffffff}: setter
    0x834c3c called only for 1-254."""
    def f(R):
        bad, nr = [], 0
        for worn in (1, 0):
            for v in (0, 1, 29, 30, 50, 51, 200, 254, 255):
                for arrive in (45, 55, 59, 60):
                    R.reset()
                    auto_env(R)
                    log = []
                    R.extra[0x834BBC] = recorder(log, "store")
                    R.call(0x834CCC)
                    R.set_hr(worn=worn)

                    def pt(R, n, v=v, arrive=arrive):
                        if n == arrive:
                            R.call(0x834C3C, v)
                    n = run_timers(R, 120, pt)
                    nr += len(R.rand_calls)
                    vals = [x[1] & 0xFF for x in log]
                    want = [v] if (worn and 1 <= v <= 254) else []
                    if vals != want or n > 60 or R.mask & 0x100 or R.rand_calls:
                        bad.append((worn, v, arrive, vals, n, hex(R.mask), len(R.rand_calls)))
        R.total_rand = nr
        return (not bad, bad[:8])
    got, rnd = per_image(rings, f)
    judge("B6a HRV automatic", "R2-5", "automatic HRV: store 1-254 as measured, otherwise nothing; stop by 60",
          got, expect_bug(), rnd)

    def w(R):
        bad = []
        for word in (-1, 0, 1, 254, 255, 256, 300, 0x7FFFFFFF):
            R.reset()
            R.e.w16(HR, 0x100)
            log = []
            R.extra[0x834C3C] = recorder(log, "set")
            hrproc(R, mode=0, status=2, hr=70, hrv=word)
            want = 1 <= word <= 254
            if bool(log) != want or (log and log[0][1] != word):
                bad.append((word, log))
        return (not bad, bad)
    got, _ = per_image(rings, w)
    judge("B6b HRV word guard", "R2-6", "hr_process passes the HRV word to the setter only for 1-254 (no byte wrap)",
          got, expect_bug(), {l: len(R.rand_calls) for l, R in rings.items()})


def b7_auto_hour(rings):
    """§6.2 automatic-hour run: one emulated hour (plus 5 min to let runs end), every automatic run started on its
    schedule (HR every 5 min, SpO2 at :00, stress, HRV and temperature at :00 and :30; the starters are called
    directly, not through the scheduler 0x8271b8), one sensor block per second through hr_process while any user is
    open; sensor data locked / no lock / off the finger. Pass: no rand at all, every timer stops, the user mask ends
    at 0, stores are the synthetic values or nothing (HR history 70, or 0 which hr_hist_write refuses)."""
    SCEN = {"locked": dict(status=2, hr=70, hrv=40, stress=30, temp=330, lib=96),
            "nolock": dict(status=2, hr=0, hrv=0, stress=0, temp=0, lib=-1),
            "off": dict(status=3, hr=0, hrv=0, stress=0, temp=0, lib=-1)}
    WANT = {"locked": {"hist": {70}, "spo2": {96}, "stress": {30}, "hrv": {40}, "temp": {130}},
            "nolock": {"hist": {0}, "spo2": set(), "stress": set(), "hrv": set(), "temp": set()},
            "off": {"hist": set(), "spo2": set(), "stress": set(), "hrv": set(), "temp": set()}}
    seen = {}

    def f(R):
        bad, nr = [], 0
        for sc, d in SCEN.items():
            R.reset()
            auto_env(R)
            log = []
            for a, nm in ((0x834558, "hist"), (0x83433A, "spo2"), (0x834A30, "stress"), (0x834BBC, "hrv"),
                          (0x834DF0, "temp")):
                R.extra[a] = recorder(log, nm)
            for s in range(3600 + 300):
                if s < 3600:
                    if s % 300 == 0:
                        R.call(0x834694)
                    if s == 0:
                        R.call(0x8343DC)
                    if s % 1800 == 0:
                        R.call(0x834B36)
                        R.call(0x834CCC)
                        R.call(0x834F32)
                if R.mask:
                    hrproc(R, **d)
                for h, cb in TIMER_CB.items():
                    if h in R.timers:
                        R.call(cb)
            nr += len(R.rand_calls)
            g_all = {}
            for nm, a0, a1 in log:
                g_all.setdefault(nm, set()).add((a1 if nm == "hist" else a0) & 0xFF)
            seen[(R.label, sc)] = {k: sorted(v) for k, v in g_all.items()}
            for nm, want in WANT[sc].items():
                g = g_all.get(nm, set())
                if not g <= want or (sc == "locked" and g != want):
                    bad.append((sc, nm, sorted(g), "want", sorted(want)))
            live = [hex(h) for h in TIMER_CB if h in R.timers]
            if live or R.mask or R.rand_calls or R.faults:
                bad.append((sc, "timers", live, "mask", hex(R.mask), "rand", len(R.rand_calls), R.faults[:1]))
        R.total_rand = nr
        return (not bad, bad)
    got, rnd = per_image(rings, f)
    judge("B7 automatic hour", "§6.2", "one hour of all automatic runs, locked / no lock / off finger: no rand, every "
          "timer stops, mask 0, only the synthetic values stored", got, expect_bug(), rnd)
    print("      stored values per image/scenario:", seen)


# ===================================================================================================== group C
def c1_module_start(rings):
    """T1-1: hr_module_start cold path with fields pre-filled (bpm 72, rr 800, last 72, 0x20c031 = 1): cleared, state
    1, mask = user; SpO2 switch (HR running, 0x80 joins): same; non-SpO2 user joins a running chip: untouched;
    lock 72, stop, start, no lock -> hr_get_bpm 0; chip-ID fail path: same RAM result as h1."""
    def fields(R):
        e = R.e
        return (e.u8(HR + 2), e.u16(HR + 6), e.u8(HR + 0xC), e.u8(HR + 0xD))

    def prefill(R):
        R.set_hr(bpm=72, rr=800, last=72)
        R.e.w8(HR + 0xD, 1)

    def cold(R):
        prefill(R)
        R.call(0x833F78, 0x10)
        return (fields(R) == (0, 0, 0, 0) and R.e.u8(HR + 4) == 1 and R.mask == 0x10,
                f"fields {fields(R)} state {R.e.u8(HR + 4)} mask {R.mask:#x}")
    got, _ = per_image(rings, cold)
    judge("C1a cold start", "T1-1", "hr_module_start clears bpm, rr, last, 0x20c031; state 1; mask = user",
          got, expect_bug(), {l: len(R.rand_calls) for l, R in rings.items()})

    def sw(R):
        R.call(0x833F78, 0x10)
        R.set_hr(state=2)
        prefill(R)
        R.call(0x833F78, 0x80)
        return (fields(R) == (0, 0, 0, 0) and R.mask == 0x90, f"fields {fields(R)} mask {R.mask:#x}")
    got, _ = per_image(rings, sw)
    judge("C1b SpO2 switch", "T1-1", "HR running, user 0x80 joins: fields cleared", got, expect_bug(),
          {l: len(R.rand_calls) for l, R in rings.items()})

    def join(R):
        R.call(0x833F78, 0x10)
        R.set_hr(state=2)
        prefill(R)
        R.call(0x833F78, 0x200)
        return (fields(R) == (72, 800, 72, 1) and R.mask == 0x210, f"fields {fields(R)} mask {R.mask:#x}")
    got, _ = per_image(rings, join)
    judge("C1c non-SpO2 join", "T1-1", "a non-SpO2 user joins a running chip: fields untouched", got, expect_all(),
          {l: len(R.rand_calls) for l, R in rings.items()})

    def seq(R):
        R.call(0x833F78, 0x10)
        R.set_hr(state=2, bpm=72, last=72)
        R.call(0x833F5E, 0x10)
        R.call(0x833F78, 0x10)
        r = R.call(0x8359A6)
        return (r.ret == 0, f"hr_get_bpm after restart with no lock = {r.ret}")
    got, _ = per_image(rings, seq)
    judge("C1d stale after restart", "T1-1", "lock 72, stop, start, no lock: hr_get_bpm = 0", got, expect_bug(),
          {l: len(R.rand_calls) for l, R in rings.items()})

    res = {}
    for l, R in rings.items():
        R.reset()
        prefill(R)
        # the probe is called by hr_module_start, which the harness runs from the hub queue after 0x833f78 returns,
        # so the stand-in must stay in R.extra (an extra= on the posting call would not reach it; the interrupted
        # run's draft made that mistake and compared a chip-present start)
        R.extra[0x835A20] = lambda e: 0
        R.call(0x833F78, 0x10)
        res[l] = (R.e.mem_read(HR, 0x10).hex(), R.e.u8(HR + 4), R.e.u8(HR + 3), R.e.u8(HR + 0xC), R.faults[:1])
    got = {l: (res[l] == res["h1"] and res[l][1] == 3 and res[l][2] == 1 and res[l][3] == 72, res[l])
           for l in rings}
    judge("C1e chip-ID fail", "T1-1 residual", "chip-ID probe fails: same HR-module RAM as h1 (unchanged path)",
          got, expect_all(), {l: len(R.rand_calls) for l, R in rings.items()})


E_SLEEP = 0x20CDCC
SLEEP_CASES = {   # read site: (function, arg0, arg1, RAM writes) -- crafted engine states that reach each read site
    0x8445D0: (0x84453C, 1, 600, [(E_SLEEP + 8, 1, 0), (E_SLEEP + 3, 1, 2), (E_SLEEP + 0x30, 1, 1),
                                  (E_SLEEP + 0x18, 1, 50)]),
    0x844756: (0x844684, 5, 600, [(E_SLEEP + 0x12, 2, 180), (0x20CDFF, 1, 0), (E_SLEEP + 0x30, 1, 1)]),
    0x8447A8: (0x844684, 10, 600, [(E_SLEEP + 0x12, 2, 100), (E_SLEEP + 0x30, 1, 1)]),
    0x844964: (0x844858, 3, 600, [(E_SLEEP + 0x28, 2, 0), (E_SLEEP + 7, 1, 0), (E_SLEEP + 2, 1, 0),
                                  (E_SLEEP + 8, 1, 0), (E_SLEEP + 0x16, 2, 0), (E_SLEEP + 3, 1, 6),
                                  (E_SLEEP + 4, 1, 20), (E_SLEEP + 0x30, 1, 1)]),
}


def c2_sleep_sites(rings):
    """T1-1 sleep engine: the 4 hr_get_bpm read sites (0x8445d0, 0x844756, 0x8447a8, 0x844964), reached with crafted
    engine states, with hr_get_bpm = 60 (fresh), 0 (1.0, no lock) and 72 (old, h1): the site is reached, no fault;
    the counter 0x20cdcf and bytes 0x20cdfc.. after each run are printed."""
    rec = {}

    def f(R):
        bad = []
        for site, (fn, a0, a1, sets) in SLEEP_CASES.items():
            for val in (60, 0, 72):
                R.reset()
                for a, n, v in sets:
                    (R.e.w8 if n == 1 else R.e.w16)(a, v)
                hits = []
                R.call(fn, a0, a1, extra={0x8359A6: lambda e: (hits.append(caller(e)), val)[1],
                                          0x834790: lambda e: 0})
                rec.setdefault(R.label, {})[f"{site:#x}/{val}"] = (R.e.u8(0x20CDCF), R.e.mem_read(0x20CDFC, 4).hex())
                if site not in hits or R.faults:
                    bad.append((hex(site), val, [hex(h) for h in hits], R.faults[:1]))
        return (not bad, bad)
    got, _ = per_image(rings, f)
    judge("C2 sleep-engine reads", "T1-1", "4 sleep-engine HR read sites with fresh / 0 / old values: reached, no "
          "fault", got, expect_all(), {l: len(R.rand_calls) for l, R in rings.items()})
    print("      full: counter 0x20cdcf, bytes 0x20cdfc-ff per site/value:", rec.get("full"))


# ===================================================================================================== group D
def d1_sleep_fill(rings):
    """T2-2: sleep_fill_minutes N in {1,254,255,256,600} from count 0: types all 2, minutes sum to N, bytes <= 255;
    an awake (5) segment placed first stays unchanged."""
    def f(R):
        bad = []
        for N in (1, 254, 255, 256, 600):
            for pre in (False, True):
                R.reset()
                if pre:
                    R.e.w8(0x20CE1B, 1)
                    R.e.w8(0x20CE1C, 5)
                    R.e.w8(0x20CE44, 30)
                r = R.call(0x844C80, N)
                c = R.e.u8(0x20CE1B)
                k0 = 1 if pre else 0
                types = list(R.e.mem_read(0x20CE1C + k0, c - k0))
                mins = list(R.e.mem_read(0x20CE44 + k0, c - k0))
                if r.fault or set(types) != {2} or sum(mins) != N or \
                        (pre and (R.e.u8(0x20CE1C), R.e.u8(0x20CE44)) != (5, 30)):
                    bad.append((N, pre, types[:8], mins[:8], r.fault))
        return (not bad, bad[:5])
    got, _ = per_image(rings, f)
    judge("D1 sleep_fill_minutes", "T2-2", "asleep minutes become stage-2 segments of at most 255 min summing to N",
          got, expect_bug(tier2=True), {l: len(R.rand_calls) for l, R in rings.items()})


def d2_count_bound(rings):
    """T2-2 count 39/40/41 with N = 600: every address 1.0 writes outside the record (0x20ce08-0x20ce6b) is also
    written by h1 for the same input; no fault; the loop ends."""
    w = {}
    for l, R in rings.items():
        for c in (39, 40, 41):
            R.reset()
            R.e.w8(0x20CE1B, c)
            r = R.call(0x844C80, 600)
            outside = {a for a in r.ram_writes if a > 0x20CE6B or a < 0x20CE08}
            w[(l, c)] = (outside, r.fault)
    got = {}
    for l in rings:
        bad = []
        for c in (39, 40, 41):
            o, fault = w[(l, c)]
            extra = o - w[("h1", c)][0]
            if fault or extra:
                bad.append((c, fault, sorted(hex(a) for a in extra)[:8]))
        got[l] = (not bad, bad)
    det = {f"{l}/{c}": len(w[(l, c)][0]) for l in rings for c in (39, 40, 41)}
    judge("D2 count 39-41", "T2-2", "count 39/40/41, N 600: 1.0 writes outside the record only where h1 does; no "
          "fault", got, expect_all(), {l: len(R.rand_calls) for l, R in rings.items()})
    print("      bytes written outside the record (image/count: n):", det)


# ===================================================================================================== group E
def e1_spo2_picks(rings):
    """R2-3 (1): the SpO2 library 0x83aca0 (mode 1) on synthetic red/IR streams (flat, three AC ratios, noise, no
    signal; 40 s at 25 Hz each): the pick sites C10-C16 (h1 addresses of the replaced fall-throughs) are never
    executed on 1.0; no rand."""
    import math
    PICKS = (0x83B068, 0x83B082, 0x83AF4C, 0x83AF1A, 0x83AF72, 0x83AFA4, 0x83B02C)

    def gen(kind, n):
        rng = random.Random(7)
        for k in range(n):
            ph = math.sin(2 * math.pi * k / 25)
            if kind == "flat":
                yield 20000, 20000
            elif kind == "none":
                yield 0, 0
            elif kind == "noise":
                yield rng.randrange(65536), rng.randrange(65536)
            else:
                ratio = {"r80": 1.3, "r95": 0.75, "r99": 0.55}[kind]
                yield 22000 + int(293 * ratio * ph), 30000 + int(400 * ph)
    got, rnd = {}, {}
    for l, R in rings.items():
        hit, outs, nr = [], {}, 0
        hooks = {a: (lambda a: lambda e: (hit.append(a), "run")[1])(a) for a in PICKS}
        for kind in ("flat", "r80", "r95", "r99", "noise", "none"):
            R.reset()
            o = []
            for red, ir in gen(kind, 25 * 40):
                r = R.call(0x83ACA0, red, ir, 1, extra=hooks, drain=False)
                o.append(r.ret if r.ret < 0x80000000 else r.ret - (1 << 32))
            nr += len(R.rand_calls)
            outs[kind] = sorted(set(o))[:8]
        rnd[l] = nr
        got[l] = (not hit and not R.faults, f"pick-site hits {[hex(a) for a in sorted(set(hit))]} outputs {outs}")
    judge("E1 SpO2 pick sites", "R2-3", "library on synthetic streams: pick sites C10-C16 never executed", got,
          expect_bug(), rnd)


def e2_hrv_library(rings):
    """R2-19: HRV library 0x8401ec with constant HR 70 (25 Hz synthetic PPG, 150 s): RR constant = floor(60000/70),
    HRV, stress and out+8 all 0; HR stepping by 1 bpm every 10 s: RR only floor(60000/HR) of an HR in the run.
    (Doc 20 says "40 ms steps" [I]; the emulator shows floor(60000/HR).) Stress formula 0x84415c for
    {0,1,40,41,100,101,150}: 0 -> 0, else h1's value."""
    import math
    OUT, IN, CFG = 0x218300, 0x218340, 0x218380

    def run(R, hrs):
        R.reset()
        seen = []
        for k, hr in enumerate(hrs):
            R.e.mem_write(OUT, bytes(20))
            R.e.mem_write(IN, struct.pack("<5i", 100, 200, 300,
                                          int(1000 + 500 * math.sin(k / 25 * 2 * math.pi * hr / 60)), 0))
            R.e.mem_write(CFG, struct.pack("<2i", hr, 100))
            R.call(0x8401EC, OUT, IN, CFG, 3, drain=False)
            o = struct.unpack("<5i", R.e.mem_read(OUT, 20))
            if any(o[1:]):
                seen.append(o)
        return seen

    def f(R):
        bad, nr = [], 0
        s = run(R, [70] * 25 * 150)
        nr += len(R.rand_calls)
        rr = {o[1] for o in s if o[1]}
        if rr != {60000 // 70} or any(o[2] or o[3] or o[4] for o in s):
            bad.append(("constant", sorted(rr)[:6], sorted({(o[2], o[3], o[4]) for o in s})[:4]))
        hrs = [60 + k // 250 for k in range(25 * 150)]
        s = run(R, hrs)
        nr += len(R.rand_calls)
        allowed = {60000 // h for h in set(hrs)}
        rr = {o[1] for o in s if o[1]}
        if not rr <= allowed:
            bad.append(("stepping", sorted(rr - allowed)[:6]))
        R.total_rand = nr
        return (not bad and not nr, bad)
    got, rnd = per_image(rings, f)
    judge("E2a HRV library RR", "R2-19", "constant HR: RR = 60000/HR, HRV/stress/out+8 = 0; stepping HR: RR only "
          "floor(60000/HR)", got, expect_bug(), rnd)

    vals = {}
    for l, R in rings.items():
        R.reset()
        vals[l] = [R.call(0x84415C, x, drain=False).ret for x in (0, 1, 40, 41, 100, 101, 150)]
    got = {l: (vals[l][0] == 0 and vals[l][1:] == vals["h1"][1:], vals[l]) for l in rings}
    judge("E2b stress formula", "R2-19", "0x84415c: input 0 -> 0, other inputs = h1's value", got, expect_bug(),
          {l: 0 for l in rings})
    print("      stress formula outputs for 0,1,40,41,100,101,150:", vals)


def e3_bp_bs(rings):
    """R2-7..R2-9: BP calc 0x834982 with HR {0,40,60,65,70,100,180} x first / later / after reset 0x834848: no rand,
    pair in band or (0,0), HR 0 -> (0,0) with the helper state unchanged; two seeds give the same pairs. Blood sugar
    0x834d64 with SpO2 byte {0,70,93,94,100} x profile {70,120}: no rand, same result for two seeds."""
    HRS = (0, 40, 60, 65, 70, 100, 180)
    P = 0x218300

    def bp(R, seed):
        R.reset(seed)
        out = []
        for phase in ("first", "later", "reset"):
            for hr in HRS:
                if phase == "first":
                    R.e.w32(0x208548, 0)
                if phase == "reset":
                    R.call(0x834848, drain=False)
                st0 = R.e.mem_read(0x20C0E0, 0xC) + R.e.mem_read(0x208548, 4)
                R.e.mem_write(P, bytes(2))
                R.call(0x834982, hr, P, P + 1, drain=False)
                st1 = R.e.mem_read(0x20C0E0, 0xC) + R.e.mem_read(0x208548, 4)
                out.append((phase, hr, R.e.u8(P), R.e.u8(P + 1), st0 == st1))
        return out

    pairs = {}

    def f(R):
        a = bp(R, 1)
        ra = len(R.rand_calls)
        b = bp(R, 2)
        rb = len(R.rand_calls)
        pairs[R.label] = [(p, h, s, d) for p, h, s, d, _ in a]
        bad = []
        if a != b:
            bad.append("seeds differ")
        for phase, hr, s, d, same in a:
            if hr == 0 and ((s, d) != (0, 0) or not same):
                bad.append((phase, hr, s, d, "state changed" if not same else ""))
        if ra or rb:
            bad.append(f"rand x{ra + rb}")
        R.total_rand = ra + rb
        return (not bad, bad[:8])
    got, rnd = per_image(rings, f)
    judge("E3a BP formula", "R2-7, R2-8", "BP: no rand, same pairs for two seeds, HR 0 -> (0,0) with state unchanged",
          got, expect_bug(), rnd)
    print("      BP pairs on full (phase, HR, sys, dia):", pairs.get("full"))

    def g(R):
        res, nr = [], 0
        for seed in (1, 2):
            R.reset(seed)
            r = []
            for prof in (70, 120):
                for sp in (0, 70, 93, 94, 100):
                    R.e.w16(0x208B5E, prof)
                    R.e.w8(V_BS, 0)
                    R.call(0x834D64, sp, drain=False)
                    r.append(R.e.u8(V_BS))
            nr += len(R.rand_calls)
            res.append(r)
        R.total_rand = nr
        return (res[0] == res[1] and nr == 0, f"{res[0]} / {res[1]} rand {nr}")
    got, rnd = per_image(rings, g)
    judge("E3b blood sugar", "R2-9", "blood sugar: no rand, same value for two rand seeds", got, expect_bug(), rnd)


# ===================================================================================================== group F
TAG = b"RL1.00"


def f1_version(rings):
    """T1-9: the three version slots (0x827f58, 0x82d988, 0x82f3a0) hold the tag in place of the 6-char date, same
    length; the DIS builder 0x82d7d2 appends the tag with the 0x208a75 fields at 0, and RAM text (0x208a4e) at 1
    (documents the limit); the 93 reply carries the 14-char "3.00.03_RL1.00"."""
    BASE = 0x825FB0                           # file offset = address - BASE
    got, det = {}, {}
    for l, R in rings.items():
        img = R.image
        slots = [img[a - BASE:a - BASE + 8] for a in (0x827F58, 0x82D988, 0x82F3A0)]
        cats = {}
        for fld in (0, 0x40):
            R.reset()
            R.e.w8(0x208A75, fld)
            cat = []

            def sc(e, cat=cat):
                cat.append((e.r(1), bytes(R.e.mem_read(e.r(1), 24)).split(b"\0")[0]))
                return "run"
            R.call(0x82D7D2, 0x218300, 0, 2, 0, extra={0x83DF20: sc})
            cats[fld] = cat
        R.reset()
        fr = R.send(R.frame(0x93))
        r93 = [f for f in fr if f[0] == 0x93 and f[1:3] != b"\0\0"]
        txt93 = r93[0][1:15] if r93 else b""
        tag = b"RL1.10" if l.startswith("v11") else TAG
        ok = (all(s == tag + b"\0\0" for s in slots) and cats[0] and cats[0][-1][1] == tag
              and cats[0x40][-1][0] == 0x208A4E and txt93 == b"3.00.03_" + tag and all(frame_ok(f) for f in fr))
        got[l] = (ok, f"slots {slots} dis {[c[1] for c in cats[0]]} dis(0x40) last@{cats[0x40][-1][0]:#x} "
                      f"93 {txt93}")
    judge("F1 version text", "T1-9", "version slots, DIS string and 93 reply show RL1.00 (same lengths); with the "
          "0x208a75 field at 1 the DIS takes RAM text", got, expect_bug(), {l: 0 for l in rings})


# ===================================================================================================== group G
# App-cadence test (decides T1-10b). A port of the app's timing rules (read only from
# the companion app's RingConnection.kt, 2026-12-18):
#   measure() 1132-1244: start 69 k 01; keep-alive 69 k 03 when 10 packets of that kind arrived since the last one
#     (value-0 packets count) or, while no plausible value is pending (run == 0), 10 s after the last one; a keep-alive
#     that falls due on a plausible packet is held back one packet; end on 3 equal plausible values ("value"), a
#     plausible value then 5 s of silence ("single value"), 20 s with no packet ("no data"), an error reply, or 90 s;
#     stop 6a k 00 00. Plausible: status 0, value != 0, SpO2 70-100, temperature 25-45 C (byte/10 + 20).
#   liveHeartRate("69") 684-793: start 69 01 01; keep-alive 69 01 03 after 30 packets or 20 s; 10 s with no packet
#     -> "no data"; packets then 15 s silence -> "stalled": stop 6a 01 00 00, 300 ms, start again; 90 s total.
# Ring: the firmware's own 69 session timer at its real 500 ms period; the app's frames reach the firmware at the
# millisecond the app sends them (no Bluetooth latency modelled). Sensor: HR locks at 72 bpm 16.5 s after the first
# start (the one live capture locked after 16.2 s, map-schedule 3.1); SpO2 byte 97 from 25 s; temperature byte 130
# (33.0 C) from 5 s; the sensor keeps its state across session restarts (the LED user stays open on a restart).
APP_LOCK_MS, APP_SPO2_MS, APP_TEMP_MS = 16_500, 25_000, 5_000


class AppMeasure:
    def __init__(self, kind):
        self.k = kind
        self.timeout, self.first, self.ka_ms, self.ka_n, self.settle, self.hold = 90_000, 20_000, 10_000, 10, 5_000, 3
        self.lastKA = self.lastPacket = self.begun = 0
        self.since = self.run = self.samples = 0
        self.held = False
        self.raw = None
        self.ended = None
        self.out = []                                   # frames the app sends
        self.value = None

    def start(self, t):
        self.out.append((t, Ring.frame(0x69, self.k, 0x01)))

    def plausible(self, f):
        if f[2] != 0 or f[3] == 0:
            return False
        v = f[3] / 10 + 20 if self.k == 0x0B else f[3]
        lo, hi = {0x03: (70, 100), 0x08: (1, 100), 0x0A: (1, 250), 0x0B: (25, 45)}[self.k]
        return lo <= v <= hi

    def deadline(self):
        d = self.timeout
        if self.run == 0:
            d = min(d, self.lastKA + self.ka_ms)
        if self.samples == 0:
            d = min(d, self.begun + self.first)
        elif self.run > 0:
            d = min(d, self.lastPacket + self.settle)
        return d

    def keepalive(self, t):
        self.out.append((t, Ring.frame(0x69, self.k, 0x03)))
        self.lastKA, self.since = t, 0

    def on_time(self, t):
        if t >= self.timeout:
            return self.end(t, "timeout")
        if self.samples == 0 and t >= self.begun + self.first:
            return self.end(t, "no data")
        if self.run > 0 and t >= self.lastPacket + self.settle:
            return self.end(t, "single value")
        if self.run == 0 and t >= self.lastKA + self.ka_ms:
            self.keepalive(t)

    def on_packet(self, t, f):
        if f[1] == 0xEE and f[0] & 0x80:
            if f[0] & 0x7F == 0x69:
                return self.end(t, "refused")
            return
        if f[0] != 0x69 or f[1] != self.k:
            return
        self.lastPacket = t
        self.samples += 1
        self.since += 1
        if self.plausible(f):
            self.run = self.run + 1 if (f[3] == self.raw and self.run > 0) else 1
            self.raw = f[3]
            self.value = f[3]
        else:
            self.run = 0
        if self.run >= self.hold:
            return self.end(t, "value")
        if self.since >= self.ka_n or (self.run > 0 and t >= self.lastKA + self.ka_ms):
            if self.run > 0 and not self.held:
                self.held = True
            else:
                self.keepalive(t)
                self.held = False

    def end(self, t, why):
        self.ended = (t, why)
        self.out.append((t, Ring.frame(0x6A, self.k)))


class AppLiveHr69:
    def __init__(self):
        self.maxMs, self.first, self.ka_n, self.ka_ms, self.stall, self.pause = 90_000, 10_000, 30, 20_000, 15_000, 300
        self.out = []
        self.ended = None
        self.restarts = 0
        self.valid = 0
        self.packets = 0
        self.wait_until = None                          # restart pause after a stall

    def start(self, t):
        self.out.append((t, Ring.frame(0x69, 0x01, 0x01)))
        self.begun = self.lastKA = self.lastPacket = t
        self.received = self.since = 0

    def deadline(self):
        if self.wait_until is not None:
            return self.wait_until
        d = min(self.maxMs, self.lastKA + self.ka_ms)
        return min(d, self.begun + self.first if self.received == 0 else self.lastPacket + self.stall)

    def on_time(self, t):
        if self.wait_until is not None:
            self.wait_until = None
            if t >= self.maxMs:
                self.ended = (t, "completed")
                return
            self.restarts += 1
            return self.start(t)
        if t >= self.maxMs:
            return self.stop(t, "completed")
        if self.received == 0 and t >= self.begun + self.first:
            return self.stop(t, "no data")
        if self.received > 0 and t >= self.lastPacket + self.stall:
            self.stop(t, None)
            self.wait_until = t + self.pause
            return
        if t >= self.lastKA + self.ka_ms:
            self.out.append((t, Ring.frame(0x69, 0x01, 0x03)))
            self.lastKA, self.since = t, 0

    def on_packet(self, t, f):
        if self.wait_until is not None:
            return
        if f[1] == 0xEE and f[0] & 0x80:
            if f[0] & 0x7F == 0x69:
                return self.stop(t, "refused")
            return
        if f[0] != 0x69 or f[1] != 0x01:
            return
        self.received += 1
        self.packets += 1
        self.lastPacket = t
        self.since += 1
        if f[2] == 0 and 20 <= f[3] <= 250:
            self.valid += 1
        if self.since >= self.ka_n:
            self.out.append((t, Ring.frame(0x69, 0x01, 0x03)))
            self.lastKA, self.since = t, 0

    def stop(self, t, why):
        self.out.append((t, Ring.frame(0x6A, 0x01)))
        if why:
            self.ended = (t, why)


def app_cadence_run(R, kind, total_ms=90_000):
    """Returns a dict: highest session tick, frames at tick >= 51, result frames, app outcome, keep-alives, starts."""
    R.reset()
    app = AppLiveHr69() if kind == 0x01 else AppMeasure(kind)
    app.start(0)
    sent = 0
    log = {"max_tick": 0, "late_frames": [], "status03": 0, "values": [], "starts": 0, "keepalives": 0,
           "frames": 0}

    def flush(t):
        nonlocal sent
        while sent < len(app.out):
            ts, fr = app.out[sent]
            sent += 1
            if fr[0] == 0x69:
                log["starts" if fr[2] == 1 else "keepalives"] += 1
            for f in R.send(fr):
                app.on_packet(t, f)
    flush(0)
    tick = 0
    t = 0
    while t < total_ms + 1000 and app.ended is None:
        nt = 500 * (tick + 1)
        dl = app.deadline()
        if dl < nt:
            t = max(dl, t)
            app.on_time(t)
            flush(t)
            continue
        t = nt
        tick += 1
        locked = t >= APP_LOCK_MS
        R.set_hr(state=2 if locked else 1, bpm=72 if locked else 0, worn=True)
        if t >= APP_SPO2_MS:
            R.e.w8(V_SPO2, 97)
        if t >= APP_TEMP_MS:
            R.e.w8(V_TEMP, 130)
        if R.running69():
            fr = R.tick69()
            st = R.e.u16(S69 + 0xC)
            log["max_tick"] = max(log["max_tick"], st)
            for f in fr:
                log["frames"] += 1
                if f[0] == 0x69 and f[1] == kind:
                    if st >= 51:
                        log["late_frames"].append((st, f[2], f[3]))
                    if f[2] == 3:
                        log["status03"] += 1
                    if f[2] == 0 and f[3]:
                        log["values"].append(f[3])
                app.on_packet(t, f)
            flush(t)
    log["ended"] = app.ended
    log["result_frame"] = bool(log["late_frames"])
    log["rand"] = len(R.rand_calls)
    log["running_at_end"] = R.running69()
    log["mask_at_end"] = R.mask
    if kind == 0x01:
        log["restarts"] = app.restarts
        log["valid_packets"] = app.valid
    else:
        log["app_value"] = app.value
    return log


CADENCE = {}


def g1_app_cadence(rings):
    """T1-10(b) decision: the app's keep-alive cadence against 69 01 01 (live HR fallback), 69 03 01 (SpO2) and
    69 0b 01 (temperature), 90 s of emulated time at the real 500 ms tick, on h1 and on 1.0. h1 never reaching tick
    51 = the vendor bug (b) fixes: the test FAILs on h1 and PASSes on 1.0 when every session reaches its result."""
    got, rnd = {}, {}
    for l, R in rings.items():
        res = {}
        for kind in (0x01, 0x03, 0x0B):
            res[kind] = app_cadence_run(R, kind)
        CADENCE[l] = res
        ok = all(r["max_tick"] >= 51 and r["result_frame"] for r in res.values())
        got[l] = (ok, {hex(k): {kk: v for kk, v in r.items() if kk != "late_frames"} for k, r in res.items()})
        rnd[l] = sum(r["rand"] for r in res.values())
        for k, r in res.items():
            print(f"      {l} 69 {k:02x}: highest tick {r['max_tick']}, result frame {r['result_frame']} "
                  f"(first late {r['late_frames'][:3]}), starts {r['starts']}, keep-alives {r['keepalives']}, "
                  f"ended {r['ended']}, {'restarts ' + str(r['restarts']) + ', valid ' + str(r['valid_packets']) if k == 1 else 'app value ' + str(r['app_value'])}"
                  f", running at end {r['running_at_end']}, mask {r['mask_at_end']:#x}")
    judge("G1 app cadence", "T1-10 (b)", "app keep-alive cadence (RingConnection.kt) for 69 01/03/0b, 90 s at 500 ms "
          "ticks: the session reaches tick 51 and sends a result frame (h1: restarted by every keep-alive)",
          got, expect_bug(), rnd)
    h1_reached = CADENCE.get("h1") and any(r["max_tick"] >= 51 for r in CADENCE["h1"].values())
    print("      T1-10(b) DECISION:", "DROP (b): h1 reaches tick 51 under the app's cadence" if h1_reached else
          "KEEP (b): h1 never reaches tick 51 under the app's cadence")



# ============================================================================== review fixes (2026-12-18, fix-log-rev2)
OVL_USERS = (0x10, 0x80, 0x100, 0x200, 0x1000)
OVL_TYPES = (0x00, 0x01, 0x03, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x06)
OVL_PATHS = ("value", "novalue", "notworn", "6a", "new69_01", "new69_0c")


def a7b_overlap(rings):
    """Review brick F2 (§6.2 audit with an automatic user already open): each automatic user U (0x10 HR, 0x80 SpO2,
    0x100 HRV, 0x200 stress, 0x1000 temperature) is opened first through the firmware's own hr_open 0x833f78, then a
    69 session of type t runs one end path (value, no value, not worn at 20, 6a t at 20, new 69 01 at 20, new 69 0c
    at 20), then U is closed through hr_close 0x833f5e (the automatic run's own end): no fault, no 69 timer left
    after 300 ticks, user mask 0 at the end. (Port of out/v1/review2/brick/overlap.py.)"""
    got, rnd = {}, {}
    for l, R in rings.items():
        bad, nr, runs, cuts = [], 0, 0, 0
        for U in OVL_USERS:
            for t in OVL_TYPES:
                for p in OVL_PATHS:
                    R.reset()
                    R.call(0x833F78, U)
                    R.send(R.frame(0x69, t, 12 if t in (0x0D, 0x0E) else 1, 0))
                    cut, k = None, 0
                    while R.running69() and k < 300:
                        k += 1
                        worn = not (p == "notworn" and k >= 20)
                        R.set_hr(state=2 if p == "value" else 1, bpm=75 if p == "value" else 0, worn=worn)
                        if k == 20 and p == "6a":
                            R.send(R.frame(0x6A, t))
                        elif k == 20 and p == "new69_01":
                            R.send(R.frame(0x69, 0x01, 1, 0))
                        elif k == 20 and p == "new69_0c":
                            R.send(R.frame(0x69, 0x0C, 1, 0))
                        else:
                            R.tick69()
                        if cut is None and not (R.mask & U):
                            cut = k
                    still = R.running69()
                    R.call(0x833F5E, U)
                    runs += 1
                    nr += len(R.rand_calls)
                    cuts += cut is not None
                    why = []
                    if R.faults:
                        why.append(("fault", R.faults[:1]))
                    if still:
                        why.append(("69 timer still running", k))
                    if R.mask:
                        why.append(("mask", hex(R.mask)))
                    if why:
                        bad.append((hex(U), hex(t), p, why))
        got[l] = (not bad, (len(bad), bad[:8], f"{runs} runs; automatic user cleared early (data loss, vendor) in "
                                                f"{cuts}"))
        rnd[l] = nr
        print(f"      A7b {l}: {runs} runs, {len(bad)} wrong, {cuts} cut short, rand {nr}")
    judge("A7b overlap audit", "§6.2 audit (review F2)", "automatic user open first, then 69 types x 6 end paths, "
          "then the user's own close: no fault, no 69 timer left, mask 0", got, expect_bug(), rnd)


def c3_stale_join(rings):
    """Review honesty F1 (T1-1 review fix 0x8359ae): hr_get_bpm gives 0 without a lock, also after a WARM join.
    (a) user 0x4000 (live HR) open, lock 72 (bpm/last 72), lock lost; then 69 t (01/02/05/07/20/0c) runs to its end
    with no lock: no frame carries 72 and types 01/07/20 send status 03 at tick 60. (b) same start, then an automatic
    HR run (hr_auto_start 0x834694, user 0x10 joins warm) with no lock to its end: nothing non-zero stored."""
    def f(R):
        bad, nr = [], 0
        for st in (0, 1, 3):                   # the getter itself: no lock, last 72 -> 0; lock -> hr_bpm
            R.reset()
            R.set_hr(state=st, bpm=72, last=72)
            r0 = R.call(0x8359A6).ret
            R.set_hr(state=2, bpm=66, last=72)
            r2 = R.call(0x8359A6).ret
            if r0 != 0 or r2 != 66:
                bad.append(("hr_get_bpm", "state", st, "->", r0, "locked ->", r2))
        for t in (0x01, 0x02, 0x05, 0x07, 0x20, 0x0C):
            R.reset()
            R.call(0x833F78, 0x4000)
            R.set_hr(state=2, bpm=72, last=72, worn=True)
            R.set_hr(state=1, bpm=0, worn=True)
            s = Session(R, t, 1, 0, sensor=lambda R, n: R.set_hr(state=1, bpm=0, worn=True))
            nr += len(R.rand_calls)
            fr = [(n, f_) for n, f_ in s.frames]
            if any(f_[3] == 72 for n, f_ in fr):
                bad.append(("69", hex(t), "72 sent", [f_.hex() for n, f_ in fr if f_[3] == 72][:2]))
            st03 = [n for n, f_ in fr if f_[2] == 3]
            if t in (0x01, 0x07, 0x20) and st03 != [60]:
                bad.append(("69", hex(t), "status 03 at", st03))
            if s.still_running or R.faults:
                bad.append(("69", hex(t), "end", s.ticks, R.faults[:1]))
        R.reset()
        auto_env(R)
        R.e.w8(0x20BC64, 0)
        R.extra[0x831788] = lambda e: 30
        log = []
        R.extra[0x834558] = recorder(log, "hist")
        R.call(0x833F78, 0x4000)
        R.set_hr(state=2, bpm=72, last=72, worn=True)
        R.set_hr(state=1, bpm=0, worn=True)
        R.e.w8(0x20C0C8, 0)
        R.call(0x834694)
        started = HRT in R.timers
        n = 0
        while HRT in R.timers and n < 200:
            n += 1
            R.set_hr(state=1, bpm=0, worn=True)
            R.call(0x8345F8)
        nr += len(R.rand_calls)
        vals = [x[2] & 0xFF for x in log]
        if not started or any(vals) or HRT in R.timers or R.faults:
            bad.append(("auto HR", "started", started, "stored", vals, "ticks", n, R.faults[:1]))
        R.total_rand = nr
        return (not bad, bad)
    got, rnd = per_image(rings, f)
    judge("C3 warm join, lock lost", "T1-1 review fix (honesty F1)", "an earlier lock (72) is never sent or stored "
          "after a warm join without a lock: 69 frames carry no 72, status 03 at tick 60; the automatic HR run stores "
          "nothing non-zero", got, expect_bug(), rnd)

    def g(R):
        """cold automatic HR run: lock 72 at ticks 20-24 only (before T2-3's 30 s), none after: no non-zero value is
        stored while the state is not 2 (tier1/h1 read at tick 20 while locked: allowed)"""
        bad = []
        auto_env(R)
        R.e.w8(0x20BC64, 0)
        R.extra[0x831788] = lambda e: 30
        log, cur = [], {"state": 1}

        def hist(e):
            log.append((e.r(1) & 0xFF, cur["state"]))
            return "run"
        R.extra[0x834558] = hist
        R.e.w8(0x20C0C8, 0)
        R.call(0x834694)
        n = 0
        while HRT in R.timers and n < 200:
            n += 1
            if 20 <= n <= 24:
                cur["state"] = 2
                R.set_hr(state=2, bpm=72, last=72, worn=True)
            else:
                cur["state"] = 1
                R.set_hr(state=1, bpm=0, worn=True)
            R.call(0x8345F8)
        wrong = [(v, st) for v, st in log if v and st != 2]
        if wrong or HRT in R.timers or R.faults:
            bad.append(("stored", log, "ticks", n, R.faults[:1]))
        return (not bad, bad)
    got, _ = per_image(rings, g)
    judge("C3b lock lost before 30 s", "T1-1 review fix + T2-3", g.__doc__.strip(), got, expect_all(),
          {l: len(R.rand_calls) for l, R in rings.items()})


def b2d_temp_word(rings):
    """Review honesty F4, T1-6 (a) as reworked in the second fix round: ctx+0x34 is set to 0 right before each
    block's read (0x83579c bl 0x8357b0), no longer at the store. Block 1 stores T=330 (1.0: byte 130; h1: remapped,
    byte 166, word 330); then the next run's start clears the value byte and a block whose real temp_read_ntc
    0x835362 writes nothing (dev+0xd = 0) must store nothing: value byte stays 0, ctx+0x34 = 0 (h1 stores 166 again
    and keeps the word 330)."""
    def f(R):
        R.e.w8(V_TEMP, 0)
        R.e.w16(HR, 0x1000)
        hrproc(R, mode=0, status=2, hr=70, temp=330)
        first, word1 = R.e.u8(V_TEMP), R.e.u32(CTX + 0x34)
        R.e.w8(V_TEMP, 0)                      # the next temperature start clears the value byte (0x834f6a)
        e = R.e
        e.mem_write(BUF, bytes(0x300))         # dev = BUF: dev+0xd = 0, so 0x835362 returns without writing
        e.w8(BUF + 0x9C + 0xA, 1)
        e.w32(CTX + 0xC, BUF)
        e.w8(CTX + 9, 0)
        ex = {0x83719E: lambda e: 0, 0x83714E: lambda e: 2, 0x837200: lambda e: 1, 0x8371F2: lambda e: 1,
              0x8350C4: lambda e: 0, 0x835224: lambda e: 0, 0x82A76A: lambda e: 0, 0x838720: lambda e: 0,
              0x82C836: lambda e: 0, 0x840454: lambda e: 0, 0x83F404: lambda e: 0, 0x83AB4C: lambda e: 0,
              0x83526C: lambda e: 70, 0x83ACA0: lambda e: 0xFFFFFFFF}
        R.call(0x83557C, 0, 0, extra=ex)
        second, word2 = R.e.u8(V_TEMP), R.e.u32(CTX + 0x34)
        ok = first == 130 and second == 0 and word2 == 0 and not R.faults and not R.rand_calls
        return (ok, f"block 1 byte {first} word {word1}; block 2 (no read) byte {second} word {word2}; "
                    f"faults {R.faults[:1]}")
    got, _ = per_image(rings, f)
    judge("B2d temp word consumed", "T1-6 (a) review fix (honesty F4)", "an old run's temperature word is never stored "
          "again when the read writes nothing", got, expect_bug(), {l: len(R.rand_calls) for l, R in rings.items()})


def b2e_c5_word(rings):
    """Recheck N1 (second fix round): the c5 raw frame (doc 05 §7.3) carries the temperature word as on h1. Raw-stream
    flag 0x208c4b = 1, user 0x1000 open, mode 0, HR 70; the read 0x835362 is a stand-in that writes this block's
    T x10 (run A: 330, 331, 332; run B, the next run: 340, 341); the sender 0x82a76a records the c5 payload. The
    c5 loop 0x835618 runs before the read in the same call, so block k's frame carries block k-1's read. Pass: the c5
    T10 per block equals h1's (same frames), blocks 2-3 of each run carry the previous block's read of this run, and
    the stored byte is this block's value. Printed: the first c5 frame of run B carries run A's last read on every
    image here, because this test sets the mask directly and so skips hr_module_start, where the third fix round
    clears the word (B2f tests that path)."""
    seen = {}

    def block(R, sent, temp):
        e = R.e
        e.mem_write(BUF, bytes(0x300))
        e.w8(BUF + 0x9C + 0xA, 1)
        e.w32(CTX + 0xC, BUF)
        e.w8(CTX + 9, 0)
        e.w8(SYS + 3, 1)

        def tmp(e):
            e.w32(CTX + 0x34, temp & 0xFFFFFFFF)
            return 0

        def snd(e):
            sent.append((e.r(0), bytes(e.mem_read(e.r(1), e.r(2)))))
            return 0
        ex = {0x83719E: lambda e: 0, 0x83714E: lambda e: 2, 0x837200: lambda e: 1, 0x8371F2: lambda e: 1,
              0x8350C4: lambda e: 0, 0x835224: lambda e: 0, 0x82A76A: snd, 0x838720: lambda e: 0,
              0x82C836: lambda e: 0, 0x840454: lambda e: 0, 0x83F404: lambda e: 0, 0x83AB4C: lambda e: 0,
              0x83526C: lambda e: 70, 0x835362: tmp, 0x83ACA0: lambda e: 0xFFFFFFFF}
        R.call(0x83557C, 0, 0, extra=ex)

    def f(R):
        R.e.w16(HR, 0x1000)
        out = []
        for run, temps in (("A", (330, 331, 332)), ("B", (340, 341))):
            R.e.w8(V_TEMP, 0)                  # the temperature start clears the value byte (0x834f6a)
            for k, t in enumerate(temps):
                sent = []
                block(R, sent, t)
                c5 = [p for op, p in sent if op == 0xC5]
                out.append((run, k + 1, t, [p[0] | p[1] << 8 for p in c5], R.e.u8(V_TEMP)))
        seen[R.label] = out
        bad = []
        for run, k, t, c5, b in out:
            if k >= 2 and (len(c5) != 1 or c5[0] != t - 1):
                bad.append((run, k, "c5", c5, "want", t - 1))
        R.total_rand = len(R.rand_calls)
        return (not bad and not R.faults and not R.rand_calls, f"{out} {bad} faults {R.faults[:1]}")
    got, rnd = per_image(rings, f)
    h1c5 = [(r, k, c5) for r, k, t, c5, b in seen.get("h1", [])]
    for l in got:
        if l != "h1":
            same = [(r, k, c5) for r, k, t, c5, b in seen[l]] == h1c5
            got[l] = (got[l][0] and same, f"{got[l][1]} c5 same as h1: {same}")
    judge("B2e c5 word", "T1-6 (a) second fix round (recheck N1)", "the c5 raw frame carries this run's temperature "
          "word as on h1 (block k: block k-1's read)", got, expect_all(), rnd)
    print("      per image (run, block, read, c5 T10, stored byte):", seen)


def c5_block(R, sent, temp):
    """One mode-0 block with the raw-stream flag on (as B2e): the read 0x835362 writes temp; c5 payloads go to sent."""
    e = R.e
    e.mem_write(BUF, bytes(0x300))
    e.w8(BUF + 0x9C + 0xA, 1)
    e.w32(CTX + 0xC, BUF)
    e.w8(CTX + 9, 0)
    e.w8(SYS + 3, 1)

    def tmp(e):
        e.w32(CTX + 0x34, temp & 0xFFFFFFFF)
        return 0

    def snd(e):
        sent.append((e.r(0), bytes(e.mem_read(e.r(1), e.r(2)))))
        return 0
    ex = {0x83719E: lambda e: 0, 0x83714E: lambda e: 2, 0x837200: lambda e: 1, 0x8371F2: lambda e: 1,
          0x8350C4: lambda e: 0, 0x835224: lambda e: 0, 0x82A76A: snd, 0x838720: lambda e: 0,
          0x82C836: lambda e: 0, 0x840454: lambda e: 0, 0x83F404: lambda e: 0, 0x83AB4C: lambda e: 0,
          0x83526C: lambda e: 70, 0x835362: tmp, 0x83ACA0: lambda e: 0xFFFFFFFF}
    R.call(0x83557C, 0, 0, extra=ex)


def b2f_c5_first(rings):
    """Third fix round (recheck-rev2b S2), T1-6 (a): the temperature user 0x1000 is opened and closed through the
    firmware's own hr_open 0x833f78 / hr_close 0x833f5e (the harness runs hr_module_start / hr_module_stop from the hub
    queue). Case "cold": 0x1000 alone (cold start, close stops the module); case "join": HR user 0x10 runs and 0x1000
    joins and leaves twice. Run A reads 330, 331, 332; run B reads 340, 341. Pass (1.0): every run's first c5 frame
    carries T10 = 0 (no value), blocks 2+ carry the previous read of the same run, the stored byte is this block's
    value, the mask after each close is right. h1: run B's first c5 frame carries run A's last read 332 (FAIL)."""
    seen = {}

    def f(R):
        out, bad = [], []
        for case in ("cold", "join"):
            R.reset()
            if case == "join":
                R.call(0x833F78, 0x10)
            for run, temps in (("A", (330, 331, 332)), ("B", (340, 341))):
                R.e.w8(V_TEMP, 0)              # the temperature start clears the value byte (0x834f6a)
                R.call(0x833F78, 0x1000)
                if not R.mask & 0x1000:
                    bad.append((case, run, "not open", hex(R.mask)))
                for k, t in enumerate(temps):
                    sent = []
                    c5_block(R, sent, t)
                    c5 = [p[0] | p[1] << 8 for op, p in sent if op == 0xC5]
                    out.append((case, run, k + 1, t, c5, R.e.u8(V_TEMP)))
                    want = 0 if k == 0 else t - 1
                    if c5 != [want]:
                        bad.append((case, run, k + 1, "c5", c5, "want", want))
                R.call(0x833F5E, 0x1000)
                if R.mask != (0x10 if case == "join" else 0):
                    bad.append((case, run, "mask after close", hex(R.mask)))
        seen[R.label] = out
        R.total_rand = len(R.rand_calls)
        return (not bad and not R.faults and not R.rand_calls, f"{bad} faults {R.faults[:1]}")
    got, rnd = per_image(rings, f)
    judge("B2f c5 first frame", "T1-6 (a) third fix round (recheck-rev2b S2)", "the first c5 frame of a temperature "
          "run (cold start and join, through hr_module_start) carries 0, not the previous run's read (h1: 332)",
          got, expect_bug(), rnd)
    print("      per image (case, run, block, read, c5 T10, stored byte):", seen)


# ===================================================================================================== group H
class SpO2Lib:
    """Stand-in for the SpO2 library entry 0x83aca0 (one call per sample pair) with h1's smoother arithmetic
    [V reading of 0x83aca0-0x83b0b0, fix-log-rev2b §2]: the smoother starts at 99 x 512 at every reset; from the
    250th sample since the reset it updates on every 25th sample, s += ((t x 512 - s) x 0x1c5 + 0x714) >> 11 (gain
    453/2048 and the rounding of the 0x83afec path), and returns s >> 9; every other call returns -1. The real reset
    0x83ab4c runs (so 1.0's strh clears the counter 0x20df0d) and this model resets with it. 25 samples per block, so
    one update per block from the 10th block after a reset [I: the real block size and sample rate]."""
    def __init__(self, true):
        self.true, self.block, self.log = true, 0, []
        self._zero()

    def _zero(self):
        self.s, self.samples, self.n = 99 * 512, 0, 0

    def reset(self, e):
        self._zero()
        self.log.append(("reset", self.block))
        return "run"

    def lib(self, e):
        self.samples += 1
        if self.samples >= 250 and self.samples % 25 == 0:
            self.s += ((self.true * 512 - self.s) * 0x1C5 + 0x714) >> 11
            self.n += 1
            self.log.append(("upd", self.block, self.n, self.s >> 9))
            return self.s >> 9
        return 0xFFFFFFFF


def lib_env(R, M):
    R.extra[0x83AB4C] = M.reset              # starts (hr_module_start 0x835ab0 / 0x835b14) reset the model too
    R.extra[0x83ACA0] = M.lib


def lib_block(R, M, status=2):
    """One 25-sample sensor block through hr_process with the real reset 0x83ab4c and the stand-in library."""
    M.block += 1
    e = R.e
    e.mem_write(BUF, bytes(0x300))
    e.w8(BUF + 0x9C + 0xA, 25)
    e.w32(CTX + 0xC, BUF)
    e.w8(SYS + 3, 0)
    ex = {0x83719E: lambda e: 0, 0x83714E: lambda e: status, 0x837200: lambda e: 1, 0x8371F2: lambda e: 1,
          0x8350C4: lambda e: 0, 0x835224: lambda e: 0, 0x82A76A: lambda e: 0, 0x838720: lambda e: 0,
          0x82C836: lambda e: 0, 0x840454: lambda e: 0, 0x83F404: lambda e: 0, 0x83526C: lambda e: 70,
          0x835362: lambda e: 0}
    return R.call(0x83557C, 0, 0, extra=ex)


def spo2_auto_lib(R, true, resets=(), limit=100, hold=False):
    """Hourly automatic SpO2 run (0x8343dc, tick 0x834378 each second) with one block per second; at each second in
    resets a block with status 3 (the library resets mid-run, 0x835808-0x835818) and then a valid block come before
    the tick (the valid block clears the not-worn flag, 0x835838). Returns stores [(tick, value, updates since the last
    reset)], end tick, model. hold: the counter 0x20df0d is set to 14 before every block (the count gate always open:
    the first-round build's behaviour, as a control on 1.0)."""
    R.reset()
    auto_env(R)
    M = SpO2Lib(true)
    lib_env(R, M)
    stores = []
    tick = [0]

    def rec(e):
        if e.r(0) & 0xFF:                   # spo2 store recorder 0x83433a: r0 = the value (as spo2_run)
            stores.append((tick[0], e.r(0) & 0xFF, M.n))
        return "run"
    R.extra[0x83433A] = rec
    R.call(0x8343DC)
    while 0x20C0B4 in R.timers and tick[0] < limit:
        tick[0] += 1
        if R.mask:
            if tick[0] in resets:
                lib_block(R, M, status=3)
            if hold:
                R.e.w8(CNT, N_SETTLE)
            lib_block(R, M)
        R.call(0x834378)
    return stores, tick[0], M


def h1_count_auto(rings):
    """R2-2 second fix round (review finding honesty F2, option (a)), automatic hourly SpO2 with the stand-in
    library. H1a no mid-run reset, true {70, 80, 90, 99}: stored once, within 1 point of the true value on 1.0 (test 1;
    h1 has no settle at all and stores the first update at tick 10: 95/94/97 for 70/80/90, so h1 FAILs). H1b resets at ticks 20 and 40, true 90: 1.0 stores nothing before 14 updates since the reset at 40, then
    a value within 1 of 90; h1 stores the first update after the tick-20 reset (97) at tick 31 (tests 2 and 4). H1c
    resets at 20, 35 and 48: fewer than 14 updates are left before tick 65, so 1.0 stores nothing (test 3); h1 stores
    97. H1d control: the same resets with the counter held at 14 (count gate always open = the first-round build) store
    at tick 31 a value from the 3rd update after the tick-20 reset (94 for true 90) on 1.0: the bias the count
    removes (test 4; h1: 97 at tick 10). Every run ends by tick 65 with the timer stopped and user 0x80 closed (test 5)."""
    seen = {}

    def ended(R, n):
        return n <= 65 and 0x20C0B4 not in R.timers and not (R.mask & 0x80)

    def a(R):
        bad, nr = [], 0
        for t in (70, 80, 90, 99):
            st, n, M = spo2_auto_lib(R, t)
            nr += len(R.rand_calls)
            seen[(R.label, "H1a", t)] = (st, n)
            if len(st) != 1 or abs(st[0][1] - t) > 1 or not ended(R, n) or R.faults:
                bad.append((t, st, n, hex(R.mask), R.faults[:1]))
        R.total_rand = nr
        return (not bad, bad)
    got, rnd = per_image(rings, a)
    judge("H1a SpO2 count, no reset", "R2-2 second fix round", "automatic SpO2, no mid-run reset, true 70/80/90/99: "
          "stored once within 1 point; ends by 65 and closes (h1: first update at tick 10)", got, expect_bug(), rnd)

    def b(R):
        st, n, M = spo2_auto_lib(R, 90, resets=(20, 40))
        R.total_rand = len(R.rand_calls)
        seen[(R.label, "H1b")] = (st, n)
        last_reset = max(blk for ev, blk, *x in M.log if ev == "reset")
        ok = (len(st) == 1 and abs(st[0][1] - 90) <= 1 and st[0][2] >= N_SETTLE and st[0][0] > 40
              and ended(R, n) and not R.faults and not R.rand_calls)
        return (ok, f"stores (tick, value, updates since reset) {st}; end {n}; last reset at block {last_reset}; "
                    f"mask {R.mask:#x}; faults {R.faults[:1]}")
    got, rnd = per_image(rings, b)
    judge("H1b SpO2 count, resets 20 and 40", "R2-2 second fix round (honesty F2)", "nothing stored until 14 updates "
          "after the last reset, then within 1 of true 90 (h1: 97 at tick 31)", got, expect_bug(), rnd)

    def c(R):
        st, n, M = spo2_auto_lib(R, 90, resets=(20, 35, 48))
        R.total_rand = len(R.rand_calls)
        seen[(R.label, "H1c")] = (st, n)
        ok = not st and ended(R, n) and n == 65 and not R.faults and not R.rand_calls
        return (ok, f"stores {st}; end {n}; updates after the last reset {M.n}; mask {R.mask:#x}")
    got, rnd = per_image(rings, c)
    judge("H1c SpO2 count, late reset", "R2-2 second fix round (honesty F2)", "fewer than 14 updates left before tick "
          "65: no value stored, stop at 65, 0x80 closed (h1: 97 stored)", got, expect_bug(), rnd)

    def d(R):
        st, n, M = spo2_auto_lib(R, 90, resets=(20, 40), hold=True)
        R.total_rand = len(R.rand_calls)
        seen[(R.label, "H1d")] = (st, n)
        ok = len(st) == 1 and st[0][1] - 90 > 1 and st[0][2] < N_SETTLE and ended(R, n) and not R.faults
        return (ok, f"stores (tick, value, updates since reset) {st}; end {n}")
    got, rnd = per_image(rings, d)
    judge("H1d control: count held open", "R2-2 second fix round (control)", "resets 20/40 with the counter held at 14: "
          "a value with fewer than 14 updates since the reset, more than 1 point above true 90, is stored: the bias "
          "is reproduced without the count",
          got, expect_all(), rnd)
    print("      stores (tick, value, updates since reset), end tick:", seen)


def spo2_live_lib(R, true, resets=(), limit=200, off_from=None):
    """`69 03` live session with the stand-in library: one block per 69 tick (reset seconds as in spo2_auto_lib).
    off_from: from that tick on every block has status 3 (contact lost for good). M.spo2[tick] = the SpO2 byte
    0x20c0b0 before that tick's 69 tick (third fix round). Returns frames [(tick, frame)], end tick, model."""
    R.reset()
    M = SpO2Lib(true)
    M.spo2 = {}
    lib_env(R, M)
    R.send(R.frame(0x69, 0x03, 1, 0))
    frames, k = [], 0
    while R.running69() and k < limit:
        k += 1
        if R.mask:
            if off_from is not None and k >= off_from:
                lib_block(R, M, status=3)
            else:
                if k in resets:
                    lib_block(R, M, status=3)
                lib_block(R, M)
        M.spo2[k] = R.e.u8(V_SPO2)
        for f in R.tick69():
            frames.append((k, f))
    return frames, k, M


def h2_count_live(rings):
    """R2-2 second fix round, live `69 03` with the stand-in library. H2a no reset, true 90: the frames of ticks 51-60
    carry 89-91 on 1.0 (test 1, live; h1 sends no frame at ticks 51-60 in this set-up, its vendor live path, see A4,
    so H2a is judged as a 1.0 test: h1 FAIL expected). H2b resets at ticks 15, 30 and 45 (the count never reaches 14): 1.0
    sends no value (frames 0 at 51-59, status 03 at tick 60); h1 sends the pulled value (test 3, live). The session
    closes by tick 61 with the user mask back to 0 (test 5)."""
    seen = {}

    def a(R):
        fr, n, M = spo2_live_lib(R, 90)
        R.total_rand = len(R.rand_calls)
        vals = [(k, f[2], f[3]) for k, f in fr if 51 <= k <= 60]
        seen[(R.label, "H2a")] = vals
        ok = (vals and all(89 <= v <= 91 and st != 3 for k, st, v in vals) and n <= 61 and not R.running69()
              and not R.mask and all(frame_ok(f) for _, f in fr) and not R.faults and not R.rand_calls)
        return (ok, f"(tick, status, value) {vals}; end {n}; mask {R.mask:#x}; faults {R.faults[:1]}")
    got, rnd = per_image(rings, a)
    judge("H2a SpO2 count live, no reset", "R2-2 second fix round", "69 03, true 90, no reset: frames at 51-60 carry "
          "89-91; closes by 61 (h1: no frame at 51-60, vendor path)", got, expect_bug(), rnd)

    def b(R):
        fr, n, M = spo2_live_lib(R, 90, resets=(15, 30, 45))
        R.total_rand = len(R.rand_calls)
        vals = [(k, f[2], f[3]) for k, f in fr if 51 <= k <= 60]
        seen[(R.label, "H2b")] = vals
        st03 = [k for k, st, v in vals if st == 3]
        ok = (st03 == [60] and all(v == 0 for k, st, v in vals) and n <= 61 and not R.running69() and not R.mask
              and all(frame_ok(f) for _, f in fr) and not R.faults and not R.rand_calls)
        return (ok, f"(tick, status, value) {vals}; end {n}; mask {R.mask:#x}; updates after the last reset {M.n}")
    got, rnd = per_image(rings, b)
    judge("H2b SpO2 count live, resets", "R2-2 second fix round (honesty F2)", "69 03 with resets at 15/30/45: no value "
          "(0 at 51-59, status 03 at 60); h1 sends the pulled value", got, expect_bug(), rnd)

    def c(R):
        fr, n, M = spo2_live_lib(R, 90, resets=(45,))
        R.total_rand = len(R.rand_calls)
        vals = [(k, f[2], f[3]) for k, f in fr if 51 <= k <= 60]
        seen[(R.label, "H2c")] = (vals, M.spo2.get(44), M.spo2.get(45))
        st03 = [k for k, st, v in vals if st == 3]
        ok = (M.spo2.get(44) == 90 and M.spo2.get(45) == 0 and M.n < N_SETTLE and st03 == [60]
              and all(v == 0 for k, st, v in vals) and n <= 61 and not R.running69() and not R.mask
              and all(frame_ok(f) for _, f in fr) and not R.faults and not R.rand_calls)
        return (ok, f"(tick, status, value) {vals}; 0x20c0b0 at 44 {M.spo2.get(44)}, after the reset at 45 "
                    f"{M.spo2.get(45)}; updates since the reset {M.n}; end {n}; mask {R.mask:#x}; faults {R.faults[:1]}")
    got, rnd = per_image(rings, c)
    judge("H2c SpO2 live, settled then one reset", "R2-2 third fix round (recheck-rev2b S1)", "69 03 settled (90 "
          "by tick 44), one status-3 block at 45, contact back: the reset clears the SpO2 byte, so 51-59 send 0 and "
          "tick 60 status 03 (fewer than 14 updates since the reset); 1.0 before the fix sent the pre-reset 90, h1 "
          "the pulled 97/95/94", got, expect_bug(), rnd)

    def d(R):
        fr, n, M = spo2_live_lib(R, 90, off_from=45)
        R.total_rand = len(R.rand_calls)
        vals = [(k, f[2], f[3]) for k, f in fr if k >= 45]
        seen[(R.label, "H2d")] = (vals, n)
        ok = (n <= 61 and not R.running69() and not R.mask and not [v for k, st, v in vals if v]
              and all(frame_ok(f) for _, f in fr) and not R.faults)
        return (ok, f"frames from 45 {vals}; end {n}; mask {R.mask:#x}; faults {R.faults[:1]}")
    got, rnd = per_image(rings, d)
    judge("H2d SpO2 live, contact lost for good", "R2-2 third fix round (session bound)", "69 03, status 3 on every "
          "block from tick 45: the session closes by tick 61 with the mask back to 0 and sends no value after the "
          "loss", got, expect_all(), rnd)
    print("      (tick, status, value) at 51-60:", seen)


WATCH = {}           # label -> {(pc, kind, addr, size)}


def watch_cnt(rings):
    """Group W set-up: a Unicorn read/write hook on 0x20df0c-0x20df0f of every image; accesses that touch
    0x20df0d-0x20df0f are kept with their PC (a strh at 0x20df0c counts: it writes 0x20df0d)."""
    for l, R in rings.items():
        WATCH[l] = set()

        def hook(uc, access, addr, size, value, ud, l=l):
            if addr + size > CNT and addr < CNT + 3:
                WATCH[l].add((uc.reg_read(UC_ARM_REG_PC), "w" if access == UC_MEM_WRITE else "r", addr, size))
        R.e.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, hook, begin=CNT - 1, end=CNT + 2)


def w1_cnt_watch(rings):
    """R2-2 second fix round, RAM proof (dynamic part): over every test run before this one in this process, h1 never
    reads or writes 0x20df0d-0x20df0f; 1.0 touches them only at the reset's strh 0x83ab72 (0x83ac26: no caller) and
    the count routine's ldrb 0x83afa6 / strb 0x83afae."""
    allowed = {(0x83AB72, "w", 0x20DF0C, 2), (0x83AC26, "w", 0x20DF0C, 2), (0x83AFA6, "r", CNT, 1),
               (0x83AFAE, "w", CNT, 1)}
    got = {}
    for l in rings:
        acc = WATCH.get(l, set())
        txt = sorted((hex(p), k, hex(a), n) for p, k, a, n in acc)
        if l == "h1":
            got[l] = (not acc, f"accesses {txt}")
        else:
            got[l] = (bool(acc) and acc <= allowed, f"accesses {txt}")
    judge("W1 counter RAM watch", "R2-2 second fix round (RAM proof)", "h1 never touches 0x20df0d-0x20df0f; 1.0 only "
          "at 0x83ab72 / 0x83afa6 / 0x83afae", got, {l: True for l in rings})
    print("      accesses per image:", {l: sorted((hex(p), k, hex(a), n) for p, k, a, n in WATCH.get(l, set()))
                                         for l in rings})


GROUPS = {"A": [a1_all_types, a2_duration, a3_stub_grid, a4_values, a5_leaks, a6_type06, a7_audit, a7b_overlap,
                a8_formulas_live],
          "B": [b1_hr_auto_tick, b1b_settle, b2_temperature, b2d_temp_word, b2e_c5_word, b2f_c5_first, b3_spo2_front,
                b4_spo2_auto,
                b5_stress, b6_hrv, b7_auto_hour],
          "C": [c1_module_start, c2_sleep_sites, c3_stale_join],
          "D": [d1_sleep_fill, d2_count_bound],
          "E": [e1_spo2_picks, e2_hrv_library, e3_bp_bs],
          "F": [f1_version],
          "G": [g1_app_cadence],
          "H": [h1_count_auto, h2_count_live],
          "W": [w1_cnt_watch]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--tests", default="")
    ap.add_argument("--json")
    ap.add_argument("--v11", action="store_true", help="run h1, full and the 1.1 build (v11) instead of h1, full, tier1; "
                    "1.1 is expected to give 1.0's result (differences are listed, not hidden)")
    a = ap.parse_args()
    if a.v11:
        IMAGES[2:] = [("v11", "RT09CR2_3.00.03_260929-v1.1.bin")]
        LABELS[:] = [l for l, _ in IMAGES]
    rings = {}
    for l, f in IMAGES:
        data, lab = checked_image(os.path.join(IMGDIR, f))
        assert lab == l, (lab, l)
        rings[l] = Ring(data, l)
        print(f"{l:6s} {f} sha256 {hashlib.sha256(data).hexdigest()}")
    watch_cnt(rings)
    t0 = time.time()
    for g, fns in GROUPS.items():
        if a.only and g not in a.only.split(","):
            continue
        for fn in fns:
            if a.tests and fn.__name__ not in a.tests.split(","):
                continue
            t1 = time.time()
            fn(rings)
            print(f"      ({fn.__name__}: {time.time() - t1:.0f} s)")
    bad = [r for r in RESULTS if not r["ok"]]
    print(f"\n{len(RESULTS) - len(bad)} of {len(RESULTS)} tests give the expected result on every image; "
          f"{len(bad)} do not ({time.time() - t0:.0f} s)")
    for l in LABELS:
        p = sum(r["got"][l] for r in RESULTS)
        print(f"  {l}: {p} pass, {len(RESULTS) - p} fail")
    if a.json:
        json.dump(RESULTS, open(a.json, "w"), indent=1, default=str)
    print("RESULT:", "PASS" if not bad else "FAIL")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
