"""test_emu.py FW -- behaviour tests of every patch, by running the original and the patched function side by side
in the Unicorn sandbox (emu.py). Nothing touches a ring; nothing runs on the host CPU.

    python -I test_emu.py STOCK/RT09CR2_3.00.03_260929.bin

Each scenario first checks that the ORIGINAL image behaves as the static analysis documented (this validates the
harness and the docs), then checks the patched image does exactly what the patch claims and nothing else.
Hardware (sensors, radio, flash, timers) is replaced by stubs, so these tests prove the logic of the changed
code, not sensor accuracy or radio timing.
"""
import sys, os, random, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fwbuild
from emu import Emu

RAND = 0x8267CC
HERE = os.path.dirname(os.path.abspath(__file__))
fails, passes = [], 0


def check(cond, msg, detail=""):
    global passes
    if cond:
        passes += 1
        print(f"[PASS] {msg}")
    else:
        fails.append(msg)
        print(f"[FAIL] {msg} {detail}")
    return cond


def build(orig, *patch_files):
    img = fwbuild.Image(orig)
    pats = []
    for p in patch_files:
        pats += fwbuild.parse_patch_file(os.path.join(HERE, "patches", p))
    img, _ = fwbuild.apply_patches(img, pats)
    img.recompute()
    return img.build()


def rand_stub(seed):
    rng = random.Random(seed)
    return lambda e: rng.randrange(0x7FFFFFFF)


# ------------------------------------------------------------------------------------------------ R1 SpO2
def t_spo2_set_result(orig_e, pat_e):
    """spo2_set_result 0x834308(v): stores the hourly SpO2 result byte at 0x20c0b0."""
    o_ok = p_ok = True
    for v in range(256):
        for name, e in (("orig", orig_e), ("patched", pat_e)):
            e.reset_ram()
            r = e.call(0x834308, v, stubs={RAND: lambda e: 1234567})          # 1234567 % 4 == 3
            got, nr = e.u8(0x20c0b0), len(r.called(RAND))
            if name == "orig":
                want = (93 + 3, 1) if v <= 93 else (min(v, 100), 0)
                o_ok &= (got, nr) == want and r.fault is None
            else:
                want = (0, 0) if v <= 69 else (min(v, 100), 0)
                p_ok &= (got, nr) == want and r.fault is None
    check(o_ok, "R1 spo2_set_result original: <=93 -> rand%4+93 (invented), 94-100 kept, >100 -> 100")
    check(p_ok, "R1 spo2_set_result patched: <=69 -> 0 (no value), 70-100 kept as measured, >100 -> 100, rand never")


def t_spo2_auto_tick(orig_e, pat_e):
    """spo2_auto_tick 0x834378: counter 0x20c0b1, result 0x20c0b0; at tick 65 with no result the original invents
    one. Run 70 ticks with no reading; then run with a real 85 % reading."""
    STORE, CLOSE, TSTOP = 0x83433A, 0x833F5E, 0x829E30
    out = {}
    for name, e in (("orig", orig_e), ("patched", pat_e)):
        for scen in ("none", "real85"):
            e.reset_ram()
            log = []
            stubs = {RAND: lambda e: 1234567, 0x835990: lambda e: 1,
                     STORE: lambda e: log.append(("store", e.r(0))),
                     CLOSE: lambda e: log.append(("close", e.r(0))),
                     TSTOP: lambda e: log.append(("timer_stop", e.r(0)))}
            for tick in range(1, 71):
                if scen == "real85" and tick == 30:
                    e.call(0x834308, 85, stubs=stubs)                          # algorithm reports 85 %
                r = e.call(0x834378, stubs=stubs)
                if r.fault:
                    log.append(("fault", r.fault))
                if any(x[0] == "store" for x in log) or ("close", 0x80) in log:
                    break
            out[name, scen] = (tick, log, len([1 for c in log if c[0] == "rand"]))
    t, log, _ = out["orig", "none"]
    stores = [v for k, v in log if k == "store"]
    check(len(stores) == 1 and 93 <= stores[0] <= 99 and t == 66,
          "R1 spo2_auto_tick original: no reading for 65 ticks -> invents rand%7+93 and stores it", f"{t} {log}")
    t, log, _ = out["patched", "none"]
    check(not any(k == "store" for k, v in log) and ("close", 0x80) in log and ("timer_stop", 0x20C0B4) in log
          and t == 65, "R1 spo2_auto_tick patched: no reading -> sensor closed, timer stopped at tick 65, nothing stored",
          f"{t} {log}")
    _, lo, _ = out["orig", "real85"]
    _, lp, _ = out["patched", "real85"]
    check([v for k, v in lo if k == "store"] == [96], "R1 original turns a real 85 % reading into 96 %", str(lo))
    check([v for k, v in lp if k == "store"] == [85], "R1 patched stores the real 85 % reading as 85 %", str(lp))


# ------------------------------------------------------------------------------------------------ R1 auto HR
def t_hr_auto_tick(orig_e, pat_e):
    """hr_auto_tick 0x8345f8: sweep HR value x lock x motion x mode flag x retry flag; differential."""
    STOP, STORE = 0x8347EC, 0x834558
    n = diff_ok = same_ok = 0
    bad = []
    pat_rand = o_low = o_high = 0
    for hr in range(256):
        for lock in (0, 1):
            for motion in (0, 50):
                for mode in (0, 2):
                    for retry in (0, 1):
                        res = {}
                        for name, e in (("orig", orig_e), ("patched", pat_e)):
                            e.reset_ram()
                            e.w16(0x20C0D8, 20)
                            e.w8(0x20C0C8, 1)
                            e.w8(0x20C0C9, retry)
                            e.w8(0x20BC64, mode)
                            e.w32(0x20C0D4, 0x12345678)
                            r = e.call(0x8345F8, stubs={
                                RAND: lambda e: 7, 0x8359A0: lambda e: 2, 0x8359A6: lambda e, h=hr: h,
                                0x831A16: lambda e, l=lock: l, 0x831788: lambda e, m=motion: m,
                                STOP: lambda e: None, STORE: lambda e: None})
                            res[name] = r
                        o, p = res["orig"], res["patched"]
                        n += 1
                        o_st = [c[1][1] & 0xFF for c in o.calls if c[0] == STORE]
                        p_st = [c[1][1] & 0xFF for c in p.calls if c[0] == STORE]
                        p_stop = any(c[0] == STOP for c in p.calls)
                        o_rand = bool(o.called(RAND))
                        pat_rand += bool(p.called(RAND))
                        if o.fault or p.fault:
                            bad.append((hr, lock, motion, mode, retry, o.fault, p.fault))
                        elif not o_rand:
                            if [c[:2] for c in o.calls] == [c[:2] for c in p.calls] and o.ram_writes == p.ram_writes:
                                same_ok += 1
                            else:
                                bad.append(("differs without rand", hr, lock, motion, mode, retry))
                        else:
                            if hr < 40:
                                o_low += 1
                                ok = o_st == [47] and p_st == [] and p_stop
                            else:
                                o_high += 1
                                ok = o_st == [102] and p_st == [hr]
                            diff_ok += ok
                            if not ok:
                                bad.append(("rand case", hr, lock, motion, mode, retry, o_st, p_st))
    check(not bad, f"R1 hr_auto_tick: {n} combinations run, no faults or unexpected differences", str(bad[:5]))
    check(o_low > 0 and o_high > 0, f"R1 hr_auto_tick original invents values: {o_low} cases HR<40 -> rand%10+40, "
          f"{o_high} cases HR>120 at rest -> rand%10+95")
    check(diff_ok == o_low + o_high and pat_rand == 0,
          "R1 hr_auto_tick patched: HR<40 -> stop without storing; HR>120 -> real value stored; rand never called")
    check(same_ok == n - o_low - o_high, f"R1 hr_auto_tick: the other {same_ok} cases behave identically "
          "(same calls, same RAM writes)")


# ------------------------------------------------------------------------------------------------ R1 stress/HRV/temp
TICKS = {
    # name: tick fn, counter, value byte, store fn, close user, timer struct, keep range (patched), orig range
    "stress": (0x834ACA, 0x20C0EE, 0x20C0EC, 0x834A30, 0x200, 0x20C0F0, range(1, 101), range(20, 66)),
    "hrv": (0x834C54, 0x20C101, 0x20C103, 0x834BBC, 0x100, 0x20C0F8, range(1, 201), range(30, 51)),
}


def run_ticks(e, fn, stubs, n, stop_when):
    """stubs: {addr: fn | None}; None means 'capture': the call is stubbed out and logged as ("store", r0)."""
    log = []
    captured = {a for a, f in stubs.items() if f is None}
    st = {a: (f if f is not None else (lambda e: None)) for a, f in stubs.items()}
    for k, tag in ((0x829E30, "timer_stop"), (0x833F5E, "close"), (RAND, "rand")):
        old = st.get(k)
        st[k] = (lambda e, t=tag, o=old: (log.append((t, e.r(0))), o(e) if o else None)[1])
    for t in range(n):
        r = e.call(fn, stubs=st)
        if r.fault:
            log.append(("fault", r.fault))
        log += [("store", c[1][0]) for c in r.calls if c[0] in captured]
        if stop_when(log):
            break
    return log


def t_ticks(orig_e, imgs):
    for name, (fn, cnt, val, store, user, timer, keep, orig_keep) in TICKS.items():
        pat_e = imgs[name]
        bad_o, bad_p = [], []
        for v in range(256):
            res = {}
            for which, e in (("orig", orig_e), ("patched", pat_e)):
                e.reset_ram()
                e.w8(cnt, 50)
                e.w8(val, v)
                res[which] = run_ticks(e, fn, {RAND: lambda e: 1234567, 0x835990: lambda e: 1, store: None}, 1,
                                       lambda l: True)
            o, p = res["orig"], res["patched"]
            ostore = [x[1] for x in o if x[0] == "store"]
            if v in orig_keep:
                ok_o = ostore == [v]
            elif v == 0 and name == "hrv":        # HRV keeps waiting until tick 60 (covered below)
                ok_o = o == []
            elif v == 0:                         # stress: invents a value now, stores it next tick
                ok_o = ostore == [] and any(x[0] == "rand" for x in o)
            else:
                ok_o = ostore == [30 + 1234567 % 20]
            if not ok_o:
                bad_o.append((v, o))
            pstore = [x[1] for x in p if x[0] == "store"]
            closed = ("close", user) in p and ("timer_stop", timer) in p
            if v == 0 and name == "hrv":
                ok_p = p == []
            else:
                ok_p = not any(x[0] == "rand" for x in p) and closed and pstore == ([v] if v in keep else [])
            if not ok_p:
                bad_p.append((v, p))
        check(not bad_o, f"R1 {name} original: {orig_keep.start}-{orig_keep.stop - 1} stored, anything else replaced "
              "by rand%20+30", str(bad_o[:3]))
        check(not bad_p, f"R1 {name} patched: {keep.start}-{keep.stop - 1} stored as measured; 0 or out of range -> "
              "stopped without storing; rand never called (all 256 values)", str(bad_p[:3]))
        # never any reading: the original invents one, the patched stops
        res = {}
        for which, e in (("orig", orig_e), ("patched", pat_e)):
            e.reset_ram()
            res[which] = run_ticks(e, fn, {RAND: lambda e: 1234567, 0x835990: lambda e: 1, store: None}, 90,
                                   lambda l: any(x[0] == "close" for x in l))
        o, p = res["orig"], res["patched"]
        check([x[1] for x in o if x[0] == "store"] == [37] and [x[1] for x in p if x[0] == "store"] == []
              and ("close", user) in p,
              f"R1 {name}, no reading at all: original stores an invented 37; patched closes without storing",
              f"{o[-4:]} / {p[-4:]}")
    # temperature: never a reading
    res = {}
    for which, e in (("orig", orig_e), ("patched", imgs["temp"])):
        e.reset_ram()
        log = run_ticks(e, 0x834EC8, {RAND: lambda e: 1234567, 0x835990: lambda e: 1, 0x834EAA: None,
                                      0x834DF0: None}, 90, lambda l: any(x[0] == "close" or x == ("store", 361)
                                                                         for x in l))
        res[which] = log
    o, p = res["orig"], res["patched"]
    check(("store", 361) in o, "R1 temperature original: no reading by tick 50 -> sets 36.1 C (361)", str(o[-4:]))
    check(not any(x[0] == "store" for x in p) and ("close", 0x1000) in p and ("timer_stop", 0x20C10C) in p
          and not any(x[0] == "rand" for x in p),
          "R1 temperature patched: no reading -> closed and timer stopped, nothing set or stored", str(p[-4:]))
    # temperature with a reading: identical
    res = {}
    for which, e in (("orig", orig_e), ("patched", imgs["temp"])):
        e.reset_ram()
        e.w8(0x20C10A, 20)
        e.w8(0x20C108, 1)
        r = e.call(0x834EC8, stubs={0x835990: lambda e: 1, 0x834DF0: lambda e: None})
        res[which] = ([c[:2] for c in r.calls], r.ram_writes)
    check(res["orig"] == res["patched"], "R1 temperature with a reading: identical in both images")


# ------------------------------------------------------------------------------------------------ R2 SpO2 mode
def t_spo2_mode(orig_e, pat_e):
    """spo2_run_algorithm 0x835b9a(ctx): mode argument (r2) given to the SpO2 library 0x83aca0."""
    res = {}
    for name, e in (("orig", orig_e), ("patched", pat_e)):
        for flag in (0, 1):
            e.reset_ram()
            ctx, buf = 0x218000, 0x218100
            e.w32(ctx + 0x0C, buf)
            e.w32(ctx + 0x18, 0xFFFFFFFF)
            e.w8(buf + 0x9C + 0x0A, 3)                     # 3 samples
            e.w8(0x20C11A, flag)
            r = e.call(0x835B9A, ctx, stubs={0x83ACA0: lambda e: 97})
            res[name, flag] = ([c[1][2] for c in r.calls if c[0] == 0x83ACA0], r.ret, r.fault)
    check(res["orig", 0][0] == [2, 2, 2] and res["orig", 1][0] == [1, 1, 1],
          "R2 original: background (flag 0) uses library mode 2, manual (flag 1) mode 1", str(res))
    check(res["patched", 0][0] == [1, 1, 1] and res["patched", 1][0] == [1, 1, 1]
          and res["patched", 0][1:] == res["orig", 0][1:],
          "R2 patched: mode 1 in both cases; result handling unchanged", str(res))


# ------------------------------------------------------------------------------------------------ R3 sleep
def t_sleep_stages(orig_e, pat_e):
    """sleep_fill_minutes 0x844c80(n): segments at 0x20ce1c (stage) / 0x20ce44 (minutes), count 0x20ce1b."""
    allok = True
    summary = {}
    for name, e in (("orig", orig_e), ("patched", pat_e)):
        for night, chunks in (("7h in 1-min steps", [1] * 420), ("7h in 30-min steps", [30] * 14),
                              ("9h mixed", [5, 17, 60, 3, 120, 45, 90, 200]), ("10 min nap", [10])):
            e.reset_ram()
            stubs = {RAND: rand_stub(42), 0x840E2C: "run"}
            stubs[0x840E2C] = lambda e: "run"
            fault = None
            for c in chunks:
                r = e.call(0x844C80, c, stubs=stubs)
                fault = fault or r.fault
            cnt = e.u8(0x20CE1B)
            st = list(e.mem_read(0x20CE1C, cnt))
            mins = list(e.mem_read(0x20CE44, cnt))
            total = sum(chunks)
            ok = fault is None and sum(mins) == total and cnt <= 40
            if name == "patched":
                ok &= set(st) <= {2} and all(m <= 255 for m in mins)
            allok &= ok
            summary[name, night] = (cnt, sorted(set(st)), fault)
            if not ok:
                print("   ", name, night, cnt, st, mins, fault)
    print("   segments/stages:", {f"{k[0]}:{k[1]}": v[:2] for k, v in summary.items()})
    check(any(len(v[1]) > 1 for k, v in summary.items() if k[0] == "orig"),
          "R3 original: one steady sleep gets a random mix of stage types")
    check(allok, "R3 patched: every asleep segment is type 2, minutes add up exactly, <= 40 segments, no faults "
          "(original also adds up)")


def t_sleep_nights(orig_e, pat_e):
    """sleep_record_add 0x844d0c(start_minute_of_day, minutes), the real entry point: two nights, the first with a
    20-minute wake-up. Checks that leftover generator minutes (0x20ce6c) never leak into the next session/night."""
    def night(e, day, chunks):
        out = []
        for start, n in chunks:
            r = e.call(0x844D0C, start, n, stubs={RAND: rand_stub(day), 0x840EF4: lambda e, d=day: d})
            out.append(r.fault)
        cnt = e.u8(0x20CE1B)
        return ([f for f in out if f], e.u16(0x20CE0E), list(e.mem_read(0x20CE1C, cnt)),
                list(e.mem_read(0x20CE44, cnt)), e.u8(0x20CE0D))
    n1 = [(1380, 30)] + [((1410 + 30 * i) % 1440, 30) for i in range(5)] + [((1560 + 20 + 30 * i) % 1440, 30)
                                                                           for i in range(8)]
    n2 = [(1350 + 30 * i) % 1440 for i in range(14)]
    n2 = [(s, 30) for s in n2]
    res = {}
    for name, e in (("orig", orig_e), ("patched", pat_e)):
        e.reset_ram()
        a = night(e, 100, n1)
        b = night(e, 101, n2)
        res[name] = (a, b)
    # night 1 = 14 x 30 = 420 asleep with a 20-minute wake-up; the next evening the firmware's new-night test
    # 0x844a9c keeps the same record and adds the 16 h gap as type-0 segments, then 420 more asleep minutes.
    ok = True
    for name, (a, b) in res.items():
        for label, (faults, start, st, mins, sessions), asleep in (("night 1", a, 420), ("+ next evening", b, 840)):
            sleep_mins = sum(m for t, m in zip(st, mins) if t in (2, 3, 4))
            good = not faults and sleep_mins == asleep and len(st) <= 40
            if name == "patched":
                good &= all(t in (0, 2, 5) for t in st)
            print(f"   {name} {label}: types {st}, minutes {mins}, asleep {sleep_mins}"
                  + (f" faults {faults}" if faults else ""))
            ok &= good
        st, mins = b[2], b[3]
        last_gap = max(i for i, t in enumerate(st) if t == 0)
        ok &= sum(mins[last_gap + 1:]) == 420
    check(ok, "R3 sleep_record_add, 2 sessions: asleep minutes add up in both images; patched uses only type 2 for "
          "sleep; after the wake-up and after the 16 h gap exactly 420 new minutes follow (no leftover leaks)")
    gaps = lambda r: [(t, m) for t, m in zip(r[1][2], r[1][3]) if t in (0, 5)]
    check(gaps(res["orig"]) == gaps(res["patched"]) and gaps(res["orig"]),
          f"R3 wake-up and gap segments are recorded identically in both images ({gaps(res['orig'])})")


# ------------------------------------------------------------------------------------------------ R10 adv
def t_adv_interval(orig_e, pat_e):
    """app_le_gap_init 0x82d514: compare every ROM call and its pointed-to data."""
    logs = {}
    for name, e in (("orig", orig_e), ("patched", pat_e)):
        e.reset_ram()
        r = e.call(0x82D514)
        logs[name] = (r.calls, r.fault)
    o, p = logs["orig"][0], logs["patched"][0]
    diffs = [(i, a, b) for i, (a, b) in enumerate(zip(o, p)) if a != b]
    vals = set()
    for i, a, b in diffs:
        if a[:2] != b[:2]:                      # register arguments themselves differ
            vals.add(("regs", a[1], b[1]))
        for k in a[2]:
            x, y = a[2][k], b[2][k]
            for j in range(0, 16, 2):           # every changed halfword in pointed-to data
                if x[j:j + 2] != y[j:j + 2]:
                    vals.add((x[j:j + 2].hex(), y[j:j + 2].hex()))
    check(logs["orig"][1] is None and logs["patched"][1] is None and len(o) == len(p),
          f"R10 app_le_gap_init runs to completion in both ({len(o)} ROM calls)", str(logs["orig"][1]))
    print(f"   {len(diffs)} ROM calls see different data; changed halfwords: {sorted(vals)}")
    check(diffs and vals == {("4006", "800c")},
          "R10 patched: only the two advertising-interval values change, 0x0640 (1000 ms) -> 0x0c80 (2000 ms)",
          str(vals))


# ------------------------------------------------------------------------------------------------ commands
FR = 0x218200
GATED1 = {0xBF, 0xC0, 0xCD, 0xCE, 0x0C, 0x0D, 0xFE}          # stage-1 debug opcodes the r4 draft closes


def frame(op, body):
    b = bytes([op]) + bytes(body) + bytes(14 - len(body))
    return b + bytes([sum(b) & 0xFF])


def payloads(op):
    rnd = random.Random(op)
    # "" ; address 0x826400 BE in bytes 1-4 + length 0x0010 (the c0/cd layout) ; sub 01 ; sub 02 ; random
    return [b"", bytes.fromhex("008264000010"), b"\x01", b"\x02", bytes(rnd.randrange(256) for _ in range(14))]


def run_cmd(e, fr):
    """One 16-byte frame through cmd6e40_dispatch_stage1 0x82b8a4, then stage 2 0x82c5a0 drains the queue.
    Replies are captured at cmd6e40_send_queue 0x82de44."""
    e.reset_ram()
    reps = []
    st = {0x82DE44: lambda e: reps.append(e.mem_read(e.r(0), 16))}
    e.mem_write(FR, fr)
    r1 = e.call(0x82B8A4, FR, stubs=st, max_steps=200000)
    r2 = e.call(0x82C5A0, stubs=st, max_steps=200000)
    calls = [c for c in r1.calls + r2.calls if c[0] != 0x82DE44]
    return {"replies": reps, "calls": calls, "writes": {**r1.ram_writes, **r2.ram_writes},
            "periph": r1.periph + r2.periph, "fault": (r1.fault, r2.fault)}


def sweep(e):
    return {(op, i): run_cmd(e, frame(op, pl)) for op in range(256) for i, pl in enumerate(payloads(op))}


def t_commands(orig_e, orig_sweep, images):
    n = len(orig_sweep)
    faults = sorted({hex(k[0]) for k, v in orig_sweep.items() if any(v["fault"])})
    check(True, f"command sweep: 256 opcodes x 5 payloads = {n} frames through stage 1 + stage 2")
    print(f"   original: frames that stop on a stub-related fault/timeout (same input -> compared like any other "
          f"outcome): {faults}")
    # documented facts, checked on the original
    o = orig_sweep
    check(o[(0x93, 0)]["replies"][1][1:15].rstrip(b"\0") .startswith(b"3.00.03_260929"),
          "original 93 reply carries version 3.00.03_260929")
    c0 = b"".join(r[1:15] for r in o[(0xC0, 1)]["replies"])
    want = orig_e.mem_read(0x826400, 8)
    check(want in c0, "original c0 00826400 0010 returns flash contents (first code bytes)", c0.hex())
    r181 = o[(0x18, 2)]
    check(bool(r181["fault"][1]) and "pc 0x0" in r181["fault"][1],
          "original 18 01 overwrites its return address and jumps to 0 (the documented stack overflow)",
          str(r181["fault"]))

    for label, e, allowed in images:
        s = sweep(e)
        diffs = sorted({k for k in s if s[k] != o[k]})
        bad = [k for k in diffs if not allowed(k, o[k], s[k])]
        check(not bad, f"{label}: {n - len(diffs)} of {n} frames behave identically; the {len(diffs)} that differ are "
              f"all expected ({sorted({hex(k[0]) for k in diffs})})", f"unexpected: {[(hex(a), b) for a, b in bad[:8]]}")
        yield label, s


def only_9_to_M(a, b):
    """True when every difference between two outcomes is a '9' (0x39) that became 'M' (0x4d), plus, in a 16-byte
    reply frame, the checksum byte moving by 0x14 per changed character."""
    def same_or_m(x, y):
        return all(p == q or (p, q) == (0x39, 0x4D) for p, q in zip(x, y))

    def frame_ok(x, y):
        k = sum(p != q for p, q in zip(x[:15], y[:15]))
        return same_or_m(x[:15], y[:15]) and (y[15] - x[15]) & 0xFF == (0x14 * k) & 0xFF

    def cmp(x, y):
        if isinstance(x, (bytes, bytearray)) and isinstance(y, (bytes, bytearray)) and len(x) == len(y):
            return same_or_m(x, y)
        if isinstance(x, dict) and isinstance(y, dict) and x.keys() == y.keys():
            return all(cmp(x[k], y[k]) for k in x)
        if isinstance(x, (list, tuple)) and isinstance(y, (list, tuple)) and len(x) == len(y):
            return all(cmp(p, q) for p, q in zip(x, y))
        if isinstance(x, int) and isinstance(y, int):
            return x == y or (x, y) == (0x39, 0x4D)
        return x == y
    ra, rb = a["replies"], b["replies"]
    return len(ra) == len(rb) and all(frame_ok(x, y) for x, y in zip(ra, rb)) and \
        all(cmp(a[k], b[k]) for k in a if k != "replies")


def unsupported(op):
    return frame(op | 0x80, b"\xee")


def r4_allowed(k, o, p):
    op, i = k
    if op in GATED1:      # must answer exactly like an unknown opcode, and do nothing else
        return p["replies"] == [unsupported(op)] and not any(p["fault"])
    if op == 0xC7:        # handler call skipped, no fault
        return not any(c[0] == 0x832E44 for c in p["calls"]) and not any(p["fault"])
    if op == 0x18 and payloads(op)[i][:1] == b"\x01":      # sub 01 now takes the plain path
        return not any(p["fault"]) and p["replies"] and p["replies"][0][:2] == b"\x18\x01"
    return False


def main():
    orig = open(sys.argv[1], "rb").read()
    E = lambda *p: Emu(build(orig, *p) if p else orig)
    o = E()
    t_spo2_set_result(o, E("drafts/r1-spo2-no-substitute.patch"))
    t_spo2_auto_tick(o, E("drafts/r1-spo2-no-substitute.patch"))
    t_hr_auto_tick(o, E("drafts/r1-hr-auto-no-substitute.patch"))
    t_ticks(o, {"stress": E("drafts/r1-stress-no-substitute.patch"), "hrv": E("drafts/r1-hrv-no-substitute.patch"),
                "temp": E("drafts/r1-temp-no-substitute.patch")})
    t_spo2_mode(o, E("drafts/r2-background-spo2-mode1.patch"))
    t_sleep_stages(o, E("drafts/r6-sleep-no-random-stages.patch"))
    t_sleep_nights(o, E("drafts/r6-sleep-no-random-stages.patch"))
    t_adv_interval(o, E("drafts/r10-adv-interval-2s.patch"))

    osw = sweep(o)
    tp = os.path.join(os.path.dirname(HERE), "out", "test-images", "RT09CR2_3.00.03_260929-mod1-deadbyte.bin")
    images = [("candidate test image (step 1, from disk)", Emu(open(tp, "rb").read()), lambda k, a, b: False),
              ("step 2 version mark", E("step2-version-mark.patch"), lambda k, a, b: only_9_to_M(a, b)),
              ("R4 debug gate", E("drafts/r4-debug-gate.patch"), r4_allowed)]
    results = dict(t_commands(o, osw, images))
    v = results["step 2 version mark"][(0x93, 0)]["replies"][1]
    check(b"3.00.03_26092M" in v, "step 2 image reports 3.00.03_26092M in the 93 reply", v.hex())
    r4 = results["R4 debug gate"]
    check(all(r4[(op, i)]["replies"] == [unsupported(op)] for op in GATED1 for i in range(5)),
          "R4: bf c0 cd ce 0c 0d fe answer {op|80, ee} for every payload")
    print(f"\n{passes} passed, {len(fails)} failed")
    print("RESULT:", "PASS" if not fails else "FAIL")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main()
