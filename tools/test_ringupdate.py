"""test_ringupdate.py -- offline tests of ringupdate.py (M1), the only writer: the image checks U1-U12 for both models
(E5), the write site and the DE5B state machine (I7-I15, U13-U32), faults and time limits, the watchdog, the 05
outcomes, arguments (the restored never-contact rule), privacy, records, session mode (dryrun E7, install with the
journal I1/I11/I14/I16/A5/H4), and the r12update shim. Ported from the private test_r12update.py (sections A-M: every
case that still applies) and the R09 cases of test_fwupdate.py.

CI part: pure-Python rings (fakering_py.PyRing) with synthetic images; no vendor code, no ring data.
LOCAL part (only with the paths given; skipped cleanly otherwise): installs through the vendors' own update code in
emu.py (R12: fakering_r12_ota.R12OtaRing with --r12-stock, and the built r12h1 / r12g2 images under --r12-images;
R09: fakering_ota.OtaRing with --r09-stock and the README rule 1 images from --r09-images), the ladder
(stock -> built -> stock) and the ring-side cases of the R12 vendor code.

    python -I -B tools/test_ringupdate.py [--quick] [--r12-stock P] [--r12-images DIR] [--r09-stock P]
        [--r09-images DIR]

--quick (the mutation loop) skips the LOCAL part and the slow watchdog cases. Exit 0 = every check passed.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fakebleak                                            # noqa: E402

fakebleak.install()
import argparse, ast, asyncio, contextlib, hashlib, io, json, logging, re, shutil, signal, struct, tempfile  # noqa
import threading, time, types, warnings, _thread            # noqa: E402,E401

import fwbuild                                              # noqa: E402
import fwupdate                                             # noqa: E402
import fakering_py                                          # noqa: E402
import keepawake                                            # noqa: E402
import knownbuilds                                          # noqa: E402
import models                                               # noqa: E402
import ringlink                                             # noqa: E402
import ringupdate as ru                                     # noqa: E402
import sysble                                               # noqa: E402

QUICK = "--quick" in sys.argv
PASSES, FAILS, SCREEN = [0], [], []
TMP = tempfile.mkdtemp(prefix="ringupdate-test-")
A1, A2, A3, A9 = "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02", "AA:BB:CC:DD:EE:03", "AA:BB:CC:DD:EE:09"
DEAD = bytes.fromhex("deadbeef1234abcd")
HARD = []
ringlink._hard_exit = HARD.append
EXIT = ru.EXIT
PROD = {k: getattr(models, k) for k in dir(models) if k.isupper() and isinstance(getattr(models, k), (int, float))}
SHORT = dict(GATT_TIMEOUT=0.3, CONNECT_TIMEOUT=0.3, CONNECT_MARGIN=0.2, DISCONNECT_TIMEOUT=0.3, MTU_WAIT=0.1,
             OTA_REPLY_TIMEOUT=0.3, AFTER_05_WAIT=0.3, SCAN_SECONDS=2, SCAN_MARGIN=1, POLL=0.01)
for _k, _v in SHORT.items():
    setattr(models, _k, _v)
PROFILE = {"r12": ("COLMI R12_EE01", models.R12.hardware, models.R12.firmware[0]),
           "r09": ("R09_EE01", models.R09.hardware, models.R09.firmware[0])}


def check(cond, msg):
    if cond:
        PASSES[0] += 1
    else:
        FAILS.append(msg)
        print("FAIL", msg)


@contextlib.contextmanager
def patch(obj, **kw):
    old = {k: getattr(obj, k) for k in kw}
    for k, v in kw.items():
        setattr(obj, k, v)
    try:
        yield
    finally:
        for k, v in old.items():
            setattr(obj, k, v)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def write(name, data):
    p = os.path.join(TMP, name)
    with open(p, "wb") as f:
        f.write(data)
    return p


OLD = {k: fakering_py.synthetic_image(k, seed=1) for k in ("r09", "r12")}
NEW = {k: fakering_py.synthetic_image(k, seed=2) for k in ("r09", "r12")}
PNEW = {k: write(f"{k}-new.bin", v) for k, v in NEW.items()}
CHUNKS = -(-len(NEW["r12"]) // 0x400)
NFRAMES = CHUNKS + 5


def ring(k="r12", image=None, **kw):
    _n, hw, fw = PROFILE[k]
    kw.setdefault("hardware", hw)
    kw.setdefault("firmware", fw)
    return fakering_py.PyRing(k, fakering_py.inflash_of(image or OLD[k]), **kw)


def world(*entries):
    w = fakebleak.install(fakebleak.World(sysble.system()))
    for e in entries:
        w.add(e[0], name=e[1], address=e[2], trap=len(e) > 3 and e[3])
    return w


def ota_writes(r):
    """The complete DE5B frames the ring received."""
    return list(r.received)


class Run:
    pass


def base_argv(k="r12", image=None, nots=(A9,), name=None, address=A1, out=None):
    image = image or PNEW[k]
    with open(image, "rb") as f:
        s = sha(f.read())
    argv = ["--model", k, "--image", image, "--address", address, "--expect-name", name or PROFILE[k][0],
            "--expect-sha", s[:16], "--confirm", "synthetic test go", "--out", out or os.path.join(
                TMP, "runs", str(time.monotonic_ns())), "--scan-seconds", "2"]
    for a in nots:
        argv += ["--not-address", a]
    return argv


def finish_run(res, lines, out, k):
    res.text = "\n".join(lines)
    SCREEN.append(res.text)
    res.man = None
    d = os.path.join(out, k, "updates") if out else None
    if d and os.path.isdir(d) and os.listdir(d):
        res.dir = os.path.join(d, sorted(os.listdir(d))[-1])
        with open(os.path.join(res.dir, "manifest.json"), encoding="utf-8") as f:
            res.man = json.load(f)
    res.stop = (res.man or {}).get("stopped") or ""
    return res


def go(r, *extra, k="r12", entries=None, image=None, limit=60, argv=None, name=None, address=A1):
    """One real-path CLI run of ringupdate.run (active scan, selection, Link through fakebleak) against `r`."""
    w = world(*(entries if entries is not None else [(r, name or PROFILE[k][0], A1)]))
    argv = argv or base_argv(k, image, name=name, address=address)
    out = argv[argv.index("--out") + 1] if "--out" in argv else None
    lines = []
    res = Run()
    res.world, res.ring = w, r
    t0 = time.monotonic()
    try:
        res.rc = asyncio.run(asyncio.wait_for(ru.run(ru.parse(list(argv) + list(extra)), lines.append), limit))
    except (asyncio.TimeoutError, TimeoutError):
        res.rc = "TEST LIMIT"
    res.dt = time.monotonic() - t0
    return finish_run(res, lines, out, k)


def parse_rc(argv, model=None):
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            ru.parse(argv, model)
        return "ok", err.getvalue()
    except SystemExit as ex:
        SCREEN.append(err.getvalue())
        return ex.code, err.getvalue()


@contextlib.contextmanager
def console():
    """Capture stdout/stderr and undo what quiet_console() changes."""
    out, err = io.StringIO(), io.StringIO()
    root = logging.getLogger()
    saved = (root.handlers[:], root.level, sys.excepthook, threading.excepthook, sys.unraisablehook,
             logging.raiseExceptions, warnings.showwarning)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            yield out, err
    finally:
        root.handlers[:], root.level = saved[0], saved[1]
        sys.excepthook, threading.excepthook, sys.unraisablehook, logging.raiseExceptions = saved[2:6]
        logging.captureWarnings(False)
        warnings.showwarning = saved[6]
        SCREEN.append(out.getvalue() + err.getvalue())


def main_rc(argv):
    with console() as (out, err):
        try:
            rc = ru.main(argv)
        except SystemExit as ex:
            rc = ex.code
        except KeyboardInterrupt:
            rc = "uncaught KeyboardInterrupt"
    return rc, out.getvalue() + err.getvalue()


async def connected_updater(r, data, k="r12", expect=None, restart=False, subscribe=True, identity=True):
    w = world((r, PROFILE[k][0], A1))
    link = ringlink.Link(models.MODELS[k], w.entries[0][0], ringlink.Events(enabled=False), install=True)
    await link.connect()
    if identity:
        await link.identity()
        link.layout()
        if subscribe:
            await link.subscribe("de5b")
    up = ru.Updater(link, data, expect or sha(data), restart=restart, log=lambda _s: None)
    return link, up


# ------------------------------------------------------------------------------------------ A. image checks
def variant(k, mut, fix=True, base=None):
    b = bytearray(base or NEW[k])
    mut(b)
    if fix:
        img = fwbuild.Image(bytes(b))
        img.recompute()
        return img.build()
    return bytes(b)


def hdr_set(off, fmt, v):
    return lambda b: struct.pack_into(fmt, b, 0x50 + off, v)


def grow(n):
    def m(b):
        b.extend(bytes(n))
        struct.pack_into("<I", b, 0x58, struct.unpack_from("<I", b, 0x58)[0] + n)
    return m


def codes(k, data):
    return sorted({c for c, _t in ru.preflight(models.MODELS[k], data)[0]}, key=lambda c: int(c[1:]))


def t_preflight():
    for k in ("r12", "r09"):
        m = models.MODELS[k]
        p, facts = ru.preflight(m, NEW[k])
        check(p == [] and facts == {"sha256": sha(NEW[k]), "size": len(NEW[k]), "chunks": CHUNKS, "is_stock": False},
              f"A1 {k}: a synthetic image passes every check of U1-U12; facts")
        o = 0x50 + 0x400 + 0x800
        other = "r09" if k == "r12" else "r12"
        cases = [
            ("U1", "a file too short to parse", NEW[k][:100]),
            ("U1", "wrong wrapper magic", b"\x00" + NEW[k][1:]),
            ("U1", "wrapper sum32 wrong", NEW[k][:0xC] + bytes([NEW[k][0xC] ^ 1]) + NEW[k][0xD:]),
            ("U2", "another hardware string", variant(k, lambda b: b.__setitem__(slice(0x30, 0x50), (
                m.wrapper_hw[:-1] + "9").encode().ljust(32, b"\0")))),
            ("U2", "hardware string with bytes after its NUL", variant(k, lambda b: b.__setitem__(0x4F, 0x41))),
            ("U3", "another firmware string", variant(k, lambda b: b.__setitem__(0x10, ord("X")))),
            ("U3", "firmware string with bytes after its NUL", variant(k, lambda b: b.__setitem__(0x2F, 0x41))),
            ("U4", f"{m.mirror} inside the payload", variant(k, lambda b: b.__setitem__(slice(o, o + 4),
                                                                                        m.mirror.encode()))),
            ("U4", f"{m.mirror.lower()} in lower case", variant(k, lambda b: b.__setitem__(
                slice(o, o + 4), m.mirror.lower().encode()))),
            ("U5", "ic_type 0x0d", variant(k, hdr_set(0, "<B", 0x0D))),
            ("U5", "image id 0x2792", variant(k, hdr_set(4, "<H", 0x2792))),
            ("U5", "image base 0x826100", variant(k, hdr_set(0x28, "<I", 0x826100))),
            ("U5", "exe base 0x826404", variant(k, hdr_set(0x1C, "<I", 0x826404))),
            ("U6", "UUID changed", variant(k, lambda b: b.__setitem__(0x5C, b[0x5C] ^ 1))),
            ("U7", "ctrl_flag 0x0901 (not_ready pre-cleared)", variant(k, hdr_set(2, "<H", 0x0901))),
            ("U7", "ctrl_flag 0x0b81 (bit 9)", variant(k, hdr_set(2, "<H", 0x0B81))),
            ("U7", "ctrl_flag 0x0980", variant(k, hdr_set(2, "<H", 0x0980))),
            ("U8", "crc16 field 0x1234", variant(k, hdr_set(6, "<H", 0x1234))),
            ("U9", "stale digest", variant(k, lambda b: b.__setitem__(o, b[o] ^ 0xFF), fix=False)),
            ("U10", "total below 0x2800", variant(k, lambda b: (b.__delitem__(slice(0x50 + 0x400 + 0x1F00, None)),
                                                                 struct.pack_into("<I", b, 0x58, 0x1F00)))),
            ("U10", "header + payload past the app slot", variant(k, grow(0x24000))),
            ("U10", "payload_len shorter than the file", variant(k, hdr_set(8, "<I", len(NEW[k]) - 0x460), fix=False)),
            ("U11", "body over 0x235ad (inside the slot)", variant(k, grow(0x235AE - (len(NEW[k]) - 0x50)))),
            ("U12", "a BL into flash past the end", variant(k, lambda b: b.__setitem__(
                slice(o, o + 4), fwbuild.bl_encode(0x826000 + o - 0x50, 0x848000)))),
        ]
        for want, label, img in cases:
            got = codes(k, img)
            check(want in got, f"A2 {k} {want}: {label} -> refused ({got})")
        for want, i in {"U2": 3, "U3": 5, "U4": 7, "U6": 13, "U7": 14, "U8": 17, "U11": 22, "U12": 23}.items():
            check(codes(k, cases[i][2]) == [want], f"A3 {k} {want} alone refuses its mutant ({codes(k, cases[i][2])})")
        body0 = len(NEW[k]) - 0x50
        edge, over = variant(k, grow(0x235AD - body0)), variant(k, grow(0x235AE - body0))
        check(codes(k, edge) == [] and codes(k, over) == ["U11"], f"A3 {k} U11 boundary: 0x235ad passes, 0x235ae not")
        wrong_hw = variant(k, lambda b: b.__setitem__(slice(0x30, 0x50), models.MODELS[other].wrapper_hw.encode()
                                                      .ljust(32, b"\0")))
        check({"U2", "U4"} <= set(codes(k, wrong_hw)), f"A2 {k}: the other model's hardware string: U2 and U4")
        for flag in (0x0983, 0x0985, 0x0989, 0x09F1, 0x0D81, 0x0181, 0x2981):
            check(codes(k, variant(k, hdr_set(2, "<H", flag))) == ["U7"], f"A3 {k} U7 alone: ctrl_flag 0x{flag:04x}")
        check(set(codes(k, NEW[other])) >= {"U2", "U3", "U4"}, f"A4 {k}: the other model's image: U2, U3, U4")
        with patch(ru, DANGLING={**ru.DANGLING, k: lambda d: 1 / 0}):
            got = codes(k, NEW[k])
        check(got == ["U12"], f"A5 {k} U12: a crash of the branch checker counts as a refusal ({got})")
    r09fw = variant("r09", lambda b: b.__setitem__(slice(0x10, 0x30), b"RT09CR2_3.00.03_RL1.10".ljust(32, b"\0")))
    check("U3" in codes("r09", r09fw), "E5 R09 wrapper firmware is exactly RT09CR2_3.00.03_260929")
    r = ring()
    res = go(r, image=write("u11.bin", variant("r12", grow(0x235AE - (len(NEW["r12"]) - 0x50)))))
    check(res.rc == 18 and not res.world.scan_calls and "REFUSED U11" in res.text and res.man is None,
          f"A6 a refused image exits 18 before any scan ({res.rc})")
    argv = base_argv()
    argv[argv.index("--image") + 1] = os.path.join(TMP, "missing.bin")
    res = go(ring(), argv=argv)
    check(res.rc == 18 and "U1" in res.text, "A6 an unreadable image exits 18 (U1)")


# ------------------------------------------------------------------------------------------ D. faults
def t_reply_wait():
    """I12: the reply wait is exactly OTA_REPLY_TIMEOUT; E7: the dry run compares its frame count."""
    seen = []

    class Silent:
        async def next_frame(self, timeout):
            seen.append(timeout)
            raise ringlink.Stopped("I12", "timeout", "nothing")
    up = ru.Updater(Silent(), NEW["r12"], sha(NEW["r12"]), log=lambda _s: None)
    try:
        asyncio.run(up._reply(0x03))
        ex = None
    except ringlink.Stopped as e:
        ex = e
    check(ex is not None and ex.kind == "timeout" and seen == [models.OTA_REPLY_TIMEOUT],
          f"I12 the reply wait is OTA_REPLY_TIMEOUT ({seen})")
    _p, facts = ru.preflight(models.R12, NEW["r12"])
    quiet = lambda _s: None                                                    # noqa: E731
    ok = asyncio.run(ru.dry_run(NEW["r12"], facts, quiet))
    off = asyncio.run(ru.dry_run(NEW["r12"], dict(facts, chunks=facts["chunks"] + 1), quiet))
    check(ok == 0 and off == EXIT["stopped"], f"E7 a frame count that is not chunks + 5 is not a pass ({ok}, {off})")


def t_faults():
    for label, faults, want in (("dropped reply (03 #5)", (("drop", 6),), "no reply to 03 within"),
                                ("silent 03", (("silent", 3),), "no reply to 03 within"),
                                ("corrupt reply (03 #5)", (("corrupt", 6),), "bad length or CRC"),
                                ("duplicate reply (03 #5)", (("duplicate", 6),), "while no reply was pending")):
        r = ring(faults=faults)
        res = go(r)
        check(res.rc == 11 and want in res.text and want in res.stop and res.man["disconnect"] == "ok"
              and ru.STALE_NOTE in res.text and r.state == 3, f"D1 {label}: exit 11, '{want}' ({res.rc}, {res.stop})")
    check(ru.STALE_NOTE == "the ring may be left in OTA state 2, 3 or 4: safe, the old app runs", "D1 the note")
    r = ring(faults=(("unsolicited", 9, ringlink.cmd_frame(3)[:0] + fakering_py.ota_frame(3, b"\0")),))
    res = go(r)
    check(res.rc == 11 and ("queued" in res.stop or "no reply was pending" in res.stop) and r.state == 3,
          f"D1 a late copy of a reply between the pieces of a frame stops (I10) ({res.stop})")
    for seq in (3, CHUNKS):
        r = ring(faults=(("status", 3, seq - 1, 2),))
        res = go(r)
        n03 = sum(1 for f in r.received if f[1] == 3)
        check(res.rc == 11 and f"03 chunk {seq}/{CHUNKS}: status 2" in res.stop and n03 == seq
              and not any(f[1] in (4, 5) for f in r.received), f"D1 03 status 2 on chunk {seq}: no further frame")
    r = ring(faults=(("unsolicited", 3, fakering_py.ota_frame(3, DEAD)),))
    res = go(r)
    check(res.rc == 11 and DEAD.hex() in json.dumps(res.man) and DEAD.hex() not in res.text,
          "D2 an unsolicited frame between replies: exit 11; its bytes in the private manifest only")
    last_len = len(NEW["r12"]) - (CHUNKS - 1) * 0x400 + 8
    total_writes = 2 + (CHUNKS - 1) * 6 + -(-last_len // 180) + 2     # 07, 02, 03 x n in 180-byte pieces, 07, 04
    r = ring(faults=(("unsolicited", total_writes, fakering_py.ota_frame(4, b"\x03")),))
    res = go(r)
    check(res.rc == 11 and not any(f[1] == 5 for f in r.received) and "05 refused" not in res.text
          and ru.STALE_NOTE in res.text and res.man["sent_05"] is False,
          f"D2 a cmd-04 status-3 frame queued right before 05: stop before 05 ({res.stop})")
    r = ring(faults=(("cut_after_writes", 20),))
    res = go(r)
    check(res.rc == 11 and "write failed" in res.stop and [x for x in r.log if x[0] == "connect"] == [("connect",)]
          and r.state == 3 and ru.STALE_NOTE in res.text, "D3 link lost mid-transfer: exit 11, no reconnect")
    r = ring(faults=(("state", 3, 0x1000),))
    res = go(r)
    check(res.rc == 21 and "mid-update (OTA state 3)" in res.text and [f[1] for f in r.received] == [7]
          and res.man["mid_update"] == 3 and "charger" not in res.text, "D5 ring left mid-update: exit 21, only 07")
    r = ring(faults=(("state", 3, 0x1000),))
    res = go(r, "--restart-stale")
    check(res.rc == 0 and "restart: the ring is in OTA state 3" in res.text and r.boots,
          "D5 the same ring with --restart-stale (R12: restart proven): 02 restarts it, exit 0")
    for st in (2, 4):
        r = ring(faults=(("state", st, 0),))
        check(go(r, "--restart-stale").rc == 0, f"D5 state {st} with --restart-stale: exit 0")
    for st in (1, 5):
        r = ring(faults=(("state", st, 0),))
        res = go(r, "--restart-stale")
        check(res.rc == 21 and [f[1] for f in r.received] == [7], f"D5 state {st} with --restart-stale: refused")
    rc, err = parse_rc(base_argv("r09") + ["--restart-stale"])
    check(rc == 2 and "not proven" in err, "I11 --restart-stale on the R09 (restart not proven): refused")
    with patch(models, GATT_TIMEOUT=0.3):
        r = ring(faults=(("hang_write", 30),))
        res = go(r)
    check(res.rc == 11 and "a write took more than" in res.stop and res.man["disconnect"] == "ok" and r.state == 3,
          f"D8 hang_write: stopped at the write limit ({res.stop})")
    r = ring(faults=(("hang_connect",),))
    res = go(r)
    check(res.rc == 13 and not r.writes and res.man["connect_error"].startswith("I3"), "D8 hang_connect: exit 13")
    r = ring(faults=(("hang_subscribe",),))
    res = go(r)
    check(res.rc == 11 and not r.writes and "subscription" in res.stop, "D8 hang_subscribe: exit 11, nothing written")
    r = ring(faults=(("state", 2, 0), ("hang_disconnect",)))
    res = go(r)
    check(res.rc == 21 and res.man["disconnect"] == "failed (TimeoutError)" and res.dt < 10,
          "D8 a disconnect that never completes is ended by its limit")

    class SlowRing(fakering_py.PyRing):
        async def write(self, char, data, response):
            await asyncio.sleep(0.005)
            await super().write(char, data, response)
    r = SlowRing("r12", fakering_py.inflash_of(OLD["r12"]), hardware=PROFILE["r12"][1], firmware=PROFILE["r12"][2])
    with patch(models, OTA_SESSION_BASE=0.3, OTA_PER_FRAME=0.0):
        res = go(r)
    check(res.rc == 11 and res.stop == "the session deadline was reached" and res.man["disconnect"] == "ok"
          and ru.STALE_NOTE in res.text, f"D8 the session deadline ends a slow update ({res.stop})")
    r = ring(faults=(("refuse_05",),))
    res = go(r)
    check(res.rc == 22 and "05 refused by the ring" in res.text and res.man["after_05"] == "05 refused"
          and not r.boots and ru.NOT_CONFIRMED not in res.text and "expected: exit" not in res.text
          and "05 was refused by the ring: nothing was activated" in res.text, "D11 05 refused: exit 22")
    r = ring(faults=(("stay_after_05",),))
    res = go(r)
    check(res.rc == 23 and "no disconnect within" in res.text and ru.NOT_CONFIRMED in res.text,
          "D11 05 sent, no disconnect: exit 23")
    total = total_writes + 1
    for label, fr in (("another frame", fakering_py.ota_frame(4, DEAD[:4])),
                      ("cmd-04 status 3 with a bad CRC", bytes([0xBC, 4, 1, 0, 0, 0, 3])),
                      ("cmd-04 status 1", fakering_py.ota_frame(4, b"\x01")),
                      ("cmd-03 status 3", fakering_py.ota_frame(3, b"\x03")),
                      ("cmd-07 status 3", fakering_py.ota_frame(7, b"\x03"))):
        r = ring(faults=(("stay_after_05",), ("unsolicited", total, fr)))
        res = go(r)
        check(res.rc == 11 and "other than the 05 refusal" in res.stop and ru.AFTER_05_NOTE in res.text
              and ru.STALE_NOTE not in res.text and "05 refused by the ring" not in res.text
              and "expected: exit 19" in res.text, f"D11 {label} after 05: stop, '05 was sent (or may have been)'")

    async def after05(f):
        dl = ru.DryLink(lambda _s: None)
        dl.queue.append(("de5b", f))
        up = ru.Updater(dl, NEW["r12"], sha(NEW["r12"]), log=lambda _s: None)
        try:
            return await up._after_05()
        except ringlink.Stopped as ex:
            return "Stopped"
    got = {c: asyncio.run(after05(fakering_py.ota_frame(c, b"\x03"))) for c in (2, 3, 4, 5, 7, 0x93)}
    check(got[4] == "05 refused" and all(v == "Stopped" for c, v in got.items() if c != 4),
          f"D11 only cmd 04's status-3 frame is the 05 refusal ({got})")
    r = ring(faults=(("auth_error",),))
    res = go(r)
    check(res.rc == 13 and not r.writes and "never pairs" in res.text, "D12 a pairing request: exit 13")
    r = ring(faults=(("status", 2, 0, 1),))
    res = go(r)
    check(res.rc == 11 and "02 init: status 1" in res.stop and not any(f[1] == 3 for f in r.received),
          "D13 02 answered with a non-zero status: no 03")
    r = ring(faults=(("status", 4, 0, 1),))
    res = go(r)
    check(res.rc == 11 and "04 check: status 1" in res.stop and not any(f[1] == 5 for f in r.received)
          and ru.STALE_NOTE in res.text, "D13 04 non-zero: 05 never written")

    class ShortRing(fakering_py.PyRing):
        def _reply(self, cmd, payload):
            if cmd == 7 and self.state == 3:
                payload = payload[:2] + struct.pack("<I", self.written - 1)
            super()._reply(cmd, payload)
    r = ShortRing("r12", fakering_py.inflash_of(OLD["r12"]), hardware=PROFILE["r12"][1], firmware=PROFILE["r12"][2])
    res = go(r)
    check(res.rc == 11 and "after the data" in res.stop and not any(f[1] == 4 for f in r.received),
          "D13/I13 the 07 after the data shows one byte missing: stop before 04")
    class WrongReply(fakering_py.PyRing):
        def __init__(self, *a, how, **kw):
            super().__init__(*a, **kw)
            self.how = how

        def _reply(self, cmd, payload):
            if cmd == 3 and self.replies.get(3, 0) == 2:
                self.replies[3] = 3
                fr = fakering_py.ota_frame(4, payload) if self.how == "cmd" else fakering_py.ota_frame(3, b"\0\0")
                return self._notify(models.OTA_NOTIFY, fr)
            super()._reply(cmd, payload)
    for how, want in (("cmd", "not the reply to 03"), ("len", "a status reply of 2 bytes")):
        r = WrongReply("r12", fakering_py.inflash_of(OLD["r12"]), hardware=PROFILE["r12"][1],
                       firmware=PROFILE["r12"][2], how=how)
        res = go(r)
        n03 = sum(1 for f in r.received if f[1] == 3)
        check(res.rc == 11 and want in res.stop and n03 == 3,
            f"I12 a reply to 03 #3 with {how} wrong stops ({res.stop})")
    r = ring(faults=(("hang_read",),))
    res = go(r)
    check(res.rc == 14 and not r.writes, "D14 a DIS read that never completes: exit 14, nothing written")

    class DropAtRing(fakering_py.PyRing):
        def __init__(self, *a, at, **kw):
            super().__init__(*a, **kw)
            self.at = at

        def _reply(self, cmd, payload):
            if cmd == 3 and self.replies.get(3, 0) == self.at:
                self.replies[3] = self.at + 1
                return self._drop("test: drop while a reply is pending")
            super()._reply(cmd, payload)
    r = DropAtRing("r12", fakering_py.inflash_of(OLD["r12"]), hardware=PROFILE["r12"][1],
                   firmware=PROFILE["r12"][2], at=4)
    res = go(r)
    check(res.rc == 11 and "disconnected while the reply to 03" in res.stop, "D15 a drop while a reply is pending")


# ------------------------------------------------------------------------------------------ D. Ctrl-C, watchdog
def t_interrupt():
    class CtrlCRing(fakering_py.PyRing):
        def __init__(self, *a, at, **kw):
            super().__init__(*a, **kw)
            self.at = at

        async def write(self, char, data, response):
            await super().write(char, data, response)
            if self.n_writes == self.at:
                _thread.interrupt_main(signal.SIGINT)
                await asyncio.sleep(0.05)
    r = CtrlCRing("r12", fakering_py.inflash_of(OLD["r12"]), hardware=PROFILE["r12"][1],
                  firmware=PROFILE["r12"][2], at=30)
    world((r, PROFILE["r12"][0], A1))
    argv = base_argv()
    rc, text = main_rc(argv)
    out = argv[argv.index("--out") + 1]
    d = os.path.join(out, "r12", "updates")
    man = json.load(open(os.path.join(d, os.listdir(d)[0], "manifest.json"), encoding="utf-8"))
    check(rc == 20 and man["stopped"].startswith("interrupted") and man["disconnect"] == "ok"
          and ru.STALE_NOTE in text and ru.AFTER_05_NOTE not in text, f"D9 Ctrl-C mid-transfer: exit 20 ({rc})")
    total = 2 + (CHUNKS - 1) * 6 + -(-(len(NEW["r12"]) - (CHUNKS - 1) * 0x400 + 8) // 180) + 3
    r = CtrlCRing("r12", fakering_py.inflash_of(OLD["r12"]), hardware=PROFILE["r12"][1],
                  firmware=PROFILE["r12"][2], at=total, faults=(("stay_after_05",),))
    world((r, PROFILE["r12"][0], A1))
    rc, text = main_rc(base_argv())
    check(rc == 20 and ru.AFTER_05_NOTE in text and ru.STALE_NOTE not in text and "expected: exit 19" in text,
          f"D9 Ctrl-C after 05: exit 20, '05 was sent (or may have been)', the check hint ({rc})")

    class Err05(fakering_py.PyRing):
        async def write(self, char, data, response):
            await super().write(char, data, response)
            if data == fakering_py.ota_frame(5):
                raise OSError("the write response did not arrive (synthetic)")
    r = Err05("r12", fakering_py.inflash_of(OLD["r12"]), hardware=PROFILE["r12"][1], firmware=PROFILE["r12"][2],
              faults=(("stay_after_05",),))
    res = go(r)
    check(res.rc == 11 and ru.AFTER_05_NOTE in res.text and ru.STALE_NOTE not in res.text and res.man["sent_05"],
          "D11 the 05 write raises after the ring got it: '05 was sent (or may have been)'")
    lines, lines3 = [], []
    up = ru.Updater(ru.DryLink(lambda _s: None), NEW["r12"], sha(NEW["r12"]), log=lambda _s: None)
    up.sent_02 = up.sent_05 = True
    ru.emergency_save(up, {}, None, lines.append)
    ru.finish(up, {"stopped": "the session deadline was reached"}, None, lines.append, {})
    up3 = ru.Updater(ru.DryLink(lambda _s: None), NEW["r12"], sha(NEW["r12"]), log=lambda _s: None)
    up3.sent_02 = True
    ru.emergency_save(up3, {}, None, lines3.append)
    SCREEN.append("\n".join(lines + lines3))
    check(lines.count(ru.AFTER_05_NOTE) == 2 and ru.STALE_NOTE not in lines and lines3 == [ru.STALE_NOTE],
          "D10 the watchdog save and a deadline stop after 05 print the after-05 note; before 05 the OTA-state note")
    if QUICK:
        return

    class BlockRing(fakering_py.PyRing):
        def __init__(self, *a, at, secs, **kw):
            super().__init__(*a, **kw)
            self.at, self.secs = at, secs

        async def write(self, char, data, response):
            if self.n_writes + 1 == self.at:
                time.sleep(self.secs)
            await super().write(char, data, response)
    HARD.clear()
    r = BlockRing("r12", fakering_py.inflash_of(OLD["r12"]), hardware=PROFILE["r12"][1],
                  firmware=PROFILE["r12"][2], at=20, secs=1.6)
    with patch(models, OTA_WATCHDOG_EXTRA=0.0, OTA_SESSION_BASE=0.6, OTA_PER_FRAME=0.0, HARD_GRACE=0.3):
        res = go(r)
    check(HARD[:1] == [16] and res.stop == "ended by the watchdog" and "no end after 0.6 s" in res.text
          and res.text.index(ru.STALE_NOTE) < res.text.index("no end after 0.6 s"),
          f"D10 watchdog: a blocked loop is ended, the manifest saved first ({HARD}, {res.stop})")
    time.sleep(0.5)
    HARD.clear()

    class BlockClose(fakering_py.PyRing):
        async def disconnect(self):
            time.sleep(1.0)
            await super().disconnect()
    r = BlockClose("r12", fakering_py.inflash_of(OLD["r12"]), hardware="RT11CR_V9.9", firmware=PROFILE["r12"][2])
    with patch(models, DISCONNECT_TIMEOUT=0.1, CLOSE_GRACE=0.2, HARD_GRACE=0.1):
        res = go(r)
    check(HARD[:1] == [16] and res.rc == 14, f"D10 the watchdog is re-armed for the disconnect ({HARD})")
    time.sleep(0.5)
    HARD.clear()
    with patch(models, OTA_SESSION_BASE=0.3, OTA_PER_FRAME=0.0, OTA_WATCHDOG_EXTRA=0.0):
        res = go(ring(hardware="RT11CR_V9.9"))
        time.sleep(0.8)
    check(HARD == [] and res.rc == 14, "D10 the watchdog stands down when the run ends")
    HARD.clear()
    w = world((ring(), PROFILE["r12"][0], A1))

    def block(*a, **k):
        time.sleep(2.0)
        raise OSError("adapter gone")
    w.scan_error = None
    real = fakebleak.BleakScanner.discover
    fakebleak.BleakScanner.discover = staticmethod(lambda *a, **k: block())
    try:
        with patch(models, OTA_WATCHDOG_EXTRA=0.0, HARD_GRACE=0.2), patch(ringlink, scan_limit=lambda _s: 1.0):
            lines = []
            rc = asyncio.run(ru.run(ru.parse(base_argv()), lines.append))
    finally:
        fakebleak.BleakScanner.discover = real
    check(HARD[:1] == [16] and "no end after" in "\n".join(lines) and not w.clients,
          f"D10 a scan that blocks the loop is ended by the scan watchdog ({HARD}), nothing contacted")
    time.sleep(0.5)
    HARD.clear()

    async def blocked_run(args, log=print, ring=None, progress=None):
        time.sleep(0.8)
        return 0
    with patch(ru, run=blocked_run, whole_run_limit=lambda _a: 0.3), patch(models, HARD_GRACE=0.2):
        rc, text = main_rc(["--model", "r12", "--image", PNEW["r12"], "--dry-run"])
    check(HARD[:1] == [16] and "no end after 0.3 s" in text, f"D10 main()'s outer watchdog covers the run ({HARD})")
    time.sleep(0.3)
    HARD.clear()
    with patch(models, **{k: PROD[k] for k in ("SCAN_MARGIN", "OTA_SESSION_MAX", "DISCONNECT_TIMEOUT", "CLOSE_GRACE",
                                               "OTA_WATCHDOG_EXTRA")}):
        lim = ru.whole_run_limit(argparse.Namespace(scan_seconds=12.0))
    check(lim == (12 + 10) * 15 + 1 + 600 + 10 + 20 + 60, f"D10 the outer limit: scan + session cap + margins ({lim})")


# ------------------------------------------------------------------------------------------ E. ring side
def t_ring_side():
    stale = bytearray(NEW["r12"])
    stale[0x50 + 0x400 + 0x900] ^= 0xFF

    async def up_all(r, data):
        link, up = await connected_updater(r, data)
        try:
            return await up.upload()
        except ringlink.Stopped as ex:
            return str(ex.text)
        finally:
            await link.close()
    r = ring()
    out = asyncio.run(up_all(r, bytes(stale)))
    check(out == "04 check: status 1" and not r.boots and r.app_image() == fakering_py.inflash_of(OLD["r12"]),
          f"E1 a wrong digest sent past the preflight (Updater only): the ring's 04 refuses it ({out})")
    other = bytearray(NEW["r12"])
    other[0x30:0x50] = models.R09.wrapper_hw.encode().ljust(32, b"\0")
    r = ring()
    out = asyncio.run(up_all(r, bytes(other)))
    check(out == f"03 chunk 1/{CHUNKS}: status 2", f"E2 a wrong wrapper hardware string: the ring's 03 says 2 ({out})")

    async def type4():
        r = ring()
        link, up = await connected_updater(r, NEW["r12"])
        await up.query()
        try:
            await up._send_frame(fwupdate.frame(0x02, struct.pack("<BIHH", 4, len(NEW["r12"]), 0, 0)))
            res = "written"
        except ru.UnsafeFrame as ex:
            res = ex.text
        await link.close()
        return res, r
    got, r = asyncio.run(type4())
    check(got.startswith("U21") and [f[1] for f in r.received] == [7], "E3 02 type 4 never leaves the write site")


# ------------------------------------------------------------------------------------------ F. the other model
def t_other_model():
    trap = ring("r09")
    res = go(ring(), entries=[(ring(), PROFILE["r12"][0], A1), (trap, "COLMI Ring 2", A9, True)])
    check(res.rc == 0 and not fakebleak.TRAPS, "F1 the never-contact address (a trap) is never chosen")
    res = go(ring(), entries=[(ring(), PROFILE["r12"][0], A1), (ring("r09"), "R09_EE03", A3, True)])
    check(res.rc == 10 and not res.world.clients and "looks like an R09" in res.text, "F2 an unlisted R09: exit 10")
    r = ring(hardware=models.R09.hardware)
    res = go(r)
    check(res.rc == 14 and not r.writes and not r.subs and [x for x in r.log if x[0] == "read"] == [("read", "2a27")]
          and "05 was not sent: nothing was activated" in res.text, "F3 DIS hardware of the R09: exit 14, one read")
    for label, kw in (("firmware 1.00.07", dict(firmware="RT11CR_1.00.07_240101")),
                      ("hardware with a suffix", dict(hardware=models.R12.hardware + "X")),
                      ("hardware NUL tail", dict(hardware=models.R12.hardware.encode() + b"\0X")),
                      ("firmware NUL tail", dict(firmware=models.R12.firmware[0].encode() + b"\0X"))):
        r = ring(**kw)
        res = go(r)
        check(res.rc == 14 and not r.writes and not r.subs and res.man["identity"] != "ok", f"F3 {label}: exit 14")
    res = go(ring(), image=PNEW["r09"])
    check(res.rc == 18 and not res.world.scan_calls, "F4 the R09 image for an R12 run: exit 18, no scan")
    r = ring("r09", hardware=models.R12.hardware)
    res = go(r, k="r09")
    check(res.rc == 14 and not r.writes, "F3 R09 run: an R12 answering: exit 14")
    res = go(ring("r09"), k="r09", image=PNEW["r12"])
    check(res.rc == 18, "F4 R09 run: the R12 image: exit 18")
    r = ring("r09")
    res = go(r, k="r09")
    check(res.rc == 0 and r.boots and r.app_image() == fakering_py.inflash_of(NEW["r09"]),
          "the R09 install through the engine (every R12 gate applies): exit 0")


# ------------------------------------------------------------------------------------------ G. arguments, write site
def t_arguments():
    base = base_argv()
    s = sha(NEW["r12"])

    def without(*opts):
        out, skip = [], False
        for a in base:
            if skip:
                skip = False
            elif a in opts:
                skip = True
            else:
                out.append(a)
        return out

    def swap(opt, val):
        out = list(base)
        out[out.index(opt) + 1] = val
        return out
    img = PNEW["r12"]
    bad = {
        "U14 no --confirm": without("--confirm"), "U14 blank --confirm": swap("--confirm", "  "),
        "U14 --confirm over 2000": swap("--confirm", "x" * 2001), "U13 no --expect-sha": without("--expect-sha"),
        "U13 --expect-sha of 11 hex": swap("--expect-sha", s[:11]), "U13 not hex": swap("--expect-sha", "zz" + s[2:14]),
        "U14 no --not-address (restored)": without("--not-address"), "U14 no --address": without("--address"),
        "U15 the address banned": base + ["--not-address", A1], "U14 no --expect-name": without("--expect-name"),
        "U14 --expect-name not an R12 name": swap("--expect-name", "R09_EE01"),
        "U14 a custom --expect-name (R12)": swap("--expect-name", "Blue R12"),
        "U14 a custom --expect-name without the model's number (R12)": swap("--expect-name", "Blue Band"),
        "U14 a custom --expect-name (R09)": [x if x != PROFILE["r09"][0] else "Blue Band" for x in base_argv("r09")],
        "U26 --dry-run with --confirm": ["--model", "r12", "--image", img, "--dry-run", "--confirm", "go"],
        "U26 --emu with --address": ["--model", "r12", "--image", img, "--emu", img, "--address", A1],
        "U26 --emu with --expect-sha": ["--model", "r12", "--image", img, "--emu", img, "--expect-sha", s[:12]],
        "U26 --dry-run with --out": ["--model", "r12", "--image", img, "--dry-run", "--out", TMP],
        "U26 --dry-run with --emu": ["--model", "r12", "--image", img, "--dry-run", "--emu", img],
        "U26 an empty --emu": ["--model", "r12", "--image", img, "--emu", ""],
        "U26 an empty --emu with every real-run argument": base + ["--emu", ""],
        "U32 --out inside the repo": swap("--out", HERE), "U32 --out in a firmware folder":
            swap("--out", os.path.join(TMP, "firmware")), "--scan-seconds 100": base + ["--scan-seconds", "100"],
        "an abbreviated option": ["--model", "r12", "--imag", img, "--dry-run"],
        "no --model": base[2:], "--session-stdin with --image": ["--model", "r12", "--session-stdin", "--image", img],
        "I11 --restart-stale on the R09": base_argv("r09") + ["--restart-stale"],
    }
    for label, argv in bad.items():
        check(parse_rc(argv)[0] == 2, f"G1 parse refuses: {label}")
    check(parse_rc(base)[0] == "ok", "G1 parse accepts a complete real-run command line")
    check(parse_rc(["--model", "r12", "--image", img, "--dry-run"])[0] == "ok"
          and parse_rc(["--model", "r12", "--image", img, "--emu", img])[0] == "ok", "G1 --dry-run, --emu alone")
    rc, err = parse_rc(["--model", "r12", "--image", img, A1])
    check(rc == 2 and A1 not in err and "..:EE:01" in err, "I4 argparse never echoes an address")
    ns = vars(ru.parse(base))
    for label, kw in (("note missing", dict(confirm=None)), ("note blank", dict(confirm=" ")),
                      ("never-contact list empty", dict(not_address=[])), ("name missing", dict(expect_name=None)),
                      ("name not an R12's", dict(expect_name="R09_EE01")), ("address missing", dict(address=None)),
                      ("a custom name (R12)", dict(expect_name="Blue R12")),
                      ("a custom name without the model's number (R12)", dict(expect_name="Blue Band")),
                      ("a custom name (R09)", dict(model="r09", image=PNEW["r09"], expect_name="Blue Band",
                                                   expect_sha=sha(NEW["r09"])[:16])),
                      ("address nonsense", dict(address="nonsense")), ("address banned", dict(not_address=[A1])),
                      ("expect-sha missing", dict(expect_sha=None)), ("expect-sha 11 hex", dict(expect_sha=s[:11])),
                      ("expect-sha of another image", dict(expect_sha=sha(OLD["r12"])[:16])),
                      ("a middle slice", dict(expect_sha=s[8:24])), ("the last 16 hex", dict(expect_sha=s[-16:])),
                      ("12 hex from digit 1", dict(expect_sha=s[1:13])),
                      ("12 right + 4 wrong", dict(expect_sha=s[:12] + "".join("0123456789abcdef"[(int(c, 16) + 1) % 16]
                                                                             for c in s[12:16]))),
                      ("the whole sha with the last digit wrong", dict(expect_sha=s[:63] + (
                          "0" if s[63] != "0" else "1"))),
                      ("restart on the R09", dict(model="r09", image=PNEW["r09"], expect_name="R09_EE01",
                                                  expect_sha=sha(NEW["r09"])[:16], restart_stale=True))):
        w = world((ring(), PROFILE["r12"][0], A1))
        lines = []
        rc = asyncio.run(ru.run(argparse.Namespace(**{**ns, **kw}), lines.append))
        SCREEN.append("\n".join(lines))
        check(rc == 10 and not w.scan_calls and "Nothing was contacted" in "\n".join(lines),
              f"G2 run() itself refuses: {label} (exit {rc}); no scan")
    res = go(ring(), argv=swap("--expect-sha", s[:12]))
    check(res.rc == 0, "G2 --expect-sha of exactly 12 hex digits is accepted")
    res = go(ring(), argv=swap("--expect-sha", s[:20].upper()))
    check(res.rc == 0, "G2 --expect-sha in upper case is accepted")
    for label, kw in (("--address", dict(address=A1)), ("--confirm", dict(confirm="go")),
                      ("--not-address", dict(not_address=[A9])), ("--expect-sha", dict(expect_sha=s[:12]))):
        for mode in (dict(emu=img, dry_run=False), dict(emu=None, dry_run=True)):
            got = ru.mode_problem(argparse.Namespace(**mode, **kw)) or ""
            check(got.startswith("--dry-run / --emu take no real-run arguments"),
                  f"G3 U26 mode_problem: {'--emu' if mode['emu'] else '--dry-run'} with {label} refused")
    for label, ns2 in (("alone", argparse.Namespace(emu="", dry_run=False)),
                       ("with real-run arguments", argparse.Namespace(emu="", dry_run=False, confirm="go", out="x")),
                       ("blank, with --dry-run", argparse.Namespace(emu=" ", dry_run=True))):
        check(ru.mode_problem(ns2) == "--emu needs the stock file's path", f"G3 U26 mode_problem: empty --emu {label}")
    with patch(ru, mode_problem=lambda _a: None):
        w = world((ring(), PROFILE["r12"][0], A1))
        lines = []
        rc = asyncio.run(ru.run(argparse.Namespace(**{**ns, "emu": ""}), lines.append))
    check(rc == 10 and "cannot read the --emu file" in "\n".join(lines) and not w.scan_calls,
          "G3 U26 second layer: an empty --emu still takes the --emu branch, never the scan")
    for label, r_, argv in (("a non-ring object", types.SimpleNamespace(connected=True),
                             ["--model", "r12", "--image", img, "--emu", img]),
                            ("a PyRing (not the vendor fake)", ring(),
                             ["--model", "r12", "--image", img, "--emu", img]),
                            ("a ring without --emu", ring(), ["--model", "r12", "--image", img, "--dry-run"])):
        lines = []
        rc = asyncio.run(ru.run(ru.parse(argv), lines.append, ring=r_))
        check(rc == 10 and "test seam" in "\n".join(lines), f"G3 U29 run(ring=...) refuses {label}")
    lines = []
    rc = asyncio.run(ru.run(ru.parse(["--model", "r12", "--image", img, "--emu", img]), lines.append))
    check(rc == 10 and "not the stock" in "\n".join(lines), "G3 U26 --emu with a non-stock vendor file: refused")
    lines = []
    rc = asyncio.run(ru.run(ru.parse(["--model", "r12", "--image", img, "--emu", os.path.join(TMP, "x")]),
                            lines.append))
    check(rc == 10, "G3 --emu with an unreadable file: refused")
    check(not ru.r09_emu_admitted(sha(NEW["r09"])), "README rule 1: a synthetic R09 image is not admitted to the "
                                                   "R09 fake (it would run it)")
    w = world((ring(), PROFILE["r12"][0], A1))
    lines = []
    rc = asyncio.run(ru.run(argparse.Namespace(**{**ns, "out": os.path.join(ringlink.PROJECT, "tools")}), lines.append))
    check(rc == 15 and not w.scan_calls, "G4 Record.open refuses a folder inside the repo (exit 15), no scan")

    class FailingRecord(ringlink.Record):
        def save(self, m):
            self.n = getattr(self, "n", 0) + 1
            if self.n >= 3:
                raise ringlink.RecordFailed("cannot write manifest.json (test)")
            super().save(m)
    r = ring()
    with patch(ringlink, Record=FailingRecord):
        res = go(r)
    check(res.rc == 15 and "could not write the record" in res.text and r.boots and ("disconnect",) in r.log,
          "G4 the record cannot be written after connecting: exit 15, the update ended, disconnect tried")
    for mtu in (23, 184, 256, None):
        r = ring(mtu=mtu)
        res = go(r)
        check(res.rc == 17 and not r.writes and not r.subs and res.man["mtu_refused"], f"G5 MTU {mtu}: exit 17")
    for mtu in (185, 255):
        check(go(ring(mtu=mtu)).rc == 0, f"G5 MTU {mtu}: accepted")
    for label, entries, want in (
            ("an R12 name at the never-contact address", [(ring(), PROFILE["r12"][0], A1),
                                                         (ring(), "COLMI R12_EE09", A9, True)], "never-contact"),
            ("another device with the expected name", [(ring(), PROFILE["r12"][0], A1),
                                                      (ring(), PROFILE["r12"][0], A2, True)], "another device"),
            ("a name whose tail is not the address", [(ring(), "COLMI R12_9999", A1, True)], "last two")):
        res = go(entries[0][0], entries=entries)
        check(res.rc == 10 and not res.world.clients, f"G6 U16 {label}: exit 10, no connection")
    stock = "COLMI Ring 2"
    # On macOS the OS gives a CoreBluetooth UUID, not the address, so --not-address cannot single out one of two
    # rings that share the stock name: the twin rule refuses there (S6), which is the safe answer.
    other_ok = 10 if sys.platform == "darwin" else 0
    for label, banned, want in (("another unlisted device", (A9,), 10),
                                ("the other one never-contact", (A9, A2), other_ok)):
        twins = [(ring("r09"), stock, A1), (ring("r09"), stock, A2, True)]
        argv = base_argv("r09", name=stock, nots=banned)
        res = go(twins[0][0], k="r09", entries=twins, argv=argv)
        check(res.rc == want and not fakebleak.TRAPS and (want == 0) == bool(res.world.clients),
              f"S6 R09 {stock!r} twin, {label}: exit {want} ({res.rc})")
    w = world((ring(), PROFILE["r12"][0], A1))
    w.scan_error = OSError(f"adapter\x1b[2J {A1} is off")
    lines = []
    rc = asyncio.run(ru.run(ru.parse(base_argv()), lines.append))
    text = "\n".join(lines)
    SCREEN.append(text)
    check(rc == 12 and not w.clients and A1 not in text, "G7 a scan failure: exit 12, nothing contacted, masked")


def t_write_site():
    F = NEW["r12"]
    fr = fwupdate.frame

    async def site():
        r = ring()
        link, up = await connected_updater(r, F)
        res = {}

        async def tryf(label, f):
            n0 = len(r.writes)
            try:
                await up._send_frame(f)
                res[label] = "written"
            except ru.UnsafeFrame as ex:
                res[label] = ex.text if len(r.writes) == n0 else "refused after writing"
        for c in (0x60, 0x31, 0x06, 0x01, 0xBF, 0x5A):
            await tryf(f"command {c:02x}", fr(c))
        await tryf("not a DE5B frame", b"\xbd" + fr(0x07)[1:])
        await tryf("length field wrong", fr(0x07)[:2] + b"\x01\x00" + fr(0x07)[4:])
        await tryf("CRC wrong", fr(0x03, b"\x01\x00abc")[:4] + b"\x00\x00" + b"\x01\x00abc")
        await tryf("payload 0x505 bytes", fr(0x03, b"\x01\x00" + bytes(0x503)))
        await tryf("07 with a payload", fr(0x07, b"\x00"))
        await tryf("02 before an idle 07", fr(0x02, struct.pack("<BIHH", 1, len(F), 0, 0)))
        await tryf("03 before 02", fr(0x03, b"\x01\x00" + F[:0x400]))
        await up.query()
        await tryf("07 a second time before 02", fr(0x07))
        await tryf("02 type 4", fr(0x02, struct.pack("<BIHH", 4, len(F), 0, 0)))
        await tryf("02 with another total", fr(0x02, struct.pack("<BIHH", 1, len(F) - 1, 0, 0)))
        await tryf("02 of 8 bytes", fr(0x02, struct.pack("<BIH", 1, len(F), 0)))
        await tryf("02 with another crc16 / sum16", fr(0x02, struct.pack("<BIHH", 1, len(F), 0x1234, 0x5678)))
        await tryf("04 before the data", fr(0x04))
        await tryf("05 before 04", fr(0x05))
        await tryf("04 with a payload", fr(0x04, b"\x00"))
        await tryf("05 with a payload", fr(0x05, b"\x00"))
        await up.status(0x02, up.init_payload)
        await tryf("02 a second time", fr(0x02, up.init_payload))
        await tryf("03 with sequence 2 first", fr(0x03, b"\x02\x00" + F[:0x400]))
        await tryf("03 #1 with bytes other than the file's", fr(0x03, b"\x01\x00" + b"\xaa" * 0x400))
        await tryf("03 #1 with the file's second chunk", fr(0x03, b"\x01\x00" + F[0x400:0x800]))
        for k in range(CHUNKS - 1):
            await up.status(0x03, struct.pack("<H", k + 1) + F[k * 0x400:(k + 1) * 0x400])
        await tryf("03 past the declared size", fr(0x03, struct.pack("<H", CHUNKS) + F[(CHUNKS - 1) * 0x400:] + b"\0"))
        await tryf("04 while receiving", fr(0x04))
        await up.status(0x03, struct.pack("<H", CHUNKS) + F[(CHUNKS - 1) * 0x400:])
        await tryf("04 before the 07 that shows every byte", fr(0x04))
        await up._send_frame(fr(0x07))
        await tryf("a frame while the 07 reply is pending", fr(0x07))
        await up._reply(0x07)
        await tryf("04 after a 07 whose reply was not checked", fr(0x04))
        await link.close()
        return res
    res = asyncio.run(site())
    want = {"command 60": "U20", "command 31": "U20", "command 06": "U20", "command 01": "U20", "command bf": "U20",
            "command 5a": "U20", "not a DE5B frame": "U20", "length field wrong": "U20", "CRC wrong": "U20",
            "payload 0x505 bytes": "U20", "07 with a payload": "U23", "02 before an idle 07": "U24",
            "03 before 02": "U24", "02 type 4": "U21: 02 only as init type 1",
            "02 with another total": "U21: 02 only as init type 1", "02 of 8 bytes": "U21: 02 only as init type 1",
            "02 with another crc16 / sum16": "U21: 02 only with the file's own crc16",
            "03 #1 with bytes other than the file's": "U22: 03 only with the file's next bytes",
            "03 #1 with the file's second chunk": "U22: 03 only with the file's next bytes",
            "04 before the data": "U24", "05 before 04": "U24", "04 with a payload": "U23",
            "05 with a payload": "U23", "02 a second time": "U24", "03 with sequence 2 first": "U22: 03 with a wrong",
            "03 past the declared size": "U22: 03 with a wrong sequence or more data than declared",
            "04 while receiving": "U24", "04 before the 07 that shows every byte": "U24",
            "a frame while the 07 reply is pending": "U24", "04 after a 07 whose reply was not checked": "U24",
            "07 a second time before 02": "U24: 07 only before 02 or while receiving"}
    for label, w in want.items():
        check((res.get(label) or "").startswith(w), f"G7 I9 write site: {label} -> {w} ({(res.get(label) or '')[:40]})")

    async def mid(restart):
        r = ring(faults=(("state", 3, 0x1000),))
        link, up = await connected_updater(r, F, restart=restart)
        await up.query()
        try:
            await up._send_frame(fr(0x02, up.init_payload))
            res = "written"
        except ru.UnsafeFrame as ex:
            res = ex.text[:3]
        await link.close()
        return res
    check(asyncio.run(mid(False)) == "U24" and asyncio.run(mid(True)) == "written",
          "I11 write site: after a 07 showing state 3, 02 only with restart")

    async def tail():
        r = ring()
        link, up = await connected_updater(r, F)
        await up.query()
        await up.status(0x02, up.init_payload)
        for k in range(CHUNKS):
            await up.status(0x03, struct.pack("<H", k + 1) + F[k * 0x400:(k + 1) * 0x400])
        await up.query()
        out = {}

        async def tryf(label, f):
            try:
                await up._send_frame(f)
                out[label] = "written"
            except ru.UnsafeFrame as ex:
                out[label] = ex.text
        await tryf("05 before 04", fr(0x05))
        await up.status(0x04)
        await tryf("07 after 04", fr(0x07))
        await up._send_frame(fr(0x05))
        await tryf("07 after 05", fr(0x07))
        await tryf("05 after 05", fr(0x05))
        await link.close()
        return out
    out = asyncio.run(tail())
    want = {"05 before 04": "U24: 05 only after 04", "07 after 04": "U24: 07 only before 02",
            "07 after 05": "U24: nothing may be written after 05", "05 after 05": "U24: nothing may be written"}
    for label, w in want.items():
        check(out.get(label, "").startswith(w), f"G7 I9 write site: {label} -> refused ({out.get(label, '')[:40]})")
    for label, kw, want_code in (("the bytes do not hash to the checked sha256", dict(expect="0" * 64), "U29"),
                                 ("no subscription", dict(subscribe=False), "U30"),
                                 ("no identity gate", dict(identity=False), "U17")):
        async def one(kw=kw):
            r = ring()
            link, up = await connected_updater(r, F, **kw)
            try:
                await up.upload()
                res = "written"
            except ru.UnsafeFrame as ex:
                res = ex.text[:3]
            await link.close()
            return res, r
        got, r = asyncio.run(one())
        check(got == want_code and not r.writes, f"G8 {want_code}: {label}: refused before the first write ({got})")

    async def journal_first():
        r = ring()
        link, up = await connected_updater(r, F)
        seen = []
        up.announce = lambda cmd: seen.append((cmd, len(r.received)))
        await up.upload()
        await link.close()
        return seen
    seen = asyncio.run(journal_first())
    check(seen == [(2, 1), (5, NFRAMES - 1)], f"I14 the journal hook runs before 02 and before 05 ({seen})")

    async def journal_fails():
        r = ring()
        link, up = await connected_updater(r, F)

        def bad(cmd):
            raise OSError("disk full")
        up.announce = bad
        try:
            await up.upload()
            res = "sent"
        except ringlink.Stopped as ex:
            res = ex.code
        await link.close()
        return res, [f[1] for f in r.received], up.sent_02
    check(asyncio.run(journal_fails()) == ("I14", [7], False), "I14 a journal that cannot be written: 02 never sent")


# ------------------------------------------------------------------------------------------ dry run, emu, source
def t_dry_and_source():
    for k in ("r12", "r09"):
        w = world((ring(k), PROFILE[k][0], A1, True))
        lines = []
        rc = asyncio.run(ru.run(ru.parse(["--model", k, "--image", PNEW[k], "--dry-run"]), lines.append))
        text = "\n".join(lines)
        check(rc == 0 and f"dry run: {NFRAMES} frames" in text and not w.scan_calls and not fakebleak.TRAPS
              and "nothing was sent" in text, f"H1 {k} --dry-run: {NFRAMES} frames through the write site, no contact")
    world_file = os.path.join(TMP, "world.json")
    with open(world_file, "w", encoding="utf-8") as f:
        json.dump({"system": "windows", "rings": []}, f)
    import subprocess
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(HERE, "fakerun.py"), world_file, "ringupdate",
                        "--model", "r12", "--image", PNEW["r12"], "--dry-run"], capture_output=True, text=True,
                       timeout=120)
    check(r.returncode == 0 and f"dry run: {NFRAMES} frames" in r.stdout,
          f"H1 a fresh process (fakerun, guard installed): --dry-run exit 0, no Bluetooth library ({r.returncode})")
    check(ru.frame is fwupdate.frame, "H2 fwupdate.frame is imported unchanged")
    names = []
    tree = ast.parse(open(os.path.join(HERE, "ringupdate.py"), encoding="utf-8").read())
    owner = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                    owner.setdefault(sub.func.attr, []).append(node.name)
    check(owner.get("send_ota") == ["_send_frame"], f"K3 exactly one call site writes DE5B: Updater._send_frame "
                                                    f"({owner.get('send_ota')})")
    check("write_gatt_char" not in owner and "start_notify" not in owner and "read_gatt_char" not in owner,
          "K3 ringupdate itself never touches a characteristic (only ringlink.Link does)")
    src = open(os.path.join(HERE, "ringupdate.py"), encoding="utf-8").read()
    check(not re.search(r"^(from|import) +bleak", src, re.M) and "os._exit" not in src.split('"""', 2)[2],
          "K2/K8 no Bluetooth import at load time; no os._exit outside ringlink's watchdog")
    check(src.count("models.OTA_INIT_TYPE") == 2, "K4 the 02 type is models.OTA_INIT_TYPE (built once, checked once)")
    check(models.OTA_ALLOWED == frozenset({2, 3, 4, 5, 7}) or set(models.OTA_ALLOWED) == {2, 3, 4, 5, 7},
          "K5 the DE5B allow-list is 02 03 04 05 07")
    check(models.OTA_MAX_PAYLOAD == 0x504 and models.OTA_WRITE_SIZE == 180 and tuple(models.MTU_RANGE) == (185, 255),
          "K5 frame and MTU limits")
    check((PROD["CONNECT_TIMEOUT"], PROD["CONNECT_MARGIN"], PROD["GATT_TIMEOUT"], PROD["DISCONNECT_TIMEOUT"],
           PROD["OTA_REPLY_TIMEOUT"], PROD["AFTER_05_WAIT"]) == (20, 5, 5, 10, 6, 10), "K6 production time limits")
    with patch(models, **{k: PROD[k] for k in ("OTA_SESSION_BASE", "OTA_PER_FRAME", "OTA_SESSION_MAX")}):
        check(ru.session_budget(143) == 203 and ru.session_budget(10 ** 6) == 600, "K6 session budget 60 + n, cap 600")
    check(dict(EXIT) == {"ok": 0, "args": 2, "refused": 10, "stopped": 11, "scan": 12, "connect": 13, "identity": 14,
                         "record": 15, "hung": 16, "mtu": 17, "image": 18, "interrupted": 20, "mid_update": 21,
                         "refused_05": 22, "no_disconnect": 23}, "K6 exit codes")
    check(models.R09.restart_proven is False and models.R12.restart_proven is True,
          "I11 restart_proven: R09 False (not flipped), R12 True")


# ------------------------------------------------------------------------------------------ M. records, privacy
def t_records():
    seen = {}
    real_scan = ringlink.scan

    async def spy(seconds, **search):
        d = os.path.join(out, "r12", "updates")
        seen["at_scan"] = json.load(open(os.path.join(d, os.listdir(d)[0], "manifest.json"), encoding="utf-8"))
        return await real_scan(seconds, **search)
    argv = base_argv()
    out = argv[argv.index("--out") + 1]
    with patch(ringlink, scan=spy):
        res = go(ring(), argv=argv)
    m = res.man
    check(res.rc == 0 and m["confirm"] == "synthetic test go" and m["sha256"] == sha(NEW["r12"])
          and m["expect_sha"] == sha(NEW["r12"])[:16] and m["address"] == "..:EE:01" and m["frames"] == NFRAMES
          and m["after_05"] == "ring disconnected" and m["disconnect"] == "ok",
          "M1 the manifest records the note, the image, its sha256, --expect-sha, the masked address, the outcome")
    check(seen.get("at_scan", {}).get("sha256") == sha(NEW["r12"]) and "address" not in seen["at_scan"],
          "M2 the manifest is saved before the scan (no target yet)")
    check("(private)" in res.text and A1 not in res.text and A1 not in json.dumps(m), "M1 no full address anywhere")
    check(f'--fw "{PNEW["r12"]}"' in res.text and "expected: exit 19" in res.text, "M1 the printed check command")


# ------------------------------------------------------------------------------------------ session mode
SALT_H, SALT_M = "11" * 16, "22" * 16


def handle_ref(address):
    return sysble.handle_ref(types.SimpleNamespace(handle=types.SimpleNamespace(address=address)),
                             bytes.fromhex(SALT_H))


def sess(kind, k="r12", **kw):
    work = os.path.join(TMP, "work", str(time.monotonic_ns()))
    os.makedirs(work)
    write_target = kw.pop("target_bytes", NEW[k])
    with open(os.path.join(work, "target.bin"), "wb") as f:
        f.write(write_target)
    fw = models.MODELS[k].firmware[0]
    s = {"v": 1, "kind": kind, "model": k, "key": "EE01", "handle_ref": handle_ref(A1) if kind == "install" else None,
         "handle_salt": SALT_H, "not_mine": [], "mark_salt": SALT_M, "known_names": [],
         "expect": {"hardware": models.MODELS[k].hardware, "firmware": [fw]} if kind == "install" else None,
         "work": work, "records": os.path.join(work, "records"),
         "journal": os.path.join(work, "journal", "EE01.json") if kind == "install" else None,
         "target": {"build": "synthetic", "file_sha256": sha(NEW[k]),
                    "inflash_sha256": sha(fakering_py.inflash_of(NEW[k])), "dis_firmware": fw, "length": len(NEW[k])},
         "old": {"build": "stock", "inflash_sha256": sha(fakering_py.inflash_of(OLD[k])), "dis_firmware": fw,
                 "length": len(OLD[k])},
         "restart": False,
         "preread_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) if kind == "install" else None}
    if kind == "install":
        os.makedirs(os.path.dirname(s["journal"]))
    s.update(kw)
    return s


def standin_identify(model, inflash):
    """Test stand-in for knownbuilds.identify: the synthetic NEW image is an offered build (knownbuilds has no
    synthetic builds); everything else is unknown."""
    if hashlib.sha256(inflash).hexdigest() != sha(fakering_py.inflash_of(NEW[model])):
        return None
    b = knownbuilds.Build(model, "synthetic", "synthetic", sha(NEW[model]), sha(fakering_py.inflash_of(NEW[model])),
                          None, 0, models.MODELS[model].firmware[0], False, True, None)
    return knownbuilds.Match(b)


class Stdin(io.StringIO):
    def __init__(self, text):
        super().__init__(text)
        self.reads = 0

    def readline(self, *a):
        self.reads += 1
        return super().readline(*a)


def session_run(s, r=None, k="r12", entries=None, model=None):
    if entries is not None or r is not None:
        world(*(entries if entries is not None else [(r, PROFILE[k][0], A1)]))
    else:
        world()
    out = io.StringIO()
    stdin = Stdin(json.dumps(s) + "\nstop\n")
    args = ru.parse(["--model", model or k, "--session-stdin"])
    saved = {sig: signal.getsignal(getattr(signal, sig)) for sig in ("SIGINT", "SIGBREAK", "SIGHUP")
             if hasattr(signal, sig)}
    try:
        with patch(knownbuilds, identify=standin_identify):
            rc = ru.session_main(args, stdin, out)
        handler = {sig: signal.getsignal(getattr(signal, sig)) for sig in saved}
    finally:
        for sig, h in saved.items():
            signal.signal(getattr(signal, sig), h)
    evs = [json.loads(x) for x in out.getvalue().splitlines()]
    SCREEN.append(out.getvalue())
    return rc, evs, stdin, handler


def kinds(evs):
    return [e["type"] if e["type"] not in ("step", "flag") else f"{e['type']}:{e['name']}" +
            (f"={e['state']}" if e["type"] == "flag" else "") for e in evs]


def t_holding():
    """I11: a run that sent no 02 never erases an earlier "this program left the ring holding" journal state."""
    def held(s):
        ringlink.journal_save(s["journal"], {"state": "stopped_after_02", "key": "EE01", "model": "r12"})
        return s

    def state(s):
        return ringlink.journal_load(s["journal"])["state"]
    s = held(sess("install"))
    rc, _e, _i, _h = session_run(s, ring(faults=(("state", 3, 0x1000),)))
    check(rc == 21 and state(s) == "stopped_after_02",
          f"I11 held before, still holding, no restart: exit 21, journal stays stopped_after_02 ({rc}, {state(s)})")
    s = held(sess("install", restart=True))
    r = ring(hardware=models.R09.hardware)
    rc, _e, _i, _h = session_run(s, r)
    check(rc == 14 and state(s) == "stopped_after_02" and not r.writes,
          "I11 a Start again refused at identity keeps stopped_after_02")
    s = held(sess("install", restart=True))
    rc, _e, _i, _h = session_run(s, entries=[])
    check(rc == 10 and state(s) == "stopped_after_02", f"I11 a Start again that finds no ring keeps stopped_after_02 "
                                                       f"({rc}, {state(s)})")
    for prior in (None, "stopped_after_02"):
        s = sess("install", restart=prior is not None)
        if prior:
            held(s)
        at_bark = []

        async def hung_scan(s_, *_a):
            await asyncio.sleep(0.8)                        # the watchdog barks at 0.2 s
            at_bark.append(ringlink.journal_load(s_["journal"])["state"])
            raise ringlink.ScanFailed("S2", "scan_failed", "test")
        HARD.clear()
        with patch(ringlink, session_find=hung_scan, scan_limit=lambda _s: 0.0), patch(models, OTA_WATCHDOG_EXTRA=0.2):
            rc, evs, _i, _h = session_run(s, ring())
        want = prior or "stopped_before_02"
        check(HARD == [16] and any(e["type"] == "exit" and e["code"] == 16 for e in evs)
              and at_bark == [want], f"I11 a hung scan ends with {want} ({HARD}, {at_bark})")
    for prior in (None, "stopped_after_02"):
        s = sess("install", restart=prior is not None)
        if prior:
            held(s)
        at_scan = []

        async def failed_scan(s_, *_a):
            at_scan.append((sorted(os.listdir(s_["records"])) if os.path.isdir(s_["records"]) else [],
                            ringlink.journal_load(s_["journal"])["state"]))
            raise ringlink.ScanFailed("S2", "scan_failed", "test")
        with patch(ringlink, session_find=failed_scan):
            rc, _e, _i, _h = session_run(s, ring())
        want = prior or "stopped_before_02"
        check(rc == EXIT["scan"] and state(s) == want, f"I11 a failed scan ends with {want} ({rc}, {state(s)})")
        first = prior or "connecting"                       # a child killed here leaves this state on disk
        check(len(at_scan) == 1 and len(at_scan[0][0]) == 1 and at_scan[0][1] == first,
              f"I1 the session record and journal '{first}' exist before the scan ({at_scan})")
    s = sess("install")
    ringlink.journal_save(s["journal"], {"state": "02_pending", "key": "EE01", "model": "r12"})
    at_07 = []
    real_query = ru.Updater.query

    async def spy_query(self, *a, **k):
        at_07.append(ringlink.journal_load(s["journal"])["state"])
        return await real_query(self, *a, **k)
    with patch(ru.Updater, query=spy_query):
        rc, _e, _i, _h = session_run(s, ring())
    check(rc == 0 and at_07[:1] == ["stopped_after_02"],
          f"I1/I11 over 02_pending the run says stopped_after_02 until its first 07 (a kill there keeps holding) "
          f"({rc}, {at_07})")
    HARD.clear()
    for prior, sent_02, first, want in ((None, False, None, "stopped_before_02"),
                                        (None, True, 0, "stopped_after_02"),
                                        ("stopped_after_02", False, None, "stopped_after_02"),
                                        ("02_pending", False, 3, "stopped_after_02"),
                                        ("stopped_after_02", False, 0, "stopped_before_02"),
                                        ("stopped_before_02", False, None, "stopped_before_02")):
        path = os.path.join(TMP, "work", f"j{time.monotonic_ns()}.json")
        j = ru.Journal(path, {"state": prior} if prior else {}, ringlink.Events(enabled=False))
        j.rec["state"] = "connecting"                       # I1 wrote it before the scan
        up = types.SimpleNamespace(sent_02=sent_02, sent_05=False, first_state=first)
        j.end(up)
        got = j.rec.get("state")
        check(got == want, f"I11 Journal.end: before {prior}, sent_02 {sent_02}, first 07 state {first} -> {want} "
                           f"({got})")


def t_session():
    rc, evs, _i, _h = session_run(sess("dryrun"))
    fr = next((e for e in evs if e["type"] == "frames"), {})
    check(rc == 0 and fr.get("total") == NFRAMES and fr.get("chunks") == CHUNKS, f"E7 dryrun: {NFRAMES} frames, exit 0")
    rc, evs, _i, _h = session_run(sess("dryrun", target_bytes=OLD["r12"]))
    check(rc == 18 and next(e for e in evs if e["type"] == "refused")["code"] == "E8", "E8 target.bin differs: 18")
    bad = variant("r12", hdr_set(6, "<H", 0x1234))
    s = sess("dryrun", target_bytes=bad)
    s["target"]["file_sha256"], s["target"]["length"] = sha(bad), len(bad)
    rc, evs, _i, _h = session_run(s)
    check(rc == 18 and next(e for e in evs if e["type"] == "refused")["code"] == "E5", "E5 preflight in session: 18")
    s = sess("dryrun")
    s["old"]["inflash_sha256"] = s["target"]["inflash_sha256"]
    rc, evs, _i, _h = session_run(s)
    check(rc == 18 and next(e for e in evs if e["type"] == "refused")["code"] == "E6", "E6 target = old build: 18")
    world()
    out = io.StringIO()
    rc = ru.session_main(ru.parse(["--model", "r12", "--session-stdin"]), Stdin(json.dumps(sess("dryrun")) + "\n"), out)
    check(rc == 18 and '"E6"' in out.getvalue(), "E6 a build knownbuilds does not know is never offered (real table)")
    r = ring()
    s = sess("install")
    states = []
    real_save = ringlink.journal_save

    def spy(path, rec):
        states.append((rec["state"], len(r.received)))
        real_save(path, rec)

    class Awake(fakebleak.QuietAwake):              # keepawake.HOST: when the hold is taken and released
        calls = []

        def execution_state(self, flags):
            self.calls.append((flags, len(r.received), len(ringlink.journal_load(s["journal"]) or {})))
            return True
    with patch(ringlink, journal_save=spy), patch(keepawake, HOST=Awake()):
        rc, evs, stdin, handler = session_run(s, r)
    k = kinds(evs)
    aw = [e for e in evs if e["type"] == "awake"]
    check(len(aw) == 1 and aw[0].get("held") is True and k.index("awake") < k.index("flag:journal=connecting")
          < k.index("step:scan"), f"R1 the install child keeps the computer awake before its journal and scan ({aw})")
    on, off = keepawake.ES_CONTINUOUS | keepawake.ES_SYSTEM_REQUIRED, keepawake.ES_CONTINUOUS
    check(Awake.calls == [(on, 0, 0), (off, NFRAMES, Awake.calls[-1][2])] and Awake.calls[-1][2] > 0,
          f"R1 held from before the first contact, released only after the last frame ({Awake.calls})")
    check(rc == 0 and r.boots and r.app_image() == fakering_py.inflash_of(NEW["r12"]), f"install: exit 0 ({rc})")
    check([x[0] for x in states] == ["connecting", "02_pending", "05_pending"] and states[1][1] == 1
          and states[2][1] == NFRAMES - 1, f"I1/I14 journal: connecting before the scan, 02/05_pending flushed "
                                           f"before those frames ({states})")
    check(ringlink.journal_load(s["journal"])["state"] == "05_pending", "after 05 the journal stays 05_pending")
    check(k.index("flag:journal=connecting") < k.index("step:scan") and k.index("flag:journal=02_pending")
          < k.index("flag:sent_02=True") and "after_05" in k, "4.2 events in order: journal, scan, flags, after_05")
    check(stdin.reads == 1 and len(handler) >= 2 and set(handler.values()) == {signal.SIG_IGN},
          f"I16 stdin read once; SIGINT and SIGBREAK / SIGHUP ignored during an install ({sorted(handler)})")
    check(A1 not in json.dumps(evs) and A1 not in open(os.path.join(s["records"], os.listdir(s["records"])[0]),
                                                       encoding="utf-8").read(), "privacy: no address in events/record")
    class NoAwake(fakebleak.QuietAwake):
        def execution_state(self, flags):
            return False
    r = ring()
    with patch(keepawake, HOST=NoAwake()):
        rc, evs, _i, _h = session_run(sess("install"), r)
    aw = [e for e in evs if e["type"] == "awake"]
    check(rc == 0 and r.app_image() == fakering_py.inflash_of(NEW["r12"]) and len(aw) == 1 and aw[0]["held"] is False
          and aw[0]["text"], f"R1 best effort: a refused keep-awake is reported, the install goes on ({rc}, {aw})")
    s = sess("install", preread_at="2020-01-01T00:00:00Z")
    rc, evs, _i, _h = session_run(s, ring())
    check(rc == 10 and next(e for e in evs if e["type"] == "refused")["code"] == "H4"
          and "awake" not in kinds(evs), "H4 a stale pre-read: 10 (no keep-awake taken)")
    s, r, ages = sess("install"), ring(), iter((0, models.PLAN_FRESH_SECONDS + 1))
    with patch(ringlink, preread_age=lambda _at: next(ages)):
        rc, evs, _i, _h = session_run(s, r)
    state = ringlink.journal_load(s["journal"])["state"]
    check(rc == 10 and next(e for e in evs if e["type"] == "refused")["code"] == "H4" and not r.writes
          and state == "stopped_before_02", f"H4 stale after the search: 10, nothing sent ({rc}, {state})")
    s = sess("install")
    ringlink.journal_save(s["journal"], {"state": "05_pending", "key": "EE01", "model": "r12"})
    r = ring()
    rc, evs, _i, _h = session_run(s, r)
    check(rc == 10 and not r.log and next(e for e in evs if e["type"] == "refused")["code"] == "A5",
          "A5 an unchecked earlier update: refused, nothing contacted")
    s = sess("install")
    ringlink.journal_save(s["journal"], {"state": "new", "key": "EE02", "model": "r12"})
    rc, evs, _i, _h = session_run(s, ring())
    check(rc == 10, "I11 a journal of another ring: refused")
    s = sess("install")
    with open(s["journal"], "w") as f:
        f.write("{broken")
    rc, evs, _i, _h = session_run(s, ring())
    check(rc == 10 and next(e for e in evs if e["type"] == "refused")["code"] == "A5", "A5 a broken journal: refused")
    s = sess("install", "r09", restart=True)
    ringlink.journal_save(s["journal"], {"state": "02_pending", "key": "EE01", "model": "r09"})
    r = ring("r09", faults=(("state", 3, 0),))
    rc, evs, _i, _h = session_run(s, r, k="r09")
    check(rc == 10 and not r.log and "not proven" in json.dumps(evs), "I11 R09 restart (not proven): refused")
    s = sess("install", restart=True)
    r = ring(faults=(("state", 3, 0),))
    rc, evs, _i, _h = session_run(s, r)
    check(rc == 10 and not r.log, "I11 R12 restart without a journal saying this program left it holding: refused")
    s = sess("install", restart=True)
    ringlink.journal_save(s["journal"], {"state": "stopped_after_02", "key": "EE01", "model": "r12"})
    r = ring(faults=(("state", 3, 0x1000),))
    rc, evs, _i, _h = session_run(s, r)
    check(rc == 0 and r.boots, "I11 R12 restart with the journal saying stopped_after_02: 02 restarts it (exit 0)")
    s = sess("install")
    r = ring(faults=(("state", 3, 0x1000),))
    rc, evs, _i, _h = session_run(s, r)
    check(rc == 21 and ringlink.journal_load(s["journal"])["state"] == "stopped_before_02",
          "I11 a ring mid-update without restart: exit 21, journal stopped_before_02")
    s = sess("install")
    r = ring(faults=(("cut_after_writes", 10),))
    rc, evs, _i, _h = session_run(s, r)
    check(rc == 11 and ringlink.journal_load(s["journal"])["state"] == "stopped_after_02"
          and any(e["type"] == "stopped" and e["sent_02"] for e in evs), "a stop after 02: journal stopped_after_02")
    s = sess("install")
    r = ring(hardware=models.R09.hardware)
    rc, evs, _i, _h = session_run(s, r)
    check(rc == 14 and ringlink.journal_load(s["journal"])["state"] == "stopped_before_02" and not r.writes,
          "I4 identity refused: exit 14, journal stopped_before_02")
    t_holding()
    s = sess("install", "r09")
    s["expect"] = {"hardware": models.R09.hardware, "firmware": ["RT09CR2_3.00.03_RL1.10"]}
    r = ring("r09")
    rc, evs, _i, _h = session_run(s, r, k="r09")
    ref = next((e for e in evs if e["type"] == "refused"), {})
    check(rc == 14 and ref.get("code") == "I4" and not r.writes, f"I4 install: the ring's firmware string is not the "
                                                                 f"pre-read's: exit 14, nothing written ({ref})")
    s = sess("install", key="EE02")
    r = ring()
    rc, evs, _i, _h = session_run(s, r)
    ref = next(e for e in evs if e["type"] == "refused")
    check(rc == 10 and ref["code"] == "I2" and not r.log, f"I2 the scan finds another ring: refused ({ref['code']})")
    s = sess("install")
    rc, evs, _i, _h = session_run(s, entries=[])
    check(rc == 10 and ringlink.journal_load(s["journal"])["state"] == "stopped_before_02", "S4 no ring: refused")
    s = sess("install")
    with ringlink.journal_lock(s["journal"]):
        import subprocess
        code = ("import sys, json, io; sys.path.insert(0, sys.argv[1]); import fakebleak; fakebleak.install()\n"
                "import ringupdate as ru, knownbuilds, models\n"
                "b = knownbuilds.Build('r12', 'synthetic', 'synthetic', sys.argv[3], sys.argv[4], None, 0,\n"
                "                      models.R12.firmware[0], False, True, None)\n"
                "knownbuilds.identify = lambda model, inflash: knownbuilds.Match(b)\nout = io.StringIO()\n"
                "rc = ru.session_main(ru.parse(['--model', 'r12', '--session-stdin']), io.StringIO(sys.argv[2]), out)\n"
                "print(rc); print(out.getvalue())")
        p = subprocess.run([sys.executable, "-I", "-B", "-c", code, HERE, json.dumps(s) + "\n", sha(NEW["r12"]),
                            s["target"]["inflash_sha256"]], capture_output=True, text=True, timeout=120)
    check(p.stdout.startswith("10") and '"A5"' in p.stdout,
          f"A5 a journal lock held by another process: refused ({p.stdout[-300:]!r} {p.stderr[-300:]!r})")
    rc, evs, _i, _h = session_run(sess("install"), ring(), model="r09")
    check(rc == 2, "--model disagreeing with the session: exit 2")


# ------------------------------------------------------------------------------------------ shim
def t_shim():
    import r12update
    check(r12update.preflight(NEW["r12"]) == ru.preflight(models.R12, NEW["r12"]), "shim: r12update.preflight")
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        try:
            r12update.main(base_argv()[2:-2])
            rc = 0
        except SystemExit as ex:
            rc = ex.code
    check(rc == 2 and "--not-address" in err.getvalue(), "shim: a real r12update run without --not-address: exit 2")
    w = world((ring(), PROFILE["r12"][0], A1, True))
    with console():
        rc = r12update.main(["--image", PNEW["r12"], "--dry-run"])
    check(rc == 0 and not w.scan_calls, "shim: r12update --dry-run: exit 0")


# ------------------------------------------------------------------------------------------ LOCAL: vendor code
def t_local(a):
    if QUICK:
        print("SKIP local: --quick")
        return
    with patch(models, **{k: PROD[k] for k in SHORT}):
        _local_r12(a)
        _local_r09(a)


def _stock(path, model):
    if not path or not os.path.isfile(path):
        return None
    data = open(path, "rb").read()
    return data if sha(data) == model.stock_file_sha256 else None


def _emu_install(model, ring_obj, image_path, *extra):
    lines = []
    args = ru.parse(["--model", model, "--image", image_path, "--emu", ring_obj[1]] + list(extra))
    rc = asyncio.run(ru.run(args, lines.append, ring=ring_obj[0]))
    SCREEN.append("\n".join(lines))
    return rc, "\n".join(lines)


def _local_r12(a):
    stock = _stock(a.r12_stock, models.R12)
    if stock is None:
        print("SKIP local R12: no --r12-stock")
        return
    from fakering_r12_ota import R12OtaRing
    imgs = [os.path.join(a.r12_images, d, "images", f"RT11CR_1.00.08_250514-{n}.bin")
            for d, n in (("r6", "r12h1-security"), ("greet2", "r12g2-longpress"))]
    for p in [a.r12_stock] + [p for p in imgs if os.path.isfile(p)]:
        r = R12OtaRing(stock)                   # a fresh fake each time: it runs only the stock file's code (halts
        data = open(p, "rb").read()             # at the boot of any other app, so no ladder back from a built image)
        rc, text = _emu_install("r12", (r, a.r12_stock), p)
        app = r.flash.app_image()
        check(rc == 0 and r.boots == [["erased", "copied", "boot app"]] and sha(app) == sha(
            fakering_py.inflash_of(data)), f"LOCAL B1 R12: {os.path.basename(p)} through the vendor's own update "
                                           f"code: exit 0, flash = the image ({rc}, {r.boots})")
    r = R12OtaRing(stock, left_mid_update=(stock, 5))
    rc, text = _emu_install("r12", (r, a.r12_stock), a.r12_stock)
    check(rc == 21, "LOCAL D5 R12 vendor code left mid-update: exit 21")
    rc, text = _emu_install("r12", (r, a.r12_stock), a.r12_stock, "--restart-stale")
    check(rc == 0 and r.boots[-1] == ["erased", "copied", "boot app"], "LOCAL D5 --restart-stale restarts it")
    for kind, n in (("write", 3), ("erase", 1), ("mutex", 1)):
        r = R12OtaRing(stock, flash_fail=(kind, n))
        rc, text = _emu_install("r12", (r, a.r12_stock), imgs[0] if os.path.isfile(imgs[0]) else a.r12_stock)
        check(rc == 0 and ru.NOT_CONFIRMED in text and r.boots == [["boot app"]],
              f"LOCAL D7 flash_fail {kind}: every status 0 yet nothing installed: 'install NOT confirmed'")
    for k in (1, 2, 3, 4):
        r = R12OtaRing(stock, copy_cut=k)
        rc, text = _emu_install("r12", (r, a.r12_stock), imgs[0] if os.path.isfile(imgs[0]) else a.r12_stock)
        check(rc == 0 and r.boots[-1] == ["erased", "copied", "boot app"], f"LOCAL D6 copy cut at step {k}")
    r = R12OtaRing(stock, reboot_at_write=40)
    rc, text = _emu_install("r12", (r, a.r12_stock), imgs[0] if os.path.isfile(imgs[0]) else a.r12_stock)
    rc2, _t = _emu_install("r12", (r, a.r12_stock), imgs[0] if os.path.isfile(imgs[0]) else a.r12_stock)
    check(rc == 11 and rc2 == 0, "LOCAL D4 power lost while receiving: old app kept; the next run installs")


def _local_r09(a):
    stock = _stock(a.r09_stock, models.R09)
    if stock is None:
        print("SKIP local R09: no --r09-stock")
        return
    from fakering_ota import OtaRing
    base = "RT09CR2_3.00.03_260929"
    ladder = [a.r09_stock]
    for n in (f"{base}-h1-security.bin", f"{base}-v1.1.bin"):
        p = os.path.join(a.r09_images, n)
        if os.path.isfile(p) and ru.r09_emu_admitted(sha(open(p, "rb").read())):
            ladder += [p, a.r09_stock]
    r = OtaRing(stock)
    for p in ladder:
        data = open(p, "rb").read()
        rc, text = _emu_install("r09", (r, a.r09_stock), p)
        check(rc == 0 and sha(r.flash.app_image()) == sha(fakering_py.inflash_of(data)) and not r.bricked,
              f"LOCAL R09 ladder: {os.path.basename(p)} through the R09 app's own update code: exit 0")
    r = OtaRing(stock)
    lines = []
    rc = asyncio.run(ru.run(ru.parse(["--model", "r09", "--image", PNEW["r09"], "--emu", a.r09_stock]), lines.append,
                            ring=r))
    check(rc == 10 and "README rule 1" in "\n".join(lines), "LOCAL README rule 1: a non-admitted image never goes "
                                                            "to the R09 fake")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--r12-stock")
    ap.add_argument("--r12-images", default=os.path.join(os.path.dirname(HERE), "out", "r12"))
    ap.add_argument("--r09-stock")
    ap.add_argument("--r09-images", default=os.path.join(os.path.dirname(HERE), "out", "test-images"))
    a = ap.parse_args()
    for t in (t_preflight, t_reply_wait, t_faults, t_interrupt, t_ring_side, t_other_model, t_arguments, t_write_site,
              t_dry_and_source, t_records, t_session, t_shim):
        try:
            t()
        except Exception as ex:
            import traceback
            traceback.print_exc()
            check(False, f"{t.__name__} crashed: {type(ex).__name__}: {ex}")
    try:
        t_local(a)
    except Exception as ex:
        import traceback
        traceback.print_exc()
        check(False, f"t_local crashed: {type(ex).__name__}: {ex}")
    text = "\n".join(SCREEN)
    check(not any(x in text for x in (A1, A2, A3, A9)), f"I6 no synthetic address on any screen ({len(SCREEN)})")
    check(DEAD.hex() not in text and DEAD[:4].hex() not in text, "I6 no reply bytes on any screen")
    plain = text.replace("NOT installed", "")
    hit = re.search(r"(?i)(?<!not )\binstalled\b", plain)
    low = text.lower().replace("put it on its charger", "")        # S4 advice (sysble) is not a claim
    ci = low.find("charger")
    check(not hit and ci < 0,
          f"I6 never 'installed', never a charger claim ({low[max(0, ci - 120):ci + 20] if ci >= 0 else ''!r})")
    try:
        fakebleak.assert_clean()
        check(True, "H6 guard clean: no real Bluetooth module, no violation, no trap touched")
    except AssertionError as ex:
        check(False, str(ex))
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"test_ringupdate: {PASSES[0]} passed, {len(FAILS)} failed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
