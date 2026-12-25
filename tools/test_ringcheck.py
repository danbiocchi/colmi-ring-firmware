"""test_ringcheck.py -- offline tests of ringcheck.py (M1): the firmware-file check (Q1), the compare (Q10), the phase
ranges (D2), the strict reader (D3: exact frame counts, checksums, padding, quiet times, every block read twice, no
retries), the command-line tool of r12read.py for both models (phases A-D, exits 0 and 10-20, the restored
never-contact rule), session mode (phase I identify, phase A preread / check, exit 24, the stop line), and the r12read
shim. Ported from the private test_r12read.py (every case that still applies) and the engine cases of
test_r12read_emu.py / test_ringread.py.

CI part: pure-Python rings (fakering_py.PyRing) with synthetic images; no vendor code, no ring data.
LOCAL part (only with --r12-stock PATH): phase A through the R12 vendor file's own c0 code in emu.py
(fakering_r12_emu.EmuR12 behind fakebleak): chunks 112 and 512, not_ready as in the file, flipped bytes, the
identity gate, faults. Without the path it is skipped.

    python -I -B tools/test_ringcheck.py [--quick] [--r12-stock STOCK/RT11CR_1.00.08_250514.bin]

--quick (the mutation loop) skips the phase C and D reads (the largest ranges).

Exit 0 = every check passed.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fakebleak                                            # noqa: E402

fakebleak.install()
import argparse, ast, asyncio, contextlib, hashlib, io, json, re, shutil, struct, tempfile, threading, time  # noqa

import fakering_py                                          # noqa: E402
import models                                               # noqa: E402
import ringcheck                                            # noqa: E402
import ringlink                                             # noqa: E402
import sysble                                               # noqa: E402

QUICK = "--quick" in sys.argv
PASSES, FAILS, SCREEN = [0], [], []
TMP = tempfile.mkdtemp(prefix="ringcheck-test-")
A1, A2, A3, A9 = "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02", "AA:BB:CC:DD:EE:03", "AA:BB:CC:DD:EE:09"
HARD = []
ringlink._hard_exit = HARD.append
EXIT = ringcheck.EXIT
SHORT = dict(READ_EXTRA_WAIT=0.002, GATT_TIMEOUT=0.3, CONNECT_TIMEOUT=0.3, CONNECT_MARGIN=0.2, DISCONNECT_TIMEOUT=0.3,
             MTU_WAIT=0.1,
             READ_REPLY_TIMEOUT=0.3, READ_RANGE_QUIET=0.05, SCAN_SECONDS=2, SCAN_MARGIN=1, POLL=0.01)
PROD = {k: getattr(models, k) for k in SHORT}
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


def write(name, data):
    p = os.path.join(TMP, name)
    with open(p, "wb") as f:
        f.write(data)
    return p


IMG = {k: fakering_py.synthetic_image(k, seed=1) for k in ("r09", "r12")}
IMG2 = {k: fakering_py.synthetic_image(k, seed=2) for k in ("r09", "r12")}
PATH = {k: write(f"{k}-1.bin", v) for k, v in IMG.items()}
PATH2 = {k: write(f"{k}-2.bin", v) for k, v in IMG2.items()}


def ring(k="r12", image=None, **kw):
    _n, hw, fw = PROFILE[k]
    kw.setdefault("hardware", hw)
    kw.setdefault("firmware", fw)
    return fakering_py.PyRing(k, fakering_py.inflash_of(image or IMG[k]), **kw)


def world(*entries):
    """entries: (ring, name, address[, trap[, manufacturer data]]). Installs a fresh fake world."""
    w = fakebleak.install(fakebleak.World(sysble.system()))
    for e in entries:
        w.add(e[0], name=e[1], address=e[2], trap=len(e) > 3 and e[3], manufacturer_data=e[4] if len(e) > 4 else None)
    return w


class Run:
    pass


def cli(k, r, *extra, entries=None, fw=None, phase="A", name=None, address=A1, nots=(A9,), allow=True, limit=60):
    """One command-line run of ringcheck.run against `r` (and other entries)."""
    n = name or PROFILE[k][0]
    w = world(*(entries if entries is not None else [(r, n, A1)]))
    out = os.path.join(TMP, "runs", str(time.monotonic_ns()))
    argv = ["--model", k, "--phase", phase, "--fw", fw or PATH[k], "--address", address, "--expect-name", n,
            "--confirm", "test run", "--out", out, "--chunk", "112"] + [x for a in nots for x in ("--not-address", a)]
    if allow:
        argv.append("--allow-non-stock-file")
    lines = []
    res = Run()
    res.rc = asyncio.run(asyncio.wait_for(ringcheck.run(ringcheck.parse(argv + list(extra)), lines.append), limit))
    res.text = "\n".join(lines)
    SCREEN.append(res.text)
    res.world, res.ring = w, r
    res.man, res.dir = None, None
    base = os.path.join(out, k)
    if os.path.isdir(base) and os.listdir(base):
        res.dir = os.path.join(base, sorted(os.listdir(base))[-1])
        with open(os.path.join(res.dir, "manifest.json"), encoding="utf-8") as f:
            res.man = json.load(f)
    res.c0 = [d for c, d, _r in getattr(r, "writes", ()) if c == models.CMD_WRITE and d[0] == 0xC0]
    return res


def parse_rc(argv, model=None):
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            ringcheck.parse(argv, model)
        return "ok", err.getvalue()
    except SystemExit as ex:
        SCREEN.append(err.getvalue())
        return ex.code, err.getvalue()


# ------------------------------------------------------------------------------------------ pins
def t_pins():
    check(dict(EXIT) == {"ok": 0, "args": 2, "refused": 10, "stopped": 11, "scan": 12, "connect": 13, "identity": 14,
                         "record": 15, "hung": 16, "different": 17, "file": 18, "not_stock": 19, "interrupted": 20,
                         "inconsistent": 24}, "exit codes are exactly the documented ones")
    check((ringcheck.MIN_CHUNK, models.READ_MAX_LEN, ringcheck.DEFAULT_CHUNK) == (112, 512, 112),
          "chunks: 112 .. 512, default 112")
    with patch(models, **PROD):
        a = ringcheck.session_budget([("app", 0x826000, 0x848784)], 112)
        capped = ringcheck.session_budget([("x", 0, 0x1000000)], 112)
        check(PROD["READ_REPLY_TIMEOUT"] == 3 and PROD["READ_RANGE_QUIET"] >= 0.5 and models.READ_QUIET_MAX <= 0.4
              and models.READ_EXTRA_WAIT >= 0.03, "production reply limit 3 s and quiet times")
    check(a == 60 + 2 * 1261 * 0.5 and capped == 3600, f"session budget 60 + n x 0.5 s, cap 3600 ({a}, {capped})")
    check(ringlink.DEFAULT_OUT.endswith(os.path.join("out", "ring-dumps")), "default records: out/ring-dumps")


# ------------------------------------------------------------------------------------------ the file (Q1)
def variant(k, mut, fix=True):
    b = bytearray(IMG[k])
    mut(b)
    if fix:
        import fwbuild
        img = fwbuild.Image(bytes(b))
        img.recompute()
        return img.build()
    return bytes(b)


def resum(data):
    """The wrapper sum32 recomputed only: everything consistent but the header digest."""
    b = bytearray(data)
    struct.pack_into("<I", b, 0xC, sum(b[0x50:]) & 0xFFFFFFFF)
    return bytes(b)


def refused(k, data):
    try:
        ringcheck.load_fw(write("v.bin", data), models.MODELS[k])
        return None
    except ringcheck.FileRefused as ex:
        return str(ex)


def t_file():
    for k in ("r09", "r12"):
        fw = ringcheck.load_fw(PATH[k], models.MODELS[k])
        want = hashlib.sha256(fakering_py.inflash_of(IMG[k])).hexdigest()
        check(fw["expected_sha256"] == want and not fw["is_stock_file"] and fw["end"] == 0x826000 + len(IMG[k]) - 80,
              f"Q1 {k}: a consistent image loads, marked not stock, with its in-flash sha256")
        other = "r09" if k == "r12" else "r12"
        check(refused(k, IMG[other]) is not None, f"Q1 {k}: the other model's file is refused")
        mirror = models.MODELS[k].mirror.encode()
        cases = {
            "wrapper magic": variant(k, lambda b: b.__setitem__(0, 0), fix=False),
            "sum32": variant(k, lambda b: b.__setitem__(0xC, b[0xC] ^ 1), fix=False),
            "body lengths differ": variant(k, lambda b: b.__setitem__(8, b[8] ^ 1), fix=False),
            f"{mirror.decode()} inside the image": variant(k, lambda b: b.__setitem__(slice(0x600, 0x604), mirror)),
            "hardware string": variant(k, lambda b: b.__setitem__(0x30, ord("X"))),
            "firmware string": variant(k, lambda b: b.__setitem__(0x10, ord("X"))),
            "bytes after the firmware string's NUL": variant(k, lambda b: b.__setitem__(0x2F, 0x41)),
            "ic type": variant(k, lambda b: b.__setitem__(0x50, 0x0D)),
            "image id": variant(k, lambda b: b.__setitem__(0x54, 0x92)),
            "stale digest": variant(k, lambda b: b.__setitem__(0x700, 1), fix=False),
            "stale digest, wrapper sum right": resum(variant(k, lambda b: b.__setitem__(0x700, 1), fix=False)),
            "truncated": IMG[k][:-100],
            "too short": IMG[k][:0x400],
            "version parts missing": variant(k, lambda b: b.__setitem__(slice(0x650, 0x650 + 22), bytes(22))),
        }
        for label, data in cases.items():
            check(refused(k, data) is not None, f"Q1 {k}: {label} -> refused")
    big = variant("r12", lambda b: b.extend(bytes(0x24000)))
    check("past" in (refused("r12", big) or ""), "Q1 an image ending past the app slot is refused before anything else")
    check(refused("r12", None or b"") is not None, "Q1 an empty file is refused")
    try:
        ringcheck.load_fw(os.path.join(TMP, "missing.bin"), models.R12)
        check(False, "Q1 a missing file is refused")
    except ringcheck.FileRefused:
        check(True, "Q1 a missing file is refused")


# ------------------------------------------------------------------------------------------ compare (Q10)
def t_compare():
    m = models.R12
    body = IMG["r12"][0x50:]
    act = fakering_py.inflash_of(IMG["r12"])
    r = ringcheck.compare_app(m, body, act)
    check(r["matches_file"] and r["not_ready_cleared"] and r["differences"] == [], "Q10 not_ready cleared = match")
    r = ringcheck.compare_app(m, body, body)
    check(r["matches_file"] and not r["not_ready_cleared"], "Q10 identical = match, not_ready not cleared")
    b = bytearray(act)
    b[0x1000] ^= 1
    r = ringcheck.compare_app(m, body, bytes(b))
    check(not r["matches_file"] and r["differences"] == [[hex(0x827000), 1]], "Q10 one flipped byte at its address")
    b = bytearray(act)
    b[2] ^= 0x02
    check(ringcheck.compare_app(m, body, bytes(b))["differences"] == [["0x826002", 1]],
          "Q10 another ctrl_flag bit is a difference at 0x826002")
    b = bytearray(body)
    b[3] ^= 0x80
    check(ringcheck.compare_app(m, body, bytes(b))["differences"] == [["0x826003", 1]],
          "Q10 the not_ready rule covers byte 2 only")
    r = ringcheck.compare_app(m, body, act[:-1])
    check(not r["matches_file"] and r["differences"] == [[hex(0x826000 + len(body) - 1), 1]], "Q10 a short dump")
    b = bytearray(act)
    for i in range(0x1000, 0x1000 + 200, 2):
        b[i] ^= 1
    check(len(ringcheck.compare_app(m, body, bytes(b))["differences"]) == 50, "Q10 runs listed up to 50")


# ------------------------------------------------------------------------------------------ ranges (D2)
def t_ranges():
    end = 0x826000 + len(IMG["r12"]) - 0x50
    P = {p: ringcheck.phase_ranges(p, end) for p in "ABCD"}
    check(P["A"] == [("app", 0x826000, end)], "D2 phase A is the image")
    check(P["B"] == [("flash_low", 0x800000, 0x826000), ("flash_high", end, 0x880000)], "D2 phase B: flash around it")
    check(P["C"] == [("rom_known", 0, 0x41000)] and P["D"] == [("ram", 0x200000, 0x210000)], "D2 phases C and D")
    for bad in ("E", "a", "", "AB"):
        check(isinstance(_err(lambda bad=bad: ringcheck.phase_ranges(bad, end)), ringlink.Refused),
              f"D2 phase {bad!r} does not exist")
    for e in (0x826000, models.APP_END_MAX + 1, 0x900000):
        check(isinstance(_err(lambda e=e: ringcheck.phase_ranges("A", e)), ringlink.Refused),
              f"D2 an image end of 0x{e:x} is refused")


def _err(fn):
    try:
        fn()
    except Exception as ex:
        return ex
    return None


# ------------------------------------------------------------------------------------------ the reader (D3)
async def reader_on(r, chunk=112, keep_changed=False, ranges=None):
    w = world((r, PROFILE["r12"][0], A1))
    link = ringlink.Link(models.R12, w.entries[0][0], ringlink.Events(enabled=False),
                         read_ranges=ranges or ringlink.APP_RANGES)
    await link.connect()
    await link.identity()
    link.layout()
    await link.subscribe("6e40")
    return link, ringcheck.Reader(link, chunk, keep_changed)


def read_with(faults, n=112, addr=0x826000, chunk=112):
    async def go():
        r = ring(faults=faults)
        link, rd = await reader_on(r, chunk)
        try:
            got = await rd.request(addr, n)
            res = ("ok", got)
        except ringlink.Stopped as ex:
            res = (ex.kind, ex)
        await link.close()
        return res, rd, r
    return asyncio.run(go())


def t_reader():
    act = fakering_py.inflash_of(IMG["r12"])
    for n, a in ((1, 0x826001), (14, 0x826003), (15, 0x826005), (16, 0x826007), (112, 0x826009), (512, 0x82600B)):
        (kind, got), rd, r = read_with((), n, a)
        check(kind == "ok" and got == act[a - 0x826000:a - 0x826000 + n], f"D3 a {n}-byte read at an odd address")
    for label, faults, want, n in (("a bad checksum", (("c0_badsum", 0),), "bad_checksum", 112),
                                ("one frame too few", (("c0_short", 0),), "timeout", 112),
                                ("one frame too many (caught by the quiet wait)", (("c0_extra", 0),), "stray", 112),
                                ("non-zero padding", (("c0_pad", 0),), "padding", 100),
                                ("a dropped frame", (("drop", 3),), "timeout", 112),
                                ("a corrupted frame", (("corrupt", 2),), "bad_checksum", 112),
                                ("a duplicated frame", (("duplicate", 7),), "stray", 112)):
        (kind, ex), rd, r = read_with(faults, n)
        c0 = [d for c, d, _x in r.writes if d[0] == 0xC0]
        check(kind == want and len(c0) == 1, f"D3 {label}: stop ({kind}), no retry ({len(c0)} request)")
    (kind, got), rd, r = read_with((("unsolicited", 1, bytes([0x73, 4]) + bytes(13) + bytes([0x77])),), 112)
    check(kind == "ok" and rd.other, "D3 a non-c0 notification inside a reply is set aside; the data is right")

    async def stray_before():
        r = ring(faults=(("unsolicited", 1, bytes([0xC0]) + bytes(14) + bytes([0xC0])),))
        link, rd = await reader_on(r)
        try:
            await rd.request(0x826000, 112)
            res = "read"
        except ringlink.Stopped as ex:
            res = ex.kind
        n = len([d for c, d, _x in r.writes if d[0] == 0xC0])
        await link.close()
        return res, n, rd.stray
    res, n, stray = asyncio.run(stray_before())
    check(res == "stray" and stray and n == 1, f"D3 a stray c0 frame after a reply stops the run ({res}, {n} requests)")

    async def double(flip, keep):
        r = ring(faults=(("flip_second", flip),))
        link, rd = await reader_on(r, keep_changed=keep)
        try:
            out = await rd.read_range("app", 0x826000, 0x826000 + 0x400)
            res = ("ok", len(out))
        except ringlink.Stopped as ex:
            res = (ex.kind, str(ex))
        await link.close()
        return res, rd
    res, rd = asyncio.run(double(0x826000 + 112 * 3, False))
    check(res[0] == "changed" and "0x826150" in res[1] and len(rd.partial["app"]) == 112 * 3,
          f"D3 a block that differs between its two reads stops; earlier blocks kept ({res})")
    res, rd = asyncio.run(double(0x826000 + 112 * 3, True))
    check(res == ("ok", 0x400) and rd.changed == {"app": ["0x826150"]}, "D3 phase D lists a changed block")

    async def range_quiet():
        r = ring()
        link, rd = await reader_on(r)
        loop, real = asyncio.get_running_loop(), r._c0
        stray = bytes([0xC0]) + bytes(14) + bytes([0xC0])

        def late(addr, n):                  # after the last block's second read: a c0 frame 20 ms later
            real(addr, n)
            if r.reads.get(addr) == 2 and addr + n == 0x826000 + 112 * 3:
                loop.call_later(0.02, r._notify, models.CMD_NOTIFY, stray)
        r._c0 = late
        try:
            await rd.read_range("app", 0x826000, 0x826000 + 112 * 3)
            res = "read"
        except ringlink.Stopped as ex:
            res = ex.kind
        await link.close()
        return res, rd.stray
    check(asyncio.run(range_quiet()) == ("stray", True), "D3 a c0 frame in the end-of-range quiet time stops the run")
    class LongFrame(fakering_py.PyRing):
        def _notify(self, char, data):
            if data[:1] == b"\xc0" and not getattr(self, "done", False):
                self.done = True
                data = data + b"\x00"
            super()._notify(char, data)

    async def long_frame():
        r = LongFrame("r12", fakering_py.inflash_of(IMG["r12"]), hardware=PROFILE["r12"][1],
                      firmware=PROFILE["r12"][2])
        link, rd = await reader_on(r)
        try:
            await rd.request(0x826000, 112)
            res = "read"
        except ringlink.Stopped as ex:
            res = ex.kind
        await link.close()
        return res
    check(asyncio.run(long_frame()) == "bad_frame", "D3 a reply frame of 17 bytes stops the run")
    for plen in (0, 0x24000 - 0x400 + 1):
        h = bytearray(fakering_py.inflash_of(IMG["r12"])[:0x400])
        struct.pack_into("<I", h, 8, plen)
        check(ringcheck.header_problems(bytes(h)) == ["header + payload outside the app slot"],
              f"D4 header_problems: payload_len 0x{plen:x} is outside the app slot")
    check(isinstance(_err(lambda: ringcheck.Reader(None, 111)), ringlink.Refused)
          and isinstance(_err(lambda: ringcheck.Reader(None, 513)), ringlink.Refused), "D3 chunk 111 and 513 refused")

    async def stop_between():
        r = ring()
        link, rd = await reader_on(r)
        rd.stop = threading.Event()
        rd.stop.set()
        try:
            await rd.request(0x826000, 112)
            res = "read"
        except ringcheck.Interrupted:
            res = "interrupted"
        n = len(r.writes)
        await link.close()
        return res, n
    res, n = asyncio.run(stop_between())
    check(res == "interrupted", f"4.4 a stop line is checked between requests ({res})")


# ------------------------------------------------------------------------------------------ command line
def t_cli():
    for k in ("r12", "r09"):
        r = ring(k)
        res = cli(k, r)
        act = fakering_py.inflash_of(IMG[k])
        need = 2 * -(-len(act) // 112)
        check(res.rc == EXIT["not_stock"] and "NOT the stock image" in res.text,
              f"{k} phase A against the ring's own non-stock image: exit 19 ({res.rc})")
        check(len(res.c0) == need and all(ringlink.check_read(f) for f in res.c0),
              f"{k} exactly {need} c0 frames, every block twice, all inside the app slot")
        app = open(os.path.join(res.dir, "app.bin"), "rb").read() if res.dir else b""
        check(app == act and res.man["result"]["matches_file"] and res.man["confirm"] == "test run"
              and res.man["address"] == "..:EE:01" and A1 not in json.dumps(res.man),
              f"{k} app.bin is the image as in flash; the manifest holds the note and the masked address only")
        check(res.man["partial"] == {} and res.man["disconnect"] == "ok" and A1 not in res.text,
              f"{k} no partial for a completed range; disconnected; no full address on screen")
        reads = [x for x in r.log if x[0] == "read"]
        check(reads == [("read", "2a27"), ("read", "2a26")], f"{k} only the two DIS strings were read")
        check([op for _a, op in res.world.log].count("connect") == 1, f"{k} connected once")
    res = cli("r12", ring(), allow=False)
    check(res.rc == EXIT["file"] and not res.world.clients, "a consistent non-stock file without --allow: exit 18")
    res = cli("r12", ring(image=IMG2["r12"]), "--chunk", "512")
    check(res.rc == EXIT["different"] and res.man["result"]["differences"], "the ring runs another image: exit 17")
    res = cli("r12", ring(), fw=PATH["r09"])
    check(res.rc == EXIT["file"] and not res.world.clients, "the R09 file for an R12 run: exit 18 before any scan")
    for label, kw in (("R09 hardware", dict(hardware=models.R09.hardware)),
                      ("firmware 1.00.07", dict(firmware="RT11CR_1.00.07_240101")),
                      ("hardware with a NUL tail", dict(hardware=models.R12.hardware.encode() + b"\0X"))):
        r = ring(**kw)
        res = cli("r12", r, "--chunk", "512")
        check(res.rc == EXIT["identity"] and not res.c0 and not r.subs and res.man["disconnect"] == "ok",
              f"identity gate, {label}: exit 14, zero c0, no subscription, disconnected, record kept")
    entries_cases = (
        ("R09 name at an unlisted address", [(ring(), "COLMI R12_EE01", A1), (ring(), "R09_EE03", A3, True)], 10),
        ("R12 name on the banned address", [(ring(), "COLMI R12_EE01", A1), (ring(), "COLMI R12_EE09", A9, True)],
         10),
        ("another device with the expected name", [(ring(), "COLMI R12_EE01", A1),
                                                   (ring(), "COLMI R12_EE01", A2, True)], 10),
        ("only the R09 advertising", [(ring(), "COLMI Ring 2", A9, True)], 10),
        ("name / address mismatch", [(ring(), "COLMI R12_9999", A1, True)], 10),
    )
    for label, entries, want in entries_cases:
        res = cli("r12", entries[0][0], entries=entries)
        check(res.rc == want and not res.world.clients and not fakebleak.TRAPS, f"selection: {label}: exit {want}, "
              f"nothing contacted ({res.rc})")
    two = [(ring(), "COLMI R12_EE01", A1, True), (ring(), "COLMI R12_EE02", A2)]
    res = cli("r12", two[1][0], entries=two, name="COLMI R12_EE02", address=A2)
    check(res.rc == EXIT["not_stock"], "two R12s: --address and --expect-name pick that one")
    w = world()
    w.scan_error = OSError(f"adapter\x1b[2J {A1} is off")
    lines = []
    argv = ["--model", "r12", "--phase", "A", "--fw", PATH["r12"], "--allow-non-stock-file", "--address", A1,
            "--expect-name", "COLMI R12_EE01", "--not-address", A9, "--confirm", "x", "--out", TMP]
    rc = asyncio.run(ringcheck.run(ringcheck.parse(argv), lines.append))
    check(rc == EXIT["scan"] and A1 not in "\n".join(lines), "a scan failure: exit 12, nothing contacted, masked")
    res = cli("r12", ring(faults=(("hang_connect",),)))
    check(res.rc == EXIT["connect"] and res.man["connected"] is False, "a connection that hangs: exit 13")
    res = cli("r12", ring(faults=(("auth_error",),)))
    check(res.rc == EXIT["connect"] and "never pairs" in res.text, "a pairing request: exit 13, never paired")
    for label, faults, keep in (("bad checksum at request 3", (("c0_badsum", 2),), 112),
                                ("disconnect mid-read", (("cut_after_writes", 6),), 112 * 3)):
        res = cli("r12", ring(faults=faults))
        part = res.man["partial"].get("app", {})
        check(res.rc == EXIT["stopped"] and part.get("bytes") == keep and res.man["disconnect"] == "ok",
              f"{label}: exit 11, what was read kept as partial ({part.get('bytes')})")
        if "checksum" in label:
            check(part.get("note") == ringcheck.PARTIAL_NOTE, "bad checksum: the partial says the reads were equal")
    res = cli("r12", ring(faults=(("c0_extra", 4),)))
    check(res.rc == EXIT["stopped"] and res.man["partial"]["app"]["note"] == ringcheck.STRAY_NOTE,
          "a stray frame: the kept partial says a stray frame was seen")
    res = cli("r12", ring(faults=(("flip_second", 0x826000 + 112 * 5),)))
    check(res.rc == EXIT["stopped"] and "differ" in res.man["stopped"], "phase A: a block that differs stops the run")
    for phase, names in (("B", ("flash_low", "flash_high")),) + (() if QUICK else (("C", ("rom_known",)),
                                                                                    ("D", ("ram",)))):
        r = ring()
        res = cli("r12", r, "--chunk", "512", phase=phase)
        ok = res.rc == EXIT["ok"] and all(os.path.exists(os.path.join(res.dir, f"{n}.bin")) for n in names)
        rng = ringcheck.phase_ranges(phase, 0x826000 + len(IMG["r12"]) - 0x50)
        inside = all(any(lo <= struct.unpack(">I", f[1:5])[0] < hi for _n, lo, hi in rng) for f in res.c0)
        check(ok and inside, f"phase {phase}: exit 0, every frame inside its ranges, one .bin per range")
        if phase == "B":
            check(not any(0x826000 <= struct.unpack(">I", f[1:5])[0] < 0x826000 + len(IMG["r12"]) - 0x50
                          for f in res.c0),
                  "phase B: no frame inside the app image")
    res = cli("r12", ring(faults=(("flip_second", 0x800000 + 512 * 2),)), "--chunk", "512", phase="B")
    check(res.rc == EXIT["stopped"] and "differ" in res.man["stopped"], "phase B: a flash block that differs stops")
    with patch(models, READ_SESSION_BASE=0.3, READ_PER_REQUEST=0.0):
        res = cli("r12", ring())
    check(res.rc == EXIT["stopped"] and "deadline" in res.man["stopped"] and res.man["partial"],
          "the session deadline: exit 11, recorded, partial kept")
    res = cli("r12", ring(faults=(("hang_disconnect",),)), "--chunk", "512")
    check(res.rc == EXIT["not_stock"] and res.man["disconnect"] == "failed (TimeoutError)",
          "a disconnect that never finishes is given up; the result kept")


def t_args():
    base = ["--model", "r12", "--phase", "A", "--fw", PATH["r12"], "--address", A1, "--expect-name",
            "COLMI R12_EE01", "--not-address", A9, "--confirm", "go"]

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
    bad = {"no --confirm": without("--confirm"), "blank --confirm": base[:-1] + ["   "],
           "no --not-address (restored rule)": without("--not-address"), "no --address": without("--address"),
           "the address also banned": base + ["--not-address", A1], "no --expect-name": without("--expect-name"),
           "--expect-name not an R12 name": [x if x != "COLMI R12_EE01" else "R09_EE01" for x in base],
           "--expect-name with the R09's number": [x if x != "COLMI R12_EE01" else "Blue R09" for x in base],
           "a blank --expect-name": [x if x != "COLMI R12_EE01" else "  " for x in base],
           "a custom name without --address": [x if x != "COLMI R12_EE01" else "Blue R12"
                                               for x in without("--address")],
           "--chunk 111": base + ["--chunk", "111"], "--chunk 513": base + ["--chunk", "513"],
           "--out inside the repo": base + ["--out", HERE], "--out in a firmware folder":
               base + ["--out", os.path.join(TMP, "firmware")], "--scan-seconds 100": base + ["--scan-seconds", "100"],
           "an abbreviated option": ["--mod", "r12", "--phase", "A", "--fw", PATH["r12"], "--dry-run"],
           "phase I on the command line": ["--model", "r12", "--phase", "I", "--fw", PATH["r12"], "--dry-run"],
           "--session-stdin with an address": ["--phase", "I", "--session-stdin", "--address", A1],
           "--session-stdin phase A without a model": ["--phase", "A", "--session-stdin"]}
    for label, argv in bad.items():
        check(parse_rc(argv)[0] == 2, f"parse refuses {label}")
    check(parse_rc(base)[0] == "ok", "parse accepts a complete real-run command line")
    check(parse_rc(["--model", "r12", "--phase", "B", "--fw", PATH["r12"], "--dry-run"])[0] == "ok",
          "parse accepts a dry run with --model, --phase and --fw")
    rc, err = parse_rc(["--model", "r12", "--phase", "A", "--fw", PATH["r12"], A1])
    check(rc == 2 and A1 not in err and "..:EE:01" in err, "argparse does not echo a stray address")
    ns = argparse.Namespace(**vars(ringcheck.parse(base + ["--allow-non-stock-file"])))
    for label, kw in (("no note", dict(confirm=None)), ("empty never-contact list", dict(not_address=[])),
                      ("address banned", dict(not_address=[A1])),
                      ("name not the model's", dict(expect_name="R09_EE01")),
                      ("custom name with the R09's number", dict(expect_name="Blue R09")),
                      ("no name", dict(expect_name=None)), ("empty name", dict(expect_name="")),
                      ("custom name without an address", dict(expect_name="Blue R12", address=None)),
                      ("chunk 600", dict(chunk=600))):
        a = argparse.Namespace(**{**vars(ns), **kw})
        world((ring(), "COLMI R12_EE01", A1))
        lines = []
        rc = asyncio.run(ringcheck.run(a, lines.append))
        check(rc == EXIT["refused"] and not fakebleak.current().scan_calls,
              f"run() itself refuses {label}: exit 10 before any scan")
    lines = []
    world((ring(), "COLMI R12_EE01", A1, True))
    for phase in "ABCD":
        rc = asyncio.run(ringcheck.run(ringcheck.parse(["--model", "r12", "--phase", phase, "--fw", PATH["r12"],
                                                        "--allow-non-stock-file", "--dry-run"]), lines.append))
        check(rc == 0 and not fakebleak.current().scan_calls and not fakebleak.TRAPS,
              f"dry run phase {phase}: exit 0, every frame through the guard, nothing contacted")


# ------------------------------------------------------------------------------------------ session mode
SALT_H, SALT_M = "11" * 16, "22" * 16


def handle_ref(address):
    return sysble.handle_ref(type("C", (), {"handle": type("H", (), {"address": address})()})(), bytes.fromhex(SALT_H))


def sess(kind, **kw):
    work = os.path.join(TMP, "work", str(time.monotonic_ns()))
    os.makedirs(work)
    s = {"v": 1, "kind": kind, "model": "r12", "key": "EE01", "handle_ref": handle_ref(A1), "handle_salt": SALT_H,
         "not_mine": [], "mark_salt": SALT_M, "known_names": [], "expect": None, "work": work,
         "records": os.path.join(work, "records"), "journal": None, "target": None, "old": None, "restart": False,
         "preread_at": None}
    if kind == "identify":
        s.update(model=None, key=None, handle_ref=None)
    elif kind == "preread":
        s["expect"] = {"hardware": models.R12.hardware, "firmware": [models.R12.firmware[0]]}
    else:
        fw = models.R12.firmware[0]
        new = fakering_py.inflash_of(IMG["r12"])
        old = fakering_py.inflash_of(IMG2["r12"])
        s.update(expect={"hardware": models.R12.hardware, "firmware": [fw, fw]},
                 target={"build": "r12h1", "file_sha256": hashlib.sha256(IMG["r12"]).hexdigest(),
                         "inflash_sha256": hashlib.sha256(new).hexdigest(), "dis_firmware": fw,
                         "length": len(IMG["r12"])},
                 old={"build": "stock", "inflash_sha256": hashlib.sha256(old).hexdigest(), "dis_firmware": fw,
                      "length": len(IMG2["r12"])})
    s.update(kw)
    return s


class KeepOpen(io.StringIO):
    """stdin of a child whose parent keeps the pipe open: one session line, then nothing (readline blocks), or a stop
    line after `stop_after` (seconds, or a threading.Event)."""

    def __init__(self, text, stop_after=None):
        super().__init__(text)
        self.stop_after, self.first = stop_after, True

    def readline(self, *a):
        if self.first:
            self.first = False
            return super().readline(*a)
        if isinstance(self.stop_after, threading.Event):
            self.stop_after.wait(60)
            return "stop\n"
        if self.stop_after is not None:
            time.sleep(self.stop_after)
            return "stop\n"
        time.sleep(3600)


def session_run(s, r, phase=None, model="r12", stdin=None, entries=None):
    world(*(entries if entries is not None else [(r, "COLMI R12_EE01", A1)]))
    out = io.StringIO()
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            args = ringcheck.parse(["--phase", phase or ("I" if s["kind"] == "identify" else "A"), "--session-stdin"]
                                   + ([] if s["kind"] == "identify" else ["--model", model]))
    except SystemExit as ex:
        return ex.code, []
    rc = ringcheck.session_main(args, stdin or KeepOpen(json.dumps(s) + "\n"), out)
    evs = [json.loads(x) for x in out.getvalue().splitlines()]
    SCREEN.append(out.getvalue())
    return rc, evs


def types_of(evs):
    return [e["type"] if e["type"] != "step" else "step:" + e["name"] for e in evs]


def t_session():
    r = ring()
    s = sess("identify")
    at_scan, real_find = [], ringlink.session_find

    async def spy(s_, events, code):
        at_scan.append(sorted(os.listdir(s_["records"])) if os.path.isdir(s_["records"]) else [])
        return await real_find(s_, events, code)
    with patch(ringlink, session_find=spy):
        rc, evs = session_run(s, r)
    check(len(at_scan) == 1 and len(at_scan[0]) == 1, f"C1 the session record exists before the scan ({at_scan})")
    t = types_of(evs)
    order = ["hello", "step:record", "step:scan", "progress", "candidates", "ring", "step:connect", "step:identity",
             "identity", "step:layout", "layout", "step:subscribe", "step:battery", "battery", "step:header", "header",
             "step:mtu", "mtu", "step:close", "exit"]
    check(rc == 0 and t == order, f"C1-C9 identify: exit 0, events in the documented order ({t})")
    hdr = next(e for e in evs if e["type"] == "header")
    check(hdr["ok"] and hdr["length"] == len(IMG["r12"]) - 0x50 and hdr["build"] is None,
          "C7 the header event: fields right, an unknown build named None")
    c0 = [d for c, d, _x in r.writes if d[0] == 0xC0]
    check(len(c0) == 2 * -(-0x400 // 112), f"C7 the header is read twice ({len(c0)} requests)")
    ring_ev = next(e for e in evs if e["type"] == "ring")
    check(ring_ev["key"] == "EE01" and ring_ev["ref"] == handle_ref(A1) and A1 not in json.dumps(evs),
          "S3 the ring event: key, handle_ref, no address")
    recs = os.listdir(s["records"])
    check(len(recs) == 1 and recs[0].endswith("-identify-XXXX.json"), f"C1 one session record ({recs})")
    check(record_of(s)["search"] == {"scans": 1, "heard": 1}, f"C1 the record holds the search ({record_of(s)})")
    r = ring(firmware=models.R12.shown_only[0] if models.R12.shown_only else "RT11CR_1.00.07_240101")
    rc, evs = session_run(sess("identify"), r)
    check(rc == EXIT["identity"] and "battery" not in types_of(evs) and not r.subs,
          "C4 an unsupported firmware: exit 14, no subscription, no battery")
    r = ring(mtu=100)
    rc, evs = session_run(sess("identify"), r)
    mtu = next(e for e in evs if e["type"] == "mtu")
    check(rc == 0 and mtu["ok"] is False, "C9 phase I never refuses on MTU (display only)")
    r = ring("r09")
    rc, evs = session_run(sess("identify"), r, entries=[(r, "COLMI R12_EE01", A1)])
    check(rc == EXIT["identity"] and not r.subs and "battery" not in types_of(evs),
          f"C3 identify: a ring named as an R12 whose hardware is an R09 is refused (exit 14) ({rc})")
    s = sess("preread")
    os.makedirs(os.path.join(s["work"], "app.bin"))
    rc, evs = session_run(s, ring())
    check(rc == EXIT["record"] and types_of(evs)[-1] == "exit",
          f"C1 app.bin that cannot be written: exit 15 with an exit event, not a crash ({rc})")
    r = ring()
    s = sess("preread")
    rc, evs = session_run(s, r)
    app = open(os.path.join(s["work"], "app.bin"), "rb").read()
    img = next(e for e in evs if e["type"] == "image")
    check(rc == 0 and app == fakering_py.inflash_of(IMG["r12"]) and img["file"] == "app.bin" and img["digest_ok"],
          "D3-D5 preread: exit 0, work/app.bin = the image in flash, image event")
    check(not os.path.exists(os.path.join(s["work"], "stock.bin")), "preread writes app.bin only (the runner: D6-D10)")
    bad = bytearray(fakering_py.inflash_of(IMG["r12"]))
    bad[0x900] ^= 1
    r = fakering_py.PyRing("r12", bytes(bad), hardware=models.R12.hardware, firmware=models.R12.firmware[0])
    s = sess("preread")
    rc, evs = session_run(s, r)
    check(rc == EXIT["inconsistent"] and not os.path.exists(os.path.join(s["work"], "app.bin"))
          and next(e for e in evs if e["type"] == "image")["digest_ok"] is False,
          "D5 a digest that does not match: exit 24, no app.bin")
    bad = bytearray(fakering_py.inflash_of(IMG["r12"]))
    struct.pack_into("<I", bad, 8, 0x30000)
    r = fakering_py.PyRing("r12", bytes(bad), hardware=models.R12.hardware, firmware=models.R12.firmware[0])
    rc, evs = session_run(sess("preread"), r)
    check(rc == EXIT["inconsistent"] and "image" not in types_of(evs),
          f"D4 a payload_len past the app slot: exit 24 before the payload ({rc})")
    bad = bytearray(fakering_py.inflash_of(IMG["r12"]))
    bad[0] = 0x0D
    r = fakering_py.PyRing("r12", bytes(bad), hardware=models.R12.hardware, firmware=models.R12.firmware[0])
    rc, evs = session_run(sess("preread"), r)
    check(rc == EXIT["inconsistent"] and "image" not in types_of(evs), "D4 a wrong header: exit 24 before the payload")
    rc, evs = session_run(sess("preread", key="EE02"), ring())
    ref = next((e for e in evs if e["type"] == "refused"), {})
    check(rc == EXIT["refused"] and ref.get("code") == "D1", f"D1 another key: refused before contact ({ref})")
    rc, evs = session_run(sess("preread", handle_ref="ab" * 32), ring())
    check(rc == EXIT["refused"], "D1 another handle_ref: refused before contact")
    rc, evs = session_run(sess("preread", expect={"hardware": models.R12.hardware, "firmware": ["RT11CR_1.00.08_x"]}),
                          ring())
    check(rc == EXIT["args"], "4.1 a session with a firmware string not in the model's list is refused (exit 2)")
    for label, image, want in (("new", IMG["r12"], 19), ("old", IMG2["r12"], 17),
                               ("unexpected", fakering_py.synthetic_image("r12", seed=3), 17)):
        s = sess("check")
        rc, evs = session_run(s, ring(image=image))
        v = next((e for e in evs if e["type"] == "verdict"), {})
        check(rc == want and v.get("result") == label and os.path.exists(os.path.join(s["work"], "check.bin")),
              f"V6 check verdict {label}: exit {want} ({rc})")
    s = sess("check")
    s["target"]["build"] = "stock"
    rc, evs = session_run(s, ring())
    check(rc == 0, "V6 check: the target is stock and the ring runs it: exit 0")
    r = ring(firmware="RT11CR_1.00.07_240101")
    rc, evs = session_run(sess("check"), r)
    check(rc == EXIT["identity"], "V4 the check sees other strings: exit 14")
    t0 = time.monotonic()
    rc, evs = session_run(sess("preread"), ring(), stdin=KeepOpen(json.dumps(sess("preread")) + "\n", 0.3))
    check(rc == EXIT["interrupted"] and types_of(evs)[-1] == "exit" and time.monotonic() - t0 < 30,
          "4.4 a stop line ends the run with exit 20 between requests")
    rc, evs = session_run(sess("preread"), ring(), stdin=io.StringIO(json.dumps(sess("preread")) + "\n"))
    check(rc == EXIT["interrupted"], "4.4 the end of stdin ends the run with exit 20")
    # Stop during the search: the scan that runs is ended first; one that does not end is left to the watchdog
    for hangs in (False, True):
        runs, ended = threading.Event(), []

        async def slow(timeout, **_kw):
            runs.set()                                    # Stop is pressed now
            try:
                await asyncio.sleep(0 if ended else timeout)
                return {}
            finally:
                for _ in range(1000 if hangs else 0):
                    if HARD:
                        break
                    await asyncio.sleep(0.01)
                ended.append(timeout)
        s, r = sess("preread"), ring()
        with patch(fakebleak.BleakScanner, discover=staticmethod(slow)), \
                patch(models, SCAN_SECONDS=10, SCAN_MARGIN=0.2 if hangs else 10):
            rc, evs = session_run(s, r, stdin=KeepOpen(json.dumps(s) + "\n", runs))
        check(rc == EXIT["interrupted"] and ended == [10] and HARD == ([16] if hangs else [])
              and "candidates" not in types_of(evs) and not fakebleak.current().clients,
              f"4.4 Stop during the search: exit 20, nothing contacted ({rc}, {ended}, {HARD})")
        check(record_of(s)["search"] == {"scans": 1, "heard": None}, "the record: a search that did not end")
        HARD.clear()
    stops, search = [], ringlink.session_find

    async def find_then_stop(*a):
        cand = await search(*a)
        stops[0].set()                                    # Stop at the moment the ring is found
        return cand
    with patch(ringcheck, _watch_stdin=lambda _stdin, stop: stops.append(stop)), \
            patch(ringlink, session_find=find_then_stop):
        rc, evs = session_run(sess("preread"), ring())
    check(rc == EXIT["interrupted"] and "ring" in types_of(evs) and not fakebleak.current().clients,
          f"4.4 Stop as the search ends: exit 20, not connected ({rc})")
    rc, evs = session_run(sess("identify"), ring(), phase="A")
    check(rc == EXIT["args"], "--phase disagreeing with the session kind: exit 2")
    rc, evs = session_run(sess("preread"), ring(), model="r09")
    check(rc == EXIT["args"], "--model disagreeing with the session: exit 2")


def record_of(s):
    names = os.listdir(s["records"])
    with open(os.path.join(s["records"], names[0]), encoding="utf-8") as f:
        return json.load(f)


def t_named():
    """A ring with its own name: its scan-response data (the same on both models) gives the key, never a model; the
    hardware string alone gives the model (C3)."""
    md = {models.RING_ADV_COMPANY: models.RING_ADV_PREFIX + bytes.fromhex(A1.replace(":", ""))}
    for k in ("r12", "r09"):
        for name in ("Blue Band", "Blue R12" if k == "r12" else "Blue R09", ""):
            r, s = ring(k), sess("identify")
            rc, evs = session_run(s, r, entries=[(r, name, A1, False, md)])
            ring_ev = next((e for e in evs if e["type"] == "ring"), {})
            ident = next((e for e in evs if e["type"] == "identity"), {})
            claim = models.claimed_model(name)            # "Blue R09": r09; the others claim nothing
            check(rc == 0 and ring_ev.get("model") == claim and ring_ev.get("key") == "EE01"
                  and ident.get("model") == k and ident.get("supported") is True,
                  f"C3 identify {k} named {name!r}: exit 0, the name claims {claim}, the hardware says {k} ({rc})")
            check(record_of(s)["model"] == k, f"C1 the record of {k} named {name!r} holds the hardware's model")
        other = "R09" if k == "r12" else "R12_EE01"
        r = ring(k)
        rc, evs = session_run(sess("identify"), r, entries=[(r, other, A1, False, md)])
        check(rc == EXIT["identity"] and not r.subs and "battery" not in types_of(evs),
              f"C3 identify: a {k} whose name claims the other model ({other}) is refused, exit 14 ({rc})")
    r, s = ring(), sess("preread")
    rc, evs = session_run(s, r, entries=[(r, "Blue Band", A1, False, md)])
    check(rc == 0 and os.path.exists(os.path.join(s["work"], "app.bin")) and record_of(s)["model"] == "r12",
          f"D1 preread of a named R12: the same ring by key and handle_ref, exit 0 ({rc})")
    r, s = ring("r09"), sess("preread")
    rc, evs = session_run(s, r, entries=[(r, "Blue Band", A1, False, md)])
    check(rc == EXIT["identity"] and not r.subs and record_of(s)["model"] == "r12",
          f"C3 preread for an R12 at a named ring whose hardware is an R09: refused before any subscription ({rc})")
    r = ring()
    rc, evs = session_run(sess("preread"), r, entries=[(r, "Blue R09", A1, False, md)])
    ref = next((e for e in evs if e["type"] == "refused"), {})
    check(rc == EXIT["refused"] and ref.get("code") == "D1", f"D1 preread: a name that claims the other model ({ref})")
    for label, image, want in (("new", IMG["r12"], 19), ("old", IMG2["r12"], 17)):
        r, s = ring(image=image), sess("check")
        rc, evs = session_run(s, r, entries=[(r, "Blue R12 again", A1, False, md)])
        v = next((e for e in evs if e["type"] == "verdict"), {})
        check(rc == want and v.get("result") == label, f"V2 the check finds a renamed R12 by its key: {label} ({rc})")


def t_named_cli():
    """The command line finds a ring by its address (--address), which Windows and Linux give: the rules below run as
    on Windows on every machine. macOS gives an id of its own instead of the address, so there the command line finds
    no ring, whatever its name, and contacts nothing."""
    with patch(sysble, system=lambda: "windows"):
        named_cli_rules()
    own = {models.RING_ADV_COMPANY: models.RING_ADV_PREFIX + bytes.fromhex(A1.replace(":", ""))}
    with patch(sysble, system=lambda: "macos"):
        for name, md in (("Blue R12", own), ("Blue Band", None), (PROFILE["r12"][0], own)):
            r = ring()
            res = cli("r12", r, name=name, entries=[(r, name, "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0", True, md)])
            check(res.rc == EXIT["refused"] and res.world.scan_calls and not res.world.clients and not fakebleak.TRAPS
                  and res.man is None, f"macOS, an R12 named {name!r}: exit 10, nothing contacted ({res.rc})")


def named_cli_rules():
    """The command line reads back a ring with a custom name: exactly that name at --address, and the hardware
    string still decides the model (C3). Every refusal of the scan comes before any contact."""
    def data(address):
        return {models.RING_ADV_COMPANY: models.RING_ADV_PREFIX + bytes.fromhex(address.replace(":", ""))}
    own = data(A1)
    for k, name, md in (("r12", "Blue R12", own), ("r12", "Blue Band", None), ("r09", "Blue Band", own)):
        r = ring(k)
        res = cli(k, r, "--chunk", "512", name=name, entries=[(r, name, A1, False, md)])
        app = open(os.path.join(res.dir, "app.bin"), "rb").read() if res.dir else b""
        check(res.rc == EXIT["not_stock"] and app == fakering_py.inflash_of(IMG[k]) and res.man["identity"] == "ok",
              f"a {k} named {name!r} is read back: exit 19, app.bin = the image in flash ({res.rc})")
        check([x for x in r.log if x[0] == "read"] == [("read", "2a27"), ("read", "2a26")],
              f"C3 a {k} named {name!r}: hardware first, then firmware, nothing else")
        check(res.man["name"] == f"custom name, {len(name)} characters" and name not in json.dumps(res.man),
              f"a {k} named {name!r}: the record holds the name's length only")
    r = ring(image=IMG2["r12"])
    res = cli("r12", r, "--chunk", "512", name="Blue R12", entries=[(r, "Blue R12", A1, False, own)])
    check(res.rc == EXIT["different"] and res.man["result"]["differences"],
          f"a named R12 that runs another image: exit 17 ({res.rc})")
    for label, kw in (("R09 hardware", dict(hardware=models.R09.hardware)),
                      ("unknown hardware", dict(hardware="RT12CR2_V1.0")),
                      ("firmware 1.00.07", dict(firmware="RT11CR_1.00.07_240101"))):
        r = ring(**kw)
        res = cli("r12", r, name="Blue R12", entries=[(r, "Blue R12", A1, False, own)])
        check(res.rc == EXIT["identity"] and not res.c0 and not r.subs and res.man["disconnect"] == "ok",
              f"C3 a named ring, {label}: exit 14, zero c0, no subscription, disconnected ({res.rc})")
    B = "Blue R12"
    for label, entries in (
            ("another custom name at the address", [(ring(), "Blue Band", A1, True, own)]),
            ("the stock name at the address", [(ring(), "COLMI R12_EE01", A1, True, own)]),
            ("no name at the address", [(ring(), "", A1, True, own)]),
            ("the name at another address only", [(ring(), B, A2, True, data(A2))]),
            ("a second device with the name", [(ring(), B, A1, True, own), (ring(), B, A2, True, data(A2))]),
            ("a --not-address device with the name", [(ring(), B, A1, True, own), (ring(), B, A9, True, data(A9))]),
            ("an unlisted R09 near", [(ring(), B, A1, True, own), (ring("r09"), "R09_EE03", A3, True)]),
            ("an unlisted named R09 near", [(ring(), B, A1, True, own), (ring("r09"), "Blue R09", A3, True)]),
            ("an R12 name on the --not-address device", [(ring(), B, A1, True, own),
                                                         (ring(), "COLMI R12_EE09", A9, True)]),
            ("a scan response with another address", [(ring(), B, A1, True, data(A2))])):
        res = cli("r12", entries[0][0], entries=entries, name=B)
        check(res.rc == EXIT["refused"] and res.world.scan_calls and not res.world.clients and not fakebleak.TRAPS
              and res.man is None, f"a custom --expect-name, {label}: exit 10, nothing contacted ({res.rc})")


# ------------------------------------------------------------------------------------------ shim and source
def t_shim():
    import r12read
    check(r12read.load_fw(PATH["r12"])["expected_sha256"] == ringcheck.load_fw(PATH["r12"], models.R12)[
        "expected_sha256"], "shim: r12read.load_fw is ringcheck.load_fw for the R12")
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        try:
            r12read.main(["--phase", "A", "--fw", PATH["r12"], "--address", A1, "--expect-name", "COLMI R12_EE01",
                          "--confirm", "x"])
            rc = 0
        except SystemExit as ex:
            rc = ex.code
    check(rc == 2 and "--not-address" in err.getvalue(), "shim: a real r12read run without --not-address: exit 2")
    src = open(os.path.join(HERE, "ringcheck.py"), encoding="utf-8").read()
    check(not re.search(r"^\s*(from|import) +bleak", src, re.M), "K2 ringcheck never imports bleak itself")
    calls = [n.func.attr for n in ast.walk(ast.parse(src))
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
    check(not {"write_gatt_char", "read_gatt_char", "start_notify", "send_ota"} & set(calls),
          "K3 ringcheck never touches a characteristic and never writes DE5B")


# ------------------------------------------------------------------------------------------ LOCAL: vendor code
def t_local(stock):
    if not stock:
        print("SKIP local: no --r12-stock (phase A on the R12 vendor code)")
        return
    data = open(stock, "rb").read()
    if hashlib.sha256(data).hexdigest() != models.R12.stock_file_sha256:
        print("SKIP local: --r12-stock is not the stock R12 file")
        return
    from fakering_r12_emu import EmuR12
    p = write("stock12.bin", data)
    for chunk in (112, 512):
        dev = EmuR12(data)
        w = world((fakebleak.from_emu_r12(dev), "COLMI R12_EE01", A1))
        lines = []
        argv = ["--model", "r12", "--phase", "A", "--fw", p, "--address", A1, "--expect-name", "COLMI R12_EE01",
                "--not-address", A9, "--confirm", "emulator", "--out", os.path.join(TMP, "emu"), "--chunk", str(chunk)]
        with patch(models, **PROD):
            rc = asyncio.run(ringcheck.run(ringcheck.parse(argv), lines.append))
        check(rc == 0 and "it IS the stock image" in "\n".join(lines),
              f"LOCAL D16 chunk {chunk}: phase A on the R12's own c0 code: exit 0, equals the stock image")
        check(not fakebleak.VIOLATIONS, f"LOCAL D16 chunk {chunk}: no guard violation")
    dev = EmuR12(data, not_ready="file")
    world((fakebleak.from_emu_r12(dev), "COLMI R12_EE01", A1))
    with patch(models, **PROD):
        rc = asyncio.run(ringcheck.run(ringcheck.parse(argv[:-2] + ["--chunk", "512"]), lines.append))
    check(rc == 0, "LOCAL D17 not_ready as in the file: still a match (exit 0)")
    dev = EmuR12(data, flip_second=(0x826000 + 512 * 3,))
    world((fakebleak.from_emu_r12(dev), "COLMI R12_EE01", A1))
    with patch(models, **PROD):
        rc = asyncio.run(ringcheck.run(ringcheck.parse(argv[:-2] + ["--chunk", "512"]), lines.append))
    check(rc == EXIT["stopped"], f"LOCAL D18 a byte that changes between the two reads stops (exit {rc})")
    _local_faults(EmuR12, data, p)


def _local_faults(EmuR12, data, p):
    """F26-F29 of the private emulator suite: each fault in request 5 (k = 4; request 6 for the flip) stops the run
    with exit 11 after exactly that request (no retry); noise only is a match. The R12's own c0 code answers."""
    k = 4
    cases = (("F26 drop (frame 4 of request 5)", 112, k, dict(drop={8 * k + 3})),
             ("F26 corrupt (frame 2 of request 5)", 112, k, dict(corrupt={8 * k + 1})),
             ("F26 pad (last frame of request 5, chunk 512)", 512, k, dict(pad={37 * k + 36})),
             ("F26 stray c0 frame in front of reply 5", 112, k, dict(stray={k: ("before", 0)})),
             ("F26 stray copy right after reply 5", 112, k, dict(stray={k: ("after", 0.0)})),
             ("F26 the link drops after 3 frames of request 5", 112, k, dict(lose_at={k: 3})),
             ("F26 reboot_at request 5", 112, k, dict(reboot_at={k})),
             ("F26 silent request 5", 112, k, dict(silent={k})),
             ("F26 conn_down at request 5", 112, k, dict(conn_down={k})),
             ("F26 late last frame of request 5 (0.6 s)", 112, k, dict(late={k: 0.6})),
             ("F26 busy (never) at frame 4 of request 5", 112, k, dict(busy={8 * k + 3: (1, "never")})),
             ("F29 flip_second 0x8260e0 (block 2 differs)", 112, k + 1, dict(flip_second={0x8260E0})))
    for label, chunk, last, kw in cases:
        dev = EmuR12(data, **kw)
        with patch(models, **{**PROD, "READ_REPLY_TIMEOUT": 0.3}):
            res = cli("r12", dev, "--chunk", str(chunk), entries=[(fakebleak.from_emu_r12(dev), "COLMI R12_EE01",
                                                                    A1)], fw=p, allow=False)
        sent = (res.man or {}).get("frames_sent")
        check(res.rc == EXIT["stopped"] and sent == last + 1 and "result" not in (res.man or {}),
              f"LOCAL {label}: exit 11 after request {last + 1}, no retry ({res.rc}, {sent} frames sent)")
    dev = EmuR12(data, noise={0, 7, 100})
    with patch(models, **PROD):
        res = cli("r12", dev, "--chunk", "512", entries=[(fakebleak.from_emu_r12(dev), "COLMI R12_EE01", A1)], fw=p,
                  allow=False)
    check(res.rc == 0 and len((res.man or {}).get("other_notifications", [])) == 3 and "7304" not in res.text,
          f"LOCAL F28 noise (an unrelated 73 04 frame in 3 replies): exit 0, kept in the record only ({res.rc})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--r12-stock")
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    for t in (t_pins, t_file, t_compare, t_ranges, t_reader, t_cli, t_args, t_session, t_named, t_named_cli, t_shim):
        try:
            t()
        except Exception as ex:
            import traceback
            traceback.print_exc()
            check(False, f"{t.__name__} crashed: {type(ex).__name__}: {ex}")
    try:
        t_local(a.r12_stock)
    except Exception as ex:
        import traceback
        traceback.print_exc()
        check(False, f"t_local crashed: {type(ex).__name__}: {ex}")
    text = "\n".join(SCREEN)
    check(not any(x in text for x in (A1, A2, A3, A9)) and not ringlink.ADDR_BARE.search(text.replace("-", "")),
          f"no full address on any screen or event of this suite ({len(SCREEN)} captures)")
    check(HARD == [], f"the watchdog never fired ({HARD})")
    try:
        fakebleak.assert_clean()
        check(True, "guard clean")
    except AssertionError as ex:
        check(False, str(ex))
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"test_ringcheck: {PASSES[0]} passed, {len(FAILS)} failed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
