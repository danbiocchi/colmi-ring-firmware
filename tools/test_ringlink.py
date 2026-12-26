"""test_ringlink.py -- offline tests of ringlink.py (M1): the 6E40 frames and the c0 range check (C6, C8, D2), the
screen scrubber, the session object, the event stream (I16), the journal and its lock (I1, I14, A5), the records
(C1, I1, U32), the command line's target selection (r12read / r12update rules, both models), and the Link's gates on
a fake ring: never pair (C2, I3), identity first (C3, C4, I4, V4), layout (C5, I5), one subscription after identity
(C6, I7), the 6E40 send site (C6, D2), the DE5B pieces (I10), link loss and time limits (I12), the watchdog.
No ring, no Bluetooth: fakebleak's guard is installed before any tool import; rings are fakering_py.PyRing.
Addresses are synthetic (AA:BB:CC:DD:EE:xx).

    python -I -B tools/test_ringlink.py

Exit 0 = every check passed.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fakebleak                                            # noqa: E402

fakebleak.install()
import asyncio, contextlib, io, json, re, shutil, struct, tempfile, threading, time  # noqa: E402,E401

import fakering_py                                          # noqa: E402
import models                                               # noqa: E402
import ringlink                                             # noqa: E402
from ringlink import Refused, Stopped                       # noqa: E402

PASSES, FAILS = [0], []
TMP = tempfile.mkdtemp(prefix="ringlink-test-")
A1, A2, A3, A9 = "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02", "AA:BB:CC:DD:EE:03", "AA:BB:CC:DD:EE:09"
HARD = []
ringlink._hard_exit = HARD.append                           # the watchdog may never end this process
R12_HW, R12_FW = models.R12.hardware, models.R12.firmware[0]
R09_HW, R09_FW = models.R09.hardware, models.R09.firmware[0]


def check(cond, msg):
    if cond:
        PASSES[0] += 1
    else:
        FAILS.append(msg)
        print("FAIL", msg)


def raises(fn, kind=Exception):
    try:
        fn()
    except kind as ex:
        return ex
    return None


def bounded(coro, hung, limit=10):
    """asyncio.run with an outer limit: a gate whose own time limit is gone shows as a FAIL, not a hung suite."""
    try:
        return asyncio.run(asyncio.wait_for(coro, limit))
    except TimeoutError:
        return hung


def araises(coro, kind=Exception):
    try:
        asyncio.run(coro)
    except kind as ex:
        return ex
    return None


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


SHORT = dict(GATT_TIMEOUT=0.3, CONNECT_TIMEOUT=0.3, CONNECT_MARGIN=0.2, DISCONNECT_TIMEOUT=0.3, MTU_WAIT=0.1,
             POLL=0.01)


# ------------------------------------------------------------------------------------------ frames (C6, C8, D2)
def t_frames():
    f = ringlink.battery_request()
    check(f == bytes([3]) + bytes(14) + bytes([3]), "C8 the battery request is 03, 14 zero bytes, sum")
    check(ringlink.parse_battery(bytes([3, 84, 1]) + bytes(12) + bytes([88])) == (84, True), "C8 parse 84 % charging")
    for bad in (bytes([3, 101, 0]) + bytes(12) + bytes([104]), bytes([3, 84, 1]) + bytes(12) + bytes([0]),
                bytes([4, 84, 1]) + bytes(12) + bytes([89]), bytes([3, 84, 2]) + bytes(12) + bytes([89]), b"\x03"):
        ex = raises(lambda bad=bad: ringlink.parse_battery(bad), Stopped)
        check(ex is not None and ex.code == "C8", f"C8 parse_battery refuses {bad[:4].hex()}")
    for op in (0x01, 0x69, 0x6A, 0xC1, 0x02):
        ex = raises(lambda op=op: ringlink.cmd_frame(op), Refused)
        check(ex is not None and ex.code == "C6", f"C6 cmd_frame refuses opcode {op:02x}")
    r = ringlink.read_request(0x826000, 512)
    check(r[0] == 0xC0 and struct.unpack(">II", r[1:9]) == (0x826000, 512) and not any(r[9:15])
          and r[15] == sum(r[:15]) & 0xFF, "D2 c0 layout: opcode, BE address and length, zero tail, sum")
    end = models.APP_END_MAX
    for label, a, n in (("length 0", 0x826000, 0), ("length 513", 0x826000, 513), ("before the slot", 0x825FFF, 2),
                        ("crossing the slot end", end - 4, 5), ("flash below the slot", 0x800000, 16),
                        ("RAM", 0x200000, 16), ("peripheral space", 0x40000000, 16), ("system space", 0xE000E000, 4)):
        ex = raises(lambda a=a, n=n: ringlink.read_request(a, n), Refused)
        check(ex is not None and ex.code == "D2", f"D2 read_request refuses {label}")
    check(ringlink.read_request(end - 4, 4)[0] == 0xC0, "D2 the last 4 bytes of the slot are allowed")
    wide = ((0, 0x100000000),)
    for a in (0x40000000, 0x4FFFFFFF, 0xE0000000, 0xFFFFFFF0):
        ex = raises(lambda a=a: ringlink.check_read(ringlink.c0_frame(a, 16), wide), Refused)
        check(ex is not None, f"D2 peripheral / system space 0x{a:x} refused even with every range allowed")
    check(ringlink.check_read(ringlink.c0_frame(0x3FFFFFF0, 16), wide) == (0x3FFFFFF0, 16),
          "D2 the bytes below peripheral space are not refused by the forbidden check")
    good = ringlink.c0_frame(0x826000, 16)
    for label, f in (("a bad checksum", good[:15] + bytes([good[15] ^ 1])), ("15 bytes", good[:15]),
                     ("17 bytes", good + b"\0"), ("a non-zero tail", good[:12] + b"\x01" + good[13:15] +
                                                  bytes([(good[15] + 1) & 0xFF])), ("opcode 03", b"\x03" + good[1:])):
        check(raises(lambda f=f: ringlink.check_read(f), Refused) is not None, f"D2 check_read refuses {label}")


# ------------------------------------------------------------------------------------------ screen text (privacy)
def t_scrub():
    check(ringlink.mask(A1) == "..:EE:01" and ringlink.mask("nonsense") == "??:??", "mask: last two bytes only")
    for text in (f"at {A1}", "at aa-bb-cc-dd-ee-01", "at aabbccddee01", "at AA.BB.CC.DD.EE.01", "at AA BB CC DD EE 01",
                 "dev-aabbccddee01"):
        s = ringlink.scrub(text)
        check("..:EE:01" in s and "aabbccdd" not in s.lower().replace(":", "").replace("-", ""),
            f"scrub masks {text!r}")
    for text in (f"device {A1}", f"face {A1} cafe", f"ab:cd {A1}"):
        s = ringlink.scrub(text)
        check(s.count("..:EE:01") == 1 and "DD:EE" not in s and "CC:DD" not in s, f"scrub shows two bytes only: {s!r}")
    # R2: an address glued to a letter or digit (a Windows device id names the adapter, then the ring), and "_"
    a2 = A1[:-2] + "02"
    for text in (f"BluetoothLE#BluetoothLE{a2}-{A1.lower()}", f"id{a2}x", f"7{a2.replace(':', '_')}9",
                 f"dev_{a2.replace(':', '.')}_{A1.replace(':', '-')}"):
        s = ringlink.scrub(text)
        flat = s.lower().replace(":", "").replace("-", "").replace("_", "").replace(".", "")
        check("..:EE:02" in s and "aabbccdd" not in flat and "bbccddee" not in flat, f"R2 scrub masks {text!r}: {s!r}")
    u = models.OTA_WRITE
    check(ringlink.scrub(u) == u and ringlink.scrub(models.DIS_SERVICE) == models.DIS_SERVICE, "scrub leaves UUIDs")
    for text in ("f94c6b7e-11c5-eb11-8282-f74a0c0cef5b", "2026-12-21T10:51:07Z", "sha256 " + "ab12" * 16,
                 "RT09CR2_3.00.03_260929", "0x82e276..0x82e27c"):
        check(ringlink.scrub(text) == text, f"R2 scrub leaves {text!r}")
    s = ringlink.safe(f"name\x1b[2J {A1}")
    check("\x1b" not in s and "\\x1b" in s and "..:EE:01" in s, "safe escapes control characters and masks")
    check(ringlink.name_for_record("COLMI R12_EE01") == "COLMI R12_EE01"
          and ringlink.name_for_record("Kitchen ring") == "custom name, 12 characters", "records: custom names hidden")


# ------------------------------------------------------------------------------------------ session object (4.1)
def session(kind, **kw):
    base = {"v": 1, "kind": kind, "model": "r12", "key": "EE01", "handle_ref": "ab" * 32, "handle_salt": "11" * 16,
            "not_mine": [], "mark_salt": "22" * 16, "known_names": [], "expect": None, "work": TMP, "records": TMP,
            "journal": None, "target": None, "old": None, "restart": False, "preread_at": None}
    tgt = {"build": "r12h1", "file_sha256": "a" * 64, "inflash_sha256": "b" * 64, "dis_firmware": R12_FW,
           "length": 0x2000}
    old = {"build": "stock", "inflash_sha256": "c" * 64, "dis_firmware": R12_FW, "length": 0x2000}
    if kind == "identify":
        base.update(model=None, key=None, handle_ref=None)
    if kind in ("preread", "install"):
        base["expect"] = {"hardware": R12_HW, "firmware": [R12_FW]}
    if kind == "check":
        base.update(expect={"hardware": R12_HW, "firmware": [R12_FW, R12_FW]}, target=tgt, old=old)
    if kind in ("dryrun", "install"):
        base.update(target=tgt, old=old)
    if kind == "dryrun":
        base["handle_ref"] = None
    if kind == "install":
        base.update(journal=os.path.join(TMP, "j.json"), preread_at="2026-12-20T10:00:00Z")
    base.update(kw)
    return base


def read(obj, tool):
    return ringlink.read_session(io.StringIO(json.dumps(obj) + "\n"), tool)


def t_session():
    for kind, tool in (("identify", "ringcheck"), ("preread", "ringcheck"), ("check", "ringcheck"),
                       ("dryrun", "ringupdate"), ("install", "ringupdate")):
        check(read(session(kind), tool)["kind"] == kind, f"4.1 a well-formed {kind} session is read")
    bad = {
        "unknown field": ("preread", "ringcheck", {"address": A1}),
        "kind of the other tool": ("install", "ringcheck", {}),
        "protocol 2": ("preread", "ringcheck", {"v": 2}),
        "protocol true": ("preread", "ringcheck", {"v": True}),
        "key lower case": ("preread", "ringcheck", {"key": "ee01"}),
        "model r10": ("preread", "ringcheck", {"model": "r10"}),
        "handle_ref missing on preread": ("preread", "ringcheck", {"handle_ref": None}),
        "identify with a key": ("identify", "ringcheck", {"key": "EE01"}),
        "salt of 30 hex": ("preread", "ringcheck", {"handle_salt": "1" * 30}),
        "relative work path": ("preread", "ringcheck", {"work": "work"}),
        "expect hardware of the R09": ("preread", "ringcheck", {"expect": {"hardware": R09_HW,
                                                                           "firmware": [R12_FW]}}),
        "expect firmware not in the list": ("preread", "ringcheck", {"expect": {"hardware": R12_HW,
                                                                                "firmware": ["RT11CR_9"]}}),
        "install without journal": ("install", "ringupdate", {"journal": None}),
        "install restart not bool": ("install", "ringupdate", {"restart": 1}),
        "install preread_at not UTC": ("install", "ringupdate", {"preread_at": "2026-12-20 10:00"}),
        "dryrun with not_mine": ("dryrun", "ringupdate", {"not_mine": ["a" * 64]}),
        "target sha not hex": ("dryrun", "ringupdate", {"target": {"build": "x", "file_sha256": "z" * 64,
                                                                   "inflash_sha256": "b" * 64,
                                                                   "dis_firmware": R12_FW, "length": 1}}),
        "check expect not [target, old]": ("check", "ringcheck", {"expect": {"hardware": R12_HW,
                                                                             "firmware": [R12_FW]}}),
    }
    for label, (kind, tool, kw) in bad.items():
        ex = raises(lambda kind=kind, tool=tool, kw=kw: read(session(kind, **kw), tool), Refused)
        check(ex is not None and ex.code == "args", f"4.1 the session is refused: {label}")
    for text in ("", "{}", "not json\n", "[1]\n", json.dumps(session("preread"))):
        ex = raises(lambda text=text: ringlink.read_session(io.StringIO(text), "ringcheck"), Refused)
        check(ex is not None, f"4.1 refused: {text[:12]!r} (missing, unterminated, not an object)")
    long = json.dumps(session("preread", known_names=["x" * 30] * 64)) + " " * 70000 + "\n"
    check(raises(lambda: ringlink.read_session(io.StringIO(long), "ringcheck"), Refused) is not None,
          "4.1 a session line over 64 KB is refused")
    stream = io.StringIO(json.dumps(session("install")) + "\nsecond line\n")
    ringlink.read_session(stream, "ringupdate")
    check(stream.read() == "second line\n", "I16 read_session reads one line only")


# ------------------------------------------------------------------------------------------ events (I16)
def t_events():
    out = io.StringIO()
    ev = ringlink.Events(out)
    ev.emit("step", name="scan", text=f"device {A1}")
    line = json.loads(out.getvalue())
    check(line["type"] == "step" and "t" in line and A1 not in out.getvalue() and "..:EE:01" in line["text"],
          "4.2 one JSON line per event, scrubbed")
    check(raises(lambda: ev.emit("nonsense"), ValueError) is not None, "4.2 unknown event types are refused")

    class Broken:
        def write(self, _s):
            raise BrokenPipeError()

        def flush(self):
            pass
    ev = ringlink.Events(Broken())
    ev.emit("step", name="a")
    ev.emit("step", name="b")
    check(ev.enabled is False, "I16 a lost reader turns events off; emit never raises")
    ev = ringlink.Events(enabled=False)
    ev.emit("step", name="a")
    check(ev.sent == [], "CLI: events disabled")


# ------------------------------------------------------------------------------------------ journal (I1, I14, A5)
def t_journal():
    p = os.path.join(TMP, "journal", "EE01.json")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    check(ringlink.journal_load(p) is None, "A5 no journal: None")
    ringlink.journal_save(p, {"state": "02_pending", "note": f"at {A1}"})
    rec = ringlink.journal_load(p)
    check(rec["state"] == "02_pending" and A1 not in open(p, encoding="utf-8").read(), "I14 saved, scrubbed, loaded")
    check(not os.path.exists(p + ".tmp"), "I14 no temp file left")
    check(raises(lambda: ringlink.journal_save(p, {"state": "done"}), ValueError) is not None,
          "I14 an unknown state is never written")
    for text in ("{", "[]", json.dumps({"state": "installed"})):
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        check(raises(lambda: ringlink.journal_load(p), ringlink.JournalError) is not None,
              f"A5 a journal that cannot be trusted is an error ({text[:12]})")
    with ringlink.journal_lock(p):
        ex = None
        import subprocess
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import fakebleak; fakebleak.install(); import ringlink\n"
                "try:\n    ringlink.journal_lock(sys.argv[2]).__enter__()\nexcept ringlink.JournalError:\n"
                "    sys.exit(7)\nsys.exit(0)")
        r = subprocess.run([sys.executable, "-I", "-B", "-c", code, HERE, p], capture_output=True, timeout=60)
        ex = r.returncode
    check(ex == 7, f"A5 a second process cannot take the journal lock while it is held (exit {ex})")
    with ringlink.journal_lock(p):
        pass
    check(True, "A5 the lock is released at the end of the block")
    missing = os.path.join(TMP, "no-such-folder", "EE01.json")
    ex = raises(lambda: ringlink.journal_lock(missing).__enter__(), ringlink.JournalError)
    check(ex is not None and not os.path.exists(os.path.dirname(missing)),
          f"A5 a lock file that cannot be created is a JournalError, not a crash ({ex!r})")


# ------------------------------------------------------------------------------------------ records (C1, I1, U32)
def t_records():
    rec = ringlink.SessionRecord(os.path.join(TMP, "records"), "preread", "EE01")
    rec.save({"x": f"seen {A1}"})
    first = rec.path
    rec.save({"x": 2})
    check(rec.path == first and re.search(r"\d{8}-\d{6}-preread-EE01\.json$", first), "C1 records/<stamp>-kind-KEY")
    rec2 = ringlink.SessionRecord(os.path.join(TMP, "records"), "preread", "EE01")
    rec2.save({"x": 3})
    check(rec2.path != first, "C1 two records in the same second get two files")
    check(A1 not in open(first, encoding="utf-8").read(), "C1 records never hold an address")
    blocker = os.path.join(TMP, "file-not-folder")
    open(blocker, "w").close()
    check(raises(lambda: ringlink.SessionRecord(blocker, "x", "EE01").save({}), ringlink.RecordFailed) is not None,
          "C1 a record that cannot be written raises RecordFailed")
    check(ringlink.out_problem(os.path.join(ringlink.PROJECT, "tools")) is not None, "U32 inside the repo: refused")
    check(ringlink.out_problem(os.path.join(TMP, "firmware", "x")) is not None, "U32 a firmware folder: refused")
    check(ringlink.out_problem(os.path.join(ringlink.DEFAULT_OUT, "r12")) is None, "U32 out/ring-dumps is allowed")
    check(ringlink.out_problem(TMP) is None, "U32 a folder outside the repo is allowed")
    r = ringlink.Record(os.path.join(TMP, "cli"), ("r12", "updates"))
    r.open()
    r.save({"a": 1})
    r.save({"a": 2})
    r.write_bin("x.bin", b"1")
    check(raises(lambda: r.write_bin("x.bin", b"2"), ringlink.RecordFailed) is not None
          and open(os.path.join(r.dir, "x.bin"), "rb").read() == b"1", "U32 a .bin is never overwritten")
    r2 = ringlink.Record(os.path.join(TMP, "cli"), ("r12", "updates"))
    r2.open()
    check(r2.dir != r.dir and not any(f.endswith(".tmp") for f in os.listdir(r.dir)), "U32 a new folder per run")
    check(raises(lambda: ringlink.Record(os.path.join(TMP, "firmware"), ("r12",)).open(), ringlink.RecordFailed)
          is not None, "U32 Record.open refuses a firmware folder")


# ------------------------------------------------------------------------------------------ command-line target
def t_select():
    R12 = models.R12
    N, B = "COLMI R12_EE01", "Blue R12"
    cases = [
        ("the R12 chosen; the listed R09 left alone", [(A9, "COLMI Ring 2"), (A1, N)], [A9], A1, N, "target"),
        ("R09 name at an unlisted address", [(A3, "R09_EE03"), (A1, N)], [A9], A1, N, "r09-unlisted"),
        ("an R12 name on the banned address", [(A9, "COLMI R12_EE09"), (A1, N)], [A9], A1, N, "banned"),
        ("name suffix is not the address tail", [(A2, "COLMI R12_9999")], [A9], A2, "COLMI R12_9999", "mismatch"),
        ("--expect-name is exact", [(A1, N)], [A9], A1, "R12_EE01", "none"),
        ("--address narrows", [(A1, N), (A2, "COLMI R12_EE02")], [A9], A2, None, "target"),
        ("two R12 without --address", [(A1, N), (A2, "COLMI R12_EE02")], [A9], None, None, "many"),
        ("--address on the banned list", [(A1, N)], [A1], A1, N, "args"),
        ("a nameless device is never chosen", [(A1, "")], [A9], A1, None, "none"),
        ("the target not advertising", [(A2, "COLMI R12_EE02")], [A9], A1, None, "none"),
        # a custom --expect-name: exactly that name at exactly --address, every other rule as above
        ("a custom name at --address", [(A9, "COLMI Ring 2"), (A1, B)], [A9], A1, B, "target"),
        ("a custom name without the model's number", [(A1, "Blue Band")], [A9], A1, "Blue Band", "target"),
        ("a custom name without --address", [(A1, B)], [A9], None, B, "args"),
        ("a custom name at another address", [(A2, B)], [A9], A1, B, "none"),
        ("another custom name at --address", [(A1, "Blue Band")], [A9], A1, B, "none"),
        ("a custom name is exact", [(A1, "blue r12")], [A9], A1, B, "none"),
        ("a stock name at --address, a custom one expected", [(A1, N)], [A9], A1, B, "none"),
        ("a custom name at --address, a stock one expected", [(A1, B)], [A9], A1, N, "none"),
        ("a custom name at --address, no name expected", [(A1, B)], [A9], A1, None, "none"),
        ("a nameless device, a custom name expected", [(A1, None)], [A9], A1, B, "none"),
        ("another R12 near a named one", [(A2, "COLMI R12_EE02"), (A1, B)], [A9], A1, B, "target"),
        ("a custom name with an unlisted R09 near", [(A3, "R09_EE03"), (A1, B)], [A9], A1, B, "r09-unlisted"),
        ("a custom name with a named unlisted R09 near", [(A1, B), (A3, "Blue R09")], [A9], A1, B, "r09-unlisted"),
        ("a custom name with an R12 on the banned address", [(A9, "COLMI R12_EE09"), (A1, B)], [A9], A1, B, "banned"),
        ("a custom name with a name/address mismatch near", [(A2, "COLMI R12_9999"), (A1, B)], [A9], A1, B,
         "mismatch"),
        ("a custom name, --address on the banned list", [(A1, B)], [A1], A1, B, "args"),
        ("the same address heard twice with a custom name", [(A1, B), (A1.lower(), B)], [A9], A1, B, "many"),
    ] + [(f"a name no R12 may have ({x!r})", [(A1, x)], [A9], A1, x, "args")
         for x in ("R09_EE01", "Blue R09", "My RING 2", "", "   ", "A" * 20, "50% off", "caf\u00e9")]
    for label, found, banned, addr, name, want in cases:
        try:
            got = "target" if ringlink.select_target(found, banned, addr, name, R12) else "?"
        except ringlink.CliRefused as ex:
            got = ex.kind
        check(got == want, f"U16 select_target: {label} -> {want} (got {got})")
    try:
        ringlink.select_target([(A1, N), (A3, "COLMI R12_EE03")], [A9], A1, "R09_EE01", models.R09)
        got = "target"
    except ringlink.CliRefused as ex:
        got = ex.kind
    check(got == "r12-unlisted", "U16 R09 runs refuse an unlisted R12 the same way")
    try:
        ringlink.select_target([(A1, N)], [A9], A1, N, models.R09)
        got = "target"
    except ringlink.CliRefused as ex:
        got = ex.kind
    check(got == "args", "U16 an R09 run never takes an R12's name as --expect-name")
    check(ringlink.select_target([(A1, "Blue Band"), (A9, "COLMI Ring 2")], [A9], A1, "Blue Band", models.R09) == A1,
          "U16 a named R09 is selected the same way")
    check(ringlink.name_twins([(A1, N), (A2, N)], A1, N) == [A2], "S6 name_twins finds the other device")
    check(ringlink.name_twins([(A1, "COLMI Ring 2"), (A9, "COLMI Ring 2")], A1, "COLMI Ring 2", [A9]) == [],
          "S6 the shared stock name on a --not-address device is not a twin")
    check(ringlink.name_twins([(A1, B), (A2, B), (A9, B), (A3, "Blue Band")], A1, B, [A9]) == [A2, A9],
          "S6 a custom name on any other device is a twin, on a --not-address device too")

    async def find(md):
        w = fakebleak.install(fakebleak.World(sysble_name()))
        w.add(fakering_py.PyRing("r09", fakering_py.inflash_of(fakering_py.synthetic_image("r09")), hardware=R09_HW,
                                 firmware=R09_FW),
              name="COLMI Ring 2", address=A1, manufacturer_data=md)
        try:
            return (await ringlink.cli_find(0.1, models.R09, [A9], A1, "COLMI Ring 2", lambda _t: None))[3] == A1
        except ringlink.CliRefused as ex:
            return ex.kind
    pre = models.R09.adv_prefix
    if sysble_name() != "macos":
        own, other = bytes.fromhex(A1.replace(":", "")), bytes.fromhex(A2.replace(":", ""))
        check(asyncio.run(find({models.R09.adv_company: pre + own})) is True,
              "S5 command line: a ring whose scan response names its own address is found")
        check(asyncio.run(find({models.R09.adv_company: pre + other})) == "mismatch",
              "S5 command line: a ring whose scan response names another address is refused")
        check(asyncio.run(find({models.R09.adv_company: pre + own[:3]})) == "mismatch",
              "S5 command line: a malformed ring scan response is refused")


def t_session_find():
    """Session mode on rings with their own names: both models send the same scan data, so the event names no model;
    key and handle_ref still tie the run to one device."""
    salts = dict(mark_salt="11" * 16, handle_salt="22" * 16)

    worlds = []

    def find(entries, model, key="EE01", ref=None, code="D1", not_mine=(), heard=True, kind=None, preread_at=None,
             known=()):
        w = fakebleak.install(fakebleak.World(sysble_name()))
        worlds.append(w)
        for r, name, address in entries:
            w.add(r, name=name, address=address, trap=r is None, manufacturer_data={
                models.RING_ADV_COMPANY: models.RING_ADV_PREFIX + bytes.fromhex(address.replace(":", ""))}
                if heard else None)
        ev = ringlink.Events(io.StringIO())
        s = dict(salts, kind=kind or ("preread" if model else "identify"), known_names=list(known),
                 not_mine=list(not_mine), model=model, key=key, handle_ref=ref, preread_at=preread_at)
        try:
            with patch(models, SCAN_SECONDS=0.05):
                asyncio.run(ringlink.session_find(s, ev, code))
        except Refused as ex:
            return (ex.code, ex.kind), ev.sent
        return "found", ev.sent
    for model, name in ((None, "Blue Band"), ("r12", "Blue Band"), ("r09", "Blue Band"), ("r12", "Blue R12"),
                        ("r12", "R12_EE01")):
        res, sent = find([(ring12(), name, A1)], model, None if model is None else "EE01")
        got = next((e for e in sent if e["type"] == "ring"), {})
        rows = next(e for e in sent if e["type"] == "candidates")["rows"]
        want = "r12" if name == "R12_EE01" else None
        check(res == "found" and (got["model"], got["key"], got["name"]) == (want, "EE01", name)
              and [r["model"] for r in rows] == [want] and rows[0]["candidate"] and rows[0]["ring_like"],
              f"S3 session {model}: {name!r} is found by its data, the event's model is {want} ({res})")
        again, _s = find([(ring12(), "Pebble", A1)], "r12", "EE01", got.get("ref"))
        check(again == "found", "V2 the same ring under another name: key and handle_ref still match")
        moved, _s = find([(ring12(), "Pebble", A2)], "r12", "EE02", got.get("ref"), "V2")
        check(moved == ("V2", "other_ring"), f"V2 another device is refused by its handle_ref ({moved})")
    res, _s = find([(ring12(), "Blue R09", A1)], "r12")
    check(res == ("D1", "other_ring"), f"D1 a name that claims the other model is refused ({res})")
    res, _s = find([(ring12(), "Blue Band", A1), (None, "Pebble", A2)], None, None)
    check(res == ("S4", "many"), f"S4 two rings with their own names are many ({res})")
    # "marked" in the rows is what the selection used, and a mark holds when the scan responses are not heard
    two, marks = [(ring12(), "R12_EE01", A1), (None, "R12_EE02", A2)], ()
    for heard, want in ((True, ("S4", "many")), (True, "found"), (False, "found")):
        res, sent = find(two, None, None, not_mine=marks, heard=heard)
        rows = {r["key"]: r for r in next(e for e in sent if e["type"] == "candidates")["rows"]}
        check(res == want and {k: r["marked"] for k, r in rows.items()} == {"EE01": False, "EE02": bool(marks)},
              f"S4 {len(marks)} marked, scan responses heard: {heard}: {want} ({res})")
        marks = marks or (rows["EE02"]["mark"],)
    res, _s = find(two[1:], None, None, not_mine=marks)
    check(res == ("S4", "none") and len(worlds[-1].scan_calls) == 5, f"S2 only a marked ring: it looks on ({res})")
    for kind, longest in (("preread", 15), ("install", 15), ("check", 2)):
        for key, want, scans in (("EE01", "found", 1), ("EE02", ("D1", "other_ring"), longest)):
            res, sent = find(two[:1], "r12", key, kind=kind)
            check((res, len(worlds[-1].scan_calls)) == (want, scans), f"S2 {kind} {key}: {scans} scan(s) ({res})")
            told = [(e["done"], e["total"]) for e in sent if ringlink.is_scan(e)]
            check(told == [(n, longest) for n in range(scans)], f"S2 {kind} {key}: an event before each scan ({told})")
            check(ringlink.search_of(sent) == {"scans": scans, "heard": 1}, f"the search for the record, {kind} {key}")
    cut = sent[:next(i for i, e in enumerate(sent) if e["type"] == "candidates")]
    check(ringlink.search_of(cut) == {"scans": 2, "heard": None} and ringlink.search_of(sent[:1]) is None,
          "the search for the record: one that did not end, none at all")
    # a ring known by its custom name alone; a Mac gives no address, so without the scan response the ring has no key
    res, sent = find([(ring12(), "Pebble", A1), (None, "Headphones", A3)], "r12", heard=False, known=["Pebble"])
    want = (("S5", "no_key"), 15) if sysble_name() == "macos" else ("found", 1)
    check((res, ringlink.search_of(sent)) == (want[0], {"scans": want[1], "heard": 2}),
          f"S3 a custom name; the record counts every device, not only rings ({res}, {ringlink.search_of(sent)})")
    check(ringlink.scan_limit(12.0) == (12 + 10) * 15 + 1, "S2 the time limit leaves room for the longest search")
    # the search can take minutes: an install checks the age of its pre-read again, after it and before it connects
    for age, want in ((models.PLAN_FRESH_SECONDS, "found"), (models.PLAN_FRESH_SECONDS + 1, ("H4", "stale"))):
        with patch(ringlink, preread_age=lambda _at: age):
            res, sent = find(two[:1], "r12", kind="install", preread_at="2026-01-01T00:00:00Z")
        got = [e["type"] for e in sent if e["type"] in ("candidates", "ring")]
        check(res == want and got == (["candidates", "ring"] if want == "found" else ["candidates"]),
              f"H4 the pre-read is {age} s old after the search: {want} ({res}, {got})")


# ------------------------------------------------------------------------------------------ the link
OLD = fakering_py.synthetic_image("r12", seed=1)


def ring12(**kw):
    kw.setdefault("hardware", R12_HW)
    kw.setdefault("firmware", R12_FW)
    return fakering_py.PyRing("r12", fakering_py.inflash_of(OLD), **kw)


def device(ring, name="COLMI R12_EE01", address=A1, trap=False):
    w = fakebleak.install(fakebleak.World(sysble_name()))
    return w.add(ring, name=name, address=address, trap=trap), w


def sysble_name():
    return ringlink.sysble.system()


async def linked(ring, install=False, model=models.R12):
    dev, w = device(ring)
    link = ringlink.Link(model, dev, ringlink.Events(enabled=False), install=install)
    await link.connect()
    return link, w


def t_link_gates():
    async def early():
        ring = ring12()
        link, w = await linked(ring)
        out = {}
        for label, coro in (("subscribe 6e40", link.subscribe("6e40")), ("subscribe de5b", link.subscribe("de5b")),
                            ("send_cmd battery", link.send_cmd(ringlink.battery_request())),
                            ("send_ota 07", link.send_ota(fakering_py.ota_frame(7)))):
            try:
                await coro
                out[label] = "done"
            except Refused as ex:
                out[label] = ex.code
        await link.close()
        return out, ring, w
    out, ring, w = asyncio.run(early())
    check(out == {"subscribe 6e40": "C6", "subscribe de5b": "I7", "send_cmd battery": "C6", "send_ota 07": "I7"}
          and ring.writes == [] and not ring.subs, f"C6/I7 nothing before identity and layout ({out})")
    async def other_read():
        ring = ring12()
        link, _w = await linked(ring)
        try:
            await link._read("00002a29-0000-1000-8000-00805f9b34fb", "C3")
            res = "read"
        except Refused as ex:
            res = (ex.code, ex.kind)
        await link.close()
        return res, [x for x in ring.log if x[0] == "read"]
    res, reads = asyncio.run(other_read())
    check(res == ("C3", "read") and reads == [], f"C3 the read site refuses any other characteristic ({res})")
    client = w.clients[0]
    check(client.bluez is None and client.winrt == {"use_cached_services": False} and client.timeout == 20,
          "C2 BleakClient(pair=False, winrt use_cached_services False, timeout 20)")

    async def ident(ring, expect=None, code="D1", model=models.R12):
        link, _w = await linked(ring, model=model)
        try:
            res = await link.identity(expect, code)
        except (Refused, Stopped) as ex:
            res = (ex.code, ex.kind)
        reads = [x for x in ring.log if x[0] == "read"]
        await link.close()
        return res, reads, link.identity_ok
    res, reads, ok = asyncio.run(ident(ring12()))
    check(res == ("r12", R12_HW, R12_FW) and ok and reads == [("read", "2a27"), ("read", "2a26")],
          "C3/C4 identity: hardware read first, then firmware; identity_ok")
    for label, kw, want in (("R09 hardware", dict(hardware=R09_HW), ("C3", "hardware")),
                            ("hardware with a suffix", dict(hardware=R12_HW + "X"), ("C3", "hardware")),
                            ("hardware, NUL and a byte", dict(hardware=R12_HW.encode() + b"\0X"), ("C3", "hardware")),
                            ("firmware 1.00.07", dict(firmware="RT11CR_1.00.07_240101"), ("C4", "firmware")),
                            ("firmware, NUL and a byte", dict(firmware=R12_FW.encode() + b"\0X"), ("C4", "firmware")),
                            ("firmware carrying RT09", dict(firmware="RT09CR2_3.00.03_260929"), ("C3", "hardware"))):
        res, reads, ok = asyncio.run(ident(ring12(**kw)))
        one = len(reads) == 1 if want[0] == "C3" and "hardware" in label else True
        check(res == want and not ok and one, f"C3/C4 identity refuses {label} ({res}, reads {len(reads)})")
    res, _r, ok = asyncio.run(ident(ring12(), model=models.R09))
    check(res == ("C3", "hardware") and not ok, "C3 an R12 when the R09 is expected")
    res, _r, ok = asyncio.run(ident(ring12(), {"hardware": R12_HW, "firmware": ["RT11CR_x"]}, "V4"))
    check(res == ("V4", "other_ring") and not ok, "V4 the strings differ from the session's: other_ring")
    sh = models.R09.shown_only[0] if models.R09.shown_only else None
    if sh:
        r = fakering_py.PyRing("r09", fakering_py.inflash_of(fakering_py.synthetic_image("r09")), hardware=R09_HW,
                               firmware=sh)
        res, _r, ok = asyncio.run(ident(r, model=models.R09))
        check(res == ("C4", "shown_only"), f"C4 a shown-only firmware ({sh}) is named shown_only")

    async def layout(ring, install):
        link, _w = await linked(ring, install=install)
        await link.identity()
        try:
            link.layout()
            res = "ok"
        except Refused as ex:
            res = ex.code
        try:
            await link.subscribe("6e40")
            sub = "subscribed"
        except Refused as ex:
            sub = ex.code
        await link.close()
        return res, sub
    lay = {k: dict(v) for k, v in fakering_py.SERVICES.items()}
    del lay[models.OTA_SERVICE][models.OTA_NOTIFY]
    check(asyncio.run(layout(ring12(faults=(("layout", lay),)), False)) == ("C5", "C6"),
          "C5 a missing DE5B notify: refused, and no subscription after it")
    check(asyncio.run(layout(ring12(faults=(("layout", lay),)), True)) == ("I5", "C6"), "I5 the install code")
    dup = {k: dict(v) for k, v in fakering_py.SERVICES.items()}
    dup["0000fee7-0000-1000-8000-00805f9b34fb"] = {models.OTA_WRITE: ["write"]}
    check(asyncio.run(layout(ring12(faults=(("layout", dup),)), False))[0] == "ok",
          "C5 a DE5B uuid in another service does not count (find per service)")
    twice = [(svc, list(chars.items()) + ([(models.OTA_WRITE, ["write"])] if svc == models.OTA_SERVICE else []))
             for svc, chars in fakering_py.SERVICES.items()]
    check(asyncio.run(layout(ring12(faults=(("layout", twice),)), False)) == ("C5", "C6"),
          "C5 two DE5B write characteristics in one service: refused (exactly one)")
    check(asyncio.run(layout(ring12(), False)) == ("ok", "subscribed"), "C5/C6 the right layout, one subscription")


def t_link_sends():
    async def run():
        ring = ring12()
        link, _w = await linked(ring)
        await link.identity()
        link.layout()
        await link.subscribe("6e40")
        out = {}
        try:
            await link.subscribe("de5b")
            out["second subscription"] = "done"
        except Refused as ex:
            out["second subscription"] = ex.code
        for label, f in (("a 69 frame", ringlink.cmd_frame(0x03)[:0] + bytes([0x69]) + bytes(14) + bytes([0x69])),
                         ("a 03 with a payload", bytes([3, 1]) + bytes(13) + bytes([4])),
                         ("c0 outside the slot", ringlink.c0_frame(0x800000, 16)),
                         ("15 bytes", ringlink.battery_request()[:15])):
            try:
                await link.send_cmd(f)
                out[label] = "sent"
            except Refused as ex:
                out[label] = ex.code
        n0 = len(ring.writes)
        await link.send_cmd(ringlink.battery_request())
        svc, fr = await link.next_frame(1.0)
        out["battery"] = (svc, ringlink.parse_battery(fr))
        out["writes"] = ring.writes[n0:]
        try:
            await link.send_ota(fakering_py.ota_frame(7))
            out["de5b on a 6e40 link"] = "sent"
        except Refused as ex:
            out["de5b on a 6e40 link"] = ex.code
        await link.close()
        return out
    out = asyncio.run(run())
    check(out["second subscription"] in ("C6", "I7"), "C6 one subscription per link")
    for k in ("a 69 frame", "a 03 with a payload", "c0 outside the slot", "15 bytes"):
        check(out[k] in ("C6", "D2"), f"C6/D2 the send site refuses {k} ({out[k]})")
    check(out["battery"] == ("6e40", (84, True)) and out["writes"] == [(models.CMD_WRITE, ringlink.battery_request(),
                                                                        False)],
          "C6 the battery request is written as given, without response")
    check(out["de5b on a 6e40 link"] == "I7", "I7 no DE5B frame on a link subscribed to 6E40")

    async def ota(faults=(), frame=None):
        ring = ring12(faults=faults)
        link, _w = await linked(ring, install=True)
        await link.identity()
        link.layout()
        await link.subscribe("de5b")
        f = frame or fakering_py.ota_frame(3, b"\x01\x00" + bytes(0x400))
        try:
            await link.send_ota(f)
            res = "sent"
        except (Refused, Stopped) as ex:
            res = (ex.code, ex.kind)
        await link.close()
        return res, ring
    res, ring = asyncio.run(ota())
    sizes = [len(d) for c, d, r in ring.writes if c == models.OTA_WRITE]
    check(res == "sent" and sizes == [180] * 5 + [132] and all(r is True for _c, _d, r in ring.writes),
          f"I10 a 0x406-byte frame goes in pieces of 180 with response ({sizes})")
    res, ring = asyncio.run(ota(faults=(("unsolicited", 2, fakering_py.ota_frame(3, b"\0")),)))
    check(res == ("I10", "queued") and len(ring.writes) == 2, f"I10 a notification between pieces stops ({res})")
    res, _ring = asyncio.run(ota(frame=bytes([0xBC, 0x06, 0, 0, 0xFF, 0xFF])))
    check(res == ("I9", "command"), "I9 Link.send_ota refuses commands off the allow-list")
    res, ring = asyncio.run(ota(faults=(("cut_after_writes", 2),)))
    check(res == ("I10", "write_failed") and len(ring.writes) == 3, f"I12 a link lost mid-frame stops ({res})")
    with patch(models, **SHORT):
        t0 = time.monotonic()
        res, ring = bounded(ota(faults=(("hang_write", 2),)), ("hung", None))
        dt = time.monotonic() - t0
    check(res == ("I10", "timeout") and dt < 3, f"I10 a write that never completes ends at the GATT limit ({res})")


def t_link_time():
    async def conn(faults):
        ring = ring12(faults=faults)
        dev, _w = device(ring)
        link = ringlink.Link(models.R12, dev, ringlink.Events(enabled=False), install=True)
        try:
            await link.connect()
            res = "connected"
        except (Refused, Stopped) as ex:
            res = (ex.code, ex.kind)
        close = await link.close()
        return res, close, ring
    with patch(models, **SHORT):
        res, close, ring = bounded(conn((("hang_connect",),)), ("hung", None, None))
        check(res == ("I3", "timeout"), f"I3 a connect that never completes ends at its limit ({res})")
        res, close, ring = asyncio.run(conn((("auth_error",),)))
        check(res == ("I3", "pairing") and ring.writes == [],
            f"I3 a pairing request is refused, never answered ({res})")

        async def hangs(fault, step):
            ring = ring12(faults=((fault,),))
            link, _w = await linked(ring)
            try:
                if step == "read":
                    await link.identity()
                else:
                    await link.identity()
                    link.layout()
                    await link.subscribe("6e40")
                res = "done"
            except (Refused, Stopped) as ex:
                res = (ex.code, ex.kind)
            close = await link.close()
            return res, close
        res, _c = bounded(hangs("hang_read", "read"), ("hung", None))
        check(res == ("C3", "timeout"), f"C3 a DIS read that never returns ends at the GATT limit ({res})")
        res, _c = bounded(hangs("hang_subscribe", "sub"), ("hung", None))
        check(res == ("C6", "timeout"), f"C6 a subscription that never completes ends at the GATT limit ({res})")
        res, close = bounded(hangs("hang_disconnect", "read"), ("hung", "hung"))
        check(close == "failed (TimeoutError)", f"close() never hangs ({close})")

        async def lost():
            ring = ring12()
            link, _w = await linked(ring)
            await link.identity()
            link.layout()
            await link.subscribe("6e40")
            ring._drop("test")
            await asyncio.sleep(0.05)
            try:
                await link.next_frame(0.5)
                a = "frame"
            except Stopped as ex:
                a = ex.kind
            try:
                await link.send_cmd(ringlink.battery_request())
                b = "sent"
            except Stopped as ex:
                b = ex.kind
            await link.close()
            return a, b, len(ring.writes)
        check(asyncio.run(lost()) == ("link_lost", "link_lost", 0), "I12 a drop is seen by next_frame and the sends")

        async def timeout():
            ring = ring12()
            link, _w = await linked(ring)
            t0 = time.monotonic()
            try:
                await link.next_frame(0.2)
            except Stopped as ex:
                return ex.kind, time.monotonic() - t0
        kind, dt = asyncio.run(timeout())
        check(kind == "timeout" and 0.15 < dt < 1.0, f"I12 next_frame keeps its time limit ({dt:.2f} s)")
    fakebleak.install(fakebleak.World())
    dev = fakebleak.current().add(ring12(), name="x", address=A2, trap=True)
    ex = araises(ringlink.Link(models.R12, dev, ringlink.Events(enabled=False)).connect(), BaseException)
    check(ex is not None and fakebleak.TRAPS, "guard: a trap device given to the Link fails")
    fakebleak.TRAPS.clear()
    fakebleak.VIOLATIONS.clear()


def t_mtu():
    async def run(mtu):
        link, _w = await linked(ring12(mtu=mtu))
        try:
            return await link.mtu()
        finally:
            await link.close()
    with patch(models, **SHORT):
        check(asyncio.run(run(247)) == 247 and asyncio.run(run(None)) == 23, "I6 mtu() through sysble.read_mtu")


def t_watchdog():
    HARD.clear()
    seen = []
    dog = ringlink.Watchdog(0.1, seen.append, lambda: seen.append("saved"), 16)
    time.sleep(0.4)
    check(HARD == [16] and seen[0] == "saved" and "ending the program" in seen[1], "the watchdog saves, then ends")
    HARD.clear()
    with patch(models, HARD_GRACE=0.2):
        dog = ringlink.Watchdog(0.1, lambda _s: None, lambda: time.sleep(1.0), 16)
        time.sleep(0.5)
    check(HARD == [16], "the second timer ends the program even while the save blocks")
    time.sleep(0.8)
    HARD.clear()
    dog = ringlink.Watchdog(0.2, lambda _s: None, None, 16)
    dog.cancel()
    time.sleep(0.4)
    check(HARD == [], "a cancelled watchdog stays quiet")
    names = calls(os.path.join(HERE, "ringlink.py"))
    check(names.count("_hard_exit") == 1 and "os._exit" not in names, "the hard exit: one call, through _hard_exit")


def calls(path):
    """Every called name (last attribute) in a source file, from its syntax tree (docstrings and comments ignored)."""
    import ast
    out = []
    for node in ast.walk(ast.parse(open(path, encoding="utf-8").read())):
        if isinstance(node, ast.Call):
            f = node.func
            out.append(f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "?"))
    return out


def t_source():
    import ast
    src = open(os.path.join(HERE, "ringlink.py"), encoding="utf-8").read()
    names = calls(os.path.join(HERE, "ringlink.py"))
    check(not re.search(r"^(from|import) +bleak", src, re.M), "K2 no Bluetooth import at module level")
    check(names.count("write_gatt_char") == 1 and names.count("read_gatt_char") == 1
          and names.count("start_notify") == 1 and names.count("BleakClient") == 1,
          "K3 one write site, one read site, one subscription site, one client")
    kws = [(k.arg, getattr(k.value, "value", None)) for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call)
           for k in n.keywords]
    check(("pair", False) in kws and ("pair", True) not in kws and "protection_level" not in src, "K1 never pair")
    check(not re.search(r"(?i)\b([0-9a-f]{2}[:\-]){5}[0-9a-f]{2}\b", src), "no hard-coded Bluetooth address")


def main():
    tests = [t_frames, t_scrub, t_session, t_events, t_journal, t_records, t_select, t_session_find, t_link_gates,
             t_link_sends, t_link_time, t_mtu, t_watchdog, t_source]
    for t in tests:
        try:
            t()
        except Exception as ex:                            # a crash in a section is a failure
            check(False, f"{t.__name__} crashed: {type(ex).__name__}: {ex}")
    try:
        fakebleak.assert_clean()
        check(True, "guard clean")
    except AssertionError as ex:
        check(False, str(ex))
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"test_ringlink: {PASSES[0]} passed, {len(FAILS)} failed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
