"""test_sysble.py -- offline tests of sysble.py (M4): the active scan (S1, S2, S3), the candidate rules (S3, S5), the
one-ring selection (S4, S5, S6, plus the same-ring checks D1 / I2 / V2), the Not-mine tokens and the per-system MTU
read (I6, C9), each on simulated Windows, macOS and Linux. No ring, no Bluetooth: fakebleak's guard is installed
before any tool import, the scanner is a scripted class and the clients are plain objects. Addresses are synthetic
(AA:BB:CC:DD:EE:xx, macOS UUIDs); nothing printed carries one.

    python -I -B tools/test_sysble.py

Exit 0 = every check passed.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)            # -I implies -P
import fakebleak
fakebleak.install()                 # no world: any real BleakScanner / BleakClient use fails at once

import ast
import asyncio
import contextlib
import hashlib
import re
import time
from types import SimpleNamespace

import models
import sysble

PASSES, FAILS = [0], []
REFUSALS = []                       # every ScanRefused seen: none may carry an address
ADDR_TEXT = re.compile(r"([0-9A-F]{2}[:-]){2,}[0-9A-F]{2}|[0-9A-F]{8}-[0-9A-F]{4}", re.I)
SALT, SALT2 = bytes(range(16)), bytes(range(1, 17))
A1, A2, A3 = "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02", "AA:BB:CC:DD:EE:03"
U1, U2, U3 = ("0A1B2C3D-0000-4000-8000-00000000000" + c for c in "123")


def check(cond, msg):
    if cond:
        PASSES[0] += 1
    else:
        FAILS.append(msg)
        print("FAIL", msg)


def refused(fn, *a, **k):
    """The ScanRefused fn raises (None if it returns)."""
    try:
        fn(*a, **k)
    except sysble.ScanRefused as ex:
        REFUSALS.append(ex)
        return ex
    return None


def refused_async(coro):
    try:
        asyncio.run(coro)
    except sysble.ScanRefused as ex:
        REFUSALS.append(ex)
        return ex
    return None


def is_refusal(ex, code, kind):
    return ex is not None and ex.code == code and ex.kind == kind and kind in sysble.KINDS


# ------------------------------------------------------------------------------------------------ fakes
def dev(address, name=None):
    return SimpleNamespace(address=address, name=name)


def adv(name=None, rssi=-50, mfr=None):
    return SimpleNamespace(local_name=name, rssi=rssi, manufacturer_data=mfr or {}, service_uuids=[])


def ringdata(mac, extra=b""):
    """A ring's scan-response manufacturer data for a synthetic MAC (MSB first, docs/07-ble.md 4.2; both models)."""
    return {0x1234: b"\xfe\xe7" + bytes.fromhex(mac.replace(":", "")) + extra}


def seen(*rows):
    """{address: (device, adv)} as bleak's discover(return_adv=True) gives it; rows = (address, name, mfr)."""
    return {a: (dev(a), adv(n, mfr=m)) for a, n, m in rows}


def scanner(results, calls):
    """A scripted BleakScanner: each discover() takes the next result (a dict, an exception, or "hang")."""
    class Scripted:
        @classmethod
        async def discover(cls, timeout=5.0, *, return_adv=False, **kwargs):
            calls.append(dict(timeout=timeout, return_adv=return_adv, **kwargs))
            r = results.pop(0)
            if isinstance(r, BaseException):
                raise r
            if r == "hang":
                await asyncio.sleep(3600)
            return r
    return Scripted


@contextlib.contextmanager
def patched(obj, **values):
    old = {k: getattr(obj, k) for k in values}
    for k, v in values.items():
        setattr(obj, k, v)
    try:
        yield
    finally:
        for k, v in old.items():
            setattr(obj, k, v)


def run_scan(system_name, results, known=(), seconds=1.0, **marks):
    """(candidates or ScanRefused, discover calls) through the real sysble.scan path. The test's own limit (5 s
    over the scan) turns a missing time limit into a failure instead of a hang."""
    calls = []
    with patched(sys.modules["bleak"], BleakScanner=scanner(list(results), calls)):
        try:
            scan = sysble.scan(seconds, known_names=known, system_name=system_name, **marks)
            return asyncio.run(asyncio.wait_for(scan, 2 * seconds + 5)), calls
        except sysble.ScanRefused as ex:
            REFUSALS.append(ex)
            return ex, calls
        except TimeoutError:
            return "no time limit", calls


def cands(system_name, *rows, known=()):
    out, calls = run_scan(system_name, [seen(*rows), seen(*rows)], known)       # the retry sees the same
    assert isinstance(out, list), out
    return out


def by_name(cs, name):
    return next(c for c in cs if c.name == name)


def unavailable(reason_name):
    exc = sys.modules["bleak.exc"]

    class NotAvailable(exc.BleakBluetoothNotAvailableError):
        def __init__(self, reason):
            Exception.__init__(self, "not available")
            self._r = reason

        @property
        def reason(self):
            return self._r
    return NotAvailable(SimpleNamespace(name=reason_name))


# ------------------------------------------------------------------------------------------------ tests
def test_module_shape():
    tree = ast.parse(open(os.path.join(HERE, "sysble.py"), encoding="utf-8").read())
    top = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    names = {a.name for n in top for a in n.names} | {n.module for n in top if isinstance(n, ast.ImportFrom)}
    check(not any(str(x).startswith("bleak") for x in names), "sysble imports bleak at module level")
    check("_acquire_mtu" not in open(os.path.join(HERE, "sysble.py"), encoding="utf-8").read().replace(
        "never _acquire_mtu()", ""), "sysble calls _acquire_mtu")
    c = cands("windows", (A1, "COLMI Ring 2", ringdata(A1)))[0]
    check("AA:BB" not in repr(c) and "aabb" not in repr(c).lower() and "handle" not in repr(c)
          and "adv_addr" not in repr(c), "Candidate repr shows the handle or the scan-response address")


def test_scan_s2():
    out, calls = run_scan("windows", [seen((A1, "COLMI Ring 2", None))], seconds=7.0)
    check(isinstance(out, list) and len(calls) == 1, "S2 one scan when a ring is seen")
    check(calls[0] == {"timeout": 7.0, "return_adv": True, "scanning_mode": "active"},
          f"S2 discover arguments {calls[0]}")
    for system_name in models.SYSTEMS:
        out, calls = run_scan(system_name, [{}, seen((A1 if system_name != "macos" else U1, "R12_EE01", None))])
        check(len(calls) == 2 and len(out) == 1 and out[0].ring_like, f"S2 retry once when empty ({system_name})")
        check(all(c["scanning_mode"] == "active" for c in calls), f"S2 active on every scan ({system_name})")
    out, calls = run_scan("windows", [seen((A1, "Headphones", None)), seen((A2, "COLMI Ring 2", None))])
    check(len(calls) == 2 and [c.name for c in out] == ["Headphones", "COLMI Ring 2"],
          "S2 retry when nothing ring-like")
    out, calls = run_scan("windows", [{}, {}, seen((A1, "COLMI Ring 2", None))])
    check(len(calls) == 2 and out == [], "S2 two scans unless the caller wants more")
    ring, other = seen((A1, "COLMI Ring 2", None)), seen((A2, "Speaker", None))
    for scans, made, names in ((1, 1, []), (3, 3, ["Speaker"]), (5, 4, ["Speaker", "COLMI Ring 2"])):
        calls, before = [], []
        with patched(sys.modules["bleak"], BleakScanner=scanner([{}, other, {}, ring], calls)):
            out = asyncio.run(sysble.scan(0.1, scans=scans, system_name="windows",
                                          on_scan=lambda n: before.append((n, len(calls)))))
        check(len(calls) == made and [c.name for c in out] == names, f"S2 {scans} scans at most: {len(calls)} {out}")
        check(before == [(n, n) for n in range(made)], f"S2 on_scan before each scan, with the scans done ({before})")
    out, calls = run_scan("windows", [seen((A1, "Headphones", None)), seen((A2, "Speaker", None))])
    check([c.name for c in out] == ["Headphones", "Speaker"], "S2 the devices of both scans are returned")
    other, both = seen((A2, "COLMI Ring 2", None)), seen((A2, "COLMI Ring 2", None), (A1, "R12_EE01", None))
    mark = sysble.mark_token(cands("windows", (A2, "COLMI Ring 2", None))[0], SALT)
    for label, marks, scans in (("marked", dict(not_mine=[mark], mark_salt=SALT), 2), ("not marked", {}, 1),
                                ("marked under another salt", dict(not_mine=[mark], mark_salt=SALT2), 1)):
        out, calls = run_scan("windows", [other, both], **marks)
        check(len(calls) == scans and len(out) == scans, f"S2 only another ring heard, {label}: {scans} scan(s)")
    out, calls = run_scan("windows", [both], not_mine=[mark], mark_salt=SALT)
    check(len(calls) == 1 and len(out) == 2, "S2 one scan when a ring that is not marked is heard next to a marked one")
    # a ring that cannot be used yet does not end the search: half heard, or not the one with the wanted key
    half, full, cut = "COLMI Ring 2", ringdata(A1), {0x1234: ringdata(A1)[0x1234][:-1]}
    for label, s, a, first, second, key, scans, want in (
            ("macOS, only the name, then all", "macos", U1, (half, None), (half, full), None, 2, "EE01"),
            ("macOS, only the name, twice", "macos", U1, (half, None), (half, None), None, 2, "no_key"),
            ("an own name with a model in it, then all", "windows", A1, ("Blue R12", None), ("Blue R12", full), None, 2,
             "EE01"),
            ("an own name with a model in it, twice", "linux", A1, ("Blue R12", None), ("Blue R12", None), None, 2,
             "not_candidate"),
            ("own name, then the stock name", "windows", A1, ("Blue R12", None), ("R12_EE01", None), None, 2, "EE01"),
            ("macOS, only the name, then only the ring data", "macos", U1, (half, None), ("", full), None, 2, "EE01"),
            ("a name and an address that disagree", "windows", A2, ("R12_EE01", None), ("R12_EE01", None), None, 2,
             "mismatch"),
            ("ring data cut short, then only the name", "windows", A1, ("R12_EE01", cut), ("R12_EE01", None), None, 2,
             "mismatch"),
            ("ring data cut short, then whole", "linux", A1, ("R12_EE01", cut), ("R12_EE01", full), None, 2,
             "mismatch"),
            ("the wanted ring, data cut short, then only the name", "windows", A1, ("R12_EE01", cut),
             ("R12_EE01", None), "EE01", 2, "mismatch"),
            ("the wanted ring", "windows", A1, (half, None), (half, None), "EE01", 1, "EE01"),
            ("another ring than the wanted one", "windows", A1, (half, None), (half, None), "EE02", 2, "other_ring"),
            ("macOS, another ring, then only its name", "macos", U1, (half, full), (half, None), "EE02", 2,
             "other_ring")):
        out, calls = run_scan(s, [seen((a, *first)), seen((a, *second))], key=key)
        try:
            got = sysble.select_one(out, key=key, system_name=s).key
        except sysble.ScanRefused as ex:
            REFUSALS.append(ex)
            got = ex.kind
        check((len(calls), len(out), got) == (scans, 1, want),
              f"S2 {label}: {scans} scan(s), {want} ({len(calls)}, {got})")
    # what the first scan told is not forgotten: a mark of 1.0.0 or 1.1.0, a ring that the second scan misses
    out, calls = run_scan("macos", [seen((U1, "R12_EE01", full)), seen((U1, "R12_EE01", None))],
                          not_mine=[old_mark(A1)], mark_salt=SALT)
    e = refused(sysble.select_one, out, not_mine={old_mark(A1)}, mark_salt=SALT, system_name="macos")
    check(is_refusal(e, "S4", "none") and len(calls) == 2, f"S2 a ring known as marked stays marked ({e})")
    out, calls = run_scan("windows", [seen((A2, "Blue R12", None)), seen((A1, "R12_EE01", None))])
    e = refused(sysble.select_one, out, system_name="windows")
    check(is_refusal(e, "S4", "many") and len(calls) == 2, f"S2 a ring heard in the first scan only still counts ({e})")
    out, _calls = run_scan("windows", [seen((A1, "Blue R12", None)), seen((A1, "", None))])
    check([c.name for c in out] == ["Blue R12"], "S2 a ring heard without its name in the second scan stays a ring")
    out, _calls = run_scan("macos", [seen((U1, half, None)), seen((U1, "", full))])
    check([(c.name, c.key, c.problem) for c in out] == [(half, "EE01", None)],
          "S2 the name of one scan and the ring data of the other make one ring")
    out, calls = run_scan("windows", [seen((A2, half, None)), seen((A2, "Speaker", None), (A1, "R12_EE01", None))],
                          key="EE01")
    e = refused(sysble.select_one, out, key="EE01", system_name="windows")
    check(is_refusal(e, "S4", "many") and len(calls) == 2, f"S2 once ring-like is always ring-like ({e})")
    twin = sysble.mark_token(cands("windows", (A2, "Blue R12", None))[0], SALT)
    out, calls = run_scan("windows", [seen((A2, "", ringdata(A2))),
                                      seen((A1, "Blue R12", full), (A2, "Blue R12", None))],
                          not_mine=[twin], mark_salt=SALT)
    e = refused(sysble.select_one, out, not_mine={twin}, mark_salt=SALT, system_name="windows")
    check(is_refusal(e, "S6", "twins") and len(calls) == 2,
          f"S2 a name heard in the second scan only makes a twin ({e})")
    with patched(models, SCAN_MARGIN=0.05):
        t0 = time.monotonic()
        out, calls = run_scan("windows", ["hang"], seconds=0.05)
        check(is_refusal(out, "S2", "scan_failed") and time.monotonic() - t0 < 2, "S2 hard time limit")
    exc = sys.modules["bleak.exc"]
    for err in (exc.BleakError("adapter busy"), OSError("x"), RuntimeError("y"), ValueError("z")):
        out, _ = run_scan("linux", [err])
        check(is_refusal(out, "S2", "scan_failed"), f"S2 {type(err).__name__} -> scan_failed")
    out, calls = run_scan("windows", [{}, exc.BleakError("second scan")])
    check(is_refusal(out, "S2", "scan_failed") and len(calls) == 2, "S2 an error on the retry refuses")
    out, calls = run_scan("solaris", [seen((A1, "COLMI Ring 2", None))])
    check(is_refusal(out, "A2", "missing") and calls == [], "unknown system refuses before scanning")


def test_scan_s1():
    want = {"POWERED_OFF": "off", "UNKNOWN": "off", "DENIED_BY_USER": "denied", "DENIED_BY_SYSTEM": "denied",
            "DENIED_BY_UNKNOWN": "denied", "NO_BLUETOOTH": "missing", "NO_BLE_CENTRAL_ROLE": "missing",
            "SOMETHING_NEW": "off"}
    for reason, kind in want.items():
        for system_name in models.SYSTEMS:
            out, _ = run_scan(system_name, [unavailable(reason)])
            check(is_refusal(out, "S1", kind) and out.text, f"S1 {reason} -> {kind} ({system_name})")
    out, calls = run_scan("windows", [{}, unavailable("POWERED_OFF")])
    check(is_refusal(out, "S1", "off") and len(calls) == 2, "S1 Bluetooth switched off during a search")


def test_names_and_data():
    check(sysble.name_key("COLMI Ring 2") == ("r09", None), "name_key COLMI Ring 2")
    check(sysble.name_key("R09_ab01") == ("r09", "AB01"), "name_key R09 lower-case key upper-cased")
    check(sysble.name_key("R12_EE01") == ("r12", "EE01"), "name_key R12")
    check(sysble.name_key("COLMI R12_EE01") == ("r12", "EE01"), "name_key COLMI R12")
    for n in ("COLMI Ring 2x", "R09_EE0", "R09_EE011", "My R09_EE01", "R12_EEG1", "", None, "COLMI R1"):
        check(sysble.name_key(n) == (None, None), f"name_key {n!r} claims nothing")
    six = bytes.fromhex("AABBCCDDEE01")
    check(sysble.adv_address({0x1234: b"\xfe\xe7" + six}) == six, "adv_address reads FE E7 + 6 bytes")
    check(sysble.adv_address({0x1234: b"\xfe\xe7" + six, 0x004C: b"\x01"}) == six, "adv_address with other data")
    for bad in ({}, None, {0x1234: b"\xfe\xe7" + six[:5]}, {0x1234: b"\xfe\xe7" + six + b"\x00"},
                {0x1235: b"\xfe\xe7" + six}, {0x1234: b"\xfe\xe8" + six}, {0x1234: "fee7aabbccddee01"}):
        check(sysble.adv_address(bad) is None, f"adv_address refuses {bad!r}")


def test_candidates_windows_linux():
    for s in ("windows", "linux"):
        c = cands(s, (A1, "COLMI Ring 2", None))[0]
        check((c.model, c.key, c.os_key, c.ring_like, c.candidate, c.problem) == ("r09", "EE01", "EE01", True, True,
              None), f"S3 stock R09 ({s})")
        c = cands(s, (A1, "COLMI Ring 2", ringdata(A1)))[0]
        check(c.adv_addr == bytes.fromhex("AABBCCDDEE01") and c.problem is None and c.key == "EE01",
              f"S5 scan-response address equals the OS address ({s})")
        c = cands(s, (A1, "COLMI Ring 2", ringdata(A2)))[0]
        check(c.problem == "mismatch" and c.key == "EE01",
              f"S5 scan-response address differs; the key shown is the OS address's ({s})")
        c = cands(s, (A1, "COLMI Ring 2", ringdata("11" + A1[2:])))[0]       # A1 with another high byte
        check(c.problem == "mismatch", f"S5 scan-response address differs in a high byte only ({s})")
        c = cands(s, (A1, "R09_EE01", None))[0]
        check(c.problem is None and c.key == "EE01" and c.candidate, f"S5 R09_XXXX suffix agrees ({s})")
        c = cands(s, ("aa:bb:cc:dd:ee:01", "R09_ee01", None))[0]
        check(c.problem is None and c.key == "EE01", f"S5 lower-case address and suffix ({s})")
        c = cands(s, (A1, "R09_EE02", None))[0]
        check(c.problem == "mismatch", f"S5 R09 suffix differs ({s})")
        for n in ("R12_EE01", "COLMI R12_EE01"):
            c = cands(s, (A1, n, None))[0]
            check((c.model, c.key, c.candidate, c.problem) == ("r12", "EE01", True, None), f"S3 {n} ({s})")
        c = cands(s, (A1, "COLMI R12_EE02", None))[0]
        check(c.problem == "mismatch", f"S5 R12 suffix differs ({s})")
        c = cands(s, (A1, "R12_EE02", ringdata(A1)))[0]
        check(c.problem == "mismatch", f"S5 R12 suffix differs while the data agrees ({s})")
        for extra_len in (b"", b"\x00"):
            raw = {0x1234: b"\xfe\xe7" + bytes.fromhex("AABBCCDDEE01")[:5 + len(extra_len)] + extra_len}
            c = cands(s, (A1, "", raw))[0]
            check(c.ring_like and c.problem == "mismatch" and c.adv_addr is None and not c.candidate,
                  f"S5 malformed ring data fails closed ({s}, {len(raw[0x1234])} bytes)")
        c = cands(s, (A1, "", ringdata(A1)))[0]
        check((c.ring_like, c.candidate, c.model, c.key, c.problem) == (True, True, None, "EE01", None),
              f"S3 nameless device with ring data: a ring of no claimed model ({s})")
        c = cands(s, (A1, "", {0x1234: b"\x00\x01" + bytes(6)}))[0]
        check(not c.ring_like, f"S3 other 0x1234 data is not ring-like ({s})")
        c = cands(s, (A1, "Pebble", None), known=("Pebble",))[0]
        check((c.ring_like, c.candidate, c.model, c.key, c.problem) == (True, True, None, "EE01", None),
              f"S3 a name this program built ({s})")
        c = cands(s, (A1, "pebble", None), known=("Pebble",))[0]
        check(not c.candidate, f"S3 known names match exactly ({s})")
        for n in ("COLMI R10_ABCD", "R02_1234", "Galaxy Ring 2", "R09", "COLMI something", "My R09 band"):
            c = cands(s, (A1, n, None))[0]
            check(c.ring_like and not c.candidate, f"S3 {n!r} ring-like but not a candidate ({s})")
        for n in ("Headphones", "", "Ringo", "R100_1234"):
            c = cands(s, (A1, n, None))[0]
            check(not c.ring_like and not c.candidate, f"S3 {n!r} not ring-like ({s})")
        out, _ = run_scan(s, [{A1: (dev(A1, "COLMI Ring 2"), adv(None))}])
        check(out[0].name == "COLMI Ring 2" and out[0].candidate, f"S3 the device name when no local name ({s})")
        c = cands(s, ("AA-BB-CC-DD-EE-01", "R09_EE01", None))[0]
        check(c.problem is None and c.key == "EE01", f"S5 dashed address ({s})")
        for alias in ("AA-BB-CC-DD-EE-01", "aa:bb:cc:dd:ee:01"):          # BlueZ names a nameless device by address
            out, _ = run_scan(s, [{A1: (dev(A1, alias), adv(None, mfr=ringdata(A1)))}])
            c = out[0]
            check(c.name == "" and c.candidate and c.key == "EE01" and "BB" not in repr(c).upper(),
                  f"S3 an address-shaped OS name counts as no name ({s}, {alias[:2]})")
            out, _ = run_scan(s, [{A1: (dev(A1, alias), adv(None))}] * 2)
            check(out[0].name == "" and not out[0].ring_like, f"S3 nameless device without ring data ({s})")
        c = cands(s, (A1, "C0FFEEC0FFEE", None), known=("C0FFEEC0FFEE",))[0]
        check(c.name == "C0FFEEC0FFEE" and c.candidate, f"S3 a 12-hex name without separators stays a name ({s})")
        c = cands(s, (U1, "R12_EE01", None))[0]
        check(c.problem == "no_key" and c.key is None and c.os_key is None, f"S5 no MAC on {s} fails closed")


def test_candidates_macos():
    c = cands("macos", (U1, "COLMI Ring 2", ringdata(A1)))[0]
    check((c.key, c.os_key, c.problem, c.candidate) == ("EE01", None, None, True), "S5 macOS R09 key from data")
    c = cands("macos", (U1, "COLMI Ring 2", None))[0]
    check(c.problem == "no_key" and c.key is None, "S5 macOS stock R09 without its scan response: no key")
    c = cands("macos", (U1, "R12_EE01", None))[0]
    check((c.key, c.problem) == ("EE01", None), "S5 macOS R12 key from the name")
    c = cands("macos", (U1, "R09_EE01", ringdata(A1)))[0]
    check((c.key, c.problem) == ("EE01", None), "S5 macOS suffix and data agree")
    c = cands("macos", (U1, "R09_EE02", ringdata(A1)))[0]
    check(c.problem == "mismatch", "S5 macOS suffix and data disagree")
    c = cands("macos", (U1, "R12_EE02", ringdata(A1)))[0]
    check(c.problem == "mismatch", "S5 macOS R12 name and data disagree")
    c = cands("macos", (U1, "Pebble", ringdata(A1)), known=("Pebble",))[0]
    check((c.key, c.problem) == ("EE01", None), "S5 macOS known name keyed by its data")
    c = cands("macos", (U1, "Pebble", None), known=("Pebble",))[0]
    check(c.problem == "no_key", "S5 macOS known name without data: no key")
    c = cands("macos", (A1, "COLMI Ring 2", None))[0]
    check(c.os_key is None and c.problem == "no_key", "S5 macOS never keys by the handle string")


def test_select_s4():
    for s, a, b in (("windows", A1, A2), ("linux", A1, A2), ("macos", U1, U2)):
        e = refused(sysble.select_one, [], system_name=s)
        check(is_refusal(e, "S4", "none"), f"S4 nothing seen ({s})")
        cs = cands(s, (a, "Headphones", None), (b, "Speaker", None))
        check(is_refusal(refused(sysble.select_one, cs, system_name=s), "S4", "none"), f"S4 no ring-like ({s})")
        cs = cands(s, (a, "R12_EE01", None), (b, "R12_EE02", None))
        check(is_refusal(refused(sysble.select_one, cs, system_name=s), "S4", "many"), f"S4 two rings ({s})")
        cs = cands(s, (a, "R12_EE01", None), (b, "COLMI R10_ABCD", None))
        check(is_refusal(refused(sysble.select_one, cs, system_name=s), "S4", "many"),
              f"S4 an unsupported ring-like device counts ({s})")
        other = by_name(cs, "COLMI R10_ABCD")
        t = sysble.mark_token(other, SALT)
        got = sysble.select_one(cs, not_mine={t}, mark_salt=SALT, system_name=s)
        check(got.name == "R12_EE01", f"S4 Not mine removes the other device ({s})")
        got = sysble.select_one(cs, not_mine=[t.upper()], mark_salt=SALT, system_name=s)
        check(got.name == "R12_EE01", f"S4 tokens compare case-insensitively ({s})")
        e = refused(sysble.select_one, cs, not_mine={t}, mark_salt=SALT2, system_name=s)
        check(is_refusal(e, "S4", "many"), f"S4 a mark under another salt does not apply ({s})")
        ring = by_name(cs, "R12_EE01")
        e = refused(sysble.select_one, cs, not_mine={t, sysble.mark_token(ring, SALT)}, mark_salt=SALT, system_name=s)
        check(is_refusal(e, "S4", "none"), f"S4 every ring marked: none ({s})")
        cs = cands(s, (a, "Galaxy Ring 2", None), (b, "Headphones", None))
        e = refused(sysble.select_one, cs, system_name=s)
        check(is_refusal(e, "S4", "not_candidate"), f"S4 the one ring-like device is no candidate ({s})")


def old_mark(mac):
    """The token that updater 1.0.0 and 1.1.0 stored for a ring whose scan response was heard."""
    return hashlib.sha256(SALT + b"adv:" + bytes.fromhex(mac.replace(":", ""))).hexdigest()


def test_marks_hold():
    """A mark holds in every sighting of its device, with and without the scan response, and hides no other device. The
    marks of updater 1.0.0 and 1.1.0 still count."""
    name, old = "COLMI Ring 2", old_mark(A1)
    for s, a, b, c in (("windows", A1, A2, A3), ("linux", A1, A2, A3), ("macos", U1, U2, U3)):
        def outcome(cs, token):
            try:
                return sysble.select_one(cs, not_mine={token}, mark_salt=SALT, system_name=s).name
            except sysble.ScanRefused as ex:
                REFUSALS.append(ex)
                return ex.kind
        heard = cands(s, (a, name, ringdata(A1)), (b, "R12_EE02", None))
        faint = cands(s, (a, name, None), (b, "R12_EE02", None))
        ident = b"uuid:" + U1.upper().encode() if s == "macos" else b"os:" + bytes.fromhex(A1.replace(":", ""))
        new = hashlib.sha256(SALT + ident).hexdigest()
        check({sysble.mark_token(by_name(cs, name), SALT) for cs in (heard, faint)} == {new},
              f"one device, one mark, with and without its scan response ({s})")
        for label, token, cs, want in (
                ("a mark, scan response heard", new, heard, "R12_EE02"),
                ("a mark, scan response not heard", new, faint, "R12_EE02"),
                ("a mark of 1.0.0, scan response heard", old, heard, "R12_EE02"),
                ("a mark of 1.0.0, scan response not heard", old, faint, "many" if s == "macos" else "R12_EE02"),
                ("a mark, another device of that name", new, cands(s, (c, name, ringdata(A3)), (b, "R12_EE02", None)),
                 "many"),
                ("a mark of 1.0.0, another device of that name", old,
                 cands(s, (c, name, ringdata(A3)), (b, "R12_EE02", None)), "many"),
                ("a mark, another device sends the marked address", new,
                 cands(s, (a, name, ringdata(A1)), (c, "Pebble", ringdata(A1))),
                 "twins" if s == "macos" else "mismatch")):
            got = outcome(cs, token)
            check(got == want, f"S4 {label}: {want} ({s}: {got})")


def test_mark_tokens():
    m1 = cands("macos", (U1, "R12_EE01", None))[0]
    m2 = cands("macos", (U2, "R12_EE01", None))[0]
    check(sysble.mark_token(m1, SALT) != sysble.mark_token(m2, SALT), "S4 macOS UUID tokens differ per device")
    w = cands("windows", (A1, "R12_EE01", None))[0]
    check(re.fullmatch(r"[0-9a-f]{64}", sysble.mark_token(w, SALT)) is not None, "mark_token is 64 hex")
    check(sysble.mark_token(w, SALT) != sysble.mark_token(w, SALT2), "mark_token depends on the salt")
    check(sysble.mark_token(w, SALT) != sysble.handle_ref(w, SALT), "mark_token and handle_ref differ")
    for bad in ("00" * 16, None, 5):
        try:
            sysble.mark_token(w, bad)
            check(False, f"mark_token salt {bad!r} accepted")
        except TypeError:
            check(True, "")
    nohandle = sysble.Candidate(handle=None, name="R12_EE09", ring_like=True, candidate=True, key="EE09")
    cs = [w, nohandle]
    e = refused(sysble.select_one, cs, not_mine={sysble.mark_token(w, SALT)}, mark_salt=SALT, system_name="windows")
    check(e is not None and e.code in ("S5", "S4"), "a device without a handle cannot be selected")
    e = refused(sysble.select_one, cs, not_mine={"0" * 64}, mark_salt=SALT, system_name="windows")
    check(is_refusal(e, "S4", "many"), "S4 a device that cannot be marked still counts (fail closed)")
    nohandle = sysble.Candidate(handle=None, name="Pebble", adv_addr=bytes.fromhex(A1.replace(":", "")))
    check(not sysble.is_marked(nohandle, SALT, {old_mark(A1)}), "S4 a device without a handle is never marked")


def test_select_s5():
    for s, a in (("windows", A1), ("linux", A1), ("macos", U1)):
        for row, kind in (((a, "R12_EE02", ringdata(A1)), "mismatch"),
                          ((a, "COLMI Ring 2", ringdata(A2) if s != "macos" else None),
                           "mismatch" if s != "macos" else "no_key"),
                          ((a, "COLMI Ring 2", {0x1234: b"\xfe\xe7\x00"}), "mismatch")):
            cs = cands(s, row)
            e = refused(sysble.select_one, cs, system_name=s)
            check(is_refusal(e, "S5", kind), f"S5 {row[1]!r} -> {kind} ({s}): {e and e.kind}")
    # Candidates built elsewhere are checked again (forged key or problem cleared).
    forged = [
        ("windows", sysble.Candidate(handle=dev(A1), name="R09_EE02", model="r09", key="EE02", os_key="EE01",
                                     ring_like=True, candidate=True), "mismatch"),
        ("windows", sysble.Candidate(handle=dev(A1), name="COLMI Ring 2", model="r09", key="EE02", os_key="EE01",
                                     ring_like=True, candidate=True), "mismatch"),
        ("linux", sysble.Candidate(handle=dev(A1), name="COLMI Ring 2", model="r09", key="EE01", os_key="EE01",
                                   adv_addr=bytes.fromhex("AABBCCDDEE02"), ring_like=True, candidate=True),
         "mismatch"),
        ("windows", sysble.Candidate(handle=dev(A1), name="COLMI Ring 2", model="r09", key="ee01", os_key="EE01",
                                     ring_like=True, candidate=True), "mismatch"),
        ("macos", sysble.Candidate(handle=dev(U1), name="COLMI Ring 2", model="r09", key=None, ring_like=True,
                                   candidate=True), "no_key"),
        ("macos", sysble.Candidate(handle=dev(U1), name="COLMI Ring 2", model="r09", key="EE01", ring_like=True,
                                   candidate=True), "no_key"),
        ("macos", sysble.Candidate(handle=dev(U1), name="R12_EE01", model="r12", key="EE02", ring_like=True,
                                   candidate=True), "mismatch"),
        ("windows", sysble.Candidate(handle=dev(U1), name="R12_EE01", model="r12", key="EE01", ring_like=True,
                                     candidate=True), "no_key"),
        ("windows", sysble.Candidate(handle=dev(A1), name="R12_EE01", model="r09", key="EE01", os_key="EE01",
                                     ring_like=True, candidate=True), "mismatch"),
        ("linux", sysble.Candidate(handle=dev(A1), name="COLMI Ring 2", model=None, key="EE01", os_key="EE01",
                                   ring_like=True, candidate=True), "mismatch"),
        ("macos", sysble.Candidate(handle=dev(U1), name="Pebble", model=None, key="EE01",
                                   adv_addr=bytes.fromhex("AABBCCDDEE02"), ring_like=True, candidate=True), "mismatch"),
        ("macos", sysble.Candidate(handle=dev(U1), name="Pebble", model="r09", key="EE01",
                                   adv_addr=bytes.fromhex("AABBCCDDEE01"), ring_like=True, candidate=True), "mismatch"),
    ]
    for s, c, kind in forged:
        e = refused(sysble.select_one, [c], system_name=s)
        check(is_refusal(e, "S5", kind), f"S5 re-check of a forged candidate -> {kind} ({s}): {e and e.kind}")


def test_ring_data_names_no_model():
    """S3: the scan-response data says "a ring" on both models; only the name claims a model, the hardware decides."""
    for s, a, b in (("windows", A1, A2), ("linux", A1, A2), ("macos", U1, U2)):
        for name in ("Blue Band", "Pebble 50", ""):
            c = cands(s, (a, name, ringdata(A1)))[0]
            check((c.model, c.key, c.ring_like, c.candidate, c.problem) == (None, "EE01", True, True, None),
                  f"S3 {name!r} with ring data: a candidate of no claimed model, key from the address ({s})")
            for want in (None, "r09", "r12"):
                check(sysble.select_one([c], model=want, key="EE01", ref=sysble.handle_ref(c, SALT), handle_salt=SALT,
                                        system_name=s) is c, f"S3 {name!r} is selected with model {want} ({s})")
            e = refused(sysble.select_one, [c], key="EE02", system_name=s)
            check(is_refusal(e, "D1", "other_ring"), f"D1 {name!r}: another key still refuses ({s})")
        for name, model in (("Blue R12", None), ("R12_EE01", "r12"), ("COLMI R12_EE01", "r12"), ("Blue R09", "r09"),
                            ("COLMI Ring 2", "r09"), ("R09_EE01", "r09")):
            c = cands(s, (a, name, ringdata(A1)))[0]
            check((c.model, c.key, c.candidate) == (model, "EE01", True), f"S3 {name!r} claims {model} ({s})")
        c = cands(s, (a, "Blue R09", ringdata(A1)))[0]
        e = refused(sysble.select_one, [c], model="r12", system_name=s)
        check(is_refusal(e, "D1", "other_ring"), f"D1 a name that claims the other model still refuses ({s})")
        for bad in (b"", bytes.fromhex("AABBCCDDEE"), bytes.fromhex("AABBCCDDEE0100")):
            c = cands(s, (a, "Blue Band", {0x1234: b"\xfe\xe7" + bad}), known=("Blue Band",))[0]
            e = refused(sysble.select_one, [c], system_name=s)
            check(c.ring_like and c.model is None and is_refusal(e, "S5", "mismatch"),
                  f"S5 a known name with malformed ring data ({len(bad)} bytes) is refused ({s})")
            c = cands(s, (a, "Blue Band", {0x1234: b"\xfe\xe7" + bad}))[0]
            e = refused(sysble.select_one, [c], system_name=s)
            check(c.ring_like and is_refusal(e, "S4", "not_candidate"),
                  f"S4 malformed ring data ({len(bad)} bytes) counts as a ring, never as a candidate ({s})")
        cs = cands(s, (a, "Blue Band", ringdata(A1)), (b, "Pebble", ringdata(A2)))
        e = refused(sysble.select_one, cs, system_name=s)
        check(is_refusal(e, "S4", "many"), f"S4 two named rings are many ({s})")
        c = cands(s, (a, "Blue Band", ringdata(A1)))[0]
        check(sysble.is_marked(c, SALT, {old_mark(A1)}), f"a mark of 1.0.0 on a ring with its own name counts ({s})")


def test_select_same_ring():
    for s, a, b in (("windows", A1, A2), ("linux", A1, A2), ("macos", U1, U2)):
        cs = cands(s, (a, "R12_EE01", None))
        ring = cs[0]
        check(sysble.select_one(cs, model="r12", key="EE01", system_name=s) is ring, f"same ring found ({s})")
        e = refused(sysble.select_one, cs, model="r09", system_name=s)
        check(is_refusal(e, "D1", "other_ring"), f"D1 another model ({s})")
        e = refused(sysble.select_one, cs, key="EE02", system_name=s)
        check(is_refusal(e, "D1", "other_ring"), f"D1 another key ({s})")
        e = refused(sysble.select_one, cs, key="ee01", system_name=s)
        check(is_refusal(e, "D1", "other_ring"), f"D1 keys compare exactly ({s})")
        ref = sysble.handle_ref(ring, SALT)
        check(re.fullmatch(r"[0-9a-f]{64}", ref) is not None, f"handle_ref is 64 hex ({s})")
        check(sysble.select_one(cs, key="EE01", ref=ref, handle_salt=SALT, system_name=s) is ring,
              f"handle_ref matches the same device ({s})")
        e = refused(sysble.select_one, cs, key="EE01", ref=ref, handle_salt=SALT2, system_name=s)
        check(is_refusal(e, "D1", "other_ring"), f"handle_ref under another salt ({s})")
        moved = cands(s, (b, "R12_EE01", None))
        if s == "macos":                                  # same name key, other device: the handle tells them apart
            e = refused(sysble.select_one, moved, key="EE01", ref=ref, handle_salt=SALT, system_name=s)
            check(is_refusal(e, "D1", "other_ring"), "handle_ref tells two macOS devices apart")
        rescan = cands(s, (a, "R12_EE01", None))
        check(sysble.handle_ref(rescan[0], SALT) == ref, f"handle_ref is stable across scans ({s})")
        if s != "macos":
            lower = cands(s, (a.lower(), "R12_EE01", None))
            check(sysble.handle_ref(lower[0], SALT) == ref, f"handle_ref ignores address spelling ({s})")
    known = cands("windows", (A1, "Pebble", None), known=("Pebble",))
    check(sysble.select_one(known, model="r09", system_name="windows").name == "Pebble",
          "a device that claims no model is left to the DIS check")


def test_select_s6():
    for s, a, b in (("windows", A1, A2), ("linux", A1, A2), ("macos", U1, U2)):
        cs = cands(s, (a, "R12_EE01", None), (b, "R12_EE01", None))
        t = sysble.mark_token(cs[1], SALT)
        e = refused(sysble.select_one, cs, not_mine={t}, mark_salt=SALT, system_name=s)
        check(is_refusal(e, "S6", "twins"), f"S6 a marked twin still refuses ({s})")
        stock = (ringdata(A1), ringdata(A2)) if s == "macos" else (None, None)
        cs = cands(s, (a, "COLMI Ring 2", stock[0]), (b, "COLMI Ring 2", stock[1]))
        t = sysble.mark_token(cs[1], SALT)
        got = sysble.select_one(cs, not_mine={t}, mark_salt=SALT, system_name=s)
        check(got is cs[0], f"S6 the shared stock name on a Not-mine device is allowed ({s})")
        e = refused(sysble.select_one, cs, system_name=s)
        check(is_refusal(e, "S4", "many"), f"S6 two unmarked stock rings stay many ({s})")
        cs = cands(s, (a, "Pebble", ringdata(A1) if s == "macos" else None), (b, "PEBBLE", None), known=("Pebble",))
        e = refused(sysble.select_one, cs, system_name=s)
        check(is_refusal(e, "S6", "twins"), f"S6 twins compare without case ({s})")
        cs = cands(s, (a, "Pebble", ringdata(A1) if s == "macos" else None), (b, "Pebble2", None), known=("Pebble",))
        check(sysble.select_one(cs, system_name=s).name == "Pebble", f"S6 a different name is no twin ({s})")
        cs = cands(s, (a, "", ringdata(A1)), (b, "", None))
        check(sysble.select_one(cs, system_name=s).adv_addr is not None, f"S6 nameless devices are no twins ({s})")
        cs = cands(s, (a, "R12_EE01", None), (b, "r12_ee01", None))
        e = refused(sysble.select_one, cs, not_mine={sysble.mark_token(cs[1], SALT)}, mark_salt=SALT, system_name=s)
        check(is_refusal(e, "S6", "twins"), f"S6 a marked twin in other case refuses ({s})")
    same = A1.replace("DD", "00")                        # another device whose OS key is EE01 too
    for s, rows, label in (
            ("macos", ((U1, "R12_EE01", None), (U2, "COLMI R12_EE01", None)), "two names, one key"),
            ("macos", ((U1, "COLMI Ring 2", ringdata(A1)), (U2, "R09_EE01", None)), "scan response and name"),
            ("macos", ((U1, "R12_EE01", None), (U2, "COLMI Ring 2", ringdata(A1))), "name and scan response"),
            ("windows", ((A1, "R12_EE01", None), (same, "COLMI R12_EE01", None)), "two names, one OS key"),
            ("linux", ((A1, "COLMI Ring 2", None), (same, "COLMI Ring 2", None)), "marked stock name, one OS key")):
        cs = cands(s, *rows)
        e = refused(sysble.select_one, cs, not_mine={sysble.mark_token(cs[1], SALT)}, mark_salt=SALT, system_name=s)
        check(is_refusal(e, "S6", "twins"), f"S6 key twins refuse: {label} ({s}): {e and (e.code, e.kind)}")
        e = refused(sysble.select_one, cs, system_name=s)
        check(is_refusal(e, "S4", "many"), f"S6 unmarked key twins stay many ({s})")
    cs = cands("windows", (A1, "R12_EE01", None), (same, "Headphones", None))
    check(sysble.select_one(cs, system_name="windows").name == "R12_EE01",
          "S6 a device that is not ring-like is no key twin")
    cs = cands("macos", (U1, "R12_EE01", None), (U2, "COLMI Ring 2", None))
    got = sysble.select_one(cs, not_mine={sysble.mark_token(cs[1], SALT)}, mark_salt=SALT, system_name="macos")
    check(got.name == "R12_EE01", "S6 a device without a key is no key twin")


def test_select_order_and_system():
    e = refused(sysble.select_one, cands("windows", (A1, "R12_EE01", None)), system_name="plan9")
    check(is_refusal(e, "A2", "missing"), "select_one refuses an unknown system")
    cs = cands("windows", (A1, "R12_EE02", None), (A2, "R12_EE01", None))
    e = refused(sysble.select_one, cs, system_name="windows")
    check(is_refusal(e, "S4", "many"), "S4 is decided before S5")


class Client:
    """A connected client for Windows / macOS: mtu_size gives the next value (the last one repeats)."""

    def __init__(self, *values):
        self.values, self.reads, self.bad = list(values), 0, []

    @property
    def mtu_size(self):
        self.reads += 1
        v = self.values.pop(0) if len(self.values) > 1 else self.values[0]
        if isinstance(v, BaseException):
            raise v
        return v

    async def _acquire_mtu(self):
        self.bad.append("_acquire_mtu")


class BlueZChar:
    def __init__(self, sizes):
        self.sizes = list(sizes)

    @property
    def max_write_without_response_size(self):
        v = self.sizes.pop(0) if len(self.sizes) > 1 else self.sizes[0]
        if isinstance(v, BaseException):
            raise v
        return v


class LinuxClient:
    """A connected BlueZ client: the MTU comes from the characteristic; mtu_size and _acquire_mtu must stay unused."""

    def __init__(self, *sizes, char=True):
        self.bad, self.asked = [], []
        ch = BlueZChar(sizes) if char else None
        outer = self

        class Services:
            def get_characteristic(self, uuid):
                outer.asked.append(uuid)
                return ch
        self.services = Services()

    @property
    def mtu_size(self):
        self.bad.append("mtu_size")
        return 23

    async def _acquire_mtu(self):
        self.bad.append("_acquire_mtu")


def mtu(client, system_name):
    return asyncio.run(sysble.read_mtu(client, models.OTA_WRITE, system_name=system_name))


def test_mtu_i6():
    lo, hi = models.MTU_RANGE
    with patched(models, MTU_WAIT=0.3, POLL=0.01):
        for s in ("windows", "macos"):
            c = Client(247)
            check(mtu(c, s) == 247 and c.reads == 1 and not c.bad, f"I6 {s} reads mtu_size")
            c = Client(23, 23, 23, 247)
            check(mtu(c, s) == 247 and c.reads == 4, f"I6 {s} waits while the MTU is the default")
            c = Client(23)
            t0 = time.monotonic()
            v = mtu(c, s)
            el = time.monotonic() - t0
            check(v == 23 and not lo <= v <= hi and 0.25 <= el < 2, f"I6 {s} gives up after MTU_WAIT ({el:.2f} s)")
            for bad in (None, "247", True, 247.0, RuntimeError("gone"), AssertionError()):
                c = Client(bad)
                v = mtu(c, s)
                check(v == models.MTU_DEFAULT and not lo <= v <= hi, f"I6 {s} unreadable {bad!r} -> refused")
            for v_in, ok in ((184, False), (185, True), (247, True), (255, True), (256, False), (517, False)):
                v = mtu(Client(v_in), s)
                check(v == v_in and (lo <= v <= hi) == ok, f"I6 {s} value {v_in} kept for the range check")
            c = Client(20, 247)
            check(mtu(c, s) == 247, f"I6 {s} values below the default also wait")
        c = LinuxClient(244)
        check(mtu(c, "linux") == 247 and not c.bad and c.asked == [models.OTA_WRITE],
              "I6 linux reads the BlueZ characteristic MTU (244 + 3)")
        c = LinuxClient(20, 20, 244)
        check(mtu(c, "linux") == 247 and not c.bad, "I6 linux waits for the MTU property to change")
        c = LinuxClient(20)
        v = mtu(c, "linux")
        check(v == 23 and not lo <= v <= hi and not c.bad, "I6 linux without the MTU property (BlueZ < 5.62) refuses")
        c = LinuxClient(char=False)
        v = mtu(c, "linux")
        check(v == 23 and not c.bad, "I6 linux missing characteristic refuses")
        for bad in (None, True, "244", RuntimeError("dbus")):
            c = LinuxClient(bad)
            v = mtu(c, "linux")
            check(v == 23 and not c.bad, f"I6 linux unreadable {bad!r} -> refused")

        class Broken:
            @property
            def services(self):
                raise RuntimeError("no services")
        check(mtu(Broken(), "linux") == 23, "I6 linux without services refuses")
        c = LinuxClient(252)
        check(mtu(c, "linux") == 255 and not c.bad, "I6 linux upper bound")
        e = refused_async(sysble.read_mtu(Client(247), models.OTA_WRITE, system_name="beos"))
        check(is_refusal(e, "A2", "missing"), "I6 unknown system refuses")


class StubRing:
    """The least of the RingModel protocol the MTU read needs: a GATT layout and an MTU. Never written to."""

    def __init__(self, mtu):
        self.mtu, self.connected = mtu, False

    def services(self):
        return fakebleak.RING_SERVICES

    def connect(self):
        self.connected = True

    def disconnect(self):
        self.connected = False


def test_fake_world():
    """The same paths through fakebleak's own World: its scanner, its error and hang switches, its client."""
    exc = sys.modules["bleak.exc"]
    try:
        for s, a, b in (("windows", A1, A2), ("linux", A1, A2), ("macos", U1, U2)):
            w = fakebleak.install(fakebleak.World(s))
            w.add(StubRing(247), name="COLMI Ring 2", address=a, manufacturer_data=ringdata(A1))
            w.add(None, name="R12_EE02", address=b, trap=True)
            w.add(None, name="Headphones", address=A3 if s != "macos" else U3, trap=True)
            cs = asyncio.run(sysble.scan(0.01, system_name=s))
            check(w.scan_calls == [(0.01, "active")] and len(cs) == 3, f"world scan once, active ({s})")
            e = refused(sysble.select_one, cs, system_name=s)
            check(is_refusal(e, "S4", "many"), f"world two rings: many ({s})")
            t = sysble.mark_token(by_name(cs, "R12_EE02"), SALT)
            got = sysble.select_one(cs, not_mine={t}, mark_salt=SALT, model="r09", key="EE01", system_name=s)
            check(got.name == "COLMI Ring 2" and got.key == "EE01", f"world Not mine leaves the R09 ({s})")
            check(w.log == [], f"world: the scan and the selection contact nothing ({s})")
            for reason, kind in (("POWERED_OFF", "off"), ("DENIED_BY_USER", "denied"), ("NO_BLUETOOTH", "missing")):
                w.scan_error = exc.BleakBluetoothNotAvailableError("x", exc.BleakBluetoothNotAvailableReason[reason])
                e = refused_async(sysble.scan(0.01, system_name=s))
                check(is_refusal(e, "S1", kind), f"world S1 {reason} ({s})")
            w.scan_error = exc.BleakError("adapter busy")
            check(is_refusal(refused_async(sysble.scan(0.01, system_name=s)), "S2", "scan_failed"),
                  f"world S2 error ({s})")
            w.scan_error, w.scan_hang = None, True
            with patched(models, SCAN_MARGIN=0.05):
                check(is_refusal(refused_async(sysble.scan(0.01, system_name=s)), "S2", "scan_failed"),
                      f"world S2 hang ends at the time limit ({s})")
        with patched(models, MTU_WAIT=0.2, POLL=0.01):
            for s, ring_mtu, want in (("windows", 247, 247), ("macos", 185, 185), ("linux", 247, 247),
                                      ("linux", None, 23), ("windows", None, 23), ("linux", 512, 512)):
                w = fakebleak.install(fakebleak.World(s))
                dev_ = w.add(StubRing(ring_mtu), name="R12_EE01", address=A1)

                async def go():
                    client = sys.modules["bleak"].BleakClient(dev_, timeout=1.0)
                    await client.connect()
                    try:
                        return await sysble.read_mtu(client, models.OTA_WRITE, system_name=s)
                    finally:
                        await client.disconnect()
                got = asyncio.run(go())
                check(got == want, f"world I6 {s} ring MTU {ring_mtu} -> {want} (got {got})")
                check([op for _k, op in w.log] == ["client", "connect", "disconnect"],
                      f"world I6 {s} the MTU read sends nothing to the ring: {w.log}")
    finally:
        fakebleak.install(None)


def test_privacy():
    check(REFUSALS, "refusals were collected")
    leaks = [str(e) for e in REFUSALS if ADDR_TEXT.search(str(e)) or "AABB" in str(e).upper()]
    check(not leaks, f"refusal texts carry an address: {leaks[:3]}")


def main():
    tests = [test_module_shape, test_scan_s2, test_scan_s1, test_names_and_data, test_candidates_windows_linux,
             test_candidates_macos, test_select_s4, test_marks_hold, test_mark_tokens, test_select_s5,
             test_ring_data_names_no_model, test_select_same_ring,
             test_select_s6, test_select_order_and_system, test_mtu_i6, test_fake_world, test_privacy]
    for t in tests:
        try:
            t()
        except Exception as ex:                          # a crash is a failure, never a pass
            FAILS.append(f"{t.__name__} crashed: {type(ex).__name__}: {ex}")
            print("FAIL", FAILS[-1])
    fakebleak.assert_clean()
    print(f"\n{PASSES[0]} passed, {len(FAILS)} failed")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
