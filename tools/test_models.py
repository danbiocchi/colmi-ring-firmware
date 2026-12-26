"""test_models.py -- pins models.py (A4) against the values the tools held before the one engine (M1): the R12 tools
r12update.py 1.0 / r12read.py 1.3 (their constants, kept here as literals because both are shims now; when git still
has the old files, the literals are checked against them too), the R09 tools fwupdate.py / ringread.py (unchanged,
imported), fwbuild.py, build.py and r09_find.py; and the engine (ringlink, ringupdate, ringcheck) uses exactly the
models values. No Bluetooth, no ring, no firmware file.

    python -I -B tools/test_models.py

Exit 0 = every check passed.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import fakebleak                                            # noqa: E402

fakebleak.install()
import ast, re, subprocess                                  # noqa: E402,E401

import build                                                # noqa: E402
import fwbuild                                              # noqa: E402
import fwupdate                                             # noqa: E402
import models as M                                          # noqa: E402
import r09_find                                             # noqa: E402
import ringcheck                                            # noqa: E402
import ringlink                                             # noqa: E402
import ringread                                             # noqa: E402
import ringupdate                                           # noqa: E402

PASSES, FAILS = [0], []

# r12update.py 1.0 and r12read.py 1.3, as they were before they became shims (only values the engine still uses)
OLD_UPDATE = {
    "EXPECTED_HW": "RT11CR_V1.0", "EXPECTED_FW": "RT11CR_1.00.08_250514",
    "DIS_SERVICE": "0000180a-0000-1000-8000-00805f9b34fb", "CHAR_FW_REV": "00002a26-0000-1000-8000-00805f9b34fb",
    "CHAR_HW_REV": "00002a27-0000-1000-8000-00805f9b34fb", "DE5B_SERVICE": "de5bf728-d711-4e47-af26-65e3012a5dc7",
    "CHAR_WRITE": "de5bf72a-d711-4e47-af26-65e3012a5dc7", "CHAR_NOTIFY": "de5bf729-d711-4e47-af26-65e3012a5dc7",
    "WRAP": 0x50, "HS": 0x400, "APP_SLOT": 0x24000, "IMAGE_BASE": 0x826000, "EXE_BASE": 0x826400,
    "APP_END_MAX": 0x84A000, "TOTAL_MIN": 0x2800, "TOTAL_MAX": 0x24050, "BODY_SAFE_MAX": 0x235AD, "IC_TYPE": 0x0C,
    "IMAGE_ID": 0x2793, "CTRL_FLAG": 0x0981,
    "STOCK_FILE_SHA": "3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28", "MAX_READ": 0x30000,
    "ALLOWED": {0x02, 0x03, 0x04, 0x05, 0x07}, "MAX_PAYLOAD": 0x504, "CHUNK": 0x400, "WRITE_SIZE": 180,
    "MTU_RANGE": (185, 255), "REPLY_CMD": {0x02: 0x02, 0x03: 0x03, 0x04: 0x04, 0x07: 0x07},
    "CONNECT_TIMEOUT": 20.0, "CONNECT_MARGIN": 5.0, "DISCONNECT_TIMEOUT": 10.0, "REPLY_TIMEOUT": 6.0,
    "GATT_TIMEOUT": 5.0, "AFTER_05_WAIT": 10.0, "MTU_WAIT": 5.0, "SCAN_MARGIN": 10.0, "POLL": 0.1,
    "SESSION_BASE": 60.0, "PER_FRAME": 1.0, "SESSION_MAX": 600.0, "WATCHDOG_EXTRA": 30.0, "CLOSE_GRACE": 20.0,
    "HARD_GRACE": 5.0, "EXIT_OK": 0, "EXIT_REFUSED": 10, "EXIT_STOPPED": 11, "EXIT_SCAN": 12, "EXIT_CONNECT": 13,
    "EXIT_IDENTITY": 14, "EXIT_RECORD": 15, "EXIT_HUNG": 16, "EXIT_MTU": 17, "EXIT_IMAGE": 18,
    "EXIT_INTERRUPTED": 20, "EXIT_MID_UPDATE": 21, "EXIT_05_REFUSED": 22, "EXIT_NO_DISCONNECT": 23,
    "STALE_NOTE": "the ring may be left in OTA state 2, 3 or 4: safe, the old app runs",
    "AFTER_05_NOTE": "05 was sent (or may have been): the ring may activate the image; NOT confirmed; run phase A",
    "NOT_CONFIRMED": "install NOT confirmed until phase A",
}
OLD_READ = {
    "C0": 0xC0, "FRAME_LEN": 16, "FRAME_DATA": 14, "MAX_LEN": 512, "DEFAULT_CHUNK": 112, "MIN_CHUNK": 112,
    "CMD_SERVICE": "6e40fff0-b5a3-f393-e0a9-e50e24dcca9e", "CHAR_WRITE": "6e400002-b5a3-f393-e0a9-e50e24dcca9e",
    "CHAR_NOTIFY": "6e400003-b5a3-f393-e0a9-e50e24dcca9e", "MAGIC": bytes.fromhex("e5c3bd81"), "CTRL_FLAG_OFF": 2,
    "NOT_READY": 0x80, "DIGEST_OFF": 0x174, "APP_END_MAX": 0x84E000, "VERSION_PARTS": (b"1.00.08_", b"250514"),
    "STOCK_FLASH_SHA": "751316f5ef4863e4c101f608ac154e2a8096f69acfc1927f6eb20a6a4d3fc9e7",
    "FORBIDDEN": [(0x40000000, 0x50000000), (0xE0000000, 0x100000000)], "FLASH_START": 0x800000,
    "FLASH_END": 0x880000, "ROM_START": 0x0, "ROM_KNOWN_END": 0x41000, "RAM_START": 0x200000, "RAM_END": 0x210000,
    "PHASES": ("A", "B", "C", "D"), "REPLY_TIMEOUT": 3.0, "EXTRA_WAIT": 0.03, "QUIET_FACTOR": 2.0, "QUIET_MAX": 0.3,
    "RANGE_QUIET": 1.0, "SESSION_BASE": 60.0, "PER_REQUEST": 0.5, "SESSION_MAX": 3600.0, "WATCHDOG_EXTRA": 60.0,
    "EXIT_DIFFERENT": 17, "EXIT_FILE": 18, "EXIT_NOT_STOCK": 19, "EXIT_INTERRUPTED": 20,
}
OLD_PATTERNS = {"R12_NAME": r"(?:COLMI )?R12_([0-9A-F]{4})", "R09_NAME": r"R09|RING\s*2\b",
                "RINGLIKE": r"COLMI|\bR[01]\d_|\bR[01]\d\b"}


def check(cond, msg):
    if cond:
        PASSES[0] += 1
    else:
        FAILS.append(msg)
        print("FAIL", msg)


def eq(a, b, msg):
    check(a == b, f"{msg}: {a!r} == {b!r}")


def old_source(name):
    """The pre-shim file from git (our own source; parsed, never run), or None when git has no such version."""
    for rev in ("HEAD", "HEAD~1"):
        try:
            p = subprocess.run(["git", "-C", os.path.dirname(HERE), "show", f"{rev}:tools/{name}"],
                               capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            return None
        if p.returncode == 0 and "EXPECTED_HW = " in p.stdout:
            return p.stdout
    return None


def literals(src):
    """NAME = literal and NAME1, NAME2 = literal, literal at module level (literal_eval only)."""
    out = {}
    for node in ast.parse(src).body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        t, v = node.targets[0], node.value
        try:
            if isinstance(t, ast.Name):
                out[t.id] = ast.literal_eval(v)
            elif isinstance(t, ast.Tuple) and isinstance(v, ast.Tuple):
                for n, x in zip(t.elts, v.elts):
                    out[n.id] = ast.literal_eval(x)
        except ValueError:
            if isinstance(v, ast.Call) and getattr(v.func, "attr", "") == "fromhex":
                out[t.id] = bytes.fromhex(v.args[0].value)
            elif isinstance(v, ast.Call) and getattr(v.func, "attr", "") == "compile":
                out[t.id] = v.args[0].value
    return out


def t_old_literals():
    for name, table in (("r12update.py", OLD_UPDATE), ("r12read.py", OLD_READ)):
        src = old_source(name)
        if src is None:
            print(f"SKIP: git has no pre-shim {name} (the literals above stand alone)")
            continue
        got = literals(src)
        for k, v in table.items():
            eq(got.get(k), v, f"the literal {name} {k} is what the old tool held")
        if name == "r12update.py":
            for k, v in OLD_PATTERNS.items():
                eq(got.get(k), v, f"the literal r12update.py {k} pattern")


def t_r12():
    U, Q, m = OLD_UPDATE, OLD_READ, M.R12
    eq((m.hardware, m.firmware), (U["EXPECTED_HW"], (U["EXPECTED_FW"],)), "R12 DIS strings")
    eq(m.stock_file_sha256, U["STOCK_FILE_SHA"], "R12 stock file sha256")
    eq(m.stock_inflash_sha256, Q["STOCK_FLASH_SHA"], "R12 stock in-flash sha256")
    eq(m.stock_file_sha256, build.R12_STOCK_SHA, "R12 stock sha256 = build.py")
    eq((m.wrapper_fw, m.wrapper_hw), (U["EXPECTED_FW"], U["EXPECTED_HW"]), "R12 wrapper strings")
    eq(ringcheck.VERSION_PARTS["r12"], Q["VERSION_PARTS"], "R12 version parts (Q1)")
    eq(m.like_re.pattern, OLD_PATTERNS["R12_NAME"], "R12-like pattern (U16)")
    eq(M.R09.like_re.pattern, OLD_PATTERNS["R09_NAME"], "R09-like pattern (U16)")
    eq(M.RINGLIKE.pattern, OLD_PATTERNS["RINGLIKE"], "ring-like pattern (U16)")
    eq(m.restart_proven, True, "R12 restart proven (r12update --restart-stale, doc 14 11.12)")


def t_shared():
    U, Q = OLD_UPDATE, OLD_READ
    eq((M.DIS_SERVICE, M.CHAR_FW_REV, M.CHAR_HW_REV), (U["DIS_SERVICE"], U["CHAR_FW_REV"], U["CHAR_HW_REV"]), "DIS")
    eq(M.READ_ALLOWED, (U["CHAR_HW_REV"], U["CHAR_FW_REV"]), "C3 only the two DIS strings, hardware first")
    eq((M.OTA_SERVICE, M.OTA_WRITE, M.OTA_NOTIFY), (U["DE5B_SERVICE"], U["CHAR_WRITE"], U["CHAR_NOTIFY"]), "DE5B")
    eq((M.CMD_SERVICE, M.CMD_WRITE, M.CMD_NOTIFY), (Q["CMD_SERVICE"], Q["CHAR_WRITE"], Q["CHAR_NOTIFY"]), "6E40")
    eq(set(M.OTA_ALLOWED), U["ALLOWED"], "I9 DE5B allow-list")
    eq(dict(M.OTA_REPLY_CMD), U["REPLY_CMD"], "DE5B reply commands (05 has none)")
    eq((M.OTA_MAX_PAYLOAD, M.OTA_CHUNK, M.OTA_WRITE_SIZE), (U["MAX_PAYLOAD"], U["CHUNK"], U["WRITE_SIZE"]), "frames")
    eq(M.MTU_RANGE, U["MTU_RANGE"], "I6 MTU range")
    eq((M.WRAP, M.HDR, M.APP_SLOT, M.IMAGE_BASE, M.EXE_BASE), (U["WRAP"], U["HS"], U["APP_SLOT"], U["IMAGE_BASE"],
                                                               U["EXE_BASE"]), "image layout")
    eq(M.APP_END_MAX, U["APP_END_MAX"], "APP_END_MAX = r12update's 0x84a000")
    check(M.APP_END_MAX < Q["APP_END_MAX"], "D2 the engine's c0 bound 0x84a000 is stricter than r12read's 0x84e000")
    eq((M.TOTAL_MIN, M.TOTAL_MAX, M.BODY_SAFE_MAX), (U["TOTAL_MIN"], U["TOTAL_MAX"], U["BODY_SAFE_MAX"]), "totals")
    eq((M.IC_TYPE, M.IMAGE_ID, M.CTRL_FLAG), (U["IC_TYPE"], U["IMAGE_ID"], U["CTRL_FLAG"]), "header values")
    eq(M.IMAGE_UUID, fwupdate.UUID, "header UUID = fwupdate")
    eq(M.MAX_IMAGE_READ, U["MAX_READ"], "image read cap")
    eq((M.MAGIC, M.CTRL_FLAG_OFF, M.NOT_READY, M.DIGEST_OFF), (Q["MAGIC"], Q["CTRL_FLAG_OFF"], Q["NOT_READY"],
                                                               Q["DIGEST_OFF"]), "header offsets")
    eq((M.CMD_FRAME_LEN, M.READ_FRAME_DATA, M.READ_MAX_LEN, M.READ_BLOCK), (Q["FRAME_LEN"], Q["FRAME_DATA"],
                                                                         Q["MAX_LEN"], Q["DEFAULT_CHUNK"]), "c0")
    eq(M.CMD_READ, Q["C0"], "c0 opcode")
    eq((M.CONNECT_TIMEOUT, M.CONNECT_MARGIN, M.DISCONNECT_TIMEOUT, M.OTA_REPLY_TIMEOUT, M.GATT_TIMEOUT),
       (U["CONNECT_TIMEOUT"], U["CONNECT_MARGIN"], U["DISCONNECT_TIMEOUT"], U["REPLY_TIMEOUT"], U["GATT_TIMEOUT"]),
       "install time limits")
    eq((M.AFTER_05_WAIT, M.MTU_WAIT, M.SCAN_MARGIN, M.POLL), (U["AFTER_05_WAIT"], U["MTU_WAIT"], U["SCAN_MARGIN"],
                                                              U["POLL"]), "install waits")
    eq((M.OTA_SESSION_BASE, M.OTA_PER_FRAME, M.OTA_SESSION_MAX), (U["SESSION_BASE"], U["PER_FRAME"],
                                                                  U["SESSION_MAX"]), "install budget")
    eq((M.OTA_WATCHDOG_EXTRA, M.CLOSE_GRACE, M.HARD_GRACE), (U["WATCHDOG_EXTRA"], U["CLOSE_GRACE"], U["HARD_GRACE"]),
       "install watchdog")
    eq((M.READ_REPLY_TIMEOUT, M.READ_EXTRA_WAIT, M.READ_QUIET_FACTOR, M.READ_QUIET_MAX, M.READ_RANGE_QUIET),
       (Q["REPLY_TIMEOUT"], Q["EXTRA_WAIT"], Q["QUIET_FACTOR"], Q["QUIET_MAX"], Q["RANGE_QUIET"]), "read timing")
    eq((M.READ_SESSION_BASE, M.READ_PER_REQUEST, M.READ_SESSION_MAX, M.READ_WATCHDOG_EXTRA),
       (Q["SESSION_BASE"], Q["PER_REQUEST"], Q["SESSION_MAX"], Q["WATCHDOG_EXTRA"]), "read budget")
    eq({k: n * M.SCAN_SECONDS for k, n in M.SCANS.items()},
       {"identify": 60.0, "preread": 180.0, "install": 180.0, "check": 24.0, "command line": 24.0},
       "S2 the longest searches")


def t_r09():
    m = M.R09
    eq(m.hardware, fwupdate.HW_REV, "R09 hardware = fwupdate")
    eq(m.wrapper_hw, fwupdate.HW_REV, "R09 wrapper hardware = fwupdate")
    eq(m.wrapper_fw, fwupdate.FW_PREFIX + "260929", "E5 R09 wrapper firmware exactly RT09CR2_3.00.03_260929")
    check(m.firmware and all(fwupdate.KNOWN_FW.fullmatch(f) for f in m.firmware),
          f"R09 firmware strings are ones fwupdate knows ({m.firmware})")
    check(fwupdate.FROM_302 not in m.firmware, "fwupdate's 3.00.02 exception is not carried over (shown only at most)")
    eq(m.stock_file_sha256, build.R09_STOCK_SHA, "R09 stock sha256 = build.py")
    eq(set(M.OTA_ALLOWED), fwupdate.ALLOWED, "I9 allow-list = fwupdate")
    eq((M.OTA_MAX_PAYLOAD, M.OTA_CHUNK, M.OTA_WRITE_SIZE, M.MTU_RANGE, M.OTA_REPLY_TIMEOUT),
       (fwupdate.MAX_PAYLOAD, fwupdate.CHUNK, fwupdate.WRITE_SIZE, fwupdate.MTU_RANGE, fwupdate.REPLY_TIMEOUT),
       "R09 frames, MTU, reply limit = fwupdate")
    eq((M.WRAP, M.HDR, M.APP_SLOT), (fwupdate.WRAP, fwupdate.HS, fwupdate.APP_SLOT), "R09 layout = fwupdate")
    eq((M.READ_MAX_LEN, M.READ_FRAME_DATA, M.CTRL_FLAG_OFF, M.NOT_READY, M.IMAGE_BASE, M.WRAP),
       (ringread.MAX_LEN, ringread.FRAME_DATA, ringread.CTRL_FLAG_OFF, ringread.NOT_READY, ringread.IMAGE_BASE,
        ringread.FILE_HDR), "R09 read values = ringread")
    eq(M.READ_REPLY_TIMEOUT, ringread.REPLY_TIMEOUT, "R09 c0 reply limit = ringread")
    eq((M.CMD_WRITE, M.CMD_NOTIFY), (ringread.CHAR_WRITE, ringread.CHAR_NOTIFY), "6E40 = ringread")
    eq(list(ringlink.FORBIDDEN), list(ringread.FORBIDDEN), "D2 forbidden ranges = ringread")
    check(m.firmware[0].endswith(ringread.EXPECTED_FW), "R09 firmware ends with ringread's expected string")
    pat = r09_find.STOCK_NAME
    for name in ("COLMI Ring 2", "R09_99AB", "R09_ee01"):
        eq(bool(m.name_re.fullmatch(name)), bool(pat.match(name)), f"R09 stock name {name!r}: models = r09_find")
    for name in ("R09_99A", "R09_99ABC", "COLMI R12_ABCD", "colmi ring 2x", "R09-99AB"):
        eq(bool(m.name_re.fullmatch(name)), bool(pat.match(name)), f"not an R09 stock name {name!r}: = r09_find")
    eq(m.restart_proven, False, "I11 R09 restart not proven (M1 does not flip it)")


def t_advertising():
    """docs/07-ble.md 4.2: company 0x1234, FE E7 + the address, from both models."""
    eq((M.RING_ADV_COMPANY, M.RING_ADV_PREFIX), (0x1234, b"\xfe\xe7"), "S3 the ring data's company and prefix")
    for k, m in M.MODELS.items():
        eq((m.adv_company, m.adv_prefix), (M.RING_ADV_COMPANY, M.RING_ADV_PREFIX), f"S3 {k} sends the shared ring data")


def t_names():
    """E4: models.name_problem, the only copy of the name rule."""
    p = M.name_problem
    for k, most in (("r09", 15), ("r12", 19)):
        eq(M.MODELS[k].name_len, (1, most), f"E4 {k} name length")
        for name, want in ((("A" * most), None), ("A" * (most + 1), "length"), ("", "length"), ("A", None),
                           ("Blue Band", None), (" x ", None), ("   ", "blank"), ("caf\u00e9", "chars"),
                           ("a\tb", "chars"), ("a\x7f", "chars"), (None, "chars"), (b"Blue", "chars"),
                           ("~!@#$^&*()", None)):
            eq(p(k, name), want, f"E4 {k} name {name!r}")
        for name in ("COLMI Ring 2", "R09_AB12", "r09_ab12", "R12_AB12", "COLMI R12_AB12", "colmi r12_ab12",
                     "COLMI R1x", "colmi ring x", "Ring 2", "My RING 2", "COLMI R12"):
            eq(p(k, name), "model", f"E4 {k}: {name!r} imitates a stock ring")
        for name in ("COLMI", "Ringo", "Band 2"):
            eq(p(k, name), None, f"E4 {k}: {name!r} imitates nothing")
    eq([p("r09", "50% off")] + [p("r12", x) for x in ("50% off", "%", "%%")], [None] + ["percent"] * 3,
       "E4 a % only where the slot is a format text (R12)")
    for name in ("Blue R12", "blue r12", "My R12_AB12", "R12"):
        eq((p("r12", name), p("r09", name)), (None, "model"), f"E4 {name!r}: the ring's own number only")
    for name in ("Blue R09", "blue r09", "R09", "Ring2", "Ring  2"):
        eq((p("r09", name), p("r12", name)), (None, "model"), f"E4 {name!r}: the ring's own number only")
    for name in ("My RT09", "rt09"):
        eq((p("r09", name), p("r12", name)), (None, "model"), f"E4 {name!r}: E5 would refuse the image (mirror string)")
    eq((p("r12", "RT11 x"), p("r09", "RT11 x")), (None, "model"), "E4 'RT11 x': E5 would refuse the R09 image")
    for k, m in M.MODELS.items():
        other = M.MODELS["r12" if k == "r09" else "r09"]
        for name in ("Blue " + m.label, m.mirror + "x", other.label, "Ring2", "Blue Band", "R12_EE01x"):
            if p(k, name) is None:
                check(M.claimed_model(name) in (None, k) and m.mirror not in name.upper(),
                      f"E4 {k}: an accepted name never reads as the other model ({name!r})")
    try:
        p("r99", "x")
        check(False, "name_problem of an unknown model must raise")
    except KeyError:
        check(True, "")
    import build_named, build_r12named                      # noqa: E401
    for k, b in (("r09", build_named), ("r12", build_r12named)):
        eq(M.MODELS[k].name_len[1], b.SLOT_LEN - 1, f"E4 {k} name length = the builder's slot - 1")
    eq((M.R09.name_is_format, M.R12.name_is_format), (False, b"%" in build_r12named.SLOT_OLD), "E4 the format slot")
    eq(set(build_r12named.NAME_TEXT), {"length", "chars", "percent", "blank", "model"}, "build_r12named has every code")


def t_may_advertise():
    """What a ring of one model may advertise: its stock names as written, or a custom name E4 accepts."""
    may = M.may_advertise
    for k, stock in (("r09", ("COLMI Ring 2", "R09_AB12", "R09_ab12")),
                     ("r12", ("R12_AB12", "COLMI R12_AB12", "colmi r12_ab12"))):
        other = "r12" if k == "r09" else "r09"
        own, most = M.MODELS[k].label, M.MODELS[k].name_len[1]
        for name in stock:
            eq((may(k, name), may(other, name)), (True, False), f"{name!r}: a stock name of the {k} only")
        for name in ("Blue Band", "Blue " + own, own, "x", "A" * most):
            eq((may(k, name), M.name_problem(k, name)), (True, None), f"{k}: the custom name {name!r}")
        for name in ("", "   ", "A" * (most + 1), "a\tb", "caf\u00e9", None, b"Blue", 7, "My RING 2", "COLMI R1x",
                     "Blue " + M.MODELS[other].label):
            eq(may(k, name), False, f"{k}: not {name!r}")
    eq((may("r09", "50%"), may("r12", "50%")), (True, False), "a % only where the slot is no format text")
    eq((may("r09", "r09_ab12"), may("r09", "colmi ring 2")), (False, False), "an R09 stock name in another case")
    try:
        may("r99", "Blue Band")
        check(False, "may_advertise of an unknown model must raise")
    except KeyError:
        check(True, "")


def t_greeting():
    """E4: models.greeting_problem and seg7_cell, fixed answers; the builder's own encoder refuses the same texts."""
    p = M.greeting_problem
    for text, want in (("HELLO", None), ("HI 2026", None), ("A", None), ("H" * 16, None), (" -- ", None),
                       ("", "length"), ("H" * 17, "length"), (" " * 17, "length"),
                       (" ", "blank"), ("    ", "blank"), (" " * 16, "blank"),
                       ("HELLO!", "chars"), ("w", "chars"), ("K", "chars"), ("A\tB", "chars"), ("caf\u20ac", "chars"),
                       ("jBDQRl", None),                   # each in the map in the other case only
                       (None, "chars"), (b"HELLO", "chars"), (7, "chars")):
        eq(p(text), want, f"E4 greeting {text!r}")
    for ch, want in ((" ", 0), ("H", 0x76), ("h", 0x74), ("B", 0x7C), ("b", 0x7C), ("e", 0x79), ("E", 0x79),
                     ("w", None), ("!", None), ("\u20ac", None)):
        eq(M.seg7_cell(ch), want, f"the 7-segment cell of {ch!r}")
    eq(p(M.GREETING_DEFAULT), None, "E4 the default greeting is allowed")
    import build_r12greet
    eq(M.GREETING_MAX, build_r12greet.GREETING_CELLS, "E4 greeting length = the builder's cells")
    for text in ("HELLO", "jBDQRl", "", "H" * 17, "    ", "w", "HELLO!", "A\tB"):
        try:
            build_r12greet.encode_greeting(text)
            made = True
        except ValueError:
            made = False
        eq(made, p(text) is None, f"E4 greeting {text!r}: the rule and the builder agree")


def t_builders():
    eq((fwbuild.WRAP, fwbuild.HDR, fwbuild.MAGIC, fwbuild.DIGEST_OFF, fwbuild.BODY_SAFE_MAX, fwbuild.OTA_TOTAL_MAX,
        fwbuild.NOT_READY), (M.WRAP, M.HDR, M.MAGIC, M.DIGEST_OFF, M.BODY_SAFE_MAX, M.TOTAL_MAX, M.NOT_READY),
       "fwbuild = models")
    fields = {f[0]: f[1] for f in fwbuild.HDR_FIELDS}
    for name, off in (("payload_len", M.PAYLOAD_LEN_OFF), ("uuid", M.UUID_OFF), ("exe_base", M.EXE_BASE_OFF),
                      ("image_base", M.IMAGE_BASE_OFF), ("digest", M.DIGEST_OFF), ("ctrl_flag", M.CTRL_FLAG_OFF)):
        eq(fields.get(name), off, f"header field {name} offset = fwbuild")
    for k in ("r09", "r12"):
        m = M.MODELS[k]
        eq(m.stock_file_len - M.WRAP, m.stock_end - M.IMAGE_BASE, f"{k} stock length and end agree")
        for s in (m.stock_file_sha256, m.stock_inflash_sha256, m.stock_header_digest):
            check(re.fullmatch(r"[0-9a-f]{64}", s) is not None, f"{k} sha256 values are 64 lower-case hex")
        for s in (m.hardware,) + tuple(m.firmware) + (m.wrapper_fw, m.wrapper_hw):
            check(m.family in s and m.mirror not in s, f"C3/E5 {k}: {s!r} has {m.family}, not {m.mirror}")
        check(m.stock_end <= M.APP_END_MAX, f"{k} stock image ends inside the app slot")


def t_engine():
    eq(ringupdate.STALE_NOTE, OLD_UPDATE["STALE_NOTE"], "ringupdate STALE_NOTE unchanged")
    for name in ("AFTER_05_NOTE", "NOT_CONFIRMED"):     # reworded for both models ("the check"); the claims stay
        new, old = getattr(ringupdate, name), OLD_UPDATE[name]
        check("NOT confirmed" in new and old.split(":")[0].split(" until")[0] in new,
              f"ringupdate {name} keeps the old claim ({new!r} vs {old!r})")
    U = OLD_UPDATE
    old = {"ok": U["EXIT_OK"], "refused": U["EXIT_REFUSED"], "stopped": U["EXIT_STOPPED"], "scan": U["EXIT_SCAN"],
           "connect": U["EXIT_CONNECT"], "identity": U["EXIT_IDENTITY"], "record": U["EXIT_RECORD"],
           "hung": U["EXIT_HUNG"], "mtu": U["EXIT_MTU"], "image": U["EXIT_IMAGE"],
           "interrupted": U["EXIT_INTERRUPTED"], "mid_update": U["EXIT_MID_UPDATE"],
           "refused_05": U["EXIT_05_REFUSED"], "no_disconnect": U["EXIT_NO_DISCONNECT"]}
    eq({k: ringupdate.EXIT[k] for k in old}, old, "ringupdate exit codes = r12update's")
    Q = OLD_READ
    eq((ringcheck.EXIT["different"], ringcheck.EXIT["file"], ringcheck.EXIT["not_stock"],
        ringcheck.EXIT["interrupted"]), (Q["EXIT_DIFFERENT"], Q["EXIT_FILE"], Q["EXIT_NOT_STOCK"],
                                         Q["EXIT_INTERRUPTED"]), "ringcheck exit codes = r12read's")
    eq(ringcheck.EXIT["inconsistent"], 24, "ringcheck exit 24 (header or digest wrong, interfaces.md)")
    eq((ringcheck.MIN_CHUNK, ringcheck.DEFAULT_CHUNK), (Q["MIN_CHUNK"], Q["DEFAULT_CHUNK"]), "ringcheck chunks")
    eq(ringcheck.phase_ranges("B", M.R12.stock_end)[0], ("flash_low", Q["FLASH_START"], M.IMAGE_BASE), "phase B low")
    eq(ringcheck.phase_ranges("B", M.R12.stock_end)[1][2], Q["FLASH_END"], "phase B high end")
    eq(ringcheck.phase_ranges("C", M.R12.stock_end)[0][1:], (Q["ROM_START"], Q["ROM_KNOWN_END"]), "phase C")
    eq(ringcheck.phase_ranges("D", M.R12.stock_end)[0][1:], (Q["RAM_START"], Q["RAM_END"]), "phase D")
    eq(M.OTA_INIT_TYPE, 1, "I9 02 type 1 (a whole image) only")
    eq(fwupdate.frame(0x07), bytes.fromhex("bc070000ffff"), "the DE5B frame builder (fwupdate.frame) is unchanged")


def main():
    for t in (t_old_literals, t_r12, t_shared, t_r09, t_advertising, t_names, t_may_advertise, t_greeting, t_builders,
              t_engine):
        try:
            t()
        except Exception as ex:
            import traceback
            traceback.print_exc()
            check(False, f"{t.__name__} crashed: {type(ex).__name__}: {ex}")
    try:
        fakebleak.assert_clean()
        check(True, "guard clean")
    except AssertionError as ex:
        check(False, str(ex))
    print(f"test_models: {PASSES[0]} passed, {len(FAILS)} failed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
