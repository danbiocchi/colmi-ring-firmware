"""test_records.py -- folders, settings, marks, run records, Copy details and the scrubber (M5). Plain script.

The scrubber gets planted addresses (every form), custom names and greetings, the home folder (both slash styles,
other case), the login and host name, foreign UUIDs, 64-hex runs, control characters and non-ASCII, inside every
event type the children print and every text id; nothing of them may come out.
"""
import datetime
import getpass
import json
import os
import re
import socket
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("M5_REPO_ROOT") or os.path.dirname(HERE), "tools"))
sys.path.insert(0, HERE)
import fakebleak                                            # noqa: E402

fakebleak.install()
import models                                               # noqa: E402
import ringlink                                             # noqa: E402
from ringupdater import records, texts                      # noqa: E402

PASS, FAIL = [0], []
ADDRS = ("AA:BB:CC:DD:EE:01", "aa:bb:cc:dd:ee:01", "AA-BB-CC-DD-EE-01", "AABBCCDDEE01", "aabbccddee01",
         "AA_BB_CC_DD_EE_01", "AA BB CC DD EE 01", "aa.bb.cc.dd.ee.01")
NAME, GREET = "Bob Ring 7", "HI 2026"
HOME = os.path.expanduser("~")
USER = getpass.getuser()
HOST = socket.gethostname().split(".")[0]


def check(cond, what):
    if cond:
        PASS[0] += 1
    else:
        FAIL.append(what)
        print("FAIL:", what)


def leaks(text, extra=()):
    low = text.lower()
    bad = [a for a in ADDRS if a.lower() in low]
    bad += [x for x in (NAME, GREET, HOME, HOME.replace("\\", "/"), HOME.upper()) + tuple(extra) if x and
            x.lower() in low]
    if len(USER) >= 2 and USER.lower() in low.replace("<user>", ""):
        bad.append("user")
    if len(HOST) >= 2 and HOST.lower() in low.replace("<host>", ""):
        bad.append("host")
    return bad


def test_paths():
    env_w = {"LOCALAPPDATA": "C:\\Users\\x\\AppData\\Local"}
    check(records.root_for("windows", env_w).endswith("ColmiRingUpdater"), "windows root")
    for bad in ({}, {"LOCALAPPDATA": ""}, {"LOCALAPPDATA": "relative\\x"}):
        try:
            records.root_for("windows", bad)
            check(False, f"windows root refuses {bad}")
        except records.FolderError:
            check(True, "")
    check(records.root_for("macos", {"HOME": "/Users/x"}) ==
          "/Users/x/Library/Application Support/ColmiRingUpdater", "macos root")
    check(records.root_for("linux", {"XDG_STATE_HOME": "/s", "HOME": "/h"}).replace("\\", "/") ==
          "/s/colmi-ring-updater", "linux XDG")
    check(records.root_for("linux", {"XDG_STATE_HOME": "rel", "HOME": "/h"}).replace("\\", "/") ==
          "/h/.local/state/colmi-ring-updater", "linux relative XDG ignored")
    for sysname, env in (("macos", {}), ("linux", {})):
        try:
            records.root_for(sysname, env)
            check(False, f"{sysname} without HOME")
        except records.FolderError:
            check(True, "")
    tmp = tempfile.mkdtemp(prefix="m5-records-")
    p = records.paths(records.this_system(), env={"LOCALAPPDATA": tmp, "HOME": tmp})
    check(all(os.path.isdir(x) for x in (p.root, p.journal_dir, p.records_dir, p.work_dir)), "folders made")
    check(all(os.path.isabs(x) for x in (p.root, p.settings, p.instance_lock)), "absolute paths")
    p2 = records.paths(records.this_system(), env={"LOCALAPPDATA": tmp, "HOME": tmp})
    check(p2 == p, "paths again: same")
    return p


def test_settings(p):
    s = records.load_settings(p)
    check(len(s.mark_salt) == 32 and os.path.exists(p.settings), "new settings saved with a salt")
    check(records.load_settings(p).mark_salt == s.mark_salt, "salt kept")
    tok = "ab" * 32
    records.add_mark(p, s, tok, "r12", "EE01")
    records.add_mark(p, s, tok, "r12", "EE01")
    check(len(records.load_settings(p).not_mine) == 1, "a mark stored once")
    for bad in ("ab" * 31, "AB" * 32, None):
        try:
            records.add_mark(p, s, bad, "r12", "EE01")
            check(False, f"mark refuses {bad!r}")
        except ValueError:
            check(True, "")
    records.add_mark(p, s, "cd" * 32, "r13", "AA:BB")
    h = records.load_settings(p).not_mine[1]
    check(h.model is None and h.key is None, "a mark never stores a bad model or an address")
    records.remove_mark(p, s, tok)
    check([x.token for x in records.load_settings(p).not_mine] == ["cd" * 32], "remove mark")
    for i in range(records.MAX_KNOWN_NAMES + 3):
        records.add_known_name(p, s, f"Name {i}")
    names = records.load_settings(p).known_names
    check(len(names) == records.MAX_KNOWN_NAMES and names[-1] == f"Name {records.MAX_KNOWN_NAMES + 2}",
          "known names capped, oldest out")
    for bad in ("", "x" * 33, "caf\u00e9", "a\nb"):
        try:
            records.add_known_name(p, s, bad)
            check(False, f"known name refuses {bad!r}")
        except ValueError:
            check(True, "")
    with open(p.settings, "w") as f:
        f.write("{broken")
    s2 = records.load_settings(p)
    check(s2.mark_salt != s.mark_salt and not s2.not_mine, "a broken file: new settings, marks gone (fail closed)")
    check(any(n.startswith("settings.json.bad-") for n in os.listdir(p.root)), "the broken file kept aside")
    with open(p.settings, "w") as f:
        json.dump({"v": 1, "mark_salt": "1" * 32, "not_mine": [{"token": "x"}]}, f)
    check(records.load_settings(p).mark_salt != "1" * 32, "a malformed mark: new settings")
    check(records.root_for(records.this_system(), {"LOCALAPPDATA": tempfile.gettempdir(), "HOME": tempfile.gettempdir()}),
          "root_for ok")


def test_app_info():
    i = records.app_info(None)
    check(i.flavor == "source" and not i.frozen and i.issues_url is None, "source app info")
    check(records._url("https://github.com/o/r/issues/new") and not records._url("http://github.com/o/r") and
          not records._url("https://evil.example/o/r") and not records._url(None), "only github https urls")


def test_run_record(p):
    r = records.RunRecord(p, "run", "EE01")
    r.secrets = (NAME, GREET)                             # an R12 can have both
    r.set(outcome="result.done", system=f"windows {HOME}\\x", note=f"name {NAME}, greeting {GREET} at {ADDRS[0]}")
    r.step("preread", code=0, seconds=1.5, text=f"{ADDRS[3]} ok", sha="ab" * 32)
    check(r.save() and r.path and os.path.basename(r.path).endswith("-run-EE01.json"), "run record saved")
    r.step("check", code=19)
    check(r.save(), "run record rewritten")
    body = open(r.path, encoding="utf-8").read()
    check(not leaks(body), f"run record clean {leaks(body)}")
    check("ab" * 32 not in body and json.loads(body)["steps"]["check"]["code"] == 19, "run record content")
    r2 = records.RunRecord(p, "run", "AA:BB:CC:DD:EE:01")
    check(r2.key == "XXXX", "a bad key is never used in a file name")
    r3 = records.RunRecord(p, "run", "EE01")
    check(r3.save() and r3.path != r.path, "two records in one second: two files")
    p_bad = records.Paths(p.root, p.instance_lock, p.settings, p.journal_dir, os.path.join(p.settings, "x"),
                          p.work_dir)
    check(records.RunRecord(p_bad, "run", "EE01").save() is False, "save never raises")
    # prune and delete
    for i in range(5):
        with open(os.path.join(p.records_dir, f"2026010{i}-000000-run-EE01.json"), "w") as f:
            f.write("{}")
    n = len(os.listdir(p.records_dir))
    check(records.prune_records(p, keep=3) == n - 3 and len(os.listdir(p.records_dir)) == 3, "prune")
    for k in ("EE01", "EE02"):
        with open(os.path.join(p.journal_dir, f"{k}.json"), "w") as f:
            f.write("{}")
    os.makedirs(os.path.join(p.work_dir, "x"), exist_ok=True)
    d, kept = records.delete_records(p, keep_keys=("EE01",))
    check(kept == ("EE01",) and os.path.exists(os.path.join(p.journal_dir, "EE01.json")) and
          not os.path.exists(os.path.join(p.journal_dir, "EE02.json")) and not os.listdir(p.records_dir) and
          not os.listdir(p.work_dir), "delete records keeps protected journals only")


def test_details():
    d = records.Details({"app": "1.0.0 (abc)", "system": "windows 11", "model": "r09", "name": NAME,
                         "greeting": GREET, "target_file": "ab" * 32, "old_inflash": "short", "outcome": "result.done",
                         "exit_codes": {"preread": 0, "install": 0}, "hardware": f"RT09 {ADDRS[0]}",
                         "bleak": b"bytes are skipped"}, secrets=(NAME, GREET))
    out = records.details_text(d)
    check(not leaks(out), f"details clean {leaks(out)}")
    r12 = records.details_text(records.Details({"model": "r12", "name": "Blue R12", "greeting": GREET,
                                                "result": f"Blue R12 {GREET}"}, secrets=("Blue R12", GREET)))
    check("Blue" not in r12 and GREET not in r12 and "custom name, 8 characters" in r12, f"R12 details: {r12!r}")
    check("custom name, 10 characters" in out and "custom greeting, 7 characters" in out, "name and greeting counts")
    check("abababababab..." in out and "Old in flash: ?" in out, "sha shown as a 12-digit prefix only")
    check("Exit codes: preread 0, install 0" in out, "dict values")
    check("bytes" not in out, "bytes never shown")
    order = [ln.split(":")[0] for ln in out.splitlines()]
    want = [records.DETAILS_LABELS[f] for f in records.DETAILS_FIELDS if records.DETAILS_LABELS[f] in order]
    check(order == want, "fields in order")
    check(records.greeting_for_record("HELLO") == "HELLO (default)", "default greeting shown")
    big = records.Details({f: "x" * 500 for f in records.DETAILS_FIELDS if f not in records.SHA_FIELDS})
    out = records.details_text(big)
    check(len(out) <= records.DETAILS_MAX and all(len(x) <= records.LINE_MAX for x in out.splitlines()), "limits")


def test_scrub():
    gatt = [v for k, v in vars(models).items() if k.isupper() and isinstance(v, str) and records.UUID_RE.fullmatch(v)]
    planted = []
    for a in ADDRS:
        planted += [a, f"device {a} found", f"addr={a};", f"({a})"]
    planted += [f"{HOME}\\AppData\\Local\\x", HOME.replace("\\", "/") + "/x", HOME.upper() + "\\Y",
                f"user {USER} here", f"host {HOST}.local", f"name {NAME} / {NAME.upper()}", f"greeting {GREET}",
                "uuid 12345678-1234-1234-1234-123456789abc", "f" * 64, "control \x00\x1b[31m red",
                f"split {NAME[:3]}\x00{NAME[3:]}", "caf\u00e9 \u2603 \U0001F600"]
    # review2: a Windows device id glues the computer's own adapter address to a letter
    adapter = "AA:BB:CC:DD:EE:02"
    planted += [f"BluetoothLE#BluetoothLE{adapter}-{ADDRS[1]}",
                f"BluetoothLE#BluetoothLE{adapter.lower()}-{ADDRS[0]}",
                f"id x{ADDRS[5]}y", f"dev_{ADDRS[0].replace(':', '_')}"]
    for text in planted:
        out = records.scrub(text, secrets=(NAME, GREET))
        bad = leaks(out, (adapter, adapter.replace(":", "")))
        check(not bad, f"scrub {text[:30]!r}: {bad} in {out!r}")
        check(out.isascii() and "\x00" not in out and "\x1b" not in out, f"scrub {text[:20]!r}: clean characters")
    # mixed separators: records' own pass (ringlink.scrub masks one separator throughout)
    for text in ("AA_BB.CC DD_EE.01", "dev aa.bb_cc dd.ee_01 end", "(AA BB_CC.DD EE_01)"):
        out = records.scrub(text)
        check("..:EE:01" in out and not re.search(r"(?i)aa[_. ]bb|cc[_. ]dd", out), f"mixed separators {text!r}: {out!r}")
    # review2: a short custom text ("HI", "1") is masked as a word, not inside other words (Copy details stays
    # readable: "Hidden rings", "r12"), and still masked where it stands alone
    for short, line, keep in (("HI", "Hidden rings: 0", "Hidden rings: 0"), ("1", "Model: r12", "Model: r12"),
                              ("Al", "Flavor: release", "Flavor: release")):
        check(records.scrub(line, secrets=(short,)) == keep, f"short secret {short!r} keeps {line!r}")
        out = records.scrub(f"greeting {short} set", secrets=(short,))
        check(out == "greeting <custom text, %d characters> set" % len(short),
              f"short secret {short!r} masked as a word, once: {out!r}")
    saved = {k: os.environ.get(k) for k in ("HOME",)}
    if os.name == "nt":                                     # a home that does not hold the login name; any case
        os.environ["HOME"] = "D:\\Profiles\\zq-home-9"       # on Windows, exact case elsewhere
        homes = ("D:\\Profiles\\zq-home-9\\x.txt", "d:/profiles/zq-home-9/x.txt")
    else:
        os.environ["HOME"] = "/srv/Profiles/zq-home-9"
        homes = ("/srv/Profiles/zq-home-9/x.txt",)
    try:
        for t in homes:
            out = records.scrub(t)
            check("zq-home-9" not in out.lower() and out.startswith("~"), f"home folder masked: {out}")
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    check("12345678-1234" not in records.scrub("uuid 12345678-1234-1234-1234-123456789abc"), "foreign uuid hidden")
    for g in gatt:
        check(g in records.scrub(f"service {g}"), f"GATT uuid kept {g[:8]}")
    check(records.scrub("f" * 64) == "ffffffffffff...", "64 hex cut")
    check(records.scrub("x" * 1000) == "x" * records.LINE_MAX, "line cut")
    check(len(records.scrub("ab\n" * 10000)) <= records.DETAILS_MAX, "total cut")
    check("EE:01" in records.scrub("ring ..:EE:01") and "..:EE:01" in records.scrub(ADDRS[0]),
          "last two bytes may stay")
    try:
        records.scrub(b"bytes")
        check(False, "scrub refuses bytes")
    except TypeError:
        check(True, "")
    # every event type the children print, with planted values in every string field
    events = ["hello", "step", "progress", "candidates", "ring", "identity", "layout", "mtu", "battery", "header",
              "image", "verdict", "frames", "ota_state", "flag", "after_05", "refused", "stopped", "built", "exit"]
    for ev in events:
        line = json.dumps({"type": ev, "t": 1.0, "text": f"{ADDRS[0]} {NAME} {HOME}", "name": NAME,
                           "rows": [{"name": NAME, "address": ADDRS[1], "mark": "cd" * 32}],
                           "file": f"{HOME}\\work\\x.bin", "sha256": "ab" * 32})
        out = records.scrub(line, secrets=(NAME,))
        check(not leaks(out), f"event {ev}: {leaks(out)}")
    # every text id rendered with planted values
    for tid in texts.TEXT:
        try:
            raw = texts.TEXT[tid].format_map(_Planted())
        except (ValueError, IndexError):
            continue
        out = records.scrub(raw, secrets=(NAME, GREET))
        check(not leaks(out), f"text {tid}: {leaks(out)}")
    # ringlink's own scrubber agrees on addresses
    check(ringlink.scrub(ADDRS[0]) == records.scrub(ADDRS[0]), "the same address form as the tools")


class _Planted(dict):
    def __missing__(self, k):
        return f"{ADDRS[0]} {NAME} {HOME}"


def main():
    p = test_paths()
    test_settings(p)
    test_app_info()
    test_run_record(p)
    test_details()
    test_scrub()
    print(f"test_records: {PASS[0]} passed, {len(FAIL)} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
