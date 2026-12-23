"""test_runner.py -- the runner end to end (M5). Plain script: exit 0 = pass.

    .venv/Scripts/python.exe -I -B updater/test_runner.py [--quick]

No Bluetooth anywhere: fakebleak's guard is installed first; children start through toolrun with toolrun.command
replaced (interfaces.md 5.4) by updater/faketool.py: "ring" runs the REAL ringcheck.py / ringupdate.py against
fakebleak + fakering_py (one persistent synthetic ring per world file), "build" stands in for build.py (real builds
need the vendor files), "script" is a scripted child for the exit-code tables. Every image is synthetic.

Covers: both models end to end (details only; Original COLMI; 1.1 with a name; r12h1; r12g2 with a greeting); every
child exit code at every step -> screen and text (tables written here from interfaces2.md 2.6, not from the
runner); a crash between every pair of journal writes, then a restart (05 maybe sent goes to Check, never Install);
stopped after 02 offers Start again only for a restart-proven model; an unexpected check result blocks installs on
that ring; Stop in steps 1, 2, 5 and never in 3; Copy details and run records hold no address, name text or path;
the work folder is deleted at the end and at the next start; the window-side modules never import bleak.
Review 2 (test_review2): 05 maybe sent stays "check first" whatever the file said; no contact while another
program's install holds the lock; close refused before the send starts; an unoffered charger tick never passes D10;
Check again works on every panel that offers it; every panel leads on.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("M5_REPO_ROOT") or os.path.dirname(HERE)   # mutate_runner: a copy
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)
import fakebleak                                            # noqa: E402

fakebleak.install()
import contextlib                                           # noqa: E402
import datetime                                             # noqa: E402
import getpass                                              # noqa: E402
import glob                                                 # noqa: E402
import json                                                 # noqa: E402
import math                                                 # noqa: E402
import queue                                                # noqa: E402
import shutil                                               # noqa: E402
import subprocess                                           # noqa: E402
import tempfile                                             # noqa: E402
import time                                                 # noqa: E402
from dataclasses import replace as _replace                 # noqa: E402
from types import MappingProxyType                          # noqa: E402

import faketool                                             # noqa: E402

faketool.install()
import knownbuilds                                          # noqa: E402
import models                                               # noqa: E402
import ringlink                                             # noqa: E402
import toolrun                                              # noqa: E402
from ringupdater import hostcheck, journal, records, runner, startcheck, texts     # noqa: E402


def _not_proven(build):
    """`build` with proven_receiver False (D8 tests must not depend on the owner switches in knownbuilds)."""
    return _replace(build, proven_receiver=False)


PY = sys.executable
FT = os.path.join(HERE, "faketool.py")
QUICK = "--quick" in sys.argv
TMPBASE = tempfile.mkdtemp(prefix="m5-test-runner-")
PASS, FAIL = [0], []
REF = "ab" * 32
KEY = "EE01"
ADDR = "AA:BB:CC:DD:EE:01"


def check(cond, what):
    if cond:
        PASS[0] += 1
    else:
        FAIL.append(what)
        print("FAIL:", what, flush=True)


# ------------------------------------------------------------------------------------------ host and clock fakes
HOST = {"awake": True, "restart": "none", "power": hostcheck.Power(True, None, True)}


@contextlib.contextmanager
def fake_awake(system_name=None):
    if not HOST["awake"]:
        raise hostcheck.HostError("H1", "This computer could not be kept awake.")
    HOST["held"] = HOST.get("held", 0) + 1
    try:
        yield
    finally:
        HOST["held"] -= 1


hostcheck.keep_awake = fake_awake
knownbuilds.self_check = lambda build_py=None: None        # A4 compares the REAL table with build.py; the synthetic
                                                            # table replaces it here (test_start_paths covers A4)
hostcheck.restart_state = lambda system_name=None: HOST["restart"]
hostcheck.power_ok = lambda minimum, system_name=None: HOST["power"]
# A2: the runner here plays Windows on any CI system; the real floor would read this host (test_hostcheck covers it)
hostcheck.os_floor = lambda system_name=None: hostcheck.Floor(True, "test host", "test")


class FastClock(runner.Clock):
    """Waits 1/100 of their length; the check's 180 s look runs 300 times faster; utcnow may be shifted."""
    shift = datetime.timedelta(0)

    def monotonic(self):
        return time.monotonic() * 300

    def utcnow(self):
        return datetime.datetime.now(datetime.timezone.utc) + self.shift

    def scale(self, seconds):
        return seconds * 0.01


runner.CLOCK = FastClock()


# ------------------------------------------------------------------------------------------ harness
def tgt_file(model, key, texts_=None):
    return faketool.target_file(model, key, texts_)


def sha(b):
    return faketool.sha(b)


class H:
    """One test: a temp R, a world (ring mode) or a script (script mode), a Runner, and its events."""

    def __init__(self, model="r12", build="stock", *, system="windows", script=None, rings=None, world_extra=None,
                 report=None, damaged=(), start=True, root=None, settings=None):
        self.model = model
        self.tmp = root or tempfile.mkdtemp(dir=TMPBASE)
        self.world = os.path.join(self.tmp, "world.json")
        self.script_path = os.path.join(self.tmp, "script.json")
        self.script = script
        if script is not None:
            with open(self.script_path, "w", encoding="utf-8") as f:
                json.dump(script, f)
        if not os.path.exists(self.world) or rings is not None:
            rings = rings if rings is not None else [faketool.ring_spec(self.tmp, model, build)]
            faketool.write_world(self.world, rings, system=system, **(world_extra or {}))
        self.paths = records.paths(records.this_system(), env={"LOCALAPPDATA": self.tmp, "HOME": self.tmp})
        if settings is not None:
            records.save_settings(self.paths, settings)
        toolrun.command = self.command
        self.seen = []
        rep = report or startcheck.StartReport(None, tuple(damaged), tuple(journal.scan(self.paths)), 0, 0,
                                               records.AppInfo("1.0.0", "c" * 40, "release",
                                                               "https://github.com/owner/repo/issues/new", None,
                                                               True))
        self.r = runner.Runner(self.paths, system_name=system, report=rep if report is not False else None)
        if start:
            self.r.start()
            self.first = self.wait(runner.FindView, runner.BlockedView, runner.WaitView)

    def command(self, name, args):
        args = list(args)
        if name == "build.py":
            if self.script is not None and "build" in self.script:
                return [PY, "-I", "-B", FT, "script", self.script_path, "build"] + args
            return [PY, "-I", "-B", FT, "build", self.world] + args
        if name not in ("ringcheck.py", "ringupdate.py"):
            raise toolrun.ToolError(name)
        if self.script is not None:
            return [PY, "-I", "-B", FT, "script", self.script_path, name[:-3]] + args
        return [PY, "-I", "-B", FT, "ring", self.world, name[:-3]] + args

    def wait(self, *classes, timeout=180, busy_ok=False):
        end = time.time() + timeout
        while time.time() < end:
            try:
                ev = self.r.events.get(timeout=0.5)
            except queue.Empty:
                continue
            self.seen.append(ev)
            if ev.type == "screen" and isinstance(ev.view, classes):
                if isinstance(ev.view, runner.FindView) and ev.view.busy and not busy_ok:
                    continue
                return ev.view
        raise AssertionError(f"timeout waiting for {[c.__name__ for c in classes]}")

    def details(self):
        self.r.find()
        return self.wait(runner.DetailsView, runner.FindView, runner.ListView)

    def sequence(self, choice=None, given=None, ticks=None, timeout=300):
        """Find, pick `choice`, type `given` = {kind: text}, Install, confirm; the result view."""
        v = self.details()
        assert isinstance(v, runner.DetailsView), v
        if choice and choice != v.selected and choice in [c.build for c in v.choices if c.enabled]:
            self.r.choose_target(choice)
            v = self.wait(runner.DetailsView)
        for kind, text in (given or {}).items():
            self.r.set_text(kind, text)
            v = self.wait(runner.DetailsView)
        self.detailsview = v
        if not v.install_enabled:
            return v
        self.r.install()
        c = self.wait(runner.ConfirmView)
        self.confirm = c
        if c.blocking is not None:
            return c
        self.r.confirm_install(frozenset(c.ticks) if ticks is None else ticks)
        return self.wait(runner.ResultView, runner.ConfirmView if ticks is not None else runner.ResultView,
                         timeout=timeout)

    def ring(self):
        return faketool.read_world(self.world)["rings"][0]

    def ring_sha(self):
        with open(self.ring()["inflash"], "rb") as f:
            return sha(f.read())

    def journal(self):
        return journal.status(self.paths, KEY)

    def work_empty(self):
        return not os.listdir(self.paths.work_dir)

    def close(self):
        self.r.shutdown()


def outcome(v):
    return getattr(v, "outcome", type(v).__name__)


def texts_of(v):
    """{kind: text} of a DetailsView's fields."""
    return {f.kind: f.text for f in v.fields}


def note_ids(v):
    return {f.kind: f.note.id if f.note else None for f in v.fields}


# ------------------------------------------------------------------------------------------ scripts
def ident_events(model, build, *, hw=None, fw=None, supported=True, shown_only=False, battery=(84, True),
                 header=True, guess=None, name=None):
    m = models.MODELS[model]
    fw = fw or faketool.KNOWN[model][build].dis_firmware
    claims = models.claimed_model(name) if name else model               # a custom name does not tell the model
    name = name or f"{model.upper()}_{KEY}"
    ev = [{"type": "candidates", "rows": [{"name": name, "model": claims, "key": KEY,
                                            "rssi": -50, "ring_like": True, "candidate": True, "problem": None,
                                            "mark": "cd" * 32}]},
          {"type": "ring", "model": claims, "key": KEY, "name": name, "rssi": -50, "ref": REF},
          {"type": "identity", "hardware": hw or m.hardware, "firmware": fw, "model": model,
           "supported": supported, "shown_only": shown_only}]
    if supported:
        if battery is not None:
            ev.append({"type": "battery", "percent": battery[0], "charging": battery[1]})
        if header:
            ev.append({"type": "header", "ok": True, "build": build if guess is None else None, "guess": guess,
                       "problems": []})
        ev.append({"type": "mtu", "value": 247, "ok": True})
    return ev


def src(folder, name, data):
    p = os.path.join(folder, name)
    with open(p, "wb") as f:
        f.write(data)
    return p


def happy(folder, model, running, target, given=None, *, battery=(84, True), check_to="target"):
    """A script where every child succeeds: target installed and read back."""
    run_inf = faketool.inflash_of(tgt_file(model, running))
    tfile = tgt_file(model, target, given)
    new_inf = faketool.inflash_of(tfile)
    after = {"target": new_inf, "old": run_inf, "other": faketool.inflash_of(faketool.FILES[model]["u1" if model ==
                                                                                                   "r09" else "r12u1"])}[check_to]
    fw = faketool.KNOWN[model][running].dis_firmware
    return {
        "identify": [{"code": 0, "events": ident_events(model, running, battery=battery)}],
        "preread": [{"code": 0, "files": {"app.bin": src(folder, "app.src", run_inf)},
                     "events": [{"type": "identity", "hardware": models.MODELS[model].hardware, "firmware": fw,
                                 "model": model, "supported": True, "shown_only": False},
                                {"type": "battery", "percent": battery[0], "charging": battery[1]},
                                {"type": "image", "file": "app.bin", "length": len(run_inf),
                                 "inflash_sha256": sha(run_inf), "digest_ok": True}]}],
        "dryrun": [{"code": 0, "events": [{"type": "frames", "total": math.ceil(len(tfile) / 0x400) + 5,
                                           "chunks": math.ceil(len(tfile) / 0x400), "file_sha256": sha(tfile)}]}],
        "install": [{"code": 0, "journal": ["connecting", "02_pending", "05_pending"],
                     "events": [{"type": "flag", "name": "sent_02", "state": True},
                                {"type": "flag", "name": "sent_05", "state": True}]}],
        "check": [{"code": 19, "files": {"check.bin": src(folder, "check.src", after)},
                   "events": [{"type": "image", "file": "check.bin", "length": len(after),
                               "inflash_sha256": sha(after), "digest_ok": True}]}],
    }


DEFAULT_TARGET = {"r09": "h1", "r12": "r12h1"}


BASE_OF = runner.TEXT_PARENT       # v11-named -> v11, r12g2-text-named -> r12g2, ...


def scripted(model="r12", running="stock", target=None, given=None, mods=None, *, choice=None, prior=None,
             system="windows", check_to="target", battery=(84, True)):
    """Run one scripted sequence with `mods` = {kind: [entry]} replacing the happy entries. Returns (H, view)."""
    target = target or DEFAULT_TARGET[model]
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, model, running, target, given, battery=battery, check_to=check_to)
    sc.update(mods or {})
    if prior is not None:
        paths = records.paths(records.this_system(), env={"LOCALAPPDATA": folder, "HOME": folder})
        journal.write(paths, KEY, prior[0], model=model, sequence="1" * 32, old=prior[1], target=prior[2])
        if prior[0] not in journal.RUNNER_STATES or prior[3:]:
            rec = ringlink.journal_load(journal.path_for(paths, KEY))
            rec["state"] = prior[3] if prior[3:] else prior[0]
            ringlink.journal_save(journal.path_for(paths, KEY), rec)
    h = H(model, running, system=system, script=sc, root=folder)
    v = h.sequence(choice=choice or (target if target in knownbuilds.OFFER_ORDER[model] else BASE_OF.get(target)),
                   given=given)
    return h, v


# ------------------------------------------------------------------------------------------ 1. pure parts
def test_pure():
    # child_args: exactly six vectors; nothing else
    check(runner.child_args("identify") == ("ringcheck.py", ["--phase", "I", "--session-stdin"]), "identify argv")
    check(runner.child_args("preread", "r09") == ("ringcheck.py", ["--phase", "A", "--model", "r09",
                                                                    "--session-stdin"]), "preread argv")
    check(runner.child_args("check", "r12")[1] == ["--phase", "A", "--model", "r12", "--session-stdin"], "check argv")
    check(runner.child_args("install", "r12") == ("ringupdate.py", ["--model", "r12", "--session-stdin"]), "install")
    check(runner.child_args("dryrun", "r09") == ("ringupdate.py", ["--model", "r09", "--session-stdin"]), "dryrun")
    w = os.path.abspath(TMPBASE)
    t, a = runner.child_args("build", "r09", work=w, texts={"name": "-My ring"}, out="out2")
    check(t == "build.py" and a == ["r09", "--stock", os.path.join(w, "stock.bin"), "--name=-My ring", "--out",
                                    os.path.join(w, "out2"), "--events"], "build argv joined text form")
    for given, want in (({"name": "Blue R12"}, ["--name=Blue R12"]), ({"greeting": "HI"}, ["--greeting=HI"]),
                        ({"name": "-Blue R12", "greeting": "HELLO"}, ["--greeting=HELLO", "--name=-Blue R12"]),
                        ({}, []), (None, [])):
        a = runner.child_args("build", "r12", work=w, texts=given)[1]
        check(a == ["r12", "--stock", os.path.join(w, "stock.bin")] + want + ["--out", os.path.join(w, "out"),
                                                                              "--events"], f"build argv {given}: {a}")
    for bad in (dict(kind="flash"), dict(kind="build", model="r09", work="rel"), dict(kind="build", model="r09",
                work=w, out="x"), dict(kind="build", model="r09", work=w, texts={"greeting": "HI"}),
                dict(kind="build", model="r09", work=w, texts={"name": "R12 x"}),
                dict(kind="build", model="r12", work=w, texts={"name": "R09 x"}),
                dict(kind="build", model="r12", work=w, texts={"name": "50%"}),
                dict(kind="build", model="r12", work=w, texts={"greeting": "HI", "name": ""}),
                dict(kind="build", model="r12", work=w, texts={"greeting": "", "name": "A"}),
                dict(kind="build", model="r12", work=w, texts={"greeting": "HI", "name": "A", "other": "x"}),
                dict(kind="build", model="r12", work=w, texts={"name": None}),
                dict(kind="preread", model="r13"), dict(kind="identify", model="r09"),
                dict(kind="identify", texts={}), dict(kind="check", model="r09", texts={"name": "x"})):
        kind = bad.pop("kind")
        model = bad.pop("model", None)
        try:
            runner.child_args(kind, model, **bad)
            check(False, f"child_args refuses {kind} {bad}")
        except ValueError:
            check(True, "")
    # session: ringlink's own rules
    base = dict(handle_salt="1" * 32, mark_salt="2" * 32, work=w, records=w)
    check(runner.session("identify", **base)["kind"] == "identify", "identify session")
    for kind, extra in (("preread", dict(model="r09", key=KEY)), ("install", dict(model="r12", key=KEY)),
                        ("identify", dict(model="r09")), ("check", dict(model="r12", key="ee01")),
                        ("dryrun", dict(model="r12", key=KEY, handle_ref=REF))):
        try:
            runner.session(kind, **base, **extra)
            check(False, f"session refuses {kind} {extra}")
        except ValueError:
            check(True, "")
    try:
        runner.session("identify", address="AA:BB", **base)
        check(False, "session takes no address field")
    except ValueError:
        check(True, "")
    # parse_event
    check(runner.parse_event('{"type": "exit", "t": 1, "code": 0}')["code"] == 0, "parse exit")
    for line in ("hello", '{"type": "nope", "t": 1}', '{"type": "exit"}', '{"type": "exit", "t": true}', "[1]",
                 "{" + " " * 70000 + "}"):
        check(runner.parse_event(line) is None, f"parse refuses {line[:20]!r}")
    # target_key and texts
    for model, base, given, want in (
            ("r09", "v11", {}, "v11"), ("r09", "v11", {"name": ""}, "v11"),
            ("r09", "v11", {"name": "Bob"}, "v11-named"),
            ("r09", "h1", {"name": "Bob"}, "h1"), ("r09", "stock", {"name": "Bob"}, "stock"),
            ("r12", "r12h1", {}, "r12h1"), ("r12", "r12h1", {"name": "Bob"}, "r12h1-named"),
            ("r12", "r12h1", {"greeting": "HI"}, "r12h1"), ("r12", "r12g2", {}, "r12g2"),
            ("r12", "r12g2", {"greeting": "HELLO", "name": ""}, "r12g2"),
            ("r12", "r12g2", {"greeting": "HI"}, "r12g2-text"),
            ("r12", "r12g2", {"greeting": "HELLO", "name": "Bob"}, "r12g2-named"),
            ("r12", "r12g2", {"greeting": "HELL0", "name": "Bob"}, "r12g2-named"),
            ("r12", "r12g2", {"greeting": "HI", "name": "Bob"}, "r12g2-text-named"),
            ("r12", "stock", {"greeting": "HI", "name": "Bob"}, "stock")):
        got = runner.target_key(model, base, given)
        check(got == want, f"target {model} {base} {given}: {got}")
        made = runner.build_texts(model, got, dict(runner.TEXT_DEFAULT, **given))
        kinds = {"v11-named": {"name"}, "r12h1-named": {"name"}, "r12g2": {"greeting"}, "r12g2-text": {"greeting"},
                 "r12g2-named": {"greeting", "name"}, "r12g2-text-named": {"greeting", "name"}}.get(got, set())
        check(set(made) == kinds and all(made[k] == (given[k] if k in given and given[k] != "HELL0" else "HELLO")
                                         for k in made), f"build texts of {got}: {made}")
    # the tables: every target the program can build has a step, a parent like knownbuilds', and only offered builds
    check(dict(knownbuilds.OFFER_ORDER) == {"r09": ("v11", "h1", "stock"), "r12": ("r12h1", "r12g2", "stock")}
          and runner.BASE_TEXTS == {"v11": ("name",), "r12h1": ("name",), "r12g2": ("greeting", "name")},
          "the base choices, and the text fields of each, top to bottom (none: no row)")
    for model, bases in knownbuilds.OFFER_ORDER.items():
        for base in bases:
            for name in ("", "Bob"):
                for greeting in ("HELLO", "HI"):
                    k = runner.target_key(model, base, {"name": name, "greeting": greeting})
                    b = knownbuilds.KNOWN[model][k]
                    check(b.offered and (k == "stock" or k in runner.BUILD_STEP), f"{k}: offered, with a build step")
                    check(runner.TEXT_PARENT.get(k) == (b.parent if b.texts else None), f"{k}: E4 parent")
                    check(set(b.texts) <= set(runner.BASE_TEXTS.get(base, ())), f"{k}: its texts have fields")
    try:
        runner.target_key("r09", "r12h1", {})
        check(False, "target_key refuses another model's build")
    except ValueError:
        check(True, "")
    for model, most, other in (("r09", 15, "R12"), ("r12", 19, "R09")):
        for name, want in (("", None), ("My Ring", None), (" A ", None), ("x" * most, None),
                           ("x" * (most + 1), "text.name_length"), ("caf\u00e9", "text.name_chars"),
                           ("a\tb", "text.name_chars"), ("   ", "text.name_blank"),
                           ("my colmi ring", "text.name_model"),
                           ("Colmi R1", "text.name_model"), ("Ring 2", "text.name_model"),
                           ("Blue " + other, "text.name_model"), ("Blue " + model.upper(), None),
                           (model.upper() + "_12ab", "text.name_model"), (other + "_12AB", "text.name_model"),
                           ("50%", "text.name_percent" if model == "r12" else None)):
            p = runner.text_problem("name", name, model)
            check((p.id if p else None) == want, f"{model} name {name!r}: {p}")
            check(p is None or "{" not in texts.render(p), f"{model} name {name!r}: the message renders")
            if want == "text.name_length":
                check(dict(p.fields) == {"most": most}, f"{model}: the message says 1 to {most}")
        words, factory = runner.NAME_REFUSED[model]
        for w3 in words.split(", ") + ["COLMI R1", "COLMI Ring", "RING 2", factory]:
            check(models.name_problem(model, w3) == "model", f"{model}: the message's word {w3} is refused")
    for args in (("greeting", "HI", "r09"), ("other", "HI", "r12"), ("name", None, "r12"), ("name", "A", None)):
        try:
            runner.text_problem(*args)
            check(False, f"text_problem refuses {args}")
        except ValueError:
            check(True, "")
    check(runner.text_problem("greeting", "", "r12").id == "text.greeting_length", "greeting empty")
    check(runner.text_problem("greeting", "x" * 17, "r12").id == "text.greeting_length", "greeting too long")
    check(runner.text_problem("greeting", "HI 2026", "r12") is None, "greeting ok")
    check(runner.text_problem("greeting", "    ", "r12").id == "text.greeting_blank", "greeting of spaces only")
    check(runner.text_problem("greeting", " -- ", "r12") is None, "greeting with a visible sign ok")
    p = runner.text_problem("greeting", "HELLO!w", "r12")
    check(p.id == "text.greeting_chars" and dict(p.fields)["chars"] == "!w", "greeting bad characters named")
    import build_r12greet
    check(build_r12greet.SEG7 == dict(models.SEG7), "models.SEG7 equals the builder's own copy")
    for t, cells in (("HELLO", "767938383f"), ("Hi 2026", "7610005b3f5b7d"), ("a-b_c", "77407c0858"),
                     ("0123456789", "3f065b4f666d7d077f6f"), ("NopQrStUuYJl", "545c7367506d783e1c6e1e38")):
        want = bytes(4) + bytes.fromhex(cells).ljust(16, b"\0") + bytes(5)
        check(runner.slot_text("r12", "greeting", t) == want, f"greeting bytes {t}")
        check(build_r12greet.encode_greeting(t) == want, f"greeting bytes {t}: the builder's encoder")
    check(runner.slot_text("r09", "name", "Bob") == b"Bob".ljust(16, b"\0") and
          runner.slot_text("r12", "name", "Blue R12") == b"Blue R12".ljust(20, b"\0"), "name bytes")
    for model, kind, text in (("r09", "name", "x" * 16), ("r12", "name", "x" * 20), ("r09", "greeting", "HI")):
        try:
            runner.slot_text(model, kind, text)
            check(False, f"slot_text refuses {model} {kind} {text}")
        except ValueError:
            check(True, "")
    # V6 / V7
    tg, od = {"inflash_sha256": "a" * 64}, {"inflash_sha256": "b" * 64}
    check(runner.verdict("a" * 64, tg, od) == "new" and runner.verdict("b" * 64, tg, od) == "old" and
          runner.verdict("c" * 64, tg, od) == "unexpected" and runner.verdict(None, tg, od) == "unexpected", "V6")
    check(runner.verdict("", {"inflash_sha256": ""}, od) == "unexpected" and
          runner.verdict("a" * 63, {"inflash_sha256": "a" * 63}, od) == "unexpected", "V6: only a full sha256 counts")
    check(runner.verdict_outcome("new") == "result.done" and runner.verdict_outcome("old", 22) == "result.refused_05"
          and runner.verdict_outcome("old") == "result.old" and runner.verdict_outcome("x") == "result.unexpected",
          "V7: only new says Done")
    # decision 3: Start again only where restart is proven; Report only with an issues link
    for oid in texts.OUTCOMES:
        for model in ("r09", "r12", None):
            for url in (None, "https://github.com/o/r/issues/new"):
                b = runner.result_buttons(oid, model, url)
                check(("start_again" in b) == ("start_again" in texts.OUTCOMES[oid].buttons and model == "r12"),
                      f"Start again {oid} {model}")
                check(("report" in b) == ("report" in texts.OUTCOMES[oid].buttons and url is not None),
                      f"Report {oid} {url}")
    # decision 6
    check(runner.needs_charger_tick(None) and runner.needs_charger_tick((100, False)) and
          not runner.needs_charger_tick((99, False)) and not runner.needs_charger_tick((100, True)), "decision 6")
    check(runner.battery_ok((20, True), False) and not runner.battery_ok((19, True), False) and
          not runner.battery_ok((84, False), True) and runner.battery_ok(None, True) and
          not runner.battery_ok(None, False), "D10")
    # host checks
    now = datetime.datetime.now(datetime.timezone.utc)
    for st, block in (("none", None), ("pending", None), ("required", "fix.restart_windows"),
                      ("unknown", "fix.restart_unknown"), ("weird", "fix.restart_unknown")):
        HOST["restart"] = st
        c, b, w2 = runner.host_checks("windows", None, now)
        check((b.id if b else None) == block, f"H2 {st}")
        check(("warn.restart_pending" in [x.id for x in w2]) == (st == "pending"), f"H2 warning {st}")
        h2 = {x.message.id: x.ok for x in c if x.message.id.startswith(("check.restart", "check.no_restart"))}
        want = {"none": {"check.no_restart": True}, "pending": {}, "required": {"check.restart_waiting": False}}
        check(h2 == want.get(st, {"check.restart_unknown": False}), f"H2 check line {st}: {h2}")
    HOST["restart"] = "none"
    for pw, block in ((hostcheck.Power(True, 10, True), None), (hostcheck.Power(False, 31, True), None),
                      (hostcheck.Power(False, 29, False), "fix.plug_in"), (hostcheck.Power(None, None, False),
                                                                           "fix.plug_in")):
        HOST["power"] = pw
        check((runner.host_checks("windows", None, now)[1] or runner.Message("")).id == (block or ""), f"H3 {pw}")
    HOST["power"] = hostcheck.Power(True, None, True)
    check(runner.host_checks("windows", None, now, awake=False)[1].id == "fix.awake", "H1 blocks")
    fresh = now - datetime.timedelta(seconds=models.PLAN_FRESH_SECONDS - 5)
    stale = now - datetime.timedelta(seconds=models.PLAN_FRESH_SECONDS + 5)
    check(runner.host_checks("windows", fresh, now)[1] is None, "H4 fresh")
    check(runner.host_checks("windows", stale, now)[1].id == "result.stale", "H4 stale")
    check(runner.host_checks("windows", now + datetime.timedelta(seconds=60), now)[1].id == "result.stale",
          "H4 future")
    # E7
    check(runner.dryrun_frames(0x2850) == 11 + 5 and runner.dryrun_frames(0x2800) == 10 + 5, "E7 count")


def test_gates():
    """preread_gates and build_gates against the synthetic table (each gate's own failure)."""
    for model, run_key, target in (("r09", "stock", "h1"), ("r12", "stock", "r12h1")):
        inf = faketool.inflash_of(tgt_file(model, run_key))
        ev = {"inflash_sha256": sha(inf)}
        fw = faketool.KNOWN[model][run_key].dis_firmware
        kw = dict(image_event=ev, firmware=fw, battery=(84, True), tick_on_charger=False, target=target, texts={})
        got = runner.preread_gates(model, inf, **kw)
        check(isinstance(got, tuple) and got[2][-1] == "stock", f"{model} gates pass")
        check(runner.preread_gates(model, inf, **dict(kw, image_event={"inflash_sha256": "0" * 64})).outcome ==
              "result.internal_unchanged", "app.bin must equal the image event")
        bad = bytearray(inf)
        bad[0x500] ^= 1
        check(runner.preread_gates(model, bytes(bad), **dict(kw, image_event={"inflash_sha256": sha(bad)})).outcome
              == "result.not_recognised", "D6")
        other = [f for f in models.MODELS[model].firmware if f != fw] or ["X"]
        check(runner.preread_gates(model, inf, **dict(kw, firmware=other[0])).outcome == "result.dis_mismatch", "D7")
        check(runner.preread_gates(model, inf, **dict(kw, battery=(84, False))).outcome == "result.battery", "D10")
        check(runner.preread_gates(model, inf, **dict(kw, battery=(19, True))).outcome == "result.battery", "D10 %")
        check(isinstance(runner.preread_gates(model, inf, **dict(kw, battery=None, tick_on_charger=True)), tuple),
              "decision 6 tick")
        check(runner.preread_gates(model, inf, **dict(kw, target="stock")).outcome == "result.already_runs", "E6")
        undo = faketool.install()
        real = faketool.stockrebuild.stock_from_ring
        faketool.stockrebuild.stock_from_ring = lambda m, i: (_ for _ in ()).throw(
            faketool.stockrebuild.StockError("rebuild", "x"))
        check(runner.preread_gates(model, inf, **kw).outcome == "result.stock_unproven", "D9")
        faketool.stockrebuild.stock_from_ring = lambda m, i: (b"x" * 100, ("stock",))
        check(runner.preread_gates(model, inf, **kw).outcome == "result.stock_unproven", "D9 sha")
        faketool.stockrebuild.stock_from_ring = real
        undo()
        faketool.install()
    # D8: a build that is not a proven receiver (v11 marked so here: the owner switch V11_PROVEN_RECEIVER decides
    # the real flag, the gate must hold whatever it says)
    inf = faketool.inflash_of(tgt_file("r09", "v11"))
    saved_known = knownbuilds.KNOWN
    r09 = dict(saved_known["r09"])
    r09["v11"] = _not_proven(r09["v11"])
    knownbuilds.KNOWN = MappingProxyType(dict(saved_known, r09=MappingProxyType(r09)))
    try:
        got = runner.preread_gates("r09", inf, image_event={"inflash_sha256": sha(inf)},
                                   firmware=models.R09.firmware[2], battery=(84, True), tick_on_charger=False,
                                   target="h1", texts={})
    finally:
        knownbuilds.KNOWN = saved_known
    check(got.outcome == "result.not_proven", "D8")
    # build gates
    run_inf = faketool.inflash_of(tgt_file("r09", "stock"))
    f = tgt_file("r09", "h1")
    built = {"sha256": sha(f), "published": "match"}
    check(isinstance(runner.build_gates("r09", "h1", built, f, None, run_inf, None), dict), "E3 passes")
    check(runner.build_gates("r09", "h1", dict(built, published="differs"), f, None, run_inf, None).outcome ==
          "result.build_failed", "E3 published")
    check(runner.build_gates("r09", "h1", dict(built, sha256="0" * 64), f, None, run_inf, None).outcome ==
          "result.build_failed", "E8 re-hash")
    check(runner.build_gates("r09", "h1", built, f, None, faketool.inflash_of(f), None).outcome ==
          "result.already_runs", "E6 running")
    bob, alice = {"name": "Bob"}, {"name": "Alice"}
    nf = tgt_file("r09", "v11-named", bob)
    nb = {"sha256": sha(nf), "published": "none"}
    check(isinstance(runner.build_gates("r09", "v11-named", nb, nf, nf, run_inf, bob), dict), "E4 passes")
    check(runner.build_gates("r09", "v11-named", nb, nf, None, run_inf, bob).outcome == "result.build_failed",
          "E4 second build missing")
    nf2 = bytearray(nf)
    nf2[0x300] ^= 1
    check(runner.build_gates("r09", "v11-named", nb, nf, bytes(nf2), run_inf, bob).outcome ==
          "result.build_failed", "E4 twice differ")
    check(runner.build_gates("r09", "v11-named", nb, nf, nf, run_inf, alice).outcome == "result.build_failed",
          "E4 exactly the requested text")
    # two texts: each one must be exactly the one asked for, and the build exactly the family of both
    r12_inf = faketool.inflash_of(tgt_file("r12", "stock"))
    both = {"greeting": "HI 2026", "name": "Blue R12"}
    for target, given in (("r12h1-named", {"name": "Blue R12"}), ("r12g2-named", {"greeting": "HELLO",
                                                                                   "name": "Blue R12"}),
                          ("r12g2-text-named", both)):
        f2 = tgt_file("r12", target, given)
        b2 = {"sha256": sha(f2), "published": "none"}
        got = runner.build_gates("r12", target, b2, f2, f2, r12_inf, given)
        check(isinstance(got, dict) and got["build"] == target, f"E4 {target} passes: {got}")
        for k in knownbuilds.KNOWN["r12"][target].texts:
            for other in ({k: "HO"}, {k: ""}):
                got = runner.build_gates("r12", target, b2, f2, f2, r12_inf, dict(given, **other))
                check(getattr(got, "outcome", None) == "result.build_failed", f"E4 {target}: another {k}: {got}")
        got = runner.build_gates("r12", target, b2, f2, f2, r12_inf, None)
        check(getattr(got, "outcome", None) == "result.build_failed", f"E4 {target}: no texts: {got}")
    for target, made in (("r12g2-named", "r12g2-text-named"), ("r12g2-text", "r12g2-text-named"),
                         ("r12g2-text-named", "r12g2-text"), ("r12g2-text-named", "r12g2-named")):
        f2 = tgt_file("r12", made, both)
        got = runner.build_gates("r12", target, {"sha256": sha(f2), "published": "none"}, f2, f2, r12_inf, both)
        check(getattr(got, "outcome", None) == "result.build_failed", f"E4: {made} is not {target}: {got}")
    # E6 before anything is built: the ring runs exactly these texts, or only one of them
    f2 = faketool.inflash_of(tgt_file("r12", "r12g2-text-named", both))
    for given, want in ((both, "result.already_runs"), (dict(both, name="Blue Two"), None),
                        (dict(both, greeting="HO"), None), (dict(both, name=""), "result.name_refused")):
        got = runner.preread_gates("r12", f2, image_event={"inflash_sha256": sha(f2)}, firmware=models.R12.firmware[0],
                                   battery=(84, True), tick_on_charger=False, target="r12g2-text-named", texts=given)
        check(getattr(got, "outcome", None) == want, f"E6 with two texts {given}: {getattr(got, 'outcome', got)}")
    real = faketool.stockrebuild.revert_to_stock
    faketool.stockrebuild.revert_to_stock = lambda m, i: (faketool.inflash_of(faketool.FILES["r09"]["stock"]),
                                                          ("v11-named", "v10", "stock"))
    check(runner.build_gates("r09", "v11-named", nb, nf, nf, run_inf, bob).outcome == "result.build_failed",
          "E4 revert chain[1]")
    faketool.stockrebuild.revert_to_stock = lambda m, i: (b"x", ("v11-named", "v11", "stock"))
    check(runner.build_gates("r09", "v11-named", nb, nf, nf, run_inf, bob).outcome == "result.build_failed",
          "E4 revert ends at stock")
    faketool.stockrebuild.revert_to_stock = real
    check(runner.build_gates("r09", "v10", {"sha256": sha(tgt_file("r09", "v10")), "published": "match"},
                             tgt_file("r09", "v10"), None, run_inf, None).outcome == "result.build_failed",
          "E6 a build not offered")
    st = runner.stock_target("r09", faketool.FILES["r09"]["stock"], faketool.inflash_of(tgt_file("r09", "h1")))
    check(isinstance(st, dict) and st["build"] == "stock", "stock target")
    check(runner.stock_target("r09", faketool.FILES["r09"]["stock"], run_inf).outcome == "result.already_runs",
          "stock target already runs")


def CR(kind, code, ref=None, flags=None, stop=False, events=()):
    r = runner.ChildResult(kind, code, events=list(events), flags=dict(flags or {}), stop_pressed=stop)
    if ref:
        r.refused = {"type": "refused", "code": ref[0], "kind": ref[1], "text": "x"}
        r.events.append(r.refused)
    return r


def test_decide_tables():
    """Every exit code of every child -> decision, as pure functions (interfaces2.md 2.6). The e2e tables below run
    the same rows through real child processes."""
    # identify
    for code, ref, want in ((0, None, ("details", None)), (14, ("C3", "x"), ("details", "*")),
                            (10, ("S4", "many"), ("list", None)), (10, ("S4", "none"), ("find", "find.none")),
                            (10, ("S6", "twins"), ("find", "find.twins")),
                            (10, ("S5", "mismatch"), ("find", "find.mismatch")), (10, None, ("find", "find.mismatch")),
                            (12, ("S1", "off"), ("find", "find.bt_off")),
                            (12, ("S1", "denied"), ("find", "find.bt_denied_linux")),
                            (12, ("S1", "missing"), ("find", "find.bt_missing")),
                            (12, ("S2", "scan_failed"), ("find", "find.scan_failed")),
                            (13, None, ("find", "find.connect")), (11, None, ("find", "find.read")),
                            (15, None, ("find", "find.read")), (16, None, ("find", "find.read")),
                            (20, None, ("find", "find.read")), (2, None, ("find", "find.internal")),
                            (17, None, ("find", "find.internal")), (None, None, ("find", "find.internal"))):
        d = runner.decide_identify(CR("identify", code, ref), "linux")
        got = (d.screen, d.message.id if d.message else None)
        ok = got[0] == want[0] and (want[1] == "*" and got[1] or got[1] == want[1])
        check(ok, f"decide_identify {code} {ref}: {got}")
    # preread
    for code, ref, stop, want in ((0, None, False, None), (14, None, False, "result.not_same_ring"),
                                  (24, None, False, "result.not_recognised"),
                                  (10, ("S4", "none"), False, "result.not_found"),
                                  (10, ("S4", "many"), False, "result.many"),
                                  (10, ("S6", "twins"), False, "result.twins"),
                                  (10, ("I2", "other_ring"), False, "result.not_same_ring"),
                                  (10, ("S5", "mismatch"), False, "result.mismatch"),
                                  (12, ("S1", "off"), False, "result.bt_off"),
                                  (12, ("S1", "denied"), False, "result.bt_denied"),
                                  (12, ("S1", "missing"), False, "result.bt_missing"),
                                  (12, ("S2", "scan_failed"), False, "result.scan_failed"),
                                  (13, None, False, "result.connect"), (11, None, False, "result.read_stopped"),
                                  (16, None, False, "result.read_stopped"), (15, None, False, "result.record"),
                                  (20, None, True, "result.stopped_by_you"), (20, None, False, "result.read_stopped"),
                                  (2, None, False, "result.internal_unchanged"),
                                  (19, None, False, "result.internal_unchanged"),
                                  (None, None, False, "result.internal_unchanged")):
        d = runner.decide_preread(CR("preread", code, ref, stop=stop))
        check(d.outcome == want and (want is None or d.journal == "stopped_before_02"),
              f"decide_preread {code} {ref}: {d.outcome}")
    # build and dry run
    for code, ref, stop, want in ((0, None, False, None), (1, ("E4", "name"), False, "result.name_refused"),
                                  (1, ("E4", "greeting"), False, "result.name_refused"),
                                  (1, ("E4", "other"), False, "result.build_failed"),
                                  (1, ("E1", "stock"), False, "result.build_failed"),
                                  (2, None, False, "result.build_failed"), (None, None, False, "result.build_failed"),
                                  (0, None, True, "result.stopped_by_you")):
        d = runner.decide_build(CR("build", code, ref, stop=stop), "h1")
        check(d.outcome == want, f"decide_build {code} {ref} stop={stop}: {d.outcome}")
    n = runner.dryrun_frames(0x2850)
    for code, ev, stop, want in ((0, {"type": "frames", "total": n}, False, None),
                                 (0, {"type": "frames", "total": n + 1}, False, "result.build_failed"),
                                 (0, {"type": "frames", "total": float(n)}, False, "result.build_failed"),
                                 (0, None, False, "result.build_failed"), (18, None, False, "result.image_refused"),
                                 (2, None, False, "result.internal_unchanged"),
                                 (None, None, False, "result.internal_unchanged"),
                                 (0, {"type": "frames", "total": n}, True, "result.stopped_by_you")):
        d = runner.decide_dryrun(CR("dryrun", code, events=[ev] if ev else [], stop=stop), 0x2850)
        check(d.outcome == want, f"decide_dryrun {code} {ev} stop={stop}: {d.outcome}")
    # install: flags and journal first, then the code
    for model in ("r12", "r09"):
        hold = HOLD[model]
        rows = [(0, None, {}, None, None, "check"), (22, None, {}, None, None, "check"),
                (23, None, {}, None, None, "check"), (11, None, {"sent_05": True}, None, None, "check"),
                (11, None, {}, "05_pending", None, "check"), (11, None, {}, "unreadable", None, "check"),
                (11, None, {}, "busy", None, "check"), (None, None, {}, "05_pending", None, "check"),
                (11, None, {"sent_02": True}, "stopped_after_02", None, hold),
                (20, None, {}, "stopped_after_02", None, hold), (None, None, {}, "02_pending", None, hold),
                (13, None, {"sent_02": True}, "stopped_before_02", None, hold),
                (10, ("A5", "journal"), {}, "05_pending", None, "check"),
                (10, ("A5", "journal"), {}, "stopped_before_02", None, "result.check_first"),
                (10, ("I11", "journal"), {}, "stopped_before_02", None,
                 "result.internal_unchanged" if model == "r12" else "result.holding_r09"),
                (10, ("H4", "stale"), {}, None, None, "result.stale"),
                (10, ("S4", "none"), {}, None, None, "result.not_found"),
                (10, ("S4", "many"), {}, None, None, "result.many"),
                (10, ("S6", "twins"), {}, None, None, "result.twins"),
                (10, ("S5", "mismatch"), {}, None, None, "result.mismatch"),
                (10, ("S4", "not_candidate"), {}, None, None, "result.not_found"),
                (10, ("S5", "no_key"), {}, None, None, "result.mismatch"),
                (10, ("I2", "other_ring"), {}, None, None, "result.not_same_ring"),
                (10, ("E8", "image"), {}, None, None, "result.stopped_before_02"),
                (12, ("S1", "off"), {}, None, None, "result.bt_off"),
                (12, ("S1", "denied"), {}, None, None, "result.bt_denied"),
                (12, ("S1", "missing"), {}, None, None, "result.bt_missing"),
                (12, ("S2", "scan_failed"), {}, None, None, "result.scan_failed"),
                (13, None, {}, None, None, "result.connect"), (14, None, {}, None, None, "result.not_same_ring"),
                (17, None, {}, None, None, "result.mtu"), (18, None, {}, None, None, "result.image_refused"),
                (15, None, {}, None, None, "result.record"),
                (21, None, {}, "stopped_before_02", "stopped_after_02", hold),
                (21, None, {}, "stopped_before_02", "02_pending", hold),
                (21, None, {}, "stopped_before_02", "new", "result.mid_update_foreign"),
                (21, None, {}, "stopped_before_02", None, "result.mid_update_foreign"),
                (11, None, {}, "stopped_before_02", None, "result.stopped_before_02"),
                (16, None, {}, "stopped_before_02", None, "result.stopped_before_02"),
                (20, None, {}, "stopped_before_02", None, "result.stopped_before_02"),
                (2, None, {}, None, None, "result.stopped_before_02"),
                (19, None, {}, None, None, "result.stopped_before_02"),
                (None, None, {}, "stopped_before_02", None, "result.stopped_before_02")]
        for code, ref, flags, after, before, want in rows:
            d = runner.decide_install(CR("install", code, ref, flags), after, before, model)
            got = "check" if d.check else d.outcome
            check(got == want, f"{model} decide_install {code} {ref} {flags} {after} {before}: {got} (want {want})")
            if d.check:
                check(dict(d.fields).get("install_code") == code, "install code carried to the check")
    # check
    S = models.CHECK_SCAN_SECONDS
    for code, ref, el, since, want in ((0, None, 0, 0, "check"), (19, None, 0, 0, "check"), (17, None, 0, 0, "check"),
                                       (24, None, 0, 0, "result.unexpected"), (14, None, 0, 0, "result.unexpected"),
                                       (10, ("S4", "none"), 0, 0, "retry"), (10, ("I2", "other_ring"), 0, 0, "retry"),
                                       (13, None, 0, 0, "retry"), (12, ("S2", "scan_failed"), 0, 0, "retry"),
                                       (10, ("S4", "none"), S - 1, 0, "retry"),
                                       (10, ("S4", "none"), S, 0, "result.not_back"),
                                       (13, None, S + 1, runner.NOT_BACK_HOUR, "result.not_back"),
                                       (13, None, S + 1, runner.NOT_BACK_HOUR + 1, "result.not_back_hour"),
                                       (13, None, S + 1, None, "result.not_back"),
                                       (12, ("S1", "off"), 0, 0, "result.check_bt"),
                                       (12, ("S1", "denied"), 0, 0, "result.check_bt"),
                                       (12, ("S1", "missing"), 0, 0, "result.check_bt"),
                                       (10, ("S4", "many"), 0, 0, "result.check_stopped"),
                                       (10, ("S6", "twins"), 0, 0, "result.check_stopped"),
                                       (10, ("S5", "mismatch"), 0, 0, "result.check_stopped"),
                                       (11, None, 0, 0, "result.check_stopped"),
                                       (15, None, 0, 0, "result.check_stopped"),
                                       (16, None, 0, 0, "result.check_stopped"),
                                       (20, None, 0, 0, "result.check_stopped"),
                                       (2, None, 0, 0, "result.check_stopped"),
                                       (None, None, 0, 0, "result.check_stopped")):
        d = runner.decide_check(CR("check", code, ref), elapsed=el, since_05=since)
        got = "check" if d.check else "retry" if d.retry else d.outcome
        check(got == want, f"decide_check {code} {ref} {el} {since}: {got} (want {want})")
        if want == "result.unexpected":
            check(d.journal == "unexpected", "check 24/14 writes unexpected")
        if want == "result.check_bt":
            check(dict(d.fields)["reason"] == f"reason.bt_{ref[1]}", "check_bt reason")
        if want == "result.check_stopped":
            r = dict(d.fields)["reason"]
            check(r == {"many": "reason.many", "twins": "reason.twins", "mismatch": "reason.mismatch"}.get(
                ref[1] if ref else None, "reason.none"), f"check stopped reason {r}")
    # grey_reason order (first that applies)
    hb = faketool.KNOWN["r12"]["stock"]
    ident = {"supported": True, "hardware": models.R12.hardware, "firmware": models.R12.firmware[0]}
    base = dict(identity=ident, header_build=hb, journal_cls="free", damaged=False, battery=(84, True),
                target="r12h1", running="stock", text_error=None, model="r12")
    check(runner.grey_reason(**base) is None, "grey: none")
    for change, want in ((dict(damaged=True), "grey.damaged"), (dict(identity={"supported": False}), None),
                         (dict(journal_cls="check_first"), "grey.check_first"),
                         (dict(journal_cls="busy"), "grey.check_first"),
                         (dict(journal_cls="blocked"), "grey.unexpected"),
                         (dict(header_build=None), "grey.not_recognised"),
                         (dict(header_build=_not_proven(faketool.KNOWN["r09"]["v11"])), "grey.not_proven"),
                         (dict(battery=(84, False)), "grey.not_charging"),
                         (dict(battery=(10, True)), "grey.low_battery"),
                         (dict(running="r12h1"), "grey.same"),
                         (dict(text_error=runner.Message("text.greeting_length")), "text.greeting_length"),
                         (dict(damaged=True, journal_cls="blocked"), "grey.damaged"),
                         (dict(journal_cls="check_first", battery=(84, False)), "grey.check_first")):
        g = runner.grey_reason(**dict(base, **change))
        check(g is not None and (want is None or g.id == want), f"grey {change}: {g}")
    check(runner.grey_reason(**dict(base, battery=None)) is None and
          runner.grey_reason(**dict(base, battery=(100, False))) is None, "decision 6: full / unknown battery")


# ------------------------------------------------------------------------------------------ 2. end to end, real tools
def test_details_only():
    for model, build, hw, fw, want in (
            ("r09", "stock", None, None, None),
            ("r12", "r12h1", None, None, None),
            ("r09", "stock", None, models.R09.shown_only[0], "grey.factory_r09"),
            ("r12", "stock", None, models.R12.shown_only[0], "grey.fw_shown_only"),
            ("r12", "stock", None, "RT11CR_1.00.07_240101", "grey.fw_unknown"),
            ("r12", "stock", "RT11CR_V1.1", None, "grey.hardware")):
        tmp = tempfile.mkdtemp(dir=TMPBASE)
        h = H(model, rings=[faketool.ring_spec(tmp, model, build, hardware=hw, firmware=fw)], root=tmp)
        v = h.details()
        check(isinstance(v, runner.DetailsView), f"details {model} {hw} {fw}")
        if want is None:
            same = v.selected == build                    # r12h1 on r12h1: it stays picked, for a name (as 1.1 does)
            check(v.install_enabled is not same and (v.install_reason.id if same else v.install_reason) ==
                  ("grey.same" if same else None) and v.choices and v.firmware_label.id == "fw.build",
                  f"details {model} {build}: {v.selected} {v.install_reason}")
            check(v.key == KEY and "AA:BB" not in repr(v), "details show the key only")
            log = faketool.read_world(h.world)["rings"][0].get("ota_log", [])
            check(not any(x.startswith(("write", "ota")) for x in log if "de5b" in x.lower()),
                  "details send nothing to DE5B")
        else:
            check(not v.install_enabled and v.install_reason.id == want and v.choices == (), f"grey {want}")
            texts.render(v.install_reason)
        h.r.back()
        check(isinstance(h.wait(runner.FindView), runner.FindView), "back to Screen 1")
        h.close()


def e2e(model, running, choice, given, want_build, label):
    tmp = tempfile.mkdtemp(dir=TMPBASE)
    after = faketool.KNOWN[model][want_build].dis_firmware
    h = H(model, rings=[faketool.ring_spec(tmp, model, running, firmware_after=after)], root=tmp)
    v = h.sequence(choice=choice, given=given)
    check(outcome(v) == "result.done", f"{label}: done ({outcome(v)})")
    want = sha(faketool.inflash_of(tgt_file(model, want_build, given)))
    check(h.ring_sha() == want, f"{label}: the ring holds the target")
    check(h.journal().state == "new", f"{label}: journal new")
    check(h.work_empty(), f"{label}: work folder deleted at the end")
    check(v.success and dict(v.what.fields)["target"] == faketool.KNOWN[model][want_build].label, f"{label}: text")
    states = [e.view.states for e in h.seen if e.type == "screen" and isinstance(e.view, runner.ProgressView)]
    check([s.count("done") for s in states][-1] == 4 and len(states) >= 5, f"{label}: five steps shown")
    check(any(e.type == "progress" and e.progress.unit == "frame" for e in h.seen), f"{label}: send progress")
    check(any(e.type == "controls" and not e.view.can_close for e in h.seen), f"{label}: close refused in step 3")
    texts.render(v.what)
    return h


def test_e2e():
    h = e2e("r09", "h1", "stock", None, "stock", "R09 Original COLMI")
    h.close()
    h = e2e("r12", "r12h1", "stock", None, "stock", "R12 Original COLMI")
    h.close()
    h = e2e("r09", "stock", "v11", {"name": "Bob Ring 7"}, "v11-named", "R09 1.1 with a name")
    check("Bob Ring 7" in records.load_settings(h.paths).known_names, "S3: the custom name is remembered")
    privacy(h, ("Bob Ring 7",))
    h.close()
    h = e2e("r12", "stock", "r12h1", None, "r12h1", "R12 r12h1")
    h.close()
    h = e2e("r12", "r12h1", "r12g2", {"greeting": "HI 2026"}, "r12g2-text", "R12 r12g2 with a greeting")
    privacy(h, ("HI 2026",))
    # the same ring again: r12g2-text with that text is what it runs now
    v = h.details()
    check(v.firmware_label.id in ("fw.guess", "fw.build"), "details after the greeting")
    h.close()
    if not QUICK:
        h = e2e("r09", "stock", "h1", None, "h1", "R09 h1")
        h.close()
        h = e2e("r12", "r12h1", "r12g2", {"greeting": "HELLO"}, "r12g2", "R12 r12g2 HELLO")
        h.close()


def _again(h, choice, given, want_build, want_name, label):
    """One more whole sequence on the same ring of `h`; it then runs `want_build` and advertises `want_name`."""
    if h.r.screen == "result":
        h.r.finish()                                      # a new update: the texts of the last one are not kept
        h.wait(runner.FindView)
    v = h.sequence(choice=choice, given=given)
    check(outcome(v) == "result.done", f"{label}: done ({outcome(v)})")
    check(h.ring_sha() == sha(faketool.inflash_of(tgt_file("r12", want_build, given))), f"{label}: the ring holds it")
    check(h.ring()["name"] == want_name, f"{label}: the ring advertises {h.ring()['name']!r}")
    check(h.journal().state == "new", f"{label}: journal new")
    return v


def _named_r12(running, given, **kw):
    tmp = tempfile.mkdtemp(dir=TMPBASE)
    return H("r12", rings=[faketool.ring_spec(tmp, "r12", running, texts=given, **kw)], root=tmp)


def test_e2e_r12_texts():
    """An R12 with its own name (and greeting): found without its model in the name, recognised, updated with new
    texts, found again under the new name, and put back to stock (real tools, fake Bluetooth)."""
    old, new = {"greeting": "GOOD DAY", "name": "Blue Band"}, {"greeting": "HI 2026", "name": "Blue R12 on my hand"}
    h = _named_r12("r12g2-text-named", old)
    v = h.details()
    check(isinstance(v, runner.DetailsView) and v.model == "r12" and v.key == KEY and v.name == "Blue Band",
          f"an R12 with its own name is found and is an R12: {v}")
    check(v.firmware_label == runner.Message("fw.guess", (("current", "r12g2 with a custom name or greeting"),)),
          f"it is recognised: {v.firmware_label}")
    check(v.selected == "r12h1" and texts_of(v) == {"name": ""} and note_ids(v) == {"name": "note.name_removed"},
          f"r12h1 has a name field, with its note: {v.fields}")
    h.r.choose_target("r12g2")
    v = h.wait(runner.DetailsView)
    check(texts_of(v) == {"greeting": "HELLO", "name": ""} and list(texts_of(v)) == ["greeting", "name"] and
          note_ids(v) == {"greeting": "note.greeting_maybe", "name": "note.name_removed"} and v.install_enabled,
          f"r12g2 has both fields, each with its note: {v.fields}")
    h.r.back()
    h.wait(runner.FindView)
    _again(h, "r12g2", new, "r12g2-text-named", "Blue R12 on my hand", "both texts changed")
    check(h.confirm.now == runner.Message("confirm.now", (("current", "r12g2 with a custom name or greeting"),)),
          f"the confirm dialog says no more than is known: {h.confirm.now}")
    check(new["name"] in records.load_settings(h.paths).known_names, "S3: the new R12 name is remembered")
    privacy(h, list(old.values()) + list(new.values()))
    # the same texts again change nothing: stopped by E6 after the read, nothing built or sent
    before, frames = h.ring_sha(), sum(e.type == "progress" and e.progress.step > 1 for e in h.seen)
    v = h.sequence(choice="r12g2", given=new)
    check(outcome(v) == "result.already_runs" and h.ring_sha() == before and
          sum(e.type == "progress" and e.progress.step > 1 for e in h.seen) == frames, f"the same texts: {outcome(v)}")
    # only the greeting: the name is typed again; then only the name: HELLO is the published greeting's
    third = {"greeting": "HELLO", "name": "Blue Band"}
    _again(h, "r12g2", third, "r12g2-named", "Blue Band", "HELLO with a name")
    privacy(h, ("Blue Band",))
    check("HELLO (default)" in h.r.copy_details(), "Copy details: the default greeting is named")
    v = _again(h, "stock", None, "stock", "R12_EE01", "back to stock")
    check(dict(v.what.fields)["target"] == "Original COLMI 1.00.08", "back to stock: the text")
    v = h.details()
    check(v.name == "R12_EE01" and v.firmware_label.id == "fw.build", f"stock again: {v.name} {v.firmware_label}")
    h.close()
    # r12h1 with a name
    h = _named_r12("r12h1-named", {"name": "Blue R12"})
    v = h.details()
    check(v.model == "r12" and v.name == "Blue R12" and v.selected == "r12h1" and v.install_enabled and
          v.firmware_label == runner.Message("fw.guess", (("current", "r12h1 with a custom name"),)) and
          note_ids(v) == {"name": "note.name_removed"}, f"an R12 on r12h1 with a name: {v}")
    _again(h, "r12h1", {"name": "Red R12"}, "r12h1-named", "Red R12", "r12h1 with another name")
    privacy(h, ("Blue R12", "Red R12"))
    _again(h, "r12h1", None, "r12h1", "R12_EE01", "an empty field drops the name")
    v = h.details()
    h.r.choose_target("r12h1")
    v = h.wait(runner.DetailsView)
    check(note_ids(v) == {"name": "note.name_add"} and v.install_reason.id == "grey.same", f"no name now: {v.fields}")
    h.close()
    if not QUICK:                                         # on the Mac the key comes from the scan response alone
        h = _named_r12("r12h1-named", {"name": "Blue R12"}, address="AA:BB:CC:DD:EE:01")
        w = faketool.read_world(h.world)
        w["system"] = "macos"
        faketool.write_world(h.world, w["rings"], system="macos")
        _again(h, "stock", None, "stock", "R12_EE01", "r12h1 with a name, back to stock")
        h.close()


def test_list_names():
    """Several rings: a ring with its own name, or none, is listed without a model and can be marked Not mine."""
    tmp = tempfile.mkdtemp(dir=TMPBASE)
    rings = [faketool.ring_spec(tmp, "r12", "r12h1-named", texts={"name": "Blue R12"}, address="AA:BB:CC:DD:EE:04"),
             faketool.ring_spec(tmp, "r09", "v11-named", texts={"name": "Blue Band"}, address="AA:BB:CC:DD:EE:05"),
             faketool.ring_spec(tmp, "r12", "stock")]
    h = H("r12", rings=rings, root=tmp)
    v = h.details()
    got = {r.key: (r.name, r.model, r.can_hide) for r in v.rows}
    check(got == {"EE04": ("Blue R12", None, True), "EE05": ("Blue Band", None, True),
                  "EE01": ("R12_EE01", "r12", True)}, f"the list: {got}")
    for key in ("EE04", "EE05"):
        h.r.mark_not_mine(next(r.row for r in v.rows if r.key == key))
        v = h.wait(runner.ListView)
    v = h.details()
    check(isinstance(v, runner.DetailsView) and v.key == KEY, f"the others are marked Not mine: {outcome(v)}")
    h.close()


def test_fields():
    """Screen 2 with several fields: what is typed belongs to its kind and stays when the choice changes."""
    folder = tempfile.mkdtemp(dir=TMPBASE)
    h = H("r12", script=happy(folder, "r12", "r12u1", "r12h1"), root=folder)
    v = h.details()

    def do(method, *args):
        getattr(h.r, method)(*args)
        return h.wait(runner.DetailsView)
    check(v.selected == "r12h1" and texts_of(v) == {"name": ""}, f"r12h1: {v.fields}")
    v = do("set_text", "name", "Blue R12")
    v = do("choose_target", "r12g2")
    check(texts_of(v) == {"greeting": "HELLO", "name": "Blue R12"} and v.install_enabled, f"kept for r12g2: {v.fields}")
    v = do("set_text", "greeting", "HI!")
    check([f.error.id if f.error else None for f in v.fields] == ["text.greeting_chars", None] and
          not v.install_enabled and v.install_reason.id == "text.greeting_chars", f"only its own error: {v.fields}")
    v = do("choose_target", "r12h1")
    check(texts_of(v) == {"name": "Blue R12"} and v.install_enabled, "r12h1 does not care about the greeting")
    h.r.set_text("greeting", "HI")
    h.r.set_text("other", "HI")
    h.r.set_text("name", None)
    check(not any(e.type == "screen" for e in drain(h)), "a text the choice has no field for is ignored")
    v = do("set_text", "name", "Blue R09")
    v = do("choose_target", "r12g2")
    check([f.error.id if f.error else None for f in v.fields] == ["text.greeting_chars", "text.name_model"] and
          not v.install_enabled, f"both errors: {v.fields}")
    v = do("set_text", "greeting", "HI")
    check(not v.install_enabled and v.install_reason.id == "text.name_model", "one error is enough")
    v = do("choose_target", "stock")
    check(v.fields == () and all(c.text_kinds == runner.BASE_TEXTS.get(c.build, ()) for c in v.choices), "stock: none")
    h.close()
    # Try again keeps both texts, for the same ring only
    both = {"greeting": "HI 2026", "name": "Blue R12"}
    h, v = scripted("r12", "stock", "r12g2-text-named", both, mods={"preread": [{"code": 16}]})
    check(outcome(v) == "result.read_stopped", f"both texts: the read stops ({outcome(v)})")
    v = h.details()
    check(v.selected == "r12g2" and texts_of(v) == both and v.install_enabled, f"Try again keeps both: {v.fields}")
    h.close()


def privacy(h, secrets_):
    text = h.r.copy_details()
    bad = [ADDR, ADDR.replace(":", ""), ADDR.replace(":", "").lower(), "AA:BB:CC", h.tmp, os.path.expanduser("~"),
           getpass.getuser(), TMPBASE] + list(secrets_)
    check(text and not any(b.lower() in text.lower() for b in bad if b), "Copy details: no address, name, path")
    check(all(len(x) <= records.LINE_MAX for x in text.splitlines()), "Copy details: short lines")
    for p in glob.glob(os.path.join(h.paths.records_dir, "*-run-*.json")):
        with open(p, encoding="utf-8") as f:
            body = f.read()
        check(not any(b.lower() in body.lower() for b in bad if b), f"run record clean {os.path.basename(p)}")
    for p in glob.glob(os.path.join(h.paths.records_dir, "*.json")):
        with open(p, encoding="utf-8") as f:
            body = f.read()
        check(ADDR not in body and ADDR.replace(":", "") not in body, "child records hold no full address")
    for ev in h.seen:
        check(ADDR not in repr(ev) and ADDR.replace(":", "") not in repr(ev), "no full address in a view")


# ------------------------------------------------------------------------------------------ 3. exit codes, every step
def test_identify_codes():
    rows = [
        (0, None, None, "DetailsView", None), (10, "many", None, "ListView", None),
        (10, "none", None, "FindView", "find.none"), (10, "twins", None, "FindView", "find.twins"),
        (10, "mismatch", None, "FindView", "find.mismatch"),
        (10, "not_candidate", None, "FindView", "find.not_candidate"),
        (10, "no_key", None, "FindView", "find.mismatch"), (12, "off", None, "FindView", "find.bt_off"),
        (12, "denied", "windows", "FindView", "find.bt_denied_windows"),
        (12, "denied", "macos", "FindView", "find.bt_denied_macos"),
        (12, "denied", "linux", "FindView", "find.bt_denied_linux"),
        (12, "missing", None, "FindView", "find.bt_missing"), (12, "scan_failed", None, "FindView", "find.scan_failed"),
        (13, None, None, "FindView", "find.connect"), (11, None, None, "FindView", "find.read"),
        (15, None, None, "FindView", "find.read"), (16, None, None, "FindView", "find.read"),
        (20, None, None, "FindView", "find.read"), (2, None, None, "FindView", "find.internal"),
        (1, None, None, "FindView", "find.internal"), (17, None, None, "FindView", "find.internal"),
        ("no_exit", None, None, "FindView", "find.internal"), ("bad_hello", None, None, "FindView", "find.internal"),
        ("exit_differs", None, None, "FindView", "find.internal")]
    for code, kind, system, screen, text in rows:
        folder = tempfile.mkdtemp(dir=TMPBASE)
        ev = ident_events("r12", "stock") if code == 0 else []
        if kind:
            ev = ev + [{"type": "refused", "code": "S4", "kind": kind, "text": "x"}]
        if kind == "many":
            ev = [{"type": "candidates", "rows": [
                {"name": "R12_EE01", "model": "r12", "key": "EE01", "rssi": -40, "mark": "11" * 32},
                {"name": "R12_EE02", "model": "r12", "key": "EE02", "rssi": -60, "mark": None},
                {"name": "R09_EE03", "model": "r09", "key": "EE03", "rssi": -70, "mark": "22" * 32}]}] + ev
        entry = {"code": code if isinstance(code, int) else 0, "events": ev}
        if code == "no_exit":
            entry["no_exit"] = True
        if code == "bad_hello":
            entry["hello"] = {"tool": "ringupdate"}
        if code == "exit_differs":
            entry["exit_event_code"] = 13
        h = H("r12", script={"identify": [entry]}, root=folder, system=system or "windows")
        v = h.details()
        check(type(v).__name__ == screen, f"identify {code} {kind}: {type(v).__name__} (want {screen})")
        if text:
            check(v.message is not None and v.message.id == text, f"identify {code} {kind}: {text}")
            texts.render(v.message)
        if screen == "ListView":
            check(len(v.rows) == 3 and v.rows[1].can_hide is False and v.rows[0].can_hide, "list rows, can_hide")
            h.r.mark_not_mine(1)
            check(any(e.type == "notice" and e.notice.id == "list.cannot_hide" for e in drain(h)),
                  "a row without a token cannot be hidden")
            h.r.mark_not_mine(0)
            v2 = h.wait(runner.ListView)
            check(len(v2.rows) == 2 and records.load_settings(h.paths).not_mine[0].token == "11" * 32,
                  "Not mine stores the token")
            sc = json.load(open(h.script_path, encoding="utf-8"))
            h.r.find()
            h.wait(runner.ListView, runner.FindView, runner.DetailsView)
            sc = json.load(open(h.script_path, encoding="utf-8"))
            check("11" * 32 in sc["sessions"][-1]["not_mine"], "Look again sends the mark")
            check(len(h.r.hidden()) == 1, "hidden() lists it")
        h.close()
    # unsupported (exit 14) rows
    for model, hw, fw, ref_code, want in (
            ("r09", "RT09CR2_V3.1", None, "C3", "grey.hardware"),
            ("r09", None, models.R09.shown_only[0], "C4", "grey.factory_r09"),
            ("r12", None, models.R12.shown_only[0], "C4", "grey.fw_shown_only"),
            ("r12", None, "RT11CR_1.00.07_240101", "C4", "grey.fw_unknown"),
            ("r12", None, None, "C5", "grey.layout")):
        folder = tempfile.mkdtemp(dir=TMPBASE)
        ev = ident_events(model, "stock", hw=hw, fw=fw, supported=False)
        if hw:
            ev[-1]["model"] = None
        ev.append({"type": "refused", "code": ref_code, "kind": "x", "text": "x"})
        h = H(model, script={"identify": [{"code": 14, "events": ev}]}, root=folder)
        v = h.details()
        check(isinstance(v, runner.DetailsView) and not v.install_enabled and v.install_reason.id == want
              and v.choices == (), f"identify 14 {ref_code}: {want}")
        h.close()


def drain(h, seconds=1.0):
    out, end = [], time.time() + seconds
    while time.time() < end:
        try:
            ev = h.r.events.get(timeout=0.1)
        except queue.Empty:
            continue
        h.seen.append(ev)
        out.append(ev)
    return out


def refused(code, kind):
    return {"type": "refused", "code": code, "kind": kind, "text": "x"}


def test_preread_codes():
    rows = [(14, None, "result.not_same_ring"), (24, None, "result.not_recognised"),
            (10, "none", "result.not_found"), (10, "many", "result.many"), (10, "twins", "result.twins"),
            (10, "mismatch", "result.mismatch"), (10, "not_candidate", "result.not_found"),
            (10, "no_key", "result.mismatch"), (10, "other_ring", "result.not_same_ring"),
            (12, "off", "result.bt_off"), (12, "denied", "result.bt_denied"), (12, "missing", "result.bt_missing"),
            (12, "scan_failed", "result.scan_failed"), (13, None, "result.connect"),
            (11, None, "result.read_stopped"), (16, None, "result.read_stopped"), (15, None, "result.record"),
            (20, None, "result.read_stopped"), (2, None, "result.internal_unchanged"),
            (1, None, "result.internal_unchanged"), ("no_exit", None, "result.internal_unchanged")]
    for code, kind, want in rows:
        entry = {"code": code if isinstance(code, int) else 0, "events": [refused("D1", kind)] if kind else []}
        if code == "no_exit":
            entry["no_exit"] = True
        h, v = scripted("r12", mods={"preread": [entry]})
        check(outcome(v) == want, f"preread {code} {kind}: {outcome(v)} (want {want})")
        check(h.journal().state == "stopped_before_02", f"preread {code}: journal stopped_before_02")
        check(not any(s for s in (json.load(open(h.script_path))["sessions"]) if s and s["kind"] == "install"),
              f"preread {code}: no install")
        check(v.ring_ok.id == "ok.unchanged", f"preread {code}: nothing was changed")
        check(h.work_empty(), "work deleted")
        h.close()
    # runner gates after exit 0
    folder = tempfile.mkdtemp(dir=TMPBASE)
    bad = src(folder, "bad.src", b"\x00" * 0x2000)
    for name, entry_mod, want in (
            ("app.bin differs from the image event", {"files": {"app.bin": bad}}, "result.internal_unchanged"),
            ("battery not charging", {"battery": (84, False)}, "result.battery"),
            ("battery low", {"battery": (10, True)}, "result.battery")):
        if "battery" in entry_mod:
            b = entry_mod["battery"]
            h, v = scripted("r12", mods=None, battery=(84, True))
            h.close()
            sc = happy(folder, "r12", "stock", "r12h1")
            sc["preread"][0]["events"][1] = {"type": "battery", "percent": b[0], "charging": b[1]}
            h2 = H("r12", script=sc, root=tempfile.mkdtemp(dir=TMPBASE))
            v = h2.sequence()
            check(outcome(v) == want, f"gate {name}: {outcome(v)}")
            h2.close()
            continue
        sc = happy(folder, "r12", "stock", "r12h1")
        sc["preread"][0].update(entry_mod)
        h = H("r12", script=sc, root=tempfile.mkdtemp(dir=TMPBASE))
        v = h.sequence()
        check(outcome(v) == want, f"gate {name}: {outcome(v)}")
        h.close()


def test_build_codes():
    for name, entry, want in (
            ("E4 name refused", {"code": 1, "events": [refused("E4", "name")]}, "result.name_refused"),
            ("E1", {"code": 1, "events": [refused("E1", "stock")]}, "result.build_failed"),
            ("E3", {"code": 1, "events": [refused("E3", "published")]}, "result.build_failed"),
            ("E2", {"code": 1, "events": [refused("E2", "builder")]}, "result.build_failed"),
            ("args", {"code": 2, "no_hello": True, "no_exit": True}, "result.build_failed"),
            ("ok without built", {"code": 0}, "result.build_failed")):
        h, v = scripted("r09", "stock", "h1", mods={"build": [entry]})
        check(outcome(v) == want, f"build {name}: {outcome(v)}")
        check(h.journal().state == "stopped_before_02", f"build {name}: journal")
        h.close()
    for name, opts, want, model, target, given in (
            ("E3 differs", {"corrupt": "h1"}, "result.build_failed", "r09", "h1", None),
            ("E4 out2 differs", {"flip_out2": True}, "result.build_failed", "r09", "v11-named", {"name": "Bob"}),
            ("E4 greeting out2", {"flip_out2": True}, "result.build_failed", "r12", "r12g2-text",
             {"greeting": "HI 2026"}),
            ("E4 named R12 out2", {"flip_out2": True}, "result.build_failed", "r12", "r12h1-named", {"name": "Bob"}),
            ("E4 another name", {"swap": {"name": "Bab"}}, "result.build_failed", "r12", "r12g2-text-named",
             {"greeting": "HI 2026", "name": "Bob"}),
            ("E4 another greeting", {"swap": {"greeting": "HO 2026"}}, "result.build_failed", "r12",
             "r12g2-text-named", {"greeting": "HI 2026", "name": "Bob"}),
            ("both texts", {}, "result.done", "r12", "r12g2-text-named", {"greeting": "HI 2026", "name": "Bob"}),
            ("a name with HELLO", {}, "result.done", "r12", "r12g2-named", {"name": "Bob", "greeting": "HELLO"})):
        running = "stock" if model == "r09" else "r12h1"
        folder = tempfile.mkdtemp(dir=TMPBASE)
        sc = happy(folder, model, running, target, given)
        faketool.write_world(os.path.join(folder, "world.json"), [], build=opts)
        h = H(model, script=sc, root=folder, rings=None)
        v = h.sequence(choice=BASE_OF.get(target, target), given=given)
        check(outcome(v) == want, f"build {name}: {outcome(v)}")
        h.close()


def test_dryrun_codes():
    for name, entry, want in (
            ("no frames", {"code": 0}, "result.build_failed"),
            ("wrong total", {"code": 0, "events": [{"type": "frames", "total": 3}]}, "result.build_failed"),
            ("18", {"code": 18, "events": [refused("E5", "image")]}, "result.image_refused"),
            ("2", {"code": 2}, "result.internal_unchanged"), ("1", {"code": 1}, "result.internal_unchanged")):
        h, v = scripted("r12", mods={"dryrun": [entry]})
        check(outcome(v) == want, f"dryrun {name}: {outcome(v)}")
        check(h.journal().state == "stopped_before_02", f"dryrun {name}: journal")
        h.close()
    # host checks before step 3 (nothing sent)
    for name, setup, want in (("H2 required", ("restart", "required"), "result.host_restart"),
                              ("H3 battery", ("power", hostcheck.Power(False, 10, False)), "result.host_power")):
        folder = tempfile.mkdtemp(dir=TMPBASE)
        sc = happy(folder, "r12", "stock", "r12h1")
        h = H("r12", script=sc, root=folder)
        v = h.details()
        h.r.install()
        c = h.wait(runner.ConfirmView)
        HOST[setup[0]] = setup[1]                         # changes after the confirm
        h.r.confirm_install(frozenset(c.ticks))
        v = h.wait(runner.ResultView)
        HOST.update(restart="none", power=hostcheck.Power(True, None, True))
        check(outcome(v) == want, f"{name} before step 3: {outcome(v)}")
        sess = json.load(open(h.script_path))["sessions"]
        check(not any(s and s["kind"] == "install" for s in sess), f"{name}: no install child")
        h.close()


HOLD = {"r09": "result.holding_r09", "r12": "result.holding"}


def test_install_codes():
    f2, f5 = {"type": "flag", "name": "sent_02", "state": True}, {"type": "flag", "name": "sent_05", "state": True}
    rows = [  # (name, entry, want, journal after)
        ("0", {"code": 0, "journal": ["connecting", "02_pending", "05_pending"], "events": [f2, f5]}, "result.done",
         "new"),
        ("22", {"code": 22, "journal": ["connecting", "02_pending", "05_pending"], "events": [f2, f5]},
         "result.done", "new"),
        ("23", {"code": 23, "journal": ["connecting", "02_pending", "05_pending"], "events": [f2, f5]},
         "result.done", "new"),
        ("0 without flags", {"code": 0}, "result.done", "new"),
        ("sent_05 + 11", {"code": 11, "events": [f2, f5]}, "result.done", "new"),
        ("05_pending + 16", {"code": 16, "journal": ["connecting", "02_pending", "05_pending"]}, "result.done",
         "new"),
        ("05_pending + unknown", {"code": 1, "journal": ["connecting", "02_pending", "05_pending"],
                                  "no_exit": True}, "result.done", "new"),
        ("sent_02 + 11", {"code": 11, "journal": ["connecting"], "events": [f2]}, "HOLD", "stopped_after_02"),
        ("02_pending + 20", {"code": 20, "journal": ["connecting", "02_pending"]}, "HOLD", "stopped_after_02"),
        ("02_pending + killed", {"code": 9, "journal": ["connecting", "02_pending"], "no_exit": True}, "HOLD",
         "stopped_after_02"),
        ("10 A5", {"code": 10, "events": [refused("A5", "journal")]}, "result.check_first", "stopped_before_02"),
        ("10 H4", {"code": 10, "events": [refused("H4", "stale")]}, "result.stale", "stopped_before_02"),
        ("10 none", {"code": 10, "journal": ["connecting", "stopped_before_02"], "events": [refused("S4", "none")]},
         "result.not_found", "stopped_before_02"),
        ("10 many", {"code": 10, "events": [refused("S4", "many")]}, "result.many", "stopped_before_02"),
        ("10 twins", {"code": 10, "events": [refused("S6", "twins")]}, "result.twins", "stopped_before_02"),
        ("10 mismatch", {"code": 10, "events": [refused("S5", "mismatch")]}, "result.mismatch", "stopped_before_02"),
        ("10 other_ring", {"code": 10, "events": [refused("I2", "other_ring")]}, "result.not_same_ring",
         "stopped_before_02"),
        ("10 other code", {"code": 10, "events": [refused("E8", "image")]}, "result.stopped_before_02",
         "stopped_before_02"),
        ("12 off", {"code": 12, "events": [refused("S1", "off")]}, "result.bt_off", "stopped_before_02"),
        ("12 denied", {"code": 12, "events": [refused("S1", "denied")]}, "result.bt_denied", "stopped_before_02"),
        ("12 missing", {"code": 12, "events": [refused("S1", "missing")]}, "result.bt_missing", "stopped_before_02"),
        ("12 scan", {"code": 12, "events": [refused("S2", "scan_failed")]}, "result.scan_failed",
         "stopped_before_02"),
        ("13", {"code": 13, "journal": ["connecting"]}, "result.connect", "stopped_before_02"),
        ("14", {"code": 14, "journal": ["connecting"]}, "result.not_same_ring", "stopped_before_02"),
        ("17", {"code": 17, "journal": ["connecting"]}, "result.mtu", "stopped_before_02"),
        ("18", {"code": 18}, "result.image_refused", "stopped_before_02"),
        ("15", {"code": 15}, "result.record", "stopped_before_02"),
        ("21 foreign", {"code": 21, "journal": ["connecting", "stopped_before_02"]}, "result.mid_update_foreign",
         "stopped_before_02"),
        ("11", {"code": 11, "journal": ["connecting"]}, "result.stopped_before_02", "stopped_before_02"),
        ("16", {"code": 16, "journal": ["connecting"]}, "result.stopped_before_02", "stopped_before_02"),
        ("20", {"code": 20}, "result.stopped_before_02", "stopped_before_02"),
        ("2", {"code": 2}, "result.stopped_before_02", "stopped_before_02"),
        ("unknown", {"code": 1, "no_exit": True, "journal": ["connecting"]}, "result.stopped_before_02",
         "stopped_before_02")]
    if QUICK:
        rows = rows[:4] + rows[7:11] + rows[27:29]
    for model in ("r12", "r09"):
        for name, entry, want, jstate in rows:
            want = HOLD[model] if want == "HOLD" else want
            h, v = scripted(model, mods={"install": [entry]})
            check(outcome(v) == want, f"{model} install {name}: {outcome(v)} (want {want})")
            check(h.journal().state == jstate, f"{model} install {name}: journal {h.journal().state} (want {jstate})")
            if want in ("result.holding", "result.holding_r09"):
                check(("start_again" in v.buttons) == (model == "r12"),
                      f"{model} {name}: Start again only where restart is proven")
                check(v.ring_ok.id == "ok.holding", "holding: ring OK text")
            h.close()
        # I11 refused before contact: R09 holding text, R12 internal
        h, v = scripted(model, mods={"install": [{"code": 10, "events": [refused("I11", "journal")]}]})
        want = "result.holding_r09" if model == "r09" else "result.internal_unchanged"
        check(outcome(v) == want, f"{model} install 10 I11: {outcome(v)}")
        h.close()
        # 21 with a holding journal from before: R12 Start again; R09 holding text
        tgt = {"build": DEFAULT_TARGET[model], "file_sha256": "a" * 64, "inflash_sha256": "b" * 64,
               "dis_firmware": models.MODELS[model].firmware[0], "length": 100}
        h, v = scripted(model, mods={"install": [{"code": 21}]}, prior=("stopped_after_02", None, tgt))
        check(outcome(v) == HOLD[model], f"{model} install 21 after holding: {outcome(v)}")
        sess = [s for s in json.load(open(h.script_path))["sessions"] if s and s["kind"] == "install"]
        check(sess and sess[0]["restart"] == (model == "r12"), f"{model}: restart flag from the holding journal")
        check(h.detailsview.install_label == ("start_again" if model == "r12" else "install"),
              f"{model}: Install labelled Start again only where proven")
        h.close()


def test_check_codes():
    other = refused
    rows = [("17 old", 17, None, "old", "result.old", "old"),
            ("0 target", 0, None, "target", "result.done", "new"),
            ("19 other", 19, None, "other", "result.unexpected", "unexpected"),
            ("24", 24, None, None, "result.unexpected", "unexpected"),
            ("14 V4", 14, ("V4", "other_ring"), None, "result.unexpected", "unexpected"),
            ("14 C3", 14, ("C3", "hardware"), None, "result.unexpected", "unexpected"),
            ("10 none", 10, ("S4", "none"), None, "result.not_back", "05_pending"),
            ("10 other_ring", 10, ("V2", "other_ring"), None, "result.not_back", "05_pending"),
            ("12 scan_failed", 12, ("S2", "scan_failed"), None, "result.not_back", "05_pending"),
            ("13", 13, None, None, "result.not_back", "05_pending"),
            ("12 off", 12, ("S1", "off"), None, "result.check_bt", "05_pending"),
            ("12 denied", 12, ("S1", "denied"), None, "result.check_bt", "05_pending"),
            ("12 missing", 12, ("S1", "missing"), None, "result.check_bt", "05_pending"),
            ("10 many", 10, ("S4", "many"), None, "result.check_stopped", "05_pending"),
            ("10 twins", 10, ("S6", "twins"), None, "result.check_stopped", "05_pending"),
            ("10 mismatch", 10, ("S5", "mismatch"), None, "result.check_stopped", "05_pending"),
            ("11", 11, None, None, "result.check_stopped", "05_pending"),
            ("15", 15, None, None, "result.check_stopped", "05_pending"),
            ("16", 16, None, None, "result.check_stopped", "05_pending"),
            ("20", 20, None, None, "result.check_stopped", "05_pending"),
            ("2", 2, None, None, "result.check_stopped", "05_pending"),
            ("unknown", 1, None, None, "result.check_stopped", "05_pending")]
    if QUICK:
        rows = rows[:4] + rows[6:7] + rows[16:17]
    for name, code, ref, to, want, jstate in rows:
        folder = tempfile.mkdtemp(dir=TMPBASE)
        sc = happy(folder, "r12", "stock", "r12h1", check_to=to or "target")
        if to is None:
            sc["check"] = [{"code": code, "events": [other(*ref)] if ref else []}]
        else:
            sc["check"][0]["code"] = code
        h = H("r12", script=sc, root=folder)
        v = h.sequence()
        check(outcome(v) == want, f"check {name}: {outcome(v)} (want {want})")
        check(h.journal().state == jstate, f"check {name}: journal {h.journal().state} (want {jstate})")
        n = json.load(open(h.script_path))["used"].get("check", 0)
        check((n > 1) == (want == "result.not_back"), f"check {name}: automatic repeat only when not back ({n})")
        if want == "result.check_stopped":
            check(dict(v.what.fields).get("reason") is not None, "check stopped: reason field")
        texts.render(v.what)
        check(h.work_empty(), f"check {name}: work deleted")
        h.close()
    # 22 then old -> refused_05
    h, v = scripted("r12", mods={"install": [{"code": 22, "journal": ["connecting", "02_pending", "05_pending"]}]},
                    check_to="old")
    check(outcome(v) == "result.refused_05", f"22 then old: {outcome(v)}")
    h.close()
    # not back after an hour on the charger
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r12", "stock", "r12h1")
    hour_ago = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=2)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    sc["install"][0]["at"] = hour_ago
    sc["check"] = [{"code": 13}]
    h = H("r12", script=sc, root=folder)
    v = h.sequence()
    check(outcome(v) == "result.not_back_hour", f"not back after an hour: {outcome(v)}")
    check("look_again" in v.buttons and "broken" not in texts.render(v.what).lower(), "never says broken")
    h.r.look_again()
    v = h.wait(runner.ResultView)
    check(outcome(v) == "result.not_back_hour", "Look again repeats the read-only check")
    h.close()


def test_tamper():
    """Gates against a file changed behind the runner's back: stock.bin (E1, runner side) and check.bin against the
    check child's image event (V5)."""
    real = ringlink.write_private

    def flip(path, data, *a, **k):
        if os.path.basename(path) == ringlink.WORK_FILES["stock"] and isinstance(data, (bytes, bytearray)):
            data = bytearray(data)
            data[0x400] ^= 1
        return real(path, data, *a, **k)
    ringlink.write_private = flip
    try:
        h, v = scripted("r09", "stock", "h1")
    finally:
        ringlink.write_private = real
    check(outcome(v) == "result.stock_unproven", f"E1 runner side: {outcome(v)}")
    sess = [x for x in json.load(open(h.script_path))["sessions"] if x]
    check(not any(x["kind"] in ("dryrun", "install") for x in sess), "E1: nothing after the stock file")
    check(json.load(open(h.script_path))["used"].get("build", 0) == 0 if "build" in h.script else True,
          "E1: no build")
    h.close()
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r12", "stock", "r12h1")
    sc["check"][0]["events"][0]["inflash_sha256"] = "0" * 64
    h = H("r12", script=sc, root=folder)
    v = h.sequence()
    check(outcome(v) == "result.check_stopped" and h.journal().state == "05_pending",
          f"V5: check.bin differs from the event: {outcome(v)} {h.journal().state}")
    h.close()


# ------------------------------------------------------------------------------------------ 4. crash and restart
def restart_screen(model, journal_bytes, *, ring_build="stock", ring_state=None, target=None):
    """A fresh R holding this journal, a fresh Runner: (H, first view, details view)."""
    tmp = tempfile.mkdtemp(dir=TMPBASE)
    paths = records.paths(records.this_system(), env={"LOCALAPPDATA": tmp, "HOME": tmp})
    if journal_bytes is not None:
        with open(journal.path_for(paths, KEY), "wb") as f:
            f.write(journal_bytes)
    faults = [["state", ring_state, 0]] if ring_state else []
    ring = faketool.ring_spec(tmp, model, ring_build, faults=faults,
                              firmware=faketool.KNOWN[model][ring_build].dis_firmware)
    h = H(model, rings=[ring], root=tmp, report=False)
    return h, h.first


def test_crash_restart():
    """A crash between every pair of journal writes: snapshots of the journal after each write of one real R12
    sequence (the runner's writes in this process, ringupdate's in its child), then a new Runner on each."""
    for model in ("r12", "r09"):
        tmp = tempfile.mkdtemp(dir=TMPBASE)
        snaps = os.path.join(tmp, "snaps")
        os.makedirs(snaps)
        after = faketool.KNOWN[model][DEFAULT_TARGET[model]].dis_firmware
        h = H(model, rings=[faketool.ring_spec(tmp, model, "stock", firmware_after=after)], root=tmp,
              world_extra={"snapshots": snaps})
        real_save = ringlink.journal_save

        def save(path, record):
            real_save(path, record)
            k = len(os.listdir(snaps))
            with open(path, "rb") as a, open(os.path.join(snaps, f"{k:03d}-runner.json"), "wb") as b:
                b.write(a.read())
        ringlink.journal_save = save
        try:
            v = h.sequence(choice=DEFAULT_TARGET[model])
        finally:
            ringlink.journal_save = real_save
        check(outcome(v) == "result.done", f"{model} crash run: done")
        new_sha = h.ring_sha()
        h.close()
        files = sorted(os.listdir(snaps))
        states = []
        for f in files:
            with open(os.path.join(snaps, f), "rb") as fh:
                states.append((json.loads(fh.read())["state"], open(os.path.join(snaps, f), "rb").read()))
        names = [s for s, _ in states]
        check(names == ["preparing", "connecting", "02_pending", "05_pending", "new"],
              f"{model} journal writes in order: {names}")
        points = [(None, None)] + states
        for state, data in points:
            ring_build = DEFAULT_TARGET[model] if state in ("05_pending", "new") else "stock"
            h2, first = restart_screen(model, data, ring_build=ring_build)
            want_notice = {"05_pending": "notice.check_first", "02_pending": (
                "notice.holding_restart" if model == "r12" else "notice.holding_r09")}.get(state)
            check(isinstance(first, runner.FindView), f"{model} crash after {state}: Screen 1")
            check((first.notice.id if first.notice else None) == want_notice,
                  f"{model} crash after {state}: notice {first.notice}")
            check(first.main == ("check_my_ring" if state == "05_pending" else "find"),
                  f"{model} crash after {state}: main button")
            d = h2.details()
            if state == "05_pending":
                check(not d.install_enabled and d.install_reason.id == "grey.check_first" and d.can_check,
                      f"{model} 05 maybe sent: Install greyed, Check offered")
                h2.r.install()
                check(not any(isinstance(e.view, runner.ConfirmView) for e in drain(h2, 1.0) if e.type == "screen"),
                      f"{model} 05 maybe sent: install() ignored")
                h2.r.back()
                h2.wait(runner.FindView)
                h2.r.check_again()                        # "Check my ring" after the restart
                v2 = h2.wait(runner.ResultView)
                check(outcome(v2) == "result.done", f"{model} check after the restart: {outcome(v2)}")
                check(h2.journal().state == "new", f"{model} check after the restart writes new")
            else:
                same = state == "new" and DEFAULT_TARGET[model] in runner.BASE_TEXTS       # it stays picked, for a name
                check(d.install_enabled is not same and (d.install_reason.id if same else d.install_reason) ==
                      ("grey.same" if same else None), f"{model} crash after {state}: Install {d.install_reason}")
                check(d.install_label == ("start_again" if state == "02_pending" and model == "r12" else "install"),
                      f"{model} crash after {state}: label {d.install_label}")
            h2.close()
        check(new_sha == sha(faketool.inflash_of(tgt_file(model, DEFAULT_TARGET[model]))), "crash run ring new")


def test_child_crash():
    """The install child dies (os._exit) right after a journal write: the runner decides by the journal."""
    for model, n, want, jstate in (("r12", 1, "result.stopped_before_02", "stopped_before_02"),
                                   ("r12", 2, "result.holding", "stopped_after_02"),
                                   ("r09", 2, "result.holding_r09", "stopped_after_02"),
                                   ("r12", 3, "result.old", "old")):
        tmp = tempfile.mkdtemp(dir=TMPBASE)
        h = H(model, rings=[faketool.ring_spec(tmp, model, "stock")], root=tmp,
              world_extra={"crash_after_journal": n})
        v = h.sequence()
        check(outcome(v) == want, f"{model} child dies after journal write {n}: {outcome(v)} (want {want})")
        check(h.journal().state == jstate, f"{model} child dies after {n}: journal {h.journal().state}")
        if want == "result.holding":
            h.r.start_again()                             # R12: a new identify, then details labelled Start again
            d = h.wait(runner.DetailsView)
            check(d.install_label == "start_again" and d.install_enabled, "Start again: details")
            h.r.install()
            c = h.wait(runner.ConfirmView)
            h.r.confirm_install(frozenset(c.ticks))       # a NEW confirm
            v = h.wait(runner.ResultView, timeout=300)
            check(outcome(v) == "result.done", f"Start again after the cut: {outcome(v)}")
        if want == "result.holding_r09":
            h.r.start_again()
            check(not any(e.type == "screen" for e in drain(h, 1.0)), "R09: no Start again")
        h.close()


# ------------------------------------------------------------------------------------------ 5. Stop, unexpected
def test_stop():
    for kind, step, want in (("preread", 1, "result.stopped_by_you"), ("check", 5, "result.check_stopped")):
        folder = tempfile.mkdtemp(dir=TMPBASE)
        sc = happy(folder, "r12", "stock", "r12h1")
        sc[kind] = [{"wait_stop": True}]
        h = H("r12", script=sc, root=folder)
        v = h.details()
        h.r.install()
        c = h.wait(runner.ConfirmView)
        h.r.confirm_install(frozenset(c.ticks))
        while True:
            pv = h.wait(runner.ProgressView)
            if pv.step == step:
                break
        check(pv.can_stop, f"Stop offered in step {step}")
        time.sleep(1.0)
        h.r.stop()
        v = h.wait(runner.ResultView)
        check(outcome(v) == want, f"Stop in step {step}: {outcome(v)}")
        h.close()
    # step 2: the build child is killed
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r09", "stock", "h1")
    sc["build"] = [{"sleep": 30, "code": 0}]
    h = H("r09", script=sc, root=folder)
    h.details()
    h.r.install()
    c = h.wait(runner.ConfirmView)
    h.r.confirm_install(frozenset(c.ticks))
    while h.wait(runner.ProgressView).step != 2:
        pass
    time.sleep(1.0)
    t0 = time.time()
    h.r.stop()
    v = h.wait(runner.ResultView)
    check(outcome(v) == "result.stopped_by_you" and time.time() - t0 < 20, f"Stop in step 2: {outcome(v)}")
    check(h.journal().state == "stopped_before_02", "Stop in step 2: journal")
    h.close()
    # step 3: no Stop, no close
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r12", "stock", "r12h1")
    sc["install"][0]["sleep"] = 3
    h = H("r12", script=sc, root=folder)
    h.details()
    h.r.install()
    c = h.wait(runner.ConfirmView)
    h.r.confirm_install(frozenset(c.ticks))
    while h.wait(runner.ProgressView).step != 3:
        pass
    time.sleep(1.0)
    check(h.r.close_requested() is False, "I16: close refused while sending")
    h.r.stop()
    v = h.wait(runner.ResultView)
    check(outcome(v) == "result.done", f"Stop ignored in step 3: {outcome(v)}")
    check(h.r.close_requested() is True, "close allowed after the send")
    h.close()


def test_unexpected_blocks():
    h, v = scripted("r12", check_to="other")
    check(outcome(v) == "result.unexpected" and h.journal().state == "unexpected", "unexpected result")
    d = h.details()
    check(not d.install_enabled and d.install_reason.id == "grey.unexpected" and d.can_check,
          "unexpected: no installs on that ring, Check again offered")
    h.r.install()
    check(not any(isinstance(e.view, runner.ConfirmView) for e in drain(h) if e.type == "screen"),
          "unexpected: install() ignored")
    h.close()
    h2 = H("r12", script=json.load(open(h.script_path)), root=h.tmp)
    check(h2.first.notice is not None and h2.first.notice.id == "notice.unexpected", "after a restart: notice")
    sc = json.load(open(h2.script_path))
    sc["check"] = [{"code": 19, "files": {"check.bin": os.path.join(h.tmp, "check_new.src")},
                    "events": []}]
    tf = faketool.inflash_of(tgt_file("r12", "r12h1"))
    src(h.tmp, "check_new.src", tf)
    sc["check"][0]["events"] = [{"type": "image", "file": "check.bin", "length": len(tf),
                                 "inflash_sha256": sha(tf), "digest_ok": True}]
    sc["used"] = {}
    with open(h2.script_path, "w") as f:
        json.dump(sc, f)
    h2.r.check_again()
    v = h2.wait(runner.ResultView)
    check(outcome(v) == "result.done" and h2.journal().state == "new", f"a later check finds new: {outcome(v)}")
    s = [x for x in json.load(open(h2.script_path))["sessions"] if x and x["kind"] == "check"][-1]
    check(s["handle_ref"] is None, "check after a restart: handle_ref null")
    h2.close()


def test_a5_race():
    """A5 again at the start of the sequence: the journal changes on disk between Screen 2 and Install (another
    copy of the program, a restore): nothing starts."""
    for state in ("unexpected", "05_pending"):
        folder = tempfile.mkdtemp(dir=TMPBASE)
        h = H("r12", script=happy(folder, "r12", "stock", "r12h1"), root=folder)
        h.details()
        h.r.install()
        c = h.wait(runner.ConfirmView)
        journal.write(h.paths, KEY, "new", model="r12", sequence="5" * 32)
        rec = ringlink.journal_load(journal.path_for(h.paths, KEY))
        rec["state"] = state
        ringlink.journal_save(journal.path_for(h.paths, KEY), rec)
        h.r.confirm_install(frozenset(c.ticks))
        v = h.wait(runner.ResultView)
        check(outcome(v) == "result.check_first", f"A5 race {state}: {outcome(v)}")
        sess = [x for x in json.load(open(h.script_path))["sessions"] if x and x["kind"] != "identify"]
        check(not sess, f"A5 race {state}: no child after the confirm")
        check(h.journal().state == state, f"A5 race {state}: journal untouched")
        h.close()


def test_confirm_rules():
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r12", "stock", "r12h1")
    h = H("r12", script=sc, root=folder, system="linux")
    h.details()
    h.r.install()
    c = h.wait(runner.ConfirmView)
    check(set(c.ticks) == {"phone_bt_off", "first_on_system", "understand"}, f"linux ticks {c.ticks}")
    h.r.confirm_install(frozenset({"phone_bt_off", "understand"}))
    check(not any(isinstance(e.view, runner.ProgressView) for e in drain(h) if e.type == "screen"),
          "S7: a missing tick starts nothing")
    h.r.cancel()
    h.wait(runner.DetailsView)
    HOST["restart"] = "required"
    h.r.install()
    c = h.wait(runner.ConfirmView)
    HOST["restart"] = "none"
    check(c.blocking is not None and c.blocking.id == "fix.restart_windows", "blocking fix replaces Install")
    h.r.confirm_install(frozenset(runner.TICKS))
    check(not any(isinstance(e.view, runner.ProgressView) for e in drain(h) if e.type == "screen"),
          "S7: blocked confirm starts nothing")
    h.close()
    # decision 6: a full ring that says not charging -> the tick
    h, v = scripted("r12", battery=(100, False), mods=None)
    check(outcome(v) == "result.done", f"decision 6 tick path: {outcome(v)}")
    check("ring_on_charger" in h.confirm.ticks, "decision 6: tick required")
    h.close()
    h, v = scripted("r12", battery=(84, False))
    check(isinstance(v, runner.DetailsView) and v.install_reason.id == "grey.not_charging", "not charging greys")
    h.close()
    # H1 cannot be held -> nothing starts
    HOST["awake"] = False
    folder = tempfile.mkdtemp(dir=TMPBASE)
    h = H("r12", script=happy(folder, "r12", "stock", "r12h1"), root=folder)
    h.details()
    h.r.install()
    c = h.wait(runner.ConfirmView)
    HOST["awake"] = True
    check(c.blocking is not None and c.blocking.id == "fix.awake", "H1 trial blocks")
    h.close()
    # damaged (A3 / A4): details only
    folder = tempfile.mkdtemp(dir=TMPBASE)
    h = H("r12", script=happy(folder, "r12", "stock", "r12h1"), root=folder, damaged=("a file differs",))
    check(h.first.damaged, "damaged flag on Screen 1")
    d = h.details()
    check(not d.install_enabled and d.install_reason.id == "grey.damaged", "damaged: Install greyed")
    h.close()
    # already runs the choice
    folder = tempfile.mkdtemp(dir=TMPBASE)
    h = H("r09", script=happy(folder, "r09", "h1", "h1"), root=folder)
    v = h.details()
    c = next(c for c in v.choices if c.build == "h1")
    check(c.enabled is False and c.reason.id == "grey.same" and v.selected != "h1",
          "already runs: that choice disabled, another selected")
    h.r.choose_target("h1")
    check(not any(e.type == "screen" for e in drain(h)), "already runs: the choice cannot be picked")
    h.close()
    # the same firmware with another name or greeting: the choice stays open, Install waits for a different text
    for model, base, kind, own, default in (("r09", "v11", "name", "Nimbus", ""),
                                            ("r12", "r12h1", "name", "Nimbus", ""),
                                            ("r12", "r12g2", "greeting", "HI", "HELLO"),
                                            ("r12", "r12g2", "name", "Nimbus", "")):
        running = base
        folder = tempfile.mkdtemp(dir=TMPBASE)
        h = H(model, script=happy(folder, model, running, base), root=folder)
        v = h.details()
        if v.selected != base:
            h.r.choose_target(base)
            v = h.wait(runner.DetailsView)
        c = next(c for c in v.choices if c.build == base)
        check(c.enabled and c.reason is None, f"{model} runs {running}: {base} can be picked for another text")
        check(texts_of(v)[kind] == default and not v.install_enabled and v.install_reason.id == "grey.same",
              f"{model} runs {running}: Install is grey while the text is unchanged")
        h.r.set_text(kind, own)
        v = h.wait(runner.DetailsView)
        check(v.install_enabled and texts_of(v)[kind] == own,
              f"{model} runs {running}: a different text can be installed")
        h.r.set_text(kind, default)
        v = h.wait(runner.DetailsView)
        check(not v.install_enabled and v.install_reason.id == "grey.same", f"{model} runs {running}: and back to grey")
        h.close()


def test_start_paths():
    """Blocked, waiting, the next start deletes the work folder (A6), delete records keeps non-free journals."""
    tmp = tempfile.mkdtemp(dir=TMPBASE)
    paths = records.paths(records.this_system(), env={"LOCALAPPDATA": tmp, "HOME": tmp})
    os.makedirs(os.path.join(paths.work_dir, "leftover", "out"))
    with open(os.path.join(paths.work_dir, "leftover", "stock.bin"), "wb") as f:
        f.write(b"x")
    saved = (hostcheck.os_floor, knownbuilds.self_check, startcheck.verify_bundle)
    hostcheck.os_floor = lambda s=None: hostcheck.Floor(True, "Windows build 26300", "Windows 11 (build 22000)")
    knownbuilds.self_check = lambda build_py=None: None
    startcheck.verify_bundle = lambda root, manifest=None: []
    try:
        h = H("r12", root=tmp, report=False)
        check(isinstance(h.first, runner.FindView) and not os.listdir(paths.work_dir),
              "A6: the work folder is deleted at the next start")
        h.close()
        hostcheck.os_floor = lambda s=None: hostcheck.Floor(False, "Windows build 19045", "Windows 11 (build 22000)")
        h = H("r12", root=tmp, report=False)
        check(isinstance(h.first, runner.BlockedView) and h.first.message.id == "blocked.a2_floor", "A2 blocks")
        texts.render(h.first.message)
        h.close()
        hostcheck.os_floor = saved[0]
        hostcheck.os_floor = lambda s=None: hostcheck.Floor(True, "x", "y")
        # waiting: a journal lock is held by "an install child"
        jp = journal.path_for(paths, KEY)
        journal.write(paths, KEY, "preparing", model="r12", sequence="3" * 32)
        lock = ringlink.journal_lock(jp)
        import threading
        ready, release = threading.Event(), threading.Event()

        def holder():
            with ringlink.journal_lock(jp):
                ready.set()
                release.wait(30)
        th = threading.Thread(target=holder)
        th.start()
        ready.wait(5)
        h = H("r12", root=tmp, report=False)
        check(isinstance(h.first, runner.WaitView) and h.first.key == KEY, "A5: busy journal -> waiting")
        release.set()
        th.join()
        v = h.wait(runner.FindView)
        check(isinstance(v, runner.FindView), "lock free -> Screen 1")
        # delete records keeps a non-free journal
        rec = ringlink.journal_load(jp)
        rec["state"] = "05_pending"
        ringlink.journal_save(jp, rec)
        journal.write(paths, "EE02", "new", model="r12", sequence="4" * 32)
        h.close()
        h = H("r12", root=tmp, report=False)
        h.r.delete_records()
        notes = [e.notice.id for e in drain(h, 1.5) if e.type == "notice"]
        check("notice.deleted" in notes and "notice.kept" in notes, f"delete records notices {notes}")
        check(os.path.exists(jp) and not os.path.exists(journal.path_for(paths, "EE02")),
              "delete records: keeps the unchecked journal, deletes the free one")
        h.close()
        del lock
    finally:
        hostcheck.os_floor, knownbuilds.self_check, startcheck.verify_bundle = saved


def _wait_or(h, cls, seconds):
    """The next screen of class `cls` within `seconds`, or None (a press that was ignored)."""
    try:
        return h.wait(cls, timeout=seconds)
    except AssertionError:
        return None


def _kinds(h):
    return [x["kind"] for x in json.load(open(h.script_path))["sessions"] if x]


def test_review2():
    """Review 2 (adversarial) findings; each part failed on the builder's runner / journal / texts. The parts run
    one by one: a part that crashes is one failure, the others still run."""
    for part in (_r2_part1, _r2_part2, _r2_part3, _r2_part4, _r2_part5, _r2_part6, _r2_part7):
        try:
            part()
        except Exception as ex:                       # a crashed part is a failure
            check(False, f"{part.__name__} raised {type(ex).__name__}: {ex}")


def _r2_part1():
    # 1. "Could not finish checking" because Bluetooth was off (result.check_bt) offers only Check again: it must run
    #    a new read-only check, not be ignored (the person was stuck on that panel)
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r12", "stock", "r12h1")
    sc["check"] = [{"code": 12, "events": [refused("S1", "off")]}, sc["check"][0]]
    h = H("r12", script=sc, root=folder)
    v = h.sequence()
    check(outcome(v) == "result.check_bt" and v.buttons == ("check_again", "finish"), f"check_bt panel: {outcome(v)}")
    h.r.check_again()
    v = _wait_or(h, runner.ResultView, 60)
    check(v is not None and outcome(v) == "result.done" and h.journal().state == "new",
          f"check_bt: Check again runs a new check ({outcome(v) if v else 'ignored'})")
    h.close()


def _r2_part2():
    # 2. I16: the window may not close once the install child is about to start (the builder refused close only
    #    after the child had started, so a close granted a moment earlier left the send running without a window)
    folder = tempfile.mkdtemp(dir=TMPBASE)
    h = H("r12", script=happy(folder, "r12", "stock", "r12h1"), root=folder)
    seen, real = [], toolrun.run_tool

    def spy(name, args, stdin_json=None, **kw):
        if kw.get("detach"):
            seen.append(h.r.close_requested())
        return real(name, args, stdin_json, **kw)
    toolrun.run_tool = spy
    try:
        v = h.sequence()
    finally:
        toolrun.run_tool = real
    check(outcome(v) == "result.done" and seen == [False], f"I16: close refused before the send starts {seen}")
    check(h.r.close_requested() is True, "I16: close allowed after the result")
    h.close()


def _r2_part3():
    # 3. A5: an install child whose exit code or flag says 05 went out while the journal on disk does not say
    #    05_pending; the check then finds no ring. The ring must stay "check first" (the builder left
    #    stopped_before_02 / preparing: free, so Install came back without a check)
    f5 = {"type": "flag", "name": "sent_05", "state": True}
    for name, entry in (("exit 0, no journal", {"code": 0}), ("exit 22, no journal", {"code": 22}),
                        ("sent_05 + 11, no journal", {"code": 11, "events": [f5]}),
                        ("sent_05, journal 02_pending", {"code": 16, "journal": ["connecting", "02_pending"],
                                                         "events": [f5]})):
        h, v = scripted("r12", mods={"install": [entry], "check": [{"code": 13}]})
        st = h.journal()
        check(outcome(v) == "result.not_back" and st.state == "05_pending" and st.cls == "check_first",
              f"A5 {name}: {outcome(v)}, journal {st.state}")
        check(st.record and st.record.get("target") and st.record["target"].get("build") == "r12h1" and
              st.record.get("old"), f"A5 {name}: the 05_pending record keeps target and old")
        d = h.details()
        check(isinstance(d, runner.DetailsView) and not d.install_enabled and d.install_reason is not None and
              d.install_reason.id == "grey.check_first", f"A5 {name}: Install greyed")
        h.close()
        if name == "exit 0, no journal":                  # the next start: Check my ring, a normal check
            sc2 = json.load(open(h.script_path))
            good = happy(h.tmp, "r12", "stock", "r12h1")["check"]
            sc2.update(check=good, used={})
            h2 = H("r12", script=sc2, root=h.tmp)
            check(h2.first.main == "check_my_ring", "A5 after a restart: Check my ring")
            h2.r.check_again()
            v2 = _wait_or(h2, runner.ResultView, 60)
            check(v2 is not None and outcome(v2) == "result.done" and _kinds(h2)[-1] == "check",
                  f"A5 after a restart: the check reads the target ({outcome(v2)}, {_kinds(h2)[-1:]})")
            h2.close()


def _r2_part4():
    # 4. A5 busy: another program's install still holds the journal lock; Check again on Screen 2 must not start
    #    an identify or a read of that ring (the builder ran the identity check, i.e. contacted it)
    folder = tempfile.mkdtemp(dir=TMPBASE)
    h = H("r12", script=happy(folder, "r12", "stock", "r12h1"), root=folder)
    jp = journal.path_for(h.paths, KEY)
    journal.write(h.paths, KEY, "new", model="r12", sequence="7" * 32)
    rec = ringlink.journal_load(jp)
    rec["state"] = "05_pending"
    ringlink.journal_save(jp, rec)
    import threading
    ready, release = threading.Event(), threading.Event()

    def holder():
        with ringlink.journal_lock(jp):
            ready.set()
            release.wait(60)
    th = threading.Thread(target=holder)
    th.start()
    ready.wait(5)
    try:
        d = h.details()
        n = len(_kinds(h))
        check(isinstance(d, runner.DetailsView) and not d.install_enabled, "busy: Install greyed")
        h.r.check_again()
        evs = drain(h, 3.0)
        check(len(_kinds(h)) == n, f"busy: Check again starts no child ({_kinds(h)[n:]})")
        check(any(e.type == "notice" and e.notice.id == "wait.child" for e in evs), "busy: the wait notice")
    finally:
        release.set()
        th.join()
    h.close()


def _r2_part5():
    # 5. An unreadable journal: the identity check stops (connection lost) -> "Could not finish checking": its
    #    Check again must run the identity check again (the builder ignored it: no context for the press)
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r12", "stock", "r12h1")
    sc["preread"] = [{"code": 13}] + sc["preread"]
    p0 = records.paths(records.this_system(), env={"LOCALAPPDATA": folder, "HOME": folder})
    with open(journal.path_for(p0, KEY), "w", encoding="utf-8") as f:
        f.write("{")
    h = H("r12", script=sc, root=folder)
    check(h.first.main == "check_my_ring", "unreadable: Check my ring")
    h.r.check_again()
    v = h.wait(runner.ResultView)
    check(outcome(v) == "result.check_stopped", f"identity check stopped: {outcome(v)}")
    n = len(_kinds(h))
    h.r.check_again()
    v = _wait_or(h, runner.FindView, 60)
    check(v is not None and len(_kinds(h)) > n and h.journal().state == "old",
          f"identity check: Check again repeats it ({_kinds(h)[n:]}, journal {h.journal().state})")
    h.close()


def _r2_part6():
    # 6. No dead end: a panel without Try again (here: the build failed) has Finish, which goes to Screen 1
    h, v = scripted("r09", "stock", "h1", mods={"build": [{"code": 1, "events": [refused("E3", "published")]}]})
    check(outcome(v) == "result.build_failed" and "finish" in v.buttons, f"build failed: Finish ({v.buttons})")
    h.r.finish()
    check(_wait_or(h, runner.FindView, 30) is not None, "Finish -> Screen 1")
    h.close()


def _r2_part7():
    # 7. D10 / decision 6: Screen 2 read the battery (84 %, charging), so the confirm did not offer the charger
    #    tick; the pre-read then gets no battery answer. A window that sends every tick anyway must not pass D10
    #    (the builder honoured any "ring_on_charger" the window sent)
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r12", "stock", "r12h1")
    sc["preread"][0]["events"] = [e for e in sc["preread"][0]["events"] if e["type"] != "battery"]
    h = H("r12", script=sc, root=folder)
    h.details()
    h.r.install()
    c = h.wait(runner.ConfirmView)
    check("ring_on_charger" not in c.ticks, "battery read: no charger tick offered")
    h.r.confirm_install(frozenset(runner.TICKS))
    v = h.wait(runner.ResultView)
    check(outcome(v) == "result.battery" and "install" not in _kinds(h),
          f"D10: an unoffered tick does not replace the battery answer ({outcome(v)})")
    h.close()


def _other_ring(entry, key="EE02"):
    """The same scripted child answer from a ring with another address."""
    return json.loads(json.dumps(entry).replace(KEY, key))


def _r3_greeting():
    # 1. The ring stores 7-segment cells: a greeting that gives the bytes of HELLO is HELLO (it used to pass Screen 2
    #    as another greeting and then always ended in "A safety check failed")
    for text in ("HELLO", "", "HELLO ", "HELL0", "HeLLO"):
        check(runner.target_key("r12", "r12g2", {"greeting": text}) == "r12g2",
              f"greeting {text!r} is the published r12g2")
    for text in ("HI", " HELLO", "HELLO 1", "hello", "\u20ac", "HELLO" + " " * 12):
        check(runner.target_key("r12", "r12g2", {"greeting": text}) == "r12g2-text",
              f"greeting {text!r} is a text build")
    folder = tempfile.mkdtemp(dir=TMPBASE)
    h = H("r12", script=happy(folder, "r12", "r12g2", "r12g2"), root=folder)
    if h.details().selected != "r12g2":
        h.r.choose_target("r12g2")
        h.wait(runner.DetailsView)
    h.r.set_text("greeting", "HELLO ")
    v = h.wait(runner.DetailsView)
    check(not v.install_enabled and v.install_reason.id == "grey.same", "r12g2 runs HELLO: 'HELLO ' changes nothing")
    h.close()
    h, v = scripted("r12", "r12h1", "r12g2", {"greeting": "HELL0"})
    check(outcome(v) == "result.done", f"r12h1 -> r12g2 with 'HELL0': {outcome(v)}")
    h.close()
    h, v = scripted("r12", "r12h1", "r12g2-named", {"greeting": "HELL0", "name": "Bob"})
    check(outcome(v) == "result.done", f"r12h1 -> r12g2 with 'HELL0' and a name: {outcome(v)}")
    h.close()


def _r3_notes():
    # 2. The line under each text field: only what the header and the advertised name settle is said as a fact
    r09, r12 = knownbuilds.KNOWN["r09"], knownbuilds.KNOWN["r12"]
    any_of = r12["r12g2-text-named"]                      # the guess for r12g2 with a name, a greeting or both
    for kind, text, base, exact, guess, name, want in (
            ("name", "", "v11", r09["v11"], None, "COLMI Ring 2", "note.name_add"),
            ("name", "", "v11", None, r09["v11-named"], "Blue Band", "note.name_removed"),
            ("name", "", "v11", None, r09["v10-named"], "Blue Band", "note.name_removed"),
            ("name", "", "v11", None, r09["v11-named"], "", "note.name_removed"),
            ("name", "", "v11", None, r09["v11-named"], "R09_EE01", None),
            ("name", "", "v11", r09["stock"], None, "COLMI Ring 2", None), ("name", "", "v11", None, None, "", None),
            ("name", "Nimbus", "v11", None, r09["v11-named"], "Blue Band", None),
            ("name", "", "r12h1", r12["r12h1"], None, "R12_EE01", "note.name_add"),
            ("name", "", "r12g2", r12["r12h1"], None, "R12_EE01", None),
            ("name", "", "r12h1", None, r12["r12h1-named"], "Blue R12", "note.name_removed"),
            ("name", "", "r12g2", None, r12["r12h1-named"], "Blue R12", "note.name_removed"),
            ("name", "", "r12g2", r12["r12g2"], None, "R12_EE01", "note.name_add"),
            ("name", "", "r12g2", None, any_of, "Blue R12", "note.name_removed"),
            ("name", "", "r12g2", None, any_of, "COLMI R12_EE01", None),
            ("name", "", "r12g2", None, any_of, "", "note.name_maybe"),
            ("greeting", "HELLO", "r12g2", r12["r12g2"], None, "R12_EE01", "note.greeting_change"),
            ("greeting", "HELL0", "r12g2", r12["r12g2"], None, "R12_EE01", "note.greeting_change"),
            ("greeting", "HELLO", "r12g2", r12["r12g2-orig"], None, "R12_EE01", "note.greeting_replaced"),
            ("greeting", "HELLO", "r12g2", None, any_of, "COLMI R12_EE01", "note.greeting_replaced"),
            ("greeting", "HELLO", "r12g2", None, any_of, "Blue R12", "note.greeting_maybe"),
            ("greeting", "HELLO", "r12g2", None, any_of, "", "note.greeting_maybe"),
            ("greeting", "HI", "r12g2", None, any_of, "Blue R12", None),
            ("greeting", "HELLO", "r12g2", r12["r12h1"], None, "R12_EE01", None),
            ("greeting", "HELLO", "r12g2", None, r12["r12h1-named"], "Blue R12", None)):
        got = runner.text_note(kind, text, base, exact=exact, guess=guess, name=name)
        check((got.id if got else None) == want,
              f"text note {kind} {text!r} on {(exact or guess or r09['stock']).key} {name!r}: {got}")
        check(got is None or "{" not in texts.render(got), "the note renders")
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r09", "v11", "v11")
    sc["identify"][0]["events"] = ident_events("r09", "v11", guess="v11-named", name="Blue Band")
    h = H("r09", script=sc, root=folder)
    v = h.details()
    check(v.selected == "v11" and texts_of(v) == {"name": ""} and note_ids(v) == {"name": "note.name_removed"},
          f"a ring with a custom name: the empty field says what it does ({v.fields})")
    h.close()


def _r3_keep():
    # 3. Try again after a stop: the same ring keeps the choice and the name; another ring, or Finish, does not
    h, v = scripted("r09", "stock", "v11-named", {"name": "Nimbus"}, mods={"preread": [{"code": 16}]})
    check(outcome(v) == "result.read_stopped", f"keep: the read stops ({outcome(v)})")
    v = h.details()
    check(v.selected == "v11" and texts_of(v) == {"name": "Nimbus"} and v.install_enabled,
          f"Try again keeps {v.selected} {v.fields}")
    h.r.back()
    h.wait(runner.FindView)
    v = h.details()
    check(v.selected == "v11" and texts_of(v) == {"name": ""}, "Back and Find my ring start fresh")
    h.close()
    h, v = scripted("r09", "stock", "h1", mods={"preread": [{"code": 16}]})
    v = h.details()
    check(v.selected == "h1", f"Try again keeps h1 ({v.selected})")
    h.close()
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r09", "stock", "v11")
    sc["preread"] = [{"code": 16}]
    sc["identify"] = [sc["identify"][0], {"code": 10, "events": [refused("S4", "none")]}, sc["identify"][0]]
    h = H("r09", script=sc, root=folder)
    h.sequence(given={"name": "Nimbus"})
    check(isinstance(h.details(), runner.FindView), "Try again: no ring found")
    check(texts_of(h.details()) == {"name": "Nimbus"}, "Find my ring after that still keeps the name")
    h.close()
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r09", "stock", "v11")
    sc["preread"] = [{"code": 16}]
    sc["identify"] = [sc["identify"][0], _other_ring(sc["identify"][0])]
    h = H("r09", script=sc, root=folder)
    h.sequence(given={"name": "Nimbus"})
    v = h.details()
    check(v.key == "EE02" and texts_of(v) == {"name": ""}, f"another ring does not get the name ({v.key} {v.fields})")
    h.close()


def _r3_start_again():
    # 4. Start again offers the firmware that was being sent, also after the program was closed
    tmp = tempfile.mkdtemp(dir=TMPBASE)
    h = H("r12", rings=[faketool.ring_spec(tmp, "r12", "r12h1")], root=tmp, world_extra={"crash_after_journal": 2})
    v = h.sequence(choice="stock")
    check(outcome(v) == "result.holding", f"start again: holding ({outcome(v)})")
    h.r.start_again()
    d = h.wait(runner.DetailsView)
    check(d.selected == "stock" and d.install_label == "start_again" and d.install_enabled,
          f"Start again: {d.selected} {d.install_label}")
    h.r.choose_target("r12g2")
    d = h.wait(runner.DetailsView)
    check(d.selected == "r12g2" and d.install_label == "install", "another firmware is Install, not Start again")
    h.close()
    h = H("r12", root=tmp)
    d = h.details()
    check(d.selected == "stock" and d.install_label == "start_again",
          f"after a restart: {d.selected} {d.install_label}")
    h.close()


def _r3_other_ring():
    # 5. A ring that never came back must not lock out the others; its own gate stays
    folder = tempfile.mkdtemp(dir=TMPBASE)
    p0 = records.paths(records.this_system(), env={"LOCALAPPDATA": folder, "HOME": folder})
    jp = journal.path_for(p0, "EE99")
    journal.write(p0, "EE99", "new", model="r12", sequence="7" * 32)
    rec = ringlink.journal_load(jp)
    rec["state"] = "05_pending"
    ringlink.journal_save(jp, rec)
    h = H("r12", script=happy(folder, "r12", "stock", "r12h1"), root=folder)
    check(h.first.main == "check_my_ring" and h.first.other_ring, "unchecked ring: Find my ring is offered too")
    v = h.sequence()
    check(outcome(v) == "result.done", f"another ring can be updated: {outcome(v)}")
    check(journal.status(h.paths, "EE99").cls == "check_first", "the unchecked ring stays check first")
    h.r.finish()
    check(h.wait(runner.FindView).main == "check_my_ring", "and Screen 1 still asks for its check")
    real = h.r._urgent
    h.r._urgent = lambda: type("J", (), {"model": "r12", "key": KEY, "cls": "busy"})()
    check(h.r._find_view().other_ring is False, "busy: no second ring while a send may still run")
    h.r._urgent = real
    h.close()
    for oid in ("result.not_back", "result.not_back_hour", "result.unexpected", "result.check_stopped",
                "result.check_bt"):
        check("finish" in texts.OUTCOMES[oid].buttons, f"{oid}: a way back to Screen 1")


def _r3_identity_reset():
    # 6. Check again on an unreadable journal can find another ring: it must not get the first ring's name
    folder = tempfile.mkdtemp(dir=TMPBASE)
    sc = happy(folder, "r09", "v11", "v11")
    sc["identify"] = [sc["identify"][0], _other_ring(sc["identify"][0])]
    p0 = records.paths(records.this_system(), env={"LOCALAPPDATA": folder, "HOME": folder})
    with open(journal.path_for(p0, KEY), "w", encoding="utf-8") as f:
        f.write("{")
    h = H("r09", script=sc, root=folder)
    h.details()
    h.r.choose_target("v11")
    h.wait(runner.DetailsView)
    h.r.set_text("name", "Nimbus")
    check(texts_of(h.wait(runner.DetailsView)) == {"name": "Nimbus"}, "the first ring's field holds the name")
    h.r.check_again()
    v = h.wait(runner.DetailsView)
    check(v.key == "EE02" and texts_of(v) == {"name": ""},
          f"identity check: another ring starts empty ({v.key} {v.fields})")
    h.close()


def _r3_hidden_ring():
    # 8. The unchecked ring marked Not mine to reach another ring: its check must still find it. It used to end in
    #    "Your ring has not come back. It may not be starting up." for a healthy ring
    tmp = tempfile.mkdtemp(dir=TMPBASE)
    p0 = records.paths(records.this_system(), env={"LOCALAPPDATA": tmp, "HOME": tmp})
    known = faketool.KNOWN["r12"]

    def note(b):
        f = tgt_file("r12", b)
        return {"build": b, "file_sha256": sha(f), "inflash_sha256": sha(faketool.inflash_of(f)), "length": len(f),
                "dis_firmware": known[b].dis_firmware}
    old = {k: v for k, v in note("stock").items() if k != "file_sha256"}
    journal.write(p0, KEY, "preparing", model="r12", sequence="1" * 32, old=old, target=note("r12h1"))
    rec = ringlink.journal_load(journal.path_for(p0, KEY))
    rec["state"] = "05_pending"
    ringlink.journal_save(journal.path_for(p0, KEY), rec)
    mine = faketool.ring_spec(tmp, "r12", "r12h1")
    other = faketool.ring_spec(tmp, "r12", "stock", address="AA:BB:CC:DD:EE:02")
    h = H("r12", rings=[mine, other], root=tmp)
    v = h.details()
    check(isinstance(v, runner.ListView) and len(v.rows) == 2, "hidden: both rings are listed")
    h.r.mark_not_mine(next(r.row for r in v.rows if r.key == KEY))
    h.wait(runner.ListView)
    v = h.details()
    check(isinstance(v, runner.DetailsView) and v.key == "EE02" and v.install_enabled,
          "hidden: the other ring opens")
    h.r.back()
    check(h.wait(runner.FindView).main == "check_my_ring", "hidden: Screen 1 still asks for the check")
    faketool.write_world(h.world, [mine])
    check(isinstance(h.details(), runner.FindView), "hidden: Find my ring still leaves it out")
    h.r.check_again()
    v = _wait_or(h, runner.ResultView, 60)
    check(v is not None and outcome(v) == "result.done" and h.journal().state == "new",
          f"hidden: its check finds it ({outcome(v) if v else None}, {h.journal().state})")
    with open(journal.path_for(h.paths, KEY), "w", encoding="utf-8") as f:       # the same with an unreadable note
        f.write("{")
    h.r.finish()
    h.wait(runner.FindView)
    h.r.check_again()
    h.wait(runner.ProgressView, runner.ResultView)
    v = _wait_or(h, runner.FindView, 60)
    check(v is not None and h.journal().state == "old",
          f"hidden: the identity check finds it too ({h.journal().state})")
    h.close()


def _r3_default_greeting_details():
    # 9. HELLO in another spelling installs the published r12g2: Copy details says so, not "custom greeting"
    for text, want in (("HeLLO", True), ("HELL0", True), ("HI", False)):
        h, v = scripted("r12", "r12h1", "r12g2" if want else "r12g2-text", {"greeting": text})
        got = h.r.copy_details()
        check(outcome(v) == "result.done" and ("custom greeting" not in got) is want and
              ("HELLO (default)" in got) is want, f"Copy details for {text!r}: {outcome(v)}")
        check(want or "HI" not in got.split(), "Copy details: a custom greeting is not shown")
        h.close()


def _r3_refused_view():
    # 7. A refused ring: say what was read, not "not supported" and "not read"
    for model, hw, fw, ok in (("r09", None, "RT09CR2_3.00.02_260916", True),
                              ("r12", None, "RT11CR_1.00.09_260424", True),
                              ("r09", "RT09_V3.1", "RT09_3.00.10_240101", False)):
        folder = tempfile.mkdtemp(dir=TMPBASE)
        sc = happy(folder, model, "stock", DEFAULT_TARGET[model])
        sc["identify"] = [{"code": 14, "events": ident_events(model, "stock", hw=hw, fw=fw, supported=False,
                                                              shown_only=ok)}]
        h = H(model, script=sc, root=folder)
        v = h.details()
        check(v.hardware_ok is ok and v.model == (model if ok else None) and dict(v.firmware_label.fields) ==
              {"current": fw} and v.choices == () and not v.install_enabled,
              f"refused {fw}: {v.model} {v.hardware_ok} {v.firmware_label}")
        h.close()


def test_review3():
    """Review 3 (before the second 1.0.0 draft): each part failed on the runner before it."""
    for part in (_r3_greeting, _r3_notes, _r3_keep, _r3_start_again, _r3_other_ring, _r3_identity_reset,
                 _r3_hidden_ring, _r3_default_greeting_details, _r3_refused_view):
        try:
            part()
        except Exception as ex:                           # the other parts still run
            check(False, f"{part.__name__} raised {type(ex).__name__}: {ex}")


def test_no_bleak_in_window_process():
    blocker = (
        "import sys, importlib.abc\n"
        "B = ('bleak','winrt','bleak_winrt','CoreBluetooth','objc','Foundation','libdispatch','dbus_fast','dbus_next')\n"
        "class X(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if name.split('.')[0] in B or name.startswith('winrt'):\n"
        "            raise ImportError('blocked ' + name)\n"
        "sys.meta_path.insert(0, X())\n"
        f"sys.path.insert(0, {os.path.join(ROOT, 'tools')!r}); sys.path.insert(0, {HERE!r})\n"
        "from ringupdater import runner, journal, records, texts, startcheck\n"
        "try:\n    from ringupdater import window\nexcept ImportError as e:\n"
        "    if 'window' not in str(e): raise\n"
        "bad = [m for m in sys.modules if m.split('.')[0] in B or m.startswith('winrt')]\n"
        "sys.exit(1 if bad else 0)\n")
    r = subprocess.run([PY, "-I", "-B", "-c", blocker], capture_output=True, text=True, timeout=120)
    check(r.returncode == 0, f"window-side modules import without bleak ({r.returncode} {r.stderr[-300:]})")


def main():
    t0 = time.time()
    tests = [test_pure, test_gates, test_decide_tables, test_no_bleak_in_window_process, test_details_only, test_e2e,
             test_e2e_r12_texts, test_list_names, test_fields,
             test_identify_codes, test_preread_codes, test_build_codes, test_dryrun_codes, test_install_codes,
             test_check_codes, test_crash_restart, test_child_crash, test_stop, test_unexpected_blocks,
             test_confirm_rules, test_start_paths, test_tamper, test_a5_race, test_review2, test_review3]
    only = [a for a in sys.argv[1:] if a.startswith("test_")]
    for t in tests:
        if only and t.__name__ not in only:
            continue
        t1 = time.time()
        try:
            t()
        except Exception as ex:                           # a crashed test is a failure, the others still run
            import traceback
            traceback.print_exc()
            check(False, f"{t.__name__} raised {type(ex).__name__}: {ex}")
        print(f"{t.__name__}: {time.time() - t1:.0f} s", flush=True)
    try:
        fakebleak.assert_clean()
        check(True, "")
    except AssertionError as ex:
        check(False, f"guard: {ex}")
    shutil.rmtree(TMPBASE, ignore_errors=True)
    print(f"test_runner: {PASS[0]} passed, {len(FAIL)} failed, {time.time() - t0:.0f} s")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
