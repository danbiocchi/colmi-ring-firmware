"""test_rehearsal.py -- the M8 rehearsal's emulated rings and entry (updater/rehearsal). Plain script: exit 0 = pass.

    python -I -B updater/test_rehearsal.py [--r09-stock R09.bin] [--r12-stock R12.bin]

Part 1 (no firmware, runs on CI): the entry refuses to start without a world, refuses the self-test, the world file
and state folder rules, README rule 1 for synthetic images, the guard in every rehearsal process.
Part 2 (only with the vendor stock files; else a SKIP line): the real runner, its children started as
rehearsal_main.py --tool NAME (as the frozen rehearsal program starts them), the real build.py, and the vendor's own
update code in the emulator. R09: stock -> 1.1 through the stock update code, 1.1 -> h1 through 1.1's own update
code, h1 -> 1.1 with a custom name through h1's, then the named build's update code is refused (not emulated,
nothing sent). R12:
stock -> r12g2 with a greeting through the stock update code. Each ends with the runner's own read-back check.
The world and its state live in a temp folder; the stock files are only read. No Bluetooth: fakebleak's guard in
every process.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("M5_REPO_ROOT") or os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "rehearsal"))
import fakebleak                                            # noqa: E402

fakebleak.install()
import asyncio                                              # noqa: E402
import contextlib                                           # noqa: E402
import json                                                 # noqa: E402
import queue                                                # noqa: E402
import shutil                                               # noqa: E402
import subprocess                                           # noqa: E402
import tempfile                                             # noqa: E402
import time                                                 # noqa: E402

import knownbuilds                                          # noqa: E402
import models                                               # noqa: E402
import rehearsal_ring                                       # noqa: E402
import toolrun                                              # noqa: E402
from ringupdater import hostcheck, journal, records, ringscreen, runner, startcheck     # noqa: E402

PY = sys.executable
MAIN = os.path.join(HERE, "rehearsal", "rehearsal_main.py")
PASS, FAIL = [0], []


def check(cond, what):
    if cond:
        PASS[0] += 1
    else:
        FAIL.append(what)
        print("FAIL:", what, flush=True)


def arg(name):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv[:-1] else None


def run_main(args, world=None, stdin=""):
    env = {k: v for k, v in os.environ.items() if k != rehearsal_ring.WORLD_ENV}
    if world is not None:
        env[rehearsal_ring.WORLD_ENV] = world
    return subprocess.run([PY, "-I", "-B", MAIN] + list(args), env=env, input=stdin, capture_output=True, text=True,
                          timeout=300, cwd=ROOT)


# ------------------------------------------------------------------------------------------ part 1
def part1(tmp):
    print("== part 1: entry, world rules, README rule 1 (no firmware)")
    r = run_main(["--tool", "ringcheck.py", "--phase", "I", "--session-stdin"])
    check(r.returncode == 3 and "COLMI_RING_REHEARSAL_WORLD" in r.stderr, f"no world: nothing starts ({r.returncode})")
    r = run_main(["--self-test"], world=os.path.join(tmp, "none.json"))
    check(r.returncode == 2 and "release copy" in r.stderr, "the self-test is refused in the rehearsal")
    r = run_main(["--tool", "ringcheck.py"], world="relative.json")
    check(r.returncode == 3 and "absolute path of a world file" in r.stderr, "a relative world path is refused")
    r = run_main(["--version"])
    check(r.returncode == 0 and "Colmi Ring Updater source" in r.stdout, f"--version needs no world: {r.stdout!r}")
    r = run_main(["--check-emulator"])
    check(r.returncode == 0 and "the emulator works" in r.stderr,
          f"--check-emulator: {r.returncode} {r.stderr[-200:]!r}")
    # the build step that clears Control Flow Guard: one flag, rehearsal files only
    import struct
    import allow_emulator
    pe = bytearray(b"MZ" + bytes(0x3A) + struct.pack("<I", 0x80) + bytes(0x40) + b"PE" + bytes(200))
    struct.pack_into("<H", pe, 0x80 + 24, 0x20B)
    struct.pack_into("<H", pe, 0x80 + 24 + 70, 0xC160)
    out = allow_emulator.clear(bytes(pe))
    check(struct.unpack_from("<H", out, 0x80 + 24 + 70)[0] == 0x8160 and sum(a != b for a, b in zip(pe, out)) == 1,
          "allow_emulator: clears that flag and nothing else")
    release = os.path.join(tmp, "ColmiRingUpdater.exe")
    with open(release, "wb") as f:
        f.write(pe)
    with contextlib.redirect_stderr(open(os.devnull, "w")):
        check(allow_emulator.main([release]) == 2, "allow_emulator: a release file is refused")
    with open(release, "rb") as f:
        check(f.read() == bytes(pe), "allow_emulator: the release file is unchanged")
    bad = os.path.join(tmp, "bad.json")
    state = os.path.join(tmp, "state")
    os.makedirs(state)
    for label, why, spec in (
            ("a wrong version", "not a version 1", {"v": 2, "state": state, "rings": []}),
            ("no rings", "1 to 4 rings", {"v": 1, "state": state, "rings": []}),
            ("a relative state folder", "existing absolute folder", {"v": 1, "state": "state", "rings": [{}]}),
            ("a missing state folder", "existing absolute folder",
             {"v": 1, "state": os.path.join(tmp, "nowhere"), "rings": [{}]}),
            ("a state folder in the program", "inside the program", {"v": 1, "state": ROOT, "rings": [{}]}),
            ("an address that is not the synthetic form", "synthetic", {"v": 1, "state": state, "rings": [
                {"model": "r09", "address": "AA-BB-CC-DD-EE-09", "file": "a.inflash", "stock": bad}]}),
            ("a flash file outside the state folder", "plain *.inflash name", {"v": 1, "state": state, "rings": [
                {"model": "r09", "address": "AA:BB:CC:DD:EE:09", "file": "../a.inflash", "stock": bad}]}),
            ("a stock file that is not the vendor's", "not the vendor's stock", {"v": 1, "state": state, "rings": [
                {"model": "r12", "address": "AA:BB:CC:DD:EE:12", "file": "a.inflash", "stock": bad}]}),
            ("an unknown model", "unknown model", {"v": 1, "state": state, "rings": [
                {"model": "r10", "address": "AA:BB:CC:DD:EE:10", "file": "a.inflash", "stock": bad}]})):
        with open(bad, "w", encoding="utf-8") as f:
            json.dump(spec, f)
        try:
            rehearsal_ring.Session(bad)
            check(False, f"world: {label} is refused")
        except rehearsal_ring.WorldError as ex:
            check(why in str(ex), f"world: {label} is refused for its reason ({ex})")
        r = run_main(["--tool", "ringcheck.py", "--phase", "I", "--session-stdin"], world=bad)
        check(r.returncode == 3 and "cannot be used" in r.stderr and why in r.stderr,
              f"entry: {label} -> exit 3 ({r.returncode}, {r.stderr.strip()[-120:]})")
    fake_stock = os.path.join(tmp, "not-stock.bin")
    with open(fake_stock, "wb") as f:
        f.write(b"\0" * 4096)
    for label, out, st, stocks in (("a relative world path", "w.json", state, {"r09": fake_stock}),
                                   ("a world inside the program", os.path.join(ROOT, "w.json"), state,
                                    {"r09": fake_stock}),
                                   ("no stock file", os.path.join(tmp, "w.json"), state, {}),
                                   ("a file that is not the stock firmware", os.path.join(tmp, "w.json"), state,
                                    {"r12": fake_stock})):
        try:
            rehearsal_ring.make_world(out, st, stocks)
            check(False, f"make-world: {label} is refused")
        except rehearsal_ring.WorldError:
            check(True, "")
    check(not os.path.exists(os.path.join(ROOT, "w.json")), "make-world wrote nothing into the program")
    # README rule 1 on synthetic images: never admitted
    import fakering_py
    for model in ("r09", "r12"):
        img = fakering_py.inflash_of(fakering_py.synthetic_image(model))
        check(rehearsal_ring.not_admitted(model, img) is not None, f"{model}: a synthetic image is never emulated")
    # the R12 rule never depends on the R09 list and vice versa
    check("vendor's own code" in rehearsal_ring.not_admitted("r12", b"\xff" * 0x400), "r12: vendor code only")
    check("README rule 1" in rehearsal_ring.not_admitted("r09", b"\xff" * 0x400), "r09: README rule 1")
    # the advertised name is the one in the ring's name slot, on both models (what a check after a new name looks for)
    addr = "AA:BB:CC:DD:EE:12"
    for model, stock in (("r09", "COLMI Ring 2"), ("r12", "COLMI R12_EE12")):
        slot = knownbuilds.text_slot(model, "name")
        at = slot.address - models.IMAGE_BASE
        for raw, want in ((slot.default, stock), (b"Blue Band".ljust(len(slot.default), b"\0"), "Blue Band"),
                          (bytes(len(slot.default)), stock), (b"\xff" * len(slot.default), stock)):
            got = rehearsal_ring.adv_name(model, bytes(at) + raw + bytes(64), addr)
            check(got == want, f"{model}: name slot {raw!r} advertises {got!r}")
    # from source the window's children go through the rehearsal entry too (never a bare tool with real bleak)
    import rehearsal_main
    saved = toolrun.command
    try:
        rehearsal_main.route_children()
        cmd = toolrun.command("ringupdate.py", ["--model", "r09", "--session-stdin"])
        check(cmd[3:6] == [MAIN, "--tool", "ringupdate.py"] or os.path.samefile(cmd[3], MAIN) and cmd[4:6] == [
            "--tool", "ringupdate.py"], f"source: children start through rehearsal_main ({cmd[:6]})")
        try:
            toolrun.command("fwupdate.py", [])
            check(False, "source: the allow-list still holds")
        except toolrun.ToolError:
            check(True, "")
    finally:
        toolrun.command = saved
    # the program's own folder moves into the world's state folder
    saved_env = {k: os.environ.get(k) for k in ("LOCALAPPDATA", "HOME", "XDG_STATE_HOME")}
    try:
        rehearsal_main.own_folder(state)
        check(records.root_for().startswith(os.path.join(state, "program")), "the program's folder is the world's")
    finally:
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    # every rehearsal process installs the guard first; a release file never names the world variable
    with open(MAIN, encoding="utf-8") as f:
        body = f.read()
    check(body.index("fakebleak.install()") < body.index("from ringupdater import"), "entry: the guard comes first")
    for rel in ("updater/ringupdater/__main__.py", "updater/ringupdater/runner.py", "tools/toolrun.py"):
        with open(os.path.join(ROOT, *rel.split("/")), encoding="utf-8") as f:
            check(rehearsal_ring.WORLD_ENV not in f.read(), f"{rel} never reads the rehearsal world variable")


# ------------------------------------------------------------------------------------------ part 2
HOST = {"restart": "none"}


@contextlib.contextmanager
def no_awake(system_name=None):
    yield


class FastClock(runner.Clock):
    """The runner's waits (after 05: 20 s R09, 45 s R12) at 1/10 of their length; the emulator runs at its own pace."""

    def scale(self, seconds):
        return seconds * 0.1


class Harness:
    def __init__(self, world, tmp):
        self.world, self.paths = world, records.paths(records.this_system(), env={"LOCALAPPDATA": tmp, "HOME": tmp})
        os.environ[rehearsal_ring.WORLD_ENV] = world        # as the person sets it before starting the program
        toolrun.command = self.command
        rep = startcheck.StartReport(None, (), tuple(journal.scan(self.paths)), 0, 0,
                                     records.AppInfo("0.0.0", "r" * 40, "rehearsal", None, None, True))
        self.r = runner.Runner(self.paths, system_name="windows", report=rep)
        self.r.start()
        self.seen = []
        self.wait(runner.FindView, runner.BlockedView, runner.WaitView)

    def command(self, name, args):
        return [PY, "-I", "-B", MAIN, "--tool", name] + list(args)

    def wait(self, *classes, timeout=900):
        end = time.time() + timeout
        while time.time() < end:
            try:
                ev = self.r.events.get(timeout=0.5)
            except queue.Empty:
                continue
            self.seen.append(ev)
            if ev.type == "screen" and isinstance(ev.view, classes):
                if isinstance(ev.view, runner.FindView) and ev.view.busy:
                    continue
                return ev.view
        raise AssertionError(f"timeout waiting for {[c.__name__ for c in classes]}")

    def update(self, key, choice, given=None):
        """Find, pick the ring whose key is `key`, choose, install, confirm; the result view."""
        self.r.find()
        v = self.wait(ringscreen.DetailsView, runner.FindView, runner.ListView)
        assert isinstance(v, ringscreen.DetailsView) and v.key == key, v
        if choice != v.selected:
            assert choice in [c.build for c in v.choices if c.enabled], (choice, v.choices)
            self.r.choose_target(choice)
            v = self.wait(ringscreen.DetailsView)
        for kind, text in (given or {}).items():
            self.r.set_text(kind, text)
            v = self.wait(ringscreen.DetailsView)
        if not v.install_enabled:
            return v
        self.r.install()
        c = self.wait(runner.ConfirmView)
        if c.blocking is not None:
            return c
        self.r.confirm_install(frozenset(c.ticks))
        return self.wait(runner.ResultView)

    def close(self):
        self.r.shutdown()


def ring_now(world, i):
    s = rehearsal_ring.Session(world)
    return s.rings[i].py.app_image(), s._meta(i)


def outcome(v):
    return getattr(v, "outcome", type(v).__name__)


def part2(tmp, stocks):
    print(f"== part 2: the runner against emulated rings ({', '.join(sorted(stocks))})")
    hostcheck.restart_state = lambda system_name=None: HOST["restart"]
    hostcheck.power_ok = lambda minimum, system_name=None: hostcheck.Power(True, None, True)
    hostcheck.keep_awake = no_awake
    runner.CLOCK = FastClock()
    for model in sorted(stocks):                            # one world per model: one ring found, no list
        world, state = os.path.join(tmp, model, "world.json"), os.path.join(tmp, model, "rings")
        os.makedirs(os.path.dirname(world), exist_ok=True)
        rehearsal_ring.make_world(world, state, {model: stocks[model]})
        h = Harness(world, os.path.join(tmp, model, "app"))
        try:
            (r09 if model == "r09" else r12)(h, world)
        finally:
            h.close()


def r09(h, world):
    i, key = 0, "EE09"
    steps = (("v11", None, "v11", "stock", "stock -> 1.1 through the stock update code"),
             ("h1", None, "h1", "v11", "1.1 -> h1 through 1.1's own update code (the path T5 tests on a ring)"),
             ("v11", {"name": "Rehearsal 9"}, "v11-named", "h1", "h1 -> 1.1 named Rehearsal 9 through h1's update code"))
    for choice, given, want, receiver, label in steps:
        t0 = time.time()
        v = h.update(key, choice, given)
        app, meta = ring_now(world, i)
        m = knownbuilds.identify("r09", app)
        check(outcome(v) == "result.done", f"R09 {label}: done ({outcome(v)}, {time.time() - t0:.0f} s)")
        check(m is not None and m.build.key == want and
              (given is None or dict(m.texts) == {"name": given["name"].encode().ljust(16, b"\0")}),
              f"R09 {label}: the ring holds {want}")
        check(any(f"vendor's update code of {receiver} runs" in n for n in meta.get("notes", [])),
              f"R09 {label}: {receiver}'s update code received it")
    # the named build's update code is not emulated (README rule 1): the ring refuses, nothing is sent
    s = rehearsal_ring.Session(world)
    ring = s.rings[i]

    async def try_named():
        await ring.connect()
        try:
            await ring.subscribe(fakebleak.OTA_NOTIFY, lambda d: None)
            return False
        except ConnectionError:
            return not ring.connected
    check(asyncio.run(try_named()), "R09 named build: its update code is refused, the link drops")
    check(rehearsal_ring._sha(ring.py.app_image()) == rehearsal_ring._sha(app), "R09 named: nothing changed")


def r12(h, world):
    i, key = 0, "EE12"
    t0 = time.time()
    v = h.update(key, "r12g2", {"greeting": "HI 2026", "name": "Rehearsal R12"})
    app, meta = ring_now(world, i)
    m = knownbuilds.identify("r12", app)
    check(outcome(v) == "result.done", f"R12 stock -> r12g2 HI 2026, named: done ({outcome(v)}, "
                                       f"{time.time() - t0:.0f} s)")
    check(m is not None and m.build.key == "r12g2-text-named" and
          m.texts["name"] == b"Rehearsal R12".ljust(20, b"\0"), "R12: the ring holds r12g2 with its own greeting and name")
    check(rehearsal_ring.adv_name("r12", app, "AA:BB:CC:DD:EE:12") == "Rehearsal R12", "R12: it advertises that name")
    check(any("vendor's update code of stock" in n for n in meta.get("notes", [])),
          "R12: the stock update code received it")


def main():
    tmp = tempfile.mkdtemp(prefix="test-rehearsal-")
    try:
        part1(tmp)
        stocks = {m: arg(f"--{m}-stock") for m in ("r09", "r12") if arg(f"--{m}-stock")}
        if stocks:
            part2(os.path.join(tmp, "p2"), stocks)
        else:
            print("SKIP part 2: no vendor stock file given (--r09-stock / --r12-stock)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    fakebleak.assert_clean()
    print(f"test_rehearsal: {PASS[0]} passed, {len(FAIL)} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
