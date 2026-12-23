"""test_startcheck.py -- the start checks A1-A6 and the bundle rules (M5). Plain script: exit 0 = pass.

Bundle rules run on the real checkout (read-only) and on small synthetic trees in a temp folder. firmware_suspect
gets synthetic bytes only (fakering_py.synthetic_image); no firmware file is read.
"""
import contextlib
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("M5_REPO_ROOT") or os.path.dirname(HERE)   # mutate_runner: a copy
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)
import fakebleak                                            # noqa: E402

fakebleak.install()
import fakering_py                                          # noqa: E402
import knownbuilds                                          # noqa: E402
import models                                               # noqa: E402
import ringlink                                             # noqa: E402
import toolrun                                              # noqa: E402
from ringupdater import hostcheck, journal, records, startcheck     # noqa: E402

PASS, FAIL = [0], []


def check(cond, what):
    if cond:
        PASS[0] += 1
    else:
        FAIL.append(what)
        print("FAIL:", what)


def tree(files):
    root = tempfile.mkdtemp(prefix="m5-bundle-")
    for rel, body in files.items():
        path = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(body if isinstance(body, bytes) else body.encode())
    return root


def minimal():
    files = {rel: "" for rel in tuple(toolrun.TOOLS.values()) + startcheck.WINDOW_TOOLS}
    files.update({"tools/ringcheck.py": "import ringlink\n", "tools/ringupdate.py": "import ringlink\n",
                  "tools/ringlink.py": "import models\n", "tools/models.py": "", "build.py": "",
                  "tools/patches/a.patch": "x", "tools/ref/p2_dispatch_trace.txt": "x"})
    return files


def test_real_checkout():
    cl = startcheck.tool_closure(ROOT)
    files, lazy = (cl if isinstance(cl, tuple) else (cl, ()))
    names = {os.path.basename(f) for f in files}
    check({"ringcheck.py", "ringupdate.py", "ringlink.py", "models.py", "knownbuilds.py"} <= names,
          "closure holds the tools")
    check(not any(startcheck._test_only(os.path.splitext(n)[0]) for n in names), "closure has no test-only module")
    b = startcheck.bundle_files(ROOT)
    check(all(not x.endswith(startcheck.NEVER_SUFFIXES) for x in b), "no never-suffix file bundled")
    check(all(not any(part in startcheck.NEVER_PARTS for part in x.split("/")[:-1]) for x in b),
          "no file from data/out/rings/docs/firmware")
    check(not any(os.path.basename(x).startswith(startcheck.TEST_ONLY_PREFIX) for x in b), "no test file bundled")
    check(startcheck.verify_bundle(ROOT) == [], "the checkout verifies (no manifest, source)")
    # the window process's own tools imports are all bundled (else the frozen runner fails at start)
    probe = ("import sys, os\n"
             f"sys.path.insert(0, {os.path.join(ROOT, 'tools')!r}); sys.path.insert(0, {HERE!r})\n"
             "import fakebleak; fakebleak.install()\n"
             "from ringupdater import runner, ringscreen, journal, records, texts, startcheck\n"
             f"t = os.path.normcase({os.path.join(ROOT, 'tools')!r})\n"
             "print('\\n'.join(sorted(os.path.basename(m.__file__) for m in list(sys.modules.values())\n"
             "      if getattr(m, '__file__', None) and os.path.normcase(os.path.dirname(m.__file__)) == t)))\n")
    import subprocess
    r = subprocess.run([sys.executable, "-I", "-B", "-c", probe], capture_output=True, text=True, timeout=120)
    used = {f"tools/{n}" for n in r.stdout.split() if n.endswith(".py")} - {"tools/fakebleak.py"}
    check(r.returncode == 0 and used and used <= set(b), f"window-side tools imports bundled: {sorted(used - set(b))}")
    check(set(startcheck.WINDOW_TOOLS) <= set(b), "WINDOW_TOOLS bundled")


def test_rules():
    r = tree(minimal())
    check(startcheck.verify_bundle(r) == [], "minimal tree verifies")
    for name, extra in (("never suffix in patches", {"tools/patches/x.bin": b"x"}),
                        ("other suffix in patches", {"tools/patches/x.py": "x"}),
                        ("firmware text", {"tools/patches/x.txt": models.MAGIC}),
                        ("a never folder", {"tools/patches/out/x.patch": "x"}),
                        ("a firmware folder", {"tools/patches/firmware/x.txt": "x"}),
                        ("test-only import", {"tools/ringcheck.py": "import fakebleak\n", "tools/fakebleak.py": ""})):
        files = dict(minimal())
        files.update(extra)
        r = tree(files)
        probs = startcheck.verify_bundle(r)
        check(probs and "bundle rule" in probs[0], f"bundle rule: {name} -> {probs[:1]}")
    files = dict(minimal())
    files["tools/ringcheck.py"] = "import ringlink\ndef f():\n    import fakebleak\n"
    files["tools/fakebleak.py"] = ""
    check(startcheck.verify_bundle(tree(files)) == [], "a lazy test-only import is allowed (inside a function)")
    files["tools/patches/v1/withdrawn/draft.s"] = "mov r0, r0\n"
    check(startcheck.verify_bundle(tree(files)) == [], ".s data under patches allowed")
    # with a manifest
    r = tree(minimal())
    b = startcheck.bundle_files(r)
    man = {"v": 1, "flavor": "release", "files": {rel: hashlib.sha256(open(os.path.join(r, *rel.split("/")),
                                                                         "rb").read()).hexdigest() for rel in b}}
    check(startcheck.verify_bundle(r, man) == [], "manifest matches")
    m2 = json.loads(json.dumps(man))
    m2["files"][b[0]] = "0" * 64
    check(any("differs" in p for p in startcheck.verify_bundle(r, m2)), "a changed file")
    m3 = json.loads(json.dumps(man))
    m3["files"]["tools/extra.py"] = "0" * 64
    check(any("missing" in p for p in startcheck.verify_bundle(r, m3)), "a missing file")
    m4 = json.loads(json.dumps(man))
    del m4["files"][b[0]]
    check(any("not in the manifest" in p for p in startcheck.verify_bundle(r, m4)), "an unlisted file")
    for bad in (dict(man, v=2), dict(man, flavor="debug")):
        check(startcheck.verify_bundle(r, bad), f"bad manifest {bad.get('v')} {bad.get('flavor')}")
    # frozen: no manifest is a problem; extra .py under tools is a problem
    saved = toolrun.frozen
    toolrun.frozen = lambda: True
    try:
        check(startcheck.verify_bundle(r) != [], "frozen without a manifest")
        with open(os.path.join(r, "tools", "stray.py"), "w") as f:
            f.write("")
        probs = startcheck.verify_bundle(r, man)
        check(any("extra program file" in p for p in probs), "frozen: an extra .py")
        os.remove(os.path.join(r, "tools", "stray.py"))
        # M8: the rehearsal flavor's extra files (section 6) are allowed and hash-checked there, refused elsewhere
        fake = {"tools/fakebleak.py": "X = 1\n", "tools/fakering_ota.py": "Y = 2\n",
                "updater/rehearsal/rehearsal_main.py": "Z = 3\n"}
        for rel, body in fake.items():
            os.makedirs(os.path.dirname(os.path.join(r, *rel.split("/"))), exist_ok=True)
            with open(os.path.join(r, *rel.split("/")), "wb") as f:
                f.write(body.encode())
        rfiles = {rel: hashlib.sha256(body.encode()).hexdigest() for rel, body in fake.items()}
        reh = dict(json.loads(json.dumps(man)), flavor="rehearsal", rehearsal_files=rfiles)
        check(startcheck.verify_bundle(r, reh) == [], f"M8: a rehearsal copy with its files verifies: "
                                                      f"{startcheck.verify_bundle(r, reh)}")
        probs = startcheck.verify_bundle(r, dict(reh, flavor="release"))
        check(any("lists rehearsal files" in p for p in probs) and any("extra program file" in p for p in probs),
              f"M8: a release manifest with rehearsal files fails: {probs}")
        probs = startcheck.verify_bundle(r, man)
        check(sum("extra program file" in p for p in probs) == 2, f"M8: a release copy holding the fakes fails: {probs}")
        probs = startcheck.verify_bundle(r, dict(man, flavor="rehearsal"))
        check(any("lists no rehearsal files" in p for p in probs), "M8: a rehearsal manifest without its files fails")
        bad = dict(reh, rehearsal_files=dict(rfiles, **{"tools/fakebleak.py": "0" * 64}))
        check(any("differs" in p and "fakebleak" in p for p in startcheck.verify_bundle(r, bad)),
              "M8: a changed rehearsal file fails")
        bad = dict(reh, rehearsal_files=dict(rfiles, **{"tools/models.py": rfiles["tools/fakebleak.py"]}))
        check(any("may not list" in p for p in startcheck.verify_bundle(r, bad)),
              "M8: a release file listed as a rehearsal file fails")
        bad = dict(reh, rehearsal_files=dict(rfiles, **{"tools/sub/fakering_x.py": "0" * 64}))
        check(any("may not list" in p for p in startcheck.verify_bundle(r, bad)),
              "M8: a rehearsal pattern never crosses a folder")
        for rel in fake:
            os.remove(os.path.join(r, *rel.split("/")))
    finally:
        toolrun.frozen = saved
    os.makedirs(os.path.join(r, "updater", "build"))
    with open(os.path.join(r, "updater", "build", startcheck.MANIFEST_NAME), "w") as f:
        f.write("{not json")
    check(startcheck.verify_bundle(r) != [], "an unreadable manifest")


def test_firmware_suspect():
    img = fakering_py.synthetic_image("r09", 0x2400, seed=3)
    check(startcheck.firmware_suspect(img) is not None, "a synthetic image is suspect")
    check(startcheck.firmware_suspect(b"padding" + models.MAGIC + b"x") is not None, "wrapper magic")
    check(startcheck.firmware_suspect(b"x" + models.IMAGE_UUID) is not None, "image uuid")
    check(startcheck.firmware_suspect(b"ab\x0c\x00\x81\x09\x93\x27") is not None, "header signature")
    check(startcheck.firmware_suspect(b"plain text patch\n") is None, "text is fine")
    saved = startcheck._known_sha256
    startcheck._known_sha256 = lambda: {hashlib.sha256(b"known").hexdigest()}
    check(startcheck.firmware_suspect(b"known") is not None, "a known sha256")
    startcheck._known_sha256 = saved


def test_cleanup_and_run():
    tmp = tempfile.mkdtemp(prefix="m5-start-")
    p = records.paths(records.this_system(), env={"LOCALAPPDATA": tmp, "HOME": tmp})
    for n in ("a", "b"):
        os.makedirs(os.path.join(p.work_dir, n, "out"))
    with open(os.path.join(p.work_dir, "loose.bin"), "wb") as f:
        f.write(b"x")
    busy = [journal.JournalStatus("EE01", "x", "connecting", "busy", "r12", None, None)]
    check(startcheck.cleanup_work(p, busy) == (0, 0) and len(os.listdir(p.work_dir)) == 3,
          "A6 skipped while an install child holds a lock")
    check(startcheck.cleanup_work(p, []) == (3, 0) and not os.listdir(p.work_dir), "A6 deletes every leftover")
    saved = (hostcheck.os_floor, knownbuilds.self_check, startcheck.verify_bundle)
    try:
        hostcheck.os_floor = lambda s=None: hostcheck.Floor(False, "Windows 10", "Windows 11")
        rep = startcheck.run(p, system_name="windows")
        check(rep.blocked is not None and rep.blocked.id == "blocked.a2_floor" and
              dict(rep.blocked.fields)["need"] == "Windows 11", "A2 blocks with need and found")
        hostcheck.os_floor = lambda s=None: hostcheck.Floor(True, "x", "y")
        startcheck.verify_bundle = lambda root, manifest=None: ["a file differs from the manifest: x"]
        rep = startcheck.run(p, system_name="windows")
        check(rep.blocked is None and rep.damaged == ("a file differs from the manifest: x",), "A3 damaged")
        startcheck.verify_bundle = lambda root, manifest=None: []

        def boom(build_py=None):
            raise AssertionError("table")
        knownbuilds.self_check = boom
        rep = startcheck.run(p, system_name="windows")
        check(len(rep.damaged) == 1 and "known-build table" in rep.damaged[0], "A4 any exception -> damaged")
        knownbuilds.self_check = lambda build_py=None: None
        journal.write(p, "EE01", "new", model="r12", sequence="a" * 32)
        rec = ringlink.journal_load(journal.path_for(p, "EE01"))
        rec["state"] = "05_pending"
        ringlink.journal_save(journal.path_for(p, "EE01"), rec)
        os.makedirs(os.path.join(p.work_dir, "c"))
        rep = startcheck.run(p, system_name="windows")
        check(rep.damaged == () and rep.journals[0].cls == "check_first" and rep.cleaned == 1, "A5 + A6 in run")
    finally:
        hostcheck.os_floor, knownbuilds.self_check, startcheck.verify_bundle = saved
    # A1 instance lock
    with startcheck.instance_lock(p) as blocked:
        check(blocked is None, "A1 first instance runs")
        res = {}

        def second():
            with startcheck.instance_lock(p) as b2:
                res["b"] = b2
        th = threading.Thread(target=second)
        th.start()
        th.join()
        b2 = res.get("b")
        check(b2 is not None and b2.id in ("blocked.a1_running", "blocked.a1_lock"), f"A1 second blocked {b2}")
    saved = hostcheck.single_instance

    @contextlib.contextmanager
    def cannot(folder):
        raise hostcheck.HostError("A1", "The instance lock cannot be locked.")
        yield
    hostcheck.single_instance = cannot
    try:
        with startcheck.instance_lock(p) as b3:
            check(b3 is not None and b3.id == "blocked.a1_lock", "A1 lock problem")
    finally:
        hostcheck.single_instance = saved
    shutil.rmtree(tmp, ignore_errors=True)


def main():
    test_real_checkout()
    test_rules()
    test_firmware_suspect()
    test_cleanup_and_run()
    print(f"test_startcheck: {PASS[0]} passed, {len(FAIL)} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
