"""test_toolrun.py -- tests of toolrun.py (child processes, output root, frozen entry) and of build.py's own gates
(E1-E4) through it, from source. No ring, no Bluetooth (fakebleak's guard is installed first), no firmware file:
every image here is a few synthetic bytes, every folder a temp folder that is deleted afterwards. The frozen app is
only simulated here (sys.frozen); the real frozen runs are the M7 self-test and the M8 rehearsal.

    python -I -B tools/test_toolrun.py

  c  command(): the allow-list, source and (simulated) frozen argv, $APPIMAGE on Linux, no shell
  o  out_root() / child_env(): default, absolute only, never inside a data or firmware folder or the bundle (E2),
     also through a link or in other case; frozen without an output root refused, PYINSTALLER_RESET_ENVIRONMENT for
     frozen children on every system; the builders' own data/ refusal (E2), also through a link
  p  run_tool / run_tool_wait with a fake tool (toolrun.command replaced in this process, interfaces.md 5.4): one
     JSON line on stdin, stdin left open, stderr merged, the exit code, the output root passed, the timeout kills
     (also when a grandchild keeps the pipe open), detach = own process group / session / console, out of the
     window's job (a job that refuses the breakaway: started again inside it), cwd
  j  Windows, real processes: a stand-in window in a KILL_ON_JOB_CLOSE job starts a detached child; the job is
     closed: the child outlives it when the job allows breakaway, and still starts (and ends with it) when not
  d  dispatch(): the frozen entry runs a tool in this process and returns its exit code
  b  build.py through toolrun: E1 stock refused, E2 output folder refused, E4 name and greeting refused, all before
     any builder runs; in this process with fake builders: E2 a builder that fails, cannot start or writes no image
     stops the chain, E3 a published mismatch (or a step without a value) stops the chain at once, E4 two builds that
     differ stop, a named build runs its builder twice, a name or greeting starting with "-" stays one value
     --events (in this process, ringlink.Events recorded): the event order and fields of interfaces.md 4.3
  e  build.py --events in a child with the real ringlink.Events: every stdout line is one JSON event
  m  r09_find.mask: an address on screen keeps its last two bytes only
Exit 0 = every check passed.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)            # -I implies -P
import fakebleak
fakebleak.install()

import contextlib, hashlib, io, json, shutil, subprocess, tempfile, time    # noqa: E402
import toolrun                      # noqa: E402
import r09_find                     # noqa: E402

REPO = os.path.dirname(HERE)
FAILS = []
COUNT = [0]


def check(cond, msg):
    COUNT[0] += 1
    print(f"[{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        FAILS.append(msg)


def raises(fn, exc=toolrun.ToolError):
    try:
        fn()
    except exc as e:
        return str(e) or type(e).__name__
    return None


@contextlib.contextmanager
def patched(obj, **values):
    """Set attributes for the block; attributes that did not exist are removed again."""
    old = {k: getattr(obj, k) for k in values if hasattr(obj, k)}
    for k, v in values.items():
        setattr(obj, k, v)
    try:
        yield
    finally:
        for k in values:
            if k in old:
                setattr(obj, k, old[k])
            else:
                delattr(obj, k)


@contextlib.contextmanager
def env(**values):
    """Set (str) or remove (None) environment variables for the block."""
    old = {k: os.environ.get(k) for k in values}
    for k, v in values.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    try:
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def frozen_app(bundle):
    """Simulate the PyInstaller app: sys.frozen and sys._MEIPASS (the real frozen runs are M7 / M8)."""
    return patched(sys, frozen=True, _MEIPASS=bundle)


# ------------------------------------------------------------------------------------------------ c
def part_c(tmp):
    print("\n== c: command()")
    out = os.path.join(tmp, "o", "out")
    with env(COLMI_RING_OUT=out):
        check(toolrun.shown(os.path.join(out, "r12", "x.bin")).replace("\\", "/") == "out/r12/x.bin",
              "shown: a path under the output root reads out/...")
        if sys.platform == "win32":
            other = ("Y:" if os.path.splitdrive(out)[0].upper() == "Z:" else "Z:") + "\\elsewhere\\x.bin"
            check(toolrun.shown(other) == other, f"shown: a path on another drive is shown whole, no error ({other})")
    for name, rel in toolrun.TOOLS.items():
        if name.startswith("build_"):
            with open(os.path.join(REPO, *rel.split("/")), encoding="utf-8") as f:
                check("os.path.relpath(" not in f.read(), f"{name}: prints paths with toolrun.shown, never "
                                                          f"os.path.relpath (raises across drives on Windows)")
    for name, rel in toolrun.TOOLS.items():
        p = os.path.join(REPO, *rel.split("/"))
        check(rel.endswith(".py") and ".." not in rel and os.path.basename(rel) == name and os.path.isfile(p),
              f"TOOLS {name} -> {rel}: a repo file")
    cmd = toolrun.command("build_v11.py", ["--in", "a b.bin"])
    check(cmd == [sys.executable, "-I", "-B", os.path.join(REPO, "tools", "build_v11.py"), "--in", "a b.bin"],
          f"source: [python, -I, -B, <repo>/tools/build_v11.py, args...] ({cmd[1:3]})")
    check(toolrun.command("build.py", [])[3] == os.path.join(REPO, "build.py"), "source: build.py at the repo root")
    check(raises(lambda: toolrun.command("fwupdate.py", [])) is not None, "a repo tool outside TOOLS is refused")
    check(raises(lambda: toolrun.command("../build.py", [])) is not None, "a path is not a tool name")
    check(raises(lambda: toolrun.command("build.py", ["--out", 5])) is not None, "a non-string argument is refused")
    bundle = os.path.join(tmp, "bundle")
    os.makedirs(bundle)
    with frozen_app(bundle), env(APPIMAGE=None):
        check(toolrun.command("ringcheck.py", ["--phase", "I"]) == [sys.executable, "--tool", "ringcheck.py",
                                                                  "--phase", "I"],
              "frozen: [app, --tool, name, args...]")
        check(toolrun.repo_root() == os.path.abspath(bundle), "frozen: repo_root() is the bundle (sys._MEIPASS)")
        check(raises(lambda: toolrun.command("x.py", [])) is not None, "frozen: a name outside TOOLS is refused")
    image = os.path.join(tmp, "Colmi.AppImage")
    open(image, "wb").close()
    with frozen_app(bundle), patched(sys, platform="linux"), env(APPIMAGE=image):
        check(toolrun.command("build.py", [])[:2] == [image, "--tool"], "frozen Linux: children start as $APPIMAGE")
    with frozen_app(bundle), patched(sys, platform="linux"), env(APPIMAGE="relative.AppImage"):
        check(raises(lambda: toolrun.command("build.py", [])) is not None,
              "frozen Linux: an $APPIMAGE that is not an absolute file is refused")
    with frozen_app(bundle), patched(sys, platform="win32"), env(APPIMAGE=image):
        check(toolrun.command("build.py", [])[0] == sys.executable, "frozen Windows: $APPIMAGE is ignored")


# ------------------------------------------------------------------------------------------------ o
def part_o(tmp):
    print("\n== o: out_root() and child_env() (E2)")
    with env(COLMI_RING_OUT=None):
        check(toolrun.out_root() == os.path.join(REPO, "out"), "source default: <repo>/out")
    good = os.path.join(tmp, "work", "out")
    with env(COLMI_RING_OUT=good + os.sep):
        check(toolrun.out_root() == os.path.normpath(good), "COLMI_RING_OUT is used, normalised")
    for bad, why in (("relative/out", "a relative path"), (os.path.join(tmp, "data", "out"), "inside data/"),
                     (os.path.join(tmp, "Data", "x"), "inside Data/ (any case)"),
                     (os.path.join(tmp, "firmware"), "a firmware folder"),
                     (os.path.join(tmp, "a", "FIRMWARE", "b"), "inside FIRMWARE/")):
        with env(COLMI_RING_OUT=bad):
            check(raises(toolrun.out_root) is not None, f"out_root refuses {why}")
        check(raises(lambda: toolrun.child_env(bad)) is not None, f"child_env refuses {why}")
    check(toolrun.child_env(good)[toolrun.OUT_ENV] == os.path.normpath(good), "child_env(out) sets COLMI_RING_OUT")
    with env(COLMI_RING_OUT=None):
        e = toolrun.child_env()
        check(toolrun.OUT_ENV not in e and toolrun.RESET_ENV not in e,
              "source child_env(): no output root added, no PyInstaller reset")
    bundle = os.path.join(tmp, "bundle2")
    os.makedirs(bundle)
    with frozen_app(bundle):
        with env(COLMI_RING_OUT=None):
            check(raises(toolrun.out_root) is not None, "frozen without COLMI_RING_OUT: refused (no default)")
            check(toolrun.child_env()[toolrun.RESET_ENV] == "1", "frozen child_env(): PYINSTALLER_RESET_ENVIRONMENT=1")
        with env(COLMI_RING_OUT=os.path.join(bundle, "out")):
            check(raises(toolrun.out_root) is not None, "frozen: an output root inside the bundle is refused")
        with env(COLMI_RING_OUT=good):
            check(toolrun.out_root() == os.path.normpath(good), "frozen: an output root outside the bundle is used")
        check(toolrun._child_cwd() == os.path.expanduser("~"), "frozen: children never start inside the bundle")
    check(toolrun._child_cwd() == REPO, "source: children start in the repo root")
    for system in ("linux", "darwin", "win32"):
        with frozen_app(bundle), patched(sys, platform=system), env(COLMI_RING_OUT=None, APPIMAGE=None):
            check(toolrun.child_env()[toolrun.RESET_ENV] == "1",
                  f"frozen on {system}: every child gets PYINSTALLER_RESET_ENVIRONMENT=1")
    with frozen_app(bundle), env(COLMI_RING_OUT=os.path.join(bundle.upper(), "out")):
        check(raises(toolrun.out_root) is not None, "frozen: the bundle spelled in other case is refused too")
    with patched(toolrun.os.path, normcase=lambda p: p):                # a system whose normcase keeps the case
        check(toolrun._inside(os.path.join(os.sep + "APP", "Bundle", "out"), os.path.join(os.sep + "app", "bundle")),
              "_inside ignores case even where normcase keeps it (macOS folders usually ignore case)")
    part_o_links(tmp)


def make_link(link, target):
    """A folder link (Windows junction, else symlink); False when this system cannot make one."""
    try:
        if sys.platform == "win32":
            import _winapi
            _winapi.CreateJunction(target, link)
        else:
            os.symlink(target, link, target_is_directory=True)
    except (OSError, AttributeError, ImportError):
        return False
    return True


def part_o_links(tmp):
    import build_named, build_v1, build_v11
    builders = (("build_v1", build_v1._refuse_data), ("build_v11", build_v11.refuse_data),
                ("build_named", build_named.refuse_data))
    for mod, fn in builders:
        check(raises(lambda: fn(os.path.join(tmp, "a", "Data", "x.bin")), SystemExit) is not None,
              f"{mod}: refuses to write under a Data/ folder (any case) (E2)")
        check(raises(lambda: fn(os.path.join(tmp, "a", "out", "x.bin")), SystemExit) is None,
              f"{mod}: writes outside a data/ folder")
    target = os.path.join(tmp, "data", "firmware")
    os.makedirs(target)
    link = os.path.join(tmp, "innocent")
    if not make_link(link, target):
        check(False, "a folder link could be made for the link checks")
        return
    with env(COLMI_RING_OUT=os.path.join(link, "out")):
        check(raises(toolrun.out_root) is not None, "out_root refuses a link that leads into data/firmware (E2)")
    for mod, fn in builders:
        check(raises(lambda: fn(os.path.join(link, "x.bin")), SystemExit) is not None,
              f"{mod}: refuses a path through a link into data/ (E2)")
    os.rmdir(link) if sys.platform == "win32" else os.unlink(link)


# ------------------------------------------------------------------------------------------------ p
FAKE = '''import json, os, sys, time
mode = sys.argv[1]
if mode == "echo":
    session = json.loads(sys.stdin.readline())
    print(json.dumps({"type": "got", "session": session, "out": os.environ.get("COLMI_RING_OUT"), "cwd": os.getcwd(),
                      "args": sys.argv[2:]}), flush=True)
    print("a line on stderr", file=sys.stderr, flush=True)
    print(json.dumps({"type": "second", "line": sys.stdin.readline()}), flush=True)
    sys.exit(7)
if mode == "sleep":
    time.sleep(120)
if mode == "eof":
    print(json.dumps({"type": "stdin", "data": sys.stdin.read()}))
if mode == "outlive":                       # part j: note the pid, live 4 s, then say done
    with open(sys.argv[2], "w") as f:
        f.write(str(os.getpid()))
    time.sleep(4)
    with open(sys.argv[3], "w") as f:
        f.write("done")
if mode == "grandchild":
    import subprocess
    g = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(40)"], stdout=sys.stdout)
    with open(sys.argv[2], "w") as f:
        f.write(str(g.pid))
    time.sleep(120)
'''


class Recorder:
    """subprocess.Popen stand-in that records its arguments (no process)."""
    calls = []

    def __init__(self, cmd, **kw):
        Recorder.calls.append((cmd, kw))
        self.stdin = io.StringIO()


def part_p_breakaway():
    """detach on Windows (simulated on any system, no process): a job that refuses the breakaway gets the child
    without that flag; any other start error is not retried."""
    group, hidden, away = toolrun.CREATE_NEW_PROCESS_GROUP, toolrun.CREATE_NO_WINDOW, toolrun.CREATE_BREAKAWAY_FROM_JOB
    check((group, hidden, away) == (0x200, 0x08000000, 0x01000000) and all(
        getattr(subprocess, n, v) == v for n, v in (("CREATE_NEW_PROCESS_GROUP", group),
                                                    ("CREATE_NO_WINDOW", hidden),
                                                    ("CREATE_BREAKAWAY_FROM_JOB", away))),
          "toolrun's Windows flag values equal subprocess's")

    class Refusing(Recorder):
        error = None

        def __init__(self, cmd, **kw):
            super().__init__(cmd, **kw)
            if kw.get("creationflags", 0) & away and Refusing.error is not None:
                raise Refusing.error
    class Denied(PermissionError):         # what CreateProcess gives for a refused breakaway (on any system here)
        winerror = toolrun.ERROR_ACCESS_DENIED

    class Missing(FileNotFoundError):
        winerror = 2
    for error, retried, what in ((Denied(13, "denied"), True, "ERROR_ACCESS_DENIED"),
                                 (Missing(2, "missing"), False, "another start error")):
        Recorder.calls, Refusing.error = [], error
        with patched(subprocess, Popen=Refusing), patched(sys, platform="win32"):
            err = raises(lambda: toolrun.run_tool("ringupdate.py", ["--model", "r12"], detach=True), OSError)
        flags = [kw.get("creationflags") for _c, kw in Recorder.calls]
        if retried:
            check(err is None and flags == [group | hidden | away, group | hidden],
                  f"a job without breakaway ({what}): started again in the job, same group and console ({flags})")
        else:
            check(err is not None and flags == [group | hidden | away], f"{what} is not retried ({flags})")
    Recorder.calls, Refusing.error = [], Denied(13, "denied")
    with patched(subprocess, Popen=Refusing), patched(sys, platform="linux"):
        toolrun.run_tool("ringupdate.py", ["--model", "r12"], detach=True)
        toolrun.run_tool("ringcheck.py", ["--phase", "I"])
    (_c1, kw1), (_c2, kw2) = Recorder.calls
    check(kw1.get("start_new_session") is True and "creationflags" not in kw1 and kw2.get("start_new_session") is None,
          "POSIX (simulated): start_new_session for a detached child only, no Windows flags")


def part_x(tmp):
    """d (M7 follow-up): a Linux AppImage without FUSE (extract-and-run, simulated on any system, no process). The
    detached install child runs from its own unpacked copy (own TMPDIR, no NO_CLEANUP), so the window's exit cannot
    delete its files; other children and FUSE mode are unchanged; no private folder means no start (fail closed)."""
    print("\n== x: AppImage extract-and-run")
    app = os.path.join(tmp, "x", "ColmiRingUpdater.AppImage")
    os.makedirs(os.path.dirname(app), exist_ok=True)
    with open(app, "wb") as f:
        f.write(b"\x7fELF")
    shared = os.path.join(tmp, "x", "appimage_extracted_0123abcd", "ColmiRingUpdater", "_internal")
    fused = os.path.join(tmp, "x", ".mount_ColmiRabc", "ColmiRingUpdater", "_internal")
    for d in (shared, fused):
        os.makedirs(d, exist_ok=True)

    def starts(bundle, **e):
        Recorder.calls = []
        with patched(subprocess, Popen=Recorder), patched(sys, platform="linux"), frozen_app(bundle), \
                env(APPIMAGE=app, TMPDIR="/tmp/shared", **e):
            toolrun.run_tool("ringupdate.py", ["--model", "r09"], {"v": 1}, detach=True)
            toolrun.run_tool("ringcheck.py", ["--phase", "I"])
        return [kw["env"] for _c, kw in Recorder.calls]
    for label, bundle, e in (("by AppRun's variable", fused, {"APPIMAGE_EXTRACT_AND_RUN": "1", "NO_CLEANUP": "1"}),
                             ("by the unpack folder", shared, {"APPIMAGE_EXTRACT_AND_RUN": None, "NO_CLEANUP": "1"})):
        det, plain = starts(bundle, **e)
        own = det.get("TMPDIR", "")
        check(own != "/tmp/shared" and os.path.isdir(own) and os.path.basename(own).startswith(
            "colmi-ring-updater-child-") and det.get("APPIMAGE_EXTRACT_AND_RUN") == "1" and "NO_CLEANUP" not in det,
              f"extract-and-run {label}: the install child unpacks its own copy and deletes only that one ({own})")
        check(plain.get("TMPDIR") == "/tmp/shared" and plain.get("NO_CLEANUP") == "1",
              f"extract-and-run {label}: other children share the window's copy and never delete it")
        os.rmdir(own)
    det, plain = starts(fused, APPIMAGE_EXTRACT_AND_RUN=None, NO_CLEANUP=None)
    check(det.get("TMPDIR") == "/tmp/shared" and det == plain, "FUSE mode: the install child's environment is unchanged")
    with patched(sys, platform="win32"), frozen_app(shared), env(APPIMAGE=app, APPIMAGE_EXTRACT_AND_RUN="1"):
        check(not toolrun.extract_and_run(), "extract-and-run is a Linux AppImage mode only")
    with env(APPIMAGE=app, APPIMAGE_EXTRACT_AND_RUN="1"), patched(sys, platform="linux"):
        check(not toolrun.extract_and_run(), "extract-and-run: never from source")

    def no_folder(*a, **k):
        raise PermissionError(13, "no space or no permission")
    Recorder.calls = []
    with patched(subprocess, Popen=Recorder), patched(sys, platform="linux"), frozen_app(shared), \
            patched(tempfile, mkdtemp=no_folder), env(APPIMAGE=app, APPIMAGE_EXTRACT_AND_RUN="1"):
        err = raises(lambda: toolrun.run_tool("ringupdate.py", ["--model", "r09"], {"v": 1}, detach=True))
    check(err is not None and "private folder" in str(err) and Recorder.calls == [],
          "extract-and-run: no private folder, no install child (fail closed, nothing sent)")


# ------------------------------------------------------------------------------------------------ j
WINDOW = '''import os, subprocess, sys, time
sys.path.insert(0, sys.argv[1])
import toolrun
fake, pidfile, donefile = sys.argv[2:5]
toolrun.command = lambda name, args: [sys.executable, "-I", "-B", fake] + list(args)
real, refused = subprocess.Popen, []


def logged(*a, **kw):                       # notes each start the system refused: flags and Windows error
    try:
        return real(*a, **kw)
    except OSError as e:
        refused.append(f"{kw.get('creationflags', 0):#x}:{getattr(e, 'winerror', None)}")
        raise
subprocess.Popen = logged
sys.stdin.readline()                        # the test puts this process in its job first
p = toolrun.run_tool("ringupdate.py", ["outlive", pidfile, donefile], {"v": 1}, detach=True)
print(p.pid, ",".join(refused) or "-", flush=True)
time.sleep(60)
'''


def part_j(tmp):
    """Windows, real processes: a stand-in window inside a job object with KILL_ON_JOB_CLOSE (what a launcher may
    do) starts a detached child through toolrun; then the job is closed, which ends every process in it."""
    print("\n== j: a detached child and the window's job object (Windows, real processes)")
    if sys.platform != "win32":
        print("SKIP j: Windows only (POSIX: start_new_session, checked in p)")
        return
    import ctypes
    from ctypes import wintypes as w
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateJobObjectW.restype = w.HANDLE
    k.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    k.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
    k.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
    k.CloseHandle.argtypes = [w.HANDLE]
    k.OpenProcess.restype = w.HANDLE
    k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    k.IsProcessInJob.argtypes = [w.HANDLE, w.HANDLE, ctypes.POINTER(w.BOOL)]

    def in_job(pid, job):
        h, b = k.OpenProcess(0x1000, False, pid), w.BOOL()          # PROCESS_QUERY_LIMITED_INFORMATION
        try:
            return bool(b.value) if h and k.IsProcessInJob(h, job, ctypes.byref(b)) else None
        finally:
            if h:
                k.CloseHandle(h)

    class Basic(ctypes.Structure):
        _fields_ = [("a", ctypes.c_int64), ("b", ctypes.c_int64), ("LimitFlags", w.DWORD), ("c", ctypes.c_size_t),
                    ("d", ctypes.c_size_t), ("e", w.DWORD), ("f", ctypes.c_size_t), ("g", w.DWORD), ("h", w.DWORD)]

    class Extended(ctypes.Structure):
        _fields_ = [("Basic", Basic), ("Io", ctypes.c_uint64 * 6), ("m", ctypes.c_size_t * 4)]
    kill_on_close, breakaway_ok = 0x2000, 0x800
    # the interpreter itself: a venv's python.exe is a launcher whose own child (the interpreter) could start before
    # the launcher is put in the job; the stand-in window only needs the standard library
    python = getattr(sys, "_base_executable", None) or sys.executable
    window = os.path.join(tmp, "window.py")
    fake = os.path.join(tmp, "fake_tool.py")
    with open(window, "w", encoding="utf-8") as f:
        f.write(WINDOW)
    with open(fake, "w", encoding="utf-8") as f:
        f.write(FAKE)
    for allow in (True, False):
        what = "a job that allows breakaway" if allow else "a job without breakaway"
        pidfile, donefile = (os.path.join(tmp, f"j-{allow}.{x}") for x in ("pid", "done"))
        job = k.CreateJobObjectW(None, None)
        info = Extended()
        info.Basic.LimitFlags = kill_on_close | (breakaway_ok if allow else 0)
        if not job or not k.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
            check(False, f"{what}: a test job object could be made ({ctypes.get_last_error()})")
            return
        p = subprocess.Popen([python, "-I", "-B", window, HERE, fake, pidfile, donefile],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            if not k.AssignProcessToJobObject(job, int(p._handle)):
                print(f"SKIP j: this process cannot put a child in a job ({ctypes.get_last_error()})")
                return
            p.stdin.write("go\n")
            p.stdin.flush()
            child, refused = p.stdout.readline().split()
            t0 = time.monotonic()
            while not os.path.isfile(pidfile) and time.monotonic() - t0 < 20:
                time.sleep(0.1)
            time.sleep(0.2)
            with open(pidfile) as f:
                pid = f.read().strip()
            injob = in_job(int(pid), job)
        except (OSError, ValueError) as e:
            check(False, f"{what}: the stand-in window started its child ({type(e).__name__})")
            p.kill()
            return
        finally:
            k.CloseHandle(job)              # KILL_ON_JOB_CLOSE: every process still in the job ends now
        try:
            window_code = p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            p.kill()
            window_code = None
        t0 = time.monotonic()
        while not os.path.isfile(donefile) and time.monotonic() - t0 < 12:
            time.sleep(0.2)
        done = os.path.isfile(donefile)
        check(window_code is not None and pid == child, f"{what}: closing the job ends the window (exit {window_code}; "
                                                         f"child {child} = {pid})")
        if allow:
            check(refused == "-" and injob is False and done, f"{what}: the detached child left the job and finished "
                                                              f"after the window ended (in job: {injob}, done: {done})")
        else:
            check(refused == f"{toolrun.detach_kw()['creationflags']:#x}:{toolrun.ERROR_ACCESS_DENIED}"
                  and injob is True and not done,
                  f"{what}: the breakaway is refused (access denied), the child starts again inside the job and "
                  f"ends with it (refused {refused}, in job: {injob}, done: {done})")


def kill_pid(pidfile):
    """End the test's own grandchild (its pid is in pidfile)."""
    import signal
    try:
        with open(pidfile) as f:
            os.kill(int(f.read()), signal.SIGTERM)
    except (OSError, ValueError):
        pass


def part_p(tmp):
    print("\n== p: run_tool / run_tool_wait (a fake tool in place of toolrun.command)")
    fake = os.path.join(tmp, "fake_tool.py")
    with open(fake, "w", encoding="utf-8") as f:
        f.write(FAKE)
    out = os.path.join(tmp, "work", "out")
    with patched(toolrun, command=lambda name, args: [sys.executable, "-I", "-B", fake] + list(args)):
        p = toolrun.run_tool("ringcheck.py", ["echo", "x y"], {"v": 1, "kind": "identify"}, out=out)
        first = json.loads(p.stdout.readline())
        check(first["session"] == {"v": 1, "kind": "identify"} and first["args"] == ["x y"],
              "the session arrives as one JSON line on stdin; an argument with a space stays one argument")
        check(first["out"] == os.path.normpath(out), "out= reaches the child as COLMI_RING_OUT")
        check(os.path.normcase(first["cwd"]) == os.path.normcase(REPO), "source: the child runs in the repo root")
        check(p.stdout.readline().strip() == "a line on stderr", "stderr is merged into the stdout pipe")
        p.stdin.write("stop\n")
        p.stdin.flush()
        second = json.loads(p.stdout.readline())
        check(second["line"] == "stop\n", "stdin stays open after the session line (a later stop line arrives)")
        check(p.wait(timeout=30) == 7, "the child's exit code is the Popen's")
        p.stdout.close()
        p.stdin.close()
        code, text = toolrun.run_tool_wait("build.py", ["eof"], timeout=30)
        check(code == 0 and json.loads(text)["data"] == "", "run_tool_wait: no stdin (EOF at once), exit code and text")
        t0 = time.monotonic()
        err = raises(lambda: toolrun.run_tool_wait("build.py", ["sleep"], timeout=1))
        check(err is not None and "did not finish" in err and time.monotonic() - t0 < 30,
              f"run_tool_wait: a child past its time limit is killed and refused ({err})")
        pidfile = os.path.join(tmp, "grandchild.pid")
        t0 = time.monotonic()
        with patched(toolrun, KILL_WAIT=2):
            err = raises(lambda: toolrun.run_tool_wait("build.py", ["grandchild", pidfile], timeout=3))
        took = time.monotonic() - t0
        check(err is not None and "did not finish" in err and took < 20,
              f"run_tool_wait: a killed child whose grandchild keeps the pipe open does not hang ({took:.1f} s)")
        kill_pid(pidfile)
        p = toolrun.run_tool("ringupdate.py", ["echo"], {"v": 1}, detach=True)
        got = json.loads(p.stdout.readline())["type"]
        p.stdin.close()                     # EOF: the fake's second read returns
        rest = p.stdout.read()
        p.stdout.close()
        check(got == "got" and "second" in rest and p.wait(timeout=30) == 7,
              "detach=True: the child runs and talks the same way")
    Recorder.calls = []
    with patched(subprocess, Popen=Recorder):
        toolrun.run_tool("ringupdate.py", ["--model", "r12"], detach=True)
        toolrun.run_tool("ringcheck.py", ["--phase", "I"])
    (cmd1, kw1), (cmd2, kw2) = Recorder.calls
    if sys.platform == "win32":
        want = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW | subprocess.CREATE_BREAKAWAY_FROM_JOB
        check(kw1.get("creationflags") == want and "creationflags" not in kw2,
              "detach on Windows: own process group, own hidden console, out of the job; only with detach (I16)")
    else:
        check(kw1.get("start_new_session") is True and "start_new_session" not in kw2,
              "detach on POSIX: start_new_session, and only with detach (I16)")
    part_p_breakaway()
    check(kw1["shell"] is False and isinstance(cmd1, list) and cmd1[3].endswith("ringupdate.py"),
          "no shell: an argument vector naming the allow-listed tool")
    check(kw1["stdout"] == subprocess.PIPE and kw1["stderr"] == subprocess.STDOUT and kw1["encoding"] == "utf-8",
          "stdout a UTF-8 text pipe, stderr merged")


# ------------------------------------------------------------------------------------------------ d
def part_d():
    print("\n== d: dispatch() (the frozen entry, here from source)")
    argv = list(sys.argv)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = toolrun.dispatch(["--tool", "build.py", "-h"])
    check(code == 0 and "--events" in buf.getvalue(), "dispatch runs build.py -h in this process: exit 0, its help")
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        code = toolrun.dispatch(["--tool", "patchview.py"])
    check(code == 1 and "patchview.py FW PATCH" in err.getvalue(),
          "a tool ending with sys.exit(text): exit 1, the text on stderr")
    check(sys.argv == argv, "sys.argv is restored after the tool")
    for bad in (["--tool", "fwupdate.py"], ["--tool"], ["build.py"], []):
        check(raises(lambda: toolrun.dispatch(bad)) is not None, f"dispatch refuses {bad}")


# ------------------------------------------------------------------------------------------------ b
def build_cli(tmp, args):
    """build.py started through toolrun from source; (code, text, files left in the output root)."""
    out = os.path.join(tmp, "b-out")
    shutil.rmtree(out, ignore_errors=True)
    code, text = toolrun.run_tool_wait("build.py", args + ["--out", out], timeout=120)
    left = [os.path.join(d, f) for d, _, fs in os.walk(out) for f in fs] if os.path.isdir(out) else []
    return code, text, left


def part_b(tmp):
    print("\n== b: build.py gates through toolrun (no firmware file: refused before any builder)")
    junk = os.path.join(tmp, "not-stock.bin")
    with open(junk, "wb") as f:
        f.write(bytes(range(256)) * 4)
    missing = os.path.join(tmp, "missing.bin")
    for args, want, what in (
            (["r09", "--stock", missing], "stock file not found", "E1 R09 stock file missing"),
            (["r09", "--stock", junk], "is not the stock R09 file", "E1 R09 stock sha256 wrong"),
            (["r12", "--stock", junk], "is not the stock R12 file", "E1 R12 stock sha256 wrong"),
            (["r09", "--stock", junk, "--name", "x" * 16], "--name must be 1-15", "E4 a 16-character name"),
            (["r09", "--stock", junk, "--name", ""], "--name must be 1-15", "E4 an empty name"),
            (["r09", "--stock", junk, "--name", "caf\u00e9"], "--name must be 1-15", "E4 a non-ASCII name"),
            (["r12", "--stock", junk, "--greeting", "WOW"], "cannot be shown", "E4 a greeting a cell cannot show"),
            (["r12", "--stock", junk, "--greeting", "A" * 17], "1-16 characters", "E4 a 17-character greeting"),
            (["r09", "--stock", junk, "--name", "   "], "not only spaces", "E4 a name of spaces only"),
            (["r12", "--stock", junk, "--greeting", "    "], "not only spaces", "E4 a greeting of spaces only"),
            (["r12", "--stock", junk, "--greeting", " \t "], "not only spaces", "E4 a greeting of blanks and a tab"),
            (["r12", "--stock", junk, "--name", "x" * 20], "--name must be 1-19", "E4 a 20-character R12 name"),
            (["r12", "--stock", junk, "--name", ""], "--name must be 1-19", "E4 an empty R12 name"),
            (["r12", "--stock", junk, "--name", "caf\u00e9"], "--name must be 1-19", "E4 a non-ASCII R12 name"),
            (["r12", "--stock", junk, "--name", "50% off"], "must not hold a %", "E4 a % in an R12 name"),
            (["r12", "--stock", junk, "--name", "   "], "not only spaces", "E4 an R12 name of spaces only"),
            (["r12", "--stock", junk, "--name", "Blue R09"], "imitates another ring", "E4 an R12 named as an R09"),
            (["r12", "--stock", junk, "--name", "COLMI R12_AB12"], "imitates another ring", "E4 a stock R12 name"),
            (["r12", "--stock", junk, "--name", "Blue R12"], "is not the stock R12 file", "E1 after a good R12 name"),
            (["r12", "--stock", junk, "--greeting", "WOW", "--name", "Blue R12"], "cannot be shown",
             "E4 a bad greeting with a good name")):
        code, text, left = build_cli(tmp, args)
        check(code == 1 and want in text and not left, f"{what}: exit 1, nothing written ({want!r})")
    import build_r12greet
    import build_named
    for text in (" ", " " * 16, "\t"):
        check(raises(lambda: build_r12greet.encode_greeting(text), ValueError) == build_r12greet.GREETING_BLANK,
              f"the greeting builder's own rule refuses {text!r} (all cells blank)")
    check(build_r12greet.encode_greeting(" A ")[4:7] == bytes([0, 0x77, 0]), "a greeting with blanks around a letter")
    check("not only spaces" in build_named.NAME_BLANK, "the name builder's rule text for a name of spaces")
    for folder in ("data", "Firmware"):
        out = os.path.join(tmp, folder, "out")
        code, text = toolrun.run_tool_wait("build.py", ["r09", "--stock", junk, "--out", out], timeout=120)
        check(code == 1 and "refusing an output folder" in text and not os.path.exists(out),
              f"E2 an output folder inside {folder}/ is refused, nothing written")
    code, text = toolrun.run_tool_wait("build.py", ["r09"], timeout=120)
    check(code == 2, "bad arguments: exit 2")
    part_b_chain(tmp)


def load_build():
    """build.py as a module of this process (its main() is not run)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("build_under_test", os.path.join(REPO, "build.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def fake_builder(log, outputs):
    """A run_tool_wait stand-in: records (tool, args), writes image(next tag of outputs[tool]) to the -o / --out
    path. A tag that is an int is the exit code instead (nothing written); None writes nothing and exits 0; a
    (code, tag) pair writes the image and exits with code; an exception is raised."""
    def run(name, args, **kw):
        log.append((name, list(args)))
        tag = outputs[name][0]
        if isinstance(tag, BaseException):
            raise tag
        outputs[name].pop(0)
        if tag is None or isinstance(tag, int):
            return tag or 0, "builder text"
        code, tag = tag if isinstance(tag, tuple) else (0, tag)
        path = args[args.index("-o" if "-o" in args else "--out") + 1]
        os.makedirs(os.path.dirname(path), exist_ok=True)       # as the real builders do
        with open(path, "wb") as f:
            f.write(image(tag))
        return code, ""
    return run


def image(tag):
    """Synthetic image bytes for a tag (longer than the 0x50-byte wrapper, so build.py's in-flash hash works)."""
    return tag * 128


def chain(B, root, stock, log, outputs, ring, **kw):
    with patched(B.toolrun, run_tool_wait=fake_builder(log, outputs)), contextlib.redirect_stdout(io.StringIO()):
        rep = B.Report(False, ring)
        fn = B.build_r09 if ring == "r09" else B.build_r12
        try:
            fn(rep, root, stock, verbose=False, **kw)
        except B.Stop as e:
            return e
    return None


def part_b_chain(tmp):
    print("\n== b: build.py chain logic in this process, fake builders (synthetic bytes)")
    B = load_build()
    stock = os.path.join(tmp, "stock.bin")
    with open(stock, "wb") as f:
        f.write(b"synthetic stock")
    sh = lambda b: hashlib.sha256(b).hexdigest()
    pub = {k: sh(image(v)) for k, v in (("h1", b"h1"), ("1.0", b"v10"), ("1.1", b"v11"), ("r12h1", b"r12h1"),
                                         ("r12g2", b"hello"))}
    with patched(B, R09_STOCK_SHA=sh(b"synthetic stock"), R12_STOCK_SHA=sh(b"synthetic stock"), PUBLISHED=pub):
        root = os.path.join(tmp, "chain-out")
        log = []
        e = chain(B, root, stock, log, {"build_h1.py": [b"h1 but different"]}, "r09", name=None, strict=False)
        check(e is not None and e.code == "E3" and [n for n, _ in log] == ["build_h1.py"],
              "E3: h1 differs from the published value -> stop at once, no later builder started")
        log = []
        outs = {"build_h1.py": [b"h1"], "build_v1.py": [b"v10"], "build_v11.py": [b"v11 changed"]}
        e = chain(B, root, stock, log, outs, "r09", name=None, strict=False)
        check(e is not None and e.code == "E3" and len(log) == 3, "E3: 1.1 differs -> stop after the 1.1 builder")
        log = []
        outs = {"build_h1.py": [b"h1"], "build_v1.py": [b"v10"], "build_v11.py": [b"v11"],
                "build_named.py": [b"named", b"named"]}
        e = chain(B, root, stock, log, outs, "r09", name="Blue Band", strict=True)
        named = [a for n, a in log if n == "build_named.py"]
        check(e is None and len(named) == 2 and named[0][named[0].index("--out") + 1] != named[1][-1],
              "E4: the named build runs twice, the second into a temp folder, identical -> passes")
        check(not [d for d in os.listdir(root) if d.startswith("twice-")], "the second build's temp folder is gone")
        check(all("--in" in a for n, a in log if n in ("build_v11.py", "build_named.py")),
              "build_v11 and build_named get their input path explicitly (no default path in a frozen app)")
        log = []
        outs = {"build_h1.py": [b"h1"], "build_v1.py": [b"v10"], "build_v11.py": [b"v11"],
                "build_named.py": [b"named", b"named, other bytes"]}
        e = chain(B, root, stock, log, outs, "r09", name="Blue Band", strict=True)
        check(e is not None and e.code == "E4" and e.kind == "twice", "E4: two named builds that differ -> stop")
        for name in ("My R12", "r12 ring", "colmi ring x", "Ring 2", "COLMI R1x", "R09_AB12"):
            e = chain(B, root, stock, [], {}, "r09", name=name, strict=True)
            check(e is not None and e.code == "E4" and e.kind == "name",
                  f"E4 updater mode: the name {name!r} imitates a model -> refused before any builder")
        for name, strict in (("My R09", False), ("My R12", False), ("My R09", True)):
            e = chain(B, root, stock, [], {"build_h1.py": [b"h1"], "build_v1.py": [b"v10"], "build_v11.py": [b"v11"],
                                           "build_named.py": [b"n", b"n"]}, "r09", name=name, strict=strict)
            check(e is None, f"R09 name {name!r} builds ({'updater: its own number' if strict else 'CLI: any name'})")
        log = []
        e = chain(B, root, stock, log, {"build_r12fix.py": [b"r12h1"], "build_r12greet2.py": [b"hello"]}, "r12",
                  greeting="HELLO")
        check(e is None and [n for n, _ in log] == ["build_r12fix.py", "build_r12greet2.py"],
              "r12g2 with HELLO: equal to its published value, built once")
        e = chain(B, root, stock, [], {"build_r12fix.py": [b"r12h1"], "build_r12greet2.py": [b"hello?"]}, "r12",
                  greeting="HELLO")
        check(e is not None and e.code == "E3", "E3: r12g2 with HELLO that differs from 645edac2... -> stop")
        log = []
        e = chain(B, root, stock, log, {"build_r12fix.py": [b"r12h1"], "build_r12greet2.py": [b"hi", b"hi"]}, "r12",
                  greeting="HI 2026")
        check(e is None and [n for n, _ in log].count("build_r12greet2.py") == 2,
              "E4: another greeting (no published value) is built twice")
        e = chain(B, root, stock, [], {"build_r12fix.py": [b"r12h1"], "build_r12greet2.py": [b"hi", b"ho"]}, "r12",
                  greeting="HI 2026")
        check(e is not None and e.code == "E4", "E4: two greeting builds that differ -> stop")
        part_b_r12named(B, root, stock)
        part_b_original(B, root, stock)
        part_b_e2(B, root, stock)
        part_b_events(B, tmp, stock)
    check(B.PUBLISHED["r12g2"] == "645edac22c60ca365b636d02bf4571a3d08674a5459416d35a54761f862f1f57",
          "PUBLISHED holds r12g2 with HELLO (645edac2...)")


def part_b_r12named(B, root, stock):
    """build.py r12 --name: r12h1 -> [r12g2] -> the named copy of the last one, built twice."""
    h1, g2, nm = "build_r12fix.py", "build_r12greet2.py", "build_r12named.py"
    for greeting, tags, src, out in (
            (None, {}, B.R12_H1, "r12/named/images/RT11CR_1.00.08_250514-r12h1-named.bin"),
            ("HELLO", {g2: [b"hello"]}, B.R12_G2, "r12/named/images/RT11CR_1.00.08_250514-r12g2-named.bin"),
            ("HI 2026", {g2: [b"hi", b"hi"]}, B.R12_G2, "r12/named/images/RT11CR_1.00.08_250514-r12g2-named.bin")):
        log, want = [], [h1] + [g2] * len(tags.get(g2, ())) + [nm, nm]
        e = chain(B, root, stock, log, {h1: [b"r12h1"], **tags, nm: [b"n", b"n"]}, "r12", greeting=greeting,
                  name="-Blue-", strict=True)
        named = [a for n, a in log if n == nm]
        check(e is None and len(named) == 2 and all("--name=-Blue-" in a and a[a.index("--in") + 1]
                                                    == os.path.join(root, src) for a in named)
              and named[0][-1].replace("\\", "/").endswith(out) and named[1][-1] != named[0][-1],
              f"r12 --name with greeting {greeting!r}: the last image is the input, --name= joined, {out}, twice")
        check([n for n, _ in log] == want, f"r12 --name with greeting {greeting!r}: the builders in order ({len(log)})")
    for tags, code, what in (([b"n", b"other"], "E4", "two named builds that differ"), ([1], "E2", "a failing builder"),
                             ([None], "E2", "a builder that writes nothing")):
        e = chain(B, root, stock, [], {h1: [b"r12h1"], nm: tags}, "r12", greeting=None, name="Blue R12")
        check(e is not None and e.code == code, f"r12 --name: {what} -> {code}")
    e = chain(B, root, stock, [], {h1: [b"r12h1 changed"], nm: [b"n", b"n"]}, "r12", greeting=None, name="Blue R12")
    check(e is not None and e.code == "E3", "E3: r12h1 that differs stops before the named copy")
    for name in ("x" * 20, "", "50% off", "  ", "Blue R09", "R12_AB12", "Ring 2", "My RT09"):
        for strict in (True, False):
            log = []
            e = chain(B, root, stock, log, {}, "r12", greeting=None, name=name, strict=strict)
            check(e is not None and (e.code, e.kind) == ("E4", "name") and not log,
                  f"E4 R12 name {name!r} ({'updater' if strict else 'CLI'}) -> refused before any builder")


def part_b_original(B, root, stock):
    """E4: the R12's original greeting typed again builds the exact, not offered row r12g2-orig: the updater (strict)
    refuses it by name, before the second build; the CLI keeps building it."""
    import knownbuilds
    orig = knownbuilds.by_key("r12", "r12g2-orig")
    check(orig is not None and not orig.offered and B.not_offered("r12", orig.file_sha256) == orig
          and B.not_offered("r12", B.PUBLISHED["r12g2"]) is None and B.not_offered("r12", "0" * 64) is None,
          "not_offered: the table's r12g2-orig file only (HELLO and unknown files are not refused here)")
    secret = hashlib.sha256(image(b"orig")).hexdigest()
    fake_by_file = lambda model, s: orig if (model, s) == ("r12", secret) else knownbuilds.by_file(model, s)
    with patched(knownbuilds, by_file=fake_by_file):
        log = []
        e = chain(B, root, stock, log, {"build_r12fix.py": [b"r12h1"], "build_r12greet2.py": [b"orig", b"orig"]},
                  "r12", greeting="HI AGAIN", strict=True)
        check(e is not None and e.code == "E4" and "original greeting" in e.text and "choose another text" in e.text
              and [n for n, _ in log].count("build_r12greet2.py") == 1,
              f"E4 (updater): the original greeting is refused by name, not built twice ({e and e.text})")
        log = []
        e = chain(B, root, stock, log, {"build_r12fix.py": [b"r12h1"], "build_r12greet2.py": [b"orig", b"orig"]},
                  "r12", greeting="HI AGAIN", strict=False)
        check(e is None and [n for n, _ in log].count("build_r12greet2.py") == 2,
              "the command line still builds it (twice, E4)")


def part_b_e2(B, root, stock):
    for tag, what in ((1, "exits 1"), ((1, b"v10"), "exits 1 after writing a good image"),
                      (None, "exits 0 but writes no image"),
                      (B.toolrun.ToolError("not a tool"), "cannot be started (ToolError)"),
                      (OSError("no such file"), "cannot be started (OSError)")):
        log = []
        e = chain(B, root, stock, log, {"build_h1.py": [b"h1"], "build_v1.py": [tag]}, "r09", name=None,
                  strict=False)
        check(e is not None and e.code == "E2" and [n for n, _ in log] == ["build_h1.py", "build_v1.py"],
              f"E2: a builder that {what} stops the chain, no later builder started")
    log = []
    with patched(B, PUBLISHED={k: v for k, v in B.PUBLISHED.items() if k != "1.0"}):
        e = chain(B, root, stock, log, {"build_h1.py": [b"h1"], "build_v1.py": [b"v10"]}, "r09", name=None,
                  strict=False)
    check(e is not None and e.code == "E3" and len(log) == 2,
          "E3: a step without a published value stops the chain (never treated as 'no value to compare')")
    log = []
    e = chain(B, root, stock, log, {"build_h1.py": [b"h1"], "build_v1.py": [b"v10"], "build_v11.py": [b"v11"],
                                    "build_named.py": [b"n", b"n"]}, "r09", name="-Blue-", strict=False)
    named = [a for n, a in log if n == "build_named.py"]
    check(e is None and len(named) == 2 and all("--name=-Blue-" in a for a in named),
          "a name starting with '-' reaches build_named as one value (--name=-Blue-), both builds")
    log = []
    e = chain(B, root, stock, log, {"build_r12fix.py": [b"r12h1"], "build_r12greet2.py": [b"g", b"g"]}, "r12",
              greeting="-HI-")
    greet = [a for n, a in log if n == "build_r12greet2.py"]
    check(e is None and len(greet) == 2 and all("--greeting=-HI-" in a for a in greet),
          "a greeting starting with '-' reaches build_r12greet2 as one value (--greeting=-HI-), both builds")


class EventLog:
    """ringlink.Events stand-in for the in-process run: records (type, fields)."""
    seen = []

    def __init__(self, stream=None, enabled=True):
        EventLog.seen = []

    def emit(self, type_, **fields):
        EventLog.seen.append((type_, fields))


def main_events(B, args, outputs):
    """build.py main() with --events in this process: (exit code, events, stdout text)."""
    import ringlink
    buf = io.StringIO()
    with patched(sys, argv=["build.py"] + args + ["--events"]), patched(ringlink, Events=EventLog), \
            patched(B.toolrun, run_tool_wait=fake_builder([], outputs)), env(COLMI_RING_OUT=None), \
            contextlib.redirect_stdout(buf):
        code = B.main()
    return code, EventLog.seen, buf.getvalue()


def part_b_events(B, tmp, stock):
    root = os.path.join(tmp, "events-out")
    code, ev, text = main_events(B, ["r12", "--stock", stock, "--greeting", "--out", root],
                                 {"build_r12fix.py": [b"r12h1"], "build_r12greet2.py": [b"hello"]})
    types = [t for t, _ in ev]
    built = [f for t, f in ev if t == "built"]
    check(code == 0 and types == ["hello", "step", "built", "step", "built", "exit"] and text == "",
          f"--events: hello, step, built, step, built, exit; no text on stdout ({types})")
    check(ev[0][1] == {"tool": "build.py", "version": B.VERSION, "protocol": 1, "kind": "build", "model": "r12"},
          "--events hello: tool, version, protocol, kind, model")
    check([(f["step"], f["file"], f["published"]) for f in built]
          == [("r12h1", "r12/r6/images/RT11CR_1.00.08_250514-r12h1-security.bin", "match"),
              ("r12g2", "r12/greet2/images/RT11CR_1.00.08_250514-r12g2-longpress.bin", "match")]
          and all(len(f["sha256"]) == 64 and len(f["inflash_sha256"]) == 64 for f in built),
          "--events built: step, file relative to the output root, sha256, inflash_sha256, published")
    check(ev[-1][1] == {"code": 0, "name": "ok"}, "--events exit: code 0, name ok")
    code, ev, text = main_events(B, ["r12", "--stock", stock, "--out", root], {"build_r12fix.py": [b"other"]})
    check(code == 1 and [t for t, _ in ev] == ["hello", "step", "built", "refused", "exit"]
          and ev[2][1]["published"] == "differs" and ev[3][1]["code"] == "E3" and ev[4][1] == {"code": 1,
                                                                                              "name": "refused"},
          "--events on an E3 stop: built (differs), refused E3, exit 1")
    code, ev, _ = main_events(B, ["r09", "--stock", stock, "--name", "My R12", "--out", root], {})
    check(code == 1 and [(t, f.get("code")) for t, f in ev] == [("hello", None), ("refused", "E4"), ("exit", 1)],
          "--events (the updater) refuses a name that imitates a model: refused E4, exit 1")
    code, ev, text = main_events(B, ["r12", "--stock", stock, "--name", "Blue R12", "--out", root],
                                 {"build_r12fix.py": [b"r12h1"], "build_r12named.py": [b"n", b"n"]})
    check(code == 0 and text == "" and [f["name"] for t, f in ev if t == "step"] == ["r12h1", "r12named"]
          and [(f["step"], f["file"], f["published"]) for t, f in ev if t == "built"][1]
          == ("r12named", "r12/named/images/RT11CR_1.00.08_250514-r12h1-named.bin", "none"),
          "--events r12 --name: steps r12h1, r12named; the named image has no published value")
    import knownbuilds
    orig, secret = knownbuilds.by_key("r12", "r12g2-orig"), hashlib.sha256(image(b"orig")).hexdigest()
    with patched(knownbuilds, by_file=lambda m, s: orig if (m, s) == ("r12", secret) else knownbuilds.by_file(m, s)):
        code, ev, _ = main_events(B, ["r12", "--stock", stock, "--greeting", "HI AGAIN", "--out", root],
                                  {"build_r12fix.py": [b"r12h1"], "build_r12greet2.py": [b"orig", b"orig"]})
    check(code == 1 and [t for t, _ in ev][-2:] == ["refused", "exit"] and ev[-2][1]["code"] == "E4"
          and "original greeting" in ev[-2][1]["text"],
          "--events (the updater): the R12's original greeting is refused E4 by name, exit 1")


def part_e(tmp):
    print("\n== e: build.py --events through toolrun (the real ringlink.Events)")
    junk = os.path.join(tmp, "not-stock.bin")
    code, text, _ = build_cli(tmp, ["r09", "--stock", junk, "--name", "Blue Band", "--events"])
    try:
        ev = [json.loads(line) for line in text.splitlines()]
    except ValueError:
        ev = []
    check(code == 1 and [e.get("type") for e in ev] == ["hello", "refused", "exit"] and ev[1].get("code") == "E1",
          f"every stdout line is one JSON event: hello, refused E1, exit ({text.strip()[:160]!r})")


# ------------------------------------------------------------------------------------------------ m
def part_m():
    print("\n== m: r09_find masks addresses on screen")
    check(r09_find.mask(["AA:BB:CC:DD:EE:01"]) == "['..:EE:01']", "a candidate list shows ..:EE:01")
    check(r09_find.mask("x aa-bb-cc-dd-ee-0f y") == "x ..:EE:0F y", "dash form, lower case")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = r09_find.self_test()
    check(code == 0, f"r09_find --self-test: {buf.getvalue().strip().splitlines()[-1]}")


def main():
    tmp = tempfile.mkdtemp(prefix="test-toolrun-")
    try:
        part_c(tmp)
        part_o(tmp)
        part_p(tmp)
        part_x(tmp)
        part_j(tmp)
        part_d()
        part_b(tmp)
        part_e(tmp)
        part_m()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    fakebleak.assert_clean()
    print(f"\n{COUNT[0] - len(FAILS)}/{COUNT[0]} checks passed" + (f"; FAILED: {FAILS}" if FAILS else ""))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
