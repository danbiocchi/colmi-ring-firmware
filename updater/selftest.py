"""selftest.py -- `ColmiRingUpdater --self-test`: prove a frozen copy is whole and starts, without Bluetooth
(interfaces2 section 4). Prints one line per check; exit 0 only if every check passes.

Checks, in this order:
  manifest     version, commit and flavor from the bundled manifest (frozen: it must exist)
  flavor       release: fakebleak, fakering_py and unicorn are not importable; rehearsal: named as such
  bundle       A3: startcheck.verify_bundle(root) finds nothing
  window       ringupdater.window and runner import and no Bluetooth module is loaded afterwards (2.1)
  tools        every tool module of the manifest imports from the bundle's tools folder
  bleak        bleak and this system's backend client module import; no scanner or client is created
  capstone     imports
  tk           a Tk window starts and is destroyed at once (Linux CI under xvfb-run -a)
  version      importlib.metadata.version("bleak") == "3.1.0"
  child        ringcheck.py --phase I --session-stdin with session {"v": 0} through toolrun: hello, refused
               (code args), exit 2 (the session is refused before any scan; proves dispatch, the pipe and
               PYINSTALLER_RESET_ENVIRONMENT)
  detached     the same round trip started as the install child is (detach=True, I16): Windows own process group,
               hidden console and job breakaway; POSIX own session; a Linux AppImage without FUSE its own unpacked
               copy (toolrun.detached_env; the CI self-test runs the AppImage that way)
  build        build.py --help exits 0
Nothing here scans, connects or writes outside the system's temporary folder.
"""
import importlib, importlib.metadata, importlib.util, json, os, shutil, sys, tempfile

BLEAK_VERSION = "3.1.0"
BLOCKED = ("bleak", "winrt", "bleak_winrt", "CoreBluetooth", "objc", "Foundation", "libdispatch", "dbus_fast",
           "dbus_next")
RELEASE_ABSENT = ("fakebleak", "fakering_py", "unicorn")
BACKENDS = {"windows": "bleak.backends.winrt.client", "macos": "bleak.backends.corebluetooth.client",
            "linux": "bleak.backends.bluezdbus.client"}
MANIFEST_NAME = "updater_manifest.json"
CHILD_TIMEOUT = 120


def frozen():
    return bool(getattr(sys, "frozen", False))


def bundle_root():
    """sys._MEIPASS when frozen, else the repo root (two folders above this file)."""
    if frozen():
        return os.path.abspath(sys._MEIPASS)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def system_name():
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _setup_path(root):
    for p in (os.path.join(root, "tools"), os.path.join(root, "updater")):
        if os.path.isdir(p) and p not in sys.path:
            sys.path.insert(0, p)


def _say(line):
    stream = sys.stdout or sys.stderr                      # a windowed app may have neither
    if stream is not None:
        print(line, file=stream, flush=True)


# ---- checks: each returns (ok, detail)

def read_manifest(root):
    """The manifest dict or None. startcheck.load_manifest when it is ready, else the file itself."""
    try:
        from ringupdater import startcheck
        return startcheck.load_manifest(root)
    except NotImplementedError:
        pass
    path = os.path.join(root, MANIFEST_NAME) if frozen() else os.path.join(root, "updater", "build", MANIFEST_NAME)
    if not os.path.isfile(path):
        return None
    with open(path, encoding="ascii") as f:
        return json.load(f)


def check_manifest(state):
    m = read_manifest(state["root"])
    state["manifest"] = m
    if m is None:
        return (not frozen()), ("no manifest (source checkout)" if not frozen() else "the manifest is missing")
    if m.get("v") != 1:
        return False, f"manifest version {m.get('v')!r}"
    return True, f"version {m.get('version')} commit {str(m.get('commit'))[:12]} flavor {m.get('flavor')}"


def flavor_problems(flavor, is_frozen, find_spec=importlib.util.find_spec):
    """[] when the flavor rule holds. Frozen release: none of RELEASE_ABSENT may be importable."""
    if not is_frozen:
        return []                                           # a source checkout holds the test modules by design
    if flavor == "rehearsal":
        return []
    if flavor != "release":
        return [f"flavor {flavor!r} is not release"]
    found = []
    for name in RELEASE_ABSENT:
        try:
            if find_spec(name) is not None:
                found.append(name)
        except (ImportError, ValueError):
            pass
    return [f"{n} is importable in a release copy" for n in found]


def check_flavor(state):
    m = state.get("manifest") or {}
    flavor = m.get("flavor", "source")
    bad = flavor_problems(flavor, frozen())
    return (not bad), ("; ".join(bad) if bad else f"{flavor}")


def check_bundle(state):
    from ringupdater import startcheck
    try:
        problems = startcheck.verify_bundle(state["root"], state.get("manifest"))
    except NotImplementedError:
        return False, "startcheck.verify_bundle is not implemented"
    return (not problems), ("; ".join(problems) if problems else "all bundled files match the manifest")


def loaded_blocked(modules=None):
    names = sys.modules if modules is None else modules
    return sorted(n for n in names if n.split(".")[0] in BLOCKED)


def check_window(state):
    before = loaded_blocked()
    if before:
        return False, f"Bluetooth modules were loaded before the check: {before}"
    importlib.import_module("ringupdater.runner")
    importlib.import_module("ringupdater.window")
    after = loaded_blocked()
    return (not after), (f"loaded by the window: {after}" if after else "no Bluetooth module loaded")


def tool_module_names(manifest, root):
    """Module names of tools/*.py in the manifest (else every tools/*.py of a source checkout)."""
    if manifest:
        rels = [r for r in manifest.get("files", {}) if r.startswith("tools/") and r.count("/") == 1]
    else:
        rels = [f"tools/{n}" for n in os.listdir(os.path.join(root, "tools"))]
    return sorted(os.path.splitext(r.split("/")[1])[0] for r in rels if r.endswith(".py"))


def check_tools(state):
    """Every bundled tool module imports as a build child sees it: with an output folder set (the program gives
    every build its own; frozen builders name their output paths at import and refuse without one). A static
    builder blocks Bluetooth in its own process (sys.modules["bleak"] = None); that block is removed afterwards so
    it cannot decide the bleak check."""
    names = tool_module_names(state.get("manifest"), state["root"])
    if not state.get("manifest"):
        names = [n for n in names if n in ("models", "toolrun", "ringlink", "knownbuilds", "stockrebuild",
                                           "fwbuild", "ringcheck", "ringupdate", "sysble")]
    import toolrun
    absent = [n for n in BLOCKED if n not in sys.modules]
    saved = os.environ.get(toolrun.OUT_ENV)
    out = tempfile.mkdtemp(prefix="colmi-selftest-out-")
    os.environ[toolrun.OUT_ENV] = out
    failed = []
    try:
        for n in names:
            try:
                importlib.import_module(n)
            except Exception as ex:                         # noqa: BLE001  (report every failure)
                failed.append(f"{n} ({type(ex).__name__})")
    finally:
        if saved is None:
            os.environ.pop(toolrun.OUT_ENV, None)
        else:
            os.environ[toolrun.OUT_ENV] = saved
        for n in absent:
            if n in sys.modules and sys.modules[n] is None:
                del sys.modules[n]
        shutil.rmtree(out, ignore_errors=True)
    return (not failed), (f"cannot import: {', '.join(failed)}" if failed else f"{len(names)} modules import")


def check_bleak(state):
    import bleak                                            # noqa: F401  (import only: nothing is created)
    backend = BACKENDS[system_name()]
    importlib.import_module(backend)
    return True, backend


def check_capstone(state):
    import capstone
    return True, f"capstone {getattr(capstone, '__version__', '?')}"


def check_tk(state):
    import tkinter
    root = tkinter.Tk()
    try:
        root.withdraw()
        root.update_idletasks()
        version = root.tk.call("info", "patchlevel")
    finally:
        root.destroy()
    return True, f"Tk {version}"


def check_version(state):
    v = importlib.metadata.version("bleak")
    return v == BLEAK_VERSION, f"bleak {v}"


def round_trip_problems(text, code):
    """[] when a child refused the {"v": 0} session as the protocol says: hello first, a refused event with code
    "args", an exit event with code 2 last, process exit code 2."""
    events = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                events.append(json.loads(line))
            except ValueError:
                pass
    types = [e.get("type") for e in events]
    bad = []
    if not types or types[0] != "hello" or events[0].get("tool") != "ringcheck":
        bad.append("no hello from ringcheck first")
    if not any(e.get("type") == "refused" and e.get("code") == "args" for e in events):
        bad.append("no refused event with code args")
    if not types or types[-1] != "exit" or events[-1].get("code") != 2:
        bad.append("no exit event with code 2 last")
    if code != 2:
        bad.append(f"process exit code {code}, not 2")
    return bad


def check_child(state, detach=False):
    import subprocess, toolrun
    p = toolrun.run_tool("ringcheck.py", ["--phase", "I", "--session-stdin"], {"v": 0}, detach=detach)
    try:
        p.stdin.close()
        text, _ = p.communicate(timeout=CHILD_TIMEOUT)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        return False, f"the child did not end within {CHILD_TIMEOUT} s"
    bad = round_trip_problems(text or "", p.returncode)
    return (not bad), ("; ".join(bad) if bad else "hello, refused (args), exit 2")


def check_detached(state):
    return check_child(state, detach=True)


def check_build(state):
    import toolrun
    code, text = toolrun.run_tool_wait("build.py", ["--help"], timeout=CHILD_TIMEOUT)
    return code == 0, f"build.py --help exit {code}"


CHECKS = (("manifest", check_manifest), ("flavor", check_flavor), ("bundle", check_bundle),
          ("window", check_window), ("tools", check_tools), ("bleak", check_bleak), ("capstone", check_capstone),
          ("tk", check_tk), ("version", check_version), ("child", check_child),
          ("detached", check_detached), ("build", check_build))


def main(opts=()):
    """Run every check; 0 if all pass, 1 otherwise, 2 for an option (there are none)."""
    if list(opts):
        _say(f"self-test: unknown option(s): {' '.join(map(str, opts))}")
        return 2
    sys.dont_write_bytecode = True
    state = {"root": bundle_root()}
    _setup_path(state["root"])
    passed = 0
    for name, fn in CHECKS:
        try:
            ok, detail = fn(state)
        except Exception as ex:                             # noqa: BLE001  (a crash is a failed check)
            ok, detail = False, f"{type(ex).__name__}: {ex}"
        passed += bool(ok)
        _say(f"{'ok  ' if ok else 'FAIL'} {name}: {detail}")
    _say(f"self-test: {passed} of {len(CHECKS)} checks passed")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
