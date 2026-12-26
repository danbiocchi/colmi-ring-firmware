"""toolrun.py -- start the repo's own tools as child processes, the same way from source and from the frozen app.
The only way the updater and build.py start a tool.

    source:  [sys.executable, "-I", "-B", <repo>/<path>] + args        cwd = repo root
    frozen:  [<app>, "--tool", <name>] + args                          <app> = $APPIMAGE on Linux if set, else
             sys.executable; every frozen child gets PYINSTALLER_RESET_ENVIRONMENT=1, so it unpacks or mounts its own
             copy and keeps working after the parent exits; the frozen entry calls dispatch(sys.argv[1:]) when
             argv[1] == "--tool".
Only names in TOOLS can be started; nothing here takes a command byte, an address or an image path. No shell.

detach=True (the install child, I16) starts the child so it outlives the window wherever the system allows:
    Windows  CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW (own console group, own hidden console: no Ctrl+C, Ctrl+Break
             or console-close event of the window's console reaches it) | CREATE_BREAKAWAY_FROM_JOB (if a launcher
             put the window in a job object, the child leaves it, so closing that job does not end the child). A
             job that does not allow breakaway refuses that flag (ERROR_ACCESS_DENIED): the child is then started
             once more without it, inside the job (the same as without this flag). PyInstaller's own bootloader
             creates no job object (scratch notes jobobject.md).
    POSIX    start_new_session: own session and process group, no controlling terminal, so the window's SIGHUP or
             terminal signals do not reach it. A frozen Linux child starts as $APPIMAGE with its own mount.
    AppImage without FUSE (extract-and-run, extract_and_run()): the runtime unpacks the program into
             $TMPDIR/appimage_extracted_<md5 of the file> and deletes that folder when the program it started ends.
             Every copy of the same file uses the same folder, so a detached child sharing the window's would lose
             its files when the window closes. A detached child gets its own TMPDIR (a new private folder), so its
             runtime unpacks its own copy and deletes only that one when the child ends (NO_CLEANUP is removed for
             it). If that folder cannot be made, the child is not started (ToolError): nothing is sent.

Builders write under out_root(): $COLMI_RING_OUT when set, else <repo>/out from source (frozen without it: an
error). It is never inside a "data" or "firmware" folder or the frozen bundle (E2).
"""
import json, os, runpy, subprocess, sys, tempfile
from types import MappingProxyType

TOOLS = MappingProxyType({                  # name -> repo-relative path (the allow-list)
    "build.py": "build.py",
    "build_h1.py": "tools/build_h1.py",
    "build_v1.py": "tools/build_v1.py",
    "build_v11.py": "tools/build_v11.py",
    "build_named.py": "tools/build_named.py",
    "build_r12fix.py": "tools/build_r12fix.py",
    "build_r12greet2.py": "tools/build_r12greet2.py",
    "build_r12named.py": "tools/build_r12named.py",
    "pathcheck.py": "tools/pathcheck.py",
    "patchview.py": "tools/patchview.py",
    "ringcheck.py": "tools/ringcheck.py",
    "ringupdate.py": "tools/ringupdate.py",
})
OUT_ENV = "COLMI_RING_OUT"                  # absolute output root for build.py and every builder it starts
TOOL_FLAG = "--tool"
RESET_ENV = "PYINSTALLER_RESET_ENVIRONMENT"
REFUSED_PARTS = ("data", "firmware")        # folder names an output root may not contain, any case (E2)
KILL_WAIT = 10                              # s to collect a killed child's output; a grandchild may hold the pipe
# Windows process creation flags (the values of subprocess's constants, which exist only on Windows)
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
ERROR_ACCESS_DENIED = 5                     # CreateProcess's answer to a breakaway its job does not allow
EXTRACT_ENV = "APPIMAGE_EXTRACT_AND_RUN"    # the AppImage runtime's switch for running without FUSE (AppRun sets it)
EXTRACTED_PREFIX = "appimage_extracted_"    # the runtime's unpack folder: $TMPDIR/appimage_extracted_<md5>


class ToolError(Exception):
    """A tool cannot be started as asked (unknown name, bad output root, frozen app without one)."""


def frozen():
    """True inside the PyInstaller app (sys.frozen)."""
    return bool(getattr(sys, "frozen", False))


def repo_root():
    """Source: the repo root. Frozen: the bundle folder holding the same repo-relative files (sys._MEIPASS)."""
    if frozen():
        return os.path.abspath(sys._MEIPASS)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _inside(path, top):
    """True if `path` is `top` or below it. Compared without case on every system (macOS folders usually ignore
    case), so a differently spelled bundle path is still refused (E2)."""
    path, top = os.path.normcase(path).lower(), os.path.normcase(top).lower()
    return path == top or path.startswith(top.rstrip(os.sep) + os.sep)


def _check_out(path):
    """`path` as an output root, normalised. ToolError unless it is absolute, has no folder named "data" or
    "firmware" (as given and with links resolved) and, frozen, lies outside the bundle. # E2"""
    if not isinstance(path, str) or not os.path.isabs(path):
        raise ToolError(f"the output folder must be an absolute path: {path!r}")
    path = os.path.normpath(path)
    for form in (path, os.path.realpath(path)):
        parts = {p.lower() for p in form.replace("\\", "/").split("/")}
        bad = sorted(parts & set(REFUSED_PARTS))
        if bad:
            raise ToolError(f"refusing an output folder inside a {bad[0]!r} folder: {path}")
        if frozen() and _inside(form, os.path.realpath(repo_root())):
            raise ToolError(f"refusing an output folder inside the program's own files: {path}")
    return path


def out_root():
    """The output root builders write under: os.environ[OUT_ENV] if set (must be absolute, must not be inside a
    "firmware" or "data" folder or the bundle), else <repo>/out from source; frozen without OUT_ENV -> ToolError.
    Builders replace their os.path.join(<repo>, "out", ...) paths with os.path.join(out_root(), ...)."""
    env = os.environ.get(OUT_ENV)
    if env:
        return _check_out(env)
    if frozen():
        raise ToolError(f"{OUT_ENV} is not set: the program gives every build its own output folder")
    return os.path.join(repo_root(), "out")


def shown(path):
    """`path` for a message: relative to the folder that holds the output root (so "out/..." as before) when that
    is possible, else absolute (another drive, or no output root)."""
    try:
        return os.path.relpath(path, os.path.dirname(out_root()))
    except (ValueError, ToolError):
        return os.path.abspath(path)


def _app():
    """The program a frozen child starts as: the AppImage itself on Linux (its own mount), else this executable."""
    appimage = os.environ.get("APPIMAGE")
    if sys.platform.startswith("linux") and appimage:
        if not (os.path.isabs(appimage) and os.path.isfile(appimage)):
            raise ToolError(f"APPIMAGE does not name a file: {appimage!r}")
        return appimage
    return sys.executable


def command(name, args):
    """The argv that starts tool `name` with `args` (see the module docstring). ToolError for a name not in TOOLS or
    an argument that is not a string."""
    if name not in TOOLS:
        raise ToolError(f"not a tool this program starts: {name!r}")
    args = list(args)
    if not all(isinstance(x, str) for x in args):
        raise ToolError("tool arguments must be strings")
    if frozen():
        return [_app(), TOOL_FLAG, name] + args
    return [sys.executable, "-I", "-B", os.path.join(repo_root(), *TOOLS[name].split("/"))] + args


def child_env(out=None):
    """The environment for a child: os.environ, plus OUT_ENV=out when given (checked as out_root checks it), plus
    PYINSTALLER_RESET_ENVIRONMENT=1 when frozen."""
    env = dict(os.environ)
    if out is not None:
        env[OUT_ENV] = _check_out(out)
    if frozen():
        env[RESET_ENV] = "1"
    return env


def _child_cwd():
    """Source: the repo root, as the tools have always run. Frozen: the home folder, never the bundle, so a child
    never holds the parent's unpack folder open (Windows cannot delete a folder that is a process's cwd)."""
    return os.path.expanduser("~") if frozen() else repo_root()


def detach_kw(breakaway=True):
    """I16: the Popen keyword arguments of a detached child (see the module docstring)."""
    if sys.platform == "win32":
        flags = CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        return {"creationflags": flags | CREATE_BREAKAWAY_FROM_JOB if breakaway else flags}
    return {"start_new_session": True}


def extract_and_run():
    """True in a frozen Linux AppImage that runs unpacked (no FUSE): $APPIMAGE_EXTRACT_AND_RUN is 1 (AppRun sets it
    in that mode) or the bundle lies inside an appimage_extracted_* folder."""
    if not (frozen() and sys.platform.startswith("linux") and os.environ.get("APPIMAGE")):
        return False
    if os.environ.get(EXTRACT_ENV) == "1":
        return True
    parts = os.path.realpath(repo_root()).replace("\\", "/").split("/")
    return any(p.startswith(EXTRACTED_PREFIX) for p in parts)


def detached_env(env):
    """The environment of a detached child: `env` unchanged, except in extract-and-run mode (see the module
    docstring): a new private TMPDIR, APPIMAGE_EXTRACT_AND_RUN=1 and no NO_CLEANUP, so the child runs from its own
    unpacked copy that the window's exit cannot delete. ToolError when that folder cannot be made (fail closed)."""
    if not extract_and_run():
        return env
    try:
        own = tempfile.mkdtemp(prefix="colmi-ring-updater-child-")
    except OSError as e:
        raise ToolError(f"no private folder for the install child's own copy of the program "
                        f"({type(e).__name__})") from None
    env = dict(env)
    env["TMPDIR"], env[EXTRACT_ENV] = own, "1"
    env.pop("NO_CLEANUP", None)
    return env


def _popen(name, args, stdin, out, detach):
    argv, cwd, env = command(name, args), _child_cwd(), child_env(out)
    if detach:
        env = detached_env(env)                 # before any start: a refusal starts nothing

    def start(kw):
        return subprocess.Popen(argv, cwd=cwd, env=env, stdin=stdin, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", bufsize=1,
                                shell=False, **kw)
    if not detach:
        return start({})
    try:                                    # I16: the window's exit, console or job must not end the child
        return start(detach_kw(True))
    except OSError as e:
        if sys.platform != "win32" or getattr(e, "winerror", None) != ERROR_ACCESS_DENIED:
            raise
    return start(detach_kw(False))          # a job without breakaway: the child stays in it (as before)


def run_tool(name, args, stdin_json=None, *, out=None, detach=False):
    """Start tool `name` and return the subprocess.Popen: stdout a text pipe (one event or message per line, UTF-8),
    stderr merged into it, stdin a pipe that first receives json.dumps(stdin_json) + "\\n" when given and then stays
    open (ringcheck reads "stop" or EOF from it). detach=True starts the child so the window's exit, console signal
    or job does not end it (detach_kw: Windows own process group, own hidden console, out of the window's job when
    the job allows it; POSIX start_new_session; I16, used for ringupdate). The caller reads stdout and waits;
    nothing here interprets the output."""
    p = _popen(name, args, subprocess.PIPE, out, detach)
    if stdin_json is not None:
        try:
            p.stdin.write(json.dumps(stdin_json) + "\n")
            p.stdin.flush()
        except OSError:                     # the child has already ended: its exit code and output say why
            pass
    return p


def run_tool_wait(name, args, *, out=None, timeout=None):
    """run_tool without stdin, waited for: (exit code, output text). Used by build.py for each builder (E2). A child
    still running after `timeout` seconds is killed and ToolError raised; an interrupted wait also kills it."""
    p = _popen(name, args, subprocess.DEVNULL, out, False)
    try:
        text, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill(p)
        raise ToolError(f"{name} did not finish within {timeout} s and was stopped")
    except BaseException:
        _kill(p)
        raise
    return p.returncode, text


def _kill(p):
    """Kill a child and collect what it wrote. A grandchild that kept the pipe open (a builder's own child, or a
    frozen app's unpacked process) must not make this wait forever: after KILL_WAIT s the output is given up."""
    p.kill()
    try:
        p.communicate(timeout=KILL_WAIT)
    except subprocess.TimeoutExpired:
        pass


def dispatch(argv):
    """Frozen entry: argv = ["--tool", name, *args]. Runs TOOLS[name] from repo_root() in this process
    (runpy.run_path, run_name "__main__", sys.argv = [path, *args]) and returns its exit code. ToolError otherwise."""
    if len(argv) < 2 or argv[0] != TOOL_FLAG:
        raise ToolError(f"expected {TOOL_FLAG} NAME [ARGS...]")
    name = argv[1]
    if name not in TOOLS:
        raise ToolError(f"not a tool this program starts: {name!r}")
    path = os.path.join(repo_root(), *TOOLS[name].split("/"))
    saved = sys.argv
    sys.argv = [path] + list(argv[2:])
    try:
        runpy.run_path(path, run_name="__main__")
    except SystemExit as e:
        return _exit_code(e.code)
    finally:
        sys.argv = saved
    return 0


def _exit_code(code):
    """sys.exit's argument as a process exit code: None 0, an int as it is, anything else printed and 1."""
    if code is None:
        return 0
    if isinstance(code, int):
        return code
    print(code, file=sys.stderr)
    return 1
