"""keepawake.py -- keep this computer from sleeping for as long as this process runs (request R1; plan H1, I16).

ringupdate.py holds it in session mode `install` from before the first contact (the scan) to its exit, so a send
carries on if the window that started it dies: the window's own hold (hostcheck.keep_awake) ends with the window.
Best effort: hold() never raises and never stops an install (the window refused to start without its own hold, H1);
ringupdate reports the result as an `awake` event.

    Windows  SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) on the calling thread, ES_CONTINUOUS alone
             on release. Windows drops the request by itself when the thread or the process ends.
    macOS    caffeinate -i -w <own pid>: ends by itself when this process ends.
    Linux    systemd-inhibit --what=sleep --mode=block sh -c 'while kill -0 <own pid>; do sleep 2; done': logind's
             block inhibitor ends at most 2 s after this process ends. Missing, or refused at once (no logind,
             polkit): not held, with the reason.
A helper counts as held when it is still running HELPER_SETTLE s after its start. Helpers get none of this process's
standard handles (they never hold the event pipe open), the original LD_LIBRARY_PATH in a frozen Linux app, and are
stopped on release. No import from updater/ (interfaces.md 3.6). HOST is the system seam tests replace.
"""
import contextlib, os, subprocess, sys, time

ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
HELPER_SETTLE = 0.5                 # s a helper must keep running to count as held (a refused one exits at once)
STOP_WAIT = 3                       # s to wait for a stopped helper
WHO = "Colmi Ring Updater"
WHY = "Sending firmware to a ring"


def helper_env():
    """The environment for a system helper: a frozen Linux app sets LD_LIBRARY_PATH to its own libraries; system
    programs must run with the original value (PyInstaller keeps it as LD_LIBRARY_PATH_ORIG)."""
    env = dict(os.environ)
    if "LD_LIBRARY_PATH_ORIG" in env:
        env["LD_LIBRARY_PATH"] = env["LD_LIBRARY_PATH_ORIG"]
    elif getattr(sys, "frozen", False):
        env.pop("LD_LIBRARY_PATH", None)
    return env


class Host:
    """The real system calls (tests replace HOST with a fake)."""

    def system(self):
        if sys.platform == "win32":
            return "windows"
        if sys.platform == "darwin":
            return "macos"
        if sys.platform.startswith("linux"):
            return "linux"
        return sys.platform

    def pid(self):
        return os.getpid()

    def execution_state(self, flags):
        """SetThreadExecutionState(flags) on the calling thread; True when Windows accepted it."""
        import ctypes
        fn = ctypes.WinDLL("kernel32").SetThreadExecutionState
        fn.argtypes, fn.restype = [ctypes.c_uint32], ctypes.c_uint32
        return fn(flags) != 0

    def spawn(self, argv):
        """Start a helper with no standard handle of this process; None when it cannot be started."""
        try:
            return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, env=helper_env(), close_fds=True, shell=False)
        except (OSError, ValueError):
            return None

    def sleep(self, seconds):
        time.sleep(seconds)


HOST = Host()


class Hold:
    """The result of hold(): held (bool), how (the mechanism), text (why not held; "" when held). release() undoes
    it; it can be called more than once and never raises."""

    def __init__(self, held, how, text="", undo=None):
        self.held, self.how, self.text, self._undo = bool(held), how, text, undo

    def release(self):
        undo, self._undo = self._undo, None
        if undo is not None:
            try:
                undo()
            except Exception:                   # best effort: the OS drops it when this process ends anyway
                pass


def helper_argv(name, pid):
    """The helper command for macOS or Linux, bound to process `pid`."""
    if name == "macos":
        return ["caffeinate", "-i", "-w", str(pid)]
    return ["systemd-inhibit", "--what=sleep", f"--who={WHO}", f"--why={WHY}", "--mode=block",
            "sh", "-c", f"while kill -0 {pid} 2>/dev/null; do sleep 2; done"]


def _stop(proc):
    try:
        proc.terminate()
        proc.wait(STOP_WAIT)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def hold(system_name=None):
    """Keep the computer awake from now until release() or the end of this process. Never raises: a Hold with
    held False and the reason when it cannot."""
    try:
        name = system_name or HOST.system()
        if name == "windows":
            how = "SetThreadExecutionState"
            if HOST.execution_state(ES_CONTINUOUS | ES_SYSTEM_REQUIRED):
                return Hold(True, how, "", lambda: HOST.execution_state(ES_CONTINUOUS))
            return Hold(False, how, "Windows refused the request")
        if name in ("macos", "linux"):
            argv = helper_argv(name, HOST.pid())
            how = argv[0]
            proc = HOST.spawn(argv)
            if proc is None:
                return Hold(False, how, f"{how} could not be started")
            HOST.sleep(HELPER_SETTLE)
            code = proc.poll()
            if code is not None:
                return Hold(False, how, f"{how} ended at once (exit {code})")
            return Hold(True, how, "", lambda: _stop(proc))
        return Hold(False, "none", f"no way to keep this system awake ({name})")
    except Exception as ex:                     # best effort: never a stop
        return Hold(False, "error", f"keep-awake failed ({type(ex).__name__})")


@contextlib.contextmanager
def kept_awake(system_name=None):
    """hold() for the block, released when it ends (also on an exception)."""
    h = hold(system_name)
    try:
        yield h
    finally:
        h.release()
