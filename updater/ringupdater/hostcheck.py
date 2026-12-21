"""hostcheck.py -- facts about this computer the updater checks before and during an update: one copy running (A1),
system floor (A2), kept awake (H1), restart waiting (H2), power (H3), Bluetooth state (S1 hint). Standard library
only (ctypes, winreg, subprocess, os); no Bluetooth library. Every function takes system_name ("windows" | "macos" |
"linux"; default: this system) and fails closed: a fact it cannot read counts as not ok. Owner: M4.
Interfaces: scratch interfaces.md section 3.6.

Everything the functions ask the system goes through HOST (class Host): the registry, files, commands, the Windows
power and sleep calls, the file lock. Tests replace HOST with a fake to play Windows, macOS and Linux on one PC.
"""
import contextlib
import errno
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass

RESTART_STATES = ("none", "pending", "required", "unknown")      # H2: required refuses, pending warns
RESTART_REFUSED = ("required", "unknown")                        # H2: the states the runner refuses
BLUETOOTH_STATES = ("on", "off", "missing", "unknown")          # S1 hint only; the scan child decides
SYSTEMS = ("windows", "macos", "linux")
OS_FLOOR = {"windows": 22000, "macos": (11, 0), "linux": (5, 62)}   # = models.OS_FLOOR (test_hostcheck pins it)
FLOOR_TEXT = {"windows": "Windows 11 (build 22000)", "macos": "macOS 11", "linux": "BlueZ 5.62"}

ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
WIN_REBOOT_REQUIRED = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
WIN_REBOOT_PENDING = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
WIN_SESSION_MANAGER = r"SYSTEM\CurrentControlSet\Control\Session Manager"
LINUX_REBOOT_FILE = "/run/reboot-required"
LINUX_POWER = "/sys/class/power_supply"
LINUX_BT = "/sys/class/bluetooth"
LINUX_RFKILL = "/sys/class/rfkill"
BLUEZ_VERSION_COMMANDS = (("/usr/libexec/bluetooth/bluetoothd", "--version"),
                          ("/usr/lib/bluetooth/bluetoothd", "--version"),
                          ("/usr/sbin/bluetoothd", "--version"),
                          ("bluetoothctl", "--version"))
LOCK_BUSY = (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK)   # A1: another copy holds the lock (msvcrt: EACCES)
AWAKE_SETTLE = 0.5                # seconds a keep-awake helper must stay running to count as held (H1)
COMMAND_TIMEOUT = 10.0
APP_NAME = "Colmi Ring Updater"


class HostError(Exception):
    """A host rule refuses. code = Appendix A code ("A1", "A2", "H1", ...); text = plain words for the screen."""

    def __init__(self, code, text):
        super().__init__(f"{code}: {text}")
        self.code, self.text = code, text


@dataclass(frozen=True)
class Power:
    """H3. ok = plugged in, or no battery at all (a desktop), or percent >= the minimum; unknown -> not ok."""
    plugged: object               # bool | None (None: unknown)
    percent: object               # int | None (None: no battery or unknown)
    ok: bool


@dataclass(frozen=True)
class Floor:
    """A2. found / need are plain words ("Windows build 22631", "macOS 11", "BlueZ 5.62")."""
    ok: bool
    found: str
    need: str


# ------------------------------------------------------------------------------------------------ the system seam
class Host:
    """The real system. Every method returns None (or False) when it cannot tell; none of them raises."""

    def run(self, argv, timeout=COMMAND_TIMEOUT):
        """(exit code, stdout + stderr text) of a command, or None when it cannot run or times out."""
        try:
            done = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, env=child_env(),
                                  errors="replace", stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError, ValueError):
            return None
        return done.returncode, (done.stdout or "") + (done.stderr or "")

    def spawn(self, argv):
        """A running helper process (Popen) or None."""
        try:
            return subprocess.Popen(list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, env=child_env())
        except (OSError, ValueError):
            return None

    def read_text(self, path):
        try:
            with open(path, encoding="ascii", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def exists(self, path):
        return os.path.exists(path)

    def listdir(self, path):
        """Sorted names in a folder, [] if it is missing, None if it cannot be read."""
        try:
            return sorted(os.listdir(path))
        except FileNotFoundError:
            return []
        except OSError:
            return None

    def reg_key(self, path):
        """HKLM key: True present, False absent, None unreadable."""
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path):
                return True
        except FileNotFoundError:
            return False
        except (OSError, ImportError):
            return None

    def reg_value(self, path, name):
        """HKLM value: the data, False when absent, None unreadable."""
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
                return winreg.QueryValueEx(k, name)[0]
        except FileNotFoundError:
            return False
        except (OSError, ImportError):
            return None

    def execution_state(self, flags):
        """SetThreadExecutionState(flags): the previous state, 0 on failure."""
        try:
            import ctypes
            f = ctypes.windll.kernel32.SetThreadExecutionState
            f.restype, f.argtypes = ctypes.c_uint32, [ctypes.c_uint32]
            return int(f(flags))
        except (OSError, AttributeError, ImportError):
            return 0

    def power_status(self):
        """GetSystemPowerStatus: (ACLineStatus, BatteryFlag, BatteryLifePercent) or None."""
        try:
            import ctypes

            class Status(ctypes.Structure):
                _fields_ = [("ac", ctypes.c_ubyte), ("flag", ctypes.c_ubyte), ("percent", ctypes.c_ubyte),
                            ("saver", ctypes.c_ubyte), ("life", ctypes.c_uint32), ("full", ctypes.c_uint32)]
            s = Status()
            if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s)):
                return None
            return s.ac, s.flag, s.percent
        except (OSError, AttributeError, ImportError):
            return None

    def windows_build(self):
        try:
            return int(sys.getwindowsversion().build)
        except (AttributeError, ValueError):
            return None

    def mac_version(self):
        import platform
        return platform.mac_ver()[0] or None

    def pid(self):
        return os.getpid()

    def lock(self, fd):
        """Take an exclusive, non-blocking lock on an open file: True when held, False when another process holds
        it, None when locking itself failed (for example a network home folder without locks)."""
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError as ex:
            return False if ex.errno in LOCK_BUSY else None

    def unlock(self, fd):
        try:
            if os.name == "nt":
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass

    def sleep(self, seconds):
        time.sleep(seconds)


def child_env():
    """The environment for system commands. A frozen Linux app sets LD_LIBRARY_PATH to its own libraries; system
    programs must run with the original value (PyInstaller keeps it as LD_LIBRARY_PATH_ORIG)."""
    env = dict(os.environ)
    if "LD_LIBRARY_PATH_ORIG" in env:
        env["LD_LIBRARY_PATH"] = env["LD_LIBRARY_PATH_ORIG"]
    elif getattr(sys, "frozen", False):
        env.pop("LD_LIBRARY_PATH", None)
    return env


HOST = Host()


def system():
    """"windows" | "macos" | "linux" from sys.platform; HostError("A2") for anything else."""
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    raise HostError("A2", "This program runs on Windows 11, macOS 11 or later, and Linux only.")


def _system(system_name):
    name = system_name or system()
    if name not in SYSTEMS:
        raise HostError("A2", "This program runs on Windows 11, macOS 11 or later, and Linux only.")
    return name


# ------------------------------------------------------------------------------------------------ H1 keep awake
def _helper_held(name, proc):
    """A keep-awake helper counts as held when it is still running after AWAKE_SETTLE seconds and, on Linux, logind
    lists its inhibitor (systemd-inhibit could still be waiting for a password prompt)."""
    if proc is None:
        return False
    HOST.sleep(AWAKE_SETTLE)
    if proc.poll() is not None:
        return False
    return name != "linux" or _inhibitor_listed(proc.pid)


def _inhibitor_listed(pid):
    out = HOST.run(["systemd-inhibit", "--list", "--no-pager", "--no-legend"], timeout=5)
    if out is None or out[0] != 0:
        return False
    return any(APP_NAME in line and str(pid) in line.split() and "block" in line.split()
               for line in out[1].splitlines())


def _stop(proc):
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        with contextlib.suppress(Exception):
            proc.kill()


def _awake_argv(name, pid):
    if name == "macos":
        return ["caffeinate", "-i", "-w", str(pid)]
    return ["systemd-inhibit", "--what=sleep:idle", f"--who={APP_NAME}", "--why=Updating a ring's firmware",
            "--mode=block", "sh", "-c", f"while kill -0 {pid} 2>/dev/null; do sleep 2; done"]


@contextlib.contextmanager
def keep_awake(system_name=None):
    """H1. Context manager keeping the computer from sleeping until it exits: Windows SetThreadExecutionState(
    ES_CONTINUOUS | ES_SYSTEM_REQUIRED), macOS `caffeinate -i -w <pid>`, Linux logind Inhibit("sleep:idle") through
    `systemd-inhibit` (its command ends when this process ends). HostError("H1") on entry when it cannot; always
    released on exit. Windows ties the request to the calling thread: enter and exit on one long-lived thread."""
    name = _system(system_name)
    if name == "windows":
        if not HOST.execution_state(ES_CONTINUOUS | ES_SYSTEM_REQUIRED):                       # H1
            raise HostError("H1", "This computer could not be kept awake.")
        try:
            yield
        finally:
            HOST.execution_state(ES_CONTINUOUS)
        return
    proc = HOST.spawn(_awake_argv(name, HOST.pid()))
    if not _helper_held(name, proc):                                                           # H1
        if proc is not None:
            _stop(proc)
        raise HostError("H1", "This computer could not be kept awake.")
    try:
        yield
    finally:
        _stop(proc)


# ------------------------------------------------------------------------------------------------ H2 restart waiting
def restart_state(system_name=None):
    """H2. One of RESTART_STATES. Windows: the RebootRequired key (Windows Update) -> "required", RebootPending
    (servicing) or PendingFileRenameOperations -> "pending", registry unreadable -> "unknown" (refused like
    "required"). Linux: /run/reboot-required -> "pending". macOS: "none"."""
    name = _system(system_name)
    if name == "macos":
        return "none"
    if name == "linux":
        return "pending" if HOST.exists(LINUX_REBOOT_FILE) else "none"
    required = HOST.reg_key(WIN_REBOOT_REQUIRED)
    pending = HOST.reg_key(WIN_REBOOT_PENDING)
    renames = HOST.reg_value(WIN_SESSION_MANAGER, "PendingFileRenameOperations")
    if required is None or pending is None or renames is None:                                 # H2: fail closed
        return "unknown"
    if required:                                                                               # H2: refuses
        return "required"
    if pending or renames:                                                                     # H2: warns
        return "pending"
    return "none"


# ------------------------------------------------------------------------------------------------ H3 power
def _power(plugged, percent, has_battery, minimum):
    """H3 rule: plugged in, or no battery and not known to be on battery, or percent >= minimum."""
    ok = plugged is True or (not has_battery and plugged is not False) or (
        isinstance(percent, int) and percent >= minimum)
    return Power(plugged, percent, bool(ok))


def _power_windows(minimum):
    status = HOST.power_status()
    if status is None:
        return Power(None, None, False)
    ac, flag, percent = status
    plugged = {0: False, 1: True}.get(ac)
    if flag == 255:                                       # battery state unknown
        return _power(plugged, None, True, minimum)
    if flag & 128:                                        # no system battery
        return _power(plugged, None, False, minimum)
    return _power(plugged, percent if 0 <= percent <= 100 else None, True, minimum)


def parse_pmset(text):
    """(plugged, percent) from `pmset -g batt`; plugged None when the power source is not named."""
    first = text.splitlines()[0] if text else ""
    plugged = None
    if "'AC Power'" in first:
        plugged = True
    elif "'Battery Power'" in first or "'UPS Power'" in first:
        plugged = False
    hit = re.search(r"InternalBattery[^\n]*?\t\s*(\d{1,3})%", text or "")
    percent = int(hit.group(1)) if hit and int(hit.group(1)) <= 100 else None
    return plugged, percent


def _power_macos(minimum):
    out = HOST.run(["pmset", "-g", "batt"])
    if out is None or out[0] != 0:
        return Power(None, None, False)
    plugged, percent = parse_pmset(out[1])
    return _power(plugged, percent, True, minimum)       # a Mac without a battery reports 'AC Power' (plugged)


def _read_int(path):
    text = HOST.read_text(path)
    try:
        return int(text.strip())
    except (AttributeError, ValueError):
        return None


def _power_linux(minimum):
    names = HOST.listdir(LINUX_POWER)
    if names is None or not HOST.exists(LINUX_POWER):    # H3: a desktop has the folder, empty; none at all: unknown
        return Power(None, None, False)
    mains, levels = [], []
    for n in names:
        base = f"{LINUX_POWER}/{n}"
        kind = (HOST.read_text(f"{base}/type") or "").strip()
        if (HOST.read_text(f"{base}/scope") or "").strip().lower() == "device":
            continue                                      # a mouse or a headset, not this computer
        if kind in ("Mains", "USB", "USB_C", "USB_PD", "USB_PD_DRP"):
            mains.append(_read_int(f"{base}/online"))
        elif kind == "Battery":
            if _read_int(f"{base}/present") == 0:
                continue
            levels.append(_read_int(f"{base}/capacity"))
        elif kind == "UPS":
            mains.append(None)                            # a UPS cannot tell us whether the wall power is on
    if any(m == 1 for m in mains):
        plugged = True
    elif mains and all(m == 0 for m in mains):
        plugged = False
    else:
        plugged = None
    known = [v for v in levels if isinstance(v, int) and 0 <= v <= 100]
    percent = min(known) if known and len(known) == len(levels) else None
    return _power(plugged, percent, bool(levels) or None in mains, minimum)    # an unreadable supply may be one


def power_ok(minimum, system_name=None):
    """H3. Power with ok computed against `minimum` (models.HOST_BATTERY_MIN, passed by the runner). Read from
    GetSystemPowerStatus (Windows), `pmset -g batt` (macOS), /sys/class/power_supply (Linux)."""
    name = _system(system_name)
    return {"windows": _power_windows, "macos": _power_macos, "linux": _power_linux}[name](minimum)    # H3


# ------------------------------------------------------------------------------------------------ S1 hint
def _bluetooth_linux():
    adapters = HOST.listdir(LINUX_BT)
    if adapters is None:
        return "unknown"
    if not [a for a in adapters if a.startswith("hci")]:
        return "missing"
    for r in HOST.listdir(LINUX_RFKILL) or []:
        base = f"{LINUX_RFKILL}/{r}"
        if (HOST.read_text(f"{base}/type") or "").strip() == "bluetooth" and (
                _read_int(f"{base}/soft") == 1 or _read_int(f"{base}/hard") == 1):
            return "off"
    out = HOST.run(["bluetoothctl", "show"], timeout=5)
    if out is None:
        return "unknown"
    if re.search(r"Powered:\s*yes", out[1]):
        return "on"
    if re.search(r"Powered:\s*no", out[1]):
        return "off"
    return "unknown"


def _bluetooth_macos():
    out = HOST.run(["system_profiler", "SPBluetoothDataType"], timeout=20)
    if out is None or out[0] != 0:
        return "unknown"
    hit = re.search(r"(?:State|Bluetooth Power):\s*(On|Off)\b", out[1])
    return {"On": "on", "Off": "off"}[hit.group(1)] if hit else "unknown"


def bluetooth_state(system_name=None):
    """S1 hint shown before a scan. One of BLUETOOTH_STATES, best effort: "unknown" whenever it cannot tell (the
    scan child's error is the real answer). Windows always gives "unknown": the radio state needs WinRT."""
    name = _system(system_name)
    if name == "linux":
        return _bluetooth_linux()
    if name == "macos":
        return _bluetooth_macos()
    return "unknown"


# ------------------------------------------------------------------------------------------------ A1 one copy
@contextlib.contextmanager
def single_instance(folder):
    """A1. Context manager: an OS lock on <folder>/instance.lock held for the window's lifetime (msvcrt.locking /
    fcntl.flock). HostError("A1") when another copy holds it, or when the lock cannot be taken at all (other text).
    The file stays; only the lock matters."""
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        fd = os.open(os.path.join(folder, "instance.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        raise HostError("A1", "The program's folder cannot be used.") from None
    try:
        held = HOST.lock(fd)
        if held is None:                                                                       # A1: fail closed
            raise HostError("A1", "The program's folder cannot be locked, so a second copy could not be noticed.")
        if not held:                                                                           # A1
            raise HostError("A1", "Colmi Ring Updater is already open.")
        try:
            yield
        finally:
            HOST.unlock(fd)
    finally:
        os.close(fd)


# ------------------------------------------------------------------------------------------------ A2 system floor
def _major_minor(text):
    """(major, minor) from the first "N" or "N.M" in text, or None."""
    hit = re.search(r"(\d+)(?:\.(\d+))?", text or "")
    return (int(hit.group(1)), int(hit.group(2) or 0)) if hit else None


def _floor_windows():
    build = HOST.windows_build()
    found = f"Windows build {build}" if build else "unknown"
    return Floor(bool(build and build >= OS_FLOOR["windows"]), found, FLOOR_TEXT["windows"])


def _floor_macos():
    v = _major_minor(HOST.mac_version())
    if v is None or v < OS_FLOOR["macos"]:               # an old-SDK build sees "10.16" on macOS 11+: ask sw_vers
        out = HOST.run(["sw_vers", "-productVersion"])
        v = (_major_minor(out[1]) if out and out[0] == 0 else None) or v
    if v is None:
        return Floor(False, "unknown", FLOOR_TEXT["macos"])
    return Floor(v >= OS_FLOOR["macos"], f"macOS {v[0]}.{v[1]}", FLOOR_TEXT["macos"])


def _floor_linux():
    for argv in BLUEZ_VERSION_COMMANDS:
        out = HOST.run(argv, timeout=5)
        hit = re.search(r"(\d+)\.(\d+)", out[1]) if out and out[0] == 0 else None
        if hit:
            v = (int(hit.group(1)), int(hit.group(2)))
            return Floor(v >= OS_FLOOR["linux"], f"BlueZ {v[0]}.{v[1]}", FLOOR_TEXT["linux"])
    return Floor(False, "BlueZ not found", FLOOR_TEXT["linux"])


def os_floor(system_name=None):
    """A2. Floor: Windows build >= 22000, macOS >= 11, BlueZ >= 5.62 (bluetoothd --version, else
    `bluetoothctl --version`); unreadable -> ok False."""
    name = _system(system_name)
    return {"windows": _floor_windows, "macos": _floor_macos, "linux": _floor_linux}[name]()     # A2
