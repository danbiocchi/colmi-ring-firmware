"""test_hostcheck.py -- offline tests of ringupdater/hostcheck.py (M4): one copy (A1), system floor (A2), kept awake
(H1), restart waiting (H2), power (H3) and the Bluetooth hint (S1), each on simulated Windows, macOS and Linux
through a fake HOST with canned registry values, files and command outputs. Then a read-only pass over the real
functions of the system it runs on (keep-awake is taken and released). No ring, no Bluetooth: fakebleak's guard is
installed first, and hostcheck must not import bleak or the tools.

    python -I -B updater/test_hostcheck.py

Exit 0 = every check passed.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(os.path.dirname(HERE), "tools")
sys.path.insert(0, TOOLS)           # -I implies -P
sys.path.insert(0, HERE)
import fakebleak
fakebleak.install()                 # no world: any real BleakScanner / BleakClient use fails at once

import ast
import contextlib
import errno
import tempfile
from types import SimpleNamespace

import models
from ringupdater import hostcheck as hc

PASSES, FAILS = [0], []


def check(cond, msg):
    if cond:
        PASSES[0] += 1
    else:
        FAILS.append(msg)
        print("FAIL", msg)


def host_error(fn, *a, **k):
    """The HostError code fn raises, or None."""
    try:
        r = fn(*a, **k)
        if hasattr(r, "__enter__"):
            with r:
                pass
    except hc.HostError as ex:
        return ex.code
    return None


# ------------------------------------------------------------------------------------------------ fake system
class Proc:
    def __init__(self, exits_with=None, pid=4321):
        self.exits_with, self.pid, self.terminated, self.killed = exits_with, pid, False, False

    def poll(self):
        return 0 if self.terminated else self.exits_with

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.killed = True


class FakeHost:
    """Canned answers. runs: {argv tuple: (code, text) | None}; files: {path: text}; dirs: {path: [names] | None}."""

    def __init__(self, **kw):
        self.runs, self.files, self.dirs, self.keys, self.values = {}, {}, {}, {}, {}
        self.es_return, self.es_calls, self.power, self.build, self.mac = 0x80000000, [], None, None, None
        self.proc, self.spawned, self.locks, self.lock_ok, self.slept = None, [], [], True, []
        for k, v in kw.items():
            setattr(self, k, v)

    def run(self, argv, timeout=10.0):
        return self.runs.get(tuple(argv))

    def spawn(self, argv):
        self.spawned.append(list(argv))
        return self.proc

    def read_text(self, path):
        return self.files.get(path)

    def exists(self, path):
        return path in self.files or path in self.dirs      # a folder listed as None exists but is unreadable

    def listdir(self, path):
        return self.dirs.get(path, [])

    def reg_key(self, path):
        return self.keys.get(path, False)

    def reg_value(self, path, name):
        return self.values.get((path, name), False)

    def execution_state(self, flags):
        self.es_calls.append(flags)
        return self.es_return

    def power_status(self):
        return self.power

    def windows_build(self):
        return self.build

    def mac_version(self):
        return self.mac

    def pid(self):
        return 777

    def lock(self, fd):
        self.locks.append(fd)
        return self.lock_ok

    def unlock(self, fd):
        self.locks.append(-fd)

    def sleep(self, seconds):
        self.slept.append(seconds)


@contextlib.contextmanager
def fake(**kw):
    host, old = FakeHost(**kw), hc.HOST
    hc.HOST = host
    try:
        yield host
    finally:
        hc.HOST = old


# ------------------------------------------------------------------------------------------------ tests
def test_shape():
    src = open(os.path.join(HERE, "ringupdater", "hostcheck.py"), encoding="utf-8").read()
    mods = set()
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Import):
            mods |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            mods.add((n.module or "").split(".")[0])
    check(not mods & {"bleak", "dbus_fast", "dbus_next", "winrt", "objc", "models", "sysble", "ringlink"},
          f"hostcheck imports a Bluetooth library or a tool: {sorted(mods)}")
    check(mods <= {"contextlib", "errno", "os", "re", "subprocess", "sys", "time", "dataclasses", "winreg", "ctypes",
                   "msvcrt", "fcntl", "platform"}, f"hostcheck imports beyond the standard library: {sorted(mods)}")
    check(dict(hc.OS_FLOOR) == dict(models.OS_FLOOR), "A2 hostcheck.OS_FLOOR equals models.OS_FLOOR")
    check(set(hc.RESTART_REFUSED) == {"required", "unknown"}, "H2 refused restart states")
    for fn in (hc.restart_state, hc.bluetooth_state, hc.os_floor):
        check(host_error(fn, "amiga") == "A2", f"{fn.__name__} refuses an unknown system")
    check(host_error(hc.power_ok, 30, "amiga") == "A2", "power_ok refuses an unknown system")
    check(host_error(hc.keep_awake, "amiga") == "A2", "keep_awake refuses an unknown system")
    check(hc.system() in hc.SYSTEMS, "system() names this system")


def test_keep_awake_h1():
    want = hc.ES_CONTINUOUS | hc.ES_SYSTEM_REQUIRED
    with fake() as h:
        with hc.keep_awake("windows"):
            check(h.es_calls == [want], "H1 windows asks ES_CONTINUOUS | ES_SYSTEM_REQUIRED")
        check(h.es_calls == [want, hc.ES_CONTINUOUS], "H1 windows released on exit")
    with fake() as h:
        try:
            with hc.keep_awake("windows"):
                raise KeyError("inside")
        except KeyError:
            pass
        check(h.es_calls[-1] == hc.ES_CONTINUOUS, "H1 windows released after an error inside")
    with fake(es_return=0) as h:
        check(host_error(hc.keep_awake, "windows") == "H1" and len(h.es_calls) == 1, "H1 windows call fails")
    with fake(proc=Proc()) as h:
        with hc.keep_awake("macos"):
            check(h.spawned == [["caffeinate", "-i", "-w", "777"]] and not h.proc.terminated,
                  "H1 macos caffeinate -i -w <pid> held")
        check(h.proc.terminated, "H1 macos caffeinate stopped on exit")
    with fake(proc=None) as h:
        check(host_error(hc.keep_awake, "macos") == "H1", "H1 macos caffeinate missing")
    with fake(proc=Proc(exits_with=1)) as h:
        check(host_error(hc.keep_awake, "macos") == "H1" and h.proc.terminated, "H1 macos caffeinate exits at once")
    listing = ("Colmi Ring Updater 1000 me 4321 systemd-inhibit sleep:idle Updating a ring's firmware block\n")
    runs = {("systemd-inhibit", "--list", "--no-pager", "--no-legend"): (0, listing)}
    with fake(proc=Proc(pid=4321), runs=runs) as h:
        with hc.keep_awake("linux"):
            argv = h.spawned[0]
            check(argv[0] == "systemd-inhibit" and "--what=sleep:idle" in argv and "--mode=block" in argv
                  and argv[-3:-1] == ["sh", "-c"] and "kill -0 777" in argv[-1],
                  f"H1 linux systemd-inhibit until this process ends: {argv}")
            check(h.slept == [hc.AWAKE_SETTLE], "H1 linux helper given time to fail")
        check(h.proc.terminated, "H1 linux inhibitor stopped on exit")
    for label, r in (("not listed", (0, "")), ("other pid", (0, listing.replace("4321", "4322"))),
                     ("other program", (0, listing.replace(hc.APP_NAME, "Some Player"))),
                     ("delay mode", (0, listing.replace("block", "delay"))), ("list fails", (1, listing)),
                     ("no systemd", None)):
        with fake(proc=Proc(pid=4321), runs={("systemd-inhibit", "--list", "--no-pager", "--no-legend"): r}) as h:
            check(host_error(hc.keep_awake, "linux") == "H1" and h.proc.terminated, f"H1 linux inhibitor {label}")
    with fake(proc=Proc(exits_with=1), runs=runs) as h:
        check(host_error(hc.keep_awake, "linux") == "H1", "H1 linux systemd-inhibit refused (polkit, no logind)")
    with fake(proc=None, runs=runs) as h:
        check(host_error(hc.keep_awake, "linux") == "H1", "H1 linux systemd-inhibit missing")


def test_restart_h2():
    req, pend, sm = hc.WIN_REBOOT_REQUIRED, hc.WIN_REBOOT_PENDING, hc.WIN_SESSION_MANAGER
    check(req == r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
          and pend == r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
          and sm == r"SYSTEM\CurrentControlSet\Control\Session Manager",
          "H2 keys (HKLM): Windows Update RebootRequired refuses, servicing RebootPending warns (plan Appendix A)")
    cases = [({}, {}, "none"), ({req: True}, {}, "required"), ({req: True, pend: True}, {}, "required"),
             ({pend: True}, {}, "pending"), ({}, {(sm, "PendingFileRenameOperations"): ["\\??\\C:\\x"]}, "pending"),
             ({}, {(sm, "PendingFileRenameOperations"): []}, "none"),
             ({req: None}, {}, "unknown"), ({pend: None}, {}, "unknown"),
             ({}, {(sm, "PendingFileRenameOperations"): None}, "unknown"),
             ({req: None, pend: True}, {}, "unknown")]
    for keys, values, want in cases:
        with fake(keys=keys, values=values):
            got = hc.restart_state("windows")
            check(got == want and got in hc.RESTART_STATES, f"H2 windows {keys} {values} -> {want} (got {got})")
    check("pending" not in hc.RESTART_REFUSED, "H2 pending only warns")
    with fake(files={"/run/reboot-required": "*** System restart required ***\n"}):
        check(hc.restart_state("linux") == "pending", "H2 linux /run/reboot-required warns")
    with fake():
        check(hc.restart_state("linux") == "none", "H2 linux none")
        check(hc.restart_state("macos") == "none", "H2 macos none")


def test_power_h3():
    for status, want in (((1, 8, 50), (True, 50, True)), ((0, 1, 80), (False, 80, True)),
                         ((0, 2, 29), (False, 29, False)), ((0, 2, 30), (False, 30, True)),
                         ((255, 255, 255), (None, None, False)), ((1, 128, 255), (True, None, True)),
                         ((255, 128, 255), (None, None, True)), ((0, 128, 255), (False, None, False)),
                         ((0, 0, 255), (False, None, False)), ((255, 0, 64), (None, 64, True)),
                         ((255, 0, 12), (None, 12, False)), ((1, 0, 5), (True, 5, True))):
        with fake(power=status):
            p = hc.power_ok(30, "windows")
            check((p.plugged, p.percent, p.ok) == want, f"H3 windows {status} -> {want} (got {p})")
    with fake(power=None):
        check(hc.power_ok(30, "windows") == hc.Power(None, None, False), "H3 windows unreadable")
    ac = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1234)\t85%; charged; 0:00 remaining present: true\n"
    bat = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1234)\t{}%; discharging; 3:10 remaining\n"
    ups = "Now drawing from 'UPS Power'\n -Back-UPS (id=99)\t80%; discharging\n"
    for text, want in ((ac, (True, 85, True)), (bat.format(45), (False, 45, True)),
                       (bat.format(29), (False, 29, False)), (bat.format(30), (False, 30, True)),
                       (ups, (False, None, False)),
                       ("Now drawing from 'AC Power'\n", (True, None, True)), ("garbage", (None, None, False)),
                       ("Now drawing from 'Something'\n -InternalBattery-0 (id=1)\t64%; charging\n", (None, 64, True)),
                       ("Now drawing from 'Something'\n -InternalBattery-0 (id=1)\t9%; charging\n", (None, 9, False)),
                       ("Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t250%; discharging\n",
                        (False, None, False)),
                       ("", (None, None, False))):
        with fake(runs={("pmset", "-g", "batt"): (0, text)}):
            p = hc.power_ok(30, "macos")
            check((p.plugged, p.percent, p.ok) == want, f"H3 macos {text[:40]!r} -> {want} (got {p})")
    for r in (None, (1, ac)):
        with fake(runs={("pmset", "-g", "batt"): r}):
            check(not hc.power_ok(30, "macos").ok, f"H3 macos pmset {r and r[0]} fails closed")
    base = hc.LINUX_POWER

    def linux(supplies):
        files = {}
        for name, props in supplies.items():
            for k, v in props.items():
                files[f"{base}/{name}/{k}"] = f"{v}\n"
        return dict(dirs={base: sorted(supplies)}, files=files)
    cases = [({"AC": {"type": "Mains", "online": 1}, "BAT0": {"type": "Battery", "capacity": 20, "present": 1}},
              (True, 20, True)),
             ({"AC": {"type": "Mains", "online": 0}, "BAT0": {"type": "Battery", "capacity": 50}}, (False, 50, True)),
             ({"AC": {"type": "Mains", "online": 0}, "BAT0": {"type": "Battery", "capacity": 10}}, (False, 10, False)),
             ({}, (None, None, True)),
             ({"AC": {"type": "Mains", "online": 1}}, (True, None, True)),
             ({"AC": {"type": "Mains", "online": 0}, "BAT0": {"type": "Battery"}}, (False, None, False)),
             ({"AC": {"type": "Mains", "online": 0}, "BAT0": {"type": "Battery", "capacity": 80},
               "hid-mouse": {"type": "Battery", "scope": "Device", "capacity": 5}}, (False, 80, True)),
             ({"AC": {"type": "Mains", "online": 0}, "BAT0": {"type": "Battery", "capacity": 80},
               "BAT1": {"type": "Battery", "capacity": 20}}, (False, 20, False)),
             ({"AC": {"type": "Mains", "online": 0}, "BAT0": {"type": "Battery", "capacity": 80},
               "BAT1": {"type": "Battery"}}, (False, None, False)),
             ({"ucsi": {"type": "USB", "online": 1}, "BAT0": {"type": "Battery", "capacity": 3}}, (True, 3, True)),
             ({"AC": {"type": "Mains", "online": 0}, "BAT0": {"type": "Battery", "capacity": 90, "present": 0}},
              (False, None, False)),
             ({"BAT0": {"type": "Battery", "capacity": 64}}, (None, 64, True)),
             ({"BAT0": {"type": "Battery", "capacity": 12}}, (None, 12, False)),
             ({"AC": {"type": "Mains"}}, (None, None, False)),
             ({"ups": {"type": "UPS"}}, (None, None, False)),
             ({"AC": {"type": "Mains", "online": 0}, "BAT0": {"type": "Battery", "capacity": 250}},
              (False, None, False))]
    for supplies, want in cases:
        with fake(**linux(supplies)):
            p = hc.power_ok(30, "linux")
            check((p.plugged, p.percent, p.ok) == want, f"H3 linux {supplies} -> {want} (got {p})")
    with fake(dirs={base: None}):
        check(not hc.power_ok(30, "linux").ok, "H3 linux power_supply unreadable")
    with fake(dirs={}):
        check(hc.power_ok(30, "linux") == hc.Power(None, None, False), "H3 linux without power_supply: unknown")
    with fake(**linux({"AC": {"type": "Mains", "online": 0}, "BAT0": {"type": "Battery", "capacity": 45}})):
        check(not hc.power_ok(50, "linux").ok and hc.power_ok(45, "linux").ok, "H3 the minimum is the caller's")


def test_bluetooth_s1_hint():
    with fake():
        check(hc.bluetooth_state("windows") == "unknown", "S1 hint windows unknown")
    bt, rf = hc.LINUX_BT, hc.LINUX_RFKILL
    show = ("bluetoothctl", "show")
    for kw, want in (
            (dict(dirs={bt: []}), "missing"),
            (dict(dirs={bt: None}), "unknown"),
            (dict(dirs={bt: ["hci0"], rf: ["rfkill0"]}, files={f"{rf}/rfkill0/type": "bluetooth\n",
                                                               f"{rf}/rfkill0/soft": "1\n",
                                                               f"{rf}/rfkill0/hard": "0\n"}), "off"),
            (dict(dirs={bt: ["hci0"], rf: ["rfkill0"]}, files={f"{rf}/rfkill0/type": "bluetooth\n",
                                                               f"{rf}/rfkill0/hard": "1\n"}), "off"),
            (dict(dirs={bt: ["hci0"], rf: ["rfkill0"]}, files={f"{rf}/rfkill0/type": "wlan\n",
                                                               f"{rf}/rfkill0/soft": "1\n"},
                  runs={show: (0, "Controller 00:00:00:00:00:00\n\tPowered: yes\n")}), "on"),
            (dict(dirs={bt: ["hci0"]}, runs={show: (0, "\tPowered: no\n")}), "off"),
            (dict(dirs={bt: ["hci0"]}, runs={show: None}), "unknown"),
            (dict(dirs={bt: ["hci0"]}, runs={show: (1, "No default controller available\n")}), "unknown")):
        with fake(**kw):
            got = hc.bluetooth_state("linux")
            check(got == want and got in hc.BLUETOOTH_STATES, f"S1 hint linux {kw} -> {want} (got {got})")
    prof = ("system_profiler", "SPBluetoothDataType")
    for r, want in (((0, "Bluetooth:\n  Bluetooth Controller:\n    State: On\n"), "on"),
                    ((0, "Bluetooth:\n    State: Off\n"), "off"), ((0, "  Bluetooth Power: On\n"), "on"),
                    ((0, "nothing useful"), "unknown"), ((1, "State: On"), "unknown"), (None, "unknown")):
        with fake(runs={prof: r}):
            check(hc.bluetooth_state("macos") == want, f"S1 hint macos {r} -> {want}")


def lock_result(err):
    """Host.lock's answer when the system lock call fails with errno `err` (both lock modules replaced)."""
    def fail(*_a):
        raise OSError(err, os.strerror(err))
    fakes = {"msvcrt": SimpleNamespace(locking=fail, LK_NBLCK=2),
             "fcntl": SimpleNamespace(flock=fail, LOCK_EX=2, LOCK_NB=4)}
    old = {k: sys.modules.get(k) for k in fakes}
    sys.modules.update(fakes)
    try:
        return hc.Host().lock(-1)
    finally:
        for k, v in old.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def host_error_text(fn, *a):
    try:
        with fn(*a):
            pass
    except hc.HostError as ex:
        return ex.code, ex.text
    return None


def test_single_instance_a1():
    with tempfile.TemporaryDirectory() as d:
        folder = os.path.join(d, "R")
        with hc.single_instance(folder):
            check(os.path.isfile(os.path.join(folder, "instance.lock")), "A1 lock file created")
            got = host_error_text(hc.single_instance, folder)
            check(got and got[0] == "A1" and "already open" in got[1], f"A1 a second copy is refused: {got}")
        with hc.single_instance(folder):
            check(True, "A1 the lock is free again after exit")
        with fake(lock_ok=False) as h:
            got = host_error_text(hc.single_instance, folder)
            check(got and got[0] == "A1" and "already open" in got[1], "A1 refused when the lock is held (posix path)")
            check(len(h.locks) == 1, "A1 no unlock without a lock")
        with fake(lock_ok=None) as h:
            got = host_error_text(hc.single_instance, folder)
            check(got and got[0] == "A1" and "already open" not in got[1] and len(h.locks) == 1,
                  f"A1 a lock that cannot be taken refuses without claiming another copy: {got}")
        for err, want in ((errno.EACCES, False), (errno.EAGAIN, False), (errno.EWOULDBLOCK, False),
                          (errno.ENOLCK, None), (errno.EBADF, None)):
            check(lock_result(err) is want, f"A1 lock errno {errno.errorcode[err]} -> {want}")
        with fake() as h:
            with hc.single_instance(folder):
                pass
            check(len(h.locks) == 2 and h.locks[1] == -h.locks[0], "A1 unlocked on exit")
        blocker = os.path.join(d, "file")
        open(blocker, "w").close()
        check(host_error(hc.single_instance, blocker) == "A1", "A1 an unusable folder is refused")


def test_os_floor_a2():
    for build, ok in ((22000, True), (21999, False), (26100, True), (19045, False), (None, False), (0, False)):
        with fake(build=build):
            f = hc.os_floor("windows")
            check(f.ok == ok and f.need == "Windows 11 (build 22000)" and (build or f.found == "unknown"),
                  f"A2 windows build {build} -> {ok} ({f})")
    sw = ("sw_vers", "-productVersion")
    for mac, sw_out, ok, found in (("14.5", None, True, "macOS 14.5"), ("11.0", None, True, "macOS 11.0"),
                                   ("11", None, True, "macOS 11.0"), ("10.15.7", (0, "10.15.7\n"), False,
                                                                       "macOS 10.15"),
                                   ("10.16", (0, "13.1\n"), True, "macOS 13.1"),
                                   ("10.16", None, False, "macOS 10.16"), (None, (0, "12.7.1\n"), True, "macOS 12.7"),
                                   (None, None, False, "unknown"), ("", (1, "15.0"), False, "unknown")):
        with fake(mac=mac, runs={sw: sw_out}):
            f = hc.os_floor("macos")
            check((f.ok, f.found, f.need) == (ok, found, "macOS 11"), f"A2 macos {mac}/{sw_out} -> {ok} ({f})")
    cmds = hc.BLUEZ_VERSION_COMMANDS
    for runs, ok, found in (({cmds[1]: (0, "5.64\n")}, True, "BlueZ 5.64"),
                            ({cmds[0]: (0, "5.61\n")}, False, "BlueZ 5.61"),
                            ({cmds[0]: (0, "5.62\n")}, True, "BlueZ 5.62"),
                            ({cmds[3]: (0, "bluetoothctl: 5.72\n")}, True, "BlueZ 5.72"),
                            ({cmds[0]: (1, "5.82"), cmds[3]: (0, "bluetoothctl: 5.55\n")}, False, "BlueZ 5.55"),
                            ({}, False, "BlueZ not found"), ({cmds[3]: (0, "no version")}, False, "BlueZ not found")):
        with fake(runs=runs):
            f = hc.os_floor("linux")
            check((f.ok, f.found, f.need) == (ok, found, "BlueZ 5.62"), f"A2 linux {runs} -> {ok} ({f})")


def test_child_env():
    old_env, frozen = dict(os.environ), getattr(sys, "frozen", None)
    try:
        os.environ["LD_LIBRARY_PATH"], os.environ["LD_LIBRARY_PATH_ORIG"] = "/app/_internal", "/usr/lib/x"
        check(hc.child_env()["LD_LIBRARY_PATH"] == "/usr/lib/x", "system commands get the original library path")
        del os.environ["LD_LIBRARY_PATH_ORIG"]
        sys.frozen = True
        check("LD_LIBRARY_PATH" not in hc.child_env(), "a frozen app drops its own library path for commands")
    finally:
        os.environ.clear()
        os.environ.update(old_env)
        if frozen is None:
            with contextlib.suppress(AttributeError):
                del sys.frozen
        else:
            sys.frozen = frozen


def test_real_system():
    """Read-only facts of the system this runs on, and a keep-awake taken and released (or refused as H1)."""
    name = hc.system()
    f = hc.os_floor()
    check(isinstance(f, hc.Floor) and f.need, "real os_floor answers")
    check(hc.restart_state() in hc.RESTART_STATES, "real restart_state answers")
    p = hc.power_ok(models.HOST_BATTERY_MIN)
    check(isinstance(p, hc.Power) and isinstance(p.ok, bool), "real power_ok answers")
    check(hc.bluetooth_state() in hc.BLUETOOTH_STATES, "real bluetooth_state answers")
    try:
        with hc.keep_awake():
            check(True, "")
        held = "held and released"
    except hc.HostError as ex:
        check(ex.code == "H1", "real keep_awake refuses only as H1")
        held = "refused (H1)"
    print(f"real system {name}: floor ok={f.ok}, power ok={p.ok}, keep-awake {held}")


def main():
    tests = [test_shape, test_keep_awake_h1, test_restart_h2, test_power_h3, test_bluetooth_s1_hint,
             test_single_instance_a1, test_os_floor_a2, test_child_env, test_real_system]
    for t in tests:
        try:
            t()
        except Exception as ex:                          # a crash is a failure, never a pass
            FAILS.append(f"{t.__name__} crashed: {type(ex).__name__}: {ex}")
            print("FAIL", FAILS[-1])
    fakebleak.assert_clean()
    print(f"\n{PASSES[0]} passed, {len(FAILS)} failed")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
