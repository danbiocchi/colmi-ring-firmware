"""test_keepawake.py -- tests of keepawake.py (the install child's own keep-awake, request R1) with injected system
layers: nothing here keeps the real computer awake or starts caffeinate / systemd-inhibit. On Windows one real
SetThreadExecutionState(ES_CONTINUOUS) call (a no-op request: clear this thread's flags) checks the ctypes binding.

    python -I -B tools/test_keepawake.py
Exit 0 = every check passed.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)            # -I implies -P
import fakebleak                    # noqa: E402
fakebleak.install()                 # no world: any Bluetooth use fails at once

import keepawake as K               # noqa: E402

FAILS, COUNT = [], [0]


def check(cond, msg):
    COUNT[0] += 1
    print(f"[{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        FAILS.append(msg)


class Proc:
    """A helper process stand-in: `exits_with` None = still running."""

    def __init__(self, exits_with=None, stubborn=False):
        self.code, self.stubborn, self.terminated, self.killed = exits_with, stubborn, False, False

    def poll(self):
        return self.code

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        if self.stubborn:
            raise TimeoutError("still running")
        self.code = -15
        return self.code

    def kill(self):
        self.killed = True


class Fake:
    """keepawake.HOST stand-in: records every call."""

    def __init__(self, system="windows", accept=True, proc=None, boom=False):
        self.sys, self.accept, self.proc, self.boom = system, accept, proc, boom
        self.calls, self.slept = [], 0.0

    def system(self):
        if self.boom:
            raise RuntimeError("broken")
        return self.sys

    def pid(self):
        return 4321

    def execution_state(self, flags):
        self.calls.append(("state", flags))
        return self.accept

    def spawn(self, argv):
        self.calls.append(("spawn", tuple(argv)))
        return self.proc

    def sleep(self, seconds):
        self.slept += seconds


def with_host(host, fn):
    saved = K.HOST
    K.HOST = host
    try:
        return fn()
    finally:
        K.HOST = saved


ON, OFF = K.ES_CONTINUOUS | K.ES_SYSTEM_REQUIRED, K.ES_CONTINUOUS


def t_windows():
    print("\n== Windows: SetThreadExecutionState")
    check((K.ES_CONTINUOUS, K.ES_SYSTEM_REQUIRED) == (0x80000000, 0x00000001), "flag values")
    f = Fake("windows")
    h = with_host(f, K.hold)
    check(h.held and h.how == "SetThreadExecutionState" and h.text == "" and f.calls == [("state", ON)],
          "hold: ES_CONTINUOUS | ES_SYSTEM_REQUIRED, held")
    with_host(f, h.release)
    with_host(f, h.release)
    check(f.calls == [("state", ON), ("state", OFF)], "release: ES_CONTINUOUS alone, once even if called twice")
    f = Fake("windows", accept=False)
    h = with_host(f, K.hold)
    check(not h.held and h.text and f.calls == [("state", ON)], f"refused by Windows: not held, a reason ({h.text})")
    with_host(f, h.release)
    check(f.calls == [("state", ON)], "nothing to release when not held")


def t_helpers():
    print("\n== macOS and Linux: a helper bound to this process")
    check(K.helper_argv("macos", 77) == ["caffeinate", "-i", "-w", "77"], "macOS: caffeinate -i -w <own pid>")
    argv = K.helper_argv("linux", 77)
    check(argv[0] == "systemd-inhibit" and "--what=sleep" in argv and "--mode=block" in argv
          and argv[-3:-1] == ["sh", "-c"] and "kill -0 77" in argv[-1],
          f"Linux: systemd-inhibit --what=sleep --mode=block, bound to the own pid ({argv})")
    for name, tool in (("macos", "caffeinate"), ("linux", "systemd-inhibit")):
        p = Proc()
        f = Fake(name, proc=p)
        h = with_host(f, K.hold)
        check(h.held and h.how == tool and f.calls == [("spawn", tuple(K.helper_argv(name, 4321)))]
              and f.slept >= K.HELPER_SETTLE, f"{name}: {tool} started for pid 4321 and still running = held")
        with_host(f, h.release)
        check(p.terminated and not p.killed, f"{name}: release stops the helper")
        p = Proc(exits_with=1)
        h = with_host(Fake(name, proc=p), K.hold)
        check(not h.held and "exit 1" in h.text, f"{name}: a helper that ends at once (polkit, no logind): not held "
                                                 f"({h.text})")
        h = with_host(Fake(name, proc=None), K.hold)
        check(not h.held and "could not be started" in h.text, f"{name}: a missing helper: not held ({h.text})")
    p = Proc(stubborn=True)
    f = Fake("linux", proc=p)
    h = with_host(f, K.hold)
    with_host(f, h.release)
    check(p.terminated and p.killed, "a helper that does not stop is killed")


def t_best_effort():
    print("\n== best effort: never raises")
    h = with_host(Fake("plan9"), K.hold)
    check(not h.held and h.how == "none" and "plan9" in h.text, "an unknown system: not held")
    h = with_host(Fake(boom=True), K.hold)
    check(not h.held and h.how == "error" and "RuntimeError" in h.text, "a failing system layer: not held, no raise")
    f = Fake("windows")
    saved = K.HOST
    K.HOST = f
    try:
        try:
            with K.kept_awake() as h:
                check(h.held, "kept_awake yields the hold")
                raise KeyError("x")
        except KeyError:
            pass
    finally:
        K.HOST = saved
    check(f.calls[-1] == ("state", OFF), "kept_awake releases also when the block raises")


def t_env_and_real():
    print("\n== helper environment and the real binding")
    old = dict(os.environ)
    try:
        os.environ["LD_LIBRARY_PATH"], os.environ["LD_LIBRARY_PATH_ORIG"] = "/bundle", "/usr/lib/x"
        check(K.helper_env()["LD_LIBRARY_PATH"] == "/usr/lib/x", "a frozen Linux app: helpers get the original "
                                                                 "LD_LIBRARY_PATH")
    finally:
        os.environ.clear()
        os.environ.update(old)
    check(isinstance(K.HOST, fakebleak.QuietAwake),
          "fakebleak.install() puts QuietAwake in place (no real keep-awake in any test process)")
    real = K.Host()
    check(real.system() in ("windows", "macos", "linux"), f"real system name ({real.system()})")
    if sys.platform == "win32":
        check(real.execution_state(K.ES_CONTINUOUS) is True, "Windows: the ctypes binding answers (a no-op request)")
    if hasattr(real, "spawn"):
        check(real.spawn([os.path.join(HERE, "no-such-helper-xyz")]) is None, "a helper that cannot start: None")


def main():
    t_windows()
    t_helpers()
    t_best_effort()
    t_env_and_real()
    fakebleak.assert_clean()
    print(f"\n{COUNT[0] - len(FAILS)}/{COUNT[0]} checks passed" + (f"; FAILED: {FAILS}" if FAILS else ""))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
