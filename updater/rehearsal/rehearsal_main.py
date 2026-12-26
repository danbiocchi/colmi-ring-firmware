"""rehearsal_main.py -- REHEARSAL ONLY (M8): the entry of ColmiRingUpdater-REHEARSAL, never of a release copy
(interfaces2 section 6; COLMI_UPDATER_FLAVOR=rehearsal at build time). The same window and children as the release
program (ringupdater.__main__.main), with emulated rings in place of Bluetooth:

  - every process of this program installs fakebleak's guard first: no real Bluetooth module can load, and any
    Bluetooth use outside the world below fails (exit 3);
  - COLMI_RING_REHEARSAL_WORLD must name a world file by its absolute path (rehearsal_ring.py make-world), else
    nothing starts (exit 3). The children inherit it; a ringcheck or ringupdate child loads the world's rings
    (rehearsal_ring.Session), runs, and saves the rings back to the world's state folder;
  - the program's own folder (settings, journals, records, work) is moved into the world's state folder
    (LOCALAPPDATA on Windows, XDG_STATE_HOME on Linux, HOME on macOS, for this program and its children), so a
    rehearsal never writes into a real copy's folder;
  - from source (python -I -B updater/rehearsal/rehearsal_main.py), every child is started through this file too
    (route_children), so no child of a source run can load a real Bluetooth module either;
  - --version works without a world; --self-test is the release copy's and is refused here (exit 2);
  - --check-emulator needs no world either: it runs one instruction in the CPU emulator and loads the emulated rings
    (exit 0), so a copy that was packed without a part of them fails the build and not a rehearsal.
No file of a release copy reads COLMI_RING_REHEARSAL_WORLD (test_packaging checks it).
"""
import atexit
import os
import sys

WORLD_ENV = "COLMI_RING_REHEARSAL_WORLD"
RING_TOOLS = ("ringcheck.py", "ringupdate.py")


def _root():
    """sys._MEIPASS when frozen, else the repo root (three folders above this file)."""
    if getattr(sys, "frozen", False):
        return os.path.abspath(getattr(sys, "_MEIPASS", os.path.dirname(sys.executable)))
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _say(text):
    stream = sys.stderr or sys.stdout                       # a windowed app may have neither
    if stream is not None:
        print(f"rehearsal: {text}", file=stream, flush=True)


def route_children():
    """From source: toolrun starts every child as this file with --tool NAME (the frozen program already starts its
    children as itself). The allow-list and argument checks of toolrun.command still run first."""
    import toolrun
    if toolrun.frozen():
        return
    real, me = toolrun.command, os.path.abspath(__file__)

    def command(name, args):
        real(name, args)
        return [sys.executable, "-I", "-B", me, toolrun.TOOL_FLAG, name] + list(args)
    toolrun.command = command


def own_folder(state):
    """Point this system's per-user folder variable at <state>/program (made if missing)."""
    folder = os.path.join(state, "program")
    os.makedirs(folder, exist_ok=True)
    if sys.platform == "win32":
        os.environ["LOCALAPPDATA"] = folder
    elif sys.platform == "darwin":
        os.environ["HOME"] = folder
    else:
        os.environ["XDG_STATE_HOME"] = folder


def check_emulator():
    """Exit 0 when this copy holds every part the emulated rings need: their modules load and one Thumb instruction
    (MOVS r0, #42; no firmware) runs."""
    try:
        import fakering_ota                                 # noqa: F401
        import fakering_r12_ota                             # noqa: F401
        from unicorn import UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
        from unicorn.arm_const import UC_ARM_REG_R0
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        mu.mem_map(0x1000, 0x1000)
        mu.mem_write(0x1000, bytes((42, 0x20)))
        mu.emu_start(0x1001, 0x1002)
        value = mu.reg_read(UC_ARM_REG_R0)
    except Exception as ex:                                 # noqa: BLE001 (any failure means: not usable)
        _say(f"the emulator does not start in this copy: {type(ex).__name__}: {ex}")
        return 1
    if value != 42:
        _say(f"the emulator gave {value}, not 42")
        return 1
    _say("the emulator works")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    root = _root()
    for p in (os.path.join(root, "updater"), os.path.join(root, "updater", "rehearsal"), os.path.join(root, "tools")):
        if os.path.isdir(p) and p not in sys.path:
            sys.path.insert(0, p)
    import fakebleak                                        # the guard before any tool or bleak import
    fakebleak.install()
    session = None
    if argv == ["--check-emulator"]:
        return check_emulator()
    if argv != ["--version"]:
        if argv[:1] == ["--self-test"]:
            _say("the self-test belongs to the release copy; this copy is the rehearsal")
            return 2
        path = os.environ.get(WORLD_ENV, "")
        if not (os.path.isabs(path) and os.path.isfile(path)):
            _say(f"set {WORLD_ENV} to the absolute path of a world file (rehearsal_ring.py make-world)")
            return 3
        import rehearsal_ring
        try:
            own_folder(rehearsal_ring.state_folder(path))
            if argv[:1] == ["--tool"] and argv[1:2] and argv[1] in RING_TOOLS:
                session = rehearsal_ring.Session(path)
        except (rehearsal_ring.WorldError, OSError) as ex:
            _say(f"the world cannot be used: {ex}")
            return 3
        if session is not None:
            fakebleak.install(session.world)
            atexit.register(session.save)
        route_children()
    from ringupdater import __main__ as entry
    code = entry.main(argv)
    if session is not None:
        session.save()
    try:
        fakebleak.assert_clean()
    except AssertionError as ex:
        _say(f"guard: {ex}")
        return 3
    return code


if __name__ == "__main__":
    sys.exit(main())
