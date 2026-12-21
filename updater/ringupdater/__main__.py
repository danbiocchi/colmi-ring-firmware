"""__main__.py -- the one entry of the Colmi Ring Updater (interfaces2.md section 4). The same executable is the window
and every child tool:

    ColmiRingUpdater                      the window (A1 lock held for its lifetime)
    ColmiRingUpdater --tool NAME ARGS     a child: toolrun.dispatch runs one of toolrun.TOOLS (no window, no lock)
    ColmiRingUpdater --self-test [OPTS]   the frozen self-test (updater/selftest.py, M7; imported only here)
    ColmiRingUpdater --version            version and commit

Anything else prints the usage and exits 2: there are no hidden switches, and nothing here reads a variable that
turns on a fake or a rehearsal. Owner: M6.
"""
import os
import sys

USAGE = "usage: ColmiRingUpdater [--version | --self-test [OPTIONS]]"


def _root():
    """sys._MEIPASS when frozen, else the repo root (two folders above ringupdater/)."""
    if getattr(sys, "frozen", False):
        return os.path.abspath(getattr(sys, "_MEIPASS", os.path.dirname(sys.executable)))
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _paths_on_sys_path():
    root = _root()
    tools = os.path.join(root, "tools")
    if tools not in sys.path:
        sys.path.insert(0, tools)
    if not getattr(sys, "frozen", False):
        updater = os.path.join(root, "updater")                  # ringupdater and selftest from a source checkout
        if updater not in sys.path:
            sys.path.insert(0, updater)


def _tool(argv):
    """A child. Any exception ends the child with exit 1 (the runner's "unknown" row) and its traceback on stderr:
    in a windowed frozen build an uncaught one would open a modal error box and keep the child alive (and an
    install child holds the journal lock) until a person closes it."""
    import toolrun
    try:
        return toolrun.dispatch(argv)
    except toolrun.ToolError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    except Exception:                                            # noqa: BLE001 (see the docstring)
        try:
            import traceback
            traceback.print_exc()
        except Exception:                                        # noqa: BLE001 (no stderr in a windowed child)
            pass
        return 1


def _self_test(opts):
    try:
        import selftest                                          # M7; lazily, so the window never loads it
    except ImportError:
        print("self-test: not part of this copy", file=sys.stderr)
        return 1
    return selftest.main(list(opts))


def _version():
    from ringupdater import records, startcheck
    info = records.app_info(startcheck.bundle_root())
    print(f"Colmi Ring Updater {info.version} {info.commit} {info.flavor}")
    return 0


def _blocked_text(err):
    """A1 refusal -> the blocked screen's text id (hostcheck.HostError("A1", text))."""
    from ringupdater import runner as R
    text = getattr(err, "text", "") or ""
    return R.Message("blocked.a1_running" if "already open" in text else "blocked.a1_lock")


def _window():
    from ringupdater import records, runner as R, startcheck, window
    try:
        info = records.app_info(startcheck.bundle_root())
    except Exception:                                            # noqa: BLE001 (About shows no version then)
        info = None
    try:
        paths = records.paths()
    except records.FolderError as e:
        return window.main_blocked(R.Message("blocked.folder", (("why", e.why),)), info=info)
    from ringupdater import hostcheck
    try:
        lock = startcheck.instance_lock(paths)                   # A1
        refused = lock.__enter__()
    except hostcheck.HostError as e:
        return window.main_blocked(_blocked_text(e), info=info)
    try:
        if refused is not None:                                  # A1: the lock yields the blocked Message
            return window.main_blocked(refused, info=info)       # (another copy runs, or no lock): never the window
        return window.main(paths, info=info)
    finally:
        lock.__exit__(None, None, None)


def main(argv=None):
    sys.dont_write_bytecode = True                               # never write __pycache__ into the bundle
    if os.name == "posix":
        os.umask(0o077)
    _paths_on_sys_path()
    argv = list(sys.argv[1:] if argv is None else argv)
    if sys.platform == "darwin":                                 # older macOS adds -psn_0_N when Finder opens an
        argv = [a for a in argv if not a.startswith("-psn_")]    # app; it is not a switch of this program
    if argv[:1] == ["--tool"]:
        return _tool(argv)
    if argv[:1] == ["--self-test"]:
        return _self_test(argv[1:])
    if argv == ["--version"]:
        return _version()
    if argv:
        print(USAGE, file=sys.stderr)
        return 2
    return _window()


if __name__ == "__main__":
    sys.exit(main())
