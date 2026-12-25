"""test_window.py -- the window (M6) over a scripted runner: every screen builds, every text comes from texts.py, and
the safety behaviours hold: no Stop during the send (I16), closing refused during the send (I16), Install only after
every check passed and the confirm (S7), the decision-1 tick on untested systems, exactly the targets of decision 2.
No real Bluetooth: fakebleak's guard is installed first with a world holding only a trap device, and the world must
show no scan and no contact at the end. Plain script: exit 0 = pass.

    .venv/Scripts/python.exe -I -B updater/test_window.py        (from the repo root; Linux CI: xvfb-run -a)
"""
import ast
import dataclasses
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("M5_REPO_ROOT") or os.path.dirname(HERE)   # mutate_runner: a copy
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)
import fakebleak                                                 # noqa: E402

WORLD = fakebleak.World(system_name="windows")
WORLD.add(None, name="R12_EE01", address="AA:BB:CC:DD:EE:01", trap=True)
fakebleak.install(WORLD)

import tkinter as tk                                             # noqa: E402

import knownbuilds                                               # noqa: E402
import models                                                    # noqa: E402

from ringupdater import runner as R                              # noqa: E402
from ringupdater import ringscreen                               # noqa: E402
from ringupdater import texts                                    # noqa: E402

FAILS = []
CHECKS = [0]
RENDERED = set()


def check(cond, what):
    CHECKS[0] += 1
    if not cond:
        FAILS.append(what)
        print("FAIL", what)


# ------------------------------------------------------------------------- texts: record every rendered string
def _stand_in_t(text_id, **fields):
    """texts.t as documented (str.format of TEXT[id]); used only while M5's texts.t is still a stub."""
    return texts.TEXT[text_id].format(**fields)


def _stand_in_key2(key):
    return f"{key[:2]}:{key[2:]}"


def _stand_in_ring_label(model, key):
    import models
    return _stand_in_t("ring.label", model=models.MODELS[model].label, key2=_stand_in_key2(key))


STAND_INS = []
for name, fn, args in (("t", _stand_in_t, ("app.title",)), ("key2", _stand_in_key2, ("EE01",)),
                       ("ring_label", _stand_in_ring_label, ("r12", "EE01"))):
    try:
        getattr(texts, name)(*args)
    except NotImplementedError:
        setattr(texts, name, fn)
        STAND_INS.append(name)
_real_t = texts.t


def _recording_t(text_id, **fields):
    out = _real_t(text_id, **fields)
    RENDERED.add(out)
    return out


texts.t = _recording_t

from ringupdater import window as W                              # noqa: E402
import fakerunner                                                # noqa: E402
from fakerunner import ScriptedRunner, sample_views, M           # noqa: E402


class Info:
    version, commit, flavor = "1.0.0", "0123456789abcdef0123456789abcdef01234567", "release"
    issues_url = fakerunner.ISSUES_URL
    tools_url = "https://github.com/OWNER/colmi-ring-tools"
    frozen = False


OPENED = []
W.webbrowser = type("WB", (), {"open": staticmethod(lambda url: OPENED.append(url))})
W.open_url = lambda url: OPENED.append(url)
W.open_folder = lambda path: OPENED.append(("folder", path))


def make(system_name="windows"):
    root = tk.Tk()
    root.geometry("+30+30")
    fr = ScriptedRunner(system_name=system_name)
    app = W.App(root, fr, system_name=system_name, info=Info())
    return root, fr, app


def pump(app, root, n=3):
    for _ in range(n):
        app._poll()
        root.update_idletasks()
        root.update()


def show(app, fr, root, view):
    fr.emit(view)
    pump(app, root)


def all_widgets(w):
    out = [w]
    for c in w.winfo_children():
        out.extend(all_widgets(c))
    return out


def texts_of(root):
    out = []
    for w in all_widgets(root):
        if w.winfo_class() in ("TEntry", "Entry"):
            continue                                             # the person's own text (name or greeting)
        try:
            t = w.cget("text")
        except tk.TclError:
            continue
        if t:
            out.append(str(t))
    out.append(root.title())
    return out


def data_values(view):
    """Strings a view carries as data (ring strings read from the ring), which the window shows as they are."""
    vals = {m.label for m in models.MODELS.values()}             # model labels are ring facts (models.py)
    for f in ("hardware", "firmware", "name"):
        if hasattr(view, f) and getattr(view, f):
            vals.add(getattr(view, f))
    return vals


def button(app, role):
    return app.roles.get(role)


def enabled(b):
    return b is not None and not b.instate(["disabled"])


def press(app, root, role):
    b = app.roles[role]
    b.invoke()
    pump(app, root, 1)


# ------------------------------------------------------------------------------------------------ static checks
def test_static():
    src = open(os.path.join(HERE, "ringupdater", "window.py"), encoding="utf-8").read()
    tree = ast.parse(src)
    banned_mod = ("bleak", "winrt", "bleak_winrt", "CoreBluetooth", "objc", "dbus_fast", "dbus_next", "asyncio",
                  "tkinter.messagebox", "tkinter.simpledialog", "time")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                check(not a.name.startswith(banned_mod), f"window imports {a.name}")
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            check(not mod.startswith(banned_mod), f"window imports from {mod}")
            check(not (mod == "tkinter" and any(a.name in ("messagebox", "simpledialog") for a in node.names)),
                  "window imports a blocking dialog")
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg in ("text", "title", "message") and isinstance(kw.value, ast.Constant) \
                        and isinstance(kw.value.value, str) and kw.value.value.strip():
                    check(False, f"window has its own wording at line {node.lineno}: {kw.value.value!r}")
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            check(name not in ("sleep", "wait_window", "wait_variable", "grab_set", "mainloop", "join",
                               "showinfo", "showwarning", "showerror", "askyesno", "askokcancel", "run",
                               "check_output", "communicate", "wait")
                  or (name == "mainloop" and False) or name == "mainloop" and _in_main(tree, node),
                  f"window may block its loop: {name} at line {node.lineno}")


def _in_main(tree, call):
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef) and fn.name in ("main", "main_blocked"):
            if any(n is call for n in ast.walk(fn)):
                return True
    return False


def test_import_blocker():
    """interfaces2.md 2.1 (a): with every Bluetooth module blocked, the window side imports and loads none."""
    code = r"""
import sys, importlib.abc
BLOCK = ("bleak", "CoreBluetooth", "objc", "Foundation", "libdispatch", "dbus_fast", "dbus_next")
class Block(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        top = name.split(".")[0]
        if top in BLOCK or top.startswith(("winrt", "bleak_winrt")):
            raise ImportError("blocked: " + name)
        return None
sys.meta_path.insert(0, Block())
sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[2])
import ringupdater.runner, ringupdater.window, ringupdater.journal, ringupdater.records, ringupdater.texts
import ringupdater.ringscreen, ringupdater.startcheck
import ringupdater.__main__
bad = [n for n in sys.modules if n.split(".")[0] in BLOCK or n.split(".")[0].startswith(("winrt", "bleak_winrt"))]
bad += [n for n in ("selftest",) if n in sys.modules]
sys.exit(1 if bad else 0)
"""
    p = subprocess.run([sys.executable, "-I", "-B", "-c", code, os.path.join(ROOT, "tools"), HERE],
                       capture_output=True, text=True, timeout=60)
    check(p.returncode == 0, f"import blocker: exit {p.returncode} {p.stderr[-400:]}")


# ------------------------------------------------------------------------------------------------ every screen
def test_every_screen(system_name):
    root, fr, app = make(system_name)
    views = sample_views(system_name)
    for name, view in views.items():
        RENDERED.clear()
        RENDERED.update(_static_texts(app))
        show(app, fr, root, view)
        check(app.screen == W.SCREEN_OF[type(view)], f"{name}: screen {app.screen}")
        allowed = RENDERED | data_values(view)
        for t in texts_of(root):
            check(t in allowed or t.startswith(texts.TEXT["app.rehearsal"]),
                  f"{system_name} {name}: text not from texts.py: {t!r}")
        app.show_about()
        pump(app, root, 1)
        for t in texts_of(app.about):
            check(t in RENDERED, f"About text not from texts.py: {t!r}")
        app.about.destroy()
    app.destroy()


def _static_texts(app):
    return {app.root.title(), W.say("app.title"), W.say("app.subtitle"), W.say("app.disclaimer"), W.say("btn.about")}


# ------------------------------------------------------------------------------------------------ safety
def test_no_stop_during_send():
    root, fr, app = make()
    for step in range(1, 6):
        show(app, fr, root, fakerunner.progress_view(step, can_stop=True))            # even if a view says so
        has = button(app, "stop") is not None
        check(has == (step in (1, 2, 5)), f"step {step}: Stop shown {has}")
        fr.controls(True, True)
        pump(app, root)
        has = button(app, "stop") is not None
        check(has == (step in (1, 2, 5)), f"step {step} after controls: Stop shown {has}")
        stops = [w for w in all_widgets(root) if _text(w) == W.say("btn.stop")]
        check(bool(stops) == (step in (1, 2, 5)), f"step {step}: a Stop text exists {bool(stops)}")
    show(app, fr, root, fakerunner.progress_view(1))
    fr.controls(False, False)
    pump(app, root)
    check(button(app, "stop") is None, "Stop hidden when the runner says it cannot stop")
    fr.controls(True, True)
    pump(app, root)
    press(app, root, "stop")
    check(fr.names().count("stop") == 1, "Stop calls runner.stop once")
    app.roles["stop"].invoke() if "stop" in app.roles else None
    check(fr.names().count("stop") == 1, "Stop cannot fire twice")
    app.destroy()


def _text(w):
    try:
        return str(w.cget("text"))
    except tk.TclError:
        return ""


def test_close_refused_during_send():
    root, fr, app = make()
    show(app, fr, root, fakerunner.progress_view(3))
    for closable in (False, True):                       # the runner's answer, and the window's own rule
        fr.closable = closable
        app.on_close()
        pump(app, root)
        check(not app.closing and root.winfo_exists(), f"step 3: window closed (runner closable={closable})")
        check("shutdown" not in fr.names(), "step 3: shutdown called")
        check("close_refused" in app.roles and _text(app.roles["close_refused"]) == W.say("close.refused"),
              "step 3: close.refused shown")
    # The runner refuses on any screen: the window obeys.
    fr.closable = False
    show(app, fr, root, sample_views()["find"])
    app.on_close()
    pump(app, root)
    check(not app.closing, "runner refused close on find: window closed anyway")
    # Steps 1-2: the question first; a move to step 3 while it is open makes "Stop and close" refuse.
    fr.closable = True
    show(app, fr, root, fakerunner.progress_view(1))
    app.on_close()
    pump(app, root)
    check("stop_close" in app.roles and not app.closing, "step 1: Stop and close? asked")
    press(app, root, "keep_going")
    check(not app.closing and "stop" not in fr.names(), "Keep going keeps the update")
    app.on_close()
    pump(app, root)
    sc = app.roles["stop_close"]
    show(app, fr, root, fakerunner.progress_view(3))
    check("stop_close" not in app.roles, "step 3 arrived: the question is gone")
    try:
        sc.invoke()
    except tk.TclError:
        pass
    pump(app, root)
    check(not app.closing and "shutdown" not in fr.names(), "a stale Stop and close closed during the send")
    # Step 1 again: Stop and close stops and shuts down.
    show(app, fr, root, fakerunner.progress_view(1))
    app.on_close()
    pump(app, root)
    press(app, root, "stop_close")
    deadline = time.monotonic() + 5
    while not app.destroyed and time.monotonic() < deadline:
        try:
            root.update()
        except tk.TclError:
            break
    check(fr.names()[-2:] == ["stop", "shutdown"] or ("stop" in fr.names() and "shutdown" in fr.names()),
          f"Stop and close: calls {fr.names()[-3:]}")
    check(app.destroyed, "window destroyed after shutdown")
    # Step 4 and 5: close allowed without a question.
    for step in (4, 5):
        root, fr, app = make()
        show(app, fr, root, fakerunner.progress_view(step))
        app.on_close()
        deadline = time.monotonic() + 5
        while not app.destroyed and time.monotonic() < deadline:
            root.update()
        check(app.destroyed and "shutdown" in fr.names(), f"step {step}: close allowed")


def test_details_install():
    root, fr, app = make()
    v = sample_views()
    show(app, fr, root, v["details_r09"])
    check(enabled(button(app, "install")), "details: Install enabled when the runner enables it")
    press(app, root, "install")
    check(fr.names().count("install") == 1, "Install calls runner.install")
    for name in ("details_name_error", "details_r12_errors", "details_not_charging", "details_unsupported", "details_unexpected"):
        show(app, fr, root, v[name])
        check(not enabled(button(app, "install")), f"{name}: Install greyed")
        if button(app, "install") is not None:
            button(app, "install").invoke()
        check(fr.names().count("install") == 1, f"{name}: a grey Install still called the runner")
    # Runner says enabled but leaves a reason, or the choice is disabled: the window refuses.
    show(app, fr, root, fakerunner.details("r09", install_reason=M("grey.same")))
    check(not enabled(button(app, "install")), "reason present: Install greyed")
    show(app, fr, root, fakerunner.details("r09", choices=tuple(dataclasses.replace(c, enabled=False)
                                                                for c in v["details_r09"].choices)))
    check(not enabled(button(app, "install")), "selected choice disabled: Install greyed")
    # Typing a name greys Install until the runner has checked the text.
    show(app, fr, root, v["details_r09"])
    app.roles["text_name"].insert("end", "Ann")
    root.update()
    check(not enabled(button(app, "install")), "typing greys Install")
    deadline = time.monotonic() + 2
    while "set_text" not in fr.names() and time.monotonic() < deadline:
        root.update()
    check(("set_text", "name", "Ann") in fr.calls, f"set_text sent after typing: {fr.calls[-2:]}")
    show(app, fr, root, fakerunner.details("r09", typed={"name": "Ann"}))
    check(app.roles["text_name"].get() == "Ann", "entry keeps the text")
    # A choice clicked right after typing: the text goes to the old choice first, and Install is not left grey.
    fr.calls.clear()
    app.roles["text_name"].insert("end", "a")
    app.roles["choice_h1"].invoke()
    pump(app, root, 1)
    got = [c for c in fr.calls if c[0] in ("set_text", "choose_target")]
    check(got == [("set_text", "name", "Anna"), ("choose_target", "h1")], f"typed text first, then the choice: {got}")
    show(app, fr, root, fakerunner.details("r09", selected="h1"))
    check(enabled(button(app, "install")), "choice clicked while typing: Install follows the new choice")
    # The line under the name field, and a refused ring without a time or a choice.
    show(app, fr, root, v["details_named"])
    check(W.say("note.name_removed") in texts_of(root), "a named ring: the empty field is explained")
    show(app, fr, root, v["details_factory_r09"])
    shown = texts_of(root)
    check(W.say("details.supported") in shown and W.say("details.not_supported") not in shown and
          W.say("fw.unknown") not in shown and not any(s.startswith("About ") and "minutes" in s for s in shown),
          "factory R09: supported hardware, the firmware as read, no time")
    # Start again label.
    show(app, fr, root, v["details_start_again"])
    check(_text(button(app, "install")) == W.say("btn.start_again"), "Start again label")
    press(app, root, "check_again") if "check_again" in app.roles else None
    show(app, fr, root, v["details_unexpected"])
    press(app, root, "check_again")
    check("check_again" in fr.names(), "Check again on Screen 2")
    # Fields that are not the choice's own, or an error the runner forgot to act on: the window refuses.
    for wrong in ((), fakerunner.fields("r12h1") * 2, tuple(reversed(fakerunner.fields("r12g2"))),
                  fakerunner.fields("r12g2", errors={"name": M("text.name_blank")}),
                  fakerunner.fields("r12g2", errors={"greeting": M("text.greeting_blank")})):
        show(app, fr, root, fakerunner.details("r12", selected="r12g2", fields=wrong))
        check(not enabled(button(app, "install")), f"wrong fields: Install greyed {wrong}")
    app.destroy()


def _wait_calls(root, fr, n, seconds=2):
    deadline = time.monotonic() + seconds
    while fr.names().count("set_text") < n and time.monotonic() < deadline:
        root.update()


def test_two_fields():
    """r12g2: a greeting and a name, each with its own text, error, note, timer, focus and cursor."""
    root, fr, app = make()
    v = sample_views()

    def r12g2(given=None, **kw):
        return fakerunner.details("r12", selected="r12g2", fields=fakerunner.fields("r12g2", given, **kw))
    show(app, fr, root, v["details_r12_texts"])
    greeting, name = app.roles["text_greeting"], app.roles["text_name"]
    check(greeting.get() == "HELLO" and name.get() == "", f"the fields: {greeting.get()!r} {name.get()!r}")
    check(greeting.tk_focusNext() is name, "Tab goes from the greeting to the name")
    check(greeting.winfo_y() < name.winfo_y() and greeting.winfo_x() == name.winfo_x() < 200,
          "the greeting is above the name, both next to their labels")
    shown = texts_of(root)
    check(all(W.say(t) in shown for t in ("field.greeting", "field.name", "note.greeting_maybe", "note.name_removed")),
          "each field has its label and its note")
    show(app, fr, root, v["details_r12_errors"])
    shown = texts_of(root)
    check(W.say("text.greeting_chars", chars="K") in shown and
          W.say("text.name_model", refused="R09, RT09", factory="R12_12AB") in shown, "each field has its own error")
    # Each field has its own timer: typing in the second never drops or delays the first, and Install waits for both.
    show(app, fr, root, r12g2())
    check(enabled(button(app, "install")), "two fields: Install enabled")
    fr.calls.clear()
    app.roles["text_greeting"].insert("end", "1")
    root.update()
    app.roles["text_name"].insert("end", "Blue")
    root.update()
    check(not enabled(button(app, "install")), "two fields: typing greys Install")
    _wait_calls(root, fr, 2)
    check(sorted(c for c in fr.calls if c[0] == "set_text") == [("set_text", "greeting", "HELLO1"),
                                                                ("set_text", "name", "Blue")], f"both sent: {fr.calls}")
    show(app, fr, root, r12g2({"greeting": "HELLO1", "name": "Blue"}))
    check(enabled(button(app, "install")), "both checked: Install enabled")
    # The runner's answer for one field while the other is still being typed: nothing typed is lost, Install waits.
    W.TEXT_DEBOUNCE_MS, normal = 60000, W.TEXT_DEBOUNCE_MS
    try:
        app.roles["text_name"].insert("end", " R12")
        root.update()
        W.TEXT_DEBOUNCE_MS = 1
        app.roles["text_greeting"].delete(0, "end")
        app.roles["text_greeting"].insert("end", "HI")
        fr.calls.clear()
        _wait_calls(root, fr, 1)
        check([c for c in fr.calls if c[0] == "set_text"] == [("set_text", "greeting", "HI")],
              f"only the greeting is sent: {fr.calls}")
        show(app, fr, root, r12g2({"greeting": "HI", "name": "Blue"}))
        check(app.roles["text_name"].get() == "Blue R12" and app.roles["text_greeting"].get() == "HI",
              "the name typed meanwhile stays")
        check(not enabled(button(app, "install")), "a name not sent yet: Install stays grey")
        button(app, "install").invoke()
        app._install()
        check("install" not in fr.names(), "a name not sent yet: Install does nothing")
        app.roles["choice_r12h1"].invoke()
        pump(app, root, 1)
        got = [c for c in fr.calls if c[0] in ("set_text", "choose_target")]
        check(got[-2:] == [("set_text", "name", "Blue R12"), ("choose_target", "r12h1")],
              f"another choice: the name goes first: {got}")
        show(app, fr, root, fakerunner.details("r12", fields=fakerunner.fields("r12h1", {"name": "Blue R12"})))
        check(app.roles["text_name"].get() == "Blue R12" and "text_greeting" not in app.roles and
              enabled(button(app, "install")), "r12h1: the name field alone, Install follows")
        # A screen that comes and goes takes unsent text and its timers with it.
        app.roles["text_name"].insert("end", "x")
        W.TEXT_DEBOUNCE_MS = 60000
        app.roles["text_name"].insert("end", "y")
        show(app, fr, root, v["find"])
        check(not app._text_pending and not app._text_afters, "leaving the screen drops the timers")
        show(app, fr, root, r12g2())
        check(app.roles["text_name"].get() == "" and enabled(button(app, "install")), "the next ring starts clean")
    finally:
        W.TEXT_DEBOUNCE_MS = normal
    # Focus and cursor stay in the field being typed in when the view is drawn again.
    for kind, at in (("name", 2), ("greeting", 3)):
        show(app, fr, root, r12g2({"greeting": "HELLO", "name": "Blue"}))
        e = app.roles["text_" + kind]
        e.focus_force()
        root.update()
        if root.focus_get() is not e:
            print("note: this desktop gives the test window no focus; the focus checks were left out")
            break
        e.icursor(at)
        show(app, fr, root, r12g2({"greeting": "HELLO", "name": "Blue"}, notes={"name": M("note.name_removed")}))
        e2 = app.roles["text_" + kind]
        check(e2 is not e and root.focus_get() is e2 and e2.index("insert") == at, f"{kind}: focus and cursor stay")
    # Both fields and every line fit the window at its smallest size without being cut at the side.
    for name in ("details_r12_texts", "details_r12_longest", "details_r12_errors"):
        show(app, fr, root, v[name])
        root.update()
        check(root.winfo_reqwidth() <= W.MIN_SIZE[0], f"{name}: {root.winfo_reqwidth()} pixels wide")
        check(root.winfo_height() >= min(root.winfo_reqheight(), root.winfo_screenheight() - 80), f"{name}: height")
    app.destroy()


def test_targets():
    root, fr, app = make()
    for model, labels in (("r09", ("choice.v11", "choice.h1", "choice.stock_r09")),
                          ("r12", ("choice.r12h1", "choice.r12g2", "choice.stock_r12"))):
        extra = ringscreen.Choice("u1" if model == "r09" else "r12g1", M("choice.h1"), False, (), True, None)
        view = fakerunner.details(model, choices=fakerunner.details(model).choices + (extra,))
        show(app, fr, root, view)
        radios = [w for w in all_widgets(root) if w.winfo_class() == "TRadiobutton"]
        check([_text(r) for r in radios] == [W.say(t) for t in labels], f"{model}: offered {[_text(r) for r in radios]}")
        check(f"choice_{extra.build}" not in app.roles, f"{model}: a target outside decision 2 is shown")
        builds = [str(r.cget("value")) for r in radios]
        check(builds == list(knownbuilds.OFFER_ORDER[model]), f"{model}: builds {builds}")
        app.roles["choice_" + knownbuilds.OFFER_ORDER[model][1]].invoke()
        pump(app, root, 1)
        check(fr.calls[-1] == ("choose_target", knownbuilds.OFFER_ORDER[model][1]), f"{model}: choose_target")
    show(app, fr, root, sample_views()["details_r09"])
    check(any(_text(w) == W.say("field.name") for w in all_widgets(root)), "R09 1.1: name field")
    check("text_greeting" not in app.roles, "R09 1.1: no greeting field")
    show(app, fr, root, sample_views()["details_r12_texts"])
    check(any(_text(w) == W.say("field.greeting") for w in all_widgets(root)), "R12 r12g2: greeting field")
    check(app.roles["text_greeting"].get() == "HELLO", "greeting default shown")
    show(app, fr, root, sample_views()["details_r12"])
    check("text_name" in app.roles and "text_greeting" not in app.roles, "r12h1 selected: a name field only")
    show(app, fr, root, fakerunner.details("r12", selected="stock"))
    check("text_name" not in app.roles and enabled(button(app, "install")), "stock selected: no text field")
    app.destroy()


def test_confirm():
    for system_name in ("windows", "macos", "linux"):
        root, fr, app = make(system_name)
        view = fakerunner.confirm("r09")                  # the runner asks only phone_bt_off and understand
        show(app, fr, root, view)
        req = app.required_ticks(view)
        untested = system_name not in R.TESTED_SYSTEMS
        check(("first_on_system" in req) == untested, f"{system_name}: decision-1 tick required {req}")
        check(("tick_first_on_system" in app.roles) == untested, f"{system_name}: decision-1 tick shown")
        check(not enabled(button(app, "confirm_install")), f"{system_name}: Install before any tick")
        ticks = [t for t in req]
        for i, t in enumerate(ticks):
            app.roles["tick_" + t].invoke()
            pump(app, root, 1)
            last = i == len(ticks) - 1
            check(enabled(button(app, "confirm_install")) == last, f"{system_name}: Install after {i + 1} ticks")
            if not last:
                app._confirm()
                check("confirm_install" not in fr.names(), f"{system_name}: confirm before every tick")
        press(app, root, "confirm_install")
        calls = [c for c in fr.calls if c[0] == "confirm_install"]
        check(len(calls) == 1 and calls[0][1] == frozenset(req), f"{system_name}: confirm_install {calls}")
        app.destroy()
    root, fr, app = make()
    v = sample_views()
    show(app, fr, root, v["confirm_blocked"])
    check("confirm_install" not in app.roles, "blocking: no Install button")
    check(_text(app.roles["blocking"]) == W.say("fix.plug_in"), "blocking: the fix replaces Install")
    # A failed check without a blocking message still refuses (fail closed).
    view = fakerunner.confirm("r09", checks=(R.Check(False, M("check.awake")),))
    show(app, fr, root, view)
    for t in app.required_ticks(view):
        app.roles["tick_" + t].invoke()
    pump(app, root, 1)
    check(not enabled(button(app, "confirm_install")), "a failed check: Install stays grey")
    app._confirm()
    # An unknown tick id cannot be confirmed.
    view = fakerunner.confirm("r09", ticks=("phone_bt_off", "something_new", "understand"))
    show(app, fr, root, view)
    for t in app.required_ticks(view):
        if "tick_" + t in app.roles:
            app.roles["tick_" + t].invoke()
    pump(app, root, 1)
    check(not enabled(button(app, "confirm_install")), "unknown tick: Install stays grey")
    app._confirm()
    check("confirm_install" not in fr.names(), "confirm_install called without a valid confirm")
    show(app, fr, root, v["confirm_windows"])
    press(app, root, "cancel")
    check(fr.names()[-1] == "cancel", "Cancel calls runner.cancel")
    app.destroy()


def test_results():
    root, fr, app = make()
    v = sample_views()
    for outcome in texts.OUTCOMES:
        view = v[outcome.replace(".", "_")]
        show(app, fr, root, view)
        labels = [_text(w) for w in all_widgets(app.body) if w.winfo_class() == "TLabel" and _text(w)]
        if view.success:
            check(labels[0].startswith("Done."), f"{outcome}: success text first")
        else:
            check(labels[:2] == [W.say("result.ok_label"), W.render(view.ring_ok)],
                  f"{outcome}: 'Is my ring OK?' answered first: {labels[:2]}")
            check("Done" not in " ".join(labels), f"{outcome}: a problem says Done")
        for b in view.buttons:
            check(b in app.roles, f"{outcome}: button {b}")
    show(app, fr, root, v["result_internal_unchanged"])
    press(app, root, "report")
    check(OPENED[-1] == fakerunner.ISSUES_URL, "Report opens the issue page")
    press(app, root, "copy_details")
    check(root.clipboard_get() == fr.details, "Copy details puts the runner's text on the clipboard")
    fr.url = None
    show(app, fr, root, v["result_internal_unchanged"])
    check("report" not in app.roles, "no report URL: no Report button")
    fr.url = "https://example.com/elsewhere"
    show(app, fr, root, v["result_internal_unchanged"])
    check("report" not in app.roles, "a URL off GitHub: no Report button")
    fr.url = fakerunner.ISSUES_URL
    mapping = {"try_again": "find", "check_again": "check_again", "look_again": "look_again",
               "start_again": "start_again", "finish": "back"}
    for btn, method in mapping.items():
        outcome = next(o for o, x in texts.OUTCOMES.items() if btn in x.buttons)
        show(app, fr, root, v[outcome.replace(".", "_")])
        press(app, root, btn)
        check(fr.names()[-1] == method, f"{btn} -> {method}: {fr.names()[-1]}")
    show(app, fr, root, v["result_done"])
    check(not any(_text(w) == W.say("result.linux_phone") for w in all_widgets(root)), "Windows: no Linux note")
    app.destroy()
    root, fr, app = make("linux")
    show(app, fr, root, sample_views("linux")["result_done_linux"])
    check(any(_text(w) == W.say("result.linux_phone") for w in all_widgets(root)), "Linux: phone note on success")
    app.destroy()


def test_find_list_blocked_about():
    root, fr, app = make()
    v = sample_views()
    show(app, fr, root, v["find"])
    press(app, root, "main")
    check(fr.names()[-1] == "find", "Find my ring calls find")
    show(app, fr, root, v["find_check_first"])
    check(_text(app.roles["main"]) == W.say("btn.check_my_ring"), "check first: Check my ring")
    press(app, root, "main")
    check(fr.names()[-1] == "check_again", "Check my ring calls check_again")
    show(app, fr, root, v["find_check_first"])
    press(app, root, "find_other")
    check(fr.names()[-1] == "find", "unchecked ring: Find my ring for another ring")
    show(app, fr, root, v["find_check_busy"])
    check("find_other" not in app.roles, "a send still running: only Check my ring")
    for name, want in (("find_mismatch", True), ("find_internal", True), ("find_not_candidate", False)):
        show(app, fr, root, v[name])
        check(("copy_details" in app.roles) == want, f"{name}: Copy details {want}")
    show(app, fr, root, v["find_busy"])
    check(not enabled(app.roles["main"]), "busy: Find greyed")
    press(app, root, "stop")
    check(fr.names()[-1] == "stop", "busy: Stop ends the search")
    show(app, fr, root, v["find"])
    check("stop" not in app.roles, "Stop only while it searches")
    show(app, fr, root, v["list"])
    press(app, root, "not_mine_1")
    check(fr.calls[-1] == ("mark_not_mine", 1), "Not mine names its row")
    check("not_mine_2" not in app.roles, "a row without a token has no Not mine")
    press(app, root, "look_again")
    check(fr.names()[-1] == "find", "Look again calls find")
    show(app, fr, root, v["blocked_windows10"])
    shown = texts_of(root)
    check(W.say("blocked.a2_floor", need="Windows 11 (build 22000)", found="Windows build 19045") in shown,
          "Windows 10: the refusal text")
    check("main" not in app.roles and "install" not in app.roles and "quit" in app.roles, "blocked: Quit only")
    fr.hidden_rings = (type("H", (), {"token": "ab" * 32, "model": "r12", "key": "EE01", "added": "2026-12-21"}),)
    app.show_about()
    pump(app, root, 1)
    about = texts_of(app.about)
    check(W.say("about.version", version=Info.version, commit=Info.commit) in about, "About: version and commit")
    check(texts.ring_label("r12", "EE01") in about, "About: hidden ring label")
    app.roles["show_again_abababab"].invoke()
    check(fr.calls[-1] == ("unhide", "ab" * 32), "Show again calls unhide")
    app.roles["open_records"].invoke()
    check(OPENED[-1] == ("folder", fr.folder), "Open the records folder")
    app.roles["delete_records"].invoke()
    check("delete_records" not in fr.names(), "Delete asks first")
    app.roles["delete_confirm"].invoke()
    check("delete_records" in fr.names(), "Delete my records after the question")
    app.about.destroy()
    fr.notice(M("notice.hidden"))
    pump(app, root)
    check(W.say("notice.hidden") in texts_of(root), "notice shown")
    app.destroy()


def test_loop_never_blocks():
    """Every press returns at once (the runner's methods are async); a burst of 500 events is drained in slices."""
    root, fr, app = make()
    for i in range(500):
        fr.progress(R.Progress(1, i, 2478, "request", 300, M("progress.read", done=i, total=2478)))
    show(app, fr, root, fakerunner.progress_view(1))
    t0 = time.monotonic()
    app._poll()
    check(time.monotonic() - t0 < 1.0, "one poll handles a slice quickly")
    check(fr.events.qsize() > 0, "a burst is drained over several polls")
    while fr.events.qsize():
        app._poll()
    t0 = time.monotonic()
    for role in list(app.roles):
        b = app.roles[role]
        if role != "about" and hasattr(b, "invoke") and b.winfo_class() == "TButton":
            b.invoke()
    check(time.monotonic() - t0 < 0.5, "presses return at once")
    app.destroy()


def test_entry():
    import importlib
    m = importlib.import_module("ringupdater.__main__")
    check("selftest" not in sys.modules, "selftest is imported lazily")
    import io
    import contextlib
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        check(m.main(["--bogus"]) == 2, "unknown switch: exit 2")
        check(m.main(["--tool", "not-a-tool"]) == 2, "unknown tool: exit 2")
        check(m.main(["--version", "extra"]) == 2, "--version with more: exit 2")
    check("rehearsal" not in open(m.__file__, encoding="utf-8").read().lower().replace(
        "nothing here reads a variable that\nturns on a fake or a rehearsal", ""), "entry has no rehearsal path")
    check("COLMI_RING_REHEARSAL_WORLD" not in open(m.__file__, encoding="utf-8").read(), "no rehearsal variable")


# ------------------------------------------------------------------------------------------------ review 2 (M6)
def _bar_texts(app):
    return [t for t in (_text(w) for w in all_widgets(app.bar)) if t]


def test_bar_follows_step():
    """I16 texts: "Nothing has been sent yet" never stays on screen into step 3, "being sent" never into step 4."""
    root, fr, app = make()
    show(app, fr, root, fakerunner.progress_view(1))
    app.on_close()
    pump(app, root)
    check(W.say("close.ask") in _bar_texts(app), "step 1: question shown")
    show(app, fr, root, fakerunner.progress_view(2))
    check(W.say("close.ask") in _bar_texts(app) and "stop_close" in app.roles, "step 2: question kept")
    show(app, fr, root, fakerunner.progress_view(3))
    check(W.say("close.ask") not in _bar_texts(app), f"step 3: stale 'nothing sent' question {_bar_texts(app)}")
    check("stop_close" not in app.roles and "keep_going" not in app.roles, "step 3: Stop and close still there")
    check(not any(_text(w) == W.say("btn.stop_close") for w in all_widgets(root)), "step 3: a Stop and close text")
    app.on_close()
    pump(app, root)
    check(W.say("close.refused") in _bar_texts(app), "step 3: close refused")
    show(app, fr, root, fakerunner.progress_view(3))
    check(W.say("close.refused") in _bar_texts(app), "step 3 again: refusal kept")
    show(app, fr, root, fakerunner.progress_view(4))
    check(W.say("close.refused") not in _bar_texts(app), f"step 4: stale 'being sent' {_bar_texts(app)}")
    app.destroy()


def test_send_close_own_rule():
    """I16: in step 3 the window refuses on its own rule even when the view and the runner both say it may close,
    and a "Stop and close" answer arriving in step 3 is refused when it runs."""
    root, fr, app = make()
    fr.closable = True
    show(app, fr, root, R.ProgressView(3, ("done", "done", "running", "todo", "todo"), False, True,
                                       M("updating.title", model="R12")))
    fr.controls(False, True)
    pump(app, root)
    app.on_close()
    pump(app, root)
    check(not app.closing and "shutdown" not in fr.names(), "step 3 with can_close True: window closed")
    app._stop_close()
    pump(app, root)
    check(not app.closing and "stop" not in fr.names() and "shutdown" not in fr.names(),
          "step 3: a late Stop and close stopped or closed")
    check(W.say("close.refused") in _bar_texts(app), "step 3: late Stop and close shows the refusal")
    app.destroy()


def test_mac_quit():
    """I16 on macOS: Quit (Cmd+Q, Dock) goes through the same close rule as the window's close box."""
    root, fr, app = make("macos")
    check(bool(root.tk.call("info", "commands", "::tk::mac::Quit")), "::tk::mac::Quit defined")
    show(app, fr, root, fakerunner.progress_view(3))
    root.tk.call("::tk::mac::Quit")
    pump(app, root)
    check(not app.closing and "shutdown" not in fr.names(), "mac Quit in step 3: closed")
    check(W.say("close.refused") in _bar_texts(app), "mac Quit in step 3: refusal shown")
    show(app, fr, root, fakerunner.progress_view(4))
    root.tk.call("::tk::mac::Quit")
    deadline = time.monotonic() + 5
    while not app.destroyed and time.monotonic() < deadline:
        root.update()
    check(app.destroyed and "shutdown" in fr.names(), "mac Quit in step 4: close allowed")


def test_damaged_sticky():
    """A3 / A4: after a damaged find view, Install stays off on Screen 2 and on the confirm, whatever a view says."""
    root, fr, app = make()
    show(app, fr, root, sample_views()["find_damaged"])
    show(app, fr, root, sample_views()["find"])
    show(app, fr, root, sample_views()["details_r12"])
    check(not enabled(button(app, "install")), "damaged: Install enabled")
    app._install()
    check("install" not in fr.names(), "damaged: install called")
    show(app, fr, root, fakerunner.confirm("r12"))
    for t in app.required_ticks(app.view):
        app.roles["tick_" + t].invoke()
    pump(app, root, 1)
    check(not enabled(button(app, "confirm_install")), "damaged: confirm Install enabled")
    app._confirm()
    check("confirm_install" not in fr.names(), "damaged: confirm_install called")
    app.destroy()


def test_choice_labels():
    """decision 2: a choice whose label or text field is not its build's is dropped (it could name another build)."""
    root, fr, app = make()
    ch = list(fakerunner.details("r09").choices)
    ch[1] = ringscreen.Choice("h1", M("choice.v11"), False, (), True, None)              # h1 shown as "1.1"
    ch[2] = ringscreen.Choice("stock", M("choice.stock_r09"), False, ("name",), True, None)  # stock with a name field
    show(app, fr, root, fakerunner.details("r09", choices=tuple(ch), selected="h1"))
    check("choice_h1" not in app.roles and "choice_stock" not in app.roles, "mislabelled choices shown")
    check(not enabled(button(app, "install")), "mislabelled choice selected: Install enabled")
    ch = list(fakerunner.details("r12").choices)
    ch[1] = ringscreen.Choice("r12g2", M("choice.r12g2"), False, ("name", "greeting"), True, None)
    show(app, fr, root, fakerunner.details("r12", choices=tuple(ch), selected="r12g2"))
    check("choice_r12g2" not in app.roles and not enabled(button(app, "install")), "fields in another order shown")
    app.destroy()


def test_list_unknown():
    root, fr, app = make()
    show(app, fr, root, sample_views()["list"])
    rows = [t for t in texts_of(root) if t.startswith("COLMI R1")]
    check(rows and W.say("list.unknown") in rows[0] and "ends in  " not in rows[0], f"unknown row: {rows}")
    shown = texts_of(root)
    for want in ("Blue Band   address ends in EE:03   signal -61", "(no name)   address ends in EE:04   signal -66",
                 "R12_EE01   R12   address ends in EE:01   signal -52", "COLMI R1   address ends in unknown   signal -80"):
        check(want in shown, f"list row {want!r}")
    app.destroy()


def test_about_idle_only():
    """Delete my records and Show again only on idle screens (interfaces2.md 2.2)."""
    root, fr, app = make()
    fr.hidden_rings = (type("H", (), {"token": "cd" * 32, "model": "r09", "key": "EE02", "added": "2026-12-21"}),)
    for view, idle in ((fakerunner.progress_view(3), False), (fakerunner.progress_view(5), False),
                       (sample_views()["find_busy"], False), (fakerunner.confirm("r09"), False),
                       (sample_views()["find"], True), (sample_views()["result_done"], True)):
        show(app, fr, root, view)
        app.show_about()
        pump(app, root, 1)
        check(enabled(app.roles["delete_records"]) == idle, f"{type(view).__name__}: Delete enabled {not idle}")
        check(enabled(app.roles["show_again_cdcdcdcd"]) == idle, f"{type(view).__name__}: Show again")
        n = len(fr.calls)
        app._ask_delete()
        app._delete()
        app._unhide("cd" * 32)
        made = [c[0] for c in fr.calls[n:] if c[0] in ("delete_records", "unhide")]
        check(bool(made) == idle, f"{type(view).__name__}: calls {made}")
        if app.about is not None and app.about.winfo_exists():
            app.about.destroy()
    # About open while the screen moves into the update: Delete goes grey.
    show(app, fr, root, sample_views()["find"])
    app.show_about()
    pump(app, root, 1)
    show(app, fr, root, fakerunner.progress_view(1))
    check(not enabled(app.roles["delete_records"]), "About open: Delete still enabled in step 1")
    app.about.destroy()
    app.destroy()


def test_entry_a1():
    """A1: the window opens only while this copy holds the one-copy lock; else the blocked window."""
    import importlib
    import tempfile
    from ringupdater import hostcheck, records, window
    E = importlib.import_module("ringupdater.__main__")
    tmp = tempfile.mkdtemp(prefix="m6-a1-")
    P = records.Paths(tmp, *(os.path.join(tmp, n) for n in ("instance.lock", "settings.json", "journal",
                                                            "records", "work")))
    saved = (records.paths, hostcheck.HOST.lock, window.main, window.main_blocked)
    calls = []
    records.paths = lambda *a, **k: P
    window.main = lambda paths, **k: calls.append(("main",)) or 0
    window.main_blocked = lambda msg, **k: calls.append(("blocked", msg.id)) or 1
    try:
        for held, want in ((False, ("blocked", "blocked.a1_running")), (None, ("blocked", "blocked.a1_lock")),
                           (True, ("main",))):
            hostcheck.HOST.lock = lambda fd, h=held: h
            calls.clear()
            E._window()
            check(calls == [want], f"A1 lock={held}: {calls}")

        def no_folder(*a, **k):
            raise records.FolderError("test")
        records.paths = no_folder
        calls.clear()
        E._window()
        check(calls == [("blocked", "blocked.folder")], f"no records folder: {calls}")
    finally:
        records.paths, hostcheck.HOST.lock, window.main, window.main_blocked = saved
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    # macOS: a -psn_ argument from Finder is not a switch.
    saved_platform, saved_window = sys.platform, E._window
    try:
        sys.platform = "darwin"
        E._window = lambda: "window"
        check(E.main(["-psn_0_12345"]) == "window", "macOS -psn_ argument: window")
    finally:
        sys.platform, E._window = saved_platform, saved_window
    # A child tool that raises: exit 1 (the runner's "unknown" row), never an exception out of the entry.
    import contextlib
    import io
    import toolrun
    saved_dispatch = toolrun.dispatch
    toolrun.dispatch = lambda argv: (_ for _ in ()).throw(RuntimeError("boom"))
    try:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                code = E.main(["--tool", "ringcheck.py"])
            except Exception as e:                              # noqa: BLE001
                code = f"raised {type(e).__name__}"
        check(code == 1 and "boom" in err.getvalue(), f"a child that raises exits 1: {code}")
    finally:
        toolrun.dispatch = saved_dispatch


def test_runner_fails_to_start():
    """Runner(...) or start() raising: the blocked window with blocked.internal, never a traceback and no window."""
    import contextlib
    import io
    saved = W.main_blocked
    calls = []
    W.main_blocked = lambda msg, **k: calls.append(msg.id) or 1

    def bad_factory(paths, **k):
        raise RuntimeError("runner cannot start")

    class BadStart(ScriptedRunner):
        def start(self):
            raise RuntimeError("start failed")
    try:
        for factory in (bad_factory, lambda paths, **k: BadStart()):
            calls.clear()
            with contextlib.redirect_stderr(io.StringIO()):
                code = W.main(None, info=Info(), runner_factory=factory)
            check(code == 1 and calls == ["blocked.internal"], f"runner fails to start: {code} {calls}")
    finally:
        W.main_blocked = saved


def test_unknown_system():
    from ringupdater import hostcheck
    saved = hostcheck.system
    hostcheck.system = lambda: (_ for _ in ()).throw(hostcheck.HostError("A2", "other"))
    try:
        root = tk.Tk()
        app = W.App(root, ScriptedRunner(), info=Info())
        check(app.system == "unknown" and W.UNTESTED_TICK in app.required_ticks(fakerunner.confirm("r09")),
              "unknown system: decision-1 tick")
        app.destroy()
    finally:
        hostcheck.system = saved


def main():
    only = [a for a in sys.argv[1:] if a.startswith("test_")]    # mutate_runner: a few of them
    if only:
        for name in only:
            globals()[name]()
        fakebleak.assert_clean()
        print(f"test_window: {CHECKS[0] - len(FAILS)}/{CHECKS[0]} checks passed ({', '.join(only)})")
        return 1 if FAILS else 0
    test_static()
    test_import_blocker()
    for system_name in ("windows", "macos", "linux"):
        test_every_screen(system_name)
    test_no_stop_during_send()
    test_close_refused_during_send()
    test_details_install()
    test_two_fields()
    test_targets()
    test_confirm()
    test_results()
    test_find_list_blocked_about()
    test_loop_never_blocks()
    test_entry()
    test_bar_follows_step()
    test_send_close_own_rule()
    test_mac_quit()
    test_damaged_sticky()
    test_choice_labels()
    test_list_unknown()
    test_about_idle_only()
    test_entry_a1()
    test_runner_fails_to_start()
    test_unknown_system()
    check(WORLD.scan_calls == [] and WORLD.log == [], f"Bluetooth used: {WORLD.scan_calls} {WORLD.log}")
    fakebleak.assert_clean()
    if STAND_INS:
        print(f"note: texts.{', texts.'.join(STAND_INS)} still stubs (M5); the documented contract stood in")
    missing = [t for t in W.OPTIONAL_TEXTS if t not in texts.TEXT]
    if missing:
        print(f"note: optional texts not in texts.py yet (requests-m5-m7.md): {', '.join(missing)}")
    print(f"test_window: {CHECKS[0] - len(FAILS)}/{CHECKS[0]} checks passed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
