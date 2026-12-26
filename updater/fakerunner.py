"""fakerunner.py -- TEST ONLY, never bundled. ScriptedRunner has the interface of ringupdater.runner.Runner
(interfaces2.md 2.2) but starts nothing: no child, no Bluetooth, no files. It records every call, and the test (or
window_shots.py) pushes the views it wants the window to show. sample_views() gives one view for every screen and
every result of texts.OUTCOMES, with synthetic data only (key "EE01", no full address, no real names). The Screen 2
views come from the real ringscreen.RingScreen.

    from fakerunner import ScriptedRunner, sample_views
    fr = ScriptedRunner()
    fr.emit(sample_views("windows")["details_r09"])
"""
import dataclasses
import queue

from ringupdater import runner as R
from ringupdater import journal, ringscreen, texts

import knownbuilds                                        # tools/ is on sys.path (runner puts it there)
import models

ISSUES_URL = "https://github.com/OWNER/colmi-ring-firmware/issues/new"
KEY = "EE01"


class ScriptedRunner:
    """A Runner look-alike. calls = [(method, *args)]; closable = what close_requested() answers; url = report_url();
    react = {method: function(*args) -> iterable of views or UiEvents} to answer a call like the runner would."""

    def __init__(self, paths=None, *, system_name=None, report=None, react=None):
        self.events = queue.Queue()
        self.calls = []
        self.closable = True
        self.url = ISSUES_URL
        self.folder = "C:/records-folder-for-tests"
        self.details = "app: Colmi Ring Updater source\nmodel: R12\noutcome: result.done"
        self.hidden_rings = ()
        self.react = dict(react or {})
        self.system_name = system_name

    # ---- test side
    def emit(self, item):
        """Put a view (as a screen event) or a ready UiEvent into events."""
        self.events.put(item if isinstance(item, R.UiEvent) else R.UiEvent("screen", view=item))

    def progress(self, p):
        self.events.put(R.UiEvent("progress", progress=p))

    def notice(self, msg):
        self.events.put(R.UiEvent("notice", notice=msg))

    def controls(self, can_stop, can_close):
        self.events.put(R.UiEvent("controls", view=R.Controls(can_stop, can_close)))

    def names(self):
        return [c[0] for c in self.calls]

    def _call(self, name, *args):
        self.calls.append((name,) + args)
        fn = self.react.get(name)
        if fn is not None:
            for item in fn(*args) or ():
                self.emit(item)

    # ---- async (interfaces2.md 2.2)
    def start(self):
        self._call("start")

    def find(self):
        self._call("find")

    def mark_not_mine(self, row):
        self._call("mark_not_mine", row)

    def unhide(self, token):
        self._call("unhide", token)

    def choose_target(self, build):
        self._call("choose_target", build)

    def set_text(self, kind, text):
        self._call("set_text", kind, text)

    def install(self):
        self._call("install")

    def confirm_install(self, ticks):
        self._call("confirm_install", ticks)

    def cancel(self):
        self._call("cancel")

    def back(self):
        self._call("back")

    def stop(self):
        self._call("stop")

    def check_again(self):
        self._call("check_again")

    def look_again(self):
        self._call("look_again")

    def start_again(self):
        self._call("start_again")

    def delete_records(self):
        self._call("delete_records")

    def shutdown(self):
        self._call("shutdown")

    # ---- sync
    def hidden(self):
        self.calls.append(("hidden",))
        return tuple(self.hidden_rings)

    def copy_details(self):
        self.calls.append(("copy_details",))
        return self.details

    def report_url(self):
        self.calls.append(("report_url",))
        return self.url

    def records_folder(self):
        self.calls.append(("records_folder",))
        return self.folder

    def close_requested(self):
        self.calls.append(("close_requested",))
        return self.closable


# ------------------------------------------------------------------------------------------- sample views
M = texts.msg


def fields(build, texts=None, errors=None, notes=None):
    """The fields of an offered choice; texts, errors and notes = {kind: ...}, the screen's defaults for the rest."""
    model = next(m for m, bases in knownbuilds.OFFER_ORDER.items() if build in bases)
    return tuple(ringscreen.TextField(k, (texts or {}).get(k, ringscreen.TEXT_DEFAULT[k]), (errors or {}).get(k),
                                      (notes or {}).get(k)) for k in ringscreen.text_fields(model, build))


def ring(kind="r09", *, exact=None, guess=None, **over):
    """The facts of a made-up R09 or R12 (`kind`): the R09 runs the original firmware, the R12 r12g2 with a greeting,
    unless `exact` or `guess` names another build. Keyword arguments replace facts; hardware and firmware make a ring
    the program refuses."""
    m, build = models.MODELS[kind], exact or guess or ("stock" if kind == "r09" else "r12g2-orig")
    known = knownbuilds.KNOWN[kind][build]
    read = {k: over.pop(k) for k in ("hardware", "firmware") if k in over}
    ident = dict({"hardware": m.hardware, "firmware": known.dis_firmware, "model": kind, "supported": not read}, **read)
    facts = ringscreen.RingFacts(KEY, None if read else kind, f"{kind.upper()}_{KEY}", ident, not read,
                                 None if guess or read else known, known if guess and not read else None, (84, True))
    return dataclasses.replace(facts, **over)


def details(kind="r09", *, facts=None, journal_cls="free", selected=None, typed=None, **over):
    """The Screen 2 view of `facts` (default: ring(kind)) with `selected` picked and `typed` = {kind: text} written, as
    the program shows it. Other keyword arguments then replace fields of the view, also with values it never has."""
    status, screen = journal.JournalStatus(KEY, "", None, journal_cls, None, None, None), ringscreen.RingScreen()
    screen.open(facts or ring(kind), status)
    if selected is not None and not screen.choose(selected):
        raise ValueError(f"{selected} is not open on this ring")
    for k, text in (typed or {}).items():
        if not screen.write(k, text):
            raise ValueError(f"no field for a {k}")
    return dataclasses.replace(screen.view(status, False), **over)


def confirm(model="r09", ticks=("phone_bt_off", "understand"), **over):
    r09 = model == "r09"
    base = dict(title=M("confirm.title", target="1.1" if r09 else "r12h1", model="R09" if r09 else "R12", key2="EE:01"),
                now=M("confirm.now", current="Original COLMI 3.00.03" if r09 else "r12g2 with a greeting"),
                checks=(R.Check(True, M("check.ring_charging", percent=84)), R.Check(True, M("check.awake")),
                        R.Check(True, M("check.no_restart")), R.Check(True, M("check.plugged"))),
                ticks=tuple(ticks), blocking=None, warnings=(),
                what=M("confirm.what", read=R.READ_MINUTES[model]), risk=M("confirm.risk"))
    base.update(over)
    return R.ConfirmView(**base)


def progress_view(step, model="r12", can_stop=None):
    states = tuple("done" if i < step else "running" if i == step else "todo" for i in range(1, 6))
    stop = step in R.STOP_STEPS if can_stop is None else can_stop
    return R.ProgressView(step, states, stop, step != 3, M("updating.title", model="R12" if model == "r12" else "R09"))


PROGRESS = {1: R.Progress(1, 812, 2478, "request", 260, M("progress.read", done=812, total=2478)),
            2: R.Progress(2, 2, 4, "build", 40, M("progress.build", step="r12g2")),
            3: R.Progress(3, 54, 136, "frame", 70, M("progress.send", done=54, total=136)),
            4: R.Progress(4, 13, 45, "second", 32, M("progress.wait", seconds=32)),
            5: R.Progress(5, 400, 2478, "request", 300, M("progress.read", done=400, total=2478))}

RESULT_FIELDS = {"result.done": {"target": "r12h1"}, "result.battery": {"minimum": 20},
                 "result.already_runs": {"target": "1.1"}, "result.host_power": {"minimum": 30},
                 "result.check_stopped": {"reason": ""}}


def result(outcome, system_name="windows", **fields):
    """The result view the runner builds for a texts.OUTCOMES id."""
    o = texts.OUTCOMES[outcome]
    f = dict(RESULT_FIELDS.get(o.what, {}), **fields)
    if o.what == "result.check_stopped" and outcome == "result.check_bt":
        f = {"reason": texts.TEXT["reason.bt_off"]}
    return R.ResultView(outcome, M(o.what, **f), M(o.ring_ok) if o.ring_ok else None,
                        M(o.todo) if o.todo else None, o.buttons, o.success,
                        o.success and system_name == "linux")


def sample_views(system_name="windows"):
    """name -> view for every screen and every result outcome (window_shots.py renders each one)."""
    v = {
        "start": R.StartView(),
        "blocked_windows10": R.BlockedView(M("blocked.a2_floor", need="Windows 11 (build 22000)",
                                             found="Windows build 19045")),
        "blocked_running": R.BlockedView(M("blocked.a1_running")),
        "waiting": R.WaitView(M("wait.child"), KEY),
        "find": R.FindView(None, "find", None, False, False),
        "find_busy": R.FindView(None, "find", None, True, False),
        "find_none": R.FindView(None, "find", M("find.none"), False, False),
        "find_internal": R.FindView(None, "find", M("find.internal"), False, False),
        "find_not_candidate": R.FindView(None, "find", M("find.not_candidate"), False, False),
        "find_mismatch": R.FindView(None, "find", M("find.mismatch"), False, False),
        "find_check_first": R.FindView(M("notice.check_first", ring="R12, address ends in EE:01"), "check_my_ring",
                                       None, False, False, True),
        "find_check_busy": R.FindView(M("notice.check_first", ring="R12, address ends in EE:01"), "check_my_ring",
                                      None, False, False),
        "find_damaged": R.FindView(None, "find", None, False, True),
        "list": R.ListView((R.Row(0, "R12_EE01", "r12", KEY, -52, True, None),
                            R.Row(1, "R09_EE02", "r09", "EE02", -71, True, None),
                            R.Row(2, "COLMI R1", None, None, -80, False, None),
                            R.Row(3, "Blue Band", None, "EE03", -61, True, None),
                            R.Row(4, "", None, "EE04", -66, True, None)), None),
        "details_r09": details("r09"),
        "details_r12": details("r12"),
        "details_r12_texts": details("r12", facts=ring("r12", guess="r12g2-text-named", name="Blue R12"),
                                     selected="r12g2"),
        "details_r12_longest": details("r12", selected="r12g2",
                                       typed={"greeting": "GOOD DAY TO YOU", "name": "W" * 19}),
        "details_r12_errors": details("r12", selected="r12g2", typed={"greeting": "K", "name": "R09 COPY"}),
        "details_name_error": details("r09", typed={"name": "R12 COPY"}),
        "details_not_charging": details("r12", facts=ring("r12", battery=(64, False))),
        "details_unsupported": details("r09", facts=ring("r09", hardware="RT09_V3.1",
                                                         firmware="RT09_3.00.10_240101")),
        "details_factory_r09": details("r09", facts=ring("r09", firmware="RT09CR2_3.00.02_260916")),
        "details_named": details("r09", facts=ring("r09", guess="v11-named", name="Blue Band")),
        "details_unexpected": details("r12", journal_cls="blocked"),
        "details_start_again": details("r12", journal_cls="holding"),
        "confirm_windows": confirm("r09"),
        "confirm_first_on_system": confirm("r12", ticks=("phone_bt_off", "first_on_system", "understand")),
        "confirm_blocked": confirm("r09", checks=(R.Check(True, M("check.ring_charging", percent=84)),
                                                  R.Check(False, M("check.battery", percent=12))),
                                   blocking=M("fix.plug_in")),
        "confirm_warning": confirm("r12", warnings=(M("warn.restart_pending"),)),
        "updating_1": progress_view(1),
        "updating_2": progress_view(2),
        "updating_3": progress_view(3),
        "updating_4": progress_view(4),
        "updating_5": progress_view(5),
    }
    for outcome in texts.OUTCOMES:
        v[outcome.replace(".", "_")] = result(outcome, system_name)
    v["result_done_linux"] = result("result.done", "linux")
    return v
