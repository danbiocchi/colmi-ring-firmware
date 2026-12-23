"""fakerunner.py -- TEST ONLY, never bundled. ScriptedRunner has the interface of ringupdater.runner.Runner
(interfaces2.md 2.2) but starts nothing: no child, no Bluetooth, no files. It records every call, and the test (or
window_shots.py) pushes the views it wants the window to show. sample_views() gives one view for every screen and
every result of texts.OUTCOMES, with synthetic data only (key "EE01", no full address, no real names).

    from fakerunner import ScriptedRunner, sample_views
    fr = ScriptedRunner()
    fr.emit(sample_views("windows")["details_r09"])
"""
import queue

from ringupdater import runner as R
from ringupdater import texts

import knownbuilds                                        # tools/ is on sys.path (runner puts it there)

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
def M(text_id, **fields):
    return R.Message(text_id, tuple(fields.items()))


def _choices(model, selected_enabled=True):
    out = []
    for build in knownbuilds.OFFER_ORDER[model]:
        out.append(R.Choice(build, M(R.CHOICE_TEXT_ID[(model, build)]), build in ("v11", "r12h1"),
                            R.BASE_TEXTS.get(build, ()), selected_enabled, None))
    return tuple(out)


def fields(build, texts=None, errors=None, notes=None):
    """The fields of a choice; texts, errors and notes = {kind: ...}, the runner's defaults for the rest."""
    return tuple(R.TextField(k, (texts or {}).get(k, R.TEXT_DEFAULT[k]), (errors or {}).get(k), (notes or {}).get(k))
                 for k in R.BASE_TEXTS.get(build, ()))


def details(kind="r09", **over):
    """A Screen 2 view of an R09 or R12 (`kind`); keyword arguments replace fields. The text fields follow `selected`
    unless given."""
    model, r09 = kind, kind == "r09"
    base = dict(model=model, name="R09_EE01" if r09 else "R12_EE01", key=KEY,
                hardware="RT09CR2_V3.0" if r09 else "RT11CR_V1.0", hardware_ok=True,
                firmware="RT09CR2_3.00.03_260929" if r09 else "RT11CR_1.00.08_250514",
                firmware_label=M("fw.build", current="Original COLMI 3.00.03" if r09 else "r12g2 with a greeting"),
                battery=(84, True), choices=_choices(model), selected="v11" if r09 else "r12h1",
                install_enabled=True, install_reason=None, install_label="install", minutes=R.MINUTES[model],
                notice=None, can_check=False)
    base.update(over)
    base.setdefault("fields", fields(base["selected"]))
    return R.DetailsView(**base)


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
        "details_r12": details("r12", fields=fields("r12h1", notes={"name": M("note.name_add")})),
        "details_r12_texts": details("r12", name="Blue R12", selected="r12g2", firmware_label=M(
            "fw.guess", current="r12g2 with a custom name or greeting"), fields=fields("r12g2", notes={
                "greeting": M("note.greeting_maybe"), "name": M("note.name_removed")})),
        "details_r12_longest": details("r12", selected="r12g2", fields=fields(
            "r12g2", {"greeting": "GOOD DAY TO YOU", "name": "WWWWWWWWWWWWWWWWWWW"})),
        "details_r12_errors": details("r12", selected="r12g2", install_enabled=False, fields=fields(
            "r12g2", {"greeting": "K", "name": "R09 COPY"},
            {"greeting": M("text.greeting_chars", chars="K"),
             "name": M("text.name_model", refused="R09, RT09", factory="R12_12AB")})),
        "details_name_error": details("r09", install_enabled=False, fields=fields("v11", {"name": "R12 COPY"}, {
            "name": M("text.name_model", refused="R12, RT11", factory="R09_12AB")})),
        "details_not_charging": details("r12", battery=(64, False), install_enabled=False,
                                        install_reason=M("grey.not_charging")),
        "details_unsupported": details("r09", model=None, hardware="RT09_V3.1", hardware_ok=False,
                                       firmware="RT09_3.00.10_240101", firmware_label=M("fw.not_recognised"),
                                       choices=(), selected=None, install_enabled=False,
                                       install_reason=M("grey.hardware", hardware="RT09_V3.1")),
        "details_factory_r09": details("r09", firmware="RT09CR2_3.00.02_260916",
                                       firmware_label=M("fw.build", current="RT09CR2_3.00.02_260916"), choices=(),
                                       selected=None, install_enabled=False, install_reason=M("grey.factory_r09"),
                                       minutes=0),
        "details_named": details("r09", name="Blue Band", firmware="RT09CR2_3.00.03_RL1.10",
                                 firmware_label=M("fw.guess", current="1.1 with a custom name"),
                                 fields=fields("v11", notes={"name": M("note.name_removed")})),
        "details_unexpected": details("r12", notice=M("grey.unexpected"), can_check=True, install_enabled=False,
                                      install_reason=M("grey.unexpected")),
        "details_start_again": details("r12", install_label="start_again",
                                       notice=M("notice.holding_restart", ring="R12, address ends in EE:01")),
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
