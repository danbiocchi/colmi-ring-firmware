"""window.py -- the Colmi Ring Updater window (Tk/ttk): Screen 1 (find), the list of rings, Screen 2 (your ring), the
confirm dialog, Screen 3 (updating), the result panel and About. Plan 22, section 2. Owner: M6. Interfaces: scratch
interfaces2.md sections 2.2-2.4 and 2.7.

The window is a view over runner.Runner: it calls Runner methods (non-blocking), polls runner.events every 100 ms
with root.after and shows whatever view arrives. It holds no wording of its own: every text is a texts.py id
rendered with texts.t (decision 1 of interfaces2.md). It never imports bleak, never starts a process for the ring,
never sleeps and never opens a blocking dialog, so its main loop never stops.

Gates kept here as a second line behind the runner (the runner decides; the window refuses on any doubt):
  S7   Install on the confirm dialog only when nothing blocks, every check passed and every required tick is set.
  I16  No Stop in steps 3 and 4; closing the window while the update is sent is refused with a plain text.
  decision 1  macOS and Linux: the "first on this system" tick is always required until a real run exists there.
  decision 2  only the targets of knownbuilds.OFFER_ORDER are shown for each model, each with its own label.
  A3   once the runner says this copy is damaged, Install stays off for the rest of the run.
  A1   the entry (__main__.py) opens this window only while it holds the one-copy lock.
"""
import math
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
import traceback
import webbrowser
from tkinter import font as tkfont
from tkinter import ttk

from ringupdater import runner as R
from ringupdater import ringscreen
from ringupdater import texts
from ringupdater import hostcheck

import knownbuilds                                        # tools/ is on sys.path (runner puts it there)
import models

POLL_MS = 100                     # interfaces2.md 2.1: poll runner.events every 100 ms
EVENTS_PER_TICK = 50              # at most this many events per poll, so a burst never stalls the window
NOTICE_MS = 6000                  # a transient notice line stays this long
TEXT_DEBOUNCE_MS = 350            # name / greeting typed: send set_text this long after the last key
SHUTDOWN_POLL_MS = 100
ONCE_MS = 3000                    # a pressed button comes back after this if nothing changed
SHUTDOWN_MAX_MS = 7000            # runner.shutdown returns within 5 s; the window gives it a little more
TEXT_WIDTH = 22                   # characters a name or greeting field shows (the longest: 19, an R12 name)
WRAP = 600                        # label wrap length (pixels)
VALUE_WRAP = 380                  # the same for a value of the ring's rows: another column stands beside it
MIN_SIZE = (720, 560)
SEND_STEPS = (3,)                 # I16: the install child runs; no close, no Stop
NO_STOP_STEPS = (3, 4)            # I16: Stop never exists here, whatever a view says
REPORT_PREFIX = "https://github.com/"   # Report opens only the project's GitHub issue page (decision 12)
BAR_ROLES = ("stop_close", "keep_going", "close_refused")    # widgets in the bottom bar, not in the body
UNTESTED_TICK = "first_on_system"
LAST_TICK = "understand"

# Texts asked of texts.py (M5) that may not exist yet; shown only when present (requests-m5-m7.md, M6 items).
OPTIONAL_TEXTS = ("details.battery_rule", "notice.copied", "about.hidden_device")

COLORS = {"notice_bg": "#fff3bf", "notice_fg": "#3d3000", "problem": "#9b1c1c", "done": "#1d6b2f",
          "muted": "#555555", "ok": "#1d7a35", "bad": "#b3261e", "run": "#1f5fbf", "todo": "#9a9a9a"}

SCREEN_OF = {R.StartView: "start", R.BlockedView: "blocked", R.WaitView: "waiting", R.FindView: "find",
             R.ListView: "list", ringscreen.DetailsView: "details", R.ConfirmView: "confirm", R.ProgressView: "updating",
             R.ResultView: "result"}


# ------------------------------------------------------------------------------------------------ texts
def say(text_id, **fields):
    """A texts.py text. The window has no other source of wording."""
    return texts.t(text_id, **fields)


def render(msg):
    """texts.Message -> text ("" for None)."""
    if msg is None:
        return ""
    return texts.t(msg.id, **dict(msg.fields))


def maybe(text_id, **fields):
    """An OPTIONAL_TEXTS text, or None while texts.py does not have it yet."""
    return say(text_id, **fields) if text_id in texts.TEXT else None


def model_label(model):
    m = models.MODELS.get(model) if model else None
    return m.label if m else ""


def key2(key):
    return texts.key2(key) if key else ""


def open_url(url):
    """Open a web page in the browser on a short-lived thread: some browsers make webbrowser.open wait."""
    threading.Thread(target=webbrowser.open, args=(url,), name="open-url", daemon=True).start()


def open_folder(path):
    """Show a folder in the system's file browser (About, Open the records folder). Never waits for it."""
    try:
        if sys.platform == "win32":
            os.startfile(path)                                   # noqa: S606 (a folder the runner named)
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])
    except OSError:
        pass


# ------------------------------------------------------------------------------------------------ the window
class App:
    """One window over one runner. `system_name` decides the decision-1 tick; `info` is records.AppInfo (About and
    the rehearsal title) or None. Tests read `roles` (role name -> widget) and `screen`."""

    def __init__(self, root, runner, *, system_name=None, info=None):
        self.root, self.runner = root, runner
        self.system = system_name or _this_system()
        self.info = info
        self.damaged = False                                     # A3 / A4: sticky for this run
        self.screen, self.view, self.step = None, None, None
        self.controls = R.Controls(False, True)
        self.roles = {}
        self.ticks = {}
        self.closing = False
        self.destroyed = False
        self.about = None
        self.last_progress = None
        self._text_vars = {}                                     # text kind -> StringVar of its field on screen
        self._text_afters = {}                                   # text kind -> its debounce timer
        self._text_pending = set()                               # kinds typed in and not sent to the runner yet
        self._notice_after = None
        self._bar_kind = None                                    # None | "notice" | "ask" | "refused"
        self._shutdown_done = threading.Event()
        self._styles()
        self._frame()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.createcommand("::tk::mac::Quit", self.on_close)     # I16: macOS Quit (Cmd+Q, Dock) would exit at once
        self._afters = set()
        self._poll_id = self._after(POLL_MS, self._poll)

    # ---- layout and styles
    def _styles(self):
        base = tkfont.nametofont("TkDefaultFont")
        size = abs(base.cget("size")) or 10
        fam = base.cget("family")
        self.font_title = tkfont.Font(family=fam, size=size + 6, weight="bold")
        self.font_head = tkfont.Font(family=fam, size=size + 3, weight="bold")
        self.font_big = tkfont.Font(family=fam, size=size + 1, weight="bold")
        self.font_bold = tkfont.Font(family=fam, size=size, weight="bold")
        self.font_small = tkfont.Font(family=fam, size=max(size - 1, 8))
        st = ttk.Style(self.root)
        self.bg = st.lookup("TFrame", "background") or self.root.cget("background")
        st.configure("Title.TLabel", font=self.font_title)
        st.configure("Head.TLabel", font=self.font_head)
        st.configure("Big.TLabel", font=self.font_big)
        st.configure("Bold.TLabel", font=self.font_bold)
        st.configure("Muted.TLabel", foreground=COLORS["muted"], font=self.font_small)
        st.configure("Problem.TLabel", foreground=COLORS["problem"])
        st.configure("Done.TLabel", foreground=COLORS["done"], font=self.font_head)
        st.configure("Notice.TLabel", background=COLORS["notice_bg"], foreground=COLORS["notice_fg"],
                     padding=(8, 6))
        st.configure("Notice.TFrame", background=COLORS["notice_bg"])
        st.configure("Main.TButton", font=self.font_bold, padding=(14, 6))

    def _frame(self):
        r = self.root
        title = say("app.title")
        if self.info is not None and getattr(self.info, "flavor", "") == "rehearsal":
            title = say("app.rehearsal") + "  " + title
        r.title(title)
        r.minsize(*MIN_SIZE)
        outer = ttk.Frame(r, padding=(20, 14, 20, 12))
        outer.pack(fill="both", expand=True)
        top = ttk.Frame(outer)
        top.pack(fill="x")
        head = ttk.Frame(top)
        head.pack(side="left", fill="x", expand=True)
        ttk.Label(head, text=say("app.title"), style="Title.TLabel").pack(anchor="w")
        ttk.Label(head, text=say("app.subtitle"), wraplength=WRAP).pack(anchor="w", pady=(2, 0))
        ttk.Label(head, text=say("app.disclaimer"), style="Muted.TLabel", wraplength=WRAP).pack(anchor="w")
        self.roles["about"] = ttk.Button(top, text=say("btn.about"), command=self.show_about)
        self.roles["about"].pack(side="right", anchor="n")
        ttk.Separator(outer).pack(fill="x", pady=(10, 10))
        self.body = ttk.Frame(outer)
        self.body.pack(fill="both", expand=True)
        self.bar = ttk.Frame(outer)                   # close question / refusal and notices
        self.bar.pack(fill="x", pady=(8, 0))

    def _clear(self, screen, view):
        for w in self.body.winfo_children():
            w.destroy()
        for role in [k for k in self.roles if k != "about" and k not in BAR_ROLES]:
            del self.roles[role]
        self.ticks = {}
        if screen != self.screen:
            self._clear_bar()
        self.screen, self.view = screen, view
        if screen != "details":
            for kind in tuple(self._text_afters):
                self._stop_timer(kind)
            self._text_vars, self._text_pending = {}, set()

    def _fit(self):
        """Grow the window to its content (never past the screen); never shrink it under the person."""
        self.root.update_idletasks()
        w = max(self.root.winfo_width(), self.root.winfo_reqwidth(), MIN_SIZE[0])
        h = min(max(self.root.winfo_height(), self.root.winfo_reqheight()), self.root.winfo_screenheight() - 80)
        if (w, h) != (self.root.winfo_width(), self.root.winfo_height()):
            self.root.geometry(f"{w}x{h}")

    # ---- small builders
    def _label(self, parent, text, style=None, **pack):
        lab = ttk.Label(parent, text=text, wraplength=WRAP, justify="left", **({"style": style} if style else {}))
        lab.pack(anchor="w", **pack)
        return lab

    def _notice(self, parent, text, **pack):
        lab = ttk.Label(parent, text=text, style="Notice.TLabel", wraplength=WRAP, justify="left")
        lab.pack(anchor="w", fill="x", **pack)
        return lab

    def _button(self, parent, text_id, command, role=None, main=False, side="left", state="normal", text=None):
        b = ttk.Button(parent, text=text or say(text_id), command=command, style="Main.TButton" if main else "TButton")
        if state != "normal":
            b.state(["disabled"])
        if isinstance(command, _Once):
            command.widget = b
        b.pack(side=side, padx=(0, 8))
        self.roles[role or text_id] = b
        return b

    def _icon(self, parent, kind):
        """A drawn mark (no text): done / ok = tick, stopped / bad = cross, running = dot, todo = ring."""
        c = tk.Canvas(parent, width=18, height=18, highlightthickness=0, background=self.bg)
        col = {"done": "ok", "ok": "ok", "stopped": "bad", "bad": "bad", "running": "run"}.get(kind, "todo")
        if kind in ("done", "ok"):
            c.create_oval(1, 1, 17, 17, fill=COLORS[col], outline=COLORS[col])
            c.create_line(5, 9, 8, 12, 13, 6, fill="white", width=2)
        elif kind in ("stopped", "bad"):
            c.create_oval(1, 1, 17, 17, fill=COLORS[col], outline=COLORS[col])
            c.create_line(6, 6, 12, 12, fill="white", width=2)
            c.create_line(12, 6, 6, 12, fill="white", width=2)
        elif kind == "running":
            c.create_oval(3, 3, 15, 15, fill=COLORS[col], outline=COLORS[col])
        else:
            c.create_oval(3, 3, 15, 15, outline=COLORS[col], width=2)
        return c

    # ---- event loop
    def _after(self, ms, fn):
        """root.after that destroy() can cancel; nothing runs after the window is gone."""
        box = []

        def run():
            self._afters.discard(box[0])
            if not self.destroyed:
                fn()
        box.append(self.root.after(ms, run))
        self._afters.add(box[0])
        return box[0]

    def _poll(self):
        if self.destroyed:
            return
        for _ in range(EVENTS_PER_TICK):
            try:
                ev = self.runner.events.get_nowait()
            except queue.Empty:
                break
            self.handle(ev)
        if not self.destroyed:
            self._poll_id = self._after(POLL_MS, self._poll)

    def handle(self, ev):
        """One runner.UiEvent. A rendering problem is written to stderr; the window keeps running."""
        try:
            if ev.type == "screen":
                self.show(ev.view)
            elif ev.type == "progress":
                self._progress(ev.progress)
            elif ev.type == "notice":
                self.flash(render(ev.notice))
            elif ev.type == "controls":
                self._controls(ev.view)
        except Exception:                                        # noqa: BLE001 (the window must stay up)
            traceback.print_exc(file=sys.stderr)

    def show(self, view):
        screen = SCREEN_OF.get(type(view))
        if screen is None:
            return
        if screen == "updating":
            self.step = view.step
            self.controls = R.Controls(view.can_stop, view.can_close)
            if view.step not in (1, 2) and self._bar_kind == "ask":
                self._clear_bar()                                # I16: "Nothing has been sent yet" no longer true
            if view.step not in SEND_STEPS and self._bar_kind == "refused":
                self._clear_bar()                                # "The update is being sent" no longer true
        else:
            self.step = None
            self.controls = R.Controls(False, True)
        before = (self.screen, getattr(self.view, "busy", False))
        getattr(self, "_show_" + screen)(view)
        self._fit()
        if (self.screen, getattr(view, "busy", False)) != before:
            self._refresh_about()                                # Delete / Show again follow the idle rule

    # ---- Screen 1, start, blocked, waiting
    def _show_start(self, v):
        self._clear("start", v)
        self._label(self.body, render(v.message), "Big.TLabel")
        bar = ttk.Progressbar(self.body, mode="indeterminate", length=320)
        bar.pack(anchor="w", pady=(10, 0))
        bar.start(12)

    def _show_blocked(self, v):
        self._clear("blocked", v)
        self._label(self.body, render(v.message), "Big.TLabel", pady=(0, 16))
        row = ttk.Frame(self.body)
        row.pack(anchor="w")
        self._button(row, "btn.quit", self.on_close, role="quit")

    def _show_waiting(self, v):
        self._clear("waiting", v)
        self._label(self.body, render(v.message), "Big.TLabel")
        bar = ttk.Progressbar(self.body, mode="indeterminate", length=320)
        bar.pack(anchor="w", pady=(10, 0))
        bar.start(12)

    def _show_find(self, v):
        self._clear("find", v)
        b = self.body
        self.damaged = self.damaged or bool(v.damaged)           # A3 / A4
        if v.notice is not None:
            self._notice(b, render(v.notice), pady=(0, 10))
        if v.damaged:
            self._notice(b, say("grey.damaged"), pady=(0, 10))
        self._label(b, say("find.before"), "Bold.TLabel", pady=(0, 4))
        for n in ("find.step1", "find.step2", "find.step3"):
            self._label(b, say(n), padx=(16, 0), pady=(0, 2))
        row = ttk.Frame(b)
        row.pack(anchor="w", pady=(18, 0))
        main = "check_my_ring" if v.main == "check_my_ring" else "find"
        cmd = self.runner.check_again if main == "check_my_ring" else self.runner.find
        self._button(row, "btn." + main, self._once(cmd), role="main", main=True,
                     state="disabled" if v.busy else "normal")
        if main == "check_my_ring" and v.other_ring:             # one unchecked ring must not lock out the others
            self._button(row, "btn.find", self._once(self.runner.find), role="find_other",
                         state="disabled" if v.busy else "normal")
            self._label(b, say("find.other_ring"), "Muted.TLabel", pady=(6, 0))
        if v.busy:
            self._label(b, say("find.busy"), pady=(12, 4))
            bar = ttk.Progressbar(b, mode="indeterminate", length=320)
            bar.pack(anchor="w")
            bar.start(12)
            row = ttk.Frame(b)
            row.pack(anchor="w", pady=(14, 0))
            self._button(row, "btn.stop", self._once(self.runner.stop), role="stop")
        if v.message is not None:
            self._label(b, render(v.message), "Problem.TLabel", pady=(14, 0))
            if v.message.id in ("find.internal", "find.mismatch"):
                self._problem_buttons(b, ("copy_details", "report"))

    def _show_list(self, v):
        self._clear("list", v)
        b = self.body
        self._label(b, say("list.title"), "Head.TLabel", pady=(0, 6))
        self._label(b, say("list.text"), pady=(0, 10))
        for row in v.rows:
            fr = ttk.Frame(b)
            fr.pack(fill="x", pady=2)
            unknown = say("list.unknown")
            model = model_label(row.model)                       # a custom name does not tell the model: no word for it
            text = say("list.row" if model else "list.row_no_model", name=row.name or say("list.no_name"),
                       key2=key2(row.key) or unknown, rssi=unknown if row.rssi is None else row.rssi,
                       **({"model": model} if model else {}))
            ttk.Label(fr, text=text).pack(side="left")
            if row.can_hide:
                self._button(fr, "btn.not_mine", self._once(lambda r=row.row: self.runner.mark_not_mine(r)),
                             role=f"not_mine_{row.row}", side="right")
            else:
                ttk.Label(fr, text=say("list.cannot_hide"), style="Muted.TLabel").pack(side="right")
        if v.message is not None:
            self._label(b, render(v.message), "Problem.TLabel", pady=(10, 0))
        row = ttk.Frame(b)
        row.pack(anchor="w", pady=(16, 0))
        self._button(row, "btn.look_again", self._once(self.runner.find), role="look_again", main=True)
        self._button(row, "btn.back", self._once(self.runner.back), role="back")

    # ---- Screen 2
    def _offered(self, v):
        """decision 2: exactly the program's base choices for this model, in that order, each with the label and text
        fields of its own build; anything else is dropped."""
        allowed = knownbuilds.OFFER_ORDER.get(v.model, ())
        by = {c.build: c for c in v.choices if c.build in allowed
              and getattr(c.label, "id", None) == ringscreen.CHOICE_TEXT_ID.get((v.model, c.build))
              and c.text_kinds == self._kinds(v.model, c.build)}
        return [by[k] for k in allowed if k in by]

    def install_allowed(self, v):
        """Screen 2 Install: the runner enables it and the window finds nothing against it."""
        offered = {c.build: c for c in self._offered(v)}
        chosen = offered.get(v.selected)
        return bool(v.install_enabled and v.install_reason is None and chosen is not None and chosen.enabled
                    and self._fields_ok(v) and v.model in models.MODELS and not self.damaged)            # A3

    @staticmethod
    def _kinds(model, base):
        """The text fields the known builds give an offered choice, top to bottom, looked up here on its own."""
        return tuple(k for k in ("greeting", "name") if k in knownbuilds.text_kinds(model, base))

    def _fields_ok(self, v):
        """E4: exactly the selected choice's fields, none with an error."""
        return (tuple(f.kind for f in v.fields) == self._kinds(v.model, v.selected)
                and all(f.error is None for f in v.fields))

    def _show_details(self, v):
        keep = self._entry_state() if self.screen == "details" else {}
        self._clear("details", v)
        self._text_vars = {}
        b = self.body
        self._label(b, say("details.title"), "Head.TLabel", pady=(0, 8))
        if v.notice is not None:
            self._notice(b, render(v.notice), pady=(0, 8))
        grid = ttk.Frame(b)
        grid.pack(anchor="w", padx=(8, 0))
        if v.battery is None:
            battery = say("details.battery_unknown")
        else:
            pct, charging = v.battery
            battery = say("details.battery_charging" if charging else "details.battery_not_charging", percent=pct)
        firmware = render(v.firmware_label)
        rows = (("details.model", model_label(v.model) or say("details.not_supported"), None),
                ("details.name", say("details.name_value", name=v.name or say("list.no_name"), key2=key2(v.key)), None),
                ("details.hardware", v.hardware, say("details.supported" if v.hardware_ok else "details.not_supported")),
                ("details.firmware", firmware, v.firmware if v.firmware and v.firmware != firmware else None),
                ("details.battery", battery, None))
        for i, (lab, value, extra) in enumerate(rows):
            ttk.Label(grid, text=say(lab), style="Muted.TLabel").grid(row=i, column=0, sticky="w", padx=(0, 18), pady=1)
            ttk.Label(grid, text=value, wraplength=VALUE_WRAP, justify="left").grid(row=i, column=1, sticky="w", pady=1)
            if extra:
                ttk.Label(grid, text=extra, style="Muted.TLabel").grid(row=i, column=2, sticky="w", padx=(18, 0))
        rule = maybe("details.battery_rule", minimum=models.RING_BATTERY_MIN)     # D10 / decision 6, as words
        if rule:
            self._label(b, rule, "Muted.TLabel", pady=(6, 0))
        offered = self._offered(v)
        if offered:
            self._label(b, say("details.choose"), "Bold.TLabel", pady=(14, 4))
            self._choices(b, v, offered, keep)
        self._text_pending &= set(self._text_vars)               # a field that is gone has nothing left to send
        if v.model in models.MODELS and offered:
            self._label(b, say("details.time", minutes=v.minutes), pady=(12, 0))
        row = ttk.Frame(b)
        row.pack(anchor="w", pady=(14, 0))
        label = "btn.start_again" if v.install_label == "start_again" else "btn.install"
        self._button(row, label, self._once(self._install, lambda: self.install_allowed(self.view)), role="install", main=True,
                     state="normal" if self.install_allowed(v) and not self._text_pending else "disabled")
        self._button(row, "btn.copy_details", self.copy_details, role="copy_details")
        self._button(row, "btn.back", self._once(self.runner.back), role="back")
        if v.can_check:
            self._button(row, "btn.check_again", self._once(self.runner.check_again), role="check_again")
        if v.install_reason is not None:
            self._label(b, render(v.install_reason), "Muted.TLabel", pady=(8, 0))
        for kind, (_text, cursor, focused) in keep.items():
            if focused and "text_" + kind in self.roles:
                self.roles["text_" + kind].focus_set()
                self.roles["text_" + kind].icursor(cursor)

    def _choices(self, parent, v, offered, keep):
        self._choice_var = tk.StringVar(master=self.root, value=v.selected or "")
        for c in offered:
            fr = ttk.Frame(parent)
            fr.pack(anchor="w", fill="x", padx=(8, 0), pady=1)
            rb = ttk.Radiobutton(fr, text=render(c.label), value=c.build, variable=self._choice_var,
                                 command=lambda k=c.build: self._choose(k))
            if not c.enabled:
                rb.state(["disabled"])
            rb.pack(side="left")
            self.roles["choice_" + c.build] = rb
            if c.build == v.selected and v.fields:
                self._text_fields(parent, v, keep)
            if c.reason is not None:
                ttk.Label(parent, text=render(c.reason), style="Muted.TLabel", wraplength=WRAP).pack(
                    anchor="w", padx=(32, 0))

    def _choose(self, build):
        """A text typed just before belongs to the old choice: send it first, so it is neither lost nor misapplied."""
        for kind in [k for k in self._text_vars if k in self._text_pending]:
            self._stop_timer(kind)
            self._send_text(kind)
        self.runner.choose_target(build)

    def _text_fields(self, parent, v, keep):
        """The selected choice's fields, one per row in the runner's order (also the Tab order), each with its own
        error and note under it. A field typed in and not sent yet keeps what was typed, whatever the view says."""
        grid = ttk.Frame(parent)
        grid.pack(anchor="w", padx=(32, 0), pady=(2, 4))
        grid.columnconfigure(2, weight=1)                        # a long line widens this empty column, not the labels
        for i, f in enumerate(v.fields):
            ttk.Label(grid, text=say("field." + f.kind)).grid(row=3 * i, column=0, sticky="w", padx=(0, 8), pady=(2, 0))
            value = keep[f.kind][0] if f.kind in keep and f.kind in self._text_pending else f.text
            var = self._text_vars[f.kind] = tk.StringVar(master=self.root, value=value)
            e = ttk.Entry(grid, textvariable=var, width=TEXT_WIDTH)
            e.grid(row=3 * i, column=1, sticky="w", pady=(2, 0))
            self.roles["text_" + f.kind] = e
            var.trace_add("write", lambda *_, k=f.kind: self._text_changed(k))
            for j, (m, style) in enumerate(((f.error, "Problem.TLabel"), (f.note, "Muted.TLabel")), 1):
                if m is not None:
                    ttk.Label(grid, text=render(m), style=style, wraplength=WRAP).grid(
                        row=3 * i + j, column=0, columnspan=3, sticky="w")

    def _entry_state(self):
        """{kind: (text, cursor, focused)} of the fields on screen."""
        out = {}
        for kind, var in self._text_vars.items():
            e = self.roles.get("text_" + kind)
            try:
                out[kind] = (var.get(), e.index("insert"), self.root.focus_get() is e)
            except (AttributeError, tk.TclError):
                continue
        return out

    def _stop_timer(self, kind):
        timer = self._text_afters.pop(kind, None)
        if timer is not None:
            self.root.after_cancel(timer)
            self._afters.discard(timer)

    def _text_changed(self, kind):
        self._text_pending.add(kind)
        self._stop_timer(kind)                                   # its own timer: the other field's keeps running
        self._text_afters[kind] = self._after(TEXT_DEBOUNCE_MS, lambda: self._send_text(kind))
        inst = self.roles.get("install")
        if inst is not None:
            inst.state(["disabled"])                             # E4: no Install on a text the runner has not checked

    def _send_text(self, kind):
        self._text_afters.pop(kind, None)
        if kind not in self._text_vars or self.screen != "details":
            return
        self._text_pending.discard(kind)
        self.runner.set_text(kind, self._text_vars[kind].get())

    def _install(self):
        if self.screen == "details" and self.install_allowed(self.view) and not self._text_pending:
            self.runner.install()

    # ---- confirm dialog (S7: the one approval for the whole sequence)
    def required_ticks(self, v):
        """The runner's ticks, plus "understand", plus the decision-1 tick on a system where no real run exists."""
        req = list(v.ticks)
        if self.system not in R.TESTED_SYSTEMS and UNTESTED_TICK not in req:          # decision 1
            req.append(UNTESTED_TICK)
        if LAST_TICK not in req:
            req.append(LAST_TICK)
        order = {t: i for i, t in enumerate(R.TICKS)}
        return sorted(req, key=lambda t: order.get(t, -1))

    def confirm_allowed(self, v):
        """S7: nothing blocking, every check ok, every required tick known and set."""
        req = self.required_ticks(v)
        if v.blocking is not None or not all(c.ok for c in v.checks) or self.damaged:             # S7, A3
            return False
        if any(t not in R.TICKS for t in req):
            return False                                         # a tick without a text cannot be confirmed
        return all(t in self.ticks and self.ticks[t].get() for t in req)

    def _show_confirm(self, v):
        self._clear("confirm", v)
        b = self.body
        self._label(b, render(v.title), "Head.TLabel")
        self._label(b, render(v.now), "Muted.TLabel", pady=(0, 10))
        self._label(b, say("confirm.checked"), "Bold.TLabel", pady=(0, 2))
        for c in v.checks:
            fr = ttk.Frame(b)
            fr.pack(anchor="w", padx=(8, 0), pady=1)
            self._icon(fr, "ok" if c.ok else "bad").pack(side="left", padx=(0, 8))
            ttk.Label(fr, text=render(c.message)).pack(side="left")
        for w in v.warnings:
            self._notice(b, render(w), pady=(6, 0))
        req = self.required_ticks(v)
        known = [t for t in req if t in R.TICKS]
        self._label(b, say("confirm.please"), "Bold.TLabel", pady=(10, 2))
        for t in known:
            if t == LAST_TICK:
                continue
            self._tick(b, t)
        self._label(b, render(v.what), pady=(10, 0))
        self._label(b, render(v.risk), pady=(6, 0))
        if LAST_TICK in known:
            self._tick(b, LAST_TICK, pady=(10, 0))
        row = ttk.Frame(b)
        row.pack(anchor="w", pady=(12, 0))
        if v.blocking is not None:
            ttk.Label(row, text=render(v.blocking), style="Problem.TLabel", font=self.font_bold).pack(
                side="left", padx=(0, 12))
            self.roles["blocking"] = row.winfo_children()[-1]
        else:
            self._button(row, "btn.install", self._once(self._confirm, lambda: self.confirm_allowed(self.view)), role="confirm_install", main=True,
                         state="disabled")
        self._button(row, "btn.cancel", self._once(self.runner.cancel), role="cancel")
        self._ticks_changed()

    def _tick(self, parent, t, **pack):
        var = tk.BooleanVar(master=self.root, value=False)
        cb = ttk.Checkbutton(parent, text=say("tick." + t), variable=var, command=self._ticks_changed)
        cb.pack(anchor="w", padx=(8, 0), **pack)
        self.ticks[t] = var
        self.roles["tick_" + t] = cb

    def _ticks_changed(self):
        btn = self.roles.get("confirm_install")
        if btn is not None and self.screen == "confirm":
            btn.state(["!disabled"] if self.confirm_allowed(self.view) else ["disabled"])

    def _confirm(self):
        v = self.view
        if self.screen != "confirm" or not self.confirm_allowed(v):                  # S7
            return
        self.runner.confirm_install(frozenset(t for t in self.required_ticks(v) if self.ticks[t].get()))

    # ---- Screen 3
    def stop_allowed(self):
        """Stop exists only in steps 1, 2 and 5, and only while the runner says it can stop (I16)."""
        return (self.screen == "updating" and self.step in R.STOP_STEPS and self.step not in NO_STOP_STEPS
                and self.controls.can_stop)

    def _show_updating(self, v):
        self._clear("updating", v)
        b = self.body
        self._label(b, render(v.title), "Head.TLabel", pady=(0, 10))
        for i, name in enumerate(R.STEPS, start=1):
            state = v.states[i - 1] if i - 1 < len(v.states) else "todo"
            fr = ttk.Frame(b)
            fr.pack(anchor="w", padx=(8, 0), pady=2)
            self._icon(fr, state).pack(side="left", padx=(0, 10))
            ttk.Label(fr, text=say("step." + name), style="Bold.TLabel" if state == "running" else "TLabel").pack(
                side="left")
        self._bar = ttk.Progressbar(b, mode="determinate", length=460, maximum=1)
        self._bar.pack(anchor="w", pady=(16, 4))
        self._bar_text = ttk.Label(b, text="")
        self._bar_text.pack(anchor="w")
        self._left = ttk.Label(b, text="", style="Muted.TLabel")
        self._left.pack(anchor="w")
        if v.step in (4, 5):
            self._label(b, say("close.check"), "Muted.TLabel", pady=(10, 0))
        self._stop_row = ttk.Frame(b)
        self._stop_row.pack(anchor="w", pady=(14, 0))
        self._stop_button()
        if self.last_progress is not None and self.last_progress.step == v.step:
            self._progress(self.last_progress)

    def _stop_button(self):
        old = self.roles.pop("stop", None)
        if old is not None:
            old.destroy()
        if self.stop_allowed():                                  # I16: never in steps 3 and 4
            self._button(self._stop_row, "btn.stop", self._once(self._stop, self.stop_allowed), role="stop")

    def _stop(self):
        if self.stop_allowed():
            self.runner.stop()

    def _progress(self, p):
        self.last_progress = p
        if self.screen != "updating" or p.step != self.step:
            return
        total = max(int(p.total or 0), 1)
        self._bar.configure(maximum=total, value=min(max(int(p.done or 0), 0), total))
        self._bar_text.configure(text=render(p.text))
        left = "" if p.seconds_left is None else say("progress.left", minutes=max(1, math.ceil(p.seconds_left / 60)))
        self._left.configure(text=left)

    def _controls(self, c):
        if self.screen != "updating":
            return
        self.controls = c
        self._stop_button()

    # ---- result panel
    def _show_result(self, v):
        self._clear("result", v)
        b = self.body
        if v.success and v.outcome == "result.done":
            self._label(b, render(v.what), "Done.TLabel", pady=(0, 10))
            if v.linux_phone_note or self.system == "linux":            # decision 10
                self._label(b, say("result.linux_phone"), pady=(0, 10))
        else:
            # Every problem answers "Is my ring OK?" first (plan 2, result panel).
            self._label(b, say("result.ok_label"), "Muted.TLabel")
            self.roles["ring_ok"] = self._label(b, render(v.ring_ok), "Head.TLabel", pady=(0, 12))
            self._label(b, say("result.what_label"), "Muted.TLabel")
            self._label(b, render(v.what), "Big.TLabel", pady=(0, 12))
            if v.todo is not None:
                self._label(b, say("result.todo_label"), "Muted.TLabel")
                self._label(b, render(v.todo), pady=(0, 12))
        self._problem_buttons(b, v.buttons)

    def _problem_buttons(self, parent, buttons):
        row = ttk.Frame(parent)
        row.pack(anchor="w", pady=(10, 0))
        actions = {"try_again": self.runner.find, "check_again": self.runner.check_again,
                   "look_again": self.runner.look_again, "start_again": self.runner.start_again,
                   "back": self.runner.back, "finish": self.runner.back, "copy_details": self.copy_details,
                   "report": self.report}
        first = True
        for name in buttons:
            if name not in actions or name not in R.BUTTONS:
                continue
            if name == "report" and not self._report_url():
                continue                                         # source checkout: no Report (decision 7)
            cmd = actions[name] if name in ("copy_details", "report") else self._once(actions[name])
            self._button(row, "btn." + name, cmd, role=name, main=first)
            first = False

    # ---- Copy details, Report, notices
    def copy_details(self):
        text = self.runner.copy_details()
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        done = maybe("notice.copied")
        if done:
            self.flash(done)

    def _report_url(self):
        try:
            url = self.runner.report_url()
        except Exception:                                        # noqa: BLE001
            return None
        return url if isinstance(url, str) and url.startswith(REPORT_PREFIX) else None

    def report(self):
        url = self._report_url()
        if url:
            open_url(url)

    def flash(self, text):
        if not text:
            return
        self._clear_bar()
        self._notice(self.bar, text)
        self._bar_kind = "notice"
        self._notice_after = self._after(NOTICE_MS, self._clear_bar)

    def _clear_bar(self):
        if self._notice_after is not None:
            self.root.after_cancel(self._notice_after)
            self._afters.discard(self._notice_after)
            self._notice_after = None
        for w in self.bar.winfo_children():
            w.destroy()
        for k in BAR_ROLES:
            self.roles.pop(k, None)
        self._bar_kind = None

    # ---- closing (I16)
    def _close_requested(self):
        try:
            return bool(self.runner.close_requested())
        except Exception:                                        # noqa: BLE001 (fail closed)
            return False

    def close_allowed(self):
        """I16: never while the update is sent; else what the runner and its last controls say."""
        if self.screen == "updating" and self.step in SEND_STEPS:
            return False
        if self.screen == "updating" and not self.controls.can_close:
            return False
        return self._close_requested()

    def on_close(self):
        if self.closing:
            return
        if not self.close_allowed():                             # I16
            self._refuse_close()
            return
        if self.screen == "updating" and self.step in (1, 2):
            self._ask_close()
            return
        self._shutdown()

    def _refuse_close(self):
        self._clear_bar()
        self.roles["close_refused"] = self._notice(self.bar, say("close.refused"))
        self._bar_kind = "refused"
        self.root.bell()

    def _ask_close(self):
        self._clear_bar()
        fr = ttk.Frame(self.bar, style="Notice.TFrame", padding=(8, 6))
        fr.pack(fill="x")
        ttk.Label(fr, text=say("close.ask"), style="Notice.TLabel", padding=0).pack(side="left")
        self._button(fr, "btn.keep_going", self._clear_bar, role="keep_going", side="right")
        self._button(fr, "btn.stop_close", self._stop_close, role="stop_close", side="right")
        self._bar_kind = "ask"

    def _stop_close(self):
        """Answer to "Stop and close?": checked again now, because the step may have moved on (I16)."""
        self._clear_bar()
        if not self.close_allowed():
            self._refuse_close()
            return
        if self.screen == "updating" and self.step in (1, 2):
            self.runner.stop()
        self._shutdown()

    def _shutdown(self):
        self.closing = True
        try:
            self.root.withdraw()
        except tk.TclError:
            pass
        threading.Thread(target=self._run_shutdown, name="window-shutdown", daemon=True).start()
        self._shutdown_waited = 0
        self._after(SHUTDOWN_POLL_MS, self._shutdown_poll)

    def _run_shutdown(self):
        try:
            self.runner.shutdown()
        except Exception:                                        # noqa: BLE001
            traceback.print_exc(file=sys.stderr)
        finally:
            self._shutdown_done.set()

    def _shutdown_poll(self):
        self._shutdown_waited += SHUTDOWN_POLL_MS
        if self._shutdown_done.is_set() or self._shutdown_waited >= SHUTDOWN_MAX_MS:
            self.destroy()
        else:
            self._after(SHUTDOWN_POLL_MS, self._shutdown_poll)

    def destroy(self):
        if self.destroyed:
            return
        self.destroyed = True
        for a in list(self._afters):
            try:
                self.root.after_cancel(a)
            except tk.TclError:
                pass
        try:
            self.root.destroy()
        except tk.TclError:
            pass

    # ---- About
    def show_about(self):
        if self.about is not None and self.about.winfo_exists():
            self.about.lift()
            return
        top = tk.Toplevel(self.root)
        top.title(say("about.title"))
        top.transient(self.root)
        self.about = top
        self._about_body()

    def _about_body(self):
        top = self.about
        for w in top.winfo_children():
            w.destroy()
        f = ttk.Frame(top, padding=(20, 16))
        f.pack(fill="both", expand=True)
        self._label(f, say("app.title"), "Head.TLabel")
        info = self._info()
        if info is not None:
            self._label(f, say("about.version", version=info.version, commit=info.commit), pady=(2, 8))
        self._label(f, say("app.disclaimer"), pady=(0, 4))
        self._label(f, say("about.licence"), pady=(0, 4))
        tools = ttk.Label(f, text=say("about.tools"), wraplength=WRAP, justify="left")
        tools.pack(anchor="w", pady=(0, 10))
        url = getattr(info, "tools_url", None) if info is not None else None
        if isinstance(url, str) and url.startswith(REPORT_PREFIX):
            tools.configure(foreground=COLORS["run"], cursor="hand2")
            tools.bind("<Button-1>", lambda _e: open_url(url))
        self._label(f, say("about.hidden"), "Bold.TLabel", pady=(4, 2))
        hidden = self._hidden()
        if not hidden:
            self._label(f, say("about.hidden_none"), "Muted.TLabel", padx=(8, 0))
        for h in hidden:
            row = ttk.Frame(f)
            row.pack(anchor="w", fill="x", padx=(8, 0), pady=1)
            label = texts.ring_label(h.model, h.key) if h.model and h.key else maybe("about.hidden_device",
                                                                                    added=h.added)
            ttk.Label(row, text=label or "").pack(side="left")
            b = ttk.Button(row, text=say("btn.show_again"), command=lambda t=h.token: self._unhide(t))
            if not self.idle():
                b.state(["disabled"])
            b.pack(side="right")
            self.roles["show_again_" + h.token[:8]] = b
        row = ttk.Frame(f)
        row.pack(anchor="w", pady=(14, 0))
        b = ttk.Button(row, text=say("btn.open_records"), command=self._open_records)
        b.pack(side="left", padx=(0, 8))
        self.roles["open_records"] = b
        b = ttk.Button(row, text=say("btn.delete_records"), command=self._ask_delete)
        if not self.idle():
            b.state(["disabled"])                                # never while a sequence or a child runs
        b.pack(side="left")
        self.roles["delete_records"] = b
        self._delete_row = ttk.Frame(f)
        self._delete_row.pack(anchor="w", fill="x", pady=(8, 0))

    def _info(self):
        if self.info is None:
            try:
                from ringupdater import records, startcheck
                self.info = records.app_info(startcheck.bundle_root())
            except Exception:                                    # noqa: BLE001 (About still opens)
                return None
        return self.info

    def _hidden(self):
        try:
            return tuple(self.runner.hidden())
        except Exception:                                        # noqa: BLE001
            return ()

    def idle(self):
        """An idle screen (interfaces2.md 2.2): no sequence and no child running; Delete and Show again only here."""
        if self.screen in ("start", "waiting", "updating", "confirm", None):
            return False
        return not (self.screen == "find" and getattr(self.view, "busy", False))

    def _unhide(self, token):
        if not self.idle():
            return
        self.runner.unhide(token)
        self._after(300, self._refresh_about)

    def _refresh_about(self):
        if self.about is not None and self.about.winfo_exists():
            self._about_body()

    def _open_records(self):
        path = self.runner.records_folder()
        if path:
            open_folder(path)

    def _ask_delete(self):
        if not self.idle():
            return
        for w in self._delete_row.winfo_children():
            w.destroy()
        ttk.Label(self._delete_row, text=say("about.delete_ask"), style="Notice.TLabel", wraplength=WRAP,
                  justify="left").pack(anchor="w", fill="x")
        row = ttk.Frame(self._delete_row)
        row.pack(anchor="w", pady=(6, 0))
        b = ttk.Button(row, text=say("btn.delete_records"), command=self._delete)
        b.pack(side="left", padx=(0, 8))
        self.roles["delete_confirm"] = b
        ttk.Button(row, text=say("btn.cancel"), command=self._refresh_about).pack(side="left")

    def _delete(self):
        if self.idle():
            self.runner.delete_records()
        self._refresh_about()

    # ---- helpers
    def _once(self, fn, guard=None):
        """A button command that cannot fire twice: the button greys at the first press and comes back after
        ONCE_MS only if the same view is still shown and `guard()` (when given) still allows it."""
        return _Once(self, fn, guard)


class _Once:
    """Callable button command; _button attaches the widget after creating it."""

    def __init__(self, app, fn, guard):
        self.app, self.fn, self.guard, self.widget = app, fn, guard, None

    def __call__(self):
        app, w = self.app, self.widget
        if app.closing or app.destroyed:
            return
        if self.guard is not None and not self.guard():
            return
        if w is not None:
            try:
                if w.instate(["disabled"]):
                    return
                w.state(["disabled"])
            except tk.TclError:
                return
            view = app.view
            app._after(ONCE_MS, lambda: self._back(view))
        self.fn()

    def _back(self, view):
        w = self.widget
        if self.app.destroyed or self.app.view is not view or (self.guard is not None and not self.guard()):
            return
        try:
            if w.winfo_exists():
                w.state(["!disabled"])
        except tk.TclError:
            pass


# ------------------------------------------------------------------------------------------------ entry
def _this_system():
    """hostcheck.system(), or "unknown" on any other system (then the decision-1 tick is required)."""
    try:
        return hostcheck.system()
    except hostcheck.HostError:
        return "unknown"


def sharp_text():
    """Windows: draw at the screen's real resolution (no blurry scaling). Must run before the first Tk()."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (OSError, AttributeError):
        pass


def main(paths, *, system_name=None, info=None, runner_factory=None):
    """Open the window over a new Runner for `paths` and run until it closes. Returns 0."""
    sharp_text()
    root = tk.Tk()
    try:
        runner = (runner_factory or R.Runner)(paths, system_name=system_name)
        App(root, runner, system_name=system_name, info=info)
        runner.start()
    except Exception:                                            # noqa: BLE001 (no ring was contacted yet)
        try:
            traceback.print_exc()
        except Exception:                                        # noqa: BLE001 (no stderr in a windowed build)
            pass
        root.destroy()
        return main_blocked(texts.msg("blocked.internal"), system_name=system_name, info=info)
    root.mainloop()
    return 0


def main_blocked(message, *, system_name=None, info=None):
    """A window that can only explain why the program cannot run (A1, the records folder): Quit and About only.
    No runner, so nothing can start."""
    sharp_text()
    root = tk.Tk()
    app = App(root, _NoRunner(), system_name=system_name, info=info)
    app.show(R.BlockedView(message))
    root.mainloop()
    return 1


class _NoRunner:
    """The partner of a blocked window: no sequence, no children; About shows no hidden rings."""

    def __init__(self):
        self.events = queue.Queue()

    def close_requested(self):
        return True

    def shutdown(self):
        return None

    def hidden(self):
        return ()

    def records_folder(self):
        return None

    def report_url(self):
        return None

    def copy_details(self):
        return ""

    def __getattr__(self, name):
        return lambda *a, **k: None
