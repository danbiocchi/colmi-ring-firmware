"""runner.py -- the updater's sequence without a window: start checks, Find (identify), Screen 2 choices, the confirm
dialog's host checks, steps 1-5 (pre-read, build, send, wait, check) and every result. It runs in the window process
on one long-lived worker thread, never imports bleak, and starts the repo's own tools as child processes through
toolrun with six fixed argument vectors (child_args). It talks to the window through `events` (a queue of plain
UiEvent values) and Runner methods (thread-safe, non-blocking). Owner: M5. Interfaces: scratch interfaces2.md
section 2 (API, state machine, every exit code at every step), interfaces.md section 4 (children).

Gates kept here (Appendix A): D7, D8, D10 (decision), H4, V1, V6, V7, E6 (runner part), E4 (revert round trip and the
second build), S7 (the confirm), A5 through journal.py; H1 held on the worker thread from step 1 to the result (H1-H3
from hostcheck). The runner decides ringupdate's outcome by its flag events and the journal on disk first, exit code
second, and treats any doubt as "05 maybe sent" (check first). No automatic retry of anything that writes; the only
automatic repeat is the read-only check scan for 180 s after a restart (V2).

Tests replace module-level names in-process (toolrun.command, knownbuilds, stockrebuild, hostcheck functions, CLOCK);
there is no constructor switch and no environment variable that turns on a fake.
"""
import contextlib
import datetime
import hashlib
import importlib.metadata
import json
import math
import os
import platform
import queue
import secrets
import shutil
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.abspath(getattr(sys, "_MEIPASS", "")) if getattr(sys, "frozen", False) else \
    os.path.dirname(os.path.dirname(_HERE))
if os.path.join(_ROOT, "tools") not in sys.path:
    sys.path.insert(0, os.path.join(_ROOT, "tools"))
import knownbuilds                                          # noqa: E402
import models                                               # noqa: E402
import ringlink                                             # noqa: E402  (bleak only inside Link.connect: never called here)
import stockrebuild                                         # noqa: E402
import toolrun                                              # noqa: E402
from ringupdater import hostcheck, journal, records, startcheck, texts     # noqa: E402

# ---- screens, steps, buttons, ticks
SCREENS = ("start", "blocked", "waiting", "find", "list", "details", "confirm", "updating", "result")
STEPS = ("read", "build", "send", "restart", "check")      # Screen 3 steps 1-5
STEP_STATES = ("todo", "running", "done", "stopped")
STOP_STEPS = (1, 2, 5)                                      # Stop exists only here (plan 2, Screen 3)
BUTTONS = ("find", "check_my_ring", "try_again", "look_again", "check_again", "start_again", "install", "cancel",
           "back", "stop", "not_mine", "copy_details", "report", "finish")
TICKS = ("phone_bt_off", "first_on_system", "ring_on_charger", "understand")
TESTED_SYSTEMS = ("windows",)                               # systems where this program installed on a real ring
CHILD_KINDS = ("identify", "preread", "build", "dryrun", "install", "check")
IDLE = ("find", "list", "details", "result", "blocked")    # screens where About actions may run

# ---- choices: a base choice and its texts; the target build key follows from both (target_key)
BASE_CHOICES = {"r09": ("v11", "h1", "stock"), "r12": ("r12h1", "r12g2", "stock")}
BASE_TEXTS = {"v11": ("name",), "r12h1": ("name",), "r12g2": ("greeting", "name")}      # its fields, top to bottom
TEXT_DEFAULT = {"name": "", "greeting": models.GREETING_DEFAULT}      # the text of a field nobody has typed in
MODEL_TEXTS = {"r09": ("name",), "r12": ("greeting", "name")}         # the only texts a model's build.py chain takes
CHOICE_TEXT_ID = {("r09", "v11"): "choice.v11", ("r09", "h1"): "choice.h1", ("r09", "stock"): "choice.stock_r09",
                  ("r12", "r12h1"): "choice.r12h1", ("r12", "r12g2"): "choice.r12g2",
                  ("r12", "stock"): "choice.stock_r12"}
BUILD_STEP = {"h1": "h1", "v11": "1.1", "v11-named": "named", "r12h1": "r12h1", "r12g2": "r12g2",
              "r12g2-text": "r12g2", "r12h1-named": "r12named", "r12g2-named": "r12named",
              "r12g2-text-named": "r12named"}               # build.py --events "built" step of each target
TEXT_PARENT = {"v11-named": "v11", "r12h1-named": "r12h1", "r12g2-text": "r12g2", "r12g2-named": "r12g2",
               "r12g2-text-named": "r12g2"}                 # E4 round trip: chain[1] must be this (own table, not
                                                            # read from knownbuilds)
NAME_WHY = {"length": "text.name_length", "chars": "text.name_chars", "percent": "text.name_percent",
            "blank": "text.name_blank", "model": "text.name_model"}   # models.name_problem -> text id
# the words text.name_model shows (test_runner checks each one against models.name_problem), and a factory name
NAME_REFUSED = {"r09": ("R12, RT11", "R09_12AB"), "r12": ("R09, RT09", "R12_12AB")}
# build_r12greet.SEG7 characters (test_runner pins this set against the builder; the window may not import it)
SEG7_CHARS = frozenset(" -_0123456789AbCcdEFGHhIiJLnOoPqrStUuy")

# ---- times
MINUTES = {"r09": 13, "r12": 22}                            # Screen 2 "About N minutes" (plan 1, Windows)
READ_MINUTES = {"r09": 5, "r12": 9}                         # confirm dialog step 1 and 5 (plan 5.1)
RING_FULL_PERCENT = 100                                     # decision 6 fallback (T1/T4 may tune; owner)
WAIT_POLL = 5.0                                             # s between lock checks on the waiting screen
NOT_BACK_HOUR = 3600.0                                      # s after 05_pending before result.not_back_hour
SHUTDOWN_WAIT = 5.0
EVENT_LINE_MAX = 65536
CHECK_PAUSE = 5.0                                           # s between two "not back" check attempts (read only)
KILL_WAIT = 10.0                                            # s to wait for a killed child's pipe to close
CHILD_LIMIT = {"identify": 600.0, "preread": 3900.0, "check": 3900.0, "build": 1800.0, "dryrun": 600.0,
               "install": None}                             # runner-side hard limit; the install child is never killed
TOOL_NAME = {"identify": "ringcheck", "preread": "ringcheck", "check": "ringcheck", "dryrun": "ringupdate",
             "install": "ringupdate", "build": "build.py"}
BLOCK_OUTCOME = {"fix.awake": "result.host_awake", "fix.restart_windows": "result.host_restart",
                 "fix.restart_unknown": "result.host_restart", "fix.plug_in": "result.host_power",
                 "result.stale": "result.stale"}


class Clock:
    """Time for the runner. Tests replace runner.CLOCK (scale shortens waits; monotonic may run fast)."""

    def monotonic(self):
        return time.monotonic()

    def utcnow(self):
        return datetime.datetime.now(datetime.timezone.utc)

    def scale(self, seconds):
        return seconds


CLOCK = Clock()


@dataclass(frozen=True)
class Message:
    """A text id of texts.TEXT and its fields as (name, value) pairs; texts.t(id, **dict(fields))."""
    id: str
    fields: tuple = ()


def msg(text_id, **fields):
    return Message(text_id, tuple(sorted(fields.items())))


@dataclass(frozen=True)
class Row:
    """One ring-like device on the list screen (from the identify child's candidates rows)."""
    row: int
    name: str                     # device-supplied, cleaned (printable ASCII, at most 32)
    model: object                 # "r09" | "r12" | None
    key: object                   # 4 upper hex | None
    rssi: object                  # int | None
    can_hide: bool                # False when the child gave no mark token (fail closed)
    problem: object               # sysble problem word | None


@dataclass(frozen=True)
class Choice:
    build: str                    # base choice key (BASE_CHOICES)
    label: Message
    recommended: bool
    text_kinds: tuple             # BASE_TEXTS of the build: () | ("name",) | ("greeting", "name")
    enabled: bool
    reason: object                # Message | None


@dataclass(frozen=True)
class Check:
    ok: bool
    message: Message


@dataclass(frozen=True)
class StartView:
    message: Message = Message("start.checking")


@dataclass(frozen=True)
class BlockedView:
    message: Message


@dataclass(frozen=True)
class WaitView:
    message: Message
    key: str


@dataclass(frozen=True)
class FindView:
    notice: object                # Message | None (yellow line)
    main: str                     # "find" | "check_my_ring"
    message: object               # Message | None (last find problem)
    busy: bool
    damaged: bool                 # A3 / A4 failed: details only
    other_ring: bool = False      # with check_my_ring: Find my ring is offered too, for another ring


@dataclass(frozen=True)
class ListView:
    rows: tuple                   # (Row, ...)
    message: object               # Message | None


@dataclass(frozen=True)
class TextField:
    """One text field under the selected choice."""
    kind: str                     # "name" | "greeting"
    text: str
    error: object = None          # Message | None
    note: object = None           # Message | None (one line under the field)


@dataclass(frozen=True)
class DetailsView:
    model: object                 # "r09" | "r12" | None (unsupported hardware)
    name: str
    key: str
    hardware: str
    hardware_ok: bool
    firmware: str                 # DIS 2a26 as read (or "")
    firmware_label: Message       # build label, fw.guess or fw.not_recognised
    battery: object               # (percent, charging) | None
    choices: tuple                # (Choice, ...); () when unsupported
    selected: object              # base choice key | None
    fields: tuple                 # (TextField, ...) of the selected choice, in BASE_TEXTS order
    install_enabled: bool
    install_reason: object        # Message | None (one sentence why it is grey)
    install_label: str            # "install" | "start_again"
    minutes: int
    notice: object                # Message | None (holding / unexpected / check first for this ring)
    can_check: bool               # Check again offered here (journal unexpected / check first for this key)


@dataclass(frozen=True)
class ConfirmView:
    title: Message
    now: Message
    checks: tuple                 # (Check, ...)
    ticks: tuple                  # required tick ids (TICKS)
    blocking: object              # Message | None: the fix that replaces Install
    warnings: tuple               # (Message, ...) e.g. warn.restart_pending
    what: Message
    risk: Message


@dataclass(frozen=True)
class ProgressView:
    step: int                     # 1-5
    states: tuple                 # 5 of STEP_STATES
    can_stop: bool
    can_close: bool
    title: Message


@dataclass(frozen=True)
class ResultView:
    outcome: str                  # texts.OUTCOMES id
    what: Message
    ring_ok: object               # Message | None (None for success)
    todo: object                  # Message | None
    buttons: tuple                # BUTTONS ids
    success: bool
    linux_phone_note: bool        # result.done on Linux: texts "result.linux_phone"


@dataclass(frozen=True)
class Progress:
    step: int
    done: int
    total: int
    unit: str                     # "request" | "frame" | "second" | "build"
    seconds_left: object          # int | None
    text: Message


@dataclass(frozen=True)
class Controls:
    can_stop: bool
    can_close: bool


@dataclass(frozen=True)
class UiEvent:
    """type: "screen" (view), "progress" (progress), "notice" (notice), "controls" (view = Controls)."""
    type: str
    view: object = None
    progress: object = None
    notice: object = None


@dataclass
class ChildResult:
    """What one child said: its events in order (parsed, scrubbed), the exit code, and the facts the decisions use."""
    kind: str                     # CHILD_KINDS
    code: object                  # int | None (None: unknown, e.g. killed, no exit event, a wrong hello)
    events: list = field(default_factory=list)
    hello: object = None          # the first event if it was a valid hello, else None
    exit_event: object = None
    refused: object = None        # the last "refused" event
    stopped: object = None        # the last "stopped" event
    flags: dict = field(default_factory=dict)     # sent_02, sent_05 (bool), journal (last state)
    other_lines: int = 0          # non-JSON lines (counted, never stored)
    stop_pressed: bool = False
    raw_code: object = None       # the process exit code as it was (records only)

    def last(self, type_, **match):
        """The last event of `type_` whose fields equal `match`, or None."""
        for ev in reversed(self.events):
            if ev.get("type") == type_ and all(ev.get(k) == v for k, v in match.items()):
                return ev
        return None

    def every(self, type_):
        return [ev for ev in self.events if ev.get("type") == type_]


@dataclass(frozen=True)
class Decision:
    """The next move after a child: outcome = a texts.OUTCOMES id (result panel) or None to go on; screen for the
    find stage; journal = a state the runner writes, or None; fields for the texts; retry = the check's "not back"."""
    outcome: object = None
    screen: object = None
    message: object = None        # Message for find-stage screens
    journal: object = None
    fields: tuple = ()
    retry: bool = False
    check: bool = False           # go on to steps 4-5 (install) / compute V6 (check)


class _Shutdown(Exception):
    """The window is closing: unwind the sequence (an install child is left alone)."""


# ======================================================================================== pure functions
# (tested one by one and by mutate_runner.py)
def child_args(kind, model=None, *, work=None, texts=None, out="out"):
    """(tool name, argv) for one of the six children (interfaces2.md 2.5); nothing else can be built. `texts` =
    {text kind: text} for the build only (build_texts), each checked again here. ValueError for an unknown kind,
    model or text kind, a text build.py may not get, or an out other than "out" / "out2"."""
    if kind not in CHILD_KINDS:
        raise ValueError(f"not a child this program starts: {kind!r}")
    if kind == "identify":
        if model is not None or texts is not None:
            raise ValueError("identify takes no model or text")
        return "ringcheck.py", ["--phase", "I", "--session-stdin"]
    if model not in models.MODELS:
        raise ValueError(f"unknown model {model!r}")
    if kind != "build":
        if texts is not None:
            raise ValueError("only the build takes a text")
        if kind in ("preread", "check"):
            return "ringcheck.py", ["--phase", "A", "--model", model, "--session-stdin"]
        return "ringupdate.py", ["--model", model, "--session-stdin"]
    if not (isinstance(work, str) and os.path.isabs(work)):
        raise ValueError("the work folder must be an absolute path")
    if out not in ("out", "out2"):
        raise ValueError("out is out or out2")
    args = [model, "--stock", os.path.join(work, ringlink.WORK_FILES["stock"])]
    given = dict(texts or {})
    for text_kind in MODEL_TEXTS[model]:                     # greeting, then name (build.py's own order)
        if text_kind not in given:
            continue
        text = given.pop(text_kind)
        if not isinstance(text, str) or not text or text_problem(text_kind, text, model):       # E4
            raise ValueError("a text that build.py may not get")
        args.append(f"--{text_kind}={text}")                 # joined form: a text may start with "-"
    if given:
        raise ValueError("a text this model's build.py does not take")
    return "build.py", args + ["--out", os.path.join(work, ringlink.WORK_FILES[out]), "--events"]


def session(kind, **values):
    """The session dict for a child (interfaces.md 4.2): every ringlink.SESSION_FIELDS key, nulls where the kind
    takes none. Checked with ringlink's own rules before it is sent (a session ringlink would refuse is a runner bug:
    ValueError)."""
    s = {k: None for k in ringlink.SESSION_FIELDS}
    s.update(v=ringlink.PROTOCOL, kind=kind, not_mine=[], known_names=[], restart=False)
    for k, v in values.items():
        if k not in ringlink.SESSION_FIELDS or k in ("v", "kind"):
            raise ValueError(f"not a session field: {k!r}")
        s[k] = v
    tool = "ringupdate" if kind in ("dryrun", "install") else "ringcheck"
    if kind not in ringlink.SESSION_KINDS[tool]:
        raise ValueError(f"not a session kind: {kind!r}")
    why = ringlink._session_problem(s, tool)
    if why:
        raise ValueError(f"a session the child would refuse: {why}")
    return s


def parse_event(line):
    """One child stdout line -> the event dict (type in ringlink.EVENT_TYPES, numeric t) or None (not an event;
    counted in other_lines, never stored or shown)."""
    if not isinstance(line, str) or len(line) > EVENT_LINE_MAX:
        return None
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        ev = json.loads(line)
    except ValueError:
        return None
    if not isinstance(ev, dict) or ev.get("type") not in ringlink.EVENT_TYPES:
        return None
    t = ev.get("t")
    if isinstance(t, bool) or not isinstance(t, (int, float)):
        return None
    return ev


def target_key(model, base, texts):
    """The knownbuilds key of a choice with `texts` = {kind: text}: the base itself, + "-text" with a greeting other
    than HELLO (r12g2), + "-named" with a name (v11, r12h1, r12g2). A missing text is its default (TEXT_DEFAULT); a
    text the base does not take counts for nothing. ValueError for a base not offered for the model."""
    if base not in BASE_CHOICES.get(model, ()):
        raise ValueError(f"not a choice for {model!r}: {base!r}")
    takes, texts = BASE_TEXTS.get(base, ()), texts or {}
    own = "greeting" in takes and not is_default_greeting(texts.get("greeting"))
    return base + ("-text" if own else "") + ("-named" if "name" in takes and texts.get("name") else "")


def build_texts(target, texts):
    """{kind: text} for build.py: exactly what makes `target`. The greeting is HELLO, spelled so, for a target whose
    greeting is the default (its cells are; "HELL0" is the published r12g2). {} for a target without texts."""
    out = {}
    if target.startswith("r12g2"):
        out["greeting"] = texts["greeting"] if "-text" in target else models.GREETING_DEFAULT
    if target.endswith("-named"):
        out["name"] = texts["name"]
    return out


def slot_texts(model, target, texts):
    """{kind: slot bytes} of exactly the slots `target` changes, holding `texts` (E4, E6). ValueError when a text is
    missing or does not fit its slot."""
    kinds = knownbuilds.KNOWN[model][target].texts
    if any(not (texts or {}).get(k) for k in kinds):
        raise ValueError("a text of this build is missing")
    return {k: slot_text(model, k, texts[k]) for k in kinds}


def is_default_greeting(text):
    """The ring stores 7-segment cells, not letters: "HELLO ", "HELL0" and "HeLLO" give the bytes of HELLO, so they
    are the published r12g2 and not a text build. An empty text means the default."""
    if not text or text == models.GREETING_DEFAULT:
        return True
    try:
        return slot_text("r12", "greeting", text) == slot_text("r12", "greeting", models.GREETING_DEFAULT)
    except ValueError:                                                    # cannot be shown: text_problem says so
        return False


def is_stock_name(name):
    """True for a name the original firmware gives a ring of any model."""
    return any(m.name_re.fullmatch(name) for m in models.MODELS.values())


def shown_label(exact, guess):
    """The words for the build on the ring (knownbuilds.Build or None each), or None. A guess that stands for several
    builds shows its guess_label: never more than the header says."""
    if exact is not None:
        return exact.label
    return (guess.guess_label or guess.label) if guess is not None else None


def text_note(kind, text, base, *, exact=None, guess=None, name=""):
    """The line under a text field, or None: how to change only the text, or that an unchanged field drops the ring's
    own text. `base` = the choice, `exact` / `guess` = the Build the ring's header names, `name` = its advertised name.
    A guess may stand for several builds (guess_label): the header then says that a text differs, not which one. The
    advertised name settles the name (a stock name: no custom one); only what is settled is said as a fact."""
    build = exact or guess
    if build is None:
        return None
    several = exact is None and guess.guess_label is not None
    if kind == "name" and text == "":
        if exact is not None and exact.key == base:
            return msg("note.name_add")
        if "name" in build.texts and not (name and is_stock_name(name)):
            return msg("note.name_maybe" if several and not name else "note.name_removed")
    if kind == "greeting" and is_default_greeting(text):
        if exact is not None and exact.key == base:
            return msg("note.greeting_change")
        if build.key == "r12g2-orig":
            return msg("note.greeting_replaced")
        if "greeting" in build.texts:
            sure = not several or bool(name and is_stock_name(name))       # not the name, so it is the greeting
            return msg("note.greeting_replaced" if sure else "note.greeting_maybe")
    return None


def _seg7_ok(ch):
    return any(c in SEG7_CHARS for c in (ch, ch.upper(), ch.lower()))


def text_problem(kind, text, model):
    """E4 rules before any build: None or the Message why (NAME_WHY, text.greeting_length / greeting_chars /
    greeting_blank). Name: models.name_problem, the only copy of the rule; an empty name is no name (the name is
    optional). Greeting: 1..models.GREETING_MAX, every character a 7-segment cell can show, not only spaces (build.py
    refuses that too: build_r12greet.GREETING_BLANK). ValueError for a text this model does not take."""
    if not isinstance(text, str):
        raise ValueError("a text is a string")
    if kind not in MODEL_TEXTS.get(model, ()):
        raise ValueError(f"no text {kind!r} for {model!r}")
    if kind == "name":
        why = models.name_problem(model, text) if text else None                          # E4
        if why == "length":
            return msg(NAME_WHY[why], most=models.MODELS[model].name_len[1])
        if why == "model":
            words, factory = NAME_REFUSED[model]
            return msg(NAME_WHY[why], refused=words, factory=factory)
        return msg(NAME_WHY[why]) if why is not None else None
    if kind == "greeting":
        if not 1 <= len(text) <= models.GREETING_MAX:                                     # E4
            return msg("text.greeting_length")
        bad = "".join(sorted({c for c in text if not _seg7_ok(c)}))
        if bad:                                                                           # E4
            return msg("text.greeting_chars", chars=bad.encode("ascii", "backslashreplace").decode("ascii"))
        if not text.strip(" "):                                                           # E4
            return msg("text.greeting_blank")
        return None
    raise ValueError(f"unknown text kind {kind!r}")


def slot_text(model, kind, text):
    """The slot bytes a family build holds for `text` (E4: identify must give exactly these)."""
    try:
        slot = knownbuilds.text_slot(model, kind)
    except KeyError:
        raise ValueError("text kind") from None
    if kind == "name":
        raw = text.encode("ascii")
        if len(raw) >= len(slot.default):
            raise ValueError("name too long for the slot")
        return raw.ljust(len(slot.default), b"\0")
    seg = getattr(knownbuilds, "SEG7_MAP", None) or _SEG7_MAP
    cells = []
    for ch in text:
        for c in (ch, ch.upper(), ch.lower()):
            if c in seg:
                cells.append(seg[c])
                break
        else:
            raise ValueError("a character a 7-segment cell cannot show")
    pre, post = knownbuilds.GREETING_PRE, knownbuilds.GREETING_POST
    return bytes(pre) + bytes(cells) + bytes(models.GREETING_MAX - len(cells)) + bytes(post)


# build_r12greet.SEG7 (pinned by test_runner against the builder)
_SEG7_MAP = {" ": 0x00, "-": 0x40, "_": 0x08, "0": 0x3F, "1": 0x06, "2": 0x5B, "3": 0x4F, "4": 0x66, "5": 0x6D,
             "6": 0x7D, "7": 0x07, "8": 0x7F, "9": 0x6F, "A": 0x77, "b": 0x7C, "C": 0x39, "c": 0x58, "d": 0x5E,
             "E": 0x79, "F": 0x71, "G": 0x3D, "H": 0x76, "h": 0x74, "I": 0x30, "i": 0x10, "J": 0x1E, "L": 0x38,
             "n": 0x54, "O": 0x3F, "o": 0x5C, "P": 0x73, "q": 0x67, "r": 0x50, "S": 0x6D, "t": 0x78, "U": 0x3E,
             "u": 0x1C, "y": 0x6E}


def needs_charger_tick(battery):
    """Decision 6: the "ring on its charger" tick replaces the charging check only when the battery answer is
    missing or a full ring reports not charging."""
    return battery is None or (battery[0] == RING_FULL_PERCENT and not battery[1])


def battery_ok(battery, tick_on_charger):
    """D10 / C8: charging and at least models.RING_BATTERY_MIN, or the decision-6 tick where it applies."""
    if needs_charger_tick(battery):
        return bool(tick_on_charger)
    percent, charging = battery
    return bool(charging) and isinstance(percent, int) and percent >= models.RING_BATTERY_MIN       # D10


def unsupported_reason(identity, refused):
    """Screen 2 for a ring identify refused (exit 14): the Message why Install is grey (interfaces2.md 2.6)."""
    identity = identity or {}
    hw, fw = identity.get("hardware") or "", identity.get("firmware") or ""
    if refused is not None and refused.get("code") == "C5":
        return msg("grey.layout")
    model = models.MODELS.get(identity.get("model")) if isinstance(identity.get("model"), str) else None
    if model is None or hw != model.hardware:
        return msg("grey.hardware", hardware=hw or "?")
    if model.key == "r09" and fw in model.shown_only:
        return msg("grey.factory_r09")
    if fw in model.shown_only:
        return msg("grey.fw_shown_only", firmware=fw)
    if fw in model.firmware and identity.get("supported"):
        return msg("grey.layout")
    return msg("grey.fw_unknown", firmware=fw or "?")


def grey_reason(*, identity, header_build, journal_cls, damaged, battery, target, running, text_error, model):
    """Screen 2: the Message why Install is grey, or None (plan Screen 2; first that applies): damaged; hardware /
    firmware not supported; journal check_first / blocked; not recognised; not a proven receiver (D8); not charging
    or below RING_BATTERY_MIN (unless the decision-6 fallback applies); the ring already runs the choice; text
    error. `header_build` = the knownbuilds Build the header names (exact or guess), `running` = the exact build
    key, `target` = the chosen target key."""
    if damaged:                                                                           # A3 / A4
        return msg("grey.damaged")
    if not identity or not identity.get("supported") or model not in models.MODELS:     # C3 / C4
        return unsupported_reason(identity, None)
    if journal_cls in ("check_first", "busy"):                                            # A5
        return msg("grey.check_first")
    if journal_cls == "blocked":                                                          # A5 (V6 unexpected)
        return msg("grey.unexpected")
    if journal_cls not in ("free", "holding"):
        return msg("grey.check_first")
    if header_build is None:                                                              # C7 / D6
        return msg("grey.not_recognised")
    if not header_build.proven_receiver:                                                  # D8
        return msg("grey.not_proven")
    if not needs_charger_tick(battery):                                                   # C8 / D10
        percent, charging = battery
        if not charging:
            return msg("grey.not_charging")
        if not (isinstance(percent, int) and percent >= models.RING_BATTERY_MIN):
            return msg("grey.low_battery", minimum=models.RING_BATTERY_MIN)
    if target is not None and running is not None and target == running:                 # E6
        return msg("grey.same")
    if text_error is not None:                                                            # E4
        return text_error
    return None


def _kind(ev):
    return (ev or {}).get("kind")


def _bt_result(kind):
    return {"off": "result.bt_off", "denied": "result.bt_denied", "missing": "result.bt_missing"}.get(
        kind, "result.scan_failed")


def _find_kind(kind):
    return {"none": "result.not_found", "many": "result.many", "twins": "result.twins",
            "not_candidate": "result.not_found",              # only some other device is nearby
            "other_ring": "result.not_same_ring"}.get(kind, "result.mismatch")


def decide_identify(result, system_name):
    """interfaces2.md 2.6, identify table."""
    code, kind = result.code, _kind(result.refused)
    if code == 0:
        return Decision(screen="details")
    if code == 14:
        return Decision(screen="details", message=unsupported_reason(result.last("identity"), result.refused))
    if code == 10:
        if kind == "many":
            return Decision(screen="list")
        text = {"none": "find.none", "twins": "find.twins",
                "not_candidate": "find.not_candidate"}.get(kind, "find.mismatch")
        return Decision(screen="find", message=msg(text))
    if code == 12:
        if kind == "off":
            return Decision(screen="find", message=msg("find.bt_off"))
        if kind == "denied":
            sysname = system_name if system_name in models.SYSTEMS else "windows"
            return Decision(screen="find", message=msg(f"find.bt_denied_{sysname}"))
        if kind == "missing":
            return Decision(screen="find", message=msg("find.bt_missing"))
        return Decision(screen="find", message=msg("find.scan_failed"))
    if code == 13:
        return Decision(screen="find", message=msg("find.connect"))
    if code in (11, 15, 16, 20):
        return Decision(screen="find", message=msg("find.read"))
    return Decision(screen="find", message=msg("find.internal"))


def decide_preread(result):
    """interfaces2.md 2.6, step 1 table (before the runner's D gates)."""
    code, kind = result.code, _kind(result.refused)
    out = None
    if code == 0:
        return Decision()
    if code == 14:
        out = "result.not_same_ring"
    elif code == 24:
        out = "result.not_recognised"
    elif code == 10:
        out = _find_kind(kind)
    elif code == 12:
        out = _bt_result(kind)
    elif code == 13:
        out = "result.connect"
    elif code in (11, 16):
        out = "result.read_stopped"
    elif code == 15:
        out = "result.record"
    elif code == 20:
        out = "result.stopped_by_you" if result.stop_pressed else "result.read_stopped"
    else:
        out = "result.internal_unchanged"
    return Decision(outcome=out, journal="stopped_before_02")


def decide_build(result, target):
    """interfaces2.md 2.6, step 2 build (before the runner's E checks)."""
    if result.stop_pressed:
        return Decision(outcome="result.stopped_by_you", journal="stopped_before_02")
    if result.code == 0:
        return Decision()
    ref = result.refused or {}
    if result.code == 1 and ref.get("code") == "E4" and ref.get("kind") in ("name", "greeting"):
        return Decision(outcome="result.name_refused", journal="stopped_before_02")
    return Decision(outcome="result.build_failed", journal="stopped_before_02")


def dryrun_frames(length):
    """E7: the frame count a dry run must report for a file of `length` bytes."""
    return math.ceil(length / models.OTA_CHUNK) + models.OTA_EXTRA_FRAMES


def decide_dryrun(result, length):
    """E7: exit 0 and a frames event with total == ceil(length / models.OTA_CHUNK) + models.OTA_EXTRA_FRAMES."""
    if result.stop_pressed:
        return Decision(outcome="result.stopped_by_you", journal="stopped_before_02")
    if result.code == 0:
        fr = result.last("frames")
        if fr is not None and fr.get("total") == dryrun_frames(length) and type(fr.get("total")) is int:   # E7
            return Decision()
        return Decision(outcome="result.build_failed", journal="stopped_before_02")
    if result.code == 18:
        return Decision(outcome="result.image_refused", journal="stopped_before_02")
    return Decision(outcome="result.internal_unchanged", journal="stopped_before_02")


def holding_outcome(model):
    """The holding result: Start again only where models restart_proven (decision 3, I11)."""
    return "result.holding" if models.MODELS[model].restart_proven else "result.holding_r09"


def decide_install(result, journal_after, journal_before, model):
    """interfaces2.md 2.6, step 3 table: flags and the journal on disk first (sent_05 / 05_pending / code 0, 22, 23
    -> check), then sent_02 / 02_pending / stopped_after_02 -> holding, then the code. Any doubt about the journal
    (unreadable, busy) counts as 05 maybe sent."""
    flags, code = result.flags, result.code
    if flags.get("sent_05") or journal_after in ("05_pending", "unreadable", "busy") or code in (0, 22, 23):
        return Decision(check=True, fields=(("install_code", code),))
    if flags.get("sent_02") or journal_after in journal.HOLDING:
        return Decision(outcome=holding_outcome(model))
    ref = result.refused or {}
    rcode, kind = ref.get("code"), ref.get("kind")
    if code == 10:
        if rcode == "A5":
            return Decision(outcome="result.check_first")
        if rcode == "I11":
            return Decision(outcome="result.internal_unchanged" if models.MODELS[model].restart_proven
                            else "result.holding_r09")
        if rcode == "H4":
            return Decision(outcome="result.stale")
        if kind in ("none", "many", "twins", "mismatch", "not_candidate", "no_key", "other_ring"):
            return Decision(outcome=_find_kind(kind))
        return Decision(outcome="result.stopped_before_02")
    if code == 12:
        return Decision(outcome=_bt_result(kind))
    if code == 13:
        return Decision(outcome="result.connect")
    if code == 14:
        return Decision(outcome="result.not_same_ring")
    if code == 17:
        return Decision(outcome="result.mtu")
    if code == 18:
        return Decision(outcome="result.image_refused")
    if code == 15:
        return Decision(outcome="result.record")
    if code == 21:
        if journal_before in journal.HOLDING:
            return Decision(outcome=holding_outcome(model))
        return Decision(outcome="result.mid_update_foreign")
    return Decision(outcome="result.stopped_before_02")


def decide_check(result, *, elapsed, since_05, install_code=None):
    """interfaces2.md 2.6, step 5 table; retry=True while "not back" and elapsed < models.CHECK_SCAN_SECONDS;
    not_back_hour when since_05 > NOT_BACK_HOUR. The verdict itself comes from verdict(), never from the event
    (check=True: compute V6 from check.bin)."""
    code, kind = result.code, _kind(result.refused)
    if code in (0, 19, 17):
        return Decision(check=True)                                                        # V6 by the runner
    if code in (24, 14):
        return Decision(outcome="result.unexpected", journal="unexpected")
    not_back = ((code == 10 and kind in ("none", "other_ring")) or code == 13
                or (code == 12 and kind not in ("off", "denied", "missing")))
    if not_back:                                                                          # V2
        if elapsed < models.CHECK_SCAN_SECONDS:
            return Decision(retry=True)
        hour = since_05 is not None and since_05 > NOT_BACK_HOUR
        return Decision(outcome="result.not_back_hour" if hour else "result.not_back")
    if code == 12:
        return Decision(outcome="result.check_bt", fields=(("reason", f"reason.bt_{kind}"),))
    if code == 10:
        reason = {"many": "reason.many", "twins": "reason.twins"}.get(kind, "reason.mismatch")
        return Decision(outcome="result.check_stopped", fields=(("reason", reason),))
    return Decision(outcome="result.check_stopped", fields=(("reason", "reason.none"),))


def verdict(inflash_sha256, target, old):
    """V6: "new" when it equals target["inflash_sha256"], "old" when it equals old["inflash_sha256"], else
    "unexpected". Only "new" leads to result.done (V7)."""
    if not (isinstance(inflash_sha256, str) and len(inflash_sha256) == 64):
        return "unexpected"
    if target and inflash_sha256 == target.get("inflash_sha256"):                         # V6
        return "new"
    if old and inflash_sha256 == old.get("inflash_sha256"):                               # V6
        return "old"
    return "unexpected"


def verdict_outcome(v, install_code=None):
    """V7: only "new" says Done."""
    if v == "new":
        return "result.done"
    if v == "old":
        return "result.refused_05" if install_code == 22 else "result.old"
    return "result.unexpected"


def _sha(b):
    return hashlib.sha256(bytes(b)).hexdigest()


def _stock_build(model):
    return knownbuilds.KNOWN[model]["stock"]


def preread_gates(model, inflash, *, image_event, firmware, battery, tick_on_charger, target, texts):
    """D6 (knownbuilds.identify), D7, D8, D10, E6 (runner part), D9 (stockrebuild.stock_from_ring). `texts` = {kind:
    text} of the choice. Returns (match, stock_bytes, chain) or a Decision with the outcome (nothing sent). Each gate
    names its code."""
    def stop(outcome):
        return Decision(outcome=outcome, journal="stopped_before_02")
    if not isinstance(inflash, (bytes, bytearray)) or not image_event \
            or _sha(inflash) != image_event.get("inflash_sha256"):
        return stop("result.internal_unchanged")
    try:
        match = knownbuilds.identify(model, bytes(inflash))                               # D6
    except Exception:                                       # a checker failure is never "recognised"
        match = None
    if match is None:
        return stop("result.not_recognised")
    if firmware != match.build.dis_firmware:                                              # D7
        return stop("result.dis_mismatch")
    if not match.build.proven_receiver:                                                   # D8
        return stop("result.not_proven")
    if not battery_ok(battery, tick_on_charger):                                          # D10
        return stop("result.battery")
    tb = knownbuilds.KNOWN[model].get(target)
    if tb is None or not tb.offered:                                                      # E6
        return stop("result.build_failed")
    if not tb.texts and tb.inflash_sha256 == _sha(inflash):                               # E6: already runs
        return stop("result.already_runs")
    if tb.texts:
        try:
            want = slot_texts(model, target, texts)
        except ValueError:
            return stop("result.name_refused")
        if match.build.key == target and dict(match.texts) == want:                       # E6: the same texts
            return stop("result.already_runs")
    try:
        stock, chain = stockrebuild.stock_from_ring(model, bytes(inflash))                 # D9
    except Exception:                                       # StockError or any doubt: nothing is sent
        return stop("result.stock_unproven")
    if _sha(stock) != _stock_build(model).file_sha256 or not chain or chain[-1] != "stock":   # D9 / E1
        return stop("result.stock_unproven")
    return match, bytes(stock), tuple(chain)


def build_gates(model, target, built, out_file, out2_file, running_inflash, texts):
    """E3 (exact targets), E4 (text targets: out == out2, identify gives the family with exactly these texts, revert
    chain[1] == TEXT_PARENT and ends at stock), E6, E8. Returns the target dict for the session (build, file_sha256,
    inflash_sha256, dis_firmware, length) or a Decision."""
    def stop(outcome):
        return Decision(outcome=outcome, journal="stopped_before_02")
    tb = knownbuilds.KNOWN[model].get(target)
    if tb is None or not tb.offered:
        return stop("result.build_failed")
    if not isinstance(out_file, (bytes, bytearray)) or not built:
        return stop("result.build_failed")
    sha = _sha(out_file)
    if sha != built.get("sha256"):                                                        # E8: re-hashed
        return stop("result.build_failed")
    if not tb.texts:
        if sha != tb.file_sha256 or built.get("published") != "match":                     # E3
            return stop("result.build_failed")
    else:
        if not isinstance(out2_file, (bytes, bytearray)) or bytes(out_file) != bytes(out2_file):   # E4 twice
            return stop("result.build_failed")
    try:
        inflash = knownbuilds.inflash_form(bytes(out_file))
        match = knownbuilds.identify(model, inflash)                                       # E6 / E4
    except Exception:
        return stop("result.build_failed")
    if match is None or match.build.key != target or not match.build.offered:            # E6
        return stop("result.build_failed")
    if tb.texts:
        try:
            if dict(match.texts) != slot_texts(model, target, texts):                      # E4: exactly these texts
                return stop("result.build_failed")
            back, chain = stockrebuild.revert_to_stock(model, inflash)                     # E4: round trip
        except Exception:
            return stop("result.build_failed")
        if len(chain) < 2 or chain[1] != TEXT_PARENT[target] or chain[-1] != "stock" \
                or _sha(back) != _stock_build(model).inflash_sha256:                       # E4
            return stop("result.build_failed")
    in_sha = _sha(inflash)
    if running_inflash is None or in_sha == _sha(running_inflash):                         # E6: not the running one
        return stop("result.already_runs")
    return {"build": target, "file_sha256": sha, "inflash_sha256": in_sha,                 # E8: full 64 hex
            "dis_firmware": match.build.dis_firmware, "length": len(out_file)}


def stock_target(model, stock, running_inflash):
    """"Original COLMI" needs no build: target.bin = the D9-proven stock file (E3 by the published stock sha256,
    E6 offered and not the running build)."""
    tb = _stock_build(model)
    if _sha(stock) != tb.file_sha256 or not tb.offered:                                    # E3 / E6
        return Decision(outcome="result.build_failed", journal="stopped_before_02")
    try:
        inflash = knownbuilds.inflash_form(bytes(stock))
    except ValueError:
        return Decision(outcome="result.build_failed", journal="stopped_before_02")
    if running_inflash is None or _sha(inflash) == _sha(running_inflash):                 # E6
        return Decision(outcome="result.already_runs", journal="stopped_before_02")
    return {"build": "stock", "file_sha256": tb.file_sha256, "inflash_sha256": _sha(inflash),
            "dis_firmware": tb.dis_firmware, "length": len(stock)}


def result_buttons(outcome, model, issues_url):
    """The result panel's buttons: OUTCOMES[outcome].buttons without Report when there is no issues link, and never
    Start again unless the model is restart-proven (decision 3, I11)."""
    buttons = tuple(b for b in texts.OUTCOMES[outcome].buttons if b != "report" or issues_url)
    if not (model in models.MODELS and models.MODELS[model].restart_proven):
        buttons = tuple(b for b in buttons if b != "start_again")                          # decision 3
    return buttons


def host_checks(system_name, preread_at, now, *, awake=True):
    """H1 (`awake`: keep_awake held / could be taken), H2 (hostcheck.restart_state; RESTART_REFUSED refuses, pending
    warns), H3 (power_ok(models.HOST_BATTERY_MIN)), H4 (preread_at within models.PLAN_FRESH_SECONDS; None = not yet
    read). Returns (checks, blocking, warnings) for the confirm view and the step-3 gate; blocking is the first fix
    (BLOCK_OUTCOME maps it to a result)."""
    checks, blocking, warnings = [], [], []
    if awake:                                                                              # H1
        checks.append(Check(True, msg("check.awake")))
    else:
        checks.append(Check(False, msg("check.not_awake")))
        blocking.append(msg("fix.awake"))
    try:
        rs = hostcheck.restart_state(system_name)                                          # H2
    except Exception:
        rs = "unknown"
    if rs in hostcheck.RESTART_REFUSED or rs not in hostcheck.RESTART_STATES:
        # Appendix A H2 (the owner's detailed rule): Windows RebootRequired refuses, and so does a state that cannot
        # be read; RebootPending / PendingFileRenameOperations and Linux /run/reboot-required only warn.
        checks.append(Check(False, msg("check.restart_waiting" if rs == "required" else "check.restart_unknown")))
        blocking.append(msg("fix.restart_windows" if rs == "required" else "fix.restart_unknown"))
    elif rs == "pending":
        warnings.append(msg("warn.restart_pending"))
    else:
        checks.append(Check(True, msg("check.no_restart")))
    try:
        pw = hostcheck.power_ok(models.HOST_BATTERY_MIN, system_name)                      # H3
    except Exception:
        pw = None
    if pw is not None and pw.ok is True:
        if pw.plugged:
            checks.append(Check(True, msg("check.plugged")))
        elif isinstance(pw.percent, int):
            checks.append(Check(True, msg("check.battery", percent=pw.percent)))
        else:
            checks.append(Check(True, msg("check.plugged")))
    else:
        checks.append(Check(False, msg("check.not_plugged", minimum=models.HOST_BATTERY_MIN)))
        blocking.append(msg("fix.plug_in"))
    if preread_at is not None:                                                             # H4
        try:
            age = (now - preread_at).total_seconds()
        except (TypeError, AttributeError):
            age = None
        if age is None or not 0 <= age <= models.PLAN_FRESH_SECONDS:
            blocking.append(msg("result.stale"))
    return tuple(checks), (blocking[0] if blocking else None), tuple(warnings)


def iso(dt):
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text):
    try:
        return datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None


def _clean_name(name):
    return "".join(c for c in str(name or "") if 0x20 <= ord(c) < 0x7F)[:32]


def _hex64(v):
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


# ======================================================================================== the runner
class Runner:
    """The window's only partner. Every method is thread-safe; async ones post to the worker and return None; the
    answers arrive in `events`. interfaces2.md 2.2 lists when each is valid; an invalid call is ignored and logged."""

    def __init__(self, paths, *, system_name=None, report=None):
        self.events = queue.Queue()
        self.paths = paths
        self.system = system_name or hostcheck.system()
        self.report = report
        self._inbox = queue.Queue()
        self._lock = threading.Lock()
        self._thread = None
        self._started = False
        self._close_ok = True
        self._details = records.Details()
        self._log = []                                    # ignored calls and internal problems (run record)
        self.settings = records.Settings(mark_salt=secrets.token_hex(16))
        self.info = records.AppInfo("source", "source", "source", None, None, False)
        self.screen = None
        self.view = None
        self.damaged = False
        self.journals = ()
        self.ring = None                                  # the identified ring (Screen 2)
        self.rows = ()                                    # list screen rows, with tokens kept here only
        self.tokens = {}
        self.choice = None
        self.texts = {}                                   # {kind: text} as typed; a name stays when the choice changes
        self.keep = None                                  # (key, model, choice, texts) for Try again / Start again
        self.text_errors = {}                             # {kind: Message | None}
        self.last = None                                  # the last result's context (check_again, start_again)
        self.stop_flag = False
        self.shutting = False
        self.child = None
        self.awake_held = False
        self.rec = None
        self.secrets = ()
        self.step_no = 0
        self.states = ["todo"] * 5
        self.seq = None
        self._awake = None
        self._confirm = None

    # ---------------------------------------------------------------- posting
    def _post(self, name, *args):
        self._inbox.put(("cmd", name, args))

    def start(self):
        with self._lock:
            if self._started:
                self._log.append("start called twice")
                return
            self._started = True
        self._thread = threading.Thread(target=self._loop, name="runner", daemon=True)
        self._thread.start()
        self._post("start")

    def find(self):
        self._post("find")

    def mark_not_mine(self, row):
        self._post("mark_not_mine", row)

    def unhide(self, token):
        self._post("unhide", token)

    def choose_target(self, build):
        self._post("choose_target", build)

    def set_text(self, kind, text):
        """The text of one field ("name" | "greeting") of the selected choice."""
        self._post("set_text", kind, text)

    def install(self):
        """Screen 2 Install: host checks now, then the confirm view."""
        self._post("install")

    def confirm_install(self, ticks):
        """S7: the person confirmed this ring and the whole sequence (one approval). `ticks` = frozenset of TICKS;
        every required tick must be present and nothing blocking, else ignored."""
        self._post("confirm_install", frozenset(ticks) if isinstance(ticks, (set, frozenset, list, tuple))
                   else frozenset())

    def cancel(self):
        self._post("cancel")

    def back(self):
        self._post("back")

    def finish(self):
        """Result panel Finish: back to Screen 1."""
        self._post("back")

    def stop(self):
        """Steps 1, 2, 5 and identify only (STOP_STEPS); never in step 3 or 4."""
        self._post("stop")

    def check_again(self):
        self._post("check_again")

    def look_again(self):
        self._post("look_again")

    def start_again(self):
        """Only where models.MODELS[model].restart_proven and the journal says this program left the ring holding:
        identify (same key), details with restart=True, a new confirm, the full sequence. Never a resume."""
        self._post("start_again")

    def delete_records(self):
        self._post("delete_records")

    def shutdown(self):
        self._post("shutdown")
        t = self._thread
        if t is not None and t is not threading.current_thread():
            t.join(SHUTDOWN_WAIT)

    # ---------------------------------------------------------------- sync
    def hidden(self):
        with self._lock:
            return tuple(self.settings.not_mine)

    def copy_details(self):
        with self._lock:
            return records.details_text(records.Details(dict(self._details.values), tuple(self._details.secrets)))

    def report_url(self):
        return self.info.issues_url

    def records_folder(self):
        return self.paths.records_dir

    def close_requested(self):
        """False from the start of the install child until it exits (I16); True otherwise (the window asks "Stop
        and close?" itself in steps 1-2)."""
        with self._lock:
            return self._close_ok

    # ---------------------------------------------------------------- emitting
    def _emit(self, type_, **kw):
        self.events.put(UiEvent(type_, **kw))

    def _show(self, screen, view):
        self.screen, self.view = screen, view
        self._emit("screen", view=view)

    def _notice(self, message):
        self._emit("notice", notice=message)

    def _controls(self, can_stop, can_close):
        self._emit("controls", view=Controls(can_stop, can_close))

    def _set_close(self, ok):
        with self._lock:
            self._close_ok = ok

    def _detail(self, **values):
        with self._lock:
            self._details.values.update({k: v for k, v in values.items()})

    def _note(self, text):
        self._log.append(records.scrub(str(text)))
        if len(self._log) > 200:
            del self._log[:100]

    # ---------------------------------------------------------------- the worker
    def _loop(self):
        while True:
            item = self._inbox.get()
            if item[0] != "cmd":
                continue                                  # a line from a child that already ended
            name, args = item[1], item[2]
            if name == "shutdown":
                self._end_shutdown()
                return
            handler = getattr(self, "_cmd_" + name, None)
            try:
                if handler is None:
                    self._note(f"unknown call {name}")
                else:
                    handler(*args)
            except _Shutdown:
                self._end_shutdown()
                return
            except Exception as ex:                       # a runner bug: never into Tk, never "done"
                self._note(f"internal error {type(ex).__name__}: {traceback.format_exc(limit=3)}")
                self._internal_problem()

    def _internal_problem(self):
        self._release_awake()
        self._set_close(True)
        try:
            if self.screen == "updating" and self.step_no >= 3:
                self._result("result.check_stopped", reason="reason.none")   # after step 3: check first
            elif self.screen == "updating":
                self._result("result.internal_unchanged")
            else:
                self._show("find", self._find_view(message=msg("find.internal")))
        except Exception:                                 # last resort: Screen 1 with the plain message
            self._show("find", FindView(None, "find", msg("find.internal"), False, self.damaged))

    def _end_shutdown(self):
        self.shutting = True
        self._release_awake()
        if self.rec is not None:
            self.rec.set(shutdown=True)
            self.rec.save()

    def _release_awake(self):
        stack = getattr(self, "_awake", None)
        self._awake = None
        if stack is not None:
            try:
                stack.close()
            except Exception:                             # releasing never fails the run
                pass
        self.awake_held = False

    def _ignored(self, name):
        self._note(f"ignored {name} on screen {self.screen}")

    def _wait_inbox(self, seconds, *, stop_ok=False):
        """Serve the inbox for `seconds` (real time). Returns True if Stop was pressed (when allowed)."""
        end = time.monotonic() + max(0.0, seconds)
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return False
            try:
                item = self._inbox.get(timeout=min(left, 0.5))
            except queue.Empty:
                continue
            if item[0] != "cmd":
                continue
            if item[1] == "shutdown":
                raise _Shutdown()
            if item[1] == "stop" and stop_ok:
                self.stop_flag = True
                return True
            self._ignored(item[1])

    # ---------------------------------------------------------------- children
    def _run_child(self, kind, model=None, sess=None, *, work=None, texts=None, out="out", step=None):
        """Start one child through toolrun with child_args, feed it the session, read its events while serving the
        inbox (Stop, shutdown), and return a ChildResult. The install child is detached and never stopped."""
        tool, args = child_args(kind, model, work=work, texts=texts, out=out)
        res = ChildResult(kind, None)
        try:
            p = toolrun.run_tool(tool, args, sess, detach=(kind == "install"))
        except (toolrun.ToolError, OSError) as ex:
            self._note(f"{kind} could not start: {type(ex).__name__}")
            return res
        if kind == "install":
            self._set_close(False)                                                         # I16
            self._controls(False, False)
        token = object()
        self.child = (kind, p, token)

        def pump():
            try:
                for line in p.stdout:
                    self._inbox.put(("line", token, line))
            except (OSError, ValueError):
                pass
            self._inbox.put(("eof", token))
        threading.Thread(target=pump, name=f"pump-{kind}", daemon=True).start()
        limit = CHILD_LIMIT.get(kind)
        started = time.monotonic()
        kill_at = None
        rate = {}
        try:
            while True:
                try:
                    item = self._inbox.get(timeout=0.5)
                except queue.Empty:
                    item = None
                now = time.monotonic()
                if item is not None and item[0] == "line" and item[1] is token:
                    self._child_line(res, item[2], step, rate)
                    continue
                if item is not None and item[0] == "eof" and item[1] is token:
                    break
                if item is not None and item[0] == "cmd":
                    name = item[1]
                    if name == "shutdown":
                        self.shutting = True
                        if kind == "install":
                            raise _Shutdown()             # detached: it finishes by itself (I16)
                        self._stop_child(kind, p, res)
                        kill_at = kill_at or now + 3.0
                    elif name == "stop" and kind != "install" and (step in STOP_STEPS or step is None):
                        res.stop_pressed = True
                        self.stop_flag = True
                        self._stop_child(kind, p, res)
                        if kind in ("build", "dryrun"):
                            kill_at = now + KILL_WAIT
                    else:
                        self._ignored(name)
                if limit is not None and now - started > limit and kill_at is None:
                    self._note(f"{kind} passed its time limit")
                    self._stop_child(kind, p, res)
                    kill_at = now + 30.0
                if kill_at is not None and now > kill_at:
                    self._kill(p)
                    if now > kill_at + KILL_WAIT:
                        break
            try:
                code = p.wait(timeout=KILL_WAIT if kind != "install" else None)
            except Exception:
                self._kill(p)
                code = None
        finally:
            if kind == "install":
                self._set_close(True)
            self.child = None
            for f in (p.stdin, p.stdout):
                try:
                    if f is not None:
                        f.close()
                except OSError:
                    pass
        res.raw_code = code
        res.code = self._valid_code(res, kind, model, code)
        if self.shutting:
            raise _Shutdown()
        return res

    def _valid_code(self, res, kind, model, code):
        """The exit code, or None (unknown) without a valid hello, an exit event or when they disagree."""
        h = res.hello
        want_kind = "build" if kind == "build" else kind
        want_model = None if kind == "identify" else model
        if not h or h.get("tool") != TOOL_NAME[kind] or h.get("protocol") != ringlink.PROTOCOL \
                or h.get("kind") != want_kind or h.get("model") != want_model:
            return None
        ex = res.exit_event
        if not isinstance(code, int) or ex is None or ex.get("code") != code or code < 0:
            return None
        return code

    def _child_line(self, res, line, step, rate):
        ev = parse_event(line)
        if ev is None:
            res.other_lines += 1
            return
        if not res.events and ev["type"] == "hello":
            res.hello = ev
        res.events.append(ev)
        typ = ev["type"]
        if typ == "exit":
            res.exit_event = ev
        elif typ == "refused":
            res.refused = ev
        elif typ == "stopped":
            res.stopped = ev
            for f in ("sent_02", "sent_05"):
                if ev.get(f) is True:
                    res.flags[f] = True
        elif typ == "flag":
            name = ev.get("name")
            if name in ("sent_02", "sent_05") and ev.get("state") is True:
                res.flags[name] = True
            elif name == "journal":
                res.flags["journal"] = ev.get("state")
                if ev.get("state") == "05_pending":
                    res.flags["journal_05"] = True
        elif typ == "progress" and step is not None:
            self._progress(step, ev, rate)

    def _progress(self, step, ev, rate):
        done, total = ev.get("done"), ev.get("total")
        if not (type(done) is int and type(total) is int and 0 <= done <= total and total > 0):
            return
        now = time.monotonic()
        rate.setdefault("t0", (now, done))
        t0, d0 = rate["t0"]
        left = None
        if done > d0 and now > t0:
            left = int((total - done) * (now - t0) / (done - d0))
        unit = "frame" if ev.get("unit") == "frame" else "request"
        text = msg("progress.send" if unit == "frame" else "progress.read", done=done, total=total)
        self._emit("progress", progress=Progress(step, done, total, unit, left, text))

    def _stop_child(self, kind, p, res):
        if kind in ("identify", "preread", "check"):
            try:
                p.stdin.write(ringlink.STOP_LINE + "\n")
                p.stdin.flush()
            except (OSError, ValueError, AttributeError):
                pass
        elif kind in ("build", "dryrun"):
            self._kill(p)

    def _kill(self, p):
        try:
            p.kill()
        except OSError:
            pass

    # ---------------------------------------------------------------- start (A2-A6)
    def _cmd_start(self):
        self._show("start", StartView())
        if self.report is None:
            self.report = startcheck.run(self.paths, system_name=self.system)
        rep = self.report
        self.info = rep.info or self.info
        self._detail(app=f"{self.info.version} ({self.info.commit})", flavor=self.info.flavor,
                     system=f"{self.system} {platform.release()}", python=platform.python_version(),
                     bleak=_bleak_version())
        if rep.blocked is not None:                                                        # A1 / A2 / folder
            self._show("blocked", BlockedView(rep.blocked))
            return
        self.damaged = bool(rep.damaged)                                                   # A3 / A4
        with self._lock:
            self.settings = records.load_settings(self.paths)
        self._detail(hidden_count=len(self.settings.not_mine))
        self.journals = tuple(rep.journals)
        self._wait_free()
        self._show("find", self._find_view())

    def _wait_free(self):
        """A5: while a journal lock is held (an install child still runs), the waiting screen; re-check every
        WAIT_POLL s, then A6 again."""
        waited = False
        while any(j.cls == "busy" for j in self.journals):
            busy = next(j for j in self.journals if j.cls == "busy")
            if self.screen != "waiting":
                self._show("waiting", WaitView(msg("wait.child"), busy.key))
            waited = True
            self._wait_inbox(CLOCK.scale(WAIT_POLL))
            self.journals = tuple(journal.scan(self.paths))
        if waited:
            startcheck.cleanup_work(self.paths, self.journals)                            # A6

    def _urgent(self):
        """The most urgent non-free journal (A5), or None."""
        js = [j for j in self.journals if j.cls != "free"]
        return js[0] if js else None

    def _find_view(self, *, message=None, busy=False):
        j = self._urgent()
        notice, main, other = None, "find", False
        if j is not None:
            ring = texts.ring_label(j.model, j.key)
            if j.cls in ("check_first", "busy"):
                notice, main = msg("notice.check_first", ring=ring), "check_my_ring"
                other = j.cls == "check_first"        # A5 holds per ring (Screen 2, install); busy: no second contact
            elif j.cls == "blocked":
                notice = msg("notice.unexpected", ring=ring)
            elif j.cls == "holding":
                proven = j.model in models.MODELS and models.MODELS[j.model].restart_proven
                notice = msg("notice.holding_restart" if proven else "notice.holding_r09", ring=ring)
        return FindView(notice, main, message, busy, self.damaged, other)

    def _refresh_journals(self):
        try:
            self.journals = tuple(journal.scan(self.paths))
        except OSError:
            pass

    # ---------------------------------------------------------------- Find, list, details
    def _poll_stop(self):
        """Between children: take a queued Stop (sets stop_flag) or shutdown; other calls are ignored."""
        while True:
            try:
                item = self._inbox.get_nowait()
            except queue.Empty:
                return self.stop_flag
            if item[0] != "cmd":
                continue
            if item[1] == "shutdown":
                raise _Shutdown()
            if item[1] == "stop" and self.step_no in STOP_STEPS:
                self.stop_flag = True
            else:
                self._ignored(item[1])

    def _cmd_find(self):
        if self.screen not in ("find", "list", "result", "details") or \
                (self.screen == "find" and self.view is not None and self.view.busy):
            return self._ignored("find")
        self._refresh_journals()
        if self.screen == "result":                       # Try again / Start again: the same ring gets the same choice
            r = self.ring or {}
            self.keep = (r.get("key"), r.get("model"), self.choice, dict(self.texts)) if self.choice else None
        elif self.screen == "details":
            self.keep = None
        self.ring, self.rows, self.tokens, self.stop_flag, self.last = None, (), {}, False, None
        self.choice, self.texts, self.text_errors = None, {}, {}
        salt = secrets.token_hex(16)                                                       # new per Find
        self._show("find", self._find_view(busy=True))
        sess = session("identify", handle_salt=salt, not_mine=self._tokens(), mark_salt=self.settings.mark_salt,
                       known_names=list(self.settings.known_names), work=self.paths.work_dir,
                       records=self.paths.records_dir)
        res = self._run_child("identify", None, sess)
        self._detail(exit_codes={"identify": res.code})
        if self.stop_flag:
            self.stop_flag = False
            return self._show("find", self._find_view())
        dec = decide_identify(res, self.system)
        if dec.screen == "list":
            return self._show_list(res)
        if dec.screen == "details":
            ring = res.last("ring")
            if not ring or not (isinstance(ring.get("key"), str) and models.KEY_RE.fullmatch(ring["key"])):
                return self._show("find", self._find_view(message=msg("find.internal")))
            self.ring = self._ring_from(res, salt, dec)
            self._restore_choice()
            return self._show_details()
        return self._show("find", self._find_view(message=dec.message))

    def _restore_choice(self):
        """After Try again or Start again: the choice and texts of the run that stopped, only for the same ring."""
        keep, self.keep = self.keep, None
        if keep is None or not self.ring["supported"] or keep[:2] != (self.ring["key"], self.ring["model"]):
            return
        self.choice, self.texts = keep[2], keep[3]
        self.text_errors = {k: text_problem(k, t, self.ring["model"]) for k, t in self.texts.items()}

    def _tokens(self, but=None):
        """The Not mine marks a child gets. `but` = the key of a ring that is being checked: its own mark is left out,
        or the read-only check could never find it and would call a healthy ring lost."""
        return [h.token for h in self.settings.not_mine if h.key != but]

    def _ring_from(self, res, salt, dec):
        ring, ident = res.last("ring"), res.last("identity") or {}
        header, bat, mtu = res.last("header"), res.last("battery"), res.last("mtu")
        supported = res.code == 0 and bool(ident.get("supported"))
        model = ident.get("model") if supported and ident.get("model") in models.MODELS else None
        exact = guess = None
        if model and header and header.get("ok"):
            exact = knownbuilds.KNOWN[model].get(header.get("build")) if header.get("build") else None
            guess = knownbuilds.KNOWN[model].get(header.get("guess")) if header.get("guess") else None
        battery = None
        if bat and type(bat.get("percent")) is int and isinstance(bat.get("charging"), bool):
            battery = (bat["percent"], bat["charging"])
        r = {"model": model, "key": ring["key"], "name": _clean_name(ring.get("name")), "rssi": ring.get("rssi"),
             "ref": ring.get("ref") if _hex64(ring.get("ref")) else None, "salt": salt, "identity": ident,
             "hardware": str(ident.get("hardware") or "")[:64], "firmware": str(ident.get("firmware") or "")[:64],
             "supported": supported, "exact": exact, "guess": guess, "battery": battery,
             "mtu": mtu.get("value") if mtu else None, "unsupported": None if supported else dec.message}
        self._detail(model=model or ident.get("model"), hardware=r["hardware"], firmware=r["firmware"],
                     build_now=shown_label(exact, guess) or "not recognised",
                     battery=_battery_text(battery), mtu=r["mtu"], name=r["name"],
                     journal_state=journal.status(self.paths, r["key"]).state)
        if r["name"] and not is_stock_name(r["name"]):
            self._add_secret(r["name"])
        return r

    def _add_secret(self, text):
        if text:
            with self._lock:
                self._details.secrets = tuple(dict.fromkeys(self._details.secrets + (text,)))

    def _show_list(self, res):
        cands = res.last("candidates") or {}
        marked = set(self._tokens())
        rows, tokens = [], {}
        for raw in cands.get("rows") or []:
            if not isinstance(raw, dict):
                continue
            tok = raw.get("mark") if _hex64(raw.get("mark")) else None
            if tok is not None and tok in marked:
                continue
            i = len(rows)
            key = raw.get("key") if isinstance(raw.get("key"), str) and models.KEY_RE.fullmatch(raw["key"]) else None
            model = raw.get("model") if raw.get("model") in models.MODELS else None
            rssi = raw.get("rssi") if type(raw.get("rssi")) is int else None
            rows.append(Row(i, _clean_name(raw.get("name")), model, key, rssi, tok is not None,
                            raw.get("problem") if isinstance(raw.get("problem"), str) else None))
            tokens[i] = tok
        self.rows, self.tokens = tuple(rows), tokens
        self._show("list", ListView(self.rows, None))

    def _cmd_mark_not_mine(self, row):
        if self.screen != "list":
            return self._ignored("mark_not_mine")
        hit = next((r for r in self.rows if r.row == row), None)
        tok = self.tokens.get(row)
        if hit is None or tok is None:                                                     # fail closed
            self._notice(msg("list.cannot_hide"))
            return
        try:
            with self._lock:
                records.add_mark(self.paths, self.settings, tok, hit.model, hit.key)
        except (ValueError, OSError):
            self._notice(msg("list.cannot_hide"))
            return
        self._detail(hidden_count=len(self.settings.not_mine))
        self.rows = tuple(r for r in self.rows if r.row != row)
        self.tokens.pop(row, None)
        self._show("list", ListView(self.rows, None))
        self._notice(msg("notice.hidden"))

    def _cmd_unhide(self, token):
        if self.screen not in IDLE:
            return self._ignored("unhide")
        try:
            with self._lock:
                records.remove_mark(self.paths, self.settings, token)
        except OSError:
            pass
        self._detail(hidden_count=len(self.settings.not_mine))
        self._notice(msg("notice.shown_again"))

    def _journal_of(self, key):
        return journal.status(self.paths, key)

    def _base_target(self):
        """(base choice, {kind: text} of its fields, target build key)."""
        base = self.choice
        given = {k: self.texts.get(k, TEXT_DEFAULT[k]) for k in BASE_TEXTS.get(base, ())}
        return base, given, target_key(self.ring["model"], base, given)

    def _details_view(self):
        r = self.ring
        st = self._journal_of(r["key"])
        model = r["model"]
        if r["exact"] is not None:
            label = msg("fw.build", current=r["exact"].label)
        elif r["guess"] is not None:
            label = msg("fw.guess", current=shown_label(None, r["guess"]))
        else:
            label = msg("fw.not_recognised" if r["supported"] else "fw.unknown")
        notice, can_check = None, st.cls in ("check_first", "blocked", "busy")
        ring = texts.ring_label(model, r["key"])
        if st.cls in ("check_first", "busy"):
            notice = msg("notice.check_first", ring=ring)
        elif st.cls == "blocked":
            notice = msg("notice.unexpected", ring=ring)
        elif st.cls == "holding":
            proven = model in models.MODELS and models.MODELS[model].restart_proven
            notice = msg("notice.holding_restart" if proven else "notice.holding_r09", ring=ring)
        if not r["supported"]:
            m = r["identity"].get("model")
            hw_ok = isinstance(m, str) and m in models.MODELS and r["hardware"] == models.MODELS[m].hardware
            if r["firmware"]:                                 # read, only not one this program updates
                label = msg("fw.build", current=r["firmware"])
            return DetailsView(m if hw_ok else None, r["name"], r["key"], r["hardware"], hw_ok, r["firmware"], label,
                               r["battery"], (), None, (), False, r["unsupported"] or unsupported_reason(
                                   r["identity"], None), "install", 0, notice, can_check)
        running = r["exact"].key if r["exact"] is not None else None
        choices = []
        for base in BASE_CHOICES[model]:
            # a choice with a text stays open: the same firmware with another name or greeting is an update (until the
            # text differs, grey_reason greys Install)
            same = running is not None and base not in BASE_TEXTS and running == target_key(model, base, {})
            choices.append(Choice(base, msg(CHOICE_TEXT_ID[(model, base)]), base == knownbuilds.RECOMMENDED[model],
                                  BASE_TEXTS.get(base, ()), not same, msg("grey.same") if same else None))
        cut = (st.record or {}).get("target") if st.cls == "holding" else None
        cut = cut.get("build") if isinstance(cut, dict) else None
        cut = TEXT_PARENT.get(cut, cut)                       # the base choice an interrupted send was installing
        if self.choice is None and any(c.build == cut and c.enabled for c in choices):
            self.choice = cut
        if self.choice is None or not any(c.build == self.choice and c.enabled for c in choices):
            rec = next((c.build for c in choices if c.recommended and c.enabled), None)
            self.choice = rec or next((c.build for c in choices if c.enabled), choices[0].build)
        base, given, target = self._base_target()
        fields = tuple(TextField(k, t, self.text_errors.get(k), text_note(
            k, t, base, exact=r["exact"], guess=r["guess"], name=r["name"])) for k, t in given.items())
        err = next((f.error for f in fields if f.error is not None), None)                 # E4: any field stops it
        reason = grey_reason(identity=r["identity"], header_build=r["exact"] or r["guess"], journal_cls=st.cls,
                             damaged=self.damaged, battery=r["battery"], target=target, running=running,
                             text_error=err, model=model)
        restart = st.cls == "holding" and models.MODELS[model].restart_proven and cut in (None, base)
        return DetailsView(model, r["name"], r["key"], r["hardware"], True, r["firmware"], label, r["battery"],
                           tuple(choices), self.choice, fields, reason is None, reason,
                           "start_again" if restart else "install", MINUTES[model], notice, can_check)

    def _show_details(self):
        self._show("details", self._details_view())

    def _cmd_choose_target(self, build):
        if self.screen != "details" or self.ring is None or not self.ring["supported"]:
            return self._ignored("choose_target")
        ok = [c.build for c in self.view.choices if c.enabled]
        if build not in ok:
            return self._ignored("choose_target")
        self.choice = build
        self._show_details()

    def _cmd_set_text(self, kind, text):
        if self.screen != "details" or self.ring is None or not self.ring["supported"]:
            return self._ignored("set_text")
        if kind not in BASE_TEXTS.get(self.choice, ()) or not isinstance(text, str):
            return self._ignored("set_text")
        text = text[:64]
        self.texts[kind] = text
        self.text_errors[kind] = text_problem(kind, text, self.ring["model"])
        self._show_details()

    def _cmd_back(self):
        if self.screen in ("details", "list", "result"):
            self.choice, self.texts, self.text_errors, self.keep = None, {}, {}, None
            self._refresh_journals()
            return self._show("find", self._find_view())
        self._ignored("back")

    # ---------------------------------------------------------------- confirm (S7)
    def _awake_trial(self):
        try:
            with hostcheck.keep_awake(self.system):                                        # H1 (trial)
                return True
        except Exception:
            return False

    def _cmd_install(self):
        if self.screen != "details" or not self.view.install_enabled:
            return self._ignored("install")
        r = self.ring
        _base, given, target = self._base_target()
        checks, blocking, warnings = host_checks(self.system, None, CLOCK.utcnow(), awake=self._awake_trial())
        ring_checks = []
        if not needs_charger_tick(r["battery"]):
            ok = battery_ok(r["battery"], False)
            ring_checks.append(Check(ok, msg("check.ring_charging", percent=r["battery"][0]) if ok else
                                     msg("check.ring_not_charging", minimum=models.RING_BATTERY_MIN)))
            if not ok and blocking is None:
                blocking = msg("fix.ring_charger")
        ticks = ["phone_bt_off"]
        if self.system not in TESTED_SYSTEMS:
            ticks.append("first_on_system")
        if needs_charger_tick(r["battery"]):                                               # decision 6
            ticks.append("ring_on_charger")
        ticks.append("understand")
        tb = knownbuilds.KNOWN[r["model"]][target]
        now_label = shown_label(r["exact"], r["guess"]) or texts.t("fw.not_recognised")
        view = ConfirmView(msg("confirm.title", target=tb.label, model=models.MODELS[r["model"]].label,
                               key2=texts.key2(r["key"])), msg("confirm.now", current=now_label),
                           tuple(ring_checks) + checks, tuple(ticks), blocking, warnings,
                           msg("confirm.what", read=READ_MINUTES[r["model"]]), msg("confirm.risk"))
        self._confirm = {"ticks": frozenset(ticks), "blocking": blocking, "target": target, "texts": given}
        self._show("confirm", view)

    def _cmd_cancel(self):
        if self.screen != "confirm":
            return self._ignored("cancel")
        self._show_details()

    def _cmd_confirm_install(self, ticks):
        c = getattr(self, "_confirm", None)
        if self.screen != "confirm" or c is None:
            return self._ignored("confirm_install")
        if c["blocking"] is not None or not c["ticks"] <= ticks:                           # S7
            return self._ignored("confirm_install")
        self._confirm = None
        # D10 / decision 6: the charger tick counts only where the confirm offered it (a tick the window sends
        # unasked must not stand in for a battery answer that goes missing at the pre-read)
        self._sequence(c["target"], c["texts"], "ring_on_charger" in c["ticks"] & ticks)

    # ---------------------------------------------------------------- the sequence (steps 1-5)
    def _step(self, n, state="running", *, can_stop=None, can_close=None):
        self.step_no = n
        for i in range(5):
            if i < n - 1 and self.states[i] in ("todo", "running"):
                self.states[i] = "done"
        self.states[n - 1] = state
        stop = n in STOP_STEPS if can_stop is None else can_stop
        close = n != 3 if can_close is None else can_close
        model = self.ring["model"] if self.ring else None
        title = msg("updating.title", model=models.MODELS[model].label if model in models.MODELS else "ring")
        self._show("updating", ProgressView(n, tuple(self.states), stop, close, title))
        self._detail(step=f"{n} {STEPS[n - 1]}")

    def _sequence(self, target, given, tick):
        r = self.ring
        model, key = r["model"], r["key"]
        self.stop_flag = False
        self.states = ["todo"] * 5
        seq_id = secrets.token_hex(16)                                                    # per confirm
        work = os.path.join(self.paths.work_dir, seq_id)
        wanted = build_texts(target, given)
        greeting = wanted.get("greeting")
        self.secrets = tuple(x for k, x in wanted.items() if (k, x) != ("greeting", models.GREETING_DEFAULT))
        for x in self.secrets:
            self._add_secret(x)
        tb = knownbuilds.KNOWN[model][target]
        self._detail(target=tb.label, greeting=greeting, outcome=None, stop_code=None, old_inflash=None,
                     stock_file=None, target_file=None, target_inflash=None, check_inflash=None, restart=None)
        self.rec = records.RunRecord(self.paths, "run", key)
        self.rec.secrets = self.secrets
        self.rec.set(app=self.info.version, commit=self.info.commit, flavor=self.info.flavor, system=self.system,
                     model=model, hardware=r["hardware"], firmware=r["firmware"], target=target,
                     build_now=(r["exact"] or r["guess"]).key if (r["exact"] or r["guess"]) else None,
                     battery=list(r["battery"]) if r["battery"] else None, mtu=r["mtu"], journal_writes=[])
        self.seq = {"id": seq_id, "work": work, "model": model, "key": key, "target_key": target,
                    "wrote_preparing": False, "times": {}, "exit_codes": {}}
        self.last = {"model": model, "key": key, "ref": r["ref"], "salt": r["salt"], "install_code": None}
        self._step(1)
        self._awake = contextlib.ExitStack()
        try:
            self._awake.enter_context(hostcheck.keep_awake(self.system))                   # H1: step 1 to the end
            self.awake_held = True
        except Exception:
            self._release_awake()
            return self._result("result.host_awake")
        try:
            self._run_sequence(model, key, target, given, tick, seq_id, work)
        finally:
            self._release_awake()
            self._set_close(True)

    def _jwrite(self, state, **kw):
        s = self.seq
        journal.write(self.paths, s["key"], state, model=s["model"], sequence=s["id"], **kw)
        self.rec.data.setdefault("journal_writes", []).append(state)
        self._detail(journal_state=state)

    def _before_02(self, outcome, **fields):
        """A result before anything was sent: stopped_before_02 over the runner's own preparing (never over a
        holding or another state)."""
        st = self._journal_of(self.seq["key"])
        if self.seq.get("wrote_preparing") and st.state == "preparing" and st.cls == "free":
            try:
                self._jwrite("stopped_before_02", previous=st.record)
            except journal.JournalWriteError:
                pass
        return self._result(outcome, **fields)

    def _timed(self, name, fn):
        t0 = time.monotonic()
        try:
            return fn()
        finally:
            self.seq["times"][name] = round(time.monotonic() - t0, 1)
            self._detail(timings=dict(self.seq["times"]))

    def _child_rec(self, name, res):
        self.seq["exit_codes"][name] = res.code
        self._detail(exit_codes=dict(self.seq["exit_codes"]))
        ref = res.refused or res.stopped
        self.rec.step(name, exit=res.code, raw=res.raw_code, other_lines=res.other_lines,
                      refused=[ref.get("code"), ref.get("kind")] if ref else None,
                      seconds=self.seq["times"].get(name))
        if ref:
            self._detail(stop_code=f"{ref.get('code')} {ref.get('kind')}")
        self.rec.save()

    def _run_sequence(self, model, key, target, given, tick, seq_id, work):
        r = self.ring
        st = self._journal_of(key)                                                         # A5 again
        if st.cls == "busy":
            return self._result("result.journal_busy")
        if st.cls in ("check_first", "blocked"):
            return self._result("result.check_first")
        restart = st.cls == "holding" and models.MODELS[model].restart_proven              # I11 / decision 3
        journal_before = st.state
        self.seq["restart"] = restart
        self._detail(restart=restart)
        try:
            records._make_dir(work)
        except records.FolderError:
            return self._result("result.record")
        if st.cls == "free":                                                               # never over holding
            try:
                self._jwrite("preparing", previous=st.record)
                self.seq["wrote_preparing"] = True
            except journal.JournalWriteError as ex:
                return self._result("result.journal_busy" if ex.busy else "result.record")
        if r["ref"] is None:
            return self._before_02("result.internal_unchanged")
        common = dict(model=model, key=key, handle_salt=r["salt"], mark_salt=self.settings.mark_salt,
                      work=work, records=self.paths.records_dir)
        # ---- step 1: pre-read (read only)
        expect = {"hardware": r["hardware"], "firmware": [r["firmware"]]}
        sess = session("preread", handle_ref=r["ref"], not_mine=self._tokens(),
                       known_names=list(self.settings.known_names), expect=expect, **common)
        res = self._timed("preread", lambda: self._run_child("preread", model, sess, step=1))
        self._child_rec("preread", res)
        dec = decide_preread(res)
        if dec.outcome:
            return self._before_02(dec.outcome)
        preread_at = CLOCK.utcnow()
        app_path = os.path.join(work, ringlink.WORK_FILES["preread"])
        try:
            with open(app_path, "rb") as f:
                inflash = f.read(models.APP_SLOT + 1)
        except OSError:
            return self._before_02("result.internal_unchanged")
        ident = res.last("identity") or {}
        bat = res.last("battery")
        battery = (bat["percent"], bat["charging"]) if bat and type(bat.get("percent")) is int and \
            isinstance(bat.get("charging"), bool) else None
        got = preread_gates(model, inflash, image_event=res.last("image", file="app.bin"),
                            firmware=ident.get("firmware"), battery=battery, tick_on_charger=tick, target=target,
                            texts=given)
        if isinstance(got, Decision):
            return self._before_02(got.outcome)
        match, stock, chain = got
        old = {"build": match.build.key, "inflash_sha256": _sha(inflash), "dis_firmware": ident.get("firmware"),
               "length": len(inflash)}
        self._detail(old_inflash=old["inflash_sha256"], build_now=match.build.label, battery=_battery_text(battery))
        self.rec.set(chain=list(chain), old_build=match.build.key)
        stock_path = os.path.join(work, ringlink.WORK_FILES["stock"])
        try:
            ringlink.write_private(stock_path, stock)
            with open(stock_path, "rb") as f:
                again = f.read(models.MAX_IMAGE_READ + 1)
        except OSError:
            return self._before_02("result.record")
        if _sha(again) != _stock_build(model).file_sha256:                                 # E1 (runner side)
            return self._before_02("result.stock_unproven")
        self._detail(stock_file=_sha(again))
        if self._poll_stop():
            return self._before_02("result.stopped_by_you")
        # ---- step 2: build (offline) and the dry run
        self._step(2)
        tgt = self._timed("build", lambda: self._build(model, target, given, work, again, inflash))
        if isinstance(tgt, Decision):
            return self._before_02(tgt.outcome)
        self._detail(target_file=tgt["file_sha256"], target_inflash=tgt["inflash_sha256"])
        if self._poll_stop():
            return self._before_02("result.stopped_by_you")
        dry = session("dryrun", target=tgt, old=old, **common)
        res = self._timed("dryrun", lambda: self._run_child("dryrun", model, dry, step=2))
        self._child_rec("dryrun", res)
        dec = decide_dryrun(res, tgt["length"])                                            # E7
        if dec.outcome:
            return self._before_02(dec.outcome)
        # ---- host before step 3 (nothing sent yet)
        checks, blocking, _w = host_checks(self.system, preread_at, CLOCK.utcnow(), awake=self.awake_held)
        if blocking is not None:                                                           # H1-H4
            return self._before_02(BLOCK_OUTCOME.get(blocking.id, "result.host_restart"))
        st = self._journal_of(key)
        if st.cls == "busy":
            return self._before_02("result.journal_busy")
        if st.cls in ("check_first", "blocked"):                                           # A5
            return self._before_02("result.check_first")
        journal_before = st.state
        new_name = build_texts(target, given).get("name")
        if new_name:                                                                       # S3: before step 3
            try:
                with self._lock:
                    records.add_known_name(self.paths, self.settings, new_name)
            except (ValueError, OSError):
                return self._before_02("result.record")
        self._set_close(False)              # I16: refused before the last poll, so a close the window was allowed
        if self._poll_stop():               # to do is seen here and no install child starts after it
            return self._before_02("result.stopped_by_you")
        # ---- step 3: send (the only writer; detached; no Stop, no close)
        self._step(3, can_stop=False, can_close=False)
        inst = session("install", handle_ref=r["ref"], not_mine=self._tokens(),
                       known_names=list(self.settings.known_names), expect=expect, target=tgt, old=old,
                       journal=journal.path_for(self.paths, key), restart=restart, preread_at=iso(preread_at),
                       **common)
        res = self._timed("install", lambda: self._run_child("install", model, inst, step=3))
        self._child_rec("install", res)
        self._controls(False, True)
        sent_05 = bool(res.flags.get("sent_05")) or res.code in (0, 22, 23)                 # A5: 05 went out
        after = journal.settle_after_child(self.paths, key, sent_02=bool(res.flags.get("sent_02")),
                                           sent_05=sent_05, model=model, sequence=seq_id, old=old, target=tgt)
        self.rec.set(journal_after_install=after)
        self._detail(journal_state=after)
        dec = decide_install(res, after, journal_before, model)
        if not dec.check:
            if dec.outcome in ("result.holding", "result.holding_r09"):
                self.states[2] = "stopped"
                return self._result(dec.outcome)
            return self._result(dec.outcome)
        # ---- step 4: wait for the restart (V1), then step 5: check
        self._step(4, can_stop=False, can_close=True)
        self._countdown(models.MODELS[model].after_05_wait)                                # V1
        self._check(model, key, tgt, old, r["ref"], install_code=dict(dec.fields).get("install_code"),
                    hardware=r["hardware"], salt=r["salt"])

    def _read_out(self, res, step, folder):
        """The bytes of the build's `built` file for `step` under `folder` (never outside it), and its event."""
        ev = res.last("built", step=step)
        if not ev or not isinstance(ev.get("file"), str):
            return None, None
        rel = ev["file"].replace("\\", "/")
        if rel.startswith("/") or ":" in rel or ".." in rel.split("/"):
            return None, ev
        path = os.path.realpath(os.path.join(folder, *rel.split("/")))
        top = os.path.realpath(folder)
        if not os.path.normcase(path).startswith(os.path.normcase(top) + os.sep):
            return None, ev
        try:
            with open(path, "rb") as f:
                return f.read(models.MAX_IMAGE_READ + 1), ev
        except OSError:
            return None, ev

    def _build(self, model, target, given, work, stock, running_inflash):
        """Step 2: the target file in target.bin (written and re-hashed), or a Decision."""
        if target == "stock":                                                              # decision 4
            tgt = stock_target(model, stock, running_inflash)
            data = stock
        else:
            wanted = build_texts(target, given)
            outs = ("out", "out2") if target in TEXT_PARENT else ("out",)                  # E4: built twice
            files, built = [], None
            for out in outs:
                self._emit("progress", progress=Progress(2, outs.index(out), len(outs), "build", None,
                                                         msg("progress.build", step=BUILD_STEP[target])))
                res = self._run_child("build", model, None, work=work, texts=wanted, out=out, step=2)
                self._child_rec(f"build_{out}", res)
                dec = decide_build(res, target)
                if dec.outcome:
                    return dec
                data, ev = self._read_out(res, BUILD_STEP[target], os.path.join(work, ringlink.WORK_FILES[out]))
                files.append(data)
                built = built or ev
                if self.stop_flag:
                    return Decision(outcome="result.stopped_by_you")
            tgt = build_gates(model, target, built, files[0], files[1] if len(files) > 1 else None,
                              running_inflash, given)
            data = files[0]
        if isinstance(tgt, Decision):
            return tgt
        path = os.path.join(work, ringlink.WORK_FILES["target"])
        try:
            ringlink.write_private(path, data)
            with open(path, "rb") as f:
                again = f.read(models.MAX_IMAGE_READ + 1)
        except OSError:
            return Decision(outcome="result.record")
        if _sha(again) != tgt["file_sha256"] or len(again) != tgt["length"]:              # E8
            return Decision(outcome="result.build_failed")
        return tgt

    def _countdown(self, seconds):
        """V1: wait `seconds` (scaled by CLOCK) with a countdown; nothing is sent, Stop does not apply."""
        real = max(0.0, CLOCK.scale(seconds))
        end = time.monotonic() + real
        while True:
            left = end - time.monotonic()
            if left <= 0:
                break
            shown = int(math.ceil(left * (seconds / real))) if real else 0
            self._emit("progress", progress=Progress(4, int(seconds) - shown, int(seconds), "second", shown,
                                                     msg("progress.wait", seconds=shown)))
            self._wait_inbox(min(left, 1.0))

    # ---------------------------------------------------------------- the check (steps 5, V2-V7)
    def _since_05(self, key):
        st = self._journal_of(key)
        rec = st.record or {}
        at = None
        for h in reversed(rec.get("history") or []):
            if isinstance(h, list) and len(h) >= 2 and h[0] == "05_pending":
                at = parse_iso(h[1])
                break
        if at is None and st.state == "05_pending":
            at = parse_iso(st.at)
        if at is None:
            return None
        return (CLOCK.utcnow() - at).total_seconds()

    def _check(self, model, key, target, old, ref, *, install_code=None, hardware=None, salt=None):
        """Step 5: one check child per attempt; repeated automatically only while "not back" (V2, read only)."""
        self._step(5)
        self.stop_flag = False
        self.last = {"model": model, "key": key, "target": target, "old": old, "ref": ref,
                     "install_code": install_code, "salt": salt or secrets.token_hex(16)}
        first = CLOCK.monotonic()
        expect = {"hardware": hardware or models.MODELS[model].hardware,
                  "firmware": [target["dis_firmware"], old["dis_firmware"]]}
        attempt = 0
        while True:
            attempt += 1
            work = os.path.join(self.paths.work_dir, secrets.token_hex(16))
            try:
                records._make_dir(work)
            except records.FolderError:
                return self._result("result.check_stopped", reason="reason.none")
            sess = session("check", model=model, key=key, handle_ref=ref, handle_salt=self.last["salt"],
                           not_mine=self._tokens(but=key), mark_salt=self.settings.mark_salt,
                           known_names=list(self.settings.known_names), expect=expect, target=target, old=old,
                           work=work, records=self.paths.records_dir)
            res = self._timed("check", lambda: self._run_child("check", model, sess, step=5))
            if self.rec is not None:
                self._child_rec(f"check_{attempt}", res)
            dec = decide_check(res, elapsed=CLOCK.monotonic() - first, since_05=self._since_05(key),
                               install_code=install_code)
            if dec.check:
                return self._verdict(model, key, target, old, res, work, install_code)
            shutil.rmtree(work, ignore_errors=True)
            if dec.retry and not self.stop_flag:
                self._emit("progress", progress=Progress(5, 0, 0, "second", None, msg(
                    "progress.look", seconds=int(CLOCK.monotonic() - first))))
                if self._wait_inbox(CLOCK.scale(CHECK_PAUSE), stop_ok=True):
                    return self._result("result.check_stopped", reason="reason.none")
                continue
            if self.stop_flag or res.stop_pressed:
                return self._result("result.check_stopped", reason="reason.none")
            if dec.journal:
                try:
                    self._jwrite_check(model, key, dec.journal)
                except journal.JournalWriteError:
                    pass
            return self._result(dec.outcome, **dict(dec.fields))

    def _jwrite_check(self, model, key, state, note=None):
        seq = None
        st = self._journal_of(key)
        if st.record and isinstance(st.record.get("sequence"), str):
            seq = st.record["sequence"]
        journal.write(self.paths, key, state, model=model, sequence=seq or secrets.token_hex(16), note=note,
                      previous=st.record)
        if self.rec is not None:
            self.rec.data.setdefault("journal_writes", []).append(state)
        self._detail(journal_state=state)

    def _verdict(self, model, key, target, old, res, work, install_code):
        path = os.path.join(work, ringlink.WORK_FILES["check"])
        try:
            with open(path, "rb") as f:
                data = f.read(models.APP_SLOT + 1)
        except OSError:
            data = None
        ev = res.last("image", file="check.bin")
        shutil.rmtree(work, ignore_errors=True)
        if data is None or not ev or _sha(data) != ev.get("inflash_sha256"):              # V5 / V6 input
            return self._result("result.check_stopped", reason="reason.none")
        sha = _sha(data)
        v = verdict(sha, target, old)                                                     # V6
        self._detail(check_inflash=sha)
        try:
            self._jwrite_check(model, key, v)
        except journal.JournalWriteError:
            self._note("the verdict could not be written; the journal keeps check first")
        return self._result(verdict_outcome(v, install_code), target=knownbuilds.KNOWN[model].get(
            target["build"]).label if knownbuilds.KNOWN[model].get(target["build"]) else target["build"])

    def _check_params(self, key):
        """(model, target, old) for a check of `key` from its journal record, or None when it cannot be trusted
        (the identity check then runs)."""
        st = self._journal_of(key)
        rec = st.record
        if st.cls == "busy" or not rec or rec.get("model") not in models.MODELS:
            return None
        model = rec["model"]
        target, old = rec.get("target"), rec.get("old")
        try:
            session("check", model=model, key=key, handle_ref=None, handle_salt=secrets.token_hex(16),
                    mark_salt=self.settings.mark_salt, expect={"hardware": models.MODELS[model].hardware,
                                                                 "firmware": [(target or {}).get("dis_firmware"),
                                                                              (old or {}).get("dis_firmware")]},
                    target=target, old=old, work=self.paths.work_dir, records=self.paths.records_dir)
        except (ValueError, TypeError, AttributeError):
            return None
        return model, target, old

    def _cmd_check_again(self):
        key = ref = salt = hardware = None
        install_code = None
        if self.screen == "result" and self.last and self.view.outcome in (
                "result.check_stopped", "result.check_bt", "result.unexpected", "result.old", "result.check_first",
                "result.not_back", "result.not_back_hour", "result.refused_05"):
            key, ref, salt = self.last["key"], self.last.get("ref"), self.last.get("salt")
            install_code = self.last.get("install_code")
        elif self.screen == "details" and self.ring is not None and self.view.can_check:
            key, ref, salt, hardware = self.ring["key"], self.ring["ref"], self.ring["salt"], self.ring["hardware"]
        elif self.screen == "find" and not self.view.busy and self._urgent() is not None and \
                self._urgent().cls in ("check_first", "blocked"):
            key = self._urgent().key                                                       # after a restart
        else:
            return self._ignored("check_again")
        if self._journal_of(key).cls == "busy":           # A5: another program's install still runs: no contact
            self._ignored("check_again (journal busy)")
            return self._notice(msg("wait.child"))
        params = self._check_params(key)
        if params is None:
            return self._identity_check(key)
        model, target, old = params
        self.states = ["done", "done", "done", "done", "todo"]
        self.rec = records.RunRecord(self.paths, "check", key)
        self.seq = {"id": None, "work": None, "model": model, "key": key, "times": {}, "exit_codes": {}}
        if self.ring is None or self.ring["key"] != key:
            self.ring = {"model": model, "key": key}
        self._check(model, key, target, old, ref, install_code=install_code, hardware=hardware, salt=salt)

    def _cmd_look_again(self):
        if self.screen != "result" or not self.last or self.view.outcome not in ("result.not_back",
                                                                                 "result.not_back_hour"):
            return self._ignored("look_again")
        self._cmd_check_again()

    def _identity_check(self, key):
        """An unreadable journal (interfaces2.md 2.6): identify, then a preread-kind read of that key; a known build
        -> journal old (note "checked by identity"), else unexpected; then Screen 1. Read only."""
        salt = secrets.token_hex(16)
        self.choice, self.texts, self.text_errors, self.keep = None, {}, {}, None      # another ring may answer
        self._show("find", self._find_view(busy=True))
        sess = session("identify", handle_salt=salt, not_mine=self._tokens(but=key),
                       mark_salt=self.settings.mark_salt, known_names=list(self.settings.known_names),
                       work=self.paths.work_dir, records=self.paths.records_dir)
        res = self._run_child("identify", None, sess)
        dec = decide_identify(res, self.system)
        ring = res.last("ring") or {}
        if dec.screen != "details" or res.code != 0:
            if dec.screen == "list":
                return self._show_list(res)
            if dec.screen == "details" and ring.get("key"):
                self.ring = self._ring_from(res, salt, dec)
                return self._show_details()
            return self._show("find", self._find_view(message=dec.message))
        self.ring = self._ring_from(res, salt, dec)
        if ring.get("key") != key or not self.ring["ref"] or self.ring["model"] not in models.MODELS:
            return self._show_details()                                   # another ring (or unsupported): its own
        model = self.ring["model"]
        self.last = {"model": model, "key": key, "ref": self.ring["ref"], "salt": salt, "install_code": None}
        work = os.path.join(self.paths.work_dir, secrets.token_hex(16))       # (Check again on its result)
        try:
            records._make_dir(work)
        except records.FolderError:
            return self._show("find", self._find_view(message=msg("find.internal")))
        sess = session("preread", model=model, key=key, handle_ref=self.ring["ref"], handle_salt=salt,
                       not_mine=self._tokens(but=key), mark_salt=self.settings.mark_salt,
                       known_names=list(self.settings.known_names),
                       expect={"hardware": self.ring["hardware"], "firmware": [self.ring["firmware"]]},
                       work=work, records=self.paths.records_dir)
        self.states = ["done", "done", "done", "done", "todo"]
        self._step(5)
        res = self._run_child("preread", model, sess, step=5)
        state = None
        if res.code == 0:
            try:
                with open(os.path.join(work, ringlink.WORK_FILES["preread"]), "rb") as f:
                    inflash = f.read(models.APP_SLOT + 1)
                ev = res.last("image", file="app.bin")
                ok = ev is not None and _sha(inflash) == ev.get("inflash_sha256")
                m = knownbuilds.identify(model, inflash) if ok else None                  # D6
            except Exception:
                ok, m = False, None
            state = "old" if (ok and m is not None) else ("unexpected" if ok else None)
        elif res.code == 24:
            state = "unexpected"
        shutil.rmtree(work, ignore_errors=True)
        if state is None:
            return self._result("result.check_stopped", reason="reason.none")
        try:
            journal.write(self.paths, key, state, model=model, sequence=secrets.token_hex(16),
                          note="checked by identity" if state == "old" else "identity check: not recognised")
        except journal.JournalWriteError:
            return self._result("result.check_stopped", reason="reason.none")
        self._refresh_journals()
        self._show("find", self._find_view())
        self._notice(msg("notice.identity_checked", ring=texts.ring_label(model, key)))

    def _cmd_start_again(self):
        if self.screen == "result" and self.view.outcome == "result.holding" and self.last_model_proven():
            return self._cmd_find()
        if self.screen == "details" and self.view.install_label == "start_again":
            return self._cmd_install()
        self._ignored("start_again")

    def last_model_proven(self):
        m = (self.ring or {}).get("model")
        return m in models.MODELS and models.MODELS[m].restart_proven

    # ---------------------------------------------------------------- Stop outside a child, records
    def _cmd_stop(self):
        self._ignored("stop")                             # no child runs: nothing to stop

    def _cmd_delete_records(self):
        if self.screen not in IDLE:
            return self._ignored("delete_records")
        self._refresh_journals()
        keep = tuple(j.key for j in self.journals if j.cls != "free")
        n, kept = records.delete_records(self.paths, keep_keys=keep)
        self._notice(msg("notice.deleted"))
        for k in kept:
            j = next((x for x in self.journals if x.key == k), None)
            self._notice(msg("notice.kept", ring=texts.ring_label(j.model if j else None, k)))

    # ---------------------------------------------------------------- results
    def _result(self, outcome, **fields):
        o = texts.OUTCOMES[outcome]
        model = (self.ring or {}).get("model")
        target = fields.get("target")
        if target is None and self.seq_target_label():
            target = self.seq_target_label()
        reason = texts.t(fields.get("reason", "reason.none"))
        f = {"target": target or "", "minimum": models.RING_BATTERY_MIN if outcome == "result.battery"
             else models.HOST_BATTERY_MIN, "reason": reason}
        what = msg(o.what, **f)
        buttons = result_buttons(outcome, model, self.info.issues_url)
        view = ResultView(outcome, what, msg(o.ring_ok) if o.ring_ok else None, msg(o.todo) if o.todo else None,
                          buttons, o.success, o.success and self.system == "linux")
        self._detail(outcome=outcome)
        self._release_awake()
        self._set_close(True)
        seq = getattr(self, "seq", None)
        failed = 0
        if seq and seq.get("work"):
            shutil.rmtree(seq["work"], ignore_errors=True)                                 # A6 at the end
            failed = int(os.path.exists(seq["work"]))
        if self.rec is not None:
            self.rec.set(outcome=outcome, work_deleted=not failed, log=list(self._log[-20:]))
            self.rec.save()
        self._refresh_journals()
        self._show("result", view)

    def seq_target_label(self):
        seq = getattr(self, "seq", None)
        if not seq or not seq.get("target_key") or seq.get("model") not in models.MODELS:
            return None
        b = knownbuilds.KNOWN[seq["model"]].get(seq["target_key"])
        return b.label if b else None


def _battery_text(battery):
    if not battery:
        return "not read"
    return f"{battery[0]} %, {'charging' if battery[1] else 'not charging'}"


def _bleak_version():
    try:
        return importlib.metadata.version("bleak")                                        # metadata only, no import
    except Exception:                                       # not installed (source checkout without it)
        return "not installed"
