"""ringscreen.py -- Screen 2 "Your ring": what a ring said about itself and what the person picked and typed go in, the
view and the target to install come out. No Bluetooth, process, clock or file: the caller reads the ring's journal and
hands its JournalStatus in. Interfaces: scratch interfaces2.md sections 2.3 and 2.6.

    screen = RingScreen()
    screen.open(facts, status)               # Find identified this ring; its choice is settled here
    screen.choose("r12g2")                   # False: not open on this ring, nothing changed
    screen.write("greeting", "HI 2026")      # False: the choice has no such field, nothing changed
    screen.view(status, damaged)             # DetailsView; changes nothing
    screen.target()                          # Target(key, texts), fixed when asked; what the confirm approves (S7)
    screen.leave(remember=True)              # Try again / Start again: open() gives the choice back to the same ring

Gates kept here: decision 2 (only OFFER_ORDER is offered), decision 6 (when the charger tick stands in), the E4 text
rules in words (the rules are models.name_problem and models.greeting_problem), and the grey reasons for A3 / A4, A5,
C3, C4, C7, D8, C8 / D10 and E6. The runner asks each gate again itself before anything is sent. knownbuilds is read
when a question is asked, never at import.
"""
from dataclasses import dataclass, field
from types import MappingProxyType

import knownbuilds                                          # tools/ is on sys.path (runner.py puts it there)
import models
from ringupdater import texts
from ringupdater.texts import Message, msg

FIELD_ORDER = ("greeting", "name")                          # the text fields of a choice, top to bottom
TEXT_DEFAULT = {"name": "", "greeting": models.GREETING_DEFAULT}      # the text of a field nobody has typed in
TEXT_TYPED_MAX = 64                                         # characters kept of what is typed; every limit is lower
CHOICE_TEXT_ID = {("r09", "v11"): "choice.v11", ("r09", "h1"): "choice.h1", ("r09", "stock"): "choice.stock_r09",
                  ("r12", "r12h1"): "choice.r12h1", ("r12", "r12g2"): "choice.r12g2",
                  ("r12", "stock"): "choice.stock_r12"}
NAME_WHY = {"length": "text.name_length", "chars": "text.name_chars", "percent": "text.name_percent",
            "blank": "text.name_blank", "model": "text.name_model"}   # models.name_problem -> text id
# the words text.name_model shows (test_ringscreen checks each one against models.name_problem), and a factory name
NAME_REFUSED = {"r09": ("R12, RT11", "R09_12AB"), "r12": ("R09, RT09", "R12_12AB")}
MINUTES = {"r09": 13, "r12": 22}                            # "About N minutes" (plan 1, Windows)
RING_FULL_PERCENT = 100                                     # decision 6 fallback (T1/T4 may tune; owner)


# ======================================================================================== what goes in and out
@dataclass(frozen=True)
class RingFacts:
    """What identify said about one ring (plain data: no handle, no salt)."""
    key: str                      # 4 upper hex
    model: object                 # "r09" | "r12" | None (not supported)
    name: str                     # as advertised, cleaned
    identity: object              # the identity event as read ({} when there was none); its strings are uncut
    supported: bool               # identify ended well and the hardware and firmware are ones this program updates
    exact: object = None          # knownbuilds.Build the header names | None
    guess: object = None          # knownbuilds.Build the header may stand for | None
    battery: object = None        # (percent, charging) | None
    refused: object = None        # Message | None: why the program refused this ring

    @property
    def hardware(self):
        return str(self.identity.get("hardware") or "")[:64]

    @property
    def firmware(self):
        return str(self.identity.get("firmware") or "")[:64]

    @property
    def build(self):
        """The Build the header names, exact or a guess, or None."""
        return self.exact or self.guess


@dataclass(frozen=True)
class Target:
    """What to install. A Target never changes after it was given out."""
    key: str                      # knownbuilds key
    texts: object = field(hash=False)     # {kind: text} of the choice's fields, defaults filled in (read only)


@dataclass(frozen=True)
class Choice:
    build: str                    # base choice key (knownbuilds.OFFER_ORDER)
    label: Message
    recommended: bool
    text_kinds: tuple             # text_fields of the build: () | ("name",) | ("greeting", "name")
    enabled: bool
    reason: object                # Message | None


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
    fields: tuple                 # (TextField, ...) of the selected choice, in FIELD_ORDER
    install_enabled: bool
    install_reason: object        # Message | None (one sentence why it is grey)
    install_label: str            # "install" | "start_again"
    minutes: int
    notice: object                # Message | None (holding / unexpected / check first for this ring)
    can_check: bool               # Check again offered here (journal unexpected / check first for this key)


# ======================================================================================== the screen
class RingScreen:
    """Screen 2 of one ring at a time, and the choice remembered for Try again and Start again. The methods are asked
    in any order; view() and target() need an open ring, target() a supported one."""

    def __init__(self):
        self._ring = None                                 # RingFacts | None
        self._choice = None                               # base choice key; None for a ring that is not supported
        self._texts = {}                                  # {kind: text} as typed; a text stays when the choice changes
        self._kept = None                                 # (ring key, model, choice, texts) for Try again / Start again

    def open(self, ring, status):
        """Show `ring` (RingFacts; `status` = its JournalStatus) and settle its choice. The remembered choice comes
        back, with its texts, only for the same key and model, and is used up whatever ring answers. Without one the
        choice is the firmware an interrupted send was installing. A choice that is closed on this ring, or none, gives
        the recommended one, else the first open one."""
        kept, self._kept = self._kept, None
        self._ring, self._choice, self._texts = ring, None, {}
        if not ring.supported:
            return
        if kept is not None and kept[:2] == (ring.key, ring.model):
            wanted, self._texts = kept[2:]
        else:
            wanted = _interrupted_base(ring, status)
        is_open = [c.build for c in _choices(ring) if c.enabled]
        if wanted not in is_open:
            best = knownbuilds.RECOMMENDED[ring.model]
            wanted = best if best in is_open else (is_open or knownbuilds.OFFER_ORDER[ring.model])[0]
        self._choice = wanted

    def leave(self, remember=False):
        """The ring goes away. With `remember` its choice and texts are kept for the next open(), in place of what was
        remembered before; with no ring or no choice there is then nothing to remember. Without it the memory stays."""
        if remember:
            self._kept = (self._ring.key, self._ring.model, self._choice, self._texts) if self._choice else None
        self._ring, self._choice, self._texts = None, None, {}

    def forget(self):
        """The ring goes away and nothing is remembered: Back, or another ring may answer."""
        self.leave()
        self._kept = None

    def choose(self, base):
        """Pick a base choice. False when it is not open on this ring."""
        if self._choice is None or base not in [c.build for c in _choices(self._ring) if c.enabled]:
            return False
        self._choice = base
        return True

    def write(self, kind, text):
        """The text of one field of the choice. False when the choice has no such field or `text` is no string."""
        if self._choice is None or kind not in text_fields(self._ring.model, self._choice) or not isinstance(text, str):
            return False
        self._texts[kind] = text[:TEXT_TYPED_MAX]
        return True

    def target(self):
        """The Target of the choice and the texts as they are now."""
        given = {k: self._texts.get(k, TEXT_DEFAULT[k]) for k in text_fields(self._ring.model, self._choice)}
        return Target(_target_key(self._ring.model, self._choice, given), MappingProxyType(given))

    def view(self, status, damaged):
        """The DetailsView for this JournalStatus; `damaged` = this copy of the program is (A3 / A4). Changes
        nothing."""
        ring = self._ring
        can_check = status.cls in ("check_first", "blocked", "busy")
        if not ring.supported:
            m = ring.identity.get("model")
            hw_ok = isinstance(m, str) and m in models.MODELS and ring.hardware == models.MODELS[m].hardware
            return DetailsView(m if hw_ok else None, ring.name, ring.key, ring.hardware, hw_ok, ring.firmware,
                               _firmware_label(ring), ring.battery, (), None, (), False,
                               ring.refused or unsupported_reason(ring.identity, None), "install", 0,
                               _notice(ring, status), can_check)
        base, target = self._choice, self.target()
        fields = tuple(TextField(k, t, text_problem(k, t, ring.model), _text_note(ring, base, k, t))
                       for k, t in target.texts.items())
        error = next((f.error for f in fields if f.error is not None), None)              # E4: any field stops it
        reason = _grey_reason(ring, status.cls, damaged, target.key, error)
        restart = status.cls == "holding" and models.MODELS[ring.model].restart_proven \
            and _interrupted_base(ring, status) in (None, base)
        return DetailsView(ring.model, ring.name, ring.key, ring.hardware, True, ring.firmware, _firmware_label(ring),
                           ring.battery, _choices(ring), base, fields, reason is None, reason,
                           "start_again" if restart else "install", MINUTES[ring.model], _notice(ring, status),
                           can_check)


# ======================================================================================== rules the runner asks too
def text_fields(model, base):
    """The kinds of text the base choice `base` takes, top to bottom."""
    return tuple(sorted(knownbuilds.text_kinds(model, base), key=FIELD_ORDER.index))


def build_texts(model, target):
    """{kind: text} for build.py: exactly what makes `target` (a Target). A target whose base takes a greeting always
    gets one: HELLO, spelled so, when its greeting is the default (its cells are; "HELL0" is the published r12g2). {}
    for a target without texts."""
    build, out = knownbuilds.KNOWN[model][target.key], {}
    if "greeting" in knownbuilds.text_kinds(model, build.parent if build.texts else build.key):
        out["greeting"] = target.texts["greeting"] if "greeting" in build.texts else models.GREETING_DEFAULT
    if "name" in build.texts:
        out["name"] = target.texts["name"]
    return out


def text_problem(kind, text, model):
    """E4 rules before any build: None or the Message why (NAME_WHY, text.greeting_length / greeting_chars /
    greeting_blank). Name: models.name_problem; an empty name is no name (the name is optional). Greeting:
    models.greeting_problem. ValueError for a text this model does not take."""
    if not isinstance(text, str):
        raise ValueError("a text is a string")
    if kind not in [slot.kind for slot in knownbuilds.TEXT_SLOTS.get(model, ())]:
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
        why = models.greeting_problem(text)                                               # E4
        if why == "length":
            return msg("text.greeting_length")
        if why == "blank":
            return msg("text.greeting_blank")
        if why is not None:                                                               # "chars": say which
            bad = "".join(sorted({c for c in text if models.seg7_cell(c) is None}))
            return msg("text.greeting_chars", chars=bad.encode("ascii", "backslashreplace").decode("ascii"))
        return None
    raise ValueError(f"unknown text kind {kind!r}")


def is_stock_name(name):
    """True for a name the original firmware gives a ring of any model."""
    return any(m.name_re.fullmatch(name) for m in models.MODELS.values())


def shown_label(exact, guess):
    """The words for the build on the ring (knownbuilds.Build or None each), or None. A guess that stands for several
    builds shows its guess_label: never more than the header says."""
    if exact is not None:
        return exact.label
    return (guess.guess_label or guess.label) if guess is not None else None


def needs_charger_tick(battery):
    """Decision 6: the "ring on its charger" tick replaces the charging check only when the battery answer is
    missing or a full ring reports not charging."""
    return battery is None or (battery[0] == RING_FULL_PERCENT and not battery[1])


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


# ======================================================================================== the parts of the view
def _choices(ring):
    """The base choices for a supported ring. The one that runs now is closed, except a choice with a text: the same
    firmware with another name or greeting is an update (until the text differs, _grey_reason greys Install)."""
    out = []
    for base in knownbuilds.OFFER_ORDER[ring.model]:
        kinds = text_fields(ring.model, base)
        same = ring.exact is not None and not kinds and ring.exact.key == base
        out.append(Choice(base, msg(CHOICE_TEXT_ID[(ring.model, base)]), base == knownbuilds.RECOMMENDED[ring.model],
                          kinds, not same, msg("grey.same") if same else None))
    return tuple(out)


def _interrupted_base(ring, status):
    """The base choice an interrupted send was installing (the holding journal's target), or None when the journal
    names none. A build with texts counts as its base; a key this program does not know stays as it is."""
    if status.cls != "holding":
        return None
    target = (status.record or {}).get("target")
    key = target.get("build") if isinstance(target, dict) else None
    build = knownbuilds.KNOWN[ring.model].get(key)
    return build.parent if build is not None and build.texts else key


def _target_key(model, base, given):
    """The knownbuilds key of a choice with the texts `given`: the base itself, or its build with the texts that differ
    from their default (a greeting other than HELLO, a name)."""
    changed = [k for k, t in given.items() if (not _is_default_greeting(t) if k == "greeting" else bool(t))]
    return knownbuilds.build_with(model, base, changed).key


def _is_default_greeting(text):
    """The ring stores 7-segment cells, not letters: "HELLO ", "HELL0" and "HeLLO" give the bytes of HELLO, so they are
    the published r12g2 and not a text build. An empty text means the default. A text the ring cannot show, or one that
    is too long, is no default (text_problem says why)."""
    if not text:
        return True
    return _cells(text) == _cells(models.GREETING_DEFAULT)


def _cells(text):
    """The cells of a greeting padded to the ring's length: longer for a text that does not fit."""
    return [models.seg7_cell(c) for c in text] + [0] * (models.GREETING_MAX - len(text))


def _firmware_label(ring):
    if not ring.supported and ring.firmware:                          # read, only not one this program updates
        return msg("fw.build", current=ring.firmware)
    if ring.build is not None:
        return msg("fw.build" if ring.exact is not None else "fw.guess", current=shown_label(ring.exact, ring.guess))
    return msg("fw.not_recognised" if ring.supported else "fw.unknown")


def _notice(ring, status):
    """The yellow line about this ring's journal, or None."""
    if status.cls in ("check_first", "busy"):
        text_id = "notice.check_first"
    elif status.cls == "blocked":
        text_id = "notice.unexpected"
    elif status.cls == "holding":
        proven = ring.model in models.MODELS and models.MODELS[ring.model].restart_proven
        text_id = "notice.holding_restart" if proven else "notice.holding_r09"
    else:
        return None
    return msg(text_id, ring=texts.ring_label(ring.model, ring.key))


def _text_note(ring, base, kind, text):
    """The line under a text field, or None: how to change only the text, or that an unchanged field drops the ring's
    own text. A guess may stand for several builds (guess_label): the header then says that a text differs, not which
    one. The advertised name settles the name (a stock name: no custom one); only what is settled is said as a fact."""
    build, name = ring.build, ring.name
    if build is None:
        return None
    several = ring.exact is None and build.guess_label is not None
    unchanged = ring.exact is not None and ring.exact.key == base
    if kind == "name" and text == "":
        if unchanged:
            return msg("note.name_add")
        if "name" in build.texts and not (name and is_stock_name(name)):
            return msg("note.name_maybe" if several and not name else "note.name_removed")
    if kind == "greeting" and _is_default_greeting(text):
        if unchanged:
            return msg("note.greeting_change")
        if build.key == "r12g2-orig":
            return msg("note.greeting_replaced")
        if "greeting" in build.texts:
            sure = not several or bool(name and is_stock_name(name))       # not the name, so it is the greeting
            return msg("note.greeting_replaced" if sure else "note.greeting_maybe")
    return None


def _grey_reason(ring, journal_cls, damaged, target, text_error):
    """The Message why Install is grey, or None (plan Screen 2; first that applies): damaged; hardware / firmware not
    supported; journal check_first / blocked; not recognised; not a proven receiver (D8); not charging or below
    RING_BATTERY_MIN (unless the decision-6 fallback applies); the ring already runs the target; text error."""
    if damaged:                                                                           # A3 / A4
        return msg("grey.damaged")
    if not ring.identity.get("supported") or ring.model not in models.MODELS:             # C3 / C4
        return unsupported_reason(ring.identity, None)
    if journal_cls == "blocked":                                                          # A5 (V6 unexpected)
        return msg("grey.unexpected")
    if journal_cls not in ("free", "holding"):                                            # A5: check first, busy
        return msg("grey.check_first")
    if ring.build is None:                                                                # C7 / D6
        return msg("grey.not_recognised")
    if not ring.build.proven_receiver:                                                    # D8
        return msg("grey.not_proven")
    if not needs_charger_tick(ring.battery):                                              # C8 / D10
        percent, charging = ring.battery
        if not charging:
            return msg("grey.not_charging")
        if not (isinstance(percent, int) and percent >= models.RING_BATTERY_MIN):
            return msg("grey.low_battery", minimum=models.RING_BATTERY_MIN)
    if ring.exact is not None and ring.exact.key == target:                               # E6
        return msg("grey.same")
    return text_error                                                                     # E4
