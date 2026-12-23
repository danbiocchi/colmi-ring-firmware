"""test_ringscreen.py -- Screen 2 "Your ring" (ringscreen.py): ring facts, a journal status and what the person did go
in, the view and the target come out. In-process: no child, no Bluetooth (fakebleak's guard), no files. Plain script:
exit 0 = pass.

    .venv/Scripts/python.exe -I -B updater/test_ringscreen.py

Covers: the target and the build texts of every choice; every text error and note; every grey reason and their order;
which choice is selected when a ring opens (kept, interrupted, recommended, open); what Try again and Start again give
back, and to which ring; a refused ring; view() changes nothing; a Target never changes after it was given out (S7).
That the runner's calls arrive here is test_runner.py's.
"""
import dataclasses
import os
import sys
from types import MappingProxyType

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("M5_REPO_ROOT") or os.path.dirname(HERE)   # mutate_runner: a copy
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)
import fakebleak                                            # noqa: E402

fakebleak.install()
import knownbuilds                                          # noqa: E402
import models                                               # noqa: E402
from ringupdater import journal, ringscreen, runner, texts  # noqa: E402  (runner: its own tables, compared here)
from ringupdater.ringscreen import RingFacts, RingScreen    # noqa: E402

PASS, FAIL = [0], []
KEY = "EE01"
KNOWN = knownbuilds.KNOWN
OFFERED = {"r09": ("v11", "h1", "stock"), "r12": ("r12h1", "r12g2", "stock")}
STATE = {"free": "new", "check_first": "05_pending", "busy": "05_pending", "blocked": "unexpected",
         "holding": "stopped_after_02"}


def check(cond, what):
    if cond:
        PASS[0] += 1
    else:
        FAIL.append(what)
        print("FAIL:", what, flush=True)


def status(cls="free", target=None, key=KEY):
    """A JournalStatus; `target` = the key of the build the journal names (or its whole target value)."""
    if isinstance(target, str):
        target = {"build": target}
    return journal.JournalStatus(key, "", STATE[cls], cls, None, {"target": target}, None)


FREE = status()


def ring(model="r12", exact=None, guess=None, *, name=None, key=KEY, battery=(84, True), **over):
    """The facts of a supported ring; `exact` / `guess` = build keys (neither: not recognised)."""
    m = models.MODELS[model]
    build = KNOWN[model][exact or guess or "stock"]
    f = RingFacts(key, model, f"{model.upper()}_{key}" if name is None else name,
                  {"type": "identity", "hardware": m.hardware, "firmware": build.dis_firmware, "model": model,
                   "supported": True}, True, KNOWN[model][exact] if exact else None,
                  KNOWN[model][guess] if guess else None, battery)
    return dataclasses.replace(f, **over)


def refused(model, hw=None, fw=None, message=None, **identity):
    m = models.MODELS[model]
    return RingFacts(KEY, None, "", dict({"type": "identity", "hardware": m.hardware if hw is None else hw,
                                          "firmware": m.firmware[0] if fw is None else fw, "model": model,
                                          "supported": False}, **identity), False, refused=message)


def opened(facts, st=FREE, base=None, **typed):
    """A RingScreen that shows `facts`, with `base` picked and the texts typed (the greeting first)."""
    s = RingScreen()
    s.open(facts, st)
    if base is not None and s.view(st, False).selected != base:
        assert s.choose(base), (facts, base)
    for kind, text in typed.items():
        assert s.write(kind, text), (facts, base, kind)
    return s


def mid(message):
    return message.id if message is not None else None


def typed(view):
    return {f.kind: f.text for f in view.fields}


def notes(view):
    return {f.kind: mid(f.note) for f in view.fields}


def errors(view):
    return {f.kind: mid(f.error) for f in view.fields}


# ------------------------------------------------------------------------------------------ the target
def test_targets():
    for model, base, given, want, made in (
            ("r09", "v11", {}, "v11", {}), ("r09", "v11", {"name": ""}, "v11", {}),
            ("r09", "v11", {"name": "Bob"}, "v11-named", {"name": "Bob"}),
            ("r09", "h1", {}, "h1", {}), ("r09", "stock", {}, "stock", {}),
            ("r12", "r12h1", {}, "r12h1", {}), ("r12", "r12h1", {"name": "Bob"}, "r12h1-named", {"name": "Bob"}),
            ("r12", "r12g2", {}, "r12g2", {"greeting": "HELLO"}),
            ("r12", "r12g2", {"greeting": "HELLO", "name": ""}, "r12g2", {"greeting": "HELLO"}),
            ("r12", "r12g2", {"greeting": "HI"}, "r12g2-text", {"greeting": "HI"}),
            ("r12", "r12g2", {"name": "Bob"}, "r12g2-named", {"greeting": "HELLO", "name": "Bob"}),
            ("r12", "r12g2", {"greeting": "HELL0", "name": "Bob"}, "r12g2-named", {"greeting": "HELLO",
                                                                                    "name": "Bob"}),
            ("r12", "r12g2", {"greeting": "HI", "name": "Bob"}, "r12g2-text-named", {"greeting": "HI", "name": "Bob"}),
            ("r12", "stock", {}, "stock", {})):
        t = opened(ring(model, guess="v10-named" if model == "r09" else "r12h1-named"), FREE, base, **given).target()
        check(t.key == want, f"target {model} {base} {given}: {t.key}")
        check(ringscreen.build_texts(model, t) == made, f"build texts of {want}: {ringscreen.build_texts(model, t)}")
    # a text belongs to its field: what the other choice was given counts for nothing here
    s = opened(ring("r12", "r12u1"), FREE, "r12g2", greeting="HI", name="Bob")
    s.choose("r12h1")
    check((s.target().key, dict(s.target().texts)) == ("r12h1-named", {"name": "Bob"}), "r12h1 takes no greeting")
    s.choose("stock")
    check((s.target().key, dict(s.target().texts)) == ("stock", {}), "the original firmware takes no text")
    check(not s.choose("v11") and not s.choose("r12u1") and not s.choose(None) and s.target().key == "stock",
          "another model's build, one that is not offered and none cannot be picked")


def test_tables():
    """Every target the screen can give is one the runner can build and check (its own tables)."""
    check(dict(knownbuilds.OFFER_ORDER) == OFFERED, "the base choices")
    fields = {(m, b): ringscreen.text_fields(m, b) for m, bases in OFFERED.items() for b in bases}
    check(fields == {("r09", "v11"): ("name",), ("r09", "h1"): (), ("r09", "stock"): (), ("r12", "r12h1"): ("name",),
                     ("r12", "r12g2"): ("greeting", "name"), ("r12", "stock"): ()},
          f"the text fields of each choice, top to bottom: {fields}")
    check(set(ringscreen.CHOICE_TEXT_ID) == set(fields), "a label for each choice")
    for model, kinds in runner.MODEL_TEXTS.items():
        check(set(kinds) == {s.kind for s in knownbuilds.TEXT_SLOTS[model]} == {k for (m, _), f in fields.items()
                                                                              if m == model for k in f},
              f"{model}: the kinds of text build.py takes are the fields'")
    for (model, base), kinds in fields.items():
        for name in ("", "Bob"):
            for greeting in ("HELLO", "HI"):
                given = {k: t for k, t in (("greeting", greeting), ("name", name)) if k in kinds}
                k = opened(ring(model, guess="v10-named" if model == "r09" else "r12h1-named"), FREE, base,
                           **given).target().key
                b = KNOWN[model][k]
                check(b.offered and (k == "stock" or k in runner.BUILD_STEP), f"{k}: offered, with a build step")
                check(runner.TEXT_PARENT.get(k) == (b.parent if b.texts else None), f"{k}: E4 parent")
                check(set(b.texts) <= set(kinds), f"{k}: its texts have fields")
    # the tables are read when asked: a build marked or a recommendation changed later counts at once
    saved = knownbuilds.RECOMMENDED
    knownbuilds.RECOMMENDED = MappingProxyType({"r09": "h1", "r12": "stock"})
    try:
        v = opened(ring("r09", "u1")).view(FREE, False)
    finally:
        knownbuilds.RECOMMENDED = saved
    check(v.selected == "h1" and [c.build for c in v.choices if c.recommended] == ["h1"], "knownbuilds is asked late")


def test_default_greeting():
    """The ring stores 7-segment cells: a greeting with the bytes of HELLO is the published r12g2, any other one is a
    text build. The bytes are runner.slot_text's, the encoder of the E4 gates."""
    for text in ("HELLO", "", "HELLO ", "HELL0", "HeLLO", "HELLO" + " " * 11):
        check(opened(ring("r12", "r12u1"), FREE, "r12g2", greeting=text).target().key == "r12g2",
              f"greeting {text!r} is the published r12g2")
    hello = runner.slot_text("r12", "greeting", "HELLO")
    for text in ("HELLO ", "HELL0", "HeLLO", "HI", " HELLO", "HELLO 1", "hello", "HELL", "\u20ac", "HELLO!",
                 "HELLO" + " " * 11, "HELLO" + " " * 12):
        try:
            same = runner.slot_text("r12", "greeting", text) == hello
        except ValueError:                                # cannot be shown, or too long: its error says so
            same = False
        got = opened(ring("r12", "r12u1"), FREE, "r12g2", greeting=text).target().key
        check(got == ("r12g2" if same else "r12g2-text"), f"greeting {text!r}: {got}, same bytes {same}")


def test_target_fixed():
    """S7: the approved Target is the installed one, whatever is typed or picked afterwards."""
    s = opened(ring("r12", "r12u1"), FREE, "r12g2", greeting="HI", name="Bob")
    t = s.target()
    s.write("greeting", "HO")
    s.write("name", "")
    s.choose("stock")
    check(t.key == "r12g2-text-named" and dict(t.texts) == {"greeting": "HI", "name": "Bob"}, f"fixed: {t}")
    for change in (lambda: t.texts.update(name="x"), lambda: t.texts.__setitem__("name", "x"),
                   lambda: setattr(t, "key", "stock")):
        try:
            change()
            check(False, "a Target is read only")
        except (AttributeError, TypeError):
            check(True, "")


# ------------------------------------------------------------------------------------------ texts: errors and notes
def test_text_errors():
    def error(model, base, kind, text):
        v = opened(ring(model, guess="v10-named" if model == "r09" else "r12h1-named"), FREE, base,
                   **{kind: text}).view(FREE, False)
        m = next(f.error for f in v.fields if f.kind == kind)
        check(v.install_reason == m and v.install_enabled is (m is None), f"{model} {kind} {text!r}: its error greys")
        check(m is None or "{" not in texts.render(m), f"{model} {kind} {text!r}: the message renders")
        return m
    for model, base, most, other in (("r09", "v11", 15, "R12"), ("r12", "r12h1", 19, "R09"),
                                     ("r12", "r12g2", 19, "R09")):
        for name, want in (("", None), ("My Ring", None), (" A ", None), ("x" * most, None),
                           ("x" * (most + 1), "text.name_length"), ("x" * 70, "text.name_length"),
                           ("caf\u00e9", "text.name_chars"),
                           ("a\tb", "text.name_chars"), ("   ", "text.name_blank"),
                           ("my colmi ring", "text.name_model"),
                           ("Colmi R1", "text.name_model"), ("Ring 2", "text.name_model"),
                           ("Blue " + other, "text.name_model"), ("Blue " + model.upper(), None),
                           (model.upper() + "_12ab", "text.name_model"), (other + "_12AB", "text.name_model"),
                           ("50%", "text.name_percent" if model == "r12" else None)):
            m = error(model, base, "name", name)
            check(mid(m) == want, f"{model} name {name!r}: {m}")
            if want == "text.name_length":
                check(dict(m.fields) == {"most": most}, f"{model}: the message says 1 to {most}")
        words, factory = ringscreen.NAME_REFUSED[model]
        for w in words.split(", ") + ["COLMI R1", "COLMI Ring", "RING 2", factory]:
            check(models.name_problem(model, w) == "model", f"{model}: the message's word {w} is refused")
    for text, want in (("x" * 17, "text.greeting_length"), ("HI 2026", None), ("    ", "text.greeting_blank"),
                       (" -- ", None), ("HELLO!w", "text.greeting_chars"), ("HI \u20ac", "text.greeting_chars")):
        m = error("r12", "r12g2", "greeting", text)
        check(mid(m) == want, f"greeting {text!r}: {m}")
        if text == "HELLO!w":
            check(dict(m.fields)["chars"] == "!w", "greeting: the bad characters are named")
    check(mid(error("r12", "r12g2", "greeting", "")) == "text.greeting_length", "an emptied greeting")
    # the rule child_args asks too (E4): a text the model does not take is a mistake of the caller
    for args in (("greeting", "HI", "r09"), ("other", "HI", "r12"), ("name", None, "r12"), ("name", "A", None)):
        try:
            ringscreen.text_problem(*args)
            check(False, f"text_problem refuses {args}")
        except ValueError:
            check(True, "")


def test_notes():
    """The line under each text field: only what the header and the advertised name settle is said as a fact."""
    any_of = "r12g2-text-named"                           # the guess for r12g2 with a name, a greeting or both
    for model, kind, text, base, exact, guess, name, want in (
            ("r09", "name", "", "v11", "v11", None, "COLMI Ring 2", "note.name_add"),
            ("r09", "name", "", "v11", None, "v11-named", "Blue Band", "note.name_removed"),
            ("r09", "name", "", "v11", None, "v10-named", "Blue Band", "note.name_removed"),
            ("r09", "name", "", "v11", None, "v11-named", "", "note.name_removed"),
            ("r09", "name", "", "v11", None, "v11-named", "R09_EE01", None),
            ("r09", "name", "", "v11", "stock", None, "COLMI Ring 2", None),
            ("r09", "name", "", "v11", None, None, "", None),
            ("r09", "name", "Nimbus", "v11", None, "v11-named", "Blue Band", None),
            ("r12", "name", "", "r12h1", "r12h1", None, "R12_EE01", "note.name_add"),
            ("r12", "name", "", "r12g2", "r12h1", None, "R12_EE01", None),
            ("r12", "name", "", "r12h1", None, "r12h1-named", "Blue R12", "note.name_removed"),
            ("r12", "name", "", "r12g2", None, "r12h1-named", "Blue R12", "note.name_removed"),
            ("r12", "name", "", "r12g2", "r12g2", None, "R12_EE01", "note.name_add"),
            ("r12", "name", "", "r12g2", None, any_of, "Blue R12", "note.name_removed"),
            ("r12", "name", "", "r12g2", None, any_of, "COLMI R12_EE01", None),
            ("r12", "name", "", "r12g2", None, any_of, "", "note.name_maybe"),
            ("r12", "greeting", "HELLO", "r12g2", "r12g2", None, "R12_EE01", "note.greeting_change"),
            ("r12", "greeting", "HELL0", "r12g2", "r12g2", None, "R12_EE01", "note.greeting_change"),
            ("r12", "greeting", "HELLO", "r12g2", "r12g2-orig", None, "R12_EE01", "note.greeting_replaced"),
            ("r12", "greeting", "HELLO", "r12g2", None, any_of, "COLMI R12_EE01", "note.greeting_replaced"),
            ("r12", "greeting", "HELLO", "r12g2", None, any_of, "Blue R12", "note.greeting_maybe"),
            ("r12", "greeting", "HELLO", "r12g2", None, any_of, "", "note.greeting_maybe"),
            ("r12", "greeting", "HI", "r12g2", None, any_of, "Blue R12", None),
            ("r12", "greeting", "HELLO", "r12g2", "r12h1", None, "R12_EE01", None),
            ("r12", "greeting", "HELLO", "r12g2", None, "r12h1-named", "Blue R12", None)):
        facts = ring(model, exact, guess, name=name)
        got = next(f.note for f in opened(facts, FREE, base, **{kind: text}).view(FREE, False).fields
                   if f.kind == kind)
        check(mid(got) == want, f"note {kind} {text!r} on {exact or guess} {name!r}: {got}")
        check(got is None or "{" not in texts.render(got), "the note renders")
    # the firmware line says no more than the header: a guess that stands for several builds shows its own words
    for facts, want in ((ring("r12", guess=any_of), ("fw.guess", "r12g2 with a custom name or greeting")),
                        (ring("r12", guess="r12h1-named"), ("fw.guess", "r12h1 with a custom name")),
                        (ring("r12", "r12g2-orig"), ("fw.build", "r12g2 with a greeting")),
                        (ring("r12"), ("fw.not_recognised", None))):
        m = opened(facts).view(FREE, False).firmware_label
        check((m.id, dict(m.fields).get("current")) == want, f"firmware line: {m}")


def test_fields():
    """Several fields: what is typed belongs to its kind and stays when the choice changes; an error in any field of
    the choice stops Install."""
    s = opened(ring("r12", "r12u1"))
    v = s.view(FREE, False)
    check(v.selected == "r12h1" and typed(v) == {"name": ""}, f"r12h1: {v.fields}")
    check(not s.write("greeting", "HI") and not s.write("other", "HI") and not s.write("name", None) and
          s.view(FREE, False) == v, "a text the choice has no field for, or that is no text, changes nothing")
    s.write("name", "Blue R12")
    check(s.choose("r12g2"), "r12g2 can be picked")
    v = s.view(FREE, False)
    check(typed(v) == {"greeting": "HELLO", "name": "Blue R12"} and v.install_enabled, f"kept for r12g2: {v.fields}")
    s.write("greeting", "HI!")
    v = s.view(FREE, False)
    check(errors(v) == {"greeting": "text.greeting_chars", "name": None} and not v.install_enabled and
          mid(v.install_reason) == "text.greeting_chars", f"only its own error: {v.fields}")
    s.choose("r12h1")
    v = s.view(FREE, False)
    check(typed(v) == {"name": "Blue R12"} and v.install_enabled, "r12h1 does not care about the greeting")
    s.write("name", "Blue R09")
    s.choose("r12g2")
    v = s.view(FREE, False)
    check(errors(v) == {"greeting": "text.greeting_chars", "name": "text.name_model"} and not v.install_enabled,
          f"both errors: {v.fields}")
    s.write("greeting", "HI")
    v = s.view(FREE, False)
    check(not v.install_enabled and mid(v.install_reason) == "text.name_model", "an error in the second field stops it")
    s.choose("stock")
    check(s.view(FREE, False).fields == () and not s.write("name", "Bob"), "the original firmware has no field")
    s = opened(ring("r12", "r12u1"), name="x" * 200)
    check(typed(s.view(FREE, False)) == {"name": "x" * 64}, "no more than 64 characters are kept")


# ------------------------------------------------------------------------------------------ why Install is grey
def test_grey():
    """The first reason that applies, in the plan's order."""
    def grey(facts, st=FREE, damaged=False, **given):
        v = opened(facts, st, "r12h1" if facts.model == "r12" else "v11", **given).view(st, damaged)
        check(v.install_enabled is (v.install_reason is None), "Install is on exactly without a reason")
        return mid(v.install_reason)
    base = ring("r12", "stock")
    late = dict(battery=(84, False))                      # a reason that comes after the journal
    no_receiver = dataclasses.replace(KNOWN["r12"]["stock"], proven_receiver=False)
    for facts, st, damaged, want in (
            (base, FREE, False, None), (base, FREE, True, "grey.damaged"),
            (base, status("check_first"), False, "grey.check_first"),
            (base, status("busy"), False, "grey.check_first"), (base, status("blocked"), False, "grey.unexpected"),
            (base, status("holding"), False, None),
            (base, dataclasses.replace(FREE, cls="a new class"), False, "grey.check_first"),
            (ring("r12"), FREE, False, "grey.not_recognised"),
            (ring("r12", exact=None, guess="r12h1-named"), FREE, False, None),
            (dataclasses.replace(base, exact=no_receiver), FREE, False, "grey.not_proven"),
            (dataclasses.replace(base, exact=None, guess=no_receiver), FREE, False, "grey.not_proven"),
            (ring("r12", "stock", battery=(84, False)), FREE, False, "grey.not_charging"),
            (ring("r12", "stock", battery=(19, True)), FREE, False, "grey.low_battery"),
            (ring("r12", "stock", battery=(20, True)), FREE, False, None),
            (ring("r12", "stock", battery=(99, False)), FREE, False, "grey.not_charging"),
            (ring("r12", "stock", battery=(100, False)), FREE, False, None),            # decision 6: the tick
            (ring("r12", "stock", battery=(100, True)), FREE, False, None),
            (ring("r12", "stock", battery=None), FREE, False, None),
            (ring("r12", "r12h1"), FREE, False, "grey.same"),
            (base, status("blocked"), True, "grey.damaged"),
            (ring("r12", "stock", **late), status("check_first"), False, "grey.check_first"),
            (ring("r12", "stock", **late), status("blocked"), False, "grey.unexpected"),
            (dataclasses.replace(base, identity=dict(base.identity, supported=False)), FREE, False, "grey.fw_unknown")):
        got = grey(facts, st, damaged)
        check(got == want, f"grey {facts.build and facts.build.key} {facts.battery} {st.cls} {damaged}: {got}")
    check(grey(base, name="R09 x") == "text.name_model" and grey(ring("r12", "stock", **late), name="R09 x") ==
          "grey.not_charging", "a text error comes last")
    check(ringscreen.needs_charger_tick(None) and ringscreen.needs_charger_tick((100, False)) and
          not ringscreen.needs_charger_tick((99, False)) and not ringscreen.needs_charger_tick((100, True)),
          "decision 6")


def test_same_firmware():
    """What the ring runs now: closed, except a choice with a text. Its Install waits for a different text."""
    for model, build in (("r09", "h1"), ("r09", "stock"), ("r12", "stock")):
        s = opened(ring(model, build))
        v = s.view(FREE, False)
        c = next(c for c in v.choices if c.build == build)
        check(not c.enabled and mid(c.reason) == "grey.same" and v.selected == knownbuilds.RECOMMENDED[model],
              f"{model} runs {build}: closed, another selected ({v.selected})")
        check(not s.choose(build) and s.view(FREE, False) == v, f"{model} runs {build}: it cannot be picked")
    for model, base, kind, own, default in (("r09", "v11", "name", "Nimbus", ""),
                                            ("r12", "r12h1", "name", "Nimbus", ""),
                                            ("r12", "r12g2", "greeting", "HI", "HELLO"),
                                            ("r12", "r12g2", "name", "Nimbus", "")):
        s = opened(ring(model, base), FREE, base)
        v = s.view(FREE, False)
        c = next(c for c in v.choices if c.build == base)
        check(c.enabled and c.reason is None, f"{model} runs {base}: it can be picked for another text")
        check(typed(v)[kind] == default and mid(v.install_reason) == "grey.same",
              f"{model} {base}: grey while unchanged")
        s.write(kind, own)
        check(s.view(FREE, False).install_enabled, f"{model} {base}: a different {kind} can be installed")
        s.write(kind, default)
        check(mid(s.view(FREE, False).install_reason) == "grey.same", f"{model} {base}: and back to grey")
    check(mid(opened(ring("r12", "r12g2"), FREE, "r12g2", greeting="HELLO ").view(FREE, False).install_reason) ==
          "grey.same", "r12g2 runs HELLO: 'HELLO ' changes nothing")
    check(all(c.enabled for c in opened(ring("r12", guess="r12h1-named")).view(FREE, False).choices),
          "a guess closes nothing")


# ------------------------------------------------------------------------------------------ which choice is selected
def test_interrupted():
    """A holding journal: the firmware that was being sent is selected, and only its Install says Start again, where a
    restart is proven (decision 3)."""
    want = {"r12": {"stock": "stock", "r12h1": "r12h1", "r12h1-named": "r12h1", "r12g2": "r12g2",
                    "r12g2-text": "r12g2", "r12g2-named": "r12g2", "r12g2-text-named": "r12g2"},
            "r09": {"stock": "stock", "h1": "h1", "v11": "v11", "v11-named": "v11"}}
    for model, best, running in (("r12", "r12h1", "r12u1"), ("r09", "v11", "u1")):
        for target in list(KNOWN[model]) + ["nosuch", {"length": 1}, {"build": None}, None]:
            st = status("holding", target)
            s = opened(ring(model, running), st)
            v = s.view(st, False)
            base = want[model].get(target) if isinstance(target, str) else None
            check(v.selected == (base or best), f"{model} holding {target}: {v.selected}")
            check(mid(v.notice) == ("notice.holding_restart" if model == "r12" else "notice.holding_r09") and
                  not v.can_check, f"{model} holding: {v.notice}")
            for b in OFFERED[model]:
                s.choose(b)
                label = s.view(st, False).install_label
                again = model == "r12" and (b == base or not isinstance(target, str))   # none named: any may be it
                check(label == ("start_again" if again else "install"), f"{model} holding {target}, {b}: {label}")
            check(opened(ring(model, running), status("free", target)).view(FREE, False).selected == best,
                  f"{model} {target}: an update that ended selects nothing")
    # what was being sent runs already: closed, so the recommended one
    st = status("holding", "stock")
    check(opened(ring("r12", "stock"), st).view(st, False).selected == "r12h1", "an interrupted base that is closed")
    # nothing recommended is open: the first open one
    saved = knownbuilds.RECOMMENDED
    knownbuilds.RECOMMENDED = MappingProxyType({"r09": "h1", "r12": "stock"})
    try:
        check(opened(ring("r12", "stock")).view(FREE, False).selected == "r12h1" and
              opened(ring("r09", "h1")).view(FREE, False).selected == "v11", "the first open choice")
    finally:
        knownbuilds.RECOMMENDED = saved


def test_keep():
    """Try again and Start again: the same ring gets its choice and texts back, once."""
    both = {"greeting": "HI!", "name": "Blue R12"}
    here = ring("r12", "r12u1")

    def kept():
        s = opened(here, FREE, "r12g2", **both)
        s.leave(remember=True)
        return s
    s = kept()
    s.open(here, FREE)
    v = s.view(FREE, False)
    check(v.selected == "r12g2" and typed(v) == both and errors(v)["greeting"] == "text.greeting_chars",
          f"the choice, the texts and their errors come back: {v.selected} {v.fields}")
    s.leave()
    s.open(here, FREE)
    v = s.view(FREE, False)
    check(v.selected == "r12h1" and typed(v) == {"name": ""}, "used up: the next ring starts fresh")
    s = kept()                                            # Try again, no ring found, Find my ring
    s.leave()
    s.open(here, FREE)
    check(typed(s.view(FREE, False)) == both, "a ring that was not found in between changes nothing")
    s = kept()
    s.forget()
    s.open(here, FREE)
    check(s.view(FREE, False).selected == "r12h1", "forget: nothing comes back")
    # another ring never gets them, and uses the memory up
    for other in (ring("r12", "r12u1", key="EE02"), ring("r09", "u1"), refused("r12")):
        s = kept()
        s.open(other, FREE)
        v = s.view(FREE, False)
        check(not v.fields or typed(v) == {"name": ""}, f"another ring gets no text: {other.key} {v.fields}")
        check(v.selected in (None, "r12h1", "v11"), f"another ring gets no choice: {v.selected}")
        if other.supported:
            check(not v.fields[0].error and s.target().key == v.selected, "nor its target")
        s.leave()
        s.open(here, FREE)
        check(s.view(FREE, False).selected == "r12h1", "and the memory is used up")
    # the kept choice beats the interrupted send; one that is closed now gives the recommended one, not that send
    st = status("holding", "stock")
    s = kept()
    s.open(here, st)
    v = s.view(st, False)
    check(v.selected == "r12g2" and v.install_label == "install", f"kept before interrupted: {v.selected}")
    s = opened(here, FREE, "stock")
    s.leave(remember=True)
    s.open(ring("r12", "stock"), status("holding", "r12g2"))
    check(s.view(FREE, False).selected == "r12h1", "a kept choice that is closed: the recommended one")
    # nothing on screen: nothing to remember, and what was remembered before goes
    s = kept()
    s.leave()
    s.leave(remember=True)
    s.open(here, FREE)
    check(s.view(FREE, False).selected == "r12h1", "leave without a ring remembers nothing")
    s = kept()
    s.open(refused("r12"), FREE)
    s.leave(remember=True)
    s.open(here, FREE)
    check(s.view(FREE, False).selected == "r12h1", "nor with a refused ring")
    # a ring that comes after another without Try again starts empty
    s = opened(here, FREE, "r12g2", **both)
    s.open(ring("r12", "r12u1", key="EE02"), FREE)
    check(typed(s.view(FREE, False)) == {"name": ""}, "another ring starts empty")


# ------------------------------------------------------------------------------------------ the rest of the view
def test_view():
    for cls, notice, can_check in (("free", None, False), ("holding", "notice.holding_restart", False),
                                   ("check_first", "notice.check_first", True), ("busy", "notice.check_first", True),
                                   ("blocked", "notice.unexpected", True)):
        v = opened(ring("r12", "r12u1")).view(status(cls), False)
        check(mid(v.notice) == notice and v.can_check is can_check, f"{cls}: {v.notice} {v.can_check}")
    v = opened(ring("r09", "stock", name="COLMI Ring 2")).view(FREE, False)
    check((v.model, v.name, v.key, v.hardware, v.hardware_ok, v.firmware, v.battery, v.minutes, v.install_label) ==
          ("r09", "COLMI Ring 2", KEY, models.R09.hardware, True, models.R09.firmware[0], (84, True), 13, "install"),
          f"what was read: {v}")
    check([(c.build, c.recommended, c.text_kinds) for c in v.choices] ==
          [("v11", True, ("name",)), ("h1", False, ()), ("stock", False, ())], "the R09 choices")
    # view() changes nothing: any status, twice, in between, the same answers
    s = opened(ring("r12", "r12u1"), FREE, "r12g2", greeting="HI", name="Bob")
    first, t = s.view(FREE, False), s.target()
    for st in (status("holding", "stock"), status("blocked"), FREE):
        check(s.view(st, True) == s.view(st, True) and s.target() == t, f"view twice, {st.cls}")
    check(s.view(FREE, False) == first, "and the view is the one from before")
    s = opened(ring("r12", "r12u1"))
    s.view(status("holding", "stock"), False)
    check(s.target().key == "r12h1" and s.view(FREE, False).selected == "r12h1",
          "a journal that changes while the ring is on screen does not move the choice")


def test_refused():
    """A refused ring: what was read, why, and nothing to pick."""
    long_hw = "X" * 80
    no_model = {"hardware": models.R12.hardware, "firmware": models.R12.firmware[0]}
    for facts, model, fw, reason in (
            (refused("r09", fw=models.R09.shown_only[0]), "r09", models.R09.shown_only[0], "grey.factory_r09"),
            (refused("r12", fw=models.R12.shown_only[0]), "r12", models.R12.shown_only[0], "grey.fw_shown_only"),
            (refused("r12", fw="RT11CR_1.00.07_240101"), "r12", "RT11CR_1.00.07_240101", "grey.fw_unknown"),
            (refused("r09", hw="RT09_V3.1"), None, models.R09.firmware[0], "grey.hardware"),
            (refused("r09", hw=long_hw), None, models.R09.firmware[0], "grey.hardware"),
            (dataclasses.replace(refused("r12"), identity=no_model), None, models.R12.firmware[0], "grey.hardware"),
            (refused("r12", fw=""), "r12", None, "grey.fw_unknown"),
            (refused("r12", message=texts.msg("grey.layout")), "r12", models.R12.firmware[0], "grey.layout")):
        s = opened(facts)
        v = s.view(FREE, False)
        check(v.model == model and v.hardware_ok is (model is not None), f"refused: the model {v.model}")
        check((v.firmware_label.id, dict(v.firmware_label.fields).get("current")) == (
            ("fw.build", fw) if fw else ("fw.unknown", None)), f"refused: the firmware read {v.firmware_label}")
        check(v.choices == () and v.fields == () and v.selected is None and not v.install_enabled and v.minutes == 0,
              "refused: nothing to install")
        check(mid(v.install_reason) == reason, f"refused: {v.install_reason}")
        check(not s.choose("stock") and not s.write("name", "Bob") and s.view(FREE, False) == v, "refused: no choice")
        if facts.identity["hardware"] == long_hw:
            check(len(v.hardware) == 64 and dict(v.install_reason.fields)["hardware"] == long_hw,
                  "the row shows 64 characters, the reason what was read")
    v = opened(refused("r12")).view(status("blocked"), False)
    check(v.can_check and mid(v.notice) == "notice.unexpected", "refused: its journal still counts")


def main():
    for t in (test_targets, test_tables, test_default_greeting, test_target_fixed, test_text_errors, test_notes,
              test_fields, test_grey, test_same_firmware, test_interrupted, test_keep, test_view, test_refused):
        try:
            t()
        except Exception as ex:                           # a crashed test is a failure, the others still run
            import traceback
            traceback.print_exc()
            check(False, f"{t.__name__} raised {type(ex).__name__}: {ex}")
    try:
        fakebleak.assert_clean()
        check(True, "")
    except AssertionError as ex:
        check(False, f"guard: {ex}")
    print(f"test_ringscreen: {PASS[0]} passed, {len(FAIL)} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
