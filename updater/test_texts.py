"""test_texts.py -- every user-facing text (M5). Plain script: exit 0 = pass.

Renders every TEXT id with sample values for its fields; ASCII only, no emojis, short lines, plain words; only
result.done says Done; every OUTCOMES entry names existing ids and runner buttons; every text id the runner can
put on screen exists.
"""
import ast
import os
import re
import string
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("M5_REPO_ROOT") or os.path.dirname(HERE), "tools"))
sys.path.insert(0, HERE)
import fakebleak                                            # noqa: E402

fakebleak.install()
from ringupdater import runner, texts                       # noqa: E402

PASS, FAIL = [0], []
HYPE = ("amazing", "awesome", "blazing", "seamless", "magic", "!", "oops", "uh-oh", "simply")
SAMPLE = {"done": 1234, "total": 5678, "percent": 42, "minutes": 9, "read": 5, "minimum": 30, "need": "Windows 11",
          "found": "Windows 10", "seconds": 12}


def check(cond, what):
    if cond:
        PASS[0] += 1
    else:
        FAIL.append(what)
        print("FAIL:", what)


def fields(fmt):
    return [f for _, f, _, _ in string.Formatter().parse(fmt) if f]


def main():
    for tid, fmt in texts.TEXT.items():
        names = [f.split(":")[0].split("!")[0] for f in fields(fmt)]
        vals = {n: SAMPLE.get(n, "x") for n in names}
        try:
            out = texts.t(tid, **vals)
            check(True, "")
        except (KeyError, ValueError, IndexError) as ex:
            check(False, f"{tid} renders: {ex}")
            continue
        check(out.isascii(), f"{tid}: ASCII only")
        check(not re.search(r"[\U0001F300-\U0001FAFF]", out), f"{tid}: no emoji")
        check(len(out) <= 600, f"{tid}: short ({len(out)})")
        low = out.lower()
        check(not any(h in low for h in HYPE) or tid.startswith("app."), f"{tid}: calm words")
        check(not re.search(r"([0-9A-F]{2}:){3,}", out), f"{tid}: no address")
        if re.search(r"\bdone\.", low) or low.startswith("done"):
            check(tid == "result.done", f"{tid}: only result.done says Done")
        check(not ("broken" in low or "bricked" in low) or tid.startswith("todo."), f"{tid}: never says broken")
    # a missing field raises (the window never shows a raw template)
    try:
        texts.t("progress.send")
        check(False, "a missing field raises")
    except KeyError:
        check(True, "")
    try:
        texts.t("no.such.id")
        check(False, "an unknown id raises")
    except KeyError:
        check(True, "")
    # OUTCOMES
    for oid, o in texts.OUTCOMES.items():
        check(o.what in texts.TEXT, f"{oid}: what id exists")
        check(o.ring_ok == "" or o.ring_ok in texts.TEXT, f"{oid}: ring_ok id exists")
        check(o.todo == "" or o.todo in texts.TEXT, f"{oid}: todo id exists")
        check(all(b in runner.BUTTONS for b in o.buttons), f"{oid}: buttons are runner buttons")
        check(o.success == (oid == "result.done"), f"{oid}: success only for result.done")
        check(oid == "result.done" or o.ring_ok, f"{oid}: every other outcome says whether the ring is OK")
        # review2: no dead end; every result panel has a button that leads on (Copy details / Report do not)
        check(set(o.buttons) & {"try_again", "check_again", "look_again", "start_again", "finish", "back"},
              f"{oid}: a button that leads on ({o.buttons})")
        # decision 3: the R09 holding panel never carries Start again (the runner strips it too)
        check(oid != "result.holding_r09" or "start_again" not in o.buttons, "holding_r09: no Start again")
    for b in runner.BUTTONS:
        check(f"btn.{b}" in texts.TEXT, f"btn.{b} text exists")
    for tk in runner.TICKS:
        check(f"tick.{tk}" in texts.TEXT, f"tick.{tk} text exists")
    # every literal id the runner and its ring screen use exists
    ids, nodes = set(), []
    for name in ("runner.py", "ringscreen.py"):
        with open(os.path.join(HERE, "ringupdater", name), encoding="utf-8") as f:
            nodes += ast.walk(ast.parse(f.read()))
    for node in nodes:
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.fullmatch(
                r"(find|list|details|grey|text|confirm|check|fix|warn|result|reason|notice|blocked|wait|fw|ok|todo|"
                r"choice|tick|button|progress|step|ring|note)\.[a-z0-9_]+", node.value):
            ids.add(node.value)
    ids -= {"check.bin"}                                    # a file name
    ids |= {f"find.bt_denied_{x}" for x in ("windows", "macos", "linux")} | {f"reason.bt_{x}" for x in
                                                                              ("off", "denied", "missing")}
    ids = {i for i in ids if not i.endswith("_")}           # f-string prefixes, expanded above
    check(len([i for i in ids if i.startswith("note.")]) == 6 and {"grey.same", "choice.v11", "text.name_model"} <= ids,
          "the ring screen's ids are looked at")
    for i in sorted(ids):
        check(i in texts.TEXT or i in texts.OUTCOMES, f"runner id {i} has a text")
    for oid in ("result.check_bt", "result.holding_r09"):
        check(oid in texts.OUTCOMES, f"{oid} outcome")
    # helpers
    check(texts.key2("EE01") == "EE:01" and texts.key2("AA:BB:CC:DD:EE:01") == "??:??" and texts.key2(None) ==
          "??:??", "key2 shows two bytes at most")
    lab = texts.ring_label("r12", "EE01")
    check("R12" in lab and "EE:01" in lab and "DD" not in lab, "ring_label")
    check("Ring" in texts.ring_label("x", "EE01"), "ring_label unknown model")
    check(texts.render(texts.Message("progress.send", (("done", 1), ("total", 2)))) == "Sending 1 of 2",
          "render")
    out = texts.render(texts.Message("result.check_stopped", (("reason", "reason.bt_off"),)))
    check("reason." not in out and texts.TEXT["reason.bt_off"] in out, "render resolves a reason id")
    print(f"test_texts: {PASS[0]} passed, {len(FAIL)} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
