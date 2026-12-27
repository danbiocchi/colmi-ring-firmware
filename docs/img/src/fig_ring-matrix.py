"""Support checklist for every Colmi ring: docs/img/ring-matrix.svg.

Everything drawn is read from rings/rings.json at build time, so the figure always matches the data. rings.json in
turn cites the proof for each done step (README.md, docs 05, 16-20, CHANGELOG.md, build.py) and the public sources
for every model and board.

- One row per board (one hardware string), grouped by model; the model name is drawn once, on its first board.
- A board whose "hardware" is null is drawn as "hardware string unknown" (no public source quotes it).
- One column per checklist step, numbered from rings.json "steps"; the short headers below abbreviate the step
  titles, and the legend line under the grid gives each full title.
- Cells: green check = state "done"; amber half circle = "partial" (on the R12: emulator tests and the on-ring
  read-back of r12h1/r12g2, see the notes in rings.json); grey empty circle = "todo"; "n/a" = "n/a".
- The pill at the end of each row counts the "done" steps out of the number of steps.
- Highlighted rows: boards whose "this_repo" is "done" (green) or "partial" (amber).
- An amber * after a model name marks "on_colmi_store": false (the model was not on Colmi's store when checked).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RINGS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(HERE))), "rings", "rings.json")

W = 960
RIGHT = W - k.PAD
ROW = 30
X_MODEL = k.PAD
X_HW = 132
X_STEPS = 294
PILL_W = 64                       # widest pill, "10/10" at 13 px mono
X_STEPS_END = RIGHT - PILL_W - 10
SHORT = {"hw": "Hardware", "stock": "Stock file", "mapped": "Code mapped", "invented": "Invented data",
         "security": "Security", "hardened": "Hardened", "honest": "Honest data", "emulator": "Emulator",
         "ring": "On a ring", "build": "build.py"}
HEAD_ANGLE = -40
HEAD_SIZE = 13


def _partial(cx, cy, r=6.5):
    """Amber circle, left half filled."""
    half = "M%s,%s A%s,%s 0 0 0 %s,%s Z" % (k._n(cx), k._n(cy - r), k._n(r), k._n(r), k._n(cx), k._n(cy + r))
    return k.circle(cx, cy, r, None, k.AMBER, 1.6) + k.path(half, k.AMBER)


def _todo(cx, cy):
    return k.circle(cx, cy, 4.5, None, k.MUTED, 1.3, opacity=0.55)


def _cell(cx, cy, state):
    if state == "done":
        return k.check(cx, cy, 15)
    if state == "partial":
        return _partial(cx, cy)
    if state == "n/a":
        return k.text(cx, cy + 4.5, "n/a", 12, k.MUTED, anchor="middle", max_width=46)
    return _todo(cx, cy)


def _count(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def build(data):
    steps = data["steps"]
    nsteps = len(steps)
    step_w = (X_STEPS_END - X_STEPS) / nsteps
    models = data["models"]
    rows = [(m, b, i, len(m["boards"])) for m in models for i, b in enumerate(m["boards"])]
    done = [(m, b) for m, b, _, _ in rows if b["this_repo"] == "done"]
    part = [(m, b) for m, b, _, _ in rows if b["this_repo"] == "partial"]
    rest = len(rows) - len(done) - len(part)

    body = []
    # ---- column headers: rotated short names, numbers on the line just above the grid
    head_h = int(max(k.text_width(SHORT[s["id"]], HEAD_SIZE) for s in steps) * 0.65) + 34
    grid_top = k.TOP + head_h
    num_y = grid_top - 10
    for n, s in enumerate(steps):
        cx = X_STEPS + step_w * (n + 0.5)
        body.append(k.text(cx, num_y, str(s["n"]), 13, k.TEXT, "bold", "middle"))
        mono = s["id"] == "build"
        body.append(k.text(0, 0, SHORT[s["id"]], HEAD_SIZE, k.MUTED, mono=mono,
                           extra='transform="translate(%s,%s) rotate(%d)"' % (k._n(cx - 3), k._n(num_y - 22),
                                                                            HEAD_ANGLE)))
    body.append(k.text(X_MODEL, num_y, "Model", 13, k.MUTED, "600"))
    body.append(k.text(X_HW, num_y, "Hardware string", 13, k.MUTED, "600"))
    body.append(k.text(RIGHT - PILL_W / 2, num_y, "Done", 13, k.MUTED, "600", "middle"))
    body.append(k.line(k.PAD - 8, grid_top, RIGHT + 8, grid_top, k.BORDER))

    # ---- rows
    y = grid_top
    shade = False
    group_top = {}
    for m, b, i, nb in rows:
        if i == 0:
            shade = not shade
            group_top[m["slug"]] = y
        mid = y + ROW / 2
        base = mid + 5
        if shade:
            body.append(k.rect(k.PAD - 8, y, W - 2 * k.PAD + 16, ROW, k.PANEL, None, 0, opacity=0.85))
        if b["this_repo"] in ("done", "partial"):
            col = k.GREEN if b["this_repo"] == "done" else k.AMBER
            body.append(k.rect(k.PAD - 6, y + 2, W - 2 * k.PAD + 12, ROW - 4, col, col, 6, 1,
                               extra='fill-opacity="0.10" stroke-opacity="0.7"'))
        if i == 0:
            mcol = k.PURPLE if m["slug"] == "r12" else k.TEXT
            body.append(k.text(X_MODEL, base, m["name"], 14, mcol, "600", max_width=X_HW - X_MODEL - (24 if nb > 1 else 6)))
            if not m.get("on_colmi_store", True):
                body.append(k.text(X_MODEL + k.text_width(m["name"], 14, bold=True) * 0.92 + 2, base, "*", 14,
                                   k.AMBER, "bold"))
        if nb > 1:   # tree connector: boards indented under their model
            body.append(k.line(X_HW - 14, mid, X_HW - 6, mid, k.BORDER, 1.2))
        if b["hardware"]:
            body.append(k.text(X_HW, base, b["hardware"], 13, k.TEXT, mono=True, max_width=X_STEPS - X_HW - 8))
        else:
            body.append(k.text(X_HW, base, "hardware string unknown", 12, k.MUTED,
                               max_width=X_STEPS - X_HW - 8, extra='font-style="italic"'))
        states = {c["id"]: c["state"] for c in b["checklist"]}
        for n, s in enumerate(steps):
            body.append(_cell(X_STEPS + step_w * (n + 0.5), mid, states.get(s["id"], "todo")))
        ndone = sum(1 for c in b["checklist"] if c["state"] == "done")
        pcol = {"done": k.GREEN, "partial": k.AMBER}.get(b["this_repo"], k.MUTED)
        label = "%d/%d" % (ndone, nsteps)
        pw = k.text_width(label, 13, True) + 22
        p, _ = k.pill(RIGHT - pw, mid - 12, label, pcol, 13, mono=True, filled=b["this_repo"] == "done", h=24)
        body.append(p)
        y += ROW
        if i == nb - 1 and nb > 1:   # vertical stem of the tree connector
            body.append(k.line(X_HW - 14, group_top[m["slug"]] + ROW / 2 + 9, X_HW - 14, y - ROW / 2,
                               k.BORDER, 1.2))
    body.append(k.line(k.PAD - 8, y, RIGHT + 8, y, k.BORDER))

    # ---- cell legend
    ly = y + 30
    x = k.PAD
    for draw, label in ((lambda cx: k.check(cx, ly - 5, 15), "done"),
                        (lambda cx: _partial(cx, ly - 5), "partial"),
                        (lambda cx: _todo(cx, ly - 5), "to do"),
                        (None, "does not apply")):
        if draw:
            body.append(draw(x + 7))
            tx = x + 20
        else:
            body.append(k.text(x + 10, ly, "n/a", 12, k.MUTED, anchor="middle"))
            tx = x + 28
        body.append(k.text(tx, ly, label, 13, k.TEXT))
        x = tx + k.text_width(label, 13) + 24
    hl = "Highlighted: boards this repo builds firmware for"
    body.append(k.text(RIGHT, ly, hl, 13, k.MUTED, anchor="end", max_width=RIGHT - x - 10))

    # ---- step legend: number -> full title, in an aligned grid (numbers right-aligned in a fixed gutter)
    ly += 30
    ncols = 5 if nsteps > 4 else nsteps
    col_w = (RIGHT - k.PAD) / ncols
    num_w = k.text_width(str(nsteps), 13, bold=True)
    for n, s in enumerate(steps):
        x = k.PAD + col_w * (n % ncols)
        yy = ly + 22 * (n // ncols)
        body.append(k.text(x + num_w, yy, str(s["n"]), 13, k.TEXT, "bold", "end"))
        body.append(k.text(x + num_w + 6, yy, s["title"], 13, k.MUTED, max_width=col_w - num_w - 8))
    ly += 22 * ((nsteps - 1) // ncols)

    # ---- notes
    ly += 32
    notes = ["Keyed on the hardware string the ring reports; one model can ship on several boards.",
             "Others' public mods are listed on each ring's page."]
    offstore = [m["name"] for m in models if not m.get("on_colmi_store", True)]
    if offstore:
        notes.append("* Not on Colmi's store when checked (%s): %s." % (data["checked"], " and ".join(offstore)))
    for n_ in notes:
        body.append(k.text(k.PAD, ly, n_, 13, k.AMBER if n_.startswith("*") else k.MUTED,
                           max_width=RIGHT - k.PAD))
        ly += 21

    height = int(ly - 21 + 16 + k.BOTTOM)

    def which(pairs):
        return " (%s)" % ", ".join(m["name"] for m, _ in pairs) if pairs else ""

    subtitle = "%s done%s, %d in progress%s, %d more on the list." % (
        _count(len(done), "board"), which(done), len(part), which(part), rest)
    desc_parts = ["Checklist of %d firmware steps for every known Colmi ring: %s and %s." % (
        nsteps, _count(len(models), "model"), _count(len(rows), "board"))]
    research = [(m, b) for m, b, _, _ in rows if b["this_repo"] == "not started"
                and any(c["id"] != "hw" and c["state"] == "done" for c in b["checklist"])]
    for m, b in done + part + research:
        st = [c["state"] for c in b["checklist"]]
        desc_parts.append("%s %s: %d of %d steps done%s." % (
            m["name"], b["hardware"], st.count("done"), nsteps,
            (", %d partial" % st.count("partial")) if st.count("partial") else ""))
    unknown = sum(1 for _, b, _, _ in rows if not b["hardware"])
    remaining = rest - len(research)
    desc_parts.append("Of the remaining %d boards, %d have a known hardware string and %d do not."
                      % (remaining, remaining - unknown, unknown))
    desc = " ".join(desc_parts)
    svg = k.card(W, height, "Firmware for every Colmi ring", subtitle,
                 "rings/rings.json (checked %s); the proof for each step is on the ring pages in rings/"
                 % data["checked"],
                 "".join(body), accent=k.GREEN, desc=desc,
                 label="%s, %s" % (_count(len(models), "model"), _count(len(rows), "board")))
    return svg, len(rows), height, desc, subtitle


def main(out=None):
    with open(RINGS, encoding="utf-8") as f:
        data = json.load(f)
    svg, nrows, height, desc, subtitle = build(data)
    print("rows %d, height %d" % (nrows, height))
    print("subtitle: %s" % subtitle)
    print("desc: %s" % desc)
    return k.save(svg, out or k.out_path("ring-matrix"))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
