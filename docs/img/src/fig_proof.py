"""Method and evidence card for the README: docs/img/proof.svg.

"Checked before it touched a ring": the four steps (read, patch, prove,
verify) and the numbers behind each. Sources (README.md and docs at commit
4cd2e7d):

Method strip
- The four steps and their one-line descriptions: README.md "How it was done
  and how it was checked", items 1-4 (static analysis of the vendor update
  files; patch builders with byte checks; emulator tests in Unicorn;
  read-back on the ring).

Steps 1-2 (read and patch)
- R12 donut: docs/19-r12-audit.md §4, table "Version 2 (current)":
  R09 functions 1,571 (1,570 named); exact / propagated / fuzzy
  1,184 / 142 / 50; reviewed by hand 13 with an address, 4 marked "no
  counterpart"; tiny, not verified 110; none 68; R09 functions with an R12
  address 1,389. So 1,389 + 110 + (68 + 4) = 1,571.
  "None and tiny-unverified mean no confident match, not absent" (§4).
  "0 wrong of 66 matched rows checked" (§4, "How far to trust version 2").
  NOTE: doc 19 §0 says "1,452 of the R09's 1,570 named
  functions". That matches the map's first run (1,453 with an R12 address,
  §4 table), not version 2, so the figure draws the version 2 numbers.
- "103": docs/20-r09-1.0-changes.md §2.0 ("103 lines in --full"); README
  step 2 ("1.0 is 103 lines on top of h1, each with the h1 bytes it
  expects").
- "0 of 48": README step 2 ("no rand() result reaches a stored or sent
  value at any of the 48 call sites"); docs/20-r09-1.0-changes.md §0
  ("[V for all 48 sites, rev2-sites §2]"). Not drawn as "48 -> 0": not every
  stock site feeds a stored or sent value (tools/ref/rev2-sites.md §2,
  class (d) rows).
- "R09 functions matched": doc 19 §4 says none and tiny-unverified mean "no
  confident match, not absent", so the heading does not say "in the R12".

Step 3 (emulator tests)
- "75 / 0", "3,871", "104 + 4,159" (28 allowed, 76 refused), "3,840"
  (256 commands x 15 payloads), "only intended frames differ":
  docs/17-hardening.md §5.1, row test_hardening.py; README step 3.
- "17 / 0", "3,072" legitimate frames identical to stock:
  docs/17-hardening.md §5.1, row test_rxbound.py (u1); README step 3.
- Fuzz "300 x 25" 6E40 and "150 x 20" DE5B sequences, no secret read, no
  fault; every deliberately broken guard, bound and branch checker caught:
  docs/17-hardening.md §5.1, "Reviewer-built checks, run separately (scripts
  and results not published)"; README step 3. Hence the amber pill.
- 1.1 sleep bound: docs/r09-1.1-sleep-hr-fixes.md, B-002 "Tests": N1 1,393
  calls from normal nights, RAM byte-identical to 1.0; B1 294 cases at
  counts 37-45, no write outside the record; "1.0 overruns or faults in 131
  of the same cases". "none had a separate review" (same doc, "In plain
  words"), hence the amber pill.

Step 4 (read-back on the ring)
- R09 and R12 read-back text: README step 4; docs/18-prior-work.md §2.1.
  R12: the phase A read covers the app image; the ROM and system images were
  read after it (docs/19-r12-audit.md, "What came after stage 1", §7 q1).

Limits line
- "boot, watchdog, real flash, Bluetooth timing, races, accuracy":
  docs/20-r09-1.0-changes.md §6.2; README step 3.

Motion: dots run along the arrows of the method strip (order of the steps).
Their resting opacity is 0, so a still frame shows plain arrows.
"""

import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402

W = 960
X0, X1 = k.PAD, W - k.PAD          # 40 .. 920
CW = X1 - X0                       # 880
GAP = 20
LH = 18                            # label line height

STYLE = """
.flow { animation: flow 2.4s ease-in-out infinite; }
.f2 { animation-delay: 0.8s; } .f3 { animation-delay: 1.6s; }
@keyframes flow { 0% { opacity: 0; transform: translateX(0); }
  30% { opacity: 1; } 70% { opacity: 1; }
  100% { opacity: 0; transform: translateX(14px); } }
"""

STEPS = [
    ("1", "Read", "Static analysis of the vendor update files, subsystem by subsystem", k.BLUE),
    ("2", "Patch", "Builders that stop if any expected old byte differs", k.BLUE),
    ("3", "Prove", "The real firmware code runs in an emulator (Unicorn)", k.BLUE),
    ("4", "Verify", "Read-back on the ring, compared with the file", k.GREEN),
]


def heading(y, step, title):
    """Band heading: a step chip and a title. y is the baseline."""
    s, w = k.pill(X0, y - 17, step, k.BLUE, 13)
    s += k.text(X0 + w + 12, y, title, 16, k.TEXT, "bold", max_width=CW - w - 12)
    return s


def method_strip(y):
    bw = (CW - 3 * 28) / 4                  # 199
    bh = 116
    out = []
    for i, (num, name, desc, col) in enumerate(STEPS):
        x = X0 + i * (bw + 28)
        out.append(k.panel(x, y, bw, bh, stroke=col if i == 3 else k.BORDER, fill=k.PANEL))
        out.append(k.circle(x + 30, y + 31, 16, col, None, opacity=0.16))
        out.append(k.circle(x + 30, y + 31, 16, None, col, 1.5))
        out.append(k.text(x + 30, y + 37, num, 16, col, "bold", "middle", mono=True))
        out.append(k.text(x + 56, y + 37, name, 18, k.TEXT, "bold", max_width=bw - 70))
        rows = k.wrap(desc, bw - 32, 13)
        assert len(rows) <= 3, rows
        out.append(k.lines(x + 16, y + 66, rows, 13, LH, fill=k.MUTED, max_width=bw - 32))
        if i < 3:
            ax = x + bw
            out.append(k.arrow(ax + 5, y + bh / 2, ax + 23, y + bh / 2, k.MUTED, 2, 8))
            out.append(k.circle(ax + 5, y + bh / 2, 3, k.BLUE, opacity=0,
                                extra='class="flow f%d"' % (i + 1)))
    return "".join(out), bh


def stat_tile(x, y, w, h, caption, number, color, label, num_size=32, foot=None):
    """Caption (mono, muted), big number, wrapped label, optional muted foot."""
    out = [k.panel(x, y, w, h)]
    out.append(k.text(x + 16, y + 26, caption, 12, k.MUTED, mono=True, max_width=w - 32))
    size = k.fit_size(number, w - 32, num_size, mono=True, bold=True, min_size=20)
    out.append(k.text(x + 16, y + 64, number, size, color, "bold", mono=True, max_width=w - 32))
    rows = k.wrap(label, w - 32, 13)
    bottom = 90 + (len(rows) - 1) * LH + 4
    out.append(k.lines(x + 16, y + 90, rows, 13, LH, fill=k.TEXT, max_width=w - 32))
    if foot:
        frows = k.wrap(foot, w - 32, 12)
        fy = h - 20 - (len(frows) - 1) * 16
        assert fy - 12 >= bottom + 8, (foot, frows)
        out.append(k.lines(x + 16, y + fy, frows, 12, 16, fill=k.MUTED, max_width=w - 32))
        bottom = h - 16
    assert bottom <= h - 12, (label, rows)
    return "".join(out)


def donut_tile(x, y, w, h):
    out = [k.panel(x, y, w, h, stroke=k.PURPLE)]
    cx, cy, r, sw = x + 84, y + 100, 54, 16
    total = 1571
    segs = [(1389, k.PURPLE), (110, k.AMBER), (72, "#484f58")]
    circ = 2 * math.pi * r
    gap = 3
    off = 0.0
    out.append(k.circle(cx, cy, r, None, k.GRID, sw))
    for n, col in segs:
        ln = circ * n / total
        out.append(k.circle(cx, cy, r, None, col, sw, extra=(
            'stroke-dasharray="%s %s" stroke-dashoffset="%s" '
            'transform="rotate(-90 %s %s)"' % (
                k._n(max(ln - gap, 1)), k._n(circ), k._n(-off), k._n(cx), k._n(cy)))))
        off += ln
    out.append(k.text(cx, cy + 4, "1,389", 20, k.TEXT, "bold", "middle", mono=True, max_width=2 * (r - sw)))
    out.append(k.text(cx, cy + 22, "of 1,571", 12, k.MUTED, anchor="middle", max_width=2 * (r - sw)))

    tx = x + 168
    tw = x + w - 16 - tx
    out.append(k.text(x + 16, y + 26, "R12 audit, function map v2", 12, k.MUTED, mono=True, max_width=w - 32))
    out.append(k.text(tx, y + 60, "R09 functions matched", 15, k.TEXT, "bold", max_width=tw))
    rows = [("1,389", "with an R12 address", k.PURPLE),
            ("110", "tiny, not verified", k.AMBER),
            ("72", "no confident match", k.MUTED)]
    for i, (n, lab, col) in enumerate(rows):
        yy = y + 90 + i * 22
        out.append(k.rect(tx, yy - 10, 10, 10, col if col != k.MUTED else "#484f58", None, 2))
        out.append(k.text(tx + 18, yy, n, 13, col if col != k.MUTED else k.TEXT, "bold", mono=True, max_width=48))
        out.append(k.text(tx + 66, yy, lab, 13, k.TEXT, max_width=tw - 66))
    out.append(k.text(tx, y + h - 20, "Hand check: 0 wrong of 66 rows", 12, k.MUTED, max_width=tw))
    return "".join(out)


def arrow_tile(x, y, w, h):
    """0 of the 48 rand call sites reach a stored or sent value in 1.x.
    Not "48 -> 0": in stock not every site feeds data (rev2-sites §2 class (d):
    srand reseeds, an unreachable user, the gated demo-sleep command)."""
    out = [k.panel(x, y, w, h)]
    out.append(k.text(x + 16, y + 26, "rand() call sites", 12, k.MUTED, mono=True, max_width=w - 32))
    out.append(k.text(x + 16, y + 64, "0", 32, k.GREEN, "bold", mono=True))
    out.append(k.text(x + 16 + k.text_width("0", 32, True, True) + 10, y + 64, "of 48", 22, k.TEXT,
                      "bold", mono=True, max_width=w - 32 - 40))
    rows = k.wrap("of the 48 call sites reach a stored or sent value in 1.x", w - 32, 13)
    assert 90 + (len(rows) - 1) * LH + 4 <= h - 36, rows
    out.append(k.lines(x + 16, y + 90, rows, 13, LH, fill=k.TEXT, max_width=w - 32))
    out.append(k.text(x + 16, y + h - 20, "All 48 checked one by one", 12, k.MUTED, max_width=w - 32))
    return "".join(out)


def fuzz_tile(x, y, w, h):
    out = [k.panel(x, y, w, h, stroke=k.AMBER, extra='stroke-dasharray="5 4"')]
    out.append(k.text(x + 16, y + 26, "stateful fuzz", 12, k.MUTED, mono=True, max_width=120))
    p, pw = k.pill(0, 0, "reviewer script, not published", k.AMBER, 12)
    out.append(k.group(p, "translate(%s,%s)" % (k._n(x + w - 14 - pw), k._n(y + 10))))
    half = (w - 32) / 2
    for i, (num, lab) in enumerate([("300 × 25", "6E40 sequences"), ("150 × 20", "DE5B sequences")]):
        xx = x + 16 + i * half
        out.append(k.text(xx, y + 64, num, 26, k.BLUE, "bold", mono=True, max_width=half - 10))
        out.append(k.text(xx, y + 86, lab, 13, k.MUTED, max_width=half - 10))
    out.append(k.check(x + 24, y + 108, 13))
    out.append(k.text(x + 40, y + 113, "No secret read, no fault", 13, k.TEXT, max_width=w - 56))
    out.append(k.check(x + 24, y + 128, 13))
    out.append(k.text(x + 40, y + 133, "Deliberately broken guard, bound and checker all caught",
                      13, k.TEXT, max_width=w - 56))
    return "".join(out)


def sleep_tile(x, y, w, h):
    out = [k.panel(x, y, w, h)]
    out.append(k.text(x + 16, y + 26, "1.1 sleep bound (B-002)", 12, k.MUTED, mono=True, max_width=300))
    p, pw = k.pill(0, 0, "emulator only, no separate review", k.AMBER, 12)
    out.append(k.group(p, "translate(%s,%s)" % (k._n(x + w - 14 - pw), k._n(y + 10))))

    # left: normal nights
    lw = 250
    out.append(k.text(x + 16, y + 72, "1,393", 32, k.GREEN, "bold", mono=True))
    rows = k.wrap("normal-night calls leave RAM byte-identical to 1.0", lw - 16, 13)
    out.append(k.lines(x + 16, y + 98, rows, 13, LH, fill=k.TEXT, max_width=lw - 16))
    out.append(k.line(x + lw + 10, y + 48, x + lw + 10, y + h - 16, k.BORDER))

    # right: 294 edge cases, 1.0 vs 1.1
    cx0 = x + lw + 30
    out.append(k.text(cx0, y + 62, "294 edge cases (segment counts 37-45)", 14, k.TEXT, "bold",
                      max_width=x + w - 16 - cx0))
    bx, bwid = cx0 + 40, 300
    sc = k.Scale(0, 294, bx, bx + bwid)
    rows = [("1.0", [(131, k.RED_FILL), (163, "#30363d")], "131 overrun or fault", k.RED),
            ("1.1", [(294, k.GREEN_FILL)], "nothing written outside", k.GREEN)]
    for i, (ver, parts, note, col) in enumerate(rows):
        yy = y + 80 + i * 34
        out.append(k.text(cx0, yy + 16, ver, 14, k.TEXT, "bold", mono=True, max_width=34))
        v = 0
        for n, fill in parts:
            out.append(k.rect(sc(v), yy, sc(v + n) - sc(v), 22, fill, None, 3))
            v += n
        out.append(k.text(bx + bwid + 12, yy + 16, note, 13, col, "bold",
                          max_width=x + w - 16 - (bx + bwid + 12)))
    ay = y + 80 + 2 * 34 + 2
    out.append(k.text(sc(0), ay + 14, "0", 12, k.MUTED, anchor="middle", mono=True))
    out.append(k.text(sc(294), ay + 14, "294 cases", 12, k.MUTED, anchor="end", mono=True))
    return "".join(out)


def note_tile(x, y, w, h, caption, body, color):
    out = [k.panel(x, y, w, h, stroke=color)]
    out.append(k.check(x + 26, y + 30, 16, color))
    out.append(k.text(x + 46, y + 35, caption, 15, k.TEXT, "bold", max_width=w - 62))
    rows = k.wrap(body, w - 62, 13)
    assert 60 + (len(rows) - 1) * LH + 4 <= h - 12, rows
    out.append(k.lines(x + 46, y + 60, rows, 13, LH, fill=k.TEXT, max_width=w - 62))
    return "".join(out)


def build():
    body = []
    y = k.TOP
    s, bh = method_strip(y)
    body.append(s)
    y += bh + 40

    # steps 1-2
    body.append(heading(y, "Steps 1-2", "Read and patch"))
    y += 16
    th = 172
    w1 = 420
    w2 = (CW - w1 - 2 * GAP) / 2              # 210
    body.append(donut_tile(X0, y, w1, th))
    body.append(stat_tile(X0 + w1 + GAP, y, w2, th, "1.0 build", "103", k.GREEN,
                          "patch lines on top of h1, each with the h1 bytes it expects",
                          foot="Built twice: same bytes"))
    body.append(arrow_tile(X0 + w1 + GAP + w2 + GAP, y, w2, th))
    y += th + 40

    # step 3
    body.append(heading(y, "Step 3", "Emulator tests"))
    y += 16
    tw = (CW - 3 * GAP) / 4                   # 205
    th = 142
    tiles = [
        ("test_hardening.py, h1", "75 / 0", k.GREEN, "hardening tests passed / failed"),
        ("6E40 sweep", "3,871", k.BLUE, "frames per image; only the intended frames differ"),
        ("DE5B sweep", "3,840", k.BLUE, "frames per image (256 commands × 15 payloads)"),
        ("c0 read command", "104 + 4,159", k.BLUE,
         "named cases (28 allowed, 76 refused) plus model pairs"),
    ]
    for i, t in enumerate(tiles):
        body.append(stat_tile(X0 + i * (tw + GAP), y, tw, th, *t))
    y += th + GAP
    th2 = 150
    body.append(stat_tile(X0, y, tw, th2, "test_rxbound.py, u1", "17 / 0", k.GREEN,
                          "receive-bound attacks passed / failed"))
    body.append(stat_tile(X0 + tw + GAP, y, tw, th2, "same suite", "3,072", k.GREEN,
                          "legitimate frames behave exactly as on stock"))
    body.append(fuzz_tile(X0 + 2 * (tw + GAP), y, 2 * tw + GAP, th2))
    y += th2 + GAP
    sh = 172
    body.append(sleep_tile(X0, y, CW, sh))
    y += sh + 40

    # step 4
    body.append(heading(y, "Step 4", "Read-back on the ring"))
    y += 16
    nh = 114
    nw = (CW - GAP) / 2
    body.append(note_tile(X0, y, nw, nh, "R09 test ring",
                          "A full read of the app image matched the vendor file apart from the "
                          "not_ready bit. Test images, u1 and the vendor restore were each read back and compared.",
                          k.GREEN))
    body.append(note_tile(X0 + nw + GAP, y, nw, nh, "R12",
                          "A read of the app image showed the ring ran exactly the analysed stock "
                          "file. Its ROM and boot-time system images, read later, are byte-identical "
                          "to the R09's.",
                          k.PURPLE))
    y += nh + 24

    # limits
    lh = 46
    body.append(k.rect(X0, y, CW, lh, k.PANEL, k.AMBER, 10, 1, dash="5 4"))
    body.append(k.circle(X0 + 24, y + lh / 2, 10, None, k.AMBER, 1.5))
    body.append(k.text(X0 + 24, y + lh / 2 + 5, "!", 14, k.AMBER, "bold", "middle"))
    body.append(k.text(X0 + 46, y + lh / 2 + 5,
                       "What these tests cannot show: boot, watchdog, real flash, Bluetooth timing, "
                       "races, accuracy.", 14, k.MUTED, max_width=CW - 62))
    y += lh

    H = int(y + k.BOTTOM + 8)
    return k.card(
        W, H,
        "Checked before it touched a ring",
        "Read, patched with byte checks, run in an emulator, then read back on the ring.",
        "README (How it was done); docs/17 §5.1; docs/18 §2.1; docs/19 §4; docs/20 §0, §2.0, §6.2; "
        "docs/r09-1.1-sleep-hr-fixes.md B-002",
        "".join(body), style=STYLE, accent=k.GREEN,
        desc=("Four steps: static analysis of the vendor files, patch builders with byte checks, "
              "emulator tests, read-back on the ring. The hardening suite passed 75 of 75, the "
              "receive-bound attacks 17 of 17, and the 1.1 sleep bound stayed inside the record in "
              "all 294 edge cases where 1.0 overran or faulted in 131."))


def main(out=None):
    return k.save(build(), out or k.out_path("proof"))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
