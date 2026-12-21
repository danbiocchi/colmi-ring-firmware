"""Build, install and verify pipeline (docs/img/pipeline.svg).

From your own stock file to a ring whose memory has been read back and
compared with the image. Sources of every label (README.md and code at
commit 4cd2e7d):

R09 build row
- "Your stock file", RT09CR2_3.00.03_260929.bin, "your own copy; not in this
  repo": README "Supported hardware and firmware" table and Quick start §2.
- sha256 eb1641f23b2987a2... of the stock file, "refused, nothing built":
  README table, Quick start mermaid ("Refused, nothing built"); build.py
  R09_STOCK_SHA and check_stock().
- h1 "hardening", 1.0 "real data only", 1.1 "SpO2 sign fix, sleep and HR
  fixes", named 1.1 "advertises a name you choose", --name: README Quick
  start mermaid and the image table; build.py docstring.
- "build.py r09 --stock ...; no Bluetooth; never runs firmware code":
  README Quick start §1 and §4 ("The builders never run firmware code");
  build.py docstring ("nothing here runs firmware code, uses Bluetooth or
  touches a ring").
- Builder checks (old bytes, every changed instruction decoded, branch
  targets, update path untouched except where intended, two builds
  byte-identical, a failed check stops the chain): README Quick start §4 and
  "How it was checked" 2; tools/build_v11.py ("every changed code line
  decodes in full (capstone)") and build_h1.py docstrings. Drawn as "is
  decoded and checked", not "decodes back to its source": the round trip to
  the source mnemonic is stated for the appended blobs only.
- "h1, 1.0 and 1.1 compared with their published sha256; named 1.1 has
  none": README Quick start §4; build.py PUBLISHED and report(). A sha256
  mismatch does NOT stop the chain: main() goes on building, then prints a
  warning and returns 1 ("exits with an error", README §4). So it is drawn as
  a separate amber note, not as a builder check.

R09 install and verify row
- Dry run (fwupdate.py --dry-run): format, wrapper hardware string
  RT09CR2_V3.0, digest, app slot, no branch into flash past its end, prints
  the frames, sends nothing, loads no Bluetooth library: README "What the
  installers check before they write"; tools/fwupdate.py docstring.
- Emulated update (--emu STOCK.bin): the whole update against a fake ring,
  touches nothing: README Quick start §6 step 2; tools/fwupdate.py docstring.
  The update code that runs is the INSTALLED image's (here STOCK.bin): fwupdate
  --emu INSTALLED_FW "fake ring running this installed image"; fakering_ota.py
  "The installed image's own DE5B code receives the update", plus Python
  models of the ROM's check and copy.
- Install (fwupdate.py --expect-sha): ring on its charger, phone Bluetooth
  off (README Quick start §1, §6 asked for the phone app closed; the
  colmi-ring-tools README says "Turn off Bluetooth on your phone, so the
  vendor app (QRing) cannot hold the ring"; docs/ring-install-record.md: the
  procedure asks for the phone app disconnected); sha256 must start with --expect-sha, 12+ hex
  digits; DIS hardware exactly RT09CR2_V3.0; DIS firmware stock 260929 or a
  project build RL1.xx; MTU 185-255; 07 update-state query, a ring in the
  middle of an update is refused; sends only 02 03 04 05 07; any error stops
  at once and the old firmware keeps running: README "What the installers
  check" and Quick start §6; tools/fwupdate.py docstring and ALLOWED,
  MTU_RANGE. "No wired recovery for the R09": README brick warning.
- Read-back (ringread.py --phase A): only c0 memory reads; app image
  compared with the file byte for byte; only the not_ready bit may differ;
  "RESULT: the ring runs exactly the analysed image"; "Only a read-back proves
  what the ring runs": README Quick start §7; tools/ringread.py docstring and
  RESULT line.

R12 lane
- Stock R12 file RT11CR_1.00.08_250514.bin, sha256 3223c2a33c9b...: README
  table; build.py R12_STOCK_SHA.
- r12h1 "the same hardening as h1", compared with its published sha256:
  README image table and Quick start §4.
- r12g2 optional, hold the tap pad about 2 s, default greeting HELLO,
  "compare its sha256 by hand": README image table and Quick start §4.
- r12update.py: dry run and --emu (stock R12 file only), passive scan,
  --expect-name, DIS RT11CR_V1.0 and RT11CR_1.00.08_250514, MTU 185-255, 07:
  README "What the installers check" (R12) and Quick start §8;
  tools/r12update.py docstring.
- r12read.py --phase A, exit 19 = ring equals IMG, 0 = stock file, 17 =
  differs: README Quick start §8; tools/r12read.py EXIT_* constants.
- "Exit 0 from the updater means update sent, not installed": README Quick
  start §8; tools/r12update.py docstring.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402

W = 960
X0, X1 = k.PAD, W - k.PAD          # 40 .. 920
BOX_H = 82

STYLE = """
.flow { stroke-dasharray: 3 11; animation: flow 1.6s linear infinite; }
.res { animation: res 2.4s ease-in-out infinite; }
@keyframes flow { from { stroke-dashoffset: 28; } to { stroke-dashoffset: 0; } }
@keyframes res { 0%, 100% { opacity: 0.35; } 50% { opacity: 0.9; } }
"""

ICON = {True: "ok", None: "warn", "info": "info", False: "no"}


def icon(cx, cy, kind):
    if kind is True:
        return k.check(cx, cy, 13)
    if kind is False:
        return k.cross(cx, cy, 11)
    if kind is None:
        return k.line(cx - 6, cy, cx + 6, cy, k.AMBER, 2.5)
    return k.circle(cx, cy, 3.5, k.BLUE)


def checklist(x, y, w, items, size=13, lh=17, gap=7):
    """items: [(kind, text, mono)]. Icon column 20 px. Returns (svg, height).
    y is the top of the list."""
    out, cy = [], y
    tw = w - 22
    for kind, s, mono in items:
        colour = {None: k.AMBER, False: k.RED}.get(kind, k.TEXT)
        rows = k.wrap(s, tw, size, mono)
        base = cy + size
        out.append(icon(x + 7, base - size * 0.35, kind))
        for i, r in enumerate(rows):
            out.append(k.text(x + 22, base + i * lh, r, size, colour, mono=mono,
                              max_width=tw))
        cy += len(rows) * lh + gap
    return "".join(out), cy - gap - y


def flow_line(pts, colour=k.MUTED, sw=2, dash=None):
    """Polyline plus a moving-dot overlay (motion only adds the dots)."""
    base = k.polyline(pts, colour, sw, opacity=0.9,
                      extra=('stroke-dasharray="%s"' % dash) if dash else "")
    over = k.polyline(pts, k.TEXT, sw, opacity=0.55, extra='class="flow"')
    return base + over


def head(x, y, colour=k.MUTED, d="r"):
    """Arrow head with tip at (x, y), pointing right or down."""
    if d == "r":
        p = "M%s,%s L%s,%s L%s,%s Z" % (x, y, x - 9, y - 5.5, x - 9, y + 5.5)
    else:
        p = "M%s,%s L%s,%s L%s,%s Z" % (x, y, x - 5.5, y - 9, x + 5.5, y - 9)
    return k.path(p, colour)


def stage_box(x, y, w, h, title, sub, colour, dashed=False, mono_sub=False,
              tag=None, fill_tint=False):
    """Stage header box: accent bar, bold title, one or two sub lines."""
    out = [k.rect(x, y, w, h, k.PANEL, colour if dashed else k.BORDER, 10, 1.5 if dashed else 1,
                  dash="6 5" if dashed else None)]
    if fill_tint:
        out.append(k.rect(x, y, w, h, colour, None, 10, opacity=0.10))
    out.append(k.rect(x + 1, y + 14, 4, h - 28, colour, None, 2))
    tx, tw = x + 16, w - 28
    out.append(k.text(tx, y + 28, title, 16, k.TEXT, "bold", max_width=tw))
    if tag:
        s, pw = k.pill(0, 0, tag, colour, 12)
        out.append(k.group(s, "translate(%s,%s)" % (x + w - 12 - pw, y + 11)))
    yy = y + 50
    for row in sub:
        r_mono = mono_sub and row.startswith(("RT", "fwupdate", "ringread", "--", "r12"))
        out.append(k.text(tx, yy, row, 13 if not r_mono else 12,
                          k.MUTED if not r_mono else k.BLUE, mono=r_mono, max_width=tw))
        yy += 18
    return "".join(out)


def build_row(y):
    """R09 build: stock file -> h1 -> 1.0 -> 1.1 -> named 1.1."""
    out = []
    # section header
    out.append(k.text(X0, y, "Build", 15, k.TEXT, "bold"))
    cx = X0 + k.text_width("Build", 15, bold=True) + 14
    cmd = "build.py r09 --stock RT09CR2_3.00.03_260929.bin"
    out.append(k.text(cx, y, cmd, 13, k.BLUE, mono=True))
    cx += k.text_width(cmd, 13, True) + 14
    out.append(k.text(cx, y, "on your PC, no Bluetooth, never runs firmware code", 13, k.MUTED,
                      max_width=X1 - cx))
    by = y + 16
    gap = 22
    ws = [170] + [(X1 - X0 - 170 - 4 * gap) / 4.0] * 4
    xs = [X0]
    for w in ws[:-1]:
        xs.append(xs[-1] + w + gap)
    spec = [
        ("Your stock file", ["your own copy,", "not in this repo"],
         k.RED, False, None, False),
        ("h1", ["hardening"], k.GREEN, False, None, False),
        ("1.0", ["real data only"], k.GREEN, False, None, False),
        ("1.1", ["SpO2 sign fix,", "sleep, HR fixes"], k.GREEN, False, None, True),
        ("named 1.1", ["optional: own name", "--name NAME"], k.GREEN, True, None, False),
    ]
    for i, (t, sub, c, dashed, tag, tint) in enumerate(spec):
        out.append(stage_box(xs[i], by, ws[i], BOX_H, t, sub, c, dashed, mono_sub=True,
                             tag=tag, fill_tint=tint))
    # arrows between boxes
    my = by + BOX_H / 2
    for i in range(4):
        a, b = xs[i] + ws[i], xs[i + 1]
        dash = "5 5" if i == 3 else None
        out.append(flow_line([(a + 3, my), (b - 9, my)], dash=dash))
        out.append(head(b - 2, my))

    # gate under the stock file
    gy = by + BOX_H + 22
    gate_w = ws[0]
    gate_rows = [
        (True, "sha256 must equal the published value", False),
        ("info", "eb1641f2...", True),
        (False, "no match: refused, nothing built", False),
    ]
    gl, gh = checklist(xs[0] + 14, gy + 14, gate_w - 28, gate_rows)
    # builder checks panel under h1 .. named
    px, pw = xs[1], X1 - xs[1]
    cols = [
        [(True, "old bytes: every patch line's expected bytes must match", False),
         (True, "every changed instruction is decoded and checked", False),
         (True, "every branch target checked, none into missing code", False)],
        [(True, "update path untouched except where intended", False),
         (True, "built twice: both outputs byte-identical", False),
         ("info", "then build.py compares h1, 1.0 and 1.1 with their published sha256", False)],
    ]
    cw = (pw - 28 - 24) / 2.0
    c1, h1 = checklist(px + 14, gy + 44, cw, cols[0])
    c2, h2 = checklist(px + 14 + cw + 24, gy + 44, cw, cols[1])
    ph = max(h1, h2) + 44 + 14
    gh_total = max(gh + 28, ph)
    out.append(k.panel(xs[0], gy, gate_w, gh_total, stroke=k.BORDER, fill=k.PANEL_2))
    out.append(gl)
    out.append(k.panel(px, gy, pw, gh_total, stroke=k.BORDER, fill=k.PANEL_2))
    out.append(k.text(px + 14, gy + 26, "Each builder checks", 14, k.TEXT, "bold"))
    note = "named 1.1 gets its own sha256, with no published value"
    out.append(k.text(X1 - 14, gy + 26, note, 13, k.AMBER, anchor="end",
                      max_width=pw - 28 - k.text_width("Each builder checks", 14, bold=True) - 24))
    out.append(c1 + c2)
    # small ticks from boxes into the gate and panel
    for i in range(5):
        cx = xs[i] + ws[i] / 2
        out.append(k.line(cx, by + BOX_H + 1, cx, gy - 1, k.BORDER, 1.5, dash="2 4"))
    # stop notes: a failed builder check stops the chain; a sha256 mismatch does not
    sy = gy + gh_total + 22
    out.append(k.cross(X0 + 7, sy - 4, 10))
    out.append(k.text(X0 + 22, sy, "A failed builder check stops the chain: nothing after it is built, "
                      "and build.py exits with an error.", 13, k.MUTED, max_width=X1 - X0 - 22))
    sy += 20
    out.append(k.line(X0 + 1, sy - 4, X0 + 13, sy - 4, k.AMBER, 2.5))
    out.append(k.text(X0 + 22, sy, "A sha256 that differs from the published value is reported and build.py "
                      "exits with an error: do not install that image.", 13, k.AMBER,
                      max_width=X1 - X0 - 22))
    return "".join(out), sy, gy + gh_total


def install_row(y):
    """R09 rehearse, install, verify columns. y is the header baseline."""
    out = []
    out.append(k.text(X0, y, "Install and verify", 15, k.TEXT, "bold"))
    lab = "IMG = the image you built, STOCK.bin = your stock file"
    out.append(k.text(X1, y, lab, 13, k.MUTED, anchor="end", max_width=420))
    top = y + 16
    gap = 26
    ws = [190, 164, 260]
    ws.append(X1 - X0 - sum(ws) - 3 * gap)
    xs = [X0]
    for w in ws[:-1]:
        xs.append(xs[-1] + w + gap)

    cols = [
        dict(title="Dry run", cmd="fwupdate.py --dry-run", colour=k.BLUE, dashed=False,
             items=[(True, "format, wrapper and digest", False),
                    (True, "hardware string RT09CR2_V3.0", False),
                    (True, "fits the ring's app slot", False),
                    (True, "no branch into flash past its own end", False),
                    ("info", "prints the frames, sends nothing", False)]),
        dict(title="Emulated update", cmd="--emu STOCK.bin", colour=k.BLUE, dashed=True,
             items=[(True, "the whole update against a fake ring running STOCK.bin", False),
                    (True, "its update code receives IMG in the CPU emulator", False),
                    (True, "with models of the ROM's check and copy", False),
                    ("info", "touches nothing", False)]),
        dict(title="Install over Bluetooth", cmd="fwupdate.py --expect-sha", colour=k.GREEN,
             dashed=False,
             items=[(True, "sha256 must start with --expect-sha (12+ hex)", False),
                    (True, "DIS hardware exactly RT09CR2_V3.0", False),
                    (True, "DIS firmware: stock 260929 or a project build RL1.xx", False),
                    (True, "MTU 185-255", False),
                    (True, "07 query: a ring mid-update is refused", False),
                    (True, "sends only 02 03 04 05 07", False),
                    (True, "any error stops at once; the old firmware keeps running", False),
                    (None, "no wired recovery for the R09", False)]),
        dict(title="Read-back, phase A", cmd="ringread.py --phase A", colour=k.GREEN,
             dashed=False,
             items=[(True, "sends only c0 memory reads", False),
                    (True, "app image compared with IMG byte for byte", False),
                    (True, "only the not_ready bit may differ (the ROM clears it)", False)]),
    ]
    # measure each column body
    bodies, heights = [], []
    for i, c in enumerate(cols):
        body_top = top + 66
        extra = 0
        if i == 2:
            extra = 64            # condition pills, two rows
        svg, h = checklist(xs[i] + 14, body_top + extra, ws[i] - 28, c["items"])
        bodies.append(svg)
        heights.append(h + extra)
    # result terminal in column 4
    rw = ws[3] - 28
    res_rows = k.wrap("RESULT: the ring runs exactly the analysed image", rw - 24, 13, mono=True)
    res_h = 18 + len(res_rows) * 18 + 4
    heights[3] += 16 + res_h
    col_h = 66 + max(heights) + 18

    for i, c in enumerate(cols):
        x, w = xs[i], ws[i]
        dashed = c["dashed"]
        out.append(k.rect(x, top, w, col_h, k.PANEL, c["colour"] if dashed else k.BORDER, 10,
                          1.5 if dashed else 1, dash="6 5" if dashed else None))
        out.append(k.rect(x + 1, top + 14, 4, 36, c["colour"], None, 2))
        ts = k.fit_size(c["title"], w - 28, 16, bold=True, min_size=14)
        out.append(k.text(x + 16, top + 28, c["title"], ts, k.TEXT, "bold", max_width=w - 28))
        out.append(k.text(x + 16, top + 49, c["cmd"], 12, k.BLUE, mono=True, max_width=w - 28))
        out.append(k.line(x + 12, top + 62, x + w - 12, top + 62, k.BORDER, 1))
        out.append(bodies[i])
    # optional tag on the emulated update
    s, pw = k.pill(0, 0, "optional", k.BLUE, 12)
    out.append(k.group(s, "translate(%s,%s)" % (xs[1] + ws[1] - 12 - pw, top + col_h - 37)))
    # condition pills in the install column, one per row so they stay inside the column
    for j, lab in enumerate(("ring on its charger", "phone Bluetooth off")):
        s, pw_ = k.pill(xs[2] + 14, top + 72 + j * 30, lab, k.BLUE, 12)
        assert xs[2] + 14 + pw_ <= xs[2] + ws[2] - 14, lab
        out.append(s)
    # result box at the bottom of column 4
    rx, ry = xs[3] + 14, top + col_h - 18 - res_h
    out.append(k.rect(rx, ry, rw, res_h, k.GREEN_FILL, None, 8, opacity=0.18))
    out.append(k.rect(rx, ry, rw, res_h, None, k.GREEN, 8, 1.5, opacity=0.35,
                      extra='class="res"'))
    out.append(k.rect(rx, ry, rw, res_h, None, k.GREEN, 8, 1, opacity=0.6))
    for i, r in enumerate(res_rows):
        out.append(k.text(rx + 12, ry + 24 + i * 18, r, 13, k.GREEN, "600", mono=True,
                          max_width=rw - 24))
    # arrows between columns, at title height
    ay = top + 31
    for i in range(3):
        a, b = xs[i] + ws[i], xs[i + 1]
        out.append(flow_line([(a + 3, ay), (b - 9, ay)]))
        out.append(head(b - 2, ay))
    # optional hop: dry run straight to install, under the emulated column
    by = top + col_h + 16
    hop = [(xs[0] + ws[0] / 2, top + col_h + 1), (xs[0] + ws[0] / 2, by),
           (xs[2] + 40, by), (xs[2] + 40, top + col_h + 10)]
    out.append(flow_line(hop, k.MUTED, 1.5, dash="4 5"))
    out.append(k.path("M%s,%s L%s,%s L%s,%s Z" % (xs[2] + 40, top + col_h + 2, xs[2] + 34.5,
                                                 top + col_h + 11, xs[2] + 45.5, top + col_h + 11),
                      k.MUTED))
    out.append(k.text(xs[1] + ws[1] / 2, by + 16, "the emulated update is optional", 12, k.MUTED,
                      anchor="middle", max_width=ws[1] + 60))
    # proof note under the read-back
    out.append(k.text(X1, by + 16, "only a read-back proves what the ring runs",
                      13, k.GREEN, "600", anchor="end", max_width=ws[3] + ws[2]))
    entry = (xs[0] + ws[0] - 24, top)
    return "".join(out), by + 16, entry


def r12_lane(y):
    """R12: stock file -> r12h1 -> r12g2 (optional) -> r12update.py -> r12read.py."""
    out = []
    out.append(k.text(X0, y, "R12 lane", 15, k.TEXT, "bold"))
    s, pw = k.pill(X0 + k.text_width("R12 lane", 15, bold=True) + 12, y - 15, "RT11CR_V1.0",
                   k.PURPLE, 12, mono=True)
    out.append(s)
    cx = X0 + k.text_width("R12 lane", 15, bold=True) + 12 + pw + 12
    cmd = "build.py r12 --stock RT11CR_1.00.08_250514.bin [--greeting]"
    out.append(k.text(cx, y, cmd, 12, k.PURPLE, mono=True))
    cx += k.text_width(cmd, 12, True) + 12
    out.append(k.text(cx, y, "same gates, own tools", 13, k.MUTED, max_width=X1 - cx))
    top = y + 16
    gap = 22
    n = 5
    w = (X1 - X0 - (n - 1) * gap) / float(n)
    chips = [
        ("Stock R12 file", False, [(True, "sha256 must equal the published value", False),
                                   ("info", "3223c2a3...", True),
                                   (False, "no match: nothing built", False)]),
        ("r12h1", False, [("info", "the same hardening as h1", False),
                          (True, "compared with its published sha256", False)]),
        ("r12g2", True, [("info", "hold the tap pad ~2 s: a greeting scrolls, default HELLO", False),
                         (None, "compare its sha256 by hand", False)]),
        ("r12update.py", False, [("info", "dry run, then --emu on the stock R12 file", False),
                                 (True, "passive scan, --expect-name", False),
                                 (True, "DIS hardware RT11CR_V1.0", False),
                                 (True, "DIS firmware 1.00.08_250514", False),
                                 (True, "MTU 185-255; 07: ring must be idle", False)]),
        ("r12read.py", False, [("info", "--phase A", True),
                               (True, "exit 19: ring equals IMG", False),
                                         ("info", "exit 0: ring equals the stock file", False),
                                         (False, "exit 17: it differs", False)]),
    ]
    bodies, hs = [], []
    for i, (t, opt, items) in enumerate(chips):
        x = X0 + i * (w + gap)
        svg, h = checklist(x + 12, top + 44, w - 24, items, size=12, lh=16, gap=6)
        bodies.append(svg)
        hs.append(h)
    ch = 44 + max(hs) + 14
    for i, (t, opt, items) in enumerate(chips):
        x = X0 + i * (w + gap)
        out.append(k.rect(x, top, w, ch, k.PANEL, k.PURPLE if opt else k.BORDER, 10,
                          1.5 if opt else 1, dash="6 5" if opt else None))
        out.append(k.rect(x, top, w, ch, k.PURPLE, None, 10, opacity=0.05))
        out.append(k.rect(x + 1, top + 12, 4, 22, k.PURPLE, None, 2))
        mono = t.startswith("r12")
        out.append(k.text(x + 14, top + 28, t, 14 if not mono else 13, k.TEXT, "bold",
                          mono=mono, max_width=w - 24))
        out.append(k.line(x + 10, top + 38, x + w - 10, top + 38, k.BORDER, 1))
        out.append(bodies[i])
        if i < n - 1:
            ax0, ax1 = x + w, x + w + gap
            out.append(flow_line([(ax0 + 2, top + 23), (ax1 - 8, top + 23)], k.PURPLE, 2))
            out.append(head(ax1 - 1, top + 23, k.PURPLE))
    # r12h1 can skip r12g2: dashed hop under the r12g2 chip
    x_h1 = X0 + 1 * (w + gap) + w / 2
    x_up = X0 + 3 * (w + gap) + 30
    hy = top + ch + 14
    out.append(flow_line([(x_h1, top + ch + 1), (x_h1, hy), (x_up, hy), (x_up, top + ch + 10)],
                         k.PURPLE, 1.5, dash="4 5"))
    out.append(k.path("M%s,%s L%s,%s L%s,%s Z" % (x_up, top + ch + 2, x_up - 5.5, top + ch + 11,
                                                 x_up + 5.5, top + ch + 11), k.PURPLE))
    out.append(k.text(X0 + 2 * (w + gap) + w / 2, hy + 16, "r12g2 is optional", 12, k.MUTED,
                      anchor="middle"))
    # amber warning
    ny = hy + 40
    out.append(k.line(X0 + 1, ny - 4, X0 + 13, ny - 4, k.AMBER, 2.5))
    out.append(k.text(X0 + 22, ny, "r12update.py exit 0 means \"update sent, ring disconnected\", "
                      "not installed: the R12 does not confirm an install.",
                      13, k.AMBER, max_width=X1 - X0 - 22))
    return "".join(out), ny


def main(out=None):
    body = []
    b1, stop_y, panel_bottom = build_row(142)
    body.append(b1)
    gutter = stop_y + 20
    b2, y2_end, (ex, ey) = install_row(gutter + 36)
    # connector: out of the builder-checks panel, along the gutter, into the dry run
    sx = X1 - 70
    body.append(flow_line([(sx, panel_bottom + 1), (sx, gutter), (ex, gutter), (ex, ey - 10)]))
    body.append(head(ex, ey - 1, d="d"))
    body.append(k.text(sx - 12, gutter - 7, "IMG", 12, k.MUTED, anchor="end", mono=True))
    body.append(b2)
    y3 = y2_end + 46
    b3, y3_end = r12_lane(y3)
    body.append(k.line(X0, y3 - 28, X1, y3 - 28, k.BORDER, 1))
    body.append(b3)
    H = int(y3_end + 30 + k.BOTTOM)
    svg = k.card(
        W, H,
        "From your stock file to a verified ring",
        "Every step checks before it acts, and only the read-back proves what the ring runs.",
        "README §Quick start, §What the installers check; build.py; tools/fwupdate.py, "
        "ringread.py, r12update.py, r12read.py",
        "".join(body), style=STYLE, accent=k.GREEN, label="R09 and R12",
        desc=("The build, install and verify flow. Your stock file must match its published "
              "sha256; each builder (h1, 1.0, 1.1, optional named 1.1) checks old bytes, "
              "instructions, branch targets and the update path and builds twice; the installer "
              "checks the image and the ring before it sends anything; a phase A read-back "
              "compares the ring's memory with the image byte for byte. The R12 follows the same "
              "gates with r12h1, an optional r12g2 greeting image, r12update.py and r12read.py."))
    return k.save(svg, out or k.out_path("pipeline"))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
