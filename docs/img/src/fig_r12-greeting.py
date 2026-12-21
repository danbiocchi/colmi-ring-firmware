"""The R12 long-press greeting (r12g2), animated: docs/img/r12-greeting.svg.

Sources of every fact drawn (repo files at commit 4cd2e7d):
- "r12g2", "R12", "long press of the tap pad (held about 2 s)", "5-cell screen",
  "21 steps of 380 ms", "not shown on the call page, during a live measurement
  or while charging", "short taps behave as stock. A tap during the scroll
  ends it", "--greeting, 1-16 characters that a 7-segment cell can show,
  default HELLO": CHANGELOG.md, section "r12g2 (COLMI R12)"; README.md
  "The images" table and "4. Build" (--greeting).
- "about 8 s", "4 blanks, the text, 5 blanks", "21 windows of 380 ms", "a long
  press during the scroll starts it again from the first window", "while the
  screen is blocked (charging)": tools/r12_greet2.s header comment.
- How the scroll works: tools/r12_greet2.s greet_step: each step sends the five
  cells TEXT[pos..pos+4] (frame bytes 2..6), then pos += 1; pos runs 0..20
  (N_WIN = 21 = len(TEXT) - 5 + 1); TEXT is 25 cells: 4 blank, the greeting
  padded with blanks to 16 cells, 5 blank (r12_greet2.s greet_text comment;
  tools/build_r12greet.py encode_greeting, GREETING_CELLS = 16).
  Drawn assumption: frame byte 2 is the leftmost cell, so the text enters from
  the right. The sources do not name the cell order.
- Glyphs: segment bits a=0x01 b=0x02 c=0x04 d=0x08 e=0x10 f=0x20 g=0x40 and the
  codes H 0x76, E 0x79, L 0x38, O 0x3F (tools/build_r12greet.py SEG7; the same
  bytes are in tools/r12_greet2.s greet_text: 76 79 38 38 3f).
- Usable characters: the keys of SEG7 in tools/build_r12greet.py (space, -, _,
  0-9, A b C c d E F G H h I i J L n O o P q r S t U u y); "a letter missing in
  one case is taken from the other": encode_greeting docstring.
- Timing axis: hold about 2 s (CHANGELOG.md), then 21 x 380 ms = 7.98 s.
  The hold is drawn as 2 s for the animation; the source says "about 2 s"
  (r12_greet2.s: event 0x12 at counter 7, about 1.75 s held).
- The ring face, its colour and the hold indicator are a drawing, not a photo
  (said on the figure, with "Scroll direction assumed." for the cell order).
  The 12 s loop adds about 2 s of pause after the scroll so the animation can
  repeat; the ring itself waits for the next long press.
- "tap pad", not "touch pad": CHANGELOG.md and README use "tap pad".
- "a letter missing in one case is taken from the other" is drawn as the
  note "other case used if one is missing" under the usable characters.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402

W = 960
NAME = "r12-greeting"

# tools/build_r12greet.py SEG7 (only the glyphs drawn here)
SEG7 = {" ": 0x00, "H": 0x76, "E": 0x79, "L": 0x38, "O": 0x3F}
GREETING = "HELLO"
GREETING_CELLS = 16
TEXT = " " * 4 + GREETING + " " * (GREETING_CELLS - len(GREETING)) + " " * 5   # 25 cells
N_WIN = len(TEXT) - 5 + 1                                                     # 21
STEP_S = 0.380
HOLD_S = 2.0            # "about 2 s"
PERIOD = 12.0           # animation loop length (s)
END_S = HOLD_S + N_WIN * STEP_S                                                # 9.98
REST_POS = 4            # still frame / reduced motion: the window showing HELLO

assert len(TEXT) == 25 and N_WIN == 21
assert [SEG7[c] for c in GREETING] == [0x76, 0x79, 0x38, 0x38, 0x3F]

LIT = k.PURPLE
UNLIT = "#2a2238"


def pct(t):
    return "%.3f%%" % (t / PERIOD * 100.0)


# ---------------------------------------------------------------- 7-segment glyphs
def _hseg(x1, x2, yc, t):
    g = t * 0.18
    x1, x2 = x1 + g, x2 - g
    h = t / 2
    return [(x1, yc), (x1 + h, yc - h), (x2 - h, yc - h), (x2, yc), (x2 - h, yc + h), (x1 + h, yc + h)]


def _vseg(xc, y1, y2, t):
    g = t * 0.18
    y1, y2 = y1 + g, y2 - g
    h = t / 2
    return [(xc, y1), (xc + h, y1 + h), (xc + h, y2 - h), (xc, y2), (xc - h, y2 - h), (xc - h, y1 + h)]


def segments(x, y, w, h, t):
    """Polygons of segments a..g for a glyph box (x, y, w, h), stroke centres on the box edges."""
    m = y + h / 2
    return [
        _hseg(x, x + w, y, t),        # a 0x01
        _vseg(x + w, y, m, t),        # b 0x02
        _vseg(x + w, m, y + h, t),    # c 0x04
        _hseg(x, x + w, y + h, t),    # d 0x08
        _vseg(x, m, y + h, t),        # e 0x10
        _vseg(x, y, m, t),            # f 0x20
        _hseg(x, x + w, m, t),        # g 0x40
    ]


def _poly(pts, fill):
    return '<polygon points="%s" fill="%s"/>' % (
        " ".join("%s,%s" % (k._n(round(px, 2)), k._n(round(py, 2))) for px, py in pts), fill)


def glyph(cx, cy, w, h, t, code, lit=True, unlit=True):
    """One cell centred on (cx, cy). lit: draw the segments set in code; unlit: draw the others faint."""
    x, y = cx - w / 2, cy - h / 2
    out = []
    for i, pts in enumerate(segments(x, y, w, h, t)):
        on = bool(code >> i & 1)
        if on and lit:
            out.append(_poly(pts, LIT))
        elif not on and unlit:
            out.append(_poly(pts, UNLIT))
    if not out:
        return ""
    return k.group("".join(out), "translate(%s %s) skewX(-7) translate(%s %s)" % (
        k._n(cx), k._n(cy), k._n(-cx), k._n(-cy)))


# ---------------------------------------------------------------- device row
CELL_PITCH, GW, GH, GT = 88, 50, 80, 10
SCR_CX, SCR_CY = 606, 218


def cell_x(i):
    return SCR_CX + (i - 2) * CELL_PITCH


def screen_window(pos, cls=None, opacity=None, delay=None):
    """Lit segments of window pos (TEXT[pos..pos+4]); '' if all blank."""
    cells = TEXT[pos:pos + 5]
    body = "".join(glyph(cell_x(i), SCR_CY, GW, GH, GT, SEG7[c], True, False) for i, c in enumerate(cells))
    if not body:
        return ""
    extra = 'filter="url(#seg-glow)"'
    if delay is not None:
        extra += ' style="animation-delay:%.2fs"' % delay
    return k.group(body, cls=cls, opacity=opacity, extra=extra)


def device():
    out = []
    out.append('<defs>'
               '<linearGradient id="gr-metal" x1="0" y1="0" x2="0" y2="1">'
               '<stop offset="0" stop-color="#8b949e"/><stop offset="0.18" stop-color="#484f58"/>'
               '<stop offset="0.55" stop-color="#21262d"/><stop offset="0.85" stop-color="#30363d"/>'
               '<stop offset="1" stop-color="#161b22"/></linearGradient>'
               '<linearGradient id="gr-glass" x1="0" y1="0" x2="0" y2="1">'
               '<stop offset="0" stop-color="#0b0f14"/><stop offset="1" stop-color="#010409"/>'
               '</linearGradient>'
               '<filter id="seg-glow" x="-30%%" y="-30%%" width="160%%" height="160%%">'
               '<feGaussianBlur stdDeviation="3.2" result="b"/>'
               '<feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>'
               '<radialGradient id="gr-halo"><stop offset="0" stop-color="%s" stop-opacity="0.16"/>'
               '<stop offset="1" stop-color="%s" stop-opacity="0"/></radialGradient>'
               '</defs>' % (LIT, LIT))
    # band (outer face of the ring) and its shadow
    bx, by, bw, bh = 316, 132, 580, 172
    out.append(k.ellipse(bx + bw / 2, by + bh + 14, bw * 0.42, 10, "#010409", opacity=0.85))
    out.append(k.rect(bx, by, bw, bh, "url(#gr-metal)", k.BORDER, bh / 2, 1))
    out.append(k.path("M%s,%s L%s,%s" % (bx + 70, by + 9, bx + bw - 70, by + 9), None, "#c9d1d9", 2,
                      opacity=0.35, extra='stroke-linecap="round"'))
    # screen
    sx, sy, sw, sh = SCR_CX - 2 * CELL_PITCH - 66, SCR_CY - 62, 4 * CELL_PITCH + 132, 124
    out.append(k.rect(sx, sy, sw, sh, "url(#gr-glass)", "#484f58", 22, 1.5))
    out.append(k.ellipse(SCR_CX, SCR_CY, sw * 0.5, sh * 0.6, "url(#gr-halo)"))
    # unlit segments of all five cells
    out.append("".join(glyph(cell_x(i), SCR_CY, GW, GH, GT, 0x00, False, True) for i in range(5)))
    # rest frame (still image, reduced motion): HELLO, hidden while animating
    out.append(screen_window(REST_POS, cls="rest"))
    # animated frames: window i is lit for 380 ms starting at HOLD_S + i * STEP_S
    for i in range(N_WIN):
        out.append(screen_window(i, cls="win", opacity=0, delay=HOLD_S + i * STEP_S))
    out.append(k.text(SCR_CX, by + bh + 28, "Drawing of the R12 screen, not a photo. Scroll direction "
                      "assumed.", 13, k.MUTED,
                      anchor="middle", max_width=bw))
    return "".join(out)


def hold_indicator():
    cx, cy, r = 148, SCR_CY, 54
    out = [k.circle(cx, cy, r + 14, k.PANEL, k.BORDER, 1)]
    out.append(k.circle(cx, cy, r, None, k.GRID, 8))
    out.append(k.circle(cx, cy, r, None, k.BLUE, 8,
                        extra='class="hold" pathLength="100" stroke-dasharray="100 100" stroke-dashoffset="0" '
                              'stroke-linecap="round" transform="rotate(-90 %s %s)"' % (cx, cy)))
    out.append(k.text(cx, cy - 12, "hold", 14, k.MUTED, anchor="middle", max_width=2 * r - 24))
    out.append(k.text(cx, cy + 20, "≈2 s", 26, k.TEXT, "bold", "middle", max_width=2 * r - 24))
    out.append(k.text(cx, cy + r + 42, "Hold the tap pad", 15, k.TEXT, "bold", "middle", max_width=230))
    out.append(k.text(cx, cy + r + 62, "for about 2 s", 14, k.MUTED, anchor="middle", max_width=230))
    out.append(k.arrow(cx + r + 22, cy, 306, cy, k.MUTED, 2, 10))
    return "".join(out)


# ---------------------------------------------------------------- timing row
TL_X0, TL_X1, TL_T1 = 40, 920, 10.0
TL_Y = 406


def tl(t):
    return TL_X0 + (TL_X1 - TL_X0) * t / TL_T1


def timing():
    out = []
    out.append(k.text(40, 376, "Timing", 15, k.TEXT, "bold"))
    out.append(k.text(104, 376, "one long press (about 2 s), then 21 windows × 380 ms ≈ 8 s", 14, k.MUTED,
                      max_width=816))
    th = 24
    # hold band
    out.append(k.rect(tl(0), TL_Y, tl(HOLD_S) - tl(0) - 3, th, k.BLUE, k.BLUE, 6, 1,
                      extra='fill-opacity="0.22" stroke-opacity="0.6"'))
    out.append(k.text(tl(0) + 10, TL_Y - 8, "hold, about 2 s", 13, k.BLUE, max_width=tl(HOLD_S) - tl(0)))
    # 21 windows
    step_w = tl(STEP_S) - tl(0)
    first_blank = None
    for i in range(N_WIN):
        x = tl(HOLD_S + i * STEP_S)
        shows = TEXT[i:i + 5].strip() != ""
        if not shows and first_blank is None:
            first_blank = i
        out.append(k.rect(x + 1, TL_Y, step_w - 2, th, LIT, LIT if shows else k.BORDER, 4, 1,
                          extra='fill-opacity="%s"' % ("0.55" if shows else "0.10")))
    lit_x0, lit_x1 = tl(HOLD_S), tl(HOLD_S + first_blank * STEP_S)
    out.append(k.text(lit_x0 + 2, TL_Y - 8, "HELLO scrolls across", 13, LIT, max_width=lit_x1 - lit_x0))
    out.append(k.text(lit_x1 + 4, TL_Y - 8, "screen blank: HELLO is padded to 16 cells, then 5 blanks", 13, k.MUTED,
                      max_width=tl(END_S) - lit_x1))
    # axis
    ay = TL_Y + th + 8
    out.append(k.line(TL_X0, ay, TL_X1, ay, k.BORDER, 1))
    for s in range(0, 11, 2):
        x = tl(s)
        out.append(k.line(x, ay, x, ay + 5, k.BORDER, 1))
        anchor = "start" if s == 0 else ("end" if s == 10 else "middle")
        out.append(k.text(x, ay + 20, "%d s" % s, 12, k.MUTED, anchor=anchor, mono=True))
    # playhead
    ph = k.line(tl(0), TL_Y - 3, tl(0), TL_Y + th + 3, k.TEXT, 2.5)
    out.append(k.group(ph, cls="play", opacity=0))
    return "".join(out)


# ---------------------------------------------------------------- tape row
TP_CW = 34
TP_X0 = (W - 25 * TP_CW) / 2
TP_Y, TP_H = 530, 52


def tape():
    out = []
    out.append(k.text(40, 494, "How it scrolls", 15, k.TEXT, "bold"))
    out.append(k.text(166, 494, "the screen is a 5-cell window that moves one cell per step over 25 cells",
                      14, k.MUTED, max_width=754))
    for i, c in enumerate(TEXT):
        x = TP_X0 + i * TP_CW
        out.append(k.rect(x + 2, TP_Y, TP_CW - 4, TP_H, "#010409", k.GRID, 5, 1))
        cx, cy = x + TP_CW / 2, TP_Y + TP_H / 2
        out.append(glyph(cx, cy, 14, 28, 4, SEG7[c], True, True))
    # brackets
    by = TP_Y + TP_H + 12
    for (a, b, label, color) in ((0, 4, "4 blank", k.MUTED),
                                 (4, 20, "the greeting: 16 cells (HELLO + 11 blank)", LIT),
                                 (20, 25, "5 blank", k.MUTED)):
        x1, x2 = TP_X0 + a * TP_CW + 3, TP_X0 + b * TP_CW - 3
        out.append(k.path("M%s,%s L%s,%s L%s,%s L%s,%s" % (k._n(x1), by, k._n(x1), by + 6, k._n(x2), by + 6,
                                                         k._n(x2), by), None, color, 1.5))
        out.append(k.text((x1 + x2) / 2, by + 24, label, 13, color, anchor="middle", max_width=x2 - x1))
    # the moving window (rest: pos 4 = HELLO)
    fw = 5 * TP_CW + 4
    frame = (k.rect(TP_X0 - 2, TP_Y - 6, fw, TP_H + 12, LIT, LIT, 9, 2.5,
                    extra='fill-opacity="0.10"')
             + k.text(TP_X0 - 2 + fw / 2, TP_Y - 14, "the 5-cell screen", 13, LIT, "600", "middle",
                      max_width=fw + 40))
    inner = k.group(frame, transform="translate(%s 0)" % k._n(REST_POS * TP_CW), cls="slide")
    out.append(k.group(inner, cls="fade"))
    return "".join(out)


# ---------------------------------------------------------------- facts row
def facts():
    out = []
    y0, gap = 640, 20
    pw = (W - 2 * k.PAD - gap) / 2
    lx, rx = k.PAD, k.PAD + pw + gap
    inner = pw - 40
    # left: when it shows
    left = [k.text(lx + 20, y0 + 28, "When it shows", 15, k.TEXT, "bold")]
    items = ["Not on the call page, during a live measurement or while charging",
             "Short taps work as stock; a short tap during the scroll ends it",
             "A long press during the scroll starts it again"]
    y = y0 + 54
    for s in items:
        rows = k.wrap(s, inner - 18, 14)
        left.append(k.circle(lx + 24, y - 5, 3, LIT))
        left.append(k.lines(lx + 36, y, rows, 14, 19, fill=k.TEXT))
        y += 19 * len(rows) + 6
    lh = y - y0 + 4
    # right: your own text
    right = [k.text(rx + 20, y0 + 28, "Your own text", 15, k.TEXT, "bold")]
    s, w = k.pill(rx + 20, y0 + 40, "--greeting TEXT", LIT, 13, mono=True)
    right.append(s)
    right.append(k.text(rx + 20 + w + 12, y0 + 57, "1-16 characters, default HELLO", 14, k.TEXT,
                        max_width=inner - w - 12))
    right.append(k.text(rx + 20, y0 + 88, "Usable characters (plus space):", 13, k.MUTED, max_width=inner))
    chars = ["0-9  A b C c d E F G H h I i J", "L n O o P q r S t U u y - _"]
    right.append(k.lines(rx + 20, y0 + 110, chars, 14, 20, fill=k.TEXT, mono=True, max_width=inner))
    right.append(k.text(rx + 20, y0 + 156, "A letter missing in one case is taken from the other "
                        "(a → A).", 13, k.MUTED, max_width=inner))
    rh = 156 + 18
    ph = max(lh, rh)
    out.append(k.panel(lx, y0, pw, ph))
    out.append(k.panel(rx, y0, pw, ph))
    out.extend(left)
    out.extend(right)
    return "".join(out), y0 + ph


# ---------------------------------------------------------------- animation
def style():
    win = 100.0 * STEP_S / PERIOD
    slide = ["0% { transform: translateX(0px); }"]
    for i in range(N_WIN):
        slide.append("%s { transform: translateX(%spx); }" % (pct(HOLD_S + i * STEP_S), k._n(i * TP_CW)))
    slide.append("100%% { transform: translateX(%spx); }" % k._n((N_WIN - 1) * TP_CW))
    end_x = k._n(round(tl(END_S) - tl(0), 2))
    return """
.win { animation: win %(P)ss step-end infinite; }
.rest { animation: gone %(P)ss step-end infinite; }
.slide { animation: slide %(P)ss step-end infinite; }
.fade { animation: fade %(P)ss step-end infinite; }
.hold { animation: hold %(P)ss linear infinite; }
.play { animation: play %(P)ss linear infinite; }
@keyframes win { 0%% { opacity: 1; } %(win).3f%% { opacity: 0; } 100%% { opacity: 0; } }
@keyframes gone { 0%% { opacity: 0; } 100%% { opacity: 0; } }
@keyframes slide { %(slide)s }
@keyframes fade { 0%% { opacity: 0.35; } %(t_hold)s { opacity: 1; } %(t_end)s { opacity: 0.35; } 100%% { opacity: 0.35; } }
@keyframes hold { 0%% { stroke-dashoffset: 100; opacity: 1; } %(t_hold)s { stroke-dashoffset: 0; opacity: 1; }
  %(t_hold2)s { stroke-dashoffset: 0; opacity: 1; } %(t_hold3)s { stroke-dashoffset: 0; opacity: 0.25; }
  %(t_end)s { stroke-dashoffset: 0; opacity: 0.25; } %(t_end2)s { stroke-dashoffset: 100; opacity: 0.25; }
  100%% { stroke-dashoffset: 100; opacity: 1; } }
@keyframes play { 0%% { transform: translateX(0px); opacity: 1; } %(t_end)s { transform: translateX(%(end_x)spx); opacity: 1; }
  %(t_end2)s { transform: translateX(%(end_x)spx); opacity: 0; } 100%% { transform: translateX(%(end_x)spx); opacity: 0; } }
""" % {"P": k._n(PERIOD), "win": win, "slide": " ".join(slide), "t_hold": pct(HOLD_S),
       "t_hold2": pct(HOLD_S + 0.6), "t_hold3": pct(HOLD_S + 1.0), "t_end": pct(END_S),
       "t_end2": pct(END_S + 0.4), "end_x": end_x}


def build():
    fsvg, bottom = facts()
    body = device() + hold_indicator() + timing() + tape() + fsvg
    H = int(bottom + k.BOTTOM + 10)     # 10 px air between the panels and the footer
    desc = ("Animated drawing of the COLMI R12 screen on firmware r12g2: hold the tap pad for about 2 s and "
            "HELLO scrolls across the 5-cell 7-segment screen, one cell every 380 ms for 21 steps (about 8 s). "
            "The text is set at build time with --greeting, 1-16 characters a 7-segment cell can show.")
    return k.card(W, H, "R12 greeting on a long press",
                  "Hold the tap pad for about 2 s and your text scrolls across the 5-cell screen.",
                  "CHANGELOG.md (r12g2), tools/r12_greet2.s, tools/build_r12greet.py (SEG7, encode_greeting)",
                  body, style(), texture="grid", accent=k.PURPLE, desc=desc, label="R12 · r12g2",
                  name="R12 greeting on a long press")


def main(out=None):
    return k.save(build(), out or k.out_path(NAME))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
