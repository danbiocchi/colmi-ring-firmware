"""SpO2 curve chart (docs/img/spo2-curve.svg): the stock calibration curve, the
1.1 corrected curve and what each firmware actually stored.

Sources of every number and label drawn (docs at commit 4cd2e7d):

docs/r09-1.1-spo2-fix.md, "SpO2: cause":
- Stock curve SpO2 = 150 + 59.6*R + 14*R^2, exact constants 0x2580789/2^18,
  30525/512, 7160/512 (used to compute the plotted points).
- R is the ratio of ratios (AC1/DC1)/(AC0/DC0), slot 1 over slot 0; R > 0
  always, so the stock curve gives >= 150 % for every measurement.
- The library's own checks fit 150 - 59.6*R + 14*R^2: the 92-93 band, the
  "below 92" branch, the old C15 93-95 band, the stricter gate above
  R = 1.342, which is 95.2 % with that sign.
- Vendor picks: every pre-1.0 SpO2 value (96-99, every hour) was a pick,
  whatever the signal (emulator L1).
- 1.0: the library returns 117-390 (L2); the wrapper drops everything > 100;
  nothing is stored.
docs/r09-1.1-spo2-fix.md, "SpO2: fix":
- 1.1 uses -R (the corrected curve, plotted in green).
- Turning point R ~ 2.13, 86.6 %; past it the curve rises again, so a very
  low reading would come back as normal. R >= 2.0 now returns no value.
- Downstream gate T1-8 >= 70 (the stored range starts at 70); the wrapper
  drops > 100 (0x835bde, from "SpO2: cause").
docs/r09-1.1-spo2-fix.md, "Tests":
- L: h1 gives only picks 96-99 for R 0.5-2.5 (so the x range is 0.5-2.5);
  1.1 settles at 96 / 92 / 87 for R 1.3 / 1.5 / 1.8 (curve 96.1 / 92.0 /
  88.0); on 1.1 R 0.5 gives > 100 (no value), R 2.5 gives no output.
- A: good signal (R 1.4), 1.1 stores 94 at tick 31.
docs/r09-1.1-spo2-fix.md, "What is left":
- Not checked against an oximeter; slot 1 being red is inferred; app label
  "SpO2 (library, unvalidated)".
docs/05-hr-spo2.md §5.3: the curve constants and the vendor's 96-99 output
substitution in background mode.
README.md "Every stock SpO2 reading was made up": the library's range checks
"only make sense" with the minus (wording of the blue card).
Both marker kinds are emulator results ("Tests (emulator, ...)"): circles =
run L (library settles at), diamond = run A (value the automatic run stores);
the legend says "emulator" so neither reads as an on-ring measurement.
The y axis is labelled "SpO2, %" (not "from the curve"): the picks band and
the settled emulator values share the axis and are not raw curve values.

Note: the plotted curves use the exact constants. With them the turning
point is at about 86.5 %; the label quotes the doc's 86.6 % (the doc's
rounded-constant figure). The difference is under 1 px on this chart.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402

W, H = 960, 872

# Curve constants (docs/05-hr-spo2.md §5.3, docs/r09-1.1-spo2-fix.md)
C0 = 0x2580789 / 2 ** 18
C1 = 30525 / 512
C2 = 7160 / 512


def stock(r):
    return C0 + C1 * r + C2 * r * r


def fixed(r):
    return C0 - C1 * r + C2 * r * r


# ---------------------------------------------------------------- geometry
X0, X1 = 100, 700                  # plot area, R 0.5 .. 2.5
RX, RW = 726, 920 - 726            # right-hand note column
T0, T1 = 148, 328                  # top panel (stock scale), 100 .. 400 %
B0, B1 = 352, 632                  # bottom panel (zoomed), 60 .. 100 %

sx = k.Scale(0.5, 2.5, X0, X1)
sy_top = k.Scale(100, 400, T1, T0)
sy_bot = k.Scale(60, 100, B1, B0)

R_CUT = 2.0        # 1.1 cutoff
R_TURN = 2.13      # turning point as the doc states it
TURN_PCT = 86.6

STYLE = """
.draw { stroke-dasharray: 100; animation: draw 2.4s ease-out 0.3s both; }
.dot { animation: pop 0.5s ease-out both; }
.d1 { animation-delay: 1.4s; } .d2 { animation-delay: 1.7s; }
.d3 { animation-delay: 2.0s; } .d4 { animation-delay: 2.3s; }
@keyframes draw { from { stroke-dashoffset: 100; } to { stroke-dashoffset: 0; } }
@keyframes pop { from { opacity: 0; } to { opacity: 1; } }
"""


def samples(f, r0, r1, n=120):
    return [(r0 + (r1 - r0) * i / n, f(r0 + (r1 - r0) * i / n)) for i in range(n + 1)]


def pts(data, sy):
    return [(sx(r), sy(v)) for r, v in data]


def root_100():
    """R where the corrected curve equals 100 (smaller root)."""
    a, b, c = C2, -C1, C0 - 100
    return (-b - (b * b - 4 * a * c) ** 0.5) / (2 * a)


def _glue(s):
    """Keep a unit on the line of its number: '36.0 °C' never breaks."""
    return re.sub(r" (°C|%|bpm|KB)(?=$|[\s.,;:)])", "\x01\\1", str(s))


def strict_w(s, size, mono=False, bold=False):
    """Width that satisfies both svgkit's estimate and the flat rule of thumb
    (0.62 em a character for mono, 0.56 em for sans)."""
    return max(k.text_width(s, size, mono, bold), len(str(s)) * size * (0.62 if mono else 0.56))


def para(x, y, s, width, size=13, line_height=18, **kw):
    """Greedy wrap with strict_w, so no line is wider than width by either
    estimate. Returns (svg, height_used)."""
    bold = kw.get("weight", "normal") in ("bold", "600", "700")
    rows, cur = [], ""
    for word in _glue(s).split():
        trial = (cur + " " + word).strip()
        if cur and strict_w(trial, size, False, bold) > width:
            rows.append(cur)
            cur = word
        else:
            cur = trial
    if cur:
        rows.append(cur)
    rows = [r.replace("\x01", " ") for r in rows]
    for r in rows:
        if strict_w(r, size, False, bold) > width:
            raise ValueError("word too long: %r" % r)
    return k.lines(x, y, rows, size, line_height, **kw), len(rows) * line_height


def note(x, y, head, head_color, body, width, size=13):
    """Bold heading line plus a wrapped muted paragraph. Returns (svg, bottom)."""
    if strict_w(head, 14, bold=True) > width:
        raise ValueError("note heading too wide: %r" % head)
    out = k.text(x, y, head, 14, head_color, "bold", max_width=width)
    p, h = para(x, y + 20, body, width, size, line_height=18, fill=k.MUTED)
    return out + p, y + 20 + h - 18


def body():
    o = []
    # own hatch pattern for the "no value" region
    o.append('<defs><pattern id="spo2-hatch" width="8" height="8" '
             'patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
             '<line x1="0" y1="0" x2="0" y2="8" stroke="%s" stroke-width="2"/>'
             '</pattern></defs>' % k.GREEN)

    # plot backgrounds
    o.append(k.rect(X0, T0, X1 - X0, T1 - T0, k.PANEL, k.BORDER, 6, opacity=0.85))
    o.append(k.rect(X0, B0, X1 - X0, B1 - B0, k.PANEL, k.BORDER, 6, opacity=0.85))

    # grid lines
    for r in (1.0, 1.5, 2.0):
        o.append(k.line(sx(r), T0, sx(r), T1, k.GRID))
        o.append(k.line(sx(r), B0, sx(r), B1, k.GRID))
    for v in (150, 200, 250, 300, 350):
        o.append(k.line(X0, sy_top(v), X1, sy_top(v), k.GRID))
    for v in (70, 80, 90):
        o.append(k.line(X0, sy_bot(v), X1, sy_bot(v), k.GRID))

    # y tick labels (both panels) and the shared rotated axis label
    for v in (150, 200, 250, 300, 350, 400):
        o.append(k.text(X0 - 10, sy_top(v) + 4, str(v), 12, k.MUTED, anchor="end", mono=True))
    for v in (60, 70, 80, 90, 100):
        o.append(k.text(X0 - 10, sy_bot(v) + 4, str(v), 12, k.MUTED, anchor="end", mono=True))
    # Not "from the curve": the picks band and the emulator results are drawn
    # on this axis too, and neither is a raw curve value.
    o.append(k.text(0, 0, "SpO2, %", 13, k.MUTED, anchor="middle",
                    extra='transform="translate(52,%s) rotate(-90)"' % ((T0 + B1) / 2)))

    # axis break between the panels
    for x in (X0, X1):
        o.append(k.line(x - 7, T1 + 9, x + 7, T1 + 3, k.MUTED, 1.5))
        o.append(k.line(x - 7, B0 - 3, x + 7, B0 - 9, k.MUTED, 1.5))
    o.append(k.text(330, B0 - 8, "axis break: the two parts use different scales",
                    12, k.MUTED, max_width=360))

    # x axis
    o.append(k.x_axis(sx, B1, [0.5, 1.0, 1.5, 2.0, 2.5], fmt=lambda t: "%.1f" % t,
                      label="R, the ratio of ratios (AC1/DC1) / (AC0/DC0), no unit"))

    # ---------------------------------------------------- bottom panel bands
    # stored range 70-100 (gate >= 70, wrapper drops > 100)
    o.append(k.band(sx, sy_bot, 0.5, 2.5, 70, 100, k.GREEN, opacity=0.06, rx=0))
    o.append(k.line(X0, sy_bot(70), X1, sy_bot(70), k.GREEN, 1.2, dash="5 4", opacity=0.8))

    # 1.1 cutoff region R >= 2.0
    cx0 = sx(R_CUT)
    o.append(k.rect(cx0, B0, X1 - cx0, B1 - B0, "url(#spo2-hatch)", None, 0, opacity=0.10))
    o.append(k.line(cx0, B0, cx0, B1, k.GREEN, 1.5, dash="6 4"))
    o.append(k.text((cx0 + X1) / 2, B1 - 34, "no value", 14, k.GREEN, "bold",
                    anchor="middle", max_width=X1 - cx0 - 16))
    o.append(k.text((cx0 + X1) / 2, B1 - 15, "R \u2265 2.0", 13, k.GREEN,
                    anchor="middle", mono=True, max_width=X1 - cx0 - 16))

    # stock picks 96-99 (what the app was shown)
    o.append(k.band(sx, sy_bot, 0.5, 2.5, 96, 99, k.RED_FILL, opacity=0.38, rx=0))
    o.append(k.line(X0, sy_bot(99), X1, sy_bot(99), k.RED, 1.2, dash="3 3"))
    o.append(k.line(X0, sy_bot(96), X1, sy_bot(96), k.RED, 1.2, dash="3 3"))
    o.append(k.text(X0 + 12, sy_bot(96) - 6, "stock picks 96-99", 13, k.TEXT, "bold",
                    max_width=150))

    # ---------------------------------------------------- curves
    r100 = root_100()
    # stock curve (top panel)
    o.append(k.polyline(pts(samples(stock, 0.5, 2.5), sy_top), k.RED, 3))
    # 1.1 curve above 100 % (top panel): dropped, so faded and dashed
    o.append(k.polyline(pts(samples(fixed, 0.5, r100, 40), sy_top), k.GREEN, 2,
                        opacity=0.55, extra='stroke-dasharray="6 5"'))
    # link across the break
    o.append(k.line(sx(r100), T1, sx(r100), B0, k.GREEN, 1.5, dash="2 4", opacity=0.55))
    # 1.1 curve 100 % down to the cutoff (solid), then past the cutoff (faded)
    o.append(k.polyline(pts(samples(fixed, r100, R_CUT, 80), sy_bot), k.GREEN, 3.5,
                        extra='class="draw" pathLength="100"'))
    o.append(k.polyline(pts(samples(fixed, R_CUT, 2.5, 40), sy_bot), k.GREEN, 2,
                        opacity=0.55, extra='stroke-dasharray="6 5"'))

    # turning point
    tx, ty = sx(R_TURN), sy_bot(TURN_PCT)
    o.append(k.circle(tx, ty, 6, k.BG, k.GREEN, 2))
    o.append(k.line(tx, ty + 8, tx, ty + 30, k.MUTED, 1))
    o.append(k.text(tx - 4, ty + 46, "turning point", 13, k.TEXT, max_width=X1 - tx + 2))
    o.append(k.text(tx - 4, ty + 64, "R \u2248 2.13", 13, k.MUTED, mono=True,
                    max_width=X1 - tx + 2))
    o.append(k.text(tx - 4, ty + 82, "86.6 %", 13, k.MUTED, mono=True,
                    max_width=X1 - tx + 2))

    # emulator results (run L) and the end-to-end run (run A)
    for i, (r, v) in enumerate(((1.3, 96), (1.5, 92), (1.8, 87))):
        x, y = sx(r), sy_bot(v)
        o.append(k.group(k.circle(x, y, 6.5, k.GREEN, k.BG, 2)
                         + k.text(x, y + 24, str(v), 13, k.TEXT, "bold", "middle", mono=True),
                         cls="dot d%d" % (i + 1)))
    ax, ay = sx(1.4), sy_bot(94)
    dia = "M%s,%s L%s,%s L%s,%s L%s,%s Z" % (ax, ay - 8, ax + 8, ay, ax, ay + 8, ax - 8, ay)
    o.append(k.group(k.path(dia, k.GREEN, k.BG, 2)
                     + k.text(ax, ay + 26, "94", 13, k.TEXT, "bold", "middle", mono=True),
                     cls="dot d4"))

    # ---------------------------------------------------- in-plot labels
    # stock curve label (empty upper left of the top panel)
    o.append(k.text(X0 + 16, T0 + 26, "Stock curve", 15, k.RED, "bold", max_width=200))
    o.append(k.text(X0 + 16, T0 + 47, "150 + 59.6\u00b7R + 14\u00b7R\u00b2", 13, k.TEXT,
                    mono=True, max_width=240))
    o.append(k.text(X0 + 16, T0 + 67, "at least 150 % for every R > 0", 13, k.MUTED,
                    max_width=260))
    # 1.1 above 100 in the top panel
    o.append(k.text(sx(r100) + 12, T1 - 8, "\u2190 1.1 above 100 %: dropped, no value",
                    13, k.GREEN, max_width=300))

    # 1.1 legend box (empty lower left of the bottom panel)
    bx, by, bw, bh = X0 + 14, sy_bot(90) + 22, 218, 128
    o.append(k.rect(bx, by, bw, bh, k.BG, k.GREEN, 8, opacity=0.92))
    o.append(k.text(bx + 14, by + 24, "1.1 corrected curve", 15, k.GREEN, "bold",
                    max_width=bw - 28))
    o.append(k.text(bx + 14, by + 46, "150 - 59.6\u00b7R + 14\u00b7R\u00b2", 13, k.TEXT,
                    mono=True, max_width=bw - 28))
    o.append(k.circle(bx + 21, by + 72, 6, k.GREEN, k.BG, 2))
    # Both markers are emulator results (doc "Tests (emulator, test_v11_spo2.py)"):
    # L = what the library settles at, A = what the full automatic run stores.
    for s_, yy in (("library, emulator run L", by + 77), ("stored, emulator run A", by + 105)):
        if strict_w(s_, 13) > bw - 48:
            raise ValueError("legend label too wide: %r" % s_)
        o.append(k.text(bx + 36, yy, s_, 13, k.MUTED, max_width=bw - 48))
    dx, dy = bx + 21, by + 100
    o.append(k.path("M%s,%s L%s,%s L%s,%s L%s,%s Z" % (dx, dy - 7, dx + 7, dy, dx, dy + 7,
                                                       dx - 7, dy), k.GREEN, k.BG, 2))

    # ---------------------------------------------------- right-hand notes
    # 1.0 bracket over the top panel
    y_hi, y_lo = sy_top(390), sy_top(117)
    bxk = X1 + 10
    o.append(k.line(bxk, y_hi, bxk, y_lo, k.RED, 2))
    o.append(k.line(bxk - 6, y_hi, bxk, y_hi, k.RED, 2))
    o.append(k.line(bxk - 6, y_lo, bxk, y_lo, k.RED, 2))
    s, _ = k.pill(RX, T0 + 8, "1.0", k.BLUE)
    o.append(s)
    o.append(k.text(RX + 52, T0 + 26, "117-390 %", 15, k.TEXT, "bold", mono=True,
                    max_width=RW - 52))
    p, ph = para(RX, T0 + 58, "What the library really returned in the emulator "
                 "(run L2). The wrapper drops anything above 100, so 1.0 stored "
                 "no SpO2 at all.", RW, 13, line_height=18, fill=k.MUTED)
    o.append(p)
    if T0 + 58 + ph - 18 > sy_bot(97.5) - 16:
        raise ValueError("1.0 note runs into the picks note")

    # picks note, level with the 96-99 band
    o.append(k.line(X1 + 4, sy_bot(97.5), RX - 6, sy_bot(97.5), k.RED, 1.5))
    s, end = note(RX, sy_bot(97.5) + 5, "Stock picks 96-99", k.RED,
                  "Every hourly value before 1.0, whatever the signal "
                  "(emulator run L1).", RW)
    o.append(s)

    # stored range note
    s, end2 = note(RX, end + 30, "Stored range 70-100", k.GREEN,
                   "A 1.1 value is kept only if it passes the \u2265 70 gate and "
                   "is not above 100.", RW)
    o.append(s)

    # cutoff note
    s, end3 = note(RX, end2 + 30, "Cutoff at R \u2265 2.0", k.GREEN,
                   "Past the turning point the curve rises again, so a very low "
                   "reading would look normal. From R 2.0 up, 1.1 gives no value.", RW)
    o.append(s)
    if end3 + 6 > 700:
        raise ValueError("right-hand notes run into the bottom cards: %s" % end3)

    # ---------------------------------------------------- bottom cards
    cy, ch = 700, 124
    cw = (920 - 40 - 16) / 2
    # why the sign is wrong
    o.append(k.panel(40, cy, cw, ch, k.BLUE))
    o.append(k.text(58, cy + 28, "Why the sign must be a minus", 15, k.BLUE, "bold",
                    max_width=cw - 36))
    p, ph = para(58, cy + 52, "The library's own checks only make sense with a "
                 "minus: the 92-93 band, the below-92 branch, the 93-95 band and "
                 "the stricter gate above R = 1.342, which is 95.2 % with the minus.",
                 cw - 36, 13, line_height=18, fill=k.TEXT)
    o.append(p)
    if cy + 52 + ph - 18 > cy + ch - 14:
        raise ValueError("sign card overflows")
    # not validated
    x2 = 40 + cw + 16
    o.append(k.rect(x2, cy, cw, ch, k.PANEL, k.AMBER, 10, dash="6 4"))
    o.append(k.text(x2 + 18, cy + 28, "Not validated yet", 15, k.AMBER, "bold",
                    max_width=cw - 36))
    p, ph = para(x2 + 18, cy + 52, "1.1 uses the vendor's curve with the sign "
                 "fixed. It has not been checked against a real oximeter, and "
                 "slot 1 being the red light is inferred. Label it "
                 "\"SpO2 (library, unvalidated)\".", cw - 36, 13, line_height=18,
                 fill=k.TEXT)
    o.append(p)
    if cy + 52 + ph - 18 > cy + ch - 14:
        raise ValueError("not-validated card overflows")
    return "".join(o)


def main(out=None):
    svg = k.card(
        W, H,
        "Every stock SpO2 reading was a stand-in",
        "The vendor's curve has the wrong sign, so it never gave a usable value. 1.1 flips it.",
        "docs/r09-1.1-spo2-fix.md (cause, fix, tests, what is left), docs/05-hr-spo2.md \u00a75.3",
        body(), style=STYLE, accent=k.GREEN, label="R09",
        desc=("Chart of SpO2 against the light ratio R. The stock curve, 150 + 59.6 R + 14 R\u00b2, "
              "is at least 150 % for every R, so the stock firmware stored picked values of "
              "96-99 instead; "
              "firmware 1.1 flips the sign and gives 96, 92 and 87 % at R 1.3, 1.5 and 1.8 in "
              "the emulator, with no value at R 2.0 and above. Not yet checked against an "
              "oximeter."))
    return k.save(svg, out or k.out_path("spo2-curve"))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
