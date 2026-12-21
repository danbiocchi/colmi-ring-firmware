"""Battery: the cost of real measurements (docs/img/battery.svg).

A model chart, not a measurement: estimated days between charges for stock
and for R09 firmware 1.0, and why the sensor runs longer.

Sources (docs at commit 4cd2e7d):
- Model, life = 7 days / ((1 - s) + s*D/D0); stock life taken as 7 days;
  s = PPG share of average current, assumed 0.4-0.8; D0 = 320 s/h if the
  stock 7 days included every automatic measurement, 209 s/h if only HR ran:
  docs/20-r09-1.0-changes.md §4 (README FAQ "Does it change battery life?").
- Case table, doc 20 §4:
    only HR on      D = 365  D0=320: 6.63 / 6.46 / 6.29  D0=209: 5.39 / 4.83 / 4.38
    typical         D = 478  D0=320: 5.85 / 5.40 / 5.02  D0=209: 4.62 / 3.95 / 3.45
    SpO2 no value   D = 546  D0=320: 5.46 / 4.92 / 4.47  D0=209: 4.26 / 3.56 / 3.06
  (s = 0.4 / 0.6 / 0.8). The "best" row (D = 469) is left out: it is within
  0.1 day of "typical".
- Summary ranges "about 4.4-6.6 days" (only HR) and "about 3.4-5.9 days"
  (typical): README FAQ and doc 20 §0. "about 3.1-5.5" for the SpO2 case is
  3.06-5.46 from the §4 table at one decimal.
- "Every row except the last assumes every automatic measurement is on";
  "1.0 switches nothing on": doc 20 §4, §0.
- Run lengths, doc 20 §4 table (h1 column = run lengths before 1.0):
    10 other 5-min marks, HR: 17 s each -> 30 s each (50 s on a failed run)
    :00 HR + temperature + stress + HRV: 61 s -> 51-60 s
    :30 HR + temperature + stress: 52 s -> 51 s
    :32 SpO2: 16 s -> 31-65 s; SpO2 seconds counted twice (two LED slots, assumed)
    wear checks: about 5 s -> about 5 s
  Per-hour sums drawn: 10 x 17 = 170, 10 x 30 = 300, 2 x 16 = 32,
  2 x 31-65 = 62-130. Totals: 170+61+52+32+5 = 320 = D0 (all measurements);
  typical D = 300+60+51+62+5 = 478; SpO2 never gives a value D = 546 (§4).
- "HR read from 30 s (settle)": doc 20 §2.2 T2-3; "about 30 s instead of
  about 17 s, because the value is read after the sensor settles": README FAQ.
  SpO2 stores only a value the library computed after tick 30: doc 20 §2.1
  R2-1..R2-3 (Where).
- 1.1: "when no HRV or stress value comes, the sensor stays on longer ...
  about 1.5 min an hour"; doc 20 describes 1.0 and is not changed by that
  note: docs/r09-1.1-spo2-fix.md "What is left"; README FAQ.
- Left out of the model: the sleep engine's own HR runs, the asleep retry,
  69 sessions; each failed HR run adds 20 s; the a0 battery log on the ring
  measures the real figure: doc 20 §4.
- "model outputs with stated assumptions, not measurements": README FAQ.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402

W = 960
X0, X1 = 40, 920          # card drawing area
IN = 24                   # inner padding of the two panels

# ---------------------------------------------------------------- data (doc 20 §4)
STOCK_DAYS = 7
CASES = [
    # name, sub, D, (s=0.4, 0.6, 0.8) with D0=320, same with D0=209, summary
    ("1.0, heart rate only", "the other measurements off", 365,
     (6.63, 6.46, 6.29), (5.39, 4.83, 4.38), "4.4-6.6"),
    ("1.0, typical", "every automatic measurement on", 478,
     (5.85, 5.40, 5.02), (4.62, 3.95, 3.45), "3.4-5.9"),
    ("1.0, SpO2 gets no value", "all on; each SpO2 run lasts 65 s", 546,
     (5.46, 4.92, 4.47), (4.26, 3.56, 3.06), "3.1-5.5"),
]

# sensor seconds per hour: name, sub, stock (lo, hi), 1.0 (lo, hi), labels
RUNS = [
    ("Heart-rate runs", "10 an hour, besides :00 and :30", (170, 170), (300, 300),
     "170 s  (10 × 17 s)", "300 s  (10 × 30 s)"),
    (":00 run", "HR, temperature, stress, HRV", (61, 61), (51, 60),
     "61 s", "51-60 s"),
    (":30 run", "HR, temperature, stress", (52, 52), (51, 51),
     "52 s", "51 s"),
    (":32 SpO2 run", "× 2 for 2 LED slots (assumed)", (32, 32), (62, 130),
     "32 s  (2 × 16 s)", "62-130 s  (2 × 31-65 s)"),
    ("Wear checks", "any time", (5, 5), (5, 5), "about 5 s", "about 5 s"),
]

CSS = """
.grow { transform-box: fill-box; transform-origin: 0% 50%;
        animation: grow 1.1s cubic-bezier(.2,.7,.2,1) both; }
.d1 { animation-delay: .15s; } .d2 { animation-delay: .3s; }
.d3 { animation-delay: .45s; } .d4 { animation-delay: .6s; }
@keyframes grow { from { transform: scaleX(0); } to { transform: scaleX(1); } }
.blink { animation: blink 2.4s ease-in-out infinite; }
@keyframes blink { 0%, 100% { opacity: 1; } 50% { opacity: .35; } }
"""


def battery_icon(x, y, level, color):
    """Small battery outline, top left (x, y), 34 x 16, fill share level."""
    out = k.rect(x, y, 30, 16, None, color, 3, 1.6)
    out += k.rect(x + 30.5, y + 5, 3, 6, color, None, 1)
    out += k.rect(x + 3, y + 3, 24 * level, 10, color, None, 1.5)
    return out


def days_panel(y0):
    """Panel A: estimated days between charges. Returns (svg, height)."""
    out = []
    px0, px1 = X0, X1
    # header
    out.append(battery_icon(px0 + IN, y0 + 22, 0.55, k.GREEN))
    out.append(k.text(px0 + IN + 46, y0 + 36, "Estimated days between charges", 18,
                      k.TEXT, "bold", max_width=330))
    note = "model outputs with stated assumptions, not measurements"
    s, w = k.pill(0, 0, note, k.AMBER, 13)
    out.append(k.group(s, "translate(%s,%s)" % (px1 - IN - w, y0 + 18)))

    # columns
    lab_x = px0 + IN                 # row labels
    lab_w = 236
    cx0, cx1 = 330, 768              # chart: 0-8 days
    sc = k.Scale(0, 8, cx0, cx1)
    val_x = 788                      # right column: summary range
    val_w = px1 - IN - val_x

    out.append(k.text(val_x, y0 + 74, "days", 13, k.MUTED, max_width=val_w))
    out.append(k.text(cx0, y0 + 74, "the model's estimate per charge", 13, k.MUTED,
                      max_width=cx1 - cx0))

    top = y0 + 92
    stock_c = top + 30
    rows_c = [stock_c + 84 + i * 84 for i in range(len(CASES))]
    axis_y = rows_c[-1] + 42

    # grid
    for t in sc.ticks(1):
        out.append(k.line(sc(t), top, sc(t), axis_y, k.GRID, 1))

    # stock row
    out.append(k.text(lab_x, stock_c - 4, "Stock firmware", 15, k.TEXT, "bold",
                      max_width=lab_w))
    out.append(k.text(lab_x, stock_c + 15, "the model's starting point", 13, k.MUTED,
                      max_width=lab_w))
    out.append(k.rect(cx0, stock_c - 10, sc(STOCK_DAYS) - cx0, 20, k.RED_FILL, None, 4,
                      extra='class="grow"'))
    out.append(k.text(val_x, stock_c + 7, "7", 22, k.RED, "bold", mono=True,
                      max_width=val_w))
    out.append(k.text(val_x + 22, stock_c + 6, "assumed", 13, k.MUTED,
                      max_width=val_w - 22))
    # stock reference line through the 1.0 rows
    xs = sc(STOCK_DAYS)
    out.append(k.line(xs, stock_c + 12, xs, axis_y, k.RED, 1.5, dash="4 5", opacity=0.8))
    out.append(k.text(xs - 6, axis_y - 8, "stock: 7 days", 12, k.RED, mono=True,
                      anchor="end", max_width=120))

    bar_h = 12
    for i, (name, sub, d, hi_d0, lo_d0, summary) in enumerate(CASES):
        c = rows_c[i]
        out.append(k.text(lab_x, c - 12, name, 15, k.TEXT, "bold", max_width=lab_w))
        out.append(k.text(lab_x, c + 7, sub, 13, k.MUTED, max_width=lab_w))
        out.append(k.text(lab_x, c + 25, "sensor on %d s per hour" % d, 12, k.MUTED,
                          mono=True, max_width=lab_w))
        # two sub-bars: upper D0 = 320, lower D0 = 209; ends are s = 0.8 and 0.4
        for j, (vals, yb, solid) in enumerate(((hi_d0, c - bar_h - 2, True),
                                               (lo_d0, c + 2, False))):
            v04, v06, v08 = vals
            xa, xb = sc(v08), sc(v04)
            out.append(k.rect(cx0, yb, xa - cx0, bar_h, k.GREEN, None, 3, opacity=0.08))
            if solid:
                body = k.rect(xa, yb, xb - xa, bar_h, k.GREEN, None, 3)
            else:
                body = k.rect(xa + 0.75, yb + 0.75, xb - xa - 1.5, bar_h - 1.5,
                              k.GREEN_FILL, k.GREEN, 3, 1.5)
            out.append(k.group(body, cls="grow d%d" % (i + 1)))
            out.append(k.line(sc(v06), yb + 2, sc(v06), yb + bar_h - 2, k.BG, 2.5))
            lbl = "%.2f-%.2f" % (v08, v04)
            out.append(k.text(xa - 8, yb + bar_h - 2, lbl, 12, k.TEXT if solid else k.MUTED,
                              anchor="end", mono=True, max_width=xa - 8 - cx0 - 4))
        out.append(k.text(val_x, c + 8, summary, 22, k.GREEN, "bold", mono=True,
                          max_width=val_w))

    # axis
    out.append(k.x_axis(sc, axis_y, sc.ticks(1), size=12))
    out.append(k.text(cx1 + 8, axis_y + 20, "days", 12, k.MUTED, max_width=40))

    # key
    ky = axis_y + 52
    out.append(k.rect(lab_x, ky - 10, 28, 11, k.GREEN, None, 3))
    out.append(k.text(lab_x + 38, ky, "Upper bar: the stock 7 days already ran every "
                      "measurement (D0 = 320 s/h).", 13, k.MUTED, max_width=820))
    ky2 = ky + 22
    out.append(k.rect(lab_x + 0.75, ky2 - 9.25, 26.5, 9.5, k.GREEN_FILL, k.GREEN, 3, 1.5))
    out.append(k.text(lab_x + 38, ky2, "Lower bar: the stock 7 days ran heart rate only "
                      "(D0 = 209 s/h).", 13, k.MUTED, max_width=820))
    ky3 = ky2 + 22
    out.append(k.rect(lab_x + 12, ky3 - 11, 4, 13, k.TEXT, None, 1))
    out.append(k.text(lab_x + 38, ky3, "Bar ends: s, the sensor's share of the average current, "
                      "assumed 0.4-0.8: s = 0.8 left, 0.4 right. Dark notch: s = 0.6.",
                      13, k.MUTED, max_width=820))
    ky4 = ky3 + 22
    out.append(k.line(lab_x + 8, ky4 - 4, lab_x + 20, ky4 - 4, k.AMBER, 2.5))
    out.append(k.text(lab_x + 38, ky4, "Which stock case is true is unknown: the ring's settings "
                      "were never read.", 13, k.AMBER, max_width=820))
    h = ky4 + 24 - y0
    return k.panel(px0, y0, px1 - px0, h) + "".join(out), h


def runs_panel(y0):
    """Panel B: why the sensor stays on longer. Returns (svg, height)."""
    out = []
    px0, px1 = X0, X1
    out.append(k.text(px0 + IN, y0 + 36, "Why: HR and SpO2 runs keep the sensor on longer", 18,
                      k.TEXT, "bold", max_width=520))
    lab_x = px0 + IN
    lab_w = 210
    bx0 = 290
    sc = k.Scale(0, 300, bx0, bx0 + 200)   # sensor seconds per hour
    side_x = 676                            # callout column
    side_w = px1 - IN - side_x

    cap = ("Heart rate is now read after the sensor settles (from 30 s), and SpO2 "
           "stores only a value computed after 30 s.")
    t, th = k.paragraph(lab_x, y0 + 62, cap, side_x - 24 - lab_x, 14, fill=k.MUTED)
    out.append(t)

    hy = y0 + 62 + th + 22
    leg, lw = k.legend(bx0, hy, [("stock / h1", k.RED_FILL), ("1.0", k.GREEN)],
                       size=13, gap=18)
    out.append(leg)
    out.append(k.text(lab_x, hy, "sensor seconds per hour", 13, k.MUTED,
                      max_width=lab_w))
    out.append(k.line(lab_x, hy + 12, side_x - 24, hy + 12, k.BORDER, 1))

    row_h = 54
    first = hy + 46
    for i, (name, sub, st, v1, st_l, v1_l) in enumerate(RUNS):
        c = first + i * row_h
        out.append(k.text(lab_x, c - 3, name, 14, k.TEXT, "bold", max_width=lab_w))
        out.append(k.text(lab_x, c + 14, sub, 12, k.MUTED,
                          max_width=lab_w - 6))
        # stock bar
        yb1, yb2, bh = c - 12, c + 2, 10
        out.append(k.rect(bx0, yb1, max(3, sc(st[1]) - bx0), bh, k.RED_FILL, None, 2,
                          extra='class="grow"'))
        out.append(k.text(max(sc(st[1]), bx0 + 3) + 8, yb1 + bh - 1, st_l, 12, k.MUTED,
                          mono=True, max_width=side_x - 12 - sc(st[1]) - 8))
        # 1.0 bar: solid to lo, lighter to hi
        g = k.rect(bx0, yb2, max(3, sc(v1[0]) - bx0), bh, k.GREEN, None, 2)
        if v1[1] > v1[0]:
            g += k.rect(sc(v1[0]), yb2, sc(v1[1]) - sc(v1[0]), bh, k.GREEN, None, 2,
                        opacity=0.4)
        out.append(k.group(g, cls="grow d1"))
        out.append(k.text(max(sc(v1[1]), bx0 + 3) + 8, yb2 + bh - 1, v1_l, 12, k.TEXT,
                          mono=True, max_width=side_x - 12 - sc(v1[1]) - 8))
    rows_end = first + (len(RUNS) - 1) * row_h + 26

    # callouts on the right
    cy = y0 + 22
    # 1. totals
    b1 = []
    b1.append(k.text(side_x + 16, cy + 26, "Sensor time per hour (D)", 14, k.TEXT, "bold",
                     max_width=side_w - 32))
    b1.append(k.text(side_x + 16, cy + 60, "320", 26, k.RED, "bold", mono=True))
    b1.append(k.arrow(side_x + 82, cy + 51, side_x + 118, cy + 51, k.MUTED, 2, 8))
    b1.append(k.text(side_x + 128, cy + 60, "478 s", 26, k.GREEN, "bold", mono=True,
                     max_width=side_w - 128 - 8))
    t, th = k.paragraph(side_x + 16, cy + 84, "Stock with every measurement on, then 1.0's "
                        "typical case. Up to 546 s if SpO2 never gives a value.", side_w - 32, 13,
                        fill=k.MUTED)
    b1.append(t)
    h1 = 84 + th - 4
    out.append(k.panel(side_x, cy, side_w, h1, fill=k.PANEL_2))
    out.append("".join(b1))
    cy += h1 + 12
    # 2. 1.1 extra (amber, not in the model)
    b2 = []
    b2.append(k.circle(side_x + 22, cy + 21, 4, k.AMBER, extra='class="blink"'))
    b2.append(k.text(side_x + 34, cy + 26, "1.1 can add more", 14, k.AMBER, "bold",
                     max_width=side_w - 50))
    t, th = k.paragraph(side_x + 16, cy + 48, "When no HRV or stress value comes, the "
                        "sensor stays on up to about 1.5 min an hour longer. Not in this "
                        "model.", side_w - 32, 13, fill=k.TEXT)
    b2.append(t)
    h2 = 48 + th - 4
    out.append(k.rect(side_x, cy, side_w, h2, k.AMBER, k.AMBER, 10, 1,
                      extra='fill-opacity="0.08" stroke-opacity="0.7" stroke-dasharray="5 4"'))
    out.append("".join(b2))
    cy += h2 + 12
    # 3. left out of the model
    b3 = []
    b3.append(k.text(side_x + 16, cy + 26, "Also left out", 14, k.TEXT, "bold",
                     max_width=side_w - 32))
    t, th = k.paragraph(side_x + 16, cy + 48, "The sleep engine's own HR runs, the asleep "
                        "retry, 69 sessions and the 20 s each failed HR run adds. The ring's "
                        "a0 battery log measures the real figure.", side_w - 32, 13, fill=k.MUTED)
    b3.append(t)
    h3 = 48 + th - 4
    out.append(k.panel(side_x, cy, side_w, h3, fill=k.PANEL_2))
    out.append("".join(b3))
    cy += h3

    h = max(rows_end, cy) + 22 - y0
    return k.panel(px0, y0, px1 - px0, h) + "".join(out), h


def main(out=None):
    a, ha = days_panel(k.TOP - 8)
    yb = k.TOP - 8 + ha + 16
    b, hb = runs_panel(yb)
    height = yb + hb + k.BOTTOM + 6
    svg = k.card(
        W, height,
        "Battery: the cost of real measurements",
        "Real values need longer sensor runs, so the model gives 1.0 fewer days per "
        "charge than stock.",
        "docs/20-r09-1.0-changes.md §4, docs/r09-1.1-spo2-fix.md, README FAQ",
        a + b, style=CSS, texture="grid", accent=k.AMBER, label="R09 · model",
        desc=("Model estimate, not a measurement: stock is taken as 7 days per charge; "
              "R09 firmware 1.0 gives about 4.4-6.6 days with only heart rate on and "
              "about 3.4-5.9 days in the typical case with every automatic measurement "
              "on, because a heart-rate run lasts about 30 s instead of about 17 s and "
              "SpO2 runs longer."))
    k.save(svg, out or k.out_path("battery"))
    return svg


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
