"""What the stock R09 stores when a measurement fails (docs/img/invented-values.svg).

Sources of every number and label drawn (docs at commit 4cd2e7d):

Top block
- "48 rand() call sites": README.md "The stock firmware invents values";
  tools/ref/rev2-sites.md §2 "All 48 rand() callers (0x8267cc)".
- Breakdown of the 48, counted row by row from tools/ref/rev2-sites.md §2:
  - Live readings, 15: the 11 `69` tick sites 0x82a230 .. 0x82a4d4 plus the
    4 type-06 sites 0x82a570, 0x82a600, 0x82a638, 0x82a6e2 (type 06 is a `69`
    session: docs/20-r09-1.0-changes.md R2-18 "`69 06` tick").
  - Sleep, 12: sleep_stage_generate_random 0x844b26, 0x844b48;
    sleep_random_split 0x840e48, 0x840eae; cmd_fe_demo_sleep 8 sites
    0x84426c .. 0x84431c.
  - Blood pressure, 10: BP helper 0x834876, 0x8348a8, 0x8348da, 0x8348fe,
    0x834906 and BP 0x834994, 0x8349a6, 0x8349b4, 0x8349dc, 0x8349ee.
    "noise, clamps, reseeds": +/-rand noise (0x8348a8, 0x8348da, 0x834906,
    0x8349b4), range clamps (0x834994, 0x8349a6, 0x8349dc, 0x8349ee) and two
    srand(rand()) reseeds (0x834876, 0x8348fe).
  - Automatic readings, 9: SpO2 0x834314, 0x8343c0; HR 0x834654, 0x834676;
    stress 0x834b10, 0x834b26; HRV 0x834c98, 0x834cb2; temperature 0x834f0e.
    (0x834314 spo2_set_result also feeds live replies.)
  - Other, 2: blood sugar 0x834db2; hr_process stress2 0x8356f8, which no
    hr_open call reaches (class (d) in rev2-sites §2).
  - 15 + 12 + 10 + 9 + 2 = 48. The dice faces are decoration.

Rows (stock behaviour)
- HR < 40 awake -> random 40-49 (rand()%10 + 40), "includes 0 = no result":
  docs/04-storage.md §6.1; README table.
- HR > 120, fewer than 30 steps in the current plus previous minute ->
  random 95-104 (rand()%10 + 95): docs/04-storage.md §6.1. Both HR rows are
  labelled "automatic, awake": both need sleep-state byte 0x20BD48 == 0
  (docs/04-storage.md §6.1 table; README table "Heart rate, automatic,
  awake"). "At rest" is the steps condition, drawn in the "when" column.
- Stress: 0 (no result by tick 51) or outside 20..65 -> random 30-49:
  docs/04-storage.md §6.1. Capture evidence "18/21 stress values in 30-49"
  (drawn as "captured: 18/21 in 30-49"): docs/05-hr-spo2.md §5.2.
- HRV: 0 (no result by tick 60) or outside 30..50 -> random 30-49:
  docs/04-storage.md §6.1. Capture evidence "13/13 HRV values in 31-49":
  docs/05-hr-spo2.md §5.2.
- Skin temperature: no reading by tick 50 -> 36.0 or 36.1 °C (raw 360/361)
  from rand: docs/04-storage.md §6.1; docs/20-r09-1.0-changes.md T1-6.
- Skin temperature remap: below 36.0 °C -> (T-280)/8 + 360, else T + 10
  (0.1 °C units, so +1.0 °C); skin 28.0-36.0 °C squeezed into 36.0-37.0 °C:
  docs/20-r09-1.0-changes.md T1-6; README table.
- Sleep stages: type (light, deep, REM) and length from rand(); onset and
  wake are measured: docs/06-accel.md §6.5. The step pattern drawn is an
  illustration (labelled on the figure), not a recorded night; its order and
  lengths follow the generator rules quoted in §6.5.
- SpO2 hourly: 96-99 in practice, a pick from the list [99, 98, 97, 96]; the
  real curve output is 150 % or more: docs/05-hr-spo2.md §5.3; README "Every
  stock SpO2 reading was made up"; docs/r09-1.1-spo2-fix.md. When the run
  times out (no value by tick 65) it stores rand%7 + 93, a random 93-99:
  docs/05-hr-spo2.md intro and the auto-measurement table; docs/02-cmd-6e40.md
  ("no value by tick 65 -> rand 93..99 ... In practice it is always 96-99").
  Capture evidence "16 of 16 spo2 max/min values in 96-99" (drawn as
  "captured: 16/16" next to the 96-99 label): docs/05-hr-spo2.md §5.3.
- Red dots on the number lines are example draws (illustration); only the
  band edges are data.

Column "What 1.0 / 1.1 stores"
- HR < 40 awake -> 0 (no value): docs/20 §3.1 (T1-2). 1.1 keeps 30-39 as
  measured (B-008): docs/r09-1.1-sleep-hr-fixes.md; README "Stock against
  1.1" ("Heart rate of 30-39 bpm ... stored as measured").
- HR > 120 at rest -> measured value kept: tools/ref/rev2-sites.md §2
  (0x834676, T1-2).
- Stress 1-100 stored, else nothing (R2-4); HRV 1-254 stored, else nothing
  (R2-5): docs/20 §2.1, §3.1. Drawn as "the library's value" (README "Stock
  against 1.1"), with the amber note "derived from heart rate alone"
  (README "What is not fixed"; docs/20 §0 and R2-19: no beat detection).
- Temperature no reading -> 0: docs/20 §3.1 (T1-6).
- Remap -> raw skin value: docs/20 T1-6, §2.4 ("skin is not core
  temperature").
- Sleep stages -> stage 2 ("asleep"), no random split: docs/20 §3.1 (T2-2).
- SpO2: 1.0 stored none, 1.1 stores the corrected curve's value, not yet
  checked against a real oximeter: README; docs/r09-1.1-spo2-fix.md.

Bottom note
- "At rest the HRV library needs more beats than the run waits for, so almost
  every stored HRV and stress value is the random 30-49 fallback":
  README; docs/05-hr-spo2.md §5.2.
- "Stored data cannot tell real readings from substituted ones":
  docs/04-storage.md §6.1; README ("The phone app has no way to tell").
"""

import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402

W = 960

# Columns
AX, AW = 40, 150          # measurement
BX, BW = 204, 200         # when it happens
CX, CW = 424, 320         # what the stock R09 stores (424-744)
DX, DW = 764, 156         # what 1.0 / 1.1 stores (764-920)

STYLE = """
.roll { animation: roll 3.2s ease-in-out infinite; }
.draw { animation: draw 2.4s ease-in-out infinite; }
@keyframes roll { 0%, 100% { opacity: 1; } 50% { opacity: 0.35; } }
@keyframes draw { 0%, 100% { opacity: 0.95; } 50% { opacity: 0.15; } }
"""

def _glue(s):
    """Keep a unit on the line of its number: '36.0 °C' never breaks."""
    return re.sub(r" (°C|%|bpm|KB)(?=$|[\s.,;:)])", "\x01\\1", str(s))


def strict_w(s, size, mono=False, bold=False):
    """Width that satisfies both svgkit's estimate and the flat rule of thumb
    (0.62 em a character for mono, 0.56 em for sans)."""
    return max(k.text_width(s, size, mono, bold), len(str(s)) * size * (0.62 if mono else 0.56))


def wrap_s(s, width, size, bold=False):
    """Greedy word wrap with strict_w."""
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
    return rows


PIPS = {
    1: [(0, 0)],
    2: [(-1, -1), (1, 1)],
    3: [(-1, -1), (0, 0), (1, 1)],
    4: [(-1, -1), (1, -1), (-1, 1), (1, 1)],
    5: [(-1, -1), (1, -1), (0, 0), (-1, 1), (1, 1)],
    6: [(-1, -1), (1, -1), (-1, 0), (1, 0), (-1, 1), (1, 1)],
}


def die(cx, cy, size, face, color=k.RED, cls=None, extra=""):
    """A die face centred on (cx, cy)."""
    s = size
    body = k.rect(cx - s / 2, cy - s / 2, s, s, k.RED_FILL, color, s * 0.22, 1.2,
                  extra='fill-opacity="0.22"')
    off = s * 0.27
    r = max(1.3, s * 0.085)
    for px, py in PIPS[face]:
        body += k.circle(cx + px * off, cy + py * off, r, color)
    return k.group(body, cls=cls, extra=extra)


def list_icon(x, cy, color=k.RED):
    """Three short lines: 'picked from a list'."""
    out = ""
    for i in range(3):
        y = cy - 5 + i * 5
        out += k.circle(x + 2, y, 1.4, color)
        out += k.line(x + 6, y, x + 14, y, color, 1.8)
    return out


def remap_icon(x, cy, color=k.RED):
    """A funnel: a wide range squeezed into a narrow one."""
    d = "M%s,%s L%s,%s L%s,%s L%s,%s Z" % (x, cy - 7, x + 14, cy - 7,
                                           x + 9, cy + 7, x + 5, cy + 7)
    return k.path(d, k.RED_FILL, color, 1.2, extra='fill-opacity="0.3"')


# ------------------------------------------------------------ top block
GROUPS = [
    (15, "Live readings", "sessions the app starts (69)"),
    (12, "Sleep", "stages and demo sleep"),
    (10, "Blood pressure", "noise, clamps, reseeds"),
    (9, "Automatic readings", "HR, SpO2, HRV, stress, temp."),
    (2, "Other", "blood sugar, plus 1 never reached"),
]
assert sum(g[0] for g in GROUPS) == 48


def top_block(y0):
    out = []
    # big number
    out.append(k.text(AX, y0 + 92, "48", 96, k.RED, "bold"))
    out.append(k.text(AX, y0 + 124, "rand() call sites", 18, k.TEXT, "bold",
                      max_width=220))
    out.append(k.text(AX, y0 + 146, "in the stock R09 firmware", 14, k.MUTED,
                      max_width=220))
    out.append(k.text(AX, y0 + 166, "each one a place where the", 13, k.MUTED,
                      max_width=220))
    out.append(k.text(AX, y0 + 183, "code asks for a random number", 13, k.MUTED,
                      max_width=220))
    out.append(k.line(272, y0 + 8, 272, y0 + 186, k.BORDER, 1))

    # dice by subsystem
    gx0, gx1 = 296, 920
    out.append(k.text(gx0, y0 + 16, "Where the 48 call sites are", 14, k.TEXT, "bold",
                      max_width=300))
    n = len(GROUPS)
    gap = 14
    slot = (gx1 - gx0 - gap * (n - 1)) / n
    pitch, size = 22, 17
    rng = random.Random(48)
    idx = 0
    for gi, (count, name, sub) in enumerate(GROUPS):
        sx = gx0 + gi * (slot + gap)
        out.append(k.text(sx, y0 + 50, str(count), 24, k.RED, "bold", mono=True))
        for i in range(count):
            col, row = divmod(i, 3)
            cx = sx + size / 2 + col * pitch
            cy = y0 + 70 + row * pitch
            assert cx + size / 2 <= sx + slot
            out.append(die(cx, cy, size, rng.randint(1, 6), cls="roll",
                           extra='style="animation-delay:%.2fs"' % (idx * 0.067)))
            idx += 1
        ny = y0 + 70 + 2 * pitch + size / 2 + 22
        for j, ln in enumerate(wrap_s(name, slot - 4, 13, bold=True)):
            out.append(k.text(sx, ny + j * 17, ln, 13, k.TEXT, "bold", max_width=slot - 4))
            last = ny + j * 17
        for j, ln in enumerate(wrap_s(sub, slot - 4, 12)):
            yy = last + 17 + j * 16
            out.append(k.text(sx, yy, ln, 12, k.MUTED, max_width=slot - 4))
            assert yy + 8 <= y0 + 230 - 8, ("group label runs into the table", name)
    return "".join(out)


# ------------------------------------------------------------ number lines
def axis_ticks(sc, y, ticks, unit, fmt=str):
    out = [k.line(sc.r0, y, sc.r1, y, k.BORDER, 1.5)]
    for t in ticks:
        x = sc(t)
        out.append(k.line(x, y, x, y + 5, k.BORDER, 1))
        out.append(k.text(x, y + 19, fmt(t), 12, k.MUTED, anchor="middle", mono=True))
    if unit:
        out.append(k.text(sc.r1 + 10, y + 4, unit, 12, k.MUTED, max_width=CX + CW - sc.r1 - 10))
    return "".join(out)


def trigger_zone(sc, y, d0, d1):
    x0, x1 = sc(d0), sc(d1)
    return k.rect(x0, y - 7, x1 - x0, 14, k.MUTED, k.MUTED, 3, 1, dash="3 3",
                  extra='fill-opacity="0.10"')


def stored_band(sc, y, d0, d1, seed, n=9, discrete=None):
    x0, x1 = sc(d0), sc(d1)
    if x1 - x0 < 8:
        x0, x1 = (x0 + x1) / 2 - 4, (x0 + x1) / 2 + 4
    out = [k.rect(x0, y - 9, x1 - x0, 18, k.RED_FILL, k.RED, 4, 1.2,
                  extra='fill-opacity="0.28"')]
    rng = random.Random(seed)
    if discrete:
        xs = [sc(v) for v in discrete]
        for i, x in enumerate(xs):
            out.append(k.circle(x, y, 3.2, k.RED,
                                extra='class="draw" style="animation-delay:%.2fs"' % (i * 0.6)))
    else:
        for i in range(n):
            x = x0 + 3 + rng.random() * (x1 - x0 - 6)
            yy = y + (rng.random() - 0.5) * 9
            out.append(k.circle(x, yy, 2.6, k.RED, opacity=0.95,
                                extra='class="draw" style="animation-delay:%.2fs"' % (rng.random() * 2.4)))
    return "".join(out)


def c_label(y, icon, label, evidence=None):
    """Label line of column C: icon, red label, optional evidence at right."""
    out = []
    if icon == "die":
        out.append(die(CX + 8, y - 5, 15, 5))
    elif icon == "list":
        out.append(list_icon(CX + 1, y - 5))
    elif icon == "remap":
        out.append(remap_icon(CX + 1, y - 5))
    lw = strict_w(label, 14, mono=True, bold=True)
    out.append(k.text(CX + 24, y, label, 14, k.RED, "bold", mono=True, max_width=CW - 24))
    if evidence:
        ew = strict_w(evidence, 12)
        assert CX + 24 + lw + 12 <= CX + CW - ew, (label, evidence)
        out.append(k.text(CX + CW, y, evidence, 12, k.MUTED, anchor="end"))
    return "".join(out)


def row_text(y, metric, sub, when, fix, fix_ok=True, fix_note=None):
    out = []
    out.append(k.text(AX + 12, y + 22, metric, 15, k.TEXT, "bold", max_width=AW - 12))
    out.append(k.text(AX + 12, y + 40, sub, 12, k.MUTED, max_width=AW - 12))
    # column B stops 20 px short of column C (its icons start at CX)
    rows = wrap_s(when, BW, 13)
    for i, ln in enumerate(rows):
        out.append(k.text(BX, y + 22 + i * 18, ln, 13, k.TEXT, max_width=BW))
    # column D
    out.append(k.check(DX + 8, y + 17, 13) if fix_ok else k.mark(DX + 8, y + 17, None, 13))
    yy = y + 22
    for ln in wrap_s(fix, DW - 24, 13):
        out.append(k.text(DX + 24, yy, ln, 13, k.GREEN, max_width=DW - 24))
        yy += 17
    if fix_note:
        for ln in wrap_s(fix_note, DW - 24, 12):
            out.append(k.text(DX + 24, yy, ln, 12, k.AMBER, max_width=DW - 24))
            yy += 16
    return "".join(out), max(len(rows) * 18 + 22, yy - y)


def section(y, label, end=920):
    w = k.text_width(label, 13, bold=True)
    return (k.text(AX, y, label, 13, k.MUTED, "bold")
            + k.line(AX + w + 12, y - 4, end, y - 4, k.BORDER, 1))


def body():
    out = []
    y = k.TOP
    out.append(top_block(y))
    y += 230

    # column headers
    out.append(k.rect(AX, y, 880, 34, k.PANEL_2, k.BORDER, 8))
    hy = y + 22
    out.append(k.text(AX + 12, hy, "Measurement", 13, k.MUTED, "bold"))
    out.append(k.text(BX, hy, "When it happens", 13, k.MUTED, "bold"))
    out.append(k.text(CX, hy, "What the stock R09 stores", 13, k.RED, "bold"))
    out.append(k.text(DX, hy, "What 1.0 / 1.1 stores", 13, k.GREEN, "bold", max_width=DW))
    y += 34

    # key for column C
    ky = y + 22
    kx = CX
    out.append(k.rect(kx, ky - 10, 22, 12, k.RED_FILL, k.RED, 3, 1.2,
                      extra='fill-opacity="0.28"'))
    out.append(k.text(kx + 28, ky, "stored", 12, k.MUTED))
    kx += 28 + k.text_width("stored", 12) + 16
    out.append(k.rect(kx, ky - 10, 22, 12, k.MUTED, k.MUTED, 3, 1, dash="3 3",
                      extra='fill-opacity="0.10"'))
    out.append(k.text(kx + 28, ky, "what triggers it", 12, k.MUTED))
    kx += 28 + k.text_width("what triggers it", 12) + 16
    out.append(k.circle(kx + 4, ky - 4, 2.6, k.RED))
    out.append(k.text(kx + 12, ky, "example draws (illustration)", 12, k.MUTED,
                      max_width=920 - kx - 12))
    out.append(section(ky, "When a measurement fails", end=CX - 16))
    y += 34

    hr = k.Scale(0, 160, CX + 8, CX + 280)
    pct = k.Scale(0, 100, CX + 8, CX + 280)
    tmp = k.Scale(27, 38, CX + 56, CX + 280)
    spo = k.Scale(90, 100, CX + 8, CX + 280)

    zebra = [False]

    def row(h, metric, sub, when, fix, draw, fix_ok=True, fix_note=None):
        nonlocal y
        t, used = row_text(y, metric, sub, when, fix, fix_ok, fix_note)
        h = max(h, used + 8)          # grow the row if the wrapped text needs it
        if zebra[0]:
            out.append(k.rect(AX, y, 880, h, k.PANEL, None, 8, opacity=0.7))
        zebra[0] = not zebra[0]
        out.append(t)
        out.append(draw(y))
        y += h

    # 1. HR below 40
    def d_hr_low(y0):
        a = y0 + 46
        return (c_label(y0 + 22, "die", "random 40-49")
                + trigger_zone(hr, a, 0, 39) + stored_band(hr, a, 40, 49, 1, 5)
                + axis_ticks(hr, a + 14, [0, 40, 80, 120, 160], "bpm"))
    row(82, "Heart rate", "automatic, awake",
        "Measured below 40 bpm. No result counts as 0, so it lands here too.",
        "No value (0). 1.1 keeps 30-39 as measured", d_hr_low)

    # 2. HR above 120 at rest
    def d_hr_high(y0):
        a = y0 + 46
        return (c_label(y0 + 22, "die", "random 95-104")
                + trigger_zone(hr, a, 121, 160) + stored_band(hr, a, 95, 104, 2, 5)
                + axis_ticks(hr, a + 14, [0, 40, 80, 120, 160], "bpm"))
    row(82, "Heart rate", "automatic, awake",
        "Above 120 bpm with fewer than 30 steps in this and the last minute.",
        "The measured value", d_hr_high)

    # 3. Stress
    def d_stress(y0):
        a = y0 + 46
        return (c_label(y0 + 22, "die", "random 30-49", "captured: 18/21 in 30-49")
                + trigger_zone(pct, a, 0, 19) + trigger_zone(pct, a, 66, 100)
                + stored_band(pct, a, 30, 49, 3, 8)
                + axis_ticks(pct, a + 14, [0, 20, 40, 60, 80, 100], ""))
    row(82, "Stress", "automatic",
        "No result by tick 51, or a result outside 20-65.",
        "The library's value, or no value", d_stress,
        fix_note="derived from heart rate alone")

    # 4. HRV
    def d_hrv(y0):
        a = y0 + 46
        return (c_label(y0 + 22, "die", "random 30-49", "captured: 13/13 in 31-49")
                + trigger_zone(pct, a, 0, 29) + trigger_zone(pct, a, 51, 100)
                + stored_band(pct, a, 30, 49, 4, 8)
                + axis_ticks(pct, a + 14, [0, 20, 40, 60, 80, 100], ""))
    row(82, "HRV", "automatic",
        "No result by tick 60, or a result outside 30-50.",
        "The library's value, or no value", d_hrv,
        fix_note="derived from heart rate alone")

    # 5. Skin temperature, no reading
    def d_temp_none(y0):
        a = y0 + 46
        return (c_label(y0 + 22, "die", "36.0 or 36.1 °C")
                + stored_band(tmp, a, 36.0, 36.1, 5, discrete=[36.0, 36.1])
                + axis_ticks(tmp, a + 14, [28, 30, 32, 34, 36, 38], "°C"))
    row(82, "Skin temperature", "automatic",
        "No reading by tick 50.",
        "No value (0)", d_temp_none)

    y += 10
    out.append(section(y + 14, "On every reading"))
    y += 26

    # 6. Remap
    def d_remap(y0):
        top, bot = y0 + 54, y0 + 94
        out2 = [c_label(y0 + 22, "remap", "squeezed into 36.0-37.0 °C")]
        out2.append(k.text(CX, top + 4, "skin", 12, k.MUTED, max_width=44))
        out2.append(k.text(CX, bot + 4, "stored", 12, k.MUTED, max_width=50))
        out2.append(k.line(tmp.r0, top, tmp.r1, top, k.BORDER, 1.5))
        d = "M%s,%s L%s,%s L%s,%s L%s,%s Z" % (
            k._n(tmp(28)), top + 7, k._n(tmp(36)), top + 7,
            k._n(tmp(37)), bot - 9, k._n(tmp(36)), bot - 9)
        out2.append(k.path(d, k.RED_FILL, None, opacity=0.16))
        for v0, v1 in ((28, 36), (32, 36.5), (36, 37)):
            out2.append(k.line(tmp(v0), top + 7, tmp(v1), bot - 9, k.RED, 1, opacity=0.6))
        out2.append(trigger_zone(tmp, top, 28, 36))
        out2.append(k.text(tmp(32), top - 12, "real skin 28.0-36.0 °C", 12, k.MUTED,
                           anchor="middle"))
        out2.append(k.rect(tmp(36), bot - 9, tmp(37) - tmp(36), 18, k.RED_FILL, k.RED,
                           4, 1.2, extra='fill-opacity="0.28"'))
        out2.append(axis_ticks(tmp, bot + 14, [28, 30, 32, 34, 36, 38], "°C"))
        return "".join(out2)
    row(132, "Skin temperature", "automatic",
        "Every reading. Below 36.0 °C it is squeezed; from 36.0 °C up, 1.0 °C is added. "
        'It is stored as a "body" value.',
        "The raw skin value", d_remap)

    # 7. Sleep stages
    def d_sleep(y0):
        x0, x1 = tmp.r0, tmp.r1
        lv = {"light": y0 + 40, "REM": y0 + 56, "deep": y0 + 72}
        out2 = [c_label(y0 + 22, "die", "type and length: rand()")]
        out2.append(k.text(CX + CW, y0 + 22, "illustration", 12, k.AMBER, anchor="end"))
        for name, yy in lv.items():
            out2.append(k.text(CX, yy + 4, name, 12, k.MUTED, max_width=44))
            out2.append(k.line(x0, yy, x1, yy, k.GRID, 1))
        # Illustrative stage pattern, minutes, kept inside the generator's rules
        # (docs/06-accel.md §6.5): first light; after deep or REM, light; after
        # light: deep while the deep count <= 3, except REM when the one before
        # last was deep (deep only 1 in 3 and only with 1 deep so far); light
        # [9, 39] (hi 59 once the total reaches 180); first deep [19, 49], deep
        # 2-3 [6, 21] / [6, 41]; REM [9 + deep count, hi].
        seq = [("light", 34), ("deep", 25), ("light", 12), ("REM", 18), ("light", 20),
               ("deep", 15), ("light", 30), ("REM", 22), ("light", 26), ("deep", 10),
               ("light", 16), ("REM", 28), ("light", 14)]
        total = sum(s for _, s in seq)
        pts, x = [], x0
        for stage, s in seq:
            w = s * (x1 - x0) / total
            pts += [(x, lv[stage]), (x + w, lv[stage])]
            x += w
        out2.append(k.polyline(pts, k.RED, 2.4))
        for xx, lab, anc in ((x0, "onset: measured", "start"), (x1, "wake: measured", "end")):
            out2.append(k.line(xx, y0 + 32, xx, y0 + 80, k.GREEN, 2.5))
            out2.append(k.text(xx, y0 + 98, lab, 12, k.GREEN, anchor=anc))
        return "".join(out2)
    row(112, "Sleep stages", "light, deep, REM",
        "Every asleep stretch. Onset, wake and awake periods are measured; "
        "the stages are not.",
        "One stage: asleep", d_sleep)

    # 8. SpO2
    def d_spo2(y0):
        a = y0 + 46
        return (c_label(y0 + 22, "list", "96-99 in practice", "captured: 16/16")
                + stored_band(spo, a, 96, 99, 8, discrete=[96, 97, 98, 99])
                + axis_ticks(spo, a + 14, [90, 92, 94, 96, 98, 100], "%")
                + k.text(CX, a + 52, "or a random 93-99 when the run times out", 12, k.RED,
                         max_width=CW))
    row(114, "SpO2", "automatic, hourly",
        "Every reading. The formula gives 150 % or more, so a pick from the list "
        "99, 98, 97, 96 is stored instead.",
        "1.0: no value. 1.1: the computed value", d_spo2, fix_ok=None,
        fix_note="not yet checked against an oximeter")

    # bottom note
    y += 14
    note = ("At rest the HRV library needs more beats than the run waits for, so almost every "
            "stored HRV and stress value is the random 30-49 fallback. Stored data cannot tell "
            "an invented value from a real one.")
    nrows = wrap_s(note, 840, 14)
    nh = 25 + (len(nrows) - 1) * 19 + 18
    out.append(k.rect(AX, y, 880, nh, k.PANEL, k.BORDER, 10))
    out.append(k.rect(AX, y, 4, nh, k.RED, None, 2))
    out.append(k.lines(AX + 20, y + 25, nrows, 14, 19, max_width=840))
    y += nh
    return "".join(out), y


SOURCE = ("docs/04-storage.md §6.1, docs/05-hr-spo2.md §5.2-5.3, docs/06-accel.md §6.5, "
          "docs/20 §0-3, rev2-sites.md §2, README")
assert strict_w("Source: " + SOURCE, 12) <= W - 2 * k.PAD, "footer too wide"


def main(out=None):
    b, y_end = body()
    H = int(y_end + k.BOTTOM + 4)
    svg = k.card(
        W, H,
        "What the stock R09 stores when a measurement fails",
        'Instead of "no value", it stores a plausible random number as if it were measured.',
        SOURCE,
        b, style=STYLE, texture="grid", accent=k.RED, label="stock R09",
        desc=("When a stock R09 measurement fails or times out, the firmware stores a random "
              "number in a plausible range (heart rate 40-49 or 95-104, stress and HRV 30-49, "
              "skin temperature 36.0 or 36.1 °C). It also remaps every skin temperature, draws "
              "sleep stages at random and stores hourly SpO2 values of 96-99 in practice, or a random "
              "93-99 when the run times out. "
              "The stock firmware has 48 rand() call sites. Firmware 1.0 and 1.1 store the "
              "value the code computed, or no value."))
    k.save(svg, out or k.out_path("invented-values"))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
