"""What anyone within Bluetooth range can do (docs/img/attack-surface.svg).

Sources of every fact drawn (README.md and docs at commit 4cd2e7d):
- Two channels, 6E40 = commands, DE5B = bulk data and firmware updates:
  README.md "Words used here"; docs/16-security.md "Terms used below".
- "no pairing", "about 10 m", "ring is not connected to the phone":
  docs/16-security.md §1 and §3 (intro of the table).
- "The R09 accepts one connection at a time"; "for the R12 this is unknown":
  README.md "Until a fix is installed" and "What is not fixed";
  docs/16-security.md §3 (stack allows only 1 connection, doc 15 §2), §4;
  docs/19-r12-audit.md §9.1 (unknown for the R12). The diagram's pill says
  "(R09)" because the ring drawn is "R09 or R12".
- Command chips on the lanes (bf, c0, 08 00 on 6E40; 60, 62, 5a 02 on DE5B):
  README.md "The ring has no access control"; docs/17-hardening.md §1, §3.
- Risk ratings (High, Medium-high): docs/16-security.md §3 table, repeated in
  README.md. Rows without a rating in that table (raw flash 60/61; wipe, MAC
  and name rewrite; reboot, power-off, factory reset) show "not rated".
- Evidence notes under the ratings:
  - bf: "write confirmed; code execution inferred" (README.md table,
    docs/16-security.md §3).
  - raw flash 60/61, destructive commands: "confirmed in emulation on the
    vendor image" (docs/17-hardening.md §1, §3).
  - receive overflow: "confirmed in emulation on the vendor image"
    (docs/16-security.md §3, docs/17-hardening.md §3).
  - reads: "confirmed" (docs/16-security.md §3; 62 confirmed in emulation).
  - 5a 02: "confirmed in code ...; the effect is inferred, not tested in
    emulation" (docs/16-security.md §3, docs/19-r12-audit.md §9.2).
  - unsigned update: "confirmed" (docs/16-security.md §3).
- Row commands: bf (write up to 8 bytes anywhere); c0, cd, 0c, 0d on 6E40 and
  62, 5b on DE5B (reads); DE5B 60, 61 (raw flash); 0x504-byte reassembly
  buffer (receive overflow); DE5B 5a 02 (identity fields, up to 255 bytes);
  a1 01 wipe, 81 MAC rewrite, 18 x2 name to flash (docs/17-hardening.md §3
  "Destructive inventory"); 08 00 reboot, 08 01 power off, ff 66 66 factory
  reset (docs/17-hardening.md §1, §3; README.md "What is not fixed").
  Unsigned update: SHA-256 digest only, no signature (docs/16-security.md §3).
- Patched column (h1, which every 1.x image includes: README.md "The images"):
  - bf, raw flash 60-63, destructive commands refused/gated; receive bound
    (u1, part of h1): docs/17-hardening.md §1-2; README.md "Stock against 1.1"
    ("Memory writes, raw flash, receive overflow, wipe, MAC and name rewrite:
    closed").
  - reads: "c0 limited to an allow-list, the others closed" (README.md);
    live HR, SpO2, PPG stay readable through c0 (docs/17-hardening.md §1,
    README.md "What is not fixed").
  - 5a 02: H1a refuses 5a 02/04 and closes the route; later copies are not
    capped (docs/17-hardening.md §2, §9; README.md "What is not fixed").
  - updates still unsigned, H2 designed not built; 08 00, 08 01, ff 66 66
    still work, key for them (H1b) designed not built (docs/17-hardening.md
    §1, §8). The figure says "signed updates designed" and "a key for these
    designed" without the doc 17 item names (H1a, H1b, H2), which mean
    nothing to a reader of the figure alone.
- R12 note: every finding applies to the R12 (README.md "The R12 is the
  same"; docs/19-r12-audit.md §9.1); r12h1 is the same hardening ported line
  by line, c0 reads limited to the app slot (README.md "The images"); r12h1
  has no identity-field cap either (README.md "What is not fixed").
- The laptop, ring and phone drawings and the moving dots are illustration.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402


def strict_w(s, size, mono=False, bold=False):
    """Width that satisfies both svgkit's estimate and the flat rule of thumb
    (0.62 em a character for mono, 0.56 em for sans)."""
    return max(k.text_width(s, size, mono, bold), len(str(s)) * size * (0.62 if mono else 0.56))


def pill_s(x, y, label, color, size=13, mono=False, h=None):
    """svgkit.pill, but sized with strict_w so the label stays inside the
    pill by either width estimate. Returns (svg, width)."""
    h = h or size + 12
    w = strict_w(label, size, mono, True) + 22
    svg = k.rect(x, y, w, h, color, color, h / 2, 1, extra='fill-opacity="0.12"')
    svg += k.text(x + w / 2, y + h / 2 + size * 0.36, label, size, color, "600", "middle", mono)
    return svg, w


W = 960

# ---------------------------------------------------------------- rows
# (risk, risk colour, evidence, evidence colour, title, [(channel, ops)],
#  status key, status word, detail lines)
CLOSED, LIMITED, OPEN = "closed", "limited", "open"

ROWS = [
    ("High", k.RED, "code exec inferred", k.AMBER,
     "Write any memory address",
     [("6E40", "bf"), ("", "up to 8 bytes")],
     CLOSED, "closed", ["refused in h1"]),
    ("not rated", k.MUTED, "in emulation", k.MUTED,
     "Erase or write flash directly",
     [("DE5B", "60 61")],
     CLOSED, "closed", ["raw flash 60-63 gated in h1"]),
    ("High", k.RED, "in emulation", k.MUTED,
     "Overflow the update receive buffer",
     [("DE5B", None), ("", "one crafted frame, 0x504-byte buffer")],
     CLOSED, "closed", ["receive bound (u1, part of h1)"]),
    ("not rated", k.MUTED, "in emulation", k.MUTED,
     "Wipe, rewrite the MAC or the name",
     [("6E40", "a1 01 · 81 · 18 x2")],
     CLOSED, "closed", ["refused in h1"]),
    ("Medium-high", k.RED, "confirmed", k.MUTED,
     "Read any memory, pairing keys too",
     [("6E40", "c0 cd 0c 0d"), ("DE5B", "62 5b")],
     LIMITED, "limited", ["c0 allow-list, others closed;",
                          "live HR, SpO2, PPG readable"]),
    ("High", k.RED, "effect inferred", k.AMBER,
     "Store over-long identity fields",
     [("DE5B", "5a 02"), ("", "up to 255 bytes")],
     LIMITED, "route closed", ["5a 02/04 refused in h1;",
                               "later copies not capped yet"]),
    ("High", k.RED, "confirmed", k.MUTED,
     "Install unsigned firmware",
     [("DE5B", None), ("", "update: SHA-256 digest, no signature")],
     OPEN, "still open", ["signed updates designed,", "not built"]),
    ("not rated", k.MUTED, "in emulation", k.MUTED,
     "Reboot, power off, factory reset",
     [("6E40", "08 00 · 08 01 · ff 66 66")],
     OPEN, "still open", ["a key for these designed,", "not built"]),
]

# ---------------------------------------------------------------- layout
DIA_Y0 = 128            # top of the radio diagram
NOTE_Y = 300            # connection note banner
TH_Y = 384              # table header baseline
ROW_Y0 = 398            # first row top
ROW_H, ROW_GAP = 62, 6
COL_RISK, COL_CAP, COL_STOCK, COL_FIX = 56, 196, 540, 650
FIX_TEXT = COL_FIX + 34
RIGHT = W - k.PAD        # 920
H = ROW_Y0 + len(ROWS) * (ROW_H + ROW_GAP) - ROW_GAP + 96

STYLE = """
.pkt { opacity: 0; animation: pkt 3.2s linear infinite; }
@keyframes pkt { 0% { opacity: 0; transform: translateX(0); }
  10% { opacity: 1; } 80% { opacity: 1; }
  100% { opacity: 0; transform: translateX(200px); } }
.slot { animation: slot 2.4s ease-in-out infinite; }
@keyframes slot { 0%, 100% { stroke-opacity: 1; } 50% { stroke-opacity: 0.35; } }
.wave { opacity: 0; animation: wave 2.4s ease-out infinite;
  transform-box: fill-box; transform-origin: center; }
.wave2 { animation-delay: 1.2s; }
@keyframes wave { 0% { opacity: 0.7; transform: scale(0.5); }
  100% { opacity: 0; transform: scale(1.5); } }
"""


def laptop(x, y, color):
    """A small laptop outline; (x, y) top left of the screen, 96 wide."""
    return (k.rect(x + 8, y, 80, 54, k.PANEL, color, 6, 2)
            + k.rect(x + 16, y + 8, 64, 38, color, None, 3, opacity=0.12)
            + k.path("M%d,%d L%d,%d L%d,%d L%d,%d Z" % (
                x, y + 66, x + 8, y + 56, x + 88, y + 56, x + 96, y + 66),
                k.PANEL, color, 2, extra='stroke-linejoin="round"'))


def phone(x, y, color):
    """A phone outline, 44 x 78, top left at (x, y)."""
    return (k.rect(x, y, 44, 78, k.PANEL, color, 8, 2)
            + k.rect(x + 6, y + 10, 32, 52, color, None, 3, opacity=0.12)
            + k.circle(x + 22, y + 70, 3, color))


def diagram():
    out = []
    # attacker: a nearby device
    ax, ay = 52, DIA_Y0 + 26
    out.append(laptop(ax, ay, k.RED))
    out.append(k.circle(ax + 48, ay + 27, 9, None, k.RED, 2, opacity=0, extra='class="wave"'))
    out.append(k.circle(ax + 48, ay + 27, 9, None, k.RED, 2, opacity=0, extra='class="wave wave2"'))
    out.append(k.text(ax + 48, ay + 32, "?", 16, k.RED, "bold", "middle"))
    out.append(k.text(k.PAD, DIA_Y0 + 124, "Any nearby device", 15, k.TEXT, "bold",
                      max_width=170))
    out.append(k.text(k.PAD, DIA_Y0 + 143, "no pairing, about 10 m", 13, k.MUTED,
                      max_width=170))

    # the ring
    rcx, rcy = 500, DIA_Y0 + 62
    out.append(k.circle(rcx, rcy, 62, k.RED, None, opacity=0.06))
    out.append(k.ring_icon(rcx, rcy, 40, k.MUTED, k.RED))
    out.append(k.text(rcx, DIA_Y0 + 140, "Ring, stock firmware", 15, k.TEXT, "bold",
                      "middle", max_width=200))
    out.append(k.text(rcx, DIA_Y0 + 159, "R09 or R12", 13, k.MUTED, anchor="middle",
                      max_width=200))

    # two lanes from the device to the ring
    lanes = [
        (DIA_Y0 + 22, "6E40", "commands", ["bf", "c0", "08 00"], rcy - 22),
        (DIA_Y0 + 102, "DE5B", "bulk data, updates", ["60", "62", "5a 02"], rcy + 22),
    ]
    x0, xb = 190, 398    # starts clear of the "Any nearby device" label
    for i, (ly, ch, what, ops, ty) in enumerate(lanes):
        out.append(k.line(x0, ly, xb, ly, k.RED, 2, opacity=0.8))
        out.append(k.arrow(xb, ly, 446, ty, k.RED, 2, 10))
        lab = k.text(x0, ly - 16, ch, 14, k.BLUE, "bold", mono=True)
        lw = k.text_width(ch, 14, mono=True)
        lab += k.text(x0 + lw + 8, ly - 16, what, 13, k.MUTED,
                      max_width=xb - x0 - lw - 8)
        out.append(lab)
        # packets that fly along the lane (only visible while animated),
        # drawn first so the chips sit on top of them
        for j in range(3):
            out.append(k.circle(x0 + 2, ly, 4, k.RED, opacity=0,
                                extra='class="pkt" style="animation-delay:%.1fs"'
                                % (j * 1.07 + i * 0.5)))
        cx = x0 + 6
        for op in ops:
            s, w = k.pill(cx, ly - 12, op, k.RED, 13, mono=True, h=24)
            # an opaque backing so the lane line does not show through the chip
            out.append(k.rect(cx, ly - 12, w, 24, k.BG, None, 12))
            out.append(s)
            cx += w + 8
    # the phone and the one connection
    px, py = 846, DIA_Y0 + 24
    out.append(phone(px, py, k.GREEN))
    lx0, lx1, ly = rcx + 58, px - 12, rcy
    out.append(k.line(lx0, ly, lx1, ly, k.GREEN, 2.5, dash="6 6", extra='class="slot"'))
    s, w = pill_s(0, 0, "1 connection at a time (R09)", k.GREEN, 13)
    out.append(k.group(s, "translate(%s,%s)" % (round((lx0 + lx1 - w) / 2, 1), ly - 38)))
    out.append(k.text(px + 22, DIA_Y0 + 124, "Your phone", 15, k.TEXT, "bold", "middle",
                      max_width=150))
    out.append(k.text(RIGHT, DIA_Y0 + 143, "keep it connected", 13, k.MUTED, anchor="end",
                      max_width=200))
    return "".join(out)


def note():
    """Banner: when the rows apply, and the one-connection protection."""
    out = [k.rect(k.PAD, NOTE_Y, RIGHT - k.PAD, 62, k.BLUE, k.BLUE, 10, 1,
                  extra='fill-opacity="0.08" stroke-opacity="0.5"')]
    out.append(k.rect(k.PAD, NOTE_Y, 4, 62, k.BLUE, None, 2))
    x = k.PAD + 20
    out.append(k.text(x, NOTE_Y + 25,
                      "Every row needs two things: the device is in range and your phone is not connected.",
                      14, k.TEXT, max_width=RIGHT - x - 16))
    t1 = "Keep your phone connected: the R09 accepts one connection at a time."
    out.append(k.text(x, NOTE_Y + 47, t1, 14, k.GREEN, "600", max_width=600))
    px = x + k.text_width(t1, 14, bold=True) + 12
    s, w = pill_s(0, 0, "R12: unknown", k.AMBER, 13, h=22)
    out.append(k.group(s, "translate(%s,%s)" % (round(px, 1), NOTE_Y + 31)))
    assert px + w <= RIGHT - 16, "note pill overflows"
    return "".join(out)


def status_icon(key, x, cy):
    """Icon for the patched column, 20 px lock centred on cy."""
    y = cy - 12
    if key == CLOSED:
        return k.lock(x, y, 20, k.GREEN)
    if key == LIMITED:
        return k.lock(x, y, 20, k.AMBER)
    return k.lock(x, y, 20, k.AMBER, open=True)


STATUS_COLOR = {CLOSED: k.GREEN, LIMITED: k.AMBER, OPEN: k.AMBER}


def table():
    out = []
    hy = TH_Y
    out.append(k.text(COL_RISK, hy, "Risk on stock", 13, k.MUTED, "600", max_width=120))
    out.append(k.text(COL_CAP, hy, "What a nearby device can do", 13, k.MUTED, "600",
                      max_width=COL_STOCK - COL_CAP - 20))
    out.append(k.text(COL_STOCK, hy, "Stock", 13, k.MUTED, "600", max_width=100))
    out.append(k.text(COL_FIX, hy, "Patched: h1 and 1.x (R09)", 13, k.MUTED, "600",
                      max_width=RIGHT - COL_FIX - 12))

    for i, (risk, rcol, ev, evcol, title, cmds, key, word, detail) in enumerate(ROWS):
        y = ROW_Y0 + i * (ROW_H + ROW_GAP)
        cy = y + ROW_H / 2
        scol = STATUS_COLOR[key]
        out.append(k.panel(k.PAD, y, RIGHT - k.PAD, ROW_H, fill=k.PANEL, rx=8))
        out.append(k.rect(k.PAD, y, 4, ROW_H, scol, None, 2))

        # risk pill and evidence
        s, w = pill_s(0, 0, risk, rcol, 12, h=22)
        assert w <= 118, risk
        out.append(k.group(s, "translate(%s,%s)" % (COL_RISK, y + 9)))
        out.append(k.text(COL_RISK + 2, y + 50, ev, 12, evcol, max_width=COL_CAP - COL_RISK - 14))

        # capability: title, then channel + commands in mono
        out.append(k.text(COL_CAP, y + 25, title, 15, k.TEXT, "bold",
                          max_width=COL_STOCK - COL_CAP - 20))
        cx = COL_CAP
        for ch, ops in cmds:
            if ch:
                out.append(k.text(cx, y + 47, ch, 13, k.BLUE, "bold", mono=True))
                cx += k.text_width(ch, 13, mono=True) + 7
                if ops:
                    out.append(k.text(cx, y + 47, ops, 13, k.TEXT, mono=True))
                    cx += k.text_width(ops, 13, mono=True) + 16
                else:
                    cx += 4
            else:
                out.append(k.text(cx, y + 47, ops, 13, k.MUTED))
                cx += k.text_width(ops, 13) + 16
        assert cx - 16 <= COL_STOCK - 20, "command line overflows: %s" % title

        # stock: always open
        out.append(k.lock(COL_STOCK, cy - 12, 20, k.RED, open=True))
        out.append(k.text(COL_STOCK + 32, cy + 5, "open", 14, k.RED, "bold", max_width=70))

        # patched
        out.append(status_icon(key, COL_FIX, cy))
        if len(detail) == 1:
            out.append(k.text(FIX_TEXT, y + 25, word, 14, scol, "bold",
                              max_width=RIGHT - FIX_TEXT - 12))
            out.append(k.text(FIX_TEXT, y + 46, detail[0], 13, k.MUTED,
                              max_width=RIGHT - FIX_TEXT - 12))
        else:
            out.append(k.text(FIX_TEXT, y + 20, word, 14, scol, "bold",
                              max_width=RIGHT - FIX_TEXT - 12))
            for j, d in enumerate(detail):
                out.append(k.text(FIX_TEXT, y + 38 + j * 16, d, 13, k.MUTED,
                                  max_width=RIGHT - FIX_TEXT - 12))

    # R12 note under the table
    ny = ROW_Y0 + len(ROWS) * (ROW_H + ROW_GAP) - ROW_GAP + 30
    s, w = pill_s(k.PAD, ny - 16, "R12", k.PURPLE, 13, h=22)
    out.append(s)
    out.append(k.text(k.PAD + w + 12, ny,
                      "Same holes in the same code. r12h1 ports h1 line by line; its c0 reads only the app slot.",
                      13, k.TEXT, max_width=RIGHT - k.PAD - w - 12))
    out.append(k.text(k.PAD + w + 12, ny + 19,
                      "On the R12 the overflow's effect is inferred, not tested. No image caps the identity-field copies yet.",
                      13, k.TEXT, max_width=RIGHT - k.PAD - w - 12))
    return "".join(out)


def main(out=None):
    body = diagram() + note() + table()
    svg = k.card(
        W, H,
        "What anyone within Bluetooth range can do",
        "On stock firmware, no pairing is needed. h1 closes most holes; updates and resets stay open.",
        "docs/16-security.md §3-4, docs/17-hardening.md §1-3, §8-9, docs/19-r12-audit.md §9, README",
        body, style=STYLE, texture="grid", accent=k.RED,
        desc=("While the phone is not connected, stock R09 and R12 firmware let any nearby device, "
              "without pairing, write and read memory, erase flash, overflow the update buffer, "
              "wipe the ring and install unsigned firmware. The h1 hardening closes the writes, "
              "raw flash, the overflow and the wipe, limits c0 reads to an allow-list and closes "
              "the other reads, closes the route that stores over-long identity fields, and leaves "
              "unsigned updates and reboot, power-off and factory reset open."))
    return k.save(svg, out or k.out_path("attack-surface"))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
