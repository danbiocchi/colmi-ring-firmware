"""Data-flow figure for the colmi-ring-tools README: where bytes and data go.

Default output: ../colmi-ring-tools/docs/img/data-flow.svg (the sibling repo
next to colmi-ring-firmware). Pass another path as the first argument.

Sources of every fact drawn (colmi-ring-tools README and code):
- Ring R09 / R12, stock or custom firmware: README intro.
- Bluetooth LE, one connection at a time on the R09 (unknown for the R12):
  README "Quick start / Free the ring".
- Commands go only to 6e400002 (16-byte commands) and de5bf72a (big-data
  requests): README "Safety rule"; colmi_ring_tools/ble.py module docstring.
- Packets from the ring arrive as notifications on 6e400003 and de5bf729:
  colmi_ring_tools/protocol.py CHAR_NOTIFY_V1, CHAR_NOTIFY_V2; colmi_ring_tools/ble.py
  start_notify loop.
- Allow-list checks the whole packet, not just the first byte; anything
  else is refused; is_permitted_v1() / is_permitted_v2() decide: README
  "Safety rule"; colmi_ring_tools/ble.py docstring.
- Allowed examples 03 (battery) and 1e 01 (live heart-rate stream start):
  README "Safety rule" table.
- Refused examples 81 (can rewrite the MAC address), a1 01 (wipes the
  stored history), ff 66 66 (factory reset): README "Safety rule" caution;
  colmi-ring-firmware doc 02 sections 5.7 and 11, doc 07 section 3.1.
- "Never sent" list (factory reset, power off, display or profile write,
  blood-pressure / ECG / blood-sugar measurement, "send raw hex", fuzzing):
  README "Safety rule" table.
- Command names and the crt command: README intro, "What do you want to
  do?" and command tables.
- Every packet written to the capture log before it is parsed:
  colmi_ring_tools/ble.py module docstring.
- captures/*.jsonl: one JSON object per line, every packet sent and
  received, flushed after each line, never edited: README "Captures";
  colmi_ring_tools/capture.py.
- colmi-ring-tools.sqlite (drawn as *.sqlite): sync and settings write it; raw packets of every sync,
  decoded samples and sleep sessions, settings log; syncing twice stores
  nothing twice; summary uses no Bluetooth: README "Database",
  "Commands: settings, sync, summary"; colmi_ring_tools/store.py schema.
- raw/raw-*.csv: one row per packet, each row written before it is
  printed: README "raw".
- data folder of the repo, COLMI_RING_TOOLS_DATA override, colmi-ring-tools talks to the
  ring and to nothing else: README intro, "Database", "Captures";
  colmi_ring_tools/capture.py default_capture_dir(), colmi_ring_tools/store.py.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402

W, H = 960, 724

STYLE = """
.out { animation: out 5s linear infinite; }
.out.o2 { animation-delay: -2.5s; }
.in { animation: in 4s linear infinite; }
.in.i2 { animation-delay: -1.33s; } .in.i3 { animation-delay: -2.66s; }
.led { animation: led 1.8s ease-in-out infinite; }
@keyframes out { 0% { transform: translate(0, 0); opacity: 0; } 8% { opacity: 1; }
  70% { opacity: 1; } 80% { transform: translate(-200px, 0); opacity: 0; }
  100% { transform: translate(-200px, 0); opacity: 0; } }
@keyframes in { 0% { transform: translate(0, 0); opacity: 0; } 10% { opacity: 1; }
  80% { opacity: 1; } 90% { transform: translate(220px, 0); opacity: 0; }
  100% { transform: translate(220px, 0); opacity: 0; } }
@keyframes led { 0%, 100% { opacity: 1; } 50% { opacity: 0.4; } }
"""

# geometry
RCX, RCY = 100, 277            # ring centre
OUT_Y, IN_Y = 220, 334         # the two Bluetooth lanes
PC_X0, PC_X1 = 380, 920        # "your PC" boundary
PC_Y0, PC_Y1 = 128, 680
IX0, IX1 = 396, 904            # inner content of the PC box
GATE = (144, 284)              # gate panel y range
LAB = (302, 430)               # colmi-ring-tools panel y range
FILES = (454, 622)             # file cards y range

COMMANDS = ["scan", "find", "info", "battery", "settings", "sync", "summary",
            "live", "measure", "raw", "monitor", "sensors-off"]

ALLOWED = [("03", "battery", True), ("1e 01", "live heart rate", True),
           ("81", "rewrites the MAC", False), ("a1 01", "wipes all history", False),
           ("ff 66 66", "factory reset", False)]

NEVER = ["factory reset", "power off", "display or profile write",
         "blood pressure, ECG or blood sugar", "\"send raw hex\"",
         "fuzzing (random bytes)"]

FILE_CARDS = [
    ("captures/*.jsonl", k.GREEN,
     "Every packet sent and received, one JSON line each, saved line by line. Never edited.",
     None),
    ("*.sqlite", k.BLUE,
     "History from sync, stored once: samples, sleep, every raw packet, settings log.",
     "summary reads it, no Bluetooth"),
    ("raw/raw-*.csv", k.BLUE,
     "The raw command's table, one row per packet, written before it is printed.",
     None),
]


def ring():
    out = ['<defs><linearGradient id="dfmetal" x1="0" y1="0" x2="1" y2="1">'
           '<stop offset="0" stop-color="#6e7681"/><stop offset="0.5" stop-color="#30363d"/>'
           '<stop offset="1" stop-color="#161b22"/></linearGradient></defs>']
    out.append(k.ellipse(RCX, RCY + 72, 40, 6, "#010409", opacity=0.8))
    out.append(k.ellipse(RCX, RCY, 44, 60, None, "url(#dfmetal)", 16))
    out.append(k.ellipse(RCX, RCY, 44, 60, None, k.BORDER, 1))
    out.append(k.rect(RCX - 13, RCY + 53, 26, 12, "#010409", "#484f58", 6))
    for dx in (-5.5, 5.5):
        out.append(k.circle(RCX + dx, RCY + 59, 2.6, k.GREEN, extra='class="led"'))
    s, w1 = k.pill(0, 0, "R09", k.BLUE, 13)
    s2, w2 = k.pill(0, 0, "R12", k.PURPLE, 13)
    px = RCX - (w1 + 8 + w2) / 2
    a, _ = k.pill(px, 360, "R09", k.BLUE, 13)
    b, _ = k.pill(px + w1 + 8, 360, "R12", k.PURPLE, 13)
    out.append(a + b)
    out.append(k.lines(RCX, 406, ["stock or custom", "firmware"], 13, 17, fill=k.MUTED,
                       anchor="middle", max_width=130))
    return "".join(out)


def link():
    """The Bluetooth LE section between the ring and the PC box."""
    out = []
    x_ring = RCX + 50
    cx = (x_ring + PC_X0) / 2 + 6
    out.append(k.arrow(IX0, OUT_Y, x_ring, OUT_Y, k.BLUE, 2, 10))
    out.append(k.arrow(x_ring, IN_Y, IX0, IN_Y, k.BLUE, 2, 10))
    out.append(k.text(cx, OUT_Y - 36, "commands", 13, k.TEXT, "600", "middle", max_width=200))
    out.append(k.text(cx, OUT_Y - 18, "6e400002 · de5bf72a", 12, k.MUTED, anchor="middle",
                      mono=True, max_width=200))
    out.append(k.text(cx, IN_Y + 22, "packets back", 13, k.TEXT, "600", "middle", max_width=200))
    out.append(k.text(cx, IN_Y + 38, "6e400003 · de5bf729", 12, k.MUTED, anchor="middle",
                      mono=True, max_width=200))
    out.append(k.text(cx, (OUT_Y + IN_Y) / 2 - 2, "Bluetooth LE", 16, k.BLUE, "bold", "middle",
                      max_width=200))
    out.append(k.text(cx, (OUT_Y + IN_Y) / 2 + 18, "R09: one connection at a time", 12, k.MUTED,
                      anchor="middle", max_width=200))
    # moving packets: allow-listed commands out, replies in
    for label, cls in (("03", "out"), ("1e 01", "out o2")):
        w = k.text_width(label, 12, mono=True) + 14
        x0 = PC_X0 - 8 - w
        s = k.rect(x0, OUT_Y - 11, w, 22, k.PANEL, k.BLUE, 11)
        s += k.text(x0 + w / 2, OUT_Y + 4, label, 12, k.BLUE, "600", "middle", True)
        out.append(k.group(s, cls=cls, opacity=0))
    for cls in ("in", "in i2", "in i3"):
        out.append(k.group(k.circle(x_ring + 14, IN_Y, 5, k.BLUE), cls=cls, opacity=0))
    return "".join(out)


def gate():
    y0, y1 = GATE
    out = [k.panel(IX0, y0, IX1 - IX0, y1 - y0, stroke=k.GREEN, rx=12)]
    out.append(k.lock(IX0 + 18, y0 + 14, 22, k.GREEN))
    out.append(k.text(IX0 + 50, y0 + 34, "Allow-list check", 17, k.TEXT, "bold", max_width=230))
    lw = 268
    p, h = k.paragraph(IX0 + 18, y0 + 62, "Checks the whole packet, not just the first byte. "
                       "Anything not on the list is refused.", lw, 13, 18, fill=k.TEXT)
    out.append(p)
    out.append(k.text(IX0 + 18, y1 - 16, "is_permitted_v1() / _v2()", 12, k.MUTED, mono=True,
                      max_width=lw))
    # examples
    ex = 686
    out.append(k.line(ex - 14, y0 + 16, ex - 14, y1 - 16, k.BORDER, 1))
    for i, (hexs, label, ok) in enumerate(ALLOWED):
        yy = y0 + 28 + i * 22
        out.append(k.mark(ex + 6, yy - 4, ok, 13))
        col = k.GREEN if ok else k.RED
        out.append(k.text(ex + 20, yy, hexs, 12, col, "600", mono=True, max_width=64))
        out.append(k.text(ex + 88, yy, label, 13, k.TEXT if ok else k.MUTED,
                          max_width=IX1 - ex - 88 - 12))
    return "".join(out)


def tool_panel():
    y0, y1 = LAB
    out = [k.panel(IX0, y0, IX1 - IX0, y1 - y0, stroke=k.BLUE, rx=12)]
    title = "colmi-ring-tools"
    out.append(k.text(IX0 + 18, y0 + 28, title, 18, k.BLUE, "bold", mono=True))
    sx = IX0 + 18 + k.text_width(title, 18, mono=True, bold=True) + 12
    out.append(k.text(sx, y0 + 27, "the crt commands you run on your PC", 13, k.MUTED,
                      max_width=IX1 - 18 - sx))
    # command chips, wrapped into rows
    x, y = IX0 + 18, y0 + 42
    gap = 7
    for c in COMMANDS:
        w = k.text_width(c, 12, mono=True) + 22
        if x + w > IX1 - 18:
            x, y = IX0 + 18, y + 30
        s, w = k.pill(x, y, c, k.BLUE, 12, mono=True)
        out.append(s)
        x += w + gap
    if y + 24 > y1 - 30:
        raise ValueError("command chips run into the note")
    out.append(k.text(IX0 + 18, y1 - 14, "Every packet goes into the capture log before it is parsed.",
                      13, k.TEXT, max_width=IX1 - IX0 - 36))
    # colmi-ring-tools -> gate: packets to send
    out.append(k.arrow(IX0 + 300, y0, IX0 + 300, GATE[1] + 2, k.GREEN, 2, 9))
    out.append(k.text(IX0 + 310, y0 - 5, "packets to send", 12, k.MUTED, max_width=140))
    return "".join(out)


def file_cards():
    y0, y1 = FILES
    gap = 12
    cw = (IX1 - IX0 - 2 * gap) / 3
    out = []
    for i, (name, color, body, extra) in enumerate(FILE_CARDS):
        x = IX0 + i * (cw + gap)
        out.append(k.arrow(x + cw / 2, LAB[1], x + cw / 2, y0 - 2, color, 2, 9))
        out.append(k.panel(x, y0, cw, y1 - y0, stroke=k.BORDER, rx=10))
        out.append(k.rect(x, y0 + 12, 4, y1 - y0 - 24, color, None, 2))
        out.append(k.text(x + 16, y0 + 26, name, 13, color, "bold", mono=True, max_width=cw - 28))
        p, h = k.paragraph(x + 16, y0 + 48, body, cw - 28, 13, 17, fill=k.TEXT)
        out.append(p)
        if extra:
            yy = y0 + 48 + h + 2
            p2, h2 = k.paragraph(x + 16, yy, extra, cw - 28, 12, 16, fill=k.MUTED)
            out.append(p2)
            if yy + h2 - 16 + 4 > y1 - 10:  # last baseline + descent
                raise ValueError("file card %s too short" % name)
        elif y0 + 48 + h - 10 > y1:
            raise ValueError("file card %s too short" % name)
    return "".join(out)


def pc_box():
    out = [k.rect(PC_X0, PC_Y0, PC_X1 - PC_X0, PC_Y1 - PC_Y0, k.BG, k.MUTED, 14, 1.5,
                  opacity=None, dash="6 6", extra='fill-opacity="0.55"')]
    s, w = k.pill(0, 0, "Your PC", k.TEXT, 13)
    tag_x = PC_X0 + 18
    out.append(k.rect(tag_x - 4, PC_Y0 - 14, w + 8, 28, k.BG))
    s, w = k.pill(tag_x, PC_Y0 - 12, "Your PC", k.TEXT, 13)
    out.append(s)
    cx = (PC_X0 + PC_X1) / 2
    out.append(k.text(cx, PC_Y1 - 32, "Nothing leaves your PC: the tool talks only to the ring.",
                      14, k.TEXT, "600", "middle", max_width=PC_X1 - PC_X0 - 32))
    out.append(k.text(cx, PC_Y1 - 13, "All three files go to this repo's data folder, or to $COLMI_RING_TOOLS_DATA.",
                      12, k.MUTED, anchor="middle", max_width=PC_X1 - PC_X0 - 32))
    return "".join(out)


def never_sent():
    x0, y0, x1, y1 = 40, 470, 360, PC_Y1
    out = [k.panel(x0, y0, x1 - x0, y1 - y0, stroke=k.RED, rx=12)]
    out.append(k.text(x0 + 18, y0 + 28, "Never sent by colmi-ring-tools", 16, k.TEXT, "bold", max_width=280))
    out.append(k.text(x0 + 18, y0 + 47, "There is no command for any of these.", 12, k.MUTED,
                      max_width=x1 - x0 - 36))
    for i, item in enumerate(NEVER):
        yy = y0 + 74 + i * 20
        out.append(k.cross(x0 + 25, yy - 4, 10, k.RED, 2))
        out.append(k.text(x0 + 40, yy, item, 13, k.TEXT, max_width=x1 - x0 - 58))
    if y0 + 74 + (len(NEVER) - 1) * 20 + 12 > y1:
        raise ValueError("never-sent list too long")
    return "".join(out)


def build():
    body = [pc_box(), ring(), link(), gate(), tool_panel(), file_cards(), never_sent()]
    desc = ("colmi-ring-tools data flow: the ring (R09 or R12) and colmi-ring-tools talk over Bluetooth LE. Every "
            "outgoing packet must pass an allow-list check of the whole packet; anything else, such "
            "as a factory reset, is refused. Every packet is logged to a JSONL capture file, history "
            "goes into a SQLite database and raw streams into CSV, all in the repo's data folder. "
            "Nothing leaves your PC.")
    return k.card(W, H, "How data moves through colmi-ring-tools",
                  "Only allow-listed commands reach the ring. Everything it sends back stays on your PC.",
                  "README.md (Safety rule, Database, Captures, raw); colmi_ring_tools/ble.py, capture.py, store.py",
                  "".join(body), STYLE, texture="grid", desc=desc, label="local only")


def default_out():
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.dirname(os.path.dirname(os.path.dirname(here)))  # colmi-ring-firmware
    return os.path.join(os.path.dirname(repo), "colmi-ring-tools", "docs", "img", "data-flow.svg")


def main(out=None):
    return k.save(build(), out or default_out())


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
