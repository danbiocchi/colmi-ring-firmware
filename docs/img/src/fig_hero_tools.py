"""Hero banner for the colmi-ring-tools README.

Default output: ../colmi-ring-tools/docs/img/hero.svg (the sibling repo next
to colmi-ring-firmware). Pass another path as the first argument.

Sources of every fact drawn (colmi-ring-tools/README.md):
- Name "colmi-ring-tools", "PC command-line tool that talks to Colmi R09 and R12 smart
  rings over Bluetooth LE": README intro.
- Commands and what they do (scan, find, sync, summary, live, raw, monitor):
  "What do you want to do?" table and the command tables.
- "live" and "raw" were run on a real R09 with an earlier version of the
  tool; the current "live", "raw", "measure" and "sensors-off" "have only been
  run against the fake ring in the tests": README "Tested on" and "What do you
  want to do?" (captures cited in colmi-ring-firmware docs 02, 05, 06, 07).
  Shown as an amber note on the live and raw tiles.
- data\\colmi-ring-tools.sqlite and data\\captures\\*.jsonl: "Database" and "Captures"
  (drawn as *.sqlite and captures/*.jsonl; the full database name does not fit
  beside the captures label).
- "colmi-ring-tools talks to the ring and to nothing else": README intro.
- Fixed allow-list of commands: "Safety rule".
- Packet chips on the Bluetooth path are allow-listed byte strings from the
  "Safety rule" table: 03 (battery), 50 55 aa (find device), 1e 01 (live
  heart-rate start), a1 05 (raw stream stop). All four are commands, so all
  four travel from the PC to the ring; what the ring sends back is drawn as
  plain dots (no bytes claimed).
- The crt command: README intro. Python 3.14+, Windows ("Tested on Windows
  only"): "Quick start / Install". The license is left to the README badge.
- Works with stock firmware and the custom firmware: README intro.
- Example command lines (scan, find 0605, sync A, summary A --days 2, live A):
  Quick start and "Live heart rate".
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402

W, H = 1200, 470

STYLE = """
.pkt { animation: fly 6s linear infinite; }
.pkt.p2 { animation-delay: -1.5s; } .pkt.p3 { animation-delay: -3s; } .pkt.p4 { animation-delay: -4.5s; }
.reply { animation: reply 3s linear infinite; } .reply.r2 { animation-delay: -1s; } .reply.r3 { animation-delay: -2s; }
.back { animation-name: flyback; }
.led { animation: led 1.8s ease-in-out infinite; }
.cursor { animation: blink 1.1s steps(1) infinite; }
@keyframes fly { 0% { transform: translate(0, 0); opacity: 0; } 6% { opacity: 1; }
  44% { opacity: 1; } 50% { transform: translate(-64px, 0); opacity: 0; } 100% { transform: translate(-64px, 0); opacity: 0; } }
@keyframes flyback { 0% { transform: translate(-64px, 0); opacity: 0; } 6% { opacity: 1; }
  44% { opacity: 1; } 50% { transform: translate(0, 0); opacity: 0; } 100% { transform: translate(0, 0); opacity: 0; } }
@keyframes reply { 0% { transform: translate(0, 0); opacity: 0; } 10% { opacity: 0.9; }
  85% { opacity: 0.9; } 100% { transform: translate(120px, 0); opacity: 0; } }
@keyframes led { 0%, 100% { opacity: 1; } 50% { opacity: 0.4; } }
@keyframes blink { 0% { opacity: 1; } 50% { opacity: 0; } }
"""

TILES = [
    ("scan · find", "list nearby rings, flash the LED", None),
    ("sync", "all stored history into a SQLite file", None),
    ("summary", "daily summaries from the database", None),
    ("monitor", "every packet the ring sends, decoded", None),
    ("live", "live heart rate", "real ring: older code"),
    ("raw", "raw sensor stream", "real ring: older code"),
]

TERMINAL = [
    "crt scan",
    "crt find 0605",
    "crt sync A",
    "crt summary A --days 2",
    "crt live A",
]


def tile(x, y, w, h, cmd, label, note):
    out = [k.panel(x, y, w, h, rx=10)]
    out.append(k.text(x + 14, y + 26, cmd, 16, k.BLUE, "600", mono=True, max_width=w - 28))
    rows = k.wrap(label, w - 28, 15)
    out.append(k.lines(x + 14, y + 50, rows, 15, 19, fill=k.TEXT))
    if note:
        ny = y + 50 + 19 * len(rows) + 1
        out.append(k.circle(x + 18, ny - 4, 3.5, k.AMBER))
        out.append(k.text(x + 27, ny, note, 13, k.AMBER, max_width=w - 41))
        if ny + 10 > y + h:
            raise ValueError("tile too short for %r" % cmd)
    return "".join(out)


def small_ring(cx, cy):
    out = ['<defs><linearGradient id="metal2" x1="0" y1="0" x2="1" y2="1">'
           '<stop offset="0" stop-color="#6e7681"/><stop offset="0.5" stop-color="#30363d"/>'
           '<stop offset="1" stop-color="#161b22"/></linearGradient></defs>']
    out.append(k.ellipse(cx, cy + 74, 52, 8, "#010409", opacity=0.8))
    out.append(k.ellipse(cx, cy, 62, 66, None, "url(#metal2)", 20))
    out.append(k.ellipse(cx, cy, 62, 66, None, k.BORDER, 1))
    out.append(k.rect(cx - 16, cy + 58, 32, 13, "#010409", "#484f58", 6.5))
    for dx in (-7, 7):
        out.append(k.circle(cx + dx, cy + 64.5, 3, k.GREEN, extra='class="led"'))
    out.append(k.text(cx, cy + 6, "R09 / R12", 13, k.MUTED, "600", "middle"))
    return "".join(out)


def laptop(x, y, w):
    sh = 176
    out = [k.rect(x, y, w, sh, "#21262d", "#484f58", 10)]
    out.append(k.rect(x + 10, y + 10, w - 20, sh - 20, "#010409", None, 5))
    tx, ty = x + 22, y + 36
    for i, cmd in enumerate(TERMINAL):
        yy = ty + i * 24
        out.append(k.text(tx, yy, ">", 13, k.GREEN, "bold", mono=True))
        out.append(k.text(tx + 16, yy, cmd, 13, k.TEXT, mono=True, max_width=w - 54))
    last = TERMINAL[-1]
    cx = tx + 16 + k.text_width(last, 13, mono=True) + 4
    out.append(k.rect(cx, ty + 4 * 24 - 12, 8, 15, k.GREEN, None, 1, extra='class="cursor"'))
    # base
    bx0, bx1 = x - 14, x + w + 14
    out.append(k.path("M%s,%s L%s,%s L%s,%s Q%s,%s %s,%s L%s,%s Q%s,%s %s,%s Z" % (
        x - 6, y + sh, x + w + 6, y + sh, bx1, y + sh + 14, bx1, y + sh + 20, bx1 - 8, y + sh + 20,
        bx0 + 8, y + sh + 20, bx0, y + sh + 20, bx0, y + sh + 14), "#30363d", "#484f58", 1))
    out.append(k.rect(x + w / 2 - 34, y + sh, 68, 6, "#21262d", None, 3))
    return "".join(out)


def database(x, y, label):
    rx, ry, h = 26, 8, 40
    out = [k.path("M%s,%s L%s,%s A%s,%s 0 0 0 %s,%s L%s,%s" % (
        x - rx, y, x - rx, y + h, rx, ry, x + rx, y + h, x + rx, y), k.PANEL_2, k.BLUE, 1.5)]
    out.append(k.ellipse(x, y, rx, ry, k.PANEL, k.BLUE, 1.5))
    out.append(k.path("M%s,%s A%s,%s 0 0 0 %s,%s" % (x - rx, y + h / 2, rx, ry, x + rx, y + h / 2),
                      None, k.BLUE, 1, opacity=0.6))
    out.append(k.text(x, y + h + 26, label, 12, k.MUTED, anchor="middle", mono=True))
    return "".join(out)


def file_icon(x, y, label):
    w, h, f = 40, 50, 12
    d = "M%s,%s L%s,%s L%s,%s L%s,%s L%s,%s Z" % (x - w / 2, y, x + w / 2 - f, y, x + w / 2, y + f,
                                                  x + w / 2, y + h, x - w / 2, y + h)
    out = [k.path(d, k.PANEL_2, k.GREEN, 1.5)]
    for i in range(3):
        out.append(k.line(x - 11, y + 20 + i * 8, x + 11, y + 20 + i * 8, k.GREEN, 1.5, opacity=0.6))
    out.append(k.text(x, y + h + 18, label, 12, k.MUTED, anchor="middle", mono=True))
    return "".join(out)


def packets(x_right, y):
    """Allow-listed byte strings moving between laptop (right) and ring (left)."""
    chips = [("03", k.BLUE, "pkt", y - 22), ("50 55 aa", k.BLUE, "pkt p3", y - 22),
             ("1e 01", k.BLUE, "pkt p2", y + 18), ("a1 05", k.BLUE, "pkt p4", y + 18)]
    out = []
    for label, color, cls, yy in chips:
        w = k.text_width(label, 12, mono=True) + 16
        s = k.rect(x_right - w, yy - 13, w, 22, k.PANEL, color, 11)
        s += k.text(x_right - w / 2, yy + 2, label, 12, color, "600", "middle", True)
        out.append(k.group(s, cls=cls, opacity=0))
    return "".join(out)


def replies(x_left, y):
    """Dots moving from the ring to the PC: what the ring sends back (no bytes claimed)."""
    return "".join(k.group(k.circle(x_left, y, 4, k.GREEN), cls="reply" + c, opacity=0)
                   for c in ("", " r2", " r3"))


def build():
    body = []
    lx = 48
    lw = 540
    body.append(k.text(lx, 92, "colmi-ring-tools", 46, k.TEXT, "bold", max_width=lw))
    tag = ("Your ring's data on your own PC: find, sync, live heart rate and raw sensor streams "
           "over Bluetooth")
    rows = k.wrap(tag, lw, 20)
    body.append(k.lines(lx, 128, rows, 20, 27, fill=k.MUTED))
    py = 128 + 27 * (len(rows) - 1) + 20
    s, pw = k.pills(lx, py, [("command: crt", k.BLUE), ("Python 3.14+", k.MUTED), ("Windows", k.MUTED),
                             ("stock + custom firmware", k.GREEN)])
    if pw > lw:
        raise ValueError("pills run into the ring")
    body.append(s)

    ty = py + 44
    gap = 12
    tw = (lw - 2 * gap) / 3
    th = 100
    for i, (cmd, label, note) in enumerate(TILES):
        r, c = divmod(i, 3)
        body.append(tile(lx + c * (tw + gap), ty + r * (th + gap), tw, th, cmd, label, note))
    if ty + 2 * th + gap > H - 30:
        raise ValueError("tiles run into the footer")

    # illustration, right side
    rcx, rcy = 672, 186
    body.append(small_ring(rcx, rcy))
    lpx, lpy, lpw = 900, 98, 270
    # Bluetooth path
    body.append(k.line(rcx + 76, rcy, lpx - 14, rcy, k.BLUE, 2, dash="2 8", opacity=0.6))
    body.append(k.text((rcx + 76 + lpx - 14) / 2, rcy - 52, "Bluetooth LE", 13, k.BLUE, "600", "middle"))
    body.append(k.lines((rcx + 76 + lpx - 14) / 2, rcy + 56, ["allow-listed", "commands only"], 12, 16,
                        fill=k.MUTED, anchor="middle"))
    body.append(replies(rcx + 82, rcy))
    body.append(packets(lpx - 4, rcy))
    body.append(laptop(lpx, lpy, lpw))
    body.append(k.rect(lpx + 6, lpy + 206, lpw - 12, 108, k.PANEL, k.BORDER, 12, dash="4 5"))
    body.append(database(lpx + 75, lpy + 226, "*.sqlite"))
    body.append(file_icon(lpx + 196, lpy + 218, "captures/*.jsonl"))
    body.append(k.lines(lpx - 18, lpy + 252, ["stays on", "your PC"], 14, 19, fill=k.TEXT,
                        weight="600", anchor="end"))
    body.append(k.arrow(lpx - 12, lpy + 258, lpx + 2, lpy + 258, k.MUTED, 1.5, 7))
    body.append(k.text(lpx + lpw / 2, H - 16, "colmi-ring-tools talks to the ring and nothing else", 12,
                       k.MUTED, anchor="middle"))
    body.append(k.text(lx, H - 16, "Source: colmi-ring-tools README", 12, k.MUTED))

    desc = ("colmi-ring-tools (the crt command), a Python command-line tool that gets a Colmi R09 or R12 "
            "ring's data onto your own PC over Bluetooth LE: scan and find rings, sync history into "
            "SQLite, daily summaries, live heart rate, raw sensor stream, every packet logged. It "
            "sends only allow-listed commands. An earlier version ran live and raw on a real R09; "
            "the current code has only been run against the fake ring in the tests.")
    return k.card(W, H, None, None, None, "".join(body), STYLE, texture="grid",
                  desc=desc, name="colmi-ring-tools")


def default_out():
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.dirname(os.path.dirname(os.path.dirname(here)))  # colmi-ring-firmware
    return os.path.join(os.path.dirname(repo), "colmi-ring-tools", "docs", "img", "hero.svg")


def main(out=None):
    return k.save(build(), out or default_out())


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
