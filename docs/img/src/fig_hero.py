"""Hero banner for the colmi-ring-firmware README (docs/img/hero.svg).

Sources of every fact drawn (README.md and docs at commit 4cd2e7d):
- Tagline: README.md, first line of the repo description, and rings/rings.json
  (the goal is every Colmi ring; firmware is built for one R09 board, all 10
  steps done, and one R12 board, 7 of 10 steps done and 1 partial; every other board is a
  placeholder). It says "built", not "done", because the R12 is in progress.
- Hardware strings RT09CR2_V3.0 and RT11CR_V1.0: README.md intro and
  "Supported hardware and firmware" table.
- "48 places where the stock R09 firmware asks for a random number":
  README.md "The stock firmware invents values" ("48 call sites of the C
  library rand"); docs/20-r09-1.0-changes.md (rev2-sites: "all 48 rand
  callers"; sources list: "rand 0x8267cc xrefs (48 sites)"). Each call site
  is one place in the code that asks for a random number. Not "makes up a
  value": some sites only reseed (srand(rand()), doc 20 R2-7; rev2-sites
  §2 class (d)).
- "0": README.md "Every stock SpO2 reading was made up" ("No stock SpO2 value
  came from the sensor signal"); docs/r09-1.1-spo2-fix.md.
- "1": README.md and docs/16-security.md §3: "one crafted frame overruns the
  0x504-byte reassembly buffer into the update state. The next 03 chunk then
  erases and writes almost any flash sector"; confirmed in emulation on the
  vendor image (R09). Drawn in plain words: "crafted Bluetooth message" = the
  crafted frame, "anyone nearby" = anyone in Bluetooth range with no pairing
  (docs/16-security.md §1), "overwrite almost any part of its storage" =
  erase and write almost any flash sector. On the R12 the effect is inferred
  (doc 19 §9.1), so the callout says R09.
- Hex bytes in the background stream are real command bytes named in
  README.md (6E40 bf, c0, cd 01, 0c, 0d, 08 00, 08 01, ff 66 66; DE5B 62, 5b,
  60, 61, 5a 02, 03, 07) and the tools README (1e 01, 1e 02, 1e 03, a1 05,
  69 01 01). They are decoration, not a capture.
- The pulse trace inside the ring is an illustration, not data.
- Licence pills: README.md "License" (code MIT, docs CC BY 4.0).
- "checked in a CPU emulator": README.md intro.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402

W, H = 1200, 448

HEX = ["bf", "c0", "cd 01", "0c", "0d", "62", "5b", "60", "61", "5a 02", "03",
       "07", "08 00", "08 01", "ff 66 66", "1e 01", "1e 03", "1e 02", "a1 05",
       "69 01 01"]

STATS = [
    ("48", "places where the stock R09 firmware asks for a random number"),
    ("0", "stock R09 SpO2 values that came from the sensor signal"),
    ("1", "crafted Bluetooth message lets anyone nearby overwrite almost any part of a stock R09's storage"),
]

STYLE = """
.led { animation: led 1.8s ease-in-out infinite; }
.glow { animation: glow 1.8s ease-in-out infinite; transform-origin: center; transform-box: fill-box; }
.wave { animation: wave 3.6s ease-out infinite; transform-origin: center; transform-box: fill-box; }
.wave2 { animation-delay: 1.8s; }
.hex { animation: drift 40s linear infinite; }
.trace { stroke-dasharray: 30 70; animation: trace 3.6s linear infinite; }
@keyframes led { 0%, 100% { opacity: 1; } 50% { opacity: 0.45; } }
@keyframes glow { 0%, 100% { opacity: 0.55; transform: scale(1); } 50% { opacity: 0.2; transform: scale(0.8); } }
@keyframes wave { 0% { opacity: 0.5; transform: scale(0.4); } 100% { opacity: 0; transform: scale(1.6); } }
@keyframes drift { from { transform: translateY(0); } to { transform: translateY(-560px); } }
@keyframes trace { from { stroke-dashoffset: 100; } to { stroke-dashoffset: -100; } }
"""


def hex_stream(x0, y0, w, h):
    """Faint columns of real command bytes, scrolling up, clipped to a box."""
    cols = 5
    step_y = 28
    rows = 20  # 20 * 28 = 560 px, the scroll distance
    out = []
    for c in range(cols):
        x = x0 + 34 + c * (w - 68) / (cols - 1)
        for copy in range(2):
            for r in range(rows):
                b = HEX[(r * 7 + c * 3) % len(HEX)]
                y = y0 + 20 + copy * rows * step_y + r * step_y
                out.append(k.text(x, y, b, 13, k.BLUE if (r + c) % 6 else k.GREEN,
                                  anchor="middle", mono=True,
                                  opacity=0.22 if (r + c) % 6 else 0.4))
    clip = ('<defs><clipPath id="hexclip"><rect x="%d" y="%d" width="%d" height="%d" rx="12"/>'
            '</clipPath><linearGradient id="hexfade" x1="0" y1="0" x2="0" y2="1">'
            '<stop offset="0" stop-color="%s" stop-opacity="1"/>'
            '<stop offset="0.25" stop-color="%s" stop-opacity="0"/>'
            '<stop offset="0.75" stop-color="%s" stop-opacity="0"/>'
            '<stop offset="1" stop-color="%s" stop-opacity="1"/>'
            '</linearGradient></defs>' % (x0, y0, w, h, k.BG, k.BG, k.BG, k.BG))
    body = k.group(k.group("".join(out), cls="hex"), extra='clip-path="url(#hexclip)"')
    fade = k.rect(x0, y0, w, h, "url(#hexfade)", None, 12)
    return clip + body + fade


def ring(cx, cy):
    """Stylised smart ring, front view, sensor window on the inner bottom."""
    defs = ('<defs>'
            '<linearGradient id="metal" x1="0" y1="0" x2="1" y2="1">'
            '<stop offset="0" stop-color="#6e7681"/><stop offset="0.45" stop-color="#30363d"/>'
            '<stop offset="0.7" stop-color="#484f58"/><stop offset="1" stop-color="#161b22"/>'
            '</linearGradient>'
            '<linearGradient id="inner" x1="0" y1="0" x2="0" y2="1">'
            '<stop offset="0" stop-color="#010409"/><stop offset="1" stop-color="#21262d"/>'
            '</linearGradient>'
            '<radialGradient id="ledglow">'
            '<stop offset="0" stop-color="%s" stop-opacity="0.9"/>'
            '<stop offset="1" stop-color="%s" stop-opacity="0"/>'
            '</radialGradient></defs>' % (k.GREEN, k.GREEN))
    ro_x, ro_y = 122, 132           # outer band
    ri_x, ri_y, ri_dy = 94, 104, -8  # inner opening, raised for perspective
    band = ("M%d,%d a%d,%d 0 1,0 %d,0 a%d,%d 0 1,0 %d,0 Z "
            "M%d,%d a%d,%d 0 1,1 %d,0 a%d,%d 0 1,1 %d,0 Z" % (
                cx - ro_x, cy, ro_x, ro_y, 2 * ro_x, ro_x, ro_y, -2 * ro_x,
                cx - ri_x, cy + ri_dy, ri_x, ri_y, 2 * ri_x, ri_x, ri_y, -2 * ri_x))
    out = [defs]
    out.append(k.ellipse(cx, cy + ro_y + 18, ro_x * 0.9, 12, "#010409", opacity=0.8))
    out.append(k.ellipse(cx, cy + ri_dy, ri_x, ri_y, "url(#inner)"))
    # pulse trace inside the ring (illustration, not data)
    import math
    pts = []
    base = cy + ri_dy + 22
    for i in range(0, 157, 2):
        t = (i % 78) / 78.0
        y = (46 * math.exp(-((t - 0.25) / 0.07) ** 2)
             + 16 * math.exp(-((t - 0.52) / 0.09) ** 2))
        pts.append((cx - 78 + i, base - y))
    out.append(k.polyline(pts, k.GREEN, 2, opacity=0.35))
    out.append(k.polyline(pts, k.GREEN, 3, opacity=0.95,
                          extra='class="trace" pathLength="100"'))
    out.append(k.path(band, "url(#metal)", k.BORDER, 1, extra='fill-rule="evenodd"'))
    # highlight
    out.append(k.path("M%d,%d A%d,%d 0 0 1 %d,%d" % (cx - ro_x + 10, cy - 30, ro_x - 10, ro_y - 10,
                                                      cx + 20, cy - ro_y + 11),
                      None, "#c9d1d9", 2.5, opacity=0.35, extra='stroke-linecap="round"'))
    # sensor window on the band, bottom
    wy = cy + ri_dy + ri_y + 9
    out.append(k.rect(cx - 30, wy, 60, 18, "#010409", "#484f58", 9))
    out.append(k.circle(cx, wy + 9, 30, "url(#ledglow)", extra='class="glow"'))
    for dx in (-15, 15):
        out.append(k.circle(cx + dx, wy + 9, 4.5, k.GREEN, extra='class="led"'))
    out.append(k.rect(cx - 5, wy + 4, 10, 10, "#30363d", "#6e7681", 2, 0.8))
    for extra_cls in ("wave", "wave wave2"):
        out.append(k.circle(cx, wy + 9, 26, None, k.GREEN, 1.5, opacity=0,
                            extra='class="%s"' % extra_cls))
    return "".join(out)


def stat_box(x, y, w, h, number, label):
    out = [k.panel(x, y, w, h, fill=k.PANEL, rx=12)]
    out.append(k.rect(x, y + 14, 3, h - 28, k.RED, None, 1.5))
    out.append(k.text(x + 20, y + 54, number, 46, k.RED, "bold", max_width=w - 40))
    rows = k.wrap(label, w - 36, 17)
    if 84 + 22 * (len(rows) - 1) > h - 14:
        raise ValueError("stat label too long: %r" % label)
    out.append(k.lines(x + 20, y + 84, rows, 17, 22, fill=k.TEXT))
    return "".join(out)


def build():
    body = []
    body.append(hex_stream(36, 36, 368, H - 72))
    body.append(ring(220, 206))

    tx = 450
    tw = W - tx - 40
    body.append(k.text(tx, 92, "colmi-ring-firmware", 46, k.TEXT, "bold", max_width=tw))
    tag = ("Reverse engineering and replacement firmware for Colmi smart rings. "
           "Built so far: R09 and R12. Goal: every Colmi ring.")
    rows = k.wrap(tag, tw, 22)
    body.append(k.lines(tx, 128, rows, 22, 29, fill=k.MUTED))
    py = 128 + 29 * (len(rows) - 1) + 20
    s, _ = k.pills(tx, py, [("R09 · RT09CR2_V3.0", k.BLUE), ("R12 · RT11CR_V1.0", k.PURPLE),
                            ("checked in a CPU emulator", k.GREEN),
                            ("code MIT · docs CC BY 4.0", k.MUTED)], size=13)
    body.append(s)

    gap = 18
    bw = (tw - 2 * gap) / 3
    by, bh = py + 44, 190
    for i, (num, label) in enumerate(STATS):
        body.append(stat_box(tx + i * (bw + gap), by, bw, bh, num, label))
    if by + bh > H - 30:
        raise ValueError("hero content runs into the footer")
    body.append(k.text(tx, H - 16, "Sources: README.md, docs/16-security.md §3, docs/20-r09-1.0-changes.md, "
                       "docs/r09-1.1-spo2-fix.md", 12, k.MUTED, max_width=tw))

    desc = ("colmi-ring-firmware: reverse engineering and replacement firmware for Colmi smart "
            "rings. Built so far: R09 and R12. Goal: every Colmi ring. 48 places where the stock R09 "
            "firmware asks for a random number; 0 stock R09 SpO2 values came from the sensor "
            "signal; 1 crafted Bluetooth message lets anyone nearby overwrite almost any part of a stock "
            "R09's storage.")
    return k.card(W, H, None, None, None, "".join(body), STYLE, texture="hex",
                  desc=desc, name="colmi-ring-firmware")


def main(out=None):
    return k.save(build(), out or k.out_path("hero"))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
