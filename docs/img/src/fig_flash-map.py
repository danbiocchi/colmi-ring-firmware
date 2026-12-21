"""Figure: inside the ring's flash (R09 flash map). Writes docs/img/flash-map.svg.

Top: the whole 512 KB flash drawn to scale (1 KB = 880/512 px), with
brackets for what the stock receive-overflow bug can reach and what the
patched firmware replaces, and the update path (temp bank -> app slot).
Below: three zoomed panels (not to scale) with every region's start and
end address, size and a short note.

Sources (repo at commit 4cd2e7d):
- Flash size 512 KB, 0x800000-0x87ffff, confirmed: docs/15-system-images.md §1.
- Every row, range and size: docs/15-system-images.md §1 table (canonical map):
  system config 0x800000-0x800fff 4 KB write-protected (patch write hook,
  ROM erase check, MPU region); OEM config 0x801000-0x801fff 4 KB (flash
  layout, Bluetooth address); OTA header 0x802000-0x802fff 4 KB (per-image
  table at 0x802190); ROM patch 0x803000-0x80cfff 40 KB; boot stub
  "secure_boot" 0x80d000-0x80dfff 4 KB, 528 bytes; Bluetooth upper stack
  0x80e000-0x825fff 96 KB, 91 KB used; app 0x826000-0x847e0b 135.5 KB;
  free rest of app slot 0x847e0c-0x849fff 8.5 KB; FTL 0x84a000-0x84dfff
  16 KB (settings, user config, bonding keys); OTA temp bank
  0x84e000-0x871fff 144 KB (holds a copy of the installed app); sport log
  0x872000-0x873fff 8 KB; activity 0x874000-0x875fff 8 KB; sleep
  0x876000-0x876fff 4 KB; SpO2 0x877000-0x877fff 4 KB; heart rate
  0x878000-0x879fff 8 KB; free 0x87a000-0x87afff 4 KB; stress, HRV,
  temperature 0x87b000-0x87dfff 12 KB; free 0x87e000-0x87ffff 8 KB.
  Same rows in docs/04-storage.md §2 (sleep split 2 KB + 2 KB there).
- Group spans are sums of those rows: 0x800000-0x825fff = 152 KB,
  0x826000-0x84dfff = 160 KB, 0x84e000-0x87ffff = 200 KB.
- The bar's "History" label covers 0x872000-0x87ffff (56 KB) but says 44 KB:
  the history rows sum to 8+8+4+4+8+12 = 44 KB; the other 12 KB
  (0x87a000, 0x87e000) is free and drawn dashed.
- OEM config note "layout, MAC": the config file holds the flash layout and
  the Bluetooth address (docs/15 §1); README calls that address the MAC.
- History retention (8-15 days, SpO2 16-31 days, sleep 8-15 nights):
  docs/04-storage.md §3.1 table.
- "8,692 B" free tail with the vendor image; h1 adds 276 bytes at
  0x847e0c-0x847f1f leaving 8,416 B: docs/15-system-images.md §1.1,
  docs/17-hardening.md §2.
- 1.0 appends an 80 B stub at 0x847f20 (78 B + 2 B pad):
  docs/20-r09-1.0-changes.md §0.
- 1.1 adds no appended code (helpers sit in dead code inside the app;
  "the appended area after 0x847f20 is not used"):
  docs/r09-1.1-sleep-hr-fixes.md, docs/r09-1.1-spo2-fix.md.
- The ROM refuses an app that ends past 0x84a000 (hard ceiling):
  docs/15-system-images.md §1.1.
- "8.5 KB for code and 12 KB for data, about 20.5 KB of the 512 KB":
  docs/15-system-images.md §1.1.
- Update path: DE5B OTA writes the temp bank, the bootloader copies the
  image into the app slot (copy, not swap): docs/15-system-images.md §1
  snapshot note, docs/04-storage.md §10 "Updates do not touch history".
- Receive overflow: one crafted frame (several GATT writes) makes the
  next update chunk erase and write almost any flash sector; only the
  write-protected system config 0x800000-0x800fff is out of reach;
  confirmed in emulation on the vendor image; closed by u1/h1 and the
  builds on h1: docs/15-system-images.md §2 (security findings),
  docs/16-security.md §3 table, docs/17-hardening.md §3, README
  "what changes" table (receive overflow: closed).
- Patched images (h1, 1.0, 1.1) change only the app image; storage
  layout unchanged: docs/04-storage.md "Applies to" and §10,
  docs/17-hardening.md §2.
- Mask ROM 0x0-0x40fff (the part that was read), outside flash; UART
  download mode chosen by the ROM from the P0_3 pad, nothing in flash can
  disable it (confirmed); "If the pad can be reached, a bricked ring can be
  rewritten"; pad location on the R09 board unknown (pill "R09 pad
  location: unknown"): docs/15-system-images.md §1.1, §6, §7. README: "There
  is no wired recovery for the R09".
- Updates are checked by a SHA-256 digest only, no signature:
  docs/15-system-images.md §4.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import svgkit as k  # noqa: E402


def _glue(s):
    """Keep a unit on the line of its number: '36.0 °C' never breaks."""
    return re.sub(r" (°C|%|bpm|KB)(?=$|[\s.,;:)])", "\x01\\1", str(s))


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

W = 960
X0, X1 = k.PAD, W - k.PAD          # 40 .. 920
KB = (X1 - X0) / 512.0             # px per KB on the to-scale bar


def kx(kb):
    """x of a flash offset given in KB from 0x800000."""
    return X0 + kb * KB


def off(addr):
    """KB offset of an absolute flash address."""
    return (addr - 0x800000) / 1024.0


# (start, end inclusive, short name, kind) for the to-scale bar.
# kind: sys (system images), app, free, ftl, temp, hist
SEGMENTS = [
    (0x800000, 0x800fff, "", "locked"),
    (0x801000, 0x801fff, "", "sys"),
    (0x802000, 0x802fff, "", "sys"),
    (0x803000, 0x80cfff, "ROM patch", "sys"),
    (0x80d000, 0x80dfff, "", "sys"),
    (0x80e000, 0x825fff, "Bluetooth stack", "sys"),
    (0x826000, 0x847e0b, "App image", "app"),
    (0x847e0c, 0x849fff, "", "free"),
    (0x84a000, 0x84dfff, "", "ftl"),
    (0x84e000, 0x871fff, "Update temp bank", "temp"),
    (0x872000, 0x879fff, "", "hist"),
    (0x87a000, 0x87afff, "", "free"),
    (0x87b000, 0x87dfff, "", "hist"),
    (0x87e000, 0x87ffff, "", "free"),
]

STYLE_FILL = {
    "locked": (k.GREEN_FILL, 0.55),
    "sys": (k.BLUE, 0.22),
    "app": (k.GREEN_FILL, 0.75),
    "ftl": (k.BLUE, 0.40),
    "temp": (k.BLUE, 0.13),
    "hist": (k.BLUE, 0.30),
}

CSS = (
    ".flow { stroke-dasharray: 6 10; animation: flow 1.6s linear infinite; }"
    "@keyframes flow { to { stroke-dashoffset: -32; } }"
    ".reach { animation: reach 3.2s ease-in-out infinite; }"
    "@keyframes reach { 0%, 100% { opacity: 0.10; } 50% { opacity: 0.22; } }"
)


def seg_rect(a, b, kind, y, h):
    x0, x1 = kx(off(a)), kx(off(b + 1))
    if kind == "free":
        return k.rect(x0 + 0.75, y + 0.75, x1 - x0 - 1.5, h - 1.5, None, k.MUTED,
                      0, 1.2, dash="3 3")
    fill, op = STYLE_FILL[kind]
    return k.rect(x0, y, x1 - x0, h, fill, None, 0, opacity=op)


def to_scale_bar():
    out = []
    # caption
    out.append(k.text(X0, 136, "To scale: all 512 KB of flash, 0x800000-0x87ffff",
                      13, k.MUTED, "600", max_width=420))
    # scale bar: 64 KB
    sbw = 64 * KB
    out.append(k.line(X1 - sbw, 131, X1, 131, k.MUTED, 2))
    out.append(k.line(X1 - sbw, 126, X1 - sbw, 136, k.MUTED, 1.5))
    out.append(k.line(X1, 126, X1, 136, k.MUTED, 1.5))
    out.append(k.text(X1 - sbw - 8, 136, "64 KB", 12, k.MUTED, anchor="end", mono=True))

    # red bracket: stock receive overflow reach 0x801000-0x87ffff
    rx0, rx1 = kx(off(0x801000)), X1
    ry = 168
    lab = "Stock firmware: one crafted frame lets the next update chunk erase and write any sector here"
    size = k.fit_size(lab, rx1 - rx0 - 190, 13)
    if strict_w(lab, size, bold=True) > rx1 - rx0 - 190:
        raise ValueError("overflow label too wide")
    out.append(k.text(rx0 + 4, ry - 8, lab, size, k.RED, "600",
                      max_width=rx1 - rx0 - 190))
    p, pw = pill_s(0, 0, "confirmed in emulation", k.RED, 12, h=20)
    out.append(k.group(p, "translate(%s,%s)" % (rx1 - pw, ry - 25)))
    out.append(k.path("M%s,%s L%s,%s L%s,%s L%s,%s" % (rx0, ry + 6, rx0, ry, rx1, ry, rx1, ry + 6),
                      None, k.RED, 2))

    # bar
    by, bh = 212, 50
    # red reach wash over the bar (pulses softly; resting state visible)
    out.append(k.rect(rx0, by - 4, rx1 - rx0, bh + 8, k.RED_FILL, None, 3,
                      opacity=0.14, extra='class="reach"'))
    out.append(k.rect(X0, by, X1 - X0, bh, k.PANEL, k.BORDER, 4))
    for a, b, name, kind in SEGMENTS:
        out.append(seg_rect(a, b, kind, by, bh))
    # thin separators at every region start
    for a, b, name, kind in SEGMENTS[1:]:
        x = kx(off(a))
        out.append(k.line(x, by, x, by + bh, k.BG, 1, opacity=0.9))
    out.append(k.rect(X0, by, X1 - X0, bh, None, k.BORDER, 4))
    # inner labels for the wide segments
    inner = [
        (0x803000, 0x80cfff, "ROM patch", "40 KB"),
        (0x80e000, 0x825fff, "Bluetooth stack", "96 KB"),
        (0x826000, 0x847e0b, "App image", "135.5 KB"),
        (0x84e000, 0x871fff, "Update temp bank", "144 KB"),
        # 0x872000-0x87ffff is 56 KB, but 12 KB of it is free (0x87a000, 0x87e000,
        # drawn dashed), so the history itself is 44 KB: 8+8+4+4+8+12.
        (0x872000, 0x87ffff, "History", "44 KB"),
    ]
    for a, b, name, size_s in inner:
        x0, x1 = kx(off(a)), kx(off(b + 1))
        cx, mw = (x0 + x1) / 2, x1 - x0 - 8
        if name == "History":  # dark backing: this label sits over thin rows
            bw = k.text_width(name, 14, bold=True) + 10
            out.append(k.rect(cx - bw / 2, by + 8, bw, 36, k.BG, None, 4, opacity=0.8))
        if k.text_width(name, 13, bold=True) <= mw:
            fs = k.fit_size(name, mw, 14, bold=True)
            out.append(k.text(cx, by + 22, name, fs, k.TEXT, "600", "middle", max_width=mw))
            out.append(k.text(cx, by + 39, size_s, 12, k.TEXT, anchor="middle", mono=True,
                              max_width=mw, opacity=0.85))
        else:  # narrow segment: name on two lines, size shown in the zoom below
            out.append(k.lines(cx, by + 21, name.split(" ", 1), 13, 16, fill=k.TEXT,
                               weight="600", anchor="middle", max_width=mw))

    # green lock over the system config sector
    lx = kx(0)
    out.append(k.lock(lx, 183, 13, k.GREEN))
    out.append(k.line(lx + 3.4, 201, lx + 3.4, by - 5, k.GREEN, 1.5))
    out.append(k.text(lx + 20, 198, "Write-protected: out of reach",
                      13, k.GREEN, "600", mono=False, max_width=kx(off(0x826000)) - lx - 30))

    # green bracket: patched firmware replaces the app image only
    gx0, gx1 = kx(off(0x826000)), kx(off(0x84a000))    # the whole app slot
    gy = 204
    out.append(k.path("M%s,%s L%s,%s L%s,%s L%s,%s" % (gx0, gy + 4, gx0, gy, gx1, gy, gx1, gy + 4),
                      None, k.GREEN, 2))
    glab = "Patched firmware: app slot only"
    out.append(k.text((gx0 + gx1) / 2, gy - 6, glab, 13, k.GREEN, "600", "middle",
                      max_width=gx1 - gx0 - 6))

    # the fix, on the same row, right-aligned over the temp bank and history
    p, pw = pill_s(0, 0, "overflow closed in h1, 1.0 and 1.1", k.GREEN, 12, h=20)
    if X1 - pw < gx1 + 20:
        raise ValueError("fix pill collides with the app bracket label")
    out.append(k.group(p, "translate(%s,%s)" % (X1 - pw, gy - 22)))

    # address ticks below the bar
    ty = by + bh
    ticks = [
        (0x800000, "0x800000", "start"),
        (0x80e000, "0x80e000", "middle"),
        (0x826000, "0x826000", "middle"),
        (0x84a000, "0x84a000", "end"),
        (0x84e000, "0x84e000", "start"),
        (0x872000, "0x872000", "middle"),
    ]
    for a, s, anchor in ticks:
        x = kx(off(a))
        out.append(k.line(x, ty, x, ty + 6, k.MUTED, 1))
        tx = x + (2 if anchor == "start" else -2 if anchor == "end" else 0)
        out.append(k.text(tx, ty + 20, s, 12, k.MUTED, anchor=anchor, mono=True))
    out.append(k.line(X1, ty, X1, ty + 6, k.MUTED, 1))
    out.append(k.text(X1, ty + 38, "0x87ffff", 12, k.MUTED, anchor="end", mono=True))

    # update path: temp bank -> app slot (bootloader copy)
    sx = kx(off(0x84e000)) + 70     # inside the temp bank
    ex = kx(off(0x826000)) + 110    # inside the app image
    top = ty + 2
    d = "M%s,%s C%s,%s %s,%s %s,%s" % (sx, top, sx, top + 70, ex, top + 70, ex, top + 12)
    out.append(k.path(d, None, k.BLUE, 2, opacity=0.45))
    out.append(k.path(d, None, k.BLUE, 2.5, extra='class="flow"'))
    out.append(k.arrow(ex, top + 22, ex, top + 3, k.BLUE, 2.5, 9))
    cy = top + 72
    lab = "Every update is written to the temp bank first; at boot the bootloader copies it into the app slot"
    out.append(k.text((sx + ex) / 2, cy, lab, 13, k.BLUE, anchor="middle",
                      max_width=X1 - X0 - 40))
    return "".join(out), cy


# ---------------------------------------------------------------- zoom panels
ROW_H, ROW_GAP = 42, 5
COLS = [(40, 272), (332, 272), (660, 260)]   # (x, width): the gutter before col 3 holds the copy arrow


def row(x, y, w, name, size_s, addr, note, kind, note_color=None):
    out = []
    if kind == "free":
        out.append(k.rect(x + 0.75, y + 0.75, w - 1.5, ROW_H - 1.5, None, k.MUTED, 6, 1.2,
                          dash="4 3"))
    else:
        out.append(k.rect(x, y, w, ROW_H, k.PANEL, k.BORDER, 6))
        fill, op = STYLE_FILL[kind]
        out.append(k.rect(x, y, w, ROW_H, fill, None, 6, opacity=op * 0.6))
        stripe = k.GREEN if kind in ("app", "locked") else k.BLUE
        out.append(k.rect(x, y, 4, ROW_H, stripe, None, 2))
    sw = k.text_width(size_s, 13, mono=True)
    name_w = w - 24 - sw - 10
    nsize = k.fit_size(name, name_w, 14, bold=True, min_size=12)
    out.append(k.text(x + 12, y + 18, name, nsize, k.TEXT if kind != "free" else k.MUTED,
                      "600", max_width=name_w))
    out.append(k.text(x + w - 10, y + 18, size_s, 13, k.TEXT, anchor="end", mono=True,
                      opacity=0.9))
    aw = k.text_width(addr, 12, mono=True)
    out.append(k.text(x + 12, y + 34, addr, 12, k.MUTED, mono=True))
    if note:
        nw = w - 12 - aw - 10 - 10
        out.append(k.text(x + w - 10, y + 34, note, 12, note_color or k.MUTED, anchor="end",
                          max_width=nw))
    return "".join(out)


def col_header(x, w, y, title, rng, color=k.TEXT):
    out = [k.text(x, y + 16, title, 15, color, "bold", max_width=w)]
    out.append(k.text(x, y + 34, rng, 12, k.MUTED, mono=True, max_width=w))
    return "".join(out)


def zoom_panels(y0):
    out = []
    hy = y0 + 30                      # header top
    ry = hy + 48                      # first row top
    # trapezoids from the to-scale bar ranges to the columns
    bar_ranges = [(0x800000, 0x826000), (0x826000, 0x84e000), (0x84e000, 0x880000)]
    for (a, b), (cx, cw) in zip(bar_ranges, COLS):
        xa, xb = kx(off(a)) + 1, kx(off(b)) - 1
        d = "M%s,%s L%s,%s L%s,%s L%s,%s Z" % (xa, y0 + 6, xb, y0 + 6, cx + cw, hy - 4, cx, hy - 4)
        out.append(k.path(d, k.BLUE, None, opacity=0.06))
        out.append(k.line(xa, y0 + 6, xb, y0 + 6, k.BLUE, 2, opacity=0.5))
    out.append(k.text(X1, y0 + 22, "Zoomed in below: not to scale", 12, k.MUTED,
                      anchor="end"))

    # ---- column 1: boot and system images
    x, w = COLS[0]
    out.append(col_header(x, w, hy, "Boot and system images", "0x800000-0x825fff · 152 KB"))
    rows1 = [
        ("System config (FT)", "4 KB", "0x800000-0x800fff", "write-protected", "locked", k.GREEN),
        ("OEM config", "4 KB", "0x801000-0x801fff", "layout, MAC", "sys", None),
        ("OTA header", "4 KB", "0x802000-0x802fff", "image table", "sys", None),
        ("ROM patch", "40 KB", "0x803000-0x80cfff", "ROM hooks", "sys", None),
        ("Boot stub secure_boot", "4 KB", "0x80d000-0x80dfff", "528 B used", "sys", None),
        ("Bluetooth stack", "96 KB", "0x80e000-0x825fff", "91 KB used", "sys", None),
    ]
    y = ry
    for name, size_s, addr, note, kind, nc in rows1:
        out.append(row(x, y, w, name, size_s, addr, note, kind, nc))
        y += ROW_H + ROW_GAP
    # lock on the system config row
    out.append(k.lock(x + w - 72, ry + 7, 11, k.GREEN))

    # not-in-flash box
    by = y + 3
    bh = ry + 9 * (ROW_H + ROW_GAP) - ROW_GAP - by
    out.append(k.rect(x, by, w, bh, k.PANEL, k.BORDER, 8, dash="5 4"))
    out.append(k.text(x + 14, by + 21, "Outside flash: the mask ROM", 14, k.TEXT,
                      "bold", max_width=w - 28))
    out.append(k.text(x + 14, by + 38, "0x0-0x40fff, as dumped", 12, k.MUTED,
                      mono=True, max_width=w - 28))
    # docs/15 §6: "If the pad can be reached, a bricked ring can be rewritten."
    # Kept to 3 lines; the pill below carries the "if the pad can be reached" part.
    rows = wrap_s("Flash cannot turn off its wired download mode: via the pad, a bricked "
                  "ring can be rewritten.", w - 28, 13)
    out.append(k.lines(x + 14, by + 58, rows, 13, 17, fill=k.TEXT, max_width=w - 28))
    py = by + 58 + (len(rows) - 1) * 17 + 10
    p, pw = pill_s(x + 14, py, "R09 pad location: unknown", k.AMBER, 12, h=22)
    if pw > w - 28:
        raise ValueError("mask ROM pill too wide")
    out.append(p)
    if py + 22 > by + bh - 8:
        raise ValueError("mask ROM box overflows")

    # ---- column 2: app and settings
    x, w = COLS[1]
    out.append(col_header(x, w, hy, "App and settings", "0x826000-0x84dfff · 160 KB"))
    rows2 = [
        ("App (vendor 3.00.03)", "135.5 KB", "0x826000-0x847e0b", "update target", "app", k.GREEN),
        ("Free: app slot tail", "8.5 KB", "0x847e0c-0x849fff", "for code", "free", None),
        ("FTL: settings store", "16 KB", "0x84a000-0x84dfff", "pairing keys", "ftl", None),
    ]
    y = ry
    for name, size_s, addr, note, kind, nc in rows2:
        out.append(row(x, y, w, name, size_s, addr, note, kind, nc))
        y += ROW_H + ROW_GAP

    # where the patched images end
    by = y + 3
    bh2 = 162
    out.append(k.rect(x, by, w, bh2, k.PANEL, k.BORDER, 8))
    out.append(k.rect(x, by, 4, bh2, k.GREEN, None, 2))
    out.append(k.text(x + 14, by + 22, "What the patched images add", 14, k.TEXT, "bold",
                      max_width=w - 28))
    items = [
        ("h1", "+276 B, 0x847e0c-0x847f1f"),
        ("1.0", "+80 B stub at 0x847f20"),
        ("1.1", "no new tail code"),
    ]
    iy = by + 46
    for tag, s in items:
        p, pw = k.pill(x + 14, iy - 15, tag, k.GREEN, 12, mono=True, h=20)
        out.append(p)
        out.append(k.text(x + 64, iy, s, 12, k.TEXT, mono=True, max_width=w - 76))
        iy += 27
    rows = wrap_s("Hard ceiling: the ROM refuses an app that ends past 0x84a000.",
                  w - 28, 13)
    out.append(k.lines(x + 14, iy + 2, rows, 13, 18, fill=k.MUTED, max_width=w - 28))
    ph = len(rows) * 18
    if iy + 2 + ph - 18 > by + bh2 - 12:  # last baseline vs box bottom
        raise ValueError("patched images box overflows")

    # free-space stat
    sy = by + bh2 + 8
    sh = ry + 9 * (ROW_H + ROW_GAP) - ROW_GAP - sy
    out.append(k.rect(x, sy, w, sh, k.PANEL, k.BORDER, 8, dash="5 4"))
    big = "20.5 KB"
    bw = k.text_width(big, 30, bold=True)
    out.append(k.text(x + 14, sy + 42, big, 30, k.TEXT, "bold"))
    out.append(k.text(x + 14 + bw + 10, sy + 25, "of 512 KB is", 13, k.MUTED,
                      max_width=w - 38 - bw))
    out.append(k.text(x + 14 + bw + 10, sy + 42, "truly free", 13, k.MUTED,
                      max_width=w - 38 - bw))
    p1, w1 = pill_s(x + 14, sy + 56, "8.5 KB: code", k.MUTED, 12)
    p2, w2 = pill_s(x + 14 + w1 + 8, sy + 56, "12 KB: data", k.MUTED, 12)
    if w1 + 8 + w2 > w - 28:
        raise ValueError("free pills too wide")
    out.append(p1 + p2)
    if sh < 56 + 24 + 10:
        raise ValueError("stat box too short: %s" % sh)

    # ---- column 3: updates and history
    x, w = COLS[2]
    out.append(col_header(x, w, hy, "Updates and history", "0x84e000-0x87ffff · 200 KB"))
    rows3 = [
        ("Update temp bank", "144 KB", "0x84e000-0x871fff", "last update", "temp", None),
        ("Sport log", "8 KB", "0x872000-0x873fff", "workouts", "hist", None),
        ("Activity", "8 KB", "0x874000-0x875fff", "8-15 days", "hist", None),
        ("Sleep", "4 KB", "0x876000-0x876fff", "8-15 nights", "hist", None),
        ("SpO2", "4 KB", "0x877000-0x877fff", "16-31 days", "hist", None),
        ("Heart rate", "8 KB", "0x878000-0x879fff", "8-15 days", "hist", None),
        ("Free", "4 KB", "0x87a000-0x87afff", "for data", "free", None),
        ("Stress, HRV, temp", "12 KB", "0x87b000-0x87dfff", "8-15 days", "hist", None),
        ("Free", "8 KB", "0x87e000-0x87ffff", "for data", "free", None),
    ]
    y = ry
    for name, size_s, addr, note, kind, nc in rows3:
        out.append(row(x, y, w, name, size_s, addr, note, kind, nc))
        y += ROW_H + ROW_GAP

    # copy arrow: temp bank row (col 3) -> app row (col 2)
    ax0 = COLS[2][0] - 3
    ax1 = COLS[1][0] + COLS[1][1] + 3
    ay = ry + ROW_H / 2
    out.append(k.line(ax0, ay, ax1 + 8, ay, k.BLUE, 2, opacity=0.45))
    out.append(k.line(ax0, ay, ax1 + 8, ay, k.BLUE, 2.5, extra='class="flow"'))
    out.append(k.arrow(ax0 - 10, ay, ax1, ay, k.BLUE, 2.5, 9))
    out.append(k.text((ax0 + ax1) / 2, ay - 9, "copy", 12, k.BLUE, anchor="middle"))

    end = ry + 9 * (ROW_H + ROW_GAP) - ROW_GAP
    return "".join(out), end


def main(out=None):
    top, y_after = to_scale_bar()
    zoom, end = zoom_panels(y_after + 10)
    height = int(end + k.BOTTOM + 14)   # footer baseline sits 18 px above the bottom
    body = top + zoom
    svg = k.card(
        W, height,
        "Inside the ring's flash",
        "Patched firmware changes only the app; the stock overflow bug reaches every sector but one.",
        "docs/15-system-images.md §1, §1.1, §4, §6 · docs/04-storage.md §2, §3, §10 · docs/17-hardening.md §2-3",
        body,
        style=CSS,
        texture="grid",
        accent=k.BLUE,
        label="R09",
        desc=("A to-scale map of the R09's 512 KB flash, 0x800000-0x87ffff. Patched firmware "
              "replaces only the app image at 0x826000; the stock receive-overflow bug lets one "
              "crafted frame erase and write every sector except the write-protected system "
              "config at 0x800000-0x800fff."),
    )
    return k.save(svg, out or k.out_path("flash-map"))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
