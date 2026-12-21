"""svgkit: the shared drawing kit for every figure in docs/img.

Standard library only. Every helper returns an SVG fragment as a string;
card() wraps fragments into a complete, self-contained SVG document and
save() checks it and writes it.

Coordinates are in viewBox units. A card is 960 wide (the hero is 1200).
Inside a card, draw between x = PAD and x = width - PAD, and between
y = TOP and y = height - BOTTOM.
"""

import math
import os
import re
import xml.etree.ElementTree as ET

# ---------------------------------------------------------------- palette
BG = "#0d1117"          # card background
PANEL = "#161b22"       # inner panels, boxes
PANEL_2 = "#1c2128"     # raised panel, table header
BORDER = "#30363d"      # card and panel borders
GRID = "#21262d"        # faint grid and axis grid lines
TEXT = "#e6edf3"        # main text
MUTED = "#8b949e"       # secondary text, axis labels, footers

RED = "#ff6b6b"         # stock behaviour, invented data, open hole
RED_FILL = "#da3633"
GREEN = "#3fb950"       # real data, patched, 1.1
GREEN_FILL = "#238636"
AMBER = "#d29922"       # still open, caution, inferred
BLUE = "#58a6ff"        # neutral, info
PURPLE = "#bc8cff"      # R12

MEANING = {"stock": RED, "open": RED, "fixed": GREEN, "real": GREEN,
           "caution": AMBER, "inferred": AMBER, "info": BLUE, "r12": PURPLE}

# ---------------------------------------------------------------- type
SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
MIN_FONT = 12

# ---------------------------------------------------------------- card layout
PAD = 40       # left and right margin
TOP = 120      # first y below title and subtitle
BOTTOM = 44    # space kept for the footer

# Wrap animation CSS in this so it is switched off for reduced motion.
REDUCED_MOTION = ("@media (prefers-reduced-motion: reduce) {"
                  " * { animation: none !important; } }")


# ---------------------------------------------------------------- text
def esc(s):
    """Escape text for SVG content or attribute values."""
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


_NARROW = set("iljI.,:;'!|()[]{} ftr1/")
_WIDE = set("mwMW@%")


def text_width(s, size, mono=False, bold=False):
    """Conservative width estimate of s in px (overestimates on purpose)."""
    s = str(s)
    if mono:
        return len(s) * 0.62 * size
    w = 0.0
    for ch in s:
        if ch == " ":
            w += 0.30
        elif ch in _NARROW:
            w += 0.34
        elif ch in _WIDE:
            w += 0.88
        elif ch.isupper():
            w += 0.68
        elif ch.isdigit():
            w += 0.58
        else:
            w += 0.55
    w *= size * 1.06
    return w * (1.07 if bold else 1.0)


def wrap(s, max_width, size, mono=False, bold=False):
    """Greedy word wrap: list of lines, each within max_width by estimate."""
    lines, cur = [], ""
    for word in str(s).split():
        trial = (cur + " " + word).strip()
        if cur and text_width(trial, size, mono, bold) > max_width:
            lines.append(cur)
            cur = word
        else:
            cur = trial
    if cur:
        lines.append(cur)
    for ln in lines:
        if text_width(ln, size, mono, bold) > max_width:
            raise ValueError("word too long to wrap: %r" % ln)
    return lines


def fit_size(s, max_width, size, mono=False, bold=False, min_size=MIN_FONT):
    """Largest font size <= size at which s fits max_width; error if none."""
    while size >= min_size:
        if text_width(s, size, mono, bold) <= max_width:
            return size
        size -= 1
    raise ValueError("text does not fit in %d px: %r" % (max_width, s))


def text(x, y, s, size=14, fill=TEXT, weight="normal", anchor="start",
         mono=False, max_width=None, opacity=None, cls=None, extra=""):
    """One line of text. y is the baseline. Raises if size < 12 or the
    estimated width exceeds max_width."""
    if size < MIN_FONT:
        raise ValueError("font size %s below %s: %r" % (size, MIN_FONT, s))
    bold = weight in ("bold", "600", "700", 600, 700)
    if max_width is not None and text_width(s, size, mono, bold) > max_width:
        raise ValueError("text overflows %d px at %dpx: %r" % (max_width, size, s))
    a = ['x="%s"' % _n(x), 'y="%s"' % _n(y), 'font-size="%s"' % size,
         'fill="%s"' % fill, 'font-family="%s"' % (MONO if mono else SANS)]
    if weight != "normal":
        a.append('font-weight="%s"' % weight)
    if anchor != "start":
        a.append('text-anchor="%s"' % anchor)
    if opacity is not None:
        a.append('opacity="%s"' % opacity)
    if cls:
        a.append('class="%s"' % cls)
    if extra:
        a.append(extra)
    return "<text %s>%s</text>" % (" ".join(a), esc(s))


def lines(x, y, rows, size=14, line_height=None, **kw):
    """Several lines of text, first baseline at y. kw goes to text()."""
    lh = line_height or round(size * 1.35)
    return "".join(text(x, y + i * lh, r, size, **kw) for i, r in enumerate(rows))


def paragraph(x, y, s, max_width, size=14, line_height=None, **kw):
    """Wrapped text. Returns (svg, height_used)."""
    rows = wrap(s, max_width, size, kw.get("mono", False),
                kw.get("weight", "normal") in ("bold", "600", "700"))
    lh = line_height or round(size * 1.35)
    return lines(x, y, rows, size, lh, **kw), len(rows) * lh


# ---------------------------------------------------------------- shapes
def _n(v):
    """Format a number compactly."""
    if isinstance(v, float):
        v = round(v, 2)
        if v == int(v):
            v = int(v)
    return str(v)


def _attrs(fill=None, stroke=None, sw=None, opacity=None, dash=None, extra=""):
    a = []
    a.append('fill="%s"' % (fill if fill else "none"))
    if stroke:
        a.append('stroke="%s"' % stroke)
        a.append('stroke-width="%s"' % _n(sw if sw is not None else 1))
    if dash:
        a.append('stroke-dasharray="%s"' % dash)
    if opacity is not None:
        a.append('opacity="%s"' % opacity)
    if extra:
        a.append(extra)
    return " ".join(a)


def rect(x, y, w, h, fill=PANEL, stroke=None, rx=0, sw=1, opacity=None,
         dash=None, extra=""):
    return '<rect x="%s" y="%s" width="%s" height="%s" rx="%s" %s/>' % (
        _n(x), _n(y), _n(w), _n(h), _n(rx),
        _attrs(fill, stroke, sw, opacity, dash, extra))


def panel(x, y, w, h, stroke=BORDER, fill=PANEL, rx=10, extra=""):
    """A standard inner box."""
    return rect(x, y, w, h, fill, stroke, rx, 1, extra=extra)


def line(x1, y1, x2, y2, stroke=BORDER, sw=1, dash=None, opacity=None, extra=""):
    return '<line x1="%s" y1="%s" x2="%s" y2="%s" %s/>' % (
        _n(x1), _n(y1), _n(x2), _n(y2),
        _attrs(None, stroke, sw, opacity, dash, 'stroke-linecap="round" ' + extra))


def circle(cx, cy, r, fill=None, stroke=None, sw=1, opacity=None, extra=""):
    return '<circle cx="%s" cy="%s" r="%s" %s/>' % (
        _n(cx), _n(cy), _n(r), _attrs(fill, stroke, sw, opacity, None, extra))


def ellipse(cx, cy, rx, ry, fill=None, stroke=None, sw=1, opacity=None, extra=""):
    return '<ellipse cx="%s" cy="%s" rx="%s" ry="%s" %s/>' % (
        _n(cx), _n(cy), _n(rx), _n(ry), _attrs(fill, stroke, sw, opacity, None, extra))


def path(d, fill=None, stroke=None, sw=1, opacity=None, dash=None, extra=""):
    return '<path d="%s" %s/>' % (d, _attrs(fill, stroke, sw, opacity, dash, extra))


def polyline(points, stroke=BLUE, sw=2, fill=None, opacity=None, extra=""):
    pts = " ".join("%s,%s" % (_n(x), _n(y)) for x, y in points)
    return '<polyline points="%s" %s/>' % (
        pts, _attrs(fill, stroke, sw, opacity, None,
                    'stroke-linejoin="round" stroke-linecap="round" ' + extra))


def group(body, transform=None, cls=None, opacity=None, extra=""):
    a = []
    if transform:
        a.append('transform="%s"' % transform)
    if cls:
        a.append('class="%s"' % cls)
    if opacity is not None:
        a.append('opacity="%s"' % opacity)
    if extra:
        a.append(extra)
    return "<g %s>%s</g>" % (" ".join(a), body)


def pill(x, y, label, color=BLUE, size=13, mono=False, filled=False, h=None):
    """Rounded label. (x, y) is the top left. Returns (svg, width)."""
    h = h or size + 12
    w = text_width(label, size, mono) + 22
    svg = rect(x, y, w, h, color, color, h / 2, 1,
               opacity=None, extra='fill-opacity="%s"' % (0.9 if filled else 0.12))
    svg += text(x + w / 2, y + h / 2 + size * 0.36, label, size,
                BG if filled else color, "600", "middle", mono)
    return svg, w


def pills(x, y, items, gap=10, size=13, mono=False):
    """A row of pills. items: [(label, color), ...]. Returns (svg, width)."""
    out, cx = [], x
    for label, color in items:
        s, w = pill(cx, y, label, color, size, mono)
        out.append(s)
        cx += w + gap
    return "".join(out), cx - gap - x


badge = pill


def arrow(x1, y1, x2, y2, color=MUTED, sw=2, head=9, dash=None, extra=""):
    """Straight arrow from (x1, y1) to the tip at (x2, y2)."""
    ang = math.atan2(y2 - y1, x2 - x1)
    bx, by = x2 - head * math.cos(ang), y2 - head * math.sin(ang)
    px, py = -math.sin(ang) * head * 0.55, math.cos(ang) * head * 0.55
    tri = "M%s,%s L%s,%s L%s,%s Z" % (_n(x2), _n(y2), _n(bx + px), _n(by + py),
                                      _n(bx - px), _n(by - py))
    return line(x1, y1, bx, by, color, sw, dash, extra=extra) + path(tri, color)


def check(cx, cy, size=16, color=GREEN, sw=2.5):
    """A check mark centred on (cx, cy)."""
    s = size / 2
    d = "M%s,%s L%s,%s L%s,%s" % (_n(cx - s), _n(cy), _n(cx - s * 0.25),
                                  _n(cy + s * 0.7), _n(cx + s), _n(cy - s * 0.7))
    return path(d, None, color, sw, extra='stroke-linecap="round" stroke-linejoin="round"')


def cross(cx, cy, size=14, color=RED, sw=2.5):
    """An x mark centred on (cx, cy)."""
    s = size / 2
    return (line(cx - s, cy - s, cx + s, cy + s, color, sw)
            + line(cx - s, cy + s, cx + s, cy - s, color, sw))


def mark(cx, cy, ok, size=16):
    """check() if ok is True, cross() if False, amber dash if None."""
    if ok is None:
        return line(cx - size / 2, cy, cx + size / 2, cy, AMBER, 2.5)
    return check(cx, cy, size) if ok else cross(cx, cy, size * 0.85)


def lock(x, y, size=24, color=GREEN, open=False):
    """A padlock with its top left at (x, y); size is the body width.
    open=True lifts the shackle off the left side (an open hole)."""
    w = size
    by = y + size * 0.6            # top of the body
    bh = size * 0.8
    r = w * 0.3                    # shackle radius
    sx1, sx2 = x + w / 2 - r, x + w / 2 + r
    lift = size * 0.3 if open else 0
    top = y + size * 0.05 - lift   # top of the shackle arc
    left_end = top + r + size * 0.12 if open else by
    d = "M%s,%s L%s,%s A%s,%s 0 0 1 %s,%s L%s,%s" % (
        _n(sx1), _n(left_end), _n(sx1), _n(top + r), _n(r), _n(r),
        _n(sx2), _n(top + r), _n(sx2), _n(by))
    body = rect(x, by, w, bh, color, None, size * 0.14)
    hole = circle(x + w / 2, by + bh * 0.45, size * 0.09, BG)
    return path(d, None, color, max(2, size * 0.11),
                extra='stroke-linecap="round"') + body + hole


def ring_icon(cx, cy, r=20, color=MUTED, accent=GREEN, sw=None):
    """A small smart ring seen at a slight angle, sensor dot at the bottom."""
    sw = sw or max(3, r * 0.32)
    return (ellipse(cx, cy, r, r * 0.9, None, color, sw)
            + rect(cx - r * 0.3, cy + r * 0.9 - sw * 0.35, r * 0.6, sw * 0.7,
                   BG, None, sw * 0.3)
            + circle(cx, cy + r * 0.9, max(1.5, sw * 0.22), accent))


def legend(x, y, items, size=13, gap=22, swatch=12):
    """Horizontal legend. items: [(label, color), ...]. Returns (svg, width)."""
    out, cx = [], x
    for label, color in items:
        out.append(rect(cx, y - swatch + 2, swatch, swatch, color, None, 3))
        out.append(text(cx + swatch + 7, y, label, size, MUTED))
        cx += swatch + 7 + text_width(label, size) + gap
    return "".join(out), cx - gap - x


# ---------------------------------------------------------------- textures
def defs_textures():
    """<defs> with patterns 'kit-grid' and 'kit-hex' (card() adds it)."""
    hex_d = ("M14,0 L28,8 L28,24 L14,32 L0,24 L0,8 Z M14,32 L14,48")
    return ('<defs>'
            '<pattern id="kit-grid" width="24" height="24" patternUnits="userSpaceOnUse">'
            '<path d="M24,0 L0,0 L0,24" fill="none" stroke="%s" stroke-width="1"/>'
            '</pattern>'
            '<pattern id="kit-hex" width="28" height="48" patternUnits="userSpaceOnUse">'
            '<path d="%s" fill="none" stroke="%s" stroke-width="1"/>'
            '</pattern></defs>' % (GRID, hex_d, GRID))


# ---------------------------------------------------------------- charts
class Scale:
    """Linear map from a data domain to a pixel range."""

    def __init__(self, d0, d1, r0, r1):
        self.d0, self.d1, self.r0, self.r1 = d0, d1, r0, r1

    def __call__(self, v):
        return self.r0 + (v - self.d0) * (self.r1 - self.r0) / (self.d1 - self.d0)

    def ticks(self, step):
        """Data values from d0 to d1 in steps of step (both ends inside)."""
        lo, hi = min(self.d0, self.d1), max(self.d0, self.d1)
        v = math.ceil(lo / step) * step
        out = []
        while v <= hi + 1e-9:
            out.append(round(v, 10))
            v += step
        return out


def x_axis(scale, y, ticks, fmt=str, size=12, label=None, grid_to=None):
    """Bottom axis line at y with tick labels; optional vertical grid lines
    up to y = grid_to; optional axis label centred below."""
    x0, x1 = scale.r0, scale.r1
    out = [line(x0, y, x1, y, BORDER, 1)]
    for t in ticks:
        x = scale(t)
        if grid_to is not None:
            out.append(line(x, grid_to, x, y, GRID, 1))
        out.append(line(x, y, x, y + 5, BORDER, 1))
        out.append(text(x, y + 20, fmt(t), size, MUTED, anchor="middle", mono=True))
    if label:
        out.append(text((x0 + x1) / 2, y + 42, label, 13, MUTED, anchor="middle"))
    return "".join(out)


def y_axis(scale, x, ticks, fmt=str, size=12, label=None, grid_to=None):
    """Left axis line at x with tick labels; optional horizontal grid lines
    to x = grid_to; optional rotated axis label."""
    y0, y1 = scale.r0, scale.r1
    out = [line(x, y0, x, y1, BORDER, 1)]
    for t in ticks:
        y = scale(t)
        if grid_to is not None:
            out.append(line(x, y, grid_to, y, GRID, 1))
        out.append(line(x - 5, y, x, y, BORDER, 1))
        out.append(text(x - 9, y + size * 0.35, fmt(t), size, MUTED, anchor="end", mono=True))
    if label:
        cy = (y0 + y1) / 2
        out.append(text(0, 0, label, 13, MUTED, anchor="middle",
                        extra='transform="translate(%s,%s) rotate(-90)"' % (_n(x - 48), _n(cy))))
    return "".join(out)


def band(scale_x, scale_y, x0, x1, y0, y1, color, opacity=0.18, rx=4):
    """A shaded data range [x0, x1] x [y0, y1] (data units)."""
    px0, px1 = sorted((scale_x(x0), scale_x(x1)))
    py0, py1 = sorted((scale_y(y0), scale_y(y1)))
    return rect(px0, py0, px1 - px0, py1 - py0, color, None, rx, opacity=opacity)


# ---------------------------------------------------------------- card
def card(width, height, title, subtitle, source, body, style="",
         texture="grid", accent=BLUE, desc=None, label=None, name=None):
    """Complete SVG document: rounded dark card, accent bar, title,
    subtitle (the takeaway), body fragment, footer "Source: <source>".
    title may be None (hero). style is extra CSS (put animations here;
    reduced motion is handled). texture: "grid", "hex" or None.
    label: optional small tag shown top right (e.g. "R09").
    name: accessible title when title is None; desc: alt text (defaults
    to the subtitle). Write desc as the figure's message in one or two
    sentences: GitHub shows the README alt text, screen readers read this."""
    aria = esc(name or title or label or "figure")
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" '
           'width="%d" height="%d" role="img" aria-labelledby="t d" '
           'font-family="%s">' % (width, height, width, height, SANS)]
    out.append('<title id="t">%s</title>' % aria)
    out.append('<desc id="d">%s</desc>' % esc(desc or subtitle or ""))
    css = (style or "") + " " + REDUCED_MOTION
    out.append("<style>%s</style>" % css)
    out.append(defs_textures())
    out.append(rect(0.5, 0.5, width - 1, height - 1, BG, BORDER, 16, 1))
    if texture:
        out.append(rect(1, 1, width - 2, height - 2,
                        "url(#kit-%s)" % texture, None, 16, opacity=0.6))
    if title:
        tsize = fit_size(title, width - 2 * PAD - 120, 28, bold=True, min_size=22)
        out.append(rect(PAD - 16, 34, 4, 30, accent, None, 2))
        out.append(text(PAD, 58, title, tsize, TEXT, "bold"))
    if subtitle:
        out.append(text(PAD, 88, subtitle, 16, MUTED, max_width=width - 2 * PAD))
    if label:
        s, w = pill(0, 0, label, accent, 13)
        out.append(group(s, "translate(%s,38)" % _n(width - PAD - w)))
    out.append(body)
    if source:
        out.append(text(PAD, height - 18, "Source: " + source, 12, MUTED,
                        max_width=width - 2 * PAD))
    out.append("</svg>")
    return "".join(out)


# ---------------------------------------------------------------- save
_BANNED = ["\u2014", "\u2013", "Users\\", "Users/",
           "\u201c", "\u201d", "\u2018", "\u2019"]
# Personal names and handles that must never appear in a figure are not listed here, so that they are not published.
# Pass them at build time instead: FIG_BANNED_WORDS="word1,word2" python -I -B docs/img/src/make_all.py
_BANNED += [w.strip() for w in os.environ.get("FIG_BANNED_WORDS", "").split(",") if w.strip()]
_MAC = re.compile(r"\b([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
_HYPE = re.compile(r"\b(revolutionary|powerful|seamless|robust|cutting-edge)\b", re.I)


def check_svg(svg):
    """Raise ValueError if svg breaks a house rule; return the parsed root."""
    root = ET.fromstring(svg)
    for b in _BANNED:
        if b in svg:
            raise ValueError("banned text in figure: %r" % b)
    for m in _MAC.finditer(svg):
        if not m.group(0).upper().startswith("AA:BB:CC:DD"):
            raise ValueError("real-looking Bluetooth address: %s" % m.group(0))
    if _HYPE.search(svg):
        raise ValueError("hype word: %s" % _HYPE.search(svg).group(0))
    for m in re.finditer(r'font-size="([\d.]+)"', svg):
        if float(m.group(1)) < MIN_FONT:
            raise ValueError("font size %s below %d" % (m.group(1), MIN_FONT))
    if re.search(r'(href|src)="(https?:|//)', svg):
        raise ValueError("external resource in figure")
    return root


def save(svg, path):
    """Check svg (XML parses, house rules) and write it as UTF-8."""
    check_svg(svg)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(svg)
        f.write("\n")
    print("wrote %s (%d bytes)" % (os.path.relpath(path), len(svg.encode("utf-8"))))
    return path


def out_path(name):
    """Default output path docs/img/<name>.svg for this repo."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(here), name + ".svg")
