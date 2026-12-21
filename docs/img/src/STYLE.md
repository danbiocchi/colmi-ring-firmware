# Figure style (docs/img)

Every figure is one self-contained SVG card built with `svgkit.py`. Read this before adding one.

1. One file per figure: `src/fig_<name>.py` writes `docs/img/<name>.svg`. It defines `main(out=None)` and calls
   `svgkit.save(svg, out or svgkit.out_path("<name>"))`. `make_all.py` runs every `fig_*.py`. Standard library only.
2. The docstring lists the source of every number, range, address and label drawn (doc file and section).
3. Build the whole thing with `svgkit.card(960, height, title, subtitle, source, body)`. Width 960 (heroes 1200).
   Draw between x = `PAD` and `960 - PAD`, and between y = `TOP` and `height - BOTTOM`.
4. Title: sentence case, short, names the subject. Subtitle: the takeaway in one plain sentence (16 px, one line).
   Footer: `Source: docs/<file> §x`. Pass `desc=` with the message in one or two sentences (alt text).
5. Colour has one meaning everywhere: red `RED` = stock behaviour, invented data, open hole; green `GREEN` = real
   data, patched, 1.1; amber `AMBER` = still open, caution, inferred or not validated; blue `BLUE` = neutral, info;
   purple `PURPLE` = R12. Fills use `RED_FILL` / `GREEN_FILL`. Text `TEXT`, secondary `MUTED`, boxes `PANEL`.
6. Fonts: `SANS` for words, `MONO` (`mono=True`) for hex, addresses, commands and numbers in tables. Title 26-30 px
   bold, subtitle 16 px, labels 13-15 px, never below 12 px (`text()` and `save()` refuse it).
7. Text never overflows: pass `max_width=` to `text()`, use `wrap()` / `paragraph()` for anything long, `fit_size()`
   when a label must stay on one line. Leave at least 12 px between text and any box edge.
8. Facts: draw only what the docs state. Never round in a way that changes meaning. Where a source says inferred,
   model output, not validated or not tested on a ring, show it on the figure (amber note, dashed outline or a
   "inferred" pill), not only in the docstring.
9. Writing: plain and direct, sentence case, straight quotes, hyphen for ranges (96-99), no em or en dashes, no hype
   words, no emojis (the README brick warning owns the only one). Symbols like ✓ ✗ → ± × ² are fine.
10. Privacy: no real Bluetooth addresses (use AA:BB:CC:DD:EE:FF style fakes), no personal names, no emails, no
    Windows user paths. `save()` checks the common cases; you are still responsible.
11. Motion: optional, only where it carries meaning (a pulse, data flowing, a hole opening). CSS in `card(style=...)`;
    `card()` adds the reduced-motion switch-off. Set the resting state with attributes so a still frame (and reduced
    motion) still reads correctly, e.g. `opacity=0` on elements that only appear while animated.
12. No external resources: no web fonts, no `<image>`, no links, no scripts.
13. Prefer one clear chart to three busy ones: few gridlines (`GRID`), labelled axes with units, direct labels on
    lines or bars instead of a legend where it fits.
14. Check it: run your script, open the SVG in a browser on a light and a dark page, look for overlap and cut-off text.
