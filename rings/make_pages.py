"""make_pages.py -- write rings/README.md and one rings/<slug>/README.md per model from rings/rings.json.

    python -I -B rings/make_pages.py           # write the pages
    python -I -B rings/make_pages.py --check   # exit 1 if a page is out of date with rings.json

rings.json is the single source of truth: edit it, then run this. Standard library only. It reads one JSON file and
writes Markdown files under rings/; it uses no network and no Bluetooth.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "rings.json")
ISSUES = "https://github.com/danbiocchi/colmi-ring-firmware/issues"
SUPPORTED = ("RT09CR2_V3.0", "RT11CR_V1.0")
MARK = {"done": "✓", "partial": "~", "todo": "-", "n/a": "n/a"}


def link(target, depth):
    """A repo-relative path becomes a link relative to a page `depth` folders below the repo root."""
    if target.startswith(("http://", "https://")):
        return target
    return "../" * depth + target


def md_link(text, target, depth):
    return f"[{text}]({link(target, depth)})"


def source_text(url):
    if url.startswith(("http://", "https://")):
        short = re.sub(r"^https?://(www\.)?", "", url).rstrip("/")
        if len(short) > 90:
            short = short[:87] + "..."
        return short
    return url


def chip_label(chip, confidence):
    if confidence == "unknown" and chip.startswith("unknown"):
        return chip
    return f"{chip}, {confidence}"


def hw_label(board):
    return f"`{board['hardware']}`" if board["hardware"] else "hardware string unknown"


def counts(board):
    states = [c["state"] for c in board["checklist"]]
    return states.count("done"), states.count("partial")


def progress(board):
    done, part = counts(board)
    return f"{done}/10" + (f", {part} partial" if part else "")


def step_title(data, sid):
    return next(s for s in data["steps"] if s["id"] == sid)["title"]


def status_words(data, board):
    if board["this_repo"] == "done":
        return "done: " + ", ".join(board["images"])
    if board["this_repo"] == "partial":
        missing = [step_title(data, c["id"]).lower() for c in board["checklist"] if c["state"] == "todo"]
        built = ", ".join(board["images"])
        return f"in progress: {built} built; missing: " + "; ".join(missing)
    if counts(board)[0] > 1:
        return "stock research only, no build"
    return "not started"


def others_short(board, depth):
    mods = board["others_public_mods"]
    if not mods:
        return "none found"
    parts = []
    for m in mods:
        parts.append(f"[{m['who']}]({link(m['link'], depth)}) ({m['strength']})")
    return ", ".join(parts)


def model_status(data, model):
    parts = []
    for b in model["boards"]:
        if b["this_repo"] == "done":
            parts.append(f"done for hardware {hw_label(b)}")
        elif b["this_repo"] == "partial":
            d, p = counts(b)
            parts.append(f"in progress for hardware {hw_label(b)} ({d} of 10 steps done, {p} partial)")
        elif counts(b)[0] > 1:
            parts.append(f"stock research only for {hw_label(b)}, no build")
    waiting = [b for b in model["boards"] if b["this_repo"] == "not started" and counts(b)[0] <= 1]
    known = [hw_label(b) for b in waiting if b["hardware"]]
    if known:
        parts.append("not started for " + ", ".join(known))
    elif waiting:
        parts.append("not started (hardware string unknown)")
    return "; ".join(parts)


def warning(model, depth):
    open_boards = [b for b in model["boards"] if b["this_repo"] == "not started"]
    if not open_boards:
        return []
    if len(open_boards) == len(model["boards"]):
        head = "**Nothing in this repo runs on this ring yet.**"
    else:
        hws = ", ".join(hw_label(b) for b in open_boards)
        head = f"**Nothing in this repo runs on {model['name']} rings with hardware {hws} yet.**"
    return [
        "> [!WARNING]",
        f"> {head} Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and",
        "> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string",
        "> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six",
        f"> bricked Colmi rings are reported publicly and none is reported recovered ({md_link('doc 18', 'docs/18-prior-work.md', depth)} §3).",
        "",
    ]


def checklist_lines(data, board, depth):
    out = []
    for s, c in zip(data["steps"], board["checklist"]):
        assert s["id"] == c["id"]
        box = "x" if c["state"] == "done" else " "
        title = f"**{s['n']}. {s['title']}.**"
        note = c["note"]
        if c["state"] == "partial":
            line = f"- [ ] {title} (partial: {note[:1].lower() + note[1:]})"
        elif c["state"] == "n/a":
            line = f"- [ ] {title} (n/a{': ' + note if note else ''})"
        else:
            line = f"- [{box}] {title}" + (f" {note}" if note else "")
        if c["evidence"]:
            line += " Proof: " + ", ".join(md_link(e["text"], e["link"], depth) for e in c["evidence"]) + "."
        out.append(line)
    return out


def board_section(data, model, board, depth):
    title = f"Board {hw_label(board)}" if board["hardware"] else "Board: hardware string unknown"
    d, p = counts(board)
    out = [f"## {title}", ""]
    rows = [
        ("Hardware string", (f"`{board['hardware']}`" if board["hardware"] else "unknown") + (" (also reported as " + ", ".join(f"`{a}`" for a in board.get("hardware_aliases", [])) + ")" if board.get("hardware_aliases") else "")),
        ("Chip", chip_label(board["chip"], board["chip_confidence"])),
        ("Firmware strings", ", ".join(f"`{f}`" if " " not in f else f"`{f.split(' ', 1)[0]}` {f.split(' ', 1)[1]}" for f in board["firmware_strings"]) or "not published"),
        ("This repo", status_words(data, board)),
        ("Progress", progress(board)),
    ]
    out += ["| | |", "|---|---|"] + [f"| {k} | {v} |" for k, v in rows] + [""]
    notes = [n for n in (board.get("hardware_note"), board["chip_note"], board["firmware_note"]) if n]
    for n in notes:
        out.append(f"- {n}")
    if notes:
        out.append("")
    out += ["### Checklist", ""] + checklist_lines(data, board, depth) + [""]
    if board["this_repo"] in ("done", "partial"):
        out += [f"These images are for hardware `{board['hardware']}` only. The installer reads the ring's hardware "
                "string and refuses any other before it writes anything.", ""]
        out += [f"To install: the window program ({md_link('Easy updater', 'README.md#easy-updater', depth)}) or the "
                f"command line ({md_link('Quick start', 'README.md#quick-start', depth)}). Read "
                f"{md_link('Should you install this?', 'README.md#should-you-install-this', depth)} first: there is "
                "no wired recovery.", ""]
    out += ["### Others' public work", ""]
    if board["others_public_mods"]:
        for m in board["others_public_mods"]:
            out.append(f"- **{m['who']}** ({m['strength']}): {m['what']}. [Source]({link(m['link'], depth)})")
    else:
        out.append("- None found.")
    if board["others_note"]:
        out.append(f"- {board['others_note']}")
    out.append("")
    return out


def model_page(data, model):
    depth = 2
    out = [f"# {model['name']}", "", f"**Status:** {model_status(data, model)}.", ""]
    out += warning(model, depth)
    out += ["## What the ring is", ""]
    store = model["on_colmi_store"]
    store_txt = {True: "yes", False: "no", "unknown": "unknown"}[store]
    if model["store_links"]:
        store_txt += " (" + ", ".join(f"[{source_text(u)}]({u})" for u in model["store_links"]) + ")"
    out.append(f"- On Colmi's store: {store_txt}")
    out.append(f"- {model['existence_note']}")
    names = ", ".join(f"`{n}`" for n in model["bluetooth_names"]) or "not published"
    out.append(f"- Bluetooth names: {names}" + (f". {model['bluetooth_note']}" if model["bluetooth_note"] and model["bluetooth_names"] else ""))
    if model["bluetooth_note"] and not model["bluetooth_names"]:
        out[-1] = f"- Bluetooth names: {model['bluetooth_note']}"
    out.append("- Features: " + "; ".join(model["features"]) + ".")
    out.append("")
    if model["notes"]:
        out += ["Worth knowing:", ""] + [f"- {n}" for n in model["notes"]] + [""]
    for b in model["boards"]:
        out += board_section(data, model, b, depth)
    if any(b["this_repo"] == "not started" for b in model["boards"]):
        out += ["## How to help", "",
                "If you own this ring, its hardware and firmware strings are the most useful thing you can send. See",
                f"{md_link('How to help', 'rings/README.md#how-to-help', depth)} for how to read them without writing "
                "anything to the ring, and what to put in an issue.", ""]
    srcs = []
    for u in model["sources"] + [u for b in model["boards"] for u in b["sources"]]:
        if u not in srcs:
            srcs.append(u)
    out += ["## Sources", ""]
    out += [f"- [{source_text(u)}]({link(u, depth)})" for u in srcs]
    out += ["", f"Every fact on this page is from {md_link('rings.json', 'rings/rings.json', depth)}, checked "
            f"{data['checked']}. Confidence words: {md_link('what they mean', 'rings/README.md#confidence-words', depth)}.", ""]
    return "\n".join(out)


def board_by_hardware(data, hardware):
    return next(b for m in data["models"] for b in m["boards"] if b["hardware"] == hardware)


def count_words(board):
    """'all 10 done', or '7 done and 1 partial', counted from rings.json."""
    done, part = counts(board)
    total = len(board["checklist"])
    if done == total:
        return f"all {total} done"
    return f"{done} done" + (f" and {part} partial" if part else "")


def index_page(data):
    depth = 1
    r09 = count_words(board_by_hardware(data, "RT09CR2_V3.0"))
    r12 = count_words(board_by_hardware(data, "RT11CR_V1.0"))
    r02 = count_words(board_by_hardware(data, "RT02CR_V3.1"))
    out = ["# Firmware for every Colmi ring", "",
           '<p align="center">',
           '  <img src="../docs/img/ring-matrix.svg" width="100%" alt="Checklist of the 10 firmware steps for every '
           f'known Colmi ring board. The R09 with hardware RT09CR2_V3.0 has {r09}. The R12 with hardware RT11CR_V1.0 '
           f'has {r12}. The R02 with hardware RT02CR_V3.1 has {r02} and no build.">',
           "</p>", ""]
    out += [
        "The goal is replacement firmware for every Colmi ring: security fixes, and health data the ring really",
        "measured instead of numbers it made up. This page tracks that goal ring by ring.",
        "",
        "**What is done today:**",
        "- **R09 with hardware `RT09CR2_V3.0`**: all 10 steps. Firmware h1 (security), 1.0 (real data only) and 1.1 (SpO2",
        "  sign fix, sleep and heart-rate fixes). Test images and the u1 security image were installed on a real ring and",
        "  read back byte for byte ([doc 18](../docs/18-prior-work.md) §2.1); h1 and 1.0 followed, then 1.1 as a named build",
        "  ([install record](../docs/ring-install-record.md)).",
        "- **R12 with hardware `RT11CR_V1.0`**: the security image r12h1 (and r12g2, which adds a greeting). No",
        "  invented-data audit and no honest-data image yet.",
        "- **R02 with hardware `RT02CR_V3.1`**: [stock file and application map](r02/rt02cr-stock.md). No build.",
        "",
        "Only the R09 and R12 boards listed above have firmware builds. All boards use the same 10-step checklist.",
        "",
        "> [!CAUTION]",
        "> **Never install the R09 or R12 images on any other ring**, not even another R09 or R12 board. They are built",
        "> for hardware `RT09CR2_V3.0` and `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`)",
        "> read the ring's hardware string over Bluetooth and refuse any other string before they write anything. Do",
        "> not work around that check.",
        "",
        "## Why the list follows the hardware string, not the model name",
        "",
        "One retail name can hide several boards and even several chip makers. The R02 has shipped on at least four",
        "boards from two chip makers (BlueX and Realtek). The R03 has at least two boards. The R09 has two QRing boards,",
        "plus a variant sold with another app and reported to use a JieLi chip. Firmware is built for one board, so this",
        "list is keyed on the **hardware string** the ring reports over Bluetooth (Device Information, characteristic",
        "0x2A27), for example `RT09CR2_V3.0`. The model name is only a label. The internal numbers do not even follow the",
        "retail ones: the R12 reports `RT11CR_V1.0` and the Ring 2 reports `RT12CR2_V1.0`.",
        "",
        "## Progress",
        "",
        "One row per board. Progress counts the [10 steps](#the-10-steps) that are done.",
        "",
        "| Model | Hardware string | Chip | Progress | This repo | Others' public work |",
        "|---|---|---|---|---|---|",
    ]
    for m in data["models"]:
        for b in m["boards"]:
            out.append(f"| [{m['name']}]({m['slug']}/README.md) | {hw_label(b)} | {chip_label(b['chip'], b['chip_confidence'])} | "
                       f"{progress(b)} | {status_words(data, b)} | {others_short(b, depth)} |")
    out += ["", "\"Others' public work\" is modified firmware by other people. shown: there is a log, a measurement or an",
            "independent confirmation. claimed: the author says it worked, with no evidence. failed: reported as not",
            "working. The full record is in [doc 18](../docs/18-prior-work.md) §3.", ""]
    out += ["### The checklist at a glance", "", "✓ done · ~ partial · - not started", ""]
    head = "| Model | Hardware string | " + " | ".join(str(s["n"]) for s in data["steps"]) + " |"
    out += [head, "|---|---|" + "|".join(":-:" for _ in data["steps"]) + "|"]
    for m in data["models"]:
        for b in m["boards"]:
            cells = " | ".join(MARK[c["state"]] for c in b["checklist"])
            out.append(f"| [{m['name']}]({m['slug']}/README.md) | {hw_label(b)} | {cells} |")
    out += ["", "## The 10 steps", "",
            "Every board gets the same steps, in this order. A step is done only when a doc or the code in this repo",
            "proves it; the model pages link that proof.", ""]
    for s in data["steps"]:
        out.append(f"{s['n']}. **{s['title']}** (`{s['id']}`). {s['explain']}")
    out += ["", "States: " + "; ".join(f"**{k}**: {v}" for k, v in data["states"].items()) + ".", ""]
    out += ["## How to help", "",
            "If you own a Colmi ring that is not done, the first step needs nothing more than your ring's strings.",
            "",
            "### 1. Read your ring's hardware and firmware strings",
            "",
            "This repo has no command for reading them from other rings. The PC tool",
            "[colmi-ring-tools](https://github.com/danbiocchi/colmi-ring-tools) has no command that only reads them",
            "either: `crt info` prints both strings, but it also writes to the ring (it sets the clock and sends an",
            "introduction, a raw-sensor stop and a battery request), and it was made for the R09 and R12.",
            "",
            "A general Bluetooth LE scanner app (the nRF Connect kind) shows them without writing anything:",
            "1. Close the ring's phone app, so the ring is free to connect.",
            "2. In the scanner, find the ring by its Bluetooth name and connect.",
            "3. Open the **Device Information** service (0x180A) and read **Hardware Revision String** (0x2A27) and",
            "   **Firmware Revision String** (0x2A26). Note the Bluetooth name too.",
            "4. Only read. Do not write to any characteristic and do not use any firmware-update feature.",
            "",
            f"### 2. Open an issue",
            "",
            f"Open a [New ring issue]({ISSUES}/new?template=new-ring.yml) in this repo with:",
            "- the retail model and where you bought it (Colmi's store or another shop);",
            "- the Bluetooth name; if it ends in four hex characters (as in `R09_XXXX`), replace them with `XXXX`, because",
            "  they come from your ring's address;",
            "- the hardware string and the firmware string, exactly as read;",
            "- the phone app the ring came with (QRing, Da Rings, SmartHealth or another).",
            "",
            "Do not post your ring's Bluetooth address. If you have the vendor's update file for your ring, give its file",
            "name and sha256, not the file.",
            "",
            "### 3. Never install the R09 or R12 images on another ring",
            "",
            "They are for hardware `RT09CR2_V3.0` and `RT11CR_V1.0` only, and the installers refuse any other hardware",
            "string before they write. There is no wired recovery for the R09, and none has been tried on the R12. Six",
            "bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../docs/18-prior-work.md) §3).",
            "",
            "## Look-alikes and excluded models",
            "",
            "These are not on the list. Each needs its own hardware string before it could be added.",
            "",
            "| Name | Why it is not on the list | Source |",
            "|---|---|---|"]
    for la in data["lookalikes"]:
        srcs = ", ".join(f"[{i + 1}]({link(u, depth)})" for i, u in enumerate(la["sources"])) or "search results only"
        out.append(f"| {la['name']} | {la['why']} | {srcs} |")
    out += ["", "### Hardware strings with no known retail model", "", "| Hardware string | Chip | What is known | Source |",
            "|---|---|---|---|"]
    for u in data["unassigned_hardware"]:
        srcs = ", ".join(f"[{i + 1}]({link(s, depth)})" for i, s in enumerate(u["sources"]))
        out.append(f"| `{u['hardware']}` | {chip_label(u['chip'], u['chip_confidence'])} | {u['what']} | {srcs} |")
    out += ["", "## Confidence words", ""]
    out += [f"- **{k}**: {v}." for k, v in data["confidence_words"].items()]
    out += ["", "## How this page is made", "",
            f"Everything here comes from [rings.json](rings.json), checked {data['checked']} against public pages and this",
            "repo's docs. Edit rings.json, then run `python -I -B rings/make_pages.py` to rewrite this page and the model",
            "pages.", ""]
    return "\n".join(out)


BAD = [
    (re.compile("[\u2013\u2014]"), "en or em dash"),
    (re.compile("[\u2018\u2019\u201c\u201d]"), "curly quote"),
    (re.compile(r"\b(?!AA:BB)([0-9A-F]{2}:){5}[0-9A-F]{2}\b", re.I), "a Bluetooth address that is not a fake"),
    (re.compile(r"[A-Za-z]:\\Users|/Users/|@[a-z0-9-]+\.[a-z]{2,}", re.I), "a user path or an email"),
]
# Personal names that must never appear are not listed here, so that they are not published. Pass them at run time:
# RINGS_BANNED_WORDS="word1,word2" python -I -B rings/make_pages.py
_WORDS = [w.strip() for w in os.environ.get("RINGS_BANNED_WORDS", "").split(",") if w.strip()]
if _WORDS:
    BAD.append((re.compile("|".join(re.escape(w) for w in _WORDS), re.I), "a banned word"))


def check_text(name, text):
    for rx, what in BAD:
        m = rx.search(text)
        if m:
            sys.exit(f"{name}: contains {what}: {m.group(0)!r}")


def check_research(model, board):
    """A stock map can be documented before a board has a firmware build."""
    allowed = {"hw"}
    if (model["slug"], board["hardware"]) == ("r02", "RT02CR_V3.1"):
        allowed.update(("stock", "mapped"))
    done = set()
    for step in board["checklist"]:
        if step["state"] == "todo":
            continue
        sid = step["id"]
        if sid not in allowed or (sid != "hw" and step["state"] != "done"):
            sys.exit(f"{model['slug']} {board['hardware']}: unexpected research step {sid}")
        if sid != "hw":
            previous = "hw" if sid == "stock" else "stock"
            if previous not in done or not any(e["link"].strip() for e in step["evidence"]):
                sys.exit(f"{board['hardware']}: {sid} needs {previous} and a proof link")
        if step["state"] == "done":
            done.add(sid)


def main():
    check = "--check" in sys.argv[1:]
    with open(DATA, encoding="utf-8") as f:
        data = json.load(f)
    pages = {}
    for m in data["models"]:
        for b in m["boards"]:
            if b["this_repo"] != "not started" and b["hardware"] not in SUPPORTED:
                sys.exit(f"{m['slug']}: only {SUPPORTED} can be in progress or done")
            if b["this_repo"] == "not started":
                check_research(m, b)
        pages[os.path.join(HERE, m["slug"], "README.md")] = model_page(data, m)
    pages[os.path.join(HERE, "README.md")] = index_page(data)
    stale = []
    for path, text in pages.items():
        check_text(os.path.relpath(path, HERE), text)
        if check:
            try:
                with open(path, encoding="utf-8") as f:
                    if f.read() != text:
                        stale.append(path)
            except FileNotFoundError:
                stale.append(path)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    if check:
        for p in stale:
            print("out of date:", os.path.relpath(p, HERE))
        return 1 if stale else 0
    print(f"wrote {len(pages)} pages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
