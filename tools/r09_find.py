"""r09_find.py -- find a Colmi R09 by a short Bluetooth scan and print its address.

Listens for advertisements (active scan: ordinary scan requests, as any phone sends) and keeps devices with an R09
name: the stock names "COLMI Ring 2" and "R09_XXXX", plus any name given with --name (a ring running a named 1.x
build advertises the name it was built with). Addresses given with --not-address are dropped, so a second ring you
own is never picked by mistake. It never connects. With --out the address of the single candidate is written to a
file; with more than one candidate it stops. On screen an address shows only its last two bytes ("..:EE:01").

    python -I r09_find.py
    python -I r09_find.py --name "My R09" --not-address AA:BB:CC:DD:EE:01 --out out/my-r09-address.txt
    python -I r09_find.py --self-test

Exit: 0 found (exactly one candidate) | 2 none found | 3 more than one candidate | 5 scan failed.
"""
import argparse, asyncio, os, re, sys

ADDR_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
STOCK_NAME = re.compile(r"^(COLMI Ring 2|R09_[0-9A-Fa-f]{4})$")
ANY_ADDR = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){4}([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})\b")


def norm(a):
    return a.upper().replace("-", ":")


def mask(text):
    """`text` with every Bluetooth address cut to its last two bytes ("..:EE:01"), for the screen."""
    return ANY_ADDR.sub(lambda m: f"..:{m.group(1).upper()}:{m.group(2).upper()}", str(text))


def is_r09_name(n, extra=()):
    if not n:
        return False
    n = n.strip()
    return bool(STOCK_NAME.match(n)) or n in extra


def select(seen, banned, extra=()):
    """seen: list of (address, name). Returns (status, candidates): status 'one', 'none' or 'many'."""
    banned = {norm(b) for b in banned}
    cands = sorted({norm(a) for a, n in seen if is_r09_name(n, extra) and norm(a) not in banned})
    if not cands:
        return "none", []
    return ("one" if len(cands) == 1 else "many"), cands


def self_test():
    D, B, C = "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02", "AA:BB:CC:DD:EE:03"
    cases = [
        ([(D, "COLMI Ring 2")], (), "none"),                                # only the excluded ring
        ([(D, "COLMI Ring 2"), (B, "COLMI Ring 2")], (), "one"),            # excluded plus one more
        ([(B, "R09_1234")], (), "one"),                                    # older R09 name style
        ([(B, "COLMI Ring 2"), (C, "R09_5678")], (), "many"),               # two candidates: refuse
        ([(B, "COLMI R12_1234"), (C, "R12_5678")], (), "none"),             # R12 names never count
        ([(B, None), (C, "COLMI Ring 2x")], (), "none"),                    # no name, near-miss name
        ([(D.lower().replace(":", "-"), "COLMI Ring 2")], (), "none"),     # excluded, other spelling
        ([(B, "COLMI Ring 2"), (B.lower(), "COLMI Ring 2")], (), "one"),    # same ring heard twice
        ([(B, "My R09")], ("My R09",), "one"),                             # a named 1.x build
        ([(B, "My R09x")], ("My R09",), "none"),                           # near-miss of a custom name
    ]
    bad = 0
    for seen, extra, want in cases:
        got = select(seen, [D], extra)[0]
        if got != want:
            bad += 1
            print(f"FAIL {seen} -> {got}, expected {want}")
    masks = [([D, B], "['..:EE:01', '..:EE:02']"),                          # the candidate list as printed
             ("aa-bb-cc-dd-ee-0f", "..:EE:0F"),                               # other spelling
             (f"scan failed at {C}.", "scan failed at ..:EE:03."),             # inside a message
             ("R09_1234", "R09_1234")]                                        # a name stays
    for text, want in masks:
        if mask(text) != want:
            bad += 1
            print(f"FAIL mask({text!r}) -> {mask(text)!r}, expected {want!r}")
    total = len(cases) + len(masks)
    print(f"self-test: {total - bad}/{total} ok")
    return 1 if bad else 0


async def scan(seconds):
    from bleak import BleakScanner
    found = await BleakScanner.discover(timeout=seconds, return_adv=True, scanning_mode="active")
    return [(d.address, adv.local_name or d.name) for d, adv in found.values()]


def main():
    p = argparse.ArgumentParser(description="Find a Colmi R09 by a Bluetooth scan (never connects).")
    p.add_argument("--name", action="append", default=[], help="also accept this advertised name (repeatable)")
    p.add_argument("--not-address", action="append", default=[], help="never pick this address (repeatable)")
    p.add_argument("--out", help="write the single candidate's address to this file")
    p.add_argument("--seconds", type=float, default=12.0)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    if a.self_test:
        return self_test()
    for x in a.not_address:
        if not ADDR_RE.match(x.strip()):
            p.error("--not-address must be six hex bytes separated by colons")
    try:
        seen = asyncio.run(scan(a.seconds))
    except Exception as ex:
        print(mask(f"STOP: scan failed ({type(ex).__name__}: {ex})"))
        return 5
    status, cands = select(seen, a.not_address, tuple(a.name))
    print(f"heard {len(seen)} devices; R09 candidates: {mask(cands)}")
    if status == "none":
        print("STOP: no R09 heard (is it out of the box, awake, near the PC?)")
        return 2
    if status == "many":
        print("STOP: more than one R09 heard; exclude the others with --not-address")
        return 3
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(cands[0] + "\n")
        print(f"address saved to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
