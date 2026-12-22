"""build_named.py --name NAME [--v10] [--out PATH] -- a copy of firmware 1.1 (or 1.0) that advertises its own
Bluetooth name, so several rings can be told apart before connecting.

1.x advertises the default name "COLMI Ring 2" when no custom name is stored (docs/07-ble.md section 4.3). That string
is a 16-byte slot at 0x82d788 (12 characters + 4 zero bytes, then a literal-pool word); its only user is `adr r2` at
0x82d50a in adv_data_build, which passes it to sprintf("%s") into the 24-byte name buffer 0x208c53. The second copy
at 0x82ef68 (the DE5B 5a 03 "defaults" reply) is left alone. The version tag stays RL1.10 (or RL1.00), so an app
treats these exactly like the unnamed build. Only the slot and the recomputed header digest change.

    python -I -B build_named.py --name "My R09"           from out/test-images/...-v1.1.bin
    python -I -B build_named.py --name "My R09" --v10     from out/test-images/...-v1.0.bin
NAME: printable ASCII, 1-15 characters. Output: out/test-images/RT09CR2_3.00.03_260929-v1.1-named.bin (or -v1.0-),
unless --out is given (out/ is the output root, toolrun.out_root()); never under a data/ folder. Static only: nothing
is executed here.
"""
import argparse, hashlib, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fwbuild
import models
from fwbuild import Image, WRAP, PAY
from disasm import make_cs
import toolrun

IMAGES = os.path.join(toolrun.out_root(), "test-images")
V1 = os.path.join(IMAGES, "RT09CR2_3.00.03_260929-v1.0.bin")
SHA_V1 = "12e265b220c1a8adb86c6eccbd74d73ec51f92fe4d4c96e978aeb903a5c58ba1"
V11 = os.path.join(IMAGES, "RT09CR2_3.00.03_260929-v1.1.bin")
SHA_V11 = "8d17482d3e3c58beabff2eaddde74ad98c6e4d7ef1fe893ae13e3622297a8f7f"
BASE = 0x826000
SLOT, SLOT_LEN = 0x82D788, 16
OTHER_COPY = 0x82EF68
USER = 0x82D50A                      # adr r2, <slot>
NAME_BLANK = "the name must show at least one character, not only spaces"     # E4 (build.py refuses it first)


def fo(a):
    return a - BASE + WRAP


def sha(b):
    return hashlib.sha256(b).hexdigest()


def in_flash_sha(b):
    body = bytearray(b[WRAP:]); body[2] &= ~0x80 & 0xFF
    return sha(bytes(body))


def refuse_data(path):
    """Never write under a data/ folder, also through a link (vendor files and dumps stay read-only). # E2"""
    for form in (os.path.abspath(path), os.path.realpath(path)):
        if "data" in {p.lower() for p in form.replace("\\", "/").split("/")}:
            raise SystemExit("refusing to write under a data/ folder")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--name", required=True, help="advertised name: printable ASCII, 1-15 characters")
    ap.add_argument("--v10", action="store_true", help="start from the 1.0 image instead of 1.1")
    ap.add_argument("--in", dest="inp", help="input image (default out/test-images/...-v1.1.bin or -v1.0.bin)")
    ap.add_argument("--out", help="output image (default out/test-images/...-v1.1-named.bin or -v1.0-named.bin)")
    a = ap.parse_args(argv)
    ver, src, want = ("1.0", V1, SHA_V1) if a.v10 else ("1.1", V11, SHA_V11)
    src = a.inp or src
    name = a.name
    v1 = open(src, "rb").read()
    fails = []
    def ok(c, msg):
        print(("ok   " if c else "FAIL ") + msg)
        if not c: fails.append(msg)
    ok(sha(v1) == want, f"input is the {ver} full image ({want[:12]})")
    old = v1[fo(SLOT):fo(SLOT) + SLOT_LEN]
    ok(old == b"COLMI Ring 2" + b"\0" * 4, f"slot 0x{SLOT:x} holds 'COLMI Ring 2' + 4 zero bytes")
    md = make_cs()
    i = next(md.disasm(v1[fo(USER):fo(USER) + 2], USER))
    tgt = ((USER + 4) & ~3) + i.operands[1].imm
    ok(i.mnemonic == "adr" and tgt == SLOT, f"0x{USER:x} is '{i.mnemonic} {i.op_str}' -> 0x{tgt:x} (the slot)")
    # no other code or literal word points into the slot
    refs = []
    for o in range(PAY, len(v1) - 3, 4):
        w = struct.unpack_from("<I", v1, o)[0]
        if SLOT <= w < SLOT + SLOT_LEN:
            refs.append(hex(o - WRAP + BASE))
    ok(not refs, f"no literal word points into the slot {refs}")
    why = models.name_problem("r09", name)                                                         # E4
    ok(why not in ("length", "chars"), f"name is 1-{SLOT_LEN - 1} printable ASCII characters ({len(name)} given; adv "
       f"data allows 26, the name buffer 23)")
    if why == "blank":                                                                             # E4
        ok(False, NAME_BLANK)
    if why not in (None, "model"):                  # "model": build.py refuses it for the updater; allowed here
        print("RESULT: FAIL, nothing written")
        return 1
    nb = name.encode("ascii")
    new = nb + b"\0" * (SLOT_LEN - len(nb))
    img, _ = fwbuild.apply_patches(Image(v1), [(hex(SLOT), old, new, "name")])
    img.recompute()
    b = img.build()
    ok(len(b) == len(v1), f"length unchanged ({len(b)})")
    diffs = [o for o in range(len(v1)) if b[o] != v1[o]]
    body_diffs = [o for o in diffs if o >= PAY]
    ok(all(fo(SLOT) <= o < fo(SLOT) + SLOT_LEN for o in body_diffs),
       f"payload differs only inside the slot ({len(body_diffs)} bytes)")
    hdr_diffs = sorted({o for o in diffs if o < PAY})
    ok(all(0x1C4 <= o < 0x1E4 or o < 0x10 for o in hdr_diffs),
       f"header/wrapper differences only in the digest (file 0x1c4..0x1e3) and wrapper sum: "
       f"{[hex(o) for o in hdr_diffs][:12]}")
    ok(b[fo(OTHER_COPY):fo(OTHER_COPY) + 16] == v1[fo(OTHER_COPY):fo(OTHER_COPY) + 16],
       f"the 5a 03 copy at 0x{OTHER_COPY:x} is unchanged")
    ok(b[fo(SLOT):fo(SLOT) + SLOT_LEN].split(b"\0")[0] == nb, "slot now reads the new name")
    ok(not [m for lvl, m in Image(b).checks() if lvl == "FAIL"], "fwbuild checks: no FAIL")
    path = a.out or os.path.join(IMAGES, f"RT09CR2_3.00.03_260929-v{ver}-named.bin")
    if fails:
        print(f"RESULT: FAIL ({len(fails)}), nothing written")
        return 1
    refuse_data(path)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as f:
        f.write(b)
    print()
    print(f"wrote {os.path.basename(path)}  file sha256 {sha(b)}  in flash {in_flash_sha(b)}")
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
