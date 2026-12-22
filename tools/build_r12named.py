"""build_r12named.py --in IMAGE --name NAME [--out PATH] -- a copy of an R12 image (r12h1, or r12g2 with any greeting)
that advertises its own Bluetooth name, so several rings can be told apart before connecting.

How the R12 makes its name (adv_data_build 0x82cf98; stock, r12h1 and r12g2 are the same here). With no stored name
(r12h1 and r12g2 refuse every command that could store one) it ends at
    82d126  adr r3, 0x82d424      "COLMI R12_"
    82d128  adr r2, 0x82d430      "%s%01X%01X%01X%01X"          <- the slot, 20 bytes up to 0x82d444
    82d132  movs r1, #0x18
    82d136  bl 0x83e0bc           snprintf(name buffer, 24, r2, r3, four hex digits of the address)
The slot is the format text itself. This tool puts the name in its place. A format text without % is copied as it is
and the arguments are not used, so no instruction changes: only the 20 data bytes of the slot, the recomputed header
digest and the wrapper sum. Limit: 19 characters (slot 20 with the zero; the name buffer holds 23, the advertising
data 26).

    python -I -B build_r12named.py --in out/r12/r6/images/RT11CR_1.00.08_250514-r12h1-security.bin --name "Blue R12"
NAME: printable ASCII, 1-19 characters, no %, not one that imitates another ring (models.name_problem). Output:
out/r12/named/images/RT11CR_1.00.08_250514-r12h1-named.bin (or -r12g2-named.bin), unless --out is given (out/ is the
output root, toolrun.out_root()); never under a data/ folder.

Hard checks (nothing is written unless all pass): the name rule; knownbuilds recognises IMAGE as r12h1, r12g2 or
r12g2 with a greeting (so it has no custom name yet); the slot's old bytes; the two adr, the size argument and the call
above decode as written; nothing else in the image points into the slot (every Thumb adr and ldr literal, every
literal word); two builds are byte-identical; the output differs from IMAGE only in the slot, the digest and the
wrapper sum; fwbuild's checks; knownbuilds recognises the output as IMAGE's build with exactly this name; it goes back
to the exact stock file (stockrebuild); r12update.preflight (U1-U12); r12read.load_fw accepts the file.
Static only: nothing is executed here.
"""
import argparse, hashlib, os, shutil, struct, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_r12fix as BF               # noqa: E402  (blocks every Bluetooth import in this process)
import fwbuild                          # noqa: E402
import knownbuilds                      # noqa: E402
import models                           # noqa: E402
import stockrebuild                     # noqa: E402
import toolrun                          # noqa: E402
from build_named import refuse_data     # noqa: E402
from disasm import make_cs              # noqa: E402
from fwbuild import Image, WRAP, PAY    # noqa: E402

IMAGES = os.path.join(toolrun.out_root(), "r12", "named", "images")
BASE = 0x826000
SLOT, SLOT_LEN, SLOT_OLD = 0x82D430, 20, b"%s%01X%01X%01X%01X" + bytes(2)
PREFIX, PREFIX_OLD = 0x82D424, b"COLMI R12_" + bytes(2)                # left alone
ADR_R3, ADR_R2, SIZE_ARG, CALL, SNPRINTF = 0x82D126, 0x82D128, 0x82D132, 0x82D136, 0x83E0BC
FAMILY = {"r12h1": "r12h1-named", "r12g2": "r12g2-named", "r12g2-text": "r12g2-text-named"}    # input -> output build
NAME_TEXT = {                                                          # E4: models.name_problem -> plain words
    "length": "the name must be 1-19 printable ASCII characters",
    "chars": "the name must be 1-19 printable ASCII characters",
    "percent": "the name must not hold a % (the R12 would read it as a format)",
    "blank": "the name must show at least one character, not only spaces",
    "model": "the name imitates another ring (a stock name, COLMI R1, COLMI Ring, RING 2, R09 or RT09)",
}
sha, in_flash_sha = BF.sha, BF.in_flash_sha


def fo(a):
    return a - BASE + WRAP


def refs_into(b, lo, hi):
    """Every place in the image that can point into lo..hi: a Thumb adr or ldr literal at each halfword, and each
    literal word (at every halfword)."""
    out = []
    for o in range(PAY, len(b) - 1, 2):
        w, a = struct.unpack_from("<H", b, o)[0], o - WRAP + BASE
        if w & 0xF800 in (0xA000, 0x4800):
            t = ((a + 4) & ~3) + (w & 0xFF) * 4
            if lo <= t < hi:
                out.append(("adr" if w & 0xF800 == 0xA000 else "ldr", a, t))
        if o + 4 <= len(b) and lo <= struct.unpack_from("<I", b, o)[0] < hi:
            out.append(("word", a, struct.unpack_from("<I", b, o)[0]))
    return out


def make(base, name):
    """`base` with `name` in the slot, digest and wrapper sum recomputed."""
    new = name.encode("ascii").ljust(SLOT_LEN, b"\0")
    img, _ = fwbuild.apply_patches(Image(base), [(hex(SLOT), SLOT_OLD, new, "r12-name")])
    img.recompute()
    return img.build()


def identified(b):
    """knownbuilds.identify of a file's bytes, or None (also for a file that is no image)."""
    try:
        return knownbuilds.identify("r12", knownbuilds.inflash_form(b))
    except ValueError:
        return None


def code_checks(base, ok):
    """The slot, the instructions that use it and nothing else that points at it."""
    ok(base[fo(SLOT):fo(SLOT) + SLOT_LEN] == SLOT_OLD, f"slot 0x{SLOT:x} holds {SLOT_OLD!r}")
    ok(base[fo(PREFIX):fo(PREFIX) + len(PREFIX_OLD)] == PREFIX_OLD, f"0x{PREFIX:x} holds {PREFIX_OLD!r} (left alone)")
    md = make_cs()
    dec = {x: next(md.disasm(base[fo(x):fo(x) + 4], x), None) for x in (ADR_R3, ADR_R2, SIZE_ARG, CALL)}
    text = {x: f"{i.mnemonic} {i.op_str}" if i else "no instruction" for x, i in dec.items()}
    for x, reg, want in ((ADR_R2, "r2,", SLOT), (ADR_R3, "r3,", PREFIX)):
        ok(text[x].startswith(f"adr {reg}") and ((x + 4) & ~3) + dec[x].operands[1].imm == want,
           f"0x{x:x} is '{text[x]}' -> 0x{want:x}")
    ok(text[SIZE_ARG] == "movs r1, #0x18", f"0x{SIZE_ARG:x} is '{text[SIZE_ARG]}' (the name buffer's size)")
    ok(text[CALL] == f"bl #0x{SNPRINTF:x}", f"0x{CALL:x} is '{text[CALL]}' (snprintf)")
    refs = refs_into(base, SLOT, SLOT + SLOT_LEN)
    ok(refs == [("adr", ADR_R2, SLOT)],
       f"the only reference to the slot is that adr {[(k, hex(a), hex(t)) for k, a, t in refs]}")


def output_checks(base, out, name, source, ok):
    """What the output may be: IMAGE with only the name changed, recognised as such, back to the exact stock file."""
    slot = name.encode("ascii").ljust(SLOT_LEN, b"\0")
    ok(out == make(base, name), "two builds are byte-identical")
    ok(len(out) == len(base), f"length unchanged ({len(out)})")
    diffs = [o for o in range(min(len(base), len(out))) if out[o] != base[o]]
    pay, head = [o for o in diffs if o >= PAY], [o for o in diffs if o < PAY]
    ok(pay and all(fo(SLOT) <= o < fo(SLOT) + SLOT_LEN for o in pay),
       f"payload differs only inside the slot ({len(pay)} bytes)")
    ok(all(0x1C4 <= o < 0x1E4 or 0x0C <= o < 0x10 for o in head),
       f"header/wrapper differences only in the digest (file 0x1c4..0x1e3) and wrapper sum ({len(head)} bytes)")
    ok(out[fo(SLOT):fo(SLOT) + SLOT_LEN] == slot, "slot now holds the new name and zero bytes")
    ok(not [m for lvl, m in Image(out).checks() if lvl == "FAIL"], "fwbuild checks: no FAIL")
    m = identified(out)
    want = {**source.texts, "name": slot}
    ok(m is not None and m.build.key == FAMILY[source.build.key] and dict(m.texts) == want,
       f"knownbuilds recognises it as {FAMILY[source.build.key]} with exactly this name")
    try:
        chain = stockrebuild.stock_from_ring("r12", knownbuilds.inflash_form(out))[1]
        ok(chain[-1] == "stock", f"it goes back to the exact stock file: {' > '.join(chain)}")
    except (stockrebuild.StockError, ValueError) as e:
        ok(False, f"it does not go back to the stock file: {e}")
    import r12update                                                   # no Bluetooth: blocked above
    problems = r12update.preflight(out)[0]
    ok(not problems, f"r12update preflight U1-U12: {problems or 'no problem'}")


def loads(out):
    """r12read.load_fw on a temp copy: the file is accepted and its expected in-flash sha256 is this tool's."""
    import r12read
    stage = tempfile.mkdtemp(prefix="build-r12named-")
    try:
        path = os.path.join(stage, "image.bin")
        with open(path, "wb") as f:
            f.write(out)
        fw = r12read.load_fw(path)
        return fw["sha256"] == sha(out) and fw["expected_sha256"] == in_flash_sha(out) and not fw["is_stock_file"]
    except Exception as e:                                             # FileRefused: the check fails
        print(f"     {type(e).__name__}: {e}")
        return False
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--in", dest="inp", required=True, help="input image: r12h1, or r12g2 with any greeting")
    ap.add_argument("--name", required=True, help="advertised name: printable ASCII, 1-19 characters, no %%")
    ap.add_argument("--out", help="output image (default out/r12/named/images/...-r12h1-named.bin or -r12g2-named.bin)")
    a = ap.parse_args(argv)
    fails = []

    def ok(c, msg):
        print(("ok   " if c else "FAIL ") + msg)
        if not c:
            fails.append(msg)

    why = models.name_problem("r12", a.name)                                                       # E4
    ok(why is None, f"name of {len(a.name)} characters" if why is None else NAME_TEXT[why])
    with open(a.inp, "rb") as f:
        base = f.read(models.MAX_IMAGE_READ + 1)
    source = identified(base)
    known = source is not None and source.build.key in FAMILY
    ok(known, "input is " + (source.build.key if source else "not a build this program knows")
       + ("" if known else " (r12h1, r12g2 or r12g2 with a greeting is needed, without a custom name)"))
    if not fails:
        code_checks(base, ok)
    if fails:
        print(f"RESULT: FAIL ({len(fails)}), nothing written")
        return 1
    out = make(base, a.name)
    output_checks(base, out, a.name, source, ok)
    ok(loads(out), "r12read accepts the file and expects the same in-flash sha256")
    if fails:
        print(f"RESULT: FAIL ({len(fails)}), nothing written")
        return 1
    base_key = source.build.parent if source.build.texts else source.build.key
    path = a.out or os.path.join(IMAGES, f"RT11CR_1.00.08_250514-{base_key}-named.bin")
    refuse_data(path)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as f:
        f.write(out)
    print()
    print(f"wrote {os.path.basename(path)}  file sha256 {sha(out)}  in flash {in_flash_sha(out)}")
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
