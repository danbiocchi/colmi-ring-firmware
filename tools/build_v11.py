"""build_v11.py -- R09 firmware 1.1 = the 1.0 full image + every patch file in patches/v11/ + version tag RL1.10.

    python -I -B build_v11.py [--in V10] [--out OUT] [--log LOG]

Input:  --in, default out/test-images/RT09CR2_3.00.03_260929-v1.0.bin (sha256 12e265b2...; refused otherwise).
Output: --out, default out/test-images/RT09CR2_3.00.03_260929-v1.1.bin; log --log, default out/v11/build.txt (out/ is
the output root, toolrun.out_root()). Nothing is written if a check fails, and never under a data/ folder.
Static only: nothing is executed. The version tag "RL1.00" becomes "RL1.10" in its three slots (same length, as
patches/v1/v1-t1-09-version-tag.patch), so DIS reads RT09CR2_3.00.03_RL1.10.

Checks: input sha; no two patch lines share a byte; payload differs from 1.0 exactly in the patched bytes; header and
wrapper differ only in the length / digest / sum32 fields; fwbuild checks all OK; SystemInit, h1's blobs and 1.0's
appended stub identical; no changed byte on the boot or update path (pathcheck's direct reach on 1.0) except the
version tag data bytes; app end < 0x84a000; every changed code line decodes in full (capstone); branchcheck D+V
against 1.0; two builds identical.
"""
import argparse, glob, hashlib, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fwbuild
import branchcheck
import pathcheck
from fwbuild import Image, WRAP, PAY
from disasm import make_cs
import toolrun

V10 = os.path.join(toolrun.out_root(), "test-images", "RT09CR2_3.00.03_260929-v1.0.bin")
SHA_V10 = "12e265b220c1a8adb86c6eccbd74d73ec51f92fe4d4c96e978aeb903a5c58ba1"
OUT = os.path.join(toolrun.out_root(), "test-images", "RT09CR2_3.00.03_260929-v1.1.bin")
LOG = os.path.join(toolrun.out_root(), "v11", "build.txt")
PATCH_DIR = os.path.join(HERE, "patches", "v11")
EXCLUDED = {}                       # file name -> reason (none: both fix agents reported PASS)
BASE = 0x826000
APP_LIMIT = 0x84A000
SYSINIT = (0x826664, 0x8266F2)
H1_BLOBS = (0x847E0C, 0x847F20)
STUB10 = 0x847F20                   # 1.0's own appended stub runs from here to the payload end
TAG_SLOTS = (0x827F58, 0x82D988, 0x82F3A0)
TAG_OLD, TAG_NEW = b"RL1.00", b"RL1.10"

lines = []
fails = []


def log(s=""):
    print(s)
    lines.append(s)


def ok(c, msg):
    log(("ok   " if c else "FAIL ") + msg)
    if not c:
        fails.append(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def in_flash_sha(b):
    body = bytearray(b[WRAP:]); body[2] &= ~0x80 & 0xFF
    return sha(bytes(body))


def fo(a):
    return a - BASE + WRAP


def patch_list():
    files = sorted(f for f in glob.glob(os.path.join(PATCH_DIR, "*.patch")) if os.path.basename(f) not in EXCLUDED)
    pts = []
    for f in files:
        pts += fwbuild.parse_patch_file(f)
    pts += [(hex(a), TAG_OLD, TAG_NEW, f"version-tag-slot{i + 1}") for i, a in enumerate(TAG_SLOTS)]
    return files, pts


def build(v10, pts):
    img, plog = fwbuild.apply_patches(Image(v10), pts)    # raises if an old byte is not 1.0's
    img.recompute()
    return img, img.build(), plog


def refuse_data(path):
    """Never write under a data/ folder (vendor files and dumps stay read-only). # E2"""
    for form in (os.path.abspath(path), os.path.realpath(path)):
        if "data" in {p.lower() for p in form.replace("\\", "/").split("/")}:
            raise SystemExit(f"refusing to write under a data/ folder: {path}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--in", dest="inp", default=V10, help="the 1.0 full image (default out/test-images/...-v1.0.bin)")
    ap.add_argument("--out", default=OUT, help="output image (default out/test-images/...-v1.1.bin)")
    ap.add_argument("--log", default=LOG, help="build log (default out/v11/build.txt)")
    args = ap.parse_args(argv)
    refuse_data(args.out)
    refuse_data(args.log)
    v10 = open(args.inp, "rb").read()
    ok(sha(v10) == SHA_V10, f"input is the 1.0 full image ({SHA_V10[:12]})")
    if fails:
        return finish(None, args)
    files, pts = patch_list()
    log(f"patch files ({len(files)}): " + ", ".join(os.path.basename(f) for f in files))
    for f, why in EXCLUDED.items():
        log(f"left out: {f} ({why})")
    log(f"patch lines: {len(pts)} (incl. 3 version tag lines RL1.00 -> RL1.10)")

    # no two lines share a byte
    owner = {}
    clash = []
    for where, old, new, src in pts:
        a0 = int(where, 0)
        for k in range(len(old)):
            if a0 + k in owner:
                clash.append((hex(a0 + k), owner[a0 + k], src))
            owner[a0 + k] = src
    ok(not clash, f"no two patch lines share a byte {clash[:4]}")

    img, out, plog = build(v10, pts)
    _, out2, _ = build(v10, pts)
    ok(out == out2, "two builds are identical")
    ok(len(out) == len(v10), f"file length unchanged ({len(out)} B)")

    patched = {off + k for off, old, new, _ in plog for k in range(len(old)) if old[k] != new[k]}
    ch = {i for i in range(len(v10)) if v10[i] != out[i]}
    pay_ch = {i for i in ch if i >= PAY}
    ok(pay_ch == patched, f"payload differs from 1.0 exactly in the {len(patched)} patched bytes "
       f"(extra {sorted(hex(i - WRAP + BASE) for i in pay_ch - patched)[:6]}, "
       f"missing {sorted(hex(i - WRAP + BASE) for i in patched - pay_ch)[:6]})")
    fields = set(range(0x04, 0x10)) | set(range(WRAP + 0x08, WRAP + 0x0C)) | set(range(WRAP + 0x174, WRAP + 0x194))
    hdr_ch = {i for i in ch if i < PAY}
    ok(hdr_ch <= fields, f"header/wrapper differ only in the length/digest/sum32 fields "
       f"({len(hdr_ch)} bytes; others {sorted(hex(i) for i in hdr_ch - fields)})")
    lv = img.checks()
    ok(not [m for l, m in lv if l != "OK"], "fwbuild checks all OK " + str([m for l, m in lv if l != "OK"]))
    ok(img.hdr["ctrl_flag"] == 0x0981 and img.hdr["image_id"] == 0x2793,
       f"ctrl_flag {img.hdr['ctrl_flag']:#06x}, image id {img.hdr['image_id']:#06x}")
    end = BASE + len(out) - WRAP
    ok(end < APP_LIMIT, f"app ends at {end:#x} < {APP_LIMIT:#x}")
    same = lambda lo, hi: out[fo(lo):fo(hi)] == v10[fo(lo):fo(hi)]
    ok(same(*SYSINIT), f"SystemInit {SYSINIT[0]:#x}-{SYSINIT[1]:#x} identical to 1.0")
    ok(same(*H1_BLOBS) and same(STUB10, end), f"h1 blobs {H1_BLOBS[0]:#x}-{H1_BLOBS[1]:#x} and 1.0's stub "
       f"{STUB10:#x}-{end:#x} identical to 1.0")

    # boot / update paths (pathcheck's direct reach on 1.0): only the version tag data bytes may change there
    g = pathcheck.Graph(v10[WRAP:])
    tag_bytes = {a + k for a in TAG_SLOTS for k in range(6)}
    ch_addr = sorted(i - WRAP + BASE for i in pay_ch)
    for name, roots in (("boot", pathcheck.BOOT), ("update", pathcheck.UPDATE)):
        r = g.reach(roots, False)
        on = [a for a in ch_addr if pathcheck.owner(g, a) in r]
        ok(set(on) <= tag_bytes, f"{name} path: changed bytes there are only version tag data "
           f"{[hex(a) for a in on if a not in tag_bytes][:6]} (tag bytes on it: {len(on)})")

    # every changed code line decodes in full
    md = make_cs()
    bad = []
    ncode = 0
    for off, old, new, src in plog:
        if src.startswith("version-tag"):
            continue
        a = off - WRAP + BASE
        ins = list(md.disasm(out[off:off + len(new)], a))
        ncode += len(ins)
        if sum(i.size for i in ins) != len(new):
            bad.append((hex(a), src))
    ok(not bad, f"every changed code line decodes in full ({ncode} instructions) {bad}")

    bc = branchcheck.problems(out, v10)
    ok(not bc, f"branchcheck D+V against 1.0 {[(hex(a), k, hex(t)) for a, k, t, _ in bc][:6]}")
    for a in TAG_SLOTS:
        ok(out[fo(a):fo(a) + 8] == TAG_NEW + b"\0\0", f"slot {a:#x} reads '{TAG_NEW.decode()}' + 2 NUL")
    return finish(out, args)


def finish(out, args):
    if out is not None and not fails:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "wb") as f:
            f.write(out)
        log(f"\nwrote {os.path.basename(args.out)}")
        log(f"file sha256 {sha(out)}")
        log(f"in flash    {in_flash_sha(out)}")
    log("RESULT: " + ("PASS" if not fails else f"FAIL ({len(fails)}), nothing written"))
    os.makedirs(os.path.dirname(os.path.abspath(args.log)), exist_ok=True)
    with open(args.log, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
