"""patchview.py FW PATCH... -- static: apply patch files in memory (via fwbuild) and show before/after Thumb
disassembly of every patched range. Writes nothing. Use it to review a patch before building an image.

    python -I patchview.py STOCK/RT09CR2_3.00.03_260929.bin patches/drafts/*.patch
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fwbuild
from disasm import make_cs


def show(md, data, img, off, n, tag):
    a0 = img.off2addr(off)
    code = data[off:off + n]
    for ins in md.disasm(code, a0):
        print(f"   {tag} {ins.address:08x}  {ins.bytes.hex():<8}  {ins.mnemonic:<6} {ins.op_str}")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    orig = open(sys.argv[1], "rb").read()
    img0 = fwbuild.Image(orig)
    md = make_cs()
    for p in sys.argv[2:]:
        patches = fwbuild.parse_patch_file(p)
        img, log = fwbuild.apply_patches(img0, patches)      # raises if any old bytes do not match
        new = img.build()
        print(f"== {p}: {len(log)} patch(es), all old bytes matched")
        for off, old, nb, src in log:
            lo = off                       # patch sites start on an instruction boundary
            hi = off + len(old) + 4 + ((off + len(old)) & 1)
            print(f"-- {src}  flash 0x{img0.off2addr(off):x}")
            show(md, orig, img0, lo, hi - lo, "old")
            show(md, new, img0, lo, hi - lo, "new")


if __name__ == "__main__":
    main()
