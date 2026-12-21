"""test_build_roundtrip.py [STOCK...] -- E4 round trip with the real builders, locally: a custom name (R09) or greeting
(R12) is built twice by build.py through toolrun and both builds are byte-identical; its in-flash form is
identified as the family and reverts through the published parent (1.1 / r12g2 with HELLO) to the exact stock
in-flash bytes; the rebuilt stock file has the stock file's sha256. Also confirms r12g2 with HELLO against
knownbuilds (file, in-flash and header digest) from a real build.py run (interfaces.md decision 8).

    python -I -B tools/test_build_roundtrip.py STOCK/RT09CR2_3.00.03_260929.bin STOCK/RT11CR_1.00.08_250514.bin

STOCK: your own copy of a stock file (read only; recognised by its sha256, any other file is refused). CI has no
such file: without paths this prints "skipped" and exits 0. Images are built into a temp folder outside the repo
and deleted afterwards. Static only: builders read and write bytes; no firmware runs, no Bluetooth (fakebleak's
guard is installed), no ring. Only sha256 prefixes and match results are printed, never image bytes.
Exit 0 = every check passed (or skipped), 1 = a check failed, 2 = a path is not a stock file.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)            # -I implies -P
import fakebleak
fakebleak.install()

import hashlib, shutil, tempfile    # noqa: E402
import knownbuilds                  # noqa: E402
import models                       # noqa: E402
import stockrebuild                 # noqa: E402
import toolrun                      # noqa: E402

# model -> (build.py option for the text, family key, published parent, file built twice)
CASES = {
    "r09": (["--name", "Blue Band"], "v11-named", "v11",
            "test-images/RT09CR2_3.00.03_260929-v1.1-named.bin"),
    "r12": (["--greeting", "HI 2026"], "r12g2-text", "r12g2",
            "r12/greet2/images/RT11CR_1.00.08_250514-r12g2-longpress.bin"),
}
R12_G2 = CASES["r12"][3]
FAILS = []
COUNT = [0]


def check(cond, msg):
    COUNT[0] += 1
    print(f"[{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        FAILS.append(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def model_of(path):
    """The model whose stock file sha256 this file has, else None (the file is only hashed here)."""
    with open(path, "rb") as f:
        s = sha(f.read(models.MAX_IMAGE_READ + 1))
    return next((k for k, m in models.MODELS.items() if m.stock_file_sha256 == s), None)


def build(model, stock, extra, out):
    """build.py through toolrun (its own process, its builders each in theirs). Returns (exit code, text)."""
    return toolrun.run_tool_wait("build.py", [model, "--stock", stock] + extra + ["--out", out], timeout=1800)


def images(root):
    """{relative path: bytes} of every .bin under an output root."""
    found = {}
    for d, _, files in os.walk(root):
        for f in files:
            if f.endswith(".bin"):
                p = os.path.join(d, f)
                with open(p, "rb") as g:
                    found[os.path.relpath(p, root).replace("\\", "/")] = g.read()
    return found


def round_trip(model, stock, tmp):
    extra, family, parent, rel = CASES[model]
    print(f"\n== {model}: build.py {' '.join(extra)} twice, then revert to stock")
    outs = [os.path.join(tmp, model, f"out{i}") for i in (1, 2)]
    codes = [build(model, stock, extra, o)[0] for o in outs]
    check(codes == [0, 0], f"both build.py runs exit 0 {codes}")
    a, b = images(outs[0]), images(outs[1])
    check(rel in a and a.keys() == b.keys() and all(a[k] == b[k] for k in a),
          f"E4: the two builds are byte-identical, all {len(a)} images (custom file {sha(a.get(rel, b''))[:12]})")
    if rel not in a:
        return
    inflash = knownbuilds.inflash_form(a[rel])
    m = knownbuilds.identify(model, inflash)
    check(m is not None and m.build.key == family and m.text is not None, f"identify: the family {family}")
    try:
        stock_inflash, chain = stockrebuild.revert_to_stock(model, inflash)
        stock_file, chain2 = stockrebuild.stock_from_ring(model, inflash)
    except stockrebuild.StockError as e:
        check(False, f"E4: the revert stopped: {e}")
        return
    check(chain[:2] == (family, parent) and chain[-1] == "stock" and chain == chain2,
          f"E4: the revert goes through the published parent {parent} to stock: {' -> '.join(chain)}")
    check(sha(stock_inflash) == models.MODELS[model].stock_inflash_sha256,
          f"the reverted in-flash bytes are the stock in-flash image ({sha(stock_inflash)[:12]})")
    with open(stock, "rb") as f:
        given = sha(f.read())
    check(sha(stock_file) == models.MODELS[model].stock_file_sha256 == given,
          f"the rebuilt stock file has the stock file's sha256 ({sha(stock_file)[:12]})")
    pub = knownbuilds.by_key(model, parent)
    with_default = knownbuilds.with_text(inflash, knownbuilds.TEXT_SLOTS[model], knownbuilds.TEXT_SLOTS[model].default)
    check(sha(with_default) == pub.inflash_sha256, f"only the text slot differs from {parent}")


def hello(stock, tmp):
    print("\n== r12: build.py --greeting (HELLO) against knownbuilds r12g2")
    out = os.path.join(tmp, "r12-hello")
    code, text = build("r12", stock, ["--greeting"], out)
    img = images(out).get(R12_G2, b"")
    k = knownbuilds.by_key("r12", "r12g2")
    check(code == 0 and "matches the published image" in text.split("r12g2", 1)[-1],
          "E3: build.py says r12g2 with HELLO matches its published value")
    inflash = knownbuilds.inflash_form(img) if img else b""
    digest = inflash[models.DIGEST_OFF:models.DIGEST_OFF + models.DIGEST_LEN].hex()
    check(sha(img) == k.file_sha256 and sha(inflash) == k.inflash_sha256 and digest == k.header_digest,
          f"knownbuilds r12g2: file {k.file_sha256[:12]}, in flash {k.inflash_sha256[:12]}, digest "
          f"{k.header_digest[:12]} all equal the built image")
    m = knownbuilds.identify("r12", inflash) if img else None
    check(m is not None and m.build.key == "r12g2" and m.text is None, "identify: exactly r12g2")


def main(argv):
    if not argv:
        print("skipped: no stock file given (CI has none); pass your own copies to run the round trip")
        return 0
    stocks = {}
    for p in argv:
        m = model_of(p)
        if m is None:
            print(f"refused: {os.path.basename(p)} is not a stock file (sha256 differs)")
            return 2
        stocks[m] = os.path.abspath(p)
    tmp = tempfile.mkdtemp(prefix="test-build-roundtrip-")
    try:
        for model in sorted(stocks):
            round_trip(model, stocks[model], tmp)
        if "r12" in stocks:
            hello(stocks["r12"], tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    fakebleak.assert_clean()
    print(f"\n{COUNT[0] - len(FAILS)}/{COUNT[0]} checks passed" + (f"; FAILED: {FAILS}" if FAILS else ""))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
