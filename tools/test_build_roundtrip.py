"""test_build_roundtrip.py [STOCK...] -- E4 round trip with the real builders, locally: a custom name (R09), and every
combination of a custom name and a greeting (R12), is built twice by build.py through toolrun and both builds are
byte-identical; its in-flash form is identified as the family with exactly the texts typed and reverts through the
published parent (1.1 / r12h1 / r12g2 with HELLO) to the exact stock in-flash bytes; the rebuilt stock file has the
stock file's sha256. Also confirms r12g2 with HELLO against knownbuilds (file, in-flash and header digest) from a
real build.py run (interfaces.md decision 8), what is NOT recognised on real R12 bytes (a wrong digest, an invalid
text, a % in the name slot, a named r12u1 or r12g1), and what build_r12named refuses.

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

R12_G2 = "r12/greet2/images/RT11CR_1.00.08_250514-r12g2-longpress.bin"
R12_NAMED = "r12/named/images/RT11CR_1.00.08_250514-{}-named.bin"
CELLS = bytes(4) + bytes.fromhex("7630005b3f5b7d") + bytes(9) + bytes(5)      # "HI 2026", as build_r12greet encodes it
# model -> [(build.py options for the texts, family key, published parent, file built twice, texts in the slots)]
CASES = {
    "r09": [(["--name", "Blue Band"], "v11-named", "v11", "test-images/RT09CR2_3.00.03_260929-v1.1-named.bin",
             {"name": b"Blue Band" + bytes(7)})],
    "r12": [(["--greeting", "HI 2026"], "r12g2-text", "r12g2", R12_G2, {"greeting": CELLS}),
            (["--name", "Blue R12"], "r12h1-named", "r12h1", R12_NAMED.format("r12h1"),
             {"name": b"Blue R12" + bytes(12)}),
            (["--greeting", "--name", "A name of 19 chars!"], "r12g2-named", "r12g2", R12_NAMED.format("r12g2"),
             {"name": b"A name of 19 chars!" + bytes(1)}),
            (["--greeting", "HI 2026", "--name", "Blue R12"], "r12g2-text-named", "r12g2", R12_NAMED.format("r12g2"),
             {"name": b"Blue R12" + bytes(12), "greeting": CELLS})],
}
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


def round_trip(model, stock, tmp, case):
    """One case of CASES. Returns the first build's images."""
    extra, family, parent, rel, texts = case
    print(f"\n== {model}: build.py {' '.join(extra)} twice, then revert to stock")
    outs = [os.path.join(tmp, family, f"out{i}") for i in (1, 2)]
    codes = [build(model, stock, extra, o)[0] for o in outs]
    check(codes == [0, 0], f"both build.py runs exit 0 {codes}")
    a, b = images(outs[0]), images(outs[1])
    check(rel in a and a.keys() == b.keys() and all(a[k] == b[k] for k in a),
          f"E4: the two builds are byte-identical, all {len(a)} images (custom file {sha(a.get(rel, b''))[:12]})")
    if rel not in a:
        return a
    inflash = knownbuilds.inflash_form(a[rel])
    m = knownbuilds.identify(model, inflash)
    check(m is not None and m.build.key == family and dict(m.texts) == texts,
          f"identify: the family {family} with exactly the texts typed")
    try:
        stock_inflash, chain = stockrebuild.revert_to_stock(model, inflash)
        stock_file, chain2 = stockrebuild.stock_from_ring(model, inflash)
    except stockrebuild.StockError as e:
        check(False, f"E4: the revert stopped: {e}")
        return a
    check(chain[:2] == (family, parent) and chain[-1] == "stock" and chain == chain2,
          f"E4: the revert goes through the published parent {parent} to stock: {' -> '.join(chain)}")
    check(sha(stock_inflash) == models.MODELS[model].stock_inflash_sha256,
          f"the reverted in-flash bytes are the stock in-flash image ({sha(stock_inflash)[:12]})")
    with open(stock, "rb") as f:
        given = sha(f.read())
    check(sha(stock_file) == models.MODELS[model].stock_file_sha256 == given,
          f"the rebuilt stock file has the stock file's sha256 ({sha(stock_file)[:12]})")
    pub = knownbuilds.by_key(model, parent)
    with_default = knownbuilds.with_defaults(model, inflash, texts)
    check(sha(with_default) == pub.inflash_sha256, f"only the text slots ({', '.join(texts)}) differ from {parent}")
    return a


def not_recognised(built):
    """Real R12 bytes (r12h1 and a named r12g2) changed in ways that must never be recognised (D5, D6)."""
    print("\n== r12: what is not recognised")
    ident = lambda b: knownbuilds.identify("r12", bytes(b))
    name, greet = knownbuilds.text_slot("r12", "name"), knownbuilds.text_slot("r12", "greeting")
    h1_file = built["r12/r6/images/RT11CR_1.00.08_250514-r12h1-security.bin"]
    h1 = knownbuilds.inflash_form(h1_file)
    both = knownbuilds.inflash_form(built[R12_NAMED.format("r12g2")])
    named = b"Blue R12" + bytes(12)
    check(ident(h1).build.key == "r12h1" and not ident(h1).texts
          and ident(knownbuilds.with_text(h1, name, named)).build.key == "r12h1-named",
          "r12h1 exactly; r12h1 with a name (the greeting slot does not exist there and is skipped)")
    try:
        knownbuilds.with_text(h1, greet, CELLS)
        check(False, "r12h1 has no greeting slot")
    except ValueError:
        check(True, "r12h1 has no greeting slot (ValueError)")
    wrong = bytearray(both)
    wrong[models.DIGEST_OFF] ^= 1
    check(ident(wrong) is None, "D5: a named r12g2 with a wrong digest")
    other = bytearray(both)
    other[0x3000] ^= 1
    check(ident(other) is None and ident(knownbuilds.with_text(other, name, named)) is None,
          "D6: a named r12g2 with any other byte changed, also with a right digest")
    for what, text in (("a %", b"50% off" + bytes(13)), ("another format text", b"%s%01X" + bytes(14)),
                       ("bytes after the zero", b"Blue\0R12" + bytes(12)), ("no zero at the end", b"x" * 20),
                       ("nothing", bytes(20)), ("an unprintable byte", b"Blue\x07" + bytes(15))):
        check(ident(knownbuilds.with_text(h1, name, text[:20].ljust(20, b"\0"))) is None
              and ident(knownbuilds.with_text(both, name, text[:20].ljust(20, b"\0"))) is None,
              f"D6: the name slot holds {what}")
    check(ident(knownbuilds.with_text(both, greet, CELLS[:6] + b"\x80" + CELLS[7:])) is None,
          "D6: a good name and a greeting cell no builder makes")
    u1 = bytearray(h1)
    stockrebuild._undo_layer("r12", u1, knownbuilds.LAYERS["r12"]["r12h1"])
    import build_r12greet
    g1 = knownbuilds.inflash_form(build_r12greet.build(h1_file)["image"])
    stock = stockrebuild.revert_to_stock("r12", h1)[0]
    for key, img in (("r12u1", bytes(u1)), ("stock", stock)):
        check(ident(img).build.key == key and ident(knownbuilds.with_text(img, name, named)) is None,
              f"D6: {key} is known, a named {key} is not")
    back = knownbuilds.with_text(g1, name, named)
    check(len(g1) + models.IMAGE_BASE == knownbuilds.by_key("r12", "r12g1").end and ident(back) is None,
          "D6: a named r12g1 is not recognised")


def named_refusals(built, tmp):
    """build_r12named: every input it must refuse, nothing written."""
    print("\n== r12: what build_r12named refuses")
    files = {"h1": built["r12/r6/images/RT11CR_1.00.08_250514-r12h1-security.bin"],
             "named": built[R12_NAMED.format("r12g2")]}
    bad = bytearray(files["h1"])
    bad[0x3000] ^= 1
    files["changed"], files["junk"] = bytes(bad), b"no image" * 200
    path = {}
    for key, data in files.items():
        path[key] = os.path.join(tmp, f"in-{key}.bin")
        with open(path[key], "wb") as f:
            f.write(data)
    for key, name, want in (("named", "Pebble", "without a custom name"), ("changed", "Pebble", "not a build"),
                            ("junk", "Pebble", "not a build"), ("h1", "50% off", "must not hold a %"),
                            ("h1", "x" * 20, "1-19"), ("h1", "", "1-19"), ("h1", "   ", "not only spaces"),
                            ("h1", "Blue R09", "imitates"), ("h1", "R12_AB12", "imitates")):
        out = os.path.join(tmp, "refused.bin")
        code, text = toolrun.run_tool_wait("build_r12named.py", ["--in", path[key], f"--name={name}", "--out", out])
        check(code == 1 and want in text and "nothing written" in text and not os.path.exists(out),
              f"build_r12named refuses input {key} with name {name!r}")
    out = os.path.join(tmp, "data", "x.bin")
    code, text = toolrun.run_tool_wait("build_r12named.py", ["--in", path["h1"], "--name=Pebble", "--out", out])
    check(code == 1 and "data/" in text and not os.path.exists(out), "E2 build_r12named never writes under data/")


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
    check(m is not None and m.build.key == "r12g2" and not m.texts, "identify: exactly r12g2")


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
            for case in CASES[model]:
                built = round_trip(model, stocks[model], tmp, case)
        if "r12" in stocks:                              # sorted: `built` is the last R12 case (both texts)
            not_recognised(built)
            named_refusals(built, tmp)
            hello(stocks["r12"], tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    fakebleak.assert_clean()
    print(f"\n{COUNT[0] - len(FAILS)}/{COUNT[0]} checks passed" + (f"; FAILED: {FAILS}" if FAILS else ""))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
