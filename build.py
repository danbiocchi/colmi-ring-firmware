"""build.py -- build the firmware images from your own copy of the stock firmware file.

    python build.py r09 --stock PATH/RT09CR2_3.00.03_260929.bin [--name "My R09"]
        h1 (hardening) -> 1.0 (real data only) -> 1.1 (SpO2 sign fix, sleep / HR fixes) [-> named 1.1]
    python build.py r12 --stock PATH/RT11CR_1.00.08_250514.bin [--greeting [TEXT]] [--name "Blue R12"]
        r12h1 (hardening) [-> r12g2: r12h1 + a scrolling greeting on a long press, default text HELLO]
        [-> named copy of the last one: r12h1, or r12g2 with --greeting]
    options: --out DIR (output folder instead of out/), --events (JSON lines on stdout, for the updater)

Each step is its own builder in tools/, started as its own process, with its own checks; a step that fails stops the
chain and nothing after it is built. Images go to out/ (git-ignored) or --out DIR. Each image's sha256 is printed and
compared with the published value: h1, 1.0, 1.1, r12h1 and r12g2 with HELLO must equal it, else the chain stops. A
named or greeting image (no published value) is built twice and both must be byte-identical. The builders only read
and write bytes: nothing here runs firmware code, uses Bluetooth or touches a ring.
"""
import argparse, hashlib, os, shutil, sys, tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import models                       # noqa: E402
import toolrun                      # noqa: E402

R09_STOCK_SHA = "eb1641f23b2987a2f0ef8c4aaa1eafaac1098f3186cc9972bdc14a40f83d573d"   # RT09CR2_3.00.03_260929.bin
R12_STOCK_SHA = "3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28"   # RT11CR_1.00.08_250514.bin

# image paths inside the output root (out/ or --out DIR)
R09_IMG = "test-images"
R09_H1 = os.path.join(R09_IMG, "RT09CR2_3.00.03_260929-h1-security.bin")
R09_V10 = os.path.join(R09_IMG, "RT09CR2_3.00.03_260929-v1.0.bin")
R09_V11 = os.path.join(R09_IMG, "RT09CR2_3.00.03_260929-v1.1.bin")
R09_NAMED = os.path.join(R09_IMG, "RT09CR2_3.00.03_260929-v1.1-named.bin")
R12_H1 = os.path.join("r12", "r6", "images", "RT11CR_1.00.08_250514-r12h1-security.bin")
R12_G2 = os.path.join("r12", "greet2", "images", "RT11CR_1.00.08_250514-r12g2-longpress.bin")
R12_H1_NAMED = os.path.join("r12", "named", "images", "RT11CR_1.00.08_250514-r12h1-named.bin")
R12_G2_NAMED = os.path.join("r12", "named", "images", "RT11CR_1.00.08_250514-r12g2-named.bin")

# E3: published sha256 of each step's image (the same inputs always give the same bytes); r12g2 with HELLO only
PUBLISHED = {
    "h1": "4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada",
    "1.0": "12e265b220c1a8adb86c6eccbd74d73ec51f92fe4d4c96e978aeb903a5c58ba1",
    "1.1": "8d17482d3e3c58beabff2eaddde74ad98c6e4d7ef1fe893ae13e3622297a8f7f",
    "r12h1": "a9d505d7d56f57cedab2d68421ef1c4208a85f7b0294cbd6418b5f2c274144e2",
    "r12g2": "645edac22c60ca365b636d02bf4571a3d08674a5459416d35a54761f862f1f57",
}
PUBLISHED_GREETING = models.GREETING_DEFAULT       # the r12g2 value holds for this text only
VERSION = 1                                        # of build.py's events (hello)
EXIT = {"ok": 0, "refused": 1, "args": 2}          # 2 = argparse, before any event


class Stop(Exception):
    """A gate stopped the chain: code = Appendix A code (E1-E4), kind = short word, text = plain words."""

    def __init__(self, code, kind, text):
        super().__init__(text)
        self.code, self.kind, self.text = code, kind, text


class Report:
    """Human text (CLI) or JSON events on stdout (--events, through ringlink.Events): one of the two, never both."""

    def __init__(self, events, ring):
        self.ev = None
        if events:
            import ringlink
            self.ev = ringlink.Events(sys.stdout)
            self.emit("hello", tool="build.py", version=VERSION, protocol=ringlink.PROTOCOL, kind="build", model=ring)

    def say(self, text):
        if self.ev is None:
            print(text)

    def emit(self, type_, **fields):
        if self.ev is not None:
            self.ev.emit(type_, **fields)


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def in_flash_sha(path):
    """sha256 of the app as it sits in flash after an install: file[0x50:] with ctrl_flag bit 7 cleared."""
    with open(path, "rb") as f:
        body = bytearray(f.read()[0x50:])
    body[2] &= 0x7F
    return hashlib.sha256(bytes(body)).hexdigest()


def run(rep, step, args, verbose, path):
    """One builder in its own process through toolrun (E2): any exit but 0 stops the chain. Its image `path` is
    removed first, so an image left by an earlier run can never stand in for this one."""
    try:
        if os.path.lexists(path):
            os.remove(path)
        code, text = toolrun.run_tool_wait(args[0], args[1:])
    except (toolrun.ToolError, OSError) as e:                                            # E2
        why = f"{step}: the builder could not be run ({e}); nothing after it was built"
        raise Stop("E2", "builder", why) from None
    if verbose or code != 0:
        rep.say(text.rstrip())
    if code != 0:
        raise Stop("E2", "builder", f"{step}: FAILED (exit {code}); nothing after it was built")


def published(step, greeting=None):
    """E3: the published sha256 of a step's image. None only for the r12g2 step with another text (its builds are
    compared with each other, E4); a step without a value stops the chain (fail closed)."""
    if step == "r12g2" and greeting != PUBLISHED_GREETING:
        return None
    if step not in PUBLISHED:
        raise Stop("E3", "published", f"{step}: no published value to compare with; nothing after it was built")
    return PUBLISHED[step]


def report(rep, root, step, path, want, extra=""):
    """Print or emit the image's sha256 values. E3: an image with a published value must equal it, else stop."""
    if not os.path.isfile(path):                                                         # E2
        raise Stop("E2", "builder", f"{step}: the builder wrote no image; nothing after it was built")
    s = sha(path)
    note = ("matches the published image" if s == want else "DIFFERS from the published image") if want else extra
    inflash = in_flash_sha(path)
    rep.say(f"{step:7} {os.path.relpath(path, os.path.dirname(root))}")
    rep.say(f"        sha256   {s}  {note}".rstrip())
    rep.say(f"        in flash {inflash}")
    rep.emit("built", step=step, file=os.path.relpath(path, root).replace("\\", "/"), sha256=s,
             inflash_sha256=inflash, published=("match" if s == want else "differs") if want else "none")
    if want and s != want:                                                               # E3: a hard stop
        raise Stop("E3", "published", f"{step}: the image DIFFERS from the published one; nothing after it was "
                                      f"built; do not install it before you know why")


def build_twice(rep, root, step, path, args):
    """E4: a named or greeting image has no published value, so its builder runs again in its own process into a
    temp folder under the output root, and the two files must be byte-identical."""
    tmp = tempfile.mkdtemp(prefix="twice-", dir=root)
    try:
        again = os.path.join(tmp, os.path.basename(path))
        run(rep, step, args + ["--out", again], False, again)
        with open(path, "rb") as f, open(again, "rb") as g:
            same = f.read() == g.read()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if not same:
        raise Stop("E4", "twice", f"{step}: two builds of the same input differ")
    rep.say("        built twice: byte-identical")


def check_stock(rep, path, want, what):
    """E1: the stock bytes are hashed here, before any builder runs."""
    if not os.path.isfile(path):
        raise Stop("E1", "stock", f"stock file not found: {path}")
    s = sha(path)
    if s != want:
        raise Stop("E1", "stock", f"{path} is not the stock {what} file (sha256 {s}, expected {want})")
    rep.say(f"stock   {os.path.basename(path)}  sha256 {s}  ok")


def check_name(model, name, strict):
    """E4: models.name_problem, before any builder runs. A name that imitates another ring (refusal list 15) is
    refused for the updater (strict) and always on an R12; the R09's command line still builds it."""
    why = models.name_problem(model, name)
    if why is None or (why == "model" and model == "r09" and not strict):
        return
    lo, hi = models.MODELS[model].name_len
    if why == "blank":
        import build_named
        text = build_named.NAME_BLANK
    else:
        text = {"length": f"--name must be {lo}-{hi} printable ASCII characters",
                "chars": f"--name must be {lo}-{hi} printable ASCII characters",
                "percent": "--name must not hold a % on this ring",
                "model": "the name imitates another ring (a stock name, COLMI R1, COLMI Ring, RING 2, or the other "
                         f"model: {'R12' if model == 'r09' else 'R09'})"}[why]
    raise Stop("E4", "name", text)


def check_greeting(text):
    """E4: 1-16 characters a 7-segment cell can show, not only blanks (the builder's own rule,
    build_r12greet.encode_greeting)."""
    import build_r12greet
    try:
        build_r12greet.encode_greeting(text)
    except ValueError as e:
        raise Stop("E4", "greeting", str(e)) from None


def build_r09(rep, root, stock, name, verbose, strict):
    if name is not None:
        check_name("r09", name, strict)
    check_stock(rep, stock, R09_STOCK_SHA, "R09")
    h1, v10, v11, named = (os.path.join(root, p) for p in (R09_H1, R09_V10, R09_V11, R09_NAMED))
    os.makedirs(os.path.dirname(h1), exist_ok=True)
    for step, args, path in (("h1", ["build_h1.py", stock, "-o", h1], h1),
                             ("1.0", ["build_v1.py", stock, "--full", "--h1", h1, "-o", v10], v10),
                             ("1.1", ["build_v11.py", "--in", v10, "--out", v11], v11)):
        rep.emit("step", name=step)
        run(rep, step, args, verbose, path)
        report(rep, root, step, path, published(step))
    if name is not None:
        rep.emit("step", name="named")
        args = ["build_named.py", f"--name={name}", "--in", v11]          # one value even if it starts with -
        run(rep, "named", args + ["--out", named], verbose, named)
        report(rep, root, "named", named, None, f"(1.1 advertising {name!r})")
        build_twice(rep, root, "named", named, args)


def not_offered(model, file_sha):
    """The exact known build whose file has this sha256 when this program does not offer it, else None. Today only
    r12g2-orig: the R12's original greeting typed again (E6 would refuse its install with a generic message)."""
    import knownbuilds
    b = knownbuilds.by_file(model, file_sha)
    return b if b is not None and not b.offered else None


ORIGINAL_GREETING = ("this is the R12's original greeting text: that exact build is not one this program installs; "
                     "choose another text")


def build_r12(rep, root, stock, greeting, verbose, strict=False, name=None):
    if greeting is not None:
        check_greeting(greeting)
    if name is not None:
        check_name("r12", name, strict)
    check_stock(rep, stock, R12_STOCK_SHA, "R12")
    h1, g2 = os.path.join(root, R12_H1), os.path.join(root, R12_G2)
    os.makedirs(os.path.dirname(h1), exist_ok=True)
    rep.emit("step", name="r12h1")
    run(rep, "r12h1", ["build_r12fix.py", stock, "--variant", "h1", "--out", h1], verbose, h1)
    report(rep, root, "r12h1", h1, published("r12h1"))
    if greeting is not None:
        rep.emit("step", name="r12g2")
        args = ["build_r12greet2.py", h1, f"--greeting={greeting}"]       # one value even if it starts with -
        run(rep, "r12g2", args + ["--out", g2], verbose, g2)
        want = published("r12g2", greeting)
        report(rep, root, "r12g2", g2, want, f"(greeting {greeting!r})")
        if strict and not_offered("r12", sha(g2)) is not None:                          # E4 (the updater only)
            raise Stop("E4", "greeting", ORIGINAL_GREETING)
        if want is None:
            build_twice(rep, root, "r12g2", g2, args)
    if name is not None:                                                  # a named copy of the last image built
        src, named = (h1, R12_H1_NAMED) if greeting is None else (g2, R12_G2_NAMED)
        named = os.path.join(root, named)
        rep.emit("step", name="r12named")
        args = ["build_r12named.py", f"--name={name}", "--in", src]       # one value even if it starts with -
        run(rep, "r12named", args + ["--out", named], verbose, named)
        report(rep, root, "r12named", named, None, f"({'r12h1' if greeting is None else 'r12g2'} advertising {name!r})")
        build_twice(rep, root, "r12named", named, args)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="ring", required=True)
    a9 = sub.add_parser("r09", help="Colmi R09 (RT09CR2_V3.0, firmware 3.00.03_260929)")
    a9.add_argument("--stock", required=True, help="the stock file RT09CR2_3.00.03_260929.bin (read only)")
    a9.add_argument("--name", help="also build a 1.1 copy that advertises this name (1-15 printable ASCII)")
    a2 = sub.add_parser("r12", help="COLMI R12 (RT11CR_V1.0, firmware 1.00.08_250514)")
    a2.add_argument("--stock", required=True, help="the stock file RT11CR_1.00.08_250514.bin (read only)")
    a2.add_argument("--greeting", nargs="?", const=PUBLISHED_GREETING, metavar="TEXT",
                    help="also build r12g2: a scrolling greeting on a long press (default text HELLO; 1-16 "
                         "characters a 7-segment cell can show)")
    a2.add_argument("--name", help="also build a copy of the last image (r12h1, or r12g2 with --greeting) that "
                                   "advertises this name (1-19 printable ASCII, no %%)")
    for p in (a9, a2):
        p.add_argument("--out", metavar="DIR", help="output folder (default out/); never inside a data or firmware "
                                                    "folder")
        p.add_argument("--events", action="store_true", help="JSON lines on stdout instead of text (the updater)")
        p.add_argument("-v", "--verbose", action="store_true", help="show every builder check")
    a = ap.parse_args()
    rep = Report(a.events, a.ring)
    try:
        if a.out is not None:                       # every builder reads it through toolrun.out_root()
            os.environ[toolrun.OUT_ENV] = os.path.abspath(a.out)
        try:
            root = toolrun.out_root()               # E2: never inside data/, a firmware folder or the program
        except toolrun.ToolError as e:
            raise Stop("E2", "out", str(e)) from None
        stock = os.path.abspath(a.stock)
        try:
            if a.ring == "r09":
                build_r09(rep, root, stock, a.name, a.verbose, a.events)
            else:
                build_r12(rep, root, stock, a.greeting, a.verbose, a.events, a.name)
        except OSError as e:                        # E2: a file or folder could not be read or written
            raise Stop("E2", "files", f"a file could not be read or written ({e}); the build stopped") from None
    except Stop as e:
        rep.say(f"\n{e.text}")
        rep.emit("refused", code=e.code, kind=e.kind, text=e.text)
        rep.emit("exit", code=EXIT["refused"], name="refused")
        return EXIT["refused"]
    rep.say("\ndone")
    rep.emit("exit", code=EXIT["ok"], name="ok")
    return EXIT["ok"]


if __name__ == "__main__":
    sys.exit(main())
