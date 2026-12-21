"""build.py -- build the firmware images from your own copy of the stock firmware file.

    python build.py r09 --stock PATH/RT09CR2_3.00.03_260929.bin [--name "My R09"]
        h1 (hardening) -> 1.0 (real data only) -> 1.1 (SpO2 sign fix, sleep / HR fixes) [-> named 1.1]
    python build.py r12 --stock PATH/RT11CR_1.00.08_250514.bin [--greeting [TEXT]]
        r12h1 (hardening) [-> r12g2: r12h1 + a scrolling greeting on a long press, default text HELLO]

Each step is its own builder in tools/ with its own checks; a step that fails stops the chain and nothing after it
is built. Images go to out/ (git-ignored). Each image's sha256 is printed and compared with the published value.
The builders only read and write bytes: nothing here runs firmware code, uses Bluetooth or touches a ring.
"""
import argparse, hashlib, os, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(ROOT, "tools")
OUT = os.path.join(ROOT, "out")

R09_STOCK_SHA = "eb1641f23b2987a2f0ef8c4aaa1eafaac1098f3186cc9972bdc14a40f83d573d"   # RT09CR2_3.00.03_260929.bin
R12_STOCK_SHA = "3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28"   # RT11CR_1.00.08_250514.bin

R09_IMG = os.path.join(OUT, "test-images")
R09_H1 = os.path.join(R09_IMG, "RT09CR2_3.00.03_260929-h1-security.bin")
R09_V10 = os.path.join(R09_IMG, "RT09CR2_3.00.03_260929-v1.0.bin")
R09_V11 = os.path.join(R09_IMG, "RT09CR2_3.00.03_260929-v1.1.bin")
R09_NAMED = os.path.join(R09_IMG, "RT09CR2_3.00.03_260929-v1.1-named.bin")
R12_H1 = os.path.join(OUT, "r12", "r6", "images", "RT11CR_1.00.08_250514-r12h1-security.bin")
R12_G2 = os.path.join(OUT, "r12", "greet2", "images", "RT11CR_1.00.08_250514-r12g2-longpress.bin")

# published sha256 of each image (the same inputs always give the same bytes)
PUBLISHED = {
    R09_H1: "4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada",
    R09_V10: "12e265b220c1a8adb86c6eccbd74d73ec51f92fe4d4c96e978aeb903a5c58ba1",
    R09_V11: "8d17482d3e3c58beabff2eaddde74ad98c6e4d7ef1fe893ae13e3622297a8f7f",
    R12_H1: "a9d505d7d56f57cedab2d68421ef1c4208a85f7b0294cbd6418b5f2c274144e2",
}


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def in_flash_sha(path):
    """sha256 of the app as it sits in flash after an install: file[0x50:] with ctrl_flag bit 7 cleared."""
    with open(path, "rb") as f:
        body = bytearray(f.read()[0x50:])
    body[2] &= 0x7F
    return hashlib.sha256(bytes(body)).hexdigest()


def run(step, args, verbose):
    cmd = [sys.executable, "-I", "-B", os.path.join(TOOLS, args[0])] + args[1:]
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    out = (p.stdout or "") + (p.stderr or "")
    if verbose or p.returncode != 0:
        print(out.rstrip())
    if p.returncode != 0:
        print(f"\n{step}: FAILED (exit {p.returncode}); nothing after it was built")
        sys.exit(1)


def report(step, path, extra=""):
    s = sha(path)
    want = PUBLISHED.get(path)
    note = ("matches the published image" if s == want else "DIFFERS from the published image") if want else extra
    print(f"{step:7} {os.path.relpath(path, ROOT)}")
    print(f"        sha256   {s}  {note}".rstrip())
    print(f"        in flash {in_flash_sha(path)}")
    return s == want if want else True


def check_stock(path, want, what):
    if not os.path.isfile(path):
        sys.exit(f"stock file not found: {path}")
    s = sha(path)
    if s != want:
        sys.exit(f"{path} is not the stock {what} file (sha256 {s}, expected {want})")
    print(f"stock   {os.path.basename(path)}  sha256 {s}  ok")


def check_name(name):
    if not (1 <= len(name) <= 15 and all(0x20 <= ord(c) < 0x7F for c in name)):
        sys.exit("--name must be 1-15 printable ASCII characters")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="ring", required=True)
    a9 = sub.add_parser("r09", help="Colmi R09 (RT09CR2_V3.0, firmware 3.00.03_260929)")
    a9.add_argument("--stock", required=True, help="the stock file RT09CR2_3.00.03_260929.bin (read only)")
    a9.add_argument("--name", help="also build a 1.1 copy that advertises this name (1-15 printable ASCII)")
    a9.add_argument("-v", "--verbose", action="store_true", help="show every builder check")
    a2 = sub.add_parser("r12", help="COLMI R12 (RT11CR_V1.0, firmware 1.00.08_250514)")
    a2.add_argument("--stock", required=True, help="the stock file RT11CR_1.00.08_250514.bin (read only)")
    a2.add_argument("--greeting", nargs="?", const="HELLO", metavar="TEXT",
                    help="also build r12g2: a scrolling greeting on a long press (default text HELLO; 1-16 "
                         "characters a 7-segment cell can show)")
    a2.add_argument("-v", "--verbose", action="store_true", help="show every builder check")
    a = ap.parse_args()
    stock = os.path.abspath(a.stock)
    ok = True
    if a.ring == "r09":
        if a.name is not None:
            check_name(a.name)
        check_stock(stock, R09_STOCK_SHA, "R09")
        os.makedirs(R09_IMG, exist_ok=True)
        run("h1", ["build_h1.py", stock, "-o", R09_H1], a.verbose)
        ok &= report("h1", R09_H1)
        run("1.0", ["build_v1.py", stock, "--full", "--h1", R09_H1, "-o", R09_V10], a.verbose)
        ok &= report("1.0", R09_V10)
        run("1.1", ["build_v11.py"], a.verbose)
        ok &= report("1.1", R09_V11)
        if a.name is not None:
            run("named", ["build_named.py", "--name", a.name, "--out", R09_NAMED], a.verbose)
            report("named", R09_NAMED, f"(1.1 advertising {a.name!r})")
    else:
        check_stock(stock, R12_STOCK_SHA, "R12")
        os.makedirs(os.path.dirname(R12_H1), exist_ok=True)
        run("r12h1", ["build_r12fix.py", stock, "--variant", "h1", "--out", R12_H1], a.verbose)
        ok &= report("r12h1", R12_H1)
        if a.greeting is not None:
            run("r12g2", ["build_r12greet2.py", R12_H1, "--greeting", a.greeting, "--out", R12_G2], a.verbose)
            report("r12g2", R12_G2, f"(greeting {a.greeting!r})")
    if not ok:
        print("\nWARNING: an image differs from the published one; do not install it before you know why")
        return 1
    print("\ndone")
    return 0


if __name__ == "__main__":
    sys.exit(main())
