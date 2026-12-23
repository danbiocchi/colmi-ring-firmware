"""test_packaging.py -- offline checks of the packaging and release files (M7, interfaces2 section 7).

    python -I -B updater/test_packaging.py          (from the repo root; exit 0 = pass)

Covers: the bundle rules (startcheck.bundle_files against an independent reading of interfaces2 section 5), the
manifest (deterministic, argument checks, rehearsal files only in a rehearsal manifest), make_manifest and the A3
verifier agreeing (startcheck.verify_bundle when M5 has it, else the section 5 format; source and frozen forms),
check_assets on synthetic images built from models.py's layout (never vendor bytes) as a plain file, in a zip, a
tar.gz, a nested zip and a PyInstaller archive with a PYZ, plus names, manifests and fail-closed cases, the spec run
with stand-in PyInstaller objects for each system (exclusions, hidden imports, data files, flavors), the workflows
(simple structural checks without a YAML library), the lock files, the release path free of the rehearsal
variable, the README section, and privacy (no full address, no owner name) in every updater file.
No Bluetooth: fakebleak's guard is installed first.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))
import fakebleak                                                     # noqa: E402
fakebleak.install()
sys.path.insert(0, HERE)

import ast, contextlib, glob, gzip, hashlib, importlib, io, json, marshal, random, re, shutil, struct  # noqa: E402
import tarfile, tempfile, types, zipfile, zlib                       # noqa: E402

import models                                                        # noqa: E402
import toolrun                                                       # noqa: E402
import check_assets                                                  # noqa: E402
import make_manifest                                                 # noqa: E402
import selftest                                                      # noqa: E402
from ringupdater import startcheck                                   # noqa: E402

PASSED, FAILED, SKIPPED = [], [], []


def check(cond, name, detail=""):
    (PASSED if cond else FAILED).append(name if cond else f"{name}: {detail}")
    if not cond:
        print(f"FAIL {name}: {detail}")


def skip(name, why):
    SKIPPED.append(f"{name} ({why})")


def ready(fn, *args, **kw):
    """fn(*args) or None when it still raises NotImplementedError (an M5 stub)."""
    try:
        return fn(*args, **kw)
    except NotImplementedError:
        return None


# ---------------------------------------------------------------- bundle rules, read independently (section 5)
TEST_ONLY = {"fakebleak", "fakerun", "emu", "v1emu_ring", "h1_de5b_emu", "c0lite_proto", "check_stockrebuild_real"}
TEST_PREFIX = ("fakering_", "test_", "mutate_")
DATA_SUFFIX = (".patch", ".txt", ".md", ".s")      # interfaces2 5 (".s" added by M7: a withdrawn draft under v1/)
NEVER_SUFFIX = (".bin", ".hex", ".img", ".elf", ".zip")
NEVER_PARTS = {"data", "out", "rings", "docs", "firmware"}
# roots besides toolrun.TOOLS: the tools modules the window process imports itself (interfaces2 2.1 and 5)
WINDOW_TOOLS = ("tools/models.py", "tools/toolrun.py", "tools/ringlink.py", "tools/knownbuilds.py",
                "tools/stockrebuild.py", "tools/fwbuild.py")


def is_test_only(mod):
    return mod in TEST_ONLY or mod.startswith(TEST_PREFIX)


def _imports(path):
    """[(module, module_level)] for every absolute import in a file."""
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read(), path)
    out = []

    def visit(node, in_func):
        for child in ast.iter_child_nodes(node):
            func = in_func or isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
            if isinstance(child, ast.Import):
                out.extend((a.name.split(".")[0], not in_func) for a in child.names)
            elif isinstance(child, ast.ImportFrom) and child.module and not child.level:
                out.append((child.module.split(".")[0], not in_func))
            visit(child, func)
    visit(tree, False)
    return out


def ref_bundle(root):
    """(files, lazy_missing) by interfaces2 section 5, written here without looking at startcheck's code."""
    tools = os.path.join(root, "tools")
    files, lazy, todo = set(), set(), [toolrun.TOOLS[n] for n in sorted(toolrun.TOOLS)] + list(WINDOW_TOOLS)
    while todo:
        rel = todo.pop()
        if rel in files:
            continue
        files.add(rel)
        for mod, top in _imports(os.path.join(root, *rel.split("/"))):
            if not os.path.isfile(os.path.join(tools, mod + ".py")):
                continue
            if is_test_only(mod):
                if top:
                    raise AssertionError(f"{rel} imports test-only {mod} at module level")
                lazy.add(mod)
                continue
            todo.append(f"tools/{mod}.py")
    for top, _, names in os.walk(os.path.join(tools, "patches")):
        for n in names:
            rel = os.path.relpath(os.path.join(top, n), root).replace(os.sep, "/")
            if not n.endswith(DATA_SUFFIX):
                raise AssertionError(f"data file with another suffix: {rel}")
            files.add(rel)
    files |= {f"tools/{n}" for n in os.listdir(tools) if n.endswith(".s")}
    files.add("tools/ref/p2_dispatch_trace.txt")
    for rel in files:
        parts = rel.split("/")
        assert not rel.endswith(NEVER_SUFFIX) and not (NEVER_PARTS & {p.lower() for p in parts[:-1]}), rel
    return sorted(files), sorted(lazy)


def test_bundle_rules():
    files, lazy = ref_bundle(ROOT)
    mods = [os.path.splitext(f.split("/")[-1])[0] for f in files if f.endswith(".py")]
    check(not [m for m in mods if is_test_only(m)], "bundle: no test-only module", mods)
    check("build.py" in files and "tools/ringcheck.py" in files and "tools/models.py" in files,
          "bundle: the child tools and build.py are listed")
    check(any(f.startswith("tools/patches/") for f in files) and any(f.endswith(".s") for f in files),
          "bundle: patches and .s files are listed")
    check(not [f for f in files if f.endswith(NEVER_SUFFIX)], "bundle: no never-suffix file")
    sc = ready(startcheck.bundle_files, ROOT)
    if sc is None:
        skip("bundle: startcheck.bundle_files agrees", "M5 stub")
    else:
        check(list(sc) == files, "bundle: startcheck.bundle_files equals the section 5 reading",
              sorted(set(sc) ^ set(files)))
        sc_lazy = ready(startcheck.tool_closure, ROOT)
        if sc_lazy is not None:
            check(sorted(set(sc_lazy[1])) == lazy, "bundle: lazy_missing agrees", (sc_lazy[1], lazy))
    return files, lazy


# ---------------------------------------------------------------- manifest
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def files_fn_for(root):
    """None (startcheck's rules) when M5 has them, else the section 5 reading."""
    if ready(startcheck.bundle_files, root) is not None:
        return None
    return ref_bundle


def test_manifest(tree):
    fn = files_fn_for(tree)
    kw = dict(version="1.2.3", commit=COMMIT, repo="someone/colmi-ring-firmware", flavor="release",
              python="3.14.3", bleak="3.1.0", files_fn=fn)
    m1 = make_manifest.build(tree, **kw)
    m2 = make_manifest.build(tree, **kw)
    check(make_manifest.dumps(m1) == make_manifest.dumps(m2), "manifest: deterministic")
    check(m1["v"] == 1 and m1["flavor"] == "release" and "rehearsal_files" not in m1, "manifest: release form")
    check(m1["issues_url"] == "https://github.com/someone/colmi-ring-firmware/issues/new"
          and m1["tools_url"] == "https://github.com/someone/colmi-ring-tools", "manifest: urls from --repo")
    check(all(re.fullmatch(r"[0-9a-f]{64}", v) for v in m1["files"].values()), "manifest: full sha256 values")
    check(sorted(m1["files"]) == ref_bundle(tree)[0], "manifest: lists exactly the section 5 files")
    for bad in (dict(version="v1"), dict(commit="abc"), dict(repo="no-slash"), dict(flavor="debug")):
        try:
            make_manifest.build(tree, **{**kw, **bad})
            check(False, f"manifest: refuses {bad}")
        except make_manifest.ManifestError:
            check(True, f"manifest: refuses {bad}")
    # a firmware-looking file in the bundle list stops the manifest (startcheck's rule or ours)
    planted = os.path.join(tree, "tools", "patches", "planted.txt")
    with open(planted, "wb") as f:
        f.write(b"text " + models.MAGIC + b" more")
    for label, files_fn in (("startcheck rules", fn), ("content check", lambda r: (ref_bundle(r)[0], []))):
        try:
            make_manifest.build(tree, **{**kw, "files_fn": files_fn})
            check(False, f"manifest: refuses a file holding the wrapper magic ({label})")
        except make_manifest.ManifestError:
            check(True, f"manifest: refuses a file holding the wrapper magic ({label})")
    os.remove(planted)
    # rehearsal: its files listed apart, never in "files"
    os.makedirs(os.path.join(tree, "updater", "rehearsal"), exist_ok=True)
    with open(os.path.join(tree, "updater", "rehearsal", "rehearsal_main.py"), "w") as f:
        f.write("def main():\n    return 0\n")
    shutil.copy(os.path.join(ROOT, "tools", "fakebleak.py"), os.path.join(tree, "tools", "fakebleak.py"))
    mr = make_manifest.build(tree, **{**kw, "flavor": "rehearsal"})
    check(set(mr.get("rehearsal_files", {})) == {"tools/fakebleak.py", "updater/rehearsal/rehearsal_main.py"}
          and not [f for f in mr["files"] if "fake" in f], "manifest: rehearsal files listed apart")
    check(tuple(startcheck.REHEARSAL_GLOBS) == tuple(make_manifest.REHEARSAL_GLOBS),
          "M8: startcheck and make_manifest name the same rehearsal files")
    if ready(startcheck.verify_bundle, tree, mr) is not None:
        with frozen_at(tree):                               # M8: a rehearsal copy does not start "damaged"
            got = startcheck.verify_bundle(tree, mr)
            check(got == [], "M8: the frozen rehearsal copy verifies with its extra files", got)
            got = startcheck.verify_bundle(tree, m1)
            check(any("extra program file: tools/fakebleak.py" in p for p in got),
                  "M8: the same files in a release copy are refused", got)
    os.remove(os.path.join(tree, "tools", "fakebleak.py"))
    shutil.rmtree(os.path.join(tree, "updater", "rehearsal"))
    # the command line: refuses cleanly while startcheck is a stub, writes the same bytes twice when it is not
    out1, out2 = os.path.join(tree, "m1.json"), os.path.join(tree, "m2.json")
    args = ["--version", "1.2.3", "--commit", COMMIT, "--repo", "someone/colmi-ring-firmware", "--flavor",
            "release", "--root", tree]
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
        c1 = make_manifest.main(args + ["--out", out1])
        c2 = make_manifest.main(args + ["--out", out2])
    if fn is not None:
        check(c1 == 1 and "not implemented" in err.getvalue(), "manifest cli: refuses while startcheck is a stub",
              (c1, err.getvalue()))
    else:
        check(c1 == c2 == 0 and open(out1, "rb").read() == open(out2, "rb").read(), "manifest cli: deterministic",
              (c1, c2, err.getvalue()))
        os.remove(out1)
        os.remove(out2)
    return m1


def ref_verify(root, manifest):
    """interfaces2 section 5 (frozen form): the file set equals the rules' set, each sha256 matches, no extra .py
    under tools/."""
    problems = []
    want = set(ref_bundle(root)[0])
    have = set(manifest["files"])
    problems += [f"missing from the manifest: {f}" for f in sorted(want - have)]
    problems += [f"not in the bundle: {f}" for f in sorted(have - want)]
    for rel, digest in manifest["files"].items():
        path = os.path.join(root, *rel.split("/"))
        if not os.path.isfile(path):
            problems.append(f"missing: {rel}")
        elif make_manifest.sha256_file(path) != digest:
            problems.append(f"changed: {rel}")
    extra = {f"tools/{n}" for n in os.listdir(os.path.join(root, "tools")) if n.endswith(".py")} - have
    problems += [f"extra: {f}" for f in sorted(extra)]
    return problems


@contextlib.contextmanager
def frozen_at(root):
    """Pretend to be the frozen program whose bundle is `root` (sys.frozen, sys._MEIPASS)."""
    had = hasattr(sys, "_MEIPASS")
    old = getattr(sys, "_MEIPASS", None)
    sys.frozen, sys._MEIPASS = True, root
    try:
        yield
    finally:
        del sys.frozen
        if had:
            sys._MEIPASS = old
        else:
            del sys._MEIPASS


def _mutations(tree, verify, label, *, extra_counts):
    target = os.path.join(tree, "tools", "models.py")
    check(verify() == [], f"verify {label}: a fresh manifest passes", verify())
    original = open(target, "rb").read()
    with open(target, "ab") as f:
        f.write(b"\n# changed\n")
    check(verify() != [], f"verify {label}: catches a changed file")
    with open(target, "wb") as f:
        f.write(original)
    os.rename(target, target + ".gone")
    check(verify() != [], f"verify {label}: catches a missing file")
    os.rename(target + ".gone", target)
    extra = os.path.join(tree, "tools", "extra_module.py")
    with open(extra, "w") as f:
        f.write("X = 1\n")
    got = verify()
    if extra_counts:
        check(got != [], f"verify {label}: catches an extra tools module")
    else:
        check(got == [], f"verify {label}: a source checkout may hold other tools modules", got)
    os.remove(extra)
    check(verify() == [], f"verify {label}: passes again after the changes are undone", verify())


def test_verify(tree, manifest):
    make_manifest.write(os.path.join(tree, *startcheck.MANIFEST_SOURCE.replace(os.sep, "/").split("/")), manifest)
    if ready(startcheck.verify_bundle, tree, manifest) is None:
        skip("verify: startcheck.verify_bundle agrees with make_manifest", "M5 stub; section 5 format used")
        _mutations(tree, lambda: ref_verify(tree, manifest), "(section 5 format)", extra_counts=True)
        return
    _mutations(tree, lambda: startcheck.verify_bundle(tree, manifest), "source", extra_counts=False)
    # the frozen form: the manifest at the bundle root, extra .py files under tools/ refused
    make_manifest.write(os.path.join(tree, startcheck.MANIFEST_NAME), manifest)
    with frozen_at(tree):
        loaded = startcheck.load_manifest(tree)
        check(loaded == manifest, "verify frozen: load_manifest reads what make_manifest wrote")
        _mutations(tree, lambda: startcheck.verify_bundle(tree, loaded), "frozen", extra_counts=True)
        check(startcheck.verify_bundle(tree, dict(manifest, flavor="debug")) != [],
              "verify frozen: an unknown flavor is refused")
    os.remove(os.path.join(tree, startcheck.MANIFEST_NAME))


# ---------------------------------------------------------------- the bundle is enough for the window
FROZEN_IMPORTS = r"""
import importlib, importlib.abc, json, os, sys
tree, updater = sys.argv[1], sys.argv[2]
BLOCK = ("bleak", "winrt", "bleak_winrt", "CoreBluetooth", "objc", "Foundation", "libdispatch", "dbus_fast",
         "dbus_next")
class Blocker(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in BLOCK:
            raise ImportError("blocked " + name)
        return None
sys.meta_path.insert(0, Blocker())
sys.frozen, sys._MEIPASS = True, tree
sys.path[:0] = [os.path.join(tree, "tools"), updater]
bad = []
for mod in ("ringupdater.runner", "ringupdater.window", "ringupdater.journal", "ringupdater.records",
            "ringupdater.ringscreen", "ringupdater.startcheck", "ringupdater.texts", "selftest"):
    try:
        importlib.import_module(mod)
    except Exception as ex:
        bad.append(f"{mod}: {type(ex).__name__}: {ex}")
for name, m in sorted(sys.modules.items()):
    f = getattr(m, "__file__", None) or ""
    if f and os.path.basename(os.path.dirname(f)) == "tools" \
            and not os.path.abspath(f).startswith(os.path.abspath(tree) + os.sep):
        bad.append(f"{name} came from outside the bundle: {f}")
print(json.dumps(bad))
"""


def test_frozen_imports(tmp, ref_files):
    """The window's modules import from a tree holding only the files startcheck's A3 rules bundle (what
    make_manifest lists and the spec ships), as the frozen program would see it (sys.frozen, sys._MEIPASS, tools/
    of the bundle; Bluetooth modules blocked). A tools module the window needs but the rules do not bundle would
    make the release program fail at start."""
    import subprocess
    files = ready(startcheck.bundle_files, ROOT) or ref_files
    tree = os.path.join(tmp, "bundle-only")
    make_tree(tree, files)
    p = subprocess.run([sys.executable, "-I", "-B", "-c", FROZEN_IMPORTS, tree, HERE], capture_output=True,
                       text=True, timeout=300)
    try:
        bad = json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        bad = [f"no result (exit {p.returncode}): {p.stderr[-500:]}"]
    check(not bad, "bundle: the window, runner and self-test import from the bundled files alone", bad)


# ---------------------------------------------------------------- check_assets
def synthetic_image(seed=1):
    """A synthetic image file from models.py's layout: wrapper with the magic, a Realtek header (ic type, ctrl flag,
    image id, UUID), random payload. Never vendor bytes."""
    rnd = random.Random(seed)
    wrapper = bytearray(models.WRAP)
    wrapper[0:4] = models.MAGIC
    header = bytearray(models.HDR)
    header[0] = models.IC_TYPE
    struct.pack_into("<HH", header, models.CTRL_FLAG_OFF, models.CTRL_FLAG, models.IMAGE_ID)
    header[models.UUID_OFF:models.UUID_OFF + 16] = models.IMAGE_UUID
    payload = bytes(rnd.getrandbits(8) for _ in range(4096))
    return bytes(wrapper + header) + payload


def scan(paths, unpacked=(), known=frozenset()):
    with contextlib.redirect_stdout(io.StringIO()):
        return check_assets.run(paths, unpacked, known=known)


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def tgz_bytes(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def pyz_bytes(entries):
    """A PyInstaller-style PYZ: magic, pyc magic, toc offset, zlib entries, marshal TOC."""
    body, toc, off = b"", [], 12
    for name, data in entries:
        blob = zlib.compress(data)
        toc.append((name, (0, off + len(body), len(blob))))
        body += blob
    toc_off = 12 + len(body)
    return check_assets.PYZ_MAGIC + b"\0\0\0\0" + struct.pack("!i", toc_off) + body + marshal.dumps(toc)


def carchive_bytes(entries, prefix=b"MZ fake bootloader"):
    """An executable with a PyInstaller 6 CArchive appended: zlib entries, TOC, cookie."""
    data, toc = b"", b""
    for name, blob, typecode, compress in entries:
        stored = zlib.compress(blob) if compress else blob
        nm = name.encode() + b"\0"
        nm += b"\0" * ((-(len(nm) + check_assets.PYI_TOC.size)) % 16)
        toc += check_assets.PYI_TOC.pack(check_assets.PYI_TOC.size + len(nm), len(data), len(stored), len(blob),
                                         1 if compress else 0, typecode) + nm
        data += stored
    pkg_len = len(data) + len(toc) + check_assets.PYI_COOKIE.size
    cookie = check_assets.PYI_COOKIE.pack(check_assets.PYI_COOKIE_MAGIC, pkg_len, len(data), len(toc), 314,
                                          b"python314.dll")
    return prefix + data + toc + cookie


def test_check_assets(tmp):
    img = synthetic_image()
    clean = b"plain program bytes " * 200
    release_m = json.dumps({"v": 1, "flavor": "release"}).encode()
    d = os.path.join(tmp, "assets")
    os.makedirs(d)

    def put(name, data):
        p = os.path.join(d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        return p

    code, s = scan([put("plain.dat", img)])
    what = " ".join(t for _, t in s.findings)
    check(code == 1 and "magic" in what and "UUID" in what and "header signature" in what,
          "assets: synthetic image as a plain file", s.findings)
    only_magic = bytes(100) + models.MAGIC + bytes(100)
    only_header = bytes(10) + bytes([0x0C, 0x00, 0x01, 0x09, 0x93, 0x27]) + bytes(10)     # in-flash ctrl flag form
    only_uuid = bytes(5) + models.IMAGE_UUID + bytes(5)
    for name, blob in (("magic", only_magic), ("header", only_header), ("uuid", only_uuid)):
        code, s = scan([put(f"only-{name}.dat", blob)])
        check(code == 1, f"assets: finds the {name} alone", s.findings)
    code, s = scan([put("app.zip", zip_bytes([("a/readme.txt", clean), ("a/lib/x.dat", img)]))])
    check(code == 1 and any("x.dat" in w for w, _ in s.findings), "assets: image inside a zip", s.findings)
    code, s = scan([put("app.tar.gz", tgz_bytes([("top/ok.txt", clean), ("top/deep/y.dat", img)]))])
    check(code == 1 and any("y.dat" in w for w, _ in s.findings), "assets: image inside a tar.gz", s.findings)
    inner = zip_bytes([("inner/z.dat", img)])
    code, s = scan([put("nested.zip", zip_bytes([("outer/base_library.zip", inner), ("outer/ok.txt", clean)]))])
    check(code == 1 and any("z.dat" in w for w, _ in s.findings), "assets: image inside a nested zip", s.findings)
    code, s = scan([put("mixed.tar.gz", tgz_bytes([("t/inner.zip", inner)]))])
    check(code == 1, "assets: zip inside a tar.gz", s.findings)
    code, s = scan([put("plain.gz", gzip.compress(img))])
    check(code == 1, "assets: image inside a plain .gz", (code, s.findings, s.problems))
    pyz = pyz_bytes([("ringupdater.runner", b"code " * 50), ("hidden", b"x" + img)])
    exe = carchive_bytes([("PYZ.pyz", pyz, b"z", False), ("ringupdater", b"script", b"s", True),
                          ("tools/models.py", clean, b"x", True)])
    code, s = scan([put("ColmiRingUpdater.exe", exe)])
    check(code == 1 and any("hidden" in w for w, _ in s.findings), "assets: image inside a PYZ inside a one-file exe",
          s.findings)
    good_exe = carchive_bytes([("PYZ.pyz", pyz_bytes([("ringupdater.runner", clean)]), b"z", False),
                               ("updater_manifest.json", json.dumps({"flavor": "release"}).encode(), b"x", True)])
    code, s = scan([put("good/ColmiRingUpdater.exe", good_exe)])
    check(code == 0, "assets: a clean one-file exe passes", s.findings + s.problems)
    named = carchive_bytes([("PYZ.pyz", pyz_bytes([("fakebleak", clean)]), b"z", False)])
    code, s = scan([put("named/app.exe", named)])
    check(code == 1 and any("fakebleak" in t for _, t in s.findings), "assets: a frozen fakebleak module is refused",
          s.findings)
    # a known sha256 (the mechanism, with a fake known set) and the real known set's contents
    fake = b"fake asset with a known digest " * 10
    known = frozenset({hashlib.sha256(fake).hexdigest()})
    code, s = scan([put("known.dat", fake)], known=known)
    check(code == 1 and "known firmware" in s.findings[0][1], "assets: a known sha256 is refused", s.findings)
    code, s = scan([put("known.zip", zip_bytes([("deep/known.dat", fake)]))], known=known)
    check(code == 1, "assets: a known sha256 inside a zip is refused", s.findings)
    real = check_assets.known_sha256()
    want = {models.R09.stock_file_sha256, models.R12.stock_file_sha256, models.R09.stock_inflash_sha256}
    import knownbuilds
    want |= set(knownbuilds.published_sha256(os.path.join(ROOT, "build.py")))
    check(want <= real, "assets: known set holds the stock values and build.py PUBLISHED")
    # names and manifests
    for bad in ("tools/fakebleak.py", "tools/emu.py", "x/REHEARSAL/notes.txt", "lib/unicorn/unicorn.dll",
                "tools/fakering_ota.py", "tools/fakerun.py", "tools/v1emu_ring.py", "tools/h1_de5b_emu.py"):
        code, s = scan([put("names.zip", zip_bytes([(bad, clean)]))])
        check(code == 1, f"assets: refuses the name {bad}", s.findings)
    for bad in ("tools/test_models.py", "updater/test_packaging.py", "x/faketool.py", "updater/window_shots.py",
                "updater/mutate_runner.py", "tools/check_stockrebuild_real.py"):
        code, s = scan([put("names.zip", zip_bytes([(bad, clean), ("updater_manifest.json", release_m)]))])
        check(code == 1, f"assets: refuses the test-only name {bad}", s.findings)
    code, s = scan([put("names-ok.zip", zip_bytes([("tkinter/menu.py", clean), ("tools/models.py", clean),
                                                   ("_internal/updater_manifest.json", release_m)]))])
    check(code == 0, "assets: menu.py and models.py are fine", s.findings)
    # every release file carries the program's manifest; none at all is a finding, never read as "release"
    code, s = scan([put("no-manifest.zip", zip_bytes([("tools/models.py", clean)]))])
    check(code == 1 and "no updater_manifest.json" in " ".join(t for _, t in s.findings),
          "assets: a file without a manifest is refused", s.findings)
    code, s = scan([put("m-extra-files.zip", zip_bytes([("updater_manifest.json", json.dumps(
        {"v": 1, "flavor": "release", "rehearsal_files": {}}).encode())]))])
    check(code == 1 and any("lists rehearsal files" in t for _, t in s.findings),
          "assets: a manifest listing rehearsal files is refused", s.findings)
    for flavor, want_code in (("release", 0), ("rehearsal", 1), ("source", 1)):
        code, s = scan([put(f"m-flavor-{len(flavor)}.zip", zip_bytes([("updater_manifest.json",
                                                           json.dumps({"v": 1, "flavor": flavor}).encode())]))])
        check(code == want_code, f"assets: manifest flavor {flavor}", s.findings)
    code, s = scan([put("m-bad.zip", zip_bytes([("updater_manifest.json", b"{not json")]))])
    check(code == 1, "assets: an unreadable manifest is a finding")
    # fail closed
    code, s = scan([put("broken.zip", b"PK\x03\x04 not really a zip")])
    check(code == 2, "assets: a broken zip is refused", (code, s.problems))
    code, s = scan([put("broken.exe", b"MZ" + check_assets.PYI_COOKIE_MAGIC + b"garbage" * 20)])
    check(code == 2, "assets: an unreadable PyInstaller archive is refused", (code, s.problems))
    dmg = put("app.dmg", clean)
    code, s = scan([dmg])
    check(code == 2, "assets: a dmg without its unpacked folder is refused")
    code, s = scan([put("app.AppImage", clean)])
    check(code == 2, "assets: an AppImage without its unpacked folder is refused")
    # an AppImage's squashfs keeps the program's PyInstaller marker raw at offsets that do not parse here (the
    # first Linux CI build): with its unpacked folder it is judged by that folder, its own bytes still scanned
    appimage = put("raw.AppImage", b"\x7fELF runtime " + clean + check_assets.PYI_COOKIE_MAGIC + b"squash" * 40)
    ai_dir = os.path.join(tmp, "squashfs-root")
    os.makedirs(ai_dir)
    with open(os.path.join(ai_dir, "ColmiRingUpdater"), "wb") as f:
        f.write(good_exe)
    code, s = scan([appimage], [ai_dir])
    check(code == 0, "assets: an AppImage with a raw PyInstaller marker and its clean folder passes",
          (code, s.findings, s.problems))
    code, s = scan([put("img.AppImage", b"\x7fELF runtime " + clean + img)], [ai_dir])
    check(code == 1, "assets: firmware bytes in the AppImage itself are still found", (code, s.findings))
    unpacked = os.path.join(tmp, "mounted")
    os.makedirs(os.path.join(unpacked, "Colmi Ring Updater.app", "Contents", "MacOS"))
    with open(os.path.join(unpacked, "Colmi Ring Updater.app", "Contents", "MacOS", "ColmiRingUpdater"), "wb") as f:
        f.write(good_exe)
    code, s = scan([dmg], [unpacked])
    check(code == 0, "assets: a dmg with its clean unpacked folder passes", s.findings + s.problems)
    with open(os.path.join(unpacked, "Colmi Ring Updater.app", "Contents", "MacOS", "planted.dat"), "wb") as f:
        f.write(img)
    code, s = scan([dmg], [unpacked])
    check(code == 1, "assets: an image in the unpacked folder is found")
    clean_dir = os.path.join(tmp, "clean-tree")
    os.makedirs(os.path.join(clean_dir, "_internal"))
    with open(os.path.join(clean_dir, "_internal", "lib.txt"), "wb") as f:
        f.write(clean)
    with open(os.path.join(clean_dir, "app.zip"), "wb") as f:
        f.write(zip_bytes([("ok.txt", clean)]))
    code, s = scan([clean_dir])
    check(code == 1, "assets: a tree without a manifest is refused", (code, s.findings, s.problems))
    with open(os.path.join(clean_dir, "_internal", "updater_manifest.json"), "wb") as f:
        f.write(release_m)
    code, s = scan([clean_dir])
    check(code == 0 and s.entries >= 4, "assets: a clean tree passes", (code, s.findings, s.problems))
    empty = os.path.join(tmp, "empty-mount")
    os.makedirs(empty)
    code, s = scan([dmg], [empty])
    check(code == 1, "assets: a dmg with an empty unpacked folder is refused", (code, s.findings, s.problems))
    # the command line writes a report with the asset's own sha256
    rep = os.path.join(tmp, "r.json")
    good = os.path.join(d, "good", "ColmiRingUpdater.exe")
    with contextlib.redirect_stdout(io.StringIO()):
        rc = check_assets.main(["--report", rep, good])
    r = json.load(open(rep, encoding="utf-8"))
    check(rc == 0 and r["result"] == "clean" and r["assets"][0]["sha256"] == make_manifest.sha256_file(good),
          "assets: report holds result and sha256", r)
    # startcheck.firmware_suspect agrees on the synthetic image (when M5 has it)
    if ready(startcheck.firmware_suspect, b"") is None and ready(startcheck.firmware_suspect, img) is None:
        skip("assets: startcheck.firmware_suspect agrees", "M5 stub")
    else:
        check(bool(startcheck.firmware_suspect(img)) and not startcheck.firmware_suspect(clean)
              and bool(startcheck.firmware_suspect(only_header)), "assets: startcheck.firmware_suspect agrees")


# ---------------------------------------------------------------- the spec, run with stand-in PyInstaller objects
class Rec:
    """Records what the spec passes to a PyInstaller class."""
    calls = []
    pure = []

    def __init__(self, *args, **kw):
        self.args, self.kw = args, kw
        Rec.calls.append((type(self).__name__, args, kw))


class Analysis(Rec):
    def __init__(self, scripts, **kw):
        super().__init__(scripts, **kw)
        self.scripts = scripts
        self.pure = list(Rec.pure)
        self.binaries = list(kw.get("binaries", []))
        self.datas = list(kw.get("datas", []))


class PYZ(Rec):
    pass


class EXE(Rec):
    pass


class COLLECT(Rec):
    pass


class BUNDLE(Rec):
    pass


def hooks_module():
    m = types.ModuleType("PyInstaller.utils.hooks")
    m.collect_dynamic_libs = lambda name: []
    m.collect_submodules = lambda name, **kw: [f"{name}.sub"]
    m.copy_metadata = lambda name: [(f"/meta/{name}-3.1.0.dist-info", f"{name}-3.1.0.dist-info")]
    return m


def run_spec(spec_path, platform, env, pure=()):
    """Exec the spec as PyInstaller would, with sys.platform and environment set. Returns (calls, SystemExit)."""
    saved_platform, saved_env = sys.platform, dict(os.environ)
    saved_mods = {k: sys.modules.get(k) for k in ("PyInstaller", "PyInstaller.utils", "PyInstaller.utils.hooks")}
    sys.modules["PyInstaller"] = types.ModuleType("PyInstaller")
    sys.modules["PyInstaller.utils"] = types.ModuleType("PyInstaller.utils")
    sys.modules["PyInstaller.utils.hooks"] = hooks_module()
    Rec.calls, Rec.pure = [], list(pure)
    for k in ("COLMI_UPDATER_FLAVOR", "COLMI_UPDATER_MODE"):
        os.environ.pop(k, None)
    os.environ.update(env)
    sys.platform = platform
    g = {"__name__": "__main__", "__file__": spec_path, "SPECPATH": os.path.dirname(spec_path),
         "Analysis": Analysis, "PYZ": PYZ, "EXE": EXE, "COLLECT": COLLECT, "BUNDLE": BUNDLE}
    stop = None
    try:
        with open(spec_path, encoding="utf-8") as f:
            exec(compile(f.read(), spec_path, "exec"), g)
    except SystemExit as ex:
        stop = ex
    finally:
        sys.platform = saved_platform
        os.environ.clear()
        os.environ.update(saved_env)
        for k, v in saved_mods.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    return list(Rec.calls), stop


def calls_of(calls, kind):
    return [c for c in calls if c[0] == kind]


def test_spec(tree, manifest):
    spec = os.path.join(tree, "updater", "ColmiRingUpdater.spec")
    shutil.copy(os.path.join(HERE, "ColmiRingUpdater.spec"), spec)
    os.makedirs(os.path.join(tree, "updater", "ringupdater"), exist_ok=True)
    entry = os.path.join(tree, "updater", "ringupdater", "__main__.py")
    if not os.path.isfile(entry):
        with open(entry, "w") as f:
            f.write("print('entry')\n")
    make_manifest.write(os.path.join(tree, "updater", "build", "updater_manifest.json"), manifest)
    tool_mods = {os.path.splitext(f.split("/")[-1])[0] for f in manifest["files"] if f.endswith(".py")}
    for platform, system in (("win32", "windows"), ("darwin", "macos"), ("linux", "linux")):
        calls, stop = run_spec(spec, platform, {})
        check(stop is None, f"spec {system}: runs", stop)
        if stop is not None:
            continue
        a = calls_of(calls, "Analysis")[0][2]
        excludes, hidden = set(a["excludes"]), set(a["hiddenimports"])
        check(tool_mods <= excludes, f"spec {system}: every tool module is excluded from freezing",
              sorted(tool_mods - excludes))
        must_exclude = {"fakebleak", "fakerun", "fakering_py", "fakering_ota", "emu", "v1emu_ring", "h1_de5b_emu",
                        "unicorn", "faketool", "fakerunner"}
        check(must_exclude <= excludes, f"spec {system}: test modules and unicorn excluded",
              sorted(must_exclude - excludes))
        bad_hidden = sorted(h for h in hidden if h.split(".")[0] in tool_mods | must_exclude
                            or is_test_only(h.split(".")[0]))
        check(not bad_hidden, f"spec {system}: no tool, test or unicorn module in hidden imports", bad_hidden)
        backend = {"windows": "winrt", "macos": "corebluetooth", "linux": "bluezdbus"}[system]
        check(f"bleak.backends.{backend}.client" in hidden and "capstone" in hidden and "selftest" in hidden,
              f"spec {system}: bleak backend, capstone and selftest are hidden imports")
        check(not [h for h in hidden if h.startswith("bleak.backends.")
                   and not h.startswith(f"bleak.backends.{backend}")],
              f"spec {system}: only this system's bleak backend")
        datas = a["datas"]
        dests = {(os.path.relpath(src, tree).replace(os.sep, "/"), dst) for src, dst in datas
                 if os.path.abspath(src).startswith(os.path.abspath(tree))}
        want = {(rel, "/".join(rel.split("/")[:-1]) or ".") for rel in manifest["files"]}
        want.add(("updater/build/updater_manifest.json", "."))
        check(want <= dests, f"spec {system}: every manifest file is bundled at its repo path", sorted(want - dests))
        extra = sorted(dests - want)
        check(not extra, f"spec {system}: nothing else from the repo is bundled", extra)
        check(a["pathex"] == [os.path.join(tree, "updater")], f"spec {system}: tools/ is not on the analysis path")
        exe = calls_of(calls, "EXE")[0][2]
        check(exe["console"] is False and exe["upx"] is False and exe["name"] == "ColmiRingUpdater",
              f"spec {system}: windowed, no UPX, release name")
        check(len(calls_of(calls, "COLLECT")) == 1, f"spec {system}: one-folder by default")
        bundles = calls_of(calls, "BUNDLE")
        if system == "macos":
            plist = bundles[0][2]["info_plist"] if bundles else {}
            check(bool(plist.get("NSBluetoothAlwaysUsageDescription")) and plist.get("LSMinimumSystemVersion")
                  == "11.0" and bundles[0][2]["name"] == "Colmi Ring Updater.app", "spec macos: app bundle plist")
        else:
            check(not bundles, f"spec {system}: no app bundle")
    calls, stop = run_spec(spec, "win32", {"COLMI_UPDATER_MODE": "onefile"})
    check(stop is None and not calls_of(calls, "COLLECT") and len(calls_of(calls, "EXE")) == 1,
          "spec windows: one-file build", stop)
    _, stop = run_spec(spec, "linux", {"COLMI_UPDATER_MODE": "onefile"})
    check(stop is not None, "spec linux: one-file refused")
    _, stop = run_spec(spec, "win32", {"COLMI_UPDATER_FLAVOR": "debug"})
    check(stop is not None, "spec: an unknown flavor stops the build")
    _, stop = run_spec(spec, "win32", {"COLMI_UPDATER_FLAVOR": "rehearsal"})
    check(stop is not None, "spec: a rehearsal build with a release manifest stops")
    with open(spec, encoding="utf-8") as f:
        text = f.read()
    check('"unicorn.unicorn_py3.arch.arm"' in text and "keep |= set(REHEARSAL_HIDDEN)" in text,
          "spec: the rehearsal packs the Arm part of unicorn, which unicorn loads by name")
    _, stop = run_spec(spec, "win32", {}, pure=[("fakebleak", "/x/fakebleak.py", "PYMODULE")])
    check(stop is not None, "spec: a frozen fakebleak stops the build")
    _, stop = run_spec(spec, "win32", {}, pure=[("models", "/x/models.py", "PYMODULE")])
    check(stop is not None, "spec: a frozen tool module stops the build")
    _, stop = run_spec(spec, "win32", {}, pure=[("unicorn.unicorn", "/x/u.py", "PYMODULE")])
    check(stop is not None, "spec: a frozen unicorn stops the build")
    target = os.path.join(tree, "tools", "toolrun.py")
    original = open(target, "rb").read()
    with open(target, "ab") as f:
        f.write(b"# changed\n")
    _, stop = run_spec(spec, "win32", {})
    check(stop is not None, "spec: a file changed after make_manifest stops the build")
    with open(target, "wb") as f:
        f.write(original)
    # rehearsal flavor: its own name, entry and files, unicorn allowed
    os.makedirs(os.path.join(tree, "updater", "rehearsal"), exist_ok=True)
    with open(os.path.join(tree, "updater", "rehearsal", "rehearsal_main.py"), "w") as f:
        f.write("def main():\n    return 0\n")
    shutil.copy(os.path.join(ROOT, "tools", "fakebleak.py"), os.path.join(tree, "tools", "fakebleak.py"))
    mr = make_manifest.build(tree, version="1.2.3", commit=COMMIT, repo="someone/colmi-ring-firmware",
                             flavor="rehearsal", python="3.14.3", bleak="3.1.0", files_fn=files_fn_for(tree))
    make_manifest.write(os.path.join(tree, "updater", "build", "updater_manifest.json"), mr)
    calls, stop = run_spec(spec, "win32", {"COLMI_UPDATER_FLAVOR": "rehearsal"})
    ok = stop is None
    if ok:
        a = calls_of(calls, "Analysis")[0]
        exe = calls_of(calls, "EXE")[0][2]
        ok = (exe["name"] == "ColmiRingUpdater-REHEARSAL" and a[1][0][0].endswith("rehearsal_main.py")
              and "unicorn" in a[2]["hiddenimports"] and "unicorn" not in a[2]["excludes"]
              and any(s.endswith("fakebleak.py") for s, _ in a[2]["datas"]))
    check(ok, "spec: rehearsal flavor has its own name, entry, files and unicorn", stop)
    _, stop = run_spec(spec, "win32", {})
    check(stop is not None, "spec: a release build with a rehearsal manifest stops")
    os.remove(os.path.join(tree, "tools", "fakebleak.py"))
    shutil.rmtree(os.path.join(tree, "updater", "rehearsal"))
    make_manifest.write(os.path.join(tree, "updater", "build", "updater_manifest.json"), manifest)


# ---------------------------------------------------------------- selftest pieces (no Bluetooth import here)
def test_selftest():
    check(selftest.flavor_problems("release", True, find_spec=lambda n: None) == [], "selftest: clean release")
    check(selftest.flavor_problems("release", True, find_spec=lambda n: object() if n == "fakebleak" else None)
          != [], "selftest: a release with fakebleak fails")
    check(selftest.flavor_problems("debug", True) != [], "selftest: unknown flavor fails")
    good = "\n".join(json.dumps(e) for e in ({"type": "hello", "tool": "ringcheck"},
                                               {"type": "refused", "code": "args"}, {"type": "exit", "code": 2}))
    check(selftest.round_trip_problems(good, 2) == [], "selftest: the expected child round trip passes")
    check(selftest.round_trip_problems(good, 0) != [], "selftest: a wrong exit code fails")
    check(selftest.round_trip_problems("noise\n" + good.replace('"args"', '"S1"'), 2) != [],
          "selftest: a refusal other than args fails")
    check(selftest.loaded_blocked({"bleak.backends": 1, "json": 1}) == ["bleak.backends"],
          "selftest: finds a loaded Bluetooth module")
    names = [n for n, _ in selftest.CHECKS]
    check(names.index("window") < names.index("tools") < names.index("bleak"),
          "selftest: the window import is checked before anything imports bleak")
    check(names.index("child") < names.index("detached"), "selftest: the install child's detached start is checked")
    with contextlib.redirect_stdout(io.StringIO()):
        check(selftest.main(["--x"]) == 2, "selftest: unknown option refused")
    # frozen: a builder names its output folder at import (refused without COLMI_RING_OUT) and a static builder
    # blocks Bluetooth in its process; check_tools gives the folder and removes the block (the macOS build's
    # self-test failed on both before)
    root = tempfile.mkdtemp(prefix="m6-selftest-")
    os.makedirs(os.path.join(root, "tools"))
    probe = ("import sys, toolrun\nOUT = toolrun.out_root()\n"
             "if 'dbus_next' not in sys.modules:\n    sys.modules['dbus_next'] = None\n")
    for n in ("zz_probe_a", "zz_probe_b"):
        with open(os.path.join(root, "tools", n + ".py"), "w", encoding="utf-8") as f:
            f.write(probe)
    sys.path.insert(0, os.path.join(root, "tools"))
    old = (getattr(sys, "frozen", None), getattr(sys, "_MEIPASS", None), os.environ.pop(toolrun.OUT_ENV, None),
           "dbus_next" in sys.modules)
    sys.frozen, sys._MEIPASS = True, root
    try:
        ok, detail = selftest.check_tools({"root": root, "manifest": {"files": {"tools/zz_probe_a.py": "x"}}})
        check(ok, f"selftest frozen: a builder that names its output folder at import passes ({detail})")
        check(toolrun.OUT_ENV not in os.environ, "selftest frozen: the output folder setting is put back")
        check(old[3] or "dbus_next" not in sys.modules, "selftest frozen: a builder's Bluetooth block is removed")
        try:
            importlib.import_module("zz_probe_b")
            check(False, "selftest frozen: the probe needs the output folder (control)")
        except toolrun.ToolError:
            check(True, "")
    finally:
        for name, value in (("frozen", old[0]), ("_MEIPASS", old[1])):
            if value is None:
                delattr(sys, name)
            else:
                setattr(sys, name, value)
        if old[2] is not None:
            os.environ[toolrun.OUT_ENV] = old[2]
        sys.path.remove(os.path.join(root, "tools"))
        for n in ("zz_probe_a", "zz_probe_b"):
            sys.modules.pop(n, None)
        if not old[3]:
            sys.modules.pop("dbus_next", None)
        shutil.rmtree(root, ignore_errors=True)


# ---------------------------------------------------------------- workflows, read as text
SHA_USE = re.compile(r"^\s*(?:-\s+)?uses:\s+([\w.-]+/[\w.-]+(?:/[\w./-]+)?)@([0-9a-f]{40}) # v\d+(\.\d+)*\s*$")


def wf(name):
    with open(os.path.join(ROOT, ".github", "workflows", name), encoding="utf-8") as f:
        return f.read()


def top_keys(text):
    return [line.split(":")[0] for line in text.splitlines() if re.match(r"^[A-Za-z][\w-]*:", line)]


def job_block(text, job):
    """The lines of one job (two-space indented key under jobs:)."""
    lines = text.splitlines()
    start = lines.index(f"  {job}:")
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^  [A-Za-z][\w-]*:\s*$", lines[i])), len(lines))
    return "\n".join(lines[start:end])


def yaml_indents_ok(text):
    """Outside block scalars (run: |, run: >), every line is indented by an even number of spaces."""
    block = None
    for line in text.splitlines():
        if not line.strip():
            continue
        ind = len(line) - len(line.lstrip(" "))
        if block is not None and ind > block:
            continue
        block = None
        if ind % 2:
            return False
        if re.search(r":\s*[|>][-+]?\s*$", line):
            block = ind
    return True


def test_workflows():
    test, rel, reh = wf("test.yml"), wf("release-updater.yml"), wf("rehearsal-build.yml")
    for name, text in (("test.yml", test), ("release-updater.yml", rel), ("rehearsal-build.yml", reh)):
        check("\t" not in text, f"{name}: no tabs")
        check(yaml_indents_ok(text), f"{name}: even indentation outside block scalars")
        check(top_keys(text) == ["name", "on", "permissions", "env", "jobs"], f"{name}: top-level keys",
              top_keys(text))
        check(re.search(r"^permissions:\n  contents: read\n", text, re.M) is not None,
              f"{name}: workflow permissions contents read")
        uses = [l for l in text.splitlines() if re.match(r"^\s*(-\s+)?uses:", l)]
        bad = [l for l in uses if not SHA_USE.match(l) and "uses: ./.github/workflows/" not in l]
        check(uses and not bad, f"{name}: every action pinned to a commit sha with its version", bad)
        check("secrets." not in text, f"{name}: no secrets beyond the default token")
        check('PYTHON_VERSION: "3.14.3"' in text, f"{name}: Python 3.14.3")
        pv = re.findall(r"python-version:\s*(.+)", text)
        check(pv and all(v.strip() == "${{ env.PYTHON_VERSION }}" for v in pv), f"{name}: one Python version", pv)
        pips = [l for l in text.splitlines() if "pip install" in l]
        check(pips and all("--require-hashes --no-deps -r" in l and "requirements/" in l for l in pips),
              f"{name}: installs only hash-pinned lock files", pips)
        check("persist-credentials: false" in text, f"{name}: checkout keeps no credentials")
    # test.yml
    for trig in ("push:", "branches: [main, updater]", "pull_request:", "workflow_dispatch:", "workflow_call:"):
        check(trig in test, f"test.yml: trigger {trig}")
    for os_ in ("windows-latest", "macos-latest", "ubuntu-22.04"):
        check(f"os: {os_}" in test, f"test.yml: matrix {os_}")
    check("fail-fast: false" in test, "test.yml: fail-fast off")
    check("make_manifest.py" in test and "tools/test_*.py updater/test_*.py" in test, "test.yml: manifest then tests")
    check(test.index("make_manifest.py") < test.index("tools/test_*.py"), "test.yml: manifest before the tests")
    check("xvfb-run -a" in test and "mutate_ringupdate.py" in test and "mutate_runner.py" in test
          and "window_shots.py" in test, "test.yml: window under xvfb, mutation tests, screenshots")
    check(not re.search(r"(contents|id-token|attestations|packages):\s*write", test), "test.yml: read-only")
    # the tests CI leaves out: exactly these, each an existing test that needs the vendor stock file
    m = re.search(r'LOCAL_ONLY=" ([^"]+) "', test)
    left = m.group(1).split() if m else []
    want = ["tools/test_branchcheck.py", "tools/test_build_v1.py", "tools/test_emu.py", "tools/test_hardening.py",
            "tools/test_rxbound.py", "tools/test_v11_sleep.py", "tools/test_v11_spo2.py", "tools/test_v1_emu.py"]
    check(left == want and all(os.path.isfile(os.path.join(ROOT, *t.split("/"))) for t in left),
          "test.yml: LOCAL_ONLY names exactly the stock-file tests", left)
    check('case "$LOCAL_ONLY" in' in test and test.index("LOCAL_ONLY=") < test.index("for t in tools/test_*.py"),
          "test.yml: LOCAL_ONLY is applied in the test loop")
    check(not any(t.startswith("updater/") or t in ("tools/test_ringupdate.py", "tools/test_ringcheck.py",
                                                    "tools/test_ringlink.py", "tools/test_toolrun.py")
                  for t in left), "test.yml: no engine or updater test is left out")
    mut = test.split("\n  mutation:", 1)
    check(len(mut) == 2 and "mutate_ringupdate.py --jobs" in mut[1] and "mutate_runner.py --jobs" in mut[1]
          and "timeout-minutes:" in mut[1], "test.yml: the mutation tests run in their own job")
    # release-updater.yml
    check(re.search(r'tags:\n\s+- "updater-v\*"', rel) is not None and "branches" not in rel.split("jobs:")[0],
          "release: only tags updater-v*")
    check("uses: ./.github/workflows/test.yml" in rel and "needs: test" in rel and "needs: build" in rel,
          "release: test, then build, then release")
    for os_ in ("windows-latest", "macos-latest", "macos-15-intel", "ubuntu-22.04"):
        check(f"os: {os_}" in rel, f"release: build on {os_}")
    for suffix in ("windows-x64.exe", "windows-x64.zip", "macos-arm64.dmg", "macos-x86_64.dmg",
                   "linux-x86_64.AppImage", "linux-x86_64.tar.gz"):
        check(suffix in rel, f"release: asset {suffix}")
    check("rehearsal" not in rel.lower(), "release: never mentions the rehearsal flavor")
    # rehearsal-build.yml (M8): by hand only, Windows, the rehearsal flavor, a short-lived artifact, never a release
    on_block = reh.split("\non:", 1)[1].split("\npermissions:", 1)[0]
    check(on_block.strip() == "workflow_dispatch:", "rehearsal: started by hand only", on_block)
    check("runs-on: windows-latest" in reh and "COLMI_UPDATER_FLAVOR: rehearsal" in reh and "--flavor rehearsal" in reh,
          "rehearsal: the Windows rehearsal flavor")
    keep = re.findall(r"retention-days:\s*(\d+)", reh)
    check(keep and all(1 <= int(k) <= 3 for k in keep) and "actions/upload-artifact@" in reh,
          "rehearsal: a workflow artifact kept at most 3 days", keep)
    check(not re.search(r"gh release|softprops|release create|contents:\s*write|attest", reh),
          "rehearsal: never a release, never write permission")
    check(re.search(r"if python -I -B updater/check_assets\.py dist/ColmiRingUpdater-REHEARSAL; then\s*\n\s*echo "
                    r"\"::error::", reh) is not None, "rehearsal: the build fails if check_assets accepts the copy")
    check("updater/test_rehearsal.py" in reh, "rehearsal: its tests run before the build")
    check('"$EXE" --check-emulator' in reh, "rehearsal: the built copy proves that its emulator starts")
    check("allow_emulator.py" in reh and "allow_emulator" not in rel, "release: keeps Control Flow Guard")
    flavor_lines = [l for l in rel.splitlines() if "COLMI_UPDATER_FLAVOR" in l]
    check(len(flavor_lines) == 2 and all("${COLMI_UPDATER_FLAVOR+x}" in l or "is set" in l for l in flavor_lines),
          "release: the flavor variable appears only in the unset check", flavor_lines)
    check("--draft" in rel and "--verify-tag" in rel and "gh release create" in rel, "release: draft release")
    check(not re.search(r"--draft=false|gh release edit|publish\s*:|--latest|make_latest", rel),
          "release: no publish step")
    build, release = job_block(rel, "build"), job_block(rel, "release")
    check("contents: write" not in build and "id-token" not in build, "release: build job is read-only")
    check(all(p in release for p in ("contents: write", "id-token: write", "attestations: write")),
          "release: release job permissions")
    check(rel.count("contents: write") == 1 and rel.count("id-token: write") == 1, "release: write only in release")
    # untested builds must not stay downloadable as workflow artifacts of a public repository
    check(rel.count("actions: write") == 1 and "actions: write" in release, "release: artifact deletion only in release")
    drop = release[release.rindex("- name:"):]
    check("actions/runs/$GITHUB_RUN_ID/artifacts" in drop and 'startswith("updater-")' in drop and "-X DELETE" in drop
          and release.index("gh release create") < release.index("-X DELETE"),
          "release: the run's own copies are deleted after the draft is made")
    check(re.findall(r"retention-days:\s*(\d+)", rel) == ["1", "1"], "release: artifacts kept one day at most")
    check("actions/attest-build-provenance@" in rel and "subject-checksums: release/SHA256SUMS" in rel,
          "release: attestation over SHA256SUMS")
    check("--self-test" in rel and rel.count("check_assets.py") >= 5, "release: self-test and asset checks")
    check("APPIMAGE_EXTRACT_AND_RUN=1 xvfb-run -a" in rel, "release: AppImage self-test under xvfb")
    check(re.search(r'APPIMAGE_RUNTIME_SHA256: "[0-9a-f]{64}"', rel) is not None and "sha256sum -c" in rel,
          "release: AppImage runtime pinned by sha256")
    head = rel[:rel.index("signpath/github-action-submit-signing-request@")]
    sign_step = head[head.rindex("- name:"):]
    check("if: ${{ false }}" in sign_step, "release: SignPath step present and switched off")
    check(rel.count("if: ${{ false }}") == 3, "release: the three signing steps are off")
    check("COLMI_UPDATER_MODE=onefile" in rel and "COLMI_UPDATER_MODE=onedir" in rel, "release: Windows both forms")
    attest = rel[rel.rindex("- name:", 0, rel.index("actions/attest-build-provenance@")):
                 rel.index("actions/attest-build-provenance@")]
    check("if: ${{ !github.event.repository.private }}" in attest,
          "release: attestation only where GitHub allows it (public repository), so a private draft is still made")
    test_apprun(rel)
    check("updater/RELEASE_NOTES.md" in rel and "--notes-file" in rel, "release: notes from the template")
    notes = os.path.join(HERE, "RELEASE_NOTES.md")
    if os.path.isfile(notes):
        text = open(notes, encoding="utf-8").read()
        left = re.sub(r"\{(version|commit|repo)\}", "", text)
        check("{" not in left and "}" not in left, "release notes: only the placeholders the workflow fills")


def apprun_text(rel):
    """The AppRun script the release workflow writes (the heredoc between <<'APPRUN' and APPRUN), dedented."""
    lines = rel.splitlines()
    start = next(i for i, l in enumerate(lines) if l.rstrip().endswith("<<'APPRUN'"))
    end = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == "APPRUN")
    body = lines[start + 1:end]
    ind = min(len(l) - len(l.lstrip(" ")) for l in body if l.strip())
    return "\n".join(l[ind:] for l in body) + "\n"


def test_apprun(rel):
    """Linux children outlive the window: in extract-and-run mode (no FUSE) every child unpacks into the same folder,
    so AppRun must pass APPIMAGE_EXTRACT_AND_RUN=1 and NO_CLEANUP=1 to them; with FUSE (own mount) it adds nothing."""
    try:
        text = apprun_text(rel)
    except (StopIteration, ValueError):
        check(False, "release: AppRun written from one heredoc")
        return
    check(text.startswith("#!/bin/sh\n") and 'exec "$HERE/ColmiRingUpdater/ColmiRingUpdater" "$@"' in text
          and "appimage_extracted_*)" in text and "NO_CLEANUP" in text and "APPIMAGE_EXTRACT_AND_RUN" in text,
          "release: AppRun keeps extract-and-run children from deleting the shared folder")
    sh = shutil.which("sh")
    if not sh:
        skip("release: AppRun run with sh", "no sh here")
        return
    import subprocess
    with tempfile.TemporaryDirectory(prefix="colmi-apprun-") as tmp:
        results = {}
        for folder in ("appimage_extracted_0123abcd", ".mount_AbCdEf"):
            top = os.path.join(tmp, folder)
            os.makedirs(os.path.join(top, "ColmiRingUpdater"))
            with open(os.path.join(top, "AppRun"), "w", newline="\n") as f:
                f.write(text)
            inner = os.path.join(top, "ColmiRingUpdater", "ColmiRingUpdater")
            with open(inner, "w", newline="\n") as f:
                f.write('#!/bin/sh\necho "x=${APPIMAGE_EXTRACT_AND_RUN-} c=${NO_CLEANUP-} args=$*"\n')
            os.chmod(inner, 0o755)
            env = {k: v for k, v in os.environ.items() if k not in ("APPIMAGE_EXTRACT_AND_RUN", "NO_CLEANUP")}
            p = subprocess.run([sh, os.path.join(top, "AppRun").replace(os.sep, "/"), "--tool", "a b"],
                               capture_output=True, text=True, env=env, timeout=60)
            results[folder] = (p.returncode, p.stdout.strip())
        check(results["appimage_extracted_0123abcd"] == (0, "x=1 c=1 args=--tool a b"),
              "release: AppRun in extract-and-run mode passes both variables on", results)
        check(results[".mount_AbCdEf"] == (0, "x= c= args=--tool a b"),
              "release: AppRun on a FUSE mount adds nothing", results)


# ---------------------------------------------------------------- lock files
LOCK_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)( --hash=sha256:[0-9a-f]{64})+$")


def lock(name):
    with open(os.path.join(ROOT, "requirements", name), encoding="ascii") as f:
        lines = [l.rstrip("\n") for l in f]
    return [l for l in lines if l.strip() and not l.lstrip().startswith("#")]


def test_locks():
    backend = {"windows": "winrt-runtime", "macos": "pyobjc-framework-corebluetooth", "linux": "dbus-fast"}
    for system in ("windows", "macos", "linux"):
        for kind in ("updater", "build", "test"):
            name = f"{kind}-{system}.txt"
            lines = lock(name)
            bad = [l for l in lines if not LOCK_LINE.match(l)]
            check(lines and not bad, f"lock {name}: every line pinned with a hash", bad[:3])
            pins = {LOCK_LINE.match(l).group(1).lower(): LOCK_LINE.match(l).group(2) for l in lines
                    if LOCK_LINE.match(l)}
            check(len(pins) == len(lines), f"lock {name}: no duplicate names")
            check(pins.get("bleak") == "3.1.0" and pins.get("capstone") == "5.0.9", f"lock {name}: bleak, capstone")
            check(backend[system] in pins, f"lock {name}: the {system} backend")
            if kind == "test":
                check(pins.get("unicorn") == "2.1.4", f"lock {name}: unicorn for the emulator tests")
            else:
                check("unicorn" not in pins, f"lock {name}: no unicorn")
            if kind == "build":
                check(re.fullmatch(r"6\.22\.\d+", pins.get("pyinstaller", "")) is not None,
                      f"lock {name}: pyinstaller 6.22")
            else:
                check("pyinstaller" not in pins, f"lock {name}: no pyinstaller")
            text = open(os.path.join(ROOT, "requirements", name), encoding="ascii").read()
            check("Python 3.14" in text and "--require-hashes --no-deps" in text, f"lock {name}: header")
            if system == "macos":
                caps = [l for l in text.splitlines() if l.lstrip().startswith("#") and "capstone-5.0.9" in l]
                check(caps and "arm64" in caps[0] and "x86_64" in caps[0], f"lock {name}: both Mac chips")


# ---------------------------------------------------------------- release path, README, privacy
WORD_HASHES = {   # sha256 of lower-case words that must not appear (owner names, the tools used to write the code)
    "86d0917177d9cf5fb859b81005f650eb9a3be0d5b1a66df60aea9aee416bc03d",
    "e9e326d5f3b4741fe5967b5f9f3997e6275331ba18567ef9ef9e0e3a00e78371",
    "6f0df5238d91053e5edc59109041788d254b2d908da8be566157cea9584d7e98",
    "c857d09db23e6822e3600bc06ad8d58f92ed62bc8efd81c753f77048662cb97d",
    "c70eca6b0f88f44d81a41311647e50fda1ac454ec04ffd442b0eb4743a993131",
}
CASE_HASHES = {"11fb682be0a0233d5fb899721ecfc1827d20f0d2ff2e093310efa61efca8af1c"}    # one upper-case word
ADDRESS = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")
FAKE_ADDRESS = re.compile(r"AA[:-]BB[:-]CC[:-]DD[:-]EE[:-][0-9A-Fa-f]{2}|00([:-]00){5}", re.I)


def updater_files():
    out = []
    for pattern in ("updater/**/*", ".github/workflows/*", "requirements/*", "docs/updater.md"):
        out += [p for p in glob.glob(os.path.join(ROOT, pattern), recursive=True)
                if os.path.isfile(p) and "__pycache__" not in p and os.sep + "build" + os.sep not in p]
    return sorted(set(out))


def test_release_path_and_privacy():
    for rel in ("updater/ringupdater/__main__.py", "updater/ringupdater/runner.py", "tools/toolrun.py",
                ".github/workflows/release-updater.yml"):
        path = os.path.join(ROOT, *rel.split("/"))
        if os.path.isfile(path):
            check("COLMI_RING_REHEARSAL_WORLD" not in open(path, encoding="utf-8").read(),
                  f"release path: {rel} never reads the rehearsal world variable")
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    check(re.search(r"^## Easy updater$", readme, re.M) is not None, "README: Easy updater section")
    problems = []
    for path in updater_files():
        try:
            text = open(path, encoding="utf-8").read()
        except UnicodeDecodeError:
            continue                                   # binary (screenshots): nothing to read
        rel = os.path.relpath(path, ROOT)
        for m in ADDRESS.finditer(text):
            if not FAKE_ADDRESS.fullmatch(m.group(0)):
                problems.append(f"{rel}: a full address")
        for w in re.findall(r"[A-Za-z]+", text):
            if hashlib.sha256(w.lower().encode()).hexdigest() in WORD_HASHES \
                    or hashlib.sha256(w.encode()).hexdigest() in CASE_HASHES:
                problems.append(f"{rel}: a word that must not appear")
                break
    check(not problems, "privacy: no full address, owner name or tool mention in the updater files",
          sorted(set(problems)))


# ---------------------------------------------------------------- main
def make_tree(dst, files):
    """A temp copy holding exactly the bundle files (tools/, build.py), as a frozen bundle would."""
    for rel in files:
        out = os.path.join(dst, *rel.split("/"))
        os.makedirs(os.path.dirname(out), exist_ok=True)
        shutil.copy(os.path.join(ROOT, *rel.split("/")), out)
    os.makedirs(os.path.join(dst, "updater", "build"), exist_ok=True)


def main():
    files, _ = test_bundle_rules()
    with tempfile.TemporaryDirectory(prefix="colmi-pack-") as tmp:
        tree = os.path.join(tmp, "repo")
        make_tree(tree, files)
        manifest = test_manifest(tree)
        test_frozen_imports(tmp, files)
        test_verify(tree, manifest)
        test_spec(tree, manifest)
        test_check_assets(tmp)
    test_selftest()
    test_workflows()
    test_locks()
    test_release_path_and_privacy()
    fakebleak.assert_clean()
    for s in SKIPPED:
        print(f"skip {s}")
    print(f"test_packaging: {len(PASSED)} passed, {len(FAILED)} failed, {len(SKIPPED)} skipped")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
