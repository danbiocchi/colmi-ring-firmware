"""check_assets.py -- refuse a release file that holds firmware or test code (plan 6.1, interfaces2 sections 6 and 7).

    python -I -B updater/check_assets.py [--report OUT.json] [--unpacked DIR]... PATH...

Every PATH is a file or a folder. Folders are walked. Every file is scanned as raw bytes and, when it is a .zip,
a .tar / .tar.gz / .tgz, a PyInstaller archive (a one-file exe, an executable with an appended package, a PYZ) or
a nested zip inside one of those, every entry is decompressed and scanned too, down to MAX_DEPTH levels.
A .dmg or .AppImage holds a compressed disk image this script cannot open: it is refused (exit 2) unless the call
also names, with --unpacked, the folder it was packed from or mounted at (the folder is then scanned). The
container's own bytes still get the byte-pattern and sha256 rules, but are never opened as an archive: an
AppImage's squashfs keeps incompressible blocks raw, so the program's PyInstaller marker shows up at offsets that
only make sense inside the unpacked file.

Findings (exit 1), checked on every file and every entry:
  - the wrapper magic E5 C3 BD 81 anywhere;
  - the Realtek image UUID f94c6b7e11c5eb118282f74a0c0cef5b anywhere;
  - the header signature 0C ?? (81|01) 09 93 27 anywhere;
  - a sha256 equal to a known firmware value (knownbuilds.KNOWN file and in-flash values, the models stock values,
    build.py PUBLISHED);
  - a name holding a refused word (rehearsal, fakebleak, fakering, fakerun, v1emu_ring, h1_de5b_emu, unicorn, the
    other test-only helpers faketool, window_shots, mutate_*, check_stockrebuild_real, c0lite_proto, or the module
    emu), or the name of one of the repo's own test files (tools/test_*.py, updater/test_*.py);
  - an updater manifest whose flavor is not "release", that lists rehearsal files, or that cannot be read;
  - a PATH (other than a .dmg / .AppImage) or --unpacked folder holding no updater manifest at all: every release
    file is a build of this program and carries one (a missing manifest is not taken as "release").
A bare magic match inside unrelated compressed data is possible but rare; it still blocks the release until a
person looks (fail closed). Exit 2: a file or entry could not be opened or is too large (refused, fail closed).
Exit 0: clean. --report writes the result as JSON (asset sha256, entries scanned, findings, problems).

Standard library only, plus the repo's tools/models.py and tools/knownbuilds.py for the known values. Never runs or
writes anything it scans.
"""
import argparse, gzip, hashlib, io, json, marshal, os, re, struct, sys, tarfile, zipfile, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOLS = os.path.join(ROOT, "tools")

MAGIC = bytes.fromhex("e5c3bd81")                          # firmware wrapper magic (models.MAGIC)
IMAGE_UUID = bytes.fromhex("f94c6b7e11c5eb118282f74a0c0cef5b")   # Realtek image UUID (models.IMAGE_UUID)
HEADER_RE = re.compile(rb"\x0c.[\x81\x01]\x09\x93\x27", re.DOTALL)   # ic type, ctrl flag 0x0981 / 0x0901, id 0x2793
REFUSED_WORDS = ("rehearsal", "fakebleak", "fakering", "fakerun", "v1emu_ring", "h1_de5b_emu", "unicorn",
                 # the repo's other test-only helpers (interfaces2 section 1: "test only, never bundled")
                 "faketool", "window_shots", "mutate_runner", "mutate_ringupdate", "check_stockrebuild_real",
                 "c0lite_proto")
REFUSED_MODULES = ("emu",)                                 # whole name parts only (emu.py, tools/emu, x.emu)
TEST_GLOBS = (os.path.join(TOOLS, "test_*.py"), os.path.join(HERE, "test_*.py"))   # + the repo's own test files
CONTAINERS = (".dmg", ".appimage")                         # need --unpacked
MANIFEST_NAME = "updater_manifest.json"
RELEASE_FLAVOR = "release"
MAX_DEPTH = 8
MAX_ENTRY = 1 << 30                                        # 1 GiB per file or decompressed entry

# PyInstaller 6 CArchive (PyInstaller/archive/readers.py)
PYI_COOKIE_MAGIC = b"MEI\014\013\012\013\016"
PYI_COOKIE = struct.Struct("!8sIIii64s")
PYI_TOC = struct.Struct("!IIIIBc")
PYZ_MAGIC = b"PYZ\0"
ZIP_MAGIC = b"PK\x03\x04"
GZIP_MAGIC = b"\x1f\x8b"

EXIT_CLEAN, EXIT_FINDING, EXIT_REFUSED = 0, 1, 2


class Unreadable(Exception):
    """A file or entry that looks like an archive but cannot be opened: refused (exit 2)."""


def known_sha256():
    """Every known firmware sha256 (64 hex): file and in-flash values of every known build, the stock values and
    build.py PUBLISHED. Read from the repo's tools (no Bluetooth module is imported by them)."""
    if TOOLS not in sys.path:
        sys.path.insert(0, TOOLS)
    import knownbuilds, models                              # noqa: E402
    out = set()
    for builds in knownbuilds.KNOWN.values():
        for b in builds.values():
            for v in (b.file_sha256, b.inflash_sha256):
                if v:
                    out.add(v.lower())
    for m in models.MODELS.values():
        out.update({m.stock_file_sha256.lower(), m.stock_inflash_sha256.lower()})
    out.update(v.lower() for v in (knownbuilds.published_sha256(os.path.join(ROOT, "build.py")) or ()))
    assert models.MAGIC == MAGIC and models.IMAGE_UUID == IMAGE_UUID, "check_assets constants differ from models.py"
    return frozenset(out)


class Scan:
    """One run over one or more paths: findings, problems and a count of what was scanned."""

    def __init__(self, known):
        self.known = known
        self.findings = []                                  # (where, what)
        self.problems = []                                  # (where, what): could not open -> refused
        self.entries = 0
        self.manifests = 0                                  # updater manifests seen (any flavor)
        self.test_names = _repo_test_names()

    def find(self, where, what):
        self.findings.append((where, what))

    def problem(self, where, what):
        self.problems.append((where, what))

    # ---- content rules
    def content(self, where, data):
        """Scan one file or entry: byte patterns, sha256, then nested archives."""
        self.entries += 1
        if len(data) > MAX_ENTRY:
            self.problem(where, f"too large to scan ({len(data)} bytes)")
            return
        for pat, label in ((MAGIC, "firmware wrapper magic E5 C3 BD 81"), (IMAGE_UUID, "Realtek image UUID")):
            pos = data.find(pat)
            if pos >= 0:
                self.find(where, f"{label} at offset {pos:#x}")
        m = HEADER_RE.search(data)
        if m:
            self.find(where, f"Realtek header signature at offset {m.start():#x}")
        digest = hashlib.sha256(data).hexdigest()
        if digest in self.known:
            self.find(where, f"sha256 equals a known firmware value ({digest[:12]}...)")
        self.suspect(where, data)

    def suspect(self, where, data):
        """startcheck.firmware_suspect (M5) as a second opinion when it is ready; ours stays the rule."""
        fn = _startcheck_suspect()
        if fn is None:
            return
        try:
            why = fn(data)
        except NotImplementedError:
            return
        if why:
            self.find(where, f"startcheck.firmware_suspect: {why}")

    def name(self, where, name):
        """Name rules for a file or entry name (also PYZ module names)."""
        low = name.replace("\\", "/").lower()
        for w in REFUSED_WORDS:
            if w in low:
                self.find(where, f"refused name ({w}): {name}")
                return
        parts = re.split(r"[/.]", low)
        for w in REFUSED_MODULES + self.test_names:
            if w in parts:
                self.find(where, f"refused name ({w}): {name}")
                return

    def manifest(self, where, data):
        """Release rule for a bundled updater_manifest.json (section 6): flavor "release", no rehearsal files."""
        self.manifests += 1
        try:
            m = json.loads(data.decode("utf-8"))
            flavor = m.get("flavor")
        except (ValueError, UnicodeDecodeError, AttributeError):
            self.find(where, "the updater manifest cannot be read")
            return
        if flavor != RELEASE_FLAVOR:
            self.find(where, f"updater manifest flavor is {flavor!r}, not 'release'")
        if "rehearsal_files" in m:
            self.find(where, "the updater manifest lists rehearsal files")

    # ---- one blob (file content or archive entry)
    def blob(self, where, name, data, depth):
        self.name(where, name)
        if os.path.basename(name.replace("\\", "/")) == MANIFEST_NAME:
            self.manifest(where, data)
        self.content(where, data)
        if depth == 0 and name.lower().endswith(CONTAINERS):
            return                                          # judged by its --unpacked folder (see the top)
        if depth >= MAX_DEPTH:
            if _kind(name, data):
                self.problem(where, f"archives nested deeper than {MAX_DEPTH} levels")
            return
        try:
            kind = _kind(name, data)
            if kind == "zip":
                self.zip(where, data, depth)
            elif kind == "tar":
                self.tar(where, data, depth)
            elif kind == "pyz":
                self.pyz(where, data, depth)
            elif kind == "carchive":
                self.carchive(where, data, depth)
        except Unreadable as ex:
            self.problem(where, str(ex))

    def zip(self, where, data, depth):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if info.is_dir():
                        continue
                    if info.file_size > MAX_ENTRY:
                        raise Unreadable(f"zip entry too large: {info.filename}")
                    self.blob(f"{where}!{info.filename}", info.filename, z.read(info), depth + 1)
        except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError) as ex:
            raise Unreadable(f"cannot open as zip: {type(ex).__name__}: {ex}") from None

    def tar(self, where, data, depth):
        try:
            t = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
        except tarfile.TarError:
            if data.startswith(GZIP_MAGIC):                 # a plain .gz file: scan what it holds
                try:
                    inner = gzip.decompress(data)
                except (OSError, EOFError, zlib.error) as ex:
                    raise Unreadable(f"cannot open as gzip: {type(ex).__name__}: {ex}") from None
                self.blob(f"{where}!(gzip)", where.rsplit("!", 1)[-1].removesuffix(".gz"), inner, depth + 1)
                return
            raise Unreadable("cannot open as tar") from None
        try:
            with t:
                for member in t:
                    self.name(f"{where}!{member.name}", member.name)
                    if not member.isfile():
                        continue
                    if member.size > MAX_ENTRY:
                        raise Unreadable(f"tar entry too large: {member.name}")
                    f = t.extractfile(member)
                    self.blob(f"{where}!{member.name}", member.name, f.read(), depth + 1)
        except (tarfile.TarError, zlib.error, EOFError, OSError) as ex:
            raise Unreadable(f"cannot open as tar: {type(ex).__name__}: {ex}") from None

    def carchive(self, where, data, depth):
        for name, entry in carchive_entries(data):
            self.blob(f"{where}!{name}", name, entry, depth + 1)

    def pyz(self, where, data, depth):
        for name, entry in pyz_entries(data):
            self.blob(f"{where}!{name}", name, entry, depth + 1)

    # ---- paths
    def path(self, path, depth=0):
        if os.path.isdir(path):
            for top, dirs, files in os.walk(path):
                dirs.sort()
                for d in dirs:
                    self.name(os.path.join(top, d), os.path.relpath(os.path.join(top, d), path))
                for f in sorted(files):
                    full = os.path.join(top, f)
                    if os.path.islink(full):
                        self.name(full, f)
                        continue
                    self.file(full, os.path.relpath(full, path))
            return
        self.file(path, os.path.basename(path))

    def file(self, full, name):
        try:
            size = os.path.getsize(full)
            if size > MAX_ENTRY:
                self.problem(full, f"too large to scan ({size} bytes)")
                return
            with open(full, "rb") as f:
                data = f.read()
        except OSError as ex:
            self.problem(full, f"cannot read: {ex.strerror or ex}")
            return
        self.blob(full, name, data, 0)


def _repo_test_names():
    """Lower-case stems of the repo's own test files (test_models, test_packaging, ...), matched as whole name parts
    so a frozen or bundled copy of one of them is refused."""
    import glob
    out = set()
    for pattern in TEST_GLOBS:
        out.update(os.path.splitext(os.path.basename(p))[0].lower() for p in glob.glob(pattern))
    return tuple(sorted(out))


_SUSPECT = []


def _startcheck_suspect():
    """startcheck.firmware_suspect, or None when startcheck cannot be imported here."""
    if not _SUSPECT:
        fn = None
        try:
            if HERE not in sys.path:
                sys.path.insert(0, HERE)
            from ringupdater import startcheck                    # noqa: E402
            fn = startcheck.firmware_suspect
        except Exception:                                          # noqa: BLE001  (optional second opinion)
            fn = None
        _SUSPECT.append(fn)
    return _SUSPECT[0]


def _kind(name, data):
    """The archive kind to open, or None for plain content. A name that promises an archive but does not open is
    refused by the caller (fail closed)."""
    low = name.lower()
    if data[:4] in (ZIP_MAGIC, b"PK\x05\x06") or low.endswith((".zip", ".whl")):
        return "zip"
    if data.startswith(GZIP_MAGIC) or low.endswith((".tar.gz", ".tgz", ".tar", ".gz")) or _is_tar(data):
        return "tar"
    if data.startswith(PYZ_MAGIC):
        return "pyz"
    if PYI_COOKIE_MAGIC in data:
        return "carchive"
    return None


def _is_tar(data):
    return len(data) >= 512 and data[257:262] == b"ustar"


def carchive_entries(data):
    """(name, bytes) of every entry of a PyInstaller CArchive appended to `data` (one-file exe, onedir executable,
    a bare PKG). Unreadable when the cookie is present but no candidate parses (fail closed)."""
    last_error = "no cookie"
    pos = len(data)
    while True:
        pos = data.rfind(PYI_COOKIE_MAGIC, 0, pos)
        if pos < 0:
            raise Unreadable(f"PyInstaller archive marker found but the archive cannot be read ({last_error})")
        try:
            return _carchive_at(data, pos)
        except (struct.error, zlib.error, ValueError) as ex:
            last_error = f"{type(ex).__name__}: {ex}"


def _carchive_at(data, cookie_pos):
    if cookie_pos + PYI_COOKIE.size > len(data):
        raise ValueError("cookie cut off")
    _, pkg_len, toc_off, toc_len, _, _ = PYI_COOKIE.unpack_from(data, cookie_pos)
    start = cookie_pos + PYI_COOKIE.size - pkg_len
    if start < 0 or toc_off < 0 or toc_len < 0 or start + toc_off + toc_len > len(data):
        raise ValueError("lengths outside the file")
    out, p, end = [], start + toc_off, start + toc_off + toc_len
    while p < end:
        entry_len, d_off, d_len, u_len, flag, _ = PYI_TOC.unpack_from(data, p)
        if entry_len < PYI_TOC.size or p + entry_len > end:
            raise ValueError("bad table entry")
        name = data[p + PYI_TOC.size:p + entry_len].rstrip(b"\0").decode("utf-8", "replace")
        p += entry_len
        a = start + d_off
        if a < 0 or a + d_len > len(data):
            raise ValueError(f"entry outside the file: {name}")
        blob = data[a:a + d_len]
        if flag == 1:
            blob = zlib.decompress(blob)
            if len(blob) != u_len:
                raise ValueError(f"entry length differs after decompression: {name}")
        out.append((name, blob))
    return out


def pyz_entries(data):
    """(module name, decompressed code bytes) of a PyInstaller PYZ. The table is marshal data of the building
    Python: check_assets must run with the same Python version as the build (the workflows do)."""
    try:
        (toc_off,) = struct.unpack_from("!i", data, 8)
        toc = marshal.loads(data[toc_off:])
        items = toc.items() if isinstance(toc, dict) else toc
        out = []
        for name, value in items:
            typecode, off, length = value[-3:] if len(value) >= 3 else (None, *value)
            blob = zlib.decompress(data[off:off + length]) if length else b""
            out.append((f"{name}.pyc" if typecode != 1 else f"{name}/__init__.pyc", blob))
        return out
    except (struct.error, ValueError, EOFError, TypeError, zlib.error) as ex:
        raise Unreadable(f"cannot open as PYZ: {type(ex).__name__}: {ex}") from None


def _scan_one(scan, path, *, need_manifest):
    """Scan one PATH or --unpacked folder. A release file always carries the program's manifest: one without any is
    a finding (a missing manifest is never read as "release"; a .dmg / .AppImage is judged by its folder)."""
    before, problems = scan.manifests, len(scan.problems)
    scan.path(path)
    if need_manifest and scan.manifests == before and len(scan.problems) == problems:   # unreadable: refused already
        scan.find(path, f"no {MANIFEST_NAME} inside: not a release build of this program")


def run(paths, unpacked=(), *, known=None):
    """Scan `paths` (and the `unpacked` folders). Returns (code, Scan)."""
    scan = Scan(known_sha256() if known is None else known)
    containers = [p for p in paths if os.path.isfile(p) and p.lower().endswith(CONTAINERS)]
    if len(containers) > len(unpacked):
        for c in containers:
            scan.problem(c, "a .dmg or .AppImage cannot be opened here: give the folder it holds with --unpacked")
    for d in unpacked:
        if not os.path.isdir(d):
            scan.problem(d, "--unpacked must name a folder")
        else:
            _scan_one(scan, d, need_manifest=True)
    for p in paths:
        if not os.path.exists(p):
            scan.problem(p, "not found")
        else:
            _scan_one(scan, p, need_manifest=not (os.path.isfile(p) and p.lower().endswith(CONTAINERS)))
    code = EXIT_FINDING if scan.findings else EXIT_REFUSED if scan.problems else EXIT_CLEAN
    return code, scan


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def report(code, scan, paths, unpacked):
    assets = [{"name": os.path.basename(p), "sha256": sha256_file(p)} for p in paths if os.path.isfile(p)]
    return {"v": 1, "result": {EXIT_CLEAN: "clean", EXIT_FINDING: "finding", EXIT_REFUSED: "refused"}[code],
            "assets": assets, "unpacked": [os.path.basename(os.path.normpath(d)) for d in unpacked],
            "entries_scanned": scan.entries,
            "findings": [f"{os.path.basename(w) if os.path.isabs(w) else w}: {t}" for w, t in scan.findings],
            "problems": [f"{os.path.basename(w) if os.path.isabs(w) else w}: {t}" for w, t in scan.problems]}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Refuse a release file that holds firmware or test code.")
    ap.add_argument("paths", nargs="+", metavar="PATH")
    ap.add_argument("--unpacked", action="append", default=[], metavar="DIR",
                    help="the folder a given .dmg or .AppImage was packed from or is mounted at")
    ap.add_argument("--report", metavar="OUT.json", help="write the result as JSON")
    a = ap.parse_args(argv)
    code, scan = run(a.paths, a.unpacked)
    for w, t in scan.findings:
        print(f"FINDING {w}: {t}")
    for w, t in scan.problems:
        print(f"REFUSED {w}: {t}")
    print(f"check_assets: {scan.entries} files and entries scanned, {len(scan.findings)} findings, "
          f"{len(scan.problems)} problems: {'clean' if code == 0 else 'NOT clean'}")
    if a.report:
        with open(a.report, "w", encoding="utf-8", newline="\n") as f:
            json.dump(report(code, scan, a.paths, a.unpacked), f, indent=1, sort_keys=True)
            f.write("\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
