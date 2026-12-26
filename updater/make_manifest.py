"""make_manifest.py -- write the A3 bundle manifest (interfaces2 section 5) before PyInstaller runs.

    python -I -B updater/make_manifest.py --version 1.0.0 --commit <40 hex> --repo OWNER/REPO \
        --flavor release|rehearsal --out updater/build/updater_manifest.json

The file list comes from one place, startcheck.bundle_files(<repo>) (the same rules the program checks at start),
so the manifest the spec bundles and the check the program runs cannot drift apart. Each listed file is also
scanned with check_assets' content rules (no firmware bytes, no known firmware sha256) before it is hashed. The
output is deterministic: the same repo and arguments give the same bytes.

Exit 0 written; 1 a bundle rule failed (startcheck.BundleError, a firmware-looking file, a missing tool); 2 bad
arguments. Standard library only; never imports bleak.
"""
import argparse, hashlib, importlib.metadata, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (HERE, os.path.join(ROOT, "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

APP = "Colmi Ring Updater"
MANIFEST_V = 1
VERSION_RE = re.compile(r"\d+\.\d+\.\d+(?:[-.][0-9A-Za-z]+)*")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
REPO_RE = re.compile(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}")
FLAVORS = ("release", "rehearsal")
TOOLS_REPO = "colmi-ring-tools"
BLEAK_DIST = "bleak"
# Rehearsal flavor only (interfaces2 section 6): the fake transport and the emulator, bundled as data next to the
# release files and listed under "rehearsal_files" (never in "files"). A release manifest never has the key.
REHEARSAL_GLOBS = ("tools/fakebleak.py", "tools/fakering_*.py", "tools/emu.py", "tools/v1emu_ring.py",
                   "tools/h1_de5b_emu.py", "updater/rehearsal/*.py")


class ManifestError(Exception):
    """A rule failed; nothing is written."""


def _startcheck():
    from ringupdater import startcheck                       # noqa: E402  (M5; no Bluetooth import)
    return startcheck


def default_files(root):
    """(files, lazy_missing) by startcheck's rules. ManifestError when startcheck is not ready or a rule fails."""
    sc = _startcheck()
    try:
        files = sc.bundle_files(root)
        _, lazy = sc.tool_closure(root)
    except NotImplementedError:
        raise ManifestError("startcheck.bundle_files is not implemented yet (M5)") from None
    except sc.BundleError as ex:
        raise ManifestError(f"bundle rule: {ex}") from None
    return list(files), sorted(set(lazy))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _content_check(root, files, known):
    """No listed file may look like firmware (check_assets' rules, a second line behind startcheck's)."""
    import check_assets                                       # noqa: E402
    scan = check_assets.Scan(known)
    for rel in files:
        with open(os.path.join(root, *rel.split("/")), "rb") as f:
            scan.content(rel, f.read())
        scan.name(rel, rel)
    bad = scan.findings + scan.problems
    if bad:
        raise ManifestError("; ".join(f"{w}: {t}" for w, t in bad))


def rehearsal_files(root):
    """Sorted repo-relative paths of REHEARSAL_GLOBS that exist under `root`."""
    import glob
    out = set()
    for pattern in REHEARSAL_GLOBS:
        for path in glob.glob(os.path.join(root, *pattern.split("/"))):
            if os.path.isfile(path):
                out.add(os.path.relpath(path, root).replace(os.sep, "/"))
    return sorted(out)


def check_args(version, commit, repo, flavor):
    """ManifestError for a value the manifest cannot hold."""
    if not VERSION_RE.fullmatch(version or ""):
        raise ManifestError(f"version must look like 1.0.0: {version!r}")
    if not COMMIT_RE.fullmatch(commit or ""):
        raise ManifestError("commit must be 40 lower-case hex digits")
    if not REPO_RE.fullmatch(repo or ""):
        raise ManifestError(f"repo must be OWNER/REPO: {repo!r}")
    if flavor not in FLAVORS:
        raise ManifestError(f"flavor must be one of {FLAVORS}: {flavor!r}")


def build(root, *, version, commit, repo, flavor, python=None, bleak=None, files_fn=None, known=None):
    """The manifest dict for the repo at `root`. files_fn(root) -> (files, lazy_missing) defaults to startcheck's
    rules (tests pass a stand-in while startcheck is not ready); python / bleak default to this interpreter's."""
    check_args(version, commit, repo, flavor)
    files, lazy = (files_fn or default_files)(root)
    files = sorted(files)
    if len(set(files)) != len(files) or not files:
        raise ManifestError("the file list is empty or has duplicates")
    for rel in files:
        if "\\" in rel or rel.startswith("/") or ".." in rel.split("/"):
            raise ManifestError(f"not a repo-relative path: {rel!r}")
        if not os.path.isfile(os.path.join(root, *rel.split("/"))):
            raise ManifestError(f"missing: {rel}")
    if known is None:
        import check_assets                                   # noqa: E402
        known = check_assets.known_sha256()
    _content_check(root, files, known)
    if bleak is None:
        try:
            bleak = importlib.metadata.version(BLEAK_DIST)   # metadata only: bleak is not imported
        except importlib.metadata.PackageNotFoundError:
            raise ManifestError("bleak is not installed in this Python") from None
    owner = repo.split("/")[0]
    extra = {}
    if flavor == "rehearsal":
        rfiles = [r for r in rehearsal_files(root) if r not in files]
        if not rfiles:
            raise ManifestError("rehearsal flavor: none of the rehearsal files exist")
        extra["rehearsal_files"] = {rel: sha256_file(os.path.join(root, *rel.split("/"))) for rel in rfiles}
    return {**extra, "v": MANIFEST_V, "app": APP, "version": version, "commit": commit, "flavor": flavor,
            "python": python or "%d.%d.%d" % sys.version_info[:3], "bleak": bleak,
            "issues_url": f"https://github.com/{repo}/issues/new",
            "tools_url": f"https://github.com/{owner}/{TOOLS_REPO}",
            "files": {rel: sha256_file(os.path.join(root, *rel.split("/"))) for rel in files},
            "lazy_missing": sorted(lazy)}


def dumps(manifest):
    """The bytes written: sorted keys, two-space indent, LF, one trailing newline (deterministic)."""
    return (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def write(path, manifest):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(dumps(manifest))
    os.replace(tmp, path)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Write the updater's bundle manifest (A3).")
    ap.add_argument("--version", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--repo", required=True, help="OWNER/REPO of the GitHub repository")
    ap.add_argument("--flavor", required=True, choices=FLAVORS)
    ap.add_argument("--out", required=True, help="output file (the spec reads updater/build/updater_manifest.json)")
    ap.add_argument("--root", default=ROOT, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    try:
        m = build(os.path.abspath(a.root), version=a.version, commit=a.commit, repo=a.repo, flavor=a.flavor)
        write(a.out, m)
    except ManifestError as ex:
        print(f"make_manifest: refused: {ex}", file=sys.stderr)
        return 1
    print(f"make_manifest: {len(m['files'])} files, flavor {m['flavor']}, version {m['version']} -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
