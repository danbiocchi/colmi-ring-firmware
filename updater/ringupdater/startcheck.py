"""startcheck.py -- the checks at program start (Appendix A, Start): A1 one copy per user (hostcheck.single_instance,
held by the entry for the window's lifetime), A2 system floor (hostcheck.os_floor), A3 the bundled builder, patch,
.s and reference files equal the build manifest (else details only), A4 the known-build table agrees with build.py
(knownbuilds.self_check; else details only), A5 an unchecked or cut-off update forces Check first (journal.scan),
A6 leftover work folders deleted. Also the bundle file rules shared with make_manifest.py (M7). No Bluetooth.
Owner: M5. Interfaces: scratch interfaces2.md sections 2.4 and 5.

A3 failing or A4 failing never blocks the details (identify, read only): it greys Install everywhere
(texts "grey.damaged"). A1 and A2 failing block the program (texts "blocked.*").
"""
import ast
import contextlib
import fnmatch
import glob
import hashlib
import json
import os
import re
import shutil
import sys
from dataclasses import dataclass

import knownbuilds                                          # tools/ is on sys.path (runner.py puts it there)
import models
import toolrun
from ringupdater import hostcheck, journal, records

MANIFEST_NAME = "updater_manifest.json"          # at the bundle root (frozen) / updater/build/ (source, optional)
MANIFEST_SOURCE = os.path.join("updater", "build", MANIFEST_NAME)
MANIFEST_VERSION = 1
FLAVORS = ("release", "rehearsal")
TEST_ONLY = ("fakebleak", "fakerun", "fakering_py", "fakering_emu", "fakering_ota", "fakering_r12_emu",
             "fakering_r12_ota", "emu", "v1emu_ring", "h1_de5b_emu", "c0lite_proto", "check_stockrebuild_real")
TEST_ONLY_PREFIX = ("test_", "mutate_", "fakering_")
DATA_DIRS = ("tools/patches",)                   # every file below, suffixes DATA_SUFFIXES only
DATA_SUFFIXES = (".patch", ".txt", ".md", ".s")      # .s: assembly text (a withdrawn draft under v1/)
DATA_FILES = ("tools/ref/p2_dispatch_trace.txt",)
ASM_GLOB = "tools/*.s"
# The rehearsal flavor's extra files (make_manifest.REHEARSAL_GLOBS; test_packaging pins the two lists equal): listed
# under the manifest's "rehearsal_files", never under "files". Only a rehearsal manifest may have them (section 6).
REHEARSAL_GLOBS = ("tools/fakebleak.py", "tools/fakering_*.py", "tools/emu.py", "tools/v1emu_ring.py",
                   "tools/h1_de5b_emu.py", "updater/rehearsal/*.py")
WINDOW_TOOLS = ("tools/models.py", "tools/toolrun.py", "tools/ringlink.py", "tools/knownbuilds.py",
                "tools/stockrebuild.py", "tools/fwbuild.py")   # imported by the window process itself (2.1)
NEVER_SUFFIXES = (".bin", ".hex", ".img", ".elf", ".zip")
NEVER_PARTS = ("data", "out", "rings", "docs", "firmware")
WORK_GRACE = 0                                   # seconds; A6 deletes every leftover work folder (no lock held)
HEADER_SIG = re.compile(rb"\x0c.[\x81\x01]\x09\x93\x27", re.S)
HEX64 = re.compile(r"[0-9a-f]{64}")


class BundleError(Exception):
    """The bundle file rules cannot be met (a TEST_ONLY module imported at module level, a "never" file, a data file
    with another suffix, a firmware-looking file). make_manifest exits 1 on it; startcheck reports A3."""


@dataclass(frozen=True)
class StartReport:
    """What the start found. blocked = a runner.Message (A1 / A2 / folder) or None; damaged = A3 / A4 problems
    (plain words; non-empty -> details only); journals = journal.JournalStatus list, most urgent first; cleaned /
    cleanup_failed = A6 counts; lazy_missing = TEST_ONLY modules reached only inside functions."""
    blocked: object
    damaged: tuple
    journals: tuple
    cleaned: int
    cleanup_failed: int
    info: object                                  # records.AppInfo


def bundle_root():
    """sys._MEIPASS when frozen, else the repo root (the folder holding build.py and tools/)."""
    return toolrun.repo_root()


def _message(text_id, **fields):
    from ringupdater import runner                          # lazy: runner imports this module
    return runner.Message(text_id, tuple(sorted(fields.items())))


@contextlib.contextmanager
def instance_lock(paths):
    """A1. hostcheck.single_instance(paths.root) (context manager held by the entry for the window's lifetime);
    HostError("A1") -> blocked.a1_running when another copy holds it, blocked.a1_lock when it cannot be taken.
    Yields None when the lock is held, else the blocked runner.Message (the entry shows the blocked window)."""
    try:
        cm = hostcheck.single_instance(paths.root)                                             # A1
        cm.__enter__()
    except hostcheck.HostError as ex:
        yield _message("blocked.a1_running" if "already open" in ex.text else "blocked.a1_lock")
        return
    try:
        yield None
    finally:
        cm.__exit__(None, None, None)


# ------------------------------------------------------------------------------------------ A3 bundle rules
def _test_only(name):
    return name in TEST_ONLY or name.startswith(TEST_ONLY_PREFIX)


def _imports(path):
    """[(module top name, lazy)] of every import statement in a file; lazy = inside a function."""
    with open(path, "rb") as f:
        tree = ast.parse(f.read(), filename=path)
    out = []

    def walk(node, lazy):
        for child in ast.iter_child_nodes(node):
            inner = lazy or isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
            if isinstance(child, ast.Import):
                out.extend((a.name.split(".")[0], lazy) for a in child.names)
            elif isinstance(child, ast.ImportFrom) and child.level == 0 and child.module:
                out.append((child.module.split(".")[0], lazy))
            walk(child, inner)
    walk(tree, False)
    return out


def tool_closure(root):
    """A3 rules, code part: the repo-relative .py files the tools need: every toolrun.TOOLS path and WINDOW_TOOLS
    (the tools modules the window process imports; test_startcheck proves the list) plus the closure of
    their imports (ast over every import statement, also inside functions) restricted to modules that exist as
    <root>/tools/<name>.py. Returns (files, lazy_missing): a TEST_ONLY module reached only inside a function goes to
    lazy_missing (never bundled); one reached at module level raises BundleError."""
    files, lazy_missing, todo = set(), set(), []
    for rel in tuple(toolrun.TOOLS.values()) + WINDOW_TOOLS:
        if not os.path.isfile(os.path.join(root, *rel.split("/"))):
            raise BundleError(f"a tool is missing: {rel}")
        todo.append(rel)
    while todo:
        rel = todo.pop()
        if rel in files:
            continue
        files.add(rel)
        for name, lazy in _imports(os.path.join(root, *rel.split("/"))):
            if not os.path.isfile(os.path.join(root, "tools", name + ".py")):
                continue
            if _test_only(name):
                if not lazy:
                    raise BundleError(f"{rel} imports the test-only module {name} at module level")
                lazy_missing.add(name)
                continue
            todo.append(f"tools/{name}.py")
    return sorted(files), sorted(lazy_missing)


def _never(rel):
    parts = [x.lower() for x in rel.split("/")]
    if rel.lower().endswith(NEVER_SUFFIXES):
        return "a firmware-type file"
    if any(x in NEVER_PARTS for x in parts[:-1]):
        return "a file inside a folder the program never bundles"
    return None


def bundle_files(root):
    """A3 rules: sorted repo-relative paths (forward slashes) of everything the program bundles besides frozen
    modules: tool_closure(root) files, every file under DATA_DIRS (DATA_SUFFIXES only), DATA_FILES and ASM_GLOB.
    BundleError for a NEVER_SUFFIXES file, a path with a NEVER_PARTS folder, a data file with another suffix, or a
    file firmware_suspect() flags."""
    out = set(tool_closure(root)[0])
    for d in DATA_DIRS:
        base = os.path.join(root, *d.split("/"))
        for folder, _dirs, names in os.walk(base):
            for n in names:
                rel = os.path.relpath(os.path.join(folder, n), root).replace("\\", "/")
                if not n.lower().endswith(DATA_SUFFIXES):
                    raise BundleError(f"{rel}: a data file with a suffix the program never bundles")
                out.add(rel)
    for rel in DATA_FILES:
        if os.path.isfile(os.path.join(root, *rel.split("/"))):
            out.add(rel)
    for path in glob.glob(os.path.join(root, *ASM_GLOB.split("/"))):
        out.add(os.path.relpath(path, root).replace("\\", "/"))
    for rel in sorted(out):
        why = _never(rel)
        if why:
            raise BundleError(f"{rel}: {why}")
        with open(os.path.join(root, *rel.split("/")), "rb") as f:
            why = firmware_suspect(f.read())
        if why:
            raise BundleError(f"{rel}: {why}")
    return sorted(out)


def _known_sha256():
    vals = set()
    for builds in knownbuilds.KNOWN.values():
        for b in builds.values():
            vals.update(v for v in (b.file_sha256, b.inflash_sha256) if v)
    for m in models.MODELS.values():
        vals.update((m.stock_file_sha256, m.stock_inflash_sha256))
    return vals


def firmware_suspect(data):
    """Why `data` (bytes) may hold firmware, or None: the wrapper magic E5 C3 BD 81 anywhere, the Realtek image UUID
    (models.IMAGE_UUID) anywhere, the header signature 0C ?? (81|01) 09 93 27, or a sha256 equal to a known build's
    file or in-flash value (knownbuilds.KNOWN, models stock values). Shared with check_assets.py (M7)."""
    data = bytes(data)
    if models.MAGIC in data:
        return "it holds the firmware wrapper magic"
    if models.IMAGE_UUID in data:
        return "it holds the Realtek image UUID"
    if HEADER_SIG.search(data):
        return "it holds an image header signature"
    if hashlib.sha256(data).hexdigest() in _known_sha256():
        return "it is a known firmware image"
    return None


def load_manifest(root):
    """The parsed manifest at <root>/updater_manifest.json (frozen) or <root>/updater/build/updater_manifest.json
    (source), or None when absent. ValueError when it exists but is not a v1 manifest."""
    path = os.path.join(root, MANIFEST_NAME) if toolrun.frozen() else os.path.join(root, MANIFEST_SOURCE)
    try:
        with open(path, encoding="utf-8") as f:
            m = json.loads(f.read(1 << 22))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, UnicodeError) as ex:
        raise ValueError(f"the manifest cannot be read ({type(ex).__name__})") from None
    if not isinstance(m, dict) or m.get("v") != MANIFEST_VERSION or not isinstance(m.get("files"), dict):
        raise ValueError("the manifest is not a version 1 manifest")
    return m


def _sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _rehearsal_path(rel):
    """True if `rel` is a path REHEARSAL_GLOBS names (a "*" never crosses a folder)."""
    parts = rel.split("/") if isinstance(rel, str) else []
    for pattern in REHEARSAL_GLOBS:
        pp = pattern.split("/")
        if len(pp) == len(parts) and all(fnmatch.fnmatchcase(x, y) for x, y in zip(parts, pp)):
            return True
    return False


def _rehearsal_problems(root, manifest, listed):
    """(problems, accepted paths) for the manifest's "rehearsal_files" (section 6). A release manifest must not have
    the key; a rehearsal manifest must, and each of its files must be a REHEARSAL_GLOBS path outside "files" whose
    sha256 matches."""
    flavor, extra = manifest.get("flavor"), manifest.get("rehearsal_files")
    if extra is None:
        return (["a rehearsal manifest lists no rehearsal files"] if flavor == "rehearsal" else []), set()
    if flavor != "rehearsal":
        return ["the manifest of this copy lists rehearsal files"], set()
    if not isinstance(extra, dict) or not extra:
        return ["the manifest's rehearsal file list cannot be read"], set()
    probs, accepted = [], set()
    for rel, want in sorted(extra.items()):
        if rel in listed or not _rehearsal_path(rel):
            probs.append(f"the manifest lists a rehearsal file it may not list: {rel}")
            continue
        path = os.path.join(root, *rel.split("/"))
        try:
            ok = isinstance(want, str) and HEX64.fullmatch(want) and _sha_file(path) == want
        except OSError:
            ok = False
        if not ok:
            probs.append(f"a file differs from the manifest: {rel}")
            continue
        accepted.add(rel)
    return probs, accepted


def verify_bundle(root, manifest=None):
    """A3. [] when the bundle is whole, else plain-word problems. With a manifest: v 1, flavor in FLAVORS, its file
    set equals bundle_files(root), every sha256 matches, no .py under <root>/tools outside the set (frozen only: a
    source checkout holds the tests). The rehearsal flavor's "rehearsal_files" (and only that flavor's) are hash-checked
    and allowed under tools/ too (_rehearsal_problems). Without one (source checkout only; frozen without a manifest is
    a problem): every bundle_files(root) file is present and the rules hold."""
    frozen = toolrun.frozen()
    if manifest is None:
        try:
            manifest = load_manifest(root)
        except ValueError as ex:
            return [str(ex)]
    try:
        files = bundle_files(root)
    except (BundleError, OSError, SyntaxError) as ex:
        return [f"the program's files break a bundle rule: {ex}"]
    if manifest is None:
        if frozen:
            return ["the program's file list (manifest) is missing"]
        return []
    probs = []
    if manifest.get("v") != MANIFEST_VERSION:
        probs.append("the manifest has an unknown version")
    if manifest.get("flavor") not in FLAVORS:
        probs.append("the manifest names an unknown flavor")
    listed = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
    missing, extra = sorted(set(files) - set(listed)), sorted(set(listed) - set(files))
    if missing:
        probs.append(f"{len(missing)} file(s) are not in the manifest")
    if extra:
        probs.append(f"{len(extra)} file(s) of the manifest are missing")
    for rel in sorted(set(files) & set(listed)):
        want = listed[rel]
        try:
            ok = isinstance(want, str) and HEX64.fullmatch(want) and _sha_file(os.path.join(root, *rel.split("/"))) == want
        except OSError:
            ok = False
        if not ok:
            probs.append(f"a file differs from the manifest: {rel}")
    more, accepted = _rehearsal_problems(root, manifest, listed)
    probs += more
    if frozen:
        tools = os.path.join(root, "tools")
        allowed = set(files) | accepted
        for path in glob.glob(os.path.join(tools, "**", "*.py"), recursive=True):
            rel = os.path.relpath(path, root).replace("\\", "/")
            if rel not in allowed:
                probs.append(f"an extra program file: {rel}")
    return probs


# ------------------------------------------------------------------------------------------ A6 and the start
def cleanup_work(paths, journals):
    """A6. Delete every folder in paths.work_dir unless a journal lock is held (journals with cls "busy": an install
    child may still read target.bin). Returns (deleted, failed); a failure never blocks the program."""
    if any(j.cls == "busy" for j in journals):
        return 0, 0
    try:
        names = os.listdir(paths.work_dir)
    except OSError:
        return 0, 0
    deleted = failed = 0
    for n in names:
        path = os.path.join(paths.work_dir, n)
        try:
            if os.path.isdir(path) and not records._is_link(path):
                shutil.rmtree(path)
            else:
                os.remove(path)
            deleted += 1
        except OSError:
            failed += 1
    return deleted, failed


def run(paths, *, system_name=None):
    """A2, A3, A4, A5, A6 in this order (A1 is held by the entry) plus records.prune_records. Returns StartReport.
    A2 floor not met -> blocked.a2_floor with hostcheck's need / found; A3 verify_bundle problems and A4 any
    exception from knownbuilds.self_check(build_py=<root>/build.py) -> damaged; A5 journal.scan."""
    root = bundle_root()
    info = records.app_info(root)
    floor = hostcheck.os_floor(system_name)                                                     # A2
    if not floor.ok:
        return StartReport(_message("blocked.a2_floor", need=floor.need, found=floor.found), (), (), 0, 0, info)
    damaged = list(verify_bundle(root))                                                         # A3
    try:
        knownbuilds.self_check(build_py=os.path.join(root, "build.py"))                        # A4
    except Exception as ex:                                 # any doubt about the table: details only
        damaged.append(f"the known-build table does not agree with build.py ({type(ex).__name__})")
    journals = tuple(journal.scan(paths))                                                       # A5
    cleaned, failed = cleanup_work(paths, journals)                                             # A6
    records.prune_records(paths)
    return StartReport(None, tuple(damaged), journals, cleaned, failed, info)
