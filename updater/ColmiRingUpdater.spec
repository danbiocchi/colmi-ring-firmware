# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 6.22 spec for Colmi Ring Updater (plan 6.1, interfaces2 sections 4-7).

    python updater/make_manifest.py --version V --commit SHA --repo OWNER/REPO --flavor release \
        --out updater/build/updater_manifest.json
    pyinstaller --noconfirm --clean updater/ColmiRingUpdater.spec

Environment (read here only, at build time; the program never reads them):
  COLMI_UPDATER_FLAVOR  unset or "release" (default) | "rehearsal" (M8, by hand, never in a release workflow);
                        any other value stops the build.
  COLMI_UPDATER_MODE    "onedir" (default) | "onefile" (Windows only).

What it makes:
  Windows  onefile: dist/ColmiRingUpdater.exe        onedir: dist/ColmiRingUpdater/ (zipped by the workflow)
  macOS    onedir + dist/Colmi Ring Updater.app (packed into a .dmg by the workflow)
  Linux    onedir: dist/ColmiRingUpdater/ (AppImage and .tar.gz by the workflow)
  rehearsal: the same with the name ColmiRingUpdater-REHEARSAL and its own entry script.

Tool modules (tools/*.py, build.py) are NOT frozen: they are bundled as data files with their repo-relative layout,
exactly the files the A3 manifest lists and hashes, and run from there (toolrun.dispatch, runpy). Their own module
names are excluded from the frozen archive; their standard-library and third-party imports are hidden imports
computed from the same files. Never bundled: unicorn, the emulator, every fake, test and mutation module, any
firmware file (the manifest's rules, checked again here). No Bluetooth module is imported by this spec.
"""
import ast
import hashlib
import json
import os
import sys

from PyInstaller.utils.hooks import collect_dynamic_libs, collect_submodules, copy_metadata

SPEC_DIR = os.path.abspath(SPECPATH)                             # noqa: F821  (PyInstaller global)
UPDATER = SPEC_DIR
ROOT = os.path.dirname(UPDATER)
TOOLS = os.path.join(ROOT, "tools")
MANIFEST_NAME = "updater_manifest.json"
MANIFEST = os.path.join(UPDATER, "build", MANIFEST_NAME)

APP_TITLE = "Colmi Ring Updater"
EXE_NAME = "ColmiRingUpdater"
BUNDLE_ID = "io.github.colmi-ring-firmware.updater"
MIN_MACOS = "11.0"                                               # A2 floor (macOS 11+)
BT_USAGE = ("Colmi Ring Updater uses Bluetooth to find your ring, read its firmware and install an update. "
            "It connects only to the ring you choose.")

FLAVORS = ("release", "rehearsal")
MODES = ("onedir", "onefile")

# Never in a release archive, frozen or as data (interfaces2 sections 5 and 6). Names are module names.
TEST_ONLY = ("fakebleak", "fakerun", "fakering_py", "fakering_emu", "fakering_ota", "fakering_r12_emu",
             "fakering_r12_ota", "emu", "v1emu_ring", "h1_de5b_emu", "c0lite_proto", "check_stockrebuild_real",
             "faketool", "fakerunner", "window_shots", "mutate_runner", "mutate_ringupdate", "rehearsal_main")
TEST_PREFIX = ("test_", "mutate_", "fakering_", "fake")
NEVER_PACKAGES = ("unicorn", "pytest", "_pytest", "capstone.tests")
REHEARSAL_ONLY = ("unicorn",)                                    # hidden import of the rehearsal flavor only
# unicorn loads its Arm part by name when an emulator starts, so PyInstaller cannot see it
REHEARSAL_HIDDEN = REHEARSAL_ONLY + ("unicorn.arm_const", "unicorn.unicorn_py3.arch.arm")


def system():
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    raise SystemExit(f"ColmiRingUpdater.spec: unsupported system {sys.platform!r}")


def flavor():
    """COLMI_UPDATER_FLAVOR: unset / "" / "release" -> release; "rehearsal"; anything else stops the build."""
    value = os.environ.get("COLMI_UPDATER_FLAVOR", "") or "release"
    if value not in FLAVORS:
        raise SystemExit(f"ColmiRingUpdater.spec: COLMI_UPDATER_FLAVOR must be unset, release or rehearsal, "
                         f"not {value!r}")
    return value


def mode(sysname):
    value = os.environ.get("COLMI_UPDATER_MODE", "") or "onedir"
    if value not in MODES:
        raise SystemExit(f"ColmiRingUpdater.spec: COLMI_UPDATER_MODE must be onedir or onefile, not {value!r}")
    if value == "onefile" and sysname != "windows":
        raise SystemExit("ColmiRingUpdater.spec: one-file builds are made on Windows only")
    return value


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_test_only(module):
    return module in TEST_ONLY or module.startswith(TEST_PREFIX)


def load_manifest(want_flavor):
    """The manifest make_manifest wrote; every file present with its sha256 (A3 at build time)."""
    if not os.path.isfile(MANIFEST):
        raise SystemExit(f"ColmiRingUpdater.spec: run updater/make_manifest.py first ({MANIFEST} is missing)")
    with open(MANIFEST, encoding="ascii") as f:
        m = json.load(f)
    if m.get("v") != 1 or m.get("flavor") != want_flavor:
        raise SystemExit(f"ColmiRingUpdater.spec: manifest flavor {m.get('flavor')!r} does not match the build "
                         f"flavor {want_flavor!r}")
    if want_flavor == "release" and "rehearsal_files" in m:
        raise SystemExit("ColmiRingUpdater.spec: a release manifest lists rehearsal files")
    files = dict(m["files"])
    files.update(m.get("rehearsal_files", {}) if want_flavor == "rehearsal" else {})
    for rel, digest in sorted(files.items()):
        parts = rel.split("/")
        if rel.startswith("/") or ".." in parts or "\\" in rel:
            raise SystemExit(f"ColmiRingUpdater.spec: bad manifest path {rel!r}")
        stem = os.path.splitext(parts[-1])[0]
        if want_flavor == "release" and rel.endswith(".py") and is_test_only(stem):
            raise SystemExit(f"ColmiRingUpdater.spec: a test-only module is listed: {rel}")
        if sha256_file(os.path.join(ROOT, *parts)) != digest:
            raise SystemExit(f"ColmiRingUpdater.spec: {rel} changed after make_manifest ran")
    return m, files


def imports_of(path):
    """Top-level module names imported anywhere in a file (also inside functions); relative imports skipped."""
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read(), path)
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            out.add(node.module)
            out.update(f"{node.module}.{a.name}" for a in node.names if a.name != "*")
    return out


def tool_modules(files):
    """Module names of the bundled tool sources (run from data, never frozen)."""
    return sorted({os.path.splitext(rel.split("/")[-1])[0] for rel in files if rel.endswith(".py")})


def hidden_imports(files, sysname, want_flavor):
    """Standard-library and third-party imports of the bundled tool sources, plus the system's bleak backend."""
    local = set(tool_modules(files)) | {os.path.splitext(n)[0] for n in os.listdir(TOOLS) if n.endswith(".py")}
    names = set()
    for rel in files:
        if rel.endswith(".py"):
            names |= imports_of(os.path.join(ROOT, *rel.split("/")))
    keep = set()
    for name in names:
        top = name.split(".")[0]
        if top in local or is_test_only(top) or top in NEVER_PACKAGES:
            continue
        keep.add(name)
    # from X import Y where Y is a name, not a module: PyInstaller warns and goes on; keep only real packages
    keep = {n for n in keep if not _is_attribute(n)}
    backend = {"windows": "winrt", "macos": "corebluetooth", "linux": "bluezdbus"}[sysname]
    keep |= set(collect_submodules(f"bleak.backends.{backend}"))
    keep |= {"bleak", "bleak.exc", f"bleak.backends.{backend}.client", f"bleak.backends.{backend}.scanner",
             "capstone", "tkinter", "tkinter.ttk", "importlib.metadata", "selftest"}
    if sysname == "windows":
        keep |= set(collect_submodules("winrt"))
    elif sysname == "macos":
        keep |= {"objc", "Foundation", "CoreBluetooth", "libdispatch"}
    else:
        keep |= set(collect_submodules("dbus_fast"))
    if want_flavor == "rehearsal":
        keep |= set(REHEARSAL_HIDDEN)
    return sorted(keep)


def _is_attribute(name):
    """True for "package.attr" entries (from X import attr) where attr is a name, not a submodule. Found without
    importing anything: only the top-level spec and its folders are looked at. Unknown -> False (kept; PyInstaller
    then warns about a missing hidden import, which is harmless)."""
    import importlib.util
    parts = name.split(".")
    if parts[-1][:1].isupper():
        return True                                              # a class or constant (from bleak import BleakClient)
    if len(parts) != 2:
        return False
    try:
        spec = importlib.util.find_spec(parts[0])
    except (ImportError, ValueError):
        return False
    if spec is None:
        return False
    if spec.submodule_search_locations is None:
        return True                                              # a plain module has no submodules
    for folder in spec.submodule_search_locations:
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for n in names:
            if n == parts[1] or n.split(".")[0] == parts[1]:
                return False
    return True


def excluded(files, want_flavor):
    """Module names PyInstaller must not freeze: every tool module (they run from the hashed data files), every
    test-only module and, in a release, unicorn and the test frameworks. bleak is frozen (children and the
    self-test import it); the window process keeps it out by its own import rules (interfaces2 2.1)."""
    names = set(tool_modules(files))
    names |= {os.path.splitext(n)[0] for n in os.listdir(TOOLS) if n.endswith(".py")}
    names |= set(TEST_ONLY)
    names |= {"pytest", "_pytest"}
    if want_flavor == "release":
        names |= set(NEVER_PACKAGES)
    else:
        names -= set(REHEARSAL_ONLY)
    return sorted(names)


def datas_for(files, manifest_path):
    """(source, destination folder) for every manifest file and the manifest itself at the bundle root."""
    out = [(os.path.join(ROOT, *rel.split("/")), "/".join(rel.split("/")[:-1]) or ".") for rel in sorted(files)]
    out.append((manifest_path, "."))
    return out


def check_frozen_set(analysis, files, want_flavor):
    """After analysis: no tool module, no test-only module and (release) no unicorn in the frozen archive."""
    bad_names = set(tool_modules(files)) | set(TEST_ONLY)
    if want_flavor == "release":
        bad_names |= set(NEVER_PACKAGES)
    leaked = sorted({entry[0] for entry in analysis.pure
                     if entry[0].split(".")[0] in bad_names or is_test_only(entry[0].split(".")[-1])})
    if leaked:
        raise SystemExit(f"ColmiRingUpdater.spec: modules that must not be frozen were collected: {leaked}")
    binaries = sorted({entry[0] for entry in analysis.binaries if "unicorn" in entry[0].lower()})
    if want_flavor == "release" and binaries:
        raise SystemExit(f"ColmiRingUpdater.spec: unicorn binaries were collected: {binaries}")


SYSTEM = system()
FLAVOR = flavor()
MODE = mode(SYSTEM)
MANIFEST_DATA, BUNDLED = load_manifest(FLAVOR)
NAME = EXE_NAME if FLAVOR == "release" else EXE_NAME + "-REHEARSAL"
TITLE = APP_TITLE if FLAVOR == "release" else APP_TITLE + " REHEARSAL"
ENTRY = (os.path.join(UPDATER, "ringupdater", "__main__.py") if FLAVOR == "release"
         else os.path.join(UPDATER, "rehearsal", "rehearsal_main.py"))
if not os.path.isfile(ENTRY):
    raise SystemExit(f"ColmiRingUpdater.spec: entry script missing: {ENTRY}")

datas = datas_for(BUNDLED, MANIFEST)
datas += copy_metadata("bleak")                                  # self-test: importlib.metadata.version("bleak")
binaries = collect_dynamic_libs("capstone")
if FLAVOR == "rehearsal":
    binaries += collect_dynamic_libs("unicorn")

a = Analysis(                                                    # noqa: F821  (PyInstaller global)
    [ENTRY],
    pathex=[UPDATER],                                            # ringupdater and selftest; never tools/
    binaries=binaries,
    datas=datas,
    hiddenimports=hidden_imports(BUNDLED, SYSTEM, FLAVOR),
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excluded(BUNDLED, FLAVOR),
    noarchive=False,
    optimize=0,
)
check_frozen_set(a, BUNDLED, FLAVOR)
pyz = PYZ(a.pure)                                                # noqa: F821

if MODE == "onefile":
    exe = EXE(                                                   # noqa: F821
        pyz, a.scripts, a.binaries, a.datas, [],
        name=NAME, debug=False, bootloader_ignore_signals=False, strip=False, upx=False,
        runtime_tmpdir=None, console=False, disable_windowed_traceback=False,
        argv_emulation=False, target_arch=None, codesign_identity=None, entitlements_file=None,
    )
else:
    exe = EXE(                                                   # noqa: F821
        pyz, a.scripts, [],
        exclude_binaries=True, name=NAME, debug=False, bootloader_ignore_signals=False, strip=False, upx=False,
        console=False, disable_windowed_traceback=False,
        argv_emulation=False, target_arch=None, codesign_identity=None, entitlements_file=None,
    )
    coll = COLLECT(                                              # noqa: F821
        exe, a.binaries, a.datas, strip=False, upx=False, upx_exclude=[], name=NAME,
    )
    if SYSTEM == "macos":
        app = BUNDLE(                                            # noqa: F821
            coll,
            name=f"{TITLE}.app",
            icon=None,
            bundle_identifier=BUNDLE_ID if FLAVOR == "release" else BUNDLE_ID + ".rehearsal",
            version=MANIFEST_DATA["version"],
            info_plist={
                "CFBundleDisplayName": TITLE,
                "CFBundleName": TITLE,
                "CFBundleShortVersionString": MANIFEST_DATA["version"],
                "CFBundleVersion": MANIFEST_DATA["version"],
                "LSMinimumSystemVersion": MIN_MACOS,
                "NSBluetoothAlwaysUsageDescription": BT_USAGE,
                "NSHighResolutionCapable": True,
            },
        )
