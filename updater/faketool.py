"""faketool.py -- TEST ONLY, never bundled. Helpers for the runner tests (M5): no Bluetooth, no firmware, no vendor
bytes. Every image here is synthetic (fakering_py.synthetic_image).

1. A synthetic known-build table: one synthetic image per exact build of knownbuilds.KNOWN, the text slot moved into
   the synthetic payload, the same keys, labels, DIS strings, offered and proven flags as the real table. install()
   puts it in place of knownbuilds.KNOWN / TEXT_SLOTS (and stand-ins for stockrebuild.stock_from_ring /
   revert_to_stock that walk the same parent links) in the process that calls it.

2. Child launchers (the test replaces toolrun.command so the runner's children start as these):
     faketool.py ring WORLD.json TOOL ARGS...   the REAL ringcheck.py / ringupdate.py against fakebleak + PyRing
                                                (tools/fakerun.build_world), with the synthetic table; the ring's
                                                flash, OTA state and DIS string are saved back into WORLD.json, so
                                                pre-read, install and check see one ring across processes.
     faketool.py build WORLD.json ARGS...        stands in for build.py (real builds need the vendor files): checks
                                                the synthetic stock file (E1), writes the synthetic images, prints
                                                build.py's events.
     faketool.py script SCRIPT.json TOOL ARGS... a scripted child: validates the session line, prints the given
                                                events, writes the given files, exits with the given code.
"""
import hashlib
import json
import os
import runpy
import struct
import sys
from types import MappingProxyType

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("M5_REPO_ROOT") or os.path.dirname(HERE)   # mutate_runner: a copy
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)
if HERE not in sys.path:
    sys.path.insert(1, HERE)

import fakebleak                                            # noqa: E402  (before any tool module)

fakebleak.install()
import models                                               # noqa: E402
import ringlink                                             # noqa: E402

SLOT_OFF = 0x800                                            # payload offset of the synthetic text slot
PAYLOAD = 0x2400                                            # wrapper + header + payload >= TOTAL_MIN
SEG7 = {" ": 0x00, "-": 0x40, "_": 0x08, "0": 0x3F, "1": 0x06, "2": 0x5B, "3": 0x4F, "4": 0x66, "5": 0x6D,
        "6": 0x7D, "7": 0x07, "8": 0x7F, "9": 0x6F, "A": 0x77, "b": 0x7C, "C": 0x39, "c": 0x58, "d": 0x5E,
        "E": 0x79, "F": 0x71, "G": 0x3D, "H": 0x76, "h": 0x74, "I": 0x30, "i": 0x10, "J": 0x1E, "L": 0x38,
        "n": 0x54, "O": 0x3F, "o": 0x5C, "P": 0x73, "q": 0x67, "r": 0x50, "S": 0x6D, "t": 0x78, "U": 0x3E,
        "u": 0x1C, "y": 0x6E}
BUILD_FILES = {"h1": "r09/h1.bin", "1.0": "r09/v10.bin", "1.1": "r09/v11.bin", "named": "r09/named.bin",
               "r12h1": "r12/r12h1.bin", "r12g2": "r12/r12g2.bin"}
_LAZY = {}


def __getattr__(name):
    """FILES, KNOWN, SLOTS, REAL_KNOWN, REAL_SLOTS and the tool modules load on first use (scripted children stay
    light)."""
    if name in ("FILES", "KNOWN", "SLOTS", "REAL_KNOWN", "REAL_SLOTS", "fakering_py", "fwbuild", "knownbuilds",
                "stockrebuild"):
        _load()
        return _LAZY[name]
    raise AttributeError(name)


def _load():
    if _LAZY:
        return
    import fakering_py
    import fwbuild
    import knownbuilds
    import stockrebuild
    _LAZY.update(fakering_py=fakering_py, fwbuild=fwbuild, knownbuilds=knownbuilds, stockrebuild=stockrebuild,
                 REAL_KNOWN=knownbuilds.KNOWN, REAL_SLOTS=knownbuilds.TEXT_SLOTS)
    files, known, slots = _table()
    _LAZY.update(FILES=files, KNOWN=known, SLOTS=slots)


def sha(b):
    return hashlib.sha256(bytes(b)).hexdigest()


def inflash_of(f):
    body = bytearray(f[models.WRAP:])
    body[models.CTRL_FLAG_OFF] &= ~models.NOT_READY & 0xFF
    return bytes(body)


def put_slot(file_bytes, text):
    """`file_bytes` with `text` at the synthetic slot; digest, wrapper length and sum recomputed."""
    import fwbuild
    img = fwbuild.Image(file_bytes)
    pay = bytearray(img.payload)
    pay[SLOT_OFF:SLOT_OFF + len(text)] = text
    img.payload = bytes(pay)
    img.recompute()
    return img.build()


def slot_bytes(model, text):
    """The slot value for a name (R09) or greeting (R12), as the builders make it."""
    if model == "r09":
        return text.encode("ascii").ljust(16, b"\0")
    cells = []
    for ch in text:
        cells.append(next(SEG7[c] for c in (ch, ch.upper(), ch.lower()) if c in SEG7))
    return bytes(4) + bytes(cells) + bytes(16 - len(cells)) + bytes(5)


def _table():
    import fakering_py
    import knownbuilds
    REAL_KNOWN, REAL_SLOTS = _LAZY["REAL_KNOWN"], _LAZY["REAL_SLOTS"]
    files, known, slots = {}, {}, {}
    for mi, model in enumerate(("r09", "r12")):
        real_slot = REAL_SLOTS[model]
        slots[model] = knownbuilds.TextSlot(model, real_slot.kind, models.EXE_BASE + SLOT_OFF, real_slot.default)
        files[model], builds = {}, {}
        for i, (k, b) in enumerate(REAL_KNOWN[model].items()):
            if b.text is not None:
                continue
            f = fakering_py.synthetic_image(model, PAYLOAD, seed=1 + i + 20 * mi)
            f = put_slot(f, real_slot.default)
            files[model][k] = f
            inf = inflash_of(f)
            builds[k] = knownbuilds.Build(model, k, b.label, sha(f), sha(inf),
                                          bytes(inf[models.DIGEST_OFF:models.DIGEST_OFF + 32]).hex(),
                                          models.IMAGE_BASE + len(inf), b.dis_firmware, b.proven_receiver, b.offered,
                                          b.parent)
        for k, b in REAL_KNOWN[model].items():
            if b.text is not None:
                builds[k] = knownbuilds.Build(model, k, b.label, None, None, None, builds[b.parent].end,
                                              b.dis_firmware, b.proven_receiver, b.offered, b.parent, b.text)
        known[model] = MappingProxyType(builds)
    return files, MappingProxyType(known), MappingProxyType(slots)


def family_file(model, family, text):
    KNOWN, FILES = __getattr__("KNOWN"), __getattr__("FILES")
    """The synthetic file of a family build (v11-named / r12g2-text) with this text."""
    parent = KNOWN[model][family].parent
    return put_slot(FILES[model][parent], slot_bytes(model, text))


def target_file(model, key, text=None):
    KNOWN, FILES = __getattr__("KNOWN"), __getattr__("FILES")
    if KNOWN[model][key].text is not None:
        return family_file(model, key, text)
    return FILES[model][key]


def chain_of(model, key):
    KNOWN, FILES = __getattr__("KNOWN"), __getattr__("FILES")
    out = [key]
    while out[-1] != "stock":
        out.append(KNOWN[model][out[-1]].parent)
    return tuple(out)


def fake_stock_from_ring(model, inflash):
    import knownbuilds
    import stockrebuild
    FILES = __getattr__("FILES")
    m = knownbuilds.identify(model, bytes(inflash))
    if m is None:
        raise stockrebuild.StockError("identify", "the running build is not recognised")
    return FILES[model]["stock"], chain_of(model, m.build.key)


def fake_revert_to_stock(model, inflash):
    import knownbuilds
    import stockrebuild
    FILES = __getattr__("FILES")
    m = knownbuilds.identify(model, bytes(inflash))
    if m is None:
        raise stockrebuild.StockError("identify", "the running build is not recognised")
    return inflash_of(FILES[model]["stock"]), chain_of(model, m.build.key)


def install(kb=None, sr=None):
    """Put the synthetic table in place in this process. Returns an undo function."""
    _load()
    kb = kb or _LAZY["knownbuilds"]
    sr = sr or _LAZY["stockrebuild"]
    KNOWN, SLOTS = _LAZY["KNOWN"], _LAZY["SLOTS"]
    saved = (kb.KNOWN, kb.TEXT_SLOTS, sr.stock_from_ring, sr.revert_to_stock)
    kb.KNOWN, kb.TEXT_SLOTS = KNOWN, SLOTS
    sr.stock_from_ring, sr.revert_to_stock = fake_stock_from_ring, fake_revert_to_stock

    def undo():
        kb.KNOWN, kb.TEXT_SLOTS, sr.stock_from_ring, sr.revert_to_stock = saved
    return undo


# ------------------------------------------------------------------------------------------ worlds
def ring_spec(folder, model, build="stock", *, name=None, address="AA:BB:CC:DD:EE:01", text=None, battery=(84, True),
              firmware=None, hardware=None, faults=(), rssi=-50, mtu=247, firmware_after=None, tag="ring"):
    """One ring of a world file: its in-flash image written to `folder` (synthetic)."""
    f = target_file(model, build, text)
    path = os.path.join(folder, f"{tag}-{model}-{address[-2:]}.flash")
    with open(path, "wb") as fh:
        fh.write(inflash_of(f))
    m = models.MODELS[model]
    KNOWN = __getattr__("KNOWN")
    key = address.replace(":", "")[-4:].upper()
    spec = {"model": model, "inflash": path, "hardware": hardware or m.hardware,
            "firmware": firmware or KNOWN[model][build].dis_firmware,
            "name": name or (f"R09_{key}" if model == "r09" else f"R12_{key}"), "address": address, "rssi": rssi,
            "battery": list(battery), "faults": [list(x) for x in faults], "mtu": mtu,
            "firmware_after": firmware_after}
    if model == "r09":
        spec["manufacturer_data"] = {str(models.R09.adv_company): (models.R09.adv_prefix + bytes.fromhex(
            address.replace(":", ""))).hex()}
    return spec


def write_world(path, rings, system="windows", **extra):
    spec = {"system": system, "rings": rings, "state_out": None}
    spec.update(extra)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(spec, f)


def read_world(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _save_world(path, spec, world, rings):
    for r, s in zip(rings, spec["rings"]):
        with open(s["inflash"], "wb") as fh:
            fh.write(r.app_image())
        s["faults"] = [f for f in s.get("faults", []) if f[0] != "state"]
        if r.state:
            s["faults"].append(["state", r.state, r.written])
        s["firmware"] = r.firmware
        if s.get("firmware_after") and r.firmware == s["firmware_after"]:
            s["firmware_after"] = None
        s.setdefault("boots", []).extend([list(map(str, b)) for b in r.boots])
        s.setdefault("ota_log", []).extend([str(x[0]) for x in r.log][-50:])
    spec.setdefault("contacts", []).extend([list(map(str, x)) for x in world.log])
    spec["violations"] = list(spec.get("violations", [])) + [str(v) for v in fakebleak.VIOLATIONS]
    spec["traps"] = list(spec.get("traps", [])) + [str(t) for t in fakebleak.TRAPS]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(spec, f)


def _crash_hook(spec, world_path):
    """World options for the install child: "crash_after_journal": n -> it ends at once (os._exit 9) after its n-th
    journal save (used once); "snapshots": folder -> a copy of the journal after every save (crash points)."""
    n = spec.get("crash_after_journal")
    snaps = spec.get("snapshots")
    if not n and not snaps:
        return
    real = ringlink.journal_save
    count = [0]

    def save(path, record):
        real(path, record)
        count[0] += 1
        if snaps:
            k = len(os.listdir(snaps))
            with open(path, "rb") as a, open(os.path.join(snaps, f"{k:03d}-child.json"), "wb") as b:
                b.write(a.read())
        if n and count[0] >= n:
            again = read_world(world_path)
            again.pop("crash_after_journal", None)
            with open(world_path, "w", encoding="utf-8") as f:
                json.dump(again, f)
            os._exit(9)
    ringlink.journal_save = save


def run_ring(world_path, tool, args):
    from fakerun import build_world                         # noqa: E402
    spec = read_world(world_path)
    once = spec.pop("once", {})
    mine = once.pop(tool, None)
    if mine:
        for i, r in enumerate(spec["rings"]):
            r.setdefault("faults", [])
            r["faults_saved"] = list(r["faults"])
            r["faults"] = r["faults"] + [list(x) for x in mine.get(str(i), [])]
    spec["once"] = once
    world, rings = build_world(spec)
    for r in spec["rings"]:
        if "faults_saved" in r:
            r["faults"] = r.pop("faults_saved")
    fakebleak.install(world)
    install()
    with open(world_path, "w", encoding="utf-8") as f:
        json.dump(spec, f)
    if tool == "ringupdate":
        _crash_hook(spec, world_path)
    sys.argv = [os.path.join(TOOLS, tool + ".py")] + list(args)
    code = 0
    try:
        runpy.run_path(sys.argv[0], run_name="__main__")
    except SystemExit as ex:
        code = ex.code if isinstance(ex.code, int) else (0 if ex.code is None else 1)
    finally:
        try:
            spec2 = read_world(world_path)
            spec["once"] = spec2.get("once", {})
            if "crash_after_journal" not in spec2:
                spec.pop("crash_after_journal", None)
        except (OSError, ValueError):
            pass
        _save_world(world_path, spec, world, rings)
    try:
        fakebleak.assert_clean()
    except AssertionError as ex:
        sys.stderr.write(f"faketool: {ex}\n")
        return 3
    return code


# ------------------------------------------------------------------------------------------ the fake build.py
def _emit(ev):
    ev.setdefault("t", 0.0)
    sys.stdout.write(json.dumps(ev) + "\n")
    sys.stdout.flush()


def run_build(world_path, args):
    """build.py MODEL --stock S [--name=T | --greeting=T] --out DIR --events, with synthetic images."""
    spec = read_world(world_path) if world_path and os.path.isfile(world_path) else {}
    opts = spec.get("build", {})
    model = args[0]
    stock = args[args.index("--stock") + 1]
    out = args[args.index("--out") + 1]
    name = next((a.split("=", 1)[1] for a in args if a.startswith("--name=")), None)
    greeting = next((a.split("=", 1)[1] for a in args if a.startswith("--greeting=")), None)
    KNOWN = __getattr__("KNOWN")
    _emit({"type": "hello", "tool": "build.py", "version": 1, "protocol": ringlink.PROTOCOL, "kind": "build",
           "model": model})
    with open(stock, "rb") as f:
        data = f.read()
    if sha(data) != KNOWN[model]["stock"].file_sha256:                                  # E1
        _emit({"type": "refused", "code": "E1", "kind": "stock", "text": "not the stock file"})
        _emit({"type": "exit", "code": 1, "name": "refused"})
        return 1
    if opts.get("refuse"):
        _emit({"type": "refused", "code": opts["refuse"][0], "kind": opts["refuse"][1], "text": "refused"})
        _emit({"type": "exit", "code": 1, "name": "refused"})
        return 1
    steps = [("h1", "h1"), ("1.0", "v10"), ("1.1", "v11")] if model == "r09" else [("r12h1", "r12h1")]
    if name is not None:
        steps.append(("named", "v11-named"))
    if greeting is not None:
        steps.append(("r12g2", "r12g2" if greeting == models.GREETING_DEFAULT else "r12g2-text"))
    flip = opts.get("flip_out2") and os.path.basename(out) == "out2"
    for step, key in steps:
        _emit({"type": "step", "name": step})
        text = name if key == "v11-named" else greeting
        f = bytearray(target_file(model, key, text))
        if opts.get("corrupt") == step or flip and key in ("v11-named", "r12g2-text"):
            f[0x200] ^= 1
        path = os.path.join(out, *BUILD_FILES[step].split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(f)
        exact = KNOWN[model][key].text is None
        pub = ("match" if sha(f) == KNOWN[model][key].file_sha256 else "differs") if exact else "none"
        _emit({"type": "built", "step": step, "file": BUILD_FILES[step], "sha256": sha(f),
               "inflash_sha256": sha(inflash_of(bytes(f))), "published": pub})
    _emit({"type": "exit", "code": 0, "name": "ok"})
    return 0


# ------------------------------------------------------------------------------------------ the scripted child
def run_script(script_path, tool, args):
    with open(script_path, encoding="utf-8") as f:
        script = json.load(f)
    s = None
    if tool in ("ringcheck", "ringupdate"):
        try:
            s = ringlink.read_session(sys.stdin, tool)
        except ringlink.Refused as ex:
            _emit({"type": "hello", "tool": tool, "version": 1, "protocol": 1, "kind": None, "model": None})
            _emit({"type": "refused", "code": "args", "kind": "session", "text": ex.text})
            _emit({"type": "exit", "code": 2, "name": "args"})
            return 2
        kind = s["kind"]
    else:
        kind = "build"
    queue_ = script.get(kind) or []
    used = script.setdefault("used", {}).get(kind, 0)
    entry = queue_[min(used, len(queue_) - 1)] if queue_ else {"code": 0}
    script["used"][kind] = used + 1
    script.setdefault("sessions", []).append(s)
    with open(script_path, "w", encoding="utf-8") as f:
        json.dump(script, f)
    if not entry.get("no_hello"):
        _emit(dict({"type": "hello", "tool": tool if tool != "build" else "build.py", "version": 1,
                    "protocol": ringlink.PROTOCOL, "kind": kind,
                    "model": s["model"] if s else args[0]}, **entry.get("hello", {})))
    for name, src in (entry.get("files") or {}).items():
        with open(src, "rb") as fh:
            data = fh.read()
        dest = os.path.join(s["work"], name) if s else os.path.join(args[args.index("--out") + 1], name)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as fh:
            fh.write(data)
    import datetime
    at = entry.get("at") or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for st in entry.get("journal") or []:
        rec = ringlink.journal_load(s["journal"]) or {}
        rec.update(v=1, key=s["key"], model=s["model"], state=st, at=at, writer="ringupdate",
                   old=s["old"], target=s["target"])
        rec.setdefault("sequence", "0" * 32)
        rec["history"] = list(rec.get("history") or []) + [[st, at, "ringupdate"]]
        ringlink.journal_save(s["journal"], rec)
        _emit({"type": "flag", "name": "journal", "state": st})
    if entry.get("sleep"):
        import time
        time.sleep(entry["sleep"])
    for ev in entry.get("events") or []:
        _emit(dict(ev))
    for line in entry.get("lines") or []:
        sys.stdout.write(line + "\n")
    if entry.get("wait_stop"):
        while True:
            line = sys.stdin.readline()
            if not line or line.strip() == ringlink.STOP_LINE:
                break
        _emit({"type": "stopped", "code": "D3", "kind": "interrupted", "text": "stopped", "sent_02": False,
               "sent_05": False})
        _emit({"type": "exit", "code": 20, "name": "interrupted"})
        return 20
    code = entry.get("code", 0)
    if not entry.get("no_exit"):
        _emit({"type": "exit", "code": entry.get("exit_event_code", code), "name": "x"})
    sys.stdout.flush()
    return code


def main(argv):
    mode = argv[0]
    if mode == "ring":
        return run_ring(argv[1], argv[2], argv[3:])
    if mode == "build":
        return run_build(argv[1], argv[2:])
    if mode == "script":
        return run_script(argv[1], argv[2], argv[3:])
    sys.stderr.write("usage: faketool.py ring|build|script ...\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
