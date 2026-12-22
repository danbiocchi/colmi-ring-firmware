"""rehearsal_ring.py -- REHEARSAL ONLY (M8), never in a release copy (check_assets refuses the word, startcheck and the
spec keep these files out of a release). The emulated rings that ColmiRingUpdater-REHEARSAL talks to instead of
Bluetooth. No Bluetooth: rehearsal_main.py installs fakebleak's guard before anything else, so every real Bluetooth
module is blocked in every process of that program.

A world file (JSON; its absolute path in COLMI_RING_REHEARSAL_WORLD) names the vendor stock files (read only, by
absolute path) and a state folder outside the program. make-world (below) writes one, with each ring in the state
folder as the stock firmware in flash. Every child that contacts a ring loads its flash from the state folder and
saves it back, so the identify, pre-read, install and check children see one ring:

    python -I -B updater/rehearsal/rehearsal_ring.py make-world --r09-stock R09.bin --r12-stock R12.bin \
        --state ABSOLUTE_STATE_FOLDER --out ABSOLUTE_WORLD.json
    python -I -B updater/rehearsal/rehearsal_ring.py show ABSOLUTE_WORLD.json

One ring (RehearsalRing, fakebleak's RingModel protocol):
  Device Information, 6E40 03 (battery) and c0 (memory read): fakering_py.PyRing over the saved flash. The
    firmware string is the one the build in flash reports (knownbuilds); an R09 advertises the text of its name slot.
  DE5B (the update): the vendor's own update code in emu.py, as the engine's emulator tests run it:
    R09  fakering_ota.OtaRing, only while the ring runs an image README rule 1 admits (the stock file, h1, 1.0 or
         1.1: ringupdate.r09_emu_admitted). After 05 the ROM copy is modelled; the new app is booted in the emulator
         only if it is admitted too, else it stays data (a named build).
    R12  fakering_r12_ota.R12OtaRing, only while the ring runs the stock firmware (it executes vendor code only).
  A ring whose update code may not run in the emulator refuses the DE5B subscription and drops the link: nothing is
  sent, and the reason goes to stderr and to the ring's notes.
Limits: each process starts the ring as after a power cycle (an update cut off in one child is not resumed by the
next one); RAM, sensors, radio timing and the ROM's own code are not modelled.
"""
import asyncio
import hashlib
import json
import os
import re
import sys

WORLD_ENV = "COLMI_RING_REHEARSAL_WORLD"
WORLD_V = 1
FAKE_ADDRESS = re.compile(r"AA:BB:CC:DD:[0-9A-F]{2}:[0-9A-F]{2}")      # synthetic addresses only
ADDRESSES = {"r09": "AA:BB:CC:DD:EE:09", "r12": "AA:BB:CC:DD:EE:12"}
R09_EMU_KEYS = ("stock", "h1", "v10", "v11")                           # exact builds whose file README rule 1 lists
NOTES_KEPT = 200


class WorldError(Exception):
    """The world file or the state folder cannot be used (plain words)."""


def _sha(data):
    return hashlib.sha256(bytes(data)).hexdigest()


def _tools():
    """The tools modules this file needs (tools/ is on sys.path: rehearsal_main.py or the caller put it there)."""
    import fakebleak
    import knownbuilds
    import models
    return fakebleak, knownbuilds, models


def not_admitted(model, inflash):
    """None when the update code of the app `inflash` may run in the emulator (README rule 1), else why not."""
    _fb, knownbuilds, models = _tools()
    m = knownbuilds.identify(model, inflash)
    key = m.build.key if m is not None and not m.texts else None
    if model == "r12":
        if key == "stock" and _sha(inflash) == models.R12.stock_inflash_sha256:
            return None
        return "the R12 emulator runs the vendor's own code only, so only a ring with the stock firmware"
    if key in R09_EMU_KEYS:
        import ringupdate
        if ringupdate.r09_emu_admitted(knownbuilds.KNOWN["r09"][key].file_sha256):
            return None
    return "README rule 1: the emulator runs only the stock file, h1, 1.0 and 1.1 (not a named build)"


def dis_firmware(model, inflash):
    """The Device Information firmware string a ring running `inflash` reports."""
    _fb, knownbuilds, models = _tools()
    m = knownbuilds.identify(model, inflash)
    return m.build.dis_firmware if m is not None else models.MODELS[model].firmware[0]


def build_label(model, inflash):
    _fb, knownbuilds, _m = _tools()
    m = knownbuilds.identify(model, inflash)
    if m is None:
        return f"an unknown image (sha256 {_sha(inflash)[:12]})"
    said = [m.texts["name"].split(bytes(1))[0].decode("ascii", "replace")] if "name" in m.texts else []
    said += ["own greeting"] if "greeting" in m.texts else []
    return m.build.key + (f" ({', '.join(said)})" if said else "")


def adv_name(model, inflash, address):
    """The name the ring advertises: the text in its name slot, else the stock one (R12 "COLMI R12_<key>", R09
    "COLMI Ring 2")."""
    _fb, knownbuilds, models = _tools()
    stock = "COLMI R12_" + address.replace(":", "")[-4:] if model == "r12" else "COLMI Ring 2"
    slot = knownbuilds.text_slot(model, "name")
    start = slot.address - models.IMAGE_BASE
    raw = bytes(inflash[start:start + len(slot.default)])
    if raw == slot.default:                                 # the R12's default is a format text, not a name
        return stock
    try:
        return raw.split(bytes(1))[0].decode("ascii") or stock
    except UnicodeDecodeError:
        return stock


def _r09_vendor(stock, inflash):
    """fakering_ota.OtaRing holding `inflash`; it never boots an app README rule 1 does not admit."""
    from fakering_ota import Flash, OtaRing

    class AdmittedOtaRing(OtaRing):
        halted = None

        def _boot_emu(self):
            why = not_admitted("r09", self.flash.app_image())
            if why:                                         # the copied app stays data; nothing more runs
                self.e, self.halted, self.running_rev = None, why, None
                return
            self.halted = None
            super()._boot_emu()

        async def connect(self):
            if self.halted:
                raise ConnectionError(f"rehearsal: {self.halted}")
            await super().connect()

    ring = AdmittedOtaRing(stock)
    if _sha(ring.flash.app_image()) != _sha(inflash):
        ring.flash = Flash(bytes(inflash))
        ring._boot_emu()
    return ring


def _r12_vendor(stock):
    from fakering_r12_ota import R12OtaRing
    return R12OtaRing(stock)


class RehearsalRing:
    """One emulated ring (see the module docstring). on_change(): called when the flash or the notes changed."""

    def __init__(self, model, stock, inflash, *, battery=(84, True), mtu=247, on_change=None):
        fakebleak, _kb, models = _tools()
        from fakering_py import PyRing
        self.model, self.stock, self.on_change = model, bytes(stock), on_change
        self.py = PyRing(model, bytes(inflash), hardware=models.MODELS[model].hardware,
                         firmware=dis_firmware(model, inflash), battery=tuple(battery), mtu=mtu)
        self.py.on_disconnect(self._py_lost)
        self.vendor = self.adapter = None
        self._lost_cbs, self.notes, self.changed, self.bricked = [], [], False, False

    # ---- RingModel protocol
    @property
    def mtu(self):
        return self.py.mtu

    @property
    def connected(self):
        return self.py.connected

    def services(self):
        return self.py.services()

    def on_disconnect(self, cb):
        self._lost_cbs.append(cb)

    async def connect(self):
        self.sync()
        if self.bricked:
            raise ConnectionError("rehearsal: the ring does not start (no bootable app)")
        await self.py.connect()

    async def disconnect(self):
        if self.adapter is not None and self.adapter.connected:
            await _maybe(self.adapter.disconnect())
        await self.py.disconnect()

    async def read(self, char):
        return await self.py.read(char)

    async def subscribe(self, char, cb):
        fakebleak = _tools()[0]
        if char == fakebleak.OTA_NOTIFY:
            await self._ota_open()
            await _maybe(self.adapter.subscribe(char, cb))
            return
        await self.py.subscribe(char, cb)

    async def write(self, char, data, response):
        fakebleak = _tools()[0]
        if char == fakebleak.OTA_WRITE:
            if self.adapter is None or not self.adapter.connected or not self.py.connected:
                raise ConnectionError("write while disconnected")
            await self.adapter.write(char, data, response)
            return
        await self.py.write(char, data, response)

    # ---- the vendor's update code
    async def _ota_open(self):
        fakebleak = _tools()[0]
        if not self.py.connected:
            raise ConnectionError("subscribe while disconnected")
        if self.adapter is not None and self.adapter.connected:
            return
        app = self.py.app_image()
        why = not_admitted(self.model, app)
        if why:
            self.note(f"update code not emulated, nothing sent: {why}")
            sys.stderr.write(f"rehearsal: this ring's update code is not emulated ({why}); nothing is sent\n")
            self.py._drop("rehearsal: update code not emulated")
            raise ConnectionError("rehearsal: update code not emulated")
        if self.vendor is None or _sha(self.vendor.flash.app_image()) != _sha(app) or getattr(
                self.vendor, "halted", None):
            self.vendor = _r09_vendor(self.stock, app) if self.model == "r09" else _r12_vendor(self.stock)
            self.adapter = fakebleak.from_ota(self.vendor) if self.model == "r09" else \
                fakebleak.from_r12_ota(self.vendor)
            self.adapter.on_disconnect(self._vendor_lost)
            self.note(f"the vendor's update code of {build_label(self.model, app)} runs in the emulator")
        await _maybe(self.adapter.connect())

    def _vendor_lost(self):
        """The update code dropped the link (after 05 the ring restarts). The client sees the loss at once; the
        flash is taken over after the ROM copy (call_soon: the R12 fake reboots right after it drops the link)."""
        if self.py.connected:
            self.py._drop("the update code dropped the link")
        try:
            asyncio.get_running_loop().call_soon(self.sync)
        except RuntimeError:
            self.sync()

    def _py_lost(self):
        for cb in list(self._lost_cbs):
            cb()

    def sync(self):
        """Take the vendor fake's app (after a ROM copy) into the ring; note boots; on_change when anything moved."""
        if self.vendor is None:
            return
        boots = list(getattr(self.vendor, "boots", ()))
        for log in boots[getattr(self, "_boots_seen", 0):]:
            self.note("restart: " + " / ".join(map(str, log)))
        self._boots_seen = len(boots)
        if getattr(self.vendor, "bricked", False) and not self.bricked:
            self.bricked = True
            self.note("the ring has no bootable app (it would not start again)")
        app = self.vendor.flash.app_image()
        if _sha(app) != _sha(self.py.app_image()):
            self.py._place(app)
            self.py.firmware = dis_firmware(self.model, app)
            self.changed = True
            self.note(f"the ring now runs {build_label(self.model, app)}")
        if self.changed and self.on_change is not None:
            self.on_change()

    def note(self, text):
        self.notes.append(str(text))
        self.changed = True


async def _maybe(x):
    return await x if asyncio.iscoroutine(x) or isinstance(x, asyncio.Future) else x


# ------------------------------------------------------------------------------------------ world file
def _system():
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _read(path, what):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as ex:
        raise WorldError(f"{what} cannot be read ({type(ex).__name__})") from None


def _stock(model, path):
    """The vendor stock file at `path` (absolute), checked by sha256."""
    _fb, _kb, models = _tools()
    if not isinstance(path, str) or not os.path.isabs(path):
        raise WorldError(f"the {model} stock file must be given by its absolute path")
    data = _read(path, f"the {model} stock file")
    if _sha(data) != models.MODELS[model].stock_file_sha256:
        raise WorldError(f"the {model} stock file is not the vendor's stock firmware (sha256 differs)")
    return data


def _inside(path, top):
    path, top = os.path.normcase(os.path.realpath(path)), os.path.normcase(os.path.realpath(top))
    return path == top or path.startswith(top.rstrip(os.sep) + os.sep)


def _program_root():
    import toolrun
    return toolrun.repo_root()


def _spec(path):
    """The world file's contents, checked: version 1, a ring list, and an existing absolute state folder outside the
    program's own files."""
    try:
        with open(path, encoding="utf-8") as f:
            spec = json.load(f)
    except (OSError, ValueError) as ex:
        raise WorldError(f"the world file cannot be read ({type(ex).__name__})") from None
    if not isinstance(spec, dict) or spec.get("v") != WORLD_V or not isinstance(spec.get("rings"), list):
        raise WorldError("not a version 1 rehearsal world file")
    state = spec.get("state")
    if not isinstance(state, str) or not os.path.isabs(state) or not os.path.isdir(state):
        raise WorldError("the world file's state folder must be an existing absolute folder")
    if _inside(state, _program_root()):
        raise WorldError("the state folder may not be inside the program's own files")
    return spec


def state_folder(path):
    """The world file's state folder (absolute, existing, outside the program), without loading any ring."""
    return _spec(path)["state"]


class Session:
    """The world of one process: Session(path).world for fakebleak.install(); save() writes changed rings back."""

    def __init__(self, path):
        fakebleak, _kb, models = _tools()
        spec = _spec(path)
        state = spec["state"]
        if not 1 <= len(spec["rings"]) <= 4:
            raise WorldError("a world holds 1 to 4 rings")
        self.state, self.rings, self.entries = state, [], []
        self.world = fakebleak.World(spec.get("system") or _system())
        for i, r in enumerate(spec["rings"]):
            model = r.get("model") if isinstance(r, dict) else None
            if model not in models.MODELS:
                raise WorldError(f"ring {i}: unknown model {model!r}")
            address = r.get("address")
            if not isinstance(address, str) or not FAKE_ADDRESS.fullmatch(address):
                raise WorldError(f"ring {i}: the address must be a synthetic AA:BB:CC:DD:XX:YY address")
            name = r.get("file")
            if not isinstance(name, str) or os.path.basename(name) != name or not name.endswith(".inflash"):
                raise WorldError(f"ring {i}: the flash file must be a plain *.inflash name in the state folder")
            stock = _stock(model, r.get("stock"))
            inflash = _read(os.path.join(state, name), f"ring {i}'s flash file")
            meta = self._meta(i)
            ring = RehearsalRing(model, stock, inflash, battery=r.get("battery", (84, True)),
                                 on_change=lambda i=i: self.save_ring(i))
            ring.bricked = bool(meta.get("bricked"))
            self.rings.append(ring)
            self.entries.append((r, name))
            if ring.bricked:                                # a ring without a bootable app does not advertise
                continue
            md = {}
            if models.MODELS[model].adv_company is not None:
                md[models.MODELS[model].adv_company] = models.MODELS[model].adv_prefix + bytes.fromhex(
                    address.replace(":", ""))
            self.world.add(ring, name=adv_name(model, inflash, address), address=address,
                           rssi=int(r.get("rssi", -50)), manufacturer_data=md)

    def _meta_path(self, i):
        return os.path.join(self.state, f"ring-{i}.json")

    def _meta(self, i):
        try:
            with open(self._meta_path(i), encoding="utf-8") as f:
                meta = json.load(f)
            return meta if isinstance(meta, dict) else {}
        except (OSError, ValueError):
            return {}

    def save_ring(self, i):
        ring = self.rings[i]
        if not ring.changed:
            return
        _r, name = self.entries[i]
        _atomic(os.path.join(self.state, name), ring.py.app_image())
        meta = self._meta(i)
        meta["bricked"] = bool(ring.bricked)
        meta["notes"] = (list(meta.get("notes", [])) + ring.notes)[-NOTES_KEPT:]
        meta["now"] = build_label(ring.model, ring.py.app_image())
        _atomic(self._meta_path(i), (json.dumps(meta, indent=1) + "\n").encode("utf-8"))
        ring.notes, ring.changed = [], False

    def save(self):
        for i, ring in enumerate(self.rings):
            ring.sync()
            self.save_ring(i)


def _atomic(path, data):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def make_world(out, state, stocks, system=None):
    """Write the world file `out` and reset its rings in `state` to the stock firmware. stocks = {model: path}."""
    _fb, knownbuilds, _m = _tools()
    for what, p in (("the world file", out), ("the state folder", state)):
        if not isinstance(p, str) or not os.path.isabs(p):
            raise WorldError(f"{what} must be an absolute path")
        if _inside(p, _program_root()):
            raise WorldError(f"{what} may not be inside the program's own files")
    if not stocks:
        raise WorldError("give at least one stock file (--r09-stock, --r12-stock)")
    os.makedirs(state, exist_ok=True)
    rings = []
    for i, (model, path) in enumerate(sorted(stocks.items())):
        stock = _stock(model, path)
        name = f"ring-{i}-{model}.inflash"
        _atomic(os.path.join(state, name), knownbuilds.inflash_form(stock))
        _atomic(os.path.join(state, f"ring-{i}.json"), b'{"bricked": false, "notes": []}\n')
        rings.append({"model": model, "stock": os.path.abspath(path), "address": ADDRESSES[model], "file": name,
                      "battery": [84, True], "rssi": -50})
    spec = {"v": WORLD_V, "system": system or _system(), "state": os.path.abspath(state), "rings": rings}
    _atomic(out, (json.dumps(spec, indent=1) + "\n").encode("utf-8"))
    return spec


def show(path):
    """Lines describing each ring of the world: model, address key, build in flash, last notes."""
    s = Session(path)
    lines = []
    for i, ((r, _name), ring) in enumerate(zip(s.entries, s.rings)):
        app = ring.py.app_image()
        lines.append(f"ring {i}: {r['model']} ..{r['address'][-5:]} runs {build_label(r['model'], app)}"
                     + (" (no bootable app)" if ring.bricked else ""))
        lines += [f"    {n}" for n in s._meta(i).get("notes", [])[-8:]]
    return lines


def main(argv):
    import argparse
    p = argparse.ArgumentParser(prog="rehearsal_ring.py", description="M8 rehearsal worlds (emulated rings only)")
    sub = p.add_subparsers(dest="cmd", required=True)
    mk = sub.add_parser("make-world", help="write a world file; its rings start as stock")
    mk.add_argument("--r09-stock")
    mk.add_argument("--r12-stock")
    mk.add_argument("--state", required=True)
    mk.add_argument("--out", required=True)
    sh = sub.add_parser("show", help="what each ring of a world runs now")
    sh.add_argument("world")
    a = p.parse_args(argv)
    try:
        if a.cmd == "make-world":
            stocks = {m: v for m, v in (("r09", a.r09_stock), ("r12", a.r12_stock)) if v}
            spec = make_world(a.out, a.state, stocks)
            print(f"world written: {a.out} ({len(spec['rings'])} ring(s), all stock)")
            print(f"set {WORLD_ENV} to that path before starting ColmiRingUpdater-REHEARSAL")
        else:
            print("\n".join(show(a.world)))
    except WorldError as ex:
        print(f"refused: {ex}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    _root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    sys.path.insert(0, os.path.join(_root, "tools"))
    import fakebleak as _fb_guard                           # noqa: E402  (the guard before any tool module)

    _fb_guard.install()
    sys.exit(main(sys.argv[1:]))
