"""fakebleak.py -- TEST ONLY. A stand-in for the part of the bleak API the ring tools use, and the guard that keeps
every real Bluetooth library out of a test process. No Bluetooth, no ring, no vendor code.

Every test script starts with (before importing any tool):

    sys.path.insert(0, HERE)
    import fakebleak
    fakebleak.install()            # or fakebleak.install(world)

install() puts _NoRealBluetooth first in sys.meta_path (bleak.* other than this fake, winrt*, bleak_winrt*,
CoreBluetooth, objc, Foundation, libdispatch, dbus_fast and dbus_next raise ImportError), puts the fake modules
`bleak` and `bleak.exc` in sys.modules and replaces keepawake.HOST with QuietAwake (no real keep-awake in a test).
With no world, any BleakScanner / BleakClient use raises GuardError at once.
assert_clean() at the end of a test: no real Bluetooth module loaded, no passive scan, no trap device contacted, no
other guard violation.

A World holds fake devices; each device forwards to a ring object (RingModel protocol, interfaces.md 5.3):
    services() -> {service: {char: [properties]}} (or {service: [(char, [properties]), ...]} for duplicates),
    connect(), disconnect(), connected, read(char) -> bytes, subscribe(char, callback(data)),
    write(char, data, response), mtu, on_disconnect(callback()).
Methods may be plain or async. Adapters give the existing emulator fakes this protocol: from_ota (fakering_ota,
R09 DE5B), from_r12_ota (fakering_r12_ota, R12 DE5B), from_emu_r12 (fakering_r12_emu, R12 c0), from_emu
(fakering_emu, R09 c0). Addresses are synthetic (AA:BB:CC:DD:EE:01).
"""
import asyncio, enum, importlib.abc, sys, types

BLOCKED_EXACT = ("CoreBluetooth", "objc", "Foundation", "libdispatch", "dbus_fast", "dbus_next")
BLOCKED_PREFIX = ("winrt", "bleak_winrt")
DIS_HW, DIS_FW = "00002a27-0000-1000-8000-00805f9b34fb", "00002a26-0000-1000-8000-00805f9b34fb"
DIS_SVC = "0000180a-0000-1000-8000-00805f9b34fb"
CMD_SVC, CMD_WRITE, CMD_NOTIFY = ("6e40fff0-b5a3-f393-e0a9-e50e24dcca9e", "6e400002-b5a3-f393-e0a9-e50e24dcca9e",
                                  "6e400003-b5a3-f393-e0a9-e50e24dcca9e")
OTA_SVC, OTA_WRITE, OTA_NOTIFY = ("de5bf728-d711-4e47-af26-65e3012a5dc7", "de5bf72a-d711-4e47-af26-65e3012a5dc7",
                                  "de5bf729-d711-4e47-af26-65e3012a5dc7")
RING_SERVICES = {DIS_SVC: {DIS_HW: ["read"], DIS_FW: ["read"]},
                 CMD_SVC: {CMD_WRITE: ["write-without-response", "write"], CMD_NOTIFY: ["notify"]},
                 OTA_SVC: {OTA_WRITE: ["write-without-response", "write"], OTA_NOTIFY: ["notify"]}}

VIOLATIONS = []                     # every guard violation of this process (assert_clean reports them)
TRAPS = []                          # trap devices that were contacted
AWAKE_CALLS = []                    # keep-awake requests of this process (QuietAwake; install() puts it in place)
_state = {"world": None, "installed": False}


class GuardError(AssertionError):
    """A test touched something that must never be touched (real Bluetooth, a trap, an unsupported call)."""


def _violation(text):
    VIOLATIONS.append(text)
    raise GuardError(text)


class _NoRealBluetooth(importlib.abc.MetaPathFinder):
    """Refuses every real Bluetooth module; `bleak` and `bleak.exc` are the fakes already in sys.modules."""

    def find_spec(self, name, path=None, target=None):
        top = name.split(".")[0]
        if top == "bleak" or top in BLOCKED_EXACT or top.startswith(BLOCKED_PREFIX):
            raise ImportError(f"{name} is blocked in the tests (no real Bluetooth)")
        return None


# ------------------------------------------------------------------------------------------ fake bleak types
class BleakError(Exception):
    pass


class BleakDeviceNotFoundError(BleakError):
    def __init__(self, identifier, *args):
        super().__init__(*args)
        self.identifier = identifier


class BleakBluetoothNotAvailableReason(enum.Enum):
    NO_BLUETOOTH = enum.auto()
    POWERED_OFF = enum.auto()
    DENIED_BY_USER = enum.auto()
    DENIED_BY_SYSTEM = enum.auto()
    UNKNOWN = enum.auto()


class BleakBluetoothNotAvailableError(BleakError):
    def __init__(self, msg, reason):
        super().__init__(msg, reason)
        self.reason = reason


class FakeDevice:
    """bleak BLEDevice look-alike. `address` is synthetic; the ring and trap flag stay with the world."""

    def __init__(self, world, ring, name, address, trap):
        self.address, self.name, self.details = address, name, None
        self._world, self._ring, self._trap = world, ring, trap

    def __repr__(self):
        return f"<FakeDevice ..{self.address[-5:]}>"


class Adv:
    """bleak AdvertisementData look-alike."""

    def __init__(self, name, rssi, manufacturer_data, service_uuids):
        self.local_name, self.rssi = name, rssi
        self.manufacturer_data, self.service_uuids = dict(manufacturer_data), list(service_uuids)
        self.service_data, self.tx_power, self.platform_data = {}, None, ()


class World:
    """Fake devices for one test. scan_error: an exception the next scans raise; scan_calls: (timeout, mode)."""

    def __init__(self, system_name="windows"):
        self.system_name = system_name
        self.entries, self.log, self.scan_calls, self.clients = [], [], [], []
        self.scan_error = None
        self.scan_hang = False

    def add(self, ring, *, name, address, rssi=-50, manufacturer_data=None, service_uuids=(), trap=False):
        dev = FakeDevice(self, ring, name, address, trap)
        self.entries.append((dev, Adv(name, rssi, manufacturer_data or {}, service_uuids)))
        return dev

    def record(self, dev, op):
        self.log.append((dev.address[-5:].upper(), op))


def install(world=None):
    """The guard and the fake bleak modules (once per process); makes `world` the current world (None: any use of
    BleakScanner or BleakClient raises GuardError). Returns the world."""
    if not _state["installed"]:
        for name in list(sys.modules):
            top = name.split(".")[0]
            if top == "bleak" or top in BLOCKED_EXACT or top.startswith(BLOCKED_PREFIX):
                raise GuardError(f"{name} was imported before fakebleak.install()")
        sys.meta_path.insert(0, _NoRealBluetooth())
        mod, exc = types.ModuleType("bleak"), types.ModuleType("bleak.exc")
        for m in (mod, exc):
            m._FAKE = True
            m.BleakError, m.BleakDeviceNotFoundError = BleakError, BleakDeviceNotFoundError
            m.BleakBluetoothNotAvailableError = BleakBluetoothNotAvailableError
            m.BleakBluetoothNotAvailableReason = BleakBluetoothNotAvailableReason
        mod.BleakScanner, mod.BleakClient, mod.exc = BleakScanner, BleakClient, exc
        mod.__path__ = []
        sys.modules["bleak"], sys.modules["bleak.exc"] = mod, exc
        _quiet_keepawake()
        _state["installed"] = True
    _state["world"] = world
    return world


class QuietAwake:
    """keepawake.HOST in every test process: keeps nothing awake on the real computer (no SetThreadExecutionState,
    caffeinate or systemd-inhibit); each request is recorded in AWAKE_CALLS and accepted as on Windows."""

    def system(self):
        return "windows"

    def pid(self):
        return 0

    def execution_state(self, flags):
        AWAKE_CALLS.append(flags)
        return True

    def spawn(self, argv):
        AWAKE_CALLS.append(tuple(argv))
        return None

    def sleep(self, seconds):
        pass


def _quiet_keepawake():
    try:
        import keepawake
    except ImportError:                 # a test process without tools/ on its path starts no install child
        return
    keepawake.HOST = QuietAwake()


def current():
    return _state["world"]


def assert_clean():
    """Raise AssertionError unless no real Bluetooth module is loaded and no guard rule was broken."""
    real = [n for n, m in list(sys.modules.items()) if m is not None and not getattr(m, "_FAKE", False)
            and (n.split(".")[0] == "bleak" or n.split(".")[0] in BLOCKED_EXACT
                 or n.split(".")[0].startswith(BLOCKED_PREFIX))]
    if real or VIOLATIONS or TRAPS:
        raise AssertionError(f"guard: real modules {real[:5]}, violations {VIOLATIONS[:5]}, traps {TRAPS[:5]}")


def _world():
    w = _state["world"]
    if w is None:
        _violation("Bluetooth use with no fake world installed")
    return w


async def _maybe(x):
    return await x if asyncio.iscoroutine(x) or isinstance(x, asyncio.Future) else x


class BleakScanner:
    """Only discover() exists here; anything else is a guard violation."""

    def __init__(self, *a, **k):
        _violation("BleakScanner() instance use is not supported by the ring tools")

    @staticmethod
    async def discover(timeout=5.0, *, return_adv=False, scanning_mode="active", **kwargs):
        w = _world()
        w.scan_calls.append((timeout, scanning_mode))
        if scanning_mode != "active":
            _violation(f"scan with scanning_mode={scanning_mode!r} (the tools scan actively)")
        if kwargs:
            _violation(f"scan with unexpected arguments {sorted(kwargs)}")
        if w.scan_hang:
            await asyncio.get_running_loop().create_future()
        if w.scan_error is not None:
            raise w.scan_error
        await asyncio.sleep(0)
        if return_adv:
            return {dev.address: (dev, adv) for dev, adv in w.entries}
        return [dev for dev, _adv in w.entries]


# ------------------------------------------------------------------------------------------ GATT view
class FakeChar:
    def __init__(self, service_uuid, uuid, properties, handle, mtu_of):
        self.service_uuid, self.uuid, self.properties, self.handle = service_uuid, uuid, list(properties), handle
        self.descriptors, self._mtu_of = [], mtu_of

    @property
    def max_write_without_response_size(self):
        m = self._mtu_of()
        return 20 if m is None else m - 3

    def __repr__(self):
        return f"<FakeChar {self.uuid}>"


class FakeService:
    def __init__(self, uuid, handle, characteristics):
        self.uuid, self.handle, self.characteristics = uuid, handle, characteristics

    def get_characteristic(self, uuid):
        hits = [c for c in self.characteristics if c.uuid == str(uuid).lower()]
        return hits[0] if hits else None


class FakeServices:
    def __init__(self, layout, mtu_of):
        self.services, h = {}, 1
        items = layout.items() if isinstance(layout, dict) else layout
        self._list = []
        for svc, chars in items:
            pairs = chars.items() if isinstance(chars, dict) else chars
            cs = []
            for cu, props in pairs:
                h += 2
                cs.append(FakeChar(svc.lower(), cu.lower(), props, h, mtu_of))
            s = FakeService(svc.lower(), h, cs)
            h += 1
            self._list.append(s)
            self.services[s.handle] = s

    def __iter__(self):
        return iter(self._list)

    @property
    def characteristics(self):
        return {c.handle: c for s in self._list for c in s.characteristics}

    def get_characteristic(self, spec):
        if isinstance(spec, FakeChar):
            return spec
        hits = [c for s in self._list for c in s.characteristics if c.uuid == str(spec).lower()]
        if len(hits) > 1:
            raise BleakError("multiple characteristics with this UUID")
        return hits[0] if hits else None


class BleakClient:
    """bleak.BleakClient look-alike bound to a FakeDevice of the current world."""

    def __init__(self, address_or_ble_device, disconnected_callback=None, services=None, *, timeout=30.0,
                 pair=False, winrt=None, bluez=None, **kwargs):
        w = _world()
        dev = address_or_ble_device
        if not isinstance(dev, FakeDevice) or dev._world is not w:
            _violation("BleakClient given something that is not a device of the current fake world")
        if dev._trap:
            TRAPS.append(dev.address[-5:])
            _violation(f"a trap device (..{dev.address[-5:]}) was given to BleakClient")
        if pair is not False:
            _violation("BleakClient(pair=True): the tools never pair")
        if kwargs or services is not None:
            _violation(f"BleakClient with unexpected arguments {sorted(kwargs)}")
        self._dev, self._ring, self._world = dev, dev._ring, w
        self._cb, self.timeout, self.winrt, self.bluez = disconnected_callback, timeout, winrt, bluez
        self._connected, self._services, self._loop, self._notifying = False, None, None, {}
        w.clients.append(self)
        w.record(dev, "client")

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        _violation(f"unexpected BleakClient attribute: {name}")

    @property
    def address(self):
        return self._dev.address

    @property
    def is_connected(self):
        return self._connected

    @property
    def mtu_size(self):
        m = getattr(self._ring, "mtu", None)
        return 23 if m is None else m

    @property
    def services(self):
        if not self._connected or self._services is None:
            raise BleakError("Service Discovery has not been performed yet")
        return self._services

    def _ring_lost(self, *_):
        if self._connected:
            self._connected = False
            self._world.record(self._dev, "lost")
            if self._cb is not None:
                self._loop.call_soon_threadsafe(self._cb, self)

    async def connect(self, **kwargs):
        if kwargs.get("pair"):
            _violation("connect(pair=True): the tools never pair")
        self._loop = asyncio.get_running_loop()
        self._world.record(self._dev, "connect")
        await _maybe(self._ring.connect())
        self._connected = True
        self._services = FakeServices(self._ring.services(), lambda: getattr(self._ring, "mtu", None))
        reg = getattr(self._ring, "on_disconnect", None)
        if reg is not None:
            reg(self._ring_lost)
        return True

    async def disconnect(self):
        self._world.record(self._dev, "disconnect")
        was = self._connected
        self._connected = False
        await _maybe(self._ring.disconnect())
        if was and self._cb is not None:
            self._loop.call_soon_threadsafe(self._cb, self)
        return True

    def _char(self, spec):
        ch = self.services.get_characteristic(spec)
        if ch is None:
            raise BleakError(f"characteristic {spec} not found")
        return ch

    async def read_gatt_char(self, char_specifier, **kwargs):
        ch = self._char(char_specifier)
        self._world.record(self._dev, f"read {ch.uuid[4:8]}")
        return bytearray(await _maybe(self._ring.read(ch.uuid)))

    async def start_notify(self, char_specifier, callback, **kwargs):
        ch = self._char(char_specifier)
        self._world.record(self._dev, f"subscribe {ch.uuid[4:8]}")
        self._notifying[ch.uuid] = callback
        await _maybe(self._ring.subscribe(ch.uuid, lambda data, ch=ch, cb=callback: cb(ch, bytearray(data))))

    async def write_gatt_char(self, char_specifier, data, response=None):
        ch = self._char(char_specifier)
        self._world.record(self._dev, f"write {ch.uuid[4:8]} {'with' if response else 'without'} response")
        await _maybe(self._ring.write(ch.uuid, bytes(data), response))


# ------------------------------------------------------------------------------------------ adapters
class _Adapter:
    """Shared parts of the adapters: disconnect callbacks and the connected flag of the wrapped fake."""

    mtu = 247

    def __init__(self, ring):
        self.ring, self._lost_cbs, self._cb = ring, [], None

    def services(self):
        return RING_SERVICES

    @property
    def connected(self):
        return bool(self.ring.connected)

    def on_disconnect(self, cb):
        self._lost_cbs.append(cb)

    def _check_lost(self, was):
        if was and not self.ring.connected:
            for cb in list(self._lost_cbs):
                cb()


class _OtaAdapter(_Adapter):
    """fakering_ota.OtaRing (R09 DE5B, the installed image's own code in emu.py). The caller admits the images."""

    def __init__(self, ring, hardware=None):
        super().__init__(ring)
        self.hardware = hardware or ring.hw_rev
        self.mtu = ring.mtu

    async def connect(self):
        await self.ring.connect()

    async def disconnect(self):
        await self.ring.close()

    async def read(self, char):
        if char == DIS_HW:
            return self.hardware.encode()
        if char == DIS_FW:
            return self.ring.running_rev.encode()
        raise GuardError(f"read of {char} is not modelled")

    def subscribe(self, char, cb):
        self._cb = cb if char == OTA_NOTIFY else self._cb

    async def write(self, char, data, response):
        if char != OTA_WRITE or response is not True:
            _violation(f"write to {char} (response={response!r}): this fake takes DE5B writes with response only")
        was = self.ring.connected
        try:
            await self.ring.write(data)
        finally:
            while not self.ring.queue.empty():
                fr = self.ring.queue.get_nowait()
                if self._cb is not None:
                    self._cb(fr)
            self._check_lost(was)


class _R12OtaAdapter(_Adapter):
    """fakering_r12_ota.R12OtaRing (R12 DE5B, vendor code in emu.py)."""

    def __init__(self, ring):
        super().__init__(ring)
        ring.add_disconnect_callback(lambda: [cb() for cb in list(self._lost_cbs)])

    @property
    def mtu(self):
        return self.ring.mtu

    async def connect(self):
        await self.ring.connect()

    async def disconnect(self):
        await self.ring.close()

    async def read(self, char):
        return await self.ring.read_char(char)

    async def subscribe(self, char, cb):
        if char != OTA_NOTIFY:
            _violation(f"subscription to {char}: this fake models DE5B only")
        await self.ring.start_notify(char, callback=lambda _u, data: cb(bytes(data)))

    async def write(self, char, data, response):
        if char != OTA_WRITE:
            _violation(f"write to {char}: this fake models DE5B only")
        await self.ring.write(data, response=response)


class _EmuR12Adapter(_Adapter):
    """fakering_r12_emu.EmuR12 (R12 c0 reads, vendor code in emu.py) through its own EmuClient (timing, checks)."""

    mtu = 247

    def __init__(self, ring):
        import fakering_r12_emu
        super().__init__(ring)
        self.client = fakering_r12_emu.EmuClient(ring, timeout=None, disconnected_callback=self._lost)

    def _lost(self, _client):
        for cb in list(self._lost_cbs):
            cb()

    def services(self):
        return [(s.uuid, [(c.uuid, c.properties) for c in s.characteristics]) for s in self.client.services]

    @property
    def connected(self):
        return self.client.connected

    def _find(self, char):
        return next(c for s in self.client.services for c in s.characteristics if c.uuid == char)

    async def connect(self):
        await self.client.connect()

    async def disconnect(self):
        await self.client.disconnect()

    async def read(self, char):
        return bytes(await self.client.read_gatt_char(self._find(char)))

    async def subscribe(self, char, cb):
        await self.client.start_notify(self._find(char), lambda _ch, data: cb(bytes(data)))

    async def write(self, char, data, response):
        await self.client.write_gatt_char(self._find(char), data, response=response)


class _EmuAdapter(_Adapter):
    """fakering_emu.EmuRing (R09 c0 reads, the image's own 6E40 code in emu.py)."""

    def __init__(self, ring, hardware="RT09CR2_V3.0"):
        super().__init__(ring)
        self.hardware = hardware

    async def connect(self):
        await self.ring.connect()

    async def disconnect(self):
        await self.ring.close()

    async def read(self, char):
        if char == DIS_HW:
            return self.hardware.encode()
        if char == DIS_FW:
            return ("RT09CR2_" + await self.ring.fw_revision()).encode()
        raise GuardError(f"read of {char} is not modelled")

    def subscribe(self, char, cb):
        self._cb = cb if char == CMD_NOTIFY else self._cb

    async def write(self, char, data, response):
        if char != CMD_WRITE or response is not False:
            _violation(f"write to {char} (response={response!r}): this fake takes 6E40 writes without response")
        was = self.ring.connected
        try:
            await self.ring.write(data)
        finally:
            while not self.ring.queue.empty():
                fr = self.ring.queue.get_nowait()
                if self._cb is not None:
                    self._cb(fr)
            self._check_lost(was)


def from_ota(ring, hardware=None):
    return _OtaAdapter(ring, hardware)


def from_r12_ota(ring):
    return _R12OtaAdapter(ring)


def from_emu_r12(ring):
    return _EmuR12Adapter(ring)


def from_emu(ring, hardware="RT09CR2_V3.0"):
    return _EmuAdapter(ring, hardware)
