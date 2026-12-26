"""ringlink.py -- what ringcheck.py and ringupdate.py share: the one connection to a ring (Link, every Bluetooth call
after the scan), the 6E40 frames, the child protocol (session on stdin, JSON events on stdout), the journal file,
the screen scrubber, the command-line target selection, records and the watchdog. bleak is imported only inside
Link.connect(); tests put fakebleak's module in its place. Owner: M1. Interfaces: scratch interfaces.md 3.4 and 4.

Write-site rules kept here (Appendix A codes): C2/I3 connect, never pair; C3/C4/I4 identity before anything else;
C5/I5 layout; C6/I7 no subscription and no write before identity; C6/D2 6E40 sends only 03 and c0 inside the app
slot; I10 DE5B pieces of at most 180 bytes, with response, each within 5 s. The DE5B state machine (I9, I11-I15)
stays in ringupdate.Updater; the c0 reader discipline (D3) in ringcheck.Reader.
"""
import asyncio, contextlib, datetime, json, logging, os, re, struct, sys, threading, time, traceback
from types import MappingProxyType

import models
import sysble


class Refused(Exception):
    """A gate said no. code = Appendix A code ("C3", "I6", ...); kind = short word for the runner; text = plain."""

    def __init__(self, code, kind, text):
        super().__init__(f"{code} {kind}: {text}")
        self.code, self.kind, self.text = code, kind, text


class Stopped(Exception):
    """Stopped after contact: link lost, a time limit, a foreign or broken frame. Same fields as Refused."""

    def __init__(self, code, kind, text):
        super().__init__(f"{code} {kind}: {text}")
        self.code, self.kind, self.text = code, kind, text


class JournalError(Exception):
    """The journal exists but cannot be trusted, or another process holds its lock."""


class RecordFailed(Exception):
    """A record could not be written (C1, I1, U32)."""


# ---- child protocol (interfaces.md section 4)
PROTOCOL = 1
SESSION_KINDS = MappingProxyType({"ringcheck": ("identify", "preread", "check"), "ringupdate": ("dryrun", "install")})
SESSION_FIELDS = ("v", "kind", "model", "key", "handle_ref", "handle_salt", "not_mine", "mark_salt", "known_names",
                  "expect", "work", "records", "journal", "target", "old", "restart", "preread_at")
WORK_FILES = MappingProxyType({"preread": "app.bin", "check": "check.bin", "stock": "stock.bin",
                               "target": "target.bin", "out": "out", "out2": "out2"})
EVENT_TYPES = ("hello", "step", "progress", "candidates", "ring", "identity", "layout", "mtu", "battery", "header",
               "image", "verdict", "frames", "ota_state", "flag", "after_05", "refused", "stopped", "exit",
               "built", "awake")                          # built: build.py --events only; awake: install only
STOP_LINE = "stop"                                        # ringcheck: this stdin line (or EOF) ends it with exit 20

# ---- exit codes (kept from r12update.py and r12read.py; 24 is new for ringcheck)
EXIT_UPDATE = MappingProxyType({"ok": 0, "args": 2, "refused": 10, "stopped": 11, "scan": 12, "connect": 13,
                                "identity": 14, "record": 15, "hung": 16, "mtu": 17, "image": 18,
                                "interrupted": 20, "mid_update": 21, "refused_05": 22, "no_disconnect": 23})
EXIT_CHECK = MappingProxyType({"ok": 0, "args": 2, "refused": 10, "stopped": 11, "scan": 12, "connect": 13,
                               "identity": 14, "record": 15, "hung": 16, "different": 17, "file": 18,
                               "not_stock": 19, "interrupted": 20, "inconsistent": 24})

# ---- journal (interfaces.md section 6)
JOURNAL_STATES = ("preparing", "connecting", "02_pending", "05_pending", "new", "old", "unexpected",
                  "stopped_before_02", "stopped_after_02")

# ---- memory a c0 may read: the app slot (D2); the command line's other phases add theirs (never these)
APP_RANGES = ((models.IMAGE_BASE, models.APP_END_MAX),)
FORBIDDEN = ((0x40000000, 0x50000000), (0xE0000000, 0x100000000))   # peripherals, system registers
SHARED_STOCK_NAME = "COLMI Ring 2"                        # every stock R09 advertises it (S6 exception)
LOST = ("lost", None)                                     # queue marker: the link dropped
_hard_exit = os._exit                                     # the watchdog's end of this process; replaced in tests

# ---- addresses and screen text
ADDR = re.compile(r"^[0-9a-f]{12}$")
ADDR_SEP = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{2}([:\-. ])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}(?![0-9a-f])")
ADDR_BARE = re.compile(r"(?i)(?<![0-9a-f])(?<![0-9a-f]{4}-)[0-9a-f]{12}(?![0-9a-f])")    # not a UUID's last part
# six 2-hex groups joined by one separator, whatever stands next to them (a Windows device id glues the
# adapter address to a letter: "BluetoothLE#BluetoothLE<adapter>-<ring>"); a UUID never has a 2-hex group
ADDR_GLUED = re.compile(r"(?i)[0-9a-f]{2}([:\-_. ])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}")
HEX32, HEX64 = re.compile(r"[0-9a-f]{32}"), re.compile(r"[0-9a-f]{64}")
ISO_UTC = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z")
PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # the repo root
DEFAULT_OUT = os.path.join(PROJECT, "out", "ring-dumps")


def norm_addr(a):
    s = re.sub(r"[:\-\s]", "", str(a)).lower()
    if not ADDR.match(s):
        raise ValueError("not a Bluetooth address")
    return s


def mask(a):
    try:
        s = norm_addr(a)
    except ValueError:
        return "??:??"
    return f"..:{s[8:10]}:{s[10:12]}".upper()


def _mask_hit(m):
    return mask(re.sub(r"[^0-9a-fA-F]", "", m.group(0)))


def scrub(text):
    """`text` with every Bluetooth address (with separators or bare 12 hex) cut to its last two bytes, "..:EE:FF".
    Also an address glued to other letters or digits (ADDR_GLUED, request R2). UUIDs stay. Used for every event,
    record and screen line."""
    return ADDR_GLUED.sub(_mask_hit, ADDR_BARE.sub(_mask_hit, ADDR_SEP.sub(_mask_hit, str(text))))


def safe(text):
    """Device-supplied text for the screen: escaped (no control characters) and with addresses masked."""
    return scrub(ascii(str(text)))


def name_for_record(name):
    """Records: a stock name as written, anything else as "custom name, N characters"."""
    if not name:
        return ""
    if any(m.name_re.fullmatch(name) for m in models.MODELS.values()):
        return name
    return f"custom name, {len(name)} characters"


def _scrub_all(v):
    if isinstance(v, str):
        return scrub(v)
    if isinstance(v, dict):
        return {k: _scrub_all(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_scrub_all(x) for x in v]
    return v


class Events:
    """The stdout event stream: one JSON object per line, {"type": ..., "t": seconds since start, ...fields}.
    enabled=False (CLI runs) makes emit() a no-op. emit() never raises: once the reader is gone (BrokenPipeError,
    OSError) it stops writing and the tool carries on (I16). Every string field passes through scrub()."""

    def __init__(self, stream=None, enabled=True):
        self.stream, self.enabled, self.t0, self.sent = stream, enabled, time.monotonic(), []
        self._lock = threading.Lock()

    def emit(self, type_, **fields):
        """Write one event; `type_` must be in EVENT_TYPES (ValueError otherwise)."""
        if type_ not in EVENT_TYPES:
            raise ValueError(f"unknown event type {type_!r}")
        if not self.enabled:
            return
        ev = {"type": type_, "t": round(time.monotonic() - self.t0, 3)}
        ev.update({k: _scrub_all(v) for k, v in fields.items() if k not in ("type", "t")})
        try:
            line = json.dumps(ev, ensure_ascii=True)
            with self._lock:
                self.sent.append(ev)
                stream = self.stream if self.stream is not None else sys.stdout
                stream.write(line + "\n")
                stream.flush()
        except (OSError, ValueError, AttributeError):
            self.enabled = False                          # the reader is gone: carry on without events (I16)


# ------------------------------------------------------------------------------------------ the session object
def _abs(p):
    return isinstance(p, str) and 0 < len(p) <= 1024 and os.path.isabs(p) and "\0" not in p


def _hexes(v, rx, most):
    return isinstance(v, list) and len(v) <= most and all(isinstance(x, str) and rx.fullmatch(x) for x in v)


def _names(v):
    return isinstance(v, list) and len(v) <= 64 and all(
        isinstance(x, str) and 1 <= len(x) <= 32 and x.isprintable() and x.isascii() for x in v)


def _expect_ok(v, model, n_firmware):
    if not isinstance(v, dict) or set(v) != {"hardware", "firmware"}:
        return False
    fw = v["firmware"]
    return (v["hardware"] == model.hardware and isinstance(fw, list) and 1 <= len(fw) <= n_firmware
            and all(isinstance(x, str) and x in model.firmware for x in fw))


def _build_ok(v, model, keys):
    if not isinstance(v, dict) or set(v) != set(keys):
        return False
    return (isinstance(v["build"], str) and re.fullmatch(r"[a-z0-9][a-z0-9.\-]{0,31}", v["build"]) is not None
            and all(isinstance(v[k], str) and HEX64.fullmatch(v[k]) for k in keys if k.endswith("sha256"))
            and v["dis_firmware"] in model.firmware
            and type(v["length"]) is int and 0 < v["length"] <= models.TOTAL_MAX)


def _session_problem(s, tool):
    kind = s.get("kind")
    if s.get("v") != PROTOCOL or type(s.get("v")) is not int:
        return "protocol version"
    if kind not in SESSION_KINDS.get(tool, ()):
        return "kind"
    if kind == "identify":
        if s.get("model") is not None or s.get("key") is not None or s.get("handle_ref") is not None:
            return "identify takes no model, key or handle_ref"
        model = None
    else:
        model = models.MODELS.get(s.get("model")) if isinstance(s.get("model"), str) else None
        if model is None or not (isinstance(s.get("key"), str) and models.KEY_RE.fullmatch(s["key"])):
            return "model or key"
        ref = s.get("handle_ref")
        if kind in ("preread", "install") and not (isinstance(ref, str) and HEX64.fullmatch(ref)):
            return "handle_ref"
        if kind == "check" and ref is not None and not (isinstance(ref, str) and HEX64.fullmatch(ref)):
            return "handle_ref"
        if kind == "dryrun" and ref is not None:
            return "handle_ref"
    for f in ("handle_salt", "mark_salt"):
        if not (isinstance(s.get(f), str) and HEX32.fullmatch(s[f])):
            return f
    if not _hexes(s.get("not_mine"), HEX64, 256) or not _names(s.get("known_names")):
        return "not_mine or known_names"
    if kind == "dryrun" and (s["not_mine"] or s["known_names"]):
        return "dryrun takes no not_mine or known_names"
    if not (_abs(s.get("work")) and _abs(s.get("records"))):
        return "work or records"
    exp = s.get("expect")
    if kind in ("identify", "dryrun"):
        if exp is not None:
            return "expect"
    elif not _expect_ok(exp, model, 2 if kind == "check" else 1):
        return "expect"
    if kind == "install":
        if not _abs(s.get("journal")):
            return "journal"
    elif s.get("journal") is not None:
        return "journal"
    if kind in ("check", "dryrun", "install"):
        if not _build_ok(s.get("target"), model, ("build", "file_sha256", "inflash_sha256", "dis_firmware", "length")):
            return "target"
        if not _build_ok(s.get("old"), model, ("build", "inflash_sha256", "dis_firmware", "length")):
            return "old"
    elif s.get("target") is not None or s.get("old") is not None:
        return "target or old"
    if kind == "check" and exp["firmware"] != [s["target"]["dis_firmware"], s["old"]["dis_firmware"]]:
        return "expect (check: [target, old] DIS strings)"
    if kind == "install":
        if type(s.get("restart")) is not bool:
            return "restart"
        if not (isinstance(s.get("preread_at"), str) and ISO_UTC.fullmatch(s["preread_at"])):
            return "preread_at"
    elif s.get("restart") is not False or s.get("preread_at") is not None:
        return "restart or preread_at"
    return None


def read_session(stream, tool):
    """The session object: the first line of `stream`, JSON, at most 64 KB. Refused("args", ...) unless every key is
    in SESSION_FIELDS, v == PROTOCOL, kind is one of SESSION_KINDS[tool], and the fields that kind needs are present
    and well formed (key 4 upper hex, sha256 64 hex, salts 32 hex, paths absolute, firmware strings in the model's
    exact list). A missing key counts as null. Returns the dict. Never reads a second line (ringupdate ignores stdin
    after this, I16)."""
    try:
        line = stream.readline(65537)
    except (OSError, ValueError, UnicodeError) as ex:
        raise Refused("args", "session", f"the session line could not be read ({type(ex).__name__})") from None
    if len(line) > 65536 or not line.endswith("\n"):
        raise Refused("args", "session", "the session line is missing, unterminated or longer than 64 KB")
    try:
        s = json.loads(line)
    except ValueError:
        raise Refused("args", "session", "the session line is not JSON") from None
    if not isinstance(s, dict) or any(k not in SESSION_FIELDS for k in s):
        raise Refused("args", "session", "the session object has unknown fields")
    s = {k: s.get(k) for k in SESSION_FIELDS}
    why = _session_problem(s, tool)
    if why:
        raise Refused("args", "session", f"bad session field: {why}")
    return s


def preread_age(preread_at, now=None):
    """Seconds since `preread_at` (ISO 8601 UTC); negative if it lies in the future."""
    t = datetime.datetime.fromisoformat(preread_at.replace("Z", "+00:00"))
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return (now - t).total_seconds()


# ------------------------------------------------------------------------------------------ 6E40 frames
def cmd_frame(opcode, payload=b""):
    """A 16-byte 6E40 frame: opcode, payload zero padded to 14 bytes, byte sum & 0xff. Refused("C6", ...) unless
    opcode is in models.CMD_ALLOWED."""
    if opcode not in models.CMD_ALLOWED or len(payload) > 14:
        raise Refused("C6", "command", f"6E40 command {opcode:#04x} is not allowed")
    b = bytes([opcode]) + bytes(payload).ljust(14, b"\0")
    return b + bytes([sum(b) & 0xFF])


def battery_request():
    """C8. cmd_frame(models.CMD_BATTERY)."""
    return cmd_frame(models.CMD_BATTERY)


def parse_battery(frame):
    """C8. (percent 0-100, charging bool) from a 16-byte 03 reply; Stopped("C8", "bad_frame", ...) on a wrong
    opcode, checksum or percent above 100."""
    f = bytes(frame)
    if len(f) != 16 or f[0] != models.CMD_BATTERY or sum(f[:15]) & 0xFF != f[15] or f[1] > 100 or f[2] > 1:
        raise Stopped("C8", "bad_frame", "the battery reply is not a valid 03 frame")
    return f[1], bool(f[2])


def check_read(frame, ranges=APP_RANGES):
    """D2. (address, length) of a c0 request wholly inside one of `ranges` (start, end) and outside FORBIDDEN, with
    the right checksum and a zero tail; Refused("D2", ...) for anything else."""
    f = bytes(frame)
    if len(f) != 16 or f[0] != models.CMD_READ or sum(f[:15]) & 0xFF != f[15] or any(f[9:15]):
        raise Refused("D2", "frame", "not a well-formed c0 request")
    addr, n = struct.unpack(">II", f[1:9])
    end = addr + n
    if not 1 <= n <= models.READ_MAX_LEN:
        raise Refused("D2", "range", f"c0 length {n} outside 1..{models.READ_MAX_LEN}")
    if any(addr < hi and end > lo for lo, hi in FORBIDDEN):
        raise Refused("D2", "range", f"0x{addr:x}..0x{end:x} touches peripheral or system-register space")
    if not any(lo <= addr and end <= hi for lo, hi in ranges):
        raise Refused("D2", "range", f"0x{addr:x}..0x{end:x} is outside the allowed ranges")
    return addr, n


def c0_frame(address, length):
    b = bytes([models.CMD_READ]) + struct.pack(">II", address, length) + bytes(6)
    return b + bytes([sum(b) & 0xFF])


def read_request(address, length, ranges=APP_RANGES):
    """D2. The c0 request: c0, address BE32, length BE32, six zero bytes, sum. Refused("D2", ...) unless
    1 <= length <= models.READ_MAX_LEN and models.IMAGE_BASE <= address < address + length <= models.APP_END_MAX
    (or inside `ranges`, which only the command line's phases B-D widen)."""
    if not (0 <= address < 1 << 32 and 0 <= length < 1 << 32):
        raise Refused("D2", "range", "address or length out of range")
    f = c0_frame(address, length)
    check_read(f, ranges)
    return f


# ------------------------------------------------------------------------------------------ the link
def _pairing_error(ex):
    text = f"{type(ex).__name__} {ex}".lower()
    return any(w in text for w in ("auth", "pair", "bond", "encrypt", "insufficient"))


class Link:
    """One connection to one ring. Built from a sysble.Candidate handle; every Bluetooth call after the scan is here.
    The flags only identity() and layout() set gate subscribe() and every send (C6, I7, U17, U30).
    install=True names the failures with the install codes (I3, I5); read_ranges widens D2 for the command line's
    phases B-D (FORBIDDEN stays refused)."""

    def __init__(self, model, handle, events, *, install=False, read_ranges=APP_RANGES):
        """`model` = models.Model the caller expects (identify passes None until C3 names it); `handle` = the OS
        device object from the scan; `events` = Events."""
        self.model, self.handle, self.events = model, handle, events
        self.install, self.read_ranges = install, tuple(read_ranges)
        self.client = self.loop = None
        self.queue = asyncio.Queue()
        self._connected = False
        self.identity_ok = self.layout_ok = False
        self.subscribed = None                            # "6e40" | "de5b" once subscribed
        self.chars = {}
        self.strings = {"hardware": None, "firmware": None}
        self.frames_sent = self.writes = 0
        self.foreign = []                                 # frames found queued at a write (hex; records only)

    # ---- callbacks (bleak calls them on the loop thread; call_soon_threadsafe keeps the order either way)
    def _lost(self, _client=None):
        self._connected = False
        if self.loop is not None:
            self.loop.call_soon_threadsafe(self.queue.put_nowait, LOST)

    def _on(self, service):
        def cb(_sender, data):
            self.loop.call_soon_threadsafe(self.queue.put_nowait, (service, bytes(data)))
        return cb

    @property
    def connected(self):
        return self._connected

    async def connect(self):
        """C2/I3. bleak.BleakClient(handle, timeout=CONNECT_TIMEOUT, disconnected_callback=...), connect() within
        CONNECT_TIMEOUT + CONNECT_MARGIN; never pair (pair=False; Windows winrt use_cached_services=False, V3);
        any pairing or authentication error -> Refused("C2", "pairing", ...); other errors -> Stopped("C2", ...)."""
        code = "I3" if self.install else "C2"
        self.loop = asyncio.get_running_loop()
        try:
            from bleak import BleakClient
            self.client = BleakClient(self.handle, disconnected_callback=self._lost, timeout=models.CONNECT_TIMEOUT,
                                      pair=False, winrt={"use_cached_services": False})   # C2 never pair; V3 fresh
            await asyncio.wait_for(self.client.connect(), models.CONNECT_TIMEOUT + models.CONNECT_MARGIN)
        except asyncio.TimeoutError:
            raise Stopped(code, "timeout", f"no connection within "
                          f"{models.CONNECT_TIMEOUT + models.CONNECT_MARGIN:g} s") from None
        except Exception as ex:                           # C2: inside the error handling; an auth error stops
            if _pairing_error(ex):
                raise Refused(code, "pairing", "the ring asked for pairing; this program never pairs") from None
            raise Stopped(code, "connect_failed", f"the connection failed ({type(ex).__name__})") from None
        self._connected = True

    def _find(self, service, uuid, prop):
        """The characteristic `uuid` with property `prop` inside `service`; None unless exactly one."""
        hits = [ch for svc in self.client.services if str(svc.uuid).lower() == service
                for ch in svc.characteristics if str(ch.uuid).lower() == uuid and prop in ch.properties]
        return hits[0] if len(hits) == 1 else None

    async def _read(self, uuid, code):
        """THE ONLY PLACE A CHARACTERISTIC VALUE IS READ: hardware or firmware string, inside Device Information."""
        if uuid not in models.READ_ALLOWED:
            raise Refused(code, "read", f"read of {uuid} is not allowed")
        ch = self._find(models.DIS_SERVICE, uuid, "read")
        if ch is None:
            raise Refused(code, "layout", "no single readable Device Information string")
        try:
            return bytes(await asyncio.wait_for(self.client.read_gatt_char(ch), models.GATT_TIMEOUT))
        except asyncio.TimeoutError:
            raise Stopped(code, "timeout", f"a Device Information read took more than {models.GATT_TIMEOUT:g} s") \
                from None
        except Exception as ex:
            raise Stopped(code, "read_failed", f"a Device Information read failed ({type(ex).__name__})") from None

    def _emit_identity(self, model, supported, shown_only):
        self.events.emit("identity", hardware=self.strings["hardware"], firmware=self.strings["firmware"],
                         model=model.key if model else None, supported=supported, shown_only=shown_only)

    async def identity(self, expect=None, expect_code="D1"):
        """C3, C4 (I4, V3, V4). Read DIS hardware, then firmware (only models.READ_ALLOWED, each within
        GATT_TIMEOUT). Refused("C3") unless hardware is exactly one model's string, the model agrees with the
        caller's, and no mirror string appears; firmware is not read otherwise. Refused("C4") unless firmware is in
        that model's exact list. With `expect`: Refused(expect_code) unless hardware equals expect["hardware"] and
        firmware is in expect["firmware"] (expect_code: "D1" pre-read, "I4" install, "V4" check).
        Returns (model key, hardware, firmware) and sets identity_ok. Emits "identity" in every case it read
        something (a shown-only string is reported with supported=False)."""
        self.identity_ok = False
        if not self._connected:
            raise Stopped("I12", "link_lost", "the ring is not connected")
        raw = (await self._read(models.CHAR_HW_REV, "C3")).rstrip(b"\0")         # C3: hardware first
        self.strings["hardware"] = safe(raw.decode("ascii", "replace"))[1:-1][:64]
        model = next((m for m in models.MODELS.values() if raw == m.hardware.encode()), None)
        if model is None or (self.model is not None and model is not self.model) \
                or model.mirror.encode() in raw.upper():
            self._emit_identity(model, False, False)
            raise Refused("C3", "hardware", "the hardware string is not the expected ring's; nothing else was read")
        fw = (await self._read(models.CHAR_FW_REV, "C4")).rstrip(b"\0")          # C4
        self.strings["firmware"] = safe(fw.decode("ascii", "replace"))[1:-1][:64]
        text = fw.decode("ascii", "replace")
        if model.mirror.encode() in fw.upper():
            self._emit_identity(model, False, False)
            raise Refused("C3", "hardware", "the firmware string carries the other model's family")
        if text not in model.firmware or fw != text.encode("ascii"):
            shown = text in model.shown_only
            self._emit_identity(model, False, shown)
            raise Refused("C4", "shown_only" if shown else "firmware",
                          "this firmware version is shown only, never changed" if shown else
                          "the firmware string is not one this program knows")
        self._emit_identity(model, True, False)
        if expect is not None and (model.hardware != expect["hardware"] or text not in expect["firmware"]):
            raise Refused(expect_code, "other_ring", "the ring's strings differ from the ones read before")   # D1/I4/V4
        self.model = model
        self.identity_ok = True
        return model.key, model.hardware, text

    def layout(self):
        """C5/I5. 6E40 write (write-without-response) and notify exactly once; DE5B write and notify present.
        Refused("C5", "layout", ...) otherwise."""
        self.layout_ok = False
        found = {"cmd_w": self._find(models.CMD_SERVICE, models.CMD_WRITE, "write-without-response"),
                 "cmd_n": self._find(models.CMD_SERVICE, models.CMD_NOTIFY, "notify"),
                 "ota_w": self._find(models.OTA_SERVICE, models.OTA_WRITE, "write"),
                 "ota_n": self._find(models.OTA_SERVICE, models.OTA_NOTIFY, "notify")}
        ok = all(v is not None for v in found.values())
        self.events.emit("layout", ok=ok)
        if not ok:
            raise Refused("I5" if self.install else "C5", "layout", "the ring's GATT layout is not the expected one")
        self.chars, self.layout_ok = found, True

    async def mtu(self):
        """C9/I6. sysble.read_mtu(client, models.OTA_WRITE); returns it; the caller refuses outside MTU_RANGE."""
        if not self._connected:
            raise Stopped("I12", "link_lost", "the ring is not connected")
        return await sysble.read_mtu(self.client, models.OTA_WRITE)

    async def subscribe(self, service):
        """C6/I7. Notifications of models.CMD_NOTIFY ("6e40") or models.OTA_NOTIFY ("de5b") into this link's queue,
        within GATT_TIMEOUT. Refused before identity() passed and layout() was checked."""
        code = "I7" if service == "de5b" else "C6"
        if service not in ("6e40", "de5b") or self.subscribed is not None:
            raise Refused(code, "subscribe", "one subscription per link, to 6e40 or de5b only")
        if not (self.identity_ok and self.layout_ok):                            # C6 / I7 / U17
            raise Refused(code, "subscribe", "no subscription before the identity and layout gates passed")
        ch = self.chars["cmd_n" if service == "6e40" else "ota_n"]
        try:
            await asyncio.wait_for(self.client.start_notify(ch, self._on(service)), models.GATT_TIMEOUT)
        except asyncio.TimeoutError:
            raise Stopped(code, "timeout", f"the subscription took more than {models.GATT_TIMEOUT:g} s") from None
        except Exception as ex:
            raise Stopped(code, "subscribe_failed", f"the subscription failed ({type(ex).__name__})") from None
        self.subscribed = service

    async def _write(self, ch, data, response, code):
        if not self._connected:
            raise Stopped("I12", "link_lost", "the ring is not connected")
        self.writes += 1
        try:
            await asyncio.wait_for(self.client.write_gatt_char(ch, data, response=response), models.GATT_TIMEOUT)
        except asyncio.TimeoutError:
            raise Stopped(code, "timeout", f"a write took more than {models.GATT_TIMEOUT:g} s") from None
        except Exception as ex:                           # link loss, GATT error: stop, never retry
            raise Stopped(code, "write_failed", f"a write failed ({type(ex).__name__})") from None

    async def send_cmd(self, frame):
        """C6/D2. One 16-byte 6E40 frame from cmd_frame() or read_request(), write without response, within
        GATT_TIMEOUT. Refused before subscribe("6e40") or for any other opcode."""
        f = bytes(frame)
        if not (self.identity_ok and self.layout_ok and self.subscribed == "6e40"):          # C6
            raise Refused("C6", "order", "no 6E40 frame before identity, layout and the 6E40 subscription")
        if len(f) != 16 or f[0] not in models.CMD_ALLOWED:
            raise Refused("C6", "command", "only 03 and c0 frames may be sent")
        if f[0] == models.CMD_READ:
            check_read(f, self.read_ranges)                                        # D2
        elif f != battery_request():
            raise Refused("C6", "command", "03 only as the plain battery request")
        await self._write(self.chars["cmd_w"], f, False, "D2")
        self.frames_sent += 1

    def _queued_stop(self, where):
        """I10: anything queued before a frame or between its pieces belongs to no request."""
        if self.queue.empty():
            return
        item = self.queue.get_nowait()
        if item is LOST:
            raise Stopped("I12", "link_lost", f"the ring disconnected ({where})")
        self.foreign.append(item[1].hex())
        raise Stopped("I10", "queued", f"a notification arrived {where} while no reply was pending")

    async def send_ota(self, frame):
        """I10. One DE5B frame (already checked by ringupdate's write site) in pieces of at most OTA_WRITE_SIZE
        bytes, write with response, each within GATT_TIMEOUT. Stopped("I10", "queued", ...) if a notification is
        queued before the frame or between its pieces. Refused before subscribe("de5b")."""
        f = bytes(frame)
        if not (self.identity_ok and self.layout_ok and self.subscribed == "de5b"):          # I7 / U17 / U30
            raise Refused("I7", "order", "no DE5B frame before identity, layout and the DE5B subscription")
        if len(f) < 6 or f[0] != 0xBC or f[1] not in models.OTA_ALLOWED:
            raise Refused("I9", "command", "only DE5B 02 03 04 05 07 frames may be sent")
        await asyncio.sleep(0)
        for i in range(0, len(f), models.OTA_WRITE_SIZE):                         # I10
            self._queued_stop("before a frame" if i == 0 else "between the pieces of a frame")
            await self._write(self.chars["ota_w"], f[i:i + models.OTA_WRITE_SIZE], True, "I10")
        self.frames_sent += 1

    def get_nowait(self):
        """The next queued notification as (service, bytes), or None if nothing is queued;
        Stopped("I12", "link_lost") if the link dropped before it."""
        if self.queue.empty():
            return None
        item = self.queue.get_nowait()
        if item is LOST:
            raise Stopped("I12", "link_lost", "the ring disconnected")
        return item

    async def next_frame(self, timeout):
        """The next notification as (service, bytes) within `timeout`; Stopped("I12", "link_lost" | "timeout")."""
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout
        while True:
            item = self.get_nowait()
            if item is not None:
                return item
            if not self._connected:
                raise Stopped("I12", "link_lost", "the ring disconnected")
            left = end - loop.time()
            if left <= 0:
                raise Stopped("I12", "timeout", f"no notification within {timeout:g} s")
            try:
                item = await asyncio.wait_for(self.queue.get(), min(left, models.POLL))
            except asyncio.TimeoutError:
                continue
            if item is LOST:
                raise Stopped("I12", "link_lost", "the ring disconnected")
            return item

    def queued(self):
        """True if a notification is waiting (I10, D3 stray-frame checks)."""
        return not self.queue.empty()

    async def close(self):
        """Disconnect within DISCONNECT_TIMEOUT; never raises. Returns "ok", "no client" or "failed (...)"."""
        if self.client is None:
            return "no client"
        try:
            await asyncio.wait_for(self.client.disconnect(), models.DISCONNECT_TIMEOUT)
            return "ok"
        except (KeyboardInterrupt, SystemExit):
            raise
        except BaseException as ex:                       # includes a cancellation: report it, never raise
            return f"failed ({type(ex).__name__})"
        finally:
            self._connected = False


# ------------------------------------------------------------------------------------------ journal
def journal_save(path, record):
    """I1, I14. Write `record` (dict with "state" in JOURNAL_STATES) as JSON: temp file in the same folder, flush,
    os.fsync, os.replace, then fsync the folder where the system allows. Raises OSError on failure: the caller stops
    before the step the state announces (no 02 or 05 without its state on disk)."""
    if record.get("state") not in JOURNAL_STATES:
        raise ValueError("journal state")
    write_private(path, json.dumps(_scrub_all(record), indent=1))
    if hasattr(os, "O_DIRECTORY"):
        dfd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)


def journal_load(path):
    """The journal dict, or None if the file does not exist. JournalError if it cannot be read or parsed, or its
    state is not in JOURNAL_STATES (the runner then treats the ring as "check first", A5)."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read(1 << 20)
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError) as ex:
        raise JournalError(f"the journal cannot be read ({type(ex).__name__})") from None
    try:
        rec = json.loads(text)
    except ValueError:
        raise JournalError("the journal is not valid JSON") from None
    if not isinstance(rec, dict) or rec.get("state") not in JOURNAL_STATES:
        raise JournalError("the journal has no known state")
    return rec


def _lock_fd(fd, on):
    if os.name == "nt":
        import msvcrt
        os.lseek(fd, 0, 0)
        msvcrt.locking(fd, msvcrt.LK_NBLCK if on else msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, (fcntl.LOCK_EX | fcntl.LOCK_NB) if on else fcntl.LOCK_UN)


@contextlib.contextmanager
def journal_lock(path):
    """Context manager: an OS file lock on `path` + ".lock" (msvcrt.locking / fcntl.flock), held by ringupdate for
    its whole run so a new window start sees that an install is still running (A5). Raises JournalError("busy")
    if another process holds it, JournalError("cannot be opened") if the lock file cannot be created."""
    try:
        fd = os.open(f"{path}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as ex:
        raise JournalError(f"the journal lock cannot be opened ({type(ex).__name__})") from None
    try:
        try:
            _lock_fd(fd, True)
        except OSError:
            raise JournalError("busy") from None
        try:
            yield
        finally:
            _lock_fd(fd, False)
    finally:
        os.close(fd)


# ------------------------------------------------------------------------------------------ files
def write_private(path, data, exclusive=False):
    """Bytes or text to `path`, user-only (0600): exclusive = a new file only; else temp file, flush, fsync, replace."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0)
    target = path if exclusive else f"{path}.tmp"
    fd = os.open(target, flags | (os.O_EXCL if exclusive else os.O_TRUNC), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    if not exclusive:
        os.replace(target, path)


class SessionRecord:
    """Session mode (C1, I1): records/<YYYYMMDD-HHMMSS>-<kind>-<KEY>.json, created before any contact, then replaced
    through a temp file. Holds the ring key, never an address; names pass name_for_record()."""

    def __init__(self, folder, kind, key):
        self.folder, self.kind, self.key, self.path = folder, kind, key, None

    def save(self, m):
        try:
            text = json.dumps(_scrub_all(m), indent=1)
            if self.path is not None:
                write_private(self.path, text)
                return
            os.makedirs(self.folder, mode=0o700, exist_ok=True)
            stamp = f"{datetime.datetime.now():%Y%m%d-%H%M%S}"
            stem = os.path.join(self.folder, f"{stamp}-{self.kind}-{self.key or 'XXXX'}")
            for k in range(1, 100):
                p = stem + ("" if k == 1 else f"-{k}") + ".json"
                try:
                    write_private(p, text, exclusive=True)
                except FileExistsError:
                    continue
                self.path = p
                return
        except OSError as ex:
            raise RecordFailed(f"the record could not be written ({type(ex).__name__})") from None
        raise RecordFailed("too many records with the same time")


def _parts(p):
    return [x.lower() for x in re.split(r"[\\/]+", p)]


def _inside(p, top):
    p, top = os.path.normcase(p), os.path.normcase(top)
    return p == top or p.startswith(top.rstrip("\\/") + os.sep)


def out_problem(path):
    """Why `path` may not hold a record (None if it may). Checks the path as given and as it resolves (links,
    junctions): never a firmware folder; inside the repo only under out/ring-dumps (U32)."""
    a, r = os.path.abspath(path), os.path.realpath(path)
    if "firmware" in _parts(a) or "firmware" in _parts(r):
        return "it is (or resolves to) a firmware folder"
    if _inside(r, os.path.realpath(PROJECT)) and not _inside(r, os.path.realpath(DEFAULT_OUT)):
        return "inside the repo, records go under out/ring-dumps only"
    return None


class Record:
    """Command line runs: <base>/<sub...>/<stamp><suffix>[-k]/: a new folder per run; files created with 'x'; the
    manifest first created, later replaced through a temp file (r12read / r12update records, U32)."""

    def __init__(self, base, sub, suffix=""):
        self.base, self.sub, self.suffix, self.dir, self.has_manifest = base, tuple(sub), suffix, None, False

    def open(self):
        why = out_problem(self.base)
        if why:
            raise RecordFailed(f"the output folder is not allowed: {why}")
        parent = os.path.join(self.base, *self.sub)
        why = out_problem(parent)                         # where it resolves, before anything missing is created
        if why:
            raise RecordFailed(f"the record folder is not allowed: {why}")
        try:
            os.makedirs(parent, exist_ok=True)
            why = out_problem(parent)                     # where it is now, before the run folder is made in it
            if why:
                raise RecordFailed(f"the record folder is not allowed: {why}")
            stem = os.path.join(parent, f"{datetime.datetime.now():%Y%m%d-%H%M%S}{self.suffix}")
            for k in range(1, 100):
                d = stem + ("" if k == 1 else f"-{k}")
                try:
                    os.mkdir(d)
                except FileExistsError:
                    continue
                why = out_problem(d)
                if why:
                    os.rmdir(d)
                    raise RecordFailed(f"the record folder is not allowed: {why}")
                self.dir = d
                return d
        except OSError as ex:
            raise RecordFailed(f"cannot create the record folder ({type(ex).__name__}: {scrub(ex)})")
        raise RecordFailed("too many record folders with the same time")

    def write_bin(self, name, data):
        try:
            with open(os.path.join(self.dir, name), "xb") as f:
                f.write(data)
        except OSError as ex:
            raise RecordFailed(f"cannot write {name} ({type(ex).__name__})")

    def save(self, m):
        path = os.path.join(self.dir, "manifest.json")
        text = json.dumps(m, indent=1)
        try:
            if not self.has_manifest:
                with open(path, "x", encoding="utf-8") as f:
                    f.write(text)
                self.has_manifest = True
            else:
                with open(path + ".tmp", "w", encoding="utf-8") as f:
                    f.write(text)
                os.replace(path + ".tmp", path)
        except OSError as ex:
            raise RecordFailed(f"cannot write manifest.json ({type(ex).__name__})")


# ------------------------------------------------------------------------------------------ command line target
class CliRefused(Exception):
    """The command line's target selection said no. kind: args | none | r09-unlisted | r12-unlisted | banned |
    mismatch | many."""

    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


def other_model(model):
    return models.MODELS["r09" if model.key == "r12" else "r12"]


def select_target(found, not_addresses, only_address=None, expect_name=None, model=models.R12):
    """The command line's target (r12read / r12update rules, both models): from [(address, name)] exactly one device
    whose name fully matches the model's name, whose name key equals the address tail, at --address, with
    --expect-name. A device that looks like the other model at an address not given as --not-address, a device of
    this model at a --not-address address (except the shared stock name COLMI Ring 2), a name/address mismatch,
    none or more than one: CliRefused.
    A custom `expect_name` (not a stock name of the model) says nothing about the address or the model: it needs
    `only_address` and a name models.may_advertise accepts, and then only the device at that address with exactly
    that name counts. The hardware string decides the model after connecting (C3)."""
    banned = {norm_addr(a) for a in not_addresses}
    want = norm_addr(only_address) if only_address else None
    if want and want in banned:
        raise CliRefused("args", "the --address address is also given as --not-address")
    if expect_name is not None and not models.may_advertise(model.key, expect_name):
        raise CliRefused("args", f"--expect-name is not a name an {model.label} may have")
    custom = expect_name is not None and not model.name_re.fullmatch(expect_name)
    if custom and not want:
        raise CliRefused("args", "a custom --expect-name needs --address")
    other, cands = other_model(model), []
    for address, name in found:
        name = name or ""
        try:
            a = norm_addr(address)
        except ValueError:
            continue
        if other.like_re.search(name) and a not in banned:
            raise CliRefused(f"{other.key}-unlisted", f"a device named {safe(name)} ({mask(a)}) looks like an "
                             f"{other.label} but its address is not excluded; name it with --not-address so it can "
                             "never be picked. Not connecting to anything")
        m = model.name_re.fullmatch(name)
        if a in banned:
            if m and name != SHARED_STOCK_NAME:
                raise CliRefused("banned", f"a device named {safe(name)} has an address given as --not-address; "
                                 "not connecting to anything")
            continue
        if not m:
            if custom and a == want and name == expect_name:
                cands.append((address, name))
            continue
        if m.group("key") is not None and m.group("key").lower() != a[8:12]:
            raise CliRefused("mismatch", f"a device named {safe(name)} has an address ending {mask(a)}; the name "
                             "carries the last two address bytes. Not connecting to anything")
        if want and a != want:
            continue
        if expect_name is not None and name != expect_name:
            continue
        cands.append((address, name))
    if not cands:
        raise CliRefused("none", f"no {model.label} found" + (" at the --address address" if want else "")
                         + (" with --expect-name" if expect_name is not None else ""))
    if len(cands) > 1:
        names = ", ".join(f"{safe(n)} ({mask(a)})" for a, n in cands)
        raise CliRefused("many", f"more than one {model.label} is advertising ({names}); check --address and "
                         "--expect-name")
    return cands[0][0]


def name_twins(found, target, expect_name, not_addresses=()):
    """Other devices that advertise the expected name: a reason to refuse even when the address is exact (S6). The
    shared stock name COLMI Ring 2 on a --not-address device does not count (every stock R09 has it)."""
    t, banned = norm_addr(target), {norm_addr(x) for x in not_addresses}
    out = []
    for address, name in found:
        try:
            a = norm_addr(address)
        except ValueError:
            a = None
        if name == expect_name and a != t and not (name == SHARED_STOCK_NAME and a in banned):
            out.append(address)
    return out


# ------------------------------------------------------------------------------------------ finding the ring
class ScanFailed(Exception):
    """S1/S2: Bluetooth off, no permission, no adapter, or the scan failed. code, kind, text as Refused."""

    def __init__(self, code, kind, text):
        super().__init__(f"{code} {kind}: {text}")
        self.code, self.kind, self.text = code, kind, text


def scan_limit(seconds):
    """The outer time limit of any search with scans of `seconds`: that of the longest one (models.SCANS), each scan
    with its SCAN_MARGIN (S2)."""
    return (seconds + models.SCAN_MARGIN) * max(models.SCANS.values()) + 1.0


async def scan(seconds, **search):
    """sysble.scan(seconds, **search) (S1-S3) under scan_limit(); ScanFailed on any failure."""
    try:
        return await asyncio.wait_for(sysble.scan(seconds, **search), scan_limit(seconds))
    except sysble.ScanRefused as ex:
        raise ScanFailed(ex.code, ex.kind, ex.text) from None
    except asyncio.TimeoutError:
        raise ScanFailed("S2", "scan_failed", "the scan did not end in time") from None


def _mark(cand, salt):
    try:
        return sysble.mark_token(cand, salt)
    except sysble.ScanRefused:
        return None


async def session_find(s, events, other_code):
    """Session mode: search for as long as this kind of session may (models.SCANS), list the ring-like devices, select
    exactly one (S4-S6; with key, handle_ref and model from the session: D1 / I2 / V2 = `other_code`). An install
    checks the age of its pre-read again (H4), because the search can take minutes. Returns the sysble.Candidate;
    Refused or ScanFailed."""
    events.emit("step", name="scan")
    mark_salt, handle_salt = bytes.fromhex(s["mark_salt"]), bytes.fromhex(s["handle_salt"])
    scans = models.SCANS[s["kind"]]
    cands = await scan(models.SCAN_SECONDS, scans=scans, known_names=s["known_names"], not_mine=s["not_mine"],
                       mark_salt=mark_salt, key=s["key"],
                       on_scan=lambda n: events.emit("progress", unit="scan", done=n, total=scans))
    events.emit("candidates", heard=len(cands),
                rows=[{"name": c.name, "model": c.model, "key": c.key, "rssi": c.rssi, "ring_like": c.ring_like,
                       "candidate": c.candidate, "problem": c.problem, "mark": _mark(c, mark_salt),
                       "marked": sysble.is_marked(c, mark_salt, s["not_mine"])} for c in cands if c.ring_like])
    try:
        cand = sysble.select_one(cands, not_mine=frozenset(s["not_mine"]), mark_salt=mark_salt, model=s["model"],
                                 key=s["key"], ref=s["handle_ref"], handle_salt=handle_salt)
    except sysble.ScanRefused as ex:
        raise Refused(other_code if ex.kind == "other_ring" else ex.code, ex.kind, ex.text) from None
    if s["preread_at"] is not None and preread_age(s["preread_at"]) > models.PLAN_FRESH_SECONDS:                  # H4
        raise Refused("H4", "stale", "the install must start within 20 minutes of the pre-read")
    events.emit("ring", model=cand.model, key=cand.key, name=cand.name, rssi=cand.rssi,
                ref=sysble.handle_ref(cand, handle_salt))
    return cand


def is_scan(event):
    """True for the event session_find emits before each scan."""
    return event["type"] == "progress" and event.get("unit") == "scan"


def search_of(events):
    """The search in a session's events, for the records: the scans made and the devices heard (None if it did not
    end); None without a search. No device at all points to this computer's Bluetooth, other devices only to the
    ring."""
    scans = sum(map(is_scan, events))
    heard = [e.get("heard") for e in events if e["type"] == "candidates"]
    return {"scans": scans, "heard": heard[-1] if heard else None} if scans else None


async def cli_find(seconds, model, not_address, address, expect_name, log):
    """Command line: scan (active), show the ring-like devices with masked addresses, then select_target and the
    name-twins rule. Returns (handle, name, rssi, address); ScanFailed or CliRefused."""
    log(f"active scan for {seconds:g} s ...")
    cands = await scan(seconds)
    banned = {norm_addr(a) for a in not_address}
    found = [(getattr(c.handle, "address", ""), c.name) for c in cands]
    ringlike = [c for c in cands if c.ring_like]
    log(f"{len(cands)} devices heard; {len(ringlike)} ring-like:")
    for c in ringlike:
        try:
            listed = norm_addr(c.handle.address) in banned
        except ValueError:
            listed = False
        log(f"  {safe(c.name)}  {mask(getattr(c.handle, 'address', ''))}  rssi {c.rssi}"
            + ("  <- --not-address, not contacted" if listed else ""))
    target = select_target(found, not_address, address, expect_name, model)
    if name_twins(found, target, expect_name, not_address):
        raise CliRefused("twins", "another device also advertises the expected name; nothing was contacted")
    c = next(c for c in cands if getattr(c.handle, "address", None) == target)
    if c.problem is not None:                             # S5: also the ring's scan-response address
        raise CliRefused("mismatch", "the ring's name, scan response and Bluetooth address do not agree; nothing was "
                         "contacted")
    return c.handle, c.name, c.rssi, target


# ------------------------------------------------------------------------------------------ watchdog and console
class Watchdog:
    """If the program is still busy `seconds` after arming (a blocked Windows disconnect stops every asyncio
    timeout), end THIS process (os._exit; the link drops with it). bark() first tries a best-effort save, then a
    line on screen; a second timer ends the process HARD_GRACE s later even if that save or the console blocks."""

    def __init__(self, seconds, log, on_bark=None, code=16):
        self.log, self.on_bark, self.code, self._timers = log, on_bark, code, []
        self._lock, self._done = threading.Lock(), False
        self.arm(seconds)

    def _exit(self):
        with self._lock:
            if self._done:
                return
            self._done = True
        _hard_exit(self.code)

    def arm(self, seconds):
        self.cancel()
        self.seconds = seconds
        self._timers = [threading.Timer(seconds, self._bark), threading.Timer(seconds + models.HARD_GRACE, self._exit)]
        for t in self._timers:
            t.daemon = True
            t.start()

    def cancel(self):
        for t in self._timers:
            t.cancel()
        self._timers = []

    def _bark(self):
        try:
            if self.on_bark:
                self.on_bark()
        except BaseException:
            pass
        try:
            self.log(f"no end after {self.seconds:g} s: ending the program. The link drops with it.")
            sys.stdout.flush()
        except BaseException:
            pass
        finally:
            self._exit()


class _ScrubFormatter(logging.Formatter):
    def format(self, record):
        return scrub(super().format(record))


def quiet_console():
    """Nothing reaches the screen unmasked: library log lines, warnings and uncaught errors all pass scrub()."""
    os.environ.pop("BLEAK_LOGGING", None)
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(_ScrubFormatter("%(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [h]
    root.setLevel(logging.WARNING)
    logging.captureWarnings(True)
    logging.raiseExceptions = False

    def write(etype, value, tb):
        sys.stderr.write(scrub("".join(traceback.format_exception(etype, value, tb))))
    sys.excepthook = write
    threading.excepthook = lambda a: write(a.exc_type, a.exc_value, a.exc_traceback)
    sys.unraisablehook = lambda u: write(u.exc_type, u.exc_value, u.exc_traceback)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace", line_buffering=True)
        except Exception:
            pass
