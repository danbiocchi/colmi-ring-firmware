"""r12read.py -- READ-ONLY memory reads from a COLMI R12 over Bluetooth. The R12 counterpart of ringread.py.
That the c0 protocol is the same on the R12: docs/19-r12-audit.md 5.3.

A real run needs --confirm (a short note of your own, recorded in the run's manifest), --address and --expect-name.
Without them only --dry-run is possible. run() re-checks the real-run conditions itself (note, excluded addresses,
expected name, target address, chunk), so no caller can skip them.

What it can send, and nothing else:
  - one kind of frame: the c0 memory-read request, 16 bytes: c0, address (big-endian, bytes 1-4), length
    (big-endian, bytes 5-8, 1..512), six zero bytes, checksum (sum of bytes 0-14 & 0xff). Link.send_c0() is the
    single place anything is written to the ring (write without response, on 6e400002 in the 6e40fff0 service); it
    re-checks every frame with check_frame() and refuses anything else: another opcode, a bad checksum or tail,
    length 0 or above 512, a range outside the phase being run, any byte of peripheral (0x40000000-0x4fffffff) or
    system-register (0xe0000000+) space, and every frame before the identity gate has passed. There is no other
    opcode in this file: no 69, no bf, no phase E.
  - the notification subscription on 6e400003 (a descriptor write), made once, after the identity gate.
It reads exactly two characteristic values, both in the Device Information service (0x180A): hardware 0x2A27 and
firmware 0x2A26 (Link.read_dis). It never pairs or bonds. The scan is always passive (nothing is transmitted).

Which ring: --address names the R12; --not-address (optional, repeatable) names devices that must never be
contacted, such as an R09 you also own. The target is the one device at that address whose advertised name
fully matches "COLMI R12_XXXX" / "R12_XXXX" with XXXX = the last two address bytes and equals --expect-name. A device
at a --not-address address is never chosen; an R09-like name at an address not given as --not-address, an R12 name at a listed address, a
name/address mismatch, more than one candidate, or another device advertising the expected name stops the run
before any connection.

Identity gate (before any c0): the hardware string must be exactly RT11CR_V1.0 and the firmware string exactly
RT11CR_1.00.08_250514 (trailing NUL bytes only are ignored). Anything else, in particular any string with RT09,
disconnects without a single c0 frame and without subscribing.

The firmware file (--fw, required, no default) gives the app image range and the expected hash. It must be the R12
app image: wrapper magic e5c3bd81, both lengths and sum32 right, wrapper hardware string RT11CR_V1.0 and firmware
string RT11CR_1.00.08_250514, Realtek header ic_type 0x0c, image id 0x2793, image base 0x826000, exe base 0x826400,
payload length = file end, a correct image digest, the version parts 1.00.08_ and 250514 inside, no RT09 anywhere,
and an image end at or below 0x84e000. The R09 file and every other file are refused before any scan. A consistent
R12 image that is not the stock file (sha256 3223c2a3...) is refused unless --allow-non-stock-file is given; a match
with such a file exits 19, never 0.

Phases, one per run, named on the command line (ranges end exclusive; E = image end from the file, 0x848784 for
the stock file):
  A  app image      0x826000-E            compared with file bytes 0x50.. (only ctrl_flag bit 7, not_ready, may be
                                          cleared); expected sha256 of the stock image in flash 751316f5...
  B  flash outside  0x800000-0x826000 and E-0x880000
  C  mask ROM       0x0-0x41000           (the R09's C1; its C2 and C3 rows are left out: found by probing, may reboot)
  D  RAM            0x200000-0x210000     (read twice; blocks that changed between the reads are listed, not fatal)
Phase A is the only phase needed for the first gate (does the ring run the file?). The ranges of B, C and D are
the ones ringread.py read on the R09 without a fault, with the R12 image end. They are
safe on the R12 ONLY BY INFERENCE from the R09: the R12 image targets the same ROM build and memory layout (doc 19
section 2); the R12's ROM, flash layout and RAM size have not been read. Peripheral and system-register space is
refused in every phase.

Reading: requests of 112..512 bytes (--chunk, default 112 = 8 reply frames, as proven on the R09); one request in
flight; a reply is ceil(n/14) frames "c0 + 14 data bytes + checksum" with no address and no sequence number, so
every checksum is verified, frames are counted, the last frame's padding must be zero, nothing may arrive before a
request or after its last frame (quiet time: at least 30 ms and at least twice the longest gap between the frames
of that reply), each reply has a time limit, and after the last block of a range a 1 s quiet time must pass with no
frame. Every block is read twice in a row and both reads must be equal (phase D: see above). There are no retries:
on any doubt the run stops, keeps what was read (<range>.partial.bin), saves the manifest and disconnects. Stop
texts on screen never carry reply bytes (they can be ring memory); the doubtful frame is kept in the manifest only.

    python -I -B tools/r12read.py --phase A --fw STOCK/RT11CR_1.00.08_250514.bin --dry-run
    python -I -B tools/r12read.py --phase A --fw STOCK/RT11CR_1.00.08_250514.bin --address AA:BB:CC:DD:EE:FF --expect-name "COLMI R12_EEFF" --confirm "phase A read"

(run from the repo root; --dry-run prints every frame, sends nothing and loads no Bluetooth library.)
Output: out/ring-dumps/r12/<YYYYMMDD-HHMMSS>-<phase>/ (PRIVATE: holds the address, and B and D hold health
history, pairing data and keys): one .bin per range and manifest.json (first saved before connecting). Never
uploaded, never copied into docs. --out may not be (or resolve to) a firmware folder, nor a repo folder outside
out/ring-dumps.
Exit codes: 0 done (phase A: match with the stock image) | 2 bad arguments | 10 refused, nothing contacted |
11 stopped after connecting | 12 scan failed | 13 connection failed | 14 identity gate refused, no c0 sent |
15 record not written | 16 ended by the watchdog | 17 phase A done: the ring differs from the file |
18 firmware file refused | 19 phase A done: the ring equals a file that is NOT the stock image | 20 interrupted.
"""
import argparse, asyncio, datetime, hashlib, json, logging, math, os, re, struct, sys, threading, traceback

TOOL_VERSION = "1.3"

# ---- the one frame this tool sends
C0 = 0xC0
FRAME_LEN, FRAME_DATA, MAX_LEN, DEFAULT_CHUNK, MIN_CHUNK = 16, 14, 512, 112, 112

# ---- identity
EXPECTED_HW = "RT11CR_V1.0"
EXPECTED_FW = "RT11CR_1.00.08_250514"
DIS_SERVICE = "0000180a-0000-1000-8000-00805f9b34fb"
CHAR_FW_REV = "00002a26-0000-1000-8000-00805f9b34fb"
CHAR_HW_REV = "00002a27-0000-1000-8000-00805f9b34fb"
READ_ALLOWED = {CHAR_HW_REV: "hardware", CHAR_FW_REV: "firmware"}      # nothing else is ever read
CMD_SERVICE = "6e40fff0-b5a3-f393-e0a9-e50e24dcca9e"
CHAR_WRITE = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"
CHAR_NOTIFY = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"

# ---- the firmware file (QRing wrapper + Realtek header; fwbuild.py, fwinfo.py, doc 14 section 11.3)
WRAP, HDR_SIZE = 0x50, 0x400
MAGIC = bytes.fromhex("e5c3bd81")
IC_TYPE, IMAGE_ID, IMAGE_BASE, EXE_BASE = 0x0C, 0x2793, 0x826000, 0x826400
CTRL_FLAG_OFF, NOT_READY = 2, 0x80              # image byte 2 = ctrl_flag low byte; bit 7 not_ready (doc 09 section 1)
DIGEST_OFF = 0x174                              # header offset of the Realtek image digest
APP_END_MAX = 0x84E000                          # the update staging area; app slot and FTL end at or below it (doc 19 2.1)
VERSION_PARTS = (b"1.00.08_", b"250514")       # the ring builds its DIS firmware string from these (doc 19 5.6)
STOCK_FILE_SHA = "3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28"
STOCK_FLASH_SHA = "751316f5ef4863e4c101f608ac154e2a8096f69acfc1927f6eb20a6a4d3fc9e7"

# ---- memory (doc 14 sections 3 and 12; doc 19 section 2)
FORBIDDEN = [(0x40000000, 0x50000000), (0xE0000000, 0x100000000)]
FLASH_START, FLASH_END = 0x800000, 0x880000
ROM_START, ROM_KNOWN_END = 0x0, 0x41000
RAM_START, RAM_END = 0x200000, 0x210000
PHASES = ("A", "B", "C", "D")

# ---- names, addresses, screen (copied from r12_identify.py; the screen masks are wider here)
R12_NAME = re.compile(r"(?:COLMI )?R12_([0-9A-F]{4})", re.I)
R09_NAME = re.compile(r"R09|RING\s*2\b", re.I)
RINGLIKE = re.compile(r"COLMI|\bR[01]\d_|\bR[01]\d\b", re.I)
R09_HW = re.compile(r"RT09", re.I)
ADDR = re.compile(r"^[0-9a-f]{12}$")
ADDR_SEP = re.compile(r"(?i)(?:[0-9a-f]{2}[:\-. ]){5}[0-9a-f]{2}")
ADDR_BARE = re.compile(r"(?i)(?<![0-9a-f])(?<![0-9a-f]{4}-)[0-9a-f]{12}(?![0-9a-f])")    # not a UUID's last part
PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # the repo root
DEFAULT_OUT = os.path.join(PROJECT, "out", "ring-dumps")

# ---- time limits (the tests shorten them; test_r12read.py pins the production values)
CONNECT_TIMEOUT, CONNECT_MARGIN, DISCONNECT_TIMEOUT, REPLY_TIMEOUT, GATT_TIMEOUT = 20.0, 5.0, 10.0, 3.0, 5.0
EXTRA_WAIT, QUIET_FACTOR, QUIET_MAX = 0.03, 2.0, 0.3   # quiet time after a reply: max(30 ms, 2 x longest gap), <= 0.3 s
RANGE_QUIET = 1.0                               # quiet time after the last block of a range
SESSION_BASE, PER_REQUEST, SESSION_MAX = 60.0, 0.5, 3600.0
WATCHDOG_EXTRA, CLOSE_GRACE, HARD_GRACE = 60.0, 20.0, 5.0
EXIT_OK, EXIT_REFUSED, EXIT_STOPPED, EXIT_SCAN, EXIT_CONNECT = 0, 10, 11, 12, 13
EXIT_IDENTITY, EXIT_RECORD, EXIT_HUNG, EXIT_DIFFERENT, EXIT_FILE = 14, 15, 16, 17, 18
EXIT_NOT_STOCK, EXIT_INTERRUPTED = 19, 20
_hard_exit = os._exit                           # replaced in tests


class Refused(Exception):
    """The script will not connect. kind: args | none | r09-unlisted | banned | mismatch | many."""

    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


class UnsafeCommand(Exception):
    """A frame, read or range this tool must never send or read."""


class FileRefused(Exception):
    """The firmware file is not the R12 app image this tool is for."""


class ReadDoubt(Exception):
    """A reply that cannot be trusted: stop. `frame` (the doubtful frame, possibly ring memory) is never part of
    the message; it goes to the private manifest only."""

    def __init__(self, message, frame=None):
        super().__init__(message)
        self.frame = frame


class RingLost(Exception):
    """The ring disconnected."""


class RecordFailed(Exception):
    """The private record could not be written."""


# ------------------------------------------------------------------------------------------ addresses and screen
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
    return ADDR_BARE.sub(_mask_hit, ADDR_SEP.sub(_mask_hit, str(text)))


def safe(text):
    """Device-supplied text for the screen: escaped (no control characters) and with addresses masked."""
    return scrub(ascii(str(text)))


def select_target(found, not_addresses, only_address=None, expect_name=None):
    """Copy of r12_identify.select_target (test_r12read.py checks that both give the same answers)."""
    banned = {norm_addr(a) for a in not_addresses}
    want = norm_addr(only_address) if only_address else None
    if want and want in banned:
        raise Refused("args", "the --address address is also given as --not-address")
    cands = []
    for address, name in found:
        name = name or ""
        try:
            a = norm_addr(address)
        except ValueError:
            continue
        if R09_NAME.search(name) and a not in banned:
            raise Refused("r09-unlisted", f"a device named {safe(name)} ({mask(a)}) looks like an R09 but its address "
                          "is not excluded; name it with --not-address so it can never be picked. Not connecting to anything")
        m = R12_NAME.fullmatch(name)
        if a in banned:
            if m:
                raise Refused("banned", f"a device named {safe(name)} has an address given as --not-address; "
                              "not connecting to anything")
            continue
        if not m:
            continue
        if m.group(1).lower() != a[8:12]:
            raise Refused("mismatch", f"a device named {safe(name)} has an address ending {mask(a)}; an R12's name "
                          "carries the last two address bytes. Not connecting to anything")
        if want and a != want:
            continue
        if expect_name is not None and name != expect_name:
            continue
        cands.append((address, name))
    if not cands:
        raise Refused("none", "no R12 found" + (" at the --address address" if want else "")
                      + (" with --expect-name" if expect_name is not None else ""))
    if len(cands) > 1:
        names = ", ".join(f"{safe(n)} ({mask(a)})" for a, n in cands)
        raise Refused("many", f"more than one R12 is advertising ({names}); check --address and --expect-name")
    return cands[0][0]


def name_twins(found, target, expect_name):
    """Other devices that advertise the expected name: a reason to refuse even when the address is exact."""
    t = norm_addr(target)
    out = []
    for address, name in found:
        try:
            a = norm_addr(address)
        except ValueError:
            a = None
        if name == expect_name and a != t:
            out.append(address)
    return out


# ------------------------------------------------------------------------------------------ the firmware file
def _cstr(b):
    return b.split(b"\0", 1)[0]


def load_fw(path):
    """Read and check the firmware file. Returns a dict; raises FileRefused unless it is the R12 app image."""
    try:
        with open(path, "rb") as f:
            d = f.read(WRAP + (APP_END_MAX - IMAGE_BASE) + 1)
    except OSError as ex:
        raise FileRefused(f"cannot read the firmware file ({type(ex).__name__})")
    if len(d) < WRAP + HDR_SIZE + 16:
        raise FileRefused("file too short for wrapper, header and payload")
    if IMAGE_BASE + len(d) - WRAP > APP_END_MAX:
        raise FileRefused(f"image would end past 0x{APP_END_MAX:x}")
    if d[:4] != MAGIC:
        raise FileRefused("wrapper magic is not e5 c3 bd 81")
    body_len, body_len2, sum32 = struct.unpack_from("<III", d, 4)
    if body_len != len(d) - WRAP or body_len2 != body_len:
        raise FileRefused("wrapper body lengths do not match the file size")
    if sum32 != sum(d[WRAP:]) & 0xFFFFFFFF:
        raise FileRefused("wrapper sum32 is wrong")
    if b"RT09" in d.upper():
        raise FileRefused("the file contains RT09 (an R09 string)")
    if _cstr(d[0x30:0x50]) != EXPECTED_HW.encode() or any(d[0x30 + len(EXPECTED_HW):0x50]):
        raise FileRefused(f"wrapper hardware string is {safe(_cstr(d[0x30:0x50]))}, not {EXPECTED_HW}")
    if _cstr(d[0x10:0x30]) != EXPECTED_FW.encode() or any(d[0x10 + len(EXPECTED_FW):0x30]):
        raise FileRefused(f"wrapper firmware string is {safe(_cstr(d[0x10:0x30]))}, not {EXPECTED_FW}")
    h = d[WRAP:WRAP + HDR_SIZE]
    ic, image_id, payload_len = h[0], struct.unpack_from("<H", h, 4)[0], struct.unpack_from("<I", h, 8)[0]
    exe_base, image_base = struct.unpack_from("<I", h, 0x1C)[0], struct.unpack_from("<I", h, 0x28)[0]
    if ic != IC_TYPE:
        raise FileRefused(f"ic_type 0x{ic:02x}, not 0x{IC_TYPE:02x}")
    if image_id != IMAGE_ID:
        raise FileRefused(f"image id 0x{image_id:04x}, not the app image 0x{IMAGE_ID:04x}")
    if image_base != IMAGE_BASE or exe_base != EXE_BASE:
        raise FileRefused(f"image base 0x{image_base:x} / exe base 0x{exe_base:x}, not 0x{IMAGE_BASE:x} / 0x{EXE_BASE:x}")
    if WRAP + HDR_SIZE + payload_len != len(d):
        raise FileRefused("header payload_len does not reach the end of the file")
    payload = d[WRAP + HDR_SIZE:]
    digest = hashlib.sha256(h[0x0C:0x174] + h[0x194:0x2F0] + h[0x3F0:0x400] + payload).digest()
    if digest != h[DIGEST_OFF:DIGEST_OFF + 32]:
        raise FileRefused("the image digest in the header is wrong")
    body = d[WRAP:]
    if not all(p in body for p in VERSION_PARTS):
        raise FileRefused("the image does not hold the version parts of " + EXPECTED_FW)
    activated = bytearray(body)
    activated[CTRL_FLAG_OFF] &= ~NOT_READY & 0xFF
    return {"path": path, "name": os.path.basename(path), "size": len(d), "sha256": hashlib.sha256(d).hexdigest(),
            "body": body, "end": IMAGE_BASE + len(body), "expected_sha256": hashlib.sha256(activated).hexdigest(),
            "is_stock_file": hashlib.sha256(d).hexdigest() == STOCK_FILE_SHA}


def compare_app(body, got, limit=50):
    """Phase A verdict. The only allowed difference is ctrl_flag bit 7 (not_ready) cleared on the ring."""
    def same(i):
        if i >= len(got) or i >= len(body):
            return False
        if i == CTRL_FLAG_OFF:
            return got[i] in (body[i], body[i] & ~NOT_READY & 0xFF)
        return got[i] == body[i]
    runs, i, n = [], 0, max(len(body), len(got))
    while i < n and len(runs) < limit:
        if same(i):
            i += 1
            continue
        j = i
        while j < n and not same(j):
            j += 1
        runs.append([hex(IMAGE_BASE + i), j - i])
        i = j
    match = not runs and len(got) == len(body)
    return {"matches_file": match, "not_ready_cleared": match and got[CTRL_FLAG_OFF] != body[CTRL_FLAG_OFF],
            "sha256": hashlib.sha256(got).hexdigest(), "equals_stock_flash_sha256":
            hashlib.sha256(got).hexdigest() == STOCK_FLASH_SHA, "differences": runs}


# ------------------------------------------------------------------------------------------ ranges and frames
def touches_forbidden(lo, hi):
    return any(lo < f_hi and hi > f_lo for f_lo, f_hi in FORBIDDEN)


def phase_ranges(phase, app_end):
    """(name, start, end) ranges of a phase; end exclusive. app_end comes from the checked firmware file."""
    if not IMAGE_BASE < app_end <= APP_END_MAX:
        raise UnsafeCommand(f"image end 0x{app_end:x} outside 0x{IMAGE_BASE:x}..0x{APP_END_MAX:x}")
    table = {"A": [("app", IMAGE_BASE, app_end)],
             "B": [("flash_low", FLASH_START, IMAGE_BASE), ("flash_high", app_end, FLASH_END)],
             "C": [("rom_known", ROM_START, ROM_KNOWN_END)],
             "D": [("ram", RAM_START, RAM_END)]}
    if phase not in table:
        raise UnsafeCommand(f"no phase {phase!r}")
    for _name, lo, hi in table[phase]:
        if touches_forbidden(lo, hi):
            raise UnsafeCommand(f"phase {phase} range 0x{lo:x}..0x{hi:x} touches a forbidden range")
    return table[phase]


def c0_frame(addr, n):
    b = bytes([C0]) + struct.pack(">II", addr, n) + bytes(6)
    return b + bytes([sum(b) & 0xFF])


def check_frame(f, allowed):
    """The guard of the send site. Returns (address, length) of a c0 request that is wholly inside one of
    `allowed` (name, start, end) and outside FORBIDDEN; raises UnsafeCommand for anything else."""
    f = bytes(f)
    if len(f) != FRAME_LEN:
        raise UnsafeCommand(f"frame of {len(f)} bytes")
    if f[0] != C0:
        raise UnsafeCommand(f"opcode {f[0]:02x} is not c0; this tool sends nothing else")
    if sum(f[:15]) & 0xFF != f[15]:
        raise UnsafeCommand("bad checksum")
    if any(f[9:15]):
        raise UnsafeCommand("c0 frame with a non-zero tail")
    addr, n = struct.unpack(">II", f[1:9])
    if not 1 <= n <= MAX_LEN:
        raise UnsafeCommand(f"length {n} outside 1..{MAX_LEN}")
    end = addr + n
    for lo, hi in FORBIDDEN:
        if addr < hi and end > lo:
            raise UnsafeCommand(f"0x{addr:x}..0x{end:x} touches forbidden range 0x{lo:x}..0x{hi:x}")
    if not any(lo <= addr and end <= hi for _name, lo, hi in allowed):
        raise UnsafeCommand(f"0x{addr:x}..0x{end:x} is outside the ranges of this phase")
    return addr, n


# ------------------------------------------------------------------------------------------ the Bluetooth link
class Link:
    """One connection to one device. Every Bluetooth call of the tool is in this class."""

    def __init__(self, dev, allowed):
        self.dev, self.allowed = dev, list(allowed)
        self.client = self.queue = self.loop = None
        self.connected = self.identity_ok = self.subscribed = False
        self.frames_sent = 0
        self._wch = self._nch = None

    def _lost(self, _client=None):
        self.connected = False
        if self.loop is not None:
            self.loop.call_soon_threadsafe(self.queue.put_nowait, None)

    def _on_notify(self, _sender, data):
        self.loop.call_soon_threadsafe(self.queue.put_nowait, bytes(data))

    async def connect(self):
        from bleak import BleakClient
        self.loop, self.queue = asyncio.get_running_loop(), asyncio.Queue()
        self.client = BleakClient(self.dev, timeout=CONNECT_TIMEOUT, disconnected_callback=self._lost)
        await asyncio.wait_for(self.client.connect(), CONNECT_TIMEOUT + CONNECT_MARGIN)
        self.connected = True

    def find(self, service, uuid, prop):
        """The characteristic object `uuid` with property `prop` inside `service`; None unless exactly one."""
        hits = [ch for svc in self.client.services if str(svc.uuid).lower() == service
                for ch in svc.characteristics if str(ch.uuid).lower() == uuid and prop in ch.properties]
        return hits[0] if len(hits) == 1 else None

    async def read_dis(self, ch):
        """THE ONLY PLACE A CHARACTERISTIC VALUE IS READ: hardware or firmware string, inside Device Information."""
        uuid = str(ch.uuid).lower()
        if uuid not in READ_ALLOWED or str(ch.service_uuid).lower() != DIS_SERVICE:
            raise UnsafeCommand(f"read of {uuid} is not allowed")
        return bytes(await asyncio.wait_for(self.client.read_gatt_char(ch), GATT_TIMEOUT))

    async def subscribe(self):
        """The only other write: the notification descriptor of 6e400003, after the identity gate."""
        if not self.identity_ok:
            raise UnsafeCommand("subscription before the identity gate passed")
        await asyncio.wait_for(self.client.start_notify(self._nch, self._on_notify), GATT_TIMEOUT)
        self.subscribed = True

    async def send_c0(self, f):
        """THE ONLY PLACE A FRAME IS WRITTEN TO THE RING. Refuses anything check_frame() does not pass."""
        if not (self.identity_ok and self.subscribed):
            raise UnsafeCommand("no frame may be sent before the identity gate passed")
        check_frame(f, self.allowed)
        if not self.connected:
            raise RingLost("the ring is not connected")
        self.frames_sent += 1
        try:
            await asyncio.wait_for(self.client.write_gatt_char(self._wch, bytes(f), response=False), GATT_TIMEOUT)
        except asyncio.TimeoutError:
            raise ReadDoubt(f"the write of a request did not complete within {GATT_TIMEOUT:g} s") from None

    async def close(self):
        if self.client is None:
            return "no client"
        try:
            await asyncio.wait_for(self.client.disconnect(), DISCONNECT_TIMEOUT)
            return "ok"
        except Exception as ex:
            return f"failed ({type(ex).__name__})"


async def identity_gate(link, m):
    """Read the hardware string, then the firmware string, from Device Information. Returns None if both are
    exactly the R12's and the command characteristics exist (then link.identity_ok is set); else the reason."""
    chars = {CHAR_HW_REV: link.find(DIS_SERVICE, CHAR_HW_REV, "read"), CHAR_FW_REV: link.find(DIS_SERVICE, CHAR_FW_REV, "read")}
    for uuid, want in ((CHAR_HW_REV, EXPECTED_HW), (CHAR_FW_REV, EXPECTED_FW)):
        label, ch = READ_ALLOWED[uuid], chars[uuid]
        if ch is None:
            return f"no single readable {label} string in Device Information"
        try:
            raw = await link.read_dis(ch)
        except UnsafeCommand:
            raise
        except Exception as ex:
            return f"read of the {label} string failed ({type(ex).__name__})"
        text = raw.rstrip(b"\0").decode("ascii", "replace")
        m["strings"][label], m["raw_hex"][label] = text, raw.hex()
        if R09_HW.search(text):
            return f"the {label} string {safe(text)} is an R09's"
        if raw.rstrip(b"\0") != want.encode("ascii"):
            return f"the {label} string is {safe(text)}, not {want}"
    wch = link.find(CMD_SERVICE, CHAR_WRITE, "write-without-response")
    nch = link.find(CMD_SERVICE, CHAR_NOTIFY, "notify")
    if wch is None or nch is None:
        return "the command characteristics 6e400002 / 6e400003 were not found"
    link._wch, link._nch = wch, nch
    link.identity_ok = True
    return None


# ------------------------------------------------------------------------------------------ reading
class Reader:
    def __init__(self, link, chunk, keep_changed=False):
        if not MIN_CHUNK <= chunk <= MAX_LEN:
            raise UnsafeCommand(f"chunk {chunk} outside {MIN_CHUNK}..{MAX_LEN}")
        self.link, self.chunk, self.keep_changed = link, chunk, keep_changed
        self.other = []                    # notifications that are not c0 frames (kept for the manifest)
        self.partial = {}                  # range name -> bytes read so far (both reads equal)
        self.changed = {}                  # range name -> block addresses that differed between the reads (phase D)
        self.stray = False                 # a stray c0 frame was seen: the partial read may be shifted (keep_partials)

    def _queued(self, where):
        """Take what is already queued without waiting. Any c0 frame here belongs to no request: stop."""
        while True:
            try:
                f = self.link.queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            if f is None:
                raise RingLost(f"the ring disconnected ({where})")
            if f[:1] == bytes([C0]):
                self.stray = True
                raise ReadDoubt(f"a c0 frame arrived {where}", frame=f)
            self.other.append(f.hex())

    async def request(self, addr, n):
        """One c0 request and its complete, checked reply."""
        need = math.ceil(n / FRAME_DATA)
        await asyncio.sleep(0)
        self._queued(f"before the request for 0x{addr:x}")
        await self.link.send_c0(c0_frame(addr, n))
        loop = asyncio.get_running_loop()
        deadline = loop.time() + REPLY_TIMEOUT
        data, got, times = bytearray(), 0, []
        while got < need:
            left = deadline - loop.time()
            if left <= 0:
                raise ReadDoubt(f"0x{addr:x}: {got} of {need} reply frames within {REPLY_TIMEOUT:g} s")
            try:
                f = self.link.queue.get_nowait()
            except asyncio.QueueEmpty:
                try:
                    f = await asyncio.wait_for(self.link.queue.get(), left)
                except asyncio.TimeoutError:
                    continue
            if f is None:
                raise RingLost(f"the ring disconnected while reading 0x{addr:x} ({got} of {need} frames)")
            if f[:1] != bytes([C0]):
                self.other.append(f.hex())
                continue
            if len(f) != FRAME_LEN:
                raise ReadDoubt(f"0x{addr:x}: reply frame of {len(f)} bytes", frame=f)
            if sum(f[:15]) & 0xFF != f[15]:
                raise ReadDoubt(f"0x{addr:x}: bad checksum in reply frame {got + 1}", frame=f)
            data += f[1:15]
            got += 1
            times.append(loop.time())
        gap = max((b - a for a, b in zip(times, times[1:])), default=0.0)
        await asyncio.sleep(max(EXTRA_WAIT, min(QUIET_MAX, QUIET_FACTOR * gap)))
        self._queued(f"after the last reply frame for 0x{addr:x}")
        if any(data[n:]):
            raise ReadDoubt(f"0x{addr:x}: padding of the last reply frame is not zero")
        return bytes(data[:n])

    async def read_range(self, name, start, end, progress=None):
        self.partial[name] = out = bytearray()
        a = start
        while a < end:
            n = min(self.chunk, end - a)
            first = await self.request(a, n)
            second = await self.request(a, n)
            if first != second:
                if not self.keep_changed:
                    raise ReadDoubt(f"0x{a:x}: the two reads of this block differ")
                self.changed.setdefault(name, []).append(hex(a))
            out += first
            a += n
            if progress:
                progress(a - start, end - start)
        await asyncio.sleep(RANGE_QUIET)            # a one-frame lag always leaves one frame behind: catch it here
        self._queued(f"in the quiet time after the last block of {name}")
        return bytes(out)


# ------------------------------------------------------------------------------------------ records
def _stamp():
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")


def _parts(p):
    return [x.lower() for x in re.split(r"[\\/]+", p)]


def _inside(p, top):
    p, top = os.path.normcase(p), os.path.normcase(top)
    return p == top or p.startswith(top.rstrip("\\/") + os.sep)


def out_problem(path):
    """Why `path` may not hold a record (None if it may). Checks the path as given and as it resolves (links,
    junctions): never a firmware folder; inside the repo only under out/ring-dumps."""
    a, r = os.path.abspath(path), os.path.realpath(path)
    if "firmware" in _parts(a) or "firmware" in _parts(r):
        return "it is (or resolves to) a firmware folder"
    project = os.path.realpath(PROJECT)
    if _inside(r, project) and not _inside(r, os.path.realpath(DEFAULT_OUT)):
        return "inside the repo, records go under out/ring-dumps only"
    return None


class Record:
    """out/ring-dumps/r12/<stamp>-<phase>[-k]/: a new folder per run, files created with 'x' (never overwritten)."""

    def __init__(self, base, phase):
        self.base, self.phase, self.dir, self.has_manifest = base, phase, None, False

    def open(self):
        why = out_problem(self.base)
        if why:
            raise RecordFailed(f"the output folder is not allowed: {why}")
        parent = os.path.join(self.base, "r12")
        why = out_problem(parent)                      # where r12 resolves, before anything missing is created
        if why:
            raise RecordFailed(f"the record folder is not allowed: {why}")
        try:
            os.makedirs(parent, exist_ok=True)
            why = out_problem(parent)                  # where r12 is now, before the run folder is made in it
            if why:
                raise RecordFailed(f"the record folder is not allowed: {why}")
            stem = os.path.join(parent, f"{_stamp()}-{self.phase}")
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
        """First call creates manifest.json; later calls replace it through a temp file (never half-written)."""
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


# ------------------------------------------------------------------------------------------ the run
async def scan(seconds):
    from bleak import BleakScanner
    seen = await BleakScanner.discover(timeout=seconds, return_adv=True, scanning_mode="passive")
    return {address: (dev, adv.local_name, adv.rssi) for address, (dev, adv) in seen.items()}


class Watchdog:
    """If the program is still busy `seconds` after arming (a blocked Windows disconnect stops every asyncio
    timeout), end the process; the link drops with it. bark() first tries a best-effort save, then a line on screen;
    a second timer ends the process HARD_GRACE s later even if that save or the console blocks."""

    def __init__(self, seconds, log, on_bark=None):
        self.log, self.on_bark, self._timers = log, on_bark, []
        self._lock, self._done = threading.Lock(), False
        self.arm(seconds)

    def _exit(self):
        with self._lock:
            if self._done:
                return
            self._done = True
        _hard_exit(EXIT_HUNG)

    def arm(self, seconds):
        self.cancel()
        self.seconds = seconds
        self._timers = [threading.Timer(seconds, self._bark), threading.Timer(seconds + HARD_GRACE, self._exit)]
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


def n_requests(ranges, chunk):
    return 2 * sum(math.ceil((hi - lo) / chunk) for _n, lo, hi in ranges)


def session_budget(ranges, chunk):
    return min(SESSION_MAX, SESSION_BASE + n_requests(ranges, chunk) * PER_REQUEST)


def dry_run(args, fw, ranges, log):
    """Print every frame a real run would send, each through the send site's guard. Sends nothing."""
    total = 0
    for name, lo, hi in ranges:
        log(f"{name}: 0x{lo:x}..0x{hi:x} ({hi - lo} bytes), blocks of up to {args.chunk} bytes, each read twice")
        a = lo
        while a < hi:
            n = min(args.chunk, hi - a)
            f = c0_frame(a, n)
            check_frame(f, ranges)
            log(f"  {f.hex()}  x2")
            total += 2
            a += n
    log(f"dry run: {total} c0 frames would be sent, plus one notification subscription; nothing was sent")
    return EXIT_OK


STRAY_NOTE = ("a stray c0 frame was seen (before a request, after a reply or in the end-of-range quiet time): the "
              "blocks may be shifted by one frame; do not use this data")
PARTIAL_NOTE = ("each block's two reads were equal, but the range was not completed or its end-of-range quiet check "
                "did not finish")
CHANGED_NOTE = ("some blocks differed between the two reads (listed in double_read; the first read is kept), and the "
                "range was not completed or its end-of-range quiet check did not finish")


def keep_partials(reader, m, rec, state):
    """Write each range read so far once, as <range>.partial.bin. Its note says whether a stray frame was seen and
    whether blocks differed between the two reads (phase D keeps those; they are listed)."""
    if reader is None:
        return
    for name, buf in list(reader.partial.items()):
        if buf and name not in state["partials"]:
            data = bytes(buf)
            rec.write_bin(f"{name}.partial.bin", data)
            state["partials"].add(name)
            changed = reader.changed.get(name)
            m["partial"][name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                  "note": STRAY_NOTE if reader.stray else CHANGED_NOTE if changed else PARTIAL_NOTE}
            if changed:
                m["partial"][name]["double_read"] = {"changed_blocks": changed[:200], "count": len(changed)}


async def session(link, args, fw, ranges, m, rec, log, state):
    """Connect, identity gate, subscribe, read, compare. Always saves, then disconnects, in `finally`."""
    reader = None
    try:
        try:
            await link.connect()
        except Exception as ex:
            m["connect_error"] = f"{type(ex).__name__}: {ex}"
            return
        m["connected"] = True
        why = await identity_gate(link, m)
        if why:
            m["identity"] = "refused: " + why
            m["stopped"] = "identity gate: " + why
            return
        m["identity"] = "ok"
        log(f"identity: hardware {safe(m['strings']['hardware'])}, firmware {safe(m['strings']['firmware'])}: ok")
        await link.subscribe()
        reader = state["reader"] = Reader(link, args.chunk, keep_changed=(args.phase == "D"))
        for name, lo, hi in ranges:
            last = [0]

            def prog(done, total, name=name):
                pct = done * 100 // total
                if pct >= last[0] + 10 or done == total:
                    last[0] = pct
                    log(f"  {name}: {done}/{total} bytes ({pct} %)")
            t0 = asyncio.get_running_loop().time()
            data = await reader.read_range(name, lo, hi, prog)
            secs = asyncio.get_running_loop().time() - t0
            rec.write_bin(f"{name}.bin", data)
            m["ranges"][name] = {"start": hex(lo), "end": hex(hi), "bytes": len(data),
                                 "sha256": hashlib.sha256(data).hexdigest(), "seconds": round(secs, 1),
                                 "double_read": "equal" if name not in reader.changed else
                                 {"changed_blocks": reader.changed[name][:200], "count": len(reader.changed[name])}}
            del reader.partial[name]
            if args.phase == "A":
                m["result"] = compare_app(fw["body"], data)
    except (ReadDoubt, RingLost, RecordFailed) as ex:
        m["stopped"] = f"{type(ex).__name__}: {ex}"
        if getattr(ex, "frame", None) is not None:
            m["doubt_frame"] = ex.frame.hex()          # private record only; never on screen
        if isinstance(ex, RecordFailed):
            state["record_failed"] = True
    except asyncio.CancelledError:
        deadline = state.get("deadline_at")
        m["stopped"] = m.get("stopped") or ("the session deadline was reached"
                                            if deadline is not None and asyncio.get_running_loop().time() >= deadline - 0.1
                                            else "interrupted (the run was cancelled, for example by Ctrl+C)")
        raise
    except Exception as ex:
        m["stopped"] = f"unexpected {type(ex).__name__}: {ex}"
    finally:
        try:
            finish(link, reader, m, rec, log, state)
        finally:
            if state.get("dog") is not None:
                state["dog"].arm(DISCONNECT_TIMEOUT + CLOSE_GRACE)
            m["disconnect"] = await link.close()
            try:
                rec.save(m)                           # adds the disconnect status
            except RecordFailed:
                state["record_failed"] = True


def finish(link, reader, m, rec, log, state):
    """Keep what was read, save the manifest and show the result: all before the disconnect."""
    try:
        keep_partials(reader, m, rec, state)
    except RecordFailed as ex:
        state["record_failed"] = True
        log(f"could not keep the partial read: {ex}")
    if reader is not None:
        m["other_notifications"] = reader.other[:200]
    m["frames_sent"] = link.frames_sent
    m["finished"] = datetime.datetime.now().isoformat(timespec="seconds")
    try:
        rec.save(m)
    except RecordFailed as ex:
        state["record_failed"] = True
        log(f"could not write the record: {ex}")
    state["shown"] = True
    if m.get("stopped"):
        log(f"STOPPED: {m['stopped']}")
    for name, r in m["ranges"].items():
        log(f"  {name}: {r['bytes']} bytes, sha256 {r['sha256'][:16]}..., double read "
            + (r["double_read"] if isinstance(r["double_read"], str) else f"{r['double_read']['count']} blocks changed"))
    res = m.get("result")
    if res:
        if res["matches_file"]:
            log("RESULT: the ring's app image equals the file"
                + (" (only ctrl_flag not_ready is cleared, as the ROM does when it accepts an image)"
                   if res["not_ready_cleared"] else "")
                + (("; it IS the audited stock image" + (" (sha256 751316f5..., as expected in flash)"
                                                           if res["equals_stock_flash_sha256"] else
                                                           " (not_ready still set, so the sha256 is not 751316f5...)"))
                   if m["fw_file"]["is_stock_file"] else
                   "; the file is NOT the audited stock image, so this is NOT the first-gate result")
                + f"; sha256 {res['sha256']}")
        else:
            log(f"RESULT: DIFFERENT from the file; differing runs [address, length]: {res['differences']}")
    log(f"{link.frames_sent} c0 frames sent; record: {rec.dir} (private)")


def emergency_save(link, m, rec, state):
    """Called by the watchdog from its own thread just before the hard exit: best effort, never raises."""
    try:
        m["stopped"] = m.get("stopped") or "ended by the watchdog"
        m["frames_sent"] = link.frames_sent
        keep_partials(state.get("reader"), m, rec, state)
    finally:
        rec.save(m)


def real_run_problem(args):
    """run() re-checks what parse() checks for a real run, so no caller can skip it."""
    go = getattr(args, "confirm", None)
    if not isinstance(go, str) or not go.strip() or len(go) > 2000:
        return "a real run needs --confirm (your own note for this run, recorded in its manifest)"
    name = getattr(args, "expect_name", None)
    if not isinstance(name, str) or not R12_NAME.fullmatch(name):
        return "a real run needs --expect-name with the R12's advertised name"
    try:
        target = norm_addr(getattr(args, "address", None))
        banned = {norm_addr(a) for a in (getattr(args, "not_address", None) or [])}
    except ValueError:
        return "a real run needs the R12's address (--address) and valid --not-address addresses"
    if target in banned:
        return "the R12 address is also given as --not-address"
    chunk = getattr(args, "chunk", None)
    if type(chunk) is not int or not MIN_CHUNK <= chunk <= MAX_LEN:
        return f"a real run needs a chunk of {MIN_CHUNK}..{MAX_LEN} bytes"
    return None


async def run(args, log=print):
    show = log

    def log(text):                                # every screen line of a run passes scrub() here
        show(scrub(text))
    try:
        fw = load_fw(args.fw)
    except FileRefused as ex:
        log(f"firmware file refused: {ex}. Nothing was contacted.")
        return EXIT_FILE
    if not fw["is_stock_file"] and not getattr(args, "allow_non_stock_file", False):
        log("firmware file refused: it is a consistent R12 image but NOT the stock file (sha256 3223c2a3...); pass "
            "--allow-non-stock-file to read against it. Nothing was contacted.")
        return EXIT_FILE
    ranges = phase_ranges(args.phase, fw["end"])
    log(f"firmware file {safe(fw['name'])}: {fw['size']} bytes, sha256 {fw['sha256'][:16]}...; image 0x{IMAGE_BASE:x}.."
        f"0x{fw['end']:x}; expected in flash: sha256 {fw['expected_sha256'][:16]}..."
        + (" (the stock 1.00.08_250514 file)" if fw["is_stock_file"] else " (NOT the stock file)"))
    if args.dry_run:
        return dry_run(args, fw, ranges, log)

    why = real_run_problem(args)
    if why:
        log(f"not connecting: {why}. Nothing was contacted.")
        return EXIT_REFUSED
    banned = list(args.not_address)
    log(f"passive scan for {args.scan_seconds:g} s: listening only, nothing is transmitted ...")
    try:
        seen = await scan(args.scan_seconds)
    except Exception as ex:
        log(f"scan failed: {type(ex).__name__}: {ex}")
        log("is Bluetooth on? Nothing was contacted.")
        return EXIT_SCAN
    ringlike = [(a, n, r) for a, (_d, n, r) in seen.items() if n and RINGLIKE.search(n)]
    log(f"{len(seen)} devices heard; {len(ringlike)} with a ring-like name:")
    for a, n, r in ringlike:
        try:
            listed = norm_addr(a) in {norm_addr(b) for b in banned}
        except ValueError:
            listed = False
        log(f"  {safe(n)}  {mask(a)}  rssi {r}" + ("  <- --not-address, not contacted" if listed else ""))
    found = [(a, n) for a, (_d, n, _r) in seen.items()]
    try:
        target = select_target(found, banned, args.address, args.expect_name)
    except Refused as ex:
        log(f"not connecting: {ex}")
        return EXIT_REFUSED
    if name_twins(found, target, args.expect_name):
        log("not connecting: another device also advertises the expected name; nothing was contacted")
        return EXIT_REFUSED
    dev, name, rssi = seen[target]
    log(f"target: {safe(name)} ({mask(target)}), rssi {rssi}; phase {args.phase}")

    rec = Record(args.out or DEFAULT_OUT, args.phase)
    m = {"tool": "tools/r12read.py", "tool_version": TOOL_VERSION, "phase": args.phase,
         "confirm": args.confirm, "started": datetime.datetime.now().isoformat(timespec="seconds"),
         "fw_file": {k: fw[k] for k in ("name", "size", "sha256", "expected_sha256", "is_stock_file")}
         | {"image_end": hex(fw["end"])},
         "scan": "passive", "name": name, "address": target, "rssi": rssi,
         "chunk": args.chunk, "planned_ranges": [[n, hex(lo), hex(hi)] for n, lo, hi in ranges],
         "connected": False, "identity": None, "strings": {}, "raw_hex": {}, "ranges": {}, "partial": {},
         "frames_sent": 0, "stopped": None, "disconnect": None}
    try:
        rec.open()
        rec.save(m)                               # the record exists before any contact
    except RecordFailed as ex:
        log(f"not connecting: {ex}")
        return EXIT_RECORD
    state = {"shown": False, "record_failed": False, "reader": None, "partials": set(), "dog": None}
    link = Link(dev, ranges)
    budget = session_budget(ranges, args.chunk)
    log(f"connecting (read-only; at most {budget:g} s) ...")
    state["dog"] = dog = Watchdog(budget + WATCHDOG_EXTRA, log, lambda: emergency_save(link, m, rec, state))
    loop = asyncio.get_running_loop()
    state["deadline_at"] = loop.time() + budget
    try:
        await asyncio.wait_for(session(link, args, fw, ranges, m, rec, log, state), budget)
    except Exception as ex:                       # the session deadline (TimeoutError) or an unexpected error
        m["stopped"] = m["stopped"] or f"{type(ex).__name__}: {ex or 'session deadline'}"
        if not state["shown"]:
            try:
                finish(link, state["reader"], m, rec, log, state)
            except Exception:
                pass
    finally:
        dog.cancel()
    try:
        rec.save(m)
    except RecordFailed:
        state["record_failed"] = True
    log("disconnected." if m["disconnect"] == "ok" else
        f"disconnect: {m['disconnect']} (the link drops when this program exits)")
    if not m["connected"]:
        log(f"connection failed: {m.get('connect_error') or m['stopped']}")
        return EXIT_CONNECT
    if m["identity"] != "ok":
        return EXIT_IDENTITY
    if state["record_failed"]:
        return EXIT_RECORD
    if m["stopped"]:
        return EXIT_STOPPED
    if args.phase == "A" and not m["result"]["matches_file"]:
        return EXIT_DIFFERENT
    if args.phase == "A" and not m["fw_file"]["is_stock_file"]:
        return EXIT_NOT_STOCK
    return EXIT_OK


# ------------------------------------------------------------------------------------------ command line, console
class _Parser(argparse.ArgumentParser):
    def error(self, message):                       # argparse echoes stray values; never echo an address
        super().error(scrub(message))


def _read_list(p, path, what):
    try:
        with open(path, encoding="utf-8-sig") as f:
            lines = [ln.split("#", 1)[0].strip() for ln in f]
    except (OSError, UnicodeError) as ex:
        p.error(f"cannot read {what} ({type(ex).__name__}); it must be a UTF-8 text file")
    return [ln for ln in lines if ln]


def parse(argv=None):
    p = _Parser(description="Read-only c0 memory reads from a COLMI R12. See the module docstring.",
                allow_abbrev=False)
    p.add_argument("--phase", required=True, choices=PHASES)
    p.add_argument("--fw", required=True, help="the R12 firmware file the ring should run (no default)")
    p.add_argument("--allow-non-stock-file", action="store_true", help="accept a consistent R12 image that is not the stock file")
    p.add_argument("--dry-run", action="store_true", help="print the frames; scan, connect and send nothing")
    p.add_argument("--confirm", metavar="TEXT", help="your own note for this run, recorded in its manifest (real runs)")
    p.add_argument("--not-address", metavar="ADDR", action="append", default=[],
                   help="an address that must never be contacted, e.g. your R09 (repeatable)")
    p.add_argument("--address", metavar="ADDR", help="the R12's Bluetooth address (real runs)")
    p.add_argument("--expect-name", metavar="NAME", help="the R12's advertised name, e.g. 'COLMI R12_XXXX' (real runs)")
    p.add_argument("--scan-seconds", type=float, default=12.0)
    p.add_argument("--chunk", type=int, default=DEFAULT_CHUNK, help=f"bytes per c0 request, {MIN_CHUNK}..{MAX_LEN}")
    p.add_argument("--out", help="output base folder (default out/ring-dumps); never a firmware folder")
    args = p.parse_args(argv)
    if not MIN_CHUNK <= args.chunk <= MAX_LEN:
        p.error(f"--chunk must be {MIN_CHUNK}..{MAX_LEN}")
    if not 2.0 <= args.scan_seconds <= 60.0:
        p.error("--scan-seconds must be 2..60")
    if args.out:
        why = out_problem(args.out)
        if why:
            p.error(f"--out is not allowed: {why}")
    if args.dry_run:
        return args
    if args.confirm is None or not args.confirm.strip() or len(args.confirm) > 2000:
        p.error("a real run needs --confirm with a short note for this run (or use --dry-run)")
    if not args.address:
        p.error("a real run needs --address (the R12's Bluetooth address)")
    try:
        banned = {norm_addr(a) for a in args.not_address}
        if norm_addr(args.address) in banned:
            p.error("the --address address is also given as --not-address")
    except ValueError:
        p.error("addresses must be six hex bytes separated by colons")
    if not args.expect_name or not R12_NAME.fullmatch(args.expect_name):
        p.error("a real run needs --expect-name with the R12's advertised name (COLMI R12_XXXX)")
    return args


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


def main(argv=None):
    quiet_console()
    args = parse(argv)
    try:
        return asyncio.run(run(args))
    except KeyboardInterrupt:
        sys.stderr.write("interrupted; the record keeps what was read (see its manifest)\n")
        return EXIT_INTERRUPTED


if __name__ == "__main__":
    sys.exit(main())
