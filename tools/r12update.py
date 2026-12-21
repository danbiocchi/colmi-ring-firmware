"""r12update.py -- firmware update (OTA over DE5B) for a COLMI R12 (hardware RT11CR_V1.0, firmware
RT11CR_1.00.08_250514). Design notes: PLAN section 5 (not published).

*** THIS WRITES FIRMWARE TO A RING. *** A real run needs --address, --expect-name, --expect-sha matching the image you
built and checked, and --confirm (a short note of your own, recorded in the run's private manifest).
--dry-run and --emu touch no Bluetooth library and write no file.

    python -I -B tools/r12update.py --image IMG --dry-run
    python -I -B tools/r12update.py --image IMG --emu STOCK/RT11CR_1.00.08_250514.bin
    python -I -B tools/r12update.py --image IMG --address AA:BB:CC:DD:EE:FF --expect-name "COLMI R12_EEFF"
        --expect-sha <12+ hex> --confirm "install r12h1" [--not-address ADDR ...] [--restart-stale]

(run from the repo root). --dry-run prints every frame a real run would write (each through the real write site,
against a Python stand-in that answers like a perfect ring); --emu runs the whole update against fakering_r12_ota.py
(the R12 vendor file's own DE5B/OTA code in emu.py; the --emu file must be the stock R12 file).

Flow of a real run (PLAN 5.1): preflight of the image bytes (read once; those bytes are hashed, checked and sent) ->
manifest saved (out/ring-dumps/r12/updates/<stamp>/manifest.json, PRIVATE: it holds the address and the reply
bytes) -> passive scan -> exact target (r12read's selection) -> connect (time limit) -> identity gate (Device
Information hardware string, then firmware string) -> MTU -> DE5B notification subscription (time limit; required
before any write) -> 07 (idle) -> 02 -> 03 x n -> 07 (state 3, every byte written) -> 04 -> 05 -> wait up to 10 s:
a disconnect is "05 sent, ring disconnected; install NOT confirmed until phase A"; a cmd-04 frame with status 3 is
"05 refused by the ring"; any other frame stops; no disconnect is "install NOT confirmed". Then the manifest is saved
and the r12read phase A command is printed. No reconnect, no retry, and never the word "installed":
a clean upload never proves an install (the R12's 03 drops the results of its flash calls, and 05 never replies);
only r12read phase A does (PLAN 3.4).

What it can write, and nothing else: DE5B frames 02 (type 1 only), 03, 04, 05, 07, on de5bf72a, with response, in
pieces of at most 180 bytes. Updater._send_frame is the single place anything is written; it refuses every other
command, a malformed frame, an 02 of type 4, with another total or with a crc16/sum16 other than the file's, an 03 out
of sequence, past the declared size or carrying bytes other than the file's next bytes, 04/05/07 with a payload, any
frame out of order (state machine, U24), any frame while a reply is pending or after 05, every write before the
identity gate passed and before the subscription. It reads only Device Information 2a27 and 2a26. It never pairs or
bonds. Below the Updater, BleTransport itself refuses the subscription and every write until identity_gate() has set
its identity_ok flag (as r12read's Link does).

Refusals (PLAN 5.2; each has a test in test_r12update.py and a mutation in mutate_r12update.py):
  U1  file unreadable / not parsable by fwbuild / any fwbuild hard check FAIL      U2  wrapper hw string != RT11CR_V1.0
  U3  wrapper fw string != RT11CR_1.00.08_250514    U4  RT09 anywhere              U5  ic_type / image id / bases
  U6  UUID != the ROM UUID       U7  ctrl_flag != 0x0981      U8  crc16 != 0       U9  digest wrong
  U10 total outside 0x2800..0x24050; header + payload > 0x24000 or != body; image end > 0x84a000
  U11 body > 0x235ad (erase-ahead limit)            U12 r12branchcheck D: a BL into flash past the end (crash = refusal)
  U13 --expect-sha shorter than 12 hex / not a prefix of the sha256 (parse and run())
  U14 --confirm / --address / --expect-name missing (parse and run())
  U15 the address also given as --not-address        U16 target selection (r12read's rules, name twins)
  U17 DIS hardware != RT11CR_V1.0 (firmware then not read); DIS firmware != RT11CR_1.00.08_250514; no
      subscription and no frame before the identity gate passed (Updater, BleTransport: identity_ok)
  U18 MTU outside 185..255                          U19 07 state != 0 (--restart-stale: 2/3/4 restart with 02)
  U20 write site: command not 02/03/04/05/07, malformed frame
  U21 02 not type 1, total != file length, or crc16/sum16 not the file's
  U22 03 sequence / more data than declared / bytes other than the file's next bytes
  U23 04/05/07 with a payload                       U24 order (state machine)
  U25 non-zero status, bad reply, 6 s silence, disconnect, write error, any frame while no reply is pending
      (checked before every frame and before every further piece of a frame; limit: a stale frame that arrives
      during a frame's LAST piece cannot be told from that frame's reply, see stage 2 NOTES "Review fixes")
  U26 --emu/--dry-run with real-run arguments; an empty --emu; --emu with a non-stock vendor file
  U27 time limits, session limit, watchdog, Ctrl-C  U28 no pairing; an authentication error on connect stops
  U29 run() re-checks the real-run conditions; the Updater re-hashes its bytes before the first write; run()'s test
      seam `ring` takes only a fakering_r12_ota.R12OtaRing, and only with --emu
  U30 no write before the subscription; writes with response only      U31 after 05 (see the flow)
  U32 outputs: --dry-run/--emu write nothing; a real run writes only its manifest, under out/ring-dumps/r12/updates/
      by default; --out may name a folder OUTSIDE the project (r12read's rule, copied: e.g. the tests' temp folder),
      never a firmware folder and never elsewhere inside the project; no address and no reply bytes on screen
Copied from fwupdate.py (file unchanged): Updater, extended (PLAN 5.3). Copied from r12read.py (file unchanged): the
address and screen helpers, the target selection, the output-folder rules, the console guard, the watchdog and the
Ctrl-C path. test_r12update.py checks that the copies give the same answers (drift tests). Imported: fwbuild,
fwupdate.frame, r12branchcheck.dangling.

Exit codes: 0 dry run done, or 05 sent and the ring disconnected (install NOT confirmed: run phase A; exit 0 is NOT
"installed", a wrapper must not read it so) | 2 bad
arguments | 10 refused, nothing contacted | 11 stopped after connecting | 12 scan failed | 13 connection failed |
14 identity gate refused, nothing written | 15 record not written | 16 ended by the watchdog | 17 MTU refused, nothing
written | 18 image refused | 20 interrupted | 21 the ring is mid-update (refused at 07) | 22 05 refused by the ring |
23 05 sent, no disconnect within 10 s.
"""
import argparse, asyncio, datetime, hashlib, json, logging, math, os, re, struct, sys, threading, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import fwbuild                                              # noqa: E402
from fwupdate import frame                                  # noqa: E402  (imported unchanged)
import r12branchcheck                                       # noqa: E402

TOOL_VERSION = "1.0"

# ---- what the ring must be (Device Information) and the GATT names used
EXPECTED_HW = "RT11CR_V1.0"
EXPECTED_FW = "RT11CR_1.00.08_250514"
DIS_SERVICE = "0000180a-0000-1000-8000-00805f9b34fb"
CHAR_FW_REV = "00002a26-0000-1000-8000-00805f9b34fb"
CHAR_HW_REV = "00002a27-0000-1000-8000-00805f9b34fb"
READ_ALLOWED = {CHAR_HW_REV: "hardware", CHAR_FW_REV: "firmware"}      # nothing else is ever read
DE5B_SERVICE = "de5bf728-d711-4e47-af26-65e3012a5dc7"
CHAR_WRITE = "de5bf72a-d711-4e47-af26-65e3012a5dc7"
CHAR_NOTIFY = "de5bf729-d711-4e47-af26-65e3012a5dc7"

# ---- the image (fwbuild layout; PLAN 1.1-1.3)
WRAP, HS = 0x50, 0x400
APP_SLOT, IMAGE_BASE, EXE_BASE, APP_END_MAX = 0x24000, 0x826000, 0x826400, 0x84A000
TOTAL_MIN, TOTAL_MAX, BODY_SAFE_MAX = 0x2800, 0x24050, 0x235AD
IC_TYPE, IMAGE_ID, CTRL_FLAG = 0x0C, 0x2793, 0x0981
UUID = bytes.fromhex("f94c6b7e11c5eb118282f74a0c0cef5b")
STOCK_FILE_SHA = "3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28"
MAX_READ = 0x30000                                          # bytes read from --image at most (U10 refuses far less)

# ---- the write site
ALLOWED = {0x02, 0x03, 0x04, 0x05, 0x07}
MAX_PAYLOAD, CHUNK, WRITE_SIZE = 0x504, 0x400, 180
MTU_RANGE = (185, 255)
REPLY_CMD = {0x02: 0x02, 0x03: 0x03, 0x04: 0x04, 0x07: 0x07}       # 05 has no reply in state 4

# ---- names, addresses, screen (copied from r12read.py)
R12_NAME = re.compile(r"(?:COLMI )?R12_([0-9A-F]{4})", re.I)
R09_NAME = re.compile(r"R09|RING\s*2\b", re.I)
RINGLIKE = re.compile(r"COLMI|\bR[01]\d_|\bR[01]\d\b", re.I)
R09_HW = re.compile(r"RT09", re.I)
ADDR = re.compile(r"^[0-9a-f]{12}$")
ADDR_SEP = re.compile(r"(?i)(?:[0-9a-f]{2}[:\-. ]){5}[0-9a-f]{2}")
ADDR_BARE = re.compile(r"(?i)(?<![0-9a-f])(?<![0-9a-f]{4}-)[0-9a-f]{12}(?![0-9a-f])")    # not a UUID's last part
SHA_PREFIX = re.compile(r"[0-9a-fA-F]{12,64}")
PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # the repo root
DEFAULT_OUT = os.path.join(PROJECT, "out", "ring-dumps")

# ---- time limits (the tests shorten them; test_r12update.py pins the production values)
CONNECT_TIMEOUT, CONNECT_MARGIN, DISCONNECT_TIMEOUT, REPLY_TIMEOUT, GATT_TIMEOUT = 20.0, 5.0, 10.0, 6.0, 5.0
AFTER_05_WAIT, MTU_WAIT, SCAN_MARGIN, POLL = 10.0, 5.0, 10.0, 0.1
SESSION_BASE, PER_FRAME, SESSION_MAX = 60.0, 1.0, 600.0
WATCHDOG_EXTRA, CLOSE_GRACE, HARD_GRACE = 30.0, 20.0, 5.0
EXIT_OK, EXIT_REFUSED, EXIT_STOPPED, EXIT_SCAN, EXIT_CONNECT = 0, 10, 11, 12, 13
EXIT_IDENTITY, EXIT_RECORD, EXIT_HUNG, EXIT_MTU, EXIT_IMAGE = 14, 15, 16, 17, 18
EXIT_INTERRUPTED, EXIT_MID_UPDATE, EXIT_05_REFUSED, EXIT_NO_DISCONNECT = 20, 21, 22, 23
_hard_exit = os._exit                           # replaced in tests

STALE_NOTE = "the ring may be left in OTA state 2, 3 or 4: safe, the old app runs"
AFTER_05_NOTE = "05 was sent (or may have been): the ring may activate the image; NOT confirmed; run phase A"
NOT_CONFIRMED = "install NOT confirmed until phase A"


class Refused(Exception):
    """The script will not connect. kind: args | none | r09-unlisted | banned | mismatch | many (r12read's)."""

    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


class UnsafeFrame(Exception):
    """A frame, read or subscription this tool must never send or make now (the write site's refusal)."""


class Stopped(Exception):
    """The update stopped (U25, U31). The message never carries reply bytes or raw library text."""


class MidUpdate(Stopped):
    """07 said the ring is not idle (U19)."""

    def __init__(self, state):
        super().__init__(f"the ring is mid-update (OTA state {state}); it is safe and the old app runs; "
                         "(--restart-stale restarts it). Nothing but 07 was written")
        self.state = state


class RecordFailed(Exception):
    """The private record could not be written."""


# ------------------------------------------------------------------------------------------ addresses and screen
# (copied from r12read.py; test_r12update.py section H checks the copies)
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


# ------------------------------------------------------------------------------------------ the image (U1-U12)
def preflight(data):
    """[(refusal, text)] for an image (empty list = every check of U1-U12 passed), and facts about it."""
    data = bytes(data)
    facts = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "chunks": math.ceil(len(data) / CHUNK),
             "is_stock": hashlib.sha256(data).hexdigest() == STOCK_FILE_SHA}
    p = []
    try:
        img = fwbuild.Image(data)
    except ValueError as ex:
        return [("U1", f"not a parsable OTA image: {safe(ex)}")], facts
    p += [("U1", f"fwbuild check failed: {m}") for lvl, m in img.checks() if lvl == "FAIL"]
    if data[0x30:0x50] != EXPECTED_HW.encode() + bytes(0x20 - len(EXPECTED_HW)):
        p.append(("U2", f"wrapper hardware string is {safe(data[0x30:0x50].split(bytes(1))[0].decode("latin-1"))}, not exactly "
                        f"{EXPECTED_HW} (NUL padded)"))
    if data[0x10:0x30] != EXPECTED_FW.encode() + bytes(0x20 - len(EXPECTED_FW)):
        p.append(("U3", f"wrapper firmware string is {safe(data[0x10:0x30].split(bytes(1))[0].decode("latin-1"))}, not exactly "
                        f"{EXPECTED_FW} (NUL padded)"))
    if b"RT09" in data.upper():
        p.append(("U4", "the file contains RT09 (an R09 string)"))
    body = data[WRAP:]
    ic, _sv, flag, iid, crc, plen = struct.unpack_from("<BBHHHI", body, 0)
    exe_base, image_base = struct.unpack_from("<I", body, 0x1C)[0], struct.unpack_from("<I", body, 0x28)[0]
    if ic != IC_TYPE:
        p.append(("U5", f"ic_type 0x{ic:02x} is not 0x{IC_TYPE:02x}"))
    if iid != IMAGE_ID:
        p.append(("U5", f"image id 0x{iid:04x} is not the app image 0x{IMAGE_ID:04x}"))
    if image_base != IMAGE_BASE or exe_base != EXE_BASE:
        p.append(("U5", f"image base 0x{image_base:x} / exe base 0x{exe_base:x} are not 0x{IMAGE_BASE:x} / 0x{EXE_BASE:x}"))
    if body[0x0C:0x1C] != UUID:
        p.append(("U6", "image UUID differs from the one the ROM requires"))
    if flag != CTRL_FLAG:
        p.append(("U7", f"ctrl_flag 0x{flag:04x} is not 0x{CTRL_FLAG:04x} (not_ready set, bit 9 clear; PLAN 1.5)"))
    if crc != 0:
        p.append(("U8", "header crc16 is not 0 (the ROM would take its CRC path)"))
    if fwbuild.image_digest(body[:HS], body[HS:HS + plen]) != body[0x174:0x194]:
        p.append(("U9", "the header digest does not match (the ROM would refuse the image)"))
    if not TOTAL_MIN <= len(data) <= TOTAL_MAX:
        p.append(("U10", f"total 0x{len(data):x} outside the ring's 0x{TOTAL_MIN:x}..0x{TOTAL_MAX:x}"))
    if HS + plen > APP_SLOT or HS + plen != len(body):
        p.append(("U10", f"header + payload 0x{HS + plen:x} does not fit the app slot 0x{APP_SLOT:x} or the file body"))
    if IMAGE_BASE + len(body) > APP_END_MAX:
        p.append(("U10", f"the image would end at 0x{IMAGE_BASE + len(body):x}, past 0x{APP_END_MAX:x}"))
    if len(body) > BODY_SAFE_MAX:
        p.append(("U11", f"body 0x{len(body):x} > 0x{BODY_SAFE_MAX:x} (the 03 erase-ahead limit, doc 13 1.3)"))
    try:
        bad = r12branchcheck.dangling(data)
    except Exception as ex:                             # never let a checker bug turn into "accepted"
        bad = [(0, "?", 0, f"r12branchcheck could not decode the image ({type(ex).__name__})")]
    p += [("U12", f"BL at 0x{a:x} -> 0x{t:x}: {why} (r12branchcheck D)") for a, _k, t, why in bad]
    return p, facts


# ------------------------------------------------------------------------------------------ the writer
class Updater:
    """Copy of fwupdate.Updater (fwupdate.py:101-196; test_r12update.py H checks that both write the same sequence),
    extended (PLAN 5.3): the write site's state machine (U24) and allow-list (U20-U23), a stop on any frame while no
    reply is pending or a second reply (U25), a time limit on every write (U27), a re-hash of the bytes before the
    first write (U29), no write before the subscription (U30), the 05 outcome (U31), and stop texts without reply
    bytes or raw library text (U32; the reply bytes go to the private manifest only)."""

    def __init__(self, transport, data, expect_sha256, restart_stale=False, log=print):
        self.t, self.data, self.total, self.log = transport, bytes(data), len(data), log
        self.expect_sha256, self.restart_stale = expect_sha256, restart_stale
        self.verified = self.subscribed = self.sent_02 = self.sent_05 = False
        self.init_payload = struct.pack("<BIHH", 1, self.total, fwbuild.crc16_modbus(self.data), fwbuild.sum16(self.data))
        self.phase, self.pending = "new", None
        self.seq = 0
        self.data_sent = 0
        self.frames = 0
        self.writes = 0
        self.other = []                     # frames that arrived while no reply was pending (manifest only)
        self.received = []                  # every reply (manifest only)

    def counts(self):
        return {"frames": self.frames, "writes": self.writes, "data_sent": self.data_sent, "phase": self.phase,
                "sent_05": self.sent_05, "replies": self.received[:400], "other_notifications": self.other[:50]}

    def _frame_problem(self, f):
        """Why `f` may not be written now (None = it may). U20-U24."""
        if len(f) < 6 or f[0] != 0xBC or f[1] not in ALLOWED:
            return "U20: not a DE5B frame on the allow-list (02, 03, 04, 05, 07)"
        n, crc = struct.unpack_from("<HH", f, 2)
        payload = f[6:]
        if n != len(payload) or n > MAX_PAYLOAD or crc != fwbuild.crc16_modbus(payload):
            return "U20: malformed DE5B frame (length, CRC or payload size)"
        cmd = f[1]
        if self.phase == "done":
            return "U24: nothing may be written after 05"
        if self.pending is not None:
            return f"U24: the reply to {self.pending:02x} is still pending"
        if cmd == 0x02:
            if len(payload) != 9 or payload[0] != 1 or struct.unpack_from("<I", payload, 1)[0] != self.total:
                return "U21: 02 only as init type 1 (hardware check on) with the file's total"
            if self.phase != "idle":
                return "U24: 02 only after an idle 07"
            if payload != self.init_payload:
                return "U21: 02 only with the file's own crc16 and sum16"
        elif cmd == 0x03:
            seq = struct.unpack_from("<H", payload, 0)[0] if n >= 2 else None
            if n < 3 or seq != self.seq + 1 or self.data_sent + n - 2 > self.total:
                return "U22: 03 with a wrong sequence or more data than declared"
            if self.phase != "receiving":
                return "U24: 03 only after 02 status 0"
            if payload[2:] != self.data[self.data_sent:self.data_sent + n - 2]:
                return "U22: 03 only with the file's next bytes"
        elif n:
            return "U23: 04/05/07 carry no payload"
        elif cmd == 0x07 and self.phase not in ("new", "receiving"):
            return "U24: 07 only before 02 or while receiving"
        elif cmd == 0x04 and self.phase != "data_done":
            return "U24: 04 only after a 07 showing state 3 and every byte written"
        elif cmd == 0x05 and self.phase != "checked":
            return "U24: 05 only after 04 status 0"
        return None

    def _queued(self, where):
        """U25: anything already queued belongs to no request (unsolicited, or a second reply): stop."""
        while True:
            try:
                r = self.t.queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            if r is None:
                raise Stopped(f"the ring disconnected ({where})")
            self.other.append(bytes(r).hex())
            raise Stopped(f"a DE5B frame arrived {where} while no reply was pending (unsolicited, or a second reply)")

    async def _send_frame(self, f):
        """THE ONLY PLACE ANYTHING IS WRITTEN TO THE RING."""
        f = bytes(f)
        if not self.verified:
            if hashlib.sha256(self.data).hexdigest() != self.expect_sha256:
                raise UnsafeFrame("U29: the bytes to send do not hash to the checked sha256")
            self.verified = True
        if getattr(self.t, "identity_ok", False) is not True:
            raise UnsafeFrame("U17: no frame before the identity gate passed")
        if not self.subscribed:
            raise UnsafeFrame("U30: no write before the DE5B notification subscription")
        why = self._frame_problem(f)
        if why:
            raise UnsafeFrame(why)
        await asyncio.sleep(0)
        self._queued(f"before frame {self.frames + 1}")
        if not self.t.connected:
            raise Stopped("the ring is not connected")
        cmd = f[1]
        if cmd == 0x05:
            self.sent_05 = True                 # from here on the ring may have it (U31: AFTER_05_NOTE)
        for i in range(0, len(f), WRITE_SIZE):
            if i:                               # nothing can be this frame's reply before its last piece (U25)
                self._queued(f"during frame {self.frames + 1}")
            self.writes += 1
            try:
                await asyncio.wait_for(self.t.write(f[i:i + WRITE_SIZE], response=True), GATT_TIMEOUT)
            except asyncio.TimeoutError:
                raise Stopped(f"a write did not complete within {GATT_TIMEOUT:g} s") from None
            except Exception as ex:            # link loss, GATT error: stop, never retry
                raise Stopped(f"a write failed ({type(ex).__name__}: {safe(ex)})") from None
        self.frames += 1
        self.pending = REPLY_CMD.get(cmd)
        if cmd == 0x02:
            self.sent_02, self.phase = True, "init_sent"
        elif cmd == 0x03:
            self.seq, self.data_sent = struct.unpack_from("<H", f, 6)[0], self.data_sent + len(f) - 8
        elif cmd == 0x04:
            self.phase = "check_sent"
        elif cmd == 0x05:
            self.phase = "done"

    async def _reply(self, cmd):
        loop = asyncio.get_running_loop()
        end = loop.time() + REPLY_TIMEOUT
        while True:
            left = end - loop.time()
            if left <= 0:
                raise Stopped(f"no reply to {cmd:02x} within {REPLY_TIMEOUT:g} s")
            if not self.t.connected and self.t.queue.empty():
                raise Stopped(f"the ring disconnected while the reply to {cmd:02x} was pending")
            try:
                r = await asyncio.wait_for(self.t.queue.get(), min(left, POLL))
            except asyncio.TimeoutError:
                continue
            if r is None:
                raise Stopped(f"the ring disconnected while the reply to {cmd:02x} was pending")
            r = bytes(r)
            self.received.append(r.hex())
            if len(r) < 6 or r[0] != 0xBC or r[1] != cmd:
                raise Stopped(f"a DE5B frame that is not the reply to {cmd:02x} arrived while that reply was pending")
            n, crc = struct.unpack_from("<HH", r, 2)
            if len(r) != 6 + n or fwbuild.crc16_modbus(r[6:]) != crc:
                raise Stopped(f"the reply to {cmd:02x} has a bad length or CRC")
            self.pending = None
            return r[6:]

    async def status(self, cmd, payload=b""):
        await self._send_frame(frame(cmd, payload))
        r = await self._reply(cmd)
        if len(r) != 1:
            raise Stopped(f"{cmd:02x}: a status reply of {len(r)} bytes, not 1")
        if r[0] == 0:
            if cmd == 0x02:
                self.phase = "receiving"
            elif cmd == 0x04:
                self.phase = "checked"
        return r[0]

    async def query(self):
        await self._send_frame(frame(0x07))
        r = await self._reply(0x07)
        if len(r) != 6 or r[0] != 0:
            raise Stopped(f"07: a reply of {len(r)} bytes that is not (0, state, written)")
        state, written = r[1], struct.unpack_from("<I", r, 2)[0]
        if self.phase == "new" and (state == 0 or self.restart_stale and state in (2, 3, 4)):
            self.phase = "idle"
        elif (self.phase == "receiving" and state == 3 and written == self.total - WRAP
              and self.data_sent == self.total):
            self.phase = "data_done"
        return state, written

    async def upload(self):
        """07, 02, 03 x n, 07, 04, 05, then the 05 outcome (U31): 'ring disconnected' | '05 refused' | 'no disconnect'."""
        state, written = await self.query()
        if state != 0:
            if not (self.restart_stale and state in (2, 3, 4)):
                raise MidUpdate(state)
            self.log(f"--restart-stale: the ring is in OTA state {state}; starting again with 02 (type 1)")
        st = await self.status(0x02, self.init_payload)
        if st:
            raise Stopped(f"02 init: status {st}")
        n = math.ceil(self.total / CHUNK)
        t0 = asyncio.get_running_loop().time()
        for k in range(n):
            chunk = self.data[k * CHUNK:(k + 1) * CHUNK]
            st = await self.status(0x03, struct.pack("<H", self.seq + 1) + chunk)
            if st:
                raise Stopped(f"03 chunk {k + 1}/{n}: status {st}")
            if (k + 1) % 20 == 0 or k + 1 == n:
                dt = max(asyncio.get_running_loop().time() - t0, 0.001)
                self.log(f"  {k + 1}/{n} chunks, {self.data_sent} bytes, {self.data_sent / dt:.0f} B/s")
        state, written = await self.query()
        if self.phase != "data_done":
            raise Stopped(f"after the data: state {state}, written {written}, expected 3 / {self.total - WRAP}")
        st = await self.status(0x04)
        if st:
            raise Stopped(f"04 check: status {st}")
        await self._send_frame(frame(0x05))
        return await self._after_05()

    async def _after_05(self):
        """U31: wait up to AFTER_05_WAIT s. A cmd-04 frame with status 3 = the ring refused 05; any other frame
        stops; a disconnect is the expected end (NOT a confirmed install)."""
        loop = asyncio.get_running_loop()
        end = loop.time() + AFTER_05_WAIT
        while True:
            try:
                r = self.t.queue.get_nowait()
            except asyncio.QueueEmpty:
                r = False
            if r is not False and r is not None:
                r = bytes(r)
                self.received.append(r.hex())
                n, crc = struct.unpack_from("<HH", r, 2) if len(r) >= 6 else (None, None)
                if (len(r) == 7 and r[0] == 0xBC and r[1] == 0x04 and n == 1 and r[6] == 3
                        and fwbuild.crc16_modbus(r[6:]) == crc):
                    return "05 refused"
                raise Stopped("a DE5B frame other than the 05 refusal arrived after 05")
            if r is None or not self.t.connected:
                return "ring disconnected"
            if loop.time() >= end:
                return "no disconnect"
            await asyncio.sleep(POLL)


class DryTransport:
    """--dry-run: a Python stand-in that answers like a perfect ring (07 idle, every status 0, 07 after the data
    state 3, a disconnect after 05) and prints every frame the write site lets through. Nothing is sent anywhere."""

    identity_ok = True                      # a Python stand-in, not a ring: there is no identity to check

    def __init__(self, log):
        self.log, self.queue, self.connected, self.mtu = log, asyncio.Queue(), True, 247
        self.buf, self.n, self.written, self.state = b"", 0, 0, 0

    async def write(self, data, response=True):
        self.buf += bytes(data)
        if len(self.buf) < 6 or len(self.buf) < 6 + struct.unpack_from("<H", self.buf, 2)[0]:
            return
        f, self.buf = self.buf, b""
        self.n += 1
        cmd, n, crc = f[1], *struct.unpack_from("<HH", f, 2)
        extra = f" seq {struct.unpack_from('<H', f, 6)[0]}" if cmd == 3 else ""
        self.log(f"  frame {self.n:3}: {cmd:02x}{extra}, payload {n} bytes, crc 0x{crc:04x}, "
                 f"{math.ceil(len(f) / WRITE_SIZE)} write(s); starts {f[:16].hex(' ', -4)}")
        if cmd == 0x07:
            self.queue.put_nowait(frame(0x07, bytes([0, self.state]) + struct.pack("<I", self.written)))
        elif cmd == 0x02:
            self.state = 2
            self.queue.put_nowait(frame(0x02, b"\x00"))
        elif cmd == 0x03:
            self.state, self.written = 3, self.written + n - 2 - (WRAP if self.written == 0 else 0)
            self.queue.put_nowait(frame(0x03, b"\x00"))
        elif cmd == 0x04:
            self.state = 4
            self.queue.put_nowait(frame(0x04, b"\x00"))
        elif cmd == 0x05:
            self.connected = False


# ------------------------------------------------------------------------------------------ the Bluetooth link
class BleTransport:
    """One connection to one device (real runs only). Every Bluetooth call of the tool is in this class or scan();
    bleak is imported only inside connect() and scan(). Time limits are applied by the callers."""

    def __init__(self, dev):
        self.dev = dev
        self.client = self.loop = None
        self.queue = None
        self.connected = self.subscribed = self.identity_ok = False      # identity_ok: set by identity_gate only
        self._wch = None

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
        await self.client.connect()
        self.connected = True

    @property
    def mtu(self):
        return self.client.mtu_size if self.client is not None and self.connected else None

    def find(self, service, uuid, prop):
        """The characteristic object `uuid` with property `prop` inside `service`; None unless exactly one."""
        hits = [ch for svc in self.client.services if str(svc.uuid).lower() == service
                for ch in svc.characteristics if str(ch.uuid).lower() == uuid and prop in ch.properties]
        return hits[0] if len(hits) == 1 else None

    async def read_char(self, uuid):
        """THE ONLY PLACE A CHARACTERISTIC VALUE IS READ: hardware or firmware string, inside Device Information."""
        if uuid not in READ_ALLOWED:
            raise UnsafeFrame(f"read of {uuid} is not allowed")
        ch = self.find(DIS_SERVICE, uuid, "read")
        if ch is None:
            raise LookupError(f"no single readable {READ_ALLOWED[uuid]} string in Device Information")
        return bytes(await self.client.read_gatt_char(ch))

    async def start_notify(self, uuid):
        """The DE5B notification subscription (a descriptor write), after the identity gate and the MTU check."""
        if uuid != CHAR_NOTIFY:
            raise UnsafeFrame(f"subscription to {uuid} is not allowed")
        if not self.identity_ok:
            raise UnsafeFrame("U17: no subscription before the identity gate passed")
        nch = self.find(DE5B_SERVICE, CHAR_NOTIFY, "notify")
        wch = self.find(DE5B_SERVICE, CHAR_WRITE, "write")
        if nch is None or wch is None:
            raise LookupError("the DE5B characteristics de5bf729 / de5bf72a were not found")
        self._wch = wch
        await self.client.start_notify(nch, self._on_notify)
        self.subscribed = True

    async def write(self, data, response=True):
        if not self.identity_ok:
            raise UnsafeFrame("U17: no write before the identity gate passed")
        if response is not True or not self.subscribed or self._wch is None:
            raise UnsafeFrame("writes only with response, after the subscription")
        await self.client.write_gatt_char(self._wch, bytes(data), response=True)

    async def close(self):
        if self.client is None:
            return
        await self.client.disconnect()
        self.connected = False


async def scan(seconds):
    from bleak import BleakScanner
    seen = await BleakScanner.discover(timeout=seconds, return_adv=True, scanning_mode="passive")
    return {address: (dev, adv.local_name, adv.rssi) for address, (dev, adv) in seen.items()}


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
    """<base>/r12/updates/<stamp>[-k]/manifest.json (real runs only): a new folder per run; the first save creates
    the file ('x'), later saves replace it through a temp file. Adapted from r12read.Record."""

    def __init__(self, base):
        self.base, self.dir, self.has_manifest = base, None, False

    def open(self):
        why = out_problem(self.base)
        if why:
            raise RecordFailed(f"the output folder is not allowed: {why}")
        parent = os.path.join(self.base, "r12", "updates")
        why = out_problem(parent)
        if why:
            raise RecordFailed(f"the record folder is not allowed: {why}")
        try:
            os.makedirs(parent, exist_ok=True)
            why = out_problem(parent)
            if why:
                raise RecordFailed(f"the record folder is not allowed: {why}")
            stem = os.path.join(parent, _stamp())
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


# ------------------------------------------------------------------------------------------ the run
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


def session_budget(n_frames):
    return min(SESSION_MAX, SESSION_BASE + n_frames * PER_FRAME)


def emergency_save(up, m, rec, log):
    """Called by the watchdog from its own thread just before the hard exit: best effort, never raises."""
    try:
        m["stopped"] = m.get("stopped") or "ended by the watchdog"
        m.update(up.counts())
        if up.sent_05:
            log(AFTER_05_NOTE)
        elif up.sent_02:
            log(STALE_NOTE)
    finally:
        if rec is not None:
            rec.save(m)


async def identity_gate(t, m):
    """U17: the hardware string, then the firmware string, from Device Information. None if both are exactly the
    R12's (then t.identity_ok is set, as r12read's identity_gate sets link.identity_ok); else the reason (the firmware
    string is not read when the hardware string is wrong)."""
    t.identity_ok = False
    for uuid, want in ((CHAR_HW_REV, EXPECTED_HW), (CHAR_FW_REV, EXPECTED_FW)):
        label = READ_ALLOWED[uuid]
        try:
            raw = bytes(await asyncio.wait_for(t.read_char(uuid), GATT_TIMEOUT))
        except asyncio.TimeoutError:
            return f"the {label} string was not read within {GATT_TIMEOUT:g} s"
        except UnsafeFrame:
            raise
        except Exception as ex:
            return f"read of the {label} string failed ({type(ex).__name__})"
        text = raw.rstrip(b"\0").decode("ascii", "replace")
        m["strings"][label] = text
        if R09_HW.search(text):
            return f"the {label} string {safe(text)} is an R09's"
        if raw.rstrip(b"\0") != want.encode("ascii"):
            return f"the {label} string is {safe(text)}, not {want}"
    t.identity_ok = True
    return None


async def session(t, up, m, rec, log, state):
    """Connect, identity gate, MTU, subscription, the update. Always shows and saves, then disconnects (finally)."""
    try:
        try:
            await asyncio.wait_for(t.connect(), CONNECT_TIMEOUT + CONNECT_MARGIN)
        except Exception as ex:                       # includes the time limit and any pairing / authentication error
            m["connect_error"] = f"{type(ex).__name__}: {ex}"
            return
        m["connected"] = True
        why = await identity_gate(t, m)
        if why:
            m["identity"] = "refused: " + why
            m["stopped"] = "identity gate: " + why + "; nothing was written"
            return
        m["identity"] = "ok"
        log(f"identity: hardware {EXPECTED_HW!r}, firmware {EXPECTED_FW!r}: ok")    # equal to these (checked)
        loop = asyncio.get_running_loop()
        end = loop.time() + MTU_WAIT
        while (t.mtu or 0) <= 23 and loop.time() < end:   # Windows negotiates the MTU by itself; wait for it
            await asyncio.sleep(POLL)
        mtu = t.mtu
        m["mtu"] = mtu
        if mtu is None or not MTU_RANGE[0] <= mtu <= MTU_RANGE[1]:
            m["mtu_refused"] = True
            m["stopped"] = f"ATT MTU {mtu} outside {MTU_RANGE[0]}..{MTU_RANGE[1]}; nothing was written"
            return
        log(f"ATT MTU {mtu}")
        try:
            await asyncio.wait_for(t.start_notify(CHAR_NOTIFY), GATT_TIMEOUT)
        except asyncio.TimeoutError:
            m["stopped"] = f"the DE5B subscription did not complete within {GATT_TIMEOUT:g} s; nothing was written"
            return
        except UnsafeFrame:
            raise
        except Exception as ex:
            m["stopped"] = f"the DE5B subscription failed ({type(ex).__name__}: {safe(ex)}); nothing was written"
            return
        up.subscribed = True
        log("subscribed to DE5B notifications; writing 07, 02, 03 x n, 07, 04, 05 (with response)")
        m["after_05"] = await up.upload()
    except MidUpdate as ex:
        m["mid_update"] = ex.state
        m["stopped"] = str(ex)
    except (Stopped, UnsafeFrame, RecordFailed) as ex:
        m["stopped"] = f"{type(ex).__name__}: {ex}"
        if isinstance(ex, RecordFailed):
            state["record_failed"] = True
    except asyncio.CancelledError:
        deadline = state.get("deadline_at")
        m["stopped"] = m.get("stopped") or ("the session deadline was reached"
                                            if deadline is not None and asyncio.get_running_loop().time() >= deadline - 0.1
                                            else "interrupted (the run was cancelled, for example by Ctrl+C)")
        raise
    except Exception as ex:
        m["stopped"] = f"unexpected {type(ex).__name__}: {safe(ex)}"
    finally:
        try:
            finish(up, m, rec, log, state)
        finally:
            if state.get("dog") is not None:
                state["dog"].arm(DISCONNECT_TIMEOUT + CLOSE_GRACE)
            try:
                await asyncio.wait_for(t.close(), DISCONNECT_TIMEOUT)
                m["disconnect"] = "ok"
            except Exception as ex:
                m["disconnect"] = f"failed ({type(ex).__name__})"
            try:
                if rec is not None:
                    rec.save(m)                       # adds the disconnect status
            except RecordFailed:
                state["record_failed"] = True


def finish(up, m, rec, log, state):
    """Save the manifest and show the result: all before the disconnect."""
    m.update(up.counts())
    m["finished"] = datetime.datetime.now().isoformat(timespec="seconds")
    try:
        if rec is not None:
            rec.save(m)
    except RecordFailed as ex:
        state["record_failed"] = True
        log(f"could not write the record: {ex}")
    state["shown"] = True
    if m.get("stopped"):
        log(f"STOPPED: {m['stopped']}")
    out = m.get("after_05")
    if out == "ring disconnected":
        log(f"05 sent, ring disconnected; {NOT_CONFIRMED}")
    elif out == "05 refused":
        log("05 refused by the ring (a cmd-04 frame with status 3): nothing was activated; the old app runs")
    elif out == "no disconnect":
        log(f"05 sent, no disconnect within {AFTER_05_WAIT:g} s; {NOT_CONFIRMED}")
    if up.sent_05 and out is None:
        log(AFTER_05_NOTE)
    elif up.sent_02 and out in (None, "05 refused"):
        log(STALE_NOTE)
    log(f"{up.frames} frames in {up.writes} writes sent; "
        + (f"manifest: {rec.dir} (private)" if rec is not None else "nothing written to disk (--emu)"))


async def drive(t, data, args, m, rec, log, progress=None):
    """The session under its deadline and the watchdog; returns the exit code."""
    state = {"shown": False, "record_failed": False, "dog": None}
    up = Updater(t, data, m["sha256"], restart_stale=bool(getattr(args, "restart_stale", False)), log=log)
    if progress is not None:
        progress["up"] = up                   # main() reads sent_02 / sent_05 after a Ctrl-C
    budget = session_budget(math.ceil(len(data) / CHUNK) + 5)
    log(f"connecting (at most {budget:g} s for the whole session) ...")
    state["dog"] = dog = Watchdog(budget + WATCHDOG_EXTRA, log, lambda: emergency_save(up, m, rec, log))
    loop = asyncio.get_running_loop()
    state["deadline_at"] = loop.time() + budget
    try:
        await asyncio.wait_for(session(t, up, m, rec, log, state), budget)
    except Exception as ex:                           # the session deadline (TimeoutError) or an unexpected error
        m["stopped"] = m.get("stopped") or ("the session deadline was reached" if isinstance(ex, asyncio.TimeoutError)
                                            else f"unexpected {type(ex).__name__}")      # no library text here
        if not state["shown"]:
            try:
                finish(up, m, rec, log, state)
            except Exception:
                pass
    finally:
        dog.cancel()
    try:
        if rec is not None:
            rec.save(m)
    except RecordFailed:
        state["record_failed"] = True
    log("disconnected." if m.get("disconnect") == "ok" else
        f"disconnect: {m.get('disconnect')} (the link drops when this program exits)")
    if not m.get("connected"):
        log(f"connection failed: {safe(m.get('connect_error') or m.get('stopped'))}. This tool never pairs or bonds; "
            "nothing was written")
        return EXIT_CONNECT
    if m.get("identity") != "ok":
        return EXIT_IDENTITY
    if m.get("mtu_refused"):
        return EXIT_MTU
    if state["record_failed"]:
        return EXIT_RECORD
    if m.get("mid_update") is not None:
        return EXIT_MID_UPDATE
    if m.get("stopped"):
        return EXIT_STOPPED
    return {"ring disconnected": EXIT_OK, "05 refused": EXIT_05_REFUSED,
            "no disconnect": EXIT_NO_DISCONNECT}.get(m.get("after_05"), EXIT_STOPPED)


async def dry_run(data, facts, log):
    """Every frame a real run would write, each through the real write site (Updater._send_frame). Sends nothing."""
    t = DryTransport(log)
    up = Updater(t, data, facts["sha256"], log=lambda _s: None)
    up.subscribed = True
    out = await up.upload()
    log(f"dry run: {up.frames} frames in {up.writes} writes of at most {WRITE_SIZE} bytes would be written after the "
        f"DE5B subscription (stand-in ring: {out}); nothing was sent, nothing was written to disk")
    return EXIT_OK if out == "ring disconnected" else EXIT_STOPPED


def mode_problem(args):
    """U26: --dry-run and --emu exclude each other and take no real-run arguments."""
    real = [n for n in ("confirm", "expect_name", "expect_sha", "out", "not_address", "address")
            if getattr(args, n, None)]
    emu = getattr(args, "emu", None) is not None          # an empty --emu is still --emu (never a real run)
    if emu and not str(args.emu).strip():
        return "--emu needs the stock R12 file's path"
    if getattr(args, "dry_run", False) and emu:
        return "--dry-run and --emu exclude each other"
    if (getattr(args, "dry_run", False) or emu) and real:
        return "--dry-run / --emu take no real-run arguments (" + ", ".join(real) + ")"
    return None


def real_run_problem(args, sha256):
    """run() re-checks what parse() checks for a real run (U13-U15, U29), so no caller can skip it."""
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
    want = getattr(args, "expect_sha", None)
    if not isinstance(want, str) or not SHA_PREFIX.fullmatch(want):
        return "a real run needs --expect-sha with at least 12 hex digits of the image's sha256"
    if not sha256.startswith(want.lower()):
        return "the image's sha256 does not start with --expect-sha (not the expected image)"
    return None


def phase_a_hint(args, facts, log, m=None):
    """The next step: the read back. r12update never starts the reader. m: the
    run's manifest; the expected exit is named only if 05 was sent and not refused."""
    flag = "" if facts["is_stock"] else " --allow-non-stock-file"
    af = getattr(args, "address", None) or "AA:BB:CC:DD:EE:FF"
    name = getattr(args, "expect_name", None) or "COLMI R12_XXXX"
    log("NEXT: only r12read phase A proves what the ring runs. The read back:")
    log(f'  python -I -B tools/r12read.py --phase A --fw "{args.image}"{flag} '
        f'--address {af} --expect-name "{name}" --confirm "read back"')
    m = m or {}
    if m.get("sent_05") and m.get("after_05") != "05 refused":
        log("  expected: " + ("exit 0 (the ring runs the stock image)" if facts["is_stock"] else
                              "exit 19 (the ring equals this image, which is NOT the stock file)")
            + "; exit 17 = the ring runs something else (this image is not on it)")
    else:
        log("  05 was " + ("refused by the ring" if m.get("sent_05") else "not sent")
            + ": nothing was activated; a read back would show the ring's previous image, not this one")


async def run(args, log=print, ring=None, progress=None):
    """The whole tool. `ring`: tests only, an R12OtaRing to use for --emu instead of building one (anything else, or
    a ring without --emu, is refused: U29). progress: main()'s dict; gets the Updater and the image facts."""
    show = log

    def log(text):                                # every screen line of a run passes scrub() here
        show(scrub(text))
    if ring is not None:
        from fakering_r12_ota import R12OtaRing
        if getattr(args, "emu", None) is None or not isinstance(ring, R12OtaRing):
            log("refused (U29): run()'s test seam `ring` takes only a fakering_r12_ota.R12OtaRing, and only with "
                "--emu. Nothing was contacted.")
            return EXIT_REFUSED
    why = mode_problem(args)
    if why:
        log(f"refused: {why}. Nothing was contacted.")
        return EXIT_REFUSED
    try:
        with open(args.image, "rb") as f:
            data = f.read(MAX_READ + 1)
    except OSError as ex:
        log(f"image refused (U1): cannot read the file ({type(ex).__name__}). Nothing was contacted.")
        return EXIT_IMAGE
    problems, facts = preflight(data)
    log(f"image {os.path.basename(args.image)!r}: {facts['size']} bytes, sha256 {facts['sha256']}"
        + (" (the stock RT11CR_1.00.08_250514 file)" if facts["is_stock"] else " (NOT the stock file)"))
    if problems:
        for code, text in problems:
            log(f"  REFUSED {code}: {text}")
        log("the image failed the preflight checks; nothing was contacted")
        return EXIT_IMAGE
    log("preflight: every check of U1-U12 passed")
    if progress is not None:
        progress["facts"] = facts
    if args.dry_run:
        return await dry_run(data, facts, log)
    m = {"tool": "tools/r12update.py", "tool_version": TOOL_VERSION, "image": os.path.basename(args.image),
         "sha256": facts["sha256"], "size": facts["size"], "is_stock_file": facts["is_stock"],
         "restart_stale": bool(getattr(args, "restart_stale", False)),
         "started": datetime.datetime.now().isoformat(timespec="seconds"), "connected": False, "identity": None,
         "strings": {}, "mtu": None, "stopped": None, "after_05": None, "disconnect": None}
    if args.emu is not None:
        try:
            with open(args.emu, "rb") as f:
                vendor = f.read(MAX_READ + 1)
        except OSError as ex:
            log(f"refused: cannot read the --emu file ({type(ex).__name__}). Nothing was contacted.")
            return EXIT_REFUSED
        if hashlib.sha256(vendor).hexdigest() != STOCK_FILE_SHA:
            log("refused (U26): the --emu file is not the stock R12 file (sha256 3223c2a3...); the fake runs only "
                "that file's code. Nothing was contacted.")
            return EXIT_REFUSED
        from fakering_r12_ota import R12OtaRing
        t = ring if ring is not None else R12OtaRing(vendor)
        m["target"] = "emu (fakering_r12_ota)"
        log("--emu: the whole update against fakering_r12_ota.py (the R12 vendor code in emu.py); no Bluetooth")
        rc = await drive(t, data, args, m, None, log, progress)
        boots = getattr(t, "boots", [])
        app = hashlib.sha256(t.flash.app_image()).hexdigest()
        want = bytearray(data[WRAP:])
        want[2] &= 0x7F
        log(f"fake ring (emulation, not a ring result): boot log {boots[-1] if boots else 'no reboot'}; app sha256 in "
            f"the fake's flash {app[:16]}... (" + ("equals" if app == hashlib.sha256(want).hexdigest() else "differs from")
            + " this image with not_ready cleared)")
        phase_a_hint(args, facts, log, m)
        return rc
    why = real_run_problem(args, facts["sha256"])
    if why:
        log(f"not connecting: {why}. Nothing was contacted.")
        return EXIT_REFUSED
    banned = list(args.not_address)
    rec = Record(args.out or DEFAULT_OUT)
    m.update({"confirm": args.confirm, "expect_sha": args.expect_sha, "scan": "passive", "target": "ring"})
    try:
        rec.open()
        rec.save(m)                               # the record exists before the scan and any contact
    except RecordFailed as ex:
        log(f"not connecting: {ex}")
        return EXIT_RECORD
    log(f"passive scan for {args.scan_seconds:g} s: listening only, nothing is transmitted ...")

    def scan_bark():
        m["stopped"] = m.get("stopped") or "ended by the watchdog (scan)"
        _save_quiet(rec, m)
    dog = Watchdog(args.scan_seconds + SCAN_MARGIN + WATCHDOG_EXTRA, log, scan_bark)
    try:
        seen = await asyncio.wait_for(scan(args.scan_seconds), args.scan_seconds + SCAN_MARGIN)
    except Exception as ex:
        log(f"scan failed: {type(ex).__name__}: {safe(ex)}")
        log("is Bluetooth on? Nothing was contacted.")
        m["stopped"] = f"scan failed: {type(ex).__name__}"
        _save_quiet(rec, m)
        return EXIT_SCAN
    finally:
        dog.cancel()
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
        m["stopped"] = f"not connecting: {ex}"
        _save_quiet(rec, m)
        return EXIT_REFUSED
    if name_twins(found, target, args.expect_name):
        log("not connecting: another device also advertises the expected name; nothing was contacted")
        m["stopped"] = "not connecting: name twins"
        _save_quiet(rec, m)
        return EXIT_REFUSED
    dev, name, rssi = seen[target]
    log(f"target: {name} ({mask(target)}), rssi {rssi}")        # name: R12_NAME.fullmatch (select_target)
    m.update({"name": name, "address": target, "rssi": rssi})
    if not _save_quiet(rec, m):
        log("not connecting: the record could not be written")
        return EXIT_RECORD
    rc = await drive(BleTransport(dev), data, args, m, rec, log, progress)
    phase_a_hint(args, facts, log, m)
    return rc


def _save_quiet(rec, m):
    try:
        rec.save(m)
        return True
    except RecordFailed:
        return False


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
    p = _Parser(description="Firmware update of a COLMI R12 over DE5B. See the module docstring.",
                allow_abbrev=False)
    p.add_argument("--image", required=True, help="the image to send (read once; hashed, checked and sent)")
    p.add_argument("--dry-run", action="store_true", help="print every frame; load no Bluetooth library; write nothing")
    p.add_argument("--emu", metavar="R12_VENDOR_FW", help="update fakering_r12_ota running this (stock R12) file")
    p.add_argument("--confirm", metavar="TEXT", help="your own note for this run, recorded in its manifest (real runs)")
    p.add_argument("--not-address", metavar="ADDR", action="append", default=[],
                   help="an address that must never be contacted, e.g. your R09 (repeatable)")
    p.add_argument("--address", metavar="ADDR", help="the R12's Bluetooth address (real runs)")
    p.add_argument("--expect-name", metavar="NAME", help="the R12's advertised name, e.g. 'COLMI R12_XXXX' (real runs)")
    p.add_argument("--expect-sha", metavar="HEX", help="at least 12 hex digits of the image's sha256 (real runs)")
    p.add_argument("--restart-stale", action="store_true",
                   help="a ring in OTA state 2/3/4 is restarted with 02")
    p.add_argument("--scan-seconds", type=float, default=12.0)
    p.add_argument("--out", help="output base folder (default out/ring-dumps); never a firmware folder")
    args = p.parse_args(argv)
    if not 2.0 <= args.scan_seconds <= 60.0:
        p.error("--scan-seconds must be 2..60")
    emu = args.emu is not None                    # an empty --emu is still --emu, never a real run (U26)
    if emu and not args.emu.strip():
        p.error("--emu needs the stock R12 file's path")
    if args.dry_run and emu:
        p.error("--dry-run and --emu exclude each other")
    real = [o for o, v in (("--confirm", args.confirm), ("--not-address", args.not_address or None),
                           ("--address", args.address), ("--expect-name", args.expect_name),
                           ("--expect-sha", args.expect_sha), ("--out", args.out)) if v is not None]
    if (args.dry_run or emu) and real:
        p.error("--dry-run / --emu take no real-run arguments (" + ", ".join(real) + ")")
    if args.dry_run or emu:
        return args
    if args.out:
        why = out_problem(args.out)
        if why:
            p.error(f"--out is not allowed: {why}")
    if args.confirm is None or not args.confirm.strip() or len(args.confirm) > 2000:
        p.error("a real run needs --confirm with a short note for this run (or use --dry-run / --emu)")
    if not args.expect_sha or not SHA_PREFIX.fullmatch(args.expect_sha):
        p.error("a real run needs --expect-sha with at least 12 hex digits of the image's sha256")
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


def whole_run_limit(args):
    """The outer watchdog's limit: scan, session, disconnect, each with its own margin (it covers the asyncio
    teardown and the phase A hint after drive(), where the session watchdog is already stood down)."""
    return (args.scan_seconds + SCAN_MARGIN + SESSION_MAX + DISCONNECT_TIMEOUT + CLOSE_GRACE + 2 * WATCHDOG_EXTRA)


def main(argv=None):
    quiet_console()
    args = parse(argv)
    progress = {}

    def err(text):
        sys.stderr.write(scrub(text) + "\n")
    dog = Watchdog(whole_run_limit(args), err)
    try:
        return asyncio.run(run(args, progress=progress))
    except KeyboardInterrupt:
        up = progress.get("up")
        if up is not None and up.sent_05:
            note = AFTER_05_NOTE
        elif up is not None and up.sent_02:
            note = STALE_NOTE
        else:
            note = "02 was not sent: the ring's OTA state was not changed"
        err(f"interrupted; the manifest keeps what happened (real runs). {note}")
        if up is not None and up.sent_05 and progress.get("facts") is not None:
            phase_a_hint(args, progress["facts"], err, {"sent_05": True})
        return EXIT_INTERRUPTED
    finally:
        dog.cancel()


if __name__ == "__main__":
    sys.exit(main())
