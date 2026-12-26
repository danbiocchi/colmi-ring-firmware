"""ringupdate.py -- firmware update (OTA over DE5B) for a COLMI R09 (hardware RT09CR2_V3.0) or R12 (RT11CR_V1.0).
The only writer of the project's updater. r12update.py is a shim over this file (same arguments, same exit codes).

*** THIS WRITES FIRMWARE TO A RING. *** A real command-line run needs --model, --address, --expect-name, a non-empty
--not-address list (devices that must never be contacted, restored rule; plan 4.2), --expect-sha matching the image
you built and checked, and --confirm. --dry-run and --emu touch no Bluetooth library and write no file.

    python -I -B tools/ringupdate.py --model r12 --image IMG --dry-run
    python -I -B tools/ringupdate.py --model r12 --image IMG --emu STOCK/RT11CR_1.00.08_250514.bin
    python -I -B tools/ringupdate.py --model r12 --image IMG --address AA:BB:CC:DD:EE:FF --expect-name "COLMI R12_EEFF"
        --not-address AA:BB:CC:DD:EE:01 --expect-sha <12+ hex> --confirm "install r12h1" [--restart-stale]

Session mode (`--model r09|r12 --session-stdin`, the updater's children; interfaces.md 4): the session object is the
first stdin line; events are JSON lines on stdout; stdin is never read again and nothing stops a send (I16).
dryrun: E8, E5, E6, then every frame through the real write site against a stand-in (E7). install: the same checks,
H4, I11, then the journal lock, record and journal "connecting" (I1; "stopped_after_02" kept when the journal said
holding), scan and select (I2), and the update. From before the journal lock to its exit an install keeps the computer
awake by itself (keepawake.py, best effort; an `awake` event says whether it holds), so the send goes on if the
window dies.

Flow of an update: image checks (read once; those bytes are hashed, checked and sent) -> record (and journal) ->
active scan -> exactly one target -> connect (25 s, never pair; I3) -> Device Information hardware then firmware
(I4) -> GATT layout (I5) -> MTU 185..255 (I6) -> DE5B subscription (I7) -> 07 (idle; I11) -> journal 02_pending
(I14) -> 02 -> 03 x n -> 07 (state 3, every byte written; I13) -> 04 -> journal 05_pending (I14) -> 05 -> up to 10 s
(I15): a disconnect, the refused-05 frame, another frame (stop) or nothing. Never the word "installed": only the
check (ringcheck phase A, V6) proves what the ring runs.

What it can write, and nothing else: DE5B frames 02 (type 1 only), 03, 04, 05, 07 on de5bf72a, with response, in
pieces of at most 180 bytes (ringlink.Link.send_ota, I10). Updater._send_frame is the single place a frame is
written (I9): it refuses every other command, a malformed frame, an 02 of another type, total, crc16 or sum16, an 03
out of sequence, past the declared size or carrying bytes other than the file's next bytes, 04/05/07 with a
payload, any frame out of order, while a reply is pending or after 05, and every frame before identity, layout and
the subscription. Refusal codes: U1-U12 (image, E5), U13-U32 (r12update.py's list, kept), Appendix A I1-I16.
Exit codes: 0 05 sent and the ring disconnected (NOT installed; dry run: done) | 2 bad arguments or session |
10 refused, nothing contacted | 11 stopped after connecting | 12 scan failed | 13 connection failed | 14 identity
refused, nothing written | 15 record not written | 16 ended by the watchdog | 17 MTU refused, nothing written |
18 image refused | 20 interrupted | 21 the ring is mid-update (refused at 07) | 22 05 refused by the ring |
23 05 sent, no disconnect within 10 s.
"""
import argparse, asyncio, datetime, hashlib, math, os, signal, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import branchcheck                                          # noqa: E402
import fwbuild                                              # noqa: E402
import keepawake                                            # noqa: E402
import knownbuilds                                          # noqa: E402
import models                                               # noqa: E402
import r12branchcheck                                       # noqa: E402
import ringlink                                             # noqa: E402
from fwupdate import frame                                  # noqa: E402  (imported unchanged)
from ringlink import Refused, Stopped, RecordFailed, CliRefused, ScanFailed, safe, scrub, mask, norm_addr  # noqa

TOOL_VERSION = "2.0"
EXIT = ringlink.EXIT_UPDATE
NAMES = {v: k for k, v in EXIT.items()}
SHA_PREFIX = ringlink.re.compile(r"[0-9a-fA-F]{12,64}")
DANGLING = {"r09": branchcheck.dangling, "r12": r12branchcheck.dangling}      # U12 per model
STALE_NOTE = "the ring may be left in OTA state 2, 3 or 4: safe, the old app runs"
AFTER_05_NOTE = "05 was sent (or may have been): the ring may activate the image; NOT confirmed; run the check"
NOT_CONFIRMED = "install NOT confirmed until the check (phase A)"


class UnsafeFrame(Refused):
    """A frame this tool must never send now (the write site's refusal, I9)."""

    def __init__(self, text):
        super().__init__("I9", "write_site", text)


class MidUpdate(Stopped):
    """07 said the ring is not idle (I11, U19)."""

    def __init__(self, state):
        super().__init__("I11", "mid_update", f"the ring is mid-update (OTA state {state}); it is safe and the old app "
                         "runs. Nothing but 07 was written")
        self.state = state


# ------------------------------------------------------------------------------------------ the image (U1-U12, E5)
def preflight(model, data):
    """[(code, text)] for an image (empty = every check of U1-U12 passed for `model`), and facts about it. E5: the
    wrapper strings are exactly the model's (R09 firmware exactly RT09CR2_3.00.03_260929) and the other model's
    family string appears nowhere (no RT11 in an R09 image, no RT09 in an R12 image)."""
    data = bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    facts = {"sha256": sha, "size": len(data), "chunks": math.ceil(len(data) / models.OTA_CHUNK),
             "is_stock": sha == model.stock_file_sha256}
    p = []
    try:
        img = fwbuild.Image(data)
    except ValueError as ex:
        return [("U1", f"not a parsable OTA image: {safe(ex)}")], facts
    p += [("U1", f"fwbuild check failed: {m}") for lvl, m in img.checks() if lvl == "FAIL"]
    hw, fw = data[models.WRAP_HW_OFF:models.WRAP], data[models.WRAP_FW_OFF:models.WRAP_HW_OFF]
    if hw != model.wrapper_hw.encode().ljust(models.WRAP_STR_LEN, b"\0"):                       # U2
        p.append(("U2", f"wrapper hardware string is {safe(hw.split(bytes(1))[0].decode('latin-1'))}, not exactly "
                        f"{model.wrapper_hw} (NUL padded)"))
    if fw != model.wrapper_fw.encode().ljust(models.WRAP_STR_LEN, b"\0"):                       # U3 / E5
        p.append(("U3", f"wrapper firmware string is {safe(fw.split(bytes(1))[0].decode('latin-1'))}, not exactly "
                        f"{model.wrapper_fw} (NUL padded)"))
    if model.mirror.encode() in data.upper():                                                  # U4 / E5
        p.append(("U4", f"the file contains {model.mirror} (the other model's string)"))
    body = data[models.WRAP:]
    ic, _sv, flag, iid, crc, plen = struct.unpack_from("<BBHHHI", body, 0)
    exe_base = struct.unpack_from("<I", body, models.EXE_BASE_OFF)[0]
    image_base = struct.unpack_from("<I", body, models.IMAGE_BASE_OFF)[0]
    if ic != models.IC_TYPE:                                                                   # U5
        p.append(("U5", f"ic_type 0x{ic:02x} is not 0x{models.IC_TYPE:02x}"))
    if iid != models.IMAGE_ID:                                                                 # U5
        p.append(("U5", f"image id 0x{iid:04x} is not the app image 0x{models.IMAGE_ID:04x}"))
    if image_base != models.IMAGE_BASE or exe_base != models.EXE_BASE:                         # U5
        p.append(("U5", f"image base 0x{image_base:x} / exe base 0x{exe_base:x} are not 0x{models.IMAGE_BASE:x} / "
                        f"0x{models.EXE_BASE:x}"))
    if body[models.UUID_OFF:models.UUID_OFF + 16] != models.IMAGE_UUID:                         # U6
        p.append(("U6", "image UUID differs from the one the ROM requires"))
    if flag != models.CTRL_FLAG:                                                               # U7
        p.append(("U7", f"ctrl_flag 0x{flag:04x} is not 0x{models.CTRL_FLAG:04x} (not_ready set, bit 9 clear)"))
    if crc != 0:                                                                               # U8
        p.append(("U8", "header crc16 is not 0 (the ROM would take its CRC path)"))
    hs = models.HDR
    if fwbuild.image_digest(body[:hs], body[hs:hs + plen]) != body[models.DIGEST_OFF:models.DIGEST_OFF + 32]:  # U9
        p.append(("U9", "the header digest does not match (the ROM would refuse the image)"))
    if not models.TOTAL_MIN <= len(data) <= models.TOTAL_MAX:                                  # U10
        p.append(("U10", f"total 0x{len(data):x} outside the ring's 0x{models.TOTAL_MIN:x}..0x{models.TOTAL_MAX:x}"))
    if hs + plen > models.APP_SLOT or hs + plen != len(body):                                  # U10
        p.append(("U10", f"header + payload 0x{hs + plen:x} does not fit the app slot or the file body"))
    if models.IMAGE_BASE + len(body) > models.APP_END_MAX:                                     # U10
        p.append(("U10", f"the image would end at 0x{models.IMAGE_BASE + len(body):x}, past "
                         f"0x{models.APP_END_MAX:x}"))
    if len(body) > models.BODY_SAFE_MAX:                                                       # U11
        p.append(("U11", f"body 0x{len(body):x} > 0x{models.BODY_SAFE_MAX:x} (the 03 erase-ahead limit)"))
    try:
        bad = DANGLING[model.key](data)
    except Exception as ex:                             # never let a checker bug turn into "accepted"
        bad = [(0, "?", 0, f"the branch checker could not decode the image ({type(ex).__name__})")]
    p += [("U12", f"BL at 0x{a:x} -> 0x{t:x}: {why} (branch check D)") for a, _k, t, why in bad]
    return p, facts


# ------------------------------------------------------------------------------------------ the writer (I9, I11-I15)
class Updater:
    """The DE5B state machine and the single write site. Copied from r12update.Updater (itself from fwupdate.Updater)
    and generalised: `link` is a ringlink.Link (or the dry run's DryLink); `announce(cmd)` is called for 02 and 05
    after every check passed and before the first byte is written (I14: the journal state is on disk first; an
    OSError stops before the frame); `events` gets ota_state, progress and the sent_02 / sent_05 flags."""

    def __init__(self, link, data, expect_sha256, restart=False, log=print, events=None, announce=None):
        self.t, self.data, self.total, self.log = link, bytes(data), len(data), log
        self.expect_sha256, self.restart = expect_sha256, restart
        self.events = events or ringlink.Events(enabled=False)
        self.announce = announce
        self.verified = self.sent_02 = self.sent_05 = False
        self.init_payload = struct.pack("<BIHH", models.OTA_INIT_TYPE, self.total, fwbuild.crc16_modbus(self.data),
                                        fwbuild.sum16(self.data))
        self.phase, self.pending = "new", None
        self.seq = self.data_sent = self.frames = 0
        self.first_state = None
        self.other, self.received = [], []              # records only, never on screen

    @property
    def writes(self):
        return self.t.writes

    def counts(self):
        return {"frames": self.frames, "writes": self.writes, "data_sent": self.data_sent, "phase": self.phase,
                "sent_02": self.sent_02, "sent_05": self.sent_05, "replies": self.received[:400],
                "other_notifications": (self.other + list(self.t.foreign))[:50]}

    def _frame_problem(self, f):
        """Why `f` may not be written now (None = it may). I9 (U20-U24)."""
        if len(f) < 6 or f[0] != 0xBC or f[1] not in models.OTA_ALLOWED:
            return "U20: not a DE5B frame on the allow-list (02, 03, 04, 05, 07)"
        n, crc = struct.unpack_from("<HH", f, 2)
        payload = f[6:]
        if n != len(payload) or n > models.OTA_MAX_PAYLOAD or crc != fwbuild.crc16_modbus(payload):
            return "U20: malformed DE5B frame (length, CRC or payload size)"
        cmd = f[1]
        if self.phase == "done":
            return "U24: nothing may be written after 05"
        if self.pending is not None:
            return f"U24: the reply to {self.pending:02x} is still pending"
        if cmd == 0x02:
            if len(payload) != 9 or payload[0] != models.OTA_INIT_TYPE or \
                    struct.unpack_from("<I", payload, 1)[0] != self.total:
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
        """I12 (U25): anything already queued belongs to no request (unsolicited, or a second reply): stop."""
        try:
            item = self.t.get_nowait()
        except Stopped:
            raise Stopped("I12", "link_lost", f"the ring disconnected ({where})") from None
        if item is not None:
            self.other.append(item[1].hex())
            raise Stopped("I12", "foreign", f"a frame arrived {where} while no reply was pending (unsolicited, or "
                          "a second reply)")

    async def _send_frame(self, f):
        """THE ONLY PLACE A FRAME IS WRITTEN TO THE RING (I9)."""
        f = bytes(f)
        if not self.verified:                                                    # I8 (U29)
            if hashlib.sha256(self.data).hexdigest() != self.expect_sha256:
                raise UnsafeFrame("U29: the bytes to send do not hash to the checked sha256")
            self.verified = True
        if getattr(self.t, "identity_ok", False) is not True or getattr(self.t, "layout_ok", False) is not True:
            raise UnsafeFrame("U17: no frame before the identity and layout gates passed")        # I7
        if self.t.subscribed != "de5b":
            raise UnsafeFrame("U30: no write before the DE5B notification subscription")         # I7
        why = self._frame_problem(f)
        if why:
            raise UnsafeFrame(why)
        cmd = f[1]
        if cmd in (0x02, 0x05) and self.announce is not None:                    # I14: journal first
            try:
                self.announce(cmd)
            except OSError as ex:
                raise Stopped("I14", "journal", f"the journal could not be written ({type(ex).__name__}); "
                              f"{cmd:02x} was not sent") from None
        await asyncio.sleep(0)
        self._queued(f"before frame {self.frames + 1}")
        if not self.t.connected:
            raise Stopped("I12", "link_lost", "the ring is not connected")
        if cmd == 0x02:
            self.sent_02 = True                 # from here on the ring may hold the update (stopped_after_02)
            self.events.emit("flag", name="sent_02", state=True)
        elif cmd == 0x05:
            self.sent_05 = True                 # from here on the ring may have it (AFTER_05_NOTE)
            self.events.emit("flag", name="sent_05", state=True)
        await self.t.send_ota(f)                                                 # I10: pieces, queued checks
        self.frames += 1
        self.pending = models.OTA_REPLY_CMD.get(cmd)
        if cmd == 0x02:
            self.phase = "init_sent"
        elif cmd == 0x03:
            self.seq, self.data_sent = struct.unpack_from("<H", f, 6)[0], self.data_sent + len(f) - 8
        elif cmd == 0x04:
            self.phase = "check_sent"
        elif cmd == 0x05:
            self.phase = "done"

    async def _reply(self, cmd):
        """I12: the reply to `cmd`: right command, length and CRC, within 6 s; anything else stops."""
        try:
            svc, r = await self.t.next_frame(models.OTA_REPLY_TIMEOUT)
        except Stopped as ex:
            if ex.kind == "timeout":
                raise Stopped("I12", "timeout", f"no reply to {cmd:02x} within {models.OTA_REPLY_TIMEOUT:g} s") \
                    from None
            raise Stopped("I12", "link_lost", f"the ring disconnected while the reply to {cmd:02x} was pending") \
                from None
        r = bytes(r)
        self.received.append(r.hex())
        if svc != "de5b" or len(r) < 6 or r[0] != 0xBC or r[1] != cmd:
            raise Stopped("I12", "foreign", f"a frame that is not the reply to {cmd:02x} arrived while that reply "
                          "was pending")
        n, crc = struct.unpack_from("<HH", r, 2)
        if len(r) != 6 + n or fwbuild.crc16_modbus(r[6:]) != crc:
            raise Stopped("I12", "bad_reply", f"the reply to {cmd:02x} has a bad length or CRC")
        self.pending = None
        return r[6:]

    async def status(self, cmd, payload=b""):
        await self._send_frame(frame(cmd, payload))
        r = await self._reply(cmd)
        if len(r) != 1:
            raise Stopped("I12", "bad_reply", f"{cmd:02x}: a status reply of {len(r)} bytes, not 1")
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
            raise Stopped("I12", "bad_reply", f"07: a reply of {len(r)} bytes that is not (0, state, written)")
        state, written = r[1], struct.unpack_from("<I", r, 2)[0]
        if self.phase == "new":
            self.first_state = state
            self.events.emit("ota_state", state=state, written=written)
            if state == 0 or self.restart and state in (2, 3, 4):                # I11
                self.phase = "idle"
        elif (self.phase == "receiving" and state == 3 and written == self.total - models.WRAP
              and self.data_sent == self.total):                                 # I13
            self.phase = "data_done"
        return state, written

    async def upload(self):
        """07, 02, 03 x n, 07, 04, 05, then the 05 outcome (I15): 'ring disconnected' | '05 refused' |
        'no disconnect'."""
        state, _written = await self.query()
        if state != 0:
            if not (self.restart and state in (2, 3, 4)):                        # I11
                raise MidUpdate(state)
            self.log(f"restart: the ring is in OTA state {state}; starting again with 02 (type 1)")
        st = await self.status(0x02, self.init_payload)
        if st:
            raise Stopped("I12", "status", f"02 init: status {st}")
        n = math.ceil(self.total / models.OTA_CHUNK)
        t0 = asyncio.get_running_loop().time()
        for k in range(n):
            chunk = self.data[k * models.OTA_CHUNK:(k + 1) * models.OTA_CHUNK]
            st = await self.status(0x03, struct.pack("<H", self.seq + 1) + chunk)
            if st:
                raise Stopped("I12", "status", f"03 chunk {k + 1}/{n}: status {st}")
            if (k + 1) % 20 == 0 or k + 1 == n:
                dt = max(asyncio.get_running_loop().time() - t0, 0.001)
                self.log(f"  {k + 1}/{n} chunks, {self.data_sent} bytes, {self.data_sent / dt:.0f} B/s")
                self.events.emit("progress", done=k + 1, total=n, unit="frame")
        state, written = await self.query()
        if self.phase != "data_done":                                            # I13
            raise Stopped("I13", "after_data", f"after the data: state {state}, written {written}, expected 3 / "
                          f"{self.total - models.WRAP}")
        st = await self.status(0x04)
        if st:                                                                   # I13
            raise Stopped("I13", "status", f"04 check: status {st}")
        await self._send_frame(frame(0x05))
        return await self._after_05()

    async def _after_05(self):
        """I15: wait up to AFTER_05_WAIT s. The refused-05 frame (cmd 04, status 3, valid CRC) = the ring refused 05;
        any other frame stops; a disconnect is the expected end (NOT a confirmed install). Queued frames first."""
        loop = asyncio.get_running_loop()
        end = loop.time() + models.AFTER_05_WAIT
        while True:
            try:
                item = self.t.get_nowait()
            except Stopped:
                return "ring disconnected"
            if item is not None:
                r = bytes(item[1])
                self.received.append(r.hex())
                n, crc = struct.unpack_from("<HH", r, 2) if len(r) >= 6 else (None, None)
                if (item[0] == "de5b" and len(r) == 7 and r[:4] == models.OTA_REFUSED_05 and n == 1 and r[6] == 3
                        and fwbuild.crc16_modbus(r[6:]) == crc):
                    return "05 refused"
                raise Stopped("I15", "other_frame", "a frame other than the 05 refusal arrived after 05")
            if not self.t.connected:
                return "ring disconnected"
            if loop.time() >= end:
                return "no disconnect"
            await asyncio.sleep(models.POLL)


class DryLink:
    """--dry-run and the session dryrun (E7): a Python stand-in with Link's interface that answers like a perfect
    ring (07 idle, every status 0, 07 after the data state 3, a disconnect after 05) and reports every frame the
    write site lets through. Nothing is sent anywhere."""

    identity_ok = layout_ok = True                       # a stand-in, not a ring: there is no identity to check
    subscribed = "de5b"

    def __init__(self, log):
        self.log, self.queue, self.connected = log, [], True
        self.buf, self.n, self.written, self.state, self.writes, self.foreign = b"", 0, 0, 0, 0, []

    def get_nowait(self):
        return self.queue.pop(0) if self.queue else None

    async def next_frame(self, timeout):
        item = self.get_nowait()
        if item is None:
            raise Stopped("I12", "timeout" if self.connected else "link_lost", "the stand-in did not answer")
        return item

    async def send_ota(self, f):
        for i in range(0, len(f), models.OTA_WRITE_SIZE):                         # I10: the same pieces
            self.writes += 1
            self.buf += f[i:i + models.OTA_WRITE_SIZE]
        f, self.buf = self.buf, b""
        self.n += 1
        cmd, n, crc = f[1], *struct.unpack_from("<HH", f, 2)
        extra = f" seq {struct.unpack_from('<H', f, 6)[0]}" if cmd == 3 else ""
        self.log(f"  frame {self.n:3}: {cmd:02x}{extra}, payload {n} bytes, crc 0x{crc:04x}, "
                 f"{math.ceil(len(f) / models.OTA_WRITE_SIZE)} write(s); starts {f[:16].hex(' ', -4)}")
        if cmd == 0x07:
            self.queue.append(("de5b", frame(0x07, bytes([0, self.state]) + struct.pack("<I", self.written))))
        elif cmd == 0x02:
            self.state = 2
            self.queue.append(("de5b", frame(0x02, b"\x00")))
        elif cmd == 0x03:
            self.state, self.written = 3, self.written + n - 2 - (models.WRAP if self.written == 0 else 0)
            self.queue.append(("de5b", frame(0x03, b"\x00")))
        elif cmd == 0x04:
            self.state = 4
            self.queue.append(("de5b", frame(0x04, b"\x00")))
        elif cmd == 0x05:
            self.connected = False


async def dry_run(data, facts, log, events=None):
    """E7: every frame a real run would write, each through the real write site (Updater._send_frame). Sends nothing.
    The frame count must be total / 0x400 rounded up + 5."""
    t = DryLink(log)
    up = Updater(t, data, facts["sha256"], log=lambda _s: None)
    out = await up.upload()
    want = facts["chunks"] + models.OTA_EXTRA_FRAMES
    if events is not None:
        events.emit("frames", total=up.frames, chunks=facts["chunks"], file_sha256=facts["sha256"])
    log(f"dry run: {up.frames} frames in {t.writes} writes of at most {models.OTA_WRITE_SIZE} bytes would be written "
        f"after the DE5B subscription (stand-in ring: {out}); nothing was sent, nothing was written to disk")
    return EXIT["ok"] if out == "ring disconnected" and up.frames == want else EXIT["stopped"]


# ------------------------------------------------------------------------------------------ one contact
def session_budget(n_frames):
    """I2: min(600 s, 60 s + 1 s per frame)."""
    return min(models.OTA_SESSION_MAX, models.OTA_SESSION_BASE + n_frames * models.OTA_PER_FRAME)


def emergency_save(up, m, rec, log, journal=None):
    """Called by the watchdog from its own thread just before the hard exit: best effort, never raises."""
    try:
        m["stopped"] = m.get("stopped") or "ended by the watchdog"
        m.update(up.counts())
        if up.sent_05:
            log(AFTER_05_NOTE)
        elif up.sent_02:
            log(STALE_NOTE)
        if journal is not None:
            journal.end(up)
    finally:
        if rec is not None:
            rec.save(m)


async def contact(t, up, m, rec, log, state, expect=None, events=None):
    """Connect (I3), identity (I4), layout (I5), MTU (I6), subscription (I7), the update. Always shows and saves,
    then disconnects (finally)."""
    events = events or ringlink.Events(enabled=False)
    try:
        try:
            events.emit("step", name="connect")
            await t.connect()                                                    # I3: never pair
        except (Refused, Stopped) as ex:                 # the time limit and any pairing / authentication error
            m["connect_error"] = f"{ex.code} {ex.kind}"
            events.emit("refused" if isinstance(ex, Refused) else "stopped", code=ex.code, kind=ex.kind, text=ex.text,
                        **({} if isinstance(ex, Refused) else {"sent_02": False, "sent_05": False}))
            return
        m["connected"] = True
        try:
            events.emit("step", name="identity")
            await t.identity(expect, "I4")                                       # I4 (U17)
            events.emit("step", name="layout")
            t.layout()                                                           # I5
        except (Refused, Stopped) as ex:
            m["strings"] = dict(t.strings)
            m["identity"] = f"refused: {ex.code} {ex.kind}"
            m["stopped"] = f"identity gate: {ex.text}; nothing was written"
            events.emit("refused", code=ex.code, kind=ex.kind, text=ex.text)
            return
        m["identity"], m["strings"] = "ok", dict(t.strings)
        log(f"identity: hardware {t.strings['hardware']!r}, firmware {t.strings['firmware']!r}: ok")
        events.emit("step", name="mtu")
        mtu = await t.mtu()                                                      # I6 (U18)
        m["mtu"] = mtu
        ok = isinstance(mtu, int) and models.MTU_RANGE[0] <= mtu <= models.MTU_RANGE[1]
        events.emit("mtu", value=mtu, ok=ok)
        if not ok:
            m["mtu_refused"] = True
            m["stopped"] = f"ATT MTU {mtu} outside {models.MTU_RANGE[0]}..{models.MTU_RANGE[1]}; nothing was written"
            events.emit("refused", code="I6", kind="mtu", text=m["stopped"])
            return
        log(f"ATT MTU {mtu}")
        events.emit("step", name="subscribe")
        await t.subscribe("de5b")                                                # I7
        log("subscribed to DE5B notifications; writing 07, 02, 03 x n, 07, 04, 05 (with response)")
        events.emit("step", name="send")
        m["after_05"] = await up.upload()
        events.emit("after_05", outcome={"ring disconnected": "disconnected", "05 refused": "refused",
                                         "no disconnect": "no_disconnect"}[m["after_05"]])
    except MidUpdate as ex:
        m["mid_update"] = ex.state
        m["stopped"] = ex.text
        events.emit("stopped", code=ex.code, kind=ex.kind, text=ex.text, sent_02=up.sent_02, sent_05=up.sent_05)
    except (Stopped, Refused, RecordFailed) as ex:
        m["stopped"] = f"{type(ex).__name__}: {getattr(ex, 'text', ex)}"
        if isinstance(ex, RecordFailed):
            state["record_failed"] = True
        if isinstance(ex, Stopped) and ex.kind == "other_frame":
            events.emit("after_05", outcome="other_frame")
        events.emit("stopped", code=getattr(ex, "code", "I1"), kind=getattr(ex, "kind", "record"),
                    text=getattr(ex, "text", str(ex)), sent_02=up.sent_02, sent_05=up.sent_05)
    except asyncio.CancelledError:
        deadline = state.get("deadline_at")
        m["stopped"] = m.get("stopped") or ("the session deadline was reached" if deadline is not None and
                                            asyncio.get_running_loop().time() >= deadline - 0.1 else
                                            "interrupted (the run was cancelled, for example by Ctrl+C)")
        raise
    except Exception as ex:
        m["stopped"] = f"unexpected {type(ex).__name__}: {safe(ex)}"
        events.emit("stopped", code="I12", kind="unexpected", text=type(ex).__name__, sent_02=up.sent_02,
                    sent_05=up.sent_05)
    finally:
        try:
            finish(up, m, rec, log, state)
        finally:
            if state.get("dog") is not None:
                state["dog"].arm(models.DISCONNECT_TIMEOUT + models.CLOSE_GRACE)
            events.emit("step", name="close")
            m["disconnect"] = await t.close()
            try:
                if rec is not None:
                    rec.save(m)                       # adds the disconnect status
            except RecordFailed:
                state["record_failed"] = True


def finish(up, m, rec, log, state):
    """Save the record and show the result: all before the disconnect."""
    m.update(up.counts())
    m["finished"] = datetime.datetime.now().isoformat(timespec="seconds")
    if state.get("journal") is not None:
        state["journal"].end(up)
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
        log(f"05 sent, no disconnect within {models.AFTER_05_WAIT:g} s; {NOT_CONFIRMED}")
    if up.sent_05 and out is None:
        log(AFTER_05_NOTE)
    elif up.sent_02 and out in (None, "05 refused"):
        log(STALE_NOTE)
    log(f"{up.frames} frames in {up.writes} writes sent; "
        + (f"record: {getattr(rec, 'dir', None) or getattr(rec, 'path', None)} (private)" if rec is not None else
           "nothing written to disk (--emu)"))


async def drive(t, data, sha256, restart, m, rec, log, progress=None, events=None, expect=None, journal=None):
    """The contact under its deadline and the watchdog (I2); returns the exit code."""
    events = events or ringlink.Events(enabled=False)
    state = {"shown": False, "record_failed": False, "dog": None, "journal": journal}
    up = Updater(t, data, sha256, restart=restart, log=log, events=events,
                 announce=journal.announce if journal is not None else None)
    if progress is not None:
        progress["up"] = up                   # main() reads sent_02 / sent_05 after a Ctrl-C
    budget = session_budget(math.ceil(len(data) / models.OTA_CHUNK) + models.OTA_EXTRA_FRAMES)
    log(f"connecting (at most {budget:g} s for the whole session) ...")

    def bark():
        emergency_save(up, m, rec, log, journal)
        events.emit("stopped", code="I2", kind="watchdog", text="ended by the watchdog", sent_02=up.sent_02,
                    sent_05=up.sent_05)
        events.emit("exit", code=EXIT["hung"], name="hung")
    state["dog"] = dog = ringlink.Watchdog(budget + models.OTA_WATCHDOG_EXTRA, log, bark, EXIT["hung"])
    state["deadline_at"] = asyncio.get_running_loop().time() + budget
    try:
        await asyncio.wait_for(contact(t, up, m, rec, log, state, expect, events), budget)
    except Exception as ex:                           # the session deadline (TimeoutError) or an unexpected error
        m["stopped"] = m.get("stopped") or ("the session deadline was reached" if isinstance(ex, asyncio.TimeoutError)
                                            else f"unexpected {type(ex).__name__}")
        events.emit("stopped", code="I2", kind="deadline", text=m["stopped"], sent_02=up.sent_02, sent_05=up.sent_05)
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
        return EXIT["connect"]
    if m.get("identity") != "ok":
        return EXIT["identity"]
    if m.get("mtu_refused"):
        return EXIT["mtu"]
    if state["record_failed"]:
        return EXIT["record"]
    if m.get("mid_update") is not None:
        return EXIT["mid_update"]
    if m.get("stopped"):
        return EXIT["stopped"]
    return {"ring disconnected": EXIT["ok"], "05 refused": EXIT["refused_05"],
            "no disconnect": EXIT["no_disconnect"]}.get(m.get("after_05"), EXIT["stopped"])


# ------------------------------------------------------------------------------------------ journal (I1, I14)
HOLDING = ("02_pending", "stopped_after_02")          # journal states: this program left the ring holding (I11)


class Journal:
    """journal/<KEY>.json for one install (interfaces.md 6): "connecting" before the scan, "02_pending" and
    "05_pending" flushed before those frames (I14), "stopped_before_02" / "stopped_after_02" at the end; after 05 it
    stays "05_pending" (the check decides). A run that sent no 02 keeps an earlier holding state unless its first 07
    showed the ring idle (else a failed Start again would erase what I11 needs). Every write emits a "flag" event."""

    def __init__(self, path, base, events):
        self.path, self.rec, self.events = path, dict(base), events
        self.prior, self.ended = self.rec.get("state"), False

    def begin(self):
        """I1, before the scan: "connecting"; over a holding state "stopped_after_02" instead, so a run killed before
        its end never leaves a free-looking state over a ring that may still hold an update (I11)."""
        self.set("stopped_after_02" if self.prior in HOLDING else "connecting")

    def set(self, state):
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.rec.update(state=state, at=now, writer="ringupdate")
        self.rec["history"] = list(self.rec.get("history") or [])[-50:] + [[state, now, "ringupdate"]]
        ringlink.journal_save(self.path, self.rec)
        self.events.emit("flag", name="journal", state=state)

    def announce(self, cmd):
        self.set("02_pending" if cmd == 0x02 else "05_pending")

    def end(self, up=None):
        """The end state; `up` None = the run ended before any contact."""
        if self.ended or up is not None and up.sent_05:
            return
        sent_02, first = (up.sent_02, up.first_state) if up is not None else (False, None)
        holding = sent_02 or (self.prior in HOLDING and first != 0)
        try:
            self.set("stopped_after_02" if holding else "stopped_before_02")
            self.ended = True
        except OSError:
            pass                                   # the runner writes it when the child could not


# ------------------------------------------------------------------------------------------ session mode
def _target_checks(s, model, data):
    """E8, E5, E6 before any contact. [(code, text)]; empty = fine."""
    sha = hashlib.sha256(data).hexdigest()
    if sha != s["target"]["file_sha256"] or len(data) != s["target"]["length"]:                 # E8
        return [("E8", "target.bin is not the expected file (sha256 or length differs)")]
    problems, _facts = preflight(model, data)                                                    # E5
    if problems:
        return [("E5", f"{code}: {text}") for code, text in problems]
    try:
        inflash = knownbuilds.inflash_form(data)
        match = knownbuilds.identify(model.key, inflash)                                         # E6
    except Exception as ex:                        # never let a checker failure turn into "accepted"
        return [("E6", f"the build could not be identified ({type(ex).__name__})")]
    sha_in = hashlib.sha256(inflash).hexdigest()
    if match is None or not match.build.offered:
        return [("E6", "the target is not a build this program offers")]
    if match.build.dis_firmware != s["target"]["dis_firmware"] or sha_in != s["target"]["inflash_sha256"]:
        return [("E6", "the target's in-flash sha256 or firmware string differs from the session's")]
    if sha_in == s["old"]["inflash_sha256"]:
        return [("E6", "the target is the build the ring already runs")]
    return []


def _journal_problem(s, model, rec):
    """A5 / I11 from the journal on disk: None if the install may start."""
    if rec is not None and (rec.get("key") != s["key"] or rec.get("model") != s["model"]):
        return "I11", "the journal belongs to another ring"
    state = rec.get("state") if rec else None
    if state in ("05_pending", "unexpected"):                                                    # A5
        return "A5", "the last update on this ring is not checked yet"
    if s["restart"]:
        if not model.restart_proven:                                                             # I11
            return "I11", f"Start again is not proven for the {model.label} yet"
        if state not in HOLDING:                                                                 # I11
            return "I11", "the journal does not say this program left the ring holding an update"
    return None


def _refuse(events, code, kind, text, exit_code):
    events.emit("refused", code=code, kind=kind, text=text)
    return _end(events, exit_code)


def _end(events, code):
    events.emit("exit", code=code, name=NAMES.get(code, "stopped"))
    return code


async def run_session(s, events):
    """dryrun or install. Returns the exit code; every outcome ends with an "exit" event."""
    model = models.MODELS[s["model"]]
    try:
        with open(os.path.join(s["work"], ringlink.WORK_FILES["target"]), "rb") as f:
            data = f.read(models.MAX_IMAGE_READ + 1)
    except OSError as ex:
        return _refuse(events, "E8", "file", f"target.bin cannot be read ({type(ex).__name__})", EXIT["image"])
    events.emit("step", name="image")
    bad = _target_checks(s, model, data)
    if bad:
        return _refuse(events, bad[0][0], "image", "; ".join(t for _c, t in bad)[:1000], EXIT["image"])
    _problems, facts = preflight(model, data)
    if s["kind"] == "dryrun":
        return _end(events, await dry_run(data, facts, lambda _t: None, events))
    age = ringlink.preread_age(s["preread_at"])
    if not -60 <= age <= models.PLAN_FRESH_SECONDS:                                              # H4
        return _refuse(events, "H4", "stale", "the install must start within 20 minutes of the pre-read",
                       EXIT["refused"])
    with keepawake.kept_awake() as awake:                    # R1 / H1, I16: this child's own hold, to its exit
        events.emit("awake", held=awake.held, how=awake.how, text=awake.text)
        try:
            with ringlink.journal_lock(s["journal"]):                                            # A5: held throughout
                return await _install(s, events, model, data, facts)
        except ringlink.JournalError as ex:
            return _refuse(events, "A5", "journal", f"the journal is not usable ({ex})", EXIT["refused"])


async def _install(s, events, model, data, facts):
    old = ringlink.journal_load(s["journal"])                                                    # JournalError: refuse
    why = _journal_problem(s, model, old)
    if why:
        return _refuse(events, why[0], "journal", why[1], EXIT["refused"])
    base = dict(old or {})
    base.update(v=1, key=s["key"], model=s["model"], old=s["old"], target=s["target"])
    base.setdefault("sequence", hashlib.sha256(b"sequence" + bytes.fromhex(s["handle_salt"])).hexdigest()[:32])
    journal = Journal(s["journal"], base, events)
    rec = ringlink.SessionRecord(s["records"], "install", s["key"])
    m = {"tool": "tools/ringupdate.py", "tool_version": TOOL_VERSION, "kind": "install", "model": s["model"],
         "key": s["key"], "target": s["target"], "old": s["old"], "sha256": facts["sha256"], "size": facts["size"],
         "restart": s["restart"], "started": datetime.datetime.now().isoformat(timespec="seconds"),
         "connected": False, "identity": None, "strings": {}, "mtu": None, "stopped": None, "after_05": None,
         "disconnect": None}
    try:
        events.emit("step", name="record")
        rec.save(m)                                                                              # I1
        journal.begin()                                                                          # I1
    except (RecordFailed, OSError) as ex:
        return _refuse(events, "I1", "record", f"the record or journal could not be written ({type(ex).__name__})",
                       EXIT["record"])
    def scan_bark():
        journal.end()                                    # I11: a hung scan keeps an earlier holding state
        events.emit("exit", code=EXIT["hung"], name="hung")
    dog = ringlink.Watchdog(ringlink.scan_limit(models.SCAN_SECONDS) + models.OTA_WATCHDOG_EXTRA, lambda _t: None,
                            scan_bark, EXIT["hung"])
    try:
        cand = await ringlink.session_find(s, events, "I2")                                      # I2
    except ScanFailed as ex:
        journal.end()
        return _refuse(events, ex.code, ex.kind, ex.text, EXIT["scan"])
    except Refused as ex:
        journal.end()
        return _refuse(events, ex.code, ex.kind, ex.text, EXIT["refused"])
    finally:
        dog.cancel()
    m.update(name=ringlink.name_for_record(cand.name), rssi=cand.rssi)
    link = ringlink.Link(model, cand.handle, events, install=True)
    code = await drive(link, data, facts["sha256"], s["restart"], m, rec, lambda _t: None, None, events, s["expect"],
                       journal)
    return _end(events, code)


def session_main(args, stdin=None, stdout=None):
    """I16: SIGINT, SIGBREAK (Windows Ctrl+Break) and SIGHUP are ignored; a lost reader of stdout does not stop the
    run (Events)."""
    for sig in ("SIGINT", "SIGBREAK", "SIGHUP"):                                                 # I16
        if hasattr(signal, sig):
            signal.signal(getattr(signal, sig), signal.SIG_IGN)
    events = ringlink.Events(stdout, enabled=True)
    try:
        s = ringlink.read_session(stdin if stdin is not None else sys.stdin, "ringupdate")
    except Refused as ex:
        events.emit("hello", tool="ringupdate", version=TOOL_VERSION, protocol=ringlink.PROTOCOL, kind=None,
                    model=args.model)
        return _refuse(events, "args", ex.kind, ex.text, EXIT["args"])
    events.emit("hello", tool="ringupdate", version=TOOL_VERSION, protocol=ringlink.PROTOCOL, kind=s["kind"],
                model=s["model"])
    if s["model"] != args.model:
        return _refuse(events, "args", "session", "--model disagrees with the session", EXIT["args"])
    return asyncio.run(run_session(s, events))


# ------------------------------------------------------------------------------------------ command line
def mode_problem(args):
    """U26: --dry-run and --emu exclude each other and take no real-run arguments."""
    real = [n for n in ("confirm", "expect_name", "expect_sha", "out", "not_address", "address")
            if getattr(args, n, None)]
    emu = getattr(args, "emu", None) is not None          # an empty --emu is still --emu (never a real run)
    if emu and not str(args.emu).strip():
        return "--emu needs the stock file's path"
    if getattr(args, "dry_run", False) and emu:
        return "--dry-run and --emu exclude each other"
    if (getattr(args, "dry_run", False) or emu) and real:
        return "--dry-run / --emu take no real-run arguments (" + ", ".join(real) + ")"
    return None


def real_run_problem(args, model, sha256):
    """run() re-checks what parse() checks for a real run (U13-U15, U29), so no caller can skip it."""
    go = getattr(args, "confirm", None)
    if not isinstance(go, str) or not go.strip() or len(go) > 2000:
        return "a real run needs --confirm (your own note for this run, recorded in its manifest)"
    name = getattr(args, "expect_name", None)
    if not isinstance(name, str) or not model.name_re.fullmatch(name):
        return f"a real run needs --expect-name with the {model.label}'s advertised name"
    try:
        target = norm_addr(getattr(args, "address", None))
        banned = {norm_addr(a) for a in (getattr(args, "not_address", None) or [])}
    except ValueError:
        return "a real run needs the ring's address (--address) and valid --not-address addresses"
    if not banned:
        return "a real run needs the never-contact list (--not-address, at least one address)"
    if target in banned:
        return "the ring's address is also given as --not-address"
    if getattr(args, "restart_stale", False) and not model.restart_proven:                    # I11
        return f"--restart-stale: starting again is not proven for the {model.label} yet"
    want = getattr(args, "expect_sha", None)
    if not isinstance(want, str) or not SHA_PREFIX.fullmatch(want):
        return "a real run needs --expect-sha with at least 12 hex digits of the image's sha256"
    if not sha256.startswith(want.lower()):
        return "the image's sha256 does not start with --expect-sha (not the expected image)"
    return None


def phase_a_hint(args, model, facts, log, m=None):
    """The next step: the check. This tool never starts the reader. The expected exit is named only if 05 was sent
    and not refused."""
    flag = "" if facts["is_stock"] else " --allow-non-stock-file"
    af = getattr(args, "address", None) or "AA:BB:CC:DD:EE:FF"
    name = getattr(args, "expect_name", None) or f"{model.label}_XXXX"
    log("NEXT: only a phase A read proves what the ring runs. The read back:")
    log(f'  python -I -B tools/ringcheck.py --model {model.key} --phase A --fw "{args.image}"{flag} '
        f'--address {af} --expect-name "{name}" --not-address ADDR --confirm "read back"')
    m = m or {}
    if m.get("sent_05") and m.get("after_05") != "05 refused":
        log("  expected: " + ("exit 0 (the ring runs the stock image)" if facts["is_stock"] else
                              "exit 19 (the ring equals this image, which is NOT the stock file)")
            + "; exit 17 = the ring runs something else (this image is not on it)")
    else:
        log("  05 was " + ("refused by the ring" if m.get("sent_05") else "not sent")
            + ": nothing was activated; a read back would show the ring's previous image, not this one")


H1_SHA256 = "4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada"


def r09_emu_admitted(sha):
    """README rule 1: the R09 fake may run only the stock file, h1 and the 1.0 / 1.1 builds in
    v1emu_ring.readme_builds() (imported here only: it loads the emulator)."""
    import v1emu_ring
    return sha in (models.R09.stock_file_sha256, H1_SHA256) or sha in v1emu_ring.readme_builds()


def _emu_ring(model, vendor, image_sha, ring):
    """--emu: the vendor fake for `model` (the R09's runs the image it receives after 05, so only README rule 1
    images go to it) behind a fake Bluetooth world. Returns (device, ring) or the refusal text."""
    import fakebleak
    if model.key == "r12":
        from fakering_r12_ota import R12OtaRing
        ring = ring if ring is not None else R12OtaRing(vendor)
        adapter = fakebleak.from_r12_ota(ring)
    else:
        if not r09_emu_admitted(image_sha):
            return None, "the R09 fake runs the received image after 05: only the stock file, h1 and the listed " \
                         "1.0 / 1.1 builds may go to it (README rule 1)"
        from fakering_ota import OtaRing
        ring = ring if ring is not None else OtaRing(vendor)
        adapter = fakebleak.from_ota(ring)
    world = fakebleak.install(fakebleak.World(ringlink.sysble.system()))
    return world.add(adapter, name=f"{model.label}_2C01", address="AA:BB:CC:DD:2C:01"), ring


async def run(args, log=print, ring=None, progress=None):
    """The command-line tool. `ring`: tests only, a fake ring (R12OtaRing / OtaRing) to use for --emu instead of
    building one (anything else, or a ring without --emu, is refused: U29). progress: main()'s dict."""
    show = log

    def log(text):                                # every screen line of a run passes scrub() here
        show(scrub(text))
    model = models.MODELS[args.model]
    if ring is not None:
        from fakering_ota import OtaRing
        from fakering_r12_ota import R12OtaRing
        kind = R12OtaRing if model.key == "r12" else OtaRing
        if getattr(args, "emu", None) is None or not isinstance(ring, kind):
            log("refused (U29): run()'s test seam `ring` takes only the model's fake ring, and only with --emu. "
                "Nothing was contacted.")
            return EXIT["refused"]
    why = mode_problem(args)
    if why:
        log(f"refused: {why}. Nothing was contacted.")
        return EXIT["refused"]
    try:
        with open(args.image, "rb") as f:
            data = f.read(models.MAX_IMAGE_READ + 1)
    except OSError as ex:
        log(f"image refused (U1): cannot read the file ({type(ex).__name__}). Nothing was contacted.")
        return EXIT["image"]
    problems, facts = preflight(model, data)
    log(f"image {os.path.basename(args.image)!r}: {facts['size']} bytes, sha256 {facts['sha256']}"
        + (" (the stock file)" if facts["is_stock"] else " (NOT the stock file)"))
    if problems:
        for code, text in problems:
            log(f"  REFUSED {code}: {text}")
        log("the image failed the preflight checks; nothing was contacted")
        return EXIT["image"]
    log("preflight: every check of U1-U12 passed")
    if progress is not None:
        progress["facts"] = facts
    if args.dry_run:
        return await dry_run(data, facts, log)
    m = {"tool": "tools/ringupdate.py", "tool_version": TOOL_VERSION, "model": model.key,
         "image": os.path.basename(args.image), "sha256": facts["sha256"], "size": facts["size"],
         "is_stock_file": facts["is_stock"], "restart_stale": bool(getattr(args, "restart_stale", False)),
         "started": datetime.datetime.now().isoformat(timespec="seconds"), "connected": False, "identity": None,
         "strings": {}, "mtu": None, "stopped": None, "after_05": None, "disconnect": None}
    if args.emu is not None:
        return await _run_emu(args, model, data, facts, m, log, ring, progress)
    why = real_run_problem(args, model, facts["sha256"])
    if why:
        log(f"not connecting: {why}. Nothing was contacted.")
        return EXIT["refused"]
    rec = ringlink.Record(args.out or ringlink.DEFAULT_OUT, (model.key, "updates"))
    m.update({"confirm": args.confirm, "expect_sha": args.expect_sha, "scan": "active", "target": "ring"})
    try:
        rec.open()
        rec.save(m)                               # the record exists before the scan and any contact (I1, U32)
    except RecordFailed as ex:
        log(f"not connecting: {ex}")
        return EXIT["record"]

    def scan_bark():
        m["stopped"] = m.get("stopped") or "ended by the watchdog (scan)"
        _save_quiet(rec, m)
    dog = ringlink.Watchdog(ringlink.scan_limit(args.scan_seconds) + models.OTA_WATCHDOG_EXTRA, log, scan_bark,
                            EXIT["hung"])
    try:
        dev, name, rssi, target = await ringlink.cli_find(args.scan_seconds, model, args.not_address, args.address,
                                                           args.expect_name, log)
    except ScanFailed as ex:
        log(f"scan failed: {ex.kind}. Is Bluetooth on? Nothing was contacted.")
        m["stopped"] = f"scan failed: {ex.kind}"
        _save_quiet(rec, m)
        return EXIT["scan"]
    except CliRefused as ex:
        log(f"not connecting: {ex}")
        m["stopped"] = f"not connecting: {ex.kind}"
        _save_quiet(rec, m)
        return EXIT["refused"]
    finally:
        dog.cancel()
    log(f"target: {safe(name)} ({mask(target)}), rssi {rssi}")
    m.update({"name": ringlink.name_for_record(name), "address": mask(target), "rssi": rssi})
    if not _save_quiet(rec, m):
        log("not connecting: the record could not be written")
        return EXIT["record"]
    link = ringlink.Link(model, dev, ringlink.Events(enabled=False), install=True)
    rc = await drive(link, data, facts["sha256"], m["restart_stale"], m, rec, log, progress)
    phase_a_hint(args, model, facts, log, m)
    return rc


async def _run_emu(args, model, data, facts, m, log, ring, progress):
    try:
        with open(args.emu, "rb") as f:
            vendor = f.read(models.MAX_IMAGE_READ + 1)
    except OSError as ex:
        log(f"refused: cannot read the --emu file ({type(ex).__name__}). Nothing was contacted.")
        return EXIT["refused"]
    if hashlib.sha256(vendor).hexdigest() != model.stock_file_sha256:
        log(f"refused (U26): the --emu file is not the stock {model.label} file; the fake runs only that file's "
            "code. Nothing was contacted.")
        return EXIT["refused"]
    dev, ring = _emu_ring(model, vendor, facts["sha256"], ring)
    if dev is None:
        log(f"refused (U26): {ring}. Nothing was contacted.")
        return EXIT["refused"]
    m["target"] = "emu"
    log("--emu: the whole update against the vendor code in emu.py, through a fake Bluetooth layer")
    link = ringlink.Link(model, dev, ringlink.Events(enabled=False), install=True)
    rc = await drive(link, data, facts["sha256"], m["restart_stale"], m, None, log, progress)
    app = hashlib.sha256(ring.flash.app_image()).hexdigest()
    want = bytearray(data[models.WRAP:])
    want[models.CTRL_FLAG_OFF] &= ~models.NOT_READY & 0xFF
    boots = getattr(ring, "boots", [])
    log(f"fake ring (emulation, not a ring result): boot log {boots[-1] if boots else 'no reboot'}; app sha256 in "
        f"the fake's flash {app[:16]}... (" + ("equals" if app == hashlib.sha256(want).hexdigest() else "differs from")
        + " this image with not_ready cleared)")
    phase_a_hint(args, model, facts, log, m)
    return rc


def _save_quiet(rec, m):
    try:
        rec.save(m)
        return True
    except RecordFailed:
        return False


class _Parser(argparse.ArgumentParser):
    def error(self, message):                       # argparse echoes stray values; never echo an address
        super().error(scrub(message))


def parse(argv=None, model=None):
    """Arguments. `model` fixes --model (the r12update.py shim passes "r12")."""
    p = _Parser(description="Firmware update of a COLMI R09 / R12 over DE5B. See the module docstring.",
                allow_abbrev=False)
    if model is None:
        p.add_argument("--model", required=True, choices=tuple(models.MODELS))
    p.add_argument("--session-stdin", action="store_true", help="the updater's child mode (interfaces.md 4)")
    p.add_argument("--image", help="the image to send (read once; hashed, checked and sent)")
    p.add_argument("--dry-run", action="store_true", help="print every frame; load no Bluetooth library; write nothing")
    p.add_argument("--emu", metavar="VENDOR_FW", help="update the model's fake ring running this stock file")
    p.add_argument("--confirm", metavar="TEXT", help="your own note for this run, recorded in its manifest (real runs)")
    p.add_argument("--not-address", metavar="ADDR", action="append", default=[],
                   help="an address that must never be contacted (repeatable; a real run needs at least one)")
    p.add_argument("--address", metavar="ADDR", help="the ring's Bluetooth address (real runs)")
    p.add_argument("--expect-name", metavar="NAME", help="the ring's advertised name (real runs)")
    p.add_argument("--expect-sha", metavar="HEX", help="at least 12 hex digits of the image's sha256 (real runs)")
    p.add_argument("--restart-stale", action="store_true", help="a ring in OTA state 2/3/4 is restarted with 02")
    p.add_argument("--scan-seconds", type=float, default=models.SCAN_SECONDS)
    p.add_argument("--out", help="output base folder (default out/ring-dumps); never a firmware folder")
    args = p.parse_args(argv)
    if model is not None:
        args.model = model
    if args.session_stdin:
        given = [o for o, v in (("--image", args.image), ("--dry-run", args.dry_run or None), ("--emu", args.emu),
                                ("--confirm", args.confirm), ("--not-address", args.not_address or None),
                                ("--address", args.address), ("--expect-name", args.expect_name),
                                ("--expect-sha", args.expect_sha), ("--restart-stale", args.restart_stale or None),
                                ("--out", args.out)) if v is not None]
        if given or args.scan_seconds != models.SCAN_SECONDS:
            p.error("--session-stdin takes no image, address, name, confirm or output argument")
        return args
    if not args.image:
        p.error("the command line needs --image")
    if not 2.0 <= args.scan_seconds <= 60.0:
        p.error("--scan-seconds must be 2..60")
    emu = args.emu is not None                    # an empty --emu is still --emu, never a real run (U26)
    if emu and not args.emu.strip():
        p.error("--emu needs the stock file's path")
    if args.dry_run and emu:
        p.error("--dry-run and --emu exclude each other")
    real = [o for o, v in (("--confirm", args.confirm), ("--not-address", args.not_address or None),
                           ("--address", args.address), ("--expect-name", args.expect_name),
                           ("--expect-sha", args.expect_sha), ("--out", args.out)) if v is not None]
    if (args.dry_run or emu) and real:
        p.error("--dry-run / --emu take no real-run arguments (" + ", ".join(real) + ")")
    if args.dry_run or emu:
        return args
    mdl = models.MODELS[args.model]
    if args.out:
        why = ringlink.out_problem(args.out)
        if why:
            p.error(f"--out is not allowed: {why}")
    if args.confirm is None or not args.confirm.strip() or len(args.confirm) > 2000:
        p.error("a real run needs --confirm with a short note for this run (or use --dry-run / --emu)")
    if not args.expect_sha or not SHA_PREFIX.fullmatch(args.expect_sha):
        p.error("a real run needs --expect-sha with at least 12 hex digits of the image's sha256")
    if not args.address:
        p.error("a real run needs --address (the ring's Bluetooth address)")
    if not args.not_address:
        p.error("a real run needs --not-address (at least one device that must never be contacted)")
    try:
        banned = {norm_addr(a) for a in args.not_address}
        if norm_addr(args.address) in banned:
            p.error("the --address address is also given as --not-address")
    except ValueError:
        p.error("addresses must be six hex bytes separated by colons")
    if not args.expect_name or not mdl.name_re.fullmatch(args.expect_name):
        p.error(f"a real run needs --expect-name with the {mdl.label}'s advertised name")
    if args.restart_stale and not mdl.restart_proven:                                          # I11
        p.error(f"--restart-stale: starting again is not proven for the {mdl.label} yet")
    return args


def whole_run_limit(args):
    """The outer watchdog's limit: scan, session, disconnect, each with its own margin (it covers the asyncio
    teardown and the phase A hint after drive(), where the session watchdog is already stood down)."""
    return (ringlink.scan_limit(args.scan_seconds) + models.OTA_SESSION_MAX + models.DISCONNECT_TIMEOUT
            + models.CLOSE_GRACE + 2 * models.OTA_WATCHDOG_EXTRA)


def main(argv=None, model=None):
    ringlink.quiet_console()
    args = parse(argv, model)
    if args.session_stdin:
        return session_main(args)
    progress = {}

    def err(text):
        sys.stderr.write(scrub(text) + "\n")
    dog = ringlink.Watchdog(whole_run_limit(args), err, None, EXIT["hung"])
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
        err(f"interrupted; the record keeps what happened (real runs). {note}")
        if up is not None and up.sent_05 and progress.get("facts") is not None:
            phase_a_hint(args, models.MODELS[args.model], progress["facts"], err, {"sent_05": True})
        return EXIT["interrupted"]
    finally:
        dog.cancel()


if __name__ == "__main__":
    sys.exit(main())
