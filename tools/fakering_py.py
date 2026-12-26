"""fakering_py.py -- TEST ONLY. A pure-Python ring for the engine tests (RingModel protocol, interfaces.md 5.3).
No vendor code, no Bluetooth: it answers Device Information, 6E40 `03` (battery) and `c0` (memory read) over a
synthetic flash, and DE5B 07/02/03/04/05 with the ring's update state machine (0 idle, 2 init, 3 receiving,
4 checked, 5 finishing), the refused-05 frame, and a restart into the received image after a good 05.

    ring = PyRing("r12", inflash, hardware="RT11CR_V1.0", firmware="RT11CR_1.00.08_250514")

`inflash` = header + payload as the flash holds them (not_ready cleared). Faults (a tuple of tuples):
  ("drop", n) / ("corrupt", n) / ("duplicate", n)   the n-th notification (0-based, all services) is lost / has its
                                                    last byte flipped / is sent twice
  ("silent", cmd)                                   DE5B command cmd is never answered
  ("status", cmd, k, value)                         the k-th (0-based) reply to DE5B cmd carries status `value`
  ("state", s, written)                             the ring starts mid-update in OTA state s
  ("cut_after_writes", n)                           the link drops at write n+1 (once)
  ("unsolicited", n, frame)                         after write n (1-based) an extra notification arrives
  ("hang_write", n) / ("hang_connect",) / ("hang_subscribe",) / ("hang_read",) / ("hang_disconnect",)
  ("auth_error",)                                   connect raises an authentication error
  ("stay_after_05",)                                after 05 the ring neither disconnects nor restarts
  ("refuse_05",)                                    05 is answered with the refused-05 frame (BC 04 01 00 crc 03)
  ("c0_extra", n) / ("c0_short", n) / ("c0_pad", n) / ("c0_badsum", n)
                                                    the reply to c0 request n (0-based): one frame too many / one
                                                    frame too few / non-zero padding / a bad checksum
  ("flip_second", address)                          after the first read of that block, a flash byte there flips
  ("battery", frame)                                the 03 reply is this frame
  ("layout", services)                              services() returns this layout instead
Records: log (every operation), writes (char, bytes, response), received (complete DE5B frames), boots.
"""
import asyncio, hashlib, struct

import fwbuild
import models

SERVICES = {models.DIS_SERVICE: {models.CHAR_HW_REV: ["read"], models.CHAR_FW_REV: ["read"]},
            models.CMD_SERVICE: {models.CMD_WRITE: ["write-without-response", "write"], models.CMD_NOTIFY: ["notify"]},
            models.OTA_SERVICE: {models.OTA_WRITE: ["write-without-response", "write"], models.OTA_NOTIFY: ["notify"]}}
FLASH_LO, FLASH_HI = 0x800000, 0x880000
ROM_HI, RAM_LO, RAM_HI = 0x41000, 0x200000, 0x210000


class AuthError(Exception):
    """Like the Windows text for a ring that asks for pairing."""


def ota_frame(cmd, payload=b""):
    return bytes([0xBC, cmd]) + struct.pack("<HH", len(payload), fwbuild.crc16_modbus(payload)) + bytes(payload)


_PATTERNS = {}


def pattern(n, seed):
    """Synthetic memory: a deterministic byte pattern (no ring data)."""
    if (n, seed) not in _PATTERNS:
        _PATTERNS[(n, seed)] = bytes((i * 7 + seed * 13 + (i >> 8)) & 0xFF for i in range(n))
    return _PATTERNS[(n, seed)]


def synthetic_image(model, payload_len=0x4000, seed=0, hw=None, fw=None):
    """A synthetic image FILE (wrapper + header + payload) that passes every image check for `model`: no ring data,
    a zero payload with the version text, a callback-table word and `seed` bytes (no branch instructions)."""
    m = models.MODELS[model] if isinstance(model, str) else model
    payload = bytearray(payload_len)
    struct.pack_into("<I", payload, 0x100, 0x5A5A1234)
    text = m.wrapper_fw.encode()
    payload[0x200:0x200 + len(text)] = text
    payload[0x300:0x310] = bytes([seed & 0x7F]) * 16
    hdr = bytearray(models.HDR)
    hdr[0] = models.IC_TYPE
    struct.pack_into("<HHHI", hdr, 2, models.CTRL_FLAG, models.IMAGE_ID, 0, payload_len)
    hdr[models.UUID_OFF:models.UUID_OFF + 16] = models.IMAGE_UUID
    struct.pack_into("<I", hdr, models.EXE_BASE_OFF, models.EXE_BASE)
    struct.pack_into("<I", hdr, models.IMAGE_BASE_OFF, models.IMAGE_BASE)
    struct.pack_into("<II", hdr, 0x1D8, 0x5A5A1234, models.EXE_BASE + 0x100)
    wrap = bytearray(models.WRAP)
    wrap[:4] = models.MAGIC
    wrap[models.WRAP_FW_OFF:models.WRAP_FW_OFF + len(fw or m.wrapper_fw)] = (fw or m.wrapper_fw).encode()
    wrap[models.WRAP_HW_OFF:models.WRAP_HW_OFF + len(hw or m.wrapper_hw)] = (hw or m.wrapper_hw).encode()
    img = fwbuild.Image(bytes(wrap) + bytes(hdr) + bytes(payload))
    img.recompute()
    return img.build()


def inflash_of(file_bytes):
    """The in-flash form of an image file: file[0x50:] with not_ready cleared."""
    body = bytearray(file_bytes[models.WRAP:])
    body[models.CTRL_FLAG_OFF] &= ~models.NOT_READY & 0xFF
    return bytes(body)


class PyRing:
    def __init__(self, model, inflash, *, hardware, firmware, battery=(84, True), faults=(), mtu=247,
                 firmware_after=None):
        self.model = models.MODELS[model] if isinstance(model, str) else model
        self.flash = bytearray(pattern(FLASH_HI - FLASH_LO, 1))
        self._place(inflash)
        self.hardware, self.firmware, self.firmware_after = hardware, firmware, firmware_after
        self.battery, self.mtu = battery, mtu
        self.faults = [tuple(f) for f in faults]
        self.connected, self.subs, self._lost_cbs = False, {}, []
        self.log, self.writes, self.received, self.boots = [], [], [], []
        self.n_writes, self.n_notes, self.n_c0 = 0, 0, 0
        self.reads = {}
        self.replies = {}                        # DE5B cmd -> replies sent so far
        self._buf = b""
        self.state, self.written, self.total, self.temp, self.expect = 0, 0, 0, bytearray(), None
        for f in self.faults:
            if f[0] == "state":
                self.state, self.written = f[1], f[2]

    # ---- helpers
    def _place(self, inflash):
        a = models.IMAGE_BASE - FLASH_LO
        self.flash[a:models.APP_END_MAX - FLASH_LO] = b"\xff" * (models.APP_END_MAX - models.IMAGE_BASE)
        self.flash[a:a + len(inflash)] = inflash

    def app_image(self):
        """Header + payload as phase A would read it."""
        a = models.IMAGE_BASE - FLASH_LO
        plen = struct.unpack_from("<I", self.flash, a + models.PAYLOAD_LEN_OFF)[0]
        return bytes(self.flash[a:a + models.HDR + min(plen, models.APP_SLOT)])

    def fault(self, name, *args):
        return next((f for f in self.faults if f[0] == name and f[1:1 + len(args)] == args), None)

    async def _hang(self, name):
        if self.fault(name):
            self.log.append(("hang", name))
            await asyncio.get_running_loop().create_future()

    def _notify(self, char, data):
        k = self.n_notes
        self.n_notes += 1
        if self.fault("drop", k):
            return
        if self.fault("corrupt", k):
            data = data[:-1] + bytes([data[-1] ^ 0xFF])
        cb = self.subs.get(char)
        if cb is None or not self.connected:
            self.log.append(("undelivered", data.hex()))
            return
        cb(data)
        if self.fault("duplicate", k):
            cb(data)

    def _drop(self, why):
        if self.connected:
            self.connected = False
            self.subs = {}
            self.log.append(("lost", why))
            for cb in list(self._lost_cbs):
                cb()

    # ---- RingModel protocol
    def services(self):
        f = self.fault("layout")
        return f[1] if f else SERVICES

    async def connect(self):
        self.log.append(("connect",))
        await self._hang("hang_connect")
        if self.fault("auth_error"):
            raise AuthError("Could not connect: the device requires authentication (pairing)")
        self.connected, self.subs, self._buf = True, {}, b""

    async def disconnect(self):
        self.log.append(("disconnect",))
        await self._hang("hang_disconnect")
        self.connected, self.subs = False, {}

    def on_disconnect(self, cb):
        self._lost_cbs.append(cb)

    async def read(self, char):
        self.log.append(("read", char[4:8]))
        await self._hang("hang_read")
        if char == models.CHAR_HW_REV:
            v = self.hardware
        elif char == models.CHAR_FW_REV:
            v = self.firmware
        else:
            raise AssertionError(f"PyRing: read of {char} (only DIS 2a27 / 2a26 exist for the tools)")
        return v if isinstance(v, bytes) else v.encode("ascii")

    async def subscribe(self, char, cb):
        self.log.append(("subscribe", char[4:8]))
        await self._hang("hang_subscribe")
        self.subs[char] = cb

    async def write(self, char, data, response):
        data = bytes(data)
        self.n_writes += 1
        k = self.n_writes
        self.writes.append((char, data, response))
        self.log.append(("write", char[4:8], response))
        if self.fault("hang_write", k):
            await asyncio.get_running_loop().create_future()
        if not self.connected:
            raise ConnectionError("write while disconnected")
        f = self.fault("cut_after_writes")
        if f and k > f[1]:
            self.faults.remove(f)
            self._drop("cut_after_writes")
            raise ConnectionError("link lost")
        if char == models.CMD_WRITE:
            if response is not False:
                raise AssertionError("PyRing: 6E40 writes go without response")
            self._cmd(data)
        elif char == models.OTA_WRITE:
            if response is not True or (self.mtu is not None and len(data) > self.mtu - 3):
                raise AssertionError("PyRing: DE5B writes go with response, at most MTU - 3 bytes")
            self._ota_bytes(data)
        else:
            raise AssertionError(f"PyRing: write to {char}")
        u = self.fault("unsolicited", k)
        if u:
            n_char = models.CMD_NOTIFY if char == models.CMD_WRITE else models.OTA_NOTIFY
            self._notify(n_char, u[2])
        await asyncio.sleep(0)

    # ---- 6E40
    def _cmd(self, f):
        if len(f) != 16:
            return
        if f[0] == models.CMD_BATTERY:
            b = self.fault("battery")
            fr = b[1] if b else bytes([3, self.battery[0], int(self.battery[1])]) + bytes(12)
            if not b:
                fr += bytes([sum(fr) & 0xFF])
            self._notify(models.CMD_NOTIFY, fr)
        elif f[0] == models.CMD_READ:
            self._c0(*struct.unpack(">II", f[1:9]))

    def _mem(self, addr, n):
        if FLASH_LO <= addr and addr + n <= FLASH_HI:
            return bytes(self.flash[addr - FLASH_LO:addr - FLASH_LO + n])
        if addr + n <= ROM_HI:
            return pattern(ROM_HI, 2)[addr:addr + n]
        if RAM_LO <= addr and addr + n <= RAM_HI:
            return pattern(RAM_HI - RAM_LO, 3)[addr - RAM_LO:addr - RAM_LO + n]
        return None

    def _c0(self, addr, n):
        k = self.n_c0
        self.n_c0 += 1
        n = 16 if n == 0 else min(n, 512)
        data = self._mem(addr, n)
        if data is None:                                  # a CPU fault on the ring: it reboots, the link drops
            self.boots.append(("fault", hex(addr)))
            self._drop("c0 of unmapped memory")
            return
        self.reads[addr] = self.reads.get(addr, 0) + 1
        fl = self.fault("flip_second", addr)
        if fl and self.reads[addr] == 1:
            self.flash[addr - FLASH_LO] ^= 1
        frames = []
        for i in range(0, n, 14):
            body = bytes([0xC0]) + data[i:i + 14].ljust(14, b"\0")
            frames.append(body + bytes([sum(body) & 0xFF]))
        if self.fault("c0_pad", k):
            body = frames[-1][:14] + b"\x01"
            frames[-1] = body + bytes([sum(body) & 0xFF])
        if self.fault("c0_badsum", k):
            frames[0] = frames[0][:15] + bytes([(frames[0][15] + 1) & 0xFF])
        if self.fault("c0_short", k):
            frames = frames[:-1]
        if self.fault("c0_extra", k):
            frames.append(frames[-1])
        for fr in frames:
            self._notify(models.CMD_NOTIFY, fr)

    # ---- DE5B
    def _ota_bytes(self, data):
        self._buf += data
        while len(self._buf) >= 6:
            n = struct.unpack_from("<H", self._buf, 2)[0]
            if len(self._buf) < 6 + n:
                return
            fr, self._buf = self._buf[:6 + n], self._buf[6 + n:]
            self.received.append(fr)
            self._ota(fr)

    def _reply(self, cmd, payload):
        k = self.replies.get(cmd, 0)
        self.replies[cmd] = k + 1
        if self.fault("silent", cmd):
            return
        st = self.fault("status", cmd, k)
        if st:
            payload = bytes([st[3]])
        self._notify(models.OTA_NOTIFY, ota_frame(cmd, payload))

    def _ota(self, fr):
        cmd, payload = fr[1], fr[6:]
        if fr[0] != 0xBC or fwbuild.crc16_modbus(payload) != struct.unpack_from("<H", fr, 4)[0]:
            return
        if cmd == 0x07:
            self._reply(7, bytes([0, self.state]) + struct.pack("<I", self.written))
        elif cmd == 0x02:
            if len(payload) != 9 or payload[0] != 1:
                return self._reply(2, b"\x01")
            self.total, crc, s16 = struct.unpack_from("<IHH", payload, 1)
            self.expect, self.state, self.written, self.temp, self._seq = (crc, s16), 2, 0, bytearray(), 0
            self._reply(2, b"\x00")
        elif cmd == 0x03:
            seq = struct.unpack_from("<H", payload, 0)[0] if len(payload) >= 2 else -1
            if self.state not in (2, 3) or seq != self._seq + 1:
                return self._reply(3, b"\x01")
            self._seq = seq
            self.temp += payload[2:]
            if len(self.temp) >= models.WRAP and self.temp[models.WRAP_HW_OFF:models.WRAP] != \
                    self.model.wrapper_hw.encode().ljust(models.WRAP_STR_LEN, b"\0"):
                self.state = 0
                return self._reply(3, b"\x02")
            self.written = max(0, len(self.temp) - models.WRAP)
            self.state = 3
            self._reply(3, b"\x00")
        elif cmd == 0x04:
            ok = (self.state == 3 and len(self.temp) == self.total and self.expect ==
                  (fwbuild.crc16_modbus(bytes(self.temp)), fwbuild.sum16(bytes(self.temp))))
            body = bytes(self.temp[models.WRAP:])
            if ok:
                plen = struct.unpack_from("<I", body, models.PAYLOAD_LEN_OFF)[0]
                ok = fwbuild.image_digest(body[:models.HDR], body[models.HDR:models.HDR + plen]) == \
                    body[models.DIGEST_OFF:models.DIGEST_OFF + models.DIGEST_LEN]
            if ok:
                self.state = 4
            self._reply(4, b"\x00" if ok else b"\x01")
        elif cmd == 0x05:
            if self.state != 4 or self.fault("refuse_05"):
                return self._notify(models.OTA_NOTIFY, models.OTA_REFUSED_05 + struct.pack(
                    "<H", fwbuild.crc16_modbus(b"\x03")) + b"\x03")
            self.state = 5
            if self.fault("stay_after_05"):
                return
            body = bytearray(self.temp[models.WRAP:])
            body[models.CTRL_FLAG_OFF] &= ~models.NOT_READY & 0xFF
            self._place(bytes(body))
            self.boots.append(("installed", hashlib.sha256(bytes(body)).hexdigest()))
            if self.firmware_after is not None:
                self.firmware = self.firmware_after
            self.state, self.written = 0, 0
            self._drop("restart after 05")
