"""fakering_ota.py -- a fake R09 for firmware-update tests. The installed image's own DE5B code receives the update
inside the emu.py sandbox, and the ROM's check and copy are applied by Python models of the dumped ROM (doc 14
sections 12-13). Nothing here touches Bluetooth or a ring.

Per GATT write:  de5b_rx_fragment 0x82e252(data, len & 0xff)  -> on a complete frame, de5b_dispatch 0x82f0fc()
                 (the qc_app task's job) -> ble_tx_drain 0x82de78() (the BLE task's job). Replies are captured at
                 de5b_notify 0x82da78(data, len) and become notifications.
Flash: one persistent 0x800000-0x8fffff model. ROM write 0x8600(addr, len, src) programs NOR-style (old & new), erase
0x81a0(2, addr) erases a 4 KB sector, read 0x8670(addr, len, dst). The app's ota temp bank getter 0x8b94 returns
0x84e000 (the ring's value; the ROM adds a 1<<24 alias bit that this model leaves out). dfu_check_checksum 0x8a5c is
romcheck's model of ROM 0x3eee6; 0x3ed1a clears not_ready like the ROM does.
After 05 the ring "reboots": the ROM copy model (0x4c2c scan + 0x3efac copy) runs on the flash, and a new emulator
is built from whatever app is then at 0x826000. If that app fails the ROM's header check, the ring is "bricked".

Start-up state the app's init would set (it cannot run here; values read once from a RAM dump of a real ring):
  mailbox buffer 0x20b7ac = 0x20b1a8, OTA event callback 0x20aba0 = 0x82e09c|1, conn_state 0x209e15 = 2,
  MTU payload 0x209e1d = MTU - 3.
"""
import asyncio, hashlib, struct
from emu import Emu, FLASH, FLASH_SIZE

APP, TEMP, HS = 0x826000, 0x84E000, 0x400
APP_SLOT = 0x24000                   # OTA header table, image 0x2793 (doc 14 section 13)
UUID = bytes.fromhex("f94c6b7e11c5eb118282f74a0c0cef5b")   # ROM 0x8cc4
BUF = 0x218000                       # scratch RAM for incoming GATT data (outside the image's RAM use)
HW_REV, MODEL = "RT09CR2_V3.0", "R09"


def rom_digest_ok(img):
    """ROM 0x3eee6 (doc 14 section 12)."""
    plen = struct.unpack_from("<I", img, 8)[0]
    if struct.unpack_from("<H", img, 6)[0] != 0 or len(img) < HS + plen:
        return False
    h = hashlib.sha256(img[0x0C:0x174] + img[0x194:0x2F0] + img[HS - 0x10:HS + plen]).digest()
    return h == img[0x174:0x194]


def rom_header_valid(img, image_id=0x2793):
    """ROM 0x8a82."""
    ic, sv, flag, iid = struct.unpack_from("<BBHH", img, 0)
    return ic == 0x0C and not flag & 0x80 and iid == image_id and img[0x0C:0x1C] == UUID


class Flash:
    def __init__(self, body):
        self.m = bytearray(b"\xff" * FLASH_SIZE)
        self.m[APP - FLASH:APP - FLASH + len(body)] = body
        self.m[APP - FLASH + 2] &= 0x7F          # an installed app has not_ready cleared (ring dump: ctrl_flag 0x0901)

    def read(self, a, n):
        return bytes(self.m[a - FLASH:a - FLASH + n])

    def program(self, a, data):
        o = a - FLASH
        for i, b in enumerate(data):
            self.m[o + i] &= b

    def erase(self, a):
        o = (a - FLASH) & ~0xFFF
        self.m[o:o + 0x1000] = b"\xff" * 0x1000

    def clear_flag(self, a, mask):       # ROM 0x3ed1a / 0x3ed24: halfword write of ctrl_flag & ~mask
        self.program(a + 2, struct.pack("<H", struct.unpack_from("<H", self.m, a + 2 - FLASH)[0] & ~mask & 0xFFFF))

    def app_image(self):
        hdr = self.read(APP, HS)
        plen = struct.unpack_from("<I", hdr, 8)[0]
        return self.read(APP, HS + min(plen, APP_SLOT - HS))


def rom_boot(flash, interrupt_after=None):
    """ROM boot: temp-bank scan 0x4c2c + copy 0x3f162/0x3efac, then the app header check. interrupt_after: stop the
    copy after that step (1 erase, 2 control header, 3 rest, 4 dst ready) to model a power cut."""
    log = []
    t = flash.read(TEMP, HS)
    flag = struct.unpack_from("<H", t, 2)[0]
    if t[0] == 0x0C and not flag & 0x80 and flag & 0x100 and rom_header_valid(t, struct.unpack_from("<H", t, 4)[0]):
        plen = struct.unpack_from("<I", t, 8)[0]
        size = HS + plen
        if size > APP_SLOT:
            log.append("copy refused: image larger than the app slot (ROM error 0x147)")
        else:
            img = flash.read(TEMP, size)
            for s in range(0, size, 0x1000):
                flash.erase(APP + s)
            log.append("erased")
            if interrupt_after == 1:
                return log + ["POWER CUT"]
            ctl = bytearray(img[:12])
            ctl[2] |= 0x80                                   # not_ready forced on
            flash.program(APP, ctl)
            if interrupt_after == 2:
                return log + ["POWER CUT"]
            flash.program(APP + 12, img[12:])
            if interrupt_after == 3:
                return log + ["POWER CUT"]
            flash.clear_flag(APP, 0x80)
            if interrupt_after == 4:
                return log + ["POWER CUT"]
            flash.clear_flag(TEMP, 0x100)
            log.append("copied")
    app = flash.read(APP, HS)
    log.append("boot app" if rom_header_valid(app) else "NO BOOTABLE APP")
    return log


class OtaRing:
    """BLE-transport look-alike for fwupdate.py: connect / read_dis / write / queue / disconnect callbacks."""

    def __init__(self, vendor_file, drop=(), corrupt=(), cut_after_writes=None, hw_rev=HW_REV):
        body = vendor_file[0x50:]
        self.flash = Flash(body)
        self.wrapper = vendor_file[:0x50]
        self.queue = asyncio.Queue()
        self.connected = False
        self.mtu = 247
        self.hw_rev = hw_rev
        self.drop, self.corrupt, self.cut_after_writes = set(drop), set(corrupt), cut_after_writes
        self.writes = 0
        self.replies = 0
        self.received = []               # every complete DE5B frame the ring got
        self.boots = []                  # ROM boot logs
        self.faults = []
        self.bricked = False
        self._boot_emu()

    # ---- emulator for the installed app
    def _boot_emu(self):
        app = self.flash.app_image()
        self.e = Emu(self.wrapper + app)
        e = self.e
        e.mem_write(FLASH, bytes(self.flash.m))
        e.w32(0x20B7AC, 0x20B1A8)
        e.w32(0x20ABA0, 0x82E09D)
        e.w32(0x20A66C, 0x20ABA4)    # de5b_tx_ring -> ota_chunk_buf, as ble_tx_queues_init 0x82df24 sets it on the ring
                                     # (before 2026-12-05 it stayed 0 and replies were built at address 0)
        e.w8(0x209E15, 2)
        e.w8(0x209E1D, self.mtu - 3)
        self.running_rev = self._revision()

    def _revision(self):
        """DIS Firmware Revision as the running image reports it: the DIS code joins three strings in the image,
        "RT09CR2_" 0x82d970 + "3.00.03_" 0x82d97c + build date 0x82d988 (step2-version-mark patches 0x82d98d)."""
        part = lambda a, n: self.flash.read(a, n).split(b"\0")[0].decode(errors="replace")
        return part(0x82D970, 12) + part(0x82D97C, 12) + part(0x82D988, 8)

    def _stubs(self, out):
        f = self.flash

        def notify(e):
            out.append(e.mem_read(e.r(0), e.r(1)))
            return 1

        def write(e):
            f.program(e.r(0), e.mem_read(e.r(2), e.r(1)))
            e.mem_write(e.r(0), f.read(e.r(0), e.r(1)))
            return 1

        def erase(e):
            if e.r(0) != 2:
                e.fault(f"flash erase mode {e.r(0)} not modelled")
                return 0
            f.erase(e.r(1))
            a = e.r(1) & ~0xFFF
            e.mem_write(a, f.read(a, 0x1000))
            return 1

        def read(e):
            e.mem_write(e.r(2), f.read(e.r(0), e.r(1)))
            return 1

        def check(e):
            a = e.r(0) & 0xFFFFFF
            hdr = f.read(a, HS)
            plen = struct.unpack_from("<I", hdr, 8)[0]
            return 1 if plen < 0x30000 and rom_digest_ok(f.read(a, HS + plen)) else 0

        def ready(e):
            a = e.r(0) & 0xFFFFFF
            f.clear_flag(a, 0x80)
            e.mem_write(a, f.read(a, 4))

        return {0x82DA78: notify, 0x8600: write, 0x81A0: erase, 0x8670: read, 0x133F4: lambda e: 1,
                0x8B94: lambda e: TEMP, 0x8B7A: lambda e: 0, 0x8A5C: check, 0x3ED1A: ready}

    # ---- transport API used by fwupdate.py
    async def connect(self):
        if self.bricked:
            raise ConnectionError("ring does not advertise (no bootable app)")
        self.connected = True

    async def read_dis(self):
        return {"firmware": self.running_rev, "hardware": self.hw_rev}

    async def close(self):
        self.connected = False

    def _reboot(self, interrupt_after=None):
        self.connected = False
        log = rom_boot(self.flash, interrupt_after)
        self.boots.append(log)
        if log[-1] == "NO BOOTABLE APP":
            self.bricked = True
        else:
            self._boot_emu()

    async def write(self, data):
        if not self.connected:
            raise ConnectionError("write while disconnected")
        data = bytes(data)
        self.writes += 1
        if self.cut_after_writes is not None and self.writes > self.cut_after_writes:
            self.connected = False                 # link lost mid-transfer
            raise ConnectionError("link lost")
        e, out = self.e, []
        st = self._stubs(out)
        e.mem_write(BUF, data)
        r = e.call(0x82E252, BUF, len(data) & 0xFF, stubs=st)
        if r.fault:
            self.faults.append(r.fault)
            return self._reboot()
        if e.u8(0x20B7A9):                         # mailbox holds a command: the qc_app task runs it
            buf = e.u32(0x20B7AC)
            self.received.append(bytes([0xBC, e.u8(0x20B7A9)]) + e.mem_read(buf, e.u16(0x20B7B4)))
            r = e.call(0x82F0FC, stubs=st, max_steps=20_000_000)
            if r.fault:
                self.faults.append(r.fault)
                return self._reboot()
            finished = any(c[0] == 0x82E3E6 or c[0] == 0x826B8A for c in r.calls) or self._finish_started()
            e.call(0x82DE78, stubs=st)
            for rep in out:
                i = self.replies
                self.replies += 1
                if i in self.drop:
                    continue
                if i in self.corrupt:
                    rep = rep[:-1] + bytes([rep[-1] ^ 0xFF])
                self.queue.put_nowait(rep)
            if finished:
                self._reboot()
        await asyncio.sleep(0)

    def _finish_started(self):
        return self.e.u8(0x20AB8D) == 5            # ota_state 5 = finishing -> reset 1 s later
