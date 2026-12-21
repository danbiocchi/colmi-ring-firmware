"""fakering_emu.py -- a fake ring for ringread.py tests: every frame goes through the firmware's own
cmd6e40_dispatch_stage1 / stage2 inside the emu.py sandbox, and the replies come back as notifications.

RAM persists between requests (like a real ring). Fault injection for tests:
  rom_end   -- a c0 read that reaches [rom_end, 0x80000) "reboots" the ring (disconnect, no reply)
  drop      -- set of reply indices (counted over the whole session) that are never delivered
  corrupt   -- set of reply indices delivered with a broken checksum
  noise     -- after the first reply of each request, insert an unrelated notification (as a live ring might)
  before    -- callback(emu, request_frame) run before each request (e.g. to move SpO2 sample blocks)
Any CPU fault while handling a request (e.g. a read of an unmapped address) also counts as a reboot.
"""
import asyncio
from emu import Emu

FR = 0x218200


class EmuRing:
    def __init__(self, fw, rom_end=0x80000, drop=(), corrupt=(), noise=False, before=None,
                 fw_rev="3.00.03_260929"):
        self.e = Emu(fw)
        self.queue = asyncio.Queue()
        self.connected = False
        self.rom_end, self.drop, self.corrupt, self.noise = rom_end, set(drop), set(corrupt), noise
        self.before, self.fw_rev = before, fw_rev
        self.received = []          # every frame the ring got
        self.replies = 0
        self.reboots = 0
        self.faults = []

    async def connect(self):
        self.connected = True

    async def fw_revision(self):
        return self.fw_rev

    async def close(self):
        self.connected = False

    def _reboot(self, why):
        self.reboots += 1
        self.faults.append(why)
        self.connected = False

    async def write(self, f):
        if not self.connected:
            raise RuntimeError("write while disconnected")
        f = bytes(f)
        self.received.append(f)
        if self.before:
            self.before(self.e, f)
        if f[0] == 0xC0:
            addr = int.from_bytes(f[1:5], "big")
            n = int.from_bytes(f[5:9], "big") or 16
            n = min(n, 512)
            if addr < 0x80000 and addr + n > self.rom_end:
                return self._reboot(f"read 0x{addr:x}+{n} past ROM end 0x{self.rom_end:x}")
        reps = []
        st = {0x82DE44: lambda e: reps.append(e.mem_read(e.r(0), 16))}
        self.e.mem_write(FR, f)
        r1 = self.e.call(0x82B8A4, FR, stubs=st, max_steps=2_000_000)
        r2 = self.e.call(0x82C5A0, stubs=st, max_steps=2_000_000)
        if r1.fault or r2.fault:
            return self._reboot(r1.fault or r2.fault)
        for k, r in enumerate(reps):
            i = self.replies
            self.replies += 1
            if i in self.drop:
                continue
            if i in self.corrupt:
                r = r[:15] + bytes([(r[15] + 1) & 0xFF])
            self.queue.put_nowait(bytes(r))
            if self.noise and k == 0:
                self.queue.put_nowait(bytes.fromhex("69010000000000000000000000000000")[:15] + b"\x6a")
        await asyncio.sleep(0)
