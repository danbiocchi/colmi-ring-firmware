"""v1emu_ring.py -- emulated R09 harness for the 1.0 (doc 20 revision 2) behaviour tests (test_v1_emu.py).

Library, not a tool. Firmware code runs only inside the emu.py sandbox (README rule 1); this module only adds Python
stand-ins around it:
  - rand 0x8267cc: every call is recorded with its caller (LR) and answered from a seeded generator;
  - the message post 0x8274b8: hub messages of type 3 (HR module) are queued and, after the call that posted them
    returns, handled the way the hub task does (0x833fac): open -> hr_module_start 0x835a76, close ->
    hr_module_stop 0x835b2a, both run as firmware code, so the user mask 0x20c024 is the firmware's own;
  - the ROM timer API: create 0x13634 (writes a fake handle), start 0x13694 / 0x13670, stop 0x136bc, delete
    0x136e0; the harness keeps the set of running timers by their RAM handle address;
  - the send queue 0x82de44: every 16-byte 6E40 frame is captured (checksums are the firmware's own, 0x829fe8);
  - the sensor chip-ID probe 0x835a20 answers "chip present" (a hardware read).
Nothing touches a ring, Bluetooth, the network or the host CPU. Admission (checked_image): only the vendor file,
h1 (4d8cf779...) and the 1.0 / 1.1 builds listed in readme_builds() run; superseded builds
are outside that list and are refused. ALLOWED below is only a label map (sha256 -> label), not an admission list;
a README build without an ALLOWED entry takes its README label (full / tier1).
"""
import os, sys, struct, random, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from emu import Emu
from unicorn.arm_const import UC_ARM_REG_LR

RAND = 0x8267CC
POST = 0x8274B8
SENDQ = 0x82DE44
CHIP = 0x835A20
T_CREATE, T_START, T_START2, T_STOP, T_DEL = 0x13634, 0x13694, 0x13670, 0x136BC, 0x136E0
HR = 0x20C024                     # HR module: +0 user mask u16, +2 bpm, +3 not-worn, +4 state, +6 rr, +0xc last bpm
S69 = 0x209D34                    # 69 session: +2 BP done, +4/+5 type-06 flags/budget, +7 type, +8 byte 2,
T69 = S69 + 0x10                  #   +0xa duration, +0xc tick u16, +0x10 timer handle
FR = 0x218200                     # scratch RAM for an incoming frame (outside the image's RAM use)
CHARGE = 0x209CEC                 # bit 0 = charging (0x828dae)
CAL_A, CAL_B = 0x2089E2, 0x2089F0  # calibration words tested by cmd_69_measure_start (0x82b31e-0x82b32e)

ALLOWED = {    # labels only (recheck N3, 2026-12-18): admission follows readme_builds(); superseded hashes are not listed
    "4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada": "h1",
}


def readme_builds():
    """The images (sha256 -> label) this emulator wrapper may run besides the vendor file and h1: the published
    1.0 and 1.1 builds. A rebuild from the same inputs has the same sha256; anything else is refused."""
    return {"12e265b220c1a8adb86c6eccbd74d73ec51f92fe4d4c96e978aeb903a5c58ba1": "full",
            "c674b7abc39a1a9cb5728f43f8cfb9132be68db09cf365ca33f0d998677803ec": "tier1",
            "8d17482d3e3c58beabff2eaddde74ad98c6e4d7ef1fe893ae13e3622297a8f7f": "v11"}


def checked_image(path, vendor_sha=None):
    """Read an image and refuse it unless it is the vendor file, h1 or a listed 1.0 / 1.1 build."""
    if vendor_sha is None:
        import build_h1
        vendor_sha = build_h1.VENDOR_SHA
    data = open(path, "rb").read()
    h = hashlib.sha256(data).hexdigest()
    if h == vendor_sha:
        return data, "vendor"
    if h == "4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada":
        return data, "h1"
    rb = readme_builds()
    if h in rb:
        return data, ALLOWED.get(h, rb[h])
    raise SystemExit(f"refused: {path} sha256 {h} is not h1, the vendor file or a listed 1.0 / 1.1 build")


class Ring:
    """One emulated ring. All state lives in emulator RAM; reset() restores the post-startup snapshot."""

    def __init__(self, image, label):
        self.e = Emu(image)
        self.image = image
        self.label = label
        self.rng = random.Random(1)
        self.extra = {}
        self.reset()

    # ------------------------------------------------------------------ state
    def reset(self, seed=1):
        e = self.e
        e.reset_ram()
        self.rng = random.Random(seed)
        self.rand_calls = []          # caller addresses (LR - 4 = the BL)
        self.timers = {}              # handle address -> period or True
        self.hubq = []
        self.posts = []
        self.frames = []
        self.faults = []
        self.hub_log = []
        self.extra = {}
        self.calls_seen = []
        e.w16(CAL_A, 1)               # calibration present (else 69 answers 02 and opens nothing)
        e.w32(CAL_B, 1)
        e.w8(HR + 3, 0)               # worn
        e.w8(CHARGE, e.u8(CHARGE) & ~1)

    # ------------------------------------------------------------------ stand-ins
    def _rand(self, e):
        self.rand_calls.append(caller(e))
        return self.rng.randrange(0x7FFFFFFF)

    def _post(self, e):
        a = e.r(0)
        m = e.mem_read(a, 8)
        typ, sub, arg = struct.unpack("<HHI", m)
        self.posts.append((typ, sub, arg))
        if typ == 3:
            self.hubq.append((sub, arg))
        return 1

    def _send(self, e):
        self.frames.append(e.mem_read(e.r(0), 16))
        return 0

    def _create(self, e):
        a = e.r(0)
        if e.u32(a) == 0:
            e.w32(a, 0x7E0000 | (a & 0xFFFF))       # fake handle (never dereferenced: all timer calls are ROM stubs)
        return 0

    def _tstart(self, e):
        self.timers[e.r(0)] = e.r(1)
        return 0

    def _tstart2(self, e):
        self.timers[e.r(0)] = True
        return 0

    def _tstop(self, e):
        self.timers.pop(e.r(0), None)
        return 0

    def _tdel(self, e):
        self.timers.pop(e.r(0), None)
        e.w32(e.r(0), 0)
        return 0

    def _chip(self, e):
        e.w8(0x20C014, 0)
        return 1

    def stubs(self, extra=None):
        st = {RAND: self._rand, POST: self._post, SENDQ: self._send, T_CREATE: self._create, T_START: self._tstart,
              T_START2: self._tstart2, T_STOP: self._tstop, T_DEL: self._tdel, CHIP: self._chip}
        st.update(self.extra)
        if extra:
            st.update(extra)
        return st

    # ------------------------------------------------------------------ running
    def call(self, addr, *args, extra=None, drain=True, max_steps=3_000_000):
        r = self.e.call(addr, *args, stubs=self.stubs(extra), max_steps=max_steps)
        if r.fault:
            self.faults.append((hex(addr), r.fault))
        self.calls_seen.append(r)
        if drain:
            self.hub()
        return r

    def hub(self):
        """The hub task's handling of queued HR-module messages (0x833fac): 1 open, 2 close, 0/3 other."""
        while self.hubq:
            sub, arg = self.hubq.pop(0)
            self.hub_log.append((sub, arg))
            if sub == 1:
                self.call(0x835A76, arg & 0xFFFF, drain=False)
            elif sub == 2:
                self.call(0x835B2A, arg & 0xFFFF, drain=False)
            elif sub == 0:
                self.call(0x835A00, drain=False)
            # sub 3 is a bare return in the firmware

    @property
    def mask(self):
        return self.e.u16(HR)

    def set_hr(self, state=None, bpm=None, last=None, worn=None, rr=None):
        e = self.e
        if state is not None:
            e.w8(HR + 4, state)
        if bpm is not None:
            e.w8(HR + 2, bpm)
        if last is not None:
            e.w8(HR + 0xC, last)
        if worn is not None:
            e.w8(HR + 3, 0 if worn else 1)
        if rr is not None:
            e.w16(HR + 6, rr)

    def charging(self, on):
        e = self.e
        e.w8(CHARGE, (e.u8(CHARGE) & ~1) | (1 if on else 0))

    # ------------------------------------------------------------------ 6E40 frames
    @staticmethod
    def frame(*b):
        b = bytes(b) + bytes(15 - len(b))
        return b + bytes([sum(b) & 0xFF])

    def send(self, fr):
        """One frame through cmd6e40_dispatch_stage1 0x82b8a4 and stage 2 0x82c5a0 (as fakering_emu does)."""
        n0 = len(self.frames)
        self.e.mem_write(FR, fr)
        self.call(0x82B8A4, FR, max_steps=500_000)
        self.call(0x82C5A0, max_steps=500_000)
        return self.frames[n0:]

    def running69(self):
        return T69 in self.timers

    def tick69(self):
        n0 = len(self.frames)
        self.call(0x82A726, max_steps=500_000)
        return self.frames[n0:]

    @property
    def s69(self):
        e = self.e
        return {"type": e.u8(S69 + 7), "tick": e.u16(S69 + 0xC), "b2": e.u8(S69 + 8), "dur": e.u16(S69 + 0xA),
                "f4": e.u8(S69 + 4), "budget": e.u8(S69 + 5), "bp": e.u8(S69 + 2)}


def caller(e):
    """Address of the BL that called the function now being entered (LR - 4)."""
    return (e.uc.reg_read(UC_ARM_REG_LR) & ~1) - 4


def frame_ok(f):
    return len(f) == 16 and (sum(f[:15]) & 0xFF) == f[15]
