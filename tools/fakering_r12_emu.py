"""fakering_r12_emu.py -- the emulated R12 ring for test_r12read_emu.py, and the Bluetooth-library look-alikes that
connect r12read.py to it. NO BLUETOOTH, NO RING: this module never imports a Bluetooth library and installs nothing;
the test file puts EmuClient / EmuScanner into its own fake `bleak` module. Design: out/r12/emu/PLAN.md section 6.1.

Sandbox rules (README rule 1):
  - Firmware code runs ONLY inside emu.py (Unicorn, Cortex-M0). Nothing from the image runs on the host CPU.
  - The stubs below only read and write emulator memory and Python lists. No stub or hook gives emulated code a path
    to files, the network, processes or the host. The coverage hooks (cover=True) only record addresses.
  - The library opens no file: the caller passes the firmware file's bytes. It refuses any file whose sha256 is not
    the stock R12 file (3223c2a3...), and refuses to build if the R12 code at the addresses it relies on (PLAN 3)
    differs. Test variants of the image (flipped bytes, a changed checksum start) are made afterwards, in EMULATED
    flash only, through flip() / e.mem_write(); the firmware file is never written.

What is firmware code (runs in the emulator, the R12's own instructions):
  GATT write callback 0x82d7b6 -> receive filter 0x82b96c -> stage 1 0x82b592 -> activity hook 0x82ddfa -> c0 case
  -> cmd_c0_mem_read 0x82a870 -> mem_read_stream 0x82a6f8 -> frame_checksum 0x829f88 -> cmd6e40_send_queue 0x82db18
  -> connected check 0x82ceba -> ble_tx_kick 0x82dac6 -> app_send_msg_to_apptask 0x826898; stage 2 0x82c2ee;
  app_handle_io_msg 0x82cb6e -> app_handle_wristband_msg 0x82cd8e -> ble_tx_flush 0x82db4c -> cmd6e40_notify_send
  0x82daac; app_profile_callback 0x82cbfc -> cmd6e40_tx_kick_if_pending 0x82dae6; DIS read callback 0x82d4ae;
  6E40 CCCD callback 0x82d80a; and, with conn_param_mode 2/3, ble_conn_param_set_mode 0x82f0ea, ble_apply_conn_param
  0x82f2cc and le_update_conn_param 0x83c55c. The image's own start-up copy 0x826450 runs in Emu().
What is Python:
  - ROM: memcpy and the C library (emu.py), os_msg_send 0x12ed6 (captures the posted message), os_delay 0x13146
    (adds to the reply clock), every other ROM call (returns 0, logged by emu.py; `rom_returns` can make a chosen
    ROM call return another constant, e.g. os_timer_restart 0x13694 succeeding, test B12b).
  - The start state: conn state 2, sys_state 3, the planted conn id and 6E40 service id, not_ready cleared (unless
    not_ready="file") and the rest of RAM as the image's start-up copy leaves it (so a clean TX queue: posted flag 0,
    fail count 0, nothing queued). A real ring keeps its TX queue across connections (ble_tx_queues_init 0x82dbf8
    runs only at boot); leave_in_queue() plants such a state, and a second go() on the same EmuR12 keeps it.
  - The sink: gatt_server_send_data 0x83c082 ("gatt", default; checks its arguments, captures the frame, returns 1,
    or 0 when a fault refuses it) or cmd6e40_send_queue 0x82db18 ("queue", R09 parity; no kick and no pump then).
  - The pump (the app task's job: hand each posted io message to app_handle_io_msg), the stack model (a
    send-data-complete through app_profile_callback after a refused notify), the reply clock and the connection-event
    timing model, the delivery-layer faults, the GATT client view (EmuClient), the scanner and the reboot model
    (a CPU fault = Emu.reset_ram() plus the start values; the link drops).

Not a command-line tool. It is used by r12update.py --emu (through fakering_r12_ota.py); its own tests are not part
of this repo.
"""
import asyncio, collections, hashlib, math, struct, uuid as uuidlib
from emu import Emu, SP0, STACK_LO, RAM, RAM_SIZE, ROM_END, ROM_LIBC
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_SP

STOCK_FILE_SHA = "3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28"
IMAGE_BASE = 0x826000

# scratch (PLAN 3, probe 1: no image literal in 0x218000..0x219000; nothing of the image at SP0..SP0+8)
FR, PLEN, PVAL, PCB = 0x218200, 0x218100, 0x218104, 0x218300
SCRATCH = (0x218000, 0x219000)
# firmware entry points the fake calls
WRITE_CB, STAGE2, IO_DISPATCH, PROFILE_CB, DIS_CB, CCCD_CB = 0x82D7B6, 0x82C2EE, 0x82CB6E, 0x82CBFC, 0x82D4AE, 0x82D80A
# stubbed: in-image sinks and the log-only hook, ROM services
GATT_SEND, SEND_QUEUE, CONN_UPDATE = 0x83C082, 0x82DB18, 0x83C55C
MSG_SEND, OS_DELAY, TIMER_RESTART = 0x12ED6, 0x13146, 0x13694
POST_IO_RET, POST_EVENT_RET = 0x8268B6, 0x8268CE                 # return addresses of the two os_msg_send calls
SENDER_COPY_RET, DIS_HW_COPY_RET = 0x82A728, 0x82D4E2            # ROM memcpy in the c0 sender; ROM memcpy 0x2a8 in DIS
# ROM C-library stand-ins that READ memory (Python, emu.py): the source spans path_bytes() counts as touched
ROM_READERS = {0x3F848: "copy", 0x2A8: "copy", 0x3F7A8: "cmp", 0x3F804: "strlen"}
# other firmware addresses the tests look for in the coverage
FILTER, STAGE1, ACTIVITY_HOOK, C0_CASE, HANDLER, SENDER, CHECKSUM = 0x82B96C, 0x82B592, 0x82DDFA, 0x82B906, 0x82A870, \
    0x82A6F8, 0x829F88
CONN_CHECK, KICK, KICK_IF_PENDING, POST, FLUSH, NOTIFY_SEND = 0x82CEBA, 0x82DAC6, 0x82DAE6, 0x826898, 0x82DB4C, 0x82DAAC
FLUSH_CALL_SITE, KICK_IF_PENDING_SITE, UNKNOWN_OPCODE = 0x82CDC8, 0x82CC4E, 0x82AA8E
APPLY_CONN_PARAM = 0x82F2CC
# RAM (PLAN 3)
SYS_STATE, CONN_STATE, CONN_ID, SVC_ID = 0x208CA8, 0x209E71, 0x209E72, 0x209E7B
PARAM_MODE, ACTIVITY, DIS_FLAGS = 0x20BC58, 0x20A6CC, 0x208ABD
TXQ, TXQ_END = 0x209EB4, 0x20A6BA                  # +0 posted flag, +1 fail count, +2 read index, +4 write index
IO_QUEUE_MAX = 32                                  # os_msg_queue_create at 0x826812: 32 items of 8 bytes
DIS_PARTS = {"hw": (0x208A62, 0, 20), "prefix": (0x208A76, 2, 16), "version": (0x208A86, 4, 16),
             "date": (0x208A96, 6, 16)}            # RAM field, shift of its 2-bit flag in 0x208abd, room
# GATT tables of the image, in R0's registration order, after the ROM's GATT (4) and GAP (9) attributes
TABLES = (("6E40", 0x845E4C, 6), ("DE5B", 0x845D88, 6), ("DIS", 0x845C70, 9), ("FEE7", 0x845F00, 9))
FIRST_APP_HANDLE = 1 + 4 + 9
PROPS = [(0x02, "read"), (0x04, "write-without-response"), (0x08, "write"), (0x10, "notify"), (0x20, "indicate")]
UUID_CMD = "6e40fff0-b5a3-f393-e0a9-e50e24dcca9e"
UUID_WRITE = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"
UUID_NOTIFY = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"

# What the fake relies on (PLAN 3 and 6.1). Checked at start-up; any difference refuses the build.
#   ("bl" | "b", site, target), ("word", address, value), ("bytes", address, hex)
WIRING = [
    ("word", 0x845E4C + 6 * 28, 0x82D78D), ("word", 0x845E4C + 6 * 28 + 4, WRITE_CB | 1),
    ("word", 0x845E4C + 6 * 28 + 8, CCCD_CB | 1), ("word", 0x845C70 + 9 * 28, DIS_CB | 1),
    ("bl", 0x82D7F2, FILTER), ("bl", 0x82B97A, STAGE1), ("bl", 0x82B908, HANDLER), ("b", 0x82A8D2, SENDER),
    ("bl", 0x82A736, SEND_QUEUE), ("bl", 0x82DB46, KICK), ("bl", 0x82DB62, NOTIFY_SEND),
    ("bl", KICK_IF_PENDING_SITE, KICK_IF_PENDING), ("bl", FLUSH_CALL_SITE, FLUSH), ("bl", 0x82DAE0, POST),
    ("bl", 0x82DB12, POST), ("bl", POST_IO_RET - 4, MSG_SEND), ("bl", POST_EVENT_RET - 4, MSG_SEND),
    ("bl", 0x82CD94, 0x840B0C),                    # app_handle_wristband_msg: switch on the subtype (switch8 helper)
    ("bytes", 0x82CD98, "0e"),                     # 14 cases
    ("bytes", 0x82CD98 + 1 + 0x0D, "18"),          # case 0x0d -> 0x82cd98 + 2 * 0x18 = 0x82cdc8 (the flush)
    ("bytes", 0x82CD98 + 1 + 0x0A, "1b"),          # case 0x0a -> 0x82cdce (ble_apply_conn_param)
    ("bl", 0x82CDCE, APPLY_CONN_PARAM),
    ("bl", SENDER_COPY_RET - 4, 0x3F848),          # mem_read_stream: the data copy (ROM memcpy), not a path read
    ("bl", DIS_HW_COPY_RET - 4, 0x2A8),            # dis_attr_read_cb: hardware string copy (ROM memcpy 0x2a8)
    ("bl", 0x82DDE6, TIMER_RESTART),               # de5b_pkt_timer_restart: ROM os_timer_restart (B12b)
    ("bytes", 0x829F8A, "0023"),                   # frame_checksum: movs r3, #0 (the start value)
    ("bytes", 0x82A70C, "0e2c"), ("bytes", 0x82A710, "0e20"),     # mem_read_stream: 14-byte chunks
    ("bytes", 0x82D63C, "5254313143525f56312e30"),               # "RT11CR_V1.0"
    ("bytes", 0x82D648, "5254313143525f00"),                     # "RT11CR_\0"
    ("bytes", 0x82D650, "312e30302e30385f00"),                   # "1.00.08_\0"
    ("bytes", 0x82D65C, "32353035313400"),                       # "250514\0"
]


def c0(addr, n, tail=b"", bad_sum=False):
    """A c0 request frame (bad_sum / tail make the frames r12read itself never sends)."""
    b = bytes([0xC0]) + struct.pack(">II", addr & 0xFFFFFFFF, n & 0xFFFFFFFF) + bytes(tail)
    b = b + bytes(15 - len(b))
    return b + bytes([(sum(b) + (1 if bad_sum else 0)) & 0xFF])


def chk(b):
    b = bytes(b)[:15]
    return b + bytes([sum(b) & 0xFF])


def pattern(n, seed):
    """test_r12read.py's memory pattern (test C13 checks it is the same function)."""
    return bytes((i * 7 + seed + (i >> 8)) & 0xFF for i in range(n))


def u16uuid(u):
    return f"0000{u:04x}-0000-1000-8000-00805f9b34fb"


def thumb_branch(read16, addr):
    """("bl" | "b", target) of the Thumb branch at addr, or (None, None)."""
    hw1 = read16(addr)
    if hw1 & 0xF800 == 0xE000:
        off = (hw1 & 0x7FF) << 1
        return "b", addr + 4 + (off - 0x1000 if off & 0x800 else off)
    hw2 = read16(addr + 2)
    if hw1 & 0xF800 == 0xF000 and hw2 & 0xD000 == 0xD000:
        s, imm10, j1, j2, imm11 = (hw1 >> 10) & 1, hw1 & 0x3FF, (hw2 >> 13) & 1, (hw2 >> 11) & 1, hw2 & 0x7FF
        i1, i2 = 1 - (j1 ^ s), 1 - (j2 ^ s)
        off = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
        return "bl", addr + 4 + (off - (1 << 25) if s else off)
    return None, None


def wiring_problems(e):
    """Every WIRING row the emulated flash does not hold (empty list = the code the fake relies on is there)."""
    bad = []
    for kind, a, want in WIRING:
        if kind == "word":
            got = e.u32(a)
            if got != want:
                bad.append(f"word 0x{a:x} = 0x{got:x}, expected 0x{want:x}")
        elif kind == "bytes":
            got = e.mem_read(a, len(want) // 2).hex()
            if got != want:
                bad.append(f"bytes 0x{a:x} = {got}, expected {want}")
        else:
            k, t = thumb_branch(e.u16, a)
            if (k, t) != (kind, want):
                bad.append(f"0x{a:x}: {k} 0x{(t or 0):x}, expected {kind} 0x{want:x}")
    return bad


class FirmwareFault(Exception):
    """The emulated CPU faulted (the ring would reboot)."""


# ------------------------------------------------------------------------------------------ GATT view
class EmuChar:
    """A characteristic as bleak shows it: service_uuid, uuid, properties, handle (R0's declaration handle). `index`
    is the attribute index of its value in the image's table (None for the ROM's services)."""

    def __init__(self, service_uuid, uuid, properties, handle, index):
        self.service_uuid, self.uuid, self.properties, self.handle, self.index = service_uuid, uuid, properties, \
            handle, index
        self.descriptors = []

    def __repr__(self):
        return f"<EmuChar {self.uuid} handle {self.handle}>"


class EmuService:
    def __init__(self, uuid, handle, characteristics, name=None, attributes=None):
        self.uuid, self.handle, self.characteristics, self.name, self.attributes = uuid, handle, characteristics, \
            name, attributes

    def __repr__(self):
        return f"<EmuService {self.uuid} handle {self.handle}>"


def parse_table(read, addr, n, first_handle, name):
    """A Realtek GATT table of n 28-byte attributes, read from (emulated) flash. The service UUID comes from its
    PRIMARY SERVICE entry: a uuid16 in place, or a 128-bit UUID through p_value."""
    raw = read(addr, 28 * n)
    flags, typ = struct.unpack_from("<HH", raw, 0)
    if typ != 0x2800:
        raise ValueError(f"table 0x{addr:x}: attribute 0 is not a PRIMARY SERVICE")
    vlen, pval = struct.unpack_from("<HI", raw, 18)
    if flags & 0x0002 and vlen == 2:
        svc = u16uuid(struct.unpack_from("<H", raw, 4)[0])
    elif vlen == 16:
        svc = str(uuidlib.UUID(bytes=read(pval, 16)[::-1]))
    else:
        raise ValueError(f"table 0x{addr:x}: no service UUID")
    chars = []
    for i in range(1, n - 1):
        o = 28 * i
        _f, t = struct.unpack_from("<HH", raw, o)
        if t == 0x2803:
            nf, nt = struct.unpack_from("<HH", raw, o + 28)
            cu = str(uuidlib.UUID(bytes=raw[o + 30:o + 46][::-1])) if nf & 1 else u16uuid(nt)
            chars.append(EmuChar(svc, cu, [nm for b, nm in PROPS if raw[o + 4] & b], first_handle + i, i + 1))
    return EmuService(svc, first_handle, chars, name, n)


def attribute_types(read, addr, n):
    """The type field of each attribute (uuid16, or the first two bytes of a 128-bit UUID)."""
    raw = read(addr, 28 * n)
    return [struct.unpack_from("<H", raw, 28 * i + 2)[0] for i in range(n)]


def rom_services():
    """The ROM's GATT (0x1801, 4 attributes) and GAP (0x1800, 9 attributes) services as R0 showed them."""
    return [EmuService(u16uuid(0x1801), 1, [EmuChar(u16uuid(0x1801), u16uuid(0x2A05), ["indicate"], 2, None)],
                       "GATT", 4),
            EmuService(u16uuid(0x1800), 5, [EmuChar(u16uuid(0x1800), u16uuid(u), ["read"], h, None)
                                            for u, h in ((0x2A00, 6), (0x2A01, 8), (0x2A04, 10), (0x2AA6, 12))],
                       "GAP", 9)]


# ------------------------------------------------------------------------------------------ the ring
class Reply:
    """What the firmware did for one write (or one direct call), filled by the stubs while it runs and by later
    pump() / send_complete() calls until the next write: entries (time, sink arguments, frame), posted messages,
    os_delay values, every emu.py Result."""

    def __init__(self, ring):
        self.ring, self.entries, self.delays, self.results, self.faults = ring, [], [], [], []
        self.posted0, self.t, self.refused = len(ring.posted), 0.0, None

    @property
    def frames(self):
        return [f for _t, _a, f in self.entries]

    @property
    def args(self):
        return [a for _t, a, _f in self.entries]

    @property
    def posted(self):
        return self.ring.posted[self.posted0:]

    @property
    def calls(self):
        return [c for r in self.results for c in r.calls]

    @property
    def periph(self):
        return [p for r in self.results for p in r.periph]


class EmuR12:
    """The emulated R12. See PLAN.md 6.1. Fault injection (reply indices count every reply frame the firmware sent in
    the session; request indices count every write):
      delivery layer (Python, after the firmware): drop, corrupt, pad (reply indices); noise, silent (request
        indices); stray {request: ("before", 0) | ("after", delay)} ("before" = in front of the reply, delivered
        with it); lose_at {request: frames delivered before the link drops}; late {request: extra delay of the last
        frame}; on_subscribe [frames]: delivered as the subscription completes, before the first request
      firmware layer: reboot_at (requests: the firmware runs a c0 of unmapped 0x100000 instead, and faults);
        conn_down (requests: conn state 0 before the write); busy {reply index: (n, delay | "never")}: the sink
        refuses that frame n times, the stack model reports send-data-complete `delay` s after each refusal;
        cccd_gate (every notify refused until cccd(1); direct tests only)
      ROM: rom_returns {ROM address: constant}: that ROM call returns the constant instead of 0 (not the C-library
        stand-ins, os_msg_send or os_delay)
      hooks: before(ring, k, frame); flip_second {addr}: the flash byte at addr is flipped after the first read of
        that block.
    The ring keeps its RAM between connections (a second go() on the same EmuR12), as a real ring keeps its TX queue;
    reboot() is the boot that clears it."""

    all_faults, all_unexpected = [], []            # every ring of the process, for the suite's final checks

    def __init__(self, fw, sink="gatt", not_ready="cleared", fill=False, sys_state=3, conn_param_mode=0,
                 spacing=None, conn_id=0x01, svc_id=0x0B, dispatch_all=False, cover=False, before=None,
                 flip_second=(), drop=(), corrupt=(), pad=(), noise=(), stray=None, lose_at=None, silent=(),
                 late=None, reboot_at=(), conn_down=(), busy=None, cccd_gate=False, rom_returns=None,
                 on_subscribe=()):
        fw = bytes(fw)
        if hashlib.sha256(fw).hexdigest() != STOCK_FILE_SHA:
            raise ValueError("refused: not the stock R12 file (sha256 3223c2a3...)")
        if sink not in ("gatt", "queue") or not_ready not in ("cleared", "file"):
            raise ValueError("sink must be gatt or queue; not_ready cleared or file")
        self.rom_returns = dict(rom_returns or {})
        for a, v in self.rom_returns.items():
            if not (0 <= a < ROM_END) or a in ROM_LIBC or a in (MSG_SEND, OS_DELAY) or not isinstance(v, int):
                raise ValueError(f"rom_returns: 0x{a:x} is not a plain ROM call this fake may answer")
        self.on_subscribe = [bytes(f) for f in on_subscribe]
        self.fw, self.body = fw, fw[0x50:]
        self.end = IMAGE_BASE + len(self.body)
        self.e = e = Emu(fw)
        bad = wiring_problems(e)
        if bad:
            raise ValueError("refused: the R12 code the fake relies on differs: " + "; ".join(bad))
        self.start_ram = {a: e.u8(a) for a in (SYS_STATE, CONN_STATE, CONN_ID, SVC_ID, TXQ, DIS_FLAGS, ACTIVITY,
                                                PARAM_MODE)}
        self.sink, self.sys_state0, self.conn_id, self.svc_id = sink, sys_state, conn_id, svc_id
        self.dispatch_all, self.spacing, self.before = dispatch_all, spacing, before
        self.flip_second = set(flip_second)
        self.drop, self.corrupt, self.pad, self.noise = set(drop), set(corrupt), set(pad), set(noise)
        self.stray, self.lose_at, self.silent, self.late = dict(stray or {}), dict(lose_at or {}), set(silent), \
            dict(late or {})
        self.reboot_at, self.conn_down, self.busy = set(reboot_at), set(conn_down), dict(busy or {})
        self.cccd_gate, self.cccd_on = cccd_gate, False
        self.busy_used = collections.Counter()
        # records
        self.received, self.posted, self.skipped, self.faults, self.unexpected = [], [], [], [], []
        self.routed, self.undelivered, self.after_close, self.conn_updates, self.periph = [], [], [], [], []
        self.reads = collections.Counter()
        self.plan = []                                 # per write: the scheduled delivery times of its reply frames
        self.k = self.replies = self.reboots = self.subscribe_strays = 0
        self.io = collections.deque()
        self.cur = Reply(self)
        self.clients = []
        self._layout = None
        self.cover = set() if cover else None
        self.rom_read_bytes = set()                    # image bytes read through ROM stand-ins (cover=True)
        self._rom_lr = []
        if cover:
            span = (IMAGE_BASE, self.end - 1)
            e.uc.hook_add(UC_HOOK_CODE, self._cov_code, begin=span[0], end=span[1])
            e.uc.hook_add(UC_HOOK_MEM_READ, self._cov_read, begin=span[0], end=span[1])
            for a in ROM_READERS:                      # record only: which call site used a reading ROM stand-in
                e.uc.hook_add(UC_HOOK_CODE, self._cov_rom, begin=a, end=a)
        if not_ready == "cleared":
            e.w8(IMAGE_BASE + 2, self.body[2] & 0x7F)
        if fill:                                       # test data outside the image (ROM code stays stubbed)
            fl = pattern(0x880000 - 0x800000, 1)
            e.mem_write(0x800000, fl[:IMAGE_BASE - 0x800000])
            e.mem_write(self.end, fl[self.end - 0x800000:])
            e.mem_write(0, pattern(0x41000, 2))
        self.start_values()
        e.w8(PARAM_MODE, conn_param_mode)

    # ---- start values (again after a reboot)
    def start_values(self):
        e = self.e
        e.w8(CONN_STATE, 2)
        e.w8(CONN_ID, self.conn_id)
        e.w8(SVC_ID, self.svc_id)
        e.w8(SYS_STATE, self.sys_state0)

    # ---- observation hooks (record only)
    def _cov_code(self, uc, addr, size, _):
        self.cover.update(range(addr, addr + size))

    def _cov_read(self, uc, access, addr, size, value, _):
        self.cover.update(range(addr, addr + size))

    def _cov_rom(self, uc, addr, size, _):
        self._rom_lr.append((addr, uc.reg_read(UC_ARM_REG_LR) & ~1))

    def _cov_rom_reads(self, r):
        """The image bytes the ROM C-library stand-ins read during one call (host reads the CPU hooks never see):
        copy sources, both compare operands, strlen strings; except the c0 sender's own data copy (return site
        0x82a728), which is what a c0 reads, not how the firmware answers."""
        calls = [c for c in r.calls if c[0] in ROM_READERS]
        lrs, self._rom_lr = self._rom_lr, []
        if [a for a, _lr in lrs] != [c[0] for c in calls]:
            raise RuntimeError("path coverage: the ROM reader calls and their return sites do not pair up")
        for (addr, args, _x), (_a, lr) in zip(calls, lrs):
            kind = ROM_READERS[addr]
            if kind == "copy":
                if lr == SENDER_COPY_RET:
                    continue
                spans = [(args[1], args[2])]
            elif kind == "cmp":
                spans = [(args[0], args[2]), (args[1], args[2])]
            else:
                n = 0
                while n < 4096 and self.e.mem_read(args[0] + n, 1) != b"\0":
                    n += 1
                spans = [(args[0], n + 1)]
            for s, n in spans:
                lo, hi = max(s, IMAGE_BASE), min(s + n, self.end)
                if lo < hi:
                    self.rom_read_bytes.update(range(lo, hi))
                    self.cover.update(range(lo, hi))

    # ---- stubs: they read emulator memory, record, and return a value
    def _stubs(self):
        st = {MSG_SEND: self._msg_send, OS_DELAY: self._os_delay, CONN_UPDATE: self._conn_update}
        st.update({a: (lambda v: lambda e: v)(v) for a, v in self.rom_returns.items()})
        if self.sink == "gatt":
            st[GATT_SEND] = self._gatt_send
        else:
            st[SEND_QUEUE] = self._queue_sink
        return st

    def _gatt_send(self, e):
        sp = e.uc.reg_read(UC_ARM_REG_SP)
        ln, typ = struct.unpack("<II", e.mem_read(sp, 8))
        args = (e.r(0), e.r(1), e.r(2), ln & 0xFFFF, typ & 0xFF)
        k = self.replies
        if self.cccd_gate and not self.cccd_on:
            self.cur.refused = "never"
            return 0
        if k in self.busy and self.busy_used[k] < self.busy[k][0]:
            self.busy_used[k] += 1
            self.cur.refused = self.busy[k][1]
            return 0
        if args != (self.conn_id, self.svc_id, 4, 16, 1):
            self._unexpected(f"gatt_server_send_data{args}: not (conn id, 6E40 service id, 4, 16, notification)")
        self.replies += 1
        self.cur.entries.append((self.cur.t, args, e.mem_read(e.r(3), ln & 0xFFFF)))
        return 1

    def _queue_sink(self, e):
        self.replies += 1
        self.cur.entries.append((self.cur.t, None, e.mem_read(e.r(0), 16)))
        return 0

    def _msg_send(self, e):
        lr = e.uc.reg_read(UC_ARM_REG_LR) & ~1
        if lr == POST_IO_RET:                          # the io message (8 bytes) of app_send_msg_to_apptask
            if len(self.io) >= IO_QUEUE_MAX:
                return 0
            m = e.mem_read(e.r(1), 8)
            self.io.append(m)
            self.posted.append(struct.unpack_from("<HH", m))
            return 1
        if lr == POST_EVENT_RET:                       # the event that wakes the app task
            return 1
        self._unexpected(f"os_msg_send from 0x{lr:x}")
        return 0

    def _os_delay(self, e):
        self.cur.delays.append(e.r(0))
        self.cur.t += e.r(0) / 1000.0
        return 0

    def _conn_update(self, e):                         # log only; le_update_conn_param's own code runs
        sp = e.uc.reg_read(UC_ARM_REG_SP)
        self.conn_updates.append((e.r(0), e.r(1), e.r(2), e.r(3)) + struct.unpack("<III", e.mem_read(sp, 12)))
        return "run"

    def _unexpected(self, text):
        self.unexpected.append(text)
        EmuR12.all_unexpected.append(text)

    def _call(self, addr, *args):
        r = self.e.call(addr, *args, stubs=self._stubs())
        self.cur.results.append(r)
        if self.cover is not None:
            self._cov_rom_reads(r)
        if r.periph:
            self.periph.extend(r.periph)
        if r.fault:
            raise FirmwareFault(r.fault)
        return r

    # ---- the app task and the BLE stack
    def pump(self):
        """The app task: hand each posted io message to the firmware's own dispatcher app_handle_io_msg."""
        while self.io:
            m = self.io.popleft()
            t, s = struct.unpack_from("<HH", m)
            if (t, s) == (0x0E, 0x0D) or self.dispatch_all:
                w0, w1 = struct.unpack("<II", m)
                self._call(IO_DISPATCH, w0, w1)
            else:
                self.skipped.append((t, s))

    def send_complete(self, cause=0):
        """The stack's send-data-complete for the general service id 0xff (event 1, u16 +8 = cause), then the pump."""
        e = self.e
        e.mem_write(PCB, bytes(16))
        e.w8(PCB, 1)
        e.w16(PCB + 8, cause)
        self._call(PROFILE_CB, 0xFF, PCB)
        self.pump()

    def _stack(self):
        for _ in range(64):
            if self.cur.refused is None:
                return
            delay, self.cur.refused = self.cur.refused, None
            if delay == "never":
                return
            self.cur.t += delay
            self.send_complete(0)
        self._unexpected("stack model: more than 64 send-data-complete events for one write")

    def _reboot(self, why):
        self.e.reset_ram()
        self.start_values()
        self.io.clear()
        self.cccd_on = False
        self.reboots += 1
        self.faults.append(why)
        self.cur.faults.append(why)
        EmuR12.all_faults.append(why)

    def reboot(self):
        """A deliberate boot (power cycle) between connections: RAM as after start-up (.bss zero, so the TX queue's
        posted flag, fail count and indices are 0 again), then the start values. Not a fault."""
        self.e.reset_ram()
        self.start_values()
        self.io.clear()
        self.cccd_on = False

    def leave_in_queue(self, frames=(), fail=0, posted=0):
        """Plant the 6E40 TX queue state an earlier connection can leave on a real ring (host writes into emulated
        RAM; ble_tx_queues_init runs only at boot): frames after the read index, the fail count, the posted flag."""
        e = self.e
        rd, wr = e.u16(TXQ + 2), e.u16(TXQ + 4)
        for i, f in enumerate(frames):
            e.mem_write(TXQ + 6 + 16 * ((wr + i) % 128), chk(f))
        e.w16(TXQ + 4, (wr + len(frames)) % 128)
        e.w8(TXQ + 1, fail)
        e.w8(TXQ, posted)
        return (e.u16(TXQ + 4) - rd) % 128

    def queued(self):
        """Frames held in the 6E40 TX queue (write index - read index)."""
        return (self.e.u16(TXQ + 4) - self.e.u16(TXQ + 2)) % 128

    def _process(self, frame, length=None, index=2, write_type=2, pump=True, stack=True):
        e = self.e
        e.mem_write(FR, frame)
        e.w32(SP0, len(frame) if length is None else length)       # 5th argument: length
        e.w32(SP0 + 4, FR)                                          # 6th argument: p_value
        self._call(WRITE_CB, self.conn_id, self.svc_id, index, write_type)
        self._call(STAGE2)                                          # the qc task loop's job
        if pump:
            self.pump()
        if stack:
            self._stack()

    def direct(self, frame, length=None, index=2, write_type=2, pump=True, stack=True):
        """The firmware path for one frame, without the delivery layer. Returns the Reply (it keeps filling through
        later pump() / send_complete() calls). A CPU fault reboots the ring (reply.faults)."""
        self.cur = Reply(self)
        try:
            self._process(bytes(frame), length, index, write_type, pump, stack)
        except FirmwareFault as ex:
            self._reboot(str(ex))
        return self.cur

    # ---- the ring's jobs
    def write(self, frame):
        """One GATT write to 6e400002. Returns the deliveries [(time, kind, sink args, frame)] with kind "frame"
        (from the firmware), "noise", "stray" or "lose"; None after a firmware fault (reboot: the link drops)."""
        frame = bytes(frame)
        k = self.k
        self.k += 1
        self.received.append(frame)
        if self.before:
            self.before(self, k, frame)
        if k in self.conn_down:
            self.set_conn_state(0)
        req = c0(0x100000, 16) if k in self.reboot_at else frame
        self.cur = cur = Reply(self)
        first = self.replies
        try:
            self._process(req)
        except FirmwareFault as ex:
            self._reboot(str(ex))
            return None
        if len(frame) == 16 and frame[0] == 0xC0:
            addr = struct.unpack(">I", frame[1:5])[0]
            self.reads[addr] += 1
            if addr in self.flip_second and self.reads[addr] == 1:
                self.flip(addr)
        out = self._deliveries(k, first, cur)
        self.plan.append([o[0] for o in out if o[1] == "frame"])
        return out

    def schedule(self, times):
        """Delivery times: as the firmware produced them (burst), or at connection events (interval, per_event):
        the first event at interval / 2, at most per_event frames each, never before the frame exists."""
        if not self.spacing:
            return list(times)
        interval, per = self.spacing
        out, ev, used = [], 0, 0
        for t in times:
            first = max(0, math.ceil((t - interval / 2) / interval - 1e-9))
            if first > ev:
                ev, used = first, 0
            if used == per:
                ev, used = ev + 1, 0
            used += 1
            out.append(interval / 2 + ev * interval)
        return out

    def _deliveries(self, k, first, cur):
        ents = cur.entries
        times = self.schedule([t for t, _a, _f in ents])
        out = []
        for i, (t, (_t0, args, fr)) in enumerate(zip(times, ents)):
            idx = first + i
            if idx in self.drop:
                continue
            if idx in self.corrupt:
                fr = fr[:15] + bytes([(fr[15] + 1) & 0xFF])
            if idx in self.pad:
                b = bytearray(fr)
                b[14] = 1
                fr = chk(b)
            out.append([t, "frame", args, fr])
        if k in self.silent:
            out = []
        if k in self.late and out:
            out[-1][0] += self.late[k]
        if k in self.noise and out:
            out.insert(1, [out[0][0], "noise", None, chk(b"\x73\x04" + bytes(13))])
        if k in self.stray and ents:
            where, delay = self.stray[k]
            if where == "before":
                out.insert(0, [out[0][0] if out else 0.0, "stray", None, chk(b"\xc0" + b"\xff" * 14)])
            else:
                last = max((o[0] for o in out), default=0.0)
                out.append([last + delay, "stray", None, ents[-1][2]])
        if k in self.lose_at:
            m = self.lose_at[k]
            kept, n = [], 0
            for o in out:
                if n == m:
                    break
                kept.append(o)
                n += 1
            out = kept + [[kept[-1][0] if kept else 0.0, "lose", None, None]]
        return [tuple(o) for o in out]

    def route(self, args):
        """Where a frame the firmware sent goes: the 6E40 characteristic whose value has that attribute index,
        if the conn id, service id, length and type are the connection's. Returns its handle or None."""
        if args is None:                               # "queue" sink: no attribute choice was made
            return 17
        conn, svc, index, ln, typ = args
        handle = None
        if conn == self.conn_id and svc == self.svc_id and ln == 16 and typ == 1:
            cmd = self.layout()["6E40"]
            handle = next((c.handle for c in cmd.characteristics if c.index == index), None)
        self.routed.append(tuple(args) + (handle,))
        return handle

    def read_value(self, index):
        """One GATT read in Device Information: the firmware's read callback; its value is read at once (it points
        into the callback's finished stack frame)."""
        e = self.e
        e.w16(PLEN, 0xFFFF)
        e.w32(PVAL, 0xFFFFFFFF)
        e.w32(SP0, PLEN)
        e.w32(SP0 + 4, PVAL)
        prev, self.cur = self.cur, Reply(self)         # a read is not part of the reply being observed
        try:
            r = self._call(DIS_CB, self.conn_id, 0, index, 0)
        except FirmwareFault as ex:
            self._reboot(str(ex))
            raise RuntimeError("the read callback faulted") from None
        finally:
            self.cur = prev
        n, p = e.u16(PLEN), e.u32(PVAL)
        if r.ret != 0 or n == 0xFFFF or p == 0xFFFFFFFF:
            raise RuntimeError(f"the read callback returned 0x{r.ret:x} without a value")
        return bytes(e.mem_read(p, n))

    def cccd(self, bits):
        """The client writes the 6E40 CCCD: the firmware's CCCD callback (it only logs); the ROM keeps the state."""
        self.e.w32(SP0, 0)
        prev, self.cur = self.cur, Reply(self)         # the CCCD write is not part of the reply being observed
        try:
            self._call(CCCD_CB, self.conn_id, self.svc_id, 5, bits)
        except FirmwareFault as ex:
            self._reboot(str(ex))
            raise RuntimeError("the CCCD callback faulted") from None
        finally:
            self.cur = prev
        self.cccd_on = bool(bits & 1)

    # ---- helpers
    def flip(self, addr, xor=1):
        """Change one byte of EMULATED flash (a host write; the file is never touched)."""
        if not 0x800000 <= addr < 0x900000:
            raise ValueError("flip() changes emulated flash only")
        self.e.w8(addr, self.e.u8(addr) ^ xor)

    def set_not_ready(self, on):
        self.e.w8(IMAGE_BASE + 2, self.body[2] | 0x80 if on else self.body[2] & 0x7F)

    def set_sys_state(self, v):
        self.e.w8(SYS_STATE, v)

    def set_conn_state(self, v):
        self.e.w8(CONN_STATE, v)

    def override_dis(self, part, text, flag=1):
        """Write a DIS override field in RAM and set its 2-bit flag (1 = the firmware uses the RAM field)."""
        addr, shift, room = DIS_PARTS[part]
        text = text.encode("ascii") if isinstance(text, str) else bytes(text)
        if len(text) >= room:
            raise ValueError("override text too long")
        self.e.mem_write(addr, text + b"\0")
        f = self.e.u8(DIS_FLAGS)
        self.e.w8(DIS_FLAGS, (f & ~(3 << shift) & 0xFF) | ((flag & 3) << shift))

    def layout(self):
        """The image's four GATT tables, parsed from emulated flash, with R0's handles: {name: EmuService}."""
        if self._layout is None:
            h, lay = FIRST_APP_HANDLE, {}
            for name, addr, n in TABLES:
                lay[name] = parse_table(self.e.mem_read, addr, n, h, name)
                h += n
            self._layout = lay
        return self._layout

    def services(self):
        return rom_services() + list(self.layout().values())

    def path_bytes(self):
        """Flash bytes the firmware itself touches while it answers: instructions executed, data loaded by the CPU,
        and data read for it by the ROM C-library stand-ins (copy sources, compare operands, strlen strings; for
        example the DIS hardware string 0x82d63c..0x82d646, copied by ROM memcpy 0x2a8), except the c0 sender's own
        data copy (return site 0x82a728). Measured on a fresh ring over: a c0 per phase range (one refused notify, so
        the resend path runs too; conn_param_mode 3 at the start, every message dispatched), both DIS reads, the CCCD
        callback and a send-data-complete. A byte outside this set is data only: changing it changes what a c0
        reads, not how the firmware answers or what Device Information says."""
        r = EmuR12(self.fw, fill=True, cover=True, busy={2: (1, 0.001)}, conn_param_mode=3, dispatch_all=True)
        for a in (IMAGE_BASE, 0x83A000, self.end - 512, 0x800000, 0x0, 0x200000):
            if r.write(c0(a, 512)) is None:
                raise RuntimeError("path_bytes: the firmware faulted")
        r.read_value(4)
        r.read_value(6)
        r.cccd(1)
        r.send_complete(0)
        return frozenset(r.cover)


# ------------------------------------------------------------------------------------------ bleak look-alikes
class Trap:
    """A scan entry that must never be used (a ring on the --not-address list, a neighbour). Any attribute
    access, or use as a client device, is recorded in Trap.used and raises."""
    used = []

    def __init__(self, label):
        object.__setattr__(self, "label", label)

    def __getattr__(self, name):
        Trap.used.append((self.label, name))
        raise AssertionError(f"the scan entry {self.label} was used ({name})")


class Adv:
    def __init__(self, name, rssi=-50):
        self.local_name, self.rssi, self.service_uuids = name, rssi, []


class EmuScanner:
    devices, calls = {}, []

    @staticmethod
    async def discover(timeout=None, return_adv=False, scanning_mode=None):
        EmuScanner.calls.append((timeout, return_adv, scanning_mode))
        if return_adv is not True or scanning_mode != "passive":
            EmuClient.violations.append(f"scan with return_adv={return_adv!r}, scanning_mode={scanning_mode!r}")
            raise AssertionError("the scan must be passive")
        return dict(EmuScanner.devices)


class EmuClient:
    """bleak.BleakClient look-alike bound to an EmuR12. Accepts only the keywords r12read passes. Every call outside
    the allowed use is recorded in EmuClient.violations and raises AssertionError."""
    made, violations = [], []

    def __init__(self, dev, timeout=None, disconnected_callback=None):
        if isinstance(dev, Trap):
            Trap.used.append((dev.label, "BleakClient"))
            EmuClient.violations.append(f"BleakClient given the scan entry {dev.label}")
            raise AssertionError("BleakClient was given a device that must never be contacted")
        if not isinstance(dev, EmuR12):
            EmuClient.violations.append("BleakClient given an unknown device")
            raise AssertionError("unknown device")
        self.dev, self.timeout, self.lost_cb = dev, timeout, disconnected_callback
        self.services = dev.services()
        self.events, self.reads, self.writes, self.subs, self.arrivals = [], [], [], {}, []
        self.connected, self.disconnects, self.lost = False, 0, False
        dev.clients.append(self)
        EmuClient.made.append(self)

    def _violation(self, text):
        EmuClient.violations.append(text)
        raise AssertionError(text)

    async def connect(self):
        self.events.append(("connect",))
        self.connected = True

    async def disconnect(self):
        self.events.append(("disconnect",))
        self.disconnects += 1
        self.connected = False
        self.dev.cccd_on = False

    async def read_gatt_char(self, ch):
        dis = self.dev.layout()["DIS"]
        if not (isinstance(ch, EmuChar) and ch in dis.characteristics and ch.uuid in (u16uuid(0x2A27), u16uuid(0x2A26))
                and self.connected):
            self._violation(f"read of {getattr(ch, 'uuid', ch)!r}: only DIS 2A27 and 2A26 may be read")
        self.events.append(("read", ch.uuid))
        self.reads.append(ch.uuid)
        return bytearray(self.dev.read_value(ch.index))

    async def start_notify(self, ch, cb):
        cmd = self.dev.layout()["6E40"]
        if not (isinstance(ch, EmuChar) and ch in cmd.characteristics and ch.uuid == UUID_NOTIFY and ch.handle == 17
                and "notify" in ch.properties and self.connected):
            self._violation(f"subscription to {getattr(ch, 'uuid', ch)!r}: only 6e400003 (handle 17)")
        self.events.append(("subscribe", ch.handle))
        self.dev.cccd(1)
        self.subs[ch.handle] = (ch, cb)
        for fr in self.dev.on_subscribe:              # delivery-layer fault: frames arriving as the subscription completes
            self.dev.subscribe_strays += 1
            cb(ch, bytearray(fr))

    async def write_gatt_char(self, ch, data, response=None):
        cmd = self.dev.layout()["6E40"]
        if not (isinstance(ch, EmuChar) and ch in cmd.characteristics and ch.uuid == UUID_WRITE and ch.handle == 15):
            self._violation(f"write to {getattr(ch, 'uuid', ch)!r}: only 6e400002 (handle 15)")
        if response is not False:
            self._violation(f"write with response={response!r}")
        if not self.connected or 17 not in self.subs:
            self._violation("write while not connected or before the subscription")
        self.events.append(("write",))
        self.writes.append(bytes(data))
        out = self.dev.write(bytes(data))
        loop = asyncio.get_running_loop()
        if out is None:                               # the firmware faulted: the ring reboots, the link drops
            self.connected = False
            self.lost = True
            if self.lost_cb:
                loop.call_soon(self.lost_cb, self)
            return
        batches = {}
        for t, kind, args, fr in out:
            batches.setdefault(round(t, 9), []).append((kind, args, fr))
        t0 = loop.time()
        for t in sorted(batches):
            if t <= 0:
                loop.call_soon(self._deliver, batches[t], t, t0)
            else:
                loop.call_later(t, self._deliver, batches[t], t, t0)

    def _deliver(self, items, t=0.0, t0=None):
        """One delivery time: frames in the firmware's order (separate timers with equal deadlines could reorder).
        Records (scheduled time, measured time since the write, items) in self.arrivals."""
        if t0 is not None:
            self.arrivals.append((t, asyncio.get_running_loop().time() - t0, len(items)))
        for kind, args, fr in items:
            if kind == "lose":
                if self.connected:
                    self.connected = False
                    self.lost = True
                    self.dev.cccd_on = False
                    if self.lost_cb:
                        self.lost_cb(self)
                continue
            if not self.connected:
                self.dev.after_close.append(fr)
                continue
            handle = self.dev.route(args) if kind == "frame" else 17
            if handle is None or handle not in self.subs:
                self.dev.undelivered.append(fr)
                continue
            ch, cb = self.subs[handle]
            cb(ch, bytearray(fr))

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        EmuClient.violations.append(f"unexpected client call: {name}")
        raise AssertionError(f"unexpected client call: {name}")
