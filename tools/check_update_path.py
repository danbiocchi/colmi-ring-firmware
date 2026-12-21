"""check_update_path.py OLD NEW [--model r09] [--list] -- static check that the firmware update path of two app
images is the same, byte for byte. Reads bytes only: capstone decodes, nothing is executed, nothing is written.

    python -I -B tools/check_update_path.py OLD.bin NEW.bin [--model r09] [--list]

OLD and NEW are firmware files (0x50-byte wrapper) or app images read back from flash (they start with the Realtek
header at 0x826000), in any mix; both are compared in the in-flash form (header ctrl_flag bit 7 cleared, as the ROM
does when it accepts an image). Why it exists: the updater installs onto a build only when that build has taken an
update on a real ring (plan D8). A build whose update path is byte-identical to a proven receiver's runs the same
instructions on the same data when it receives an update; this script shows that, or shows where it does not hold.

The update path (ROOTS; addresses from docs/07-ble.md sections 5.2, 6, 7, 11 and 13, docs/03-bulk-de5b.md sections
2.2-2.4, 4.9, 5 and 12, docs/01-boot-os.md and docs/12-libraries.md; EDGES and FACTS re-check the docs on each image):
the DE5B GATT write callback and its service registration (attribute table), reassembly, CRC, mailbox, the app
task's main loop and the DE5B dispatcher for the stashed commands 00-05 and 07, the OTA handlers 01-05 and 07, flash
erase and write, activation (dfu_*), the OTA event callback and its registration, the replies (status frame, TX
queue, kick, the BLE task's whole message loop with every IO and stack message, drain, notify), the DE5B packet timer
and the reboot timer, what the ROM stack calls in the app during a connection (the profile callback, whose
SEND_DATA_COMPLETE case restarts a stalled notify drain, the GAP and GATT client callbacks) and the watchdog kick
(TIM5 ISR) -- and everything those call, transitively.

How the closure is built (conservative everywhere except the two narrowed places named below):
  - recursive descent with capstone from every root, with constant propagation of r0-r12 and lr: both ways of every
    conditional branch, every BL callee, every code pointer a reached instruction loads, passes to a call or stores
    anywhere, the stack included (a callback it may register), code that runs from RAM (doc 01 section 2.5: .data
    part 1 and BootOnce, branchcheck.RAM_COPIES) mapped back to its flash bytes. Calls and jumps into the mask ROM
    (below 0x80000) are listed, not followed: the ROM is the chip's, the same under both images. A value loaded from
    flash is a constant; one loaded from RAM never is (RAM copies included: their flash bytes are in the closure as
    data).
  - narrowed (1) by a concrete value (SEEDS), only inside the dispatcher itself (PRUNE): de5b_dispatch, r7 = the
    stashed command, values 00-05 and 07 (the updater sends only 02, 03, 04, 05 and 07); a compare of a known value
    then takes one way, and EXACT_CALLS pins what is left: the dispatcher calls the six OTA handlers and nothing else.
    (2) The app task's main loop is followed only into de5b_dispatch (NARROW): it calls every subsystem in turn.
  - armcc's `__ARM_common_switch8` jump tables (found by the helper's code, kept here as source) are read from the
    image; the table bytes are in the closure.
  - indirect branches through a RAM word resolve only through INDIRECT: the OTA event callback word 0x20aba0 (one
    value, stored by the registration code that is itself in the closure; FACTS) and two ROM RAM vectors (targets in
    the ROM). For each word the script scans the whole image for a literal near it followed by a store to it and
    requires that no store but the listed one exists, and that no changed word names an address near it. Any other
    indirect branch, and any write to pc other than a return, makes the result UNCLEAR.
  - data: every literal-pool word a reached instruction loads, every flash byte a reached load reads from a known
    address, the jump tables, and every data object a reached instruction points at (a literal, `adr` or add/sub
    result inside the image -- the DE5B attribute table is passed as literal - 0x80 --, or a RAM address that is
    initialised from flash): from that address up to the next object start (a function start or the value of an image
    word that points into the image), at least 4 bytes and a whole C string. Code pointers stored in such an object
    are roots; data pointers into the image stored in it are data objects too.

Exit 0 = PASS: no byte that differs between OLD and NEW lies in the closure of either image, the closures are the
same set of addresses, every expected edge, exact call set and fact holds, every indirect branch is resolved.
Exit 1 = FAIL: a differing byte inside the closure (listed with the function that reaches it). Exit 3 = UNCLEAR: an
unresolved indirect branch, undecodable bytes on the path, a missing edge or fact, a store to an INDIRECT word the
review did not list, or closures that differ without a differing byte inside them. Exit 2 = usage or unreadable input.

What a PASS does not show: other code still runs on the ring while it receives an update (the main loop's other
calls: sensors, sleep, display; the hub task; other timers; the GPIO, RTC and DLPS interrupts and the DLPS
callbacks; code that runs once at start-up and sets RAM the path reads, e.g. the TX queue pointer); a change there
could affect an update only through shared RAM, time or a crash, which this check cannot see (--list names the
main-loop calls not followed; --wide adds the tasks' start-up code). A data object is bounded by the next
pointed-to address, so a table read past that bound by computed offsets is not covered. The DIS strings are not on
the path (the stack serves them; they name the build and differ on purpose). The real-ring test in the release
checklist covers what a static check cannot.
"""
import argparse
import bisect
import itertools
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from capstone import arm                                    # noqa: E402
import branchcheck                                          # noqa: E402  RAM_COPIES, run_pc(), wide()
import thumbasm                                             # noqa: E402
from disasm import make_cs                                  # noqa: E402

BASE, HDR, WRAP = 0x826000, 0x400, 0x50
CODE0 = BASE + HDR
MAGIC = bytes.fromhex("e5c3bd81")
ROM_END = 0x80000
RAM = (0x200000, 0x220000)
APP_END_MAX = 0x84A000
M32 = 0xFFFFFFFF
EXIT = {"pass": 0, "fail": 1, "args": 2, "unclear": 3}

# armcc's __ARM_common_switch8 (doc 01; 0x8405c0 in the R09 images), found by its code, not by its address: r3 =
# index; after the BL: count n, then n + 1 halfword offsets as bytes, counted from the return address (the last one is
# the default, taken when r3 >= n). Kept as source; its bytes are position-independent.
SWITCH8_SRC = """push {r4, r5}; mov r4, lr; subs r4, r4, #1; ldrb r5, [r4]; adds r4, r4, #1; cmp r3, r5; bhs L1
                 mov r5, r3
                 L1: ldrb r3, [r4, r5]; lsls r3, r3, #1; adds r3, r4, r3; pop {r4, r5}; bx r3"""
SWITCH8 = thumbasm.assemble(SWITCH8_SRC, 0)[0]

R0, R3, R12, LR, PC = arm.ARM_REG_R0, arm.ARM_REG_R3, arm.ARM_REG_R12, arm.ARM_REG_LR, arm.ARM_REG_PC
SLOT = {**{R0 + i: i for i in range(13)}, LR: 13}          # tracked registers: r0..r12 (consecutive ids) and lr
CALL_CLOBBER = (R0, R0 + 1, R0 + 2, R0 + 3, R12, LR)        # AAPCS: not kept across a call
LOADS = {arm.ARM_INS_LDR: 4, arm.ARM_INS_LDRH: 2, arm.ARM_INS_LDRSH: 2, arm.ARM_INS_LDRB: 1, arm.ARM_INS_LDRSB: 1}
STORES = {arm.ARM_INS_STR: 4, arm.ARM_INS_STRH: 2, arm.ARM_INS_STRB: 1}
COND = {arm.ARM_CC_EQ: lambda n, z, c, v: z, arm.ARM_CC_NE: lambda n, z, c, v: not z,
        arm.ARM_CC_HS: lambda n, z, c, v: c, arm.ARM_CC_LO: lambda n, z, c, v: not c,
        arm.ARM_CC_MI: lambda n, z, c, v: n, arm.ARM_CC_PL: lambda n, z, c, v: not n,
        arm.ARM_CC_VS: lambda n, z, c, v: v, arm.ARM_CC_VC: lambda n, z, c, v: not v,
        arm.ARM_CC_HI: lambda n, z, c, v: c and not z, arm.ARM_CC_LS: lambda n, z, c, v: (not c) or z,
        arm.ARM_CC_GE: lambda n, z, c, v: n == v, arm.ARM_CC_LT: lambda n, z, c, v: n != v,
        arm.ARM_CC_GT: lambda n, z, c, v: (not z) and n == v, arm.ARM_CC_LE: lambda n, z, c, v: z or n != v}


class Model:
    """Where one firmware family keeps its update path; every value says where it comes from."""

    def __init__(self, **kw):
        self.__dict__.update(kw)


R09 = Model(
    name="r09",
    # code regions (flash): app code ends at 0x84524c (doc 12 section 6: last code 0x845247, one literal word);
    # .data part 1 runs from RAM (0x846fb0, 0x8b0 bytes, doc 01 section 2.5), BootOnce (0x847d44, 200 bytes);
    # appended code from the vendor end 0x847e0c (the project's blobs). Odd pointers elsewhere are data.
    code=((CODE0, 0x84524C), (0x846FB0, 0x847860), (0x847D44, 0x847E0C), (0x847E0C, APP_END_MAX)),
    # the two tasks are rooted at their loops, not their entries: the code before a loop runs once at start-up (GAP
    # setup, every GATT service's registration); the DE5B service's registration is a root of its own
    roots={
        # receive: GATT write -> reassembly -> CRC -> stash (doc 07 section 7; doc 03 sections 2.2 and 12)
        0x82D9CA: "de5b_attr_write_cb", 0x82E252: "de5b_rx_write", 0x82E14E: "de5b_rx_complete",
        0x82E38C: "crc16_modbus", 0x82E3AE: "crc16_update", 0x82E7A6: "de5b_mailbox_post",
        0x82DA3E: "de5b_service_register (attribute table and callbacks the stack uses on every write)",
        # vendor main task (doc 01 sections 1 and 7; doc 03 sections 2.2 and 12; doc 07 sections 11.3, 11.4)
        0x82731C: "qc_app_task_main 0x8272ce, its loop (NARROW: only de5b_dispatch)",
        0x82F0FC: "de5b_dispatch (SEEDS: commands 00-05, 07)",
        0x82E41C: "OTA 01", 0x82E42E: "OTA 02 init", 0x82E4CA: "OTA 03 data", 0x82E600: "OTA 04 check",
        0x82E63C: "OTA 05 finish", 0x82E696: "OTA 07 status",
        0x82E3D4: "ota_chunk_buf_get", 0x82E3D8: "ota_reboot_timer_start", 0x82E3E6: "ota_reboot_timer_cb",
        0x82E4A8: "ota_progress_percent", 0x82E6A8: "ota_state_reset", 0x82E6B2: "ota_status_get",
        0x82E09C: "de5b_ota_status_cb (OTA event callback)",
        0x826938: "app_task_timers_init (creates the packet timer, registers the OTA event callback)",
        0x8296D8: "flash write (doc 07 section 11.3)", 0x826F16: "dfu_set_image_ready",
        0x826F2A: "dfu_check_and_activate", 0x826B8A: "dfu_reset",
        # replies (doc 03 sections 2.4 and 12; doc 07 sections 6.5, 11.4)
        0x82E068: "de5b_send_status", 0x82DF48: "de5b_send_frame", 0x82DDF2: "ble_tx_kick (IO message 0x0e/0x0d)",
        0x82DE78: "ble_tx_drain", 0x82DA78: "de5b_notify",
        0x826842: "app_main_task 0x826804, its message loop (the BLE task: every IO and stack message)",
        0x82CEBE: "app_handle_io_msg", 0x82D0DE: "app_handle_custom_msg (doc 01: app_handle_wristband_msg)",
        # DE5B packet timer and reassembly reset (doc 03 section 2.3)
        0x82E102: "de5b_pkt_timer_restart", 0x82E126: "de5b_rx_activity", 0x82E1B8: "ble_packet_timer_cb",
        0x82E238: "de5b_rx_reset", 0x82E300: "de5b_pkt_timer_create", 0x82E33C: "fast_connection_request",
        0x82E34C: "ble_packet_timer_stop", 0x82F52E: "ble_conn_param_set_mode",
        # what the ROM stack calls in the app during a connection (registered by main, outside the tasks): the app
        # profile callback, whose SEND_DATA_COMPLETE case is the only thing that resumes a stalled notify drain (doc 07
        # sections 5 and 5.7), the GAP callback (doc 07 section 3.2) and the GATT client callback (doc 07 section 1)
        0x82CF4C: "app_profile_callback (SEND_DATA_COMPLETE -> ble_tx_complete_trigger)",
        0x82CEEA: "app_gap_callback", 0x82D136: "app_gatt_client_callback",
        # the watchdog kick: TIM5 ISR (doc 01 section 3, vector 49; runs from RAM, flash 0x846fb0) posts IO 0x19
        0x207C00: "TIM5_Handler, watchdog kick (RAM code)",
    },
    # --wide adds the two tasks' entries: their start-up code and with it every GATT service (6E40, DIS, HID, ...)
    wide_roots={0x8272CE: "qc_app_task_main (--wide)", 0x826804: "app_main_task (--wide)"},
    # instruction address -> (register, values, where the value comes from): the register holds one of these values
    # when that instruction runs; one walk per combination
    seeds={
        0x82F104: (arm.ARM_REG_R7, (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07),
                   "de5b_dispatch: r7 = ldrb [0x20b7a9], the stashed DE5B command (doc 07 section 13.4)"),
    },
    prune=((0x82F0FC, 0x82F3F8),),
    narrow={(0x82731C, 0x827362): {0x82F0FC}},
    # entry -> the exact set of functions its own code calls on the path (pins what SEEDS / PRUNE leave of it)
    exact_calls={0x82F0FC: {0x82E41C, 0x82E42E, 0x82E4CA, 0x82E600, 0x82E63C, 0x82E696}},
    # RAM word -> (targets in the image, instruction sites allowed to store to it, why)
    indirect={
        0x20ABA0: ((0x82E09C,), (0x82E402,),
                   "OTA event callback word (doc 07 13.3): de5b_ota_module_init stores its argument at 0x82e402; "
                   "its one caller app_task_timers_init passes 0x82e09d (FACTS)"),
        0x20011C: ((), (), "ROM RAM vector (doc 01 section 9.3): the target is ROM code, not in the image"),
        0x200120: ((), (), "ROM RAM vector (doc 01 section 9.3): the target is ROM code, not in the image"),
    },
    # (caller, callee) pairs the docs describe; each must be a reached call in the image
    edges=((0x82D9CA, 0x82E252), (0x82E252, 0x82E14E), (0x82E14E, 0x82E38C), (0x82E14E, 0x82E7A6),
           (0x82731C, 0x82F0FC), (0x82F0FC, 0x82E41C), (0x82F0FC, 0x82E42E), (0x82F0FC, 0x82E4CA),
           (0x82F0FC, 0x82E600), (0x82F0FC, 0x82E63C), (0x82F0FC, 0x82E696), (0x82E4CA, 0x8296D8),
           (0x82E4CA, 0x829630), (0x82E63C, 0x826F2A), (0x82E63C, 0x82E3D8), (0x82E068, 0x82DA78),
           (0x82E09C, 0x82E068), (0x82D0DE, 0x82DE78), (0x82D0DE, 0x82D0CC), (0x826842, 0x82CEBE),
           (0x82CEBE, 0x82D0DE), (0x826938, 0x82E3FA), (0x826938, 0x82E300), (0x82CF4C, 0x82DE12)),
    # code the INDIRECT review relies on, as source assembled at its address (it is in the closure, so a PASS also
    # pins it in NEW)
    facts=((0x82693E, "ldr r0, 0x8269c8; bl 0x82e3fa", "app_task_timers_init: r0 = de5b_ota_status_cb; "
                                                       "bl de5b_ota_module_init"),
           (0x8269C8, ".word 0x82e09d", "its literal: de5b_ota_status_cb 0x82e09c, Thumb"),
           (0x82E3FC, "ldr r1, 0x82e6dc; movs r3, #0x7d; subs r1, #0x18; str r0, [r1, #0x14]",
            "de5b_ota_module_init: r1 = 0x20aba4 - 0x18; store the callback at 0x20aba0"),
           (0x82E6DC, ".word 0x20aba4", "its literal")),
)
MODELS = {"r09": R09}


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


class Image:
    """One app image in the in-flash form: header at 0x826000, payload up to `end`."""

    def __init__(self, path=None, data=None):
        if data is None:
            with open(path, "rb") as f:
                data = f.read()
        if data[:4] == MAGIC:
            flash, self.form = bytearray(data[WRAP:]), "file"
        elif len(data) >= HDR and data[0] == 0x0C and data[4:6] == b"\x93\x27":
            flash, self.form = bytearray(data), "in-flash"
        else:
            raise ValueError("neither a firmware file (wrapper magic e5c3bd81) nor an app image read from flash "
                             "(ic type 0x0c, image id 0x2793)")
        if len(flash) < HDR or u32(flash, 0x28) != BASE or u32(flash, 0x1C) != CODE0:
            raise ValueError("header: image base or exe base is not 0x826000 / 0x826400")
        plen = u32(flash, 8)
        if not (0 < plen and HDR + plen <= len(flash) and BASE + HDR + plen <= APP_END_MAX):
            raise ValueError(f"header: payload length {plen:#x} does not fit the data or the app slot")
        flash = flash[:HDR + plen]
        flash[2] &= 0x7F                                    # ctrl_flag not_ready, cleared by the ROM on install
        self.path, self.b, self.end = path, bytes(flash), BASE + HDR + plen

    def has(self, a, n=1):
        return BASE <= a and a + n <= self.end

    def word(self, a):
        return u32(self.b, a - BASE)


def to_flash(run):
    """Flash address of the byte that runs (or is read) at `run`: RAM copies mapped back, anything else as is."""
    for lo, hi, ram in branchcheck.RAM_COPIES:
        if ram <= run < ram + (hi - lo):
            return lo + (run - ram)
    return run


def cmp_flags(a, b):
    r = (a - b) & M32
    return (r >> 31 == 1, r == 0, a >= b, (((a ^ b) & (a ^ r)) >> 31) == 1)


def in_regions(a, regions):
    return any(lo <= a < hi for lo, hi in regions)


class Closure:
    """The update path of one image: code, literal, table and data bytes, plus what the walk could not follow."""

    def __init__(self, img, model):
        self.img, self.m = img, model
        self.code = [(lo, min(hi, img.end)) for lo, hi in model.code]
        self.cs = make_cs()
        self.cache = {}
        self.bytes = {}           # flash address -> (kind, function entry that reaches it)
        self.calls = set()        # (site, callee) for every followed call
        self.came = {}            # function entry -> (site or None, how it was reached)
        self.rom = set()          # ROM addresses called or jumped to
        self.skipped = set()      # (site, callee) calls NARROW did not follow
        self.ram = set()          # RAM addresses the path names
        self.stores = {}          # RAM word -> {site: value or None} stores with a known address
        self.via = {}             # INDIRECT word -> call sites
        self.problems = set()     # (site, text): what makes the result UNCLEAR
        self.data = {}            # data object start -> (end, why)
        self.more = []            # data pointers found inside data objects, still to add
        self.starts = self._starts()
        items = sorted(model.seeds.items())
        self.nruns = 0
        for combo in itertools.product(*[[(a, reg, v) for v in vals] for a, (reg, vals, _) in items]):
            self.nruns += 1
            self._walk({a: (reg, v) for a, reg, v in combo})
        self.funcs = sorted(self.came)

    # ---- object starts: function starts and the values of image words that point into the image
    def _starts(self):
        img, s = self.img, set(self.m.roots)
        for o in range(HDR, len(img.b) - 3, 2):
            r = branchcheck.wide(img.b, o, branchcheck.run_pc(BASE + o))
            if r and CODE0 <= to_flash(r[0]) < img.end:
                s.add(to_flash(r[0]))
        for o in range(HDR, len(img.b) - 3, 4):
            f = to_flash(u32(img.b, o) & ~1)
            if BASE <= f < img.end:
                s.add(f)
        s.add(img.end)
        return sorted(s)

    def owner(self, a):
        i = bisect.bisect_right(self.starts, a) - 1
        return self.starts[i] if i >= 0 else None

    def _next_start(self, a):
        i = bisect.bisect_right(self.starts, a)
        return self.starts[i] if i < len(self.starts) else self.img.end

    def is_code(self, flash):
        return in_regions(flash, self.code)

    # ---- bytes
    def add(self, flash, n, kind, fn, site):
        for a in range(flash, flash + n):
            if not self.img.has(a):
                self.problems.add((site, f"{kind} byte {a:#x} outside the image"))
                return
            self.bytes.setdefault(a, (kind, fn))

    def add_data(self, ptr, why, fn, site):
        """A data object the path points at: [ptr, next object start), at least 4 bytes and a whole C string."""
        f = to_flash(ptr)
        if not (BASE <= f < self.img.end) or f in self.data:
            return
        s = f
        while s < self.img.end and self.img.b[s - BASE] != 0 and s - f < 256:
            s += 1
        end = min(max(self._next_start(f), f + 4, s + 1), self.img.end)
        self.data[f] = (end, why)
        self.add(f, end - f, "data", fn, site)
        for a in range((f + 3) & ~3, end - 3, 4):           # code pointers stored in the object are roots, data
            v = self.img.word(a)                            # pointers into the image are data objects too
            if v & 1 and self.is_code(to_flash(v & ~1)):
                self.pending.append((v & ~1, f"code pointer at {a:#x} in data {f:#x}"))
            elif BASE <= to_flash(v) < self.img.end:
                self.more.append((v, f"data pointer at {a:#x} in data {f:#x}", fn, site))

    def value(self, v, why, fn, site):
        """A constant the path loads: code pointer -> root; flash or RAM-initialised data -> data object."""
        if not isinstance(v, int):
            return
        f = to_flash(v & ~1)
        if v & 1 and self.is_code(f):
            self.pending.append((v & ~1, why))
        elif BASE <= to_flash(v) < self.img.end:
            self.add_data(v, why, fn, site)
        elif RAM[0] <= v < RAM[1]:
            self.ram.add(v)

    def insn(self, run):
        if run not in self.cache:
            f = to_flash(run)
            ins = None
            if self.is_code(f) and f + 2 <= self.img.end:
                ins = next(self.cs.disasm(self.img.b[f - BASE:f - BASE + 4], run, 1), None)
            self.cache[run] = ins
        return self.cache[run]

    # ---- the walk: one per combination of seed values; constant propagation, joined per address
    def _walk(self, seed):
        self.pending = [(r, "root") for r in self.m.roots]
        state, entry, work = {}, {}, []

        def push(run, st, fn):
            if run < ROM_END:
                self.rom.add(run)
                return
            old = state.get(run)
            if old is not None:
                st = (tuple(a if a == b else None for a, b in zip(old[0], st[0])), old[1] if old[1] == st[1] else None)
                if st == old:
                    return
            state[run] = st
            entry.setdefault(run, fn)
            work.append(run)

        unknown = ((None,) * 14, None)
        while self.pending or work or self.more:
            while self.pending:
                r, why = self.pending.pop()
                self.came.setdefault(to_flash(r), (None, why))
                push(r, unknown, to_flash(r))
            while self.more:
                self.add_data(*self.more.pop())
            if work:
                run = work.pop()
                self._step(run, state[run], entry[run], seed, push)

    def _targets(self, ins, val, site):
        """Targets of a BL / BLX / BX reg: [(run address, how)]; [] with a problem when unknown. A register loaded
        from an INDIRECT word gives that word's reviewed targets (none for a ROM vector: the call leaves the image)."""
        op = ins.operands[0]
        if op.type == arm.ARM_OP_IMM:
            return [(op.imm, "bl")]
        v = val(op.reg)
        if isinstance(v, int):
            return [(v & ~1, f"{ins.mnemonic} of a constant")]
        if isinstance(v, tuple) and v[1] in self.m.indirect:
            self.via.setdefault(v[1], set()).add(site)
            targets = self.m.indirect[v[1]][0]
            if not targets:
                self.rom.add(("via", v[1]))
            return [(t, f"{ins.mnemonic} via {v[1]:#x}") for t in targets]
        self.problems.add((site, f"indirect {ins.mnemonic} {ins.op_str}: target unknown"))
        return []

    def _step(self, run, st, fn, seed, push):
        img, m = self.img, self.m
        ins = self.insn(run)
        fl = to_flash(run)
        if ins is None:
            self.problems.add((fl, "undecodable bytes or no code on the path"))
            return
        self.add(fl, ins.size, "code", fn, fl)
        vals, flags = list(st[0]), st[1]
        if run in seed:
            reg, v = seed[run]
            vals[SLOT[reg]] = v
        mn, ops, cc = ins.id, ins.operands, ins.cc
        writes = ins.regs_access()[1]
        nxt = run + ins.size
        prune = in_regions(fl, m.prune)

        def val(r):
            return vals[SLOT[r]] if r in SLOT else None

        def go(t, known=True):
            push(t, (tuple(vals), flags if known else None), fn)       # flags as they are when go() runs

        # ---- control flow
        if mn == arm.ARM_INS_B:
            t = ops[0].imm
            if cc in (arm.ARM_CC_AL, arm.ARM_CC_INVALID):
                return go(t)
            take = COND[cc](*flags) if (prune and flags is not None and cc in COND) else None
            if take is not False:
                go(t)
            if take is not True:
                go(nxt)
            return
        if mn in (arm.ARM_INS_CBZ, arm.ARM_INS_CBNZ):
            go(ops[1].imm)
            return go(nxt)
        if mn in (arm.ARM_INS_IT, arm.ARM_INS_TBB, arm.ARM_INS_TBH):
            self.problems.add((fl, f"{ins.mnemonic}: not ARMv6-M"))
            return
        if mn in (arm.ARM_INS_BL, arm.ARM_INS_BLX):
            for r in (R0, R0 + 1, R0 + 2, R0 + 3):          # a code pointer handed to a call may be registered
                v = val(r)
                if isinstance(v, int) and v & 1 and self.is_code(to_flash(v & ~1)):
                    self.pending.append((v & ~1, f"code pointer argument at {fl:#x}"))
            for t, how in self._targets(ins, val, fl):
                if t < ROM_END:
                    self.rom.add(t)
                    continue
                tf = to_flash(t)
                if not self.is_code(tf):
                    self.problems.add((fl, f"call to {t:#x}: neither the ROM nor code of this image"))
                    continue
                if img.b[tf - BASE:tf - BASE + len(SWITCH8)] == SWITCH8:
                    return self._switch8(run, fl, tf, val(R3) if prune else None, vals, push, fn)
                allowed = next((s for (lo, hi), s in m.narrow.items() if lo <= fl < hi), None)
                if allowed is not None and tf not in allowed:
                    self.skipped.add((fl, tf))
                    continue
                self.calls.add((fl, tf))
                self.came.setdefault(tf, (fl, how))
                callee = list(vals)
                callee[SLOT[LR]] = nxt | 1                  # the return address (an exit may compute from lr)
                push(t, (tuple(callee), None), tf)
            for r in CALL_CLOBBER:
                vals[SLOT[r]] = None
            return go(nxt, known=False)
        if mn == arm.ARM_INS_BX:
            if ops[0].reg == LR:
                return
            for t, how in self._targets(ins, val, fl):    # a tail call: same frame, so same entry
                if t < ROM_END:
                    self.rom.add(t)
                elif not self.is_code(to_flash(t)):
                    self.problems.add((fl, f"jump to {t:#x}: neither the ROM nor code of this image"))
                else:
                    go(t)
            return
        if mn == arm.ARM_INS_POP and PC in writes:
            return
        if PC in writes:
            self.problems.add((fl, f"{ins.mnemonic} {ins.op_str} writes pc: target unknown"))
            return
        # ---- data and values
        if mn in STORES or mn in (arm.ARM_INS_PUSH, arm.ARM_INS_STM):  # a code pointer stored anywhere (also to
            for o in (ops[:1] if mn in STORES else ops):                # the stack: a 5th call argument) is a root;
                v = val(o.reg) if o.type == arm.ARM_OP_REG and o.reg != LR else None   # lr: the return address
                if isinstance(v, int) and v & 1 and self.is_code(to_flash(v & ~1)):
                    self.pending.append((v & ~1, f"code pointer stored at {fl:#x}"))
        new = {}
        mem = ops[1] if len(ops) == 2 and ops[1].type == arm.ARM_OP_MEM else None
        if mn == arm.ARM_INS_LDR and mem is not None and mem.mem.base == PC:
            la = to_flash(((run + 4) & ~3) + mem.mem.disp)
            self.add(la, 4, "literal", fn, fl)
            if img.has(la, 4):
                new[ops[0].reg] = img.word(la)
                self.value(img.word(la), f"literal {la:#x} loaded at {fl:#x}", fn, fl)
        elif mn == arm.ARM_INS_ADR:
            new[ops[0].reg] = ((run + 4) & ~3) + ops[1].imm
            self.value(new[ops[0].reg], f"adr at {fl:#x}", fn, fl)
        elif (mn in LOADS or mn in STORES) and mem is not None and mem.mem.index == 0:
            sv = val(ops[0].reg) if mn in STORES else None
            b = val(mem.mem.base)
            if isinstance(b, int):
                a = (b + mem.mem.disp) & M32
                af = to_flash(a)
                if mn in STORES:
                    if RAM[0] <= a < RAM[1]:
                        self.stores.setdefault(a, {})[fl] = sv
                else:
                    if BASE <= af < img.end:                # flash, or the flash bytes a RAM copy starts from
                        self.add(af, LOADS[mn], "data", fn, fl)
                        if mn == arm.ARM_INS_LDR and img.has(af, 4):
                            self.value(img.word(af), f"word {af:#x} loaded at {fl:#x}", fn, fl)
                    if BASE <= a < img.end:                 # flash: read-only while the app runs, a constant
                        if mn == arm.ARM_INS_LDR and img.has(a, 4):
                            new[ops[0].reg] = img.word(a)
                    elif RAM[0] <= a < RAM[1]:              # RAM (a copy may have changed since boot): not a constant
                        self.ram.add(a)
                        new[ops[0].reg] = ("mem", a)
        elif mn in (arm.ARM_INS_MOV, arm.ARM_INS_MOVS) and len(ops) == 2 and ops[0].type == arm.ARM_OP_REG:
            new[ops[0].reg] = ops[1].imm & M32 if ops[1].type == arm.ARM_OP_IMM else val(ops[1].reg)
        elif mn in (arm.ARM_INS_ADD, arm.ARM_INS_SUB) and ops[-1].type == arm.ARM_OP_IMM and len(ops) in (2, 3):
            src = val(ops[1].reg if len(ops) == 3 else ops[0].reg)
            if isinstance(src, int):
                v = new[ops[0].reg] = (src + (ops[-1].imm if mn == arm.ARM_INS_ADD else -ops[-1].imm)) & M32
                if not (v & 1 and self.is_code(to_flash(v & ~1))):  # a pointer computed from a constant: data
                    self.value(v, f"computed at {fl:#x}", fn, fl)   # (a computed code address is followed where
                                                                    # it is called or jumped to)
        elif mn == arm.ARM_INS_LSL and len(ops) == 3 and ops[2].type == arm.ARM_OP_IMM:
            src = val(ops[1].reg)
            if isinstance(src, int):
                new[ops[0].reg] = (src << ops[2].imm) & M32
        elif mn in (arm.ARM_INS_UXTB, arm.ARM_INS_UXTH) and len(ops) == 2:
            src = val(ops[1].reg)
            if isinstance(src, int):
                new[ops[0].reg] = src & (0xFF if mn == arm.ARM_INS_UXTB else 0xFFFF)
        # flags: only `cmp` with known values gives known flags; any other flag change makes them unknown
        if mn == arm.ARM_INS_CMP:
            a = val(ops[0].reg)
            b = ops[1].imm & M32 if ops[1].type == arm.ARM_OP_IMM else val(ops[1].reg)
            flags = cmp_flags(a, b) if isinstance(a, int) and isinstance(b, int) else None
        elif ins.update_flags or arm.ARM_REG_CPSR in writes:
            flags = None
        for r in writes:
            if r in SLOT:
                vals[SLOT[r]] = new.get(r)
        go(nxt)

    def _switch8(self, run, fl, helper, idx, vals, push, fn):
        """bl __ARM_common_switch8: the table follows the BL; a known r3 (only inside PRUNE) picks one entry."""
        self.add(helper, len(SWITCH8), "code", helper, fl)
        self.came.setdefault(helper, (fl, "switch8 helper"))
        tab = fl + 4
        if not self.img.has(tab):
            self.problems.add((fl, "switch8 table outside the image"))
            return
        n = self.img.b[tab - BASE]
        self.add(tab, n + 2, "table", fn, fl)
        picks = range(n + 1) if not isinstance(idx, int) else [min(idx, n)]
        for i in picks:
            push(run + 4 + 2 * self.img.b[tab + 1 + i - BASE], (tuple(vals), None), fn)

    def edge(self, caller, callee):
        """A followed call to `callee` from code that the walk reached from the entry `caller`."""
        return any(self.bytes.get(s, (None, None))[1] == caller and t == callee for s, t in self.calls)


def stores_to(img, model, word):
    """Every instruction in the image's code that may store to `word`: a literal-pool load of a value near it,
    followed in straight line by add/sub/mov and a str whose address is `word`. Scans every halfword."""
    cs = make_cs()
    found = set()
    code = [(lo, min(hi, img.end)) for lo, hi in model.code]
    for lo, hi in code:
        for a in range(lo, hi - 1, 2):
            run = branchcheck.run_pc(a)
            ins = next(cs.disasm(img.b[a - BASE:a - BASE + 4], run, 1), None)
            if ins is None or ins.id != arm.ARM_INS_LDR or len(ins.operands) != 2 or \
                    ins.operands[1].type != arm.ARM_OP_MEM or ins.operands[1].mem.base != PC:
                continue
            la = to_flash(((run + 4) & ~3) + ins.operands[1].mem.disp)
            if not img.has(la, 4) or not (word - 0x400 <= img.word(la) <= word + 0x400):
                continue
            regs = {ins.operands[0].reg: img.word(la)}
            b = a + ins.size
            for _ in range(24):                             # straight line after the load
                if not (in_regions(b, code) and img.has(b, 2)):
                    break
                i2 = next(cs.disasm(img.b[b - BASE:b - BASE + 4], branchcheck.run_pc(b), 1), None)
                if i2 is None or i2.id in (arm.ARM_INS_B, arm.ARM_INS_BL, arm.ARM_INS_BLX, arm.ARM_INS_BX) or \
                        arm.ARM_REG_PC in i2.regs_access()[1]:
                    break
                o = i2.operands
                if i2.id in STORES and len(o) == 2 and o[1].type == arm.ARM_OP_MEM and o[1].mem.base in regs \
                        and o[1].mem.index == 0 and (regs[o[1].mem.base] + o[1].mem.disp) & M32 <= word < \
                        ((regs[o[1].mem.base] + o[1].mem.disp) & M32) + STORES[i2.id]:
                    found.add(b)
                if i2.id == arm.ARM_INS_STM and o and o[0].type == arm.ARM_OP_REG and o[0].reg in regs:
                    found.add(b)                            # stm through a tracked base: count it as a store
                w = [r for r in i2.regs_access()[1] if r in SLOT]
                upd = {}
                if i2.id in (arm.ARM_INS_ADD, arm.ARM_INS_SUB) and o[-1].type == arm.ARM_OP_IMM and len(o) in (2, 3):
                    src = o[1].reg if len(o) == 3 else o[0].reg
                    if src in regs:
                        upd[o[0].reg] = (regs[src] + (o[-1].imm if i2.id == arm.ARM_INS_ADD else -o[-1].imm)) & M32
                elif i2.id in (arm.ARM_INS_MOV, arm.ARM_INS_MOVS) and len(o) == 2 and o[1].type == arm.ARM_OP_REG \
                        and o[1].reg in regs:
                    upd[o[0].reg] = regs[o[1].reg]
                for r in w:
                    regs.pop(r, None)
                regs.update(upd)
                if not regs:
                    break
                b += i2.size
    return sorted(found)


def regions(addrs):
    out = []
    for a in sorted(addrs):
        if out and a <= out[-1][1] + 1:
            out[-1][1] = a
        else:
            out.append([a, a])
    return out


def check(old, new, model):
    """Everything main() prints, as data: {"diff", "regions", "hits", "unclear", "closures", "verdict"}."""
    n = max(len(old.b), len(new.b))
    diff = [BASE + o for o in range(n) if (old.b[o] if o < len(old.b) else None) != (new.b[o] if o < len(new.b)
                                                                                      else None)]
    co, cn = Closure(old, model), Closure(new, model)
    hits, rows = [], []
    for lo, hi in regions(diff):
        inside = [x for x in range(lo, hi + 1) if x in co.bytes or x in cn.bytes]
        if inside:
            kind, fn = co.bytes.get(inside[0]) or cn.bytes.get(inside[0])
            hits.append((lo, hi, len(inside), kind, fn))
        near = min((abs(x - y) for x in (lo, hi) for y in co.bytes), default=None)
        rows.append((lo, hi, bool(inside), co.owner(lo), near))
    unclear = set()
    for name, c in (("OLD", co), ("NEW", cn)):
        for s, t in c.problems:
            unclear.add(f"{name} {s:#x}: {t}")
        for x, y in model.edges:
            if not c.edge(x, y):
                unclear.add(f"{name}: expected call {x:#x} -> {y:#x} not found on the path (docs vs image)")
        for a, src, why in model.facts:
            want = thumbasm.assemble(src, a)[0]
            if not c.img.has(a, len(want)) or c.img.b[a - BASE:a - BASE + len(want)] != want:
                unclear.add(f"{name}: fact at {a:#x} does not hold: {src} ({why})")
        for entry, want in model.exact_calls.items():
            got = {t for s, t in c.calls if c.bytes.get(s, (None, None))[1] == entry}
            if got != set(want):
                unclear.add(f"{name}: {entry:#x} calls " + " ".join(f"{t:#x}" for t in sorted(got)) +
                            " on the path, not exactly " + " ".join(f"{t:#x}" for t in sorted(want)))
        for o in sorted({(a - BASE) & ~3 for a in diff}):   # a changed word that names an indirect word's address
            if o + 4 <= len(c.img.b):
                v = u32(c.img.b, o)
                for word in model.indirect:
                    if abs(v - word) <= 0x400:
                        unclear.add(f"{name}: the changed word at {BASE + o:#x} = {v:#x} is near the indirect word "
                                    f"{word:#x}")
        for word, (_, sites, why) in model.indirect.items():
            if word in c.via:
                extra = [s for s in stores_to(c.img, model, word) if s not in sites]
                if extra:
                    unclear.add(f"{name}: a store to the indirect word {word:#x} the review does not list: "
                                + " ".join(f"{s:#x}" for s in extra))
                for site, v in c.stores.get(word, {}).items():
                    if site not in sites or (model.indirect[word][0] and (not isinstance(v, int) or
                                                                         (v & ~1) not in model.indirect[word][0])):
                        unclear.add(f"{name}: the path stores {v} to {word:#x} at {site:#x}, not a listed target")
    if set(co.bytes) != set(cn.bytes) and not hits:
        unclear.add("the closures of OLD and NEW differ without a differing byte inside them")
    verdict = "fail" if hits else ("unclear" if unclear else "pass")
    return {"diff": diff, "regions": rows, "hits": hits, "unclear": sorted(unclear), "closures": (co, cn),
            "verdict": verdict}


def report(res, model, names, listing, out=print):
    co, cn = res["closures"]
    root_names = {to_flash(k): v for k, v in model.roots.items()}  # a root in RAM code is listed by its flash bytes
    for (label, path), c in zip(names, (co, cn)):
        kinds = {}
        for k, _ in c.bytes.values():
            kinds[k] = kinds.get(k, 0) + 1
        out(f"{label} {os.path.basename(path)} ({c.img.form}, payload end {c.img.end:#x}): closure {len(c.funcs)} "
            f"functions, {len(c.bytes)} bytes ({', '.join(f'{k} {v}' for k, v in sorted(kinds.items()))}), "
            f"{len(c.data)} data objects, {c.nruns} seed runs, {len(c.skipped)} calls not followed (NARROW)")
    if listing:
        out("functions (entry: how reached):")
        for f in co.funcs:
            site, how = co.came[f]
            n = sum(1 for k, fn in co.bytes.values() if fn == f and k == "code")
            name = root_names.get(f, "")
            out(f"  {f:#x} {n:5d} code B  {name or (f'{how} at {site:#x}' if site is not None else how)}")
        out("data objects:")
        for f, (end, why) in sorted(co.data.items()):
            out(f"  {f:#x}..{end - 1:#x} ({end - f} B) from {why}")
        out("calls not followed (NARROW): " + ", ".join(f"{s:#x}->{t:#x}" for s, t in sorted(co.skipped)))
        out("ROM targets: " + " ".join(f"{t:#x}" if isinstance(t, int) else f"via {t[1]:#x}" for t in
                                       sorted(co.rom, key=lambda t: t if isinstance(t, int) else t[1])))
        for word, sites in sorted(co.via.items()):
            out(f"indirect calls via {word:#x}: {len(sites)} sites; {model.indirect[word][2]}")
    out(f"differing bytes: {len(res['diff'])} in {len(res['regions'])} regions")
    for lo, hi, inside, own, near in res["regions"]:
        where = "header" if hi < CODE0 else f"in function or data at {own:#x}"
        if inside:
            h = next(x for x in res["hits"] if x[0] == lo)
            out(f"  {lo:#x}..{hi:#x} ({hi - lo + 1} B) IN THE UPDATE PATH: {h[2]} B, {h[3]} reached from {h[4]:#x} "
                f"{root_names.get(h[4], '')}")
        else:
            out(f"  {lo:#x}..{hi:#x} ({hi - lo + 1} B) outside, {where}; nearest closure byte {near} B away")
    for u in res["unclear"]:
        out(f"UNCLEAR {u}")
    out({"pass": "RESULT: PASS, the update path is byte-identical",
         "fail": "RESULT: FAIL, the update path differs",
         "unclear": "RESULT: UNCLEAR"}[res["verdict"]])


def main(argv=None):
    ap = argparse.ArgumentParser(description="static check: is the update path of two app images byte-identical?")
    ap.add_argument("old", help="firmware file or app image read from flash (the proven receiver)")
    ap.add_argument("new", help="firmware file or app image read from flash (the build to check)")
    ap.add_argument("--model", default="r09", choices=sorted(MODELS))
    ap.add_argument("--list", action="store_true", help="list every function, data object and ROM target")
    ap.add_argument("--wide", action="store_true", help="also root the tasks' start-up code (every GATT service); "
                                                        "a wider question than the update path")
    a = ap.parse_args(argv)
    model = MODELS[a.model]
    if a.wide:
        model = Model(**{**model.__dict__, "roots": {**model.roots, **model.wide_roots}})
    try:
        old, new = Image(a.old), Image(a.new)
    except (OSError, ValueError) as e:
        print(f"cannot read: {e}")
        return EXIT["args"]
    res = check(old, new, model)
    report(res, model, (("OLD", a.old), ("NEW", a.new)), a.list)
    return EXIT[res["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
