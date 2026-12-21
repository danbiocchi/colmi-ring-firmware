"""emu.py -- sandboxed Cortex-M0 emulation of single firmware functions, for behaviour tests of patches.

The one exception to the "static only" rule: the firmware's code runs inside Unicorn, a CPU
emulator. It has no access to the PC, files, network or Bluetooth: every load/store goes to emulator memory
that this module maps, and every call into the chip's mask ROM (not in the image) is answered by a Python stub
below. Nothing from the image is ever run on the host CPU.

Memory map (doc README §3):
  0x000000-0x07ffff  mask ROM: not available; any execution there is a "ROM call", logged and stubbed
  0x200000-0x21ffff  RAM: zero, then the image's own startup copy (0x826450: .data to 0x207c00 / 0x2084b0,
                     .bss cleared) is run, so initialised variables have their real start values
  0x40000000-        peripherals: zero-filled RAM, every access logged
  0x800000-0x8fffff  flash: 0xff, the image (file 0x50..) at 0x826000
Stack 0x203800 (the image's initial SP). The CPU model is Cortex-M0, so Thumb-2-only instructions fault.

Typical use:
    e = Emu(image_bytes)
    r = e.call(0x834308, 50, stubs={0x8267cc: lambda e: 7})
    r.ret, r.calls, r.ram_writes, r.fault
"""
import struct
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, \
    UC_HOOK_MEM_READ, UC_HOOK_MEM_UNMAPPED, UC_HOOK_INTR, UC_HOOK_MEM_FETCH_PROT
from unicorn.arm_const import *

ROM_END = 0x80000
RAM, RAM_SIZE = 0x200000, 0x20000
FLASH, FLASH_SIZE = 0x800000, 0x100000
PERIPH, PERIPH_SIZE = 0x40000000, 0x100000
SCS, SCS_SIZE = 0xE0000000, 0x100000
SP0 = 0x203800
STACK_LO = 0x201000                    # RAM below SP0 used as call stack; excluded from RAM diffs
RET = 0x7FFF0                          # sentinel return address (in ROM space)
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]


MAX_COPY = 0x8000          # larger ROM memcpy/memset lengths are reported as a fault (e.g. a negative length)


def _too_big(e, n):
    if n > MAX_COPY:
        e.fault(f"ROM copy/fill of {n:#x} bytes (length underflow?)")
        return True
    return False


def _memcpy(e):
    d, s, n = e.r(0), e.r(1), e.r(2)
    if not _too_big(e, n):
        e.mem_write(d, e.mem_read(s, n))


def _memset(e):            # armcc __aeabi_memset(dst, n, c)
    if not _too_big(e, e.r(1)):
        e.mem_write(e.r(0), bytes([e.r(2) & 0xFF]) * e.r(1))


def _memclr(e):            # __aeabi_memclr / memclr4(dst, n)
    if not _too_big(e, e.r(1)):
        e.mem_write(e.r(0), bytes(e.r(1)))


def _fill_word(e):         # ROM word fill (dst, n, word)
    if _too_big(e, e.r(1)):
        return
    e.mem_write(e.r(0), (struct.pack("<I", e.r(2)) * (e.r(1) // 4 + 1))[:e.r(1)])


def _memcmp(e):
    a, b = e.mem_read(e.r(0), e.r(2)), e.mem_read(e.r(1), e.r(2))
    return 0 if a == b else (1 if a > b else 0xFFFFFFFF)


def _strlen(e):
    a, n = e.r(0), 0
    while e.mem_read(a + n, 1) != b"\0" and n < 4096:
        n += 1
    return n


# ROM C-library entry points the image calls (doc 12, call-site analysis). Everything else in ROM -> return 0.
ROM_LIBC = {0x3F848: _memcpy, 0x3F8CA: _memset, 0x3F914: _memclr, 0x3F918: _memclr, 0x3F8F6: _fill_word,
            0x3F7A8: _memcmp, 0x3F804: _strlen,
            0x2A8: _memcpy}   # second memcpy(dst, src, n), confirmed from the ROM dump (doc 14 section 12); 26 callers


class Result:
    def __init__(self):
        self.ret = None            # r0 at return
        self.ret1 = None           # r1 at return
        self.calls = []            # (addr, (r0..r3), extra) for every stubbed / ROM call, in order
        self.periph = []           # ("R"/"W", addr, size, value)
        self.fault = None          # text when the run did not return normally
        self.steps = 0
        self.ram_writes = {}       # addr -> final byte, outside the stack area

    def called(self, addr):
        return [c for c in self.calls if c[0] == addr]

    def __repr__(self):
        return f"<ret={self.ret} fault={self.fault} calls={len(self.calls)} writes={len(self.ram_writes)}>"


class Emu:
    def __init__(self, image, init=True):
        """image: the full OTA file (wrapper + header + payload)."""
        self.uc = uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M0)
        uc.mem_map(0, ROM_END)
        uc.mem_map(RAM, RAM_SIZE)
        uc.mem_map(FLASH, FLASH_SIZE)
        uc.mem_map(PERIPH, PERIPH_SIZE)
        uc.mem_map(SCS, SCS_SIZE)
        uc.mem_write(FLASH, b"\xff" * FLASH_SIZE)
        body = image[0x50:]
        uc.mem_write(0x826000, body)
        self.image_end = 0x826000 + len(body)
        self.stubs = {}
        self.res = None
        self.rom_default = 0
        uc.hook_add(UC_HOOK_CODE, self._rom_hook, begin=0, end=ROM_END - 1)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._ram_write, begin=RAM, end=RAM + RAM_SIZE - 1)
        uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self._periph, begin=PERIPH, end=PERIPH + PERIPH_SIZE - 1)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._flash_write, begin=FLASH, end=FLASH + FLASH_SIZE - 1)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)
        uc.hook_add(UC_HOOK_INTR, self._intr)
        self._stub_hooks = {}
        if init:
            r = self.call(0x826450)                     # the image's own .data copy + .bss clear
            assert r.fault is None, r.fault
        self.snapshot = self.uc.mem_read(RAM, RAM_SIZE)

    # ---- helpers usable from stubs
    def r(self, i):
        return self.uc.reg_read(REGS[i])

    def mem_read(self, a, n):
        return bytes(self.uc.mem_read(a, n))

    def mem_write(self, a, b):
        self.uc.mem_write(a, bytes(b))

    def u8(self, a):
        return self.mem_read(a, 1)[0]

    def u16(self, a):
        return struct.unpack("<H", self.mem_read(a, 2))[0]

    def u32(self, a):
        return struct.unpack("<I", self.mem_read(a, 4))[0]

    def w8(self, a, v):
        self.mem_write(a, bytes([v & 0xFF]))

    def w16(self, a, v):
        self.mem_write(a, struct.pack("<H", v & 0xFFFF))

    def w32(self, a, v):
        self.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

    def fault(self, text):
        if self.res is not None and self.res.fault is None:
            self.res.fault = text
        self.uc.emu_stop()

    def reset_ram(self):
        self.uc.mem_write(RAM, bytes(self.snapshot))

    # ---- hooks
    def _return(self, value, value1=None):
        uc = self.uc
        if value is not None:
            uc.reg_write(UC_ARM_REG_R0, value & 0xFFFFFFFF)
        if value1 is not None:
            uc.reg_write(UC_ARM_REG_R1, value1 & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR) | 1)

    def _log_call(self, addr):
        args = tuple(self.r(i) for i in range(4))
        extra = {}
        for i, v in enumerate(args):        # dereference pointers into RAM so pointer args compare by content
            if RAM <= v < RAM + RAM_SIZE - 16:
                extra[i] = self.mem_read(v, 16)
        self.res.calls.append((addr, args, extra))

    def _rom_hook(self, uc, addr, size, _):
        if addr == RET:
            uc.emu_stop()
            return
        self._log_call(addr)
        fn = ROM_LIBC.get(addr) or self.stubs.get(addr)
        try:
            v = fn(self) if fn else self.rom_default
        except UcError as ex:                  # e.g. ROM memcpy from an unmapped address = bus fault on the ring
            self.fault(f"ROM 0x{addr:x}: {ex} (r0={self.r(0):#x} r1={self.r(1):#x} r2={self.r(2):#x})")
            return
        if isinstance(v, tuple):
            self._return(*v)
        else:
            self._return(0 if v is None else v)

    def _stub_hook(self, uc, addr, size, _):
        fn = self.stubs.get(addr)
        if fn is None:
            return
        self._log_call(addr)
        v = fn(self)
        if v == "run":                      # log only, let the real code run
            return
        if isinstance(v, tuple):
            self._return(*v)
        else:
            self._return(0 if v is None else v)

    def _ram_write(self, uc, access, addr, size, value, _):
        if self.res is None or STACK_LO <= addr < SP0:
            return
        for k in range(size):
            self.res.ram_writes[addr + k] = (value >> (8 * k)) & 0xFF

    def _periph(self, uc, access, addr, size, value, _):
        if self.res is not None:
            self.res.periph.append(("W" if access == 17 else "R", addr, size, value))   # 17 = UC_MEM_WRITE

    def _flash_write(self, uc, access, addr, size, value, _):
        self.fault(f"direct store to flash 0x{addr:x}")

    def _unmapped(self, uc, access, addr, size, value, _):
        self.res.fault = f"unmapped access 0x{addr:x} (type {access}) at pc 0x{uc.reg_read(UC_ARM_REG_PC):x}"
        return False

    def _intr(self, uc, intno, _):
        self.res.fault = f"cpu exception {intno} at pc 0x{uc.reg_read(UC_ARM_REG_PC):x}"
        uc.emu_stop()

    # ---- running
    def call(self, addr, *args, stubs=None, max_steps=2_000_000):
        """Call the Thumb function at addr with up to 4 integer args. stubs: {addr: fn(emu) -> ret | (r0, r1)
        | None (0) | "run" (log only)}. ROM calls are always stubbed."""
        uc = self.uc
        self.stubs = dict(stubs or {})
        for a in self.stubs:
            if a >= ROM_END and a not in self._stub_hooks:
                self._stub_hooks[a] = uc.hook_add(UC_HOOK_CODE, self._stub_hook, begin=a, end=a)
        self.res = res = Result()
        for reg in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
                    UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
                    UC_ARM_REG_R12):
            uc.reg_write(reg, 0)
        for i, v in enumerate(args):
            uc.reg_write(REGS[i], v & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_SP, SP0)
        uc.reg_write(UC_ARM_REG_LR, RET | 1)
        try:
            uc.emu_start(addr | 1, RET, count=max_steps)
        except UcError as ex:
            if res.fault is None:
                res.fault = f"{ex} at pc 0x{uc.reg_read(UC_ARM_REG_PC):x}"
        pc = uc.reg_read(UC_ARM_REG_PC)
        if res.fault is None and pc != RET:
            res.fault = f"did not return within {max_steps} instructions (pc 0x{pc:x})"
        res.ret = uc.reg_read(UC_ARM_REG_R0)
        res.ret1 = uc.reg_read(UC_ARM_REG_R1)
        self.res = None
        return res
