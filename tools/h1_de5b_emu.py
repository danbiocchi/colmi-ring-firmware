"""h1_de5b_emu.py FW -- sandboxed checks of the DE5B raw-flash / touch-panel gate (notes: out/h1_de5b_design.md).

Every DE5B frame runs through the image's own code inside emu.py, using fakering_ota.OtaRing (de5b_rx_fragment
0x82e252 -> de5b_dispatch 0x82f0fc -> ble_tx_drain 0x82de78, replies captured at de5b_notify 0x82da78). No Bluetooth,
no ring. Only addresses, lengths and match results are printed, never flash or RAM contents. The fake flash holds the
image plus SYNTHETIC marker blocks (no real key material is ever loaded).

ROM flash read model (replaces OtaRing's plain read stub for ROM 0x8670). From the ROM dump and the RAM dump:
  ROM 0x8670(addr, len, buf) -> 0x9f52 -> hook slot 0x2017f0 = 0x205b71 (ROM patch code in RAM; RAM dump) ->
  0x205b70: off = ROM 0x9106(addr) = addr-0x1800000 if addr >= 0x1800000, addr-0x800000 if addr >= 0x800000
  (base word 0x2003e0 = 0x800000), else addr; refuse unless ROM 0x9f00: off+len (32-bit) <= flash size
  (0x9eea: word 0x201284 = 0x80000 because state byte 0x20122c = 7 >= 4). Refused -> buffer untouched, returns 0.

Checks:
  A  62 on the vendor image: wrap-around reads of the synthetic FTL / config / store blocks; refused addresses
  B  62 on the gated images: status 0 only, handler never entered, ROM read never called
  C  sweep: 256 commands x 8 payloads, vendor vs gated; only the gated commands may differ, and they must answer
     exactly like an unknown command (bc <cmd> 01 00 bf 40 00) with no flash call and no fault
  D  coverage: inside de5b_dispatch the patched instructions run only for gated commands (OTA cases never)
  E  payload-controlled addresses: commands whose flash-call address or RAM-write set changes with the payload
  plus: 60 unchecked `end`, 61 unchecked `len` (RAM copied into flash), 5a 02 unclamped TLV copy
  F  firmware update via fwupdate.py: vendor -> gated -> vendor, and restore from a gated ring = vendor ring

    python -I h1_de5b_emu.py STOCK/RT09CR2_3.00.03_260929.bin
"""
import sys, os, struct, hashlib, random, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fwbuild
from emu import RAM, RAM_SIZE, FLASH
from fakering_ota import OtaRing, BUF
from unicorn import UC_HOOK_CODE

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "patches", "drafts", "r4-de5b-raw-flash-gate.patch")
TP = os.path.join(HERE, "patches", "drafts", "r4-de5b-tp-gate.patch")
FLASH_SIZE_REAL = 0x80000                     # RAM dump word 0x201284 (512 KB part, flash ID 0x5e/0x3213)
DISPATCH = (0x82F0FC, 0x82F3FA)
PATCHED_RAW = {0x82F1A6, 0x82F26C, 0x82F2A4, 0x82F2A6}
PATCHED_TP = {0x82F206, 0x82F248, 0x82F24A, 0x82F24C, 0x82F17C}
GATE_RAW, GATE_TP = {0x60, 0x61, 0x62, 0x63}, {0x30, 0x31, 0x32, 0x33, 0x34}
OTA = {0x01, 0x02, 0x03, 0x04, 0x05, 0x07}
HANDLERS = {0x82EAAA: 0x60, 0x82EA44: 0x61, 0x82E9DC: 0x62, 0x82E9C0: 0x63, 0x82E7F0: 0x30, 0x82E92C: 0x31,
            0x82E88C: 0x32, 0x82E82E: 0x33, 0x82E7B8: 0x34}
FLASH_OPS = {0x8670: "read", 0x8600: "write", 0x81A0: "erase"}
# SYNTHETIC marker blocks (ASCII tag + address), 0x400 bytes each, so a reply can be traced to its source
MARKS = {0x800000: b"SYN-CFG-", 0x84A000: b"SYN-FTL-", 0x84B000: b"SYN-FTL-", 0x877000: b"SYN-STO-",
         0x851000: b"SYN-RAW-"}
STACK_FILL = 0xA5

fails, passes = [], 0


def check(cond, msg, detail=""):
    global passes
    if cond:
        passes += 1
        print(f"[PASS] {msg}")
    else:
        fails.append(msg)
        print(f"[FAIL] {msg} {detail}")
    return cond


STACK = (0x201000, 0x203800)                  # emulator call stack (emu.py STACK_LO..SP0)
SCRATCH = (0x218000, 0x218400)                # OtaRing's GATT write buffer BUF


def ram_diff(a, b):
    """(address, new byte) for every RAM byte that differs, outside the call stack and the GATT scratch buffer.
    Needed because emu.py's write hook does not see writes made by the Python ROM memcpy/memset stubs."""
    out = []
    for blk in range(0, len(a), 1024):
        if a[blk:blk + 1024] != b[blk:blk + 1024]:
            for i in range(blk, blk + 1024):
                ad = RAM + i
                if a[i] != b[i] and not (STACK[0] <= ad < STACK[1] or SCRATCH[0] <= ad < SCRATCH[1]):
                    out.append((ad, b[i]))
    return tuple(out)


def frame(cmd, payload=b""):
    return bytes([0xBC, cmd]) + struct.pack("<HH", len(payload), fwbuild.crc16_modbus(payload)) + payload


def status(cmd, st):
    return frame(cmd, bytes([st]))


def rom_offset(addr):                          # ROM 0x9106
    if addr >= 0x1800000:
        return addr - 0x1800000
    if addr >= 0x800000:
        return addr - 0x800000
    return addr


def rom_read_ok(addr, n):                      # ROM 0x9f00 as used by the installed read hook 0x205b70
    return (rom_offset(addr) + n) & 0xFFFFFFFF <= FLASH_SIZE_REAL


def build(fw, *patch_files):
    img, _ = fwbuild.apply_patches(fwbuild.Image(fw), [p for f in patch_files for p in fwbuild.parse_patch_file(f)])
    img.recompute()
    return img.build()


class GateRing(OtaRing):
    def __init__(self, fw):
        super().__init__(fw)
        for a, tag in MARKS.items():
            blk = b"".join(tag + struct.pack(">I", a + i) + b"\x00\x00\x00\x00" for i in range(0, 0x400, 16))
            self.flash.m[a - FLASH:a - FLASH + 0x400] = blk
        self.e.mem_write(FLASH, bytes(self.flash.m))
        self.ram0 = self.e.mem_read(RAM, RAM_SIZE)
        self.flash0 = bytes(self.flash.m)
        self.flash0_hash = self.flash_hash()
        self.reads, self.cover = [], set()
        self.e.uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, _: self.cover.add(a), begin=DISPATCH[0], end=DISPATCH[1] - 1)

    def _stubs(self, out):
        st = super()._stubs(out)
        f = self.flash

        def read(e):
            a, n, d = e.r(0), e.r(1), e.r(2)
            ok = rom_read_ok(a, n)
            self.reads.append((a, n, ok))
            if not ok:
                return 0
            o = rom_offset(a)
            e.mem_write(d, bytes(f.m[o:o + n]))
            return 1
        st[0x8670] = read
        for h in HANDLERS:
            st[h] = lambda e: "run"            # log entry only, the real handler runs
        return st

    def flash_hash(self):
        """Flash model outside the app slot 0x826000-0x849fff (which differs between images by design)."""
        m = self.flash.m
        return hashlib.sha256(bytes(m[:0x26000]) + bytes(m[0x4A000:])).hexdigest()[:16]

    def reset(self):
        self.e.mem_write(RAM, self.ram0)
        self.flash.m = bytearray(self.flash0)
        self.e.mem_write(FLASH, self.flash0)
        self.reads, self.cover = [], set()

    def request(self, cmd, payload, stack_fill=False, max_steps=3_000_000):
        self.reset()
        e, out = self.e, []
        st = self._stubs(out)
        fr = frame(cmd, payload)
        calls, faults = [], []
        for i in range(0, len(fr), 180):          # fwupdate.py writes at most 180 bytes per GATT write
            piece = fr[i:i + 180]
            e.mem_write(BUF, piece)
            r = e.call(0x82E252, BUF, len(piece), stubs=st)
            calls += r.calls
            if r.fault:
                faults.append(r.fault)
                break
        posted = e.u8(0x20B7A9)
        writes = {}
        if posted and not faults:
            if stack_fill:                          # make an unfilled reply buffer recognisable
                e.mem_write(0x203000, bytes([STACK_FILL]) * 0x800)
            r = e.call(0x82F0FC, stubs=st, max_steps=max_steps)
            calls += r.calls
            writes = r.ram_writes
            if r.fault:
                faults.append(r.fault)
            r2 = e.call(0x82DE78, stubs=st)
            calls += r2.calls
            if r2.fault:
                faults.append(r2.fault)
        ram = ram_diff(self.ram0, e.mem_read(RAM, RAM_SIZE))
        flash_calls = [(FLASH_OPS[c[0]], c[1][0] if c[0] != 0x81A0 else c[1][1], c[1][1] if c[0] != 0x81A0 else None)
                       for c in calls if c[0] in FLASH_OPS]
        return {"posted": bool(posted), "replies": out, "calls": [(c[0], c[1], tuple(sorted(c[2].items())))
                                                                   for c in calls if c[0] != 0x82DA78],
                "flash_calls": flash_calls, "writes": writes, "ram": ram, "faults": faults,
                "flash": self.flash_hash(), "reads": list(self.reads),
                "handlers": sorted({HANDLERS[c[0]] for c in calls if c[0] in HANDLERS}),
                "cover": set(self.cover)}


def payload_of(reps):
    """DE5B notifications -> concatenated frame payloads. A frame's first chunk carries the 6-byte header; the
    following chunks are raw payload bytes until the declared length is reached."""
    data, need = b"", 0
    for r in reps:
        if need == 0:
            assert len(r) >= 6 and r[0] == 0xBC, "chunk without header where a frame should start"
            need = struct.unpack_from("<H", r, 2)[0]
            r = r[6:]
        data += r[:need]
        need -= len(r[:need])
    assert need == 0, "truncated frame"
    return data


def t_wrap(rv, rg_raw, rg_all):
    print("\n== A/B: DE5B 62 [offset LE32][len LE32], addr = 0x850000 + offset (32-bit)")
    cases = [("in window: 0x851000 (synthetic RAW block)", 0x1000, 0x40, 0x851000, b"SYN-RAW-"),
             ("store: offset 0x27000 -> 0x877000 (SpO2 store, synthetic)", 0x27000, 0x40, 0x877000, b"SYN-STO-"),
             ("FTL: offset 0xffffa000 -> 0x84a000 (wraps, synthetic)", 0xFFFFA000, 0x40, 0x84A000, b"SYN-FTL-"),
             ("FTL page 0x84b000 (pairing keys on a real ring), 1024 bytes", 0xFFFFB000, 0x400, 0x84B000, b"SYN-FTL-"),
             ("config: offset 0xfffb0000 -> 0x800000 (synthetic)", 0xFFFB0000, 0x40, 0x800000, b"SYN-CFG-"),
             ("low window: offset 0xff7b0000 -> addr 0x0 = flash offset 0", 0xFF7B0000, 0x40, 0x0, b"SYN-CFG-"),
             ("alias: offset 0x00fb0000 -> addr 0x1800000 = flash offset 0", 0x00FB0000, 0x40, 0x1800000, b"SYN-CFG-")]
    for label, off, n, want_addr, tag in cases:
        o = rv.request(0x62, struct.pack("<II", off, n))
        data = payload_of(o["replies"])
        exp = rv.flash.read(0x800000 + rom_offset(want_addr), n)
        ok = (o["handlers"] == [0x62] and o["reads"] == [(want_addr, n, True)] and data == exp
              and data[:8] == tag and not o["faults"])
        check(ok, f"vendor 62 {label}: ROM read called with addr 0x{want_addr:x} len {n}, reply {len(data)} bytes "
                  f"= flash model at that address", f"reads={[(hex(a), b, c) for a, b, c in o['reads']]} len={len(data)}")
    # refused by the ROM read hook: RAM / outside the 512 KB part / crossing the end
    for label, off, n, addr in [("RAM 0x200000 (offset 0xff9b0000)", 0xFF9B0000, 0x40, 0x200000),
                                ("past the part: 0x880000 (offset 0x30000)", 0x30000, 0x40, 0x880000),
                                ("crossing the end: 0x87fff0 + 0x20", 0x2FFF0, 0x20, 0x87FFF0)]:
        o = rv.request(0x62, struct.pack("<II", off, n), stack_fill=True)
        data = payload_of(o["replies"])
        check(o["reads"] == [(addr, n, False)] and len(data) == n and data == bytes([STACK_FILL]) * n,
              f"vendor 62 {label}: the ROM hook refuses (model), but the handler still replies {n} bytes of its "
              f"unfilled stack buffer (all {STACK_FILL:#x} fill bytes here)", f"len={len(data)}")
    o = rv.request(0x62, struct.pack("<II", 0, 0x401))
    check(o["replies"] == [status(0x62, 2)] and not o["reads"], "vendor 62 len 0x401: status 2, no read (len <= 1024)")
    # gated images
    for name, rg in (("raw-flash gate", rg_raw), ("raw-flash + TP gate", rg_all)):
        allok = True
        for off, n in [(0xFFFFA000, 0x40), (0xFFFFB000, 0x400), (0x1000, 0x40), (0xFF9B0000, 0x40), (0, 0x401)]:
            o = rg.request(0x62, struct.pack("<II", off, n), stack_fill=True)
            allok &= (o["replies"] == [status(0x62, 0)] and not o["reads"] and not o["handlers"] and not o["faults"]
                      and not o["flash_calls"])
        check(allok, f"{name}: every 62 request (FTL, 1 KB, window, RAM, oversize) answers bc 62 01 00 bf 40 00; "
                     f"handler 0x82e9dc never entered, ROM read never called")


def payloads(cmd):
    rnd = random.Random(0x5B00 + cmd)
    return [b"",
            bytes(8),
            struct.pack("<II", 0x1000, 0x20) + bytes(range(0x20)),      # 60 no-op range, 61 write/62 read at 0x851000
            struct.pack("<II", 0x0, 0x1010),                              # 60 erase 0x850000 + 0x851000
            struct.pack("<II", 0xFFFFA000, 0x40),                         # 62 FTL by wrap-around
            bytes([1]) + struct.pack("<I", 0x3C06) + bytes(4) + bytes([0x1D]) + b"RT08_TP_FILE_0x1FD4_250106_01",
            bytes([1]) + bytes(8) + bytes([0xFF]) + bytes([0xC3]) * 0xFF,  # 31 name length 255
            bytes(rnd.randrange(256) for _ in range(16))]


def outcome(o):
    return {k: v for k, v in o.items() if k not in ("cover",)}


def t_sweep(rv, gated):
    print("\n== C: sweep, 256 commands x 8 payloads, vendor vs gated")
    res = {}
    t0 = time.time()
    for name, rg, gset, patched in gated:
        diffs, bad, cov_bad, n = set(), [], [], 0
        for cmd in range(256):
            for i, p in enumerate(payloads(cmd)):
                ov = rv.request(cmd, p)
                og = rg.request(cmd, p)
                n += 1
                res.setdefault((cmd, i), ov)
                if cmd not in gset:
                    if outcome(ov) != outcome(og):
                        bad.append((cmd, i))
                    if ov["cover"] & patched or og["cover"] != ov["cover"]:
                        cov_bad.append((cmd, i))
                    continue
                if outcome(ov) != outcome(og):
                    diffs.add(cmd)
                ok = (og["replies"] == [status(cmd, 0)] and not og["flash_calls"] and not og["handlers"]
                      and not og["faults"] and og["flash"] == rg.flash0_hash)
                if not ok:
                    bad.append((cmd, i))
        check(not bad, f"{name}: {n} frames; every non-gated command behaves identically (replies, every call with its "
                       f"arguments, RAM writes, faults, flash state); every gated command answers bc <cmd> 01 00 bf 40 00 "
                       f"with no flash call, no handler, no fault", f"bad={[(hex(c), i) for c, i in bad[:10]]}")
        check(not cov_bad, f"{name}: for all {256 - len(gset)} non-gated commands (incl. OTA 01-05/07) no patched "
                           f"instruction runs in de5b_dispatch, and the executed instruction set is unchanged",
              f"{[(hex(c), i) for c, i in cov_bad[:10]]}")
        print(f"   gated commands whose outcome changed for at least one payload: {sorted(hex(c) for c in diffs)}")
    print(f"   ({time.time() - t0:.0f} s)")
    return res


def t_vendor_facts(res, rv):
    print("\n== vendor behaviour of the gated commands (sweep results)")
    o = res[(0x60, 3)]
    check([c[:2] for c in o["flash_calls"]] == [("erase", 0x850000), ("erase", 0x851000)]
          and o["replies"] == [status(0x60, 0)], "vendor 60 [0][0x1010]: erases 0x850000 and 0x851000, status 0")
    o = res[(0x61, 2)]
    check(("erase", 0x851000, None) in o["flash_calls"] and ("write", 0x851000, 0x20) in o["flash_calls"]
          and o["replies"] == [status(0x61, 0)], "vendor 61 [0x1000][0x20][data]: erases 0x851000, writes 32 bytes there")
    o = res[(0x61, 4)]
    check(not o["flash_calls"] and o["replies"] == [], "vendor 61 offset 0xffffa000: refused (offset < 0x20000 check), "
                                                       "no reply at all")
    o = res[(0x60, 4)]
    check(not o["flash_calls"] and o["replies"] == [], "vendor 60 start 0xffffa000: refused, no reply at all")
    o = res[(0x63, 0)]
    check(len(o["replies"]) == 1 and len(payload_of(o["replies"])) == 28 and not o["flash_calls"],
          "vendor 63: 28-byte layout table from flash 0x8458f4 (image data), no flash call")
    o = res[(0x31, 6)]
    over = sorted(a for a, v in o["ram"] if 0x20B7E8 <= a < 0x20BBE8 and v == 0xC3)
    cp = [c for c in o["calls"] if c[0] == 0x3F848 and c[1][0] == 0x20B7C6]
    check(o["replies"] == [status(0x31, 2)] and len(over) == 0xFF - 0x22 and cp and cp[0][1][2] == 0xFF,
          f"vendor 31 with name length 255: status 2, but the copy already wrote {len(over)} bytes past the 0x22-byte "
          f"name field (0x20b7e8..0x{(max(over) if over else 0):x}, inside the dead queue de5b_evt_queue 0x20b7e8)")
    o = res[(0x30, 0)]
    check(o["replies"] == [status(0x30, 0)], "vendor 30: status 0 (no touch panel), the same frame the gate sends")
    for cmd, i in ((0x32, 2), (0x33, 0)):
        o = res[(cmd, i)]
        check(o["replies"] == [status(cmd, 3)] and not o["flash_calls"], f"vendor {cmd:02x}: status 3 (TP state != 1), "
                                                                          f"no flash call")


def t_more(rv, rg):
    print("\n== more vendor raw-flash behaviour (addresses only), and the same frames on the gated image")
    frames = []
    o = rv.request(0x60, struct.pack("<II", 0x1F000, 0x30000))
    er = [a for k, a, _ in o["flash_calls"] if k == "erase"]
    check(len(er) == 17 and er[0] == 0x86F000 and er[-1] == 0x87F000 and o["replies"] == [status(0x60, 0)],
          "vendor 60 [0x1f000][0x30000]: `end` is unchecked, 17 sector erases 0x86f000..0x87f000 (history stores "
          "0x874000-0x87dfff included), status 0")
    frames.append((0x60, struct.pack("<II", 0x1F000, 0x30000)))
    o = rv.request(0x61, struct.pack("<II", 0x10000, 0x1000) + bytes(8))
    w = [c[1][:3] for c in o["calls"] if c[0] == 0x8600]
    fl, ram = rv.flash.read(0x860000, 0x1000), rv.e.mem_read(0x20B1B0, 0x1000)
    diff = [0x20B1B0 + i for i in range(0x1000) if fl[i] != ram[i]]
    check(w == [(0x860000, 0x1000, 0x20B1B0)] and diff == [0x20B7A9],
          "vendor 61 [0x10000][len 0x1000] with only 8 data bytes: `len` is not checked against the payload; ROM "
          "write(0x860000, 0x1000, src 0x20b1b0) copies RAM past the payload into flash (flash equals RAM "
          "0x20b1b0..0x20c1af except the mailbox byte 0x20b7a9 cleared afterwards)")
    frames.append((0x61, struct.pack("<II", 0x10000, 0x1000) + bytes(8)))
    o = rv.request(0x61, struct.pack("<II", 0x10000, 0x12345) + bytes(8))
    w = [c[1][:3] for c in o["calls"] if c[0] == 0x8600]
    check(w == [(0x860000, 0x2345, 0x20B1B0)], "vendor 61 len 0x12345: the write length is cut to 16 bits "
                                               "(uxth in flash_write 0x8296d8), so one request copies at most 0xffff "
                                               "bytes, RAM 0x20b1b0..0x21b1ae")
    frames.append((0x61, struct.pack("<II", 0x10000, 0xFFFF) + bytes(8)))
    o = rv.request(0x5A, bytes([2, 1, 1, 0x60]) + bytes([0x5C]) * 0x60)
    cp = [c[1][:3] for c in o["calls"] if c[0] == 0x3F848 and c[1][0] == 0x208A56]
    hit = sorted(a for a, v in o["ram"] if 0x208A84 <= a < 0x208AB6 and v == 0x5C)
    check(cp == [(0x208A56, 0x20B1AC, 0x60)] and len(hit) == 0x32,
          "vendor 5a 02 TLV 1 (adv name, 24-byte field 0x208a56) with length 0x60: copied unclamped, 50 bytes land in "
          "the persistent settings block 0x208a84 (doc 07 section 12 verifier note); fixed address, not gated here")
    allok = True
    for cmd, pl in frames:
        og = rg.request(cmd, pl)
        allok &= og["replies"] == [status(cmd, 0)] and not og["flash_calls"] and not og["handlers"] and not og["faults"]
    check(allok, "gated image: the 60 / 61 frames above answer status 0 with no erase, no write, no handler")


def t_addr_control(rv):
    print("\n== E: payload-controlled addresses (vendor image), pairs that differ only in an address-like field")
    pairs = [("LE32 at payload[0:4]", lambda a: struct.pack("<II", a, 0x20) + bytes(0x20)),
             ("LE32 at payload[1:5]", lambda a: bytes([1]) + struct.pack("<II", a, 0x20) + bytes(0x20)),
             ("LE32 at payload[4:8]", lambda a: struct.pack("<II", 0x10, a) + bytes(0x20))]
    found = {}
    for cmd in range(256):
        for label, mk in pairs:
            oa, ob = rv.request(cmd, mk(0x1000)), rv.request(cmd, mk(0x2000))
            fa = [(k, a) for k, a, _ in oa["flash_calls"]]
            fb = [(k, a) for k, a, _ in ob["flash_calls"]]
            wa, wb = {a for a, _ in oa["ram"]}, {a for a, _ in ob["ram"]}
            if fa != fb:
                fmt = lambda l: [(k, hex(a)) for k, a in l[:3]]
                found.setdefault(cmd, []).append(f"flash address follows {label}: {fmt(fa)} vs {fmt(fb)}")
            elif wa != wb:
                d = sorted(wa ^ wb)
                found.setdefault(cmd, []).append(f"RAM-write set follows {label}: {len(d)} addresses differ, "
                                                 f"0x{d[0]:x}..0x{d[-1]:x}")
    for cmd in sorted(found):
        for line in found[cmd]:
            print(f"   {cmd:02x}: {line}")
    print(f"   commands with payload-dependent flash addresses or RAM-write sets: {sorted(hex(c) for c in found)}")
    return found


def t_update(fwpath, both):
    """End to end through fwupdate.py's own code (as test_fwupdate.py does): the way back from the gated image, and
    the gated image going on."""
    import asyncio, tempfile, types
    import fwupdate as U
    print("\n== F: firmware update through fwupdate.py + fakering_ota (OtaRing, plain ROM read stub)")
    tmp = tempfile.mkdtemp(prefix="h1-de5b-")
    gpath = os.path.join(tmp, "gated.bin")
    open(gpath, "wb").write(both)
    quiet = lambda *a, **k: None
    args = lambda img: types.SimpleNamespace(image=img, address=None, emu="x", expect_sha=None, dry_run=False, settle=0)

    def installed(ring, path):
        body = bytearray(open(path, "rb").read()[0x50:])
        body[2] &= 0x7F
        return ring.flash.read(0x826000, len(body)) == bytes(body)
    fw = open(fwpath, "rb").read()
    traces = {}
    for name, start in (("vendor", fw), ("gated", both)):
        ring = OtaRing(start)
        m = asyncio.run(U.run(args(fwpath), ring, quiet))
        ok = bool(m.get("finished_05")) and "stopped" not in m and installed(ring, fwpath)
        traces[name] = (ok, ring.received, ring.replies, ring.boots, m.get("after"))
    check(traces["gated"][0] and traces["gated"][1:] == traces["vendor"][1:],
          f"restore: a ring running the gated image takes the vendor image back; frames ({len(traces['gated'][1])}), "
          f"reply count, boot log and DIS after the reboot identical to a vendor-running ring")
    ring = OtaRing(fw)
    m = asyncio.run(U.run(args(gpath), ring, quiet))
    check(m.get("finished_05") and "stopped" not in m and installed(ring, gpath)
          and ring.boots == [["erased", "copied", "boot app"]],
          "install: the vendor OTA code installs the gated image (ROM digest model accepts it, app boots)")
    m = asyncio.run(U.run(args(fwpath), ring, quiet))
    check(m.get("finished_05") and "stopped" not in m and installed(ring, fwpath),
          "and from there the vendor image goes back on (the installed gated app's own OTA code)")


def main():
    fw = open(sys.argv[1], "rb").read()
    raw = build(fw, RAW)
    both = build(fw, RAW, TP)
    print(f"vendor sha256 {hashlib.sha256(fw).hexdigest()[:16]}..  raw-gate {hashlib.sha256(raw).hexdigest()[:16]}..  "
          f"raw+tp {hashlib.sha256(both).hexdigest()[:16]}..")
    rv, rg_raw, rg_all = GateRing(fw), GateRing(raw), GateRing(both)
    t_wrap(rv, rg_raw, rg_all)
    check(rv.ram0 == rg_raw.ram0 == rg_all.ram0, "start RAM (image .data init + fake-ring setup) identical in all 3 images")
    res = t_sweep(rv, [("raw-flash gate", rg_raw, GATE_RAW, PATCHED_RAW),
                       ("raw-flash + TP gate", rg_all, GATE_RAW | GATE_TP, PATCHED_RAW | PATCHED_TP)])
    t_vendor_facts(res, rv)
    t_more(rv, rg_all)
    t_addr_control(rv)
    t_update(sys.argv[1], both)
    print(f"\n{passes} passed, {len(fails)} failed")
    print("RESULT:", "PASS" if not fails else "FAIL")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main()
