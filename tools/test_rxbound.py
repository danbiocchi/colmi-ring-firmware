"""test_rxbound.py FW [IMG] -- offline tests of the DE5B receive / OTA 03 bound (h1_rx_bound.s +
patches/drafts/h1-de5b-rx-bound.patch) on its own image step u1 (vendor + that change only, build_h1.py --variant u1).
No ring, no Bluetooth: firmware code runs only inside emu.py, through h1_de5b_emu.GateRing / fakering_ota.OtaRing (the
image's own de5b_rx_fragment 0x82e252, de5b_dispatch 0x82f0fc and OTA handlers). Flash secrets are the SYNTHETIC
marker blocks of h1_de5b_emu (no real key bytes are ever loaded); only addresses, counts and match results are printed.

    python -I test_rxbound.py STOCK/RT09CR2_3.00.03_260929.bin

IMG defaults to out/test-images/RT09CR2_3.00.03_260929-u1-rxbound.bin; it must be byte-identical to the in-memory
build_h1.build(fw, "u1") (if it does not exist, a temp copy of the in-memory build is used).

  s  static: every build_h1 check of the u1 build (capstone verification of the rx blob, hook lines, diff)
  x  adversarial, vendor vs IMG (each vendor run is the positive control that the frame really does the damage):
     X1 one 02 frame (len 0x504) + trailing bytes overwrites ota_status_cb -> the 02 handler calls that pointer
     X2 trailing bytes forge the OTA counters -> the next 03 chunk erases + writes the FTL page 0x84b000
     X3 declared len 0xffff -> state stays 1 -> 52 KB appended past the buffer
     X4 declared len > 0x504, then a valid frame: the vendor swallows it, IMG answers it
     X5 a frame with trailing padding: IMG keeps exactly `len` bytes (mailbox length = len, no byte past rx_buf)
     X6 OTA counters forged directly in RAM (any other route): 03 to the FTL, the OEM config, the app header and
        history 0x872000 is refused (status 1, no flash call, state kept); the temp-bank end is allowed exactly;
        a 0-byte chunk once the bank is full (written 0x24000) is refused
     X7 first 03 chunk shorter than the 0x50-byte wrapper (vendor: ~4 GB memcpy, emulator length-underflow fault)
     X8 legitimate frames (exact length, 0..0x504 bytes, one or many GATT writes) and junk writes: identical
  w  DE5B sweep, vendor vs IMG: 256 commands x 12 payloads (with long multi-write payloads), stack pre-filled with a
     marker: every outcome identical (replies, calls + args, RAM, flash, faults)
  u  fwupdate.py + fakering_ota: the vendor OTA code installs IMG; IMG's own OTA code (the patched path) restores the
     vendor image; restore from IMG = restore from vendor, frame for frame; and IMG goes on again.
test_hardening.py part g runs the same x checks on h1.
"""
import sys, os, struct, hashlib, tempfile, shutil, time, types, asyncio
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fwbuild
import build_h1
import h1_de5b_emu as D
from fakering_ota import BUF
from emu import RAM, RAM_SIZE

RX_STATE, RX_BUF, RX_END = 0x20A67C, 0x20A684, 0x20AB88        # rx state, buffer 0x504 bytes, OTA block after it
OTA, OTA_CB, OTA_CB_INIT = 0x20AB8C, 0x20ABA0, 0x82E09D         # OTA block, ota_status_cb and its start value
MBOX, MBOX_BUF = 0x20B7A8, 0x20B1A8                            # mailbox (+1 cmd, +0x0c len), payload buffer
TEMP, TEMP_SIZE = 0x84E000, 0x24000
MARKER = 0x82A928            # any function address; called through a forged ota_status_cb only (stubbed here)
WATCH_LO, WATCH_HI = RX_END, 0x218000                          # RAM after rx_buf, up to the GATT scratch buffer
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


def raw_frame(cmd, payload, declared=None, crc_over=None):
    """bc <cmd> <len LE16> <crc16 LE16> payload; declared / crc_over make malformed frames."""
    n = len(payload) if declared is None else declared
    c = fwbuild.crc16_modbus(payload if crc_over is None else crc_over)
    return bytes([0xBC, cmd]) + struct.pack("<HH", n & 0xFFFF, c) + payload


class Session:
    """A GateRing (image's own DE5B code, synthetic flash markers) whose RAM and flash persist between writes."""

    def __init__(self, img):
        self.g = D.GateRing(img)
        self.g.reset()
        self.e = self.g.e
        self.hit = []

    def stubs(self, out):
        st = self.g._stubs(out)
        st[MARKER] = lambda e: (self.hit.append((e.r(0), e.r(1))), 0)[1]
        return st

    def send(self, raw, piece=180, dispatch=True):
        """GATT writes of <= piece bytes through de5b_rx_fragment; a posted frame is dispatched and drained."""
        e, out, calls, faults = self.e, [], [], []
        st = self.stubs(out)
        for i in range(0, len(raw), piece):
            e.mem_write(BUF, raw[i:i + piece])
            r = e.call(0x82E252, BUF, len(raw[i:i + piece]), stubs=st)
            calls += r.calls
            if r.fault:
                faults.append(("rx", r.fault))
                break
        posted = e.u8(MBOX + 1)
        mlen = e.u16(MBOX + 0x0C)
        if posted and dispatch and not faults:
            r = e.call(0x82F0FC, stubs=st, max_steps=3_000_000)
            calls += r.calls
            if r.fault:
                faults.append(("dispatch", r.fault))
            r2 = e.call(0x82DE78, stubs=st)
            calls += r2.calls
            if r2.fault:
                faults.append(("drain", r2.fault))
        fl = [(D.FLASH_OPS[c[0]], c[1][1] if c[0] == 0x81A0 else c[1][0]) for c in calls if c[0] in D.FLASH_OPS]
        return {"replies": out, "faults": faults, "flash": fl, "posted": posted, "mbox_len": mlen,
                "calls": [(c[0], c[1]) for c in calls if c[0] != 0x82DA78]}

    def ram(self, lo, hi):
        return self.e.mem_read(lo, hi - lo)

    def forge_ota(self, written, size=0xFFFFFFFF, last_seq=5):
        """OTA block as if forged by some write primitive: type 4, state 3 (receiving), last_seq, size, written."""
        e = self.e
        e.w8(OTA, 4)
        e.w8(OTA + 1, 3)
        e.w16(OTA + 6, last_seq)
        e.w32(OTA + 8, size)
        e.w32(OTA + 0x0C, written)


def status(cmd, st):
    return D.status(cmd, st)


# ------------------------------------------------------------------------------------------------ x: adversarial
def adversarial(fw, img, label, check=check):
    print(f"\n== x: adversarial DE5B receive / OTA 03 frames, vendor vs {label}")
    L = 0x504
    body = bytes(L)

    # X1 ------------------------------------------------------------------------------------------------
    extra = bytes(OTA_CB - RX_END) + struct.pack("<I", MARKER | 1)
    res = {}
    for name, im in (("vendor", fw), (label, img)):
        s = Session(im)
        blk0 = s.ram(RX_END, OTA_CB + 4)
        o = s.send(raw_frame(0x02, body + extra, declared=L, crc_over=body))
        res[name] = (s.hit, s.e.u32(OTA_CB), s.ram(RX_END, OTA_CB + 4) == blk0, o)
    v, h = res["vendor"], res[label]
    check(v[0] and v[1] == MARKER | 1 and not h[0] and h[1] == OTA_CB_INIT and h[2] and not h[3]["faults"]
          and h[3]["replies"] == [status(0x02, 1)],
          f"X1 02 frame len 0x504 + {len(extra)} trailing bytes: vendor overwrites ota_status_cb and the 02 handler "
          f"calls the forged pointer {MARKER | 1:#x} (r0, r1 = {v[0][:1]}); {label}: the OTA block 0x20ab88..0x20aba3 is "
          f"unchanged, the real callback answers status 1 (len != 9)", f"{label} hit={h[0]} cb={h[1]:#x} {h[3]}")

    # X2 ------------------------------------------------------------------------------------------------
    target = 0x84B000
    forged = bytearray(OTA_CB - RX_END)
    forged[0x04], forged[0x05] = 4, 3
    forged[0x0A:0x0C] = struct.pack("<H", 5)
    forged[0x0C:0x10] = struct.pack("<I", 0xFFFFFFFF)
    forged[0x10:0x14] = struct.pack("<I", (target - TEMP) & 0xFFFFFFFF)
    res = {}
    for name, im in (("vendor", fw), (label, img)):
        s = Session(im)
        before = s.g.flash.read(target, 0x1000)
        s.send(raw_frame(0x13, body + bytes(forged), declared=L, crc_over=body))
        o = s.send(raw_frame(0x03, struct.pack("<H", 6) + b"OVERWRITTEN-BY-03" * 2))
        res[name] = (o, s.g.flash.read(target, 0x1000) == before)
    v, h = res["vendor"], res[label]
    check(("erase", target) in v[0]["flash"] and ("write", target) in v[0]["flash"] and not v[1]
          and not h[0]["flash"] and h[1] and h[0]["replies"] == [status(0x03, 3)] and not h[0]["faults"],
          f"X2 13 frame len 0x504 + 24 trailing bytes forging the OTA counters, then 03 seq 6: vendor erases and writes "
          f"the FTL page {target:#x} ({v[0]['flash']}); {label}: nothing forged, 03 answers status 3 (not receiving), "
          f"no flash call, page unchanged", f"{label} {h[0]}")

    # X3 ------------------------------------------------------------------------------------------------
    tag = b"OVERFLOW"
    res = {}
    for name, im in (("vendor", fw), (label, img)):
        s = Session(im)
        o = s.send(raw_frame(0x11, tag * 20, declared=0xFFFF)[:180])
        st1 = s.e.u8(RX_STATE)
        snap = s.ram(WATCH_LO, WATCH_HI)
        for _ in range(300):                     # 300 x 174 bytes (below the emulator's GATT scratch 0x218000)
            s.send(tag * 21 + tag[:6], dispatch=False)
        after = s.ram(WATCH_LO, WATCH_HI)
        far = max((i for i in range(0, len(after), 8) if after[i:i + 8] == tag), default=-1)
        res[name] = (o, st1, snap == after, WATCH_LO + far + 8 if far >= 0 else None)
    v, h = res["vendor"], res[label]
    check(v[1] == 1 and v[3] and v[3] > 0x210000 and h[1] == 0 and h[2] and h[0]["replies"] == v[0]["replies"]
          and h[0]["replies"] == [status(0x02, 2)],
          f"X3 first fragment declares 0xffff: both send the vendor's status frame bc 02 .. 02; vendor stays in state 1 "
          f"and the next 52200 bytes reach {v[3]:#x}; {label}: state 0 at once, RAM 0x20ab88..0x217fff unchanged "
          f"by the following writes", f"{label} state={h[1]} same={h[2]} reach={h[3]}")

    # X4 ------------------------------------------------------------------------------------------------
    res = {}
    for name, im in (("vendor", fw), (label, img)):
        s = Session(im)
        o1 = s.send(raw_frame(0x64, bytes(16), declared=0x600))
        o2 = s.send(raw_frame(0x07, b""))
        res[name] = (o1, o2)
    v, h = res["vendor"], res[label]
    check(v[1]["replies"] == [] and h[0]["replies"] == v[0]["replies"] and len(h[1]["replies"]) == 1
          and h[1]["replies"][0][:2] == b"\xbc\x07" and not h[1]["faults"],
          f"X4 a frame declaring 0x600 bytes, then a valid 07: both answer the first with the vendor's status frame; the "
          f"vendor appends the 07 to the dead frame and never answers it; {label} answers 07 normally",
          f"vendor {v[1]['replies']} {label} {h[1]}")

    # X5 ------------------------------------------------------------------------------------------------
    res = {}
    for name, im in (("vendor", fw), (label, img)):
        out = []
        for n, pad in ((0x300, 0x40), (L, 180 - (L + 6) % 180)):   # 2nd: the last 180-byte write is full
            s = Session(im)
            pl = bytes((i * 7 + 1) & 0x7F for i in range(n))
            # RAM that must not change: from the end of rx_buf to the mailbox buffer (OTA block, TX ring), and the
            # mailbox buffer after the frame's len bytes (the mailbox itself legitimately receives the frame)
            snap = s.ram(RX_END, MBOX_BUF) + s.ram(MBOX_BUF + n, MBOX)
            o = s.send(raw_frame(0x64, pl + b"\xee" * pad, declared=n, crc_over=pl), dispatch=False)
            out.append((n, pad, o["mbox_len"], s.ram(RX_END, MBOX_BUF) + s.ram(MBOX_BUF + n, MBOX) == snap,
                        s.ram(MBOX_BUF, MBOX_BUF + n) == pl, o["faults"]))
        res[name] = out
    v, h = res["vendor"], res[label]
    check(all(x[2] == x[0] + x[1] for x in v) and not v[1][3]
          and all(x[2] == x[0] and x[4] and not x[5] for x in h) and h[1][3],
          f"X5 frames with trailing padding (0x300 + 0x40; 0x504 + {h[1][1]}, filling the last 180-byte write): vendor "
          f"mailbox length "
          f"{[hex(x[2]) for x in v]} (= len + padding) and the 0x504 frame writes past rx_buf; {label}: mailbox length = "
          f"len {[hex(x[2]) for x in h]}, payload intact, nothing after rx_buf changes", f"vendor {v} {label} {h}")

    # X6 ------------------------------------------------------------------------------------------------
    cases = [("FTL bond page 0x84b000", 0x84B000), ("OEM config 0x801000", 0x801000),
             ("app header 0x826000", 0x826000), ("history 0x872000 (just past the bank)", 0x872000)]
    data = b"FORGED-03-CHUNK-" * 4
    bad = []
    for what, t in cases:
        w = (t - TEMP) & 0xFFFFFFFF
        vs, hs = Session(fw), Session(img)
        for s in (vs, hs):
            s.forge_ota(w)
        before, fl_before = hs.ram(OTA, OTA + 0x14), hs.g.flash.read(t, 0x1000)
        vo, ho = vs.send(raw_frame(0x03, struct.pack("<H", 6) + data)), hs.send(raw_frame(0x03, struct.pack("<H", 6) + data))
        v_hit = ("write", t) in vo["flash"] and vs.g.flash.read(t, len(data)) == data
        h_ok = (ho["replies"] == [status(0x03, 1)] and not ho["flash"] and not ho["faults"]
                and hs.ram(OTA, OTA + 0x14) == before and hs.g.flash.read(t, 0x1000) == fl_before)
        if not (v_hit and h_ok):
            bad.append((what, vo["flash"], ho))
    # boundary: a chunk ending exactly at the end of the temp bank is allowed (and identical); one byte more is not
    edge = []
    for w, want in ((TEMP_SIZE - 0x40, True), (TEMP_SIZE - 0x3F, False), (0, True), (0xFFFFFFC0, False)):
        vs, hs = Session(fw), Session(img)
        for s in (vs, hs):
            s.forge_ota(w)
        vo, ho = vs.send(raw_frame(0x03, struct.pack("<H", 6) + data)), hs.send(raw_frame(0x03, struct.pack("<H", 6) + data))
        if want:
            edge.append(ho["replies"] == vo["replies"] == [status(0x03, 0)] and ho["flash"] == vo["flash"]
                        and ("write", (TEMP + w) & 0xFFFFFFFF) in ho["flash"] and hs.ram(OTA, OTA + 0x14) == vs.ram(OTA, OTA + 0x14))
        else:
            edge.append(ho["replies"] == [status(0x03, 1)] and not ho["flash"] and ("write", (TEMP + w) & 0xFFFFFFFF) in vo["flash"])
    # a 0-byte chunk at written == 0x24000 (review 2026-12-05): the vendor calls the flash writer at 0x872000 (just
    # past the bank) with length 0; IMG refuses it, because no room is left
    vs, hs = Session(fw), Session(img)
    for s in (vs, hs):
        s.forge_ota(TEMP_SIZE)
    vo, ho = vs.send(raw_frame(0x03, struct.pack("<H", 6))), hs.send(raw_frame(0x03, struct.pack("<H", 6)))
    zero_vendor = vo["flash"]
    edge.append(ho["replies"] == [status(0x03, 1)] and not ho["flash"] and not ho["faults"])
    check(not bad and all(edge),
          f"X6 OTA counters forged directly in RAM, then one 03 chunk of 64 bytes: the vendor writes the "
          f"{', '.join(w for w, _ in cases)}; {label} refuses each (status 1, no erase/write, OTA block unchanged). "
          f"Edges: written 0x23fc0 (ends exactly at 0x872000) allowed and identical to vendor, 0x23fc1 refused, 0 "
          f"allowed, 0xffffffc0 (wraps) refused, 0x24000 with a 0-byte chunk refused (vendor flash calls: {zero_vendor})",
          f"bad={bad[:2]} edge={edge}")

    # X7 ------------------------------------------------------------------------------------------------
    init = bytes([4]) + struct.pack("<IHH", 0x20000, 0, 0)          # type 4 (no hw-string check), size 0x20000
    res = {}
    for name, im in (("vendor", fw), (label, img)):
        s = Session(im)
        a = s.send(raw_frame(0x01, b""))
        b = s.send(raw_frame(0x02, init))
        c = s.send(raw_frame(0x03, struct.pack("<H", 1) + bytes.fromhex("e5c3bd81")))     # magic only: 4 data bytes
        st = (s.e.u8(OTA + 1), s.e.u16(OTA + 6), s.e.u32(OTA + 0x0C))
        s2 = Session(im)                                            # a first chunk of exactly the wrapper: allowed
        s2.send(raw_frame(0x01, b""))
        s2.send(raw_frame(0x02, init))
        d = s2.send(raw_frame(0x03, struct.pack("<H", 1) + bytes.fromhex("e5c3bd81") + bytes(0x4C)))
        res[name] = (a, b, c, st, d)
    v, h = res["vendor"], res[label]
    check(v[1]["replies"] == [status(0x02, 0)] and any("underflow" in f[1] for f in v[2]["faults"])
          and h[2]["replies"] == [status(0x03, 1)] and not h[2]["faults"] and not h[2]["flash"] and h[3] == (2, 0, 0)
          and h[4]["replies"] == v[4]["replies"] and h[4]["flash"] == v[4]["flash"] and not h[4]["faults"],
          f"X7 01, 02 (type 4), then a first 03 chunk with only the 4 magic bytes: the vendor computes 4 - 0x50 and "
          f"its memcpy faults ({v[2]['faults'][:1]}); {label} answers status 1, no copy, no flash call, OTA state 2 / "
          f"seq 0 / written 0 kept. A first chunk of exactly 0x50 bytes is identical in both", f"{label} {h[2]} {h[3]}")

    # X8 ------------------------------------------------------------------------------------------------
    rv, rh = D.GateRing(fw), D.GateRing(img)
    bad = []
    n_fr = 0
    for cmd in (0x07, 0x64, 0x11, 0x02, 0x03):
        for n in (0, 1, 9, 0xAE, 0xAF, 0x100, 0x169, 0x3FF, 0x503, 0x504):
            pl = bytes((i * 13 + cmd) & 0xFF for i in range(n))
            a, b = rv.request(cmd, pl), rh.request(cmd, pl)
            n_fr += 1
            if D.outcome(a) != D.outcome(b):
                bad.append((hex(cmd), hex(n)))
    for junk in (b"\x00" * 5, b"\xbc\x07\x00", b"\x11" * 20, b"\xbd" + bytes(40)):
        vs, hs = Session(fw), Session(img)
        r0v, r0h = vs.ram(RAM, RAM + RAM_SIZE), hs.ram(RAM, RAM + RAM_SIZE)
        vo, ho = vs.send(junk), hs.send(junk)
        dv, dh = D.ram_diff(r0v, vs.ram(RAM, RAM + RAM_SIZE)), D.ram_diff(r0h, hs.ram(RAM, RAM + RAM_SIZE))
        n_fr += 1
        if (vo["replies"], vo["calls"], dv) != (ho["replies"], ho["calls"], dh):
            bad.append(("junk", junk[:3].hex()))
    check(not bad, f"X8 {n_fr} legitimate frames (exact length 0..0x504 bytes in 1..8 GATT writes, commands 07 64 11 "
          f"02 03) and junk writes (short, not bc): identical in vendor and {label} (replies, every call with its "
          f"arguments, RAM, flash, faults)", str(bad[:6]))


# ------------------------------------------------------------------------------------------------ w: sweep
def sweep(fw, img, label):
    print(f"\n== w: DE5B sweep, vendor vs {label}, stack pre-filled with a marker")
    longp = [bytes(0x504), bytes((i * 31) & 0xFF for i in range(0x300)), bytes([0x5A]) * 0x169, bytes(range(256)) * 2]
    rv, rh = D.GateRing(fw), D.GateRing(img)
    t0 = time.time()
    bad, n = [], 0
    for cmd in range(256):
        for i, pl in enumerate(D.payloads(cmd) + longp):
            a, b = rv.request(cmd, pl, stack_fill=True), rh.request(cmd, pl, stack_fill=True)
            n += 1
            if D.outcome(a) != D.outcome(b):
                bad.append((hex(cmd), i))
    check(not bad, f"{n} frames ({time.time() - t0:.0f} s): every outcome identical in vendor and {label} (replies, "
          f"calls + args, RAM writes, flash state, faults, executed de5b_dispatch instructions)", str(bad[:8]))


# ------------------------------------------------------------------------------------------------ u: update
def update_roundtrip(fwpath, fw, imgpath, img, label, check=check):
    import fwupdate as U
    from fakering_ota import OtaRing, APP, TEMP as T
    print(f"\n== u: firmware update through fwupdate.py + fakering_ota, vendor <-> {label}")
    quiet = lambda *a, **k: None
    args = lambda p: types.SimpleNamespace(image=p, address=None, emu="x", expect_sha=None, dry_run=False, settle=0)

    class RecQueue(asyncio.Queue):
        def __init__(self):
            super().__init__()
            self.log = []

        def put_nowait(self, item):
            self.log.append(bytes(item))
            super().put_nowait(item)

    def installed(ring, path):
        body = bytearray(open(path, "rb").read()[0x50:])
        body[2] &= 0x7F
        return (ring.flash.read(APP, len(body)) == bytes(body)
                and ring.flash.read(T + 2, 2) == bytes([body[2], body[3] & 0xFE]))

    def update(ring, path):
        ring.queue = RecQueue()
        n0, f0 = len(ring.received), len(ring.faults)
        m = asyncio.run(U.run(args(path), ring, quiet))
        return m, (ring.received[n0:], ring.queue.log, ring.boots[-1] if ring.boots else None, m.get("after"),
                   ring.faults[f0:])

    ref = OtaRing(fw)
    mv, tr_v = update(ref, fwpath)
    ring = OtaRing(fw)
    m, tr_i = update(ring, imgpath)
    check(m.get("finished_05") and "stopped" not in m and installed(ring, imgpath)
          and ring.boots == [["erased", "copied", "boot app"]] and tr_i[4] == tr_v[4],
          f"install: the vendor OTA code takes {label} ({len(tr_i[0])} frames, all statuses 0), the ROM model accepts "
          f"it, the copy runs and the app boots", str(m.get("stopped")))
    # the first payload byte where IMG differs from the vendor: it must be in the code the emulated ring runs now
    site = next(o for o in range(0x450, min(len(img), len(fw))) if img[o] != fw[o]) - 0x50 + 0x826000
    o = site - 0x826000 + 0x50
    runs = ring.e.mem_read(site, 4) == img[o:o + 4] != fw[o:o + 4]
    hooked = img[0x50 + 0x82E2DE - 0x826000:][:4] != fw[0x50 + 0x82E2DE - 0x826000:][:4]
    m2, tr_r = update(ring, fwpath)
    check(runs and m2.get("finished_05") and "stopped" not in m2 and installed(ring, fwpath),
          f"restore: the ring now runs {label} (its first patched byte {site:#x} is in the emulated flash), and "
          f"{label}'s own receive / OTA code"
          + (" (rx_append on every fragment, ota03_check on every 03)" if hooked else " (vendor fragment copy, no hook)")
          + " installs the vendor image again", str(m2.get("stopped")))
    fresh = OtaRing(img)
    _, tr_f = update(fresh, fwpath)
    check(tr_r == tr_v and tr_f == tr_v,
          f"restore from {label} (after the install, and from a ring that started on {label}) = restore from vendor: "
          f"the same {len(tr_v[0])} frames received, the same {len(tr_v[1])} reply notifications byte for byte, the "
          f"same boot log, DIS after the reboot and fault log")
    m3, _ = update(ref, imgpath)
    check(m3.get("finished_05") and installed(ref, imgpath), f"and from a vendor ring restored once, {label} goes on "
          f"again (the round trip repeats)")


def main():
    fwpath = sys.argv[1]
    fw = open(fwpath, "rb").read()
    img_path = sys.argv[2] if len(sys.argv) > 2 else build_h1.U1_OUT
    res = build_h1.build(fw, "u1")
    u1 = res["image"]
    print(f"vendor sha256 {hashlib.sha256(fw).hexdigest()}")
    print(f"u1     sha256 {hashlib.sha256(u1).hexdigest()} ({len(u1)} bytes, in-memory build)")
    tmp = None
    if os.path.exists(img_path):
        check(open(img_path, "rb").read() == u1, f"{os.path.relpath(img_path, HERE)} is byte-identical to the in-memory "
                                                 f"u1 build (reproducible)")
    else:
        tmp = tempfile.mkdtemp(prefix="u1-img-")
        img_path = os.path.join(tmp, "u1.bin")
        open(img_path, "wb").write(u1)
        print("   (no built image on disk; using a temp copy of the in-memory build)")
    try:
        print("\n== s: static checks of the u1 build")
        bad = [m for ok, m in res["checks"] if not ok]
        check(not bad, f"build_h1 --variant u1: all {len(res['checks'])} build checks OK (capstone verification of the "
              f"rx blob, hook lines = blob symbols, only explained bytes differ, fwbuild checks, sizes)", str(bad))
        import fwupdate as U
        probs, _ = U.preflight(u1)
        check(not probs, "fwupdate.py preflight accepts u1", str(probs))
        adversarial(fw, u1, "u1")
        sweep(fw, u1, "u1")
        update_roundtrip(fwpath, fw, img_path, u1, "u1")
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    check(hashlib.sha256(open(fwpath, "rb").read()).hexdigest() == build_h1.VENDOR_SHA, "vendor file unchanged")
    print(f"\n{passes} passed, {len(fails)} failed")
    print("RESULT:", "PASS" if not fails else "FAIL")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main()
