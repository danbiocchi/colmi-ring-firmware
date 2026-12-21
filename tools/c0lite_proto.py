"""c0lite_proto.py FW [--no-ram] [--scan] [--out DIR] -- prototype of the 6E40 `c0` allow-list ("c0-lite", doc 16
section 5 item 1, design notes in out/h1_c0_design.md).

What it does (offline only: no ring, no Bluetooth; firmware code runs only inside emu.py):
  1. assembles c0_guard (ARMv6-M Thumb, hand-encoded by the small encoder below, no toolchain) for the flash address
     that `fwbuild.py build --append` gives the first appended blob (0x847e0c for the 3.00.03 image);
  2. checks the blob statically: capstone decodes every instruction to what was written, ARMv6-M only (no Thumb-2,
     no cbz/it), branches inside the blob, pc-relative loads 4-aligned and inside the blob;
  3. builds candidate images in memory with fwbuild's own API: "c0-lite" (hook + blob) and "hardened" (the
     r4-debug-gate lines without its c0 line, plus hook + blob, plus the candidate DE5B 5b/60-63 gate);
  4. emulator tests: the SpO2 block pointer is static; the guard against a Python reference model on edge and random
     (address, length) pairs, allowed reads byte-identical to the vendor c0, refused reads = exactly {c0, ee};
     256 opcodes x 5 payloads; ringread phase A / phase E / post-update reads through the fake ring;
  5. --scan: canary scan. The secret regions of the emulated ring (flash 0x800000-0x825fff, FTL 0x84a000-0x84dfff,
     RAM key copies, heap, stack) are filled with random bytes, every 6E40 opcode and DE5B command is sent with many
     payloads, and every reply is searched for 5-byte runs of canary. Vendor image vs hardened image.
Writes nothing unless --out DIR is given (then: the blob, the two images and a scratch patch file go to DIR, which
must not be under data/).

    python -I c0lite_proto.py STOCK/RT09CR2_3.00.03_260929.bin [--scan]
"""
import sys, os, re, struct, random, asyncio, tempfile, types, time, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fwbuild
from fwbuild import Image, PAY
from disasm import make_cs
from emu import Emu, STACK_LO, SP0
import test_emu as TE

HERE = os.path.dirname(os.path.abspath(__file__))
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


# ------------------------------------------------------------------------------------------------ Thumb-1 encoder
COND = dict(eq=0, ne=1, hs=2, cs=2, lo=3, cc=3, mi=4, pl=5, vs=6, vc=7, hi=8, ls=9, ge=10, lt=11, gt=12, le=13)


def _r(s):
    s = s.strip().lower()
    return {"sp": 13, "lr": 14, "pc": 15}.get(s, None) if not s.startswith("r") else int(s[1:])


def _imm(s):
    return int(s.strip().lstrip("#"), 0)


def assemble(src, base):
    """Two-pass assembler for the handful of ARMv6-M instructions the guard uses. Returns (blob, listing)."""
    lines = []
    for raw in src.splitlines():
        t = raw.split("@", 1)[0].strip()
        if not t:
            continue
        m = re.match(r"^([A-Za-z_]\w*):\s*(.*)$", t)
        if m:
            lines.append(("label", m.group(1)))
            t = m.group(2).strip()
            if not t:
                continue
        lines.append(("ins", t))

    def layout():
        labels, addr, pool, items = {}, base, [], []
        for kind, t in lines:
            if kind == "label":
                labels[t] = addr
                continue
            op = t.split()[0].lower()
            if op == ".align":
                n = (-addr) % 4
                items.append((addr, ".pad", n)); addr += n
            elif op == ".pool":
                n = (-addr) % 4
                items.append((addr, ".pad", n)); addr += n
                for v in pool:
                    labels[f"=lit{v:#x}"] = addr
                    items.append((addr, ".word", v)); addr += 4
                pool = []
            elif op == ".word":
                items.append((addr, ".word", _imm(t.split(None, 1)[1]))); addr += 4
            else:
                m = re.match(r"ldr\s+\w+\s*,\s*=\s*(\S+)$", t, re.I)
                if m and _imm(m.group(1)) not in pool:
                    pool.append(_imm(m.group(1)))
                items.append((addr, "ins", t)); addr += 2
        assert not pool, "literal pool not emitted (.pool missing)"
        return labels, items, addr

    labels, items, end = layout()
    out, listing = bytearray(), []

    def rel(target, pc, align):
        p = ((pc + 4) & ~3) if align else pc + 4
        return target - p

    for addr, kind, val in items:
        if kind == ".pad":
            for k in range(0, val, 2):
                out += struct.pack("<H", 0xBF00); listing.append((addr + k, "nop", "(pad)"))
            continue
        if kind == ".word":
            out += struct.pack("<I", val); listing.append((addr, ".word", f"{val:#010x}"))
            continue
        t = val
        op, _, rest = t.partition(" ")
        op, a = op.lower(), [x.strip() for x in re.split(r",(?![^\[]*\])", rest)] if rest else []
        h = None
        if op == "ldrb" or (op == "ldr" and a[1].startswith("[") and "pc" not in a[1]):
            rt = _r(a[0]); mm = re.match(r"\[\s*(\w+)\s*(?:,\s*#?(\w+))?\s*\]", a[1])
            rn, im = _r(mm.group(1)), int(mm.group(2) or "0", 0)
            if op == "ldrb":
                assert 0 <= im < 32; h = 0x7800 | im << 6 | rn << 3 | rt
            else:
                assert im % 4 == 0 and 0 <= im < 128; h = 0x6800 | (im // 4) << 6 | rn << 3 | rt
        elif op == "ldr" and a[1].startswith("="):
            rt = _r(a[0]); tgt = labels[f"=lit{_imm(a[1][1:]):#x}"]; d = rel(tgt, addr, True)
            assert d % 4 == 0 and 0 <= d <= 1020, t; h = 0x4800 | rt << 8 | d // 4
        elif op == "adr":
            rd = _r(a[0]); d = rel(labels[a[1]], addr, True)
            assert d % 4 == 0 and 0 <= d <= 1020, t; h = 0xA000 | rd << 8 | d // 4
        elif op == "lsls":
            h = 0x0000 | _imm(a[2]) << 6 | _r(a[1]) << 3 | _r(a[0])
        elif op == "orrs":
            h = 0x4300 | _r(a[1]) << 3 | _r(a[0])
        elif op == "movs":
            assert 0 <= _imm(a[1]) < 256; h = 0x2000 | _r(a[0]) << 8 | _imm(a[1])
        elif op == "mov":
            d, m_ = _r(a[0]), _r(a[1]); h = 0x4600 | (d >> 3) << 7 | m_ << 3 | (d & 7)
        elif op == "cmp" and a[1].startswith("#"):
            h = 0x2800 | _r(a[0]) << 8 | _imm(a[1])
        elif op == "cmp":
            h = 0x4280 | _r(a[1]) << 3 | _r(a[0])
        elif op == "subs":
            h = 0x1A00 | _r(a[2]) << 6 | _r(a[1]) << 3 | _r(a[0])
        elif op == "adds" and len(a) == 2:
            h = 0x3000 | _r(a[0]) << 8 | _imm(a[1])
        elif op == "bx":
            h = 0x4700 | _r(a[0]) << 3
        elif op == "nop":
            h = 0xBF00
        elif op == "b":
            d = rel(labels[a[0]], addr, False); assert -2048 <= d <= 2046 and d % 2 == 0, t
            h = 0xE000 | (d >> 1) & 0x7FF
        elif op.startswith("b") and op[1:] in COND:
            d = rel(labels[a[0]], addr, False); assert -256 <= d <= 254 and d % 2 == 0, t
            h = 0xD000 | COND[op[1:]] << 8 | (d >> 1) & 0xFF
        else:
            raise ValueError(f"unsupported: {t}")
        out += struct.pack("<H", h)
        listing.append((addr, t, ""))
    assert base + len(out) == end
    return bytes(out), listing, labels


# ------------------------------------------------------------------------------------------------ the guard
SENDER, UNSUPPORTED, HOOK = 0x82A76A, 0x82AAE2, 0x82BBE0          # c0 sender, reply {op|80, ee}, BL in the c0 stub
WINDOWS_FLASH = [(0x826000, 0x84A000, "W1 app slot: header + app + erased tail, up to the FTL"),
                 (0x84E000, 0x872000, "W2 OTA temp bank (copy of the last uploaded image, erased tail)")]
WINDOWS_RAM = [(0x208550, 0x208560, "W3 hr_drv_ctx 16 B (phase E reads ctx+0x0c)"),
               (0x20C118, 0x20C12C, "W4 hr_sample_seq..accel copy, holds hr_manual_flag 0x20c11a"),
               (0x20C39C, 0x20C3F8, "W5a vc_dev 0x20c300 slot 0: B+0x9c, 0x5c bytes"),
               (0x20C528, 0x20C584, "W5b vc_dev slot 1: B+0x228, 0x5c bytes"),
               (0x20DC5C, 0x20DF20, "W6 SpO2 library state (smoother 0x20de84, valid flag 0x20df0c)")]

GUARD_SRC = """
@ c0_guard -- entered by the BL at 0x82bbe0 in the c0 case stub of cmd6e40_dispatch_stage1 (0x82b8a4).
@ In:  r0 = r4 = frame (16 bytes), lr = 0x82bbe5 (stub continues with `b 0x82b9b2` = pop {r4, pc}).
@ Uses r0-r3 only, no stack, no RAM. Leaves by a tail call (bx r3) with lr unchanged, so the callee returns
@ straight into the case stub, exactly like the original handler 0x82a928, which tail-calls the sender.
c0_guard:
        ldrb    r1, [r0, #1]            @ addr = big-endian u32 of bytes 1..4 (as 0x82a92a..0x82a93c)
        ldrb    r2, [r0, #2]
        lsls    r1, r1, #8
        orrs    r1, r2
        ldrb    r2, [r0, #3]
        lsls    r1, r1, #8
        orrs    r1, r2
        ldrb    r2, [r0, #4]
        lsls    r1, r1, #8
        orrs    r1, r2
        ldrb    r2, [r0, #5]            @ len = big-endian u32 of bytes 5..8 (as 0x82a93e..0x82a950)
        ldrb    r3, [r0, #6]
        lsls    r2, r2, #8
        orrs    r2, r3
        ldrb    r3, [r0, #7]
        lsls    r2, r2, #8
        orrs    r2, r3
        ldrb    r3, [r0, #8]
        lsls    r2, r2, #8
        orrs    r2, r3                  @ Z = (len == 0)
        bne     len_nz
        movs    r2, #16                 @ len 0 -> 16 (as 0x82a966)
len_nz: movs    r3, #1
        lsls    r3, r3, #9              @ 512
        cmp     r2, r3
        bls     len_ok                  @ unsigned, as 0x82a95a
        mov     r2, r3                  @ len > 512 -> 512
len_ok: adr     r3, windows             @ r3 -> {lo, hi} pairs; hi == 0 ends the table
next:   ldr     r0, [r3, #4]            @ hi
        cmp     r0, #0
        beq     deny
        cmp     r1, r0
        bhs     skip                    @ addr >= hi
        subs    r0, r0, r1              @ room = hi - addr (>= 1: no wrap possible)
        cmp     r2, r0
        bhi     skip                    @ len > room: the range would run past hi
        ldr     r0, [r3, #0]            @ lo
        cmp     r1, r0
        bhs     allow                   @ lo <= addr and addr + len <= hi
skip:   adds    r3, #8
        b       next
allow:  movs    r0, #0xc0               @ opcode (frame[0] is 0xc0 at this stub; the handler passes frame[0])
        ldr     r3, =0x0082a76b         @ c0 sender 0x82a76a(op, addr, len) with the CHECKED addr/len
        bx      r3
deny:   movs    r0, #0xc0
        ldr     r3, =0x0082aae3         @ cmd6e40_reply_unsupported 0x82aae2(op) -> {c0, ee, 0.., ae}
        bx      r3
        .pool
windows:
"""


def guard_source(windows):
    s = GUARD_SRC
    for lo, hi, why in windows:
        s += f"        .word   {lo:#010x}\n        .word   {hi:#010x}      @ {why}\n"
    s += "        .word   0\n        .word   0               @ end of table\n"
    return s


def windows_for(no_ram):
    return WINDOWS_FLASH + ([] if no_ram else WINDOWS_RAM)


def append_addr(img):
    pad = (-len(img.payload)) % 4
    return img.off2addr(PAY + len(img.payload) + pad)


def r4_without_c0():
    pats = fwbuild.parse_patch_file(os.path.join(HERE, "patches", "drafts", "r4-debug-gate.patch"))
    keep = [p for p in pats if int(p[0], 0) != 0x82BBDE]
    assert len(keep) == len(pats) - 1
    return keep


DE5B_GATE = [("0x82f1a6", bytes.fromhex("0be1"), bytes.fromhex("05e0"), "de5b-gate:60"),
             ("0x82f26c", bytes.fromhex("abe0"), bytes.fromhex("a2e7"), "de5b-gate:61"),
             ("0x82f2a4", bytes.fromhex("92e0"), bytes.fromhex("86e7"), "de5b-gate:62"),
             ("0x82f2a6", bytes.fromhex("94e0"), bytes.fromhex("85e7"), "de5b-gate:63"),
             ("0x82f19c", bytes.fromhex("70d0"), bytes.fromhex("0ad0"), "de5b-gate:5b")]


def build(orig, windows, extra=()):
    """vendor + extra patch tuples + hook BL + appended guard. Returns (file bytes, guard addr, blob, listing)."""
    img0 = Image(orig)
    g = append_addr(img0)
    blob, listing, labels = assemble(guard_source(windows), g)
    hook = [(f"{HOOK:#x}", bytes.fromhex("fef7a2fe"), fwbuild.bl_encode(HOOK, g), "c0lite-hook")]
    img, log = fwbuild.apply_patches(img0, list(extra) + hook)
    assert append_addr(img) == g
    img.payload += bytes([0xFF]) * ((-len(img.payload)) % 4) + blob
    img.recompute()
    hard = [m for l, m in img.checks() if l == "FAIL"]
    assert not hard, hard
    return img.build(), g, blob, listing, labels, hook


# ------------------------------------------------------------------------------------------------ static checks
V6M_BAD16 = {"cbz", "cbnz", "it", "ite", "itt", "itet", "itte", "ittt", "itee"}


def t_static(blob, g, listing, labels):
    md = make_cs()
    code_end = min(v for k, v in labels.items() if k.startswith("=lit"))      # first literal word
    ins = list(md.disasm(blob[:code_end - g], g))
    covered = sum(i.size for i in ins)
    check(covered == code_end - g, f"blob: all {code_end - g} code bytes decode ({len(ins)} instructions)")
    check(all(i.size == 2 for i in ins) and not any(i.mnemonic in V6M_BAD16 for i in ins),
          "blob: 16-bit Thumb only (ARMv6-M), no cbz/cbnz/it")
    want = [t.split()[0].lower() for a, t, _ in listing if a < code_end]
    got = [i.mnemonic for i in ins]
    norm = lambda m: {"nop": "nop"}.get(m, m)
    check([norm(x) for x in got] == [norm(x) for x in want], "blob: capstone mnemonics equal the source, in order",
          f"{list(zip(want, got))}")
    ok_br, ok_lit = True, True
    for i in ins:
        if i.mnemonic.startswith("b") and i.mnemonic not in ("bx", "bl"):
            t = int(i.op_str.lstrip("#"), 16)
            ok_br &= g <= t < code_end
        h = struct.unpack_from("<H", blob, i.address - g)[0]
        if (h & 0xF800) in (0x4800, 0xA000):          # ldr rt,[pc,#imm8*4] / adr rd,#imm8*4 (decoded from the bits)
            t = ((i.address + 4) & ~3) + (h & 0xFF) * 4
            ok_lit &= t % 4 == 0 and g <= t < g + len(blob) and i.mnemonic in ("ldr", "adr")
    check(ok_br, "blob: every branch lands inside the guard code")
    check(ok_lit, "blob: every pc-relative load / adr is 4-aligned and inside the blob")
    lits = [struct.unpack_from("<I", blob, labels[k] - g)[0] for k in labels if k.startswith("=lit")]
    check(sorted(lits) == sorted([SENDER | 1, UNSUPPORTED | 1]), "blob: the only code pointers are sender|1 and "
          "reply_unsupported|1", str([hex(x) for x in lits]))


# ------------------------------------------------------------------------------------------------ reference model
def decode(fr):
    a = int.from_bytes(fr[1:5], "big")
    n = int.from_bytes(fr[5:9], "big")
    return a, (16 if n == 0 else min(n, 512))


def allowed(windows, a, n):
    return any(lo <= a and a + n <= hi for lo, hi, _ in windows)    # Python ints: no wrap


def c0(addr, n, tail=b""):
    return TE.frame(0xC0, struct.pack(">II", addr & 0xFFFFFFFF, n & 0xFFFFFFFF) + tail)


def cases(windows, seed=7):
    out = set()
    for lo, hi, _ in windows:
        for a, n in ((lo, 1), (lo, 0), (lo - 1, 1), (lo - 1, 2), (lo - 4, 8), (hi - 1, 1), (hi - 1, 2), (hi - 16, 0),
                     (hi - 15, 0), (hi - 512, 512), (hi - 511, 512), (hi - 512, 0xFFFFFFFF), (lo, 0xFFFFFFFF),
                     (lo, hi - lo), (hi, 1), (hi - 14, 14), (hi - 13, 14), (lo + 0x100000000 - 0x100000000, 513)):
            out.add((a & 0xFFFFFFFF, n))
    for a, n in ((0xFFFFFFF0, 0x20), (0xFFFFFFFF, 1), (0xFFFFFF00, 0x200), (0xFFFFFE01, 0x200), (0xFFFFFFFF, 0),
                 (0x84B000, 16), (0x84A000, 1), (0x84DFF0, 16), (0x849FFF, 2), (0x871FF8, 16), (0x80032B, 16),
                 (0x80033D, 16), (0x8014F6, 32), (0x801409, 6), (0x80E748, 32), (0x180032B, 16), (0x184B000, 16),
                 (0x0, 16), (0x41140, 16), (0x20D234, 14), (0x20039C, 32), (0x202CF1, 16), (0x210000, 16),
                 (0x20C300, 16), (0x20C3F8, 1), (0x20C584, 4), (0x208560, 1), (0x20854F, 2), (0x872000, 16),
                 (0x826174, 32), (0x82FA60, 2), (0x84E000, 16), (0x826000, 112), (0x847E00, 112), (0x20C11A, 16),
                 (0x20DC5C, 512), (0x20DE5C, 196), (0x20C39C, 0x5C), (0x20C528, 0x5C), (0x20C39C, 0x0E),
                 (0x20C39C, 0x5D), (0x20C527, 0x5C)):
        out.add((a, n))
    rnd = random.Random(seed)
    edges = [x for lo, hi, _ in windows for x in (lo, hi)]
    for _ in range(600):
        e = rnd.choice(edges)
        out.add(((e + rnd.randrange(-600, 600)) & 0xFFFFFFFF, rnd.choice([0, 1, 2, 13, 14, 15, 16, 100, 511, 512, 513,
                                                                           rnd.randrange(1 << 32)])))
    for _ in range(200):
        out.add((rnd.randrange(1 << 32), rnd.randrange(1 << 32)))
    return sorted(out)


def mapped_ok(a, n):
    """True if the vendor handler would not fault in emu.py (all bytes mapped)."""
    regions = [(0, 0x80000), (0x200000, 0x220000), (0x800000, 0x900000), (0x40000000, 0x40100000),
               (0xE0000000, 0xE0100000)]
    return any(lo <= a and a + n <= hi for lo, hi in regions)


def vendor_c0(e, fr):
    """The vendor handler 0x82a928 (still in the image, now only reachable through the guard), called directly on the
    same image: what an unguarded c0 would send for this frame."""
    e.reset_ram()
    reps = []
    e.mem_write(TE.FR, fr)
    r = e.call(0x82A928, TE.FR, stubs={0x82DE44: lambda e: reps.append(e.mem_read(e.r(0), 16))}, max_steps=200000)
    return reps, r.fault


def t_guard(orig, img, windows, label):
    ep = Emu(img)
    cs = cases(windows)
    n_allow = n_deny = 0
    bad = []
    for a, n in cs:
        fr = c0(a, n)
        p = TE.run_cmd(ep, fr)
        da, dn = decode(fr)
        if allowed(windows, da, dn):
            n_allow += 1
            o, of = vendor_c0(ep, fr)
            data = b"".join(r[1:15] for r in p["replies"])[:dn]
            if not (p["replies"] == o and of is None and len(p["replies"]) == -(-dn // 14) and not any(p["fault"])
                    and data == ep.mem_read(da, dn)):
                bad.append(("allow", hex(a), hex(n)))
        else:
            n_deny += 1
            if not (p["replies"] == [TE.unsupported(0xC0)] and not any(p["fault"])
                    and not any(c[0] in (0x3F848, 0x2A8) for c in p["calls"])):
                bad.append(("deny", hex(a), hex(n), p["replies"][:2], p["fault"]))
    check(not bad, f"{label}: guard = reference model on {len(cs)} (addr, len) pairs ({n_allow} allowed: replies "
          f"byte-identical to the vendor handler 0x82a928 on the same image and equal to memory; {n_deny} refused: "
          f"exactly one {{c0, ee}} frame, no memcpy, no fault)", str(bad[:6]))
    # the bytes the tail of a frame carries do not matter (ringread sends zeros; junk must not change the decision)
    fr = c0(0x84B000, 16, b"\x00\x82\x60\x00\x00\x10")
    p = TE.run_cmd(ep, fr)
    check(p["replies"] == [TE.unsupported(0xC0)], f"{label}: bytes 9-14 are ignored (FTL read with an app-slot address "
          "in the tail is still refused)")


def t_static_block_pointer(orig):
    e = Emu(orig)
    a20859c = e.u32(0x20859C)
    check(a20859c == 0x20C300 and e.u32(0x20855C) == 0, "after the image's own .data init: [0x20859c] = 0x20c300 "
          "(vc_dev), hr_drv_ctx+0x0c = 0", f"{a20859c:#x}")
    e.w32(0x20855C, 0xDEADBEEF)
    r = e.call(0x83719E, 0x208550, max_steps=200000)
    check(e.u32(0x20855C) == 0x20C300, "0x83719e (called by hr_process 0x835590) sets hr_drv_ctx+0x0c := [0x20859c] "
          "= 0x20c300", f"{e.u32(0x20855C):#x} fault={r.fault}")
    e.reset_ram()
    e.w32(0x20855C, 0xDEADBEEF)
    e.w32(0x203800, 4)                         # 5th argument (stack) of vc_core_init
    r = e.call(0x837066, 0x208550, 1, 800, 2, stubs={0x837630: lambda e: "run"}, max_steps=400000)
    clr = [c[1][:3] for c in r.calls if c[0] == 0x837630]
    check(e.u32(0x20855C) == 0x20C300 and (0x20C300, 0, 0x540) in clr,
          "vc_core_init 0x837066 calls 0x837630(0x20c300, 0, 0x540) (clears vc_dev) and sets hr_drv_ctx+0x0c := "
          "0x20c300", f"{e.u32(0x20855C):#x} calls={clr} fault={r.fault}")


def t_sweep(orig, img, windows, label):
    o = TE.sweep(Emu(orig))
    s = TE.sweep(Emu(img))
    gated = TE.GATED1 - {0xC0}

    def ok(k, a, b):
        op, i = k
        if op == 0xC0:
            fr = TE.frame(0xC0, TE.payloads(0xC0)[i])
            da, dn = decode(fr)
            if allowed(windows, da, dn):   # same replies, writes, faults, and calls apart from the dead r3 at memcpy
                strip = lambda x: [(c[0], c[1][:3]) for c in x["calls"]]
                return all(a[k] == b[k] for k in ("replies", "writes", "periph", "fault")) and strip(a) == strip(b)
            return b["replies"] == [TE.unsupported(0xC0)] and not any(b["fault"])
        if op in gated or op in (0xC7, 0x18):
            return TE.r4_allowed(k, a, b)
        return False
    diffs = sorted(k for k in s if s[k] != o[k])
    bad = [k for k in diffs if not ok(k, o[k], s[k])]
    check(not bad, f"{label}: 256 opcodes x 5 payloads: {len(s) - len(diffs)} identical, {len(diffs)} differ, all as "
          f"expected ({sorted({hex(k[0]) for k in diffs})})", str([(hex(a), b) for a, b in bad[:6]]))


# ------------------------------------------------------------------------------------------------ fake-ring tests
def t_fakering(img, tmp, windows, label):
    import ringread as R
    from fakering_emu import EmuRing
    path = os.path.join(tmp, "c0lite-test.bin")
    open(path, "wb").write(img)
    quiet = lambda *a, **k: None
    args = lambda **kw: types.SimpleNamespace(**{**dict(phase="A", address=None, emu=None, label="t", fw=None,
                                                      rom_end=None, duration=10, out=tmp, dry_run=False,
                                                      any_version=False, chunk=112), **kw})
    outdir, m = asyncio.run(R.run(args(phase="A", fw=path), EmuRing(img), quiet))
    check(m.get("matches_vendor_file") is True and m["ranges"]["app"]["double_read"] == "match",
          f"{label}: ringread phase A (112-byte chunks, app slot 0x826000..{0x826000 + len(img) - 0x50:#x}) through the "
          "fake ring: match, double read equal", str({k: m.get(k) for k in ('matches_vendor_file', 'stopped')}))

    async def verify():
        ring = EmuRing(img)
        await ring.connect()
        rd = R.Reader(ring, "A", [("app", 0x826000, 0x84A000), ("temp", 0x84E000, 0x872000)], quiet)
        got = [await rd.read(0x826174, 32), await rd.read(0x82FA60, 2), await rd.read(0x84E000, 16)]
        want = [ring.e.mem_read(0x826174, 32), ring.e.mem_read(0x82FA60, 2), ring.e.mem_read(0x84E000, 16)]
        return got == want
    check(asyncio.run(verify()), f"{label}: post-update reads 0x826174/32, 0x82fa60/2, 0x84e000/16 return the memory")

    if any(lo == 0x208550 for lo, _, _ in windows):
        B = 0x20C300                                           # the real block pointer (static, see above)
        st = {"t0": None, "k": -1}

        def before(e, f):
            if st["t0"] is None:
                st["t0"] = time.monotonic()
                e.w8(0x2089E2, 1); e.w8(0x2089F0, 1); e.w32(0x208550 + 0x0C, B)
            k = int((time.monotonic() - st["t0"]) / 1.0)
            if k != st["k"]:
                st["k"] = k
                for base, off in ((B + 0x9C, 0), (B + 0x228, 1000)):
                    e.w8(base + 0x0A, 25)
                    for i in range(25):
                        e.w16(base + 0x0C + 2 * i, (k * 25 + i + off) & 0xFFFF)
        outdir, m = asyncio.run(R.run(args(phase="E", duration=10), EmuRing(img, before=before), quiet))
        c = m.get("spo2_capture", {})
        check(c.get("verdict") == "usable" and c.get("torn_or_skipped") == 0,
              f"{label}: ringread phase E (B = 0x20c300) through the fake ring: {c.get('samples')} samples, "
              f"coverage {c.get('coverage_vs_25Hz')}, nothing torn or refused", str(m.get("stopped", c)))

    async def refused():
        R.REPLY_TIMEOUT = 0.3
        ring = EmuRing(img)
        await ring.connect()
        rd = R.Reader(ring, "B", [("all", 0, 0x40000000)], quiet)
        res = {}
        for a, n in ((0x800000, 112), (0x84B000, 112), (0x200000, 112), (0x0, 112), (0x84B000, 14)):
            try:
                res[(a, n)] = ("data", (await rd.read(a, n)).hex())
            except Exception as ex:
                res[(a, n)] = (type(ex).__name__, str(ex)[:60])
        R.REPLY_TIMEOUT = 3.0
        return res, ring.reboots
    res, reboots = asyncio.run(refused())
    multi = [res[k] for k in res if k[1] > 14]
    check(all(r[0] == "ReadFailed" for r in multi) and reboots == 0,
          f"{label}: phase B/C/D-style reads (flash low, FTL, RAM, ROM; 112 B) fail cleanly in the reader "
          "(1 of 8 frames, retry, ReadFailed), no fake-ring reboot", str(res))
    one = res[(0x84B000, 14)]
    check(one == ("data", "ee" + "00" * 13),
          f"{label}: NOTE a refused read of <= 14 bytes is indistinguishable from data: the reader returns "
          f"ee 00..00 (the {{c0, ee}} refusal frame parsed as data)", str(one))


# ------------------------------------------------------------------------------------------------ canary scan
CANARY_REGIONS = [("flash 0x800000-0x825fff (FT block, OEM config, stack image)", 0x800000, 0x826000),
                  ("FTL 0x84a000-0x84dfff (bond keys)", 0x84A000, 0x84E000),
                  ("RAM 0x20039c-0x2003bb (cfg+0x238 copy)", 0x20039C, 0x2003BC),
                  ("RAM 0x20d234-0x20d241 (factory_info = FT2 copy)", 0x20D234, 0x20D242),
                  ("RAM stack/ROM data 0x201000-0x2037ff (incl. FT2 shadow 0x202cf1)", STACK_LO, SP0),
                  ("RAM heap 0x210000-0x217fff", 0x210000, 0x218000),
                  ("RAM heap 0x218400-0x21ffff", 0x218400, 0x220000)]
K = 5


def rom_flash_read(e):
    """Model of ROM 0x8670(addr, len, dst) with the address rule of ROM 0x9106/0x9f00 (key_storage_notes 2.3):
    addr < 0x800000 -> raw offset; 0x800000..0x17fffff -> addr - 0x800000; refuse offset + len > 512 KB."""
    a, n, d = e.r(0), e.r(1), e.r(2)
    off = a if a < 0x800000 else (a - 0x800000 if a < 0x1800000 else None)
    if off is None or off + n > 0x80000 or n > 0x8000:
        return 0
    e.mem_write(d, e.mem_read(0x800000 + off, n))
    return 1


def plant(e, seed=99):
    rnd = random.Random(seed)
    grams = {}
    for name, lo, hi in CANARY_REGIONS:
        data = bytes(rnd.randrange(256) for _ in range(hi - lo))
        e.mem_write(lo, data)
        for i in range(len(data) - K + 1):
            grams.setdefault(data[i:i + K], (name, lo + i))
    e.snapshot = e.uc.mem_read(0x200000, 0x20000)
    return grams


MARKERS = {0xB1: CANARY_REGIONS[0][0], 0xB2: CANARY_REGIONS[1][0], 0xB3: "RAM key copies 0x20039c / 0x20d234",
           0xA7: CANARY_REGIONS[4][0], 0xB4: "RAM heap 0x210000-0x21ffff"}


def plant_marker(e):
    """Uniform marker bytes per region: catches leaks that reformat what they copy (verbatim 5-grams miss those)."""
    fill = [(0xB1, 0x800000, 0x826000), (0xB2, 0x84A000, 0x84E000), (0xB3, 0x20039C, 0x2003BC),
            (0xB3, 0x20D234, 0x20D242), (0xA7, STACK_LO, SP0), (0xB4, 0x210000, 0x218000), (0xB4, 0x218400, 0x220000)]
    for m, lo, hi in fill:
        e.mem_write(lo, bytes([m]) * (hi - lo))
    e.snapshot = e.uc.mem_read(0x200000, 0x20000)


def marker_hits(blobs, run=6):
    hits = set()
    for b in blobs:
        b = bytes(b)
        for m in MARKERS:
            if bytes([m]) * run in b:
                hits.add(MARKERS[m])
    return hits


def leaks(grams, blobs):
    hits = []
    for b in blobs:
        for i in range(len(b) - K + 1):
            g = grams.get(bytes(b[i:i + K]))
            if g:
                hits.append(g)
    return hits


def payloads6e40(op, rnd):
    ps = [b"", b"\xff" * 14, b"\x80" * 14]
    for b1 in list(range(0, 0x20)) + [0x30, 0x40, 0x55, 0x66, 0x7F, 0x80, 0x99, 0x9C, 0xAA, 0xC0, 0xEE, 0xFE, 0xFF]:
        ps.append(bytes([b1]))
        ps.append(bytes([b1]) + bytes(rnd.randrange(256) for _ in range(13)))
    # the known read primitives, aimed at canary regions (positive controls on the vendor image)
    for a in (0x84B000, 0x80032B, 0x20D234, 0x202D00, 0x210100):
        ps.append(struct.pack(">II", a, 0x40))                         # c0 layout
        ps.append(bytes([1, 14]) + struct.pack(">I", a))               # cd 01 layout: len byte 2, addr bytes 3-6
    return ps


def run6e40(e, fr):
    reps = []
    st = {0x82DE44: lambda e: reps.append(e.mem_read(e.r(0), 16)), 0x8670: rom_flash_read, 0x133F4: lambda e: 1}
    e.reset_ram()
    e.mem_write(TE.FR, fr)
    r1 = e.call(0x82B8A4, TE.FR, stubs=st, max_steps=300000)
    r2 = e.call(0x82C5A0, stubs=st, max_steps=300000)
    return reps, (r1.fault, r2.fault)


def de5b_setup(e):
    e.w32(0x20B7AC, 0x20B1A8); e.w32(0x20ABA0, 0x82E09D); e.w8(0x209E15, 2); e.w8(0x209E1D, 244)


def run_de5b(e, cmd, pl):
    out = []
    st = {0x82DA78: lambda e: (out.append(e.mem_read(e.r(0), e.r(1))), 1)[1], 0x8670: rom_flash_read,
          0x133F4: lambda e: 1, 0x8600: lambda e: 1, 0x81A0: lambda e: 1, 0x8B94: lambda e: 0x84E000,
          0x8B7A: lambda e: 0, 0x8A5C: lambda e: 0}
    e.reset_ram()
    de5b_setup(e)
    e.mem_write(0x20B1A8, pl)
    e.w8(0x20B7A9, cmd); e.w16(0x20B7B4, len(pl))
    r = e.call(0x82F0FC, stubs=st, max_steps=3_000_000)
    for _ in range(8):
        n = len(out)
        e.call(0x82DE78, stubs=st, max_steps=300000)
        if len(out) == n:
            break
    return out, r.fault


def payloads_de5b(cmd, rnd):
    ps = [b"", b"\x00", b"\x01", b"\x07", b"\xff", bytes(9), b"\xff" * 9, bytes(rnd.randrange(256) for _ in range(9))]
    if cmd == 0x62:
        for target in (0x84B000, 0x84BCA8, 0x80032B, 0x80E748, 0x850000, 0x877000):
            ps.append(struct.pack("<II", (target - 0x850000) & 0xFFFFFFFF, 0x40))
    if cmd in (0x11, 0x12, 0x25, 0x27, 0x2a, 0x5b):
        ps += [bytes([d]) for d in range(0, 9)] + [bytes([d, 1]) for d in range(0, 8)]
    if cmd == 0x43:
        ps += [b"\x01" + struct.pack("<I", t) for t in (0, 1, 0xFFFFFFFF)]
    if cmd == 0x5a:
        ps += [b"\x01", b"\x03", b"\x05"]
    return ps


def t_scan(orig, hard):
    rnd = random.Random(5)
    res = {}
    for label, img in (("vendor", orig), ("hardened", hard)):
        e = Emu(img)
        grams = plant(e)
        found6, found5, faults, nfr, f6 = {}, {}, set(), 0, {}
        for op in range(256):
            for pl in payloads6e40(op, random.Random(op)):
                reps, f = run6e40(e, TE.frame(op, pl[:14]))
                nfr += 1
                if any(f):
                    f6[op] = f6.get(op, 0) + 1
                for name, a in leaks(grams, reps):
                    found6.setdefault((op, name), set()).add(a)
        print(f"   {label}: 6E40 frames that stopped on a fault or timeout (stubbed hardware), per opcode: "
              f"{ {hex(k): v for k, v in sorted(f6.items())} }")
        e2 = Emu(img)
        grams2 = plant(e2)
        for cmd in range(256):
            for pl in payloads_de5b(cmd, random.Random(cmd)):
                out, f = run_de5b(e2, cmd, pl)
                nfr += 1
                if f:
                    faults.add((hex(cmd), f[:50]))
                for name, a in leaks(grams2, out):
                    found5.setdefault((cmd, name), set()).add(a)
        # pass 2: uniform markers (reformatted copies)
        e3, e4 = Emu(img), Emu(img)
        plant_marker(e3); plant_marker(e4)
        mk6, mk5 = {}, {}
        for op in range(256):
            for pl in payloads6e40(op, random.Random(op)):
                reps, f = run6e40(e3, TE.frame(op, pl[:14]))
                for h in marker_hits(reps):
                    mk6.setdefault(op, set()).add(h)
        for cmd in range(256):
            for pl in payloads_de5b(cmd, random.Random(cmd)):
                out, f = run_de5b(e4, cmd, pl)
                for h in marker_hits(out):
                    mk5.setdefault(cmd, set()).add(h)
        print(f"   {label}: marker pass (runs of >= 6 marker bytes in a reply):")
        for op, s in sorted(mk6.items()):
            print(f"      6E40 {op:02x}: {sorted(s)}")
        for cmd, s in sorted(mk5.items()):
            print(f"      DE5B {cmd:02x}: {sorted(s)}")
        found6.update({(op, "marker: " + h): {0} for op, s in mk6.items() for h in s})
        found5.update({(cmd, "marker: " + h): {0} for cmd, s in mk5.items() for h in s})
        res[label] = (found6, found5, faults, nfr)
        print(f"   {label}: {nfr} frames; 6E40 opcodes whose replies carry canary bytes:")
        for (op, name), s in sorted(found6.items()):
            print(f"      6E40 {op:02x}: {name}: {len(s)} distinct 5-byte runs, first at {min(s):#x}")
        print(f"   {label}: DE5B commands whose replies carry canary bytes:")
        for (cmd, name), s in sorted(found5.items()):
            print(f"      DE5B {cmd:02x}: {name}: {len(s)} distinct 5-byte runs, first at {min(s):#x}")
        print(f"   {label}: DE5B frames that stopped on a fault: {sorted(faults)[:12]}")
    v6, v5 = res["vendor"][0], res["vendor"][1]
    h6, h5 = res["hardened"][0], res["hardened"][1]
    check(any(k[0] == 0xC0 for k in v6) and any(k[0] == 0xCD for k in v6) and any(k[0] == 0x62 for k in v5)
          and any(k[0] == 0x0D for k in v6) and any(k[0] == 0x5B for k in v5),
          "canary/marker scan, positive controls on the vendor image: c0, cd 01, DE5B 62 (wrap to FTL/FT block), "
          "and the stack leaks 0d and DE5B 5b are all detected")
    check(not h6 and not h5, "canary/marker scan, hardened image: no 6E40 or DE5B reply carries data from flash "
          "0x800000-0x825fff, the FTL, the RAM key copies, the stack or the heap",
          str(sorted({(hex(k[0]), k[1]) for k in list(h6) + list(h5)})))
    return res


# ------------------------------------------------------------------------------------------------ main
def main():
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    orig = open(a[0], "rb").read()
    no_ram = "--no-ram" in a
    out = a[a.index("--out") + 1] if "--out" in a else None
    W = windows_for(no_ram)
    img, g, blob, listing, labels, hook = build(orig, W)
    hard, g2, blob2, _, _, _ = build(orig, W, r4_without_c0() + DE5B_GATE)
    assert g2 == g and blob2 == blob
    code = min(v for k, v in labels.items() if k.startswith("=lit")) - g
    lit = labels["windows"] - g - code
    print(f"c0_guard at {g:#x}: {len(blob)} bytes = {code} code (incl. alignment pad) + {lit} literals + "
          f"{8 * (len(W) + 1)} table ({len(W)} windows + end marker); stack use 0 bytes")
    print(f"hook: {hook[0][0]}  {hook[0][1].hex(' ')} -> {hook[0][2].hex(' ')}   # bl 0x82a928 -> bl c0_guard {g:#x}")
    print("listing:")
    for ad, txt, note in listing:
        off = ad - g
        n = 4 if txt == ".word" else 2
        print(f"   {ad:08x}  {blob[off:off + n].hex(' '):11s}  {txt} {note}")
    print(f"c0-lite image: {len(img)} bytes, sha256 {hashlib.sha256(img).hexdigest()}")
    print(f"hardened image (r4 without c0 + c0-lite + DE5B 5b/60-63 gate): sha256 {hashlib.sha256(hard).hexdigest()}")
    t_static(blob, g, listing, labels)
    t_static_block_pointer(orig)
    t_guard(orig, img, W, "c0-lite")
    t_guard(orig, hard, W, "hardened")
    t_sweep(orig, img, W, "c0-lite")
    t_sweep(orig, hard, W, "hardened")
    with tempfile.TemporaryDirectory(prefix="c0lite-") as tmp:
        t_fakering(img, tmp, W, "c0-lite")
    if "--scan" in a:
        t_scan(orig, hard)
    if out:
        fwbuild._refuse_data_dir(out)
        os.makedirs(out, exist_ok=True)
        tag = "-noram" if no_ram else ""
        open(os.path.join(out, f"c0lite-guard{tag}.bin"), "wb").write(blob)
        open(os.path.join(out, f"RT09CR2_3.00.03_260929-c0lite{tag}.bin"), "wb").write(img)
        open(os.path.join(out, f"RT09CR2_3.00.03_260929-hardened{tag}.bin"), "wb").write(hard)
        print(f"wrote blob and images to {out}")
    print(f"\n{passes} passed, {len(fails)} failed")
    print("RESULT:", "PASS" if not fails else "FAIL")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
