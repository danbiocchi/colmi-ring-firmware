"""build_r12greet2.py IN_R12H1 [--out PATH] [--check-only] -- build the long-press greeting image r12g2 for the COLMI
R12: the r12h1 image (out/r12/r6/images/RT11CR_1.00.08_250514-r12h1-security.bin, sha256 a9d505d7...) plus the
scrolling greeting on a LONG PRESS of the tap pad (source r12_greet2.s). Static: assembles, patches and
writes bytes. It never runs, emulates, flashes or uploads anything, never contacts a ring (any Bluetooth import is
blocked in this process through build_r12fix, imported by build_r12greet), and refuses to write under data/.
build_r12greet.py (r12g1) is imported unchanged; its input checks and helpers are reused.

    python -I -B tools/build_r12greet2.py out/r12/r6/images/RT11CR_1.00.08_250514-r12h1-security.bin
    -> out/r12/greet2/images/RT11CR_1.00.08_250514-r12g2-longpress.bin (+ SHA256SUMS, IN-FLASH-SHA256.txt)

The image = r12h1 (NOT r12g1) with exactly:
  edit A  0x83a944  08 60 -> 00 bf   `str r0, [r1]` -> nop in the page change 0x83a92a (as r12g1): 0x20ca60 becomes
          the greeting's timer handle (zero from boot, .bss).
  edit B  0x83ac18  ff f7 87 fe (bl 0x83a92a) -> bl greet_tap   short tap in the P1_1 tap timer callback 0x83abba.
  edit C  0x83abfc  fd f7 28 fb (bl 0x838250) -> bl greet_long  the event post of the same callback, reached with
          event 0x12 (counter 7, about 1.75 s held) and 0x13 (counter 0x13, through the b at 0x83ac08).
  blob    r12_greet2.s assembled at the first 4-aligned address at/after r12h1's end 0x848868 and appended.
  header  the fields fwbuild recomputes: wrapper body_len (x2) and sum32, Realtek payload_len and digest.

Hard checks (each one fails the build; nothing is written unless all pass):
  - input: build_r12greet.input_checks (sha256 a9d505d7..., in-flash 6c462656..., append address 0x848868, the c0
    window table, old bytes and decode at A and B, the literal 0x20ca60 only at 0x83a980, 0x20ca5a / 0x20ca5b never);
    plus edit C old bytes fd f7 28 fb = `bl 0x838250`, its two ways in (`movs r2, #0; mov r1, r2; movs r0, #0x12`
    falling into it, `movs r2, #0; mov r1, r2; movs r0, #0x13; b 0x83abfc`) and no other branch to it in the
    callback; and the facts the blob relies on: 0x83a924 reads [0x20ca48 + 1] (the page), the dispatcher's case
    0x12 0x8381c0 acts only on page 0x0a, 0x83a906 creates the live-measurement timer (callback 0x83a76a) in the
    handle word 0x20ca44 only when that word is 0;
  - blob: capstone decodes every code byte, each instruction to the source mnemonic, and capstone's text re-assembles
    (thumbasm) to the same bytes; 16-bit ARMv6-M except BL; every B / Bcc lands forward inside its own function;
    every BL lands on greet_step or exactly one of 0x828bd4, 0x83a92a, 0x83a6f6, 0x829ba0, 0x838250; no bx / blx /
    mov pc; every pc-relative load and adr is 4-aligned and inside the blob; the literals are exactly the six expected
    words; the text bytes are the 25 expected bytes;
  - static store / load sweep (register tracking over the forward-only code): every store goes through sp into
    greet_step's own 16-byte frame, or is a byte store to 0x20ca5a / 0x20ca5b; loads only from that frame, byte loads
    from 0x20ca5a / 0x20ca5b / 0x20ca49 / 0x20ca4b / 0x20ca4c, the word load of 0x20ca44, the blob's literals and TEXT
    at offsets 0..4 of TEXT + pos; pos is compared with 21 before it is used; each function's push / pop and sp moves
    balance on every path, and sp is 8-byte aligned (relative to entry) at every call; greet_tap calls 0x83a92a with
    its own r0, greet_long calls 0x838250 with its own r0, r1, r2, each call is the last thing before the one pop
    and no branch passes it;
  - image: fwbuild checks (no FAIL; the only WARN is the R09 hardware-string compare); image end <= 0x84a000; body
    <= 0x235ad; r12branchcheck D and V (V against r12h1); greet_tap's only caller is the BL at 0x83ac18,
    greet_long's only caller is the BL at 0x83abfc, greet_step's only caller is greet_long's own BL; every reference
    into the appended range from the rest of the image comes from those two BLs (refs_into); r12update.preflight
    U1-U12; ctrl_flag, image id, image base and the wrapper strings unchanged;
  - the full diff against r12h1, in the file form and in the in-flash form (file[0x50:] with ctrl_flag bit 7
    cleared), is exactly A, B, C, the appended bytes and the header fields fwbuild sets;
  - two in-memory builds byte-identical; fwbuild's own CLI (inputs and output in a temp folder outside the project)
    gives the same bytes; r12read.load_fw accepts the file and its expected in-flash sha256 equals this tool's.
For information (also a check): r12g1 rebuilt in memory with the unchanged build_r12greet.py still has sha256
1ff1d995..., and the diff r12g2 vs r12g1 is listed.
--check-only does every in-memory check and writes nothing.
"""
import sys, os, io, re, struct, argparse, tempfile, shutil, contextlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import build_r12greet as G              # noqa: E402  (imported unchanged; imports build_r12fix, which blocks bleak)
import build_r12fix as BF               # noqa: E402
import fwbuild                          # noqa: E402
import thumbasm                         # noqa: E402
import r12branchcheck                   # noqa: E402
import toolrun                          # noqa: E402
from fwbuild import Image, WRAP         # noqa: E402

PROJECT = BF.PROJECT
H1_SHA, H1_INFLASH, H1_END, H1_TABLE, H1_TABLE_BYTES = G.H1_SHA, G.H1_INFLASH, G.H1_END, G.H1_TABLE, G.H1_TABLE_BYTES
SRC = os.path.join(HERE, "r12_greet2.s")
OUT_DIR = os.path.join(toolrun.out_root(), "r12", "greet2", "images")
OUT = os.path.join(OUT_DIR, "RT11CR_1.00.08_250514-r12g2-longpress.bin")
APP_LIMIT, BODY_LIMIT = BF.APP_LIMIT, BF.BODY_LIMIT
EDIT_A = G.EDIT_A
HOOK_B, HOOK_B_OLD = G.HOOK_B, G.HOOK_B_OLD
HOOK_C = 0x83ABFC
HOOK_C_OLD = bytes.fromhex("fdf728fb")  # bl 0x838250
P1_CB = (0x83ABBA, 0x83AC34)            # the P1_1 tap timer callback
EVENT_POST = 0x838250
EXTERNAL = dict(G.EXTERNAL)
EXTERNAL[EVENT_POST] = "0x838250 event post"
GREET_STATE, GREET_POS, GREET_TIMER, DISP_REC = G.GREET_STATE, G.GREET_POS, G.GREET_TIMER, G.DISP_REC
LIVE_TIMER = 0x20CA44
PAGE = DISP_REC + 1                     # 0x20ca49, the current page
STORE_OK = {(GREET_STATE, 1), (GREET_POS, 1)}                    # (address, size) exactly
LOAD_OK = {(GREET_STATE, 1), (GREET_POS, 1), (PAGE, 1), (DISP_REC + 3, 1), (DISP_REC + 4, 1), (LIVE_TIMER, 4)}
TEXT, N_WIN, STEP_MS, FRAME = G.TEXT, G.N_WIN, G.STEP_MS, G.FRAME   # TEXT: see set_greeting()
FW_WARN_OK, V6M_BAD16 = G.FW_WARN_OK, G.V6M_BAD16
HDR_FIELDS = G.HDR_FIELDS
ENTRIES = ("greet_tap", "greet_long", "greet_step")
BuildError = G.BuildError
sha, fo, in_flash_sha, append_addr, field_of = G.sha, G.fo, G.in_flash_sha, G.append_addr, G.field_of


# ------------------------------------------------------------------------------------------------ input
def _dis(b, a, n):
    md = BF._cs()
    return [f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(b[fo(a):fo(a) + n], a)]


def _lit(b, a):
    return struct.unpack_from("<I", b, fo(a))[0]


def input_checks(h1, want_sha=H1_SHA):
    """build_r12greet's input checks (A, B, sha, table) plus edit C and the facts greet_long relies on."""
    res = G.input_checks(h1, want_sha)
    ok = lambda c, m: res.append((bool(c), m))
    if h1[fo(HOOK_C):fo(HOOK_C) + 4] != HOOK_C_OLD:
        raise BuildError(f"edit C: bytes at {HOOK_C:#x} are {h1[fo(HOOK_C):fo(HOOK_C) + 4].hex()}, expected "
                         f"{HOOK_C_OLD.hex()}")
    d = _dis(h1, HOOK_C, 4)
    if d != ["bl #0x838250"]:
        raise BuildError(f"edit C: {HOOK_C:#x} decodes as {d}, expected bl 0x838250")
    ok(True, f"edit C old bytes: {HOOK_C:#x} = {HOOK_C_OLD.hex(' ')} = {d[0]}")
    way12 = _dis(h1, 0x83ABF2, 10)
    way13 = _dis(h1, 0x83AC02, 8)
    if way12 != ["cmp r0, #7", "bne #0x83ac00", "movs r2, #0", "mov r1, r2", "movs r0, #0x12"] \
            or way13 != ["movs r2, #0", "mov r1, r2", "movs r0, #0x13", "b #0x83abfc"]:
        raise BuildError(f"edit C: the ways into {HOOK_C:#x} are {way12} / {way13}")
    ok(True, f"edit C ways in: 0x83abf2.. {way12} falls into it (event 0x12, counter 7); 0x83ac02.. {way13} "
             f"(event 0x13, counter 0x13)")
    md = BF._cs()
    o0, o1 = fo(P1_CB[0]), fo(P1_CB[1])
    into = [(hex(i.address), i.mnemonic) for i in md.disasm(h1[o0:o1], P1_CB[0])
            if i.mnemonic.startswith("b") and i.op_str == f"#{HOOK_C:#x}"]
    ok(into == [("0x83ac08", "b")], f"input assertion: in the callback {P1_CB[0]:#x}..{P1_CB[1]:#x} the only branch "
                                    f"to {HOOK_C:#x} is the b at 0x83ac08: {into}")
    f924 = _dis(h1, 0x83A924, 6)
    ok(f924 == ["ldr r0, [pc, #0x38]", "ldrb r0, [r0, #1]", "bx lr"] and _lit(h1, 0x83A960) == DISP_REC,
       f"input assertion: 0x83a924 = {f924} with the literal 0x83a960 = {_lit(h1, 0x83A960):#x}: the page byte is "
       f"{PAGE:#x}")
    f1c0 = _dis(h1, 0x8381C0, 0x16)
    ok(f1c0 == ["push {r4, lr}", "bl #0x83a924", "cmp r0, #0xa", "bne #0x8381d4", "bl #0x829f44", "movs r0, #0x10",
                "bl #0x83a92a", "pop {r4, pc}"],
       f"input assertion: the dispatcher's long-press case 0x8381c0 acts only on page 0x0a: {f1c0}")
    case = h1[fo(0x838216):fo(0x838216) + 10]
    ok(_dis(h1, 0x83820e, 8) == ["subs r1, #0xd", "movs r3, r1", "bl #0x840b0c"]
       and case == bytes.fromhex("07051908191014171900") and 0x838216 + 2 * case[1 + 0x12 - 0xD] == 0x83823E
       and _dis(h1, 0x83823E, 4) == ["bl #0x8381c0"] and 0x838216 + 2 * case[1 + 0x13 - 0xD] == 0x838244
       and _dis(h1, 0x838244, 4) == ["bl #0x83a924"],
       f"input assertion: dispatcher 0x8381de switch table (count, cases 0x0d..0x13, default) {case.hex(' ')}: event 0x12 -> 0x83823e `bl 0x8381c0`, "
       f"event 0x13 -> 0x838244 `bl 0x83a924` (reads the page only)")
    f906 = _dis(h1, 0x83A906, 0x1E)
    ok(f906 == ["ldr r0, [pc, #0x58]", "push {r4, lr}", "subs r0, #0xc", "ldr r0, [r0, #8]", "cmp r0, #0",
                "bne #0x83a922", "ldr r0, [pc, #0x4c]", "movs r2, #0xff", "movs r3, #1", "adds r2, #0xf5",
                "ldr r1, [pc, #0x60]", "subs r0, r0, #4", "bl #0x829ba0", "pop {r4, pc}"]
       and _lit(h1, 0x83A960) == DISP_REC and _lit(h1, 0x83A97C) == 0x83A76B
       and DISP_REC - 0xC + 8 == LIVE_TIMER == DISP_REC - 4,
       f"input assertion: 0x83a906 tests the word [0x20ca48 - 0xc + 8] = {DISP_REC - 0xC + 8:#x} and, only when it is "
       f"0, creates the live-measurement screen timer (callback {_lit(h1, 0x83A97C) & ~1:#x}, 500 ms, repeating) "
       f"with the handle word 0x20ca48 - 4 = {DISP_REC - 4:#x}")
    return res


# ------------------------------------------------------------------------------------------------ blob
def assemble(base, src_text=None):
    if src_text is None:
        src_text = G.read_src(SRC)
    return thumbasm.assemble_listing(src_text, base)


def _regs(op):
    return [r.strip() for r in op.strip("{}").split(",")]


def flow_sweep(blob, base, syms, insns):
    """Register tracking over the blob's code (forward branches only), adapted from build_r12greet.flow_sweep for
    three entries. Returns (problems, stores, loads, calls). Values: ('sp', off) = entry sp + off; ('k', v) = a known
    constant; ('text', None) = TEXT + an index; ('arg', n) = the function's own r<n> at entry; None unknown."""
    text0 = syms["greet_text"]
    starts = {syms[n]: n for n in ENTRIES}
    probs, stores, loads, calls = [], [], [], []
    pending = {}
    st = None
    fn = None

    def meet(states, at):
        states = [s for s in states if s is not None]
        if not states:
            return None
        sps = {s["sp"] for s in states}
        if len(sps) != 1:
            probs.append((hex(at), f"sp differs between paths {sorted(sps)}"))
        out = {"sp": states[0]["sp"], "push": states[0]["push"]}
        for r in set().union(*[set(s) for s in states]) - {"sp", "push"}:
            v = {repr(s.get(r)) for s in states}
            out[r] = states[0].get(r) if len(v) == 1 else None
        return out

    def val(s, r):
        if r == "sp":
            return ("sp", s["sp"])
        return s.get(r)

    def mem(s, i, kind):
        m = re.match(r"(r\d|sp), \[(r\d|sp)(?:, #(0x[0-9a-f]+|\d+))?\]$", i.op_str)
        if not m:
            probs.append((hex(i.address), f"unexpected addressing {i.mnemonic} {i.op_str}"))
            return
        base_v, imm = val(s, m.group(2)), int(m.group(3) or "0", 0)
        size = 1 if i.mnemonic.endswith("b") else 2 if i.mnemonic.endswith("h") else 4
        (stores if kind == "st" else loads).append((i.address, i.mnemonic, base_v, imm, size))
        if base_v is None:
            probs.append((hex(i.address), f"{i.mnemonic} through a register of unknown value"))
        elif base_v[0] == "sp":
            lo, hi = base_v[1] + imm, base_v[1] + imm + size
            flo = -(s["push"] + FRAME)                       # the function's own frame, below its saved registers
            if not (s["sp"] <= lo and hi <= s["sp"] + FRAME and s["sp"] == flo):
                probs.append((hex(i.address), f"{i.mnemonic} at entry sp {lo:+d}..{hi:+d}, outside the 16-byte frame"))
        elif base_v[0] == "k":
            ea = base_v[1] + imm
            okset = STORE_OK if kind == "st" else LOAD_OK
            if (ea, size) not in okset:
                probs.append((hex(i.address), f"{i.mnemonic} of {size} byte(s) at {ea:#x}, not one of "
                                              f"{sorted((hex(a), n) for a, n in okset)}"))
        elif base_v[0] == "text":
            if kind == "st" or not 0 <= imm <= 4 or size != 1:
                probs.append((hex(i.address), f"{i.mnemonic} TEXT + pos + {imm} (only byte loads at +0..+4)"))
        else:
            probs.append((hex(i.address), f"{i.mnemonic} through {base_v}"))

    for i in insns:
        a, mn, op = i.address, i.mnemonic, i.op_str
        if a in starts:
            if st is not None:
                probs.append((hex(a), "falls into a function entry"))
            fn = starts[a]
            st = {"sp": 0, "push": 0, "r0": ("arg", 0), "r1": ("arg", 1), "r2": ("arg", 2), "r3": ("arg", 3)}
        else:
            st = meet([st] + pending.pop(a, []), a)
        if st is None:
            if mn != "nop":
                probs.append((hex(a), "unreachable instruction"))
            continue
        _, w = i.regs_access()
        written = {i.reg_name(r) for r in w} - {"sp", "pc"}
        new = {}
        if mn == "push":
            n = len(_regs(op))
            if st["sp"] != 0 or "lr" not in _regs(op) or n % 2:
                probs.append((hex(a), f"push {op}: not the first sp move / no lr / odd register count"))
            st["sp"] -= 4 * n
            st["push"] = 4 * n
            continue
        if mn == "pop":
            n = len(_regs(op))
            st["sp"] += 4 * n
            if st["sp"] != 0 or "pc" not in _regs(op) or 4 * n != st["push"]:
                probs.append((hex(a), f"pop {op}: sp {st['sp']:+d} after it, or it does not match the push"))
            st = None
            continue
        m = re.match(r"sp, #(0x[0-9a-f]+|\d+)$", op)
        if mn in ("sub", "add") and m:
            st["sp"] += (-1 if mn == "sub" else 1) * int(m.group(1), 0)
            continue
        if mn.startswith("str"):
            mem(st, i, "st")
            continue
        if mn.startswith("ldr"):
            h = struct.unpack_from("<H", blob, a - base)[0]
            if (h & 0xF800) == 0x4800:
                t = ((a + 4) & ~3) + (h & 0xFF) * 4
                new[f"r{(h >> 8) & 7}"] = ("k", struct.unpack_from("<I", blob, t - base)[0])
            else:
                mem(st, i, "ld")
        elif mn == "adr":
            t = ((a + 4) & ~3) + (struct.unpack_from("<H", blob, a - base)[0] & 0xFF) * 4
            new[op.split(",")[0]] = ("text", None) if t == text0 else ("k", t)
        elif mn == "movs" and re.match(r"r\d, #", op):
            new[op.split(",")[0]] = ("k", int(op.split("#")[1], 0))
        elif mn == "mov":
            d, s_ = (x.strip() for x in op.split(","))
            new[d] = val(st, s_)
        elif mn == "adds":
            parts = [x.strip() for x in op.split(",")]
            if len(parts) == 3 and not parts[2].startswith("#"):
                v1, v2 = val(st, parts[1]), val(st, parts[2])
                if v1 and v1[0] == "text" and parts[2] == "r5":
                    new[parts[0]] = ("text", None)
                elif v1 and v2 and v1[0] == "k" and v2[0] == "k":
                    new[parts[0]] = ("k", v1[1] + v2[1])
        elif mn == "bl":
            t = int(op.lstrip("#"), 16)
            calls.append((a, t, st["sp"], fn, tuple(st.get(r) for r in ("r0", "r1", "r2"))))
            if st["sp"] % 8:
                probs.append((hex(a), f"call with sp at entry {st['sp']:+d} (not 8-byte aligned)"))
            for r in ("r0", "r1", "r2", "r3", "r12", "lr"):
                st.pop(r, None)
            continue
        elif mn in ("bx", "blx", "bkpt"):
            probs.append((hex(a), f"{mn} {op}: not allowed in the blob"))
            st = None if mn == "bx" else st
            continue
        elif mn.startswith("b") and mn not in ("bics",):
            t = int(op.lstrip("#"), 16)
            if t <= a:
                probs.append((hex(a), f"backward branch to {t:#x}"))
            pending.setdefault(t, []).append(dict(st))
            if mn == "b":
                st = None
            continue
        for r in written:
            st[r] = new.get(r)
        for r, v in new.items():
            st[r] = v
    for t in pending:
        probs.append((hex(t), "branch target not on an instruction"))
    return probs, stores, loads, calls


def verify_blob(blob, syms, listing, base, src_text=None):
    """[(ok, message)] for the assembled long-press greeting blob."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    md = BF._cs()
    insns_l = [r for r in listing if r[4] == "insn"]
    lits = [r for r in listing if r[4] == "literal"]
    code_end = min(r[0] for r in lits) if lits else base + len(blob)
    have = all(n in syms for n in ENTRIES + ("greet_text", "gs_send", "gl_post"))
    ok(have and insns_l and insns_l[0][0] == base and syms.get("greet_tap") == base
       and base < syms["greet_long"] < syms["greet_step"] < code_end,
       f"entries: greet_tap {syms.get('greet_tap', 0):#x} (= blob base {base:#x}), greet_long "
       f"{syms.get('greet_long', 0):#x}, greet_step {syms.get('greet_step', 0):#x}, pool {code_end:#x}, TEXT "
       f"{syms.get('greet_text', 0):#x}")
    if not have:
        raise BuildError(f"the blob lacks an entry symbol: {sorted(syms)}")
    sweep = list(md.disasm(blob[:code_end - base], base))
    ok(sum(i.size for i in sweep) == code_end - base,
       f"linear capstone sweep decodes all {code_end - base} code bytes ({len(sweep)} instructions, incl. pad)")
    bad_v6, bad_mn, bad_rt = [], [], []
    for addr, b, ln, text, kind in insns_l:
        d = list(md.disasm(b, addr))
        if len(d) != 1 or d[0].size != len(b):
            bad_mn.append((hex(addr), text, "no single decode"))
            continue
        i = d[0]
        if (i.size != 2 and i.mnemonic != "bl") or i.mnemonic.split(".")[0] in V6M_BAD16:
            bad_v6.append((hex(addr), i.mnemonic))
        src_m = re.sub(r"^(\s*[A-Za-z_.$][\w.$]*:)+\s*", "", text).split()[0].lower().split(".")[0]
        if i.mnemonic.split(".")[0] != src_m:
            bad_mn.append((hex(addr), text, i.mnemonic))
        cs_text = f"{i.mnemonic} {i.op_str}".strip()
        if i.mnemonic == "adr":
            cs_text = f"add {i.op_str.split(',')[0]}, pc, {i.op_str.split(',')[1].strip()}"
        try:
            rb, _ = thumbasm.assemble(cs_text, addr)
        except thumbasm.AsmError as e:
            rb = str(e).encode()
        if rb != b:
            bad_rt.append((hex(addr), cs_text, rb.hex()))
    ok(not bad_v6, f"all {len(insns_l)} instructions are ARMv6-M, 16-bit except BL {bad_v6}")
    ok(not bad_mn, f"capstone decodes every instruction to the source mnemonic {bad_mn}")
    ok(not bad_rt, f"capstone's text of every instruction re-assembles (thumbasm) to the same bytes {bad_rt}")
    fn_range = {"greet_tap": (syms["greet_tap"], syms["greet_long"]),
                "greet_long": (syms["greet_long"], syms["greet_step"]),
                "greet_step": (syms["greet_step"], code_end)}

    def fn_of(a):
        return next((n for n, (lo, hi) in fn_range.items() if lo <= a < hi), None)

    br_bad, bl_t, pc_bad, lit_vals, adr_t, odd = [], {}, [], [], [], []
    for i in sweep:
        m = i.mnemonic.split(".")[0]
        if m in ("bx", "blx") or (m == "mov" and i.op_str.startswith("pc")) or m in ("svc", "bkpt", "udf", "cpsid",
                                                                                      "cpsie", "msr", "stm", "ldm"):
            odd.append((hex(i.address), i.mnemonic, i.op_str))
        if m == "bl":
            t = int(i.op_str.lstrip("#"), 16)
            bl_t.setdefault(t, []).append(i.address)
            if t not in EXTERNAL and t != syms["greet_step"]:
                br_bad.append((hex(i.address), "bl", hex(t)))
        elif m.startswith("b") and m not in ("bics", "bkpt", "bx", "blx"):
            t = int(i.op_str.lstrip("#"), 16)
            if not base <= t < code_end or t <= i.address or fn_of(t) != fn_of(i.address):
                br_bad.append((hex(i.address), i.mnemonic, hex(t)))
        h = struct.unpack_from("<H", blob, i.address - base)[0]
        if (h & 0xF800) in (0x4800, 0xA000):
            t = ((i.address + 4) & ~3) + (h & 0xFF) * 4
            if t % 4 or not base <= t <= base + len(blob) - 4:
                pc_bad.append((hex(i.address), hex(t)))
            elif (h & 0xF800) == 0x4800:
                lit_vals.append(struct.unpack_from("<I", blob, t - base)[0])
            else:
                adr_t.append(t)
    ok(not br_bad, f"every B / Bcc lands forward inside its own function; every BL lands on greet_step or exactly one "
                   f"of {sorted(hex(t) for t in EXTERNAL)} {br_bad}")
    ok(set(bl_t) == set(EXTERNAL) | {syms["greet_step"]}
       and bl_t.get(syms["greet_step"], []) and all(fn_of(x) == "greet_long" for x in bl_t[syms["greet_step"]])
       and len(bl_t.get(syms["greet_step"], [])) == 1,
       "BL targets (greet_step only from greet_long): "
       + ", ".join(f"{t:#x} <- {[hex(x) for x in v]}" for t, v in sorted(bl_t.items())))
    ok(not odd, f"no bx, blx, mov pc, svc, bkpt, udf, cps, msr, ldm or stm {odd}")
    ok(not pc_bad, f"every pc-relative load and adr is 4-aligned and inside the blob {pc_bad}")
    want_loads = sorted([GREET_STATE] * 3 + [DISP_REC] * 2 + [LIVE_TIMER, GREET_TIMER, syms["greet_step"] | 1,
                                                                 STEP_MS])
    want_pool = sorted({GREET_STATE, DISP_REC, LIVE_TIMER, GREET_TIMER, syms["greet_step"] | 1, STEP_MS})
    pool_words = sorted(struct.unpack_from("<I", blob, r[0] - base)[0] for r in lits)
    ok(sorted(lit_vals) == want_loads and pool_words == want_pool,
       f"literals: the pool is exactly {[hex(v) for v in want_pool]} ({len(lits)} words: "
       f"{[hex(v) for v in pool_words]}); pc-relative loads {[hex(v) for v in lit_vals]}")
    ok(adr_t == [syms["greet_text"]], f"the only adr points at TEXT {[hex(t) for t in adr_t]}")
    to = syms["greet_text"] - base
    ok(blob[to:to + len(TEXT)] == TEXT and syms["greet_text"] % 4 == 0 and blob[to + len(TEXT):] == bytes(3)
       and len(blob) % 4 == 0,
       f"TEXT = {TEXT.hex(' ')} ({len(TEXT)} bytes), then 3 zero bytes; blob {len(blob)} bytes, ends 4-aligned")
    probs, stores, loads, calls = flow_sweep(blob, base, syms, sweep)
    ok(not probs, f"static store / load sweep and stack balance: no problem {probs}")
    st_ea = sorted({(v[1] + imm, n) if v and v[0] == "k" else f"sp{v[1] + imm:+d}" if v and v[0] == "sp" else "?"
                    for _, _, v, imm, n in stores}, key=str)
    ok(stores and all(v and (v[0] == "sp" or (v[0] == "k" and (v[1] + imm, n) in STORE_OK))
                      for _, _, v, imm, n in stores),
       f"{len(stores)} stores: only into the stack frame or byte stores to 0x20ca5a / 0x20ca5b: "
       f"{[(hex(x[0]), x[1]) if isinstance(x, tuple) else x for x in st_ea]}")
    ld_k = sorted({(v[1] + imm, n) for _, _, v, imm, n in loads if v and v[0] == "k"})
    ok(set(ld_k) == LOAD_OK,
       f"RAM loads (address, size): exactly {[(hex(a), n) for a, n in ld_k]} (each one allowed, every allowed one "
       f"used); the word 0x20ca44 is read, never written")
    ok(calls and all(c[2] % 8 == 0 for c in calls),
       f"sp is 8-byte aligned (relative to entry) at all {len(calls)} calls: "
       f"{[(hex(c[0]), hex(c[1]), c[2]) for c in calls]}")
    pc_calls = [c for c in calls if c[1] == 0x83A92A]
    post_calls = [c for c in calls if c[1] == EVENT_POST]
    ok(len(pc_calls) == 1 and pc_calls[0][3] == "greet_tap" and pc_calls[0][4][0] == ("arg", 0),
       f"greet_tap calls the page change 0x83a92a once, with its own r0 (the event): "
       f"{[(hex(c[0]), c[3], c[4][0]) for c in pc_calls]}")
    ok(len(post_calls) == 1 and post_calls[0][3] == "greet_long"
       and post_calls[0][4] == (("arg", 0), ("arg", 1), ("arg", 2)),
       f"greet_long calls the event post 0x838250 once, with its own r0, r1, r2: "
       f"{[(hex(c[0]), c[3], c[4]) for c in post_calls]}")
    # each of those calls is the last thing before the function's only pop, and no branch passes it
    pops = {}
    for i in sweep:
        if i.mnemonic == "pop":
            pops.setdefault(fn_of(i.address), []).append(i.address)
    last_ok = []
    for c in pc_calls + post_calls:
        f = c[3]
        lo, hi = fn_range[f]
        br = [int(i.op_str.lstrip("#"), 16) for i in sweep if lo <= i.address < hi and i.mnemonic.startswith("b")
              and i.mnemonic not in ("bl", "bics", "bx", "blx", "bkpt") and i.op_str.startswith("#")]
        last_ok.append(pops.get(f) == [c[0] + 4] and all(t <= c[0] for t in br) and
                       not any(i.mnemonic == "b" for i in sweep if lo <= i.address < hi))
    ok(all(last_ok) and len(last_ok) == 2,
       f"in greet_tap and greet_long the stock call is right before the only pop, every branch lands at or before "
       f"it and there is no unconditional b: every path makes the stock call exactly once {last_ok}; pops "
       f"{ {k: [hex(x) for x in v] for k, v in pops.items()} }")
    ops = [f"{i.mnemonic} {i.op_str}" for i in sweep]
    k = [j for j in range(len(ops) - 2) if ops[j] == "ldrb r5, [r4, #1]" and ops[j + 1] == f"cmp r5, #{N_WIN:#x}"
         and ops[j + 2] == f"blo #{syms['gs_send']:#x}"]
    into_send = [i.address for i in sweep if i.mnemonic.startswith("b") and i.op_str == f"#{syms['gs_send']:#x}"]
    before = [i for i in sweep if i.address < syms["gs_send"]][-1]
    use = [j for j in range(len(sweep)) if ops[j] == "adds r2, r2, r5"]
    r5w = [i.address for i in sweep if syms["gs_send"] <= i.address < (sweep[use[0]].address if use else 0)
           and "r5" in {i.reg_name(r) for r in i.regs_access()[1]}]
    ok(len(k) == 1 and len(into_send) == 1 and before.mnemonic == "b" and len(use) == 1 and not r5w
       and N_WIN == 21 and N_WIN - 1 + 4 < len(TEXT),
       f"pos bound: `ldrb r5, [r4, #1]; cmp r5, #21; blo gs_send` is the only way into gs_send (the instruction "
       f"before it is an unconditional b), r5 is not written before `adds r2, r2, r5`: the last TEXT byte read is "
       f"TEXT[20 + 4] = TEXT[24] < {len(TEXT)}")
    # greet_step: the same instructions as r12g1's (text compare of the source lines)
    if src_text is not None:
        g1_lines = _step_lines(G.read_src(G.SRC))
        g2_lines = _step_lines(src_text)
        ok(g2_lines and g2_lines == g1_lines,
           f"greet_step's source instructions ({len(g2_lines or [])} lines) are the same as r12_greet.s's (r12g1), "
           f"line by line")
    return res


def _step_lines(src):
    """The instruction lines of greet_step (from its label to .pool), comments and spacing removed."""
    if src is None:
        return None
    out, on = [], False
    for line in src.splitlines():
        s = line.split("@")[0].strip()
        if s.startswith("greet_step:"):
            on = True
            continue
        if on:
            if s == ".pool":
                break
            if s:
                out.append(" ".join(s.split()))
    return out


# ------------------------------------------------------------------------------------------------ build
def set_greeting(text):
    """Use `text` (1-16 characters a 7-segment cell can show) for r12g1 and r12g2 in this process."""
    global TEXT
    TEXT = G.set_greeting(text)
    return TEXT


def build(h1, src_text=None, want_sha=H1_SHA):
    """In-memory build. Returns a dict with the image and every check (ok, message). Raises BuildError on a
    refused input (sha, old bytes)."""
    checks = input_checks(h1, want_sha)
    img0 = Image(h1)
    base = append_addr(img0)
    if src_text is None:
        src_text = G.read_src(SRC)
    blob, syms, listing = assemble(base, src_text)
    checks += verify_blob(blob, syms, listing, base, src_text)
    a, old_a, new_a = EDIT_A
    new_b = fwbuild.bl_encode(HOOK_B, syms["greet_tap"])
    new_c = fwbuild.bl_encode(HOOK_C, syms["greet_long"])
    pats = [(hex(a), old_a, new_a, "edit A (page-change tick store -> nop)"),
            (hex(HOOK_C), HOOK_C_OLD, new_c, "edit C (long press: bl 0x838250 -> bl greet_long)"),
            (hex(HOOK_B), HOOK_B_OLD, new_b, "edit B (tap: bl 0x83a92a -> bl greet_tap)")]
    img, log = fwbuild.apply_patches(img0, pats)
    if append_addr(img) != base:
        raise BuildError("patching changed the payload length")
    pad = bytes([0xFF]) * ((-len(img.payload)) % 4)
    img.payload += pad + blob
    img.recompute()
    out = img.build()
    end = 0x826000 + len(out) - WRAP
    dec = _dis(out, HOOK_B, 4)
    checks.append((dec == [f"bl #{syms['greet_tap']:#x}"] and not pad,
                   f"edit B new bytes {new_b.hex(' ')} decode as {dec} (greet_tap {syms['greet_tap']:#x}); no pad "
                   f"before the blob ({len(pad)} bytes)"))
    dec = _dis(out, HOOK_C, 4)
    checks.append((dec == [f"bl #{syms['greet_long']:#x}"],
                   f"edit C new bytes {new_c.hex(' ')} decode as {dec} (greet_long {syms['greet_long']:#x})"))
    dec = _dis(out, a, 2)
    checks.append((dec == ["nop"], f"edit A new bytes {new_a.hex(' ')} decode as {dec}"))
    lv = img.checks()
    fails = [m for l, m in lv if l == "FAIL"]
    warns = [m for l, m in lv if l == "WARN"]
    checks.append((not fails and all(m == FW_WARN_OK for m in warns),
                   f"fwbuild checks: no FAIL; the only WARN is its R09 hardware-string compare ({FW_WARN_OK}): "
                   f"FAIL {fails}, WARN {warns}"))
    body_len = len(out) - WRAP
    checks.append((body_len <= BODY_LIMIT, f"body {body_len:#x} <= {BODY_LIMIT:#x} (erase-ahead limit)"))
    checks.append((end <= APP_LIMIT, f"image ends at {end:#x} <= {APP_LIMIT:#x} (app slot end)"))
    checks.append((out[fo(H1_TABLE):fo(H1_TABLE) + 16] == H1_TABLE_BYTES,
                   f"the c0 window table at {H1_TABLE:#x} and its (0, 0) terminator are unchanged"))
    checks.append((img.hdr["ctrl_flag"] == 0x0981 and img.hdr["image_id"] == 0x2793
                   and img.hdr["image_base"] == 0x826000 and out[0x10:0x50] == h1[0x10:0x50],
                   "ctrl_flag 0x0981, image id 0x2793, image_base 0x826000, wrapper fw/hw strings unchanged"))
    bc = r12branchcheck.problems(out, h1)
    checks.append((not bc, f"r12branchcheck D (no BL past the payload end {r12branchcheck.payload_end(out):#x}) and V "
                           f"against r12h1 (every branch in a changed byte lands in ROM / RAM / app code) "
                           f"{[(hex(x[0]), x[1], hex(x[2])) for x in bc]}"))
    import pathcheck
    body = out[WRAP:]
    callers = {syms[n]: [] for n in ENTRIES}
    own_bl = [r[0] for r in G.res_listing_bl(listing, syms["greet_step"])]
    for x in range(0x826000, 0x826000 + len(body) - 3, 2):
        t = pathcheck.bl_at(body, x)
        if t in callers:
            callers[t].append(x)
    checks.append((callers[syms["greet_tap"]] == [HOOK_B] and callers[syms["greet_long"]] == [HOOK_C]
                   and callers[syms["greet_step"]] == own_bl and len(own_bl) == 1
                   and syms["greet_long"] <= own_bl[0] < syms["greet_step"],
                   f"BL / B.W callers: greet_tap <- {[hex(c) for c in callers[syms['greet_tap']]]} (want only "
                   f"{HOOK_B:#x}); greet_long <- {[hex(c) for c in callers[syms['greet_long']]]} (want only "
                   f"{HOOK_C:#x}); greet_step <- {[hex(c) for c in callers[syms['greet_step']]]} (want only "
                   f"greet_long's own BL)"))
    refs = r12branchcheck.refs_into(out, base, end, exclude=(base, end))
    srcs = sorted({r[0] for r in refs})
    want_refs = {HOOK_B: syms["greet_tap"], HOOK_C: syms["greet_long"]}
    checks.append((srcs == sorted(want_refs) and all(r[3] == want_refs[r[0]] for r in refs),
                   f"refs_into({base:#x}, {end:#x}, excluding the blob itself): the only references from the rest of "
                   f"the image are {HOOK_B:#x} -> greet_tap and {HOOK_C:#x} -> greet_long: "
                   f"{[(hex(r[0]), r[2], hex(r[3])) for r in refs]}"))
    hdr_ok, diffs = diff_checks(h1, out, base, blob, new_b, new_c)
    checks += hdr_ok
    import r12update
    pf, facts = r12update.preflight(out)
    checks.append((not pf, f"r12update.preflight U1-U12: {len(pf)} refusal(s) {pf}; {facts['chunks']} 03 chunks; "
                           f"not the stock file: {not facts['is_stock']}"))
    return {"image": out, "blob": blob, "syms": syms, "listing": listing, "base": base, "end": end, "checks": checks,
            "patches": pats, "log": log, "in_flash_sha256": in_flash_sha(out), "diffs": diffs, "new_b": new_b,
            "new_c": new_c}


_diff = G._diff


def diff_checks(h1, out, base, blob, new_b, new_c):
    """The diff against r12h1, file form and in-flash form. Returns ([(ok, msg)], {form: [(offset, old, new, why)]})."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    a = EDIT_A[0]
    span_a = set(range(fo(a), fo(a) + 2))
    span_b = set(range(fo(HOOK_B), fo(HOOK_B) + 4))
    span_c = set(range(fo(HOOK_C), fo(HOOK_C) + 4))
    app = set(range(len(h1), len(out)))
    hdr = {o for o0, n, _ in HDR_FIELDS for o in range(o0, o0 + n)}
    d = _diff(h1, out)
    extra = [x for x in d if x not in span_a | span_b | span_c | app | hdr]
    da, db, dc = ([x for x in d if x in s] for s in (span_a, span_b, span_c))
    dh = [x for x in d if x in hdr]
    rows = {"file": [], "in-flash": []}
    for x in dh:
        rows["file"].append((x, h1[x] if x < len(h1) else None, out[x], field_of(x)))
    ok(not extra and da == sorted(span_a) and len(db) >= 1 and len(dc) >= 1 and out[len(h1):] == blob
       and out[fo(HOOK_B):fo(HOOK_B) + 4] == new_b and out[fo(HOOK_C):fo(HOOK_C) + 4] == new_c,
       f"file form vs r12h1: {len(d)} differing bytes = edit A {len(da)} of 2, edit B {len(db)} of 4, edit C {len(dc)} "
       f"of 4 (BL bytes not counted are equal by chance), the {len(app)} appended bytes (= the blob, no pad), and "
       f"{len(dh)} header bytes in the fields fwbuild sets; unexplained: {[hex(x) for x in extra]}")
    fields = {}
    for x in dh:
        fields.setdefault(field_of(x), []).append(x)
    ok(set(fields) <= {n for _, _, n in HDR_FIELDS},
       "file-form header bytes that differ, by field: " + "; ".join(
           f"{k}: file {min(v):#x}..{max(v):#x} ({len(v)} bytes) {bytes(h1[o] for o in v).hex()} -> "
           f"{bytes(out[o] for o in v).hex()}" for k, v in fields.items()))
    fa = bytearray(h1[WRAP:])
    fa[2] &= 0x7F
    fb = bytearray(out[WRAP:])
    fb[2] &= 0x7F
    d2 = _diff(fa, fb)
    hdr2 = {o - WRAP for o in hdr if o >= WRAP}
    app2 = {x - WRAP for x in app}
    extra2 = [x for x in d2 if x not in {s - WRAP for s in span_a | span_b | span_c} | app2 | hdr2]
    dh2 = [x for x in d2 if x in hdr2]
    for x in dh2:
        rows["in-flash"].append((x, fa[x], fb[x], field_of(x + WRAP)))
    f2 = {}
    for x in dh2:
        f2.setdefault(field_of(x + WRAP), []).append(x)
    ok(not extra2 and fb[2] & 0x80 == 0,
       f"in-flash form vs r12h1 in-flash form: {len(d2)} differing bytes = edit A, edit B, edit C, the appended bytes, "
       f"and header bytes: " + "; ".join(f"{k}: in-flash offset {min(v):#x}..{max(v):#x} ({len(v)} bytes)"
                                         for k, v in f2.items()) + f"; unexplained {[hex(x) for x in extra2]}")
    return res, rows


def diff_vs_g1(g1, out):
    """For information: where r12g2 differs from r12g1 (file form), grouped. Returns a list of text lines."""
    d = _diff(g1, out)
    hdr = {o for o0, n, _ in HDR_FIELDS for o in range(o0, o0 + n)}
    groups = {}
    for x in d:
        if x in hdr:
            k = f"header: {field_of(x)}"
        elif fo(HOOK_C) <= x < fo(HOOK_C) + 4:
            k = f"edit C site {HOOK_C:#x}"
        elif fo(HOOK_B) <= x < fo(HOOK_B) + 4:
            k = f"edit B site {HOOK_B:#x}"
        elif fo(EDIT_A[0]) <= x < fo(EDIT_A[0]) + 2:
            k = f"edit A site {EDIT_A[0]:#x}"
        elif x >= fo(H1_END):
            k = f"appended range from {H1_END:#x} (r12g1 blob {len(g1) - fo(H1_END)} bytes, r12g2 blob " \
                f"{len(out) - fo(H1_END)} bytes)"
        else:
            k = "OTHER (unexpected)"
        groups.setdefault(k, []).append(x)
    lines = [f"r12g2 vs r12g1 (file form, for information): {len(d)} differing byte positions"]
    for k, v in groups.items():
        lines.append(f"  {k}: {len(v)} byte(s), file {min(v):#x}..{max(v):#x}")
    same_b = g1[fo(HOOK_B):fo(HOOK_B) + 4] == out[fo(HOOK_B):fo(HOOK_B) + 4]
    same_a = g1[fo(EDIT_A[0]):fo(EDIT_A[0]) + 2] == out[fo(EDIT_A[0]):fo(EDIT_A[0]) + 2]
    lines.append(f"  edit A bytes the same as r12g1: {same_a}; edit B bytes the same as r12g1 (greet_tap at the same "
                 f"address): {same_b}; everything below {H1_END:#x} outside A, B, C and the header: "
                 f"{'the same' if 'OTHER (unexpected)' not in groups else 'DIFFERENT'}")
    return lines, groups


# ------------------------------------------------------------------------------------------------ output
def build_with_fwbuild_cli(h1_path, out_path, res, tmp):
    """fwbuild's own `build` command with a temp patch file (edits A, B, C) and the blob (--append)."""
    p = os.path.join(tmp, "r12g2-edits.patch")
    with open(p, "w", encoding="utf-8") as f:
        f.write("# TEMP, written by build_r12greet2.py for one fwbuild run\n")
        for where, old, new, why in res["patches"]:
            f.write(f"{where}  {old.hex(' ')} -> {new.hex(' ')}   # {why}\n")
    bp = os.path.join(tmp, "r12_greet2.bin")
    with open(bp, "wb") as f:
        f.write(res["blob"])
    argv = ["build", h1_path, "-o", out_path, "--patch", p, "--append", bp]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            rc = fwbuild.main(argv)
        except SystemExit as e:
            rc = e.code
    if rc not in (0, None):
        raise BuildError(f"fwbuild build failed: {rc}\n{buf.getvalue()}")
    return buf.getvalue(), argv


def print_report(res, h1_path, h1):
    s = res["syms"]
    lit_lo = min(r[0] for r in res["listing"] if r[4] == "literal")
    print("image    r12g2 (r12h1 + greeting on a long press)")
    print(f"input    {os.path.basename(h1_path)}  sha256 {sha(h1)}")
    print(f"blob     {os.path.basename(SRC)} -> {len(res['blob'])} bytes at {res['base']:#x}..{res['base'] + len(res['blob']):#x}; "
          f"greet_tap {s['greet_tap']:#x}, greet_long {s['greet_long']:#x}, greet_step {s['greet_step']:#x}, "
          f"literal pool {lit_lo:#x}, TEXT {s['greet_text']:#x}")
    for where, old, new, why in res["patches"]:
        print(f"edit     {where}  {old.hex(' ')} -> {new.hex(' ')}   {why}")
    print("header bytes that differ from r12h1 (file form; the in-flash form has the same Realtek-header bytes at "
          "offset - 0x50, and no wrapper):")
    for x, o, n, why in res["diffs"]["file"]:
        print(f"  file {x:#06x}  {o:02x} -> {n:02x}  {why}")
    for x, o, n, why in res["diffs"]["in-flash"]:
        print(f"  in-flash {x:#06x}  {o:02x} -> {n:02x}  {why}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("h1", help="the r12h1 image (read only)")
    ap.add_argument("--out", help="output image (default out/r12/greet2/images/RT11CR_1.00.08_250514-r12g2-longpress"
                                  ".bin); never under data/")
    ap.add_argument("--check-only", action="store_true", help="build in memory and check; write nothing")
    ap.add_argument("--greeting", default=G.GREETING_DEFAULT,
                    help=f"text shown on a long press: 1-16 characters a 7-segment cell can show "
                         f"(default {G.GREETING_DEFAULT!r})")
    a = ap.parse_args(argv)
    try:
        set_greeting(a.greeting)
    except ValueError as e:
        ap.error(str(e))
    out_path = a.out or OUT
    if not a.check_only:
        BF._refuse_out(out_path)
    with open(a.h1, "rb") as f:
        h1 = f.read()
    try:
        res = build(h1)
        res2 = build(h1)
        g1 = G.build(h1)                    # r12g1 with the unchanged build_r12greet.py, for the comparison
    except (BuildError, thumbasm.AsmError, ValueError, struct.error, KeyError) as e:
        print(f"BUILD ERROR: {type(e).__name__}: {e}")
        return 1
    res["checks"].append((res2["image"] == res["image"],
                          f"two in-memory builds are byte-identical (sha256 {sha(res['image'])[:16]}... both)"))
    res["checks"].append((not [m for k, m in g1["checks"] if not k],
                          f"r12g1 (tap greeting, build_r12greet.py) built in memory with the same text for the "
                          f"comparison: sha256 {sha(g1['image'])[:16]}..., its checks all OK"))
    lines, groups = diff_vs_g1(g1["image"], res["image"])
    res["checks"].append(("OTHER (unexpected)" not in groups,
                          "r12g2 vs r12g1: differences only in the edit C site, the appended range and the header "
                          "fields"))
    print_report(res, a.h1, h1)
    print(f"greeting {a.greeting!r} -> TEXT {TEXT.hex(' ')}")
    for line in lines:
        print(line)
    bad = 0
    for good, msg in res["checks"]:
        print(f"[{'OK' if good else 'FAIL':4}] {msg}")
        bad += not good
    if bad:
        print(f"{bad} check(s) failed; nothing written")
        return 1
    print(f"image    {len(res['image'])} bytes, end {res['end']:#x}, sha256 {sha(res['image'])}")
    print(f"in-flash sha256 {res['in_flash_sha256']} (file[0x50:] with ctrl_flag bit 7 cleared)")
    stage = tempfile.mkdtemp(prefix="build-r12greet2-")
    try:
        if os.path.normcase(os.path.abspath(stage)).startswith(os.path.normcase(PROJECT) + os.sep):
            raise SystemExit("refusing: the temp folder is inside the project")
        tmp_out = os.path.join(stage, os.path.basename(out_path))
        log, argv_used = build_with_fwbuild_cli(a.h1, tmp_out, res, stage)
        with open(tmp_out, "rb") as f:
            disk = f.read()
        at = re.findall(r"append \S+: (\d+) bytes at flash (0x[0-9a-f]+)", log)
        at_ok = [(int(n), int(x, 16)) for n, x in at] == [(len(res["blob"]), res["base"])]
        same = disk == res["image"]
        import r12read
        try:
            rr = r12read.load_fw(tmp_out)
            rr_ok = rr["expected_sha256"] == res["in_flash_sha256"] and rr["sha256"] == sha(disk) \
                and not rr["is_stock_file"]
            rr_msg = (f"r12read.load_fw accepts the file; its expected in-flash sha256 {rr['expected_sha256'][:16]}... "
                      f"equals this tool's")
        except Exception as e:
            rr_ok, rr_msg = False, f"r12read.load_fw refused the file: {type(e).__name__}: {e}"
        print(f"[{'OK' if at_ok else 'FAIL':4}] fwbuild appended the blob at {[x for _, x in at]} (greet_tap)")
        print(f"[{'OK' if same else 'FAIL':4}] fwbuild's own CLI output (temp folder outside the project) is "
              f"byte-identical to the in-memory build")
        print(f"[{'OK' if rr_ok else 'FAIL':4}] {rr_msg}")
        if not (same and at_ok and rr_ok):
            print("\n".join(log.splitlines()[-20:]))
            print("nothing written")
            return 1
        if a.check_only:
            print("check only: nothing written")
            return 0
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        shutil.move(tmp_out, out_path)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    with open(out_path, "rb") as f:
        moved = f.read()
    if moved != res["image"]:
        print(f"[FAIL] the file at {out_path} after the move differs from the checked build")
        return 1
    d = os.path.dirname(os.path.abspath(out_path))
    name = os.path.basename(out_path)
    with open(os.path.join(d, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{sha(moved)}  {name}\n")
    with open(os.path.join(d, "IN-FLASH-SHA256.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{res['in_flash_sha256']}  {name} (app in flash after install: file[0x50:] with ctrl_flag bit 7 "
                f"cleared)\n")
    print("fwbuild  " + " ".join(os.path.basename(x) if os.sep in x or "/" in x else x for x in argv_used)
          + "   (patch file, blob and fwbuild's output were temp files; the checked output was then moved into place)")
    print(f"wrote    {toolrun.shown(out_path)}  size {len(moved)}")
    print(f"sha256   {sha(moved)}")
    print(f"in-flash {res['in_flash_sha256']}")
    print(f"wrote    SHA256SUMS and IN-FLASH-SHA256.txt in {toolrun.shown(d)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
