"""build_r12greet.py IN_R12H1 [--out PATH] [--check-only] -- build the greeting image r12g1 for the COLMI R12:
the r12h1 image (out/r12/r6/images/RT11CR_1.00.08_250514-r12h1-security.bin, sha256 a9d505d7...) plus a scrolling
greeting on the FIRST tap after each restart (source r12_greet.s). Static: assembles, patches and writes
bytes. It never runs, emulates, flashes or uploads anything, never contacts a ring (any Bluetooth import is blocked
in this process through build_r12fix), and refuses to write under data/.

    python -I -B tools/build_r12greet.py out/r12/r6/images/RT11CR_1.00.08_250514-r12h1-security.bin
    -> out/r12/greet/images/RT11CR_1.00.08_250514-r12g1-greeting.bin (+ SHA256SUMS, IN-FLASH-SHA256.txt)

The image = r12h1 with exactly:
  edit A  0x83a944  08 60 -> 00 bf   `str r0, [r1]` -> nop in the page change 0x83a92a: the page-change tick is no
          longer stored into 0x20ca60 (one literal reference, pool 0x83a980 loaded at 0x83a942; no reader found).
          0x20ca60 becomes the greeting's timer handle (zero from boot, .bss).
  edit B  0x83ac18  ff f7 87 fe (bl 0x83a92a) -> bl greet_tap   in the P1_1 tap timer callback 0x83abba: only the
          short-tap path changes.
  blob    r12_greet.s assembled at the first 4-aligned address at/after r12h1's end 0x848868 and appended; r12h1's
          bytes, the c0 window table at 0x848858 and its (0, 0) terminator stay as they are.
  header  the fields fwbuild recomputes: wrapper body_len (x2) and sum32, Realtek payload_len and digest.

Hard checks (each one fails the build; nothing is written unless all pass):
  - input: file sha256 a9d505d7... (and its in-flash sha256 6c462656...), append address 0x848868;
  - old bytes at A and B, and what they decode to (A: `ldr r1, =0x20ca60; str r0, [r1]`; B: `bl 0x83a92a`); the
    literal 0x20ca60 appears exactly once in the image (0x83a980), 0x20ca5a / 0x20ca5b never;
  - blob: capstone decodes every code byte, each instruction to the source mnemonic, and capstone's text re-assembles
    (thumbasm) to the same bytes; 16-bit ARMv6-M except BL; every B / Bcc lands inside the blob's code and goes
    forward; every BL lands inside the blob or on exactly 0x828bd4, 0x83a92a, 0x83a6f6, 0x829ba0; no bx / blx / mov
    pc; every pc-relative load and adr is 4-aligned and inside the blob; the literals are exactly the five expected
    words; the text bytes are the 25 expected bytes;
  - static store sweep (register tracking over the forward-only code): every store goes through sp into the
    function's own 16-byte frame, or to 0x20ca5a / 0x20ca5b; loads only from the stack, from 0x20ca5a / 0x20ca5b /
    0x20ca4b / 0x20ca4c, from the blob's literals and from TEXT at offsets 0..4 of TEXT + pos; pos is compared with
    21 (= 25 - 4) before it is used; each function's push / pop and sp moves balance on every path, and sp is 8-byte
    aligned (relative to entry) at every call;
  - image: fwbuild checks (no FAIL; the only WARN is the R09 hardware-string compare); image end <= 0x84a000; body
    <= 0x235ad; r12branchcheck D and V (V against r12h1); greet_tap's only caller is the BL at 0x83ac18, and every
    reference into the appended range comes from that BL (refs_into); r12update.preflight U1-U12; ctrl_flag, image
    id, image base and the wrapper strings unchanged;
  - the full diff against r12h1, in the file form and in the in-flash form (file[0x50:] with ctrl_flag bit 7
    cleared), is exactly A, B, the appended bytes and the header fields fwbuild sets; each differing header byte
    is listed with its field;
  - two in-memory builds byte-identical; fwbuild's own CLI (inputs and output in a temp folder outside the project)
    gives the same bytes; r12read.load_fw accepts the file and its expected in-flash sha256 equals this tool's.
--check-only does every in-memory check and writes nothing.
"""
import sys, os, io, re, struct, hashlib, argparse, tempfile, shutil, contextlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import build_r12fix as BF               # noqa: E402  (blocks bleak in this process; imported unchanged)
import fwbuild                          # noqa: E402
import thumbasm                         # noqa: E402
import r12branchcheck                   # noqa: E402
import toolrun                          # noqa: E402
from fwbuild import Image, WRAP, PAY    # noqa: E402

PROJECT = BF.PROJECT
H1_SHA = "a9d505d7d56f57cedab2d68421ef1c4208a85f7b0294cbd6418b5f2c274144e2"
H1_INFLASH = "6c462656e25fec2d9f6784b5139d362f875e99d3cc07e2859083023ca866174f"
H1_END = 0x848868                       # r12h1 app end = first append address
H1_TABLE = 0x848858                     # r12h1 c0 window table: W1 then the (0, 0) terminator
H1_TABLE_BYTES = struct.pack("<4I", 0x826000, 0x84A000, 0, 0)
SRC = os.path.join(HERE, "r12_greet.s")
OUT_DIR = os.path.join(toolrun.out_root(), "r12", "greet", "images")
OUT = os.path.join(OUT_DIR, "RT11CR_1.00.08_250514-r12g1-greeting.bin")
APP_LIMIT, BODY_LIMIT = BF.APP_LIMIT, BF.BODY_LIMIT
EDIT_A = (0x83A944, bytes.fromhex("0860"), bytes.fromhex("00bf"))
A_LDR = 0x83A942                        # ldr r1, [pc, #0x3c] -> pool 0x83a980 = 0x20ca60
A_POOL = 0x83A980
HOOK_B = 0x83AC18
HOOK_B_OLD = bytes.fromhex("fff787fe")  # bl 0x83a92a
EXTERNAL = {0x828BD4: "0x828bd4 screen blocked?", 0x83A92A: "0x83a92a page change",
            0x83A6F6: "0x83a6f6 send screen frame", 0x829BA0: "0x829ba0 qc_timer_restart"}
GREET_STATE, GREET_POS, GREET_TIMER, DISP_REC = 0x20CA5A, 0x20CA5B, 0x20CA60, 0x20CA48
STORE_OK = {GREET_STATE, GREET_POS}
LOAD_OK = {GREET_STATE, GREET_POS, DISP_REC + 3, DISP_REC + 4}
TEXT = None                             # set below from GREETING_DEFAULT (set_greeting)
N_WIN = 25 - 4                          # 21 windows of 5 cells (TEXT is always 25 bytes)
STEP_MS = 380
FRAME = 16                              # greet_step's stack frame
FW_WARN_OK = BF.FW_WARN_OK
V6M_BAD16 = BF.V6M_BAD16
# header bytes fwbuild sets (file offsets) and their field names
HDR_FIELDS = [(0x04, 4, "wrapper body_len"), (0x08, 4, "wrapper body_len (copy)"), (0x0C, 4, "wrapper sum32"),
              (WRAP + 0x08, 4, "Realtek header payload_len"), (WRAP + 0x174, 32, "Realtek header digest (SHA-256)")]


# ---- the greeting text: 16 cells of a 7-segment screen (segment bits a=0x01 b=0x02 c=0x04 d=0x08 e=0x10 f=0x20
# g=0x40), framed by 4 blank cells before and 5 after (TEXT is always 25 bytes, so N_WIN and every bound check stay
# the same). Characters a 7-segment cell cannot show are refused.
SEG7 = {" ": 0x00, "-": 0x40, "_": 0x08, "0": 0x3F, "1": 0x06, "2": 0x5B, "3": 0x4F, "4": 0x66, "5": 0x6D, "6": 0x7D,
        "7": 0x07, "8": 0x7F, "9": 0x6F, "A": 0x77, "b": 0x7C, "C": 0x39, "c": 0x58, "d": 0x5E, "E": 0x79, "F": 0x71,
        "G": 0x3D, "H": 0x76, "h": 0x74, "I": 0x30, "i": 0x10, "J": 0x1E, "L": 0x38, "n": 0x54, "O": 0x3F, "o": 0x5C,
        "P": 0x73, "q": 0x67, "r": 0x50, "S": 0x6D, "t": 0x78, "U": 0x3E, "u": 0x1C, "y": 0x6E}
GREETING_DEFAULT = "HELLO"
GREETING_CELLS = 16


GREETING_BLANK = "the greeting must show at least one character, not only spaces"


def encode_greeting(text):
    """25 TEXT bytes for `text` (1-16 characters from SEG7, at least one of them not blank; a letter missing in one
    case is taken from the other). An all-blank greeting is refused: its cells would all be zero, which cannot be told
    apart from an erased slot (knownbuilds.text_valid refuses it too)."""
    if not 1 <= len(text) <= GREETING_CELLS:
        raise ValueError(f"the greeting must be 1-{GREETING_CELLS} characters")
    if text.isspace():
        raise ValueError(GREETING_BLANK)
    cells = []
    for ch in text:
        for c in (ch, ch.upper(), ch.lower()):
            if c in SEG7:
                cells.append(SEG7[c])
                break
        else:
            raise ValueError(f"{ch!r} cannot be shown on a 7-segment cell; usable: {''.join(sorted(SEG7))!r}")
    if not any(cells):
        raise ValueError(GREETING_BLANK)
    return bytes(4) + bytes(cells) + bytes(GREETING_CELLS - len(cells)) + bytes(5)


def text_lines(text_bytes):
    """The four .byte lines of greet_text for these 25 bytes (layout as in the .s files: 4, 8, 8, 5)."""
    rows = [text_bytes[0:4], text_bytes[4:12], text_bytes[12:20], text_bytes[20:25]]
    return ["        .byte   " + ", ".join(f"0x{b:02x}" for b in r) for r in rows]


def read_src(path, text_bytes=None):
    """The source file with its greet_text block set to `text_bytes` (default: the current TEXT)."""
    text_bytes = TEXT if text_bytes is None else text_bytes
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    i = lines.index("greet_text:")
    if lines[i + 5] != "greet_end:":
        raise ValueError(f"{os.path.basename(path)}: greet_text block not in the expected 4-line form")
    lines[i + 1:i + 5] = text_lines(text_bytes)
    return "\n".join(lines) + "\n"


def set_greeting(text):
    """Use `text` as the greeting for every later build in this process."""
    global TEXT
    TEXT = encode_greeting(text)
    return TEXT


TEXT = encode_greeting(GREETING_DEFAULT)


class BuildError(Exception):
    pass


sha = BF.sha
fo = BF.fo
in_flash_sha = BF.in_flash_sha
append_addr = BF.append_addr


def field_of(off):
    for o, n, name in HDR_FIELDS:
        if o <= off < o + n:
            return name
    return None


# ------------------------------------------------------------------------------------------------ input
def input_checks(h1, want_sha=H1_SHA):
    """Refuses (BuildError) an input that is not r12h1 or whose bytes at A / B are not the expected ones. Returns
    [(ok, message)] for the log."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    if sha(h1) != want_sha:
        raise BuildError(f"input sha256 {sha(h1)[:16]}... is not r12h1 ({want_sha[:16]}...)")
    ok(True, f"input is r12h1: file sha256 {sha(h1)}")
    if want_sha == H1_SHA:
        ok(in_flash_sha(h1) == H1_INFLASH, f"input assertion: r12h1 in-flash sha256 {in_flash_sha(h1)[:16]}... = "
                                           f"{H1_INFLASH[:16]}... (IN-FLASH-SHA256.txt)")
    img = Image(h1)
    if append_addr(img) != H1_END or 0x826000 + len(h1) - WRAP != H1_END:
        raise BuildError(f"r12h1 ends at {0x826000 + len(h1) - WRAP:#x}, append address {append_addr(img):#x}; "
                         f"expected {H1_END:#x}")
    ok(True, f"r12h1 ends at {H1_END:#x}; the first 4-aligned append address is {append_addr(img):#x}")
    ok(h1[fo(H1_TABLE):fo(H1_TABLE) + 16] == H1_TABLE_BYTES,
       f"r12h1 c0 window table at {H1_TABLE:#x} = W1 0x826000-0x84a000 then (0, 0)")
    md = BF._cs()
    a, old, _ = EDIT_A
    if h1[fo(a):fo(a) + 2] != old:
        raise BuildError(f"edit A: bytes at {a:#x} are {h1[fo(a):fo(a) + 2].hex()}, expected {old.hex()}")
    d = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(h1[fo(A_LDR):fo(A_LDR) + 4], A_LDR)]
    pool = struct.unpack_from("<I", h1, fo(A_POOL))[0]
    lit = BF._f12_ldr_lit(h1, A_LDR)
    if d != ["ldr r1, [pc, #0x3c]", "str r0, [r1]"] or pool != GREET_TIMER or not lit or lit[2] != A_POOL:
        raise BuildError(f"edit A: {A_LDR:#x} is {d}, pool {A_POOL:#x} = {pool:#x}; expected `ldr r1, =0x20ca60; "
                         f"str r0, [r1]`")
    ok(True, f"edit A old bytes: {a:#x} = {old.hex(' ')}; {A_LDR:#x}/{a:#x} decode as {d}, the literal at "
             f"{A_POOL:#x} is {pool:#x}")
    if h1[fo(HOOK_B):fo(HOOK_B) + 4] != HOOK_B_OLD:
        raise BuildError(f"edit B: bytes at {HOOK_B:#x} are {h1[fo(HOOK_B):fo(HOOK_B) + 4].hex()}, expected "
                         f"{HOOK_B_OLD.hex()}")
    d = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(h1[fo(HOOK_B):fo(HOOK_B) + 4], HOOK_B)]
    if d != ["bl #0x83a92a"]:
        raise BuildError(f"edit B: {HOOK_B:#x} decodes as {d}, expected bl 0x83a92a")
    ok(True, f"edit B old bytes: {HOOK_B:#x} = {HOOK_B_OLD.hex(' ')} = {d[0]}")
    body = h1[WRAP:]
    words = {}
    for o in range(len(body) - 3):
        w = struct.unpack_from("<I", body, o)[0]
        if w in (GREET_STATE, GREET_POS, GREET_TIMER):
            words.setdefault(w, []).append(0x826000 + o)
    ok(words.get(GREET_TIMER) == [A_POOL] and GREET_STATE not in words and GREET_POS not in words,
       f"input assertion: as a 32-bit word at any byte offset, 0x20ca60 occurs only at {A_POOL:#x} (the edit A "
       f"literal) and 0x20ca5a / 0x20ca5b never: {({hex(k): [hex(x) for x in v] for k, v in words.items()})}")
    return res


# ------------------------------------------------------------------------------------------------ blob
def assemble(base, src_text=None):
    if src_text is None:
        src_text = read_src(SRC)
    return thumbasm.assemble_listing(src_text, base)


def _regs(op):
    return [r.strip() for r in op.strip("{}").split(",")]


def flow_sweep(blob, base, code_end, syms, insns):
    """Register tracking over the blob's code (forward branches only). Returns (problems, stores, loads, calls).
    Values: ('sp', off) = entry sp + off; ('k', v) = a known constant; ('text', None) = TEXT + an index; None unknown."""
    text0 = syms["greet_text"]
    starts = {syms["greet_tap"], syms["greet_step"]}
    probs, stores, loads, calls = [], [], [], []
    pending = {}
    st = None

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
            if not all(x in okset for x in range(ea, ea + size)):
                probs.append((hex(i.address), f"{i.mnemonic} at {ea:#x}, not in {sorted(hex(x) for x in okset)}"))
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
            st = {"sp": 0, "push": 0}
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
            calls.append((a, t, st["sp"]))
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


def verify_blob(blob, syms, listing, base):
    """[(ok, message)] for the assembled greeting blob."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    md = BF._cs()
    insns_l = [r for r in listing if r[4] == "insn"]
    lits = [r for r in listing if r[4] == "literal"]
    code_end = min(r[0] for r in lits) if lits else base + len(blob)
    ok(insns_l and insns_l[0][0] == base and syms.get("greet_tap") == base and "greet_step" in syms
       and "greet_text" in syms,
       f"entries: greet_tap {syms.get('greet_tap', 0):#x} (= blob base {base:#x}), greet_step "
       f"{syms.get('greet_step', 0):#x}, TEXT {syms.get('greet_text', 0):#x}")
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
            if not base <= t < code_end or t <= i.address:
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
    ok(not br_bad, f"every B / Bcc lands forward inside the blob's code; every BL lands on greet_step or exactly one "
                   f"of {sorted(hex(t) for t in EXTERNAL)} {br_bad}")
    ok(set(bl_t) == set(EXTERNAL) | {syms["greet_step"]},
       "BL targets: " + ", ".join(f"{t:#x} <- {[hex(x) for x in v]}" for t, v in sorted(bl_t.items())))
    ok(not odd, f"no bx, blx, mov pc, svc, bkpt, udf, cps, msr, ldm or stm {odd}")
    ok(not pc_bad, f"every pc-relative load and adr is 4-aligned and inside the blob {pc_bad}")
    want_lits = {GREET_STATE, DISP_REC, GREET_TIMER, syms["greet_step"] | 1, STEP_MS}
    ok(sorted(lit_vals) == sorted([GREET_STATE, GREET_STATE, GREET_STATE, DISP_REC, GREET_TIMER,
                                   syms["greet_step"] | 1, STEP_MS])
       and {r[0] for r in lits} and len(lits) == len(want_lits),
       f"literals: exactly {sorted(hex(v) for v in want_lits)} (pool of {len(lits)} words; loads "
       f"{[hex(v) for v in lit_vals]})")
    ok(adr_t == [syms["greet_text"]], f"the only adr points at TEXT {[hex(t) for t in adr_t]}")
    to = syms["greet_text"] - base
    ok(blob[to:to + len(TEXT)] == TEXT and syms["greet_text"] % 4 == 0 and blob[to + len(TEXT):] == bytes(3)
       and len(blob) % 4 == 0,
       f"TEXT = {TEXT.hex(' ')} ({len(TEXT)} bytes), then 3 zero bytes; blob {len(blob)} bytes, ends 4-aligned")
    probs, stores, loads, calls = flow_sweep(blob, base, code_end, syms, sweep)
    ok(not probs, f"static store / load sweep and stack balance: no problem {probs}")
    st_ea = sorted({(v[1] + imm) if v and v[0] == "k" else f"sp{v[1] + imm:+d}" if v and v[0] == "sp" else "?"
                    for _, _, v, imm, _ in stores}, key=str)
    ok(stores and all(v and (v[0] == "sp" or (v[0] == "k" and v[1] + imm in STORE_OK)) for _, _, v, imm, _ in stores),
       f"{len(stores)} stores: only into the stack frame or to 0x20ca5a / 0x20ca5b: "
       f"{[hex(x) if isinstance(x, int) else x for x in st_ea]}")
    ok(calls and all(sp % 8 == 0 for _, _, sp in calls),
       f"sp is 8-byte aligned (relative to entry) at all {len(calls)} calls: "
       f"{[(hex(a), hex(t), sp) for a, t, sp in calls]}")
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
    return res


# ------------------------------------------------------------------------------------------------ build
def build(h1, src_text=None, want_sha=H1_SHA):
    """In-memory build. Returns a dict with the image and every check (ok, message). Raises BuildError on a
    refused input (sha, old bytes)."""
    checks = input_checks(h1, want_sha)
    img0 = Image(h1)
    base = append_addr(img0)
    blob, syms, listing = assemble(base, src_text)
    checks += verify_blob(blob, syms, listing, base)
    a, old_a, new_a = EDIT_A
    new_b = fwbuild.bl_encode(HOOK_B, syms["greet_tap"])
    pats = [(hex(a), old_a, new_a, "edit A (page-change tick store -> nop)"),
            (hex(HOOK_B), HOOK_B_OLD, new_b, "edit B (tap: bl 0x83a92a -> bl greet_tap)")]
    img, log = fwbuild.apply_patches(img0, pats)
    if append_addr(img) != base:
        raise BuildError("patching changed the payload length")
    pad = bytes([0xFF]) * ((-len(img.payload)) % 4)
    img.payload += pad + blob
    img.recompute()
    out = img.build()
    end = 0x826000 + len(out) - WRAP
    md = BF._cs()
    dec = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(out[fo(HOOK_B):fo(HOOK_B) + 4], HOOK_B)]
    checks.append((dec == [f"bl #{syms['greet_tap']:#x}"] and not pad,
                   f"edit B new bytes {new_b.hex(' ')} decode as {dec} (greet_tap {syms['greet_tap']:#x}); no pad "
                   f"before the blob ({len(pad)} bytes)"))
    dec = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(out[fo(a):fo(a) + 2], a)]
    checks.append((dec == ["nop "] or dec == ["nop"], f"edit A new bytes {new_a.hex(' ')} decode as {dec}"))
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
    callers = {syms["greet_tap"]: [], syms["greet_step"]: []}
    own_bl = [r[0] for r in res_listing_bl(listing, syms["greet_step"])]
    for x in range(0x826000, 0x826000 + len(body) - 3, 2):
        t = pathcheck.bl_at(body, x)
        if t in callers:
            callers[t].append(x)
    checks.append((callers[syms["greet_tap"]] == [HOOK_B] and callers[syms["greet_step"]] == own_bl,
                   f"BL / B.W callers: greet_tap <- {[hex(c) for c in callers[syms['greet_tap']]]} (want only "
                   f"{HOOK_B:#x}); greet_step <- {[hex(c) for c in callers[syms['greet_step']]]} (want only greet_tap's "
                   f"own BL)"))
    refs = r12branchcheck.refs_into(out, base, end, exclude=(base, end))
    srcs = sorted({r[0] for r in refs})
    checks.append((srcs == [HOOK_B] and all(r[3] == syms["greet_tap"] for r in refs),
                   f"refs_into({base:#x}, {end:#x}, excluding the blob itself): the only reference from the rest of "
                   f"the image is {HOOK_B:#x} -> greet_tap: {[(hex(r[0]), r[2], hex(r[3])) for r in refs]}"))
    # the full diff against r12h1
    hdr_ok, diffs = diff_checks(h1, out, base, blob, new_b)
    checks += hdr_ok
    import r12update
    pf, facts = r12update.preflight(out)
    checks.append((not pf, f"r12update.preflight U1-U12: {len(pf)} refusal(s) {pf}; {facts['chunks']} 03 chunks; "
                           f"not the stock file: {not facts['is_stock']}"))
    return {"image": out, "blob": blob, "syms": syms, "listing": listing, "base": base, "end": end, "checks": checks,
            "patches": pats, "log": log, "in_flash_sha256": in_flash_sha(out), "diffs": diffs, "new_b": new_b}


def res_listing_bl(listing, target):
    """Listing rows of the blob's own BLs to target (decoded from the bytes)."""
    return [r for r in listing if r[4] == "insn" and len(r[1]) == 4
            and fwbuild.bl_decode(r[0], r[1]) == target]


def _diff(a, b):
    n = max(len(a), len(b))
    return [i for i in range(n) if i >= len(a) or i >= len(b) or a[i] != b[i]]


def diff_checks(h1, out, base, blob, new_b):
    """The diff against r12h1, file form and in-flash form. Returns ([(ok, msg)], {form: [(offset, old, new, why)]})."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    a = EDIT_A[0]
    span_a = set(range(fo(a), fo(a) + 2))
    span_b = set(range(fo(HOOK_B), fo(HOOK_B) + 4))
    app = set(range(len(h1), len(out)))
    hdr = {o for o0, n, _ in HDR_FIELDS for o in range(o0, o0 + n)}
    d = _diff(h1, out)
    extra = [x for x in d if x not in span_a | span_b | app | hdr]
    da, db = [x for x in d if x in span_a], [x for x in d if x in span_b]
    dh = [x for x in d if x in hdr]
    rows = {"file": [], "in-flash": []}
    for x in d:
        if x in hdr:
            rows["file"].append((x, h1[x] if x < len(h1) else None, out[x], field_of(x)))
    ok(not extra and da == sorted(span_a) and len(db) >= 1 and out[len(h1):] == blob
       and out[fo(HOOK_B):fo(HOOK_B) + 4] == new_b,
       f"file form vs r12h1: {len(d)} differing bytes = edit A {len(da)} of 2, edit B {len(db)} of 4 (the other "
       f"{4 - len(db)} BL byte(s) happen to be equal), the {len(app)} appended bytes (= the blob, no pad), and "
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
    extra2 = [x for x in d2 if x not in {s - WRAP for s in span_a | span_b} | app2 | hdr2]
    dh2 = [x for x in d2 if x in hdr2]
    for x in dh2:
        rows["in-flash"].append((x, fa[x], fb[x], field_of(x + WRAP)))
    f2 = {}
    for x in dh2:
        f2.setdefault(field_of(x + WRAP), []).append(x)
    ok(not extra2 and fb[2] & 0x80 == 0,
       f"in-flash form vs r12h1 in-flash form: {len(d2)} differing bytes = edit A, edit B, the appended bytes, and "
       f"header bytes: " + "; ".join(f"{k}: in-flash offset {min(v):#x}..{max(v):#x} ({len(v)} bytes)"
                                      for k, v in f2.items()) + f"; unexplained {[hex(x) for x in extra2]}")
    return res, rows


# ------------------------------------------------------------------------------------------------ output
def build_with_fwbuild_cli(h1_path, out_path, res, tmp):
    """fwbuild's own `build` command with a temp patch file (edits A and B) and the blob (--append)."""
    p = os.path.join(tmp, "r12g1-edits.patch")
    with open(p, "w", encoding="utf-8") as f:
        f.write("# TEMP, written by build_r12greet.py for one fwbuild run\n")
        for where, old, new, why in res["patches"]:
            f.write(f"{where}  {old.hex(' ')} -> {new.hex(' ')}   # {why}\n")
    bp = os.path.join(tmp, "r12_greet.bin")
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
    print(f"image    r12g1 (r12h1 + greeting on the first tap after each restart)")
    print(f"input    {os.path.basename(h1_path)}  sha256 {sha(h1)}")
    print(f"blob     {os.path.basename(SRC)} -> {len(res['blob'])} bytes at {res['base']:#x}..{res['base'] + len(res['blob']):#x}; "
          f"greet_tap {s['greet_tap']:#x}, greet_step {s['greet_step']:#x}, literals "
          f"{min(r[0] for r in res['listing'] if r[4] == 'literal'):#x}, TEXT {s['greet_text']:#x}")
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
    ap.add_argument("--out", help="output image (default out/r12/greet/images/RT11CR_1.00.08_250514-r12g1-greeting.bin); "
                                  "never under data/")
    ap.add_argument("--check-only", action="store_true", help="build in memory and check; write nothing")
    a = ap.parse_args(argv)
    out_path = a.out or OUT
    if not a.check_only:
        BF._refuse_out(out_path)
    with open(a.h1, "rb") as f:
        h1 = f.read()
    try:
        res = build(h1)
        res2 = build(h1)
    except (BuildError, thumbasm.AsmError, ValueError, struct.error, KeyError) as e:
        print(f"BUILD ERROR: {type(e).__name__}: {e}")
        return 1
    res["checks"].append((res2["image"] == res["image"],
                          f"two in-memory builds are byte-identical (sha256 {sha(res['image'])[:16]}... both)"))
    print_report(res, a.h1, h1)
    bad = 0
    for good, msg in res["checks"]:
        print(f"[{'OK' if good else 'FAIL':4}] {msg}")
        bad += not good
    if bad:
        print(f"{bad} check(s) failed; nothing written")
        return 1
    print(f"image    {len(res['image'])} bytes, end {res['end']:#x}, sha256 {sha(res['image'])}")
    print(f"in-flash sha256 {res['in_flash_sha256']} (file[0x50:] with ctrl_flag bit 7 cleared)")
    stage = tempfile.mkdtemp(prefix="build-r12greet-")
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
