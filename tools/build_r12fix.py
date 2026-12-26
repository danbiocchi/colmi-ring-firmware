"""build_r12fix.py F12 --variant u1|h1 [--out PATH] [--check-only] -- reproducible build of the R6 fix images for the
COLMI R12 (RT11CR_1.00.08_250514): r12u1 (the receive bound alone) and r12h1 (the full R09 h1 line set, set-B DE5B
gates, W1-only c0 guard). Design notes: PLAN
sections 3-4 (not published). Static: assembles, patches and writes bytes. It never runs, emulates, flashes or uploads anything, never
contacts a ring (any Bluetooth import is blocked in this process), and refuses to write under data/.

    python -I -B tools/build_r12fix.py STOCK/RT11CR_1.00.08_250514.bin --variant u1
    -> out/r12/r6/images/RT11CR_1.00.08_250514-r12u1-rxbound.bin
    python -I -B tools/build_r12fix.py STOCK/RT11CR_1.00.08_250514.bin --variant h1
    -> out/r12/r6/images/RT11CR_1.00.08_250514-r12h1-security.bin
out/ is the output root (toolrun.out_root(): out/ in the repo, or the folder build.py --out gives).

Variants (PLAN 3.1, 4):
  u1  vendor + patches/r12-r6/r12-de5b-rx-bound.patch + r12_rx_bound.s at 0x848784 (5 lines, 12 changed code bytes,
      108 bytes appended; image end 0x8487f0, 141,376 bytes).
  h1  r12-debug-gate WITHOUT its 0x82b906 c0 line, r12-de5b-raw-flash-gate, r12-de5b-tp-gate, r12-de5b-5b-gate,
      r12-destructive-remove, r12-de5b-rx-bound, r12-security-gate (the c0 hook); appended r12_rx_bound.s (0x848784)
      then r12_c0_guard.s (0x8487f0, table at 0x848858); 36 lines, 80 changed code bytes, 228 bytes appended; image end
      0x848868, 141,496 bytes.

REUSE BY COPY (PLAN 4): build_h1.py is R09-bound and stays unchanged. The "#hook" / "#requires-append" parser
(HOOK_RE, REQ_RE, directives, hook_lines), compose, manifest, check_composition, the assemble-and-verify flow
(assemble_blob, window_table, _common_checks, _written, verify_guard, verify_rx) and build_with_fwbuild_cli are copied
from build_h1.py with the R12 constants; test_build_r12fix.py checks that the copied parser gives build_h1's answers
on the seven R09 drafts (drift test). Imported unchanged: thumbasm, fwbuild, r12branchcheck, pathcheck.bl_at,
r12update.preflight, r12read.load_fw.

Build checks (every one a hard failure; PLAN 4):
  - capstone decode of each blob, 16-bit ARMv6-M only, round trip, branches inside, pc-relative loads inside;
  - each blob's code bytes equal the R09 blob's code bytes (rx +0x00..+0x4f, guard +0x00..+0x5f), assembled from the
    R09 sources at the R09 bases AND as found in the R09 h1 image (sha256 pinned); only the literal words and the
    window table differ;
  - each blob literal word, load by load, equals the word DERIVED FROM F12's own instructions (f12_words: receive
    function literals and offsets, the 03 handler's two loads, the c0 handler's tail `b`, the 6E40 default's `bl`),
    not a constant of this file (stage-1 review B1); OTA_TEMP_SIZE is the one input assertion (no F12 literal);
    the window table exactly as Q5 (W1 0x826000-0x84a000, then (0, 0); no RAM window);
  - each blob entry has exactly one caller, its hook BL; lr - 0x10 = 0x82e1d2 holds the BADLEN bytes (as R09
    0x82e512); the vendor instructions the hooks replace decode as PLAN 3.2 / 3.4 says;
  - every old-byte string (applied, hook and dropped lines) matches F12;
  - the applied lines are exactly the PLAN 3.2 line set of the variant (an independent table in this file), the
    "#=" / "#-" manifest of r12-security-gate.patch matches them (h1), and the byte diff against F12 is exactly those
    bytes plus the appended blobs plus the length, sum32 and digest fields; nothing in dev_cfg_load's exit (no cap, Q3);
  - r12branchcheck D+V on the image and on each draft built alone;
  - refs_into(img, 0x848784, image end, exclude=(0x848784, image end)) sources == the hook BLs + the 9 known sources;
  - set B: no changed byte in any dispatcher instruction that out/r12/r6/probes/p2_dispatch_trace.txt (sha256
    pinned, TRACE_SHA) lists for the update commands 01-05/07;
  - r12u1 is a subset of r12h1 byte for byte outside the guard and the header (both variants are built for this);
  - fwbuild checks (no FAIL; the only WARN allowed is the wrapper hardware string 'RT11CR_V1.0', which fwbuild
    compares with the R09's) and r12update.preflight U1-U12 (no real update, no Bluetooth);
  - the DIS string parts, the wrapper strings, image id 0x2793 and ctrl_flag 0x0981 unchanged; size, image end and
    table address as PLAN 3.6;
  - two in-memory builds byte-identical; the file written by fwbuild's own CLI (into a temp folder outside the
    project) identical to them; the in-flash sha256 (file[0x50:] with ctrl_flag bit 7 cleared) equals
    r12read.load_fw's expected_sha256; only then is the file moved to the output path.
Checks labelled "input assertion" cannot fail on a correct F12 / table; each is backed by a check that can.
--check-only does every in-memory check and writes nothing.
"""
import sys, os, io, re, struct, hashlib, argparse, tempfile, shutil, contextlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
if "bleak" not in sys.modules:          # static tool: make any Bluetooth import in this process fail (r12update and
    sys.modules["bleak"] = None         # r12read import bleak only inside their scan/connect code, never here)
import fwbuild                          # noqa: E402
import thumbasm                         # noqa: E402
import r12branchcheck                   # noqa: E402
import toolrun                          # noqa: E402
from fwbuild import Image, WRAP, PAY    # noqa: E402

PROJECT = os.path.dirname(HERE)                # the repo root
VENDOR_SHA = "3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28"
DRAFTS = os.path.join(HERE, "patches", "r12-r6")
GUARD_SRC = os.path.join(HERE, "r12_c0_guard.s")
RX_SRC = os.path.join(HERE, "r12_rx_bound.s")
H1_PATCH = "r12-security-gate.patch"          # names, joined with DRAFTS at use time (the tests redirect DRAFTS)
RX_PATCH = "r12-de5b-rx-bound.patch"
OUT_DIR = os.path.join(toolrun.out_root(), "r12", "r6", "images")
H1_OUT = os.path.join(OUT_DIR, "RT11CR_1.00.08_250514-r12h1-security.bin")
U1_OUT = os.path.join(OUT_DIR, "RT11CR_1.00.08_250514-r12u1-rxbound.bin")
TRACE = os.path.join(HERE, "ref", "p2_dispatch_trace.txt")
# sha256 of the p2 trace as reviewed in stage 1 (review-encoding.md 6: its 01-05/07 paths match an independent
# compare-tree walk, 92 bytes); an edited or regenerated trace fails the set-B check
TRACE_SHA = "1b20915c76016277d476796828fce26974cb79d6b57b68efe7e1750b7c4e9ee3"
# (draft, addresses of lines NOT applied)
COMPONENTS = [("r12-debug-gate.patch", {0x82B906}),
              ("r12-de5b-raw-flash-gate.patch", set()),
              ("r12-de5b-tp-gate.patch", set()),
              ("r12-de5b-5b-gate.patch", set()),
              ("r12-destructive-remove.patch", set()),
              ("r12-de5b-rx-bound.patch", set()),
              ("r12-security-gate.patch", set())]
VARIANTS = {
    "h1": {"components": COMPONENTS, "blobs": ["rx", "guard"], "out": H1_OUT, "manifest": True},
    "u1": {"components": [("r12-de5b-rx-bound.patch", set())], "blobs": ["rx"], "out": U1_OUT, "manifest": False},
}
# blob name -> (source, {entry symbol: hook site}); blobs are appended in the variant's order
BLOBS = {"rx": (RX_SRC, {"rx_append": 0x82DFB2, "ota03_check": 0x82E1DE}),
         "guard": (GUARD_SRC, {"c0_guard": 0x82B908})}
# hook site -> the vendor bytes it replaces (PLAN 4)
HOOK_OLD = {0x82DFB2: bytes.fromhex("11f449f4"),          # bl 0x3f848 (memcpy) in the receive function, state 1
            0x82E1DE: bytes.fromhex("794e6f49"),          # ldr r6, =0x84e000; ldr r1, =0x20ac00 in the 03 handler
            0x82B908: bytes.fromhex("fef7b2ff")}          # bl 0x82a870 in the c0 case stub
SENDER, UNSUPPORTED = 0x82A6F8, 0x82AA8E                   # c0 sender, reply_unsupported (PLAN 3.4)
EXPECT_FIRST = 0x848784                                    # end of the vendor image = first append address
APP_LIMIT = 0x84A000                                       # app slot end = FTL start (R4 p2)
BODY_LIMIT = 0x235AD                                       # erase-ahead limit (r12update U11)
# Ranges no c0 window may touch: the R09 list plus ALL RAM (PLAN 4)
FORBIDDEN = [(0x0, 0x80000, "ROM"),
             (0x200000, 0x220000, "RAM (no RAM window on the R12: PLAN 3.5, Q5)"),
             (0x800000, 0x826000, "flash 0x800000-0x825fff (factory key fields, OEM config)"),
             (0x84A000, 0x84E000, "FTL (pairing keys)"), (0x872000, 0x900000, "history stores and above"),
             (0x1800000, 0x1900000, "flash alias"), (0x40000000, 0x60000000, "peripherals"),
             (0xE0000000, 0x100000000, "system space")]
DESIGN_RAM_WINDOWS = set()                                 # none allowed
DESIGN_FLASH_WINDOWS = {(0x826000, 0x84A000)}              # W1 only (the app slot); no W2
EXPECT_WINDOWS = [(0x826000, 0x84A000)]
RX_LITERALS = {0x20A6D8, 0x504, 0x20A6E0, 0x3F848 | 1, 0x24000, 0x84E000, 0x20AC00}
OTA03_BADLEN = 0x82E1D2            # 03 handler status-1 exit; ota03_check reaches it as lr - 0x10 (one caller)
BADLEN_BYTES = bytes.fromhex("01216a69032090470120e7e7")   # at 0x82e1d2 (F12) = at 0x82e512 (R09), PLAN 3.4
V6M_BAD16 = {"cbz", "cbnz", "it", "ite", "itt", "itet", "itte", "ittt", "itee"}
HOOK_RE = re.compile(r"^#hook\s+(0x[0-9a-fA-F]+)\s+([0-9a-fA-F ]+?)\s*->\s*bl\s+([A-Za-z_]\w*)\s*(#.*)?$")
REQ_RE = re.compile(r"^#requires-append\s+(\S+)\s+at\s+(0x[0-9a-fA-F]+)\s*(#.*)?$")

# ---- the R09 reference blobs (PLAN 4: "the blob code bytes equal the R09 blobs' code bytes")
R09_RX_SRC = os.path.join(HERE, "h1_rx_bound.s")
R09_GUARD_SRC = os.path.join(HERE, "h1_c0_guard.s")
R09_BASES = {"rx": 0x847E0C, "guard": 0x847E78}
R09_H1_IMAGE = os.path.join(toolrun.out_root(), "test-images", "RT09CR2_3.00.03_260929-h1-security.bin")
R09_H1_SHA = "4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada"
R09_BADLEN = 0x82E512
CODE_LEN = {"rx": 0x50, "guard": 0x60}                     # code bytes before the literal pool
LIT_DIFF = {"rx": {0x50, 0x58, 0x68}, "guard": {0x60, 0x64}}   # literal words that change R09 -> R12

# ---- PLAN 3.2, written out independently of the drafts: {site: (old, new)}
PLAN_INPLACE_U1 = {0x82DF8E: ("70bd", "1be0"), 0x82DF4A: ("20d3", "2cd3"), 0x82DF50: ("1dd1", "29d1")}
PLAN_HOOKS_U1 = {0x82DFB2: ("11f449f4", "1af0e7fb"), 0x82E1DE: ("794e6f49", "1af0e6fa")}
PLAN_INPLACE_H1 = {**PLAN_INPLACE_U1, **{
    0x82B8FE: ("2046", "08e7"), 0x82B95C: ("2046", "d9e6"), 0x82B964: ("2046", "d5e6"), 0x82B7D8: ("2046", "9be7"),
    0x82B7E0: ("08f07ffe", "97e700bf"), 0x82B724: ("a078", "f5e7"), 0x82C40C: ("06f065fa", "00bf00bf"),
    0x82BD82: ("08d0", "00bf"),
    0x82EF10: ("24e0", "a3e7"), 0x82EF50: ("07e0", "83e7"), 0x82EF52: ("09e0", "82e7"), 0x82EF54: ("0be0", "81e7"),
    0x82EEA6: ("6ee0", "d8e7"), 0x82EF0A: ("33e0", "a6e7"), 0x82EF0C: ("35e0", "a5e7"), 0x82EF0E: ("37e0", "a4e7"),
    0x82EE2A: ("afe0", "16e0"), 0x82EE4C: ("21e0", "05e0"),
    0x82B8DE: ("2046", "18e7"), 0x82C388: ("401cfff760fd", "8120fef780fb"), 0x82C3D6: ("04d0", "00bf"),
    0x827F9E: ("1ed0", "00bf"), 0x827FB2: ("7ed0", "00bf"), 0x827FB6: ("70d0", "00bf"),
    0x82BD86: ("2cd0", "00bf"), 0x82BD8A: ("2ad0", "00bf"), 0x82BD8E: ("28d0", "00bf"), 0x82BD92: ("26d0", "00bf"),
    0x82EABC: ("79d0", "00bf"), 0x82EAC4: ("74d0", "00bf")}}
PLAN_HOOKS_H1 = {**PLAN_HOOKS_U1, 0x82B908: ("fef7b2ff", "1cf072ff")}
PLAN_DROPPED = {0x82B906: ("2046", "04e7")}                 # R09 r4 'c0 -> default' line: NOT applied
PLAN = {"u1": (PLAN_INPLACE_U1, PLAN_HOOKS_U1, {}), "h1": (PLAN_INPLACE_H1, PLAN_HOOKS_H1, PLAN_DROPPED)}
# PLAN 3.6
EXPECT = {"u1": {"size": 141376, "end": 0x8487F0, "changed": 12, "lines": 5, "appended": 108, "chunks": 139},
          "h1": {"size": 141496, "end": 0x848868, "changed": 80, "lines": 36, "appended": 228, "chunks": 139,
                 "table": 0x848858}}
# the 9 known references to exactly 0x848784 (PLAN 2, 4; p5, p12 B): zero-size starts / exclusive end bounds
KNOWN_END_REFS = {0x826474, 0x82647E, 0x82673C, 0x826748, 0x848198, 0x8481B8, 0x8481BC, 0x8481DC, 0x8481E0}
CAP_REGION = (0x8295B8, 0x8295DC)       # dev_cfg_load .. its valid exit 0x8295d8 (4 bytes): no cap in R6 (Q3)
UPDATE_CMDS = ("01", "02", "03", "04", "05", "07")
DIS_PARTS = (b"RT11CR_", b"1.00.08_", b"250514", b"RT11CR_V1.0")   # DIS strings are built from these (doc 19 5.6)
FW_WARN_OK = "wrapper hw string 'RT11CR_V1.0'"            # fwbuild compares the hw string with the R09's: WARN only


class BuildError(Exception):
    pass


def sha(b):
    return hashlib.sha256(b).hexdigest()


def in_flash_sha(img_bytes):
    """sha256 of the app as it sits in flash after an install: file[0x50:] with ctrl_flag bit 7 (not_ready) cleared
    (out/r12/images/IN-FLASH-SHA256.txt; r12read.load_fw 'expected_sha256')."""
    body = bytearray(img_bytes[WRAP:])
    body[2] &= ~0x80 & 0xFF
    return sha(bytes(body))


def append_addr(img):
    """Flash address `fwbuild.py build --append` gives the next blob (payload end, padded to 4)."""
    return img.off2addr(PAY + len(img.payload) + (-len(img.payload)) % 4)


def fo(a):
    """File offset of flash address a."""
    return a - 0x826000 + WRAP


def _cs():
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    md.detail = True
    return md


# ------------------------------------------------------------------------------------------------ blobs (copied)
def assemble_blob(name, base):
    with open(BLOBS[name][0], encoding="utf-8") as f:
        src = f.read()
    blob, syms, listing = thumbasm.assemble_listing(src, base)
    return blob, syms, listing


def window_table(blob, syms, base):
    """[(lo, hi)] read from the assembled blob (not from the source), up to the (0, 0) terminator."""
    off, out = syms["windows"] - base, []
    while True:
        lo, hi = struct.unpack_from("<II", blob, off)
        off += 8
        if hi == 0:
            return out, off
        out.append((lo, hi))


def _common_checks(blob, syms, listing, base, entries, code_end, ok, label):
    """Decode / ARMv6-M / round-trip / branch / pc-relative checks shared by both blobs (copied from build_h1)."""
    md = _cs()
    insns = [r for r in listing if r[4] == "insn"]
    ok(insns[0][0] == base and all(syms.get(s) is not None for s in entries),
       f"{label}: first instruction at the blob base {base:#x}; entries {', '.join(f'{s} {syms.get(s, 0):#x}' for s in entries)}")
    sweep = list(md.disasm(blob[:code_end - base], base))
    ok(sum(i.size for i in sweep) == code_end - base,
       f"{label}: linear capstone sweep decodes all {code_end - base} code bytes ({len(sweep)} instructions, incl. pad)")
    bad_v6, bad_mn, bad_rt = [], [], []
    for addr, b, ln, text, kind in insns:
        d = list(md.disasm(b, addr))
        if len(d) != 1 or d[0].size != len(b):
            bad_mn.append((hex(addr), text, "no single decode"))
            continue
        i = d[0]
        if i.size != 2 or i.mnemonic.split(".")[0] in V6M_BAD16:
            bad_v6.append((hex(addr), i.mnemonic))
        src_m = re.sub(r"^(\s*[A-Za-z_.$][\w.$]*:)+\s*", "", text).split()[0].lower().split(".")[0]
        if i.mnemonic.split(".")[0] != src_m:
            bad_mn.append((hex(addr), text, i.mnemonic))
        cs_text = f"{i.mnemonic} {i.op_str}".strip()
        if i.mnemonic == "adr":                     # capstone prints a raw offset; thumbasm spells that add rd, pc
            cs_text = f"add {i.op_str.split(',')[0]}, pc, {i.op_str.split(',')[1].strip()}"
        try:
            rb, _ = thumbasm.assemble(cs_text, addr)
        except thumbasm.AsmError as e:
            rb = str(e).encode()
        if rb != b:
            bad_rt.append((hex(addr), cs_text, rb.hex()))
    ok(not bad_v6, f"{label}: all {len(insns)} instructions are 16-bit ARMv6-M (no 32-bit, no cbz/cbnz/it) {bad_v6}")
    ok(not bad_mn, f"{label}: capstone decodes every instruction to the source mnemonic {bad_mn}")
    ok(not bad_rt, f"{label}: capstone's text of every instruction re-assembles (thumbasm) to the same bytes {bad_rt}")
    br_bad, pc_bad, lit_vals, adr_t = [], [], [], []
    for i in sweep:
        m = i.mnemonic.split(".")[0]
        if m.startswith("b") and m not in ("bx", "blx", "bl", "bic", "bics", "bkpt"):
            t = int(i.op_str.lstrip("#"), 16)
            if not base <= t < code_end:
                br_bad.append((hex(i.address), i.mnemonic, hex(t)))
        if m == "bl" or m == "blx":
            br_bad.append((hex(i.address), i.mnemonic, "unexpected call"))
        h = struct.unpack_from("<H", blob, i.address - base)[0]
        if (h & 0xF800) in (0x4800, 0xA000):        # ldr rt,[pc,#imm8*4] / adr rd,#imm8*4, decoded from the bits
            t = ((i.address + 4) & ~3) + (h & 0xFF) * 4
            if t % 4 or not base <= t < base + len(blob):
                pc_bad.append((hex(i.address), hex(t)))
            elif (h & 0xF800) == 0x4800:
                lit_vals.append(struct.unpack_from("<I", blob, t - base)[0])
            else:
                adr_t.append(t)
    ok(not br_bad, f"{label}: every branch lands inside the blob's code, and it makes no call (bl/blx) {br_bad}")
    ok(not pc_bad, f"{label}: every pc-relative load / adr is 4-aligned and inside the blob {pc_bad}")
    no_mem_write = not any(i.mnemonic.startswith(("str", "push", "stm")) for i in sweep)
    ok(no_mem_write, f"{label}: no store, push or stm (no RAM or stack use of its own)")
    exits = [i for i in sweep if i.mnemonic == "bx"]
    return sweep, lit_vals, adr_t, exits


def _written(sweep):
    regs = set()
    for i in sweep:
        if i.mnemonic == "nop":
            continue
        _, w = i.regs_access()
        regs |= {i.reg_name(r) for r in w}
    return regs


def _blob_loads(blob, base, sweep):
    """[(rt, literal word)] of the blob's `ldr rt, [pc, #imm]` instructions in code order, decoded from the bits."""
    out = []
    for i in sweep:
        h = struct.unpack_from("<H", blob, i.address - base)[0]
        if (h & 0xF800) == 0x4800:
            t = ((i.address + 4) & ~3) + (h & 0xFF) * 4
            if t % 4 == 0 and base <= t <= base + len(blob) - 4:
                out.append(((h >> 8) & 7, struct.unpack_from("<I", blob, t - base)[0]))
            else:
                out.append(((h >> 8) & 7, None))
    return out


def verify_guard(blob, syms, listing, base, fw=None):
    """Static checks of the assembled c0 guard. The two literal words are compared with the words derived from F12
    (f12_words; fw is required: without it the literal check fails). Returns [(ok, message)]."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    lits = [r for r in listing if r[4] == "literal"]
    code_end = min(r[0] for r in lits)
    sweep, lit_vals, adr_t, exits = _common_checks(blob, syms, listing, base, ["c0_guard"], code_end, ok, "guard")
    ok(syms.get("c0_guard") == base, f"guard: entry c0_guard is the first byte, {base:#x}")
    ok(adr_t == [syms["windows"]], f"guard: the only adr points at the window table {[hex(t) for t in adr_t]}")
    w = f12_words(fw)[0] if fw is not None else {"SENDER": None, "UNSUPPORTED": None}
    want = [(3, w["SENDER"] | 1), (3, w["UNSUPPORTED"] | 1)] if w["SENDER"] and w["UNSUPPORTED"] else None
    got = _blob_loads(blob, base, sweep)
    ok(want is not None and got == want and len(lits) == 2,
       f"guard: the only literals are the F12-derived sender|1 and reply_unsupported|1, allow path then deny path "
       f"(F12 0x82a8d2 `b` target, 0x82b714 `bl` target; not the builder constants): want "
       f"{[(f'r{r}', hex(v)) for r, v in want] if want else 'F12 not given or not derivable'}, blob "
       f"{[(f'r{r}', hex(v) if v is not None else None) for r, v in got]}")
    w = _written(sweep)
    ok(w <= {"r0", "r1", "r2", "r3", "pc", "cpsr"},
       f"guard: writes only r0-r3 and the flags (no sp, no lr, no r4-r12): {sorted(w)}")
    wins, end = window_table(blob, syms, base)
    ok(end == len(blob), "guard: the window table and its terminator end the blob")
    w_ok = all(lo < hi and lo % 4 == 0 and hi % 4 == 0 for lo, hi in wins) and wins
    ok(w_ok, f"guard: windows well formed and 4-aligned: {[(hex(a), hex(b)) for a, b in wins]}")
    hit = [(hex(lo), hex(hi), why) for lo, hi in wins for a, b, why in FORBIDDEN if lo < b and hi > a]
    ok(not hit, f"guard: no window touches a secret / unsafe range (ROM, all RAM, keys, FTL, 0x872000+, alias, "
                f"peripherals, system) {hit}")
    ram = {(lo, hi) for lo, hi in wins if 0x200000 <= lo < 0x220000 or 0x200000 < hi <= 0x220000}
    fl = {(lo, hi) for lo, hi in wins if (lo, hi) not in ram}
    ok(not ram and ram <= DESIGN_RAM_WINDOWS and fl <= DESIGN_FLASH_WINDOWS,
       f"guard: no RAM window at all, and every flash window is W1 (no W2, no ROM): "
       f"RAM {sorted((hex(a), hex(b)) for a, b in ram)}, flash {sorted((hex(a), hex(b)) for a, b in fl)}")
    ok(wins == EXPECT_WINDOWS,
       f"guard: the table is exactly W1 0x826000-0x84a000 then the (0, 0) terminator: "
       f"{[(hex(a), hex(b)) for a, b in wins]}")
    ops = [f"{i.mnemonic} {i.op_str}" for i in sweep]
    clamp = [k for k in range(len(ops) - 2) if ops[k] == "movs r3, #1" and ops[k + 1] == "lsls r3, r3, #9"
             and ops[k + 2] == "cmp r2, r3"]
    ok(len(clamp) == 1, f"guard: the code compares len (r2) with 512 built as `movs r3, #1; lsls r3, r3, #9; cmp r2, "
                        f"r3` (the vendor clamp; read from the decoded code, not from the LEN_MAX symbol): at "
                        f"{[hex(sweep[k].address) for k in clamp]}")
    return res


def verify_rx(blob, syms, listing, base, fw):
    """Static checks of the assembled update-path bound (R12 constants). Returns [(ok, message)]."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    lits = [r for r in listing if r[4] == "literal"]
    code_end = min(r[0] for r in lits)
    sweep, lit_vals, adr_t, exits = _common_checks(blob, syms, listing, base, ["rx_append", "ota03_check"],
                                                   code_end, ok, "rx")
    ok(syms["rx_append"] == base and not adr_t, f"rx: rx_append is the first byte {base:#x}; no adr")
    # B1: the blob's literal words, load by load, against the words DERIVED FROM F12 (not against RX_LITERALS)
    w, _ = f12_words(fw)
    roles = [("RX_STATE", 3), ("RX_BUF_LEN", 3), ("RX_BUF", 3), ("MEMCPY", 3), ("OTA_TEMP_SIZE", 3),
             ("OTA_TEMP", w["OTA_TEMP_RT"]), ("OTA_CHUNK_BUF", w["OTA_CHUNK_RT"])]
    want = [(rt, (w[n] | 1) if n == "MEMCPY" and w[n] is not None else w[n]) for n, rt in roles]
    got = _blob_loads(blob, base, sweep)
    ok(None not in [v for _, v in want] and got == want and len(lits) == len(roles),
       f"rx: the literals are exactly the F12-derived words, load by load (order and register from the R09 code): "
       + ", ".join(f"{n} r{rt} {v:#x}" if v is not None else f"{n} NOT DERIVED" for (n, _), (rt, v) in zip(roles, want))
       + f"; blob {[(f'r{r}', hex(v) if v is not None else None) for r, v in got]}")
    ok(set(v for _, v in want) == RX_LITERALS,
       f"rx: input assertion: the builder constant RX_LITERALS equals the F12-derived set (the blob is compared with "
       f"F12 above, not with this constant) {sorted(hex(v) for v in RX_LITERALS)}")
    w = _written(sweep)
    ok(w <= {"r1", "r2", "r3", "r4", "r6", "ip", "r12", "pc", "cpsr"} and not w & {"r0", "r5", "r7", "sp", "lr"},
       f"rx: writes only r1-r4, r6, ip and the flags; never r0, r5, r7, sp or lr: {sorted(w)}")
    ra = [i for i in sweep if syms["rx_append"] <= i.address < syms["ota03_check"]]
    oc = [i for i in sweep if i.address >= syms["ota03_check"]]
    ok("r6" not in _written(ra) and "r4" not in _written(oc) and "ip" not in _written(oc),
       "rx: r4/ip are written only by rx_append (r4 = stored count, its output), r6 only by ota03_check")
    ok([f"{i.mnemonic} {i.op_str}" for i in exits] == ["bx ip", "bx lr", "bx lr", "bx r3"],
       f"rx: exits are bx ip (tail call memcpy), bx lr, bx lr, bx r3 (refuse) only: "
       f"{[i.mnemonic + ' ' + i.op_str for i in exits]}")
    site = BLOBS["rx"][1]["ota03_check"]
    ref = [f"{i.mnemonic} {i.op_str}" for i in [i for i in sweep if i.mnemonic != "nop"][-3:]]
    k = ref == ["mov r3, lr", "subs r3, #0x10", "bx r3"]
    ok(k, f"rx: the refuse exit (decoded from the blob) is `mov r3, lr; subs r3, #0x10; bx r3`: {ref}")
    ok(((site + 4) | 1) - 0x10 == OTA03_BADLEN | 1,
       f"rx: input assertion (arithmetic on builder constants): (({site:#x} + 4) | 1) - 0x10 = {OTA03_BADLEN | 1:#x}, "
       f"the 03 handler's status-1 exit; the F12 bytes there are checked next, the one-caller rule in build()")
    ok(fw[fo(OTA03_BADLEN):fo(OTA03_BADLEN) + 12] == BADLEN_BYTES,
       f"F12 {OTA03_BADLEN:#x} holds the BADLEN bytes {BADLEN_BYTES.hex()} "
       f"(movs r1,#1; ldr r2,[r5,#0x14]; movs r0,#3; blx r2; movs r0,#1; b ..): "
       f"{fw[fo(OTA03_BADLEN):fo(OTA03_BADLEN) + 12].hex()}")
    cp = [hex(v) for v in lit_vals if v & 1 and 0x826400 <= v < 0x84A000]
    ok(not cp, f"rx: no literal looks like a code pointer into the vendor image {cp}")
    md = _cs()
    s2 = BLOBS["rx"][1]["rx_append"]
    v_bl = next(md.disasm(fw[fo(s2):fo(s2) + 4], s2))
    ok(f"{v_bl.mnemonic} {v_bl.op_str}" == "bl #0x3f848", f"F12 {s2:#x} is `bl 0x3f848` (memcpy): {v_bl.op_str}")
    vl = list(md.disasm(fw[fo(site):fo(site) + 4], site))
    vals = []
    for i in vl:
        h = struct.unpack_from("<H", fw, fo(i.address))[0]
        vals.append((i.mnemonic, (h >> 8) & 7, struct.unpack_from("<I", fw, fo(((i.address + 4) & ~3) + (h & 0xFF) * 4))[0]))
    ok(vals == [("ldr", 6, 0x84E000), ("ldr", 1, 0x20AC00)],
       f"input assertion: F12 {site:#x}/{site + 2:#x} are `ldr r6, =0x84e000; ldr r1, =0x20ac00` "
       f"({[(m, f'r{r}', hex(v)) for m, r, v in vals]}); that ota03_check's last two loads carry these F12 words into "
       f"the same registers is the F12-derived literal check above")
    return res


def _f12_ldr_lit(fw, a):
    """(rt, literal word, literal address) of the 16-bit `ldr rt, [pc, #imm]` at F12 flash address a, decoded from
    the instruction bits; None if a does not hold that form."""
    h = struct.unpack_from("<H", fw, fo(a))[0]
    if h & 0xF800 != 0x4800:
        return None
    t = ((a + 4) & ~3) + (h & 0xFF) * 4
    return (h >> 8) & 7, struct.unpack_from("<I", fw, fo(t))[0], t


def f12_words(fw):
    """The words the two blobs must carry, DERIVED FROM F12's OWN INSTRUCTIONS (stage-1 review B1), never from this
    file's constants: RX_STATE, RX_BUF, RX_BUF_LEN (receive function 0x82df26), MEMCPY (its memcpy BL), OTA_TEMP /
    OTA_CHUNK_BUF and their registers (the two loads H3 replaces), SENDER (the c0 handler's tail `b`), UNSUPPORTED
    (the 6E40 default's BL). Returns ({name: value or None}, [(ok, message)]); a value is None if F12 does not hold
    the instruction shape the derivation reads (then every compare that uses it fails).
    OTA_TEMP_SIZE is not an F12 literal: it is APP_LIMIT (the FTL start, R4 p2) minus F12's header image_base, an
    input assertion (PLAN 2 / doc 14 11.7), labelled as such."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    md = _cs()
    txt = lambda a: next((f"{i.mnemonic} {i.op_str}" for i in md.disasm(fw[fo(a):fo(a) + 4], a)), None)
    imm = lambda s: int(s.rsplit("#", 1)[1], 0)
    w = {k: None for k in ("RX_STATE", "RX_BUF", "RX_BUF_LEN", "MEMCPY", "OTA_TEMP", "OTA_TEMP_RT", "OTA_CHUNK_BUF",
                           "OTA_CHUNK_RT", "SENDER", "UNSUPPORTED", "OTA_TEMP_SIZE", "C0_HANDLER")}
    # receive function, entry: r2 = L0 - 1 (state byte), r5 = r2 + 0xc (rx state), r3 = r5 + 8 (rx buffer)
    shape = [(0x82DF2E, r"subs r2, r2, #\w+"), (0x82DF32, r"mov r5, r2$"), (0x82DF34, r"adds r5, #\w+"),
             (0x82DF38, r"mov r3, r5$"), (0x82DF3A, r"adds r3, #\w+"), (0x82DF70, r"mov r0, r3$"),
             (0x82DF72, r"bl #0x[0-9a-f]+"), (0x82DFB0, r"mov r0, r3$"), (0x82DFB2, r"bl #0x[0-9a-f]+"),
             (0x82DF80, r"subs r2, #\w+"), (0x82DF82, r"cmp r1, r2$"), (0x82DFCC, r"adds r0, #\w+"),
             (0x82DFCA, r"mov r1, r6$"), (0x82DFCE, r"bl #0x[0-9a-f]+")]
    bad_shape = [(hex(a), txt(a)) for a, rx in shape if not re.fullmatch(rx, txt(a) or "")]
    l0, l0b, l1, l1b = (_f12_ldr_lit(fw, a) for a in (0x82DF2A, 0x82DFC8, 0x82DF3C, 0x82DF7C))
    lits_ok = (l0 and l0b and l1 and l1b and l0[0] == 2 and l0b[0] == 0 and l1[0] == 6 and l1b[0] == 2
               and l0[2] == l0b[2] and l1[2] == l1b[2])
    if not bad_shape and lits_ok:
        st = l0[1] - imm(txt(0x82DF2E)) + imm(txt(0x82DF34))
        st2 = l0b[1] + imm(txt(0x82DFCC))                       # the vendor reset: memclr(L0 + 0xb, r6 = L1)
        mc = int(txt(0x82DFB2).split("#")[1], 16)
        if st == st2 and mc == int(txt(0x82DF72).split("#")[1], 16):
            w["RX_STATE"], w["RX_BUF"] = st, st + imm(txt(0x82DF3A))
            w["RX_BUF_LEN"], w["MEMCPY"] = l1b[1] - imm(txt(0x82DF80)), mc
    ok(w["RX_STATE"] is not None,
       f"F12 receive function 0x82df26 (derivation, not a constant): literal {l0[1] if l0 else 0:#x} at "
       f"{l0[2] if l0 else 0:#x}, `subs r2, r2, #1; mov r5, r2; adds r5, #0xc` -> RX_STATE "
       f"{w['RX_STATE'] or 0:#x} (= the reset 0x82dfc8 `adds r0, #0xb` -> memclr 0x3f914 base); `mov r3, r5; adds "
       f"r3, #8` -> RX_BUF {w['RX_BUF'] or 0:#x} (memcpy destination at 0x82df70 / 0x82dfb0); literal "
       f"{l1b[1] if l1b else 0:#x} at {l1b[2] if l1b else 0:#x} `subs r2, #8` -> RX_BUF_LEN {w['RX_BUF_LEN'] or 0:#x}; "
       f"memcpy = the BL target at 0x82dfb2 / 0x82df72 {w['MEMCPY'] or 0:#x} {bad_shape}")
    a, b = _f12_ldr_lit(fw, 0x82E1DE), _f12_ldr_lit(fw, 0x82E1E0)
    if a and b:
        w["OTA_TEMP_RT"], w["OTA_TEMP"], w["OTA_CHUNK_RT"], w["OTA_CHUNK_BUF"] = a[0], a[1], b[0], b[1]
    ok(a and b, f"F12 0x82e1de / 0x82e1e0 (the two loads H3 replaces, derivation): ldr r{w['OTA_TEMP_RT']}, "
                f"={w['OTA_TEMP'] or 0:#x} (OTA_TEMP); ldr r{w['OTA_CHUNK_RT']}, ={w['OTA_CHUNK_BUF'] or 0:#x} "
                f"(OTA_CHUNK_BUF)")
    stub = txt(0x82B908)
    if stub and re.fullmatch(r"bl #0x[0-9a-f]+", stub):
        w["C0_HANDLER"] = int(stub.split("#")[1], 16)
    tail = txt(0x82A8D2)
    if w["C0_HANDLER"] and w["C0_HANDLER"] < 0x82A8D2 < w["C0_HANDLER"] + 0x68 and tail \
            and re.fullmatch(r"b #0x[0-9a-f]+", tail):
        w["SENDER"] = int(tail.split("#")[1], 16)
    ok(w["SENDER"] is not None,
       f"F12 c0 stub 0x82b908 `{stub}` -> c0 handler {w['C0_HANDLER'] or 0:#x}; its tail 0x82a8d2 `{tail}` -> SENDER "
       f"{w['SENDER'] or 0:#x} (derivation)")
    dflt = txt(0x82B714)
    if dflt and re.fullmatch(r"bl #0x[0-9a-f]+", dflt) and txt(0x82B712) == "ldrb r0, [r4]":
        w["UNSUPPORTED"] = int(dflt.split("#")[1], 16)
    ok(w["UNSUPPORTED"] is not None,
       f"F12 6E40 default 0x82b712/0x82b714 `ldrb r0, [r4]; {dflt}` -> UNSUPPORTED (reply_unsupported) "
       f"{w['UNSUPPORTED'] or 0:#x} (derivation)")
    w["OTA_TEMP_SIZE"] = APP_LIMIT - Image(fw).hdr["image_base"]
    ok(w["OTA_TEMP_SIZE"] == 0x24000 and w["OTA_TEMP"] is not None
       and w["OTA_TEMP"] + w["OTA_TEMP_SIZE"] == FORBIDDEN[4][0],
       f"OTA_TEMP_SIZE {w['OTA_TEMP_SIZE']:#x} = APP_LIMIT {APP_LIMIT:#x} - F12 image_base (INPUT ASSERTION: not an "
       f"F12 literal; PLAN 2, doc 14 11.7); temp bank {w['OTA_TEMP'] or 0:#x}..{FORBIDDEN[4][0] - 1:#x}")
    return w, res


def vendor_anchor_checks(fw):
    """F12 facts the guard and the 6E40 lines rely on (PLAN 3.2, 3.4), from the vendor bytes. These are INPUT
    ASSERTIONS on the sha-pinned F12 (they cannot fail while F12's sha256 holds); the words the blobs carry are
    compared with F12 in verify_rx / verify_guard through f12_words(), not here."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    md = _cs()
    d = lambda a, n: [f"{i.mnemonic} {i.op_str}" for i in md.disasm(fw[fo(a):fo(a) + n], a)]
    w, _ = f12_words(fw)
    ok(d(0x82B906, 2) == ["mov r0, r4"] and w["C0_HANDLER"] is not None,
       f"input assertion: F12 0x82b906/0x82b908 = `mov r0, r4; bl {w['C0_HANDLER'] or 0:#x}` (the c0 stub; r0 = frame "
       f"for the guard): {d(0x82B906, 6)}")
    ok(w["SENDER"] == SENDER and w["UNSUPPORTED"] == UNSUPPORTED,
       f"input assertion: the builder constants SENDER {SENDER:#x} / UNSUPPORTED {UNSUPPORTED:#x} equal the "
       f"F12-derived {w['SENDER'] or 0:#x} / {w['UNSUPPORTED'] or 0:#x} (the guard is compared with F12, not with these)")
    ok(d(CAP_REGION[1] - 4, 4) == ["movs r0, #1", "pop {r4, pc}"],
       f"input assertion: F12 0x8295d8 = dev_cfg_load's valid exit `movs r0,#1; pop {{r4, pc}}` (no cap here, Q3): "
       f"{d(0x8295D8, 4)}")
    return res


def r09_reference_checks(blobs):
    """The R12 blobs' code bytes equal the R09 blobs' code bytes; only the literal words and the table differ."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    r09img = None
    try:
        with open(R09_H1_IMAGE, "rb") as f:
            r09img = f.read()
    except OSError:
        pass
    if r09img is None:                     # optional: present after `build.py r09`; the source compare below runs always
        ok(True, f"R09 reference image {os.path.basename(R09_H1_IMAGE)} not built: image compare skipped (the blobs "
                 f"are still compared with the R09 sources)")
    else:
        ok(sha(r09img) == R09_H1_SHA,
           f"R09 reference image {os.path.basename(R09_H1_IMAGE)} has sha256 {R09_H1_SHA[:16]}...")
    if r09img is not None and sha(r09img) == R09_H1_SHA:
        ok(r09img[R09_BADLEN - 0x826000 + WRAP:R09_BADLEN - 0x826000 + WRAP + 12] == BADLEN_BYTES,
           f"R09 {R09_BADLEN:#x} holds the same 12 BADLEN bytes as F12 {OTA03_BADLEN:#x}")
    for name, src in (("rx", R09_RX_SRC), ("guard", R09_GUARD_SRC)):
        if name not in blobs:
            continue
        with open(src, encoding="utf-8") as f:
            r09blob, r09syms, _ = thumbasm.assemble_listing(f.read(), R09_BASES[name])
        b = blobs[name]["blob"]
        n = CODE_LEN[name]
        ok(b[:n] == r09blob[:n],
           f"{name}: code bytes +0x00..+{n - 1:#x} equal the R09 blob's ({os.path.basename(src)} assembled at "
           f"{R09_BASES[name]:#x})")
        if r09img is not None and sha(r09img) == R09_H1_SHA:
            o = R09_BASES[name] - 0x826000 + WRAP
            ok(b[:n] == r09img[o:o + n], f"{name}: code bytes equal the R09 h1 image's bytes at {R09_BASES[name]:#x}")
        if name == "rx":
            diff = {k for k in range(n, len(b), 4) if b[k:k + 4] != r09blob[k:k + 4]}
            ok(len(b) == len(r09blob) == 0x6C and diff == LIT_DIFF["rx"],
               f"rx: 108 bytes as the R09's; only the literal words at "
               f"{sorted(hex(k) for k in LIT_DIFF['rx'])} differ: {sorted(hex(k) for k in diff)}")
        else:
            diff = {k for k in range(n, 0x68, 4) if b[k:k + 4] != r09blob[k:k + 4]}
            ok(diff == LIT_DIFF["guard"] and b[n:0x68] != r09blob[n:0x68] and len(b) == 0x78,
               f"guard: only the two literal words (+0x60, +0x64) and the table (+0x68..) differ from the R09 guard; "
               f"120 bytes: {sorted(hex(k) for k in diff)}, {len(b)} B")
    return res


# ------------------------------------------------------------------------------------------------ patches (copied)
def _key(p):
    return (int(p[0], 0), p[1], p[2])


def directives(path):
    """The "#hook" and "#requires-append" directives of a draft: ([(site, old, symbol, src)], [(source, addr, src)]).
    A line that starts with "#hook" / "#requires-append" but does not parse is an error, not a comment."""
    hooks, reqs = [], []
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.rstrip("\n")
            src = f"{os.path.basename(path)}:{ln}"
            if line.startswith("#hook"):
                m = HOOK_RE.match(line)
                if not m:
                    raise BuildError(f"{src}: malformed #hook directive: {line.strip()}")
                hooks.append((int(m.group(1), 0), bytes.fromhex(m.group(2)), m.group(3), src))
            elif line.startswith("#requires-append"):
                m = REQ_RE.match(line)
                if not m:
                    raise BuildError(f"{src}: malformed #requires-append directive: {line.strip()}")
                reqs.append((m.group(1), int(m.group(2), 0), src))
    return hooks, reqs


def hook_lines(name, blobs):
    """Patch tuples (where, old, new, src) for the "#hook" directives of draft `name`, each a BL generated from the
    symbol it names in one of `blobs` (the blobs this build appends). Raises BuildError if a blob is missing."""
    out = []
    for site, old, sym, src in directives(os.path.join(DRAFTS, name))[0]:
        owner = [n for n in blobs if sym in BLOBS[n][1]]
        if not owner:
            raise BuildError(f"{src}: #hook bl {sym} needs a blob that this build does not append "
                             f"(appended: {list(blobs)}); refusing to make a BL into flash past the image end")
        b = blobs[owner[0]]
        if BLOBS[owner[0]][1][sym] != site or sym not in b["syms"]:
            raise BuildError(f"{src}: #hook {site:#x} bl {sym}: build_r12fix.BLOBS puts {sym} at hook "
                             f"{BLOBS[owner[0]][1][sym]:#x}")
        if old != HOOK_OLD.get(site):
            raise BuildError(f"{src}: #hook {site:#x} names vendor bytes {old.hex(' ')}, build_r12fix.HOOK_OLD has "
                             f"{HOOK_OLD.get(site, b'').hex(' ')}")
        out.append((hex(site), old, fwbuild.bl_encode(site, b["syms"][sym]), f"{src} (#hook, generated)"))
    return out


def compose(components=None, blobs=None):
    """The patch list: the drafts' active lines (minus the dropped ones) plus the BLs generated from their "#hook"
    directives for `blobs` ({name: assembled blob}). Returns (patches, dropped)."""
    components = COMPONENTS if components is None else components
    blobs = blobs or {}
    pats, dropped = [], []
    for name, drop in components:
        lines = fwbuild.parse_patch_file(os.path.join(DRAFTS, name))
        d = [p for p in lines if int(p[0], 0) in drop]
        if len(d) != len(drop):
            raise BuildError(f"{name}: expected to drop {sorted(hex(a) for a in drop)}, found {[p[0] for p in d]}")
        dropped += d
        pats += [p for p in lines if int(p[0], 0) not in drop]
        pats += hook_lines(name, blobs)
    return pats, dropped


def manifest(path=None):
    """'#=' (applied) and '#-' (not applied) lines of the security-gate draft, as (addr, old, new)."""
    path = path or os.path.join(DRAFTS, H1_PATCH)
    applied, notapplied = [], []
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"^#([=-])\s+(.*)$", line.rstrip("\n"))
            if not m:
                continue
            body = m.group(2).split("#", 1)[0].strip()
            where, rest = body.split(None, 1)
            old, new = (bytes.fromhex(x.strip()) for x in rest.split("->"))
            (applied if m.group(1) == "=" else notapplied).append((int(where, 0), old, new))
    return applied, notapplied


def check_composition(pats, dropped, blobs, variant):
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    if VARIANTS[variant]["manifest"]:
        applied, notapplied = manifest()
        got = sorted(_key(p) for p in pats)
        ok(sorted(applied) == got and len(applied) == len(set(applied)),
           f"the '#=' manifest in {H1_PATCH} lists exactly the {len(got)} applied lines "
           f"(missing {sorted(hex(a) for a, _, _ in set(got) - set(applied))}, "
           f"extra {sorted(hex(a) for a, _, _ in set(applied) - set(got))})")
        ok(sorted(notapplied) == sorted(_key(p) for p in dropped) and len(dropped) == 1,
           f"the '#-' manifest line is exactly the dropped c0 -> default line {[p[0] for p in dropped]}")
    else:
        rx = sorted(_key(p) for p in fwbuild.parse_patch_file(os.path.join(DRAFTS, RX_PATCH)) + hook_lines(RX_PATCH, blobs))
        ok(sorted(_key(p) for p in pats) == rx and not dropped,
           f"{variant}: input assertion (compose() of the one draft against the same draft; the real pin is the "
           f"PLAN 3.2 table check): the {len(rx)} lines of {RX_PATCH} (its active lines and its generated #hook BLs) "
           f"are applied, nothing else")
    layout = [(os.path.basename(BLOBS[n][0]), blobs[n]["base"]) for n in VARIANTS[variant]["blobs"]]
    all_hooks, bad_req, active_bl = [], [], []
    for name, _ in VARIANTS[variant]["components"]:
        path = os.path.join(DRAFTS, name)
        hooks, reqs = directives(path)
        all_hooks += hooks
        need = {n for n in VARIANTS[variant]["blobs"] for _, _, sym, _ in hooks if sym in BLOBS[n][1]}
        r = [(s, a) for s, a, _ in reqs]
        if (hooks and (r != layout[:len(r)] or not {os.path.basename(BLOBS[n][0]) for n in need} <= {s for s, _ in r})) \
                or (not hooks and r):
            bad_req.append((name, r))
        for where, old, new, src in fwbuild.parse_patch_file(path):
            a = int(where, 0)
            for k in range(0, len(new) - 3, 2):
                t = fwbuild.bl_decode(a + k, new[k:k + 4])
                if t is not None and t >= EXPECT_FIRST:
                    active_bl.append((src, hex(a + k), hex(t)))
    ok(not active_bl, f"no active line of the {variant} drafts is a BL to appended code (hooks are only '#hook' "
                      f"directives, so fwbuild.py can never build one without its blob) {active_bl}")
    want_hooks = {site: sym for n in VARIANTS[variant]["blobs"] for sym, site in BLOBS[n][1].items()}
    got_hooks = {site: sym for site, _, sym, _ in all_hooks}
    ok(got_hooks == want_hooks and len(all_hooks) == len(got_hooks)
       and all(old == HOOK_OLD[site] for site, old, _, _ in all_hooks),
       f"{variant}: the '#hook' directives are exactly {', '.join(f'{s:#x} bl {y}' for s, y in sorted(want_hooks.items()))}"
       f", each naming the vendor bytes it replaces {[(hex(s), y) for s, y in sorted(got_hooks.items())]}")
    ok(not bad_req, f"{variant}: each draft with '#hook' lines has '#requires-append' lines = the blobs, in order and at "
                    f"the addresses, this build appends {[(n, hex(a)) for n, a in layout]}; drafts without hooks have none {bad_req}")
    md = _cs()
    for name in VARIANTS[variant]["blobs"]:
        b = blobs[name]
        for sym, site in BLOBS[name][1].items():
            target = b["syms"][sym]
            line = [p for p in pats if int(p[0], 0) == site]
            plan_new = bytes.fromhex(PLAN[variant][1].get(site, ("", ""))[1])
            dec = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(line[0][2], site)] if len(line) == 1 else []
            ok(len(line) == 1 and line[0][1] == HOOK_OLD[site] and line[0][2] == plan_new
               and dec == [f"bl #{target:#x}"],
               f"hook {site:#x} {HOOK_OLD[site].hex(' ')} -> {line[0][2].hex(' ') if line else '?'}: equals the "
               f"PLAN_HOOKS bytes {plan_new.hex(' ')}, and capstone decodes it as {dec} = bl {sym} {target:#x} "
               f"({name} blob)")
    hooked = {s for n in VARIANTS[variant]["blobs"] for s in BLOBS[n][1].values()}
    stray = [p[0] for p in pats if int(p[0], 0) in HOOK_OLD and int(p[0], 0) not in hooked]
    ok(not stray, f"no hook line without its blob in this variant {stray}")
    owner, clash = {}, []
    for p in pats:
        a = int(p[0], 0)
        for k in range(len(p[1])):
            if a + k in owner:
                clash.append((hex(a + k), owner[a + k], p[3]))
            owner[a + k] = p[3]
    ok(not clash, f"no two applied lines touch the same byte {clash[:4]}")
    return res


def plan_checks(pats, dropped, fw, variant):
    """The applied lines against the independent PLAN 3.2 table, and every old-byte string against F12."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    inplace, hooks, drop = PLAN[variant]
    want = {a: (bytes.fromhex(o), bytes.fromhex(n)) for a, (o, n) in list(inplace.items()) + list(hooks.items())}
    got = {int(p[0], 0): (p[1], p[2]) for p in pats}
    ok(got == want and len(pats) == len(got) == EXPECT[variant]["lines"],
       f"{variant}: the applied lines are exactly the {EXPECT[variant]['lines']} lines of PLAN 3.2 for this variant "
       f"(missing {sorted(hex(a) for a in set(want) - set(got))}, extra {sorted(hex(a) for a in set(got) - set(want))}, "
       f"different {sorted(hex(a) for a in set(got) & set(want) if got[a] != want[a])})")
    dw = {a: (bytes.fromhex(o), bytes.fromhex(n)) for a, (o, n) in drop.items()}
    dg = {int(p[0], 0): (p[1], p[2]) for p in dropped}
    ok(dg == dw, f"{variant}: the lines not applied are exactly {sorted(hex(a) for a in dw)} (the R09 r4 'c0 -> "
                 f"default' line, listed as dropped): {sorted(hex(a) for a in dg)}")
    bad = [(p[0], p[3]) for p in pats + dropped if fw[fo(int(p[0], 0)):fo(int(p[0], 0)) + len(p[1])] != p[1]]
    ok(not bad, f"{variant}: every old-byte string of the {len(pats)} applied and {len(dropped)} dropped lines matches "
                f"F12 {bad}")
    n = sum(sum(1 for x, y in zip(p[1], p[2]) if x != y) for p in pats)
    ok(n == EXPECT[variant]["changed"], f"{variant}: the applied lines change {n} code bytes (counted from the composed "
                                        f"lines, not from the PLAN table; PLAN 0: {EXPECT[variant]['changed']})")
    return res


def trace_update_bytes(fw):
    """Flash addresses of every byte of every dispatcher instruction that p2_dispatch_trace.txt lists for 01-05/07,
    and the byte count the probe itself states."""
    with open(TRACE, "rb") as f:
        raw = f.read()
    if sha(raw) != TRACE_SHA:                       # stage-1 review S1: the trace is pinned, not trusted as found
        raise ValueError(f"{os.path.basename(TRACE)} sha256 {sha(raw)[:16]}... is not the pinned {TRACE_SHA[:16]}...")
    text = raw.decode("utf-8")
    md = _cs()
    seen, addrs = set(), set()
    for line in text.splitlines():
        m = re.match(r"^cmd ([0-9a-f]{2}): .*? path ((?:[0-9a-f]+ ?)+)$", line)
        if not m or m.group(1) not in UPDATE_CMDS:
            continue
        seen.add(m.group(1))
        for a in (int(x, 16) for x in m.group(2).split()):
            i = next(md.disasm(fw[fo(a):fo(a) + 4], a))
            addrs |= set(range(a, a + i.size))
    m = re.search(r"update commands 01-05/07 together pass (\d+) dispatcher bytes", text)
    return addrs, seen, int(m.group(1)) if m else None


# ------------------------------------------------------------------------------------------------ build
def build(fw, variant, pair=True):
    """In-memory build with fwbuild's API. Returns a dict with the image and every check (ok, message)."""
    if sha(fw) != VENDOR_SHA:
        raise BuildError("FW is not the vendor RT11CR_1.00.08_250514 file (sha256 mismatch)")
    if variant not in VARIANTS:
        raise BuildError(f"unknown variant {variant!r}")
    var = VARIANTS[variant]
    img0 = Image(fw)
    if append_addr(img0) != EXPECT_FIRST:
        raise BuildError(f"append address {append_addr(img0):#x} != {EXPECT_FIRST:#x}")
    blobs, a = {}, EXPECT_FIRST
    for name in var["blobs"]:
        a += (-a) % 4
        blob, syms, listing = assemble_blob(name, a)
        blobs[name] = {"blob": blob, "syms": syms, "listing": listing, "base": a}
        a += len(blob)
    pats, dropped = compose(var["components"], blobs)
    img, log = fwbuild.apply_patches(img0, pats)
    if append_addr(img) != EXPECT_FIRST:
        raise BuildError("patching changed the payload length")
    tail = b""
    for name in var["blobs"]:
        b = blobs[name]
        if append_addr(img) != b["base"]:
            raise BuildError(f"{name} blob would land at {append_addr(img):#x}, assembled for {b['base']:#x}")
        pad = bytes([0xFF]) * ((-len(img.payload)) % 4)
        img.payload += pad + b["blob"]
        tail += pad + b["blob"]
    img.recompute()
    out = img.build()
    end = 0x826000 + len(out) - WRAP
    checks = []
    checks += f12_words(fw)[1]
    checks += vendor_anchor_checks(fw)
    if "rx" in blobs:
        b = blobs["rx"]
        checks += verify_rx(b["blob"], b["syms"], b["listing"], b["base"], fw)
    if "guard" in blobs:
        b = blobs["guard"]
        checks += verify_guard(b["blob"], b["syms"], b["listing"], b["base"], fw)
    checks += r09_reference_checks(blobs)
    checks += check_composition(pats, dropped, blobs, variant)
    checks += plan_checks(pats, dropped, fw, variant)
    # each draft of the variant built ALONE (what `fwbuild.py build F12 --patch DRAFT` gives): no dangling branch
    alone = []
    for name, _ in var["components"]:
        i1, _ = fwbuild.apply_patches(Image(fw), fwbuild.parse_patch_file(os.path.join(DRAFTS, name)))
        i1.recompute()
        alone += [(name, hex(x[0]), hex(x[2])) for x in r12branchcheck.problems(i1.build(), fw)]
    checks.append((not alone, f"each of the {len(var['components'])} drafts built alone with fwbuild (no --append, no "
                              f"build_r12fix) has no BL / branch into flash it does not contain (r12branchcheck D+V) {alone}"))
    body_len = len(out) - WRAP
    lv = img.checks()
    fails = [m for l, m in lv if l == "FAIL"]
    warns = [m for l, m in lv if l == "WARN"]
    checks.append((not fails and all(m == FW_WARN_OK for m in warns),
                   f"fwbuild checks: no FAIL; the only WARN is its R09 hardware-string compare ({FW_WARN_OK}): "
                   f"FAIL {fails}, WARN {warns}"))
    checks.append((body_len <= BODY_LIMIT, f"body {body_len:#x} <= {BODY_LIMIT:#x} (erase-ahead limit)"))
    checks.append((end <= APP_LIMIT, f"app ends at {end:#x} <= {APP_LIMIT:#x} (slot end)"))
    ex = EXPECT[variant]
    checks.append((len(out) == ex["size"] and end == ex["end"] and len(tail) == ex["appended"],
                   f"PLAN 3.6: file {len(out)} B (want {ex['size']}), image end {end:#x} (want {ex['end']:#x}), "
                   f"appended {len(tail)} B (want {ex['appended']})"))
    if "guard" in blobs:
        g = blobs["guard"]
        checks.append((g["base"] == 0x8487F0 and g["syms"]["windows"] == ex["table"],
                       f"PLAN 3.6: guard at {g['base']:#x} (want 0x8487f0), table at {g['syms']['windows']:#x} "
                       f"(want {ex['table']:#x})"))
    checks.append((blobs["rx"]["base"] == 0x848784 and blobs["rx"]["syms"]["ota03_check"] == 0x8487AE,
                   f"rx blob at {blobs['rx']['base']:#x}, ota03_check at {blobs['rx']['syms']['ota03_check']:#x} "
                   f"(PLAN 3.6: 0x848784, 0x8487ae)"))
    bc = r12branchcheck.problems(out, fw)
    checks.append((not bc, f"r12branchcheck D+V on the built image: no BL into flash past the payload end "
                           f"{r12branchcheck.payload_end(out):#x}, every branch in a changed byte lands in ROM / RAM / "
                           f"app {[(hex(a), k, hex(t)) for a, k, t, _ in bc]}"))
    checks.append((img.hdr["ctrl_flag"] == 0x0981 and img.hdr["image_id"] == 0x2793
                   and img.hdr["image_base"] == 0x826000 and out[0x10:0x50] == fw[0x10:0x50],
                   "ctrl_flag 0x0981, image id 0x2793, image_base 0x826000, wrapper fw/hw strings "
                   "'RT11CR_1.00.08_250514' / 'RT11CR_V1.0' unchanged"))
    patched = set()
    for off, old, new, src in log:
        patched |= {off + k for k in range(len(old)) if old[k] != new[k]}
    fields = set(range(0x04, 0x10)) | set(range(WRAP + 0x08, WRAP + 0x0C)) | set(range(WRAP + 0x174, WRAP + 0x194))
    ch = {i for i in range(len(fw)) if fw[i] != out[i]}
    planned = set()
    inplace, hooks, _ = PLAN[variant]
    for a0, (o, n) in list(inplace.items()) + list(hooks.items()):
        o, n = bytes.fromhex(o), bytes.fromhex(n)
        planned |= {fo(a0) + k for k in range(len(o)) if o[k] != n[k]}
    extra = ch - planned - fields
    where = ", ".join(f"{n} {len(blobs[n]['blob'])} B at {blobs[n]['base']:#x}" for n in var["blobs"])
    checks.append((not extra and planned <= ch and patched == planned and out[len(fw):] == tail,
                   f"vs F12: exactly the {len(planned)} planned bytes (PLAN 3.2), the appended blobs ({where}) and the "
                   f"length/digest/sum32 fields differ (unexplained: {sorted(hex(i) for i in extra)[:8]}; planned "
                   f"but unchanged: {sorted(hex(i) for i in planned - ch)[:8]})"))
    cap = [hex(fo_ - WRAP + 0x826000) for fo_ in ch if CAP_REGION[0] <= fo_ - WRAP + 0x826000 < CAP_REGION[1]]
    checks.append((not cap, f"no changed byte in dev_cfg_load {CAP_REGION[0]:#x}..{CAP_REGION[1]:#x} (no "
                            f"identity-field cap in r12h1) {cap}"))
    # the DIS string parts: same occurrences, none changed, none added
    sp_bad = []
    for s in DIS_PARTS:
        occ_v = [m.start() for m in re.finditer(re.escape(s), fw)]
        occ_o = [m.start() for m in re.finditer(re.escape(s), out)]
        hit = [o for o in occ_v if any(o <= i < o + len(s) for i in ch)]
        if occ_v != occ_o or hit or not occ_v:
            sp_bad.append((s.decode(), len(occ_v), len(occ_o), hit))
    checks.append((not sp_bad, f"DIS string parts {[s.decode() for s in DIS_PARTS]}: same occurrences as F12, none "
                               f"changed, none added {sp_bad}"))
    # every BL / B.W in the built body that lands on a blob entry comes from that entry's hook site only
    import pathcheck
    body = out[WRAP:]
    entries = {b["syms"][s]: (s, site) for n in var["blobs"] for s, site in BLOBS[n][1].items() for b in [blobs[n]]}
    callers = {t: [] for t in entries}
    for a in range(0x826000, 0x826000 + len(body) - 3, 2):
        t = pathcheck.bl_at(body, a)
        if t in callers:
            callers[t].append(a)
    checks.append((all(callers[t] == [site] for t, (s, site) in entries.items()),
                   "every blob entry has exactly one caller in the image, its hook BL: "
                   + ", ".join(f"{s} <- {[hex(c) for c in callers[t]]}" for t, (s, site) in entries.items())))
    # refs_into the appended range (PLAN 4, critique T4)
    refs = r12branchcheck.refs_into(out, EXPECT_FIRST, end, exclude=(EXPECT_FIRST, end))
    srcs = {r[0] for r in refs}
    hook_src = {site: b["syms"][s] for n in var["blobs"] for s, site in BLOBS[n][1].items() for b in [blobs[n]]}
    want_src = set(hook_src) | KNOWN_END_REFS
    known_ok = all(t == EXPECT_FIRST for a_, _, _, t in refs if a_ in KNOWN_END_REFS)
    hooks_ok = all(t == hook_src[a_] for a_, _, _, t in refs if a_ in hook_src)
    checks.append((srcs == want_src and known_ok and hooks_ok,
                   f"refs_into({EXPECT_FIRST:#x}, {end:#x}, exclude the appended range): sources are exactly the hook "
                   f"BLs {sorted(hex(s) for s in hook_src)} and the 9 known zero-size / end-bound sources (each -> "
                   f"{EXPECT_FIRST:#x}); extra {sorted(hex(s) for s in srcs - want_src)}, missing "
                   f"{sorted(hex(s) for s in want_src - srcs)}"))
    # set B: no changed byte in a dispatcher instruction the update commands execute (p2 trace)
    try:
        tb, seen, stated = trace_update_bytes(fw)
        chflash = {i - WRAP + 0x826000 for i in ch if i >= PAY}
        hitb = sorted(hex(a_) for a_ in tb & chflash)
        checks.append((seen == set(UPDATE_CMDS) and len(tb) == stated and not hitb,
                       f"set B: no changed byte in the {len(tb)} dispatcher bytes that p2_dispatch_trace (sha256 "
                       f"{TRACE_SHA[:16]}..., pinned) lists for 01-05/07 (probe states {stated}; commands found "
                       f"{sorted(seen)}) {hitb}"))
    except (OSError, StopIteration, ValueError) as e:
        checks.append((False, f"set B: could not use the p2 trace ({type(e).__name__}: {e})"))
    # r12update preflight U1-U12 (imported unchanged; no Bluetooth, no update)
    import r12update
    pf, facts = r12update.preflight(out)
    checks.append((not pf and facts["chunks"] == ex["chunks"],
                   f"r12update.preflight U1-U12: {len(pf)} refusal(s) {pf}; {facts['chunks']} 03 chunks of 0x400 "
                   f"(PLAN 3.6: {ex['chunks']}); not the stock file: {not facts['is_stock']}"))
    res = {"image": out, "variant": variant, "blobs": blobs, "patches": pats, "dropped": dropped, "log": log,
           "checks": checks, "end": end, "in_flash_sha256": in_flash_sha(out), "refs": refs}
    if "guard" in blobs:
        g = blobs["guard"]
        res["windows"] = window_table(g["blob"], g["syms"], g["base"])[0]
    # r12u1 is a subset of r12h1, byte for byte, outside the guard and the header
    if pair:
        other = build(fw, "h1" if variant == "u1" else "u1", pair=False)["image"]
        u1, h1 = (out, other) if variant == "u1" else (other, out)
        diff_u1 = [i for i in range(PAY, len(u1)) if i >= len(fw) or u1[i] != fw[i]]
        bad = [hex(i - WRAP + 0x826000) for i in diff_u1 if h1[i] != u1[i]]
        rx0 = fo(0x848784)
        checks.append((not bad and diff_u1 and h1[rx0:rx0 + 0x6C] == u1[rx0:rx0 + 0x6C]
                       and len(h1) - len(u1) == 120,
                       f"r12u1 subset of r12h1: all {len(diff_u1)} bytes where r12u1 differs from F12 past the header "
                       f"(lines 1-3, H2, H3, the rx blob) are identical in r12h1; r12h1 adds the 120-byte guard "
                       f"{bad[:8]}"))
    return res


# ------------------------------------------------------------------------------------------------ output
def _refuse_out(path):
    """Refuse an output path under data/ (vendor files and dumps), in the R5 image set or among the drafts. # E2"""
    p = os.path.normcase(os.path.realpath(os.path.abspath(path)))
    for top, why in ((os.path.join(PROJECT, "data"), "data/ (vendor files and dumps stay read-only)"),
                     (os.path.join(toolrun.out_root(), "r12", "images"), "out/r12/images/ (the R5 rule-4b image set)"),
                     (os.path.join(HERE, "patches"), "patches/ (the drafts)")):
        t = os.path.normcase(os.path.realpath(os.path.abspath(top)))
        if p == t or p.startswith(t + os.sep):
            raise SystemExit(f"refusing to write under {why}")
    if "/data/" in p.replace("\\", "/").lower() + "/":
        raise SystemExit("refusing to write under a data/ folder")


def build_with_fwbuild_cli(fw_path, out_path, res):
    """Write the temp inputs and run fwbuild's own `build` command. Returns fwbuild's stdout (copied from build_h1)."""
    var = VARIANTS[res["variant"]]
    tmp = tempfile.mkdtemp(prefix="build-r12fix-")
    try:
        files = []
        for name, drop in var["components"]:
            src = os.path.join(DRAFTS, name)
            hooks = hook_lines(name, res["blobs"])
            if not drop and not hooks:
                files.append(src)
                continue
            # temp copy (deleted below): the dropped lines removed, the generated hook BLs added as active lines. It
            # exists only for this one fwbuild run, which also gets the blobs (--append) the hooks call.
            dst = os.path.join(tmp, name.replace(".patch", f"-for-{res['variant']}.patch"))
            with open(src, encoding="utf-8") as f, open(dst, "w", encoding="utf-8") as g:
                g.write(f"# TEMP, written by build_r12fix.py for one fwbuild run with --append; {name} without the "
                        f"line(s) at {sorted(hex(a) for a in drop)}, plus its generated #hook BLs\n")
                for line in f:
                    code = line.split("#", 1)[0].strip()
                    if code and int(code.split()[0], 0) in drop:
                        continue
                    g.write(line)
                for where, old, new, why in hooks:
                    g.write(f"{where}  {old.hex(' ')} -> {new.hex(' ')}   # {why}\n")
            files.append(dst)
        argv = ["build", fw_path, "-o", out_path]
        for p in files:
            argv += ["--patch", p]
        for name in var["blobs"]:
            blob_path = os.path.join(tmp, f"r12_{name}.bin")
            with open(blob_path, "wb") as f:
                f.write(res["blobs"][name]["blob"])
            argv += ["--append", blob_path]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try:
                rc = fwbuild.main(argv)
            except SystemExit as e:
                rc = e.code
        if rc not in (0, None):
            raise BuildError(f"fwbuild build failed: {rc}\n{buf.getvalue()}")
        return buf.getvalue(), argv
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("fw", help="the stock R12 file RT11CR_1.00.08_250514.bin (read only)")
    ap.add_argument("--variant", choices=sorted(VARIANTS), required=True,
                    help="u1: the receive bound alone; h1: the full R6 hardening image")
    ap.add_argument("--out", help="output image (default out/r12/r6/images/RT11CR_1.00.08_250514-r12u1-rxbound.bin or "
                                  "...-r12h1-security.bin); never under data/")
    ap.add_argument("--check-only", action="store_true", help="build in memory and check; write nothing")
    a = ap.parse_args(argv)
    out_path = a.out or VARIANTS[a.variant]["out"]
    if not a.check_only:
        _refuse_out(out_path)
    with open(a.fw, "rb") as f:
        fw = f.read()
    try:
        res = build(fw, a.variant)
        res2 = build(fw, a.variant, pair=False)
    except (BuildError, thumbasm.AsmError, ValueError, struct.error) as e:   # struct.error: e.g. a table without
        print(f"BUILD ERROR: {type(e).__name__}: {e}")                         # its (0, 0) terminator (review N2)
        return 1
    res["checks"].append((res2["image"] == res["image"],
                          f"two in-memory builds are byte-identical (sha256 {sha(res['image'])[:16]}... both; same "
                          f"process: the separate-process rebuild is the second CLI run, build-run2)"))
    print(f"variant  r12{a.variant}")
    print(f"vendor   {os.path.basename(a.fw)}  sha256 {sha(fw)}")
    for name in VARIANTS[a.variant]["blobs"]:
        b = res["blobs"][name]
        print(f"blob     {os.path.basename(BLOBS[name][0])} -> {len(b['blob'])} bytes at {b['base']:#x}.."
              f"{b['base'] + len(b['blob']):#x}; entries "
              + ", ".join(f"{s} {b['syms'][s]:#x} (hook {site:#x})" for s, site in BLOBS[name][1].items()))
    if "windows" in res:
        print(f"windows  {[(hex(lo), hex(hi)) for lo, hi in res['windows']]} then (0, 0), table at "
              f"{res['blobs']['guard']['syms']['windows']:#x}")
    print(f"patches  {len(res['patches'])} lines from {', '.join(n for n, _ in VARIANTS[a.variant]['components'])}; "
          f"not applied: {[p[0] + ' (' + p[3] + ')' for p in res['dropped']]}")
    bad = 0
    for good, msg in res["checks"]:
        print(f"[{'OK' if good else 'FAIL':4}] {msg}")
        bad += not good
    if bad:
        print(f"{bad} check(s) failed; nothing written")
        return 1
    print(f"image    {len(res['image'])} bytes, end {res['end']:#x}, sha256 {sha(res['image'])}")
    print(f"in-flash sha256 {res['in_flash_sha256']} (file[0x50:] with ctrl_flag bit 7 cleared)")
    if a.check_only:
        print("check only: nothing written")
        return 0
    # review N3: fwbuild writes into a mkdtemp() folder outside the project; the file is moved to out_path only after
    # the three post-write checks pass, so a failed run never leaves (or overwrites) a file at out_path
    stage = tempfile.mkdtemp(prefix="build-r12fix-out-")
    try:
        if os.path.normcase(os.path.abspath(stage)).startswith(os.path.normcase(PROJECT) + os.sep):
            raise SystemExit("refusing: the temp folder is inside the project")
        tmp_out = os.path.join(stage, os.path.basename(out_path))
        log, argv_used = build_with_fwbuild_cli(a.fw, tmp_out, res)
        with open(tmp_out, "rb") as f:
            disk = f.read()
        at = re.findall(r"append \S+: (\d+) bytes at flash (0x[0-9a-f]+)", log)
        want = [(len(res["blobs"][n]["blob"]), res["blobs"][n]["base"]) for n in VARIANTS[a.variant]["blobs"]]
        at_ok = [(int(n), int(x, 16)) for n, x in at] == want
        same = disk == res["image"]
        import r12read
        try:
            rr = r12read.load_fw(tmp_out)
            rr_ok = rr["expected_sha256"] == res["in_flash_sha256"] and rr["sha256"] == sha(disk) \
                and not rr["is_stock_file"]
            rr_msg = f"r12read.load_fw accepts the file; its expected in-flash sha256 " \
                     f"{rr['expected_sha256'][:16]}... equals this tool's"
        except Exception as e:                                # r12read refusing the file is a failure here
            rr_ok, rr_msg = False, f"r12read.load_fw refused the file: {type(e).__name__}: {e}"
        print(f"[{'OK' if at_ok else 'FAIL':4}] fwbuild appended the blobs at {[x for _, x in at]} (the hook targets)")
        print(f"[{'OK' if same else 'FAIL':4}] fwbuild's output (written to a temp folder outside the project) is "
              f"byte-identical to the in-memory build")
        print(f"[{'OK' if rr_ok else 'FAIL':4}] {rr_msg}")
        if not (same and at_ok and rr_ok):
            print("\n".join(log.splitlines()[-20:]))
            print(f"nothing written at {out_path}")
            return 1
        shutil.move(tmp_out, out_path)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    with open(out_path, "rb") as f:
        moved = f.read()
    if moved != res["image"]:
        print(f"[FAIL] the file at {out_path} after the move differs from the checked build")
        return 1
    print("fwbuild  " + " ".join(os.path.basename(x) if os.sep in x or "/" in x else x for x in argv_used)
          + f"   (the -for-{a.variant} patches with the generated #hook BLs, the blobs and fwbuild's output were temp "
            f"files; the checked output was then moved into place)")
    print(f"wrote    {toolrun.shown(out_path)}  size {len(disk)}")
    print(f"sha256   {sha(disk)}")
    print(f"in-flash {res['in_flash_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
