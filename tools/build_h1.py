"""build_h1.py FW [--variant h1|u1] [-o OUT] [--check-only] -- reproducible build of the h1 hardening image (and of
its update-path step u1) for the Colmi R09 (RT09CR2_3.00.03_260929). Static: assembles, patches and writes bytes. It
never runs, emulates, flashes or uploads anything, never contacts a ring, and refuses to write under data/.

    python -I build_h1.py STOCK/RT09CR2_3.00.03_260929.bin
    -> out/test-images/RT09CR2_3.00.03_260929-h1-security.bin, and prints its sha256
    python -I build_h1.py STOCK/RT09CR2_3.00.03_260929.bin --variant u1
    -> out/test-images/RT09CR2_3.00.03_260929-u1-rxbound.bin (vendor + the update-path bound only)

Variants:
  h1  every h1 change: r4-debug-gate WITHOUT its 0x82bbde c0 line, r4-de5b-raw-flash-gate, r4-de5b-tp-gate,
      r4-de5b-5b-gate, h1-destructive-remove, h1-de5b-rx-bound, h1-security-gate (the c0 hook); appended code
      h1_rx_bound.s (first blob, 0x847e0c) and h1_c0_guard.s (second blob, 0x847e78).
  u1  the update-path change alone, as its own image step (doc 09 rule 4.5 / one change per image): vendor +
      h1-de5b-rx-bound.patch + h1_rx_bound.s at 0x847e0c. The same patch file works in both because the rx blob is
      the first blob in both.

Steps:
  1. checks that FW is the known vendor 3.00.03 file (sha256), so every "old" byte of every patch is for this build;
  2. assembles the blobs with thumbasm.py at the `fwbuild.py build --append` addresses they will get;
  3. verifies each blob with capstone (CS_MODE_THUMB | CS_MODE_MCLASS): every instruction decodes back to the source
     mnemonic, 16-bit ARMv6-M only (no cbz/cbnz/it, no 32-bit), capstone's text re-assembles to the same bytes,
     branches stay inside the code, pc-relative loads are 4-aligned inside the blob, the literals are exactly the
     intended values, no call/store/push, only the intended registers are written; for the guard, the window table
     is well formed, touches no secret range, and its RAM windows are exactly the design's phase-E windows; for the
     rx blob, the values it loads for the vendor instructions it replaces equal the vendor's own literals;
  4. composes the patch set from the drafts: their active lines, plus one BL per "#hook" directive, GENERATED here
     from the symbol the directive names in the blob just assembled (a "#hook" whose blob is not in this variant is a
     build error). The hooks are never active lines of a patch file, so `fwbuild.py build --patch` on a draft alone
     cannot make a BL into flash past the image end (review finding: the old hook lines built without their blob, and
     the image lost its update path). Checks: the "#=" / "#-" manifest in patches/drafts/h1-security-gate.patch (h1)
     equals the applied lines; every "#hook" site, vendor bytes and symbol match the tables below; each draft's
     "#requires-append" lines are the blobs, in order and at the addresses, this build appends; every draft of the
     variant built ALONE with fwbuild's API has no dangling branch (branchcheck.py D+V);
  5. runs `fwbuild.py build FW -o OUT --patch ... --append BLOB ...` (fwbuild's own CLI code, in-process; the patch
     files it gets are temp copies with the generated hook lines, deleted afterwards), then checks the written file is
     byte-identical to an independent in-memory build with fwbuild's API, passes every fwbuild check (no FAIL, no
     WARN) and branchcheck.py (D+V), keeps the body <= 0x235ad and the app below 0x84a000, and differs from the
     vendor file only in the patched bytes, the appended blobs and the recomputed length / digest / sum32 fields.
--check-only does steps 1-4 and the in-memory build, and writes nothing.
"""
import sys, os, io, re, struct, hashlib, argparse, tempfile, shutil, contextlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fwbuild
import thumbasm
import branchcheck
import toolrun
from fwbuild import Image, WRAP, PAY

VENDOR_SHA = "eb1641f23b2987a2f0ef8c4aaa1eafaac1098f3186cc9972bdc14a40f83d573d"
DRAFTS = os.path.join(HERE, "patches", "drafts")
GUARD_SRC = os.path.join(HERE, "h1_c0_guard.s")
RX_SRC = os.path.join(HERE, "h1_rx_bound.s")
H1_PATCH = os.path.join(DRAFTS, "h1-security-gate.patch")
RX_PATCH = os.path.join(DRAFTS, "h1-de5b-rx-bound.patch")
DEFAULT_OUT = os.path.join(os.path.dirname(HERE), "out", "test-images", "RT09CR2_3.00.03_260929-h1-security.bin")
U1_OUT = os.path.join(os.path.dirname(HERE), "out", "test-images", "RT09CR2_3.00.03_260929-u1-rxbound.bin")
# (draft, addresses of lines NOT applied). Order is irrelevant: no two drafts share a byte (test_patches.py).
COMPONENTS = [("r4-debug-gate.patch", {0x82BBDE}),
              ("r4-de5b-raw-flash-gate.patch", set()),
              ("r4-de5b-tp-gate.patch", set()),
              ("r4-de5b-5b-gate.patch", set()),
              ("h1-destructive-remove.patch", set()),
              ("h1-de5b-rx-bound.patch", set()),
              ("h1-security-gate.patch", set())]
VARIANTS = {
    "h1": {"components": COMPONENTS, "blobs": ["rx", "guard"], "out": DEFAULT_OUT, "manifest": True},
    "u1": {"components": [("h1-de5b-rx-bound.patch", set())], "blobs": ["rx"], "out": U1_OUT, "manifest": False},
}
# blob name -> (source, {entry symbol: hook site}); blobs are appended in the variant's order
BLOBS = {"rx": (RX_SRC, {"rx_append": 0x82E2DE, "ota03_check": 0x82E51E}),
         "guard": (GUARD_SRC, {"c0_guard": 0x82BBE0})}
# hook site -> the vendor bytes it replaces (each "#hook" directive must name exactly these as its vendor bytes)
HOOK_OLD = {0x82E2DE: bytes.fromhex("11f4b3f2"),          # bl 0x3f848 (memcpy) in de5b_rx_fragment state 1
            0x82E51E: bytes.fromhex("784e6e49"),          # ldr r6, =0x84e000; ldr r1, =0x20aba4 in de5b_ota_cmd03
            0x82BBE0: bytes.fromhex("fef7a2fe")}          # bl 0x82a928 in the c0 case stub
HOOK = 0x82BBE0                                            # (kept for callers of the old API)
SENDER, UNSUPPORTED = 0x82A76A, 0x82AAE2                   # c0 sender, cmd6e40_reply_unsupported
EXPECT_FIRST = 0x847E0C                                    # end of the vendor image = first append address
APP_LIMIT = 0x84A000                                       # ROM: header + payload must fit the 0x24000 app slot
# Ranges no c0 window may touch (doc 16, out/h1_c0_design.md 3.3).
FORBIDDEN = [(0x0, 0x80000, "ROM"),
             (0x200000, 0x208550, "RAM below hr_drv_ctx (FT2 shadow 0x202cf1, cfg+0x238 copy 0x20039c, ROM-patch "
                                  "code, stacks)"),
             (0x209E2F, 0x209E35, "Bluetooth address copy 0x209e2f"), (0x20A486, 0x20A48C, "Bluetooth address copy "
                                                                                          "0x20a486"),
             (0x20A670, 0x20B7E8, "DE5B receive / OTA / mailbox state"),
             (0x20D234, 0x20D242, "factory_info copy 0x20d234"), (0x210000, 0x220000, "heap 0x210000+"),
             (0x800000, 0x826000, "flash 0x800000-0x825fff (factory key fields, OEM config)"),
             (0x84A000, 0x84E000, "FTL (pairing keys)"), (0x872000, 0x900000, "history stores and above"),
             (0x1800000, 0x1900000, "flash alias"), (0x40000000, 0x60000000, "peripherals"),
             (0xE0000000, 0x100000000, "system space")]
# out/h1_c0_design.md 3.3: the only RAM windows the design cleared (phase E); a RAM window not in this set is refused
DESIGN_RAM_WINDOWS = {(0x208550, 0x208560), (0x20C118, 0x20C12C), (0x20C39C, 0x20C3F8), (0x20C528, 0x20C584),
                      (0x20DC5C, 0x20DF20)}
DESIGN_FLASH_WINDOWS = {(0x826000, 0x84A000), (0x84E000, 0x872000)}
RX_LITERALS = {0x20A67C, 0x504, 0x20A684, 0x3F848 | 1, 0x24000, 0x84E000, 0x20ABA4}
OTA03_BADLEN = 0x82E512            # de5b_ota_cmd03 status-1 exit; ota03_check reaches it as lr - 0x10 (one caller)
V6M_BAD16 = {"cbz", "cbnz", "it", "ite", "itt", "itet", "itte", "ittt", "itee"}
# "#hook <site> <vendor hex> -> bl <symbol>" and "#requires-append <source> at <addr>" (comments to fwbuild.py)
HOOK_RE = re.compile(r"^#hook\s+(0x[0-9a-fA-F]+)\s+([0-9a-fA-F ]+?)\s*->\s*bl\s+([A-Za-z_]\w*)\s*(#.*)?$")
REQ_RE = re.compile(r"^#requires-append\s+(\S+)\s+at\s+(0x[0-9a-fA-F]+)\s*(#.*)?$")


class BuildError(Exception):
    pass


def sha(b):
    return hashlib.sha256(b).hexdigest()


def append_addr(img):
    """Flash address `fwbuild.py build --append` gives the next blob (payload end, padded to 4)."""
    return img.off2addr(PAY + len(img.payload) + (-len(img.payload)) % 4)


def _cs():
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    md.detail = True
    return md


# ------------------------------------------------------------------------------------------------ blobs
def assemble_blob(name, base):
    with open(BLOBS[name][0], encoding="utf-8") as f:
        src = f.read()
    blob, syms, listing = thumbasm.assemble_listing(src, base)
    return blob, syms, listing


def assemble_guard(base, src_path=None):
    with open(src_path or GUARD_SRC, encoding="utf-8") as f:
        src = f.read()
    return thumbasm.assemble_listing(src, base)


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
    """Decode / ARMv6-M / round-trip / branch / pc-relative checks shared by both blobs. Returns (sweep, lit_vals)."""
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


def verify_guard(blob, syms, listing, base):
    """Static checks of the assembled c0 guard. Returns [(ok, message)]."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    lits = [r for r in listing if r[4] == "literal"]
    code_end = min(r[0] for r in lits)
    sweep, lit_vals, adr_t, exits = _common_checks(blob, syms, listing, base, ["c0_guard"], code_end, ok, "guard")
    ok(syms.get("c0_guard") == base, f"guard: entry c0_guard is the first byte, {base:#x}")
    ok(adr_t == [syms["windows"]], f"guard: the only adr points at the window table {[hex(t) for t in adr_t]}")
    ok(sorted(lit_vals) == sorted([SENDER | 1, UNSUPPORTED | 1]) and len(lits) == 2,
       f"guard: the only literals are sender|1 {SENDER | 1:#x} and reply_unsupported|1 {UNSUPPORTED | 1:#x}: "
       f"{[hex(v) for v in lit_vals]}")
    w = _written(sweep)
    ok(w <= {"r0", "r1", "r2", "r3", "pc", "cpsr"},
       f"guard: writes only r0-r3 and the flags (no sp, no lr, no r4-r12): {sorted(w)}")
    wins, end = window_table(blob, syms, base)
    ok(end == len(blob), "guard: the window table and its terminator end the blob")
    w_ok = all(lo < hi and lo % 4 == 0 and hi % 4 == 0 for lo, hi in wins) and wins
    ok(w_ok, f"guard: windows well formed and 4-aligned: {[(hex(a), hex(b)) for a, b in wins]}")
    hit = [(hex(lo), hex(hi), why) for lo, hi in wins for a, b, why in FORBIDDEN if lo < b and hi > a]
    ok(not hit, f"guard: no window touches a secret / unsafe range {hit}")
    ram = {(lo, hi) for lo, hi in wins if 0x200000 <= lo < 0x220000}
    fl = {(lo, hi) for lo, hi in wins if (lo, hi) not in ram}
    ok(ram <= DESIGN_RAM_WINDOWS and fl <= DESIGN_FLASH_WINDOWS,
       f"guard: every RAM window is one of the design's phase-E windows (out/h1_c0_design.md 3.3) and every other "
       f"window is W1/W2: RAM {sorted((hex(a), hex(b)) for a, b in ram)}")
    ok(syms.get("LEN_MAX") == 512, "guard: LEN_MAX constant is 512 (the vendor clamp)")
    return res


verify_blob = verify_guard          # old name, used by older scratch scripts


def verify_rx(blob, syms, listing, base, fw):
    """Static checks of the assembled update-path bound. Returns [(ok, message)]."""
    from disasm import make_cs
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    lits = [r for r in listing if r[4] == "literal"]
    code_end = min(r[0] for r in lits)
    sweep, lit_vals, adr_t, exits = _common_checks(blob, syms, listing, base, ["rx_append", "ota03_check"],
                                                   code_end, ok, "rx")
    ok(syms["rx_append"] == base and not adr_t, f"rx: rx_append is the first byte {base:#x}; no adr")
    ok(set(lit_vals) == RX_LITERALS and len(lits) == len(RX_LITERALS),
       f"rx: the literals are exactly rx_state, 0x504, rx_buf, memcpy|1, 0x24000, 0x84e000, 0x20aba4: "
       f"{[hex(v) for v in lit_vals]}")
    w = _written(sweep)
    ok(w <= {"r1", "r2", "r3", "r4", "r6", "ip", "r12", "pc", "cpsr"} and not w & {"r0", "r5", "r7", "sp", "lr"},
       f"rx: writes only r1-r4, r6, ip and the flags; never r0 (dst / last_seq), r5, r7, sp or lr: {sorted(w)}")
    ra = [i for i in sweep if syms["rx_append"] <= i.address < syms["ota03_check"]]
    oc = [i for i in sweep if i.address >= syms["ota03_check"]]
    ok("r6" not in _written(ra) and "r4" not in _written(oc) and "ip" not in _written(oc),
       "rx: r4/ip are written only by rx_append (r4 = stored count, its output), r6 only by ota03_check")
    ok([f"{i.mnemonic} {i.op_str}" for i in exits] == ["bx ip", "bx lr", "bx lr", "bx r3"],
       f"rx: exits are bx ip (tail call memcpy), bx lr, bx lr, bx r3 (refuse) only: "
       f"{[i.mnemonic + ' ' + i.op_str for i in exits]}")
    # the refuse exit: r3 = lr - 0x10, with lr = (hook site 0x82e51e + 4) | 1 -> OTA03_BADLEN | 1
    ref = [f"{i.mnemonic} {i.op_str}" for i in [i for i in sweep if i.mnemonic != "nop"][-3:]]
    k = ref == ["mov r3, lr", "subs r3, #0x10", "bx r3"]
    ok(k and ((0x82E51E + 4) | 1) - 0x10 == OTA03_BADLEN | 1,
       f"rx: the refuse exit is `mov r3, lr; subs r3, #0x10; bx r3` = ((0x82e51e + 4) | 1) - 0x10 = "
       f"{OTA03_BADLEN | 1:#x} (de5b_ota_cmd03 status-1 exit; the hook BL is ota03_check's only caller): {ref}")
    cp = [hex(v) for v in lit_vals if v & 1 and 0x826400 <= v < 0x84A000]
    ok(not cp, f"rx: no literal looks like a code pointer into the vendor image (pathcheck would split a vendor "
               f"function there): {cp}")
    # the vendor instructions the hooks replace, and the values the blob substitutes for them
    md = make_cs()
    o = lambda a: a - 0x826000 + 0x50
    v_bl = next(md.disasm(fw[o(0x82E2DE):o(0x82E2DE) + 4], 0x82E2DE))
    ok(f"{v_bl.mnemonic} {v_bl.op_str}" == "bl #0x3f848", f"vendor 0x82e2de is `bl 0x3f848` (memcpy): {v_bl.op_str}")
    vl = list(md.disasm(fw[o(0x82E51E):o(0x82E51E) + 4], 0x82E51E))
    vals = []
    for i in vl:
        h = struct.unpack_from("<H", fw, o(i.address))[0]
        vals.append((i.mnemonic, (h >> 8) & 7, struct.unpack_from("<I", fw, o(((i.address + 4) & ~3) + (h & 0xFF) * 4))[0]))
    ok(vals == [("ldr", 6, 0x84E000), ("ldr", 1, 0x20ABA4)],
       f"vendor 0x82e51e/0x82e520 are `ldr r6, =0x84e000; ldr r1, =0x20aba4`; ota03_check loads the same values "
       f"into the same registers on its allowed path: {[(m, f'r{r}', hex(v)) for m, r, v in vals]}")
    return res


# ------------------------------------------------------------------------------------------------ patches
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
            raise BuildError(f"{src}: #hook {site:#x} bl {sym}: build_h1.BLOBS puts {sym} at hook "
                             f"{BLOBS[owner[0]][1][sym]:#x}")
        if old != HOOK_OLD.get(site):
            raise BuildError(f"{src}: #hook {site:#x} names vendor bytes {old.hex(' ')}, build_h1.HOOK_OLD has "
                             f"{HOOK_OLD.get(site, b'').hex(' ')}")
        out.append((hex(site), old, fwbuild.bl_encode(site, b["syms"][sym]), f"{src} (#hook, generated)"))
    return out


def compose(components=COMPONENTS, blobs=None):
    """The patch list: the drafts' active lines (minus the dropped ones) plus the BLs generated from their "#hook"
    directives for `blobs` ({name: assembled blob}). Returns (patches, dropped)."""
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


def manifest(path=H1_PATCH):
    """'#=' (applied) and '#-' (not applied) lines of the h1 patch file, as (addr, old, new)."""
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
           f"the '#=' manifest in h1-security-gate.patch lists exactly the {len(got)} applied lines "
           f"(missing {sorted(hex(a) for a, _, _ in set(got) - set(applied))}, "
           f"extra {sorted(hex(a) for a, _, _ in set(applied) - set(got))})")
        ok(sorted(notapplied) == sorted(_key(p) for p in dropped) and len(dropped) == 1,
           f"the '#-' manifest line is exactly the dropped r4 c0 line {[p[0] for p in dropped]}")
    else:
        rx = sorted(_key(p) for p in fwbuild.parse_patch_file(RX_PATCH) + hook_lines("h1-de5b-rx-bound.patch", blobs))
        ok(sorted(_key(p) for p in pats) == rx and not dropped,
           f"{variant}: exactly the {len(rx)} lines of h1-de5b-rx-bound.patch (its active lines and its generated "
           f"#hook BLs) are applied, nothing else")
    # the hooks live only in "#hook" directives: no active line of any draft of this variant branches to appended code
    layout = [(os.path.basename(BLOBS[n][0]), blobs[n]["base"]) for n in VARIANTS[variant]["blobs"]]
    all_hooks, bad_req, active_bl = [], [], []
    for name, _ in VARIANTS[variant]["components"]:
        path = os.path.join(DRAFTS, name)
        hooks, reqs = directives(path)
        all_hooks += hooks
        need = {n for n in VARIANTS[variant]["blobs"] for _, _, sym, _ in hooks if sym in BLOBS[n][1]}
        r = [(s, a) for s, a, _ in reqs]
        # a draft with hooks names the blobs it needs, as a prefix of the append order (the targets depend on it)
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
    for name in VARIANTS[variant]["blobs"]:
        b = blobs[name]
        for sym, site in BLOBS[name][1].items():
            target = b["syms"][sym]
            want = fwbuild.bl_encode(site, target)
            line = [p for p in pats if int(p[0], 0) == site]
            ok(len(line) == 1 and line[0][1] == HOOK_OLD[site] and line[0][2] == want
               and fwbuild.bl_decode(site, line[0][2]) == target,
               f"hook {site:#x} {HOOK_OLD[site].hex(' ')} -> {want.hex(' ')} = bl {sym} {target:#x} ({name} blob)")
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


# ------------------------------------------------------------------------------------------------ build
def build(fw, variant="h1"):
    """In-memory build with fwbuild's API. Returns a dict with the image and everything the checks need."""
    if sha(fw) != VENDOR_SHA:
        raise BuildError("FW is not the vendor RT09CR2_3.00.03_260929 image (sha256 mismatch)")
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
    checks = []
    if "rx" in blobs:
        b = blobs["rx"]
        checks += verify_rx(b["blob"], b["syms"], b["listing"], b["base"], fw)
    if "guard" in blobs:
        b = blobs["guard"]
        checks += verify_guard(b["blob"], b["syms"], b["listing"], b["base"])
    checks += check_composition(pats, dropped, blobs, variant)
    # each draft of the variant built ALONE (what `fwbuild.py build FW --patch DRAFT` gives): no dangling branch
    alone = []
    for name, _ in var["components"]:
        i1, _ = fwbuild.apply_patches(Image(fw), fwbuild.parse_patch_file(os.path.join(DRAFTS, name)))
        i1.recompute()
        alone += [(name, hex(x[0]), hex(x[2])) for x in branchcheck.problems(i1.build(), fw)]
    checks.append((not alone, f"each of the {len(var['components'])} drafts built alone with fwbuild (no --append, no "
                              f"build_h1) has no BL / branch into flash it does not contain (branchcheck D+V) {alone}"))
    body_len = len(out) - WRAP
    lv = img.checks()
    checks.append((not [m for l, m in lv if l != "OK"], "fwbuild checks: every check OK (no FAIL, no WARN) "
                   + str([m for l, m in lv if l != "OK"])))
    checks.append((body_len <= fwbuild.BODY_SAFE_MAX, f"body {body_len:#x} <= {fwbuild.BODY_SAFE_MAX:#x}"))
    checks.append((0x826000 + body_len <= APP_LIMIT, f"app ends at {0x826000 + body_len:#x} <= {APP_LIMIT:#x}"))
    bc = branchcheck.problems(out, fw)
    checks.append((not bc, f"branchcheck D+V on the built image: no BL into flash past the payload end "
                           f"{branchcheck.payload_end(out):#x}, every branch in a changed byte lands in ROM / RAM / app "
                           f"{[(hex(a), k, hex(t)) for a, k, t, _ in bc]}"))
    checks.append((img.hdr["ctrl_flag"] == 0x0981 and img.hdr["image_id"] == 0x2793
                   and img.hdr["image_base"] == 0x826000, "ctrl_flag 0x0981, image id 0x2793, image_base kept"))
    patched = set()
    for off, old, new, src in log:
        patched |= {off + k for k in range(len(old)) if old[k] != new[k]}
    fields = set(range(0x04, 0x10)) | set(range(WRAP + 0x08, WRAP + 0x0C)) | set(range(WRAP + 0x174, WRAP + 0x194))
    ch = {i for i in range(len(fw)) if fw[i] != out[i]}
    extra = ch - patched - fields
    where = ", ".join(f"{n} {len(blobs[n]['blob'])} B at {blobs[n]['base']:#x}" for n in var["blobs"])
    checks.append((not extra and patched <= ch and out[len(fw):] == tail,
                   f"vs vendor: only {len(patched)} patched bytes, the appended blobs ({where}) and the "
                   f"length/digest/sum32 fields differ (unexplained: {sorted(hex(i) for i in extra)[:8]})"))
    # every BL / B.W in the built body that lands on a blob entry comes from that entry's hook site, and from nowhere
    # else (ota03_check's refuse exit relies on lr = its one caller's return address)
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
    res = {"image": out, "variant": variant, "blobs": blobs, "patches": pats, "dropped": dropped, "log": log,
           "checks": checks}
    if "guard" in blobs:
        g = blobs["guard"]
        res.update(blob=g["blob"], syms=g["syms"], listing=g["listing"], base=g["base"],
                   windows=window_table(g["blob"], g["syms"], g["base"])[0])
    return res


def _refuse_data(path):
    data = os.path.normcase(os.path.abspath(os.path.join(HERE, "..", "data")))
    p = os.path.normcase(os.path.abspath(path))
    if p == data or p.startswith(data + os.sep):
        raise SystemExit("refusing to write under data/ (vendor files and dumps stay read-only)")


def build_with_fwbuild_cli(fw_path, out_path, res):
    """Write the temp inputs and run fwbuild's own `build` command. Returns fwbuild's stdout."""
    var = VARIANTS[res["variant"]]
    tmp = tempfile.mkdtemp(prefix="build-h1-")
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
                g.write(f"# TEMP, written by build_h1.py for one fwbuild run with --append; {name} without the "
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
            blob_path = os.path.join(tmp, f"h1_{name}.bin")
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
    ap.add_argument("fw", help="vendor image RT09CR2_3.00.03_260929.bin (read only)")
    ap.add_argument("--variant", choices=sorted(VARIANTS), default="h1",
                    help="h1 (default): every h1 change; u1: the update-path bound alone (its own image step)")
    ap.add_argument("-o", "--out", help="output image (default out/test-images/...-h1-security.bin or ...-u1-rxbound.bin)")
    ap.add_argument("--check-only", action="store_true", help="build in memory and check; write nothing")
    a = ap.parse_args(argv)
    out_path = a.out or VARIANTS[a.variant]["out"]
    fw = open(a.fw, "rb").read()
    try:
        res = build(fw, a.variant)
    except (BuildError, thumbasm.AsmError, ValueError) as e:
        print(f"BUILD ERROR: {e}")
        return 1
    print(f"variant  {a.variant}")
    print(f"vendor   {a.fw}  sha256 {sha(fw)}")
    for name in VARIANTS[a.variant]["blobs"]:
        b = res["blobs"][name]
        print(f"blob     {os.path.basename(BLOBS[name][0])} -> {len(b['blob'])} bytes at {b['base']:#x}.."
              f"{b['base'] + len(b['blob']):#x}; entries "
              + ", ".join(f"{s} {b['syms'][s]:#x} (hook {site:#x})" for s, site in BLOBS[name][1].items()))
    if "windows" in res:
        print(f"windows  {[(hex(lo), hex(hi)) for lo, hi in res['windows']]}")
    print(f"patches  {len(res['patches'])} lines from {', '.join(n for n, _ in VARIANTS[a.variant]['components'])}; "
          f"not applied: {[p[0] + ' (' + p[3] + ')' for p in res['dropped']]}")
    bad = 0
    for good, msg in res["checks"]:
        print(f"[{'OK' if good else 'FAIL':4}] {msg}")
        bad += not good
    if bad:
        print(f"{bad} check(s) failed; nothing written")
        return 1
    if a.check_only:
        print(f"check only: in-memory image {len(res['image'])} bytes, sha256 {sha(res['image'])}; nothing written")
        return 0
    _refuse_data(out_path)
    log, argv_used = build_with_fwbuild_cli(a.fw, out_path, res)
    disk = open(out_path, "rb").read()
    at = re.findall(r"append \S+: (\d+) bytes at flash (0x[0-9a-f]+)", log)
    want = [(len(res["blobs"][n]["blob"]), res["blobs"][n]["base"]) for n in VARIANTS[a.variant]["blobs"]]
    at_ok = [(int(n), int(x, 16)) for n, x in at] == want
    same = disk == res["image"]
    print(f"[{'OK' if at_ok else 'FAIL':4}] fwbuild appended the blobs at {[x for _, x in at]} (the hook targets)")
    print(f"[{'OK' if same else 'FAIL':4}] fwbuild's output is byte-identical to the in-memory build")
    if not (same and at_ok):
        print("\n".join(log.splitlines()[-20:]))
        return 1
    print("fwbuild  " + " ".join(os.path.basename(x) if os.sep in x or "/" in x else x for x in argv_used)
          + f"   (the -for-{a.variant} patches with the generated #hook BLs and the blobs were temp files)")
    print(f"wrote    {toolrun.shown(out_path)}  size {len(disk)}")
    print(f"sha256   {sha(disk)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
