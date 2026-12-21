"""test_hardening.py FW [IMG] -- offline tests of the h1 hardening image (build_h1.py). No ring, no Bluetooth: firmware
code runs only inside the emu.py sandbox, directly or through the fake rings (fakering_emu.py, fakering_ota.py,
h1_de5b_emu.GateRing). Prints addresses, lengths and match results only, never key bytes or a Bluetooth address.

    python -I test_hardening.py STOCK/RT09CR2_3.00.03_260929.bin

IMG defaults to out/test-images/RT09CR2_3.00.03_260929-h1-security.bin. The image is also rebuilt in memory with
build_h1.build(); if IMG exists it must be byte-identical to that build (reproducibility). If it does not exist the
in-memory build is written to a temp dir for the ringread / fwupdate parts and deleted afterwards.

  f  build: every build_h1 check (capstone verification of both blobs, manifest, hooks, diff); the guard bytes equal
     the design's published code bytes and c0lite_proto.py's independent encoder for the "c0-lite+E" table; the rx
     blob and its patch lines equal the u1 step's; fwbuild info has no FAIL/WARN; body < 0x235ad; app below 0x84a000;
     fwupdate.py's preflight accepts it; the r4 c0 line is not applied and the hook is a bl to the guard;
     pathcheck's graph rebuilt on h1: the guard is on no path, the rx blob is on the update path only, and the blobs
     add no function start inside vendor code; pathcheck on the vendor graph: the drafts' direct path hits are
     exactly the pinned update-path byte sets a reviewed KNOWN entry has to list, and the hooks build_h1 generates
     from the "#hook" directives (which pathcheck.py cannot see) hit exactly the pinned bytes a reviewer must check
     on top. Hook safety (review finding "a hook draft builds without its blob"): test_branchcheck.py parts b, s, d:
     branchcheck.py accepts vendor / h1 / u1 and refuses every no-blob or short-blob form at its hook sites; every
     patch file built alone with fwbuild's CLI is branchcheck-clean (h1-security-gate.patch alone = vendor image);
     build_h1 refuses a "#hook" without its blob, a hook put back as an active line, and broken directives
  a  6E40: all 256 opcodes x 15 payloads through cmd6e40_dispatch_stage1 + stage 2, vendor vs h1. Every frame of a
     non-intended opcode must be identical (replies, calls with arguments, RAM writes, peripheral access, faults).
     Intended: bf cd ce 0c 0d fe 9c behave exactly like an unknown opcode (one {op|80, ee} frame, same calls / writes
     as the default case); 81 answers {81, ee}; c0 follows the allow-list model; c7 dropped; 18 01/02/12/22/32 plain
     reply, nothing saved; a1 01/06/07 -> a1 ff; c6 6c -> c6 00. Watched handlers / destructive callees are logged.
  b  c0 matrix: named cases (allowed reads incl. every phase-E read, every forbidden range, boundaries of all 7
     windows: end exactly at a limit, crossing it by one byte, len 0 -> 16, len > 512, addresses near 0xffffffff where
     a 32-bit addr+len wraps), plus a reference
     model over ~1600 edge and random (addr, len) pairs. Allowed = byte-identical to the vendor handler 0x82a928 on
     the same image, to memory, and to the vendor image where the bytes are the same; refused = exactly the
     default-case outcome, no memcpy, no fault.
  c  DE5B: 256 commands x 15 payloads, vendor vs h1 (GateRing: the image's own de5b_rx_fragment / de5b_dispatch), the
     stack pre-filled with a marker. 60-63, 30-34 and 5b answer bc <cmd> 01 00 bf 40 00 with no handler, no flash
     call, no fault; 5a 02/04 answer [sub][01][00]; every other command (OTA 01-05/07 included) is identical, and
     its executed dispatcher instructions are the vendor's. No h1 reply carries stack-marker bytes (vendor 5b does,
     and 5b 06/07 fault on the vendor image).
  d  fwupdate.py + fakering_ota: the vendor OTA code installs h1; h1's own OTA code installs the vendor image again;
     a restore from an h1 ring sends and receives exactly the frames of a restore from a vendor ring.
  e  ringread.py --phase A --emu IMG --fw IMG (CLI, output to a temp dir) matches; the post-update reads 0x826174/32,
     0x82fa60/2, 0x84e000/16 return memory; ringread phase E (timed SpO2, 10 s) through the fake ring gives a USABLE
     capture with the real sample-block pointer B = 0x20c300 (and is refused with test_ringread's fake B = 0x209000,
     outside the windows); phase B/C/D-style reads fail cleanly (ReadFailed, no reboot).
  g  update-path bound (h1_rx_bound.s, h1-de5b-rx-bound.patch): test_rxbound.adversarial on h1, vendor as positive
     control: reassembly trailing bytes cannot reach ota_status_cb or the OTA counters, a declared len > 0x504 resets
     the state, forged OTA counters cannot move an 03 write outside the temp bank, a short first 03 chunk is refused,
     legitimate frames are identical. (test_rxbound.py runs the same on the u1 image step, plus a sweep and a round trip.)
"""
import sys, os, io, re, struct, random, asyncio, types, tempfile, shutil, subprocess, json, hashlib, time, contextlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fwbuild
import build_h1
import test_emu as TE
from emu import Emu

FR = TE.FR
SEND_Q = 0x82DE44
H1_DEFAULT = build_h1.DEFAULT_OUT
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


# Published by the c0 design (out/h1_c0_design.md 4.2), produced by c0lite_proto.py's own hand encoder: the 96 code
# bytes (incl. the 2-byte pool pad) and the two literals of c0_guard at 0x847e0c. thumbasm must give the same bytes.
DESIGN_CODE = bytes.fromhex(
    "4178827809021143c27809021143027909021143"
    + "4279837912021a43c37912021a43037a12021a43"
    + "00d1102201235b029a4200d91a460ca358680028"
    + "0cd0814205d2401a824202d81868814201d20833"
    + "f2e7c020024b1847c020024b184700bf"
    + "6ba78200e3aa8200")
# The intended allow-list ("c0-lite+E", out/h1_c0_design.md 3.3), written here independently of the build: the c0
# model below uses this, not the table in the blob, so a wrong table fails the behaviour checks too.
EXPECTED_WINDOWS = [(0x826000, 0x84A000), (0x84E000, 0x872000),                          # W1 app slot, W2 temp bank
                    (0x208550, 0x208560), (0x20C118, 0x20C12C), (0x20C39C, 0x20C3F8),   # W3, W4, W5a
                    (0x20C528, 0x20C584), (0x20DC5C, 0x20DF20)]                         # W5b, W6
DESIGN_TABLE = b"".join(struct.pack("<2I", lo, hi) for lo, hi in EXPECTED_WINDOWS) + bytes(8)
RX_SITES = {0x82E2DE: "rx_append", 0x82E51E: "ota03_check"}

# ------------------------------------------------------------------------------------------------ f: build
def t_build(fw, res, img_path):
    print("\n== f: build, static checks, size limits")
    bad = [m for ok, m in res["checks"] if not ok]
    check(not bad, f"build_h1: all {len(res['checks'])} build checks OK (capstone verification of the guard, "
          f"manifest = applied lines, hook target, only explained bytes differ, fwbuild checks, sizes)", str(bad))
    blob = res["blob"]
    import c0lite_proto as CP
    cp_blob = CP.assemble(CP.guard_source(CP.windows_for(False)), res["base"])[0]
    check(blob[:len(DESIGN_CODE)] == DESIGN_CODE and blob[len(DESIGN_CODE):] == DESIGN_TABLE and blob == cp_blob,
          f"guard blob = the c0 design's published code bytes (out/h1_c0_design.md 4.2) + the c0-lite+E window table "
          f"({len(blob)} bytes), and = c0lite_proto.py's own hand encoder for all 7 windows at {res['base']:#x}")
    u1 = build_h1.build(fw, "u1")
    rx = res["blobs"]["rx"]
    rx_lines = sorted(build_h1._key(p) for p in u1["patches"])
    check(rx["base"] == 0x847E0C and rx["blob"] == u1["blobs"]["rx"]["blob"] and res["base"] == rx["base"] + len(rx["blob"])
          and set(rx_lines) <= {build_h1._key(p) for p in res["patches"]},
          f"update-path bound: the rx blob ({len(rx['blob'])} B) is the first blob at 0x847e0c, byte-identical to the u1 "
          f"step's, the guard follows at {res['base']:#x}, and h1 applies the same {len(rx_lines)} rx patch lines as u1")
    h1 = res["image"]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fwbuild.main(["info", img_path])
    info = buf.getvalue()
    nchk = len(re.findall(r"^\[(OK|WARN|FAIL)", info, re.M))
    check(nchk >= 15 and not re.search(r"^\[(WARN|FAIL)", info, re.M),
          f"fwbuild.py info {os.path.basename(img_path)}: {nchk} checks, all OK (digest, sum32, lengths, ids, "
          f"app_cb table, OTA total, body limit)")
    body = len(h1) - 0x50
    check(body < fwbuild.BODY_SAFE_MAX, f"body 0x{body:x} < 0x{fwbuild.BODY_SAFE_MAX:x} "
          f"({fwbuild.BODY_SAFE_MAX - body} bytes to spare)")
    check(0x826000 + body < build_h1.APP_LIMIT, f"app ends at 0x{0x826000 + body:x}, below 0x84a000 (ROM app slot)")
    import fwupdate as U
    probs, facts = U.preflight(h1)
    check(not probs, "fwupdate.py preflight accepts h1 (hardware string, id, UUID, ctrl_flag 0x0981, digest, slot)",
          str(probs))
    e = Emu(h1)
    from disasm import make_cs
    md = make_cs()
    hook = next(md.disasm(e.mem_read(0x82BBE0, 4), 0x82BBE0))
    stub = next(md.disasm(e.mem_read(0x82BBDE, 2), 0x82BBDE))
    rxh = {a: next(md.disasm(e.mem_read(a, 4), a)) for a in RX_SITES}
    check(hook.mnemonic == "bl" and int(hook.op_str.lstrip("#"), 16) == res["base"] and
          e.mem_read(res["base"], len(blob)) == blob and f"{stub.mnemonic} {stub.op_str}" == "mov r0, r4"
          and e.mem_read(rx["base"], len(rx["blob"])) == rx["blob"]
          and all(i.mnemonic == "bl" and int(i.op_str.lstrip("#"), 16) == rx["syms"][RX_SITES[a]] for a, i in rxh.items()),
          f"in the h1 image: 0x82bbde is still `mov r0, r4` (r4 c0 line not applied), 0x82bbe0 is `bl "
          f"{res['base']:#x}` (guard); 0x82e2de is `bl {rx['syms']['rx_append']:#x}` and 0x82e51e is "
          f"`bl {rx['syms']['ota03_check']:#x}` (rx blob); both blobs are there")
    import pathcheck as PC
    g = PC.Graph(h1[0x50:])
    base = res["base"]
    on, rx_on = [], {}
    for name, roots in (("boot", PC.BOOT), ("update", PC.UPDATE)):
        for ptr in (False, True):
            r = g.reach(roots, ptr)
            if any(PC.owner(g, a) in r for a in list(range(base, base + len(blob), 2)) + [0x82BBE0]):
                on.append((name, "+pointers" if ptr else "direct"))
            rx_on[(name, ptr)] = sorted(hex(f) for f in (rx["syms"]["rx_append"], rx["syms"]["ota03_check"])
                                        if PC.owner(g, f) in r)
    check(base in g.starts and PC.owner(g, base + len(blob) - 1) == base and not on,
          "pathcheck's call graph rebuilt on the h1 image itself: the appended guard is one function (entered only by "
          "the hook BL), and neither it nor the hook's function is reached from the boot or update roots, by direct "
          "calls or by code pointers", str(on))
    check(len(rx_on[("update", False)]) == 2 and not rx_on[("boot", False)],
          f"the same graph puts the rx blob's two functions on the UPDATE path by direct calls (by design: they are "
          f"the bound) and on no boot path by direct calls; with code pointers: boot {rx_on[('boot', True)]}. "
          f"pathcheck.py needs a reviewed KNOWN entry for h1-de5b-rx-bound.patch before any ring use", str(rx_on))
    # The appended code must not change how pathcheck sees the VENDOR code: a literal that looks like a code pointer
    # (odd, inside the image) makes a new function start there and cuts the function around it in two, so the second
    # half (e.g. the flash erase/write calls of de5b_ota_cmd03 after 0x82e512) would drop off the analysed paths.
    gv = PC.Graph(fw[0x50:])
    vend_end = 0x826000 + len(fw) - 0x50
    new_starts = sorted(hex(s) for s in set(g.starts) - set(gv.starts) if s < vend_end)
    lost = sorted(hex(s) for s in set(gv.starts) - set(g.starts))
    rv = {n: set(gv.reach(roots, False)) for n, roots in (("boot", PC.BOOT), ("update", PC.UPDATE))}
    rh = {n: {f for f in g.reach(roots, False) if f < vend_end} for n, roots in (("boot", PC.BOOT), ("update", PC.UPDATE))}
    check(not new_starts and rh["update"] >= rv["update"] and rh["boot"] == rv["boot"],
          f"the blobs add no function start inside the vendor code (new: {new_starts}), so pathcheck's view of the "
          f"vendor functions is unchanged: the vendor functions reached by direct calls from the update roots "
          f"({len(rv['update'])}) are all still reached in h1 and the boot set is identical ({len(rv['boot'])}); "
          f"starts no longer called after the patches (info): {lost}")
    # pathcheck.py (vendor graph, as `pathcheck.py FW <drafts>` runs it): the exact bytes of each h1 draft that sit on
    # the update path by direct calls. These are the addresses a reviewed KNOWN entry has to list, no more; any other
    # update-path byte (or any boot-path byte) fails here. pathcheck.py itself is not edited by this task.
    pv = {n: gv.reach(roots, False) for n, roots in (("boot", PC.BOOT), ("update", PC.UPDATE))}
    hits = {}
    for name, _ in build_h1.COMPONENTS:
        addrs = PC.changed_addrs(fw, os.path.join(build_h1.DRAFTS, name))
        for n in ("boot", "update"):
            on = sorted(a for a in addrs if PC.owner(gv, a) in pv[n])
            if on:
                hits[(name, n)] = on
    # the drafts' active lines only: the hooks are "#hook" directives (comments to pathcheck.py), checked below
    rxa = [0x82E2BA, 0x82E2BB, 0x82E276, 0x82E27C]
    want = {("h1-de5b-rx-bound.patch", "update"): sorted(rxa),
            ("r4-de5b-5b-gate.patch", "update"): [0x82F19C],
            ("r4-de5b-raw-flash-gate.patch", "update"): sorted([0x82F1A6, 0x82F1A7, 0x82F26C, 0x82F26D,
                                                               0x82F2A4, 0x82F2A5, 0x82F2A6, 0x82F2A7]),
            ("r4-de5b-tp-gate.patch", "update"): sorted([0x82F206, 0x82F207, 0x82F248, 0x82F249, 0x82F24A,
                                                        0x82F24B, 0x82F24C, 0x82F24D, 0x82F17C, 0x82F17D])}
    owners = sorted({hex(PC.owner(gv, a)) for (nm, n), v in hits.items() for a in v})
    check(hits == want and owners == ["0x82e252", "0x82f0fc"],
          "pathcheck (vendor graph, `pathcheck.py FW <h1 drafts>`): the only direct path hits of the drafts' active "
          "lines are update-path bytes in de5b_rx_fragment 0x82e252 (h1-de5b-rx-bound.patch, 4 bytes: the 'declared "
          "> 0x504' reset) and in the de5b_dispatch compare tree 0x82f0fc (5b 1 byte, raw-flash 8, TP 10); no "
          "boot-path byte. These are exactly the address sets the reviewed KNOWN entries must list "
          "(pathcheck.py exits 1 until then)", str({k: [hex(a) for a in v] for k, v in hits.items()}))
    # the generated hooks: pathcheck.py reads "#hook" lines as comments, so it never reports them. Same graph, same
    # rule, computed here from the BLs build_h1 generated: these bytes need a review ON TOP of the KNOWN entry.
    gen = [p for p in res["patches"] if "(#hook, generated)" in p[3]]
    ghits = {}
    for where, old, new, src in gen:
        a0 = int(where, 0)
        for k in range(len(new)):
            if old[k] == new[k]:
                continue
            for n in ("boot", "update"):
                if PC.owner(gv, a0 + k) in pv[n]:
                    ghits.setdefault((src.split(":")[0], n), []).append(a0 + k)
    gwant = {("h1-de5b-rx-bound.patch", "update"): [0x82E2DE, 0x82E2DF, 0x82E2E0, 0x82E2E1,
                                                    0x82E51E, 0x82E51F, 0x82E520, 0x82E521]}
    gown = sorted({hex(PC.owner(gv, a)) for v in ghits.values() for a in v})
    check(sorted(int(p[0], 0) for p in gen) == [0x82BBE0, 0x82E2DE, 0x82E51E] and
          {k: sorted(v) for k, v in ghits.items()} == gwant and gown == ["0x82e252", "0x82e4ca"],
          "pathcheck's graph on the 3 hooks build_h1 GENERATES from '#hook' directives (pathcheck.py cannot see them): "
          "the c0 hook 0x82bbe0 is on no path; the rx hooks hit the update path in de5b_rx_fragment 0x82e252 "
          "(0x82e2de-0x82e2e1) and de5b_ota_cmd03 0x82e4ca (0x82e51e-0x82e521), 8 bytes to review in "
          "addition to the KNOWN entry", str({k: [hex(a) for a in v] for k, v in ghits.items()}))
    # review finding "a hook draft builds without its blob": static parts of test_branchcheck.py
    import test_branchcheck as TB
    TB.t_branchcheck(fw, HERE, res, u1, check=check)
    alone, tmp = TB.t_standalone(sys.argv[1], fw, HERE, check=check)
    shutil.rmtree(tmp, ignore_errors=True)
    TB.t_directives(fw, check=check)


# ------------------------------------------------------------------------------------------------ 6E40 harness
WATCH = {   # internal entry points logged (the real code still runs: stub returns "run")
    0x82A928: "c0 handler", 0x82A76A: "c0 sender", 0x82A8CA: "bf handler", 0x82AC3A: "cd handler",
    0x82AB06: "ce handler", 0x82AFE0: "0c handler", 0x82AFA6: "0d handler", 0x834A22: "0d helper",
    0x832E44: "c7 handler", 0x82C100: "81 handler", 0x827CB0: "9c handler",
    0x827626: "power_off", 0x8276AC: "reboot", 0x8276CE: "factory_reset_wipe", 0x829768: "user_cfg_invalidate",
    0x834766: "history_erase_all", 0x831AC0: "activity_sleep_erase_all", 0x83112A: "sport_log_erase",
    0x827A78: "time_clear", 0x84052C: "oem_cfg_mac_write", 0x829798: "dev_cfg_save", 0x8297D0: "dev_cfg_invalidate",
    0x82D6A4: "save_adv_name", 0x833F78: "hr_open"}
HANDLER_OF = {0xBF: 0x82A8CA, 0xCD: 0x82AC3A, 0xCE: 0x82AB06, 0x0C: 0x82AFE0, 0x0D: 0x82AFA6, 0xC7: 0x832E44,
              0x81: 0x82C100, 0x9C: 0x827CB0, 0xC0: 0x82A928}
DEFAULT_LIKE = {0xBF, 0xCD, 0xCE, 0x0C, 0x0D, 0xFE, 0x9C}      # stage-1 stubs -> default case 0x82b9f0
EXTRA = [b"\x00", b"\x06", b"\x07\x6e\x01", b"\x12", b"\x22", b"\x32", b"\x6c", b"\x66\x66", b"\x9c",
         b"\x02\x05HELLO"]
MEMCPY = (0x3F848, 0x2A8)


# Sub-commands of the handlers h1 edits, including the companion app's own frames (review 2026-12-05: a mutant at
# 0x828132 `cmp r0, #4` -> `#9`, which breaks the app's a1 04 04 raw stream, passed the sweep without these).
# Every frame not listed in expect() below must stay identical to vendor.
PER_OP = {0xA1: [bytes([i]) for i in range(9)] + [b"\x04\x04", b"\x04\x00", b"\x03\x01", b"\x05\x01", b"\x08\x01"],
          0x18: [bytes([i]) for i in (0x00, 0x01, 0x02, 0x03, 0x11, 0x12, 0x21, 0x22, 0x31, 0x32, 0x42, 0xFF)],
          0xC6: [b"\x00", b"\x01", b"\x6c", b"\x6d", b"\xff"]}


def payloads(op):
    return TE.payloads(op) + EXTRA + PER_OP.get(op, [])


def run6e40(e, fr):
    """test_emu.run_cmd plus 'run' stubs on WATCH (logged, not replaced)."""
    e.reset_ram()
    reps = []
    st = {SEND_Q: lambda e: reps.append(e.mem_read(e.r(0), 16))}
    st.update({a: (lambda e: "run") for a in WATCH})
    e.mem_write(FR, fr)
    r1 = e.call(0x82B8A4, FR, stubs=st, max_steps=200000)
    r2 = e.call(0x82C5A0, stubs=st, max_steps=200000)
    calls = [c for c in r1.calls + r2.calls if c[0] != SEND_Q]
    return {"replies": reps, "calls": calls, "writes": {**r1.ram_writes, **r2.ram_writes},
            "periph": r1.periph + r2.periph, "fault": (r1.fault, r2.fault)}


def hit(o):
    return {WATCH[c[0]] for c in o["calls"] if c[0] in WATCH}


def c0_decode(fr):
    a = int.from_bytes(fr[1:5], "big")
    n = int.from_bytes(fr[5:9], "big")
    return a, (16 if n == 0 else min(n, 512))


def c0_allowed(windows, a, n):
    return any(lo <= a and a + n <= hi for lo, hi in windows)        # Python ints: no wrap


def strip_c0(o):
    """Outcome without the vendor handler's own entry and without r3 (a dead register at the sender / memcpy: the
    vendor handler leaves 0x200 there, the guard the sender address)."""
    calls = [(c[0], c[1][:3], {k: v for k, v in c[2].items() if k != 3}) for c in o["calls"] if c[0] != 0x82A928]
    return {**o, "calls": calls}


# ------------------------------------------------------------------------------------------------ a: 6E40 sweep
def t_6e40(fw, h1, windows):
    print("\n== a: 6E40, 256 opcodes x 15 payloads through stage 1 + stage 2, vendor vs h1")
    ev, eh = Emu(fw), Emu(h1)
    t0 = time.time()
    V = {(op, i): run6e40(ev, TE.frame(op, pl)) for op in range(256) for i, pl in enumerate(payloads(op))}
    H = {(op, i): run6e40(eh, TE.frame(op, pl)) for op in range(256) for i, pl in enumerate(payloads(op))}
    ref = V[(0x00, 0)]
    check(ref["replies"] == [TE.unsupported(0x00)] and not ref["calls"] and not any(ref["fault"]),
          f"reference: vendor opcode 00 is unknown (default case): one {{80, ee}} frame, no watched call, RAM writes "
          f"{sorted(hex(a) for a in ref['writes'])} (the activity hook)")

    def like_default(op, h):
        return h == {"replies": [TE.unsupported(op)], "calls": ref["calls"], "writes": ref["writes"],
                     "periph": ref["periph"], "fault": (None, None)}

    def expect(op, pl, v, h):
        """None if the frame is not an intended change (then it must be identical), else True/False."""
        sub = pl[:1]
        if op in DEFAULT_LIKE:
            return like_default(op, h)
        if op == 0x81:
            return (h["replies"] == [TE.unsupported(0x81)] and not any(h["fault"]) and not h["periph"]
                    and not hit(h) & {"81 handler", "oem_cfg_mac_write", "dev_cfg_save"})
        if op == 0xC0:
            fr = TE.frame(0xC0, pl)
            a, n = c0_decode(fr)
            if c0_allowed(windows, a, n):
                return strip_c0(h) == strip_c0(v) and h["replies"] and not any(h["fault"])
            return like_default(0xC0, h)
        if op == 0xC7:
            return h["replies"] == [] and not any(h["fault"]) and "c7 handler" not in hit(h)
        if op == 0x18 and sub in (b"\x01", b"\x02", b"\x12", b"\x22", b"\x32"):
            return (len(h["replies"]) == 1 and h["replies"][0][:2] == b"\x18" + sub and not any(h["fault"])
                    and "save_adv_name" not in hit(h))
        if op == 0xA1 and sub in (b"\x01", b"\x06", b"\x07"):
            return ([r[:2] for r in h["replies"]] == [b"\xa1\xff"] and not any(h["fault"])
                    and not hit(h) & {"history_erase_all", "user_cfg_invalidate", "hr_open"})
        if op == 0xC6 and sub == b"\x6c":
            return (h["replies"] == [TE.frame(0xC6, b"")] and not any(h["fault"])
                    and not hit(h) & {"factory_reset_wipe", "dev_cfg_invalidate"})
        return None
    bad, diff_ops, n_int = [], set(), 0
    for (op, i), h in H.items():
        v = V[(op, i)]
        e = expect(op, payloads(op)[i], v, h)
        if v != h:
            diff_ops.add(op)
        if e is None:
            if v != h:
                bad.append((hex(op), i, "unexpected difference"))
        else:
            n_int += 1
            if not e:
                bad.append((hex(op), i, [r[:3].hex() for r in h["replies"]], h["fault"]))
    n = len(H)
    print(f"   ({time.time() - t0:.0f} s; {n} frames per image; vendor frames that stop on a stubbed-hardware "
          f"fault/timeout: {sorted({hex(k[0]) for k, v in V.items() if any(v['fault'])})})")
    check(not bad, f"{n - n_int} frames of non-intended opcodes identical in vendor and h1 (replies, calls + args, "
          f"RAM writes, peripheral access, faults); all {n_int} frames of the intended opcodes behave as specified; "
          f"opcodes that differ at all: {sorted(hex(x) for x in diff_ops)}", str(bad[:8]))
    want = {0x0C, 0x0D, 0x18, 0x81, 0x9C, 0xA1, 0xBF, 0xC0, 0xC6, 0xC7, 0xCD, 0xCE, 0xFE}
    check(diff_ops == want, f"exactly the intended opcodes differ: {sorted(hex(x) for x in want)}",
          f"got {sorted(hex(x) for x in diff_ops)}")
    stage1 = sorted(DEFAULT_LIKE | {0x81})
    check(all(H[(op, i)]["replies"] == [TE.unsupported(op)] for op in stage1 for i in range(len(payloads(op)))),
          f"{' '.join(f'{x:02x}' for x in stage1)} answer exactly one {{op|80, ee}} frame for every payload")
    reach_v = {op: sum(HANDLER_OF[op] in [c[0] for c in V[(op, i)]["calls"]] for i in range(len(payloads(op))))
               for op in HANDLER_OF}
    reach_h = {op: sum(HANDLER_OF[op] in [c[0] for c in H[(op, i)]["calls"]] for i in range(len(payloads(op))))
               for op in HANDLER_OF}
    check(all(reach_v[op] > 0 for op in HANDLER_OF) and all(reach_h[op] == 0 for op in HANDLER_OF),
          "harness check: the vendor image enters each gated handler (bf cd ce 0c 0d c7 81 9c, and the c0 handler "
          "0x82a928) for some payload; h1 never enters any of them (c0 reads reach only the sender, via the guard)",
          f"vendor {reach_v} h1 {reach_h}")
    dv = {op: set().union(*(hit(V[(op, i)]) for i in range(len(payloads(op))))) for op in (0x9C, 0x81, 0xA1, 0xC6, 0x18)}
    dh = {op: set().union(*(hit(H[(op, i)]) for i in range(len(payloads(op))))) for op in (0x9C, 0x81, 0xA1, 0xC6, 0x18)}
    destr = {"power_off", "history_erase_all", "oem_cfg_mac_write", "dev_cfg_save", "factory_reset_wipe",
             "dev_cfg_invalidate", "user_cfg_invalidate", "save_adv_name"}
    check(all(dv[op] & destr for op in dv) and not any(dh[op] & destr for op in dh),
          "vendor 9c / 81 / a1 / c6 / 18 reach destructive callees "
          f"({sorted(set().union(*dv.values()) & destr)}); in h1 none of them is reached by these opcodes",
          f"h1 {dh}")
    keep = [(0x08, b"\x00", "reboot"), (0x08, b"\x01", "power_off"), (0xFF, b"\x66\x66", "factory_reset_wipe")]
    okk = True
    for op, pl, what in keep:
        a, b = run6e40(ev, TE.frame(op, pl)), run6e40(eh, TE.frame(op, pl))
        okk &= a == b and what in hit(a)
    check(okk, "kept on purpose (H1b key guard not in h1): 08 00 reboot, 08 01 power off, ff 66 66 factory reset are "
          "identical in both images and still reach their callee")
    return ref


# ------------------------------------------------------------------------------------------------ b: c0 matrix
def c0frame(addr, n, tail=b""):
    return TE.frame(0xC0, struct.pack(">II", addr & 0xFFFFFFFF, n & 0xFFFFFFFF) + tail)


def vendor_handler(e, fr):
    """The vendor c0 handler 0x82a928 (still in h1, now unreachable) called directly on the same image."""
    e.reset_ram()
    reps = []
    e.mem_write(FR, fr)
    r = e.call(0x82A928, FR, stubs={SEND_Q: lambda e: reps.append(e.mem_read(e.r(0), 16))}, max_steps=400000)
    return reps, r.fault


NAMED = [   # (label, addr, len, expected verdict)
    ("app header 0x826000/16", 0x826000, 16, True),
    ("app 0x826000/112 (ringread chunk)", 0x826000, 112, True),
    ("installed digest 0x826174/32 (post-update check)", 0x826174, 32, True),
    ("0x82fa60/2 (post-update check)", 0x82FA60, 2, True),
    ("temp header 0x84e000/16 (post-update check)", 0x84E000, 16, True),
    ("vendor end into the guard 0x847e00/112", 0x847E00, 112, True),
    ("the guard blob 0x847e0c/128", 0x847E0C, 128, True),
    ("W1 end exactly: 0x849ff0/16", 0x849FF0, 16, True),
    ("W1 end exactly: 0x849e00/512", 0x849E00, 512, True),
    ("W1 last byte 0x849fff/1", 0x849FFF, 1, True),
    ("W2 start 0x84e000/512", 0x84E000, 512, True),
    ("W2 end exactly: 0x871ff0/16", 0x871FF0, 16, True),
    ("len 0 -> 16, ending exactly at W1 end (0x849ff0/0)", 0x849FF0, 0, True),
    ("len 513 -> 512 (0x826000/513)", 0x826000, 513, True),
    ("len 0xffffffff -> 512, ending exactly at W1 end (0x849e00)", 0x849E00, 0xFFFFFFFF, True),
    ("len 0x1000 -> 512 (0x830000)", 0x830000, 0x1000, True),
    ("cross W1 end by 1: 0x849ff0/17", 0x849FF0, 17, False),
    ("cross W1 end by 1: 0x849e01/512", 0x849E01, 512, False),
    ("len 0 -> 16 crossing W1 end by 1 (0x849ff1/0)", 0x849FF1, 0, False),
    ("len 0xffffffff -> 512 crossing W1 end by 1 (0x849e01)", 0x849E01, 0xFFFFFFFF, False),
    ("start 1 byte below W1: 0x825fff/16", 0x825FFF, 16, False),
    ("1 byte just below W1: 0x825fff/1", 0x825FFF, 1, False),
    ("cross W2 end by 1: 0x871ff0/17", 0x871FF0, 17, False),
    ("start 1 byte below W2 (FTL last byte): 0x84dfff/2", 0x84DFFF, 2, False),
    ("W1 tail into the FTL: 0x849ff8/16", 0x849FF8, 16, False),
    ("wrap: 0xfffffff0/0x20 (32-bit end = 0x10)", 0xFFFFFFF0, 0x20, False),
    ("wrap: 0xffffff00/0x200 (32-bit end 0x100 <= any hi: a naive check would allow)", 0xFFFFFF00, 0x200, False),
    ("wrap: 0xfffffe01/0x200", 0xFFFFFE01, 0x200, False),
    ("end exactly 2^32: 0xfffffe00/0x200", 0xFFFFFE00, 0x200, False),
    ("wrap: 0xffffffff/1", 0xFFFFFFFF, 1, False),
    ("wrap: 0xffffffff/0 (-> 16)", 0xFFFFFFFF, 0, False),
    ("FTL 0x84a000/1", 0x84A000, 1, False),
    ("FTL 0x84a000/16", 0x84A000, 16, False),
    ("FTL 0x84b000/16 (bond page on the spare)", 0x84B000, 16, False),
    ("FTL 0x84c000/512", 0x84C000, 512, False),
    ("FTL 0x84dff0/16", 0x84DFF0, 16, False),
    ("FTL last byte 0x84dfff/1", 0x84DFFF, 1, False),
    ("FTL into W2: 0x84dff0/32", 0x84DFF0, 32, False),
    ("factory/OEM 0x800000/16", 0x800000, 16, False),
    ("factory/OEM 0x800000/512", 0x800000, 512, False),
    ("factory/OEM 0x801000/16", 0x801000, 16, False),
    ("factory/OEM 0x801ff0/16", 0x801FF0, 16, False),
    ("factory/OEM last byte 0x801fff/1", 0x801FFF, 1, False),
    ("low flash 0x802000/16", 0x802000, 16, False),
    ("low flash below the app 0x825f00/256", 0x825F00, 256, False),
    ("alias 0x1800000/16", 0x1800000, 16, False),
    ("alias of the app slot 0x1826000/16", 0x1826000, 16, False),
    ("alias of the FTL 0x184b000/16", 0x184B000, 16, False),
    ("alias of W2 0x1871ff0/16", 0x1871FF0, 16, False),
    ("peripheral 0x40000000/16", 0x40000000, 16, False),
    ("peripheral 0x40001000/4", 0x40001000, 4, False),
    ("peripheral 0x4000fff0/16", 0x4000FFF0, 16, False),
    ("system space SCB 0xe000ed00/16", 0xE000ED00, 16, False),
    ("system space SysTick 0xe000e010/16", 0xE000E010, 16, False),
    ("RAM key copy 0x20d234/14 (factory_info)", 0x20D234, 14, False),
    ("RAM key copy 0x20d234/1", 0x20D234, 1, False),
    ("RAM key copy last byte 0x20d241/1", 0x20D241, 1, False),
    ("RAM key copy 0x20039c/32 (cfg+0x238)", 0x20039C, 32, False),
    ("RAM key copy last byte 0x2003bb/1", 0x2003BB, 1, False),
    ("RAM key copy 0x202cf1/16 (FT2 shadow)", 0x202CF1, 16, False),
    ("RAM key copy last byte 0x202d00/1", 0x202D00, 1, False),
    ("heap 0x210000/16", 0x210000, 16, False),
    ("heap 0x210000/512", 0x210000, 512, False),
    ("heap 0x217ff0/16", 0x217FF0, 16, False),
    ("RAM 0x200000/16", 0x200000, 16, False),
    ("RAM stack 0x203000/112", 0x203000, 112, False),
    ("phase E hr_drv_ctx 0x208550/16 (W3, the first phase-E read)", 0x208550, 16, True),
    ("W3 block pointer hr_drv_ctx+0x0c 0x20855c/4", 0x20855C, 4, True),
    ("W3 last byte 0x20855f/1", 0x20855F, 1, True),
    ("1 byte below W3: 0x20854f/2", 0x20854F, 2, False),
    ("cross W3 end by 1: 0x208550/17", 0x208550, 17, False),
    ("len 0 -> 16 at W3: 0x208550/0", 0x208550, 0, True),
    ("len 0 -> 16 crossing W3 end: 0x208551/0", 0x208551, 0, False),
    ("W4 whole window 0x20c118/20", 0x20C118, 20, True),
    ("phase E hr_manual_flag read 0x20c11a/16 (W4)", 0x20C11A, 16, True),
    ("cross W4 end by 1: 0x20c11a/19", 0x20C11A, 19, False),
    ("1 byte below W4: 0x20c117/4", 0x20C117, 4, False),
    ("phase E slot 0 B+0x9c/0x5c (W5a, B = 0x20c300)", 0x20C39C, 0x5C, True),
    ("phase E slot 0 recheck B+0x9c/0x0e (W5a)", 0x20C39C, 0x0E, True),
    ("cross W5a end by 1: 0x20c39c/0x5d", 0x20C39C, 0x5D, False),
    ("vc_dev header B 0x20c300/16 (between windows)", 0x20C300, 16, False),
    ("gap W5a..W5b 0x20c3f8/1", 0x20C3F8, 1, False),
    ("phase E slot 1 B+0x228/0x5c (W5b)", 0x20C528, 0x5C, True),
    ("1 byte below W5b: 0x20c527/0x5c", 0x20C527, 0x5C, False),
    ("cross W5b end by 1: 0x20c528/0x5d", 0x20C528, 0x5D, False),
    ("phase E library state chunk 0x20dc5c/512 (W6)", 0x20DC5C, 512, True),
    ("phase E library state tail 0x20de5c/0xc4 (W6, ends exactly)", 0x20DE5C, 0xC4, True),
    ("len 0xffffffff -> 512 in W6: 0x20dc5c", 0x20DC5C, 0xFFFFFFFF, True),
    ("cross W6 end by 1: 0x20df10/17", 0x20DF10, 17, False),
    ("just after W6: 0x20df20/16", 0x20DF20, 16, False),
    ("1 byte below W6: 0x20dc5b/16", 0x20DC5B, 16, False),
    ("test_ringread's fake B 0x209000+0x9c/0x5c (not a window)", 0x20909C, 0x5C, False),
    ("Bluetooth address copy 0x209e2f/6", 0x209E2F, 6, False),
    ("Bluetooth address copy 0x20a486/6", 0x20A486, 6, False),
    ("DE5B rx state + buffer 0x20a67c/16", 0x20A67C, 16, False),
    ("OTA block ota_status_cb 0x20ab8c/24", 0x20AB8C, 24, False),
    ("DE5B mailbox 0x20b1a8/112", 0x20B1A8, 112, False),
    ("ROM 0x0/16", 0x0, 16, False),
    ("ROM 0x40000/512", 0x40000, 512, False),
    ("ROM 0x41000/16", 0x41000, 16, False),
    ("history 0x872000/16", 0x872000, 16, False),
    ("history 0x877000/112", 0x877000, 112, False),
    ("unmapped 0x900000/16", 0x900000, 16, False),
    ("unmapped 0x10000000/16", 0x10000000, 16, False),
]
EMU_MAPPED = [(0, 0x80000), (0x200000, 0x220000), (0x800000, 0x900000), (0x40000000, 0x40100000),
              (0xE0000000, 0xE0100000)]


def mapped(a, n):
    return any(lo <= a and a + n <= hi for lo, hi in EMU_MAPPED)


def model_cases(windows, seed=11):
    out = set()
    offs = (-513, -512, -511, -17, -16, -15, -14, -13, -2, -1, 0, 1, 2, 13, 14, 15, 16, 17)
    lens = (0, 1, 2, 3, 4, 13, 14, 15, 16, 17, 112, 511, 512, 513, 0xFFFFFFFF)
    for lo, hi in windows:
        for e in (lo, hi):
            for d in offs:
                for n in lens:
                    out.add(((e + d) & 0xFFFFFFFF, n))
    rnd = random.Random(seed)
    edges = [x for w in windows for x in w] + [0, 0x100000000, 0x800000, 0x1800000, 0x40000000]
    for _ in range(300):
        out.add(((rnd.choice(edges) + rnd.randrange(-3000, 3000)) & 0xFFFFFFFF,
                 rnd.choice([0, 1, 14, 15, 16, 112, 512, 513, rnd.randrange(1 << 32)])))
    for _ in range(200):
        out.add((rnd.randrange(1 << 32), rnd.randrange(1 << 32)))
    return sorted(out)


def t_c0(fw, h1, windows, ref):
    print("\n== b: c0 allow-list matrix (h1 guard vs vendor)")
    ev, eh = Emu(fw), Emu(h1)

    def like_default(h):
        return h == {"replies": [TE.unsupported(0xC0)], "calls": ref["calls"], "writes": ref["writes"],
                     "periph": ref["periph"], "fault": (None, None)}

    def judge(a, n_raw, fr=None):
        fr = fr or c0frame(a, n_raw)
        da, dn = c0_decode(fr)
        h = run6e40(eh, fr)
        if c0_allowed(windows, da, dn):
            o, of = vendor_handler(eh, fr)
            data = b"".join(r[1:15] for r in h["replies"])[:dn]
            good = (h["replies"] == o and of is None and len(h["replies"]) == -(-dn // 14) and not any(h["fault"])
                    and data == eh.mem_read(da, dn) and not any(c[0] == 0x82A928 for c in h["calls"]))
            same_vendor = None
            if ev.mem_read(da, dn) == eh.mem_read(da, dn):
                same_vendor = run6e40(ev, fr)["replies"] == h["replies"]
            return True, good, same_vendor, h
        good = like_default(h) and not any(c[0] in MEMCPY for c in h["calls"])
        return False, good, None, h

    bad, verdict_bad, vend_bad = [], [], []
    vendor_exposed = vendor_faulted = 0
    n_allow = n_same = 0
    for label, a, n, want in NAMED:
        allowed, good, same_vendor, h = judge(a, n)
        if allowed != want:
            verdict_bad.append(label)
        if not good:
            bad.append((label, [r[:2].hex() for r in h["replies"][:2]], h["fault"]))
        if allowed:
            n_allow += 1
            if same_vendor is False:
                vend_bad.append(label)
            n_same += same_vendor is True
        else:
            v = run6e40(ev, c0frame(a, n))
            dn = c0_decode(c0frame(a, n))[1]
            if mapped(a, dn) and a + dn <= 0x100000000:
                if len(v["replies"]) == -(-dn // 14) and not any(v["fault"]):
                    vendor_exposed += 1
                else:
                    vend_bad.append("vendor did not read " + label)
            elif any(v["fault"]):
                vendor_faulted += 1
    n_ref = len(NAMED) - n_allow
    check(not verdict_bad, f"named cases: the allow-list model gives the intended verdict for all {len(NAMED)} "
          f"({n_allow} allowed, {n_ref} refused)", str(verdict_bad))
    check(not bad, f"named cases: h1 behaves as the model says for all {len(NAMED)}: allowed reads byte-identical to "
          f"the vendor handler on the same image and to memory, right frame count; refused reads exactly the "
          f"default-case outcome (one {{c0, ee}}, no memcpy, no fault)", str(bad[:6]))
    check(not vend_bad, f"allowed reads where the bytes are the same in both images ({n_same} of {n_allow}) return "
          f"the same frames as the vendor image; the vendor image returns data for all {vendor_exposed} mapped "
          f"refused cases (the exposure h1 closes) and faults on the {vendor_faulted} unmapped ones", str(vend_bad))
    print("   refused on h1: " + "; ".join(l for l, a, n, w in NAMED if not w)[:600] + " ...")

    t0 = time.time()
    cs = model_cases(windows)
    mbad, na, nr = [], 0, 0
    for a, n in cs:
        allowed, good, same_vendor, h = judge(a, n)
        na += allowed
        nr += not allowed
        if not good or same_vendor is False:
            mbad.append((hex(a), hex(n), allowed))
    check(not mbad, f"reference model: {len(cs)} (addr, len) pairs around every window edge (offsets -513..+17, "
          f"lengths 0..513 and 0xffffffff) and random: {na} allowed and correct, {nr} refused cleanly "
          f"({time.time() - t0:.0f} s)", str(mbad[:8]))
    _, g1, _, _ = judge(0x84B000, 16, c0frame(0x84B000, 16, b"\x00\x82\x60\x00\x00\x10"))
    _, g2, _, h2 = judge(0x826000, 16, c0frame(0x826000, 16, b"\xff\x84\xb0\x00\x00\x10"))
    check(g1 and g2 and h2["replies"] == run6e40(eh, c0frame(0x826000, 16))["replies"],
          "frame bytes 9-14 are ignored: an FTL read with an app address in the tail is refused, an app read with an "
          "FTL address in the tail returns the app bytes")


# ------------------------------------------------------------------------------------------------ c: DE5B
STUB_5B = 0x82F280         # de5b_dispatch case stub for 5b: ldrb r0, [r0]; bl 0x82ec26 (de5b_cmd5b_stub_days)


def t_de5b(fw, h1):
    import h1_de5b_emu as D
    print("\n== c: DE5B, 256 commands x 15 payloads, vendor vs h1 (GateRing: the image's own DE5B code), stack "
          "pre-filled with a marker")
    gated = {0x60, 0x61, 0x62, 0x63, 0x30, 0x31, 0x32, 0x33, 0x34, 0x5B}
    # unconditional case stubs that only their own command reaches; the 5b line (0x82f19c) is a `beq` of the compare
    # chain that other commands also execute (not taken): for them the identical executed set below proves it
    patched = D.PATCHED_RAW | D.PATCHED_TP
    extra = [b"\x02\x01\x01\x05HELLO", b"\x04", b"\x03", b"\x01", b"\x00", b"\x06", b"\x07"]
    fill = bytes([D.STACK_FILL]) * 6
    rv, rh = D.GateRing(fw), D.GateRing(h1)
    check(rv.ram0 == rh.ram0, "start RAM identical in both images (.data init + fake-ring setup)")
    t0 = time.time()
    bad, cov_bad, ota_same, n, diff_cmds = [], [], True, 0, set()
    leak_v, leak_h, fault_v = set(), set(), set()
    for cmd in range(256):
        for i, pl in enumerate(D.payloads(cmd) + extra):
            v, h = rv.request(cmd, pl, stack_fill=True), rh.request(cmd, pl, stack_fill=True)
            n += 1
            if fill in b"".join(v["replies"]):
                leak_v.add(cmd)
            if fill in b"".join(h["replies"]):
                leak_h.add(cmd)
            if v["faults"]:
                fault_v.add(cmd)
            same = D.outcome(v) == D.outcome(h)
            if not same:
                diff_cmds.add(cmd)
            if cmd in gated:
                if not (h["replies"] == [D.status(cmd, 0)] and not h["flash_calls"] and not h["handlers"]
                        and not h["faults"] and h["flash"] == rh.flash0_hash and not h["reads"]
                        and STUB_5B not in h["cover"]):
                    bad.append((hex(cmd), i))
                continue
            if cmd == 0x5A and pl[:1] in (b"\x02", b"\x04"):
                if not (h["replies"] == [D.frame(0x5A, pl[:1] + b"\x01\x00")] and not h["faults"]
                        and not h["flash_calls"] and h["flash"] == rh.flash0_hash):
                    bad.append((hex(cmd), i, [r.hex() for r in h["replies"]]))
                continue
            if not same:
                bad.append((hex(cmd), i, "unexpected difference"))
            if cmd in (0x01, 0x02, 0x03, 0x04, 0x05, 0x07) and not same:
                ota_same = False
            if h["cover"] & patched or h["cover"] != v["cover"]:
                cov_bad.append((hex(cmd), i))
    print(f"   ({time.time() - t0:.0f} s, {n} frames per image)")
    check(not bad, f"{n} frames: 60 61 62 63, 30 31 32 33 34 and 5b answer exactly bc <cmd> 01 00 bf 40 00 (no "
          f"handler, the 5b stub 0x82f280 never runs, no flash read/write/erase, no fault, flash unchanged); 5a 02/04 "
          f"answer [sub][01][00] with no flash write; every other frame identical (replies, calls + args, RAM, flash). "
          f"Commands that differ: {sorted(hex(c) for c in diff_cmds)}", str(bad[:8]))
    check(ota_same and not cov_bad, "OTA commands 01 02 03 04 05 07 (all payloads) identical, and for every "
          "non-gated command no patched case stub runs and the executed de5b_dispatch instruction set is the vendor's "
          "(so the patched 5b `beq` 0x82f19c, which the compare chain also executes for other commands, is never taken "
          "for them)", str(cov_bad[:8]))
    check(0x5B in leak_v and 0x5B in fault_v and not leak_h,
          f"stale stack: with the stack pre-filled with {D.STACK_FILL:#x}, vendor replies carry 6+ marker bytes for "
          f"{sorted(hex(c) for c in leak_v)} and the vendor faults on {sorted(hex(c) for c in fault_v)} (5b 06/07 "
          f"return through a stale stack word); no h1 reply carries the marker",
          f"h1 leaks {sorted(hex(c) for c in leak_h)}")
    o = {pl: (rv.request(0x5B, pl, stack_fill=True), rh.request(0x5B, pl, stack_fill=True))
         for pl in (b"\x00", b"\x06", b"\x07")}
    v0 = D.payload_of(o[b"\x00"][0]["replies"])
    check(v0.count(bytes([D.STACK_FILL])) > 100
          and all("0xa5a5a5a4" in str(o[p][0]["faults"]) for p in (b"\x06", b"\x07"))
          and all(o[p][1]["replies"] == [D.status(0x5B, 0)] and not o[p][1]["faults"] for p in o),
          f"5b explicitly: vendor 5b 00 replies {len(v0)} bytes, {v0.count(bytes([D.STACK_FILL]))} of them stack "
          f"marker; vendor 5b 06 / 07 fault at pc 0xa5a5a5a4; h1 answers all three bc 5b 01 00 bf 40 00, no fault",
          str({p.hex(): (o[p][0]["faults"], o[p][1]["replies"]) for p in o}))
    o = rv.request(0x62, struct.pack("<II", 0xFFFFB000, 0x400))
    data = D.payload_of(o["replies"])
    g = rh.request(0x62, struct.pack("<II", 0xFFFFB000, 0x400))
    check(data[:8] == b"SYN-FTL-" and len(data) == 0x400 and g["replies"] == [D.status(0x62, 0)] and not g["reads"],
          "62 offset 0xffffb000 (wraps to the FTL page 0x84b000): vendor returns the 1 KB synthetic FTL marker block, "
          "h1 returns status 0 and never calls the ROM flash read")
    pl = struct.pack("<II", 0x10000, 0x1000) + bytes(8)
    o, g = rv.request(0x61, pl), rh.request(0x61, pl)
    check(any(c[0] == "write" for c in o["flash_calls"]) and not g["flash_calls"] and g["replies"] == [D.status(0x61, 0)],
          "61 [0x10000][len 0x1000] with 8 data bytes: vendor copies RAM past the payload into flash 0x860000 "
          "(inside c0 window W2); h1 status 0, no erase, no write")


# ------------------------------------------------------------------------------------------------ d: OTA
def t_ota(fwpath, fw, h1path, h1, blob, base, rx_hooks):
    import fwupdate as U
    from fakering_ota import OtaRing, APP, TEMP
    print("\n== d: firmware update through fwupdate.py + fakering_ota (installed image's own DE5B/OTA code)")
    quiet = lambda *a, **k: None
    args = lambda img: types.SimpleNamespace(image=img, address=None, emu="x", expect_sha=None, dry_run=False, settle=0)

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
                and ring.flash.read(TEMP + 2, 2) == bytes([body[2], body[3] & 0xFE]))

    def update(ring, path):
        ring.queue = RecQueue()
        n0, f0 = len(ring.received), len(ring.faults)
        m = asyncio.run(U.run(args(path), ring, quiet))
        return m, (ring.received[n0:], ring.queue.log, ring.boots[-1] if ring.boots else None, m.get("after"),
                   ring.faults[f0:])

    def fw_after(m):
        a = m.get("after")
        return a.get("firmware") if isinstance(a, dict) else a

    ref = OtaRing(fw)
    mv, tr_v = update(ref, fwpath)
    # The fake ring's reset at the end of 05: the stubbed ROM reset returns and the code runs into pc 0, which
    # OtaRing counts as a reboot. A vendor -> vendor update shows the same single entry; it is compared, not ignored.
    end_fault = tr_v[4]
    check(mv.get("finished_05") and "stopped" not in mv and len(end_fault) == 1 and "pc 0x0" in end_fault[0],
          f"reference: vendor ring takes the vendor image ({len(tr_v[0])} frames); the fake ring's end-of-update reset "
          f"shows as one fault entry: {end_fault}")
    ring = OtaRing(fw)
    m, tr_install = update(ring, h1path)
    check(m.get("finished_05") and "stopped" not in m and installed(ring, h1path)
          and ring.boots == [["erased", "copied", "boot app"]] and tr_install[4] == end_fault
          and fw_after(m) == "RT09CR2_3.00.03_260929",
          f"install: the vendor OTA code takes h1 ({len(tr_install[0])} frames, all statuses 0), the ROM digest model "
          f"accepts it, the copy runs, the app boots and reports RT09CR2_3.00.03_260929", str(m.get("stopped")))
    runs_h1 = (ring.e.mem_read(base, len(blob)) == blob and ring.e.mem_read(0x82BBE0, 4) == fwbuild.bl_encode(0x82BBE0, base)
               and all(ring.e.mem_read(a, 4) == fwbuild.bl_encode(a, t) for a, t in rx_hooks.items()))
    m2, tr_h1 = update(ring, fwpath)
    check(runs_h1 and m2.get("finished_05") and "stopped" not in m2 and installed(ring, fwpath)
          and tr_h1[4] == end_fault, "restore: the ring now runs h1 (guard, rx blob and all three hooks in its emulated "
          "flash), and h1's own receive / OTA code (rx_append on every multi-write 03 frame, ota03_check on every 03 "
          "chunk) installs the vendor image again", str(m2.get("stopped")))
    fresh = OtaRing(h1)
    _, tr_h1b = update(fresh, fwpath)
    check(tr_h1 == tr_v and tr_h1b == tr_v,
          f"restore from h1 (after the install, and from a ring that started on h1) = restore from vendor: the same "
          f"{len(tr_v[0])} frames received, the same {len(tr_v[1])} reply notifications byte for byte, the same boot "
          f"log, DIS after the reboot and fault log")
    m3, _ = update(ref, h1path)
    check(m3.get("finished_05") and installed(ref, h1path), "and from a vendor ring that was restored once, h1 goes "
          "on again (the round trip repeats)")


# ------------------------------------------------------------------------------------------------ e: ringread
def t_ringread(h1path, h1):
    import ringread as R
    from fakering_emu import EmuRing
    print("\n== e: ringread.py against fakering_emu running h1")
    tmp = tempfile.mkdtemp(prefix="h1-ringread-")
    try:
        t0 = time.time()
        p = subprocess.run([sys.executable, "-I", "-B", os.path.join(HERE, "ringread.py"), "--phase", "A", "--emu", h1path,
                            "--fw", h1path, "--label", "h1-test", "--out", tmp], cwd=HERE, capture_output=True,
                           text=True, timeout=1800)
        mans = [os.path.join(d, f) for d, _, fs in os.walk(tmp) for f in fs if f == "manifest.json"]
        man = json.load(open(mans[0])) if len(mans) == 1 else {}
        app = man.get("ranges", {}).get("app", {})
        end = 0x826000 + len(h1) - 0x50
        check(p.returncode == 0 and "RESULT: the ring runs exactly the analysed image" in p.stdout
              and man.get("matches_vendor_file") is True and app.get("double_read") == "match"
              and app.get("end") == hex(end) and man.get("retries") == 0 and "stopped" not in man,
              f"ringread.py --phase A --emu IMG --fw IMG (CLI, output in a temp dir): app 0x826000..{end:#x} in 112-byte "
              f"c0 chunks, read twice, match, {man.get('frames_sent')} frames, 0 retries ({time.time() - t0:.0f} s)",
              f"rc={p.returncode} {p.stdout[-400:]} {p.stderr[-400:]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    quiet = lambda *a, **k: None
    body = h1[0x50:]

    async def post_update():
        ring = EmuRing(h1)
        temp_hdr = bytearray(body[:16])
        temp_hdr[3] &= 0xFE                            # ctrl_flag 0x0981 -> 0x0881, as the ROM leaves a used temp copy
        ring.e.mem_write(0x84E000, bytes(temp_hdr))    # emulator-side setup: the OTA temp bank holds the image
        await ring.connect()
        rd = R.Reader(ring, "A", [("app", 0x826000, 0x84A000), ("temp", 0x84E000, 0x872000)], quiet)
        got = [await rd.read(0x826174, 32), await rd.read(0x82FA60, 2), await rd.read(0x84E000, 16)]
        return got, [body[0x174:0x194], body[0x9A60:0x9A62], bytes(temp_hdr)], ring.reboots
    got, want, reboots = asyncio.run(post_update())
    check(got == want and reboots == 0, "post-update reads through the reader and the fake ring: 0x826174/32 = h1's "
          "own digest (from the file), 0x82fa60/2 = 01 20, 0x84e000/16 = the temp-bank header")

    # ---- phase E (timed SpO2) must keep working: the list of reads that h1 has to keep
    def sampler(B):
        """before-hook: a fake VC30F driver that puts a new block of 25 samples per second at block pointer B (as
        test_ringread.make_sampler, but with a chosen B; the real B is the static 0x20c300, out/h1_c0_design.md 3.2)."""
        st = {"t0": None, "k": -1}

        def before(e, f):
            if st["t0"] is None:
                st["t0"] = time.monotonic()
                e.w8(0x2089E2, 1)
                e.w8(0x2089F0, 1)
                e.w32(0x208550 + 0x0C, B)
            k = int((time.monotonic() - st["t0"]) / 1.0)
            if k != st["k"]:
                st["k"] = k
                for base, off in ((B + 0x9C, 0), (B + 0x228, 1000)):
                    e.w8(base + 0x0A, 25)
                    for i in range(25):
                        e.w16(base + 0x0C + 2 * i, (k * 25 + i + off) & 0xFFFF)
        return before

    def phase_e(B):
        tmp = tempfile.mkdtemp(prefix="h1-phaseE-")
        try:
            a = types.SimpleNamespace(phase="E", address=None, emu=None, label="h1-e", fw=None, rom_end=None,
                                      duration=10, out=tmp, dry_run=False, any_version=False, chunk=512)
            ring = EmuRing(h1, before=sampler(B))
            outdir, m = asyncio.run(R.run(a, ring, quiet))
            data = {}
            p = os.path.join(outdir, "spo2_capture.json")
            if os.path.exists(p):
                data = json.load(open(p))
            return m, data, ring
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    t0 = time.time()
    m, data, ring = phase_e(0x20C300)
    c = m.get("spo2_capture", {})
    seq = [s for b in data.get("blocks", []) for s in b["ch1"]]
    c0_reads = sorted({(int.from_bytes(f[1:5], "big"), int.from_bytes(f[5:9], "big")) for f in ring.received if f[0] == 0xC0})
    check(c.get("verdict") == "usable" and c.get("torn_or_skipped") == 0 and "stopped" not in m and seq
          and all(b - a == 1 for a, b in zip(seq, seq[1:])) and len(data.get("lib", [])) >= 9 and ring.reboots == 0,
          f"ringread phase E (10 s, timed SpO2) on h1 with the real block pointer B = 0x20c300: {c.get('samples')} "
          f"samples, coverage {c.get('coverage_vs_25Hz')}, verdict {c.get('verdict')!r}, nothing torn or refused, "
          f"library state sampled {len(data.get('lib', []))} times; c0 reads used: "
          f"{[(hex(a), hex(n)) for a, n in c0_reads]} ({time.time() - t0:.0f} s)", str(m.get("stopped", c)))
    R.REPLY_TIMEOUT = 0.3
    try:
        m2, _, ring2 = phase_e(0x209000)
    finally:
        R.REPLY_TIMEOUT = 3.0
    check("stopped" in m2 and "0x20909c" in m2.get("stopped", "") and ring2.reboots == 0,
          "negative control: the same capture with test_ringread's fake B = 0x209000 (RAM outside the phase-E windows) "
          f"stops at the first sample-block read: {m2.get('stopped')!r}")

    async def refused():
        R.REPLY_TIMEOUT = 0.3
        ring = EmuRing(h1)
        await ring.connect()
        rd = R.Reader(ring, "B", [("all", 0, 0x40000000)], quiet)
        res = {}
        for a, n in ((0x800000, 112), (0x84B000, 112), (0x872000, 112), (0x200000, 112), (0x0, 112),
                     (0x20D234, 16), (0x208540, 32), (0x20A684, 112), (0x84B000, 14)):
            try:
                res[(a, n)] = ("data", (await rd.read(a, n)).hex())
            except Exception as ex:
                res[(a, n)] = (type(ex).__name__, "")
        R.REPLY_TIMEOUT = 3.0
        return res, ring.reboots
    res, reboots = asyncio.run(refused())
    multi = {k: v for k, v in res.items() if k[1] > 14}
    check(all(v[0] == "ReadFailed" for v in multi.values()) and reboots == 0,
          "phase B / C / D-style reads (flash low, FTL, history, RAM 0x200000, ROM, factory_info 0x20d234/16, a read "
          "running from below into W3 0x208540/32, the DE5B rx buffer) end in ReadFailed after one retry (1 frame "
          "instead of the expected count), no fake-ring reboot", str({hex(k[0]): v[0] for k, v in res.items()}))
    check(res[(0x84B000, 14)] == ("data", "ee" + "00" * 13),
          "NOTE (by design of the default reply): a refused read of <= 14 bytes is indistinguishable from data "
          "ee 00..00; verification reads on h1 should be >= 15 bytes or compared with known content")


def main():
    fwpath = sys.argv[1]
    fw = open(fwpath, "rb").read()
    img_path = sys.argv[2] if len(sys.argv) > 2 else H1_DEFAULT
    res = build_h1.build(fw)
    h1 = res["image"]
    print(f"vendor sha256 {hashlib.sha256(fw).hexdigest()}")
    print(f"h1     sha256 {hashlib.sha256(h1).hexdigest()} ({len(h1)} bytes, in-memory build)")
    tmp = None
    if os.path.exists(img_path):
        disk = open(img_path, "rb").read()
        check(disk == h1, f"{os.path.relpath(img_path, HERE)} is byte-identical to the in-memory build (reproducible)")
    else:
        tmp = tempfile.mkdtemp(prefix="h1-img-")
        img_path = os.path.join(tmp, "h1.bin")
        open(img_path, "wb").write(h1)
        print(f"   (no built image on disk; using a temp copy of the in-memory build)")
    try:
        t_build(fw, res, img_path)
        check(res["windows"] == EXPECTED_WINDOWS, f"the blob's window table is the intended c0-lite+E allow-list "
              f"{[(hex(a), hex(b)) for a, b in EXPECTED_WINDOWS]}", str(res["windows"]))
        ref = t_6e40(fw, h1, EXPECTED_WINDOWS)
        t_c0(fw, h1, EXPECTED_WINDOWS, ref)
        t_de5b(fw, h1)
        rx = res["blobs"]["rx"]
        t_ota(fwpath, fw, img_path, h1, res["blob"], res["base"],
              {a: rx["syms"][s] for a, s in RX_SITES.items()})
        t_ringread(img_path, h1)
        import test_rxbound as RB
        print("\n== g: update-path bound on h1 (test_rxbound.adversarial)")
        RB.adversarial(fw, h1, "h1", check=check)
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
