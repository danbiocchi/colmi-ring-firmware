"""test_build_v1.py FW [H1] -- static tests of build_v1.py, the R09 firmware 1.0 REVISION 2 image
(docs/20-r09-1.0-changes.md §2.0, §6.1; tools/ref/rev2-sites.md).

    python -I test_build_v1.py ..\\..\\data\\firmware\\RT09CR2_3.00.03_260929.bin

STATIC ONLY: nothing is executed or emulated (emu.py, Unicorn and the fake rings are blocked in this process), no
Bluetooth (blocked), no network. Every build is in memory; planted inputs (a changed h1 byte, a changed stub source,
an extra reference) exist only in memory. Nothing is written except the temp folders build_v1.py itself makes (and
removes) under out/v1/.

Parts:
  good     every build_v1 check OK for --tier1, --full, --full --no-keepalive, --full --drop T2-2 / T2-3; two builds of
           each byte-identical; the files in out/test-images/ equal the in-memory builds and out/v1/build.json
           (revision 2, sha256, size, body length, in-flash sha256 = file[0x50:] with ctrl_flag bit 7 cleared);
  doc      independent of build_v1's tables: doc 20 §2.0's R2 rows are parsed from the doc (79 lines since
           the third fix round, fix-log-rev2b §7): every old byte
           string is h1's (and the vendor's), every new byte string is in both images, and the patch files hold exactly
           these lines; rev2-sites §1's decode column is parsed and every branch target it names is the target
           capstone finds in the image at that line (and no other); the stub equals rev2-sites §6's "Bytes:";
  patches  every patch file applies alone to h1 (old bytes = h1's) and to the vendor file; no two lines share a byte;
           the T1-10 file has no active line; the withdrawn revision-1 files are only in patches/v1/withdrawn/;
  decode   an independent table (this file) of the kept revision-1 sites and the hook: bytes and capstone text;
  text     the three version slots read "RL1.00" + 2 NUL; the full strings keep 22 characters; hardware RT09CR2_V3.0;
  limits   body <= 0x235ad, app end < 0x84a000, OTA total 0x2800..0x24050; header ctrl_flag 0x0981, id 0x2793;
  same     SystemInit, h1's blobs and pathcheck's update-path reach on h1 identical in 1.0 (only the slot-3 text
           differs); boot reach differs only at the slot-2 text; every changed byte vs h1 is a patch byte, a header
           field or the stub;
  switches --no-keepalive changes only the stub (8 bytes shorter: no pad) and the header fields, and the stub no longer reads
           byte 2; tier1 vs full differ only in the T2-2 and T2-3 bytes; --drop T2-2 / T2-3 removes only that item;
  rand     out/v1/rand-report.txt: full = "none", tier1 = the sleep record only;
  refuse   a changed h1 byte; a stub without the `pop {r0-r3}` before the pass-through BL; a stub that writes r4; a
           stub BL to another target; a stub without the SpO2 clear; a stub that clears the wrong address; a stub whose
           keep-alive also swallows 06 frames; a stub without the 0c close; a KEEPALIVE block that is not exactly the
           three lines; a withdrawn item put back (T1-3); an extra reference into a bypassed range or inside a changed
           line; --drop with --tier1; a Tier 1 item in --drop; an output path under data/.
Exit 0 only if every case passed.
"""
import contextlib, hashlib, io, json, os, re, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
if "bleak" not in sys.modules:
    sys.modules["bleak"] = None
for _m in ("emu", "unicorn", "fakering_ota", "fakering_emu", "fakering_r12_ota", "fakering_r12_emu", "fakering_r12_fix"):
    if _m not in sys.modules:
        sys.modules[_m] = None
import fwbuild          # noqa: E402
import pathcheck        # noqa: E402
import build_v1 as B    # noqa: E402

passes, fails = 0, 0
WRAP, BASE = 0x50, 0x826000
DOC20 = os.path.join(HERE, "..", "docs", "20-r09-1.0-changes.md")
SITES = os.path.join(HERE, "ref", "rev2-sites.md")


def check(cond, msg):
    global passes, fails
    if cond:
        passes += 1
        print(f"[PASS] {msg}")
    else:
        fails += 1
        print(f"[FAIL] {msg}")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fo(a):
    return a - BASE + WRAP


def dis(b, a, n):
    return [f"{i.mnemonic} {i.op_str}".strip() for i in B._cs().disasm(b[fo(a):fo(a) + n], a)]


# Independent expectations for the lines kept from revision 1 and the hook (doc 20 §2.1-2.2): address -> (bytes, text)
EXPECT = {
    0x835ABC: ("30e0", ["b #0x835b20"]), 0x835ABE: ("a881", ["strh r0, [r5, #0xc]"]),
    0x835B28: ("c9e7", ["b #0x835abe"]),
    0x834654: ("dfe700bf", ["b #0x834616", "nop"]), 0x834676: ("05e000bf", ["b #0x834684", "nop"]),
    0x8357A8: ("17e0", ["b #0x8357da"]),           # T1-6a: 2-byte line again (fix-log-rev2b)
    0x83579C: ("00f008f8", ["bl #0x8357b0"]),      # T1-6a rev2b: the read BL goes through the word clear
    0x8357B0: ("00214163d5e5", ["movs r1, #0", "str r1, [r0, #0x34]", "b #0x835362"]),
    # R2-2 rev2b (review finding honesty F2, option (a)): SpO2 update count, N = 14 (independent table)
    0x83AB72: ("0580", ["strh r5, [r0]"]), 0x83AC26: ("0580", ["strh r5, [r0]"]),
    0x835BE2: ("05f0dff900d3", ["bl #0x83afa4", "blo #0x835bea"]),
    0x83AFA4: ("56494a780e2a02d201324a700e2a7047", ["ldr r1, [pc, #0x158]", "ldrb r2, [r1, #1]", "cmp r2, #0xe",
                                                   "bhs #0x83afb2", "adds r2, #1", "strb r2, [r1, #1]",
                                                   "cmp r2, #0xe", "bx lr"]),
    # third fix round (recheck-rev2b S1, S2; independent table)
    0x83580C: ("05f0d2fb", ["bl #0x83afb4"]),      # R2-2: mid-run reset -> clear 0x20c0b0, then the smoother reset
    0x83AFB4: ("054900220a70c7e5", ["ldr r1, [pc, #0x14]", "movs r2, #0", "strb r2, [r1]", "b #0x83ab4c"]),
    0x83AFCC: ("b0c02000", None),                 # literal 0x0020c0b0 (data)
    0x835AC2: ("05f07bfa", ["bl #0x83afbc"]),      # T1-6a: join tail -> clear ctx+0x34 for user 0x1000
    0x83AFBC: ("e00402d503480021416328882043" "7047", ["lsls r0, r4, #0x13", "bpl #0x83afc6", "ldr r0, [pc, #0xc]",
                                                     "movs r1, #0", "str r1, [r0, #0x34]", "ldrh r0, [r5]",
                                                     "orrs r0, r4", "bx lr"]),
    0x83AFD0: ("50852000", None),                 # literal 0x00208550 (ctx, data)
    0x8359AE: ("0020", ["movs r0, #0"]),           # T1-1 review fix: hr_get_bpm without a lock -> 0
    0x834F0E: ("ece700bf", ["b #0x834eea", "nop"]),
    0x82A2D2: ("07e0", ["b #0x82a2e4"]),
    0x83430E: ("4528", ["cmp r0, #0x45"]), 0x834314: ("00200be0", ["movs r0, #0", "b #0x834330"]),
    0x8343C0: ("f3e700bf", ["b #0x8343aa", "nop"]), 0x83585E: ("4528", ["cmp r0, #0x45"]),
    0x82BA88: ("1cf04afa", ["bl #0x847f20"]),
}
EXPECT_T2 = {0x844ACC: ("4649ff206431087002207047", ["ldr r1, [pc, #0x118]", "movs r0, #0xff", "adds r1, #0x64",
                                                     "strb r0, [r1]", "movs r0, #2", "bx lr"]),
             0x83460A: ("1d28", ["cmp r0, #0x1d"])}
T2_BYTES = {"T2-2": set(range(0x844ACC, 0x844AD8)), "T2-3": {0x83460A}}
LINE_RE = re.compile(r"(0x[0-9a-f]+)(?:\s*\(\d+ B\))?\s*`([0-9a-f ]+)`\s*→\s*`([0-9a-f ]+)`")
BR_RE = re.compile(r"\b(b|bl|beq|bne|blo|bhs|bhi|bls|bpl|bmi|blt|bge|bgt|ble)\s+#?(0x[0-9a-f]+)")


def changed(a, b):
    n = min(len(a), len(b))
    return {i for i in range(n) if a[i] != b[i]}


def header_fields():
    return set(range(0x04, 0x10)) | set(range(WRAP + 0x08, WRAP + 0x0C)) | set(range(WRAP + 0x174, WRAP + 0x194))


def doc_r2_lines():
    """{(addr, old, new)} of doc 20 §2.0's R2 rows (the table that wins), parsed from the doc."""
    out, rows = set(), 0
    for ln in open(DOC20, encoding="utf-8"):
        if re.match(r"^\| R2-\d+ \| 1 \|", ln):
            rows += 1
            for a, o, n in LINE_RE.findall(ln):
                out.add((int(a, 16), bytes.fromhex(o), bytes.fromhex(n)))
    return rows, out


def sites_decodes():
    """{addr: set(branch targets named in the decode column)} of rev2-sites §1 rows that carry bytes."""
    out = {}
    text = open(SITES, encoding="utf-8").read()
    sec = text.split("## 1. Edit list")[1].split("\n## 2.")[0]
    for ln in sec.splitlines():
        cells = [c.strip() for c in ln.split("|")]
        if len(cells) < 6 or not re.fullmatch(r"0x[0-9a-f]+", cells[2]) or "→" not in cells[3]:
            continue
        out[int(cells[2], 16)] = {int(t, 16) for _, t in BR_RE.findall(cells[4])}
    return out


def doc_stub_bytes():
    text = open(SITES, encoding="utf-8").read()
    m = re.search(r"Bytes: `([0-9a-f]+)`\s*`([0-9a-f]+)`", text)
    return bytes.fromhex(m.group(1) + m.group(2)) if m else None


def main():
    fw_path = sys.argv[1]
    h1_path = sys.argv[2] if len(sys.argv) > 2 else B.H1_DEFAULT
    fw, h1 = open(fw_path, "rb").read(), open(h1_path, "rb").read()
    print("== good: builds")
    builds = {}
    for key, vn, drop, ka in (("tier1", "tier1", (), True), ("full", "full", (), True),
                              ("full-no-keepalive", "full", (), False), ("full-drop-T2-2", "full", ("T2-2",), True),
                              ("full-drop-T2-3", "full", ("T2-3",), True)):
        deep = key in ("tier1", "full")
        with contextlib.redirect_stdout(io.StringIO()):
            r = B.build(fw, h1, vn, drop, ka, h1_path, deep=deep)
            r2 = B.build(fw, h1, vn, drop, ka, h1_path, deep=False)
        bad = [m for g, m in r["checks"] if not g]
        check(not bad, f"{key}: all {len(r['checks'])} build_v1 checks OK {bad[:2]}")
        check(r["image"] == r2["image"], f"{key}: two in-memory builds byte-identical (sha256 {sha(r['image'])[:16]}...)")
        builds[key] = r
    jd = json.load(open(os.path.join(B.OUT_V1, "build.json"), encoding="utf-8"))["builds"]
    for key in ("tier1", "full"):
        disk = open(B.OUTS[key], "rb").read()
        e = jd.get(key, {})
        exp_inflash = bytearray(disk[WRAP:])
        exp_inflash[2] &= 0x7F
        check(disk == builds[key]["image"] and e.get("revision") == 2 and e.get("sha256") == sha(disk)
              and e.get("size") == len(disk) and e.get("body_len") == len(disk) - WRAP
              and e.get("in_flash_sha256") == sha(bytes(exp_inflash)) and e.get("items") == builds[key]["items"]
              and e.get("stub", {}).get("size") == len(builds[key]["stub"]["blob"]),
              f"{key}: {os.path.basename(B.OUTS[key])} = the in-memory build; build.json revision 2, sha256 "
              f"{e.get('sha256', '')[:16]}..., size {e.get('size')}, body {e.get('body_len_hex')}, in-flash "
              f"{e.get('in_flash_sha256', '')[:16]}...")
        check(sha(disk) not in B.SUPERSEDED, f"{key}: not a superseded revision-1 build")
    full, tier1 = builds["full"]["image"], builds["tier1"]["image"]

    print("\n== doc (independent of build_v1's tables)")
    rows, doc = doc_r2_lines()
    files = set()
    for item, folder, name, tier, drafts in B.ITEMS:
        if item.startswith("R2-"):
            for where, old, new, src in fwbuild.parse_patch_file(os.path.join(folder, name)):
                files.add((int(where, 0), old, new))
    check(rows == 20 and len(doc) == 79 and doc == files,
          f"doc 20 §2.0: {rows} R2 rows, {len(doc)} lines; the patches/v1r2/ files hold exactly these lines "
          f"(missing {sorted(hex(a) for a, o, n in doc - files)}, extra {sorted(hex(a) for a, o, n in files - doc)})")
    bad = [(hex(a), "old") for a, o, n in doc if h1[fo(a):fo(a) + len(o)] != o or fw[fo(a):fo(a) + len(o)] != o]
    bad += [(hex(a), k) for a, o, n in doc for k, img in (("full", full), ("tier1", tier1))
            if img[fo(a):fo(a) + len(n)] != n]
    check(not bad, f"doc 20 §2.0: every old byte string is h1's and the vendor's; every new one is in both images {bad[:3]}")
    dec = sites_decodes()
    lines_all = {a for a, o, n in doc} | {0x82BA88}
    miss = sorted(hex(a) for a in lines_all - set(dec))
    badt = []
    for a, want in sorted(dec.items()):
        n = next((len(nn) for aa, oo, nn in doc if aa == a), 4 if a == 0x82BA88 else None)
        if n is None:
            badt.append((hex(a), "not a doc 20 §2.0 line"))
            continue
        got = set()
        for i in B._cs().disasm(full[fo(a):fo(a) + n], a):
            if i.mnemonic in ("b", "bl", "beq", "bne", "blo", "bhs", "bhi", "bls", "bpl", "bmi", "blt", "bge", "bgt",
                              "ble") and a != 0x82B20C:
                got.add(int(i.op_str.lstrip("#"), 16))
        if got != want:
            badt.append((hex(a), sorted(hex(x) for x in got), sorted(hex(x) for x in want)))
    check(not miss and not badt, f"rev2-sites §1: {len(dec)} rows with bytes; every branch / BL target named in the "
                                 f"decode column is the one capstone finds in the image (and no other) "
                                 f"{miss[:3]} {badt[:3]}")
    sb = doc_stub_bytes()
    pad = full[fo(0x847F20) + len(sb or b""):]
    check(sb is not None and full[fo(0x847F20):fo(0x847F20) + len(sb)] == sb and pad == bytes.fromhex("00bf")
          and dis(full, 0x847F20 + len(sb) - 2, 4) == ["pop {r4, pc}", "nop"],
          f"rev2-sites §6 'Bytes:' ({len(sb or b'')} B) = the stub in the full image; only the review-fix pad "
          f"`nop` ({pad.hex()}) follows the final `pop {{r4, pc}}`")
    for key in ("tier1", "full", "full-no-keepalive", "full-drop-T2-2", "full-drop-T2-3"):
        im = builds[key]["image"]
        plen = struct.unpack_from("<I", im, WRAP + 8)[0]
        check(plen % 4 == 0 and len(im) % 4 == 0 and (len(im) - WRAP) % 4 == 0,
              f"{key}: payload_len {plen:#x}, body {len(im) - WRAP:#x} and file {len(im)} B are multiples of 4 "
              f"(review fix E1/F1)")

    print("\n== patches")
    all_lines, owner, clash = [], {}, []
    for item, folder, name, tier, drafts in B.ITEMS:
        path = os.path.join(folder, name)
        lines = fwbuild.parse_patch_file(path)
        if item == "T1-10":
            check(not lines, "T1-10: the patch file has no active line (only the '#hook' directive)")
            lines = [B.hook_line(builds["full"]["stub"])]
        try:
            fwbuild.apply_patches(fwbuild.Image(h1), lines)
            fwbuild.apply_patches(fwbuild.Image(fw), lines)
            good = True
        except ValueError as ex:
            good = str(ex)
        check(good is True, f"{item} {name}: applies alone to h1 and to the vendor file ({len(lines)} line(s)) "
                            f"{'' if good is True else good}")
        for p in lines:
            a = int(p[0], 0)
            for k in range(len(p[1])):
                if a + k in owner:
                    clash.append((hex(a + k), owner[a + k], item))
                owner[a + k] = item
        all_lines += lines
    check(not clash, f"no two lines of the {len(B.ITEMS)} files (with the generated hook line) share a byte "
                     f"({len(all_lines)} lines, {len(owner)} bytes) {clash[:3]}")
    v1 = sorted(os.listdir(B.V1_DIR))
    wd = sorted(os.listdir(B.WITHDRAWN_DIR))
    check(not any(re.match(r"v1-t1-(03|04|05|07)-", f) for f in v1)
          and [f for f in wd if f.endswith(".patch")] == ["v1-t1-03-spo2-auto-off.patch",
                                                          "v1-t1-04-hrv-stress-auto-off.patch", "v1-t1-05-rr-zero.patch",
                                                          "v1-t1-07-69-fail-status.patch"]
          and all(os.path.dirname(os.path.join(f, n)) != B.WITHDRAWN_DIR for _, f, n, _, _ in B.ITEMS),
          f"withdrawn T1-3, T1-4, T1-5, T1-7 are only in patches/v1/withdrawn/ ({wd}); no ITEMS file is there")

    print("\n== decode (independent table, kept lines + hook)")
    for img, key, table in ((full, "full", {**EXPECT, **EXPECT_T2}), (tier1, "tier1", EXPECT)):
        bad = []
        for a, (hx, text) in table.items():
            nb = bytes.fromhex(hx)
            got_b = img[fo(a):fo(a) + len(nb)]
            got = dis(img, a, len(nb)) if text is not None else None
            if got_b != nb or got != text:
                bad.append((hex(a), got_b.hex(), got))
        check(not bad, f"{key}: {len(table)} sites hold the expected bytes and decode to the expected instructions "
                       f"{bad[:3]}")
    for a in EXPECT_T2:
        n = 12 if a == 0x844ACC else 2
        check(tier1[fo(a):fo(a) + n] == h1[fo(a):fo(a) + n], f"tier1: {a:#x} is h1's (Tier 2 not applied)")
    check(struct.unpack_from("<I", full, fo(0x844BE8))[0] == 0x20CE08,
          "full: T2-2's `ldr r1, [pc, #0x118]` at 0x844acc loads the word at 0x844be8 = 0x20ce08 (sleep record)")
    entry = B.fwbuild.bl_decode(0x82BA88, full[fo(0x82BA88):fo(0x82BA88) + 4])
    check(entry == 0x847F20 and full[fo(0x847F20):fo(0x847F20) + 2] == bytes.fromhex("1fb5"),
          f"hook BL 0x82ba88 -> {entry:#x}, where the stub starts with `push {{r0, r1, r2, r3, r4, lr}}`")
    check(struct.unpack_from("<I", full, fo(0x82B20C))[0] == 0x1721 and struct.unpack_from("<I", h1, fo(0x82B20C))[0]
          == 0x1701, "R2-17 data word 0x82b20c: h1 0x1701 -> 1.0 0x1721")
    for img, key in ((full, "full"), (tier1, "tier1")):
        w = lambda a: struct.unpack_from("<I", img, fo(a))[0]
        l1 = ((0x83AFB4 + 4) & ~3) + 4 * img[fo(0x83AFB4)]
        l2 = ((0x83AFC0 + 4) & ~3) + 4 * img[fo(0x83AFC0)]
        bl1 = B.fwbuild.bl_decode(0x83580C, img[fo(0x83580C):fo(0x83580C) + 4])
        bl2 = B.fwbuild.bl_decode(0x835AC2, img[fo(0x835AC2):fo(0x835AC2) + 4])
        tail = dis(img, 0x83AFBA, 2)
        check(l1 == 0x83AFCC and w(l1) == 0x20C0B0 and l2 == 0x83AFD0 and w(l2) == 0x208550 and bl1 == 0x83AFB4
              and bl2 == 0x83AFBC and tail == ["b #0x83ab4c"] and img[fo(0x83AFD4):fo(0x83AFDA)] ==
              h1[fo(0x83AFD4):fo(0x83AFDA)] and img[fo(0x83AFBC):fo(0x83AFBE)] == bytes.fromhex("e004"),
              f"{key}: third fix round: 0x83580c -> {bl1:#x} (ldr -> {l1:#x} = 0x20c0b0, then {tail}); 0x835ac2 -> "
              f"{bl2:#x} (`lsls r0, r4, #19` = bit 12 of the user; ldr -> {l2:#x} = ctx 0x208550, +0x34); "
              f"0x83afd4-0x83afd9 are h1's bytes (still dead)")
    for img, key in ((full, "full"), (tier1, "tier1")):
        w = lambda a: struct.unpack_from("<I", img, fo(a))[0]
        ldr_t = ((0x83AFA4 + 4) & ~3) + 4 * img[fo(0x83AFA4)]
        n_vals = {img[fo(0x83AFA8)], img[fo(0x83AFB0)]}
        check(ldr_t == 0x83B100 and w(0x83B100) == 0x20DF0C == struct.unpack_from("<I", h1, fo(0x83B100))[0]
              and n_vals == {14} and w(0x835840) == 0x208550,
              f"{key}: rev2b count routine loads h1's pool word {ldr_t:#x} = 0x20df0c (counter = +1 = 0x20df0d); "
              f"both compares use N = {sorted(n_vals)}; the T1-6a clear uses r0 from h1's pool word 0x835840 = ctx")
        # gain of every live smoother update path: 0xff + 0xc6 = 0x1c5 (453 / 2048)
        g = [dis(img, a, 4) for a in (0x83AFEC, 0x83B024, 0x83B054)]
        check(g == [["movs r1, #0xff", "adds r1, #0xc6"], ["movs r4, #0xff", "adds r4, #0xc6"],
                    ["movs r3, #0xff", "adds r3, #0xc6"]] and 0xFF + 0xC6 == 0x1C5
              and 0.7788 ** 14 * 29 < 1 < 0.7788 ** 13 * 29,
              f"{key}: the smoother's live update paths (0x83afec, 0x83b024, 0x83b054) use gain 0x1c5/2048 "
              f"(0.7788 of the gap left); 29 x 0.7788^14 = {29 * 0.7788 ** 14:.2f} < 1 point < 29 x 0.7788^13 = "
              f"{29 * 0.7788 ** 13:.2f}, so N = 14 is the smallest count with the pull under 1 point at 70 %")
    for s in (0x8343DC, 0x834CCC, 0x834B36):
        check(full[fo(s):fo(s) + 2] == h1[fo(s):fo(s) + 2] == bytes.fromhex("10b5"),
              f"{s:#x}: automatic starter kept (`push {{r4, lr}}`, not T1-3/T1-4's `bx lr`)")

    print("\n== text")
    for img, key in ((full, "full"), (tier1, "tier1")):
        slots = [img[fo(a):fo(a) + 8] for a in (0x827F58, 0x82D988, 0x82F3A0)]
        w = fwbuild.Image(img)
        check(all(s == b"RL1.00\0\0" for s in slots)
              and img[0x10:0x27] == b"RT09CR2_3.00.03_260929\0"
              and img[fo(0x8273D0):fo(0x8273D0) + 23] == b"RT09CR2_3.00.03_260929\0"
              and fwbuild._cstr(w.w_hw) == "RT09CR2_V3.0" and fwbuild._cstr(w.w_fw) == "RT09CR2_3.00.03_260929",
              f"{key}: slots read {slots}; full strings keep 22 characters; hardware string RT09CR2_V3.0")
        check(all(img[fo(a) - 12:fo(a)] == h1[fo(a) - 12:fo(a)] and img[fo(a) + 6:fo(a) + 16] == h1[fo(a) + 6:fo(a) + 16]
                  for a in (0x827F58, 0x82D988, 0x82F3A0)),
              f"{key}: the 12 bytes before and 10 after each slot are h1's")

    print("\n== limits and header")
    for img, key in ((full, "full"), (tier1, "tier1")):
        w = fwbuild.Image(img)
        body = len(img) - WRAP
        check(body <= 0x235AD and BASE + body < 0x84A000 and 0x2800 <= len(img) <= 0x24050
              and w.hdr["ctrl_flag"] == 0x0981 and w.hdr["image_id"] == 0x2793 and w.hdr["image_base"] == BASE,
              f"{key}: body {body:#x} <= 0x235ad, app end {BASE + body:#x} < 0x84a000, OTA total {len(img):#x}, "
              f"ctrl_flag {w.hdr['ctrl_flag']:#06x}, id {w.hdr['image_id']:#06x}")
        check(all(l == "OK" for l, m in w.checks()), f"{key}: every fwbuild check OK, no WARN")

    print("\n== same as h1 where it must be")
    g = pathcheck.Graph(h1[WRAP:])
    upd = g.reach(pathcheck.UPDATE, False)
    rng = sorted(g.extent(f) for f in upd)
    boot = g.reach(pathcheck.BOOT, False)
    for img, key in ((full, "full"), (tier1, "tier1")):
        diff_upd = sorted(a for lo, hi in rng for a in range(lo, hi) if img[fo(a)] != h1[fo(a)])
        check(img[fo(0x826664):fo(0x8266F2)] == h1[fo(0x826664):fo(0x8266F2)]
              and img[fo(0x847E0C):fo(0x847F20)] == h1[fo(0x847E0C):fo(0x847F20)]
              and set(diff_upd) <= set(range(0x82F3A0, 0x82F3A6)),
              f"{key}: SystemInit and h1's blobs identical; the {len(rng)} update-reach extents differ only at "
              f"{[hex(a) for a in diff_upd]} (slot-3 text)")
        diff_boot = sorted(a for f in boot for a in range(*g.extent(f)) if img[fo(a)] != h1[fo(a)])
        check(set(diff_boot) <= set(range(0x82D988, 0x82D98E)),
              f"{key}: the {len(boot)} boot-reach extents (direct calls) differ only at {[hex(a) for a in diff_boot]} "
              f"(slot-2 text)")
        extra = changed(img, h1) - header_fields() - {fo(a) for l in all_lines
                                                      for a in range(int(l[0], 0), int(l[0], 0) + len(l[1]))}
        check(not extra and img[len(h1):] == builds[key]["stub"]["blob"],
              f"{key}: every changed byte vs h1 is a patch byte, a header field or the appended stub "
              f"{sorted(hex(x) for x in extra)[:5]}")

    print("\n== switches")
    nk = builds["full-no-keepalive"]["image"]
    d = changed(full, nk)
    stub_off = fo(0x847F20)
    # review fix E1/F1: the full stub is 78 code bytes + a 2-byte nop pad (80); without keep-alive it is 72 code
    # bytes, already a multiple of 4, so no pad: 8 bytes shorter
    check(all(x >= stub_off or x in header_fields() for x in d) and len(nk) == len(full) - 8
          and nk[fo(0x82BA88):fo(0x82BA88) + 4] == full[fo(0x82BA88):fo(0x82BA88) + 4],
          f"--no-keepalive: only the stub ({len(full) - stub_off} -> {len(nk) - stub_off} bytes) and the header fields "
          f"differ; the hook BL is the same")
    s_nk = builds["full-no-keepalive"]["stub"]
    loads = [f"{i.mnemonic} {i.op_str}" for i in B._cs().disasm(s_nk["blob"], s_nk["base"]) if i.mnemonic.startswith("ldr")]
    check(loads == ["ldrb r1, [r0, #1]", "ldrb r2, [r3, #7]"], f"--no-keepalive: the stub no longer reads byte 2 {loads}")
    d = changed(full, tier1)
    t2 = {fo(a) for s in T2_BYTES.values() for a in s}
    check(d - header_fields() <= t2 and {x for x in t2 if full[x] != tier1[x]} == d - header_fields(),
          f"tier1 vs full: only the T2-2 / T2-3 bytes and the header fields differ ({len(d - header_fields())} bytes)")
    for item in ("T2-2", "T2-3"):
        dd = changed(full, builds[f"full-drop-{item}"]["image"]) - header_fields()
        check(dd <= {fo(a) for a in T2_BYTES[item]} and dd, f"--drop {item}: only {item}'s bytes differ from --full "
                                                            f"({len(dd)} bytes)")

    print("\n== rand report")
    rr = open(os.path.join(B.OUT_V1, "rand-report.txt"), encoding="utf-8").read()
    parts = rr.split("== --")
    pf = next((p for p in parts if p.startswith("full ")), "")
    pt = next((p for p in parts if p.startswith("tier1 ")), "")
    check(sha(full) in pf and "push: none." in pf and sha(tier1) in pt and "the stored sleep record only" in pt
          and "REVISION 2" in rr,
          "rand-report.txt (revision 2): full -> no rand result reaches anything; tier1 -> the sleep record only; "
          "both sha256 match the files")

    print("\n== refuse")
    bad_h1 = bytearray(h1)
    bad_h1[fo(0x830000)] ^= 1
    try:
        B.build(fw, bytes(bad_h1), "full", (), True, h1_path, deep=False)
        check(False, "a changed h1 byte is refused")
    except B.BuildError as ex:
        check("sha256" in str(ex), f"a changed h1 byte is refused: {ex}")
    src0 = open(B.STUB_SRC, encoding="utf-8").read()

    def with_src(text, keepalive=True):
        orig = B.stub_source
        B.stub_source = lambda ka=True: text if ka else orig(ka)
        try:
            st = B.assemble_stub(keepalive)
            return [m for g, m in B.verify_stub(st) if not g]
        finally:
            B.stub_source = orig

    cases = [("no pop {r0-r3} before the pass-through BL",
              src0.replace("        pop     {r0, r1, r2, r3}        @ r0-r3 exactly as at entry; sp = entry - 8\n",
                           "        add     sp, #16\n")),
             ("a stub that writes r4", src0.replace("ldrb    r1, [r0, #1]            @ type = byte 1",
                                                    "ldrb    r4, [r0, #1]\n        ldrb    r1, [r0, #1]")),
             ("a BL to another target", src0.replace("HR_CLOSE = 0x833f5e", "HR_CLOSE = 0x833f60")),
             ("no SpO2 clear for 69 03", src0.replace("        strb    r1, [r2]                @ (c)",
                                                      "        nop                             @ (c)")),
             ("the SpO2 clear at the wrong address", src0.replace("adds    r2, #0xb0", "adds    r2, #0xb1")),
             ("keep-alive also swallows 06 frames", src0.replace("        cmp     r1, #0x06\n        beq     gate_t06 "
                                                                 "               @ 06: byte 2 is the sub-command\n", "")),
             ("no 0c close", src0.replace("cmp     r2, #0x0c", "cmp     r2, #0x0b"))]
    for what, text in cases:
        fl = with_src(text) if text != src0 else []
        check(text != src0 and fl, f"refused: {what} ({len(fl)} failing stub check(s))")
    import builtins
    real_open = builtins.open
    bad_text = src0.replace("cmp     r2, #0x03", "cmp     r2, #0x04")

    def fake_open(p, *a, **k):
        if os.path.abspath(str(p)) == os.path.abspath(B.STUB_SRC) and "r" in (a[0] if a else k.get("mode", "r")):
            return io.StringIO(bad_text)
        return real_open(p, *a, **k)
    builtins.open = fake_open
    try:
        B.stub_source(False)
        check(False, "a KEEPALIVE block that is not the three expected lines is refused")
    except B.BuildError as ex:
        check(True, f"a KEEPALIVE block that is not the three expected lines is refused: {str(ex)[:60]}...")
    finally:
        builtins.open = real_open
    orig_items = list(B.ITEMS)
    try:
        B.ITEMS.insert(1, ("T1-3", B.WITHDRAWN_DIR, "v1-t1-03-spo2-auto-off.patch", 1, []))
        with contextlib.redirect_stdout(io.StringIO()):
            r = B.build(fw, h1, "tier1", (), True, h1_path, deep=False)
        fl = [m for g, m in r["checks"] if not g]
        check(any("withdrawn" in m for m in fl) and any("nothing switched off" in m for m in fl),
              f"refused: the withdrawn T1-3 put back ({len(fl)} failing checks, incl. 'withdrawn' and 'nothing "
              f"switched off')")
    finally:
        B.ITEMS[:] = orig_items
    r = builds["full"]
    for what, ref in (("a reference into the bypassed range 0x82a230", (0x826500, 0x82A232, "b")),
                      ("a reference inside the R2-15 block", (0x826500, 0x82A480, "bcc")),
                      ("an extra source on the first byte of R2-19", (0x826500, 0x84415C, "bl"))):
        fl = [m for g, m in B.check_refs(r["image"], r["items"], r["patches"], r["stub"], r["refs"] + [ref]) if not g]
        check(fl, f"refused: {what} ({len(fl)} failing refs check(s))")
    try:
        B.build(fw, h1, "tier1", ("T2-2",), True, h1_path, deep=False)
        check(False, "--drop with --tier1 is refused")
    except B.BuildError:
        check(True, "--drop with --tier1 is refused")
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            B.main([fw_path, "--full", "--drop", "R2-3", "--check-only"])
            check(False, "a Tier 1 item in --drop is refused")
        except SystemExit as ex:
            check(ex.code == 2, "a Tier 1 item in --drop is refused (argparse choices = T2-2, T2-3)")
        try:
            B.main([fw_path, "--full", "--rev", "1", "--check-only"])
            check(False, "--rev 1 is refused")
        except SystemExit as ex:
            check(ex.code == 2, "--rev 1 is refused (revision 1 is withdrawn)")
    try:
        B._refuse_data(os.path.join(HERE, "..", "data", "firmware", "x.bin"))
        check(False, "an output path under data/ is refused")
    except SystemExit:
        check(True, "an output path under data/ is refused")
    print(f"\n{passes} passed, {fails} failed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
