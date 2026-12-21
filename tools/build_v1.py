"""build_v1.py FW (--tier1 | --full) [--rev 2] [--h1 H1] [--drop ITEM] [--no-keepalive] [-o OUT] [--check-only] --
reproducible build of the Colmi R09 firmware "1.0", REVISION 2 (docs/20-r09-1.0-changes.md §2.0 and §6.1; site
tables tools/ref/rev2-sites.md) from the h1 image. Static: assembles, patches, checks and writes bytes. It
never runs, emulates, flashes or uploads anything, never contacts a ring or opens Bluetooth, and refuses to write
under data/.

    python -I build_v1.py ..\\..\\data\\firmware\\RT09CR2_3.00.03_260929.bin --full
    -> out/test-images/RT09CR2_3.00.03_260929-v1.0.bin        (Tier 1 + the Tier 2 items not dropped)
    python -I build_v1.py ..\\..\\data\\firmware\\RT09CR2_3.00.03_260929.bin --tier1
    -> out/test-images/RT09CR2_3.00.03_260929-v1.0-tier1.bin  (every Tier 1 item)
Each written build also updates out/v1/build.json (its entry), out/v1/patchview-v1.txt and out/v1/rand-report.txt.
Revision 2 is the only profile (`--rev 2` is accepted and is the default). The revision-1 profile is withdrawn: its
withdrawn files (T1-3, T1-4, T1-5, T1-7 and the revision-1 stub text) live in patches/v1/withdrawn/, which this
builder never reads except to prove that none of their lines is in the image.

Review fixes (2026-12-18, fix of the revision-2 review findings, out/v1/fix-log-rev2.md): T1-1 also makes hr_get_bpm
return 0 without a lock (0x8359ae); the stub gets one unreachable `nop` pad so that every length stays a multiple of 4.
Second fix round (2026-12-18, out/v1/fix-log-rev2b.md): R2-2 gains the SpO2 update count (review
finding honesty F2, option (a): a library value is used only after >= 14 smoother updates since the last smoother reset;
0x83ab72 / 0x83ac26 strh clears the counter 0x20df0d with the flag 0x20df0c, 0x835be2 calls the count routine at
0x83afa4 in the R2-3 C15 dead range); T1-6 (a) now clears the temperature word ctx+0x34 immediately before the
block's read (0x83579c -> 0x8357b0: movs r1,#0; str r1,[r0,#0x34]; b 0x835362) instead of at the store, and
0x8357a8 is the 2-byte `b 0x8357da` again (recheck N1: c5 frames carry this run's value again).
Third fix round (2026-12-18, out/v1/fix-log-rev2b.md §7, recheck-rev2b S1/S2): R2-2's mid-run reset (0x83580c) now
calls 0x83afb4, which clears the SpO2 byte 0x20c0b0 and tail-branches into the smoother reset 0x83ab4c (a live 69 03
no longer sends a pre-reset value); T1-6 (a) clears ctx+0x34 when user 0x1000 joins in hr_module_start (0x835ac2 ->
0x83afbc), so the first c5 frame of a temperature run carries 0, not the previous run's read. Both routines and their
two literal words sit in the rest of the R2-3 C15 dead range (0x83afb4-0x83afd3).

Inputs: FW = the vendor file (sha256 eb1641f2...), only to recompose h1; --h1 = the h1 file (default
out/test-images/RT09CR2_3.00.03_260929-h1-security.bin, sha256 4d8cf779...).

Items (one patch file each; copies of drafts are checked line by line against the draft):
  Tier 1, kept from revision 1 (patches/v1/): T1-1, T1-2, T1-6, T1-8, T1-9, T1-10 (= v1_cmd69_gate.s, revision-2
         listing, appended + the "#hook" BL at 0x82ba88, generated here);
  Tier 1, revision 2 (patches/v1r2/): R2-1 .. R2-20 (79 lines since the third fix round: R2-2 gains 4 + 3);
  Tier 2 (patches/v1/): T2-2 (no random sleep stages), T2-3 (HR read from 30 s).
Switches: --drop T2-2 / --drop T2-3 removes a Tier 2 item from --full (doc 20 6.5); --no-keepalive drops T1-10 part
(b) (the three lines between the KEEPALIVE markers of v1_cmd69_gate.s). A build with a switch needs -o (the default
file names are kept for the standard builds). There is no switch that drops a Tier 1 item.

Hard checks (any failure: nothing is written):
  inputs   vendor sha256; h1 recomposed in memory with build_h1.py's own components == the h1 file, sha256 4d8cf779...;
  patches  each file's old bytes match h1 (fwbuild.apply_patches); draft copies equal their drafts; no two lines share
           a byte; no active line BLs into appended code (the hook is only a "#hook" directive); exactly 79 R2 lines;
           no line of a withdrawn file (patches/v1/withdrawn/) is in the image; the automatic starters and their
           scheduler BLs are h1's (nothing switched off);
  decode   every changed instruction decodes (capstone) to the intended text and target; the R2-17 data word reads
           0x1721; the literals the changed code loads are h1's words; T1-9 slots read "RL1.00" + 2 NUL;
  refs     a reference scan of the whole payload (16-bit B/Bcc, BL/B.W, PC-relative LDR, aligned literal words, every
           __ARM_common_switch8 table): every changed line is entered at its first byte only from the reviewed
           sources, never in its interior; every range a line bypasses is entered from nowhere (or a reviewed false
           hit: the second half of a BL); the R2-17 pool word is read only by 0x82b1d8 / 0x82b1de;
  stub     bytes = rev2-sites §6 (with keep-alive); capstone decode = source mnemonic, thumbasm round trip, 16-bit
           ARMv6-M plus BL only, no literal pool, BL targets exactly 0x82b2a8 and 0x833f5e, forward branches inside the
           stub, r4-r11 never written, loads only `ldrb [r0,#1]`, `ldrb [r0,#2]`, `ldrb [r3,#7]`, stores only
           `strb r1,[r2]` and `strb r2,[r3,#5]`; a symbolic walk over every type 0x00-0xff x byte 2 {00, 01, 02, 03,
           04, ff} x running type {00, 01, 03, 06, 0c, 0e}: r2 = 0x20c0b0 and r3 = 0x209d34 at the stores, the
           ignore / store / hr_close(0x1300) / pass-through outcome is the specified one, r0-r3 reach 0x82b2a8
           exactly as at entry, sp balanced and 8-aligned (relative to entry) at calls, r4 kept;
           the dispatcher context: 0x82ba86 `mov r0, r4`, 0x82ba8c `b 0x82b9b2`, 0x82b9b2 `pop {r4, pc}`;
  image    diff vs h1 = exactly the patched bytes + the appended range + the header length/digest/sum fields;
           ctrl_flag 0x0981, image id 0x2793, image base 0x826000; SystemInit 0x826664-0x8266f2 identical to h1 (and
           vendor); the update code identical to h1 (pathcheck's update-path direct reach on h1, the h1 blobs
           0x847e0c-0x847f20; only the T1-9 slot-3 data bytes 0x82f3a0-0x82f3a5 may differ there); body <= 0x235ad and
           app end < 0x84a000; the stub's only caller is 0x82ba88 and 0x82b2a8's only caller is the stub;
           branchcheck D+V against h1 and against vendor; pathcheck.py (h1 graph, the variant's patch files plus a
           temp copy of the T1-10 file with the generated hook line) PASS with only the existing KNOWN entries; every
           fwbuild check OK (no WARN); two builds identical; fwbuild's own CLI (temp files under out/v1/) gives the
           same bytes; the rand report's checks (every BL rand left in the image is in a bypassed or dead range).
--check-only does everything in memory and writes nothing.
"""
import sys, os, io, re, json, struct, hashlib, argparse, tempfile, shutil, subprocess, contextlib, datetime
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fwbuild                      # noqa: E402
import thumbasm                     # noqa: E402
import branchcheck                  # noqa: E402
import pathcheck                    # noqa: E402
import build_h1                     # noqa: E402
from fwbuild import Image, WRAP, PAY  # noqa: E402

REVISION = 2
VENDOR_SHA = build_h1.VENDOR_SHA
H1_SHA = "4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada"
H1_DEFAULT = os.path.join(os.path.dirname(HERE), "out", "test-images", "RT09CR2_3.00.03_260929-h1-security.bin")
V1_DIR = os.path.join(HERE, "patches", "v1")
V1R2_DIR = os.path.join(HERE, "patches", "v1r2")
WITHDRAWN_DIR = os.path.join(V1_DIR, "withdrawn")
DRAFTS = os.path.join(HERE, "patches", "drafts")
STUB_SRC = os.path.join(HERE, "v1_cmd69_gate.s")
OUT_V1 = os.path.join(os.path.dirname(HERE), "out", "v1")
OUTS = {"full": os.path.join(os.path.dirname(HERE), "out", "test-images", "RT09CR2_3.00.03_260929-v1.0.bin"),
        "tier1": os.path.join(os.path.dirname(HERE), "out", "test-images", "RT09CR2_3.00.03_260929-v1.0-tier1.bin")}
SUPERSEDED = {"eb71762f2e01df7c80964a396241e49159dec650b635c3d5d0156f91fed2a5f5": "revision 1 --full",
              "c951caad07739f1334feb2200fbfb170fbd905daecae8d049ed990b2a33eaa56": "revision 1 --tier1",
              "198e7ad947f705877dc9de3f5fc4bf4b0d51254a63503cbff37d0e2092345967": "revision 2 first build --full",
              "e361780d863ff530c50ec9b204cdb09eceb9ec4e751096630eed11de329d0d90": "revision 2 first build --tier1",
              "5cf3979ae6f4bef7390e020c3bd0d8d1762a0eeb01f2490c08d57cdf235de29f": "revision 2 review-fix build --full",
              "4fa17449047f70983894209a04e8d02d58f36f0cce908f0450d750eab2838d7e": "revision 2 review-fix build --tier1",
              "70972ab911c1a5db990a6b6d75f142a126cf484de6499bc4189e167c8615bb5e": "revision 2 second fix round --full",
              "5b9ab784d3846d99bf8caac23393126217d3387d03192b58939059cda50b205d": "revision 2 second fix round --tier1"}
STUB_PAD = b"\x00\xbf"           # review fix E1/F1: one unreachable `nop` after the stub when its length is 2 mod 4
BASE = 0x826000
APP_LIMIT = 0x84A000
STUB_BASE = 0x847F20                # h1's end: body 0x21f20 (139,120 B file - 0x50) -> first free 0x847f20
HOOK_SITE, HOOK_OLD = 0x82BA88, bytes.fromhex("fff70efc")        # bl 0x82b2a8 in the stage-1 dispatcher's 69 case
CMD69, HR_CLOSE, RAND = 0x82B2A8, 0x833F5E, 0x8267CC
SWITCH8 = 0x8405C0                  # __ARM_common_switch8 (doc 01): target = table + 2 * table[1 + min(i, count)]
S_ADDR, SPO2_BYTE = 0x209D34, 0x20C0B0   # the 69 session struct S (S+5 type-06 budget, S+7 type); the SpO2 byte
# rev2-sites §6: the stub's bytes with the keep-alive block in (the doc's listing, assembled by the planner)
STUB_DOC = bytes.fromhex("1fb5417820231b029d331b02343306290ed00d290ed00e290cd08278032a14d0032907d183229203b032002111"
                         "7001e000225a71da790c2a03d113200002ebf7feff0fbce3f7a0f910bd04b010bd")
SYSINIT = (0x826664, 0x8266F2)
H1_BLOBS = (0x847E0C, 0x847F20)
SLOTS = (0x827F58, 0x82D988, 0x82F3A0)
TAG = b"RL1.00"
FULL_TEXT = b"RT09CR2_3.00.03_260929"
SLOT3_BYTES = set(range(0x82F3A0, 0x82F3A6))
HOOK_RE, REQ_RE = build_h1.HOOK_RE, build_h1.REQ_RE

# (item, folder, file, tier, drafts the file copies (every active line of the draft must appear identically))
ITEMS = [("T1-1", V1_DIR, "v1-t1-01-hr-stale-clear.patch", 1, []),
         ("T1-2", V1_DIR, "v1-t1-02-hr-auto-no-substitute.patch", 1, ["r1-hr-auto-no-substitute.patch"]),
         ("T1-6", V1_DIR, "v1-t1-06-temp-skin.patch", 1, ["r1-temp-no-substitute.patch"]),
         ("T1-8", V1_DIR, "v1-t1-08-spo2-no-fill-gate-70.patch", 1, ["r1-spo2-no-substitute.patch"]),
         ("T1-9", V1_DIR, "v1-t1-09-version-tag.patch", 1, []),
         ("T1-10", V1_DIR, "v1-t1-10-cmd69-gate.patch", 1, []),
         ("R2-1", V1R2_DIR, "v1r2-r2-01-spo2-mode1.patch", 1, ["r2-background-spo2-mode1.patch"]),
         ("R2-2", V1R2_DIR, "v1r2-r2-02-spo2-settle.patch", 1, []),
         ("R2-3", V1R2_DIR, "v1r2-r2-03-spo2-lib-picks.patch", 1, []),
         ("R2-4", V1R2_DIR, "v1r2-r2-04-stress-auto.patch", 1, ["r1-stress-no-substitute.patch"]),
         ("R2-5", V1R2_DIR, "v1r2-r2-05-hrv-auto.patch", 1, []),
         ("R2-6", V1R2_DIR, "v1r2-r2-06-hrv-word-guard.patch", 1, []),
         ("R2-7", V1R2_DIR, "v1r2-r2-07-bp-helper.patch", 1, []),
         ("R2-8", V1R2_DIR, "v1r2-r2-08-bp-calc.patch", 1, []),
         ("R2-9", V1R2_DIR, "v1r2-r2-09-bs-noise.patch", 1, []),
         ("R2-10", V1R2_DIR, "v1r2-r2-10-69-status03.patch", 1, []),
         ("R2-11", V1R2_DIR, "v1r2-r2-11-69-0a-range.patch", 1, []),
         ("R2-12", V1R2_DIR, "v1r2-r2-12-69-08-range.patch", 1, []),
         ("R2-13", V1R2_DIR, "v1r2-r2-13-69-0c-ranges.patch", 1, []),
         ("R2-14", V1R2_DIR, "v1r2-r2-14-69-0a-late.patch", 1, []),
         ("R2-15", V1R2_DIR, "v1r2-r2-15-69-0c-late.patch", 1, []),
         ("R2-16", V1R2_DIR, "v1r2-r2-16-default-close.patch", 1, []),
         ("R2-17", V1R2_DIR, "v1r2-r2-17-6a.patch", 1, []),
         ("R2-18", V1R2_DIR, "v1r2-r2-18-type06.patch", 1, []),
         ("R2-19", V1R2_DIR, "v1r2-r2-19-hrv-lib.patch", 1, []),
         ("R2-20", V1R2_DIR, "v1r2-r2-20-0d0e-duration.patch", 1, []),
         ("T2-2", V1_DIR, "v1-t2-02-sleep-no-random-stages.patch", 2, ["r6-sleep-no-random-stages.patch"]),
         ("T2-3", V1_DIR, "v1-t2-03-hr-settle-30s.patch", 2, [])]
TIER2 = [i for i, _, _, t, _ in ITEMS if t == 2]
R2_LINES = 79                       # 72 + the four R2-2 count lines (fix-log-rev2b) + three reset-clear lines (§7)
NOP4 = ["nop"] * 4

# line address -> the capstone text of the new bytes, instruction by instruction (doc 20 §2.0, rev2-sites §1)
DECODE = {
    # kept from revision 1
    0x835ABC: ["b #0x835b20"], 0x835ABE: ["strh r0, [r5, #0xc]"], 0x835B28: ["b #0x835abe"],
    0x834654: ["b #0x834616", "nop"], 0x834676: ["b #0x834684", "nop"],
    0x8357A8: ["b #0x8357da"],                                                 # T1-6a (2 bytes again, rev2b)
    0x83579C: ["bl #0x8357b0"],                                                # T1-6a rev2b: clear, then read
    0x8357B0: ["movs r1, #0", "str r1, [r0, #0x34]", "b #0x835362"],           # T1-6a rev2b (remap dead bytes)
    0x835AC2: ["bl #0x83afbc"],                                                # T1-6a rev2c: join -> word clear
    0x83AFBC: ["lsls r0, r4, #0x13", "bpl #0x83afc6", "ldr r0, [pc, #0xc]", "movs r1, #0", "str r1, [r0, #0x34]",
               "ldrh r0, [r5]", "orrs r0, r4", "bx lr"],                       # T1-6a rev2c (C15 dead bytes)
    0x8359AE: ["movs r0, #0"],                                                # T1-1 review fix (hr_get_bpm)
    0x834F0E: ["b #0x834eea", "nop"], 0x82A2D2: ["b #0x82a2e4"],
    0x83430E: ["cmp r0, #0x45"], 0x834314: ["movs r0, #0", "b #0x834330"], 0x8343C0: ["b #0x8343aa", "nop"],
    0x83585E: ["cmp r0, #0x45"],
    0x844ACC: ["ldr r1, [pc, #0x118]", "movs r0, #0xff", "adds r1, #0x64", "strb r0, [r1]", "movs r0, #2", "bx lr"],
    0x83460A: ["cmp r0, #0x1d"],
    # R2-1, R2-2
    0x835BCA: ["movs r2, #1"],
    0x83AB72: ["strh r5, [r0]"], 0x83AC26: ["strh r5, [r0]"],                 # R2-2 count reset (rev2b)
    0x835BE2: ["bl #0x83afa4", "blo #0x835bea"],                               # R2-2 count + gate (rev2b)
    0x83AFA4: ["ldr r1, [pc, #0x158]", "ldrb r2, [r1, #1]", "cmp r2, #0xe", "bhs #0x83afb2", "adds r2, #1",
               "strb r2, [r1, #1]", "cmp r2, #0xe", "bx lr"],                  # R2-2 count routine (rev2b)
    0x83580C: ["bl #0x83afb4"],                                                # R2-2 rev2c: mid-run reset -> clear
    0x83AFB4: ["ldr r1, [pc, #0x14]", "movs r2, #0", "strb r2, [r1]", "b #0x83ab4c"],   # R2-2 rev2c
    0x834388: ["cmp r0, #0x1e"], 0x834392: ["beq #0x8343aa"], 0x834394: ["movs r0, #0", "strb r0, [r4]", "b #0x8343c4"],
    0x8343C4: ["movs r1, #0x3b", "lsls r1, r1, #8", "adds r1, #0x48", "subs r1, r4, r1", "str r0, [r1]", "nop", "nop"],
    # R2-3
    0x83B066: ["b #0x83b078"], 0x83B080: ["b #0x83b092"], 0x83AF4A: ["b #0x83af5c"], 0x83AF18: ["b #0x83af32"],
    0x83AF70: ["b #0x83af88"], 0x83AFA2: ["b #0x83afde"], 0x83B02A: ["b #0x83b03c"],
    # R2-4, R2-5, R2-6
    0x834B08: ["cmp r0, #1"], 0x834B0C: ["cmp r0, #0x64"], 0x834B10: ["b #0x834af0", "nop"],
    0x834B26: ["b #0x834af0", "nop"],
    0x834C90: ["cmp r2, #1"], 0x834C94: ["cmp r2, #0xfe"], 0x834C98: ["b #0x834c76", "nop"],
    0x834CB2: ["b #0x834c76", "nop"],
    0x8356CA: ["subs r1, r0, #1", "cmp r1, #0xfd", "bhi #0x8356dc", "ldr r1, [pc, #0x178]", "ldrh r1, [r1]",
               "lsls r1, r1, #0x17", "bpl #0x8356dc"],
    # R2-7, R2-8, R2-9
    0x8348A8: ["movs r1, #0", "b #0x8348b2"], 0x8348DA: ["movs r1, #0", "b #0x8348e4"],
    0x834906: ["movs r1, #0", "b #0x834910"],
    0x834876: ["nop", "nop"], 0x83487A: ["nop", "nop"], 0x8348FE: ["nop", "nop"], 0x834902: ["nop", "nop"],
    0x834988: ["cmp r0, #0", "beq #0x834998", "movs r1, #0x19", "bl #0x83485e", "mov r4, r0", "cmp r0, #0x8c",
               "blt #0x8349a2", "movs r4, #0", "movs r1, #0", "b #0x8349fa", "nop", "nop"],
    0x8349A6: ["movs r4, #0", "movs r1, #0", "b #0x8349fa"], 0x8349B4: ["movs r0, #0", "nop"],
    0x8349DC: ["movs r4, #0", "movs r1, #0", "b #0x8349fa"], 0x8349EE: ["movs r4, #0", "movs r1, #0", "b #0x8349fa"],
    0x834DB2: ["pop {r4, r5, r6, pc}", "nop"],
    # R2-10 .. R2-15
    0x82A2F2: ["cmp r0, #0xc"],
    0x82A2F6: ["ldrh r0, [r7, #0xc]", "cmp r0, #0x3c", "blo #0x82a32c", "mov r1, sp", "movs r0, #3",
               "strb r0, [r1, #2]", "b #0x82a32c"] + NOP4,
    0x82A18A: ["nop"],
    0x82A22E: ["b #0x82a2e4"], 0x82A24C: ["nop"], 0x82A28C: ["b #0x82a2a2"], 0x82A2AC: ["b #0x82a2e4"],
    0x82A3AC: ["mov r1, sp", "movs r0, #3", "strb r0, [r1, #2]", "b #0x82a3de"] + NOP4,
    0x82A3CC: ["b #0x82a3de"], 0x82A3F2: ["ldrh r0, [r1, #2]"],
    0x82A474: ["mov r1, sp", "ldrb r0, [r1, #4]", "cmp r0, #0", "beq #0x82a482", "ldrb r0, [r1, #5]", "cmp r0, #0",
               "bne #0x82a4a4", "movs r0, #3", "strb r0, [r1, #2]", "movs r1, #0xf", "mov r0, sp", "bl #0x829fe8",
               "mov r1, sp", "strb r0, [r1, #0xf]", "mov r0, sp", "bl #0x82de44", "b #0x82a506"] + ["nop"] * 5,
    0x82A4AE: ["b #0x82a4c4"], 0x82A4CE: ["b #0x82a4e4"],
    # R2-16, R2-17 (0x82b20c is a data word: DATA_WORDS)
    0x82A13A: ["movs r0, #0x21"], 0x82B304: ["movs r0, #0x21"],
    0x82B158: ["nop"], 0x82B192: ["nop"], 0x82B172: ["movs r0, #0x21"], 0x82B1AC: ["movs r0, #0x21"],
    0x82B1E2: ["adds r1, #0x4f"], 0x82B1B8: ["strb r7, [r1, #2]"], 0x82B1AA: ["nop"],
    # R2-18
    0x82A56A: ["movs r0, #0", "nop"], 0x82A570: ["movs r1, #1", "b #0x82a57a"], 0x82A600: ["movs r1, #1", "b #0x82a60a"],
    0x82A632: ["movs r0, #0", "nop"], 0x82A638: ["movs r1, #1", "b #0x82a642"], 0x82A6DC: ["movs r0, #0", "nop"],
    0x82A6E2: ["movs r1, #1", "b #0x82a6ec"], 0x82A5B8: ["nop"], 0x82A5CC: ["nop"],
    0x82A5F6: ["movs r0, #0", "b #0x82a612"], 0x82A62E: ["b #0x82a672"], 0x82B444: ["bne #0x82b46c"],
    # R2-19, R2-20
    0x84036E: ["nop", "nop", "mov r6, r0"],
    0x84415C: ["push {r4, lr}", "mov r2, r0", "cmp r0, #0", "beq #0x84418e", "movs r4, #7", "ands r4, r0", "nop",
               "nop"],
    0x82B414: ["ldrb r0, [r4, #3]", "lsls r0, r0, #0x19", "lsrs r0, r0, #0x11", "ldrb r1, [r4, #2]", "orrs r0, r1"],
}
DATA_LINES = {a: TAG for a in SLOTS}
DATA_WORDS = {0x82B20C: 0x1721,                 # R2-17: the 6a 0d/0e close literal (critique M4)
              0x83AFCC: SPO2_BYTE,              # R2-2 rev2c: literal of 0x83afb4 (the SpO2 byte 0x20c0b0)
              0x83AFD0: 0x208550}               # T1-6a rev2c: literal of 0x83afc0 (ctx; +0x34 = temperature word)
# words that changed code loads (h1's own literals): address -> value
LITERAL_CHECK = {0x844BE8: 0x20CE08,            # T2-2's `ldr r1, [pc, #0x118]` (sleep record)
                 0x83584C: 0x20C024,            # R2-6's `ldr r1, [pc, #0x178]` (same word h1's ldr loaded)
                 0x834544: SPO2_BYTE,           # spo2_auto_tick's r4 (0x83437a), base of R2-2's two clears
                 0x835840: 0x208550,            # h1's 0x83579a `ldr r0, [pc, #0xa4]`: r0 = ctx for 0x8357b0 (rev2b)
                 0x83B100: 0x20DF0C}            # R2-2 count routine 0x83afa4 `ldr r1, [pc, #0x158]` (library pool)
# h1 instructions the changed code relies on, unchanged in 1.0: address -> capstone text
KEEP = {0x8343D2: ["pop {r4, pc}"],                     # R2-2: 0x8343c4's block falls into it
        0x834D64: ["push {r4, r5, r6, lr}"],            # R2-9: the new pop matches the prologue
        0x8349A2: None, 0x8349FA: None,                 # R2-8 targets: h1 bytes (checked by the diff)
        0x82A4E8: ["bl #0x829fe8"], 0x82A4F2: ["bl #0x82de44"],   # R2-15's BLs = h1's checksum / send calls
        0x84418E: ["pop {r4, pc}"],                     # R2-19: input 0 returns r0 = 0
        0x82B422: ["strh r0, [r6, #0xa]"], 0x82B406: ["movs r0, #0xa", "b #0x82b422"],   # R2-20: the stores
        0x82B1D8: None, 0x82B1DE: None,
        # rev2b: the wrapper's [sp] slot is 0 (0x835b9e movs r1,#0; 0x835ba2 str r1,[sp]); the gated mov and loop step
        0x835B9E: ["movs r1, #0"], 0x835BA2: ["str r1, [sp]"], 0x835BE8: ["mov r6, r0", "adds r4, r4, #1"],
        # rev2b: the loads of the flag address before the two strh; the mid-run reset clears ctx+0x18 first
        0x83AB70: ["ldr r0, [pc, #0x6c]"], 0x83AC24: ["ldr r0, [pc, #0x54]"],
        0x835808: ["movs r0, #0", "str r0, [r6, #0x18]"],
        # rev2c: after the reset BL the path sets the not-worn flags and leaves hr_process (r0-r2 reloaded)
        0x835810: ["ldr r1, [pc, #0x38]", "movs r0, #1", "strb r0, [r1, #3]", "movs r0, #3", "strb r0, [r1, #4]",
                   "b #0x83596e"],
        0x835800: ["ldr r6, [pc, #0x3c]"],
        # rev2c: hr_module_start's join tail around 0x835ac2 (stores r0 = mask | user, then returns)
        0x835AC0: ["strb r0, [r5, #0xd]"], 0x835AC6: ["strh r0, [r5]", "pop {r3, r4, r5, r6, r7, pc}"],
        0x835A84: ["ldr r5, [pc, #0x1cc]"], 0x835A78: ["mov r4, r0"],
        # rev2b T1-6a: r0 = ctx at the BL; the read's entry; the store path reads the word after the read
        0x83579A: ["ldr r0, [pc, #0xa4]"], 0x835362: ["push {r4, r5, r6, lr}"],
        0x8357A0: ["ldr r0, [pc, #0x9c]", "ldr r0, [r0, #0x34]"]}
# automatic starters (all stay on in revision 2) and their scheduler BLs
STARTERS = {0x8343DC: (0x827230, "spo2_auto_start"), 0x834CCC: (0x827236, "hrv_auto_start"),
            0x834B36: (0x827246, "stress_auto_start")}

# Reference review. Sources that land on the FIRST byte of a changed line (address -> reviewed sources). Any line not
# listed must have none. Interior landings are never allowed except the listed false hits.
LINE_FIRST = {
    0x835ABE: {0x835B28},                       # T1-1: the new `b 0x835abe` (cold path end)
    0x8343C4: {0x834398},                       # R2-2: only the new `b 0x8343c4`
    0x83AFA4: {0x835BE2},                       # R2-2 count routine: only the new BL in the wrapper (rev2b)
    0x8357B0: {0x83579C},                       # T1-6a word clear: only the retargeted read BL (rev2b)
    0x83AFB4: {0x83580C},                       # R2-2 rev2c reset clear: only the mid-run reset's BL
    0x83AFCC: {0x83AFB4},                       # its literal: only its ldr
    0x835AC2: {0x835A9A, 0x835A9E},             # T1-6a rev2c: h1's two join branches (plus the fall-through)
    0x83AFBC: {0x835AC2},                       # T1-6a rev2c join clear: only the new BL
    0x83AFD0: {0x83AFC0},                       # its literal: only its ldr
    0x82B20C: {0x82B1D8, 0x82B1DE},             # R2-17 pool word: its two PC-relative readers (ldr)
    0x835BCA: {0x835BC4},                       # R2-1: the wrapper's mode test (flag 0 -> here; now mode 1 too)
    0x8348FE: {0x8348F6},                       # R2-7: the helper's init path reaches the (now nop) reseed
    0x8349B4: {0x8349A4},                       # R2-8: sys in band (91..139) -> dia noise, now + 0
    0x834B10: {0x834B0A},                       # R2-4: value < 1 never gets here (0 took 0x834b06); -> stop
    0x834B26: {0x834B06},                       # R2-4: value 0 at tick > 50 -> stop
    0x834C98: {0x834C92},                       # R2-5: value < 1 never gets here (0 took 0x834c8e); -> stop
    0x82A632: {0x82A5C8},                       # R2-18: type-06 not-worn path (0x835990 = 0) -> value 0
    0x84415C: {0x840400},                       # R2-19: the stress formula's one BL caller
    0x844ACC: {0x844CB8},                       # T2-2: the generator's one BL caller (sleep_fill_minutes)
    HOOK_SITE: set(),
}
INTERIOR_FALSE = {}                             # line address -> {source}: reviewed false hits inside a line
# Ranges a changed line makes unreachable: (lo, hi) -> (item, {allowed sources}); sources are only reviewed false hits
DEAD = {
    (0x82A2D4, 0x82A2E2): ("T1-6c", set()),
    (0x8357AA, 0x8357B0): ("T1-6a", set()),                # remap code after `b 0x8357da` (rev2b: 2-byte line again)
    (0x8357B6, 0x8357B8): ("T1-6a", set()),                # its last 2 bytes after the rev2b routine (table at 0x8357b8 kept)
    (0x83439A, 0x8343A0): ("R2-2", set()),
    (0x83B068, 0x83B078): ("R2-3 C10", set()), (0x83B082, 0x83B092): ("R2-3 C11", set()),
    (0x83AF4C, 0x83AF5C): ("R2-3 C12", set()), (0x83AF1A, 0x83AF32): ("R2-3 C13", set()),
    (0x83AF72, 0x83AF88): ("R2-3 C14", set()), (0x83AFD4, 0x83AFDA): ("R2-3 C15", set()),   # 0x83afa4-0x83afd3 = R2-2 count (rev2b), reset clear and T1-6a join clear (rev2c)
    (0x83B02C, 0x83B03C): ("R2-3 C16", set()),
    (0x834B14, 0x834B1E): ("R2-4", set()), (0x834B2A, 0x834B36): ("R2-4", set()),
    (0x834C9C, 0x834CA6): ("R2-5", set()), (0x834CB6, 0x834CC0): ("R2-5", set()),
    (0x8348AC, 0x8348B2): ("R2-7", set()), (0x8348DE, 0x8348E4): ("R2-7", set()),
    (0x83490A, 0x834910): ("R2-7", set()),
    (0x8349AC, 0x8349B4): ("R2-8", set()), (0x8349E2, 0x8349EA): ("R2-8", set()),
    (0x8349F4, 0x8349FA): ("R2-8", set()),
    (0x834DB6, 0x834DC4): ("R2-9", set()),
    (0x82A230, 0x82A240): ("R2-11/R2-12", set()),
    (0x82A28E, 0x82A2A2): ("R2-13", set()), (0x82A2AE, 0x82A2B8): ("R2-13", set()),
    (0x82A3CE, 0x82A3DE): ("R2-14", set()),
    (0x82A4B0, 0x82A4C4): ("R2-15", {0x82A568}),          # 0x82a568: second half of `bl` at 0x82a566 (not a branch)
    (0x82A4D0, 0x82A4E4): ("R2-15", set()),
    (0x82A574, 0x82A57A): ("R2-18", set()), (0x82A604, 0x82A60A): ("R2-18", set()),
    (0x82A63C, 0x82A642): ("R2-18", set()), (0x82A6E6, 0x82A6EC): ("R2-18", set()),
    (0x82B274, 0x82B2A8): ("R2-17", {0x82B346}),          # 0x82b346: second half of `bl 0x13694` at 0x82b344
}
DEAD_FULL = {(0x844AD8, 0x844BE8): ("T2-2", set())}     # the rest of the random-stage generator (to its pool)
FALSE_HALF_BL = {0x82A568: 0x82A566, 0x82B346: 0x82B344}  # false hit -> the BL whose second half it is


class BuildError(Exception):
    pass


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fo(a):
    return a - BASE + WRAP


def in_flash_sha(img_bytes):
    """sha256 of what ringread.py phase A expects in flash: file[0x50:] with ctrl_flag bit 7 (not_ready) cleared."""
    body = bytearray(img_bytes[WRAP:])
    body[2] &= ~0x80 & 0xFF
    return sha(bytes(body))


def _cs():
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    md.detail = True
    return md


def dis(b, a, n):
    return [f"{i.mnemonic} {i.op_str}".strip() for i in _cs().disasm(b[fo(a):fo(a) + n], a)]


# ------------------------------------------------------------------------------------------------ inputs / items
def item_set(variant, drop=()):
    return [i for i, _, _, t, _ in ITEMS if t == 1 or (variant == "full" and i not in drop)]


def item_path(item):
    for i, folder, name, _, _ in ITEMS:
        if i == item:
            return os.path.join(folder, name)
    raise KeyError(item)


def stub_source(keepalive=True):
    with open(STUB_SRC, encoding="utf-8") as f:
        lines = f.read().split("\n")
    b = [k for k, ln in enumerate(lines) if ln.startswith("@ KEEPALIVE-BEGIN")]
    e = [k for k, ln in enumerate(lines) if ln.startswith("@ KEEPALIVE-END")]
    if len(b) != 1 or len(e) != 1 or not b[0] < e[0]:
        raise BuildError("v1_cmd69_gate.s needs exactly one KEEPALIVE-BEGIN / KEEPALIVE-END marker pair")
    block = [ln.split("@")[0].strip() for ln in lines[b[0] + 1:e[0]]]
    block = [x for x in block if x]
    want = ["ldrb    r2, [r0, #2]", "cmp     r2, #0x03", "beq     gate_out"]
    if [re.sub(r"\s+", " ", x) for x in block] != [re.sub(r"\s+", " ", x) for x in want]:
        raise BuildError(f"the KEEPALIVE block is not exactly {want}: {block}")
    if keepalive:
        return "\n".join(lines)
    return "\n".join(lines[:b[0] + 1] + lines[e[0]:])


def assemble_stub(keepalive=True, base=STUB_BASE):
    """The stub's code, plus (review fix E1/F1) one `nop` (00 bf) after the last instruction when the code length is
    2 mod 4, so that the payload length stays a multiple of 4 like every image installed before. The pad follows the
    unconditional `pop {r4, pc}` and nothing branches to it (verify_stub checks both)."""
    code, syms, listing = thumbasm.assemble_listing(stub_source(keepalive), base)
    if len(code) % 2:
        raise BuildError(f"stub length {len(code)} is odd")
    pad = STUB_PAD if len(code) % 4 else b""
    return {"blob": code + pad, "code_len": len(code), "pad": pad, "syms": syms, "listing": listing, "base": base,
            "keepalive": keepalive}


def hook_line(stub):
    """The generated T1-10 hook line (where, old, new, src) from the "#hook" directive of the T1-10 file."""
    path = item_path("T1-10")
    hooks, reqs = [], []
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if line.startswith("#hook"):
                m = HOOK_RE.match(line)
                if not m:
                    raise BuildError(f"malformed #hook line {ln}: {line}")
                hooks.append((int(m.group(1), 0), bytes.fromhex(m.group(2)), m.group(3)))
            elif line.startswith("#requires-append"):
                m = REQ_RE.match(line)
                if not m:
                    raise BuildError(f"malformed #requires-append line {ln}: {line}")
                reqs.append((m.group(1), int(m.group(2), 0)))
    if hooks != [(HOOK_SITE, HOOK_OLD, "v1_cmd69_gate")] or reqs != [("v1_cmd69_gate.s", stub["base"])]:
        raise BuildError(f"T1-10 directives are {hooks} / {reqs}, expected one #hook {HOOK_SITE:#x} -> bl v1_cmd69_gate "
                         f"and #requires-append v1_cmd69_gate.s at {stub['base']:#x}")
    if fwbuild.parse_patch_file(path):
        raise BuildError("the T1-10 file must have no active line")
    target = stub["syms"]["v1_cmd69_gate"]
    return (hex(HOOK_SITE), HOOK_OLD, fwbuild.bl_encode(HOOK_SITE, target), "v1-t1-10-cmd69-gate.patch (#hook, generated)")


def compose(items, stub):
    pats, per_item = [], {}
    for item, folder, name, tier, drafts in ITEMS:
        if item not in items:
            continue
        lines = fwbuild.parse_patch_file(os.path.join(folder, name))
        if item == "T1-10":
            lines = [hook_line(stub)]
        per_item[item] = lines
        pats += lines
    return pats, per_item


def withdrawn_lines():
    """[(file, where, old, new)] of every active line in patches/v1/withdrawn/*.patch."""
    out = []
    if os.path.isdir(WITHDRAWN_DIR):
        for name in sorted(os.listdir(WITHDRAWN_DIR)):
            if name.endswith(".patch"):
                for where, old, new, src in fwbuild.parse_patch_file(os.path.join(WITHDRAWN_DIR, name)):
                    out.append((name, int(where, 0), old, new))
    return out


# ------------------------------------------------------------------------------------------------ stub checks
V6M_BAD16 = build_h1.V6M_BAD16


def verify_stub(stub):
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    blob, syms, listing, base = stub["blob"], stub["syms"], stub["listing"], stub["base"]
    md = _cs()
    insns = [r for r in listing if r[4] == "insn"]
    lits = [r for r in listing if r[4] == "literal"]
    ok(not lits and insns and insns[0][0] == base and syms.get("v1_cmd69_gate") == base,
       f"stub: entry v1_cmd69_gate = first byte {base:#x}; no literal pool ({len(blob)} bytes)")
    code = blob[:stub["code_len"]]
    if stub["keepalive"]:
        ok(code == STUB_DOC, f"stub: the {len(code)} assembled code bytes equal rev2-sites §6's listing "
                             f"({len(STUB_DOC)} B)")
    ok(blob[len(code):] == stub["pad"] and stub["pad"] in (b"", STUB_PAD) and len(blob) % 4 == 0,
       f"stub: {len(code)} code bytes + pad {stub['pad'].hex() or 'none'} = {len(blob)} B, a multiple of 4 "
       f"(review fix E1/F1)")
    sweep = list(md.disasm(blob, base))
    ok(sum(i.size for i in sweep) == len(blob), f"stub: linear capstone sweep decodes all {len(blob)} bytes "
                                               f"({len(sweep)} instructions)")
    bad_v6, bad_mn, bad_rt = [], [], []
    for addr, b, ln, text, kind in insns:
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
        try:
            rb, _ = thumbasm.assemble(f"{i.mnemonic} {i.op_str}".strip(), addr)
        except thumbasm.AsmError as e:
            rb = str(e).encode()
        if rb != b:
            bad_rt.append((hex(addr), i.mnemonic, i.op_str))
    ok(not bad_v6, f"stub: all {len(insns)} instructions are ARMv6-M, 16-bit except BL {bad_v6}")
    ok(not bad_mn, f"stub: capstone decodes every instruction to the source mnemonic {bad_mn}")
    ok(not bad_rt, f"stub: capstone's text of every instruction re-assembles (thumbasm) to the same bytes {bad_rt}")
    bl_t, br_bad, odd, loads, stores, writes = {}, [], [], [], [], set()
    for i in sweep:
        m = i.mnemonic
        if m == "bl":
            bl_t.setdefault(int(i.op_str.lstrip("#"), 16), []).append(i.address)
        elif m.startswith("b") and m not in ("bic", "bics", "bkpt", "bx", "blx"):
            t = int(i.op_str.lstrip("#"), 16)
            if not (i.address < t < base + len(blob)):
                br_bad.append((hex(i.address), m, hex(t)))
        if m in ("bx", "blx", "svc", "bkpt", "udf", "cpsid", "cpsie", "msr", "mrs", "ldm", "stm", "wfi", "wfe") \
                or (m == "mov" and i.op_str.startswith("pc")):
            odd.append((hex(i.address), m, i.op_str))
        if m.startswith("ldr"):
            loads.append(f"{m} {i.op_str}")
        if m.startswith("str"):
            stores.append(f"{m} {i.op_str}")
        if m not in ("push", "pop"):
            _, w = i.regs_access()
            writes |= {i.reg_name(r) for r in w}
    ok(sorted(bl_t) == sorted([CMD69, HR_CLOSE]) and all(len(v) == 1 for v in bl_t.values()),
       "stub: exactly two BLs, to cmd_69_measure_start 0x82b2a8 and hr_close 0x833f5e: "
       + ", ".join(f"{t:#x} <- {[hex(x) for x in v]}" for t, v in sorted(bl_t.items())))
    ok(not br_bad, f"stub: every B / Bcc lands forward inside the stub {br_bad}")
    if stub["pad"]:
        pad_a = base + stub["code_len"]
        to_pad = [hex(i.address) for i in sweep if i.mnemonic.startswith("b") and i.mnemonic not in ("bic", "bics",
                  "bkpt", "bx", "blx") and int(i.op_str.lstrip("#"), 16) == pad_a]
        prev = [f"{i.mnemonic} {i.op_str}" for i in sweep if i.address + i.size == pad_a]
        last = [f"{i.mnemonic} {i.op_str}".strip() for i in sweep if i.address == pad_a]
        ok(prev == ["pop {r4, pc}"] and last == ["nop"] and not to_pad,
           f"stub pad at {pad_a:#x}: `{last}` after the unconditional `{prev}`; no branch targets it {to_pad} "
           f"(unreachable)")
    ok(not odd, f"stub: no bx, blx, mov pc, svc, bkpt, udf, cps, msr, mrs, ldm, stm, wfi, wfe (no loop, no wait) {odd}")
    want_loads = ["ldrb r1, [r0, #1]"] + (["ldrb r2, [r0, #2]"] if stub["keepalive"] else []) + ["ldrb r2, [r3, #7]"]
    want_stores = ["strb r1, [r2]", "strb r2, [r3, #5]"]
    ok(loads == want_loads and stores == want_stores,
       f"stub: loads only {want_loads} (frame bytes 1-2, the running type S+7), stores only {want_stores} "
       f"(0x20c0b0, S+5; the walk below proves the addresses): loads {loads}, stores {stores}")
    ok(writes <= {"r0", "r1", "r2", "r3", "r12", "lr", "sp", "pc", "cpsr"},
       f"stub: outside push/pop it writes only r0-r3, sp (add sp), lr/r12 (BL) and the flags; r4-r11 never: "
       f"{sorted(writes)}")
    first = f"{sweep[0].mnemonic} {sweep[0].op_str}"
    k = next(n for n, i in enumerate(sweep) if i.mnemonic == "bl" and int(i.op_str.lstrip("#"), 16) == CMD69)
    around = [f"{sweep[n].mnemonic} {sweep[n].op_str}" for n in (k - 1, k + 1)]
    ok(first == "push {r0, r1, r2, r3, r4, lr}" and around == ["pop {r0, r1, r2, r3}", "pop {r4, pc}"],
       f"stub: first instruction `{first}`; the pass-through call is `pop {{r0, r1, r2, r3}}; bl 0x82b2a8; "
       f"pop {{r4, pc}}`: {around}")
    res += path_walk(stub, sweep)
    return res


WALK_B2 = (0x00, 0x01, 0x02, 0x03, 0x04, 0xFF)
WALK_RT = (0x00, 0x01, 0x03, 0x06, 0x0C, 0x0E)


def walk_expect(t, b2, rt, keepalive):
    """The specified outcome (doc 20 T1-10 rev 2) as (stores, calls): calls = [(target, r0..r3 at the call)]."""
    if keepalive and b2 == 0x03 and t not in (0x06, 0x0D, 0x0E):
        return (), ()
    stores = ((SPO2_BYTE, 0),) if t == 0x03 else ((S_ADDR + 5, 0),) if t == 0x06 else ()
    calls = (((HR_CLOSE, 0x1300),) if rt == 0x0C else ()) + ((CMD69, ("in_r0", "in_r1", "in_r2", "in_r3")),)
    return stores, calls


def path_walk(stub, sweep):
    """Symbolic walk over the stub's own decoded instructions (not an emulator): registers hold either an entry
    value, a known constant, a frame byte or 'clobbered'; memory reads are the frame bytes and the running type
    S+7. For every type x byte 2 x running type it records the stores and the calls and checks them against the
    specification (walk_expect)."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    by = {i.address: i for i in sweep}
    end = stub["base"] + len(stub["blob"])
    bad, mism, n = [], [], 0
    for t in range(256):
        for b2 in WALK_B2:
            for rt in WALK_RT:
                n += 1
                regs = {f"r{k}": f"in_r{k}" for k in range(5)}
                regs["lr"] = "ret"
                sp, stack, flags, calls, stores, pc, steps, out = 0, {}, None, [], [], stub["base"], 0, None
                while True:
                    steps += 1
                    if steps > 80 or pc not in by:
                        bad.append((t, b2, rt, f"left the stub or no end at {pc:#x}"))
                        break
                    i = by[pc]
                    m, op = i.mnemonic, i.op_str
                    ops = [x.strip() for x in op.replace("[", "").replace("]", "").split(",")] if op else []
                    nxt = pc + i.size
                    imm = lambda s: int(s.strip().lstrip("#"), 0)
                    if m == "push":
                        rl = [x.strip() for x in op.strip("{}").split(",")]
                        for k, r in enumerate(rl):
                            stack[sp - 4 * len(rl) + 4 * k] = regs[r]
                        sp -= 4 * len(rl)
                    elif m == "pop":
                        rl = [x.strip() for x in op.strip("{}").split(",")]
                        for k, r in enumerate(rl):
                            v = stack.get(sp + 4 * k)
                            if r == "pc":
                                out = ("ret", v, sp + 4 * len(rl))
                            else:
                                regs[r] = v
                        sp += 4 * len(rl)
                        if out:
                            break
                    elif m == "ldrb":
                        rd, rb = ops[0], ops[1]
                        off = imm(ops[2]) if len(ops) > 2 else 0
                        if rb == "r0" and regs["r0"] == "in_r0" and off in (1, 2):
                            regs[rd] = t if off == 1 else b2
                        elif rb == "r3" and regs["r3"] == S_ADDR and off == 7:
                            regs[rd] = rt
                        else:
                            bad.append((t, b2, rt, f"load the walk does not model at {pc:#x}: {m} {op} "
                                                   f"({rb} = {regs.get(rb)})"))
                            break
                    elif m == "strb":
                        rs, rb = ops[0], ops[1]
                        off = imm(ops[2]) if len(ops) > 2 else 0
                        if not isinstance(regs[rb], int) or not isinstance(regs[rs], int):
                            bad.append((t, b2, rt, f"store through / of an unknown value at {pc:#x}"))
                            break
                        stores.append((regs[rb] + off, regs[rs] & 0xFF))
                    elif m == "movs":
                        regs[ops[0]] = imm(ops[1])
                    elif m == "lsls":
                        regs[ops[0]] = (regs[ops[1]] << imm(ops[2])) & 0xFFFFFFFF if isinstance(regs[ops[1]], int) \
                            else "unknown"
                    elif m == "adds" and len(ops) == 2:
                        regs[ops[0]] = (regs[ops[0]] + imm(ops[1])) & 0xFFFFFFFF if isinstance(regs[ops[0]], int) \
                            else "unknown"
                    elif m == "cmp":
                        if not isinstance(regs[ops[0]], int):
                            bad.append((t, b2, rt, f"cmp of an unknown value at {pc:#x}"))
                            break
                        flags = regs[ops[0]] == imm(ops[1])
                    elif m in ("beq", "bne"):
                        if (m == "beq") == flags:
                            nxt = int(op.lstrip("#"), 16)
                    elif m == "b":
                        nxt = int(op.lstrip("#"), 16)
                    elif m == "bl":
                        tgt = int(op.lstrip("#"), 16)
                        args = regs["r0"] if tgt == HR_CLOSE else tuple(regs[f"r{k}"] for k in range(4))
                        calls.append((tgt, args, sp))
                        for r in ("r0", "r1", "r2", "r3"):
                            regs[r] = "clobbered"
                        regs["lr"] = "stub"
                    elif m == "add" and op.startswith("sp, #"):
                        sp += imm(op.split(",")[1])
                    else:
                        bad.append((t, b2, rt, f"instruction the walk does not model: {m} {op}"))
                        break
                    pc = nxt
                    if not stub["base"] <= pc < end:
                        bad.append((t, b2, rt, f"fell out of the stub at {pc:#x}"))
                        break
                if out is None:
                    continue
                _, retv, sp_end = out
                if retv != "ret" or sp_end != 0 or regs["r4"] != "in_r4":
                    bad.append((t, b2, rt, f"return: pc={retv}, sp {sp_end:+d}, r4={regs['r4']}"))
                if any(c[2] % 8 for c in calls):
                    bad.append((t, b2, rt, f"call with sp {[c[2] for c in calls]} (not a multiple of 8)"))
                got = (tuple(stores), tuple((c[0], c[1]) for c in calls))
                want = walk_expect(t, b2, rt, stub["keepalive"])
                if got != want:
                    mism.append((hex(t), hex(b2), hex(rt), got, want))
    ok(not bad, f"stub walk: every one of {n} (type, byte 2, running type) paths returns with pc = the caller's lr, sp "
                f"balanced, r4 unchanged, sp a multiple of 8 at each call, every load and store at a known address "
                f"{bad[:3]}")
    kd = "ignored (no call, no store)" if stub["keepalive"] else "passed (keep-alive part (b) dropped)"
    ok(not mism, f"stub walk: byte 2 = 03 for types other than 06/0d/0e is {kd}; otherwise 69 03 stores 0 at "
                 f"0x20c0b0, 69 06 stores 0 at S+5 0x209d39, a running 0c gets hr_close(0x1300), and every frame "
                 f"reaches 0x82b2a8 exactly once with r0-r3 = their entry values; no other store, call or reply "
                 f"{mism[:3]}")
    return res


def dispatcher_context(img):
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    a = dis(img, 0x82BA86, 2) + dis(img, 0x82BA8C, 2)
    p = dis(img, 0x82B9B2, 2)
    ok(a == ["mov r0, r4", "b #0x82b9b2"] and p == ["pop {r4, pc}"],
       f"dispatcher around the hook: 0x82ba86 `{a[0]}`, 0x82ba8c `{a[1]}`, 0x82b9b2 `{p[0]}`: after the call it "
       f"needs only r4 and sp, which the stub keeps (r4 callee-saved, sp balanced)")
    e = dis(img, 0x82B8A4, 4)
    ok(e == ["push {r4, lr}", "mov r4, r0"],
       f"dispatcher 0x82b8a4 entry `{e}`: r4 = the frame, r0 = r4 at 0x82ba86")
    return res


def cmd69_inputs(h1):
    """Register inputs of cmd_69_measure_start 0x82b2a8 on h1, over every path of its own code (both sides of every
    conditional branch). Returns (own, at_calls): own = the registers among r1-r3 / r12 that its own instructions read
    before writing them; at_calls = {call site: registers among r1-r3 still holding their entry values there}.
    Informational: the stub passes r0-r3 exactly as at entry."""
    md = _cs()
    own, at_calls = set(), {}
    work, seen = [(CMD69, frozenset())], set()
    while work:
        pc, defined = work.pop()
        while True:
            if (pc, defined) in seen:
                break
            seen.add((pc, defined))
            o = fo(pc)
            i = next(md.disasm(h1[o:o + 4], pc), None)
            if i is None:
                break
            r, w = i.regs_access()
            if i.mnemonic == "bl":
                und = {"r1", "r2", "r3"} - defined
                if und:
                    at_calls.setdefault(pc, set()).update(und)
            else:
                own |= ({i.reg_name(x) for x in r} & {"r1", "r2", "r3", "r12"}) - defined
                defined = defined | ({i.reg_name(x) for x in w} & {"r1", "r2", "r3", "r12"})
            m = i.mnemonic
            if (m == "pop" and "pc" in i.op_str) or m == "bx":
                break
            if m.startswith("b") and m not in ("bl", "blx", "bx", "bic", "bics", "bkpt"):
                work.append((int(i.op_str.lstrip("#"), 16), defined))
                if m == "b":
                    break
            pc += i.size
    return own, at_calls


# ------------------------------------------------------------------------------------------------ reference scan
def ref_scan(img):
    """[(source, target, kind)] over the whole payload: every halfword that decodes as a 16-bit B / Bcc or (with the
    next one) a BL / B.W, every PC-relative LDR (its word address), every 4-aligned word that points into the payload
    (code pointer, low bit ignored), and every __ARM_common_switch8 table entry (source = the BL to the helper).
    Data can look like a branch, so every hit in a protected range must be reviewed."""
    end = branchcheck.payload_end(img)
    refs = []
    for a in range(0x826400, end - 1, 2):
        pc = branchcheck.run_pc(a)
        for f in (branchcheck.narrow, branchcheck.wide):
            r = f(img, fo(a), pc)
            if r:
                refs.append((a, r[0], r[1]))
                if f is branchcheck.wide and r[1] == "bl" and r[0] == SWITCH8 and fo(a) + 5 < len(img):
                    tbl = a + 4
                    cnt = img[fo(tbl)]
                    for k in range(cnt + 1):
                        refs.append((a, tbl + 2 * img[fo(tbl) + 1 + k], "switch8"))
        h = struct.unpack_from("<H", img, fo(a))[0]
        if h & 0xF800 == 0x4800:
            refs.append((a, ((pc + 4) & ~3) + 4 * (h & 0xFF), "ldr-pc"))
        if a % 4 == 0 and a + 4 <= end:
            w = struct.unpack_from("<I", img, fo(a))[0]
            if BASE <= (w & ~1) < end:
                refs.append((a, w & ~1, "word"))
    return refs


def check_refs(img, items, pats, stub, refs):
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    by_t = {}
    for s, t, k in refs:
        by_t.setdefault(t, []).append((s, k))
    lines = sorted({(int(p[0], 0), int(p[0], 0) + len(p[1])) for p in pats})
    lines.append((STUB_BASE, STUB_BASE + len(stub["blob"])))
    bad_first, bad_int, shown = [], [], []
    for lo, hi in lines:
        first = {s for s, k in by_t.get(lo, []) if not lo <= s < hi}
        inner = {s for t in range(lo + 1, hi) for s, k in by_t.get(t, []) if not lo <= s < hi}
        want_first = {HOOK_SITE} if lo == STUB_BASE else LINE_FIRST.get(lo, set())
        if first != want_first:
            bad_first.append((hex(lo), sorted(hex(s) for s in first), sorted(hex(s) for s in want_first)))
        if inner != INTERIOR_FALSE.get(lo, set()):
            bad_int.append((hex(lo), sorted(hex(s) for s in inner)))
        if first:
            shown.append(f"{lo:#x} <- {sorted(hex(s) for s in first)}")
    ok(not bad_first, f"refs: the first byte of each of the {len(lines)} changed ranges (lines + stub) is reached only "
                      f"from the reviewed sources ({'; '.join(shown)}) {bad_first[:4]}")
    ok(not bad_int, f"refs: no branch, BL, LDR, literal word or switch8 entry lands inside any changed range "
                    f"{bad_int[:4]}")
    table = dict(DEAD)
    if "T2-2" in items:
        table.update(DEAD_FULL)
    bad_dead, fh = [], []
    for (lo, hi), (item, allowed) in sorted(table.items()):
        src = {s for t in range(lo, hi) for s, k in by_t.get(t, []) if not lo <= s < hi}
        if src != allowed:
            bad_dead.append((item, hex(lo), hex(hi), sorted(hex(s) for s in src)))
        for s in allowed:
            fh.append(s)
    halves = all((branchcheck.wide(img, fo(FALSE_HALF_BL[s]), FALSE_HALF_BL[s]) or (0, ""))[1] == "bl"
                 and FALSE_HALF_BL[s] + 2 == s for s in fh)
    ok(not bad_dead and halves,
       f"refs: the {len(table)} bypassed ranges are entered from nowhere (the only hits are "
       f"{sorted(hex(s) for s in fh)}, each the second half of a BL {[hex(FALSE_HALF_BL[s]) for s in sorted(fh)]}, "
       f"not a branch) {bad_dead[:4]}")
    return res


def update_ranges(h1):
    """pathcheck's update-path direct reach on h1, as (lo, hi, root) extents."""
    g = pathcheck.Graph(h1[WRAP:])
    r = g.reach(pathcheck.UPDATE, False)
    return g, sorted((g.extent(f)[0], g.extent(f)[1], root) for f, root in r.items())


def run_pathcheck(h1_path, files):
    p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "pathcheck.py"), h1_path] + files,
                       capture_output=True, text=True, timeout=600)
    return p.returncode, p.stdout + p.stderr


def callers(img, t):
    b = img[WRAP:]
    return [a for a in range(BASE, BASE + len(b) - 3, 2) if pathcheck.bl_at(b, a) == t]


def build(fw, h1, variant_name, drop=(), keepalive=True, h1_path=H1_DEFAULT, deep=True):
    """In-memory build. Returns a dict with the image and the checks. deep=False skips pathcheck (subprocess) and the
    fwbuild-CLI comparison (used for the second, reproducibility build)."""
    if sha(fw) != VENDOR_SHA:
        raise BuildError("FW is not the vendor RT09CR2_3.00.03_260929 image (sha256 mismatch)")
    if sha(h1) != H1_SHA:
        raise BuildError(f"H1 is not the h1 image 4d8cf779... (sha256 {sha(h1)})")
    if variant_name not in ("tier1", "full"):
        raise BuildError("variant must be tier1 or full")
    bad_drop = [d for d in drop if d not in TIER2]
    if bad_drop or (drop and variant_name != "full"):
        raise BuildError(f"--drop takes Tier 2 items ({TIER2}) and only with --full: {list(drop)}")
    checks = []
    ok = lambda c, m: checks.append((bool(c), m))
    # 1. h1 recomposed from build_h1's own components
    rec = build_h1.build(fw, "h1")["image"]
    ok(rec == h1, f"h1 recomposed in memory with build_h1.py's own components is byte-identical to the h1 file "
                  f"(sha256 {sha(rec)[:12]}..., {len(rec)} B)")
    if rec != h1:
        raise BuildError("h1 recomposition differs from the h1 file")
    img0 = Image(h1)
    if build_h1.append_addr(img0) != STUB_BASE:
        raise BuildError(f"h1 append address {build_h1.append_addr(img0):#x} != {STUB_BASE:#x}")
    ok(True, f"first free address after h1's blobs (rx 0x847e0c, guard 0x847e78..0x847f20) = {STUB_BASE:#x}")
    items = item_set(variant_name, drop)
    stub = assemble_stub(keepalive)
    pats, per_item = compose(items, stub)
    # 2. copies of drafts; line counts; shared bytes
    for item, folder, name, tier, drafts in ITEMS:
        if item not in items:
            continue
        mine = {(int(p[0], 0), p[1], p[2]) for p in per_item[item]}
        for d in drafts:
            dl = {(int(p[0], 0), p[1], p[2]) for p in fwbuild.parse_patch_file(os.path.join(DRAFTS, d))}
            ok(dl <= mine, f"{item}: every active line of drafts/{d} appears byte-identical in {name} "
                           f"({len(dl)} line(s))")
    n_r2 = sum(len(v) for k, v in per_item.items() if k.startswith("R2-"))
    n_r2_items = sorted((k for k in per_item if k.startswith("R2-")), key=lambda s: int(s[3:]))
    ok(n_r2 == R2_LINES and n_r2_items == [f"R2-{k}" for k in range(1, 21)],
       f"revision 2: {len(n_r2_items)} R2 items (R2-1 .. R2-20), {n_r2} lines (doc 20 §2.0: 72 + R2-2's 4 count and 3 reset-clear lines)")
    owner, clash = {}, []
    for p in pats:
        a = int(p[0], 0)
        for k in range(len(p[1])):
            if a + k in owner:
                clash.append((hex(a + k), owner[a + k], p[3]))
            owner[a + k] = p[3]
    ok(not clash, f"no two applied lines touch the same byte ({len(pats)} lines, {len(owner)} bytes) {clash[:4]}")
    active_bl = []
    for item, folder, name, tier, drafts in ITEMS:
        for where, old, new, src in fwbuild.parse_patch_file(os.path.join(folder, name)):
            a = int(where, 0)
            for k in range(0, len(new) - 3, 2):
                t = fwbuild.bl_decode(a + k, new[k:k + 4])
                if t is not None and t >= STUB_BASE:
                    active_bl.append((src, hex(a + k), hex(t)))
    ok(not active_bl, f"no active line of any patch file is a BL into appended code (the hook is a '#hook' directive "
                      f"only) {active_bl}")
    # 3. apply + append
    img, log = fwbuild.apply_patches(img0, pats)
    if build_h1.append_addr(img) != STUB_BASE:
        raise BuildError("patching changed the payload length")
    if (-len(img.payload)) % 4:
        raise BuildError("h1 payload is not 4-aligned")
    img.payload += stub["blob"]
    img.recompute()
    out = img.build()
    # 4. decode of every changed line, data words, literals, kept neighbours
    bad = []
    for where, old, new, src in pats:
        a = int(where, 0)
        if a in DATA_LINES:
            if new != DATA_LINES[a] or out[fo(a):fo(a) + 8] != TAG + b"\0\0":
                bad.append((hex(a), new))
            continue
        if a in DATA_WORDS:
            if len(new) != 4 or struct.unpack_from("<I", out, fo(a))[0] != DATA_WORDS[a]:
                bad.append((hex(a), new.hex()))
            continue
        want = [f"bl #{stub['syms']['v1_cmd69_gate']:#x}"] if a == HOOK_SITE else DECODE.get(a)
        got = dis(out, a, len(new))
        if want is None or got != want or sum(i.size for i in _cs().disasm(out[fo(a):fo(a) + len(new)], a)) != len(new):
            bad.append((hex(a), got, want))
    known = set(DECODE) | set(DATA_LINES) | set(DATA_WORDS) | {HOOK_SITE}
    ok(not bad and known >= {int(p[0], 0) for p in pats},
       f"every changed line decodes (capstone) to the intended instructions / text / data word, {len(pats)} lines "
       f"{bad[:3]}")
    lit = {a: struct.unpack_from("<I", out, fo(a))[0] for a in LITERAL_CHECK}
    ok(lit == LITERAL_CHECK and lit == {a: struct.unpack_from("<I", h1, fo(a))[0] for a in LITERAL_CHECK},
       f"literals the changed code loads are h1's words: {[(hex(a), hex(v)) for a, v in lit.items()]}")
    r1 = SPO2_BYTE - ((0x3B << 8) + 0x48)
    ok(r1 == 0x208568 and r1 % 4 == 0 and dis(out, 0x83437A, 2) == ["ldr r4, [pc, #0x1c8]"],
       f"R2-2: r4 = [0x834544] = 0x20c0b0 at 0x83437a; 0x8343c4's word store goes to 0x20c0b0 - 0x3b48 = {r1:#x} "
       f"(ctx+0x18, 4-aligned)")
    md = _cs()
    kept_bad = []
    for a, w in KEEP.items():
        n = sum(i.size for i in list(md.disasm(h1[fo(a):fo(a) + 16], a))[:len(w)]) if w else 4
        if out[fo(a):fo(a) + n] != h1[fo(a):fo(a) + n]:
            kept_bad.append((hex(a), "bytes differ from h1"))
        elif w:
            got = [f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(out[fo(a):fo(a) + 16], a)][:len(w)]
            if got != w:
                kept_bad.append((hex(a), got))
    ok(not kept_bad, f"the h1 instructions the changed code relies on are unchanged: 0x8343d2 `pop {{r4, pc}}`, "
                     f"0x834d64 `push {{r4, r5, r6, lr}}`, 0x82a4e8 / 0x82a4f2 the checksum / send BLs R2-15 copies, "
                     f"0x84418e `pop {{r4, pc}}`, 0x82b406 / 0x82b422 the duration stores, the R2-8 targets 0x8349a2 / "
                     f"0x8349fa, the pool-word readers 0x82b1d8 / 0x82b1de {kept_bad}")
    checks += rev2b_checks(out, h1)
    checks += rev2c_checks(out, h1)
    ok(0x1721 + 0x4F == 6000, "R2-17: 0x1721 + 0x4f = 6000, the value 0x82f52e got before (0x1701 + 0x6f)")
    slots = [out[fo(a):fo(a) + 8] for a in SLOTS]
    full_s = [out[0x10:0x10 + 23], out[fo(0x8273D0):fo(0x8273D0) + 23]]
    ok(all(s == TAG + b"\0\0" for s in slots) and all(s == FULL_TEXT + b"\0" for s in full_s),
       f"version: slots {[hex(a) for a in SLOTS]} read {TAG.decode()} + 2 NUL; the full strings at file 0x10 and flash "
       f"0x8273d0 still read {FULL_TEXT.decode()} (22 chars + NUL)")
    # withdrawn items and "nothing switched off"
    wl = withdrawn_lines()
    w_in = [(f, hex(a)) for f, a, old, new in wl if out[fo(a):fo(a) + len(new)] == new]
    ok(wl and not w_in, f"no line of the {len({f for f, *_ in wl})} withdrawn files ({len(wl)} lines: T1-3, T1-4, "
                        f"T1-5, T1-7) is in the image {w_in}")
    st_bad = [hex(s) for s, (bl_src, name) in STARTERS.items()
              if dis(out, s, 2) != ["push {r4, lr}"] or out[fo(s):fo(s) + 2] != h1[fo(s):fo(s) + 2]
              or pathcheck.bl_at(out[WRAP:], bl_src) != s]
    ok(not st_bad, f"nothing switched off: the automatic SpO2, HRV and stress starters (0x8343dc, 0x834ccc, 0x834b36) "
                   f"are h1's and still called by the scheduler BLs 0x827230, 0x827236, 0x827246 {st_bad}")
    # 5. stub
    checks += verify_stub(stub)
    checks += dispatcher_context(out)
    own, at_calls = cmd69_inputs(h1)
    ok(not own, f"cmd_69_measure_start 0x82b2a8: on every path its own instructions read none of r1-r3 / r12 before "
                f"writing them {sorted(own)}; entry r1-r3 are still live at {len(at_calls)} of its calls (callees not "
                f"analysed), so the stub restores r0-r3 exactly")
    # 6. image-level
    body_len = len(out) - WRAP
    lv = img.checks()
    ok(not [m for l, m in lv if l != "OK"], "fwbuild checks: every check OK (no FAIL, no WARN) "
       + str([m for l, m in lv if l != "OK"]))
    ok(body_len <= fwbuild.BODY_SAFE_MAX, f"body {body_len:#x} <= {fwbuild.BODY_SAFE_MAX:#x}")
    ok(len(img.payload) % 4 == 0 and img.hdr["payload_len"] % 4 == 0 and body_len % 4 == 0 and len(out) % 4 == 0,
       f"lengths are multiples of 4 like every image installed before (review fix E1/F1): payload_len "
       f"{img.hdr['payload_len']:#x}, body {body_len:#x}, file {len(out)} B")
    ok(BASE + body_len < APP_LIMIT, f"app ends at {BASE + body_len:#x} < {APP_LIMIT:#x}")
    ok(img.hdr["ctrl_flag"] == 0x0981 and img.hdr["image_id"] == 0x2793 and img.hdr["image_base"] == 0x826000,
       f"ctrl_flag {img.hdr['ctrl_flag']:#06x}, image id {img.hdr['image_id']:#06x}, image base "
       f"{img.hdr['image_base']:#x} (0x0981, 0x2793, 0x826000)")
    ok(out[fo(SYSINIT[0]):fo(SYSINIT[1])] == h1[fo(SYSINIT[0]):fo(SYSINIT[1])] == fw[fo(SYSINIT[0]):fo(SYSINIT[1])],
       f"SystemInit {SYSINIT[0]:#x}-{SYSINIT[1]:#x} identical to h1 and vendor")
    patched = set()
    for off, old, new, src in log:
        patched |= {off + k for k in range(len(old)) if old[k] != new[k]}
    fields = set(range(0x04, 0x10)) | set(range(WRAP + 0x08, WRAP + 0x0C)) | set(range(WRAP + 0x174, WRAP + 0x194))
    ch = {i for i in range(len(h1)) if h1[i] != out[i]}
    extra = ch - patched - fields
    ok(not extra and patched <= ch and out[len(h1):] == stub["blob"],
       f"vs h1: only the {len(patched)} patched bytes, the appended stub ({len(stub['blob'])} B at {STUB_BASE:#x}) and "
       f"the length/digest/sum32 header fields differ (unexplained: {sorted(hex(i) for i in extra)[:8]})")
    g, upd = update_ranges(h1)
    upd_changed = sorted(a for lo, hi, _ in upd for a in range(lo, hi) if out[fo(a)] != h1[fo(a)])
    blobs_same = out[fo(H1_BLOBS[0]):fo(H1_BLOBS[1])] == h1[fo(H1_BLOBS[0]):fo(H1_BLOBS[1])]
    ok(set(upd_changed) <= SLOT3_BYTES and blobs_same,
       f"update code identical to h1: the {len(upd)} function extents of pathcheck's update-path direct reach on h1 "
       f"({sum(hi - lo for lo, hi, _ in upd)} bytes) differ only in the T1-9 slot-3 data bytes "
       f"{[hex(a) for a in upd_changed]}, and h1's blobs {H1_BLOBS[0]:#x}-{H1_BLOBS[1]:#x} (rx bound + c0 guard) are "
       f"identical")
    refs = ref_scan(out)
    checks += check_refs(out, items, pats, stub, refs)
    pc_readers = sorted(s for s, t, k in refs if k == "ldr-pc" and t == 0x82B20C)
    ok(pc_readers == [0x82B1D8, 0x82B1DE], f"R2-17 pool word 0x82b20c is read only by {[hex(s) for s in pc_readers]} "
                                          f"(0x82b1d8, 0x82b1de)")
    body = out[WRAP:]
    stub_callers = [a for a in range(BASE, BASE + len(body) - 3, 2) if pathcheck.bl_at(body, a) == STUB_BASE]
    c69 = [a for a in range(BASE, BASE + len(body) - 3, 2) if pathcheck.bl_at(body, a) == CMD69]
    lit69 = [a for a in range(BASE, BASE + len(body) - 3, 4)
             if struct.unpack_from("<I", body, a - BASE)[0] in (CMD69, CMD69 | 1, STUB_BASE | 1)]
    in_stub = [a for a in c69 if STUB_BASE <= a < STUB_BASE + len(stub["blob"])]
    ok(stub_callers == [HOOK_SITE] and len(c69) == 1 and c69 == in_stub and not lit69,
       f"the stub's only caller is the hook BL {[hex(a) for a in stub_callers]}; cmd_69_measure_start's only caller is "
       f"the stub's BL {[hex(a) for a in c69]}; no literal points at either {[hex(a) for a in lit69]}")
    bc = branchcheck.problems(out, h1)
    bv = branchcheck.problems(out, fw)
    ok(not bc and not bv, f"branchcheck D+V against h1 and against vendor: no BL past the payload end "
                          f"{branchcheck.payload_end(out):#x}, every branch in a changed byte lands in ROM / RAM / app "
                          f"{[(hex(a), k, hex(t)) for a, k, t, _ in bc + bv]}")
    res = {"image": out, "img": img, "variant": variant_name, "items": items, "drop": list(drop),
           "keepalive": keepalive, "stub": stub, "patches": pats, "per_item": per_item, "log": log, "checks": checks,
           "refs": refs}
    if deep:
        rc, text = pathcheck_for(h1_path, res)
        res["pathcheck"] = text
        hits = [ln.strip() for ln in text.splitlines() if "NOT REVIEWED" in ln or "reviewed:" in ln]
        ok(rc == 0 and "RESULT: PASS" in text,
           "pathcheck.py on h1 with the variant's patch files and the T1-10 hook line: PASS with the existing KNOWN "
           "entries only (" + ("; ".join(hits) or "no direct hit") + ")")
        cli = fwbuild_cli(h1_path, res)
        ok(cli == out, "fwbuild's own CLI (`fwbuild.py build H1 --patch ... --append stub.bin`, temp files under "
                       "out/v1/) gives byte-identical output")
        res2 = build(fw, h1, variant_name, drop, keepalive, h1_path, deep=False)
        ok(res2["image"] == out, f"two builds byte-identical (sha256 {sha(out)})")
        ok(sha(out) not in SUPERSEDED, "the image is not one of the superseded revision-1 builds")
    return res



def rev2b_checks(out, h1):
    """Second fix round (out/v1/fix-log-rev2b.md): the SpO2 update count (R2-2) and the temperature word clear
    before the read (T1-6 a). Static: bytes and capstone."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    body = out[WRAP:]
    end = BASE + len(body)
    word = lambda a: struct.unpack_from("<I", out, fo(a))[0]
    md = _cs()
    # pool words and their PC-relative loaders
    loaders = {}
    for a in range(BASE, end - 1, 2):
        h = struct.unpack_from("<H", body, a - BASE)[0]
        if h & 0xF800 == 0x4800:
            la = ((a + 4) & ~3) + 4 * (h & 0xFF)
            if BASE <= la < end - 3:
                loaders.setdefault(word(la), []).append(a)
    pool_near = sorted(hex(a) for a in range(BASE, end - 3, 4) if 0x20DF0D <= word(a) < 0x20DF10)
    flag_ld = sorted(loaders.get(0x20DF0C, []))
    ok(flag_ld == [0x83AB70, 0x83AC24, 0x83AEC2, 0x83AF12, 0x83AFA4] and not pool_near,
       f"R2-2 count: the PC-relative loaders of 0x20df0c are h1's four (0x83ab70, 0x83ac24, 0x83aec2, 0x83af12) and "
       f"the count routine 0x83afa4 {[hex(a) for a in flag_ld]}; no word in the image points into 0x20df0d..0x20df0f "
       f"{pool_near}")
    uses = {0x83AB72: "strh r5, [r0]", 0x83AC26: "strh r5, [r0]", 0x83AEC6: "strb r2, [r1]", 0x83AF14: "ldrb r1, [r1]"}
    got = {a: " ".join(f"{i.mnemonic} {i.op_str}" for i in md.disasm(out[fo(a):fo(a) + 2], a)) for a in uses}
    ok(got == uses and [f"{i.mnemonic} {i.op_str}" for i in md.disasm(out[fo(0x83AEC4):fo(0x83AEC4) + 2], 0x83AEC4)]
       == ["ldr r2, [sp, #0x18]"],
       f"R2-2 count: h1's accesses through those loads are byte accesses at offset 0 (0x20df0c only), the two resets "
       f"are now `strh` (0x20df0c and the counter 0x20df0d; 0x20df0c is 2-aligned): "
       f"{ {hex(k): v for k, v in got.items()} }")
    s0 = [a for a in (0x83AB68, 0x83AC30)
          if [f"{i.mnemonic} {i.op_str}" for i in md.disasm(out[fo(a):fo(a) + 4], a)] == ["movs r0, #0x63", "lsls r0, r0, #9"]]
    de84 = sorted(loaders.get(0x20DE84, []))
    ok(s0 == [0x83AB68, 0x83AC30] and de84 == [0x83AB6C, 0x83AC34, 0x83AE42, 0x83AFF4, 0x83B03C, 0x83B04E],
       f"R2-2 count: the smoother 0x20de84 is set to 99*512 only in 0x83ab4c (0x83ab68) and its uncalled twin 0x83ac10 "
       f"(0x83ac30), each of which now also clears the counter; its other loaders are the library's update/compare "
       f"sites {[hex(a) for a in de84]}")
    cal = lambda t: sorted(callers(out, t))
    b4c = sorted(s for s, t, k in ref_scan(out) if t == 0x83AB4C)
    ok(cal(0x83AB4C) == [0x835488, 0x835AB0, 0x835B14] and b4c == [0x835488, 0x835AB0, 0x835B14, 0x83AFBA]
       and cal(0x83AFB4) == [0x83580C]
       and cal(0x83AC10) == [] and not loaders.get(0x83AC11)
       and cal(0x83ACA0) == [0x835BD6] and cal(0x835B9A) == [0x83581E] and cal(0x83AFA4) == [0x835BE2],
       f"R2-2 count: smoother reset 0x83ab4c called from {[hex(a) for a in cal(0x83AB4C)]} (context init, both "
       f"module-start paths) and entered by the tail branch {[hex(a) for a in b4c if a not in cal(0x83AB4C)]} of the "
       f"rev2c routine 0x83afb4, whose only caller is the mid-run reset 0x83580c; every reference to 0x83ab4c "
       f"{[hex(a) for a in b4c]}; 0x83ac10 has no BL or literal caller; the library entry 0x83aca0 only from "
       f"the wrapper loop 0x835bd6, the wrapper only from 0x83581e, the count routine only from 0x835be2")
    wr = [i for i in md.disasm(out[fo(0x835B9A):fo(0x835BF6)], 0x835B9A)]
    sp_st = [(hex(i.address), f"{i.mnemonic} {i.op_str}") for i in wr if i.mnemonic.startswith("str") and
             i.op_str.endswith("[sp]")]
    sp_st_any = [(hex(i.address), f"{i.mnemonic} {i.op_str}") for i in wr if i.mnemonic.startswith("str") and "sp" in i.op_str]
    ok(sp_st == [("0x835ba2", "str r1, [sp]")] and sp_st_any == sp_st and
       [f"{i.mnemonic} {i.op_str}" for i in md.disasm(h1[fo(0x835BE2):fo(0x835BE8)], 0x835BE2)] ==
       ["ldr r1, [sp]", "cmp r1, #0", "bne #0x835bea"],
       f"R2-2 count: in the wrapper 0x835b9a-0x835bf5 the only store to the stack is {sp_st} (r1 = 0 from 0x835b9e), so "
       f"h1's replaced `ldr r1,[sp]; cmp r1,#0; bne 0x835bea` (0x835be2) never branched; the library call gets no "
       f"pointer to it (r0-r2 = two samples and the mode)")
    rt = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(out[fo(0x83AFA4):fo(0x83AFB4)], 0x83AFA4)]
    ok(rt[-1] == "bx lr" and rt.count("cmp r2, #0xe") == 2 and word(0x83B100) == 0x20DF0C and
       not [x for x in rt if x.startswith(("push", "pop", "bl ", "str r", "strh"))] and
       [x for x in rt if x.startswith("strb")] == ["strb r2, [r1, #1]"],
       f"R2-2 count routine 0x83afa4-0x83afb3: leaf (no push/pop/BL), writes only r1, r2, flags and the byte "
       f"0x20df0c+1; returns with the flags of `cmp r2, #14` (HS = 14 or more updates); saturates at 14 (no wrap): {rt}")
    t6 = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(out[fo(0x83579A):fo(0x8357AA)], 0x83579A)]
    b362 = sorted(s for s, t, k in ref_scan(out) if t == 0x835362 and k in ("b", "bl"))
    ok(t6 == ["ldr r0, [pc, #0xa4]", "bl #0x8357b0", "ldr r0, [pc, #0x9c]", "ldr r0, [r0, #0x34]", "cmp r0, #0x64",
              "ble #0x8357e0", "b #0x8357da"] and word(0x835840) == 0x208550 and
       b362 == [0x83550E, 0x83556C, 0x8357B4, 0x835912],
       f"T1-6 (a) rev2b: 0x83579a r0 = ctx 0x208550; bl 0x8357b0 (ctx+0x34 = 0, then `b` into temp_read_ntc, which "
       f"returns to 0x8357a0); the store path then reads the word this read wrote (or 0); temp_read_ntc is entered "
       f"only from {[hex(a) for a in b362]} (0x83550e in the table callback 0x8354ec, factory 0x83556c, mode 6 "
       f"0x835912, the new tail branch 0x8357b4; 0x83579c no longer calls it directly)")
    return res

def rev2c_checks(out, h1):
    """Third fix round (out/v1/fix-log-rev2b.md §7; recheck-rev2b S1, S2). Static: bytes, capstone, references."""
    res = []
    ok = lambda c, m: res.append((bool(c), m))
    md = _cs()
    word = lambda a: struct.unpack_from("<I", out, fo(a))[0]
    txt = lambda a, n: [f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(out[fo(a):fo(a) + n], a)]
    refs = ref_scan(out)
    # S1: the mid-run reset clears 0x20c0b0, then the smoother reset; no stack added (tail branch)
    rp = txt(0x835800, 0x1C)
    r1 = txt(0x83AFB4, 8)
    ok(rp == ["ldr r6, [pc, #0x3c]", "ldrb r0, [r6, #0xa]", "cmp r0, #2", "beq #0x83581c", "movs r0, #0",
              "str r0, [r6, #0x18]", "bl #0x83afb4", "ldr r1, [pc, #0x38]", "movs r0, #1", "strb r0, [r1, #3]",
              "movs r0, #3", "strb r0, [r1, #4]", "b #0x83596e"]
       and r1 == ["ldr r1, [pc, #0x14]", "movs r2, #0", "strb r2, [r1]", "b #0x83ab4c"]
       and ((0x83AFB4 + 4) & ~3) + 0x14 == 0x83AFCC and word(0x83AFCC) == SPO2_BYTE and word(0x835840) == 0x208550
       and txt(0x83AB4C, 2) == ["push {r4, r5, r7, lr}"],
       f"rev2c S1: on a block with status != 2 (mode 1) hr_process sets ctx+0x18 = 0 and calls 0x83afb4: "
       f"`ldr r1, =0x20c0b0` (own literal 0x83afcc), `movs r2, #0; strb r2, [r1]`, then `b 0x83ab4c` (tail branch: "
       f"the reset's own push saves lr = 0x835810, so the stack depth is h1's); 0x83ab4c takes no argument (its "
       f"callees 0x83d054 / 0x83cf9c set r0/r1 before use); the path then sets the not-worn flags and leaves: {r1}")
    rd = sorted(s for s, t, k in refs if k == "ldr-pc" and t in (0x83AFCC, 0x83AFD0))
    ok(rd == [0x83AFB4, 0x83AFC0], f"rev2c: the two new literal words 0x83afcc / 0x83afd0 are read only by "
                                   f"{[hex(a) for a in rd]} (0x83afb4, 0x83afc0); both are RAM addresses, not code")
    # S2: the join tail clears ctx+0x34 for user 0x1000
    r2 = txt(0x83AFBC, 16)
    calls = sorted(callers(out, 0x83AFBC))
    into = sorted(s for s, t, k in refs if t == 0x835AC2)
    ok(r2 == ["lsls r0, r4, #0x13", "bpl #0x83afc6", "ldr r0, [pc, #0xc]", "movs r1, #0", "str r1, [r0, #0x34]",
              "ldrh r0, [r5]", "orrs r0, r4", "bx lr"]
       and ((0x83AFC0 + 4) & ~3) + 0xC == 0x83AFD0 and word(0x83AFD0) == 0x208550 and calls == [0x835AC2]
       and into == [0x835A9A, 0x835A9E] and txt(0x835AC2, 8) == ["bl #0x83afbc", "strh r0, [r5]",
                                                                 "pop {r3, r4, r5, r6, r7, pc}"]
       and txt(0x835A76, 4) == ["push {r3, r4, r5, r6, r7, lr}", "mov r4, r0"]
       and txt(0x835A84, 2) == ["ldr r5, [pc, #0x1cc]"] and word(0x835C54) == 0x20C024
       and txt(0x835B20, 10) == ["strb r6, [r5, #4]", "movs r0, #0", "strb r0, [r5, #2]", "strh r0, [r5, #6]",
                                 "b #0x835abe"],
       f"rev2c S2: hr_module_start 0x835a76 (r4 = user, r5 = 0x20c024 from 0x835a84) reaches 0x835ac2 from the join "
       f"branches {[hex(a) for a in into]} and by falling through from 0x835abe (cold start and SpO2 switch via "
       f"0x835b28); 0x835ac2 calls the leaf 0x83afbc (only caller {[hex(a) for a in calls]}): bit 12 of the user "
       f"(0x1000, temperature) -> ctx+0x34 = 0 (own literal 0x83afd0 = 0x208550); then r0 = mask | user as h1's "
       f"replaced `ldrh r0, [r5]; orrs r0, r4`; r1 is clobbered, which the caller does not read before its pop")
    leaf = [x for x in r1 + r2 if x.startswith(("push", "pop", "bl ", "blx", "mov sp", "add sp", "sub sp"))]
    wr = sorted({md_r for i in md.disasm(out[fo(0x83AFB4):fo(0x83AFCC)], 0x83AFB4)
                 for md_r in [i.reg_name(x) for x in i.regs_access()[1]]})
    wr = [r for r in wr if r != "pc"]           # the branches themselves
    ok(not leaf and set(wr) <= {"r0", "r1", "r2"},
       f"rev2c: both routines are straight-line leaves (no push / pop / BL / sp change, no loop: the only branches "
       f"are the forward `bpl` and the tail `b`); registers written {wr}")
    c5 = txt(0x83560E, 0x10)
    ok(c5[:6] == ["ldr r0, [pc, #0x23c]", "ldrh r0, [r0]", "lsls r0, r0, #0x13", "bpl #0x835620",
                  "ldr r0, [pc, #0x228]", "ldrh r0, [r0, #0x34]"],
       f"rev2c S2: the c5 loop reads ctx+0x34 only while bit 12 (0x1000) of the mask 0x20c024 is set {c5[:6]}")
    return res


def _tmpdir():
    os.makedirs(OUT_V1, exist_ok=True)
    return tempfile.mkdtemp(prefix="tmp-build-v1-", dir=OUT_V1)


def _write_patch_inputs(tmp, res):
    """Patch files for pathcheck / fwbuild: the variant's files, the T1-10 file as a temp copy with its generated hook
    line (same basename: pathcheck's KNOWN entry is keyed by it)."""
    files = []
    for item, folder, name, tier, drafts in ITEMS:
        if item not in res["items"]:
            continue
        src = os.path.join(folder, name)
        if item != "T1-10":
            files.append(src)
            continue
        dst = os.path.join(tmp, name)
        where, old, new, why = hook_line(res["stub"])
        with open(src, encoding="utf-8") as f, open(dst, "w", encoding="utf-8") as g:
            g.write("# TEMP, written by build_v1.py for one pathcheck / fwbuild run; the T1-10 file plus its generated "
                    "#hook BL as an active line\n")
            g.write(f.read())
            g.write(f"{where}  {old.hex(' ')} -> {new.hex(' ')}   # {why}\n")
        files.append(dst)
    return files


def pathcheck_for(h1_path, res):
    tmp = _tmpdir()
    try:
        return run_pathcheck(h1_path, _write_patch_inputs(tmp, res))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def fwbuild_cli(h1_path, res):
    tmp = _tmpdir()
    try:
        files = _write_patch_inputs(tmp, res)
        stub_bin = os.path.join(tmp, "v1_cmd69_gate.bin")
        with open(stub_bin, "wb") as f:
            f.write(res["stub"]["blob"])
        out_p = os.path.join(tmp, "out.bin")
        argv = ["build", h1_path, "-o", out_p]
        for p in files:
            argv += ["--patch", p]
        argv += ["--append", stub_bin]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try:
                rc = fwbuild.main(argv)
            except SystemExit as e:
                rc = e.code
        if rc not in (0, None):
            raise BuildError(f"fwbuild build failed: {rc}\n{buf.getvalue()}")
        return open(out_p, "rb").read()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------------------------------------ reports
def patchview_text(h1_path, res_by_variant):
    """patchview.py over h1 with every revision-2 patch file (+ the generated hook line), then the stub listings."""
    full = res_by_variant["full"]
    tmp = _tmpdir()
    try:
        files = _write_patch_inputs(tmp, {"items": [i for i, *_ in ITEMS], "stub": full["stub"]})
        p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "patchview.py"), h1_path] + files,
                           capture_output=True, text=True, timeout=300)
        text = (p.stdout + p.stderr).replace(tmp, "<temp copy>").replace(HERE + os.sep, "")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    lines = [f"patchview-v1.txt -- written by build_v1.py (revision 2) on {datetime.date.today()}. Static listing "
             f"(capstone), old = h1 {H1_SHA[:12]}..., new = after the line. Every revision-2 patch file (Tier 1 and "
             f"Tier 2: patches/v1/ kept items, patches/v1r2/ R2-1 .. R2-20), the T1-10 hook line generated from the "
             f"'#hook' directive, then the appended stub of each built variant.", "", text]
    for vn, r in res_by_variant.items():
        s = r["stub"]
        lines.append(f"== stub v1_cmd69_gate.s (revision 2) for --{vn} (keep-alive part (b) "
                     f"{'in' if s['keepalive'] else 'dropped'}): {len(s['blob'])} bytes at "
                     f"{s['base']:#x}..{s['base'] + len(s['blob']):#x}")
        for i in _cs().disasm(s["blob"], s["base"]):
            lines.append(f"   new {i.address:08x}  {i.bytes.hex():<8}  {i.mnemonic:<6} {i.op_str}")
        lines.append("")
    return "\n".join(lines) + "\n"


# The 48 rand() call sites of h1 (xrefs.py 0x8267cc). For each: function, what it fed in h1, the revision-2 item that
# handles it, the status in 1.0 and the reason. Status: removed = the BL bytes are gone; bypassed = the BL is still in
# the image inside a DEAD range (no reference of any kind lands in it; checked by the refs scan); dead = the function
# or branch holding it is unreachable (reason given, auto-checked where marked); sleep = dead only when T2-2 is in.
RAND_SITES = {
    0x82A230: ("measure69_result_tick 0x82a0d6", "69 0a / 08 range fill", "R2-11, R2-12", "bypassed",
               "both branches to it are gone (0x82a22e `b 0x82a2e4`, 0x82a24c `nop`)"),
    0x82A292: ("measure69_result_tick", "69 0c HRV field fill", "R2-13", "bypassed", "0x82a28c `b 0x82a2a2`"),
    0x82A2B2: ("measure69_result_tick", "69 0c stress field fill", "R2-13", "bypassed", "0x82a2ac `b 0x82a2e4`"),
    0x82A2D4: ("measure69_result_tick", "69 0b < 35.0 C fill", "T1-6c", "bypassed", "0x82a2d2 `b 0x82a2e4`"),
    0x82A2F6: ("measure69_result_tick", "69 value-0 fill 95-98", "R2-10", "removed", "status 03 at tick 60"),
    0x82A3AC: ("measure69_result_tick", "69 0a tick >= 121, value 0", "R2-14", "removed", "status 03, send, close"),
    0x82A3CE: ("measure69_result_tick", "69 0a late range fill", "R2-14", "bypassed", "0x82a3cc `b 0x82a3de`"),
    0x82A47C: ("measure69_result_tick", "69 0c late HRV 0 fill", "R2-15", "removed", "fail block: 69 0c 03, close"),
    0x82A494: ("measure69_result_tick", "69 0c late stress 0 fill", "R2-15", "removed", "fail block"),
    0x82A4B4: ("measure69_result_tick", "69 0c late HRV range fill", "R2-15", "bypassed", "0x82a4ae `b 0x82a4c4`"),
    0x82A4D4: ("measure69_result_tick", "69 0c late stress range fill", "R2-15", "bypassed", "0x82a4ce `b 0x82a4e4`"),
    0x82A570: ("measure69_type6_tick 0x82a51c", "69 06 not-worn end +-1", "R2-18", "removed", "value forced 0"),
    0x82A600: ("measure69_type6_tick", "69 06 value +-1", "R2-18", "removed", "value = bpm"),
    0x82A638: ("measure69_type6_tick", "69 06 not-worn +-1", "R2-18", "removed", "value 0"),
    0x82A6E2: ("measure69_type6_tick", "69 06 sub-3 not-worn +-1", "R2-18", "removed", "value 0"),
    0x834314: ("spo2_set_result 0x834308", "SpO2 <= 93 fill (stored + live)", "T1-8", "removed",
               "`movs r0, #0; b 0x834330`: <= 69 -> 0"),
    0x8343C0: ("spo2_auto_tick 0x834378", "SpO2 tick-65 fill (stored)", "T1-8", "removed",
               "`b 0x8343aa`: close, stop, store nothing (reachable: automatic SpO2 is on)"),
    0x834654: ("hr_auto_tick 0x8345f8", "HR awake < 40 fill (stored)", "T1-2", "removed", "`b 0x834616`: stop"),
    0x834676: ("hr_auto_tick", "HR > 120 at rest fill (stored)", "T1-2", "removed", "measured value kept"),
    0x834876: ("bp_estimate_helper 0x83485e", "srand(rand()) reseed", "R2-7", "removed", "nop"),
    0x8348A8: ("bp_estimate_helper", "BP +rand%5 (live)", "R2-7", "removed", "+0"),
    0x8348DA: ("bp_estimate_helper", "BP -rand%5 (live)", "R2-7", "removed", "-0"),
    0x8348FE: ("bp_estimate_helper", "srand(rand()) reseed (init)", "R2-7", "removed", "nop"),
    0x834906: ("bp_estimate_helper", "BP base +rand%21 (live)", "R2-7", "removed", "base 105"),
    0x834994: ("bp_estimate_calc 0x834982", "BP sys >= 140 -> 136-140 (live)", "R2-8", "removed", "pair (0,0)"),
    0x8349A6: ("bp_estimate_calc", "BP sys <= 90 -> 90-94 (live)", "R2-8", "removed", "pair (0,0)"),
    0x8349B4: ("bp_estimate_calc", "BP dia +rand%8 (live)", "R2-8", "removed", "+0"),
    0x8349DC: ("bp_estimate_calc", "BP dia >= 90 -> 86-90 (live)", "R2-8", "removed", "pair (0,0)"),
    0x8349EE: ("bp_estimate_calc", "BP dia <= 60 -> 60-64 (live)", "R2-8", "removed", "pair (0,0)"),
    0x834B10: ("stress_auto_tick 0x834aca", "stress outside 20-65 fill (stored)", "R2-4", "removed",
               "1-100 stored, > 100 stop"),
    0x834B26: ("stress_auto_tick", "stress 0 at tick 51 fill (stored)", "R2-4", "removed", "stop"),
    0x834C98: ("hrv_auto_tick 0x834c54", "HRV outside 30-50 fill (stored)", "R2-5", "removed",
               "1-254 stored, 255 stop"),
    0x834CB2: ("hrv_auto_tick", "HRV 0 at tick 60 fill (stored)", "R2-5", "removed", "stop"),
    0x834DB2: ("blood_sugar_calc 0x834d64", "BS +rand%10 (live)", "R2-9", "removed", "return before it"),
    0x834F0E: ("meas_temp_tick 0x834ec8", "temperature tick-50 fill (stored)", "T1-6b", "removed", "stop"),
    0x8356F8: ("hr_process 0x83557c (stress2 branch, user 0x2000)", "-", "none needed", "dead",
               "no hr_open (0x833f78) caller passes 0x2000: 21 BL sites (auto: count), r0 = 0x40, 0x800, 0x40, "
               "0x40, 1 (0x82a5da: cmp r0,#1 / bne), 0x4000 (0x82ae76: 1 << 14 at 0x82ae54-0x82ae58), 0x82b372 "
               "(1 / 0x20 / 0x400 / 0x1301 (69 0c, 0x82b432) by path; none has the 0x2000 bit), 0x100, 0x200, 0x1000, 0x20 or 1 (0x82b410), 1, 1, 1, 2, 0x80, 0x10, 0x10, 0x200, "
               "0x100, 0x1000 [V builder's read of the 21 sites; map-honesty D4]"),
    0x840E48: ("sleep_random_split 0x840e2c", "sleep stage lengths (stored)", "T2-2", "sleep",
               "callers 0x844b86, 0x844bbe, 0x844bda, all inside sleep_stage_generate_random (auto)"),
    0x840EAE: ("sleep_random_split", "sleep stage lengths (stored)", "T2-2", "sleep", "see 0x840e48"),
    0x84426C: ("cmd_fe_demo_sleep 0x844248", "demo sleep (stored)", "none needed (h1)", "dead",
               "only caller 0x82ba04 behind the stage-1 `fe` case, which h1 sends to the default case "
               "(0x82b9fc `b 0x82b9f0`) (auto)"),
    0x844298: ("cmd_fe_demo_sleep", "demo sleep", "none needed (h1)", "dead", "see 0x84426c"),
    0x8442A8: ("cmd_fe_demo_sleep", "demo sleep", "none needed (h1)", "dead", "see 0x84426c"),
    0x8442C4: ("cmd_fe_demo_sleep", "demo sleep", "none needed (h1)", "dead", "see 0x84426c"),
    0x8442DE: ("cmd_fe_demo_sleep", "demo sleep", "none needed (h1)", "dead", "see 0x84426c"),
    0x8442F2: ("cmd_fe_demo_sleep", "demo sleep", "none needed (h1)", "dead", "see 0x84426c"),
    0x844306: ("cmd_fe_demo_sleep", "demo sleep", "none needed (h1)", "dead", "see 0x84426c"),
    0x84431C: ("cmd_fe_demo_sleep", "demo sleep", "none needed (h1)", "dead", "see 0x84426c"),
    0x844B26: ("sleep_stage_generate_random 0x844acc", "random sleep stage type (stored)", "T2-2", "sleep",
               "one caller 0x844cb8 (sleep_fill_minutes) (auto)"),
    0x844B48: ("sleep_stage_generate_random", "random sleep stage type (stored)", "T2-2", "sleep", "see 0x844b26"),
}


def rand_report(res_by_variant, h1):
    """Text of out/v1/rand-report.txt plus [(ok, message)] for its automatic checks."""
    checks = []
    ok = lambda c, m: checks.append((bool(c), m))
    sites_h1 = callers(h1, RAND)
    ok(sorted(sites_h1) == sorted(RAND_SITES) and len(sites_h1) == 48,
       f"rand report: h1 has exactly the 48 BL rand (0x8267cc) sites the table lists ({len(sites_h1)})")

    def lit_refs(img, v):
        b = img[WRAP:]
        return [a for a in range(BASE, BASE + len(b) - 3, 4) if struct.unpack_from("<I", b, a - BASE)[0] == v]

    lines = [f"rand-report.txt -- written by build_v1.py (doc 20 REVISION 2) on {datetime.date.today()}. Static (bytes, "
             f"capstone, a reference scan of the whole payload); nothing was executed or emulated.",
             "Question (doc 20 6.1 step 5): for each of the 48 rand() (0x8267cc) callers of h1, which revision-2 item "
             "handles it, and can any rand() result still reach ANY stored value, ANY sent 69 / 6a / 1e value or a "
             "push in 1.0? Expected: none (with T2-2 in).",
             "Status: removed = the BL bytes are gone; bypassed = the BL is still in the image but inside a range "
             "that no branch, BL, PC-relative LDR, literal word or switch8 table entry reaches (refs scan, auto); "
             "dead = in code no input reaches in 1.0 (reason; auto where marked); sleep = reaches the stored sleep "
             "record unless T2-2 is in the image.",
             "Marks: (auto) = re-checked by build_v1.py on this build; [V ...] = read for this build; [I] = inferred.",
             ""]
    for vn, r in res_by_variant.items():
        img = r["image"]
        sites = callers(img, RAND)
        t22 = "T2-2" in r["items"]
        removed = [a for a, v in RAND_SITES.items() if v[3] == "removed"]
        ok(sorted(set(RAND_SITES) - set(removed)) == sorted(sites),
           f"rand report --{vn}: {len(sites)} BL rand sites remain = the 48 minus the {len(removed)} removed ones")
        table = dict(DEAD)
        if t22:
            table.update(DEAD_FULL)
        auto = []
        byp = [a for a, v in RAND_SITES.items() if v[3] == "bypassed"]
        in_dead = {a: next(((lo, hi) for (lo, hi) in table if lo <= a < hi), None) for a in byp}
        auto.append((f"each of the {len(byp)} bypassed sites lies in a refs-checked dead range "
                     f"{ {hex(a): (hex(x[0]) if x else None) for a, x in in_dead.items()} }",
                     all(in_dead.values())))
        refs = r["refs"]
        other_rand = [(hex(s), k) for s, t, k in refs if t == RAND and not (k == "bl" and s in sites)]
        auto.append((f"no other reference to rand (B / B.W tail call, literal word, switch8): {other_rand}",
                     not other_rand and not lit_refs(img, RAND | 1)))
        auto.append(("hr_open 0x833f78 has 21 BL callers (stress2 0x8356f8 needs a 0x2000 opener)",
                     len(callers(img, 0x833F78)) == 21))
        auto.append(("cmd_fe_demo_sleep: one caller 0x82ba04, behind 0x82b9fc `b 0x82b9f0`",
                     callers(img, 0x844248) == [0x82BA04] and dis(img, 0x82B9FC, 2) == ["b #0x82b9f0"]))
        auto.append(("sleep_random_split callers", callers(img, 0x840E2C) == [0x844B86, 0x844BBE, 0x844BDA]))
        auto.append(("generator 0x844acc: one caller 0x844cb8", callers(img, 0x844ACC) == [0x844CB8]))
        if t22:
            auto.append(("T2-2: the generator returns at 0x844ad6 and 0x844ad8-0x844be7 is a refs-checked dead range",
                         dis(img, 0x844ACC, 12)[-1] == "bx lr" and (0x844AD8, 0x844BE8) in table))
        for what, good in auto:
            ok(good, f"rand report --{vn}: {what}")
        lines.append(f"== --{vn}  (revision 2; items {', '.join(r['items'])}; keep-alive (b) "
                     f"{'in' if r['keepalive'] else 'dropped'}); sha256 {sha(img)}")
        counts = {}
        for a in sorted(RAND_SITES):
            fn, fed, item, st, why = RAND_SITES[a]
            if st == "sleep":
                st = "dead (T2-2)" if t22 else "SLEEP"
                why += ("; the generator returns at 0x844ad6 (T2-2), so this BL is unreachable" if t22
                        else "; REACHES the stored sleep record (T2-2 not in this image)")
            present = a in sites
            counts[st] = counts.get(st, 0) + 1
            lines.append(f"  {a:#08x}  BL {'present' if present else 'GONE   '}  {st:<12} {item:<17} {fn}; h1 fed: "
                         f"{fed}; {why}")
        lines.append("  totals: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
        reach = "none" if t22 else "the stored sleep record only (4 sites: 0x840e48, 0x840eae, 0x844b26, 0x844b48)"
        lines.append(f"  can a rand() result reach a stored value (HR, SpO2, temperature, stress, HRV, sleep), a sent "
                     f"69 / 6a / 1e value or a push: {reach}.")
        lines.append("    Why [V auto unless marked]: every BL rand still in the image is in a bypassed range (no "
                     "reference of any kind lands there), in cmd_fe_demo_sleep (its one caller sits behind h1's `fe` "
                     "redirect), in hr_process's stress2 branch (no opener passes 0x2000) or in the sleep generator "
                     + ("(returns at its 4th instruction, T2-2)" if t22 else "(LIVE in this variant)")
                     + "; no B / B.W / literal / switch8 reference to rand exists. So in this variant rand() is "
                     + ("never called by reachable code, and no value of any kind can carry its result."
                        if t22 else "called only by the sleep generator."))
        lines.append("    The 6a routes of revision 1's report are closed: 6a no longer re-types a running session "
                     "(R2-17: 0x82b158, 0x82b192) and 6a 0c no longer reaches the BP reply (0x82b1aa; the BP code has "
                     "no rand left anyway, R2-7/R2-8). 1e (live HR) reads hr_get_bpm, no rand [R map-honesty]. "
                     "Pushes carry stored or live values, which hold no rand result by the above [I].")
        lines.append("    Limits [I]: the scan does not follow computed jumps other than switch8 tables (none of "
                     "ARMv6-M's `bx rN` / `mov pc` targets are tracked); the emulator test (break on 0x8267cc) is "
                     "the run-time check.")
        lines.append("")
    return "\n".join(lines) + "\n", checks


# ------------------------------------------------------------------------------------------------ main
def _refuse_data(path):
    data = os.path.normcase(os.path.abspath(os.path.join(HERE, "..", "data")))
    p = os.path.normcase(os.path.abspath(path))
    if p == data or p.startswith(data + os.sep):
        raise SystemExit("refusing to write under data/ (vendor files and dumps stay read-only)")


def update_build_json(entry):
    path = os.path.join(OUT_V1, "build.json")
    data = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    builds = {k: v for k, v in data.get("builds", {}).items() if v.get("revision") == REVISION}
    builds[entry["variant_key"]] = entry
    data["builds"] = builds
    data["superseded_revision_1"] = {v: k for k, v in SUPERSEDED.items()}
    data["note"] = ("written by build_v1.py (doc 20 revision 2); one entry per variant key (tier1 / full, plus any "
                    "switch). in_flash_sha256 = sha256(file[0x50:] with ctrl_flag bit 7 cleared), what ringread.py "
                    "phase A compares. The revision-1 builds are superseded and must never be emulated or installed.")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    return path


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("fw", help="vendor image RT09CR2_3.00.03_260929.bin (read only; used to recompose h1)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--tier1", action="store_true", help="every Tier 1 item (T1-1/2/6/8/9/10, R2-1 .. R2-20)")
    g.add_argument("--full", action="store_true", help="Tier 1 + the Tier 2 items (T2-2, T2-3) not dropped")
    ap.add_argument("--rev", type=int, default=REVISION, choices=[REVISION],
                    help="change-list revision (only 2; revision 1 is withdrawn)")
    ap.add_argument("--h1", default=H1_DEFAULT, help="the h1 image (default out/test-images/...-h1-security.bin)")
    ap.add_argument("--drop", action="append", default=[], choices=TIER2, help="leave a Tier 2 item out of --full")
    ap.add_argument("--no-keepalive", action="store_true", help="drop T1-10 part (b), the keep-alive ignore")
    ap.add_argument("-o", "--out", help="output image (default: the standard name of the variant)")
    ap.add_argument("--check-only", action="store_true", help="build in memory and check; write nothing")
    a = ap.parse_args(argv)
    vn = "full" if a.full else "tier1"
    special = bool(a.drop or a.no_keepalive)
    if special and not a.out and not a.check_only:
        ap.error("a build with --drop / --no-keepalive needs -o (the default names are for the standard builds)")
    out_path = a.out or OUTS[vn]
    fw = open(a.fw, "rb").read()
    h1 = open(a.h1, "rb").read()
    try:
        res = build(fw, h1, vn, tuple(a.drop), not a.no_keepalive, a.h1)
        other = build(fw, h1, "tier1" if vn == "full" else "full", () if vn == "full" else tuple(a.drop),
                      not a.no_keepalive, a.h1, deep=False)
    except (BuildError, thumbasm.AsmError, ValueError) as e:
        print(f"BUILD ERROR: {e}")
        return 1
    both = {vn: res, other["variant"]: other}
    both = {k: both[k] for k in ("tier1", "full")}
    rtext, rchecks = rand_report(both, h1)
    res["checks"] += rchecks
    s = res["stub"]
    print(f"revision {REVISION}; variant --{vn}  items {', '.join(res['items'])}; keep-alive (b) "
          f"{'in' if s['keepalive'] else 'DROPPED'}" + (f"; dropped {res['drop']}" if res["drop"] else ""))
    print(f"vendor   sha256 {sha(fw)}")
    print(f"h1       {a.h1}  sha256 {sha(h1)}")
    print(f"stub     v1_cmd69_gate.s -> {len(s['blob'])} bytes at {s['base']:#x}..{s['base'] + len(s['blob']):#x}; "
          f"hook {HOOK_SITE:#x} {HOOK_OLD.hex(' ')} -> {fwbuild.bl_encode(HOOK_SITE, s['base']).hex(' ')}")
    print(f"patches  {len(res['patches'])} lines from {len(res['per_item'])} items")
    bad = 0
    for good, msg in res["checks"]:
        print(f"[{'OK' if good else 'FAIL':4}] {msg}")
        bad += not good
    if bad:
        print(f"{bad} check(s) failed; nothing written")
        return 1
    img = res["image"]
    if a.check_only:
        print(f"check only: in-memory image {len(img)} bytes, sha256 {sha(img)}; nothing written")
        return 0
    _refuse_data(out_path)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(img)
    disk = open(out_path, "rb").read()
    if disk != img:
        print("[FAIL] written file differs from the in-memory image")
        return 1
    key = vn + ("-no-keepalive" if a.no_keepalive else "") + "".join(f"-drop-{d}" for d in a.drop)
    entry = {"variant_key": key, "variant": vn, "revision": REVISION,
             "file": os.path.relpath(out_path, HERE).replace("\\", "/"),
             "sha256": sha(disk), "size": len(disk), "body_len": len(disk) - WRAP,
             "body_len_hex": hex(len(disk) - WRAP), "in_flash_sha256": in_flash_sha(disk),
             "app_end": hex(BASE + len(disk) - WRAP), "stub": {"source": "v1_cmd69_gate.s (revision 2)",
             "address": hex(s["base"]), "size": len(s["blob"]), "code_size": s["code_len"],
             "pad": s["pad"].hex(), "keepalive_part_b": s["keepalive"],
             "hook": hex(HOOK_SITE), "hook_bytes": fwbuild.bl_encode(HOOK_SITE, s["base"]).hex()},
             "items": res["items"], "dropped_tier2": res["drop"], "patch_lines": len(res["patches"]),
             "base_image": {"file": "out/test-images/RT09CR2_3.00.03_260929-h1-security.bin", "sha256": H1_SHA},
             "built": datetime.date.today().isoformat(), "builder": "build_v1.py", "emulated": False}
    jp = update_build_json(entry)
    os.makedirs(OUT_V1, exist_ok=True)
    with open(os.path.join(OUT_V1, "rand-report.txt"), "w", encoding="utf-8") as f:
        f.write(rtext)
    with open(os.path.join(OUT_V1, "patchview-v1.txt"), "w", encoding="utf-8") as f:
        f.write(patchview_text(a.h1, both))
    print(f"wrote    {os.path.relpath(out_path, HERE)}  size {len(disk)}  body {len(disk) - WRAP:#x}")
    print(f"sha256   {sha(disk)}")
    print(f"in-flash {in_flash_sha(disk)}  (ringread phase A)")
    print(f"also     {os.path.relpath(jp, HERE)}, out/v1/rand-report.txt, out/v1/patchview-v1.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
