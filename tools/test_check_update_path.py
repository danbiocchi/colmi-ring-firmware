"""test_check_update_path.py -- tests for check_update_path.py (the static proof that two R09 app images have the same
update path). No ring, no Bluetooth, nothing executed: images are assembled in memory with thumbasm.py (part s) or
read from the build folder (part r, skipped when the images are not there, as on CI).

    python -I -B tools/test_check_update_path.py [STOCK.bin]

  s  a small synthetic image and model: a change in a reached function, literal, data object, switch8 table entry,
     indirect-call target or a function reached only through an lr-relative exit FAILs, and so does one in data
     reached only through a pointer computed from a literal, a data pointer inside a data object or a load past the
     object's bound, and code reached only through a cbz's taken side; callbacks stored to the stack, computed and
     passed in r0, or stored in data are followed; a change in a function the seeds prune away, one NARROW skips, or
     one nothing reaches PASSes; an unresolved indirect call, an unlisted store to an indirect word, a changed word
     near it, a missing edge, a wrong fact and a wrong exact call set are UNCLEAR; the CLI exit codes 0/1/2/3; the
     file form and the in-flash form compare equal.
  r  with <out>/test-images (build.py's R09 images): h1 -> 1.0 and 1.0 -> 1.1 PASS; one changed byte in 1.1 at each
     of these places FAILs: OTA 03 and 05, flash write, the reboot timer callback, the DE5B attribute table (both
     ends), the CRC table, the switch8 table of the IO-message dispatch, the OTA callback literal, h1's blob, the
     profile callback's SEND_DATA_COMPLETE case and the drain trigger it calls, the watchdog-kick ISR (a closure
     check, and end to end for three of them); one more changed byte in 1.1's HR history code PASSes.
     With STOCK (the vendor file, read only): stock -> h1 FAILs, with hits at h1's hooks 0x82e2de and 0x82e51e and its
     blob 0x847e0c (in NEW's closure only).

Exit 0 = every check passed.
"""
import contextlib
import io
import os
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_update_path as C                               # noqa: E402
import thumbasm                                             # noqa: E402
import toolrun                                              # noqa: E402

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


# ---------------------------------------------------------------- part s: synthetic image
IND = 0x20AB00                      # the synthetic indirect word
SRC = """
rx:     push {r4, lr}
        bl helper
        bl reg
        ldr r2, =0x20ab00
        ldr r2, [r2]
        blx r2
        bl switcher
        bl rx2
        bl ext
        pop {r4, pc}
helper: ldr r0, =table
        ldrb r0, [r0, #1]
        bx lr
reg:    ldr r0, =cb+1
        ldr r1, =0x20ab00
reg_st: str r0, [r1]
        bx lr
cb:     movs r0, #5
        bx lr
rx2:    push {r4, lr}
        b call
        nop
tgt:    movs r0, #0x42
        pop {r4, pc}
        nop
        nop
        nop
        nop
call:   bl hook
        pop {r4, pc}
hook:   mov r3, lr
        subs r3, #0x10
        bx r3
disp:   push {r7, lr}
        ldr r1, =0x20b000
        ldrb r7, [r1]
d_cmp:  cmp r7, #2
        beq d2
        cmp r7, #9
        beq d9
        pop {r7, pc}
d2:     bl h2
        pop {r7, pc}
d9:     bl h9
        pop {r7, pc}
h2:     movs r0, #2
        bx lr
h9:     movs r0, #9
        bx lr
loop:   bl disp
lp_oth: bl other
        b loop
other:  movs r0, #7
        bx lr
unreached:
        movs r0, #3
        ldr r1, =0x12345678
        ldr r2, =tbl2
        ldr r2, =tbl4 + 4
        bx lr
ext:    push {r4, lr}
        sub sp, #8
        ldr r0, =tbl2 + 4
        subs r0, #4
        ldrb r0, [r0, r1]
        ldr r0, =dobj
        ldrb r0, [r0, r1]
        adr r3, cbs
        adds r3, #1
        str r3, [sp]
        movs r3, #0
        bl reg2
        adr r0, cb3
        adds r0, #1
        bl reg2
        ldr r0, =dobj2
        ldr r0, [r0, r1]
        ldr r0, =tbl4
        ldrb r0, [r0, #8]
        add sp, #8
        pop {r4, pc}
reg2:   .hword 0xb100                   @ cbz r0, rz (Thumb-2, not ARMv6-M: thumbasm has no cbz; the tool follows both)
        bx lr
rz:     movs r0, #9
        bx lr
        .align 2
cbs:    movs r0, #6
        bx lr
        .align 2
cb3:    movs r0, #7
        bx lr
cb2:    movs r0, #8
        bx lr
switcher:
        push {r4, lr}
        ldr r3, =0x20b004
        ldrb r3, [r3]
        bl sw8
tab:    .byte 2, (c0 - tab) / 2, (c1 - tab) / 2, (c2 - tab) / 2
c0:     movs r0, #0x10
        pop {r4, pc}
c1:     movs r0, #0x11
        pop {r4, pc}
c2:     movs r0, #0x12
        pop {r4, pc}
sw8:    """ + C.SWITCH8_SRC.replace("L1", "sw8_l1") + """
        .ltorg
        .align 2
table:  .byte 1, 2, 3, 4
        .word 0
dobj:   .word tbl3
        .word 0
tbl2:   .byte 0x21, 0x22, 0x23, 0x24
        .byte 0x25, 0x26, 0x27, 0x00
tbl3:   .byte 0x31, 0x32, 0x33, 0x34
        .word 0
tbl4:   .byte 0x41, 0x00, 0x00, 0x00
        .byte 0x45, 0x00, 0x00, 0x00
        .byte 0x49, 0x00, 0x00, 0x00
dobj2:  .word cb2 + 1
        .word 0
end:
"""


def synth(src=SRC):
    code, syms = thumbasm.assemble(src, C.CODE0)
    hdr = bytearray(C.HDR)
    hdr[0], hdr[2] = 0x0C, 0x80                             # ic type; ctrl_flag not_ready set, as in a file
    hdr[4:6] = b"\x93\x27"
    struct.pack_into("<I", hdr, 8, len(code))
    struct.pack_into("<I", hdr, 0x1C, C.CODE0)
    struct.pack_into("<I", hdr, 0x28, C.BASE)
    return C.MAGIC + bytes(C.WRAP - 4) + bytes(hdr) + code, syms


BASE_FILE, S = synth()


def model(**over):
    kw = dict(name="t", code=((C.CODE0, S["end"]),),
              roots={S["rx"]: "rx", S["disp"]: "disp", S["loop"]: "loop"},
              wide_roots={},
              seeds={S["d_cmp"]: (C.arm.ARM_REG_R7, (2,), "test: the command")},
              prune=((S["disp"], S["h2"]),),
              narrow={(S["loop"], S["other"]): {S["disp"]}},
              exact_calls={S["disp"]: {S["h2"]}},
              indirect={IND: ((S["cb"],), (S["reg_st"],), "test word")},
              edges=((S["rx"], S["helper"]), (S["loop"], S["disp"])),
              facts=((S["cb"], "movs r0, #5; bx lr", "test fact"),))
    kw.update(over)
    return C.Model(**kw)


def flip(data, addr, form="file"):
    b = bytearray(data)
    b[addr - C.BASE + (C.WRAP if form == "file" else 0)] ^= 0x01
    return bytes(b)


def run(old, new, m=None):
    return C.check(C.Image(data=old), C.Image(data=new), m or model())


def part_s():
    print("== s: synthetic image")
    r = run(BASE_FILE, BASE_FILE)
    check(r["verdict"] == "pass", "s1 the same image: PASS", r["unclear"])
    co = r["closures"][0]
    for name in ("rx", "helper", "reg", "cb", "rx2", "tgt", "hook", "disp", "h2", "switcher", "c0", "c1", "c2", "sw8",
                 "table"):
        check(S[name] in co.bytes, f"s2 {name} is in the closure")
    for name in ("h9", "other", "unreached"):
        check(S[name] not in co.bytes, f"s2 {name} is not in the closure")
    check((S["lp_oth"], S["other"]) in co.skipped, "s2 the loop's call to other is listed as not followed (NARROW)")
    for name, kind in (("h2", "code"), ("cb", "code"), ("tgt", "code"), ("table", "data"), ("c1", "code"),
                       ("tab", "table")):
        r = run(BASE_FILE, flip(BASE_FILE, S[name] + (1 if name == "tab" else 0)))
        check(r["verdict"] == "fail" and r["hits"] and r["hits"][0][3] == kind,
              f"s3 a changed byte in {name}: FAIL ({kind})", r["hits"])
    lit = next(a for a, (k, _) in sorted(r["closures"][0].bytes.items()) if k == "literal")
    r = run(BASE_FILE, flip(BASE_FILE, lit))
    check(r["verdict"] == "fail" and r["hits"][0][3] == "literal", "s3 a changed literal-pool byte: FAIL", r["hits"])
    for name in ("h9", "other", "unreached"):
        r = run(BASE_FILE, flip(BASE_FILE, S[name]))
        check(r["verdict"] == "pass", f"s4 a changed byte in {name} (pruned / NARROW / unreached): PASS", r["unclear"])
    r = run(BASE_FILE, BASE_FILE, model(indirect={}))
    check(r["verdict"] == "unclear" and any("indirect blx" in u for u in r["unclear"]),
          "s5 an indirect call without an INDIRECT entry: UNCLEAR", r["unclear"])
    extra, _ = synth(SRC.replace("unreached:\n        movs r0, #3\n",
                                 "unreached:\n        ldr r2, =0x20ab00\n        str r0, [r2]\n"))
    r = run(extra, extra)
    check(r["verdict"] == "unclear" and any("does not list" in u for u in r["unclear"]),
          "s5 another store to the indirect word: UNCLEAR", r["unclear"])
    near, _ = synth(SRC.replace("=0x12345678", "=0x20ab04"))
    r = run(BASE_FILE, near)
    check(r["verdict"] == "unclear" and any("near the indirect word" in u for u in r["unclear"]),
          "s5 a changed word that names an address near the indirect word: UNCLEAR", r["unclear"])
    r = run(BASE_FILE, BASE_FILE, model(edges=((S["rx"], S["other"]),)))
    check(r["verdict"] == "unclear" and any("expected call" in u for u in r["unclear"]),
          "s5 a missing expected edge: UNCLEAR", r["unclear"])
    r = run(BASE_FILE, BASE_FILE, model(facts=((S["cb"], "movs r0, #6; bx lr", "wrong"),)))
    check(r["verdict"] == "unclear" and any("fact" in u for u in r["unclear"]), "s5 a wrong fact: UNCLEAR",
          r["unclear"])
    r = run(BASE_FILE, BASE_FILE, model(exact_calls={S["disp"]: {S["h2"], S["h9"]}}))
    check(r["verdict"] == "unclear" and any("not exactly" in u for u in r["unclear"]),
          "s5 a wrong exact call set: UNCLEAR", r["unclear"])
    r = run(BASE_FILE, BASE_FILE, model(seeds={}, exact_calls={}))
    check(S["h9"] in r["closures"][0].bytes, "s6 without the seed both dispatcher cases are reached")
    flash = bytearray(BASE_FILE[C.WRAP:])
    flash[2] &= 0x7F
    r = run(BASE_FILE, bytes(flash))
    check(r["verdict"] == "pass" and not r["diff"] and C.Image(data=bytes(flash)).form == "in-flash",
          "s7 the file form and the in-flash form compare equal, byte for byte (not_ready cleared)", r["regions"])
    C.MODELS["t"] = model()
    with tempfile.TemporaryDirectory() as d:
        paths = {}
        for k, v in (("a", BASE_FILE), ("b", flip(BASE_FILE, S["h9"])), ("c", flip(BASE_FILE, S["h2"])),
                     ("bad", b"not an image" * 40)):
            paths[k] = os.path.join(d, k + ".bin")
            with open(paths[k], "wb") as f:
                f.write(v)
        codes = {}
        for k in ("b", "c", "bad"):
            with contextlib.redirect_stdout(io.StringIO()):
                codes[k] = C.main([paths["a"], paths[k], "--model", "t", "--list"])
        C.MODELS["u"] = model(indirect={})
        with contextlib.redirect_stdout(io.StringIO()):
            codes["u"] = C.main([paths["a"], paths["a"], "--model", "u"])
    del C.MODELS["t"], C.MODELS["u"]
    check(codes == {"b": 0, "c": 1, "bad": 2, "u": 3}, "s8 CLI exit codes: PASS 0, FAIL 1, unreadable 2, UNCLEAR 3",
          codes)
    for name, how in (("tbl2", "a pointer computed from a literal (literal + 4, then subs #4)"),
                      ("tbl3", "a data pointer stored in a data object")):
        r = run(BASE_FILE, flip(BASE_FILE, S[name]))
        check(r["verdict"] == "fail" and r["hits"] and r["hits"][0][3] == "data",
              f"s9 a changed byte in {name}, reached only through {how}: FAIL", r["hits"])
    r = run(BASE_FILE, flip(BASE_FILE, S["tbl4"] + 8))
    check(r["verdict"] == "fail" and r["hits"] and r["hits"][0][3] == "data",
          "s9 a byte read at a known address past its data object's bound: FAIL", r["hits"])
    r = run(BASE_FILE, flip(BASE_FILE, S["rz"]))
    check(r["verdict"] == "fail" and r["hits"] and r["hits"][0][3] == "code",
          "s9 a changed byte reached only through a cbz's taken side: FAIL", r["hits"])
    came = run(BASE_FILE, BASE_FILE)["closures"][0].came
    check(S["cbs"] in came, "s9 a callback stored to the stack (a 5th call argument) is followed")
    check(S["cb3"] in came, "s9 a computed callback passed to a call in r0 is followed")
    check(S["cb2"] in came, "s9 a code pointer in a data object read with a register offset is followed")


# ---------------------------------------------------------------- part r: the real images, when present
MUTANTS = ((0x82E4D0, "OTA 03"), (0x82E640, "OTA 05"), (0x8296DA, "flash write"), (0x82E3E8, "reboot timer cb"),
           (0x8454F8, "DE5B attribute table"), (0x845700, "CRC table"),
           (0x82D0F5, "the switch8 table of app_handle_custom_msg (doc 01: at 0x82d0e8)"),
           (0x8269C8, "OTA callback literal"), (0x847E40, "h1 blob"),
           (0x845480, "DE5B attribute table, first entry (passed as literal - 0x80)"),
           (0x82CF8E, "app_profile_callback, SEND_DATA_COMPLETE"), (0x82DE14, "ble_tx_complete_trigger"),
           (0x846FC4, "TIM5 watchdog-kick ISR (RAM code)"))


def part_r(stock):
    print("== r: the real images")
    d = os.path.join(toolrun.out_root(), "test-images")
    p = {k: os.path.join(d, f"RT09CR2_3.00.03_260929-{k}.bin") for k in ("h1-security", "v1.0", "v1.1")}
    if not all(os.path.isfile(v) for v in p.values()):
        print(f"[SKIP] r: build.py's R09 images are not in {d}")
        return
    img = {k: C.Image(v) for k, v in p.items()}
    r = C.check(img["h1-security"], img["v1.0"], C.R09)
    check(r["verdict"] == "pass", "r1 h1 -> 1.0: PASS", r["hits"] + r["unclear"])
    r = C.check(img["v1.0"], img["v1.1"], C.R09)
    check(r["verdict"] == "pass", "r1 1.0 -> 1.1: PASS", r["hits"] + r["unclear"])
    closure = r["closures"][1].bytes
    for a, what in MUTANTS:
        check(a in closure, f"r2 {what} ({a:#x}) is in 1.1's closure: a change there FAILs")
    for a, what in ((0x82E640, "OTA 05"), (0x845700, "CRC table"), (0x845480, "DE5B attribute table")):
        b = bytearray(img["v1.1"].b)
        b[a - C.BASE] ^= 0x01
        r2 = C.check(img["v1.0"], C.Image(data=bytes(b)), C.R09)
        check(r2["verdict"] == "fail" and r2["hits"][0][0] == a, f"r3 1.1 with one changed byte in {what}: FAIL",
              r2["hits"])
    b = bytearray(img["v1.1"].b)
    b[0x83455C - C.BASE] ^= 0x01
    r2 = C.check(img["v1.0"], C.Image(data=bytes(b)), C.R09)
    check(r2["verdict"] == "pass", "r3 1.1 with one more changed byte in its HR history code: PASS", r2["hits"])
    if stock:
        r = C.check(C.Image(stock), img["h1-security"], C.R09)
        hit = {lo for lo, *_ in r["hits"]}
        check(r["verdict"] == "fail" and {0x82E2DE, 0x82E51E, 0x847E0C} <= hit,
              "r4 stock -> h1: FAIL at h1's hooks and at its blob (in NEW's closure only)", sorted(hex(x) for x in hit))
    else:
        print("[SKIP] r4: no STOCK argument")


def main():
    part_s()
    part_r(sys.argv[1] if len(sys.argv) > 1 else None)
    print(f"\n{passes} passed, {len(fails)} failed")
    for f in fails:
        print(f"  FAILED: {f}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
