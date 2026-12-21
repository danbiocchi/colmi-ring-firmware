@ h1_c0_guard.s -- 6E40 `c0` read allow-list ("c0-lite+E": app slot, OTA temp bank and the phase-E RAM windows) for
@ the h1 hardening image of the Colmi R09, vendor image RT09CR2_3.00.03_260929. ARMv6-M Thumb (Cortex-M0 class),
@ GNU-like syntax for tools/thumbasm.py.
@
@ Build: build_h1.py assembles this file as the SECOND `fwbuild.py build --append` blob, right after h1_rx_bound.s
@ (which is first at 0x847e0c), so the guard starts at 0x847e78 for the 3.00.03 image. The code is position
@ independent (pc-relative adr / literal loads only); the base only has to be 4-aligned. The only way in is the BL
@ that build_h1.py generates from the "#hook" directive of patches/drafts/h1-security-gate.patch (never an active
@ patch line, so fwbuild.py cannot build the hook without this blob):
@     #hook 0x82bbe0  fe f7 a2 fe -> bl c0_guard   = 1c f0 4a f9: c0 case stub bl 0x82a928 -> bl c0_guard (0x847e78)
@ Design and evidence: out/h1_c0_design.md (sections 1, 2, 3.3, 4). The instructions are the design's, unchanged; the
@ table is the design's "c0-lite+E" variant (3.3/3.4: all 7 windows, 168-byte blob), because ringread.py
@ phase E (timed-SpO2 capture) is one of the reads that must keep working on h1.
@
@ Contract (confirmed by disassembly of the vendor image, see the design notes section 1/2):
@   In:   r0 = r4 = the 16-byte frame (the stub does `mov r0, r4` at 0x82bbde), lr = 0x82bbe5. The stub is reached
@         only through `cmp r0, #0xc0; beq` at 0x82b9aa, so frame[0] == 0xc0 here.
@   Out:  a tail call (bx r3) with lr unchanged, so the callee returns straight into the stub (0x82bbe4 `b 0x82b9b2`
@         = pop {r4, pc}), exactly like the vendor handler 0x82a928, which tail-calls the sender 0x82a76a.
@   Uses: r0-r3 only (caller-saved). No stack, no RAM, no other register. Peak stack is the vendor path's.
@   Allowed: sender 0x82a76a(r0 = 0xc0, r1 = addr, r2 = len 1..512) with the CHECKED values: what is checked is
@         exactly what is read (the sender reads [addr, addr+len) and nothing else).
@   Refused: cmd6e40_reply_unsupported 0x82aae2(r0 = 0xc0): one frame {c0, ee, 00.., ae}, the r4 "unsupported" reply.
@
@ Decode = the vendor handler 0x82a928..0x82a966: addr = BE u32 of bytes 1..4, len = BE u32 of bytes 5..8,
@ len == 0 (all 32 bits) -> 16, len > 512 (unsigned) -> 512. Bytes 9..14 are ignored, as by the vendor handler.
@
@ Range check without wrap-around: allow iff lo <= addr < hi and len <= hi - addr for some window. hi - addr is
@ computed only after addr < hi is known, so it is >= 1 and cannot borrow, and addr + len is never computed.
@ Example: addr 0xfffffff0, len 0x20 (a 32-bit addr+len would wrap to 0x10) fails `addr < hi` for every window.
@ Window bounds are 4-aligned because the ROM memcpy 0x3f848 reads the source with aligned word loads.

SENDER      = 0x0082a76a                @ c0 sender (op, addr, len): 14-byte reply frames, ROM memcpy 0x3f848
UNSUPPORTED = 0x0082aae2                @ cmd6e40_reply_unsupported (op): {op|0x80, 0xee}
LEN_MAX     = 512                       @ the vendor clamp (0x82a954..0x82a95c)

        .syntax unified
        .thumb
c0_guard:
        ldrb    r1, [r0, #1]            @ addr = big-endian u32 of frame bytes 1..4 (as 0x82a92a..0x82a93c)
        ldrb    r2, [r0, #2]
        lsls    r1, r1, #8
        orrs    r1, r2
        ldrb    r2, [r0, #3]
        lsls    r1, r1, #8
        orrs    r1, r2
        ldrb    r2, [r0, #4]
        lsls    r1, r1, #8
        orrs    r1, r2
        ldrb    r2, [r0, #5]            @ len = big-endian u32 of frame bytes 5..8 (as 0x82a93e..0x82a950)
        ldrb    r3, [r0, #6]
        lsls    r2, r2, #8
        orrs    r2, r3
        ldrb    r3, [r0, #7]
        lsls    r2, r2, #8
        orrs    r2, r3
        ldrb    r3, [r0, #8]
        lsls    r2, r2, #8
        orrs    r2, r3                  @ Z = (len == 0), on all 32 bits like the vendor `adds` at 0x82a950
        bne     len_nz
        movs    r2, #16                 @ len 0 -> 16 (as 0x82a966)
len_nz: movs    r3, #1
        lsls    r3, r3, #9              @ r3 = 512 = LEN_MAX
        cmp     r2, r3
        bls     len_ok                  @ unsigned compare, as `bls` at 0x82a95a
        mov     r2, r3                  @ len > 512 -> 512
len_ok: adr     r3, windows             @ r3 -> {lo, hi} word pairs, a pair with hi == 0 ends the table
next:   ldr     r0, [r3, #4]            @ hi
        cmp     r0, #0
        beq     deny                    @ end of table: no window matched
        cmp     r1, r0
        bhs     skip                    @ addr >= hi: not this window
        subs    r0, r0, r1              @ room = hi - addr (>= 1 here, no borrow possible)
        cmp     r2, r0
        bhi     skip                    @ len > room: [addr, addr+len) would run past hi
        ldr     r0, [r3, #0]            @ lo
        cmp     r1, r0
        bhs     allow                   @ lo <= addr, and addr + len <= hi from above
skip:   adds    r3, #8
        b       next
allow:  movs    r0, #0xc0               @ opcode (the vendor handler passes frame[0], which is 0xc0 at this stub)
        ldr     r3, =SENDER + 1         @ Thumb bit set
        bx      r3                      @ sender(0xc0, addr, len): reads exactly the checked range
deny:   movs    r0, #0xc0
        ldr     r3, =UNSUPPORTED + 1
        bx      r3                      @ reply {c0, ee, 00.., ae}
        .pool                           @ 2-byte nop pad, then the two literals

@ Window table: [lo, hi) pairs, 4-aligned, read-only in flash (RAM corruption cannot change it). out/h1_c0_design.md
@ 3.3, variant "c0-lite+E" (3.4). Flash windows first (ringread phase A, the post-update checks), then the five phase-E
@ RAM windows, in the order of c0lite_proto.py's WINDOWS_FLASH + WINDOWS_RAM (test_hardening.py compares the blob with
@ that independent encoder).
@ Phase E reads (ringread.py phase_e): 0x208550/16 (hr_drv_ctx, +0x0c = block pointer B = 0x20c300, static: design
@ 3.2), B+0x9c/0x5c and B+0x9c/0x0e (W5a), B+0x228/0x5c (W5b), 0x20dc5c..0x20df1f in chunks (W6), 0x20c11a/16 (W4).
@ The RAM windows hold driver / sensor / PPG / SpO2-library state only (design 3.3: 0 secret hits in both B dumps
@ with the D RAM dump; "never holds key material" is inferred from ownership). They show live HR/SpO2/PPG values to
@ any nearby device, like the unauthenticated 6E40 `69` / history commands already do (inferred: small extra exposure).
@ Refused by construction (outside every window): ROM 0x0-0x7ffff; RAM below 0x208550 (FT2 shadow 0x202cf1, cfg+0x238
@ copy 0x20039c, ROM-patch code, stacks), 0x208560-0x20c117 (address copies 0x209e2f / 0x20a486, the DE5B receive /
@ OTA / mailbox state), 0x20c12c-0x20c39b, 0x20c3f8-0x20c527, 0x20c584-0x20dc5b (factory_info 0x20d234-0x20d241),
@ 0x20df20+ (heap 0x210000+); flash 0x800000-0x825fff (factory key fields, OEM config), the FTL 0x84a000-0x84dfff
@ (pairing keys), history 0x872000+, the flash alias 0x1800000+, peripherals 0x40000000+, system space 0xe0000000+.
@ W2 holds the raw-flash area 0x850000-0x86ffff that DE5B 61 can write: W2 is safe only together with the DE5B 60-63
@ gate of h1 (r4-de5b-raw-flash-gate.patch); without it, 61 could copy RAM there and c0 could read it back.
        .balign 4
windows:
        .word   0x00826000, 0x0084a000  @ W1 app slot: header, app, appended code, erased tail; ends where the FTL starts
        .word   0x0084e000, 0x00872000  @ W2 OTA temp bank: last uploaded image + erased tail; history starts at 0x872000
        .word   0x00208550, 0x00208560  @ W3 hr_drv_ctx +0x00..+0x0f (phase E reads ctx+0x0c = B)
        .word   0x0020c118, 0x0020c12c  @ W4 hr_sample_seq .. accelerometer copy (hr_manual_flag 0x20c11a)
        .word   0x0020c39c, 0x0020c3f8  @ W5a vc_dev 0x20c300 slot 0: B+0x9c, count + 40 samples
        .word   0x0020c528, 0x0020c584  @ W5b vc_dev slot 1: B+0x228, count + 40 samples
        .word   0x0020dc5c, 0x0020df20  @ W6 SpO2 library state (smoother 0x20de84, valid flag 0x20df0c)
        .word   0, 0                    @ end of table
