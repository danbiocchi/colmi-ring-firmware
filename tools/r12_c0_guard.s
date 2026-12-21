@ r12_c0_guard.s -- 6E40 `c0` read allow-list for the r12h1 image of the COLMI R12, vendor image
@ RT11CR_1.00.08_250514 (sha256 3223c2a3...). ARMv6-M Thumb (Cortex-M0 class), GNU-like syntax for
@ tools/thumbasm.py. Design notes: PLAN (not published). Not built into any image by itself.
@
@ PORT OF h1_c0_guard.s (the R09 guard of the h1 image). The INSTRUCTIONS are the R09's, unchanged, in the same
@ order; only these differ (PLAN 3.4, 3.5; c0 reads limited to the app slot):
@     SENDER       0x82a76a -> 0x82a6f8   (literal word +0x60 holds SENDER | 1 = 0x82a6f9)
@     UNSUPPORTED  0x82aae2 -> 0x82aa8e   (literal word +0x64 holds UNSUPPORTED | 1 = 0x82aa8f)
@     window table 7 windows (W1, W2, 5 RAM) -> W1 0x826000-0x84a000 only, then the (0, 0) terminator
@ LEN_MAX 512 and the default length 0x10 are the same on the R12. build_r12fix.py checks that the assembled code
@ bytes +0x00..+0x5f equal the R09 guard's, the two literals and the table.
@
@ Build: build_r12fix.py assembles this file as the SECOND `fwbuild.py build --append` blob of r12h1, right after
@ r12_rx_bound.s (first, at 0x848784, 108 bytes), so the guard starts at 0x8487f0 and its table at 0x848858. The
@ code is position independent (pc-relative adr / literal loads only). The only way in is the BL that
@ build_r12fix.py generates from the "#hook" directive of patches/r12-r6/r12-security-gate.patch:
@     #hook 0x82b908  fe f7 b2 ff -> bl c0_guard   (c0 case stub: bl 0x82a870 -> bl c0_guard)
@
@ Contract (R12 sites from PLAN 3.2 / notes-port 3.1):
@   In:   r0 = r4 = the 16-byte frame (the stub does `mov r0, r4` at 0x82b906), lr = 0x82b90d (the stub's next
@         instruction 0x82b90c). frame[0] == 0xc0 at this stub.
@   Out:  a tail call (bx r3) with lr unchanged, so the callee returns straight into the stub, as the vendor handler
@         0x82a870 does (it ends in `b 0x82a6f8`, the sender).
@   Uses: r0-r3 only (caller-saved). No stack, no RAM, no other register.
@   Allowed: sender 0x82a6f8(r0 = 0xc0, r1 = addr, r2 = len 1..512) with the CHECKED values.
@   Refused: reply_unsupported 0x82aa8e(r0 = 0xc0): one frame {c0, ee, 00.., ae}.
@
@ Decode = the vendor handler 0x82a870: addr = BE u32 of bytes 1..4, len = BE u32 of bytes 5..8, len == 0 (all 32
@ bits) -> 16, len > 512 (unsigned) -> 512. Bytes 9..14 are ignored.
@
@ Range check without wrap-around: allow iff lo <= addr < hi and len <= hi - addr for some window. hi - addr is
@ computed only after addr < hi is known, so it is >= 1 and cannot borrow, and addr + len is never computed.

SENDER      = 0x0082a6f8                @ R12 c0 sender (op, addr, len)
UNSUPPORTED = 0x0082aa8e                @ R12 reply_unsupported (op): {op|0x80, 0xee}
LEN_MAX     = 512                       @ the vendor clamp

        .syntax unified
        .thumb
c0_guard:
        ldrb    r1, [r0, #1]            @ addr = big-endian u32 of frame bytes 1..4
        ldrb    r2, [r0, #2]
        lsls    r1, r1, #8
        orrs    r1, r2
        ldrb    r2, [r0, #3]
        lsls    r1, r1, #8
        orrs    r1, r2
        ldrb    r2, [r0, #4]
        lsls    r1, r1, #8
        orrs    r1, r2
        ldrb    r2, [r0, #5]            @ len = big-endian u32 of frame bytes 5..8
        ldrb    r3, [r0, #6]
        lsls    r2, r2, #8
        orrs    r2, r3
        ldrb    r3, [r0, #7]
        lsls    r2, r2, #8
        orrs    r2, r3
        ldrb    r3, [r0, #8]
        lsls    r2, r2, #8
        orrs    r2, r3                  @ Z = (len == 0), on all 32 bits like the vendor
        bne     len_nz
        movs    r2, #16                 @ len 0 -> 16
len_nz: movs    r3, #1
        lsls    r3, r3, #9              @ r3 = 512 = LEN_MAX
        cmp     r2, r3
        bls     len_ok                  @ unsigned compare, as the vendor `bls`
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
allow:  movs    r0, #0xc0               @ opcode (frame[0] is 0xc0 at this stub)
        ldr     r3, =SENDER + 1         @ Thumb bit set
        bx      r3                      @ sender(0xc0, addr, len): reads exactly the checked range
deny:   movs    r0, #0xc0
        ldr     r3, =UNSUPPORTED + 1
        bx      r3                      @ reply {c0, ee, 00.., ae}
        .pool                           @ 2-byte nop pad, then the two literals

@ Window table: [lo, hi) pairs, 4-aligned, read-only in flash. The app slot only.
@ W1 ends at the slot end 0x84a000 = the FTL start (R4 p2, the ring's own OEM config). No temp-bank window (W2), no
@ ROM window, no RAM window. Refused by construction: ROM, all RAM, flash 0x800000-0x825fff, the FTL
@ 0x84a000-0x84dfff, the temp bank 0x84e000-0x871fff, 0x872000+, the flash alias, peripherals, system space.
        .balign 4
windows:
        .word   0x00826000, 0x0084a000  @ W1 app slot: header, app, appended code, erased tail; ends where the FTL starts
        .word   0, 0                    @ end of table
