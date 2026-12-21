@ WITHDRAWN: revision-1 text of v1_cmd69_gate.s (T1-10 part (a) allow-list and e9 ee refusals), kept for the
@ record only (doc 20 revision 2, 2026-12-18). build_v1.py reads tools/v1_cmd69_gate.s, never this file.
@ v1_cmd69_gate.s -- R09 firmware 1.0, item T1-10 (docs/20-r09-1.0-changes.md §2.1).
@ BUILD ONLY WITH build_v1.py. Appended after h1's code (first free address 0x847f20); the BL at 0x82ba88 in the
@ stage-1 dispatcher's 69 case (old `ff f7 0e fc` = bl 0x82b2a8, the only call of cmd_69_measure_start) is
@ retargeted here by build_v1.py from the symbol v1_cmd69_gate (patches/v1/v1-t1-10-cmd69-gate.patch, "#hook").
@
@ Input: r0 = the received 6E40 frame (the dispatcher's r4; byte 0 = 0x69, byte 1 = type, byte 2 = sub byte).
@ (a) allow-list (decision 4: 01, 0b, 0d; decision 3: 03 refused, so part (c) of doc 20 is not built):
@       0x0d            -> cmd_69_measure_start(frame), always (byte 2 is the low byte of the duration);
@       0x01, 0x0b      -> (b) below, then cmd_69_measure_start(frame);
@       any other type  -> 0x82aae2(0x69): the existing default-case reply `e9 ee` (one frame), nothing else.
@ (b) keep-alive (decision 12): for 0x01 and 0x0b, a frame with byte 2 == 0x03 (the app's keep-alive `69 t 03`)
@       returns at once: no call, no reply, so a running session is not restarted at tick 0.
@     build_v1.py --no-keepalive drops exactly the lines between the two KEEPALIVE markers (needed only if the
@     app-cadence test shows h1 does not restart the session); the allow-list stays.
@
@ Registers: the pass-through call gets r0-r3 exactly as they were at entry (saved by the push, restored by the pop
@ right before the BL), so cmd_69_measure_start sees the same arguments as from the original BL. r4 is saved and
@ restored and never written. Clobbers: r0-r3, r12 (only inside the callees), lr, flags -- the same set the
@ original `bl 0x82b2a8` clobbers. The dispatcher continues at 0x82ba8c `b 0x82b9b2` = `pop {r4, pc}`.
@ Stack: 24 bytes while deciding, 8 bytes during the pass-through call; sp is a multiple of 8 below the entry sp at
@ both calls. No loop, no wait, no store to memory other than the push. ARMv6-M 16-bit instructions plus BL.

        .thumb
        .syntax unified

        CMD69_START = 0x82b2a8          @ cmd_69_measure_start(frame)
        REPLY_UNSUPPORTED = 0x82aae2    @ cmd6e40_reply_unsupported(op): sends {op|0x80, 0xee}, checksum

v1_cmd69_gate:
        push    {r0, r1, r2, r3, r4, lr}
        ldrb    r1, [r0, #1]            @ type
        cmp     r1, #0x0d
        beq     gate_pass               @ 0d: raw HR stream, always passes
        cmp     r1, #0x01
        beq     gate_meas               @ 01: HR
        cmp     r1, #0x0b
        bne     gate_refuse             @ not 01 / 0b / 0d: refuse
gate_meas:
@ KEEPALIVE-BEGIN (T1-10b)
        ldrb    r2, [r0, #2]            @ sub byte
        cmp     r2, #0x03
        beq     gate_out                @ keep-alive 69 t 03: ignore (no call, no reply)
@ KEEPALIVE-END (T1-10b)
gate_pass:
        pop     {r0, r1, r2, r3}        @ r0-r3 exactly as at entry; sp = entry - 8
        bl      CMD69_START
        pop     {r4, pc}
gate_refuse:
        movs    r0, #0x69
        bl      REPLY_UNSUPPORTED       @ e9 ee
gate_out:
        add     sp, #16                 @ drop the saved r0-r3
        pop     {r4, pc}
