@ v1_cmd69_gate.s -- R09 firmware 1.0 REVISION 2, item T1-10 (docs/20-r09-1.0-changes.md §2.1 "T1-10 `69` stub,
@ revision 2"; listing and bytes in tools/ref/rev2-sites.md §6). The revision-1 text (allow-list and
@ `e9 ee` refusals, part (a)) is withdrawn and kept only as patches/v1/withdrawn/v1_cmd69_gate-rev1.s.
@ BUILD ONLY WITH build_v1.py. Appended after h1's code (first free address 0x847f20); the BL at 0x82ba88 in the
@ stage-1 dispatcher's 69 case (old `ff f7 0e fc` = bl 0x82b2a8, the only call of cmd_69_measure_start) is
@ retargeted here by build_v1.py from the symbol v1_cmd69_gate (patches/v1/v1-t1-10-cmd69-gate.patch, "#hook").
@
@ Input: r0 = the received 6E40 frame (the dispatcher's r4; byte 0 = 0x69, byte 1 = type, byte 2 = sub byte).
@ No refusal and no reply of its own: every frame goes on to cmd_69_measure_start(frame) except a keep-alive.
@ (b) keep-alive: byte 2 == 0x03 returns at once (no call, no reply, no store) for every type EXCEPT 06, 0d, 0e,
@     where byte 2 is data (06: the sub-command, read at 0x82b436 and 0x82a522; 0d/0e: the duration low byte,
@     0x82b416). build_v1.py --no-keepalive drops exactly the three lines between the KEEPALIVE markers.
@ (c) a passing 69 03 clears the SpO2 result byte 0x20c0b0 (no earlier value is reported).
@ (d) if the running session's type (S+7 = 0x209d3b) is 0c: hr_close(0x1300) first (the start's close map has no
@     0c case and closes only user 1).
@ (e) a 69 06 frame sets the type-06 frame budget S+5 (0x209d39) to 0 (R2-18 bounds type 06 to 60 frames).
@
@ Registers: the pass-through call gets r0-r3 exactly as they were at entry (saved by the push, restored by the pop
@ right before the BL). r4 is saved and restored and never written. The dispatcher continues at 0x82ba8c
@ `b 0x82b9b2` = `pop {r4, pc}`. Stack: 24 bytes while deciding (the hr_close call runs at entry - 24), 8 bytes
@ during the pass-through call (entry - 8); both multiples of 8. No loop, no wait, no literal pool (addresses are
@ built with movs/lsls/adds). Stores: 0x20c0b0 (type 03) and 0x209d39 (type 06) only. ARMv6-M 16-bit plus BL.

        .thumb
        .syntax unified

        CMD69_START = 0x82b2a8          @ cmd_69_measure_start(frame)
        HR_CLOSE = 0x833f5e             @ hr_close(user bits)

v1_cmd69_gate:
        push    {r0, r1, r2, r3, r4, lr}
        ldrb    r1, [r0, #1]            @ type = byte 1
        movs    r3, #0x20
        lsls    r3, r3, #8
        adds    r3, #0x9d
        lsls    r3, r3, #8
        adds    r3, #0x34               @ r3 = 0x209d34, the 69 session struct S
        cmp     r1, #0x06
        beq     gate_t06                @ 06: byte 2 is the sub-command
        cmp     r1, #0x0d
        beq     gate_pass               @ 0d: byte 2 is the duration low byte
        cmp     r1, #0x0e
        beq     gate_pass               @ 0e: byte 2 is the duration low byte
@ KEEPALIVE-BEGIN (T1-10b)
        ldrb    r2, [r0, #2]            @ sub byte
        cmp     r2, #0x03
        beq     gate_out                @ keep-alive 69 t 03: ignore (no call, no reply)
@ KEEPALIVE-END (T1-10b)
        cmp     r1, #0x03
        bne     gate_pass
        movs    r2, #0x83
        lsls    r2, r2, #14
        adds    r2, #0xb0               @ r2 = 0x20c0b0, the SpO2 result byte
        movs    r1, #0
        strb    r1, [r2]                @ (c) a 69 03 start forgets the last SpO2 value
        b       gate_pass
gate_t06:
        movs    r2, #0
        strb    r2, [r3, #5]            @ (e) S+5 = 0: the type-06 frame budget starts at 0
gate_pass:
        ldrb    r2, [r3, #7]            @ the running session's type
        cmp     r2, #0x0c
        bne     gate_call
        movs    r0, #0x13
        lsls    r0, r0, #8
        bl      HR_CLOSE                @ (d) hr_close(0x1300): the 0c users the start's close map misses
gate_call:
        pop     {r0, r1, r2, r3}        @ r0-r3 exactly as at entry; sp = entry - 8
        bl      CMD69_START
        pop     {r4, pc}
gate_out:
        add     sp, #16                 @ drop the saved r0-r3
        pop     {r4, pc}
