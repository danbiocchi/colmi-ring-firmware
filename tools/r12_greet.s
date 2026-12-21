@ r12_greet.s -- greeting for the r12g1 image of the COLMI R12 (r12h1 + this blob). ARMv6-M Thumb (Cortex-M0 class),
@ GNU-like syntax for tools/thumbasm.py. Not built into any image by itself: build_r12greet.py
@ assembles it at the first 4-aligned address after the r12h1 image end (0x848868) and appends it.
@
@ What it does: on the FIRST tap after each restart the 5-cell screen scrolls a greeting (4 blanks, the text, 5 blanks;
@ 21 windows of 380 ms, about 8 s). Every later tap, and any tap while the screen is blocked, takes the stock path.
@ A tap during the scroll ends it and takes the stock path for that tap.
@
@ Ways in (both made by build_r12greet.py, nothing else):
@   greet_tap   the BL at 0x83ac18 in the P1_1 tap timer callback 0x83abba (was `bl 0x83a92a`, the page change).
@               In: r0 = event (0x0f wake or 0x11 next page). Return value unused (the caller goes on to 0x83ac2a).
@   greet_step  a one-shot software timer, armed through qc_timer_restart 0x829ba0 with the handle word 0x20ca60.
@               0x20ca60 held the page-change tick before: edit A (0x83a944 `str r0, [r1]` -> nop) stops that write,
@               so the word is zero from boot (.bss) until the timer is created here.
@
@ RAM written: 0x20ca5a (state) and 0x20ca5b (pos) only, plus the stack. The timer handle 0x20ca60 is written by
@ the firmware's own timer create inside 0x829ba0, not by this code.
@   state 0 = not shown yet (boot value), 1 = scrolling, 2 = done. Any other value: treated as done.
@   pos   = index of the first of the five cells into TEXT; bounds-checked (pos < 21) before it is used.
@ External calls (BL only): 0x828bd4 (screen blocked?), 0x83a92a (page change), 0x83a6f6 (send a 16-byte screen
@ frame), 0x829ba0 (qc_timer_restart). The stack stays 8-byte aligned at every call (push of an even register count,
@ a 16-byte frame).

DISP_BLOCKED  = 0x00828bd4              @ returns != 0 when the screen may not change now (0x83a92a's own first test)
PAGE_CHANGE   = 0x0083a92a              @ page change (event): the stock tap action
DISP_SEND     = 0x0083a6f6              @ (frame, 16): sends 55 aa + the 16-byte payload over the screen UART
TIMER_RESTART = 0x00829ba0              @ qc_timer_restart(&handle, callback | 1, ms, reload)
DISP_REC      = 0x0020ca48              @ screen module record; +3 / +4 are copied into payload bytes 8 / 9
GREET_STATE   = 0x0020ca5a              @ record +0x12 (unused padding before the P1_1 timer handle 0x20ca5c)
GREET_TIMER   = 0x0020ca60              @ the greeting's timer handle (was the page-change tick, see edit A)
N_WIN         = 21                      @ windows: len(TEXT) - 5 + 1
STEP_MS       = 380                     @ time per window
ON_TIME       = 10                      @ payload byte 7: screen on-time in 100 ms units

        .syntax unified
        .thumb

@ ------------------------------------------------------------------------------------------------------ greet_tap
greet_tap:
        push    {r4, lr}                @ 8 bytes
        mov     r4, r0                  @ keep the event
        ldr     r1, =GREET_STATE
        ldrb    r0, [r1, #0]            @ state
        cmp     r0, #0
        bne     gt_seen
        bl      DISP_BLOCKED            @ state 0: may the screen change now?
        cmp     r0, #0
        bne     gt_stock                @ blocked: stock path, state stays 0 (the next tap tries again)
        ldr     r1, =GREET_STATE
        movs    r0, #1
        strb    r0, [r1, #0]            @ state = 1
        movs    r0, #0
        strb    r0, [r1, #1]            @ pos = 0
        bl      greet_step              @ first window now, then the timer
        pop     {r4, pc}                @ no page change for this tap
gt_seen:
        cmp     r0, #1
        bne     gt_stock                @ done (2) or any other value: stock path
        movs    r0, #2
        strb    r0, [r1, #0]            @ a tap during the scroll ends it
gt_stock:
        mov     r0, r4
        bl      PAGE_CHANGE             @ the stock action for this tap
        pop     {r4, pc}

@ ----------------------------------------------------------------------------------------------------- greet_step
@ Timer callback (its argument is ignored) and the first window from greet_tap.
greet_step:
        push    {r4, r5, r6, lr}        @ 16 bytes (r6 only keeps the stack 8-byte aligned)
        sub     sp, #16                 @ the 16-byte frame; 32 bytes in all
        ldr     r4, =GREET_STATE        @ r4 = &state; pos is at r4 + 1
        ldrb    r0, [r4, #0]
        cmp     r0, #1
        bne     gs_out                  @ not scrolling: nothing, no re-arm
        ldrb    r5, [r4, #1]            @ pos (RAM: bounds-checked here, before any use)
        cmp     r5, #N_WIN
        blo     gs_send
        movs    r0, #2
        strb    r0, [r4, #0]            @ all windows shown: state = 2, no re-arm (the one-shot timer stays dormant)
        b       gs_out
gs_send:
        movs    r0, #0
        str     r0, [sp, #0]            @ frame = 16 zero bytes
        str     r0, [sp, #4]
        str     r0, [sp, #8]
        str     r0, [sp, #12]
        mov     r1, sp                  @ r1 = frame (stack)
        movs    r0, #3
        strb    r0, [r1, #0]            @ byte 0 = 3
        movs    r0, #1
        strb    r0, [r1, #1]            @ byte 1 = 1 (mode of the word pages)
        adr     r2, greet_text
        adds    r2, r2, r5              @ &TEXT[pos], pos <= 20: the five reads below end at TEXT[24]
        ldrb    r0, [r2, #0]
        strb    r0, [r1, #2]            @ bytes 2..6 = TEXT[pos..pos+4], the five cells
        ldrb    r0, [r2, #1]
        strb    r0, [r1, #3]
        ldrb    r0, [r2, #2]
        strb    r0, [r1, #4]
        ldrb    r0, [r2, #3]
        strb    r0, [r1, #5]
        ldrb    r0, [r2, #4]
        strb    r0, [r1, #6]
        movs    r0, #ON_TIME
        strb    r0, [r1, #7]            @ byte 7 = on-time, 1 s
        ldr     r2, =DISP_REC
        ldrb    r0, [r2, #3]
        strb    r0, [r1, #8]            @ byte 8 = [0x20ca48 + 3], as the page renderer 0x837fde
        ldrb    r0, [r2, #4]
        strb    r0, [r1, #9]            @ byte 9 = [0x20ca48 + 4]; bytes 10..15 stay 0
        mov     r0, sp
        movs    r1, #16
        bl      DISP_SEND               @ send the window
        adds    r5, r5, #1
        strb    r5, [r4, #1]            @ pos += 1 (<= 21)
        ldr     r0, =GREET_TIMER
        ldr     r1, =greet_step + 1     @ Thumb bit set
        ldr     r2, =STEP_MS
        movs    r3, #0                  @ one-shot
        bl      TIMER_RESTART           @ next window in 380 ms
gs_out:
        add     sp, #16
        pop     {r4, r5, r6, pc}
        .pool

@ TEXT: 25 cells, segment bits a=0x01 b=0x02 c=0x04 d=0x08 e=0x10 f=0x20 g=0x40. Four blanks, the greeting
@ "HELLO" padded with blanks to 16 cells (build_r12greet2.py --greeting
@ replaces these 16 cells), five blanks. Then 3 zero bytes so the blob ends 4-aligned (never read:
@ the last read is TEXT[20 + 4] = TEXT[24]).
        .balign 4
greet_text:
        .byte   0x00, 0x00, 0x00, 0x00
        .byte   0x76, 0x79, 0x38, 0x38, 0x3f, 0x00, 0x00, 0x00
        .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        .byte   0x00, 0x00, 0x00, 0x00, 0x00
greet_end:
        .byte   0x00, 0x00, 0x00
