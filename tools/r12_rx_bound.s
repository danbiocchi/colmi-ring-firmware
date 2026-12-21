@ r12_rx_bound.s -- bounds for the DE5B receive path and the OTA 03 flash writes of the COLMI R12, vendor image
@ RT11CR_1.00.08_250514 (sha256 3223c2a3...). ARMv6-M Thumb (Cortex-M0 class), GNU-like syntax for
@ tools/thumbasm.py. Design notes: PLAN (not published). Not built into any image by itself.
@
@ PORT OF h1_rx_bound.s (the R09 blob of image u1 and h1). The INSTRUCTIONS are the R09's,
@ unchanged, in the same order; only these values differ (PLAN 3.4, notes-port 4.1):
@     RX_STATE       0x20a67c -> 0x20a6d8   (literal word +0x50)
@     RX_BUF         0x20a684 -> 0x20a6e0   (literal word +0x58)
@     OTA_CHUNK_BUF  0x20aba4 -> 0x20ac00   (literal word +0x68)
@     OTA03_BADLEN   0x82e512 -> 0x82e1d2   (documentation only: reached as lr - 0x10, never a literal)
@ RX_BUF_LEN 0x504, MEMCPY 0x3f848 (same ROM), OTA_TEMP 0x84e000 and OTA_TEMP_SIZE 0x24000 are the same on the R12.
@ build_r12fix.py checks that the assembled code bytes +0x00..+0x4f equal the R09 blob's, and the literal set.
@ THIS CODE IS ON THE UPDATE PATH. It ships first as its own image step (r12u1 = vendor + r12-de5b-rx-bound.patch +
@ this blob), then inside r12h1 at the same address.
@
@ Build: build_r12fix.py assembles this file at the FIRST `fwbuild.py build --append` address of the R12 file
@ (0x848784) in both r12u1 and r12h1, so the hook BLs are the same in both. The hooks are the "#hook" directives of
@ patches/r12-r6/r12-de5b-rx-bound.patch (comments to fwbuild.py); only build_r12fix.py turns them into BLs.
@
@ R12 sites (PLAN 3.2, 3.4; r12-lines.csv): the receive function 0x82df26 (instruction-identical to the R09's
@ 0x82e252), its state-1 append `bl 0x3f848` at 0x82dfb2, the caller continues at 0x82dfb6 (got += r4), the vendor
@ reset 0x82dfc8 (memclr of the 0x50c-byte state at 0x20a6d8). rx_buf 0x20a6e0..0x20abe3 (0x504 bytes). The OTA 03
@ handler 0x82e18a: r5 = 0x20ac00 - 0x18, written at [r5, #0xc], callback at [r5, #0x14]; the replaced loads at
@ 0x82e1de/0x82e1e0 are `ldr r6, =0x84e000; ldr r1, =0x20ac00`; the status-1 exit 0x82e1d2 holds the same 12 bytes
@ as R09 0x82e512. The GATT write callback cuts the fragment length to 8 bits (`uxtb` at 0x82d6da).
@
@ Two independent bounds (R09 design, doc 17):
@   1. rx_append (hook 0x82dfb2) stores at most min(declared length, 0x504) - got bytes and reports the stored count
@      back, so a state-1 append never takes got past min(declared, 0x504). The patch file also sends the
@      "declared > 0x504" error path into the vendor's own state reset 0x82dfc8.
@   2. ota03_check (hook 0x82e1de) refuses an OTA 03 chunk unless written + bytes <= 0x24000 (a constant: the temp
@      bank 0x84e000..0x871fff), any chunk once written >= 0x24000, and a first chunk shorter than the 0x50-byte
@      wrapper.
@ Legitimate traffic (frames of exactly 6 + declared bytes, declared <= 0x504, an image of at most 0x24000 bytes) is
@ meant to run exactly as before (to be shown in stage 2 emulation; nothing here is emulated).

RX_STATE      = 0x0020a6d8              @ R12 receive state: +0 state, +1 cmd, +2 got (u16), +4 declared len (u16)
RX_BUF        = 0x0020a6e0              @ R12 receive buffer (RX_STATE + 8)
RX_BUF_LEN    = 0x504                   @ 0x50c - 8, the vendor's own limit
MEMCPY        = 0x0003f848              @ ROM memcpy(dst, src, n); keeps r4-r7 (same ROM as the R09)
OTA_TEMP      = 0x0084e000              @ OTA temp bank, where 03 writes (literal of the vendor's 0x82e1de load)
OTA_CHUNK_BUF = 0x0020ac00              @ R12 ota_chunk_buf (literal of the vendor's 0x82e1e0 load)
OTA_TEMP_SIZE = 0x00024000              @ temp bank 0x84e000..0x871fff = ROM app slot 0x826000..0x849fff
OTA03_BADLEN  = 0x0082e1d2              @ R12 03 handler "n - 2 > 0x600" path: status 1, return 1 (reached as lr - 0x10)

        .syntax unified
        .thumb

@ ---------------------------------------------------------------------------------------------------- rx_append
@ Entered by the BL at 0x82dfb2 in the receive function's state 1 (was `bl 0x3f848`, memcpy).
@ In: r0 = dst = rx_buf + got, r1 = src = the GATT data, r2 = n = r4 = the fragment length (<= 255), r3 = dst.
@ Out: memcpy(dst, src, n') with n' = min(n, max(0, rx_buf + min(declared, 0x504) - dst)), and r4 = n'.
@   The caller continues at 0x82dfb6: got = (got + r4) & 0xffff, then `got >= declared` -> frame complete.
@   Uses r0-r4 and ip; no stack, no RAM write of its own.
rx_append:
        ldr     r3, =RX_STATE
        ldrh    r4, [r3, #4]            @ declared payload length of the frame being collected (stored by state 0)
        ldr     r3, =RX_BUF_LEN
        cmp     r4, r3
        bls     ra_cap
        mov     r4, r3                  @ cap = min(declared, 0x504) (declared > 0x504 cannot reach state 1 any more)
ra_cap: ldr     r3, =RX_BUF
        adds    r4, r4, r3              @ end = rx_buf + cap
        cmp     r0, r4
        bhs     ra_full                 @ dst >= end (unsigned): no byte of this fragment belongs to the frame
        subs    r4, r4, r0              @ room = end - dst, >= 1 (dst >= rx_buf: got is a u16 added to rx_buf)
        cmp     r2, r4
        bls     ra_fits
        mov     r2, r4                  @ n = room: bytes past the declared length / the buffer end are dropped
ra_fits:
        mov     r4, r2                  @ r4 = bytes stored, added to got by the caller
        ldr     r3, =MEMCPY + 1         @ Thumb bit set
        mov     ip, r3
        mov     r3, r0                  @ r3 = dst, as the vendor call site leaves it (dead at memcpy)
        bx      ip                      @ tail call memcpy(dst, src, n'), lr unchanged: returns to 0x82dfb6
ra_full:
        movs    r4, #0                  @ nothing stored, got unchanged
        bx      lr

@ -------------------------------------------------------------------------------------------------- ota03_check
@ Entered by the BL at 0x82e1de in the OTA 03 handler 0x82e18a, which replaces `ldr r6, =0x84e000; ldr r1, =0x20ac00`
@ (0x82e1de is the target of `bls` at 0x82e1d0, the "n - 2 <= 0x600" exit; PLAN 3.2 "ways in").
@ In: r0 = ota_last_seq (0 = first chunk, which carries the 0x50-byte file wrapper), r4 = n - 2 (<= 0x600) = chunk
@   data bytes, r5 = 0x20ac00 - 0x18 (OTA block: +0x0c ota_bytes_written), r7 = chunk data, sp = the handler's frame.
@ Allowed: r6 = 0x84e000 and r1 = 0x20ac00 (the two replaced loads), r0, r4, r5, r7, sp unchanged.
@ Refused: continue at 0x82e1d2 with sp unchanged (status 1 through the status callback, handler returns 1), the
@   vendor's answer to an over-long chunk. The jump target is computed from lr: ota03_check has exactly one caller,
@   the BL at 0x82e1de, so lr = 0x82e1e3 on entry and lr - 0x10 = 0x82e1d3 = 0x82e1d2 | Thumb bit (build_r12fix.py
@   checks this against the hook site and checks the 12 bytes at 0x82e1d2).
@ Uses r1-r3 (and r6 on the allowed path); no stack, no RAM write.
ota03_check:
        mov     r1, r4                  @ bytes this chunk writes to flash ...
        cmp     r0, #0
        bne     oc_room
        subs    r1, #0x50               @ ... minus the 0x50-byte wrapper for the first chunk
        blo     oc_refuse               @ borrow (C clear): first chunk shorter than the wrapper
oc_room:
        ldr     r2, [r5, #0xc]          @ written = ota_bytes_written (RAM: treated as untrusted)
        ldr     r3, =OTA_TEMP_SIZE
        cmp     r2, r3
        bhs     oc_refuse               @ written >= 0x24000: the bank is full or written is forged
        subs    r3, r3, r2              @ room = 0x24000 - written, >= 1 after the check above
        cmp     r1, r3
        bhi     oc_refuse               @ written + bytes > 0x24000: the chunk would leave the temp bank
        ldr     r6, =OTA_TEMP           @ the two loads the BL replaced, same values
        ldr     r1, =OTA_CHUNK_BUF
        bx      lr
oc_refuse:
        mov     r3, lr                  @ 0x82e1e3: return address of the only caller, BL at 0x82e1de (Thumb bit set)
        subs    r3, #0x10               @ 0x82e1d3 = OTA03_BADLEN + 1
        bx      r3                      @ status 1, return 1 (lr is not used on that path)
        .pool
