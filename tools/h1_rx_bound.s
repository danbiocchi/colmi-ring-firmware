@ h1_rx_bound.s -- bounds for the DE5B receive path and the OTA 03 flash writes of the Colmi R09, vendor image
@ RT09CR2_3.00.03_260929. ARMv6-M Thumb (Cortex-M0 class), GNU-like syntax for tools/thumbasm.py.
@ ON HARDWARE as image u1 since 2026-12-05 (doc 09 5.8-5.9); in h1 still a draft, not flashed.
@ THIS CODE IS ON THE UPDATE PATH (doc 09 rule 4.5 says never touch it): it ships only
@ as its own image step (build_h1.py --variant u1 = vendor + this change only) before it goes into h1, and it needs a
@ reviewed pathcheck KNOWN entry. Patch lines: patches/drafts/h1-de5b-rx-bound.patch.
@
@ Build: build_h1.py assembles this file at the FIRST `fwbuild.py build --append` address (0x847e0c for 3.00.03) in
@ both images that use it (u1 and h1), so the hook BLs are the same in both. The hooks are the "#hook" directives of
@ h1-de5b-rx-bound.patch (comments to fwbuild.py); only build_h1.py turns them into BLs, from this blob's symbols, so
@ fwbuild.py cannot build a hook without this blob. In h1 the c0 guard (h1_c0_guard.s) is the second blob.
@
@ The bug (confirmed by disassembly of the vendor image and in emulation, review_h1_bypass.py R3/R3b/R4):
@   de5b_rx_fragment 0x82e252, state 1 (0x82e2d4..0x82e2e8): memcpy(rx_buf + got, data, n); got += n -- no bound.
@   rx_buf is 0x20a684..0x20ab87 (0x504 bytes); the OTA block follows at 0x20ab88: ota_type 0x20ab8c, ota_state
@   0x20ab8d, ota_last_seq 0x20ab92, ota_file_size 0x20ab94, ota_bytes_written 0x20ab98, ota_status_cb 0x20aba0.
@   - The bytes after the declared length in the last fragment are copied too: a 0x504-byte frame with up to 249
@     trailing bytes (GATT writes are cut to 8 bits at 0x82da06 `uxtb`) overwrites the OTA block. That gives a
@     call through an attacker-chosen ota_status_cb (R3) or forged OTA counters that make the next OTA 03 chunk
@     erase and write 0x84e000 + written with a 32-bit wrap, i.e. ANY flash sector (R3b: the FTL bond page 0x84b000,
@     OEM config 0x801000, the app header 0x826000).
@   - A first fragment that declares more than 0x504 bytes gets a status reply (0x82e2ae..0x82e2b6) but stays in
@     state 1 (no packet timer), so every later fragment is appended without any bound (R4: 52 KB, up to 0x217306).
@   - got (not the declared length) is the length frame_complete 0x82e14e hands to de5b_mailbox_post 0x82e7a6, which
@     copies got bytes into the 0x600-byte mailbox 0x20b1a8: with got > 0x600 that copy overflows too.
@   So the overflow is NOT "up to one fragment" (out/h1_c0_design.md 6.4 understates it); it reaches the OTA
@   counters and the callback pointer, and through OTA 03 every flash sector.
@ Two independent bounds, so that neither alone has to be perfect:
@   1. rx_append (hook 0x82e2de) stores at most min(declared length, 0x504) - got bytes and reports the stored count
@      back, so a state-1 append never takes got past min(declared, 0x504). The FIRST fragment is still the
@      vendor's state-0 copy: it can carry up to 249 bytes past the declared length, into the 0x504-byte rx_buf
@      and the 0x600-byte mailbox, so it stays bounded and memory-safe (review 2026-12-05). The patch file also
@      sends the "declared > 0x504" error path into the vendor's own state reset (0x82e2f4: memclr(0x20a67c,
@      0x50c)), so that state 1 cannot be kept that way.
@   2. ota03_check (hook 0x82e51e) refuses an OTA 03 chunk unless written + bytes <= 0x24000, against that
@      CONSTANT (the temp bank 0x84e000..0x871fff and the ROM's app slot are 0x24000 bytes), not against
@      ota_file_size in RAM, which R3b shows can be forged. Once written reaches 0x24000 every chunk is refused.
@      It also refuses a first chunk shorter than the 0x50-byte
@      wrapper (the vendor computes n - 2 - 0x50 in 32 bits there and memcpy's ~4 GB: emulator "length underflow").
@ Legitimate traffic (frames of exactly 6 + declared bytes, declared <= 0x504, an image of at most 0x24000 bytes) runs
@ exactly as before: the same memcpy arguments, the same flash calls, the same replies (test_rxbound.py).

RX_STATE      = 0x0020a67c              @ de5b_rx_state: +0 state, +1 cmd, +2 got (u16), +4 declared len (u16)
RX_BUF        = 0x0020a684              @ de5b_rx_buf
RX_BUF_LEN    = 0x504                   @ 0x50c - 8, the vendor's own limit (0x82e2a8..0x82e2ae)
MEMCPY        = 0x0003f848              @ ROM memcpy(dst, src, n); keeps r4-r7 (the vendor relies on r4 at 0x82e2e4)
OTA_TEMP      = 0x0084e000              @ OTA temp bank, where 03 writes (literal at the vendor's 0x82e51e load)
OTA_CHUNK_BUF = 0x0020aba4              @ ota_chunk_buf (literal at the vendor's 0x82e520 load)
OTA_TEMP_SIZE = 0x00024000              @ temp bank 0x84e000..0x871fff = ROM app slot 0x826000..0x849fff
OTA03_BADLEN  = 0x0082e512              @ de5b_ota_cmd03 "n - 2 > 0x600" path: status 1, return 1 (reached as lr - 0x10)

        .syntax unified
        .thumb

@ ---------------------------------------------------------------------------------------------------- rx_append
@ Entered by the BL at 0x82e2de in de5b_rx_fragment state 1 (was `bl 0x3f848`, memcpy).
@ In (confirmed, disassembly 0x82e2d4..0x82e2de): r0 = dst = rx_buf + got, r1 = src = the GATT data, r2 = n = r4 =
@   the fragment length (<= 255), r3 = dst, r5 = RX_STATE (not used here: the state is re-loaded from the literal).
@ Out: memcpy(dst, src, n') with n' = min(n, max(0, rx_buf + min(declared, 0x504) - dst)), and r4 = n'.
@   The caller continues at 0x82e2e2: got = (got + r4) & 0xffff (0x82e2e2..0x82e2e8), then `got >= declared` ->
@   frame_complete. So got counts the STORED bytes and never exceeds min(declared, 0x504).
@   r4 is callee-saved by the AAPCS: returning it changed is the deliberate contract of this hook (r4 is dead in
@   the caller after 0x82e2e4). Uses r0-r4 and ip; no stack, no RAM write of its own.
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
        bx      ip                      @ tail call memcpy(dst, src, n'), lr unchanged: returns to 0x82e2e2
ra_full:
        movs    r4, #0                  @ nothing stored, got unchanged
        bx      lr

@ -------------------------------------------------------------------------------------------------- ota03_check
@ Entered by the BL at 0x82e51e in de5b_ota_cmd03 0x82e4ca, which replaces `ldr r6, =0x84e000; ldr r1, =0x20aba4`
@ (0x82e51e is the target of `bls` at 0x82e510, the "n - 2 <= 0x600" exit; 0x82e520 is no branch target: brefs.py).
@ In (confirmed, disassembly 0x82e4fc..0x82e51c): r0 = ota_last_seq (0 = this is the first chunk, which carries the
@   0x50-byte file wrapper), r4 = n - 2 (u16, <= 0x600) = chunk data bytes, r5 = 0x20ab8c (OTA block: +0x0c
@   ota_bytes_written), r7 = chunk data, sp = the handler's frame.
@ Allowed: r6 = 0x84e000 and r1 = 0x20aba4 (the two replaced loads), r0, r4, r5, r7, sp unchanged; flags are
@   recomputed by `cmp r0, #0` at 0x82e524. The handler then erases/writes only 0x84e000 + [written, written+bytes),
@   inside 0x84e000..0x871fff (0x82e532..0x82e55a and the first-chunk path 0x82e5e6..0x82e5fe).
@ Refused: continue at 0x82e512 with sp unchanged (status 1 through ota_status_cb, handler returns 1), exactly the
@   vendor's answer to an over-long chunk. Nothing is copied, erased or written; ota state, last_seq and written stay.
@   The jump target is computed from lr, not loaded from a literal: ota03_check has exactly one caller, the BL at
@   0x82e51e, so lr = 0x82e523 on entry and lr - 0x10 = 0x82e513 = 0x82e512 | Thumb bit (build_h1.py checks this
@   against the hook site). A literal 0x0082e513 would look like a code pointer to pathcheck.py, which would then
@   start a "function" at 0x82e512 and cut the rest of de5b_ota_cmd03 (its flash erase/write calls) off the update
@   path it analyses (test_hardening.py part a checks that the blobs add no function start inside vendor code).
@ Uses r1-r3 (and r6 on the allowed path); no stack, no RAM write.
ota03_check:
        mov     r1, r4                  @ bytes this chunk writes to flash ...
        cmp     r0, #0
        bne     oc_room
        subs    r1, #0x50               @ ... minus the 0x50-byte wrapper for the first chunk (0x82e5e6..0x82e5ec)
        blo     oc_refuse               @ borrow (C clear): first chunk shorter than the wrapper
oc_room:
        ldr     r2, [r5, #0xc]          @ written = ota_bytes_written (RAM: treated as untrusted)
        ldr     r3, =OTA_TEMP_SIZE
        cmp     r2, r3
        bhs     oc_refuse               @ written >= 0x24000: the bank is full or written is forged (a 0-byte chunk
                                        @ at 0x24000 would still call the flash writer at 0x872000; review 2026-12-05)
        subs    r3, r3, r2              @ room = 0x24000 - written, >= 1 after the check above
        cmp     r1, r3
        bhi     oc_refuse               @ written + bytes > 0x24000: the chunk would leave the temp bank
        ldr     r6, =OTA_TEMP           @ the two loads the BL replaced, same values
        ldr     r1, =OTA_CHUNK_BUF
        bx      lr
oc_refuse:
        mov     r3, lr                  @ 0x82e523: return address of the only caller, BL at 0x82e51e (Thumb bit set)
        subs    r3, #0x10               @ 0x82e513 = OTA03_BADLEN + 1
        bx      r3                      @ status 1, return 1 (lr is not used on that path: it ends in pop {.., pc})
        .pool
