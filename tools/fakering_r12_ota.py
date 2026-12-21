"""fakering_r12_ota.py -- the R12 update fake (R4 PLAN section 4): a fake COLMI R12 for firmware-update tests. The R12's
OWN DE5B receive, dispatcher, OTA handlers 01-07, activation call and reply path run inside the emu.py sandbox; the
ROM's check, boot-time temp scan and copy are Python models of the decoded ROM code (PLAN 1.1, probe p7). NO
BLUETOOTH, NO RING: this module imports no Bluetooth library, opens no file and writes nothing; the caller passes the
vendor file's bytes.

Sandbox rules (README rule 1; PLAN 4.7):
  - The emulator only ever EXECUTES the R12 vendor file's bytes (sha256 3223c2a3...). Images sent to the fake are
    data: they land in the Python flash model, are hashed and compared, and are never executed. The app slot of the
    emulated flash always holds the vendor body; only the regions outside it mirror the flash model (the temp bank
    holds received data, never run). A code hook refuses any instruction fetch in flash outside the vendor code.
    A second code hook (review fix) refuses any instruction fetch in RAM 0x200000..0x21ffff, except inside the
    vendor's own RAM-run blocks (.data copy 1 at 0x207c00, BootOnce overlay at 0x20e5a0), and there only while the
    fetched bytes still equal the vendor file's bytes they were copied from. Received image bytes pass through RAM
    (BUF 0x218000, 0x20b204, 0x20ac00), so a jump into them is stopped at its first fetch.
  - After an install, the new app in the flash model is compared with the vendor body. If they differ only at the
    reviewed never-executed offsets (header digest 0x826174..0x826193, step-1 byte 0x82f61c, step-2 byte 0x827e45;
    probes p5/p10, r12branchcheck refs_into, r12pathcheck), the ring is modelled with the vendor code, which is exact
    for those images. Any other difference makes the fake refuse to continue (`halted`; connect raises
    NonVendorCode). There is no option in this file that would execute a built image.
  - Second round (2026-12-14): the emulated app slot is compared with the vendor body before and after every
    firmware call (the ROM C-library stand-ins of emu.py write with uc.mem_write, which no memory hook sees). The
    peripheral (0x40000000) and SCS (0xe0000000) maps get the flash fetch guard too; today Unicorn's Cortex-M model
    already stops a fetch there first (execute-never region: prefetch abort, cpu exception 3; test section H).
  - No stub or hook gives emulated code a path to files, the network, processes or the host. The stubs read and write
    emulator memory, the flash model and Python lists only.
  - The fake refuses a file that is not the stock R12 file, and refuses to start if any WIRING row (the code the fake
    relies on) differs. WIRING is checked on the file's bytes BEFORE any emulator exists, and again in the emulator
    after every boot.

What runs as R12 firmware code (vendor bytes, in emu.py):
  start-up: Emu(): image start-up copy 0x826450; 0x826934 (packet timer, OTA module init with status callback
    0x82dd71), de5b_mailbox_init 0x82e3e0, ble_tx_queues_init 0x82dbf8.
  per GATT write to de5bf72a: write callback 0x82d69e (index 2) -> de5b_rx_write 0x82df26 -> de5b_rx_complete
    0x82de22 (CRC16 0x82e050, mailbox post 0x82e466); the qc task's job: de5b_dispatch 0x82edb2 -> 01 0x82e0e0 / 02
    0x82e0f2 / 03 0x82e18a / 04 0x82e2c2 / 05 0x82e2fe / 07 0x82e358 -> status callback 0x82dd70 -> send frame
    0x82dc1c -> kick 0x82dac6 -> app_send_msg_to_apptask; the app task's job: app_handle_io_msg 0x82cb6e -> flush
    0x82db4c -> de5b_notify_send 0x82d74c -> gatt_server_send_data 0x83c082 (stub: captures the frame, checks conn
    id, DE5B service id, attribute index 4, notification). 05: dfu_check_and_activate 0x826f26, reboot timer 0x82e09c.
  start_notify on de5bf729: the DE5B CCCD callback 0x82d6f4 (it only logs). read of 2a27 / 2a26: the DIS read
    callback 0x82d4ae (DIS overrides through the firmware's own flags at 0x208abd). Disconnect: de5b_rx_reset 0x82df0c
    (what app_handle_conn_state runs for state 0, call at 0x82c8b8).
What is Python:
  ROM: flash write 0x8600 / erase 0x81a0 / read 0x8670 on fakering_ota.Flash (imported unchanged), flash mutex 0x133f4
    (1, or 0 under flash_fail mutex), temp-bank getter 0x8b94 -> 0x84e000, 0x8b7a -> 0, the 05 check 0x8a5c =
    fakering_ota.rom_digest_ok (model of ROM 0x3eee6; exact for crc16 == 0, the only case the uploader allows),
    not_ready clear 0x3ed1a, os_msg_send 0x12ed6 (captures io messages), os_delay 0x13146, system reset 0x29c
    (recorded), modules_stop_all 0x827468 (not run: no peripherals), every other ROM call -> 0 (emu.py).
  boot_r12(): the ROM boot path of PLAN 4.3 (temp scan 0x4c2c with the own-id header check 0x8a82 and the bit-9
    digest rule 0x4be4; copy 0x3f07e -> 0x3f162 -> 0x3efac with the per-id slot table and the size check 0x3efc4
    before any erase; the 0x2790 magic rule 0x8aa8; the app check). The shared fakering_ota.rom_boot is NOT used.
  The start state (PLAN 4.4, synthetic, from the vendor file only, no dump): app slot = vendor body with ctrl_flag
    0x0901, temp bank = vendor body with 0x0801, every other flash byte 0xff.
  The transport, subscription gating, the write-type check, delivery faults, the scanner pieces
    (fakering_r12_emu.EmuScanner, Adv, Trap, imported unchanged; synthetic addresses only).

Transport API (like fakering_ota.OtaRing): connect(), read_dis(), read_char(uuid), start_notify(uuid, cb),
write(data, response=True), queue (asyncio.Queue of notification frames), close(), connected, mtu,
add_disconnect_callback(cb). Fault options: see R12OtaRing.

Not a command-line tool. It is used by:
    python -I -B tools/test_fakering_r12_ota.py
"""
import asyncio, hashlib, re, struct
from emu import Emu, FLASH, FLASH_SIZE, SP0, RAM, RAM_SIZE, PERIPH, PERIPH_SIZE, SCS, SCS_SIZE
from fakering_ota import Flash, rom_digest_ok, APP, TEMP, HS, UUID          # noqa: F401  (imported unchanged)
from fakering_r12_emu import EmuScanner, Adv, Trap, thumb_branch, parse_table, DIS_PARTS, DIS_FLAGS   # noqa: F401
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_SP
import fwbuild

STOCK_FILE_SHA = "3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28"
STOCK_FLASH_SHA = "751316f5ef4863e4c101f608ac154e2a8096f69acfc1927f6eb20a6a4d3fc9e7"   # vendor body, not_ready cleared
IMAGE_BASE, APP_SLOT, TEMP_SIZE = 0x826000, 0x24000, 0x24000
OTA_HDR, OTA_MAGIC = 0x802000, 0x5A5A12A5
# per-id destination and slot size (OTA header table, doc 14 section 13 / probe p2; 0x2790 = the OTA header itself,
# whose "size" word is its version 0x1000001, probe p7 0x8af6 / 0x3efca)
SLOTS = {0x2790: (OTA_HDR, 0x01000001), 0x2791: (0x80D000, 0x1000), 0x2792: (0x803000, 0xA000),
         0x2793: (0x826000, 0x24000), 0x279A: (0x80E000, 0x18000)}
SLOTS.update({i: (0x84A000, 0) for i in range(0x2794, 0x279A)})
SYSTEM = {0x2790: "OTA header", 0x2791: "boot stub", 0x2792: "ROM patch", 0x279A: "Bluetooth upper stack"}
# reviewed never-executed offsets where an installed app may differ from the vendor body (PLAN 4.7)
ALLOWED_DIFF = {**{a: "header digest" for a in range(0x826174, 0x826194)}, 0x82F61C: "step-1 byte (lzo_adler32)",
                0x827E45: "step-2 byte (93 version string)"}

# firmware entry points (R12 addresses; PLAN 4.2)
WRITE_CB, RX_WRITE, RX_COMPLETE, DISPATCH, RX_RESET = 0x82D69E, 0x82DF26, 0x82DE22, 0x82EDB2, 0x82DF0C
IO_DISPATCH, FLUSH, DE5B_NOTIFY, GATT_SEND = 0x82CB6E, 0x82DB4C, 0x82D74C, 0x83C082
INIT_OTA, INIT_MAILBOX, INIT_TXQ = 0x826934, 0x82E3E0, 0x82DBF8
CCCD_CB, DIS_CB = 0x82D6F4, 0x82D4AE
MSG_SEND, OS_DELAY, POST_IO_RET, POST_EVENT_RET = 0x12ED6, 0x13146, 0x8268B6, 0x8268CE
MODULES_STOP, REBOOT_TIMER = 0x827468, 0x82E09C
# RAM
MAILBOX, OTA_BLK = 0x20B804, 0x20ABE8          # mailbox +1 cmd; OTA block +0 type, +1 state, +8 size, +0xc written
CONN_STATE, CONN_ID, DE5B_SVC, MTU_PAYLOAD = 0x209E71, 0x209E72, 0x209E7C, 0x209E79
STATUS_CB_SLOT, TX_RING = 0x20ABFC, 0x20A6C8
BUF, DIS_LEN, DIS_VAL = 0x218000, 0x218400, 0x218404       # scratch RAM outside the image's use (as fakering_r12_emu)
# the vendor's RAM-run blocks: (RAM address, flash source, size) = r12branchcheck.R12_RAM_COPIES rows 1 and 3
RAM_CODE_BLOCKS = ((0x207C00, 0x8478E0, 0x8B0), (0x20E5A0, 0x8486BC, 0xC8))
# GATT
DE5B_SERVICE = "de5bf728-d711-4e47-af26-65e3012a5dc7"
DE5B_WRITE = "de5bf72a-d711-4e47-af26-65e3012a5dc7"
DE5B_NOTIFY_UUID = "de5bf729-d711-4e47-af26-65e3012a5dc7"
DIS_HW, DIS_FW = "00002a27-0000-1000-8000-00805f9b34fb", "00002a26-0000-1000-8000-00805f9b34fb"
TABLE_DE5B, TABLE_DIS = (0x845D88, 6), (0x845C70, 9)

# What the fake relies on (PLAN 4.2; p4 WIRING plus the CCCD/DIS/disconnect/flash-wrapper rows). Any difference
# refuses the start.  ("bl", site, target) | ("word", address, value) | ("bytes", address, hex)
WIRING = [
    ("word", 0x845D88 + 6 * 28, 0x82D675), ("word", 0x845D88 + 6 * 28 + 4, WRITE_CB | 1),   # DE5B table callbacks
    ("word", 0x845D88 + 6 * 28 + 8, CCCD_CB | 1),
    ("bl", 0x82D6DC, RX_WRITE),                                         # write callback, index 2 -> receive
    ("bl", 0x82DE30, 0x82E050), ("bl", 0x82DE7A, 0x82E466),             # rx_complete: CRC16, mailbox post
    ("bl", 0x8272FC, DISPATCH),                                         # qc task loop calls the DE5B dispatcher
    ("bl", 0x82EEB4, 0x82E0E0), ("bl", 0x82EEBC, 0x82E0F2), ("bl", 0x82EECA, 0x82E18A),
    ("bl", 0x82EED2, 0x82E2C2), ("bl", 0x82EEDA, 0x82E2FE), ("bl", 0x82EEE2, 0x82E358),
    ("bl", 0x82693C, 0x82E0BE), ("word", 0x8269C4, 0x82DD71),           # OTA module init with de5b_ota_status_cb
    ("bl", 0x82D760, GATT_SEND),                                        # de5b_notify_send -> gatt_server_send_data
    ("bl", 0x82E31E, 0x826F26), ("word", 0x82E3DC, 0x2793),             # 05 -> dfu_check_and_activate(0x2793, 0)
    ("bl", 0x82E344, REBOOT_TIMER), ("bl", 0x82E350, MODULES_STOP),     # 05 tail: reboot timer, modules stop
    ("bl", 0x826F5C, 0x8A5C), ("bl", 0x826F42, 0x8B94), ("bl", 0x826F1C, 0x3ED1A),
    ("word", 0x82E3C4, 0x84E000),                                       # 03 staging base literal
    ("bytes", 0x82E3D0, "5254313143525f56312e30"),                      # "RT11CR_V1.0" (03 hardware check)
    ("word", 0x82E3C0, 0x21851),                                        # 02 size window
    ("bl", 0x82E208, 0x82943C), ("bl", 0x82E21A, 0x8294E4),             # 03: erase / write wrappers (results dropped)
    ("bl", 0x829448, 0x133F4), ("bl", 0x829454, 0x81A0),                # erase wrapper: mutex, ROM erase
    ("bl", 0x829494, 0x133F4), ("bl", 0x8294A2, 0x8600),                # write wrapper: mutex, ROM write
    ("bl", POST_IO_RET - 4, MSG_SEND), ("bl", POST_EVENT_RET - 4, MSG_SEND),
    ("bl", 0x82C8B8, RX_RESET),                                         # disconnect (state 0): receive reset
    ("word", 0x845C70 + 9 * 28, DIS_CB | 1), ("bl", 0x82D4DE, 0x2A8),   # DIS read callback, hardware string copy
    ("bytes", 0x82D63C, "5254313143525f56312e30"),                      # "RT11CR_V1.0"
    ("bytes", 0x82D648, "5254313143525f00"), ("bytes", 0x82D650, "312e30302e30385f00"),   # "RT11CR_" "1.00.08_"
    ("bytes", 0x82D65C, "32353035313400"),                              # "250514"
]


class NonVendorCode(Exception):
    """The flash model holds an app that is not the vendor body apart from the reviewed offsets: the fake would have
    to execute a built image, which it never does (PLAN 4.7, Q10)."""


class Refused(Exception):
    """The fake refuses a client action (write without response, write before the subscription, ...)."""


class AuthError(Exception):
    """An authentication or pairing error on connect (fault option auth_error)."""


def frame(cmd, payload=b""):
    """A DE5B frame: bc, cmd, u16 length, u16 CRC-16/MODBUS of the payload, payload."""
    return bytes([0xBC, cmd]) + struct.pack("<HH", len(payload), fwbuild.crc16_modbus(payload)) + bytes(payload)


def parse_reply(data):
    """(cmd, payload, crc_ok) of a DE5B frame, or (None, None, False)."""
    if len(data) < 6 or data[0] != 0xBC:
        return None, None, False
    n, crc = struct.unpack_from("<HH", data, 2)
    return data[1], bytes(data[6:]), len(data) == 6 + n and fwbuild.crc16_modbus(data[6:]) == crc


def _branch_rows_ok(read16, read32, readn):
    bad = []
    for kind, a, want in WIRING:
        if kind == "word":
            got = read32(a)
            if got != want:
                bad.append(f"word 0x{a:x} = 0x{got:x}, expected 0x{want:x}")
        elif kind == "bytes":
            got = readn(a, len(want) // 2).hex()
            if got != want:
                bad.append(f"bytes 0x{a:x} = {got}, expected {want}")
        else:
            k, t = thumb_branch(read16, a)
            if (k, t) != (kind, want):
                bad.append(f"0x{a:x}: {k} 0x{(t or 0):x}, expected {kind} 0x{want:x}")
    return bad


def wiring_problems_file(fw):
    """WIRING checked on the file's bytes (no emulator; nothing runs). Empty list = every row holds."""
    def readn(a, n):
        o = a - IMAGE_BASE + 0x50
        return bytes(fw[o:o + n]) if 0x50 <= o and o + n <= len(fw) else b"\xff" * n
    return _branch_rows_ok(lambda a: struct.unpack("<H", readn(a, 2))[0], lambda a: struct.unpack("<I", readn(a, 4))[0],
                           readn)


def wiring_problems_emu(e):
    """WIRING checked in an emulator's memory."""
    return _branch_rows_ok(e.u16, e.u32, e.mem_read)


def header_ok(h, iid):
    """ROM 0x8a82(hdr, iid): ic_type 0x0c, not_ready clear, id == iid; id 0x2790 needs the OTA magic at +0x30
    (0x8aa8-0x8ab0), any other id the ROM UUID at +0xc (0x8ac6)."""
    ic, _, flag, hid = struct.unpack_from("<BBHH", h, 0)
    if ic != 0x0C or flag & 0x80 or hid != iid:
        return False
    if iid == 0x2790:
        return struct.unpack_from("<I", h, 0x30)[0] == OTA_MAGIC
    return h[0x0C:0x1C] == UUID


def boot_r12(flash, interrupt_after=None):
    """The R12 ROM boot path (PLAN 4.3, probe p7) on a fakering_ota.Flash. Returns the boot log; its last entry is
    "boot app", "NO BOOTABLE APP" or "RING LOST". interrupt_after (1 erase, 2 control header, 3 rest, 4 not_ready
    cleared in the destination) models a power cut in the copy: the log then ends "POWER CUT". A system image that
    was overwritten stays reported at every later boot (flash.system_lost).

    NOT modelled (fidelity review; none changes the ten outcomes of PLAN 4.3, because this model never fails a copy
    write and keeps the OTA header valid except in the "lost" cases):
      - the copy's read-back checks: ROM 0x3efac writes the 12-byte control header (0x3f00e bl 0xa87e), compares it
        back (0x3f018 bl 0x3f7a8; mismatch -> error 0x159 at 0x3f038), writes the rest (0x3f050) and compares again
        (0x3f05a; mismatch -> error 0x167). 0x3f162 clears the flags only on success (0x3f1a4 beq 0x3f1b2): a failed
        read-back keeps not_obsolete set and the copy is retried at the next boot (inferred).
      - the reset after a successful copy (0x3f07e: 0x3f0fe..0x3f156 -> 0x3ed30 -> bl 0x29c); here the app check
        follows the copy directly.
      - the copy preconditions: the scan runs only if 0x8b7a() == 0 (0x4d66; 0 for the p2 layout, inferred from p2's
        values), the copy only under the conditions at 0x498a or 0x4a26/0x4a32, and 0x8ae2 returns 0 (skip) if the
        OTA header fails 0x8a82 (0x8b20).
      - the 32-bit wrap of the size check (second round; from the second checker's reading of ROM 0x3efb4-0x3efce,
        `adds r6, r0, r1` then `cmp r6, r0; bls`, not re-read here): on the ring size = [0x2000f4] + payload_len
        is computed in 32 bits, so a payload_len of 0xfffffc00 or more would wrap and pass; this model uses Python
        integers and refuses it (inferred). r12update cannot send such an image (U10: header + payload within the
        0x24000 slot and the file; U7: ctrl_flag 0x0901)."""
    log, recs, a = [], [], TEMP
    while len(recs) < 10 and a < TEMP + TEMP_SIZE:          # 0x4c2c: at most 10 images, stop at the first failure
        h = flash.read(a, HS)
        flag, iid, plen = struct.unpack_from("<H", h, 2)[0], struct.unpack_from("<H", h, 4)[0], \
            struct.unpack_from("<I", h, 8)[0]
        if not flag & 0x100 or flag & 0x80:                 # 0x4c10: not_obsolete set, not_ready clear
            break
        if not header_ok(h, iid):                           # 0x4bd4 -> 0x8a82 with the image's OWN id (0x4c42)
            log.append(f"temp image at 0x{a:x} (id 0x{iid:x}) refused by the header check")
            break
        if flag & 0x200 and not (plen < 0x30000 and rom_digest_ok(flash.read(a, HS + plen))):   # 0x4be4 -> 0x8a5c
            log.append(f"temp image at 0x{a:x} refused: bit 9 set and the digest fails")
            break
        recs.append((a, iid, HS + plen))
        a += HS + plen
    for ta, iid, size in reversed(recs):                    # 0x3f07e -> 0x3f162 -> 0x3efac
        if not 0x2790 <= iid <= 0x279A:                     # 0x3f184
            log.append(f"copy skipped: id 0x{iid:x} out of range")
            continue
        dst, slot = SLOTS[iid]                              # 0x8ae2 and the table size word
        if size > slot:                                     # 0x3efc4-0x3efce: error 0x147 before any erase
            log.append(f"copy refused: id 0x{iid:x} size 0x{size:x} > slot 0x{slot:x} (0x147), nothing erased")
            continue
        img = flash.read(ta, size)
        for s in range(0, size, 0x1000):
            flash.erase(dst + s)
        log.append("erased")
        if interrupt_after == 1:
            return log + ["POWER CUT"]
        ctl = bytearray(img[:12])
        ctl[2] |= 0x80                                      # control header with not_ready forced on
        flash.program(dst, ctl)
        if interrupt_after == 2:
            return log + ["POWER CUT"]
        flash.program(dst + 12, img[12:])
        if interrupt_after == 3:
            return log + ["POWER CUT"]
        flash.clear_flag(dst, 0x80)                         # 0x3ed1a in the destination
        if interrupt_after == 4:
            return log + ["POWER CUT"]
        flash.clear_flag(ta, 0x100)                         # 0x3ed24: not_obsolete cleared in the temp copy
        log.append("copied")
        if dst != APP:
            flash.system_lost = getattr(flash, "system_lost", []) + [
                f"SYSTEM IMAGE {SYSTEM.get(iid, hex(iid))} AT 0x{dst:x} OVERWRITTEN (ring lost, inferred)"]
    lost = getattr(flash, "system_lost", [])
    app = flash.read(APP, HS)
    ok = header_ok(app, 0x2793)
    if ok and struct.unpack_from("<H", app, 2)[0] & 0x200:
        ok = rom_digest_ok(flash.read(APP, HS + struct.unpack_from("<I", app, 8)[0]))
    return log + lost + ["NO BOOTABLE APP" if not ok else "RING LOST" if lost else "boot app"]


def start_flash(fw):
    """PLAN 4.4: the synthetic start state from the vendor file only. App slot = vendor body with ctrl_flag 0x0901,
    temp bank = vendor body with 0x0801, every other byte 0xff."""
    body = fw[0x50:]
    f = Flash(body)                                         # vendor body at 0x826000, not_ready cleared
    t = bytearray(body)
    t[2] &= 0x7F
    t[3] &= 0xFE
    f.m[TEMP - FLASH:TEMP - FLASH + len(t)] = t
    return f


class R12OtaRing:
    """The fake R12 (transport look-alike). Every index below is 0-based unless said otherwise.
    Delivery faults (Python, after the firmware): drop / corrupt / duplicate (reply indices: every reply frame the
      firmware sent), silent (frame indices: every complete DE5B frame the firmware received; all its replies are
      dropped), unsolicited {write number (1-based) | "subscribe": frame or None}: an extra DE5B frame delivered after
      that write's replies (or as the subscription completes), None = a valid-CRC 03 status-0 frame.
    Flash faults: flash_fail = ("write" | "erase" | "mutex", n): the n-th (1-based) ROM write programs nothing, the
      n-th erase erases nothing, or the n-th flash-mutex take fails so the firmware's own wrapper skips; each returns
      as the ROM would (write/erase 0, mutex 0).
    Link faults: hang_write {write numbers, 1-based}: that write never completes (nothing delivered); hang_connect,
      hang_notify: the call never completes; cut_after_writes n: writes after the n-th raise ConnectionError (link
      lost, once: a reconnected link works); reboot_at_write n: power is lost during write n (nothing of it delivered): boot_r12 runs, the ring comes
      back with fresh RAM (OTA state 0) and the link drops; auth_error: connect raises AuthError.
    Ring state: left_mid_update = (image bytes, n): before the session, 02 plus n 03 chunks of that image ran (n =
      "04": all chunks and 04), as an earlier session would have left the ring; copy_cut k: the boot after 05 is cut
      at copy step k (1-4), then the ring boots again; hw_rev / fw_rev: Device Information strings set through the
      firmware's own override fields and flags (0x208abd); mtu (None = the ring reports none); stay_after_05: after
      05 the link stays up and the ring does not reboot (for the uploader's "no disconnect within 10 s" path).
    Records: events, writes_log, refusals, received (complete frames), replies_log, delivered, undelivered, io_posted,
      flash_ops, rom_calls, boots, notes, model_notes."""

    def __init__(self, fw, drop=(), corrupt=(), duplicate=(), silent=(), unsolicited=None, flash_fail=None,
                 hang_write=(), hang_connect=False, hang_notify=False, cut_after_writes=None, reboot_at_write=None,
                 copy_cut=None, left_mid_update=None, hw_rev=None, fw_rev=None, mtu=247, auth_error=False,
                 stay_after_05=False, address="AA:BB:CC:DD:2C:01", name="COLMI R12_2C01", conn_id=0x01, svc_id=0x0C):
        fw = bytes(fw)
        bad = wiring_problems_file(fw)                     # static, before any emulator exists
        if bad:
            raise ValueError("refused: the R12 code the fake relies on differs: " + "; ".join(bad))
        if hashlib.sha256(fw).hexdigest() != STOCK_FILE_SHA:
            raise ValueError("refused: not the stock R12 file (sha256 3223c2a3...)")
        if flash_fail is not None and (flash_fail[0] not in ("write", "erase", "mutex") or int(flash_fail[1]) < 1):
            raise ValueError("flash_fail must be ('write' | 'erase' | 'mutex', n >= 1)")
        if copy_cut is not None and copy_cut not in (1, 2, 3, 4):
            raise ValueError("copy_cut must be 1..4")
        self.fw, self.body = fw, fw[0x50:]
        self.vendor_end = IMAGE_BASE + len(self.body)
        va = bytearray(self.body)
        va[2] &= 0x7F
        self.vendor_app = bytes(va)                         # what the emulator's app slot always holds
        self.address, self.name, self.conn_id, self.svc_id = address, name, conn_id, svc_id
        self.drop, self.corrupt, self.duplicate, self.silent = set(drop), set(corrupt), set(duplicate), set(silent)
        self.unsolicited = dict(unsolicited or {})
        self.flash_fail, self.fail_count, self.fault_hit = flash_fail, 0, []
        self.hang_write, self.hang_connect, self.hang_notify = set(hang_write), hang_connect, hang_notify
        self.cut_after_writes, self.reboot_at_write, self.copy_cut = cut_after_writes, reboot_at_write, copy_cut
        self.hw_rev, self.fw_rev, self.mtu, self.auth_error = hw_rev, fw_rev, mtu, auth_error
        self.stay_after_05 = stay_after_05
        self.flash = start_flash(fw)
        self.queue = asyncio.Queue()
        self.connected, self.subscribed, self.halted, self.bricked = False, False, None, False
        self._cb, self._disc_cbs = None, []
        self.writes = self.frames_in = self.replies = 0
        self.events, self.writes_log, self.refusals, self.received, self.replies_log = [], [], [], [], []
        self.delivered, self.undelivered, self.io_posted, self.skipped_io = [], [], [], []
        self.flash_ops, self.rom_calls, self.boots, self.notes, self.model_notes = [], {}, [], [], []
        self.resets, self.reboot_timer_ms, self.exec_outside = [], [], []
        self._out, self.io = [], []
        self._boot_emu()
        if left_mid_update is not None:
            self._leave_mid_update(*left_mid_update)

    # ------------------------------------------------------------------ the emulator (vendor code only)
    def _boot_emu(self):
        """A fresh emulator after a (re)boot: vendor code in the app slot, the flash model mirrored everywhere else,
        the firmware's own init calls, the DIS overrides. Refuses unless the model's app is the vendor body apart from
        the reviewed offsets."""
        why = self.app_problem()
        if why:
            self.halted = why
            self.e = None
            raise NonVendorCode(why)
        e = Emu(self.fw)                                    # runs the vendor's start-up copy 0x826450
        self.e = e
        e.mem_write(APP, self.vendor_app + b"\xff" * (APP_SLOT - len(self.vendor_app)))
        self._mirror(FLASH, APP - FLASH)
        self._mirror(APP + APP_SLOT, FLASH + FLASH_SIZE - (APP + APP_SLOT))
        bad = wiring_problems_emu(e)
        if bad:
            raise ValueError("refused: the R12 code the fake relies on differs in the emulator: " + "; ".join(bad))
        for lo, hi in ((FLASH, IMAGE_BASE + 0x400), (self.vendor_end, FLASH + FLASH_SIZE)):
            e.uc.hook_add(UC_HOOK_CODE, self._outside, begin=lo, end=hi - 1)
        e.uc.hook_add(UC_HOOK_CODE, self._ram_fetch, begin=RAM, end=RAM + RAM_SIZE - 1)
        for lo, n in ((PERIPH, PERIPH_SIZE), (SCS, SCS_SIZE)):     # second round: mapped, so fetchable; never code
            e.uc.hook_add(UC_HOOK_CODE, self._outside, begin=lo, end=lo + n - 1)
        for f in (INIT_OTA, INIT_MAILBOX, INIT_TXQ):        # the firmware's own start-up calls
            self._check_slot(f"before init 0x{f:x}")
            r = e.call(f, stubs=self._stubs())
            if r.fault:
                raise RuntimeError(f"init 0x{f:x} faulted: {r.fault}")
            self._check_slot(f"after init 0x{f:x}")
        self._dis_overrides()
        self.layout = {n: parse_table(e.mem_read, a, k, 0, n) for n, (a, k) in (("DE5B", TABLE_DE5B), ("DIS", TABLE_DIS))}

    def _check_slot(self, where):
        """Second round: the emulated app slot must still hold exactly the vendor body (not_ready cleared). Emulated
        stores into flash fault (emu.py _flash_write), but the ROM C-library stand-ins (memcpy 0x3f848 / 0x2a8, memset,
        memclr, fill) and the ROM flash-read stub write with uc.mem_write, which no memory hook sees. Checked before
        and after every firmware call, so a changed slot is never entered by a later call; a change made inside one
        call is caught at that call's end. A difference halts the fake (NonVendorCode)."""
        if self.e.mem_read(APP, len(self.vendor_app)) != self.vendor_app:
            self.halted = f"the emulated app slot no longer holds the vendor code ({where}); stopped (PLAN 4.7)"
            raise NonVendorCode(self.halted)

    def _outside(self, uc, addr, size, _):
        self.exec_outside.append(addr)
        self.e.fault(f"instruction fetch at 0x{addr:x}: outside the vendor code (never executed)")

    def _ram_fetch(self, uc, addr, size, _):
        """Review fix: an instruction fetch in RAM runs only inside the vendor's RAM-run blocks, and only while the
        bytes there still equal the vendor file's bytes they were copied from. Anything else (received data in BUF,
        the OTA buffers, the stack, .bss) is stopped before it executes."""
        for ram, src, n in RAM_CODE_BLOCKS:
            if ram <= addr and addr + size <= ram + n:
                o = src - IMAGE_BASE + (addr - ram)
                if self.e.mem_read(addr, size) == self.body[o:o + size]:
                    return
                break
        self.exec_outside.append(addr)
        self.e.fault(f"instruction fetch at 0x{addr:x} in RAM: outside the vendor code (never executed)")

    def _mirror(self, a, n):
        """Copy flash-model bytes into emulator memory, except the app slot (it keeps the vendor body)."""
        lo, hi = max(a, FLASH), min(a + n, FLASH + FLASH_SIZE)
        for s, t in ((lo, min(hi, APP)), (max(lo, APP + APP_SLOT), hi)):
            if s < t:
                self.e.mem_write(s, self.flash.read(s, t - s))
        if lo < APP + APP_SLOT and hi > APP:
            self.notes.append(f"flash model changed inside the app slot at 0x{max(lo, APP):x} while running "
                              "(emulator keeps the vendor code)")

    def app_problem(self):
        """None if the model's app slot equals the vendor body (not_ready cleared) apart from ALLOWED_DIFF, else why."""
        got = self.flash.read(APP, APP_SLOT)
        want = self.vendor_app + b"\xff" * (APP_SLOT - len(self.vendor_app))
        diff = [APP + i for i in range(APP_SLOT) if got[i] != want[i]]
        other = [a for a in diff if a not in ALLOWED_DIFF]
        if other:
            return (f"the app in flash differs from the vendor body outside the reviewed offsets ({len(other)} bytes, "
                    f"first 0x{other[0]:x}); the fake never executes a built image (PLAN 4.7)")
        if diff:
            kinds = sorted({ALLOWED_DIFF[a] for a in diff})
            self.model_notes.append("app differs from the vendor body only at reviewed never-executed offsets "
                                    f"({', '.join(kinds)}); modelled with the vendor code")
        return None

    def _dis_overrides(self):
        if self.hw_rev is not None:
            self._override("hw", self.hw_rev)
        if self.fw_rev is not None:
            m = re.fullmatch(r"([^_]*_)([^_]*_)(.*)", self.fw_rev, re.S)
            parts = m.groups() if m else (self.fw_rev, "", "")
            for part, text in zip(("prefix", "version", "date"), parts):
                self._override(part, text)

    def _override(self, part, text):
        """A DIS override field in RAM and its 2-bit flag (1 = the firmware's DIS callback uses the RAM field)."""
        addr, shift, room = DIS_PARTS[part]
        t = text.encode("latin-1") if isinstance(text, str) else bytes(text)
        if len(t) >= room:
            raise ValueError("override text too long")
        e = self.e
        e.mem_write(addr, t + b"\0")
        f = e.u8(DIS_FLAGS)
        e.w8(DIS_FLAGS, (f & ~(3 << shift) & 0xFF) | (1 << shift))

    # ------------------------------------------------------------------ ROM stand-ins
    def _note(self, name):
        self.rom_calls[name] = self.rom_calls.get(name, 0) + 1

    def _fail(self, kind):
        if self.flash_fail is None or self.flash_fail[0] != kind:
            return False
        self.fail_count += 1
        return self.fail_count == int(self.flash_fail[1])

    def _stubs(self):
        f = self.flash

        def write(e):
            self._note("flash write 0x8600")
            a, n, src = e.r(0), e.r(1), e.r(2)
            if self._fail("write"):
                self.fault_hit.append(f"ROM write of {n} bytes at 0x{a:x} programmed nothing")
                return 0
            self.flash_ops.append(("W", a, n))
            f.program(a, e.mem_read(src, n))
            self._mirror(a, n)
            return 1

        def erase(e):
            self._note("flash erase 0x81a0")
            if e.r(0) != 2:
                e.fault(f"erase mode {e.r(0)} not modelled")
                return 0
            a = e.r(1) & ~0xFFF
            if self._fail("erase"):
                self.fault_hit.append(f"ROM erase of 0x{a:x} erased nothing")
                return 0
            self.flash_ops.append(("E", a, 0x1000))
            f.erase(a)
            self._mirror(a, 0x1000)
            return 1

        def read(e):
            self._note("flash read 0x8670")
            e.mem_write(e.r(2), f.read(e.r(0), e.r(1)))
            return 1

        def mutex(e):
            self._note("flash mutex 0x133f4")
            if self._fail("mutex"):
                self.fault_hit.append(f"flash mutex take {self.fail_count} failed (the wrapper skips)")
                return 0
            return 1

        def check(e):
            self._note("digest check 0x8a5c")
            a = e.r(0) & 0xFFFFFF
            plen = struct.unpack_from("<I", f.read(a, HS), 8)[0]
            ok = plen < 0x30000 and rom_digest_ok(f.read(a, HS + plen))
            self.notes.append(f"ROM check 0x8a5c at 0x{a:x}: {'pass' if ok else 'FAIL'}")
            return 1 if ok else 0

        def ready(e):
            self._note("clear not_ready 0x3ed1a")
            a = e.r(0) & 0xFFFFFF
            f.clear_flag(a, 0x80)
            self._mirror(a, 4)

        def msg(e):
            lr = e.uc.reg_read(UC_ARM_REG_LR) & ~1
            if lr == POST_IO_RET:
                m = e.mem_read(e.r(1), 8)
                self.io.append(m)
                self.io_posted.append(struct.unpack_from("<HH", m))
                return 1
            if lr == POST_EVENT_RET:
                return 1
            self.notes.append(f"os_msg_send from 0x{lr:x} (not the app-task post)")
            return 1

        def gatt(e):
            sp = e.uc.reg_read(UC_ARM_REG_SP)
            ln, typ = struct.unpack("<II", e.mem_read(sp, 8))
            args = (e.r(0), e.r(1), e.r(2), ln & 0xFFFF, typ & 0xFF)
            data = e.mem_read(e.r(3), ln & 0xFFFF)
            if args != (self.conn_id, self.svc_id, 4, len(data), 1):
                self.notes.append(f"gatt_server_send_data{args}: not (conn id, DE5B service id, 4, len, notification)")
            self._out.append((args, data))
            return 1

        def reset(e):
            self.resets.append((e.r(0), e.r(1)))
            return 0

        def modules_stop(e):
            self.notes.append("modules_stop_all 0x827468 (not run: no peripherals in the sandbox)")
            return 0

        def reboot_timer(e):                                  # its own code runs; the delay is recorded
            self.reboot_timer_ms.append(e.r(0))
            return "run"

        return {0x8600: write, 0x81A0: erase, 0x8670: read, 0x133F4: mutex, 0x8B94: lambda e: TEMP,
                0x8B7A: lambda e: 0, 0x8A5C: check, 0x3ED1A: ready, MSG_SEND: msg, OS_DELAY: lambda e: 0,
                GATT_SEND: gatt, 0x29C: reset, MODULES_STOP: modules_stop, REBOOT_TIMER: reboot_timer}

    # ------------------------------------------------------------------ the firmware path for one GATT write
    def _call(self, addr, *args, max_steps=2_000_000):
        self._check_slot(f"before the call of 0x{addr:x}")
        r = self.e.call(addr, *args, stubs=self._stubs(), max_steps=max_steps)
        self._check_slot(f"after the call of 0x{addr:x}")
        if r.fault:
            raise RuntimeError(f"firmware fault at 0x{addr:x}: {r.fault}")
        return r

    def _pump(self):
        """The app task: only the (0x0e, 0x0d) 'send' message is handed to app_handle_io_msg; the connection-parameter
        request (0x0e, 0x0a) and the disconnect request (0x0e, 0x04) are recorded, not run (PLAN 4.5)."""
        while self.io:
            m = self.io.pop(0)
            t, s = struct.unpack_from("<HH", m)
            if (t, s) != (0x0E, 0x0D):
                self.skipped_io.append((t, s))
                continue
            w0, w1 = struct.unpack("<II", m)
            self._call(IO_DISPATCH, w0, w1)

    def _firmware_write(self, data):
        """One GATT write (<= 244 bytes) to de5bf72a through the firmware. Returns [(args, frame)] it sent."""
        e = self.e
        self.io = []
        self._out = []
        e.mem_write(BUF, data)
        e.w32(SP0, len(data))
        e.w32(SP0 + 4, BUF)
        self._call(WRITE_CB, self.conn_id, self.svc_id, 2, 2)  # r3 (write type) is only logged by the callback
        if e.u8(MAILBOX + 1):                                   # the qc task: the DE5B dispatcher
            cmd = e.u8(MAILBOX + 1)
            ln = e.u16(MAILBOX + 0xC)
            self.received.append(bytes([0xBC, cmd]) + e.mem_read(e.u32(MAILBOX + 4), ln))
            self.frames_in += 1
            self._call(DISPATCH, max_steps=20_000_000)
            self._pump()
        else:
            self._pump()
        return list(self._out)

    def state(self):
        """OTA state byte 0x20abe9 (0 idle, 2 init done, 3 receiving, 4 checked, 5 finishing)."""
        return self.e.u8(OTA_BLK + 1) if self.e is not None else None

    def written(self):
        return self.e.u32(OTA_BLK + 0xC) if self.e is not None else None

    # ------------------------------------------------------------------ delivery
    def _deliver(self, fr, kind="frame"):
        fr = bytes(fr)
        if not (self.connected and self.subscribed):
            self.undelivered.append(fr)
            return
        self.delivered.append((kind, fr))
        self.queue.put_nowait(fr)
        if self._cb is not None:
            self._cb(DE5B_NOTIFY_UUID, bytearray(fr))

    def _deliver_replies(self, out, frame_index):
        for args, fr in out:
            i = self.replies
            self.replies += 1
            self.replies_log.append((frame_index, args, fr))
            if frame_index in self.silent or i in self.drop:
                continue
            if i in self.corrupt:
                fr = fr[:-1] + bytes([fr[-1] ^ 0xFF])
            self._deliver(fr)
            if i in self.duplicate:
                self._deliver(fr, "duplicate")

    def _drop_link(self, why):
        was = self.connected
        self.connected = self.subscribed = False
        self.events.append(("link lost", why))
        if self.e is not None:
            self.e.w8(CONN_STATE, 0)
            try:
                self._call(RX_RESET)                         # what the disconnect branch runs (0x82c8b8)
            except RuntimeError as ex:
                self.notes.append(f"receive reset on disconnect: {ex}")
        if was:
            for cb in list(self._disc_cbs):
                cb()

    def _reboot(self, interrupt_after=None):
        """Power cycle: boot_r12 on the flash model, then a fresh emulator (RAM as after start-up)."""
        log = boot_r12(self.flash, interrupt_after)
        self.boots.append(log)
        if log[-1] == "POWER CUT":
            log = boot_r12(self.flash)
            self.boots.append(log)
        if log[-1] in ("NO BOOTABLE APP", "RING LOST"):
            self.bricked = True
            self.e = None
            return log
        try:
            self._boot_emu()
        except NonVendorCode:
            pass                                             # self.halted holds why; connect() refuses
        return log

    # ------------------------------------------------------------------ transport API
    def add_disconnect_callback(self, cb):
        self._disc_cbs.append(cb)

    async def connect(self):
        self.events.append(("connect",))
        if self.hang_connect:
            await asyncio.get_running_loop().create_future()     # never completes
        if self.auth_error:
            raise AuthError("authentication failed: the device requested pairing (fault option auth_error)")
        if self.halted:
            raise NonVendorCode(self.halted)
        if self.bricked:
            raise ConnectionError("ring does not advertise (no bootable app)")
        self._plant_connection()
        self.connected, self.subscribed = True, False

    def _plant_connection(self):
        """The RAM the Bluetooth stack sets for a connection (PLAN 4.2): conn state 2, conn id, DE5B service id, MTU."""
        e = self.e
        e.w8(CONN_STATE, 2)
        e.w8(CONN_ID, self.conn_id)
        e.w8(DE5B_SVC, self.svc_id)
        if self.mtu is not None:
            e.w8(MTU_PAYLOAD, (self.mtu - 3) & 0xFF)

    async def read_char(self, uuid):
        """Read Device Information 2a27 (hardware) or 2a26 (firmware) through the firmware's DIS callback."""
        if not self.connected:
            raise ConnectionError("read while disconnected")
        ch = next((c for c in self.layout["DIS"].characteristics if c.uuid == uuid), None)
        if uuid not in (DIS_HW, DIS_FW) or ch is None:
            self.refusals.append(f"read of {uuid}: only 2a27 and 2a26 may be read")
            raise Refused(f"read of {uuid} refused")
        e = self.e
        e.w16(DIS_LEN, 0xFFFF)
        e.w32(DIS_VAL, 0xFFFFFFFF)
        e.w32(SP0, DIS_LEN)
        e.w32(SP0 + 4, DIS_VAL)
        r = self._call(DIS_CB, self.conn_id, 0, ch.index, 0)
        n, p = e.u16(DIS_LEN), e.u32(DIS_VAL)
        if r.ret != 0 or n == 0xFFFF or p == 0xFFFFFFFF:
            raise RuntimeError(f"the DIS read callback returned 0x{r.ret:x} without a value")
        self.events.append(("read", uuid[4:8]))
        return bytes(e.mem_read(p, n))

    async def read_dis(self):
        hw = (await self.read_char(DIS_HW)).split(b"\0")[0].decode("latin-1")
        fw = (await self.read_char(DIS_FW)).split(b"\0")[0].decode("latin-1")
        return {"hardware": hw, "firmware": fw}

    async def start_notify(self, uuid=DE5B_NOTIFY_UUID, callback=None):
        self.events.append(("subscribe", uuid))
        if not self.connected:
            raise ConnectionError("subscribe while disconnected")
        if uuid != DE5B_NOTIFY_UUID:
            self.refusals.append(f"subscription to {uuid}: only de5bf729")
            raise Refused(f"subscription to {uuid} refused")
        if self.hang_notify:
            await asyncio.get_running_loop().create_future()     # never completes
        self.e.w32(SP0, 0)
        self._call(CCCD_CB, self.conn_id, self.svc_id, 5, 1)    # the firmware's CCCD callback (log only)
        self._cb, self.subscribed = callback, True
        if "subscribe" in self.unsolicited:
            self._deliver(self.unsolicited["subscribe"] or frame(0x03, b"\x00"), "unsolicited")

    async def write(self, data, response=True):
        data = bytes(data)
        self.writes_log.append((data, response))
        if self.halted:
            raise NonVendorCode(self.halted)
        if not self.connected:
            raise ConnectionError("write while disconnected")
        if response is not True:
            self.refusals.append("write without response (the uploader must write with response)")
            raise Refused("write without response refused")
        if not self.subscribed:
            self.refusals.append("write before the DE5B notification subscription")
            raise Refused("write before the subscription refused")
        if self.mtu is not None and len(data) > self.mtu - 3:
            self.refusals.append(f"write of {len(data)} bytes > MTU - 3")
            raise Refused("write longer than the ATT MTU allows")
        self.writes += 1
        k = self.writes
        if k in self.hang_write:
            self.events.append(("write hangs", k))
            await asyncio.get_running_loop().create_future()     # never completes
        if self.cut_after_writes is not None and k > self.cut_after_writes:
            self.cut_after_writes = None                    # one link loss; a reconnected link works
            self._drop_link("link lost mid-transfer (cut_after_writes)")
            raise ConnectionError("link lost")
        if self.reboot_at_write is not None and k == self.reboot_at_write:
            self._drop_link("power lost while receiving (reboot_at_write)")
            self._reboot()
            raise ConnectionError("link lost (the ring lost power)")
        n0, t0 = self.frames_in, len(self.reboot_timer_ms)
        out = self._firmware_write(data)
        fi = self.frames_in - 1 if self.frames_in > n0 else None
        self._deliver_replies(out, fi)
        if k in self.unsolicited:
            self._deliver(self.unsolicited[k] or frame(0x03, b"\x00"), "unsolicited")
        if fi is not None and self.received[-1][1] == 0x05 and self.state() == 5 and len(self.reboot_timer_ms) > t0:
            self.events.append(("05 accepted", self.reboot_timer_ms[-1]))
            if self.stay_after_05:
                self.notes.append("stay_after_05: no disconnect and no reboot after 05")
            else:
                self._drop_link("the ring disconnects and reboots after 05")
                self._reboot(self.copy_cut)
        await asyncio.sleep(0)

    async def close(self):
        self.events.append(("close",))
        if self.connected:
            self._drop_link("closed by the client")

    # ------------------------------------------------------------------ test helpers (no transport)
    def send_frame_sync(self, f, chunk=180):
        """Feed one DE5B frame through the firmware (as GATT writes of `chunk` bytes) without the transport layer.
        Returns the reply frames the firmware sent. For test set-up only; no fault option applies."""
        if not self.connected:
            self._plant_connection()
        out = []
        for i in range(0, len(f), chunk):
            out += [fr for _a, fr in self._firmware_write(f[i:i + chunk])]
        return out

    def _leave_mid_update(self, img, n):
        """PLAN 4.5 left_mid_update: an earlier session ran 02 and n 03 chunks (n = "04": all chunks and 04)."""
        img = bytes(img)
        self.send_frame_sync(frame(0x02, struct.pack("<BIHH", 1, len(img), fwbuild.crc16_modbus(img),
                                                     fwbuild.sum16(img))))
        chunks = range(0, len(img), 0x400)
        count = len(chunks) if n == "04" else int(n)
        for k, o in enumerate(list(chunks)[:count]):
            self.send_frame_sync(frame(0x03, struct.pack("<H", k + 1) + img[o:o + 0x400]))
        if n == "04":
            self.send_frame_sync(frame(0x04))
        self.notes.append(f"left mid-update: state {self.state()}, written {self.written()}")
        self.e.w8(CONN_STATE, 0)                            # that session ended: the disconnect branch's reset
        self._call(RX_RESET)

    def app_sha256(self):
        """sha256 of the app in the flash model as phase A would read it (header + payload_len bytes)."""
        return hashlib.sha256(self.flash.app_image()).hexdigest()
