# 07 - BLE subsystem (Colmi R09, firmware RT09CR2_3.00.03_260929)

**In plain words.** This doc explains how the R09 ring talks to a phone over Bluetooth Low Energy (BLE). It covers how
the ring advertises itself, which services a phone can use, how data moves in both directions, how pairing works and
how a firmware update travels over the air. The analysis reads the firmware code. A few points are also checked
against real captures and timed installs on a test ring (§4.4, §11.6). The most useful part for app writers is §16:
a list of rules the phone app must follow, because breaking them can reset the ring, leave it invisible until it goes
on the charger, or let incoming data overwrite the ring's memory.

This is static analysis only. Nothing was run or emulated, and no BLE device was contacted.

- Addresses are flash/RAM addresses (file offset - 0x50 + 0x826000).
- Names are this chapter's working names (`tools/ghidra/symbols/07-ble.csv`). The Ghidra project and
  `tools/ghidra/out/` use the final names (`symbols/10-gap4.csv`, `11-final.csv`), and each Ghidra plate comment keeps
  the rejected names. Where the two differ, search by address. The table in §19 maps one to the other.

Terms used in this doc:
- **GAP** (Generic Access Profile): the part of BLE that handles advertising, connecting and pairing.
- **GATT** (Generic Attribute Profile): the part of BLE that exposes services and characteristics, the named values a
  phone can read, write or subscribe to.
- **Advertising** (adv): the short broadcast packets that let a phone find the ring.
- **MTU** (maximum transmission unit of ATT, the attribute protocol that GATT runs on): the largest packet both sides
  agree on. The usable payload per packet is MTU - 3 bytes.
- **Notification**: a message the ring pushes to the phone without being asked.
- **CCCD** (Client Characteristic Configuration Descriptor): the switch the reading side writes to turn notifications
  or indications on for a characteristic. The phone writes the ring's CCCDs, and the ring writes one on the phone
  (§8.5).
- **6E40** and **DE5B**: the ring's two custom services, named after the start of their UUIDs. 6E40 carries 16-byte
  commands. DE5B carries larger framed transfers, including firmware updates.
- **DIS** (the Device Information service): where the ring reports its hardware and firmware strings.
- **HID** (Human Interface Device): the service that lets the ring act as a mouse, touch digitizer or media remote.
- **HCI** (host controller interface): the command link between the BLE host stack and the radio controller. A vendor
  HCI command is a Realtek-specific command on that link.
- **OTA / DFU** (over-the-air update / device firmware update): installing a new image over BLE.
- **FTL** (the ROM's flash translation layer): the flash area where the ring keeps its settings and the Bluetooth bond
  keys.
- **Bond**: the keys a phone and the ring store after pairing, so they can reconnect with encryption.
- **MAC**: the ring's Bluetooth address.
- **TLV** (type, length, value): a simple field encoding used by DE5B command 0x5a.

Confidence tags:
- **confirmed**: read from the code or data and checked against disassembly.
- **likely**: strongly suggested by the code and the Realtek SDK layout.
- **inferred**: a reasonable reading that has not been verified.

**Adversarial verification.** A second pass re-checked 24 main claims against the Ghidra decompilation, the raw
capstone disassembly (`tools/disasm.py`, `xrefs.py`) and our real captures:
- 10 held as written.
- 4 held but were refined.
- 10 were corrected in place.
- None had to be removed.
- Five missed items were added.

The most important corrections:
- OTA data chunks can be at most 0x502 bytes (not 0x600), because the DE5B receiver rejects frames whose payload is
  over 0x504 bytes.
- The DE5B and 6E40 TX rings hold one slot less than their size.
- The iOS connection set is 18.75-37.5 ms.
- The ring disconnects right after OTA `05`, not 1 s later.
- DE5B `5a` sub 3 only reports the defaults.

Section 18 has the full log.

> **Which image this describes.** This chapter describes the vendor image 3.00.03.
>
> - The test image u1 is the vendor image plus the DE5B receive bound only. It changes only the §7 DE5B receive path
>   (the bound) and the OTA `03` limit in §11.3 ([doc 17 §2](17-hardening.md)). Everything else here applies to u1
>   unchanged.
> - Among other things, h1 also refuses `18 01`, `18 x2`, `81`, DE5B `5a 02/04`,
>   `c0` outside its allow-list and DE5B `60`-`63`. See [doc 17 §2](17-hardening.md).

---

## 1. Overview (confirmed)

The firmware is a Realtek RTL8762E-family app built on the Realtek BLE peripheral SDK, version 1.4.1. The image header
holds `41 10 00 00 ...` and "sdk#####".

The BLE host stack itself is not in this image:
- Every GAP, GATT, adv, conn and bond call goes through tiny shims (`romapi_XXXX`). Each shim loads an API id and
  branches to the dispatcher at ROM 0x4926.
- The reset handler looks up flash image id 0x279a (via `FUN_00826490`) and stores its entry point at 0x2011d4. That
  image is the Realtek "Upperstack" BT host at 0x80e000-0x825fff (confirmed, [doc 15 §2](15-system-images.md)).
- OTA updates only the app image (id 0x2793), so the stack stays the same during an app update.

The BLE part of the app has these pieces:

| Area | Main functions |
|---|---|
| Task and messages | `app_main_task` 0x826804, `app_send_msg_to_apptask` 0x826898, `app_handle_io_msg` 0x82cebe, `app_handle_gap_msg` 0x82cdc0, `app_handle_custom_msg` 0x82d0de |
| GAP setup | `app_le_gap_init` 0x82d514, `adv_data_build` 0x82d2e8 |
| GAP events | `app_handle_dev_state` 0x82cca4, `app_handle_conn_state` 0x82cb2a, `app_handle_conn_param_update` 0x82ca42, `app_handle_mtu_info` 0x82cac6, `app_handle_authen_state` 0x82c98e |
| GATT server | `app_le_profile_init` 0x82d6d8, five services: 6E40, DE5B, DIS, FEE7, HID (A00A and BAS are compiled in but never registered) |
| GATT client | Service Changed client 0x83a708..0x83aa92, `app_gatt_client_callback` 0x82d136 |
| Notify path | `cmd6e40_send_queue` 0x82de44, `de5b_send_frame` 0x82df48, `ble_tx_flush` 0x82de78 |
| DE5B receive | `de5b_rx_write` 0x82e252 (doc 03 and older text: `de5b_rx_fragment`), `de5b_rx_complete` 0x82e14e |
| Connection parameters | `ble_conn_param_set_mode` 0x82f52e and helpers 0x82f4aa..0x82f952 |
| Advertising window | 0x82f410..0x82f4d2 |
| OTA / DFU | `de5b_ota_*` 0x82e41c..0x82e696, `dfu_check_and_activate` 0x826f2a, `dfu_set_image_ready` 0x826f16 |
| Identity customisation | `de5b_cmd5a_identity` 0x82edd0, `de5b_identity_apply_tlvs` 0x82ecde, `cfg_update_mac` 0x84052c |
| HID | `hid_add_service` 0x83a6a4, report senders 0x829e60..0x829f38 |
| Vendor HCI | 0x83b170..0x83b7ae (only `le_vendor_fd82_05_09` is used) |

**Coverage.** The partition held 271 functions under subsystem `ble`, and all of them are named. Another 91 functions
that do BLE work sit in other partitions (boot_os, storage, cmd_6e40, bulk_de5b, power, accel, unknown), and those are
named too. Of the 271, 203 are ROM API shims, and 39 shim ids are actually used.

---

## 2. Boot and task flow (confirmed)

`FUN_0082698c` (app main, called from the startup code) runs these steps in order:

1. `romapi_3001_le_gap_init(1)`: one link.
2. `app_vendor_register`: gap vendor callback = `app_vendor_callback` 0x83b789.
3. `app_le_gap_init`.
4. `app_le_profile_init`.
5. Module init, including `ble_state_init` (memclr 0x209e04 for 27 bytes and payload size 20).
6. OS start (`rom_131c2`).

`app_main_task` (0x826804) then runs:

```
evt_q = os_msg_queue_create(...)            -> 0x208998
io_q  = os_msg_queue_create(0x20 x 8 bytes)  -> 0x20899c
gap_start_bt_stack(evt_q, io_q, ...)         romapi_0100
app_task_timers_init()                       packet timer + OTA timer (cb 0x82e09d)
loop:
    wait event
    if event is from the stack: gap_handle_msg()        romapi_0107
    else: pop io msg -> app_handle_io_msg()             0x82cebe
```

An IO message is 4 bytes, posted with `app_send_msg_to_apptask`: `u8 type, u8 subtype, u16 param`.

| type | handler |
|---|---|
| 0 | `app_handle_gap_msg`, subtype = GAP msg type |
| 0x0e | `app_handle_custom_msg` (the SDK's IO_MSG_TYPE_WRISTBNAD) |

GAP message subtypes: 1 dev state, 2 conn state, 3 conn param update, 4 MTU, 5 authen state, 6 bond passkey display,
7 bond passkey input, 10 bond just-works.

Custom (0x0e) subtypes:

| sub | action | posted by |
|---|---|---|
| 1 | stub (nothing) | `conparam_timer_cb` (dead) |
| 2 | not handled | `conparam_timer2_cb` (dead) |
| 4 | `le_disconnect` if connected | `ble_post_disconnect` 0x82d1f6, `ble_post_stop` |
| 5 | `le_adv_stop` | `ble_post_stop` 0x82d21a when not connected; 0x82d250 (dead) |
| 6 | `le_adv_start` | `ble_post_adv_start` 0x82d23c |
| 7 | `le_adv_update_param` | 0x82d264 (dead) |
| 0xa | `ble_apply_conn_param` (`le_update_conn_param`) | `ble_post_conn_param_update` 0x82f528 |
| 0xb | `romapi_3306(0, param)` (vendor HCI 0xFD80 {0,a,b}, [doc 15 §2](15-system-images.md); TX power inferred) | 0x82d278 (dead) |
| 0xd | `ble_tx_flush` | `ble_post_tx_flush` 0x82ddf2, `ble_tx_complete_trigger` 0x82de12 |

---

## 3. GAP setup: `app_le_gap_init` 0x82d514 (confirmed)

### 3.1 MAC address selection

The firmware picks the address in this priority order:

1. A custom MAC from DE5B command 0x5a. It is used when `(ident_set_flags_b 0x208a76 >> 2) & 3 == 1`, and the address
   comes from `ident_mac` 0x208a6e.
2. A 6E40 opcode 0x81 override. It is used when `override_mac_flag` 0x208a00 == 1, and the address comes from
   `override_mac` 0x2089c0.
3. The factory MAC. `factory_info_read` copies 14 bytes from 0x202cf1 to 0x20d234. The MAC is at +8, stored reversed.

The chosen MAC is compared with config item 0x33 in the config area at 0x801400 (signature 0x8721bee2, read by
`FUN_00844190`). If they differ:

```
cfg_update_mac(mac)       logs "Ready to update MAC!"
  -> FUN_008409bc -> FUN_00840738: rewrite sector 0x801000, keeping 0x801000-0x8013ff and 0x801800-0x801fff
system_reset(0xd0)        rom_0029c(1, 0xd0)
```

So the stack picks up a new address only after a reboot, and each change costs one config-sector erase.

**The rewrite is not power-safe** ([doc 04 §9](04-storage.md)). `cfg_write_to_flash` 0x840738 erases the whole sector
0x801000-0x801fff and then writes the saved parts back. A power loss in between leaves the sector blank, which loses:
- the Bluetooth address item,
- the config file's flash-layout entries,
- the FT backup at 0x801900.

The ROM defaults for the layout are unknown ([doc 15 §5](15-system-images.md)). Use 6E40 `81` and DE5B `5a 02` with
TLV 2 only as a deliberate maintenance step, with the ring charged. h1 removes both commands
([doc 17 §2](17-hardening.md)).

### 3.2 GAP parameters set

| Param (type id) | Value | Meaning |
|---|---|---|
| ADV/scan data | from `adv_data_build` | see 4 |
| 0x223 SLAVE_INIT_GATT_MTU_REQ | 0 | the ring never starts an MTU exchange from the stack's side (but see 6.4) |
| 0x263 adv event type | 0 (ADV_IND) | connectable undirected |
| 0x264/0x265 direct addr type/addr | 0 | unused |
| 0x266 channel map | 7 | channels 37, 38, 39 |
| 0x267 filter policy | 0 | anyone may scan or connect |
| 0x268/0x269 interval min/max | 0x640 | 1000 ms |
| 0x202 pairing mode | 1 | pairable |
| 0x203 auth flags | bonding only | no MITM, no SC flag |
| 0x204 IO caps | NoInputNoOutput | just works |
| 0x211/0x212 fixed passkey / enable | 0 / 0 | disabled |
| 0x213/0x214 security request | disabled / bonding | the ring never asks the phone to pair |
| app callback | `app_gap_callback` 0x82ceeb | logs only |

MITM is protection against a man-in-the-middle during pairing, and SC is LE Secure Connections. The ring asks for
neither.

---

## 4. Advertising (confirmed except where marked)

### 4.1 Advertising data (31 bytes, always set at full length)

```
02 01 06                    flags: LE General Discoverable, BR/EDR not supported
LL 09 <name ...>            Complete Local Name, LL = name length + 1
00 ...                      zero padding up to 31
```

`adv_data_build` also sets the GAP Device Name (0x222, 40-byte buffer) to the same string. So the 0x2A00 Device Name
characteristic always equals the advertised name.

### 4.2 Scan response (at 0x209e25, 31 bytes)

The scan response is the extra packet a phone gets when it actively scans the ring.

```
03 03 E7 FE                 Complete list of 16-bit UUIDs: 0xFEE7
0B FF 34 12 FE E7 m0 m1 m2 m3 m4 m5
                            Manufacturer data: company id 0x1234 (placeholder), FE E7, then the MAC MSB first
```

The R12 sends the same manufacturer data (seen on a real R12 on 2026-12-22). It says "a ring", not which model: read
the hardware string for that.

### 4.3 Name modes ("O_" modes) (confirmed; corrected by the verifier)

In the code below, `XXXX` means `_%01X%01X%01X%01X` over the nibbles of the two lowest MAC bytes (from
`romapi_0103(0x200)`, the local address, LSB first). The result is the last two octets of the displayed MAC. For
example, `..:AB:CD` gives `_ABCD`.

```
if ident_set_flags_b(0x208a76) & 3 == 1:                  # DE5B 5a TLV 1 custom name
    name = ("O_" if ident_name_flags(0x208a74) & 3 == 1 else "")           # TLV 7 bits 0-1
         + ident_adv_name(0x208a56)                                         # strcat, no length limit
         + ("_XXXX" if (ident_name_flags(0x208a74) >> 2) & 3 == 1 else "")  # TLV 7 bits 2-3
elif (user_name_type(0x2089c6) & 0xa0) == 0xa0 and user name non-empty:   # 6E40 opcode 0x18
    0xa2 (18 32)  -> "%s"                                 # type = 0xa5 - (sub >> 4)
    0xa3 (18 22)  -> "%s_XXXX"
    0xa4 (18 12)  -> "O_%s"
    0xa5 (18 02) or other -> "O_%s_XXXX"
elif factory_name_type(0x2089b8) == 0xa5 and factory name(0x2089b9) non-empty:
    name = snprintf(24, "O_%s_XXXX")
    if strlen(name) > 12:   name = "O_%s"   (factory name, no suffix)
    elif strlen(name) >= 11: keep the first 7 chars, then "_%02X" of (sum of MAC bytes 2..5) mod 255
else:
    name = "COLMI Ring 2"
```

Verifier correction: in the DE5B-name branch, bits 2-3 of the TLV 7 flag byte (0x208a74) control the `_XXXX` suffix.
Whether a custom MAC is set plays no part. TLV 7 stores the whole byte, so:
- 0x01 = "O_" only,
- 0x04 = suffix only,
- 0x05 = both.

The DE5B name is joined with `strcat` into a 24-byte buffer (0x208c53). It is then copied into the 31-byte adv data
with no length check. Keep `"O_" + name + "_XXXX"` at 23 characters or less (**confirmed in code**; what happens on
overflow was not traced).

`adv_name_mode_override` (0x208c52) is read here, but nothing ever writes it, so it is always 0.

User names longer than 12 bytes arrive in two 6E40 frames. The second part lands at 0x2089d3, for a maximum of about
20 bytes (**inferred**). *(Corrected, R6 planning, confirmed by disassembly on both rings: the second-part copy takes
its length from frame byte 2 minus 12 and checks it against nothing. It copies 1 to 243 bytes, partly from beyond the
16-byte frame, over the identity fields, and then saves the block. R09 0x82c094..0x82c0fa, R12 0x82be34..0x82be3e;
[doc 19](19-r12-audit.md) §9.2.)*

**Bug (confirmed): `18 01` (read name).** This command copies from a zeroed stack buffer with length `strlen - 4`. With
an empty string that length becomes 0xFC (252), and `memcpy(sp+0x17, sp, 252)` overwrites the saved registers and the
return address. A HardFault or watchdog reset is the likely result. **The app must never send `18 01`.**

### 4.4 Advertising lifecycle (confirmed; checked against a real capture)

```
stack ready (dev state, bit0):
    le_vendor_fd82_05_09()          vendor HCI 0xFD82 {05 09 01}, purpose unknown
    ble_adv_start_default()         unless system_state(0x208c48) == 1
connected:
    the controller stops adv by itself; adv_window_state = 2
disconnected:
    if adv state idle and raw_mode_flag(0x209cb4) == 0 -> ble_adv_start_default()
    if adv state "advertising"      -> le_adv_stop()
    ble_adv_window_on_disconnect()  posts adv start if allowed (0x20bbe9)
power path (charger, wake):
    ble_adv_window_start / FUN_0082943a: clear raw mode flag and restart adv
power off / reboot (08 00) / factory reset / OTA finish:
    ble_stop_for_poweroff -> ble_post_stop: adv stop if idle, else disconnect
```

- **There is no advertising timeout in the BLE code.** The ring advertises every 1 s for as long as it is on and
  disconnected.
- The `battery_sample_power_on` 15 s timer (0x82f488) is never created, and `adv_window_timer_armed` 0x20bbea is never
  set. The code that seems to stop adv after a window is dead.
- **Raw mode trap (confirmed in code and in a real capture).** After `a1 04` (raw sensor mode), 0x209cb4 stays non-zero
  until `a1 05` or the charger path (`FUN_0082943a`). `a1 02` does not clear it.
  - A disconnect while raw mode is on does not restart advertising. `app_handle_conn_state` calls
    `ble_adv_start_default` only when 0x209cb4 == 0.
  - The ring then stays invisible until it is put on the charger.
  - Capture `20261201-201133-raw1.jsonl` (made with an earlier version of colmi-ring-tools) shows exactly this:
    `a1 04`, then `a1 02` twice, then a disconnect at 01:12:16. The next two connect attempts
    (`20261201-201225-raw-hr.jsonl`, `20261201-201246-spot1.jsonl`) both fail with "device not found".
- **Exception (verifier, confirmed in code).** `ble_adv_window_on_disconnect` (0x82f43a) also posts an adv start,
  regardless of raw mode, when `adv_window_allowed` 0x20bbe9 == 1.
  - That flag is 0 after boot. Only `ble_adv_window_start` sets it, and that runs from `pwr_resume_from_soft_off`
    0x827688 (charger plugged in while system state is 1, i.e. after a soft power-off).
  - After such a soft-off/charger cycle the trap no longer applies until the next reboot.
  - In practice this path is barely reachable. `system_power_off` either cuts power (ship mode) or, if that fails,
    spins until a charger appears and then resets ([doc 08 §5.1](08-power.md)). `pwr_resume_from_soft_off` has one
    caller, `charger_state_machine` 0x82943a, and acts only while sys_state == 1, i.e. inside that spin
    ([doc 08 §5.4](08-power.md)). So a soft-off/charger cycle ends in a reset anyway.
  - Treat the trap as lasting until one of these: `a1 05`, a charger plug-in (which clears `adv_restart_inhibit`
    0x209cb4 and restarts advertising, [doc 08 §4.3](08-power.md)), or a reboot.

---

## 5. GATT server (confirmed)

`app_le_profile_init` calls `server_init(5)` and then registers:

| # | Service | Id var (value) | Attr table | Size | read / write / cccd callbacks | app cb var |
|---|---|---|---|---|---|---|
| 0 | 6E40 (Nordic-UART style, commands) | 0x209e1f (0) | 0x845538 | 0xa8 | 0x82dab8 / 0x82dae2 / 0x82db36 | 0x209e48 |
| 1 | DE5B (bulk / OTA) | 0x209e20 (1) | 0x845474 | 0xa8 | 0x82d9a0 / 0x82d9ca / 0x82da20 | 0x209e44 |
| 2 | DIS 0x180A | 0x209e21 (2) | 0x84535c | 0xfc | `dis_attr_read_cb` / - / - | - |
| 3 | FEE7 | 0x209e22 (3) | 0x8455ec | 0xfc | 0x82dc0a / 0x82dcb4 / 0x82dd22 | 0x209e54 |
| 4 | HID 0x1812 | 0x209e23 (4) | 0x846258 | 0x2f4 (27 x 28) | 0x83a4e0 / 0x83a582 / 0x83a5ec | 0x20cc50 |

After that:
- `server_register_app_cb(app_profile_callback 0x82cf4d)` is called.
- On the client side, `client_init(1)` and `gattc_svc_add_client(app_gatt_client_callback, 1 link)` set up the
  client. The client id goes to 0x209e24 / 0x2085e8.
- Finally `ble_tx_queues_init` runs.

The ids follow registration order, so 6E40 = 0 and DE5B = 1. Attribute index numbers in the callbacks count from the
service declaration (index 0).

### 5.1 6E40 (command channel)

- Write, index 2 (RX char): calls `FUN_0082bc46(data, len)`. That handler requires **len == 16 exactly** and system
  state != 1. It ignores anything else. Writes with data == NULL return 0x40d. A write to index 7 is only logged. Any
  other index returns 0x40a.
- Read, index 7: leftover code, not reachable through a normal characteristic.
- CCCD: logged only. **The firmware does not track whether notifications are enabled.** It sends notifications
  regardless, and the stack decides whether they go out (**inferred**: the Realtek stack normally checks the CCCD and
  returns an error).
- TX: notifications on index 4 (TX char, 6E400003), always 16 bytes, through the queue described in 6.

### 5.2 DE5B (bulk channel)

- Write, index 2: `de5b_rx_write(data, len & 0xff)`. **The length is truncated to 8 bits**, so a write over 255 bytes
  is misparsed.
- CCCD: logged only.
- TX: notifications on index 4 through the DE5B queue.

### 5.3 DIS (`dis_attr_read_cb`)

| index | Characteristic | Value |
|---|---|---|
| 2 | Serial Number | empty (no value) |
| 4 | Hardware Revision | `ident_hw_rev` if set by 5a, else "RT09CR2_V3.0" |
| 6 | Firmware Revision | three parts (5a TLVs 4, 5, 6) if set, else the built-in version |
| 8 | System ID | 8 bytes built from the MAC with two 0x00 bytes inserted (exact order **inferred**) |

### 5.4 FEE7 (WeChat-style service; inert)

- FEA1 (index 2) and FEA2 (index 7) reads return 4 bytes from 0x209e50. The FEC9 read (index 5) returns 0x40a.
- A write to index 7 goes to the app callback, which ignores it. The CCCD at index 3 is forwarded and ignored too.
- `fee7_notify_fea1` exists, but nothing calls it.

### 5.5 HID over GATT

- Report Map read (index 0xe): if phone mode == 2 (Android), the touch-digitizer map at 0x8461b3 (0xa3 bytes);
  otherwise the mouse map at 0x846120 (0x93 bytes).
  - Mouse map: report id 1 with 5 buttons, 12-bit X/Y and an 8-bit wheel.
  - Touch map: report id 1 with tip, in-range, contact id, 16-bit X/Y (logical max 4095) and contact count.
  - Both maps add consumer report id 4 (24 bits). Bit 0 is Next (0xB5), bit 3 Play/Pause (0xCD), bit 8 Vol+ (0xE9)
    and bit 9 Vol- (0xEA). The other bits map to 0xB6, 0xB7, 0xE2, 0x30, 0xE5, 0xE7 and AC keys 0x152..0x227.
- Index 2: Protocol Mode (read/write, 0x20cc48). Index 0xf: 2 bytes at 0x20cc4c. Index 0x14: HID Information
  0x20cc54.
- CCCD: index 5 (mouse/touch input) sets `hid_report_cccd_flag` 0x20cc4a, and index 0x19 (consumer input) sets
  0x20cc4b. Both are cleared on disconnect.
- Senders, used by the gesture remote-control code at 0x83875e/0x838830: `hid_send_mouse_report` (len 6),
  `hid_send_touch_report` (len 8), `hid_send_consumer_key` (len 3, `1 << bit`), plus the matching release functions.
- **Note:** the HID service is always registered. Phones that bond may show the ring as an input device.

### 5.6 Compiled but unregistered

- A00A (0x83a110..0x83a2d2, table 0x150 bytes) and Battery Service (0x83a334..0x83a446) are present.
- Their id variables 0x209dfb and 0x209dfc are never written, so both stay 0.
- Side effect: `app_profile_callback` compares a service id with 0x209dfb first. Any app-callback event from service
  id 0 (6E40) would therefore take the A00A branch. 6E40 never calls its app callback, so this has no effect today.

### 5.7 `app_profile_callback` 0x82cf4d

- Service id 0xff, type 1 (PROFILE_EVT_SEND_DATA_COMPLETE): if credits are present (`[8] == 0`), it calls
  `ble_tx_complete_trigger`, which posts a TX flush. This is the only thing that keeps the notify queues draining.
- Everything else is logging or the dead A00A/BAS branches.

---

## 6. Notification flow control (confirmed; 6.1-6.4 corrected by the verifier)

### 6.1 Queues

| Queue | Storage | Slots | Indices | Notes |
|---|---|---|---|---|
| 6E40 | 0x209e5e | 128 x 16 bytes | rd 0x209e5a, wr 0x209e5c (u16) | enqueue only when connected; **no full check**. Usable capacity is 127: the 128th pending frame makes wr == rd, the queue looks empty and all pending frames are lost |
| DE5B | 0x20aba4 (pointer at 0x20a66c; shared with the OTA chunk buffer) | 8 x 0xb6 (182) bytes | rd 0x20a660, wr 0x20a662, lengths 0x20a664[8] | **no full check**; usable capacity 7 slots for the same reason |

### 6.2 DE5B frame format (both directions)

```
offset 0  u8   0xBC            magic
       1  u8   cmd
       2  u16  len  (LE)       payload length
       4  u16  crc  (LE)       CRC-16/MODBUS over payload (init 0xFFFF, poly 0xA001 reflected, table 0x8456f4)
       6  ...  payload
```

- An empty payload has CRC 0xFFFF. Every request and reply carries the CRC. Requests may declare at most 0x504 (1284)
  payload bytes (§7).
- A reply's command byte is normally the request's. The exceptions are `27 -> 3e + 27`, `41 -> 42` and
  `43 -> 44 + 45` (those commands: [03 §4.4, §4.6, §4.7](03-bulk-de5b.md)).
- **Status frames** (`de5b_send_status` 0x82e068) look like `BC <cmd> 01 00 <crc> <status>`. They bypass the queue
  (6.5). Values:
  - `0` OK (also sent for unknown commands),
  - `1` bad length/size,
  - `2` CRC error, bad parameters or "not supported",
  - `3` wrong state.

This section and §7 are the reference for DE5B framing and reassembly. [doc 03 §2](03-bulk-de5b.md) summarises them and
documents the commands.

`de5b_send_frame(cmd, data, len)` builds the frame and cuts it into chunks of `c = min(payload_size, 182)` bytes, where
`payload_size = MTU - 3`:
- The first chunk holds the 6-byte header plus `c - 6` payload bytes.
- Each later chunk holds `c` payload bytes.
- Each chunk takes one queue slot.

The whole frame is queued before the flush runs, because the flush is a posted message that the same task handles
later. So (verifier correction, confirmed in code):

- 7 chunks or fewer: fine.
- Exactly 8 chunks: wr comes back to rd, the queue looks empty and the **whole frame silently disappears**.
- More than 8 chunks: slots are overwritten and the frame arrives corrupted.

With the default MTU of 23 (c = 20), a frame must be at most 140 bytes (134 payload bytes). With MTU 185..255 (c = 182)
the limit is 7 x 182 = 1274 bytes (1268 payload bytes). Any frames still queued lower these limits further.

### 6.3 Flush algorithm (`ble_tx_flush` 0x82de78)

```
flush_posted(0x209e58) = 0
while 6E40 queue not empty:
    if cmd6e40_notify_send(slot, 16) ok: retry_count(0x209e59) = 0; rd6e40++; continue
    if retry_count < 20: retry_count++; os_delay(20 ms)      # blocks the app task
    else: rd6e40 = wr6e40                                     # drop all pending 6E40 frames
    break                                                     # falls through to the DE5B loop
while DE5B queue not empty:
    if de5b_notify_send(slot, len[rd]) ok: retry_count = 0; rdde5b++; continue
    if retry_count < 20: os_delay(20 ms); retry_count++
    else: rdde5b = wrde5b                                     # drop all pending DE5B frames
    return
```

Verifier corrections (confirmed in disassembly 0x82dec0..0x82defe):
- The flush does **not** post itself again after a failure. It waits 20 ms with a blocking `rom_os_delay(0x14)` and
  returns.
- Draining resumes only on the next SEND_DATA_COMPLETE (`ble_tx_complete_trigger`, which posts a flush if either queue
  is non-empty) or on the next enqueue.
- Both queues share one retry counter, and only a successful send resets it. After 20 failures, the next failure
  empties that queue.

Two things trigger the flush: every enqueue (`ble_post_tx_flush`, which posts once while the flag 0x209e58 is clear)
and every SEND_DATA_COMPLETE. 6E40 traffic goes ahead of DE5B traffic.

### 6.4 MTU

- `ble_payload_size` 0x209e1d = MTU - 3. It is 20 by default and goes back to 20 on disconnect.
  `app_handle_mtu_info` sets it from the MTU event and sets `mtu_seen` 0x209e1e. `app_handle_gap_msg` then reads GAP
  param 0x275 (connection MTU) and, if its **low byte** is above 22, sets payload size = low byte - 3.
- After the first conn-parameter-update result, `ble_request_mtu_exchange_once` calls `romapi_3210(conn_id)` if no MTU
  event has arrived yet (confirmed, [doc 15 §2](15-system-images.md): an exchange-MTU request from the ring).
- **8-bit truncation (verifier, confirmed in code).** The payload size is a u8, and both paths use only the low byte of
  the MTU. For MTU 23..255 this is correct. For MTU >= 256 the result is wrong: for example, MTU 259 gives payload
  size 0 and MTU 300 gives 41. A payload size of 0 makes `de5b_send_frame` put a whole frame into one 182-byte slot,
  which overflows for frames over 182 bytes.
  - **Answered ([doc 15 §2](15-system-images.md)):** the upper stack caps the ATT MTU at 247 (config 0x200312;
    confirmed in code and the RAM dump). An MTU of 256 or more cannot happen, so the bug cannot trigger. Windows
    negotiated 247 in the 2026-12-04 updates. `romapi_3210` is confirmed to send the MTU-exchange request.
- Chunking never uses more than 182 bytes.

### 6.5 Status frames bypass the queue

`de5b_send_status` 0x82e068 and `ota_event_cb` send directly with `de5b_notify_send` and skip the queue. So they can
overtake queued data. If the stack has no credits, they are lost silently.

---

## 7. DE5B receive path (confirmed; corrected and extended by the verifier)

> **On u1**: each fragment stores at most min(declared, 0x504) bytes, a declared
> length over 0x504 resets the receiver, and an OTA `03` chunk is refused unless written + bytes <= 0x24000
> ([doc 17 §2](17-hardening.md)). The text below is the vendor code, which runs again whenever
> the vendor image is restored.
>
> **Security impact of the vendor bug:** overwriting the OTA counters or `ota_event_cb_ptr` 0x20aba0 lets an unpaired
> device call any address. It can also make the next `03` chunk erase and write any flash sector (FTL bond keys, OEM
> config, app header). Confirmed in emulation ([doc 16 §3](16-security.md), [doc 17 §3](17-hardening.md)).

This section is the reference for DE5B reassembly and its limits. A request flows like this:

1. GATT write on de5bf72a.
2. `de5b_attr_write_cb` 0x82d9ca (attribute index 2 only; passes `len & 0xff`, §5.2).
3. `de5b_rx_write` 0x82e252 (below).
4. `de5b_rx_complete` 0x82e14e.
5. Stash, then event 0xb0.
6. `de5b_dispatch` 0x82f0fc in the app task.

Doc 03 calls 0x82e252 `de5b_rx_fragment` and 0x82e14e `de5b_frame_complete`.

Reassembly struct `de5b_rx` at 0x20a67c (cleared with 0x50c bytes):

| off | type | field |
|---|---|---|
| +0 | u8 | state (0 idle, 1 collecting) |
| +1 | u8 | cmd |
| +2 | u16 | rx_len (payload bytes so far) |
| +4 | u16 | total (from header) |
| +6 | u16 | crc (from header) |
| +8 | u8[0x504] | payload |

```
de5b_rx_write(data, len):          # len already truncated to 8 bits
    activity_flag(0x20a670) = 1
    if state == idle:
        if len < 6 or data[0] != 0xBC: return               # ignored silently, no status
        state = 1; copy cmd, total, crc; copy data[6:len]; rx_len = len - 6
        if total > 0x504:
            de5b_send_status(2, 2)    # "BC 02 01 00 crc 02", whatever the cmd was
            return                    # state stays 1 (collecting) -- see below
        if rx_len >= total: de5b_rx_complete(); reset
        ble_packet_timer_start(); return
    else (collecting):
        memcpy(payload + rx_len, data, len); rx_len += len   # no bounds check
        if rx_len < total: return
        de5b_rx_complete()
    reset (memclr 0x20a67c, 0x50c)

de5b_rx_complete():
    if crc16_modbus(payload, total) != crc: de5b_send_status(cmd, 2); return   # reset by caller
    if cmd in (1, 2, 0x21, 0x31, 0x35, 0x36, 0x61): ble_conn_param_set_mode(1, 0)
    if cmd not in (0x10, 0x46):     # these two never reach de5b_dispatch
        stash: cmd -> 0x20b7a9, memcpy(*0x20b7ac (= 0x20b1a8), payload), len -> 0x20b7b4
    ble_on_cmd_activity()           # mode 2/3 -> 0, start packet timer
    raise app event 0xb0            # de5b_dispatch 0x82f0fc runs in the app task
```

- **One stash slot.** A second request that completes before the first has been dispatched overwrites it. **Send one
  DE5B request at a time and wait for its reply.**
- 0x10 and 0x46 still raise event 0xb0. The dispatcher then sees whatever is in the stash (normally already cleared to
  0) and does nothing. `de5b_dispatch` has a case for 0x46, which is therefore unreachable.
- **Oversize length (verifier, confirmed in disassembly 0x82e2a8..0x82e2ba).** A first fragment that declares a payload
  length above 0x504 gets the status frame `BC 02 01 00 crc 02`, but the receiver is **not** reset.
  - It stays in the "collecting" state with the bad total. The following writes are appended past the 0x504-byte
    buffer into the OTA variables at 0x20ab88+ (reboot timer, OTA state, the OTA event callback pointer at 0x20aba0).
  - Only the 3 s idle abort (if the packet timer is running) or a disconnect clears it.
  - The same missing bounds check means a final fragment that carries more bytes than the declared total can run up
    to 254 bytes past the buffer.
  - **The maximum DE5B payload is 0x504 (1284) bytes, and the app must never declare more or send extra bytes.**
  - That error path does not start the packet timer. If the timer is already stopped (after 15 idle seconds, §8.4),
    nothing clears the state until the link disconnects. `app_handle_conn_state` 0x82cb2a then calls `de5b_rx_reset`
    0x82e238 ([doc 03 §2.2](03-bulk-de5b.md), verifier).
  - The bytes after the declared total in the last fragment are left out of the CRC, but they are still copied.
  - u1 bounds this copy and the update chunk size: see [17 §2](17-hardening.md).
    The vendor image, and any restore of it, does not.
- **Write size.** The length reaches `de5b_rx_write` truncated to 8 bits (§5.2, §18 row 2). So a write of 256 bytes or
  more is seen as n mod 256 and corrupts the frame. Keep every write at or under 255 bytes; 182 or fewer is safest.
  `tools/fwupdate.py` uses 180. A larger frame, such as an OTA `03` with a 0x400-byte chunk, is sent as several writes
  and reassembled here.
- `ble_packet_timer_cb` (1 s tick) clears a half-received frame after 3 idle ticks. It sends status (3, 2) only when
  the pending command is 3 (OTA data). Otherwise the frame is dropped silently.

---

## 8. Connection-parameter manager (confirmed; 8.3 and 8.5 corrected by the verifier)

Connection parameters set how often the ring and the phone exchange packets (the interval), how many of those
exchanges the ring may skip (the latency) and how long a silent link lasts before it counts as lost (the supervision
timeout). Shorter intervals move data faster.

### 8.1 Parameter sets (flash 0x845910, 4 bytes each)

Layout: `[0] latency, [1] flag (unused by the update code), [2] interval_min, [3] interval_max`, in 1.25 ms units.

| Addr | Bytes | Used as |
|---|---|---|
| 0x845910 | 00 01 06 06 | mode 4: 7.5 ms, latency 0 |
| 0x845914 | 00 01 0a 0c | default phone set: 12.5-15 ms |
| 0x845918 | 00 01 0a 1e | fallback 1: 12.5-37.5 ms |
| 0x84591c | 00 00 0a 14 | fallback 2: 12.5-25 ms |
| 0x845920 | 00 00 0f 1e | fallback 3: 18.75-37.5 ms |
| 0x845924 | 04 00 14 28 | mode 0: 25-50 ms, latency 4 |
| 0x845928 | 04 00 50 64 | mode 2: 100-125 ms, latency 4 |
| 0x84592c | 05 00 c8 fa | mode 3: 250-312.5 ms, latency 5 |

### 8.2 Phone model table (0x845930, 16-byte entries: 12-byte model string + 4-byte set)

| Model | Set |
|---|---|
| DUK-AL20 | 00 00 0a 0c |
| VOG-AL00 | 00 01 0a 0c |
| SM-G975U | 00 00 0a 0c |
| SM-N970U | 00 00 0a 0c |
| CLT-AL00 | 00 00 0f 14 |

### 8.3 Modes

| mode | set | meaning |
|---|---|---|
| 0 | 0x845924 | "fast-ish" active: 25-50 ms, latency 4 |
| 1 | `phone_param_set` 0x208c04 | phone-tuned fast set (bulk transfers) |
| 2 | 0x845928 | normal idle: 100-125 ms, latency 4 (also the mode on disconnect) |
| 3 | 0x84592c | slow idle: 250-312.5 ms, latency 5 |
| 4 | 0x845910 | 7.5 ms, **sticky**: once in mode 4, later requests are ignored until the connection drops |

```
ble_conn_param_set_mode(mode, hold_ms):           # 0x82f52e, only while connected
    stop the hold timer if armed
    if mode == 4: if conn_param_mode != 4: mode := 4, post set 0x845910; return
    if conn_param_mode == 4: return
    if deferred bit7 of 0x20bbfd: remember mode; return   (never armed)
    if mode != conn_param_mode:
        post IO 0x0e/0xa with set_for(mode)        # -> ble_apply_conn_param
        if mode in (2, 3): hold_ms = 0
        conn_param_mode(0x20bbfc) = mode
    if hold_ms: start hold timer 0x20bbf4 (hold_ms) -> on expiry mode 2

ble_apply_conn_param():                            # 0x82f710
    p = selected (0x20bc00)
    le_update_conn_param(conn_id, min=p[2], max=p[3], latency=p[0],
                         supervision_timeout=500 (5 s), ce_min=2*p[2]-2, ce_max=2*p[3]-2)
    conn_param_guard(0x20bbfe) = 1; start 5 s guard timer (0x20bbf8, cleared by 0x82f5ee)
```

The verifier re-derived the pseudo-code above from the decompilation of 0x82f52e/0x82f710. A request for the mode
that is already active sends nothing and only re-arms the hold timer.

The deferred-request path (bit 7 of 0x20bbfd, `ble_conn_param_deferred`) is never armed. The init function
`ble_conn_param_init_unused` (magic 0xa6c5) and the "con paramter update" timers (0x82f8ce) are never set up.

### 8.4 Who asks for what

| Trigger | Mode |
|---|---|
| DE5B commands 1, 2, 0x21, 0x31, 0x35, 0x36, 0x61 | 1 (fast phone set) |
| any 6E40/DE5B activity while in mode 2 or 3 (`ble_on_cmd_activity`) | 0, and the 1 s packet timer starts |
| packet timer: 15 idle seconds | mode 1 -> 0 (timer keeps running, so mode 2 follows after another 15 s); otherwise stop the timer and go to mode 2 |
| 6E40 `c3 01 [01]` | 4 (`c3 xx 01` also disconnects) |
| 6E40 `c3 02` | 0 |
| heart-rate paths | 0 with a 6 s hold |
| gesture opcode 0x3b session | 0 for `gesture_fast_minutes` 0x208aed (1-30) minutes, then 2 |
| `ble_conn_slow_idle` 0x82f7c0 (from 0x831cd2; sleep events 1 and 7, [doc 06 §6.6](06-accel.md)) | 3 if currently 0 and connected. Ghidra calls this function `conn_profile_fast_if_idle`, which is misleading: it selects the slow mode 3 (§18 note) |
| authentication success | after 2 s: mode 0 with a 10 s hold |
| disconnect | mode := 2 |

### 8.5 Phone model handshake (6E40 `04`, `ble_phone_model_update` 0x82f628)

The phone tells the ring what kind of phone it is with 6E40 command `04`. The ring uses that to pick its fast
connection set.

```
cmd 04: frame[1] = phone mode (1 = iOS, 2 = Android); frame[2] = selector; frame[3..14] = model (12 bytes)
    phone_mode 0x208bf6 = frame[1]; reply "04 00 .. 04"
    if phone_mode == 1 and not encrypted: ble_request_pair_delayed (500 ms -> le_bond_pair)
    sel = 0 if phone_mode == 1 else frame[2]
    ble_phone_model_update(sel, frame + 3):
      if sel == 0:                                  # iOS rule (also taken by mode 2 with frame[2] == 0)
        phone_type 0x208bf6 = 1; phone_param_source 0x208bf7 = 5
        phone_param_set.flag(c05) = frame[3] >= 8
        phone_param_set.min/max (c06/c07) = 0x0f / 0x1e  (18.75-37.5 ms); latency (c04) unchanged
      else:
        if model (12 bytes) != phone_model 0x208bf8:
            store model, phone_type = 2
            set = table hit ? (source 5, table bytes 12..15) : (source 1, 0x845914 = 12.5-15 ms)
        (same model as stored: nothing changes, so an earlier fallback set is kept)
    persisted in the FTL settings block
```

Verifier corrections (confirmed in disassembly 0x82f682..0x82f69c and 0x82b4ac..0x82b4fc):
- The iOS values are `movs r0,#0xf` / `movs r0,#0x1e`, i.e. 18.75-37.5 ms, not 15-30 ms.
- The selector argument chooses the branch, not the phone mode directly. An Android-mode `04 02 00 ...`
  (frame[2] == 0) takes the iOS branch and sets phone type 1.
- Our app sends `04 02 0a 47 42 00 ...` (captures). It takes the Android branch with model "GB", which is not in the
  table, so it gets the default 12.5-15 ms set.

LL collision fallback (`ble_conn_param_fallback_step`, on disconnect reason 0x12a, always called with argument 0). LL is
the link layer, the lowest part of the BLE stack.
- If phone type is 1, only the flag c05 is cleared.
- Otherwise the stored set steps by `phone_param_source`:
  - source 0/1/5 -> fallback 2 (0x84591c, source 3);
  - source 3 -> fallback 3 (0x845920, source 4);
  - source 4 stays.
- Fallback 1 (0x845918) is used only when the argument is non-zero. That never happens, so fallback 1 is unreachable.

**Race (confirmed in code, impact inferred).**
1. On every connect the firmware discovers the phone's Service Changed characteristic and writes its CCCD (value 2,
   indications).
2. When the write result for that enable arrives, `app_gatt_client_callback` sets phone mode := 1 (iOS).
3. The verifier checked the client code (0x83a9c6 builds the result `{type 1, [4] = 0 for "enable", [6] = ATT cause}`).
   The cause is only logged, so phone mode becomes 1 **even when the write fails**.

Phone mode was 2 at connect. If the app's `04 02` arrives before this write completes, the ring may end up treating an
Android phone as iOS, and the HID report map changes with it.

---

## 9. Connection state handling (confirmed)

`app_handle_conn_state` 0x82cb2a:

```
connected (2):
    conn_state(0x209e15) = 2; conn_id(0x209e16)
    read interval/latency/timeout -> 0x209e17/19/1b; le_get_conn_addr
    ble_restore_gesture_on_connect; ble_adv_window_connected (state 2)
    phone mode := 2
    gattc_service_changed_enable(conn_id)             # discover 0x1801 / 0x2a05, enable indications
disconnected (0):
    link_encrypted = 0; payload_size = 20; mtu_seen = 0; conn_state = 0
    ble_disconnect_reset_hid (CCCD flags off, gesture off)
    if reason == 0x12a: ble_conn_param_fallback_step(0)
    if reason not in (0x113 remote user terminated, 0x116 local host terminated): log abnormal
    ble_state.flags &= ~0x14c
    if pending_disconnect_action: FUN_00826b8a(1)
    adv restart rules (4.4)
    conn_param_mode = 2; ble_adv_window_on_disconnect; ble_rx_reset_on_disconnect
```

`app_handle_conn_param_update` 0x82ca42:
- Status 0: log the new interval, latency and timeout, call `ble_request_mtu_exchange_once`, then
  `ble_conn_param_result` (clear the guard).
- Status 1 (failure): the same, minus the readback.
- Status 2: log only.

---

## 10. Pairing and bonding (confirmed)

- The ring is pairable and bondable with Just Works (NoInputNoOutput), the pairing method that needs no PIN. It never
  sends a Security Request.
- Bonding happens only if the phone starts it, or after the iOS branch of 6E40 `04` (`le_bond_pair` after 500 ms when
  not encrypted).
- `app_handle_authen_state`:
  - on success: `ble_state.flags |= 4`, `link_encrypted = 1`, then `ble_read_identity_addr` (key entry via
    `romapi_3707`, identity address) and fast params (mode 0 for 10 s after 2 s);
  - on failure: `le_disconnect`.
- Bond prompts:
  - passkey display: confirm automatically;
  - passkey input: answer with the fixed value 888888 (0xd9038);
  - just works: accept.
- The stack holds the bond storage. Of the 0x37xx bond-storage APIs, only `romapi_3707` is used. No path found here
  lets the app clear bonds over BLE (factory reset may, through the stack: **inferred**).
- The stack allows **1 connection** and remembers **1 bonded device** ([doc 15 §2](15-system-images.md): 0x2002fc,
  0x20032f). What happens to the stored bond when a second phone pairs is still open
  ([doc 15 §7](15-system-images.md), [doc 16 §6](16-security.md)).
- The bond record holds the peer address, local and remote LTK, remote IRK, local and remote CSRK, and CCCDs. (LTK,
  IRK and CSRK are the encryption, identity and signing keys from pairing.) The stack stores the bond record as its
  own FTL records (logical 0x64.., [doc 15 §2](15-system-images.md); unencrypted, inferred there) in the FTL area
  0x84a000-0x84dfff ([doc 15 §1](15-system-images.md); the keys sit on page 0x84b000, [doc 16 §3](16-security.md)).
- **On the vendor image and on u1, any device in range can read these records without pairing** while the phone is
  not connected, using 6E40 `c0` or DE5B `62` ([doc 16 §3](16-security.md), [doc 17 §3](17-hardening.md)).
  - h1 closes both: the `c0` allow-list and the DE5B `60`-`63` gate ([doc 17 §2](17-hardening.md)).
  - Keep any flash dump private ([doc 16 §4](16-security.md)).
  - Full audit: [doc 16](16-security.md).
- Nothing in the app requires encryption before 6E40 or DE5B access. All characteristics are open.

---

## 11. OTA / DFU end to end (confirmed except where marked; 11.1, 11.3, 11.4, 11.6 corrected by the verifier)

### 11.1 Image container format

The file on disk is a 0x50-byte outer wrapper followed by the Realtek image (header + payload).

**Outer wrapper (file offset 0x00..0x4f):**

| off | size | field | 3.00.03 value |
|---|---|---|---|
| 0x00 | 4 | magic | bytes `E5 C3 BD 81` (u32 LE 0x81bdc3e5; the firmware compares the LE word with literal 0x81bdc3e5 at 0x82e584) |
| 0x04 | 4 | body length (LE) | 0x21e0c |
| 0x08 | 4 | body length again | 0x21e0c |
| 0x0c | 4 | sum32 of the body (LE) | 0x00c36e4b |
| 0x10 | 32 | firmware version string, NUL padded | "RT09CR2_3.00.03_260929" |
| 0x30 | 32 | hardware string, NUL padded | "RT09CR2_V3.0" |

**Realtek image header (file 0x50 = flash 0x826000, 0x400 bytes):**

| hdr off | size | field | value |
|---|---|---|---|
| 0x00 | 1 | ic_type | 0x0c |
| 0x01 | 1 | secure_version | 0 |
| 0x02 | 2 | ctrl_flag | 0x0981: bit0 xip, bit7 not_ready, bit8 not_obsolete, bit11 unknown |
| 0x04 | 2 | image_id | 0x2793 (app) |
| 0x06 | 2 | crc16 | 0 (unused) |
| 0x08 | 4 | payload_len | 0x21a0c |
| 0x0c | 16 | uuid | f94c6b7e... |
| 0x1c | 4 | exe_base | 0x826400 |
| 0x20 | 4 | load_base | 0x826400 |
| 0x24 | 4 | load_len | 0 |
| 0x28 | 4 | image_base | 0x826000 |
| 0x60 | 16 | version | `41 10 00 00 9e a3 01 12` + "sdk#####" |
| 0x70..0x173 | | zero (RSA key / signature slot, unused) | |
| 0x174 | 32 | digest | 52b38802...71a7b555; SHA-256 over header[0x0c:0x174] + header[0x194:0x2f0] + header[0x3f0:0x400] + payload (solved) |
| 0x1d8 | 7 | unknown | 01 d1 85 0e a0 5d 84 |
| 0x1df..0x2de | | zero | |
| 0x2e0 | 16 | ff x 16 | |
| 0x2f0..0x3ef | | zero | |
| 0x3f0 | 16 | ff x 16 | |
| 0x400 | | payload: entry stub at 0x826400 -> 0x826665 | |

Body length = 0x400 + payload_len = 0x21e0c. Total file size = 0x50 + 0x21e0c.

The ring's own checks use **only** the wrapper magic, the hardware string and the declared size, plus a CRC16 over each
DE5B frame. The wrapper sum32 and the init `sum16` are stored but never checked. The deeper check is the ROM's
`dfu_check_checksum` on the written image (see 11.4).

### 11.2 OTA state machine (`ota_state` 0x20ab8d)

```
 0 idle --02 init ok--> 2 init --03 first chunk ok--> 3 receiving --04 len ok--> 4 checked --05--> 5 finishing -> reboot
```

Any command that arrives in the wrong state gets status 3.

### 11.3 Commands (DE5B cmd byte; replies are 7-byte status frames `BC cc 01 00 crc16 st`)

| cmd | payload | action |
|---|---|---|
| 01 | - | reply status 0 only, no state change |
| 02 init | 9 bytes: `u8 type` (1 = check the hardware string, 4 = skip the check), `u32 total` (file size including the 0x50 wrapper, valid 0x2800 <= total <= 0x24050), `u16 crc16`, `u16 sum16` | store, written = 0, seq = 0, state = 2; a payload that is not exactly 9 bytes gets status 1, a bad type or size gets status 2 |
| 03 data | `u16 seq` (must be last + 1, starting at 1), then data bytes. The handler accepts up to 0x600, but the DE5B receiver rejects any payload over 0x504, so the **real maximum is 0x502 data bytes** per chunk. The first chunk must contain the whole 0x50-byte wrapper | see below; state = 3 |
| 04 check | - | requires state 3 (else status 3); if written == total - 0x50: state 4, status 0; else status 1 |
| 05 finish | - | requires state 4; see 11.4; **no reply**. In any other state it answers `BC 04 01 00 crc 03` (cmd byte 04, not 05) |
| 07 query | - | reply `BC 07 06 00 crc [00, state, written u32 LE]` |

Status codes: 0 ok, 1 length/size, 2 parameter/sequence/magic/hardware/CRC, 3 wrong state.

u1 bounds the DE5B receive copy (§7) and the update chunk size (below): see
[17 §2](17-hardening.md).

`de5b_ota_data`:

```
if state not in (2, 3): status 3
if seq != last_seq + 1: status 2
n = len - 2; if n > 0x600: status 1          # unreachable in practice (DE5B limit 0x504)
if first chunk:
    check LE32(data[0..3]) == 0x81bdc3e5      # else status 2
    expected = ident_hw_rev (0x208a1a, DE5B 5a TLV 3) if set, else "RT09CR2_V3.0"
    if type == 1: compare data[0x30 : 0x30+strlen(expected)] with expected   # prefix compare; else status 2
    n -= 0x50                                 # no check that n >= 0x50
    erase 4 KB sector 0x84e000
    write data[0x50:] at 0x84e000             # the wrapper is not stored
else:
    if (written + n - 1) is in a new 4 KB sector: erase that sector first
    if written < total: write n bytes at 0x84e000 + written       # total includes the 0x50 wrapper
written += n (only when written); last_seq = seq; state = 3; status 0
```

u1 adds one check: the chunk is refused unless written + n <= 0x24000, checked against that constant
([doc 17 §2](17-hardening.md)).

Verifier notes (confirmed in disassembly 0x82e4ca..0x82e5e4):
- The write guard is `written < total`, not `written < total - 0x50`. So up to one extra chunk can be written past the
  image end (04 then reports status 1).
- If DE5B `5a` has set a custom hardware revision (TLV 3), the OTA hardware check compares against that string instead
  of "RT09CR2_V3.0".

Flash writes go through `FUN_008296d8` (rom_08600 = flash write, rom_081a0(2, addr) = 4 KB sector erase).

### 11.4 Finish and activation

```
de5b_ota_finish():
    require state == 4; state = 5
    dfu_check_and_activate(0x2793, 0):
        addr = rom_08b94(0x2793)              # temp-bank address for the app image (inferred = 0x84e000)
        if addr == 0: result 1, no check
        if rom_08b7a() == 0: addr += 0        # the offset argument is 0 here, so this is a no-op
        if rom_dfu_check_checksum(addr) ok:   # ROM verifies the image in the temp bank
            dfu_set_image_ready(addr):
                flash unprotect
                rom_3ed1a(addr)               # clears ctrl_flag bit 7 not_ready (writes the header flag word)
                flash re-protect
    (the result is ignored)
    stop activities, save settings (FTL)
    ota_reboot_timer_start (1000 ms) -> ota_reboot_timer_cb -> system_reset(0xd3)
    ble_stop_for_poweroff -> ble_post_stop (posts IO 0x0e/4 disconnect while connected)
    ble_post_disconnect (posts IO 0x0e/4 again); stop modules
```

- **No reply is sent for 05.** Verifier correction (confirmed in code): the ring asks for the disconnect immediately.
  It posts two `le_disconnect` requests, handled as soon as the app task runs, and the reset follows 1 s after `05`.
  The app should therefore expect a ring-initiated disconnect within a few connection events of sending `05`, not 1 s
  later.
- If the ROM check fails, not_ready stays set. The bootloader then ignores the new image and the old app boots again
  (confirmed from the ROM: the copy skips a temp image with not_ready = 1; the fake-ring ROM model refuses a wrong
  digest).
- The app cannot tell success from failure until it reconnects. DIS Firmware Revision and `93` only separate images
  whose version string differs (step 2 `26092M`). Vendor, step 1, u1 and h1 all report `RT09CR2_3.00.03_260929`. The
  reliable check is a `c0` read of the 32-byte installed digest at 0x826174, or a `ringread.py` phase-A read.
- The ROM bootloader copies a ready temp image over 0x826000 (confirmed: ROM dump; on the ring; the vendor's own
  3.00.02 -> 3.00.03 update used the same flow).
  - It refuses header + payload > 0x24000 (error 0x147, nothing erased).
  - It writes the header with not_ready forced to 1 and verifies by read-back.
  - It then clears not_ready in the app and not_obsolete in the temp copy (the temp ctrl_flag then reads 0x0801).
  - There is no digest check at boot (ctrl_flag bit 9 = 0).
  - Power loss during the copy only repeats it at the next boot.
- Unused library code for other DFU styles: `dfu_write_unused` 0x826d22, `dfu_check_erased_unused` 0x826d82,
  `dfu_clear_ctrl_bit10_unused` 0x826a60.

### 11.5 Flash layout (confirmed; full map in doc 15 §1)

The app slot ends at 0x849fff. The FTL at 0x84a000-0x84dfff is separate (corrected). Canonical map:
[doc 15 §1](15-system-images.md).

| Range | Use |
|---|---|
| 0x801000-0x801fff | OEM config: config file 0x801400 (flash layout, MAC item 0x33); the app's rewrite of this sector is not power-safe ([doc 15 §5](15-system-images.md), §3.1) |
| 0x826000-0x849fff | app slot: the ROM requires header + payload <= 0x24000, ending by 0x84a000 (error 0x147 otherwise); the vendor image ends at 0x847e0b (u1 at 0x847e77, h1 would end at 0x847f1f), and 0x847e0c-0x849fff is the only free code space ([doc 15 §1.1](15-system-images.md)) |
| 0x84a000-0x84dfff | FTL, 16 KB: settings (RAM copies 0x2089a0 = FTL 0x000, 0xe4 bytes; 0x208be4 = FTL 0x200, 100 bytes, magic 0xa1b2c3e5), user config, Bluetooth bond keys; never touch ([doc 04 §2.1](04-storage.md), [doc 15 §1](15-system-images.md)) |
| 0x84e000-0x871fff | OTA temp bank (maximum body 0x24000, so it ends at 0x872000) |
| 0x850000-0x86ffff | DE5B raw/bulk area, inside the temp bank |
| 0x872000-0x873fff | sport/workout log |
| 0x874000-0x87dfff | history rings ([doc 04 §2](04-storage.md)); 0x87a000-0x87afff inside it is free |
| 0x87e000-0x87ffff | free ([doc 15 §1.1](15-system-images.md)) |

The OTA bank overlaps the DE5B raw area. An OTA wipes whatever bulk data sits there, and a large image (> 0x22000)
reaches past 0x870000.

### 11.6 OTA timing

- The packet timer aborts a partly received DE5B frame after 3 s idle. Within a frame, gaps between chunks must stay
  under 3 s.
- Each 4 KB erase blocks the app task for a few tens of ms (typical NOR timing, **inferred**). The firmware sends no
  separate per-chunk ack: the 03 status frame is the ack.
- Verifier correction: 0x600-byte chunks do not work. The DE5B payload would be 0x602 > 0x504, which triggers the
  oversize bug in 7.
  - With 0x400-byte chunks: 0x21e5c / 0x400 = 135.6, so 136 chunks. Each DE5B frame is 6 + 2 + 0x400 = 0x408 (1032)
    bytes, which is 6 writes of <= 182 bytes at MTU 185..255.
  - The largest legal chunk is 0x502 data bytes (frame 0x50a = 1290 bytes, 8 writes of <= 182).

**Measured on the test R09:**
- Uploader: `tools/fwupdate.py` (offline tests `test_fwupdate.py` against the fake ring `fakering_ota.py`).
- ATT MTU 247 (negotiated by Windows).
- 0x400-byte chunks: 136 `03` chunks for both the vendor file (138,844 bytes) and u1 (138,952 bytes). That is 141 DE5B
  frames in all, counting `07`/`02`/`04`/`05`, and 819 writes of <= 180 bytes.
- About 3.6-5.0 KB/s during the `03` data phase. The whole step-0 run with the vendor file took 67 s, from connect to
  the reconnect after `05`. Every status was 0.
- The ring disconnected right after `05` and could be reconnected about 20 s later (steps 0-2).

---

## 12. Identity customisation (DE5B 0x5a) (confirmed; corrected by the verifier)

DE5B command 0x5a lets the phone set the ring's advertised name, MAC and DIS strings.

Request payload: `[sub][count][TLV...]`. Replies (DE5B cmd 0x5a):
- sub 1/3: `[sub][01][06][TLV...]`;
- sub 4: `[sub][01]`;
- unknown sub: `[sub][01][00]`;
- sub 2 calls the reset before the reply is queued, so no reply is expected (**likely**).

| sub | action |
|---|---|
| 1 | read: reply with TLVs `[type][len][value]` for the set fields 1-6 (TLV 7 is never reported). The MAC TLV length is `strlen()` of the 6 binary bytes, so it is wrong if the MAC contains a 0x00 byte |
| 2 | parse `count` TLVs, save settings, `system_reset(0xd0)` (always reboots, even if nothing changed). With a new MAC (TLV 2) this rewrites the OEM config sector, which is not power-safe (§3.1); h1 refuses `5a 02` ([doc 17 §2](17-hardening.md)) |
| 3 | **read-only**: reply with the built-in defaults (name "COLMI Ring 2", hw "RT09CR2_V3.0", fw "RT09CR2_" / "3.00.03_" / "260929"). Nothing is changed. (Firmware bug: TLV 2 in this reply carries the 12 bytes "COLMI Ring 2" instead of a MAC) |
| 4 | clear (memclr 0x208a1a for 100 bytes), save, no reboot. The custom name/MAC/hw/fw take effect after the next reboot |
| other | reply `[sub][01][00]` |

Verifier note: the TLV writer (`de5b_identity_apply_tlvs`) clears each field to its size and then copies `len` bytes
**without clamping**. So the "Max" column below is the field size, not a checked limit, and a longer TLV overwrites
the next fields. TLV 2 rewrites the config sector only when the MAC differs from the stored one.

| TLV | Field | RAM | Max |
|---|---|---|---|
| 1 | adv name | 0x208a56 | 24 |
| 2 | MAC | 0x208a6e (also written to config via `cfg_update_mac`) | 6 |
| 3 | hw revision (DIS) | 0x208a1a | 20 |
| 4 | fw part 1 (DIS) | 0x208a2e | 16 |
| 5 | fw part 2 | 0x208a3e | 16 |
| 6 | fw part 3 | 0x208a4e | 8 |
| 7 | name flags: bits 0-1 == 1 -> "O_" prefix, bits 2-3 == 1 -> "_XXXX" suffix | 0x208a74 | 1 |

The "is set" flags are 2-bit fields (value 1 = set):
- 0x208a76: bits 0-1 name, bits 2-3 MAC.
- 0x208a75: bits 0-1 hw, 2-3 fw1, 4-5 fw2, 6-7 fw3.

---

## 13. Data structures (confirmed)

### 13.1 `ble_state` 0x209e04 (27 bytes, cleared at init)

| addr | off | type | field |
|---|---|---|---|
| 0x209e04 | +0x00 | u32 | flags (bit2 authenticated; mask 0x14c cleared on disconnect) |
| 0x209e14 | +0x10 | u8 | gap_dev_state copy: bit0 stack ready, bits2-3 adv state (0 idle, 2 advertising) |
| 0x209e15 | +0x11 | u8 | conn_state (0 disconnected, 2 connected) |
| 0x209e16 | +0x12 | u8 | conn_id |
| 0x209e17 | +0x13 | u16 | conn interval (1.25 ms) |
| 0x209e19 | +0x15 | u16 | latency |
| 0x209e1b | +0x17 | u16 | supervision timeout (10 ms) |
| 0x209e1d | +0x19 | u8 | payload size (MTU-3) |
| 0x209e1e | +0x1a | u8 | mtu_seen |

Next to it:

| addr | field |
|---|---|
| 0x209e1f..0x209e23 | service ids |
| 0x209e24 | client id |
| 0x209e25 | scan response (31 bytes) |
| 0x209df8 | pending action |
| 0x209df9 | link encrypted |
| 0x209dfa | previous conn state |

### 13.2 Connection-parameter manager

| addr | field |
|---|---|
| 0x20bbf4 | hold timer |
| 0x20bbf8 | guard timer |
| 0x20bbfc | mode |
| 0x20bbfd | deferred request (bit7, unused) |
| 0x20bbfe | guard flag |

Phone settings in the settings block:

| addr | field |
|---|---|
| 0x208bf6 | phone type |
| 0x208bf7 | param source |
| 0x208bf8 | model (12 bytes) |
| 0x208c04 | `{latency, flag, min, max}` |

### 13.3 OTA

| addr | field |
|---|---|
| 0x20ab88 | reboot timer |
| 0x20ab8c | type (1 or 4) |
| 0x20ab8d | state |
| 0x20ab8e | crc16 from 02 (stored, never read) |
| 0x20ab90 | sum16 from 02 (stored, never read) |
| 0x20ab92 | last seq (u16) |
| 0x20ab94 | total incl. wrapper (u32) |
| 0x20ab98 | bytes written (u32) |
| 0x20aba0 | event callback (0x82e09d) |
| 0x20aba4 | chunk buffer, shared with the DE5B TX queue |

These sit directly after the DE5B receive buffer (0x20a684..0x20ab87). That is why the oversize-length bug in 7 lands
on them (offsets verified in `de5b_ota_init` / `de5b_ota_data`).

### 13.4 DE5B command stash (verifier)

| addr | field |
|---|---|
| 0x20b7a8 | stash struct base |
| 0x20b7a9 | stashed cmd (0 = empty; cleared by `de5b_dispatch`) |
| 0x20b7ac | pointer to the payload buffer (= 0x20b1a8) |
| 0x20b7b4 | payload length (u16) |

---

## 14. Timing summary

| Item | Value | Conf. |
|---|---|---|
| Adv interval | 1000 ms fixed, ADV_IND, all 3 channels | confirmed |
| Adv timeout | none | confirmed |
| Supervision timeout requested | 5 s (500) | confirmed |
| Conn-param guard | 5 s | confirmed |
| Packet/idle timer | 1 s tick (created at 2 s); 3 s rx abort; 15 s slow-down | confirmed |
| Auth-success fast window | starts after 2 s, holds 10 s | confirmed |
| HR fast window | 6 s | confirmed |
| Pair request delay (iOS) | 500 ms | confirmed |
| TX retry | blocking 20 ms delay per failure, no self-repost; queue dropped after 20 failures | confirmed (verifier) |
| OTA reboot delay | 1000 ms after 05 (the disconnect is requested immediately) | confirmed (verifier) |
| DE5B payload limit (RX) | 0x504 bytes per frame | confirmed (verifier) |
| OTA end to end (measured) | about 67 s at MTU 247 (vendor file); reconnect about 20 s after `05` | measured; details in §11.6 |

---

## 15. Interactions with other subsystems (likely)

| Subsystem | Interaction |
|---|---|
| cmd_6e40 | owns the 16-byte command dispatcher (`FUN_0082bc46`, 0x82b8a4, 0x82c5a0) and uses `cmd6e40_send_queue`. It calls `ble_conn_param_set_mode` (c3, HR, activity), `ble_request_pair_delayed` (04), the adv name (18) and the MAC override (81) |
| bulk_de5b | `de5b_dispatch` 0x82f0fc handles the stashed commands (event 0xb0); flash read/write/erase; uses `de5b_send_frame` / `de5b_send_status`; OTA and identity commands |
| power | the charger/wake path clears raw mode and restarts adv; power off, reboot (`08 00`), factory reset and OTA finish call `ble_stop_for_poweroff`; `system_state` 0x208c48 == 1 blocks adv start |
| accel / gesture | gesture events go out as 6E40 `02 xx` (`ble_send_gesture_event`); HID reports for remote control; the gesture state is restored on connect and turned off on disconnect |
| storage | FTL settings save/load (phone model, names, identity); config sector for the MAC |
| boot_os | app task, queues, timers, system reset |

---

## 16. What this means for our app (derived from the confirmed code above; items 3, 4, 7, 8, 9, 14 updated by the verifier)

1. **Never send 6E40 `18 01`** (read name). It overflows the stack and likely resets the ring.
2. **Always send `a1 05` before disconnecting** after raw mode (`a1 04`). Otherwise the ring stops advertising after the
   disconnect until it goes on the charger.
3. **Request an MTU between 185 and 255 (247 is ideal) right after connecting**, before any DE5B traffic.
   - At MTU 23, a DE5B reply over 140 bytes vanishes (exactly 8 chunks) or arrives corrupted (more).
   - Never let the MTU reach 256 or more: the ring keeps only the low byte.
   - Treat a DE5B CRC mismatch or a missing reply as "retry with a larger MTU".
4. **Keep each DE5B write at or under 255 bytes** (8-bit length truncation). 182 bytes or fewer per write is safest.
   **Never declare a DE5B payload length above 0x504 (1284)**, and never send more bytes than declared. The ring answers
   `BC 02 01 00 .. 02` and then writes the following data past its receive buffer. (This is still required: the vendor
   image, and any restore of it, lack u1's bound, §7.)
5. **One DE5B request at a time.** There is a single stash slot. Wait for the reply (or status) before sending the
   next. Commands 0x10 and 0x46 are dropped silently, so do not wait for replies to them. Keep the gap between fragments
   of one frame under 3 s.
6. **6E40 writes must be exactly 16 bytes** (pad with zeros, checksum in byte 15). The ring ignores shorter or longer
   writes.
7. **Phone mode:** send `04 02` (Android) *after* service discovery and the ring's Service Changed CCCD write have
   settled (about 1 s after connect), or send it again later. The reason: that write completion forces phone mode 1.
   - For a Linux/desktop host, `04 02` with a non-zero byte 2 and a model string that is not in the table selects the
     default 12.5-15 ms set. Our current `04 02 0a "GB"` does this.
   - Byte 2 must not be 0, or the iOS rule (18.75-37.5 ms) is used.
8. **Speed control:** `c3 02` gives mode 0 (25-50 ms). `c3 01` gives 7.5 ms, which stays until disconnect. Do not send
   `c3 01 01` unless a disconnect is wanted. The ring drops to 100-125 ms by itself after 15 s idle (30 s if it was in
   the fast phone set, mode 1).
9. **OTA:**
   - Use data chunks of at most 0x502 bytes (0x400 recommended; **not 0x600**), seq starting at 1, type 1 (hardware
     check) and total = full file size. The first chunk must contain the whole 0x50-byte wrapper.
   - Before starting, check the wrapper magic (bytes `E5 C3 BD 81`), the hardware string "RT09CR2_V3.0" and the size
     range 0x2800..0x24050.
   - Expect a status after each 03, status 0 after 04, and **no reply to 05**.
   - Treat the ring-initiated disconnect right after 05 as success. Wait for the reboot (about 1 s plus boot time), then
     reconnect (about 20 s after `05` on the test R09).
   - Verify the digest at 0x826174 with `c0`. DIS alone cannot distinguish same-version images (§11.4).
   - OTA erases the DE5B raw area 0x850000+.
10. **Device name:** the GAP Device Name (0x2A00) equals the advertised name, so the app can read it instead of using
    `18 01`.
11. **Identity changes** (DE5B 5a sub 2, 6E40 81) reboot the ring and may change its MAC. The app must rescan by name
    pattern (`O_*_XXXX` or "COLMI Ring 2"), not by a stored address. A MAC change rewrites the OEM config sector, which
    is not power-safe (§3.1).
12. **No security is required.** Bonding is optional, so the app should not force pairing. Pairing is Just Works. If
    the phone OS asks for a passkey anyway, 888888 is the fixed passkey the ring answers with.
13. The 6E40 TX queue has no overflow check (127 usable slots; the 128th pending frame wipes the queue). Do not fire
    long bursts of commands that each produce several notifications without reading them.
14. **DE5B `5a` identity writes:** keep every TLV within its field size (the ring does not clamp), and keep the composed
    name at 23 characters or less. Sub 2 always reboots. Sub 3 only reads the defaults. To undo a custom identity, use
    sub 4 and then reboot the ring.

---

## 17. Open questions

Items 1, 2, 3, 7, 10 and 11 are answered and struck through.

1. ~~Header digest at +0x174~~: answered: solved (SHA-256 over header[0x0c:0x174] + header[0x194:0x2f0] +
   header[0x3f0:0x400] + payload). Confirmed in the ROM and proven on the ring: the ROM accepted fwbuild's digest in
   step 1 and a longer image in step 3.
2. ~~Exactly what `rom_08b94`, `rom_08b7a` and `rom_3ed1a` do; copy or swap~~: answered by
   [doc 13 §1.1-1.3](13-verification.md). They are `rom_get_temp_ota_bank_addr_by_img_id` /
   `rom_is_ota_support_bank_switch` / `rom_dfu_set_image_ready`. The scheme is **copy**: temp bank 0x84e000-0x871fff,
   and the bootloader copies a ready temp image to 0x826000 (confirmed: see §11.4).
3. ~~Where the upperstack image (id 0x279a) lives and whether it can be updated~~: answered
   ([doc 15 §1-2](15-system-images.md)). It sits at 0x80e000-0x825fff, a 96 KB slot (91 KB used; Realtek Upperstack
   1.0.(67+1).0), written at the factory only. A DE5B app OTA activates only id 0x2793 and never touches it (§11.4;
   [doc 13 §1.5](13-verification.md)).
4. The meaning of vendor HCI 0xFD82 `{05 09 01}`, sent at stack ready.
5. Whether the stack enforces the CCCD state for notifications (the app does not track it).
6. The purpose of byte [1] of each connection-parameter set. It looks like an "allow fast" flag, but nothing reads it
   in the update path.
7. ~~Whether `romapi_3210` is really an MTU exchange request~~: answered: yes, the client MTU-exchange request
   ([doc 15 §2](15-system-images.md)).
8. The DIS System ID byte order.
9. The exact two-frame layout of long user names (6E40 opcode 0x18).
10. ~~What `romapi_3306` does (subtype 0xb has no live poster)~~: answered: it sends vendor HCI 0xFD80 {0, a, b}
    ([doc 15 §2](15-system-images.md)). That it sets TX power is inferred.
11. ~~The largest ATT MTU the ring's stack accepts~~: answered: 247 ([doc 15 §2](15-system-images.md)), so the 8-bit
    truncation of 6.4 cannot trigger.
12. How a sub 4 identity clear becomes effective. The RAM copy is cleared and saved, but `app_le_gap_init` compares the
    MAC/config sector only at boot.

---

## 18. Verification log (adversarial pass)

Method: each claim was re-read in the Ghidra decompilation (`tools/ghidra/out/decomp`), then checked instruction by
instruction with `tools/disasm.py` / `xrefs.py`, and where possible against our captures. Nothing was executed or
emulated, and no device was contacted.

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | 6E40 writes must be exactly 16 bytes | held | 0x82bc46: `cmp r1,#0x10; bne ret` (r1 = length arg from sp+0x10) |
| 2 | DE5B write length cut to 8 bits | held | 0x82da06 `uxtb r1,r1` before `bl de5b_rx_write` |
| 3 | `18 01` copies 252 bytes over the stack | held | 0x82c00c..0x82c08e: buffer zeroed by rom 0x3f918, `strlen-4` -> 0xfc, `memcpy(sp+0x17, sp, 0xfc)` in a 0x38-byte frame |
| 4 | Raw-mode trap blocks adv restart | held, refined | 0x82cbe6..0x82cbee: `ldr =0x209cb4 ... bne skip; bl ble_adv_start_default`; capture `201133-raw1` + 2 failed reconnects (`201225-raw-hr`, `201246-spot1`; count corrected); exception after soft-off/charger (0x20bbe9) added |
| 5 | Adv ADV_IND, 1000 ms, ch 7, filter 0, no timeout | held | `app_le_gap_init` / `ble_adv_start_default` set 0x263=0, 0x266=7, 0x267=0, 0x268/9=0x640; 15 s timer creator 0x82f488 has no callers |
| 6 | Name rules | corrected | `_XXXX` suffix in the DE5B branch is TLV 7 bits 2-3, not "custom MAC set"; factory long-name fallback detailed |
| 7 | 6E40 TX queue 128 x 16, no full check | held, refined | usable 127 slots |
| 8 | DE5B chunking, 8-slot limit 160 / 1456 bytes | corrected | 8 chunks make wr == rd (frame vanishes): limits 140 / 1274 bytes |
| 9 | Flush retries after 20 ms by re-posting | corrected | 0x82def2 `movs r0,#0x14; bl rom_os_delay` then return; no re-post |
| 10 | CRC-16/MODBUS, table 0x8456f4 | held | init 0xffff at 0x82e390; table[1] = 0xc0c1 |
| 11 | DE5B RX: malformed header gives status; 3 s abort reports (3,2) | corrected | malformed first fragment ignored silently; total > 0x504 -> status (2,2) and receiver left collecting (overflow); (3,2) only for pending cmd 3 |
| 12 | 0x10 / 0x46 dropped | held | 0x82e14e skips the stash for both |
| 13 | Connection-parameter sets and phone table | held | bytes at 0x845910..0x84596f match |
| 14 | iOS set 15-30 ms; branch by phone mode | corrected | 0x82f696 `#0xf`, 0x82f69a `#0x1e` = 18.75-37.5 ms; branch chosen by frame[2] for non-iOS |
| 15 | LL-collision fallback 2 then 3 | held, refined | always called with 0 (0x82cb6a), so fallback 1 unreachable |
| 16 | Service Changed write success forces phone mode 1 | refined | cause not checked (0x83a9c6 / 0x82d136) |
| 17 | Passkey input answer 888888 | held | `romapi_3604(conn, 0xd9038, 1)` in subtype 7 |
| 18 | HID report map chosen by phone mode 2 | held | 0x83a4e0 idx 0xe |
| 19 | Supervision timeout 500, CE = 2*int-2, 5 s guard | held | 0x82f710 |
| 20 | Wrapper magic `81 BD C3 E5` | corrected | file bytes `e5 c3 bd 81`; literal 0x81bdc3e5 at 0x82e584 |
| 21 | OTA chunks up to 0x600 | corrected | DE5B RX limit 0x504 (0x82e2a8 `0x50c-8`) caps data at 0x502 |
| 22 | OTA write guard `written < total-0x50`; hw string fixed | corrected | 0x82e550 `cmp written,total; bhs skip`; hw string replaced by TLV 3 if set (0x82e594..0x82e5c4) |
| 23 | OTA finish: no reply, disconnect ~1 s later, reset 0xd3 | corrected | disconnect posted immediately (0x82e686 / 0x82d1f6); reset 0xd3 after 1000 ms held; wrong-state 05 replies as cmd 04 |
| 24 | DE5B 5a sub 3 restores defaults | corrected | 0x82edd0 sub 3 only builds a reply; TLV lengths unclamped |

Added because the first pass missed them:
- MTU low-byte truncation (6.4);
- DE5B oversize-length receiver overflow (7);
- TX ring capacity off by one (6.1/6.2);
- raw-trap exception after soft-off (4.4);
- OTA hardware string override (11.3).

Naming note. This was not applied in the final merge: Ghidra keeps the 02-cmd_6e40 names through the `[reconciled]`
block of `tools/ghidra/symbols/10-gap4.csv`.
- 0x83a334 is `hid_cccd_cb` in Ghidra, but the code is a set-parameter function (type 1, len 1 -> `bas_level`
  0x20cc40). This chapter's `bas_set_parameter` is the better name.
- 0x82f7c0 is `conn_profile_fast_if_idle` in Ghidra, but it selects the slow mode 3 (250-312.5 ms) when connected in
  mode 0. This chapter calls it `ble_conn_slow_idle` (§8.4).

Making Ghidra match needs rows in `tools/ghidra/symbols/11-final.csv` and a re-run. That has not been done.

---

## 19. Chapter name to Ghidra name

This chapter keeps its working names. To search in Ghidra, use the Ghidra name or the address. The table was checked
against `tools/ghidra/out/functions.csv` and `globals.csv`.

| Address | This chapter | Ghidra |
|---|---|---|
| 0x2089c0 | `override_mac` | `dev_cfg_mac` |
| 0x2089c6 | `user_name_type` | `dev_cfg_name_flag` |
| 0x208a00 | `override_mac_flag` | `dev_cfg_mac_set` |
| 0x208a1a | `ident_hw_rev` | `dev_cfg_ovr_hw` |
| 0x208a56 | `ident_adv_name` | `dev_cfg_ovr_advname` |
| 0x208a6e | `ident_mac` | `dev_cfg_ovr_mac` |
| 0x208a76 | `ident_set_flags_b` | `devinfo_valid_b` |
| 0x208aed | `gesture_fast_minutes` | `user_cfg_3b_value` |
| 0x208bf6 | `phone_type` / `phone_mode` | `sys_phone_mode` |
| 0x208bf8 | `phone_model` | `sys_phone_model` |
| 0x208c04 | `phone_param_set` | `sys_conn_params` |
| 0x208c48 | `system_state` | `sys_state` |
| 0x209cb4 | `raw_mode_flag` | `adv_restart_inhibit` |
| 0x20ab88 | `ota_reboot_timer` | `tmr_ota_write_flag` |
| 0x20aba0 | event callback (§13.3) | `ota_event_cb_ptr` (docs 03/16/17: `ota_status_cb`) |
| 0x20bbe8 | `adv_window_state` | `adv_mgr_state` |
| 0x20bbea | `adv_window_timer_armed` | `adv_mgr_timer_armed` |
| 0x826938 | `app_task_timers_init` | `driver_init` |
| 0x826d22 | `dfu_write_unused` | `dfu_erase_with_retry` |
| 0x826d82 | `dfu_check_erased_unused` | `dfu_write_image` |
| 0x82c924 | `ble_send_gesture_event` | `send_02_event` |
| 0x82d0de | `app_handle_custom_msg` | `app_handle_wristband_msg` |
| 0x82d1f6 | `ble_post_disconnect` | `app_req_disconnect` |
| 0x82d21a | `ble_post_stop` | `ble_stop_adv_or_disconnect` |
| 0x82ddf2 | `ble_post_tx_flush` | `ble_tx_kick` |
| 0x82de12 | `ble_tx_complete_trigger` | `cmd6e40_tx_kick_if_pending` |
| 0x82e09c | `ota_event_cb` | `de5b_ota_status_cb` |
| 0x82e102 | `ble_packet_timer_start` | `de5b_pkt_timer_restart` |
| 0x82e126 | `ble_on_cmd_activity` | `cmd6e40_activity_hook` |
| 0x82e238 | `ble_rx_reset_on_disconnect` | `de5b_rx_reset` |
| 0x82e252 | `de5b_rx_write` | `de5b_rx_write` (docs 03/09/17: `de5b_rx_fragment`) |
| 0x82e3e6 | `ota_reboot_timer_cb` | `reset_reboot_cb` |
| 0x82e42e | `de5b_ota_init` | `de5b_cmd02_ota_init` |
| 0x82f420 | `ble_adv_window_connected` | `adv_mgr_on_connect` |
| 0x82f458 | `ble_adv_window_start` | `adv_mgr_enable` |
| 0x82f478 | `ble_stop_for_poweroff` | `adv_mgr_disable` |
| 0x82f528 | `ble_post_conn_param_update` | `conn_profile_post` |
| 0x82f5f6 | `ble_conn_param_init_unused` | `phone_model_init` |
| 0x82f7c0 | `ble_conn_slow_idle` | `conn_profile_fast_if_idle` (misleading: selects slow mode 3) |
| 0x83a334 | `bas_set_parameter` | `hid_cccd_cb` (misleading, §18 note) |
| 0x83b942 | `romapi_3001_le_gap_init` | `le_gap_init` |
| 0x84052c | `cfg_update_mac` | `cfg_set_bdaddr` |
