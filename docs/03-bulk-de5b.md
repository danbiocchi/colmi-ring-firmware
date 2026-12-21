# 03 - Bulk channel DE5B and history data formats

**In plain words:** besides its normal command channel, the ring has a second Bluetooth channel called DE5B. The phone
uses it to download stored history (sleep, naps, hourly activity, skin temperature, SpO2, workouts), and the same
channel also carries firmware updates (OTA, short for over-the-air update), identity changes and raw flash access.
This chapter documents the frame format, every command, and how each kind of history is laid out in the ring's flash.
The parts that matter most for an app are the transport traps in §2 (keep writes at or under 255 bytes, negotiate a
large MTU, which is the Bluetooth packet size, and send one request at a time), the commands an app must never send
(§10), and the fact that the ring stores invented values for some measurements when a reading is missing or outside
set limits (§8).

Firmware: `RT09CR2_3.00.03_260929` (R09, hardware `RT09CR2_V3.0`).

How this chapter was made:

- Static analysis only: Ghidra decompiler output, cross-checked against capstone disassembly.
- Nothing was run or emulated, and no ring was contacted, for this chapter's own analysis. Later ring results (the OTA
  path, §4.9) are linked where they apply.
- Real ring traffic in our captures was used to check the formats.

The chapter describes vendor firmware 3.00.03. The u1 and h1 changes are in [doc 17 §2](17-hardening.md), and the box
below summarises them.

> **Modified image u1** ([17 §2](17-hardening.md)). u1 is the vendor image plus the DE5B receive bound. It changes
> only two things: the §2.2 receive path and the OTA `03` limit. The rest of this chapter describes the vendor code
> and applies unchanged to u1. On u1:
>
> - (a) A continuation fragment is clamped, so the stored total never exceeds min(declared, 0x504). The first
>   fragment is still the vendor copy. It may carry up to 249 bytes past its declared length, which stays inside the
>   buffers ([17 §9](17-hardening.md)).
> - (b) A first fragment that declares more than 0x504 bytes no longer leaves the receiver stuck. The error path
>   resets it (0x82e2f4, [17 §5.2](17-hardening.md)).
> - (c) An OTA `03` chunk is refused unless written + bytes <= 0x24000. A first chunk shorter than the 0x50-byte
>   wrapper is also refused (`tools/h1_rx_bound.s`).
>
> Legitimate traffic behaves exactly as on vendor (3072-frame sweep, [17 §5.1](17-hardening.md)). A full restore and
> reinstall have run through this code on the ring.
>
> The version string is unchanged (`3.00.03_260929`). To tell u1 apart, use a phase-A read or the digest at 0x826174.
>
> h1 also refuses DE5B `5a 02/04`, `60`-`63`, `30`-`34` and `5b`
> ([17 §2](17-hardening.md)).

Function names in this chapter are the doc-03 chapter names (from `tools/ghidra/symbols/03-bulk_de5b.csv`). Ghidra
shows the effective names from the final reconciliation (doc 13 §5). Those differ for some addresses, and §12 lists
both. In Ghidra, navigate by address (G + address). The effective names are in `tools/ghidra/out/functions.csv`.
Functions of other subsystems are written as `effective_name` + address. Older notes used the form
`FUN_xxxxxx (suggested name)` instead.

Confidence tags:

| Tag | Meaning |
|---|---|
| **confirmed** | read from the code and, where possible, matched against a real capture |
| **likely** | read from the code, not seen on the air |
| **inferred** | an interpretation of what a value means, or a behaviour that depends on code outside this image |

**Verification pass (adversarial review):** 20 main claims were re-checked against the Ghidra decompilation, the
capstone disassembly (`tools/disasm.py`) and the captures. 9 held as written and 2 held with additions. 8 were
corrected in place:
- the idle-timer step at 15 ticks;
- the TX ring overflow rule and task model;
- the `25` 7-day request;
- the unused bytes of the `12` entry;
- store retention;
- nap merging;
- nap classification;
- the `5a 04`/`5a 02` reboot and reply.

One claim was removed: the 40-entry sleep limit. Additions are marked "(verifier)". Section 13 has the full list.

---

## 1. Overview (confirmed)

The DE5B service (`de5bf728-...`) is the ring's "big data" channel. A GATT service is a group of Bluetooth
attributes the phone can read, write or subscribe to. The phone writes request frames to `de5bf72a` and receives
reply frames as notifications (messages the ring pushes) on `de5bf729`.

The channel carries:

| Group | Commands | Purpose |
|---|---|---|
| History | `11 12 25 27 2a 41 43` (+ reply types `3e 42 44 45`) | Sleep, hourly activity, temperature, SpO2, workouts |
| Identity | `5a` | Read or overwrite the advertised name, MAC and Device Information strings |
| Firmware update | `01 02 03 04 05 07` | OTA (summarised in 4.9; details [doc 07 §11](07-ble.md), ring results in [doc 07 §11](07-ble.md)) |
| Touch-panel update | `30 31 32 33 34` | LZO-compressed touch-panel firmware; disabled on this hardware |
| Raw flash | `60 61 62 63` | Factory tools: erase, write, read, layout |
| Stubs | `13 21-24 28 29 2c 3b 47 4b 5b 5f 7b` | Compiled-out or unfinished features |

Heart rate, stress, HRV and the step/calorie/distance history are **not** on DE5B. They are commands on the ring's
main 6E40 channel (`15`, `37`, `39`, `43`), documented in [doc 02 §5.4](02-cmd-6e40.md). Their flash formats are
summarised in section 6.7, because they share the same storage engine.

How a request flows through the firmware (**confirmed**):

```
GATT write on de5bf72a
  -> de5b_attr_write_cb (0x82d9ca)          attribute index 2 only
  -> de5b_rx_fragment   (0x82e252)          reassemble BC frame (max payload 1284 bytes)   [Ghidra: de5b_rx_write]
  -> de5b_frame_complete(0x82e14e)          CRC check, fast-link request, drop 0x10/0x46   [de5b_rx_complete]
  -> de5b_mailbox_post  (0x82e7a6)          one-deep mailbox, then event 0xb0 to the qc_app task
  -> de5b_dispatch      (0x82f0fc)          runs in qc_app (qc_app_task_main 0x8272ce, prio 1), calls the handler
  -> handler builds reply -> de5b_send_frame (0x82df48) -> 8-slot TX ring
  -> ble_tx_kick (0x82ddf2) -> event 0xd000e to the BLE task (app_main_task 0x826804, prio 2)
  -> ble_tx_drain (0x82de78) [ble_tx_flush] -> de5b_notify (0x82da78) [de5b_notify_send]
```

The work is split across two tasks:

- The drain runs in the BLE task (confirmed).
- The GATT write callback also runs there (likely: the ROM stack calls it).
- The handler runs in qc_app (confirmed).

The verifier corrected this task split; see 2.4.

---

## 2. Transport layer

### 2.1 Frame format (confirmed)

```
offset  size  field
0       1     0xBC magic
1       1     command
2       2     payload length, little-endian (max 0x504 = 1284 for requests)
4       2     CRC-16/MODBUS of the payload, little-endian
6       n     payload
```

- CRC-16/MODBUS (the checksum over the payload): init 0xFFFF, reflected polynomial 0xA001, no final XOR, table at
  0x8456f4. An empty payload has CRC 0xFFFF. Every request and reply carries it.
- Replies use the same header. A reply's command byte is normally the request's. The exceptions are
  `27 -> 3e + 27`, `41 -> 42` and `43 -> 44 + 45`.
- **Status frames** (`de5b_send_status`) have the form `bc <cmd> 01 00 <crc> <status>`. Status values seen in the
  code:

| Status | Meaning |
|---|---|
| `0` | OK (also sent for unknown commands) |
| `1` | bad length or size |
| `2` | CRC error, bad parameters, or "not supported" |
| `3` | wrong state |

### 2.2 Receive and reassembly (confirmed)

Reference: [07 §7](07-ble.md) (receive path and limits) and [07 §11](07-ble.md) (OTA flow, timing, RAM block). This
section summarises the vendor code. **On u1** the append is bounded and an oversize declaration resets the receiver:
see the box under the title and [17 §2](17-hardening.md).

State lives at 0x20a67c (`de5b_rx_*`). One 0x50c-byte memset clears it.

`n` arrives already truncated to 8 bits. The GATT write callback passes `len & 0xff` (`uxtb` at 0x82da06;
[07 §7](07-ble.md) and its §18 row 2). A write of 256 bytes or more is seen as n mod 256 and corrupts the frame.
**Keep every write at or under 255 bytes; 182 or fewer is safest** ([07 §16](07-ble.md) item 4).
`tools/fwupdate.py` uses 180. A larger frame, such as an OTA `03` with a 0x400-byte chunk, must go out as several
writes. The ring reassembles them as shown below.

```
on_write(data, n):
    activity_flag = 1
    if rx_state == 0:
        if n < 6 or data[0] != 0xBC: return               # silently ignored
        rx_state = 1; cmd = data[1]; len = LE16(data+2); crc = LE16(data+4)
        copy data[6:] into rx_buf; got = n - 6
        if len > 0x504: send_status(cmd=0x02, 2); return  # bug: wrong cmd byte, state stays 1,
                                                          #      packet timer NOT started
        if got >= len: frame_complete(); clear()
        start packet timer (1 s)
    elif rx_state == 1:
        append data to rx_buf at got; got += n             # no bound check against 0x504
        if got >= len: frame_complete(); clear()           # (timer is not restarted here)

frame_complete():
    if crc16(rx_buf, len) != crc: send_status(cmd, 2); return
    if cmd in {01,02,21,31,35,36,61}: request link profile 1 (fast)
    if cmd in {10, 46}: (nothing queued; no reply)
    else: mailbox_post(cmd, rx_buf, got)
    rx_activity(); post event 0xb0
```

Points for a client:

- A fragment that does not start with `BC` while the receiver is idle is dropped without a reply.
- Bytes after `len` in the last fragment are left out of the CRC, but they **are still copied** into `rx_buf`,
  because the append has no bound. When the frame is near 1284 bytes, the extra bytes run past the buffer into the
  OTA state at 0x20ab88. **Send exactly `len` payload bytes, no padding.** (confirmed, disasm 0x82e2d4-0x82e2e8
  (verifier))
- Only one command is held at a time (the mailbox at 0x20b7a8). A new frame that completes before the app task has
  run the previous one overwrites it. **Send one request, wait for its reply.**
- Never declare a length above 1284. If you do, this happens (confirmed (verifier)):
  - The ring answers `bc 02 01 00 .. 02`, which carries the wrong command byte.
  - It then stays in "collecting" state, and the writes that follow are copied past the end of the 1284-byte buffer.
  - That error path does not start the packet timer. If the timer has already stopped (after 15 idle seconds),
    nothing clears the state until the link disconnects. The disconnect handler `app_handle_conn_state` 0x82cb2a
    calls `de5b_rx_reset`.

  This describes the vendor image. On u1 the receiver resets instead; see the box under the title.
- The reassembly state is also cleared on every disconnect.

**Security consequence (vendor image):** the unbounded append runs from rx_buf (0x20a684..0x20ab87) into the OTA
block at 0x20ab88 (state, counters, `ota_status_cb` 0x20aba0, §5.4). One crafted unpaired write can make the ring
call any address. It can also forge the counters so that the next `03` erases and writes any flash sector (FTL keys,
OEM config, app header). The FTL is Realtek's flash store for small blocks such as settings and the Bluetooth pairing
keys; the keys sit in the FTL page at 0x84b000 (§4.11). Confirmed in emulation ([17 §3](17-hardening.md); risk table
[16 §3](16-security.md)). u1 fixes this on the ring (box under the title).

### 2.3 Idle timer and link profile (confirmed / inferred meaning)

`m_ble_packet_timer_id` (0x20a674) is created with a 2000 ms period. `de5b_pkt_timer_restart` switches it to
1000 ms, so it ticks every 1 s while frames are arriving (`de5b_pkt_timer_cb`, 0x82e1b8):

- Any write resets the idle count.
- **3 idle ticks:** the reassembly state is cleared, which throws away any partial frame. If the frame being
  collected was command `03` (OTA data), the ring sends status `bc 03 ... 02`.
- **15 idle ticks:** the state is cleared again. If the current link profile is 1 (fast), the ring asks for
  profile 0, resets the idle count and **keeps the timer running**. Otherwise it stops the timer and asks for
  profile 2. So the link steps down fast -> 0 after 15 s, then 0 -> 2 after 15 more seconds. (confirmed, disasm
  0x82e1e6-0x82e234 (verifier))

`ble_conn_param_set_mode` 0x82f52e (earlier name here `ble_link_profile_request`) takes a profile index. A profile
is a set of Bluetooth connection parameters: how often the phone and ring exchange packets (the interval) and how
many of those exchanges the ring may skip (the latency). The tables at 0x845910..0x84592f look like
`{latency u16, min interval, max interval}` in 1.25 ms units (inferred):

| Profile | Interval, 1.25 ms units | Interval, ms | Latency |
|---|---|---|---|
| 0 | 20-40 | 25-50 | 4 |
| 2 | 80-100 | 100-125 | 4 |
| 3 | 200-250 | 250-312 | 5 |
| 1 | a RAM copy chosen from the phone-model table (fast) | | |

[Doc 07 §8.1-§8.4](07-ble.md) has the real tables: eight parameter sets and five modes 0-4. Mode 4 is 7.5 ms, set by
6E40 `c3 01`.

### 2.4 Transmit path (confirmed code; hazard likely)

`de5b_send_frame(cmd, data, len)` (0x82df48):

```
chunk = min(ble_mtu_payload_get(), 182)        # MTU-3, default 20 (Ghidra: gap_mtu_payload 0x82d130)
slot[wr] = header(6) + data[0 : chunk-6]; wr = (wr+1) & 7
while data left: slot[wr] = next chunk bytes; wr = (wr+1) & 7
ble_tx_kick()                                  # posts event 0xd000e to the BLE task
```

The MTU is the largest Bluetooth packet the phone and ring have agreed on. A notification carries at most MTU - 3
bytes, so the chunk size above follows the MTU.

**Two tasks (corrected (verifier)).** The handlers and `de5b_dispatch` run in the `qc_app` task
(`qc_app_task_main` 0x8272ce, created with priority 1). `ble_tx_drain` runs in a different task, the BLE/GAP message
task `app_main_task` (0x826804, priority 2), through `app_handle_io_msg` 0x82cebe -> `app_handle_wristband_msg`
0x82d0de. Both priorities are passed to `rom_13468` (task create). `ble_tx_kick` sends a message to the
higher-priority task. Under normal RTOS rules that task preempts the handler and drains right after **each**
`de5b_send_frame` call (inferred: depends on the ROM scheduler). So nothing supports the idea that draining happens
only after the handler returns.

How the TX ring behaves:

- The ring has **8 slots of 182 bytes**. Their storage is shared with the OTA chunk buffer at 0x20aba4.
- There is **no full-ring check**, and "empty" means `rd == wr` (confirmed, decompiler and disasm (verifier)).
  Suppose N chunks are queued while the ring is empty, with no drain in between. Then `wr` ends at `rd + N mod 8`,
  and the drain sends only the **last `N mod 8` chunks**, with no BC header. **If N is a multiple of 8, nothing is
  sent.**
- All chunks of **one frame** are queued before the kick, so **a single frame of 8 or more chunks is always
  broken**. A reply made of several frames is safe only if earlier chunks have gone out by the time the next frame
  is queued. That fails when the stack has no free TX credits (the drain then backs off, see below).
- With the default 23-byte ATT MTU (20-byte chunks), one frame may be at most 7 x 20 = 140 bytes on the air, which
  is 134 payload bytes. These replies break:
  - `12`: 295 bytes = 15 chunks, so only 7 headerless tail chunks arrive.
  - `2a` with 3 days of data: 153 bytes = exactly 8 chunks, so **nothing** arrives.
  - long `27`/`3e` frames, `41` with more than about 2 workouts, and `62` reads over 134 bytes.
  - `25` sends 56-byte frames of 3 chunks each, which is only safe if the ring drains between frames.
- With MTU >= 185 (182-byte chunks), every single frame fits:
  - The largest are `62` (1030 bytes = 6 chunks), `27` (at most 1 + 7 x 86 = 603 bytes = 4 chunks) and `41`
    (about 470 bytes = 3 chunks).
  - Multi-frame replies are the remaining risk. `25` with `days` = 7 can queue 8 one-chunk frames, and `3e` + `27`
    can queue up to 8 chunks. Both rely on draining between frames.
  - Requesting `25` with `days` <= 6 (at most 7 frames, `bc2501003f4206`) removes the risk entirely.
- On a failed notification the drain waits 20 ms and returns. It runs again on the stack's next "notification sent"
  event (`app_profile_callback` 0x82cf4c -> `ble_tx_kick_if_pending`) or on the next kick. A failure counter shared
  by both queues (0x209e59) drops the failing queue after 20 consecutive failures (likely: depends on ROM callback
  timing). A 6E40 failure does not stop the DE5B drain in the same pass.
- `ble_mtu_payload_get` is a byte (MTU - 3). It is reset to 20 on disconnect and set from the stack's MTU-exchange
  event.
- Reception (BLE task) can preempt the handler (qc_app task). So a new request that completes while a handler runs
  overwrites the shared payload buffer 0x20b1a8 mid-use. The dispatcher then clears the mailbox when the old handler
  finishes, and **the new request is lost** (inferred from the task split (verifier)).

**App rule:** negotiate a large MTU (Windows normally gives 247; on Android request 247) before any DE5B request.
Keep every single reply frame at 7 chunks or fewer, and send one request at a time. Treat a missing reply, or a reply
whose CRC fails, as "retry later".

---

## 3. Command map (confirmed)

In the table, `d` is the request's first payload byte, and "silent" means the ring sends nothing at all.

| Cmd | Request payload | Reply | Handler |
|---|---|---|---|
| `01` | none | status 0 | `de5b_cmd01_ota_start` |
| `02` | 9 bytes | status | `de5b_cmd02_ota_init` |
| `03` | seq + data | status | `de5b_cmd03_ota_data` |
| `04` | none | status | `de5b_cmd04_ota_check` |
| `05` | none | none if OK (reboots); `bc 04 .. 03` if wrong state | `de5b_cmd05_ota_finish` |
| `07` | none | `[00][state][written LE32]` | `de5b_cmd07_ota_status` |
| `10` | any | silent (dropped in the frame layer) | - |
| `11` | `[daysAgo]` | `[daysAgo][100-byte sleep record]` | `de5b_cmd11_sleep_raw` |
| `12` | `[daysAgo]` | `[daysAgo][24 x 12 bytes]`, or `[daysAgo]` if no record | `de5b_cmd12_hourly_activity` |
| `13` | any | silent | - |
| `21`-`24` | any | status 2 | - |
| `25` | `[days]` (max 7; use <= 6, see 2.4) | one frame per day, see 4.3 | dispatcher inline |
| `27` | `[days]` (max 6) `[flag]` optional | optional `3e` frame, then `27` frame | `de5b_cmd27_sleep` |
| `28` | any | `[00]` | dispatcher + `de5b_cmd28_read_stub` |
| `29`, `2c` | any | silent | - |
| `2a` | `[days]` (max 2) | 49-byte day blocks, or empty | `de5b_cmd2a_spo2` |
| `30`-`34` | see 4.10 | status (feature disabled) | `de5b_cmd30..34_tp_*` |
| `3b` | any | silent | - |
| `41` | `[since LE32]` | `42` frame | `de5b_cmd41_43_sport` |
| `43` | `[type][start LE32]` | `44` frame (+ `45` frames) | `de5b_cmd43_sport_detail` |
| `46` | any | silent (dropped in the frame layer) | - |
| `47`, `4b`, `5f` | any | silent (empty handlers) | stubs |
| `5a` | `[sub]` ... | `[sub][01]...` | `de5b_cmd5a_devinfo` |
| `5b` | `[days]` | garbage (data source compiled out) | `de5b_cmd5b_stub_days` |
| `60`-`63` | see 4.11 | status / data | raw flash |
| `7b` | `[sub]` or `[sub][t LE32]` | 8 bytes or silent | dispatcher inline |
| other | any | status 0 | - |

---

## 4. Commands in detail

### 4.1 `11` - raw sleep record (confirmed code, not yet seen on the air)

Request `bc 11 01 00 <crc> <daysAgo>`. Examples: `bc110100bf4000` (today), `bc1101007e8001` (yesterday).

The reply payload is 101 bytes: `[daysAgo]` + the 100-byte main-sleep record for day `today - daysAgo` (layout 6.2).
It is all zeros when there is no record. For today it returns the live record while a main sleep is in progress
(state 1 or 2).

`daysAgo` is not limited. The ring searches its whole sleep store (16 slots, but at most 15 hold records at any time,
see 6.1). So this command can fetch **nights older than the 7 that `27` allows**: up to 14 days back when every night
had a record. The record also has fields that `27` does not send: total, deep, light and awake minutes, segment count
and the sleep HR baseline.

### 4.2 `12` - hourly activity (confirmed code)

Request `bc 12 01 00 <crc> <daysAgo>` (`bc120100bf4000` = today).

```
reply (normal), 289 bytes:
  [0]       daysAgo
  [1+12h .. 12+12h]   entry for hour h = 0..23 (local time), layout 6.3
reply (no record for that day and daysAgo != 0), 1 byte:
  [0]       daysAgo           (sent as a status frame)
```

What the reply contains:

- For today the reply is always 289 bytes. The current hour's entry is filled from the live counters and changes
  until the hour ends.
- Hours not yet written read as `ff ff ...` (erased flash) when a record for the day exists, or as zeros when today
  has no record yet. Treat both as "no data".
- Bytes 9-11 of every entry are **stale stack bytes** (`activity_hour_entry_build` never writes them), not 0xff.
  Ignore them. (confirmed, disasm 0x831406 (verifier))
- The store keeps 8-15 days.

This is the **same store the 6E40 `43` command reads**. `43` only reports steps, calories and distance, and labels
each hour with a "quarter index" of `hour x 4`. **Stored activity has 1-hour resolution; there is no 15-minute data
on this firmware.** `12` adds active minutes and an activity counter, and reaches up to 15 stored days back (8-15
once the store has wrapped, §6.1).

### 4.3 `25` - skin temperature (confirmed by capture)

Request `bc 25 01 00 <crc> <days>`. Any `days > 6` is treated as 7. Examples: `bc2501003e8102` (2 days, what colmi-ring-tools
sends), `bc2501003f4206` (6 days, the safe maximum).

**Prefer `days` <= 6.** `days` >= 7 (`bc250100fe8207`) can queue 8 one-chunk frames. If the stack has not drained
between frames, the TX ring wraps exactly and the ring sends nothing (2.4). `temp_count_days` also checks only
days 0..6.

```
if no temperature record exists for today-6 .. today:
    one frame: [00][1e]                                   (2 bytes)
else:
    for d = days down to 1: if a record exists for today-d:
        frame: [d][1e][48 bytes]                           (50 bytes)
    frame: [00][1e][48 bytes]   (today; only [00][1e] if today has no record)
```

- Each day is its **own BC frame**. 0x1e (30) is the slot length in minutes (constant).
- Unlike SpO2, there is no RAM overlay. A reading appears only after `temp_store_slot` has written it to flash.
- Byte `i` is the slot starting at `i x 30` minutes past local midnight.
- Value `v` (1..255): **degC = v / 10 + 20**. The encoding is `v = (deci-degC - 200) & 0xff`, and the ring accepts
  readings of 20.1..44.9 degC. 0 (or erased 0xff) means no reading.
- Capture check: overnight file, `011e ... 9e 00 a0 9c a7 a4 ...` = 35.8, 36.0, 35.6, 36.7, 36.4 degC.

### 4.4 `27` (+ `3e`) - sleep (confirmed by capture; nap rules likely)

Request `bc 27 <len> <crc> <days> [flag]`. Any `days > 6` becomes 6, so `ff` = 7 nights (today and the 6 before).
Examples: `bc270100ff00ff` (what colmi-ring-tools sends), `bc2702008180ff01` (also ask for naps).

If `flag == 1` (two-byte payload), the ring **first sends a frame with command `3e`** built from the nap store, then
the normal `27` frame. Both frames use the same layout:

```
[0]     count = number of day blocks that follow
per day block (oldest first; only days whose record has at least one stage):
  [0]   daysAgo
  [1]   blockLen = 4 + 2n        (bytes after this one)
  [2:4] start, minutes after local midnight, LE16
  [4:6] end,   minutes after local midnight, LE16
  then n pairs: [stage][minutes]
```

- Stage ids: `0` gap / no data (only inside merged naps), `2` light, `3` deep, `4` REM, `5` awake.
- A record belongs to the day of its **last** segment (the wake-up day). A night that starts before midnight has
  `start > end`, and the stages run from `start` across midnight.
- The minutes of all pairs add up to `end - start` (mod 1440). Capture check (overnight file):
  `01 | 00 28 3700 d101 | 02 0f 03 27 ...` = 1 night, start 00:55, end 07:45, 18 stages summing to 410 minutes =
  465 - 55.
- No data: payload `[00]` (captured).
- Today's block comes from the live record while sleep is in progress, so a sync during the night returns a growing
  partial night.

**Naps** (record state 3/4) are stored separately (key `day | 0xbb0000`, store 0x876000). The sleep detector does the
classification; [doc 06 §6.3 and §6.6](06-accel.md) has the details. From the decompiler (likely (verifier)):

- When a session starts (state 0), it becomes a nap in progress (state 3) only if three things hold:
  - its accumulated sleep is 120 minutes or less;
  - its last segment ends between 08:01 and 22:59 (`sleep_window_check` 0x840f84: minute 481..1379);
  - a detector flag is set (0x20cdcd == 2).

  Otherwise it becomes a main sleep (state 1).
- When it ends (`sleep_record_finalize` 0x840818), a session with **total < 181 minutes** becomes state 4 (nap), and
  one with 181 minutes or more becomes state 2 (main). A nap can therefore grow into a main sleep, and a short "main"
  session closed during the day is saved as a nap.
- A main session that ends on a day that already has a main record is also saved as a nap. `sleep_store_night`
  0x8315f4 (earlier name `sleep_store_main`) falls back to `sleep_store_nap`.

Several naps on one day are merged into one record, with stage-0 entries filling the gaps between them (6.2). The app
does not get naps today, because it never sends the flag byte. `sleep_nap_read_day` returns the stored nap record
when one exists. It returns the live record only when today has no stored nap yet, so a second nap in progress is
invisible until it is merged.

### 4.5 `2a` - SpO2 (confirmed by capture)

Request `bc 2a 01 00 <crc> <days>`. Any `days > 2` becomes 2, so `ff` = 3 days (today, yesterday, 2 days ago).

```
payload = concatenation, oldest first, of one 49-byte block per day that has a record:
  [0]          daysAgo
  [1+2h]       highest SpO2 % in hour h
  [2+2h]       lowest  SpO2 % in hour h
no data at all: empty payload (len 0)
```

- **Byte order is max, then min** (`spo2_hour_update` keeps 0x20c0c4 = max, 0x20c0c5 = min). Gadgetbridge reads it
  as min, max. colmi-ring-tools was fixed to (max, min) (reported by a review; planned as fix F4 in the app spec (not
  published)). The order only matters for hours with more than one reading.
- Today's block includes the current hour from RAM.
- 0 means no reading.
- The store keeps 16-31 days, but **only 3 are reachable through `2a`**.
- At the default MTU, a 3-day reply (153 bytes) is exactly 8 chunks and is lost entirely (2.4).

### 4.6 `41` / `42` - workout list (format confirmed in code; units confirmed by doc 13 §3.3; not yet seen on the air)

Request `bc 41 04 00 <crc> <since LE32>`. `since = 0` returns everything (`bc410400002400000000`).

```
reply cmd 42:
  [0]   count (0..10)
  then per workout, newest first, only those with start time > since:
    [0] recLen  (bytes in this record including recLen)
    [1] sport type
    then TLVs: [tlvLen][id][value LE ...]   tlvLen = 2 + value size
```

After its two header bytes, each workout's fields come as TLVs (type-length-value fields; here a length byte, an id
byte, then the value):

| TLV id | Size | Meaning | Source offset in record |
|---|---|---|---|
| 01 | 4 | start time ("UTC+8 epoch", see section 7) | +0x00 |
| 02 | 2 | duration, seconds | +0x12 |
| 03 | 2 | distance, metres (confirmed, doc 13 §3.3) | +0x14 |
| 04 | 4 | calories in **cal** (÷1000 = kcal; confirmed, doc 13 §3.3; an earlier "x 10" reading was wrong) | +0x1c |
| 05 | 2 | average speed = distance (+0x14) / duration (+0x12), signed integer division, set at save time (confirmed formula, disasm 0x830a2c (verifier); unit = distance unit per second) | +0x16 |
| 06 | 2 | maximum speed, cm/s (confirmed: max over 10-s windows of distance-cm/10, doc 13 §3.3) | +0x18 |
| 07 | 1 | average HR | +0x07 |
| 08 | 1 | minimum HR | +0x08 |
| 09 | 1 | maximum HR | +0x09 |
| 0d | 1 | average cadence = steps x 60 / duration, steps/min (confirmed formula (verifier)) | +0x0a |
| 13 | 4 | steps | +0x2c |

Sport types 4, 7 and 8 (the ones that count steps) send ids `01-09, 0d, 13`. Every other type sends
`01 02 04 07 08 09`. Ids `0a 0b 0c 0e 16` exist in the formatter but are never sent.

Only the **10 newest** workouts can be read, although the ring buffer has 32 slots.

### 4.7 `43` / `44` / `45` - workout heart-rate detail (confirmed in code, not seen on the air)

Request `bc 43 05 00 <crc> <type> <start LE32>`. `type` must be 1..238 (it is not otherwise used). `start` must
equal the workout's TLV 01 value exactly.

```
found:
  cmd 44: [00][chunks LE16][interval][01][11]      interval = seconds per sample (low byte)
  cmd 45, chunk i = 1..chunks: [i][00][samples]    one byte per sample, bpm
not found:      cmd 44: [01][type][start LE32]
type invalid:   cmd 44: [02][type]
```

- `samples = (duration - hr_start + 1) / interval`, split into chunks of 500.
- The workout record holds **at most 80 HR samples**. When 80 are collected, the interval doubles and the buffer is
  halved to 40, so long workouts have coarse sampling.
- The ring does not cap the sample count at 80. If the formula ever gives more, bytes past the record are sent.
  Ignore anything after the first 80.

### 4.8 `5a` - device identity strings (confirmed code)

| Request | Effect | Reply payload |
|---|---|---|
| `5a 01` | read custom fields | `[01][01][06]` + TLVs of fields that are set |
| `5a 02 <n> {<id><len><data>} x n` | overwrite fields, save settings, **reset the chip** | `[02][01]` would be queued *after* the reset call (`rom_0029c(1, 0xd0)`), so expect no reply (inferred: depends on the ROM reset being immediate) |
| `5a 03` | read built-in defaults | `[03][01][06]` + 6 TLVs |
| `5a 04` | clear all custom fields (100 bytes from 0x208a1a), save; **no reset** | `[04][01]` |
| other | - | `[sub][01][00]` |

TLVs in replies have the form `[id][len][data]`. DIS below is the Device Information service, where the ring reports
its hardware and firmware strings.

| Field id | Content | Size |
|---|---|---|
| `1` | advertised name, used by `adv_data_build` | 24 bytes |
| `2` | MAC; writing it triggers "Ready to update MAC!" like 6E40 `81` | 6 bytes |
| `3` | hardware revision; replaces `RT09CR2_V3.0` in DIS **and in the OTA hardware check** | 20 bytes |
| `4`, `5` | DIS strings | 16 bytes |
| `6` | DIS string | 8 bytes |
| `7` | advertising option byte | |

Defaults from `5a 03`: name `COLMI Ring 2` (ids 1 and 2), `RT09CR2_V3.0`, `RT09CR2_`, `3.00.03_`, `260929`.

The step-2 test image changed `260929` to `26092M` in these defaults, in `93` and in DIS. u1 keeps the vendor
strings. So neither `5a 03`, 6E40 `93` nor DIS identifies the installed image. Use a phase-A read or the digest at
0x826174.

Notes:

- `5a 01` and `5a 03` are harmless reads. The count byte in their replies is always `06`, even when fewer TLVs
  follow.
- The MAC TLV length in `5a 01` comes from `strlen()` of the binary MAC, so it is wrong when the MAC contains a 0x00
  byte.
- **`5a 02` changes identity and reboots at once. `5a 04` erases the custom identity and saves it, which takes
  effect at the next boot (inferred).** Never send either from the app. (confirmed (verifier): `5a 04` contains no
  reset call)

### 4.9 OTA `01`-`07` (confirmed code; confirmed on the ring)

Reference: [07 §7](07-ble.md) (receive path and limits) and [07 §11](07-ble.md) (OTA flow, timing, RAM block). This
section summarises the vendor code. On u1 an update chunk is also refused unless written + bytes <= 0x24000 (box
under the title, [17 §2](17-hardening.md)).

| Cmd | Payload | Check | Reply |
|---|---|---|---|
| `01` | - | none | status 0 |
| `02` | `[type 1/4][size LE32][crc16 LE16][sum16 LE16]` (exactly 9 bytes) | 10240 <= size < 147537 | status 0 / 1 (len != 9) / 2 |
| `03` | `[seq LE16][data <= 1282]` | state 2/3; seq = last+1; first chunk: wrapper magic `e5c3bd81`, hw string at wrapper+0x30 compared with `RT09CR2_V3.0` (or field 3 of `5a`) when type = 1 | status 0 / 1 / 2 / 3 |
| `04` | - | state 3, written == size - 0x50 | status 0 / 1 / 3 |
| `05` | - | state 4; ROM image checksum on 0x2793 | no reply; the ring requests the disconnect at once and resets 1 s later. In any other state it answers as cmd `04` with status 3 (07 §11.4) |
| `07` | - | - | `[00][state][written LE32]` |

The image (without the 0x50-byte wrapper) is written to 0x84e000. The ring erases each 4 KB sector the first time a
chunk crosses into it. The CRC16 and sum16 from `02` are stored and never checked.

On-air procedure and tool: `tools/fwupdate.py`.

- It sends only `07 02 03 04 05`.
- It needs MTU 185-255 (measured 247) and writes of 180 bytes or less (§2.2).
- It uses 0x400-byte data chunks: 136 × `03` (141 frames in all) for both the vendor image and u1.
- Speed is about 3.6-5.0 KB/s. The ring disconnects after `05` and reconnects about 20 s later.

Related material:

- End-to-end details: [doc 07 §11](07-ble.md).
- Failure and recovery table, including the overrun in which each extra chunk erases a sector ahead and can reach
  the sport log at 0x872000: [doc 07 §11](07-ble.md).
- Security of the unsigned update: [doc 16](16-security.md) and [doc 17 §8](17-hardening.md) (H2).
- Older summary: audit §4.

### 4.10 Touch-panel update `30`-`34` (confirmed: disabled)

The touch-panel firmware transfer comes from a different product. The expected file name is
`RT08_TP_FILE_0x1FD4_250106_01`. `tp_capability_get` (0x833a28) always returns 0, so `30` answers status 0 (meaning
"no touch panel") and `31` answers status 2.

If it were enabled, the transfer would work like this:

1. It takes `[01][size LE32]..[name len @9][name @10]` (size must be 0x3c06).
2. Then come `32 [seq][LZO1X
   block]` chunks decompressed with the bundled LZO 2.09 (`lzo1x_decompress`, 0x830292) into the raw flash area at
   0x850000.
3. `33` finishes the transfer.

### 4.11 Raw flash `60`-`63` (confirmed code; see the first firmware audit (not published), [doc 17 §3](17-hardening.md))

| Cmd | Payload | Behaviour |
|---|---|---|
| `60` | `[start LE32][end LE32]` | start < 0x20000 (relative to 0x850000); erases 4 KB sectors up to `end` (unchecked) |
| `61` | `[offset LE32][len LE32][data]` | offset < 0x20000; erases the sector if `offset` is in its first 1 KB; writes `len` bytes (not checked against the payload) |
| `62` | `[offset LE32][len LE32]` | len <= 1024; reads 0x850000 + offset (offset unchecked); reply = the bytes |
| `63` | - | 28 bytes: u32 `0x20000 0x5000 0x5000 0x6000 0x7000 0x8000 0x1000` (meaning unknown) |

What these commands can do (the `62` reach comes from doc 17 §3):

- **`62` never checks `offset`.** It adds the offset to 0x850000 with no check (a wrapping 32-bit add). On the ring,
  the read goes through a ROM-patch hook that checks only the 512 KB bound. So `62` can read **any flash byte,
  including the pairing keys in the FTL page 0x84b000** (confirmed in emulation, [doc 17 §3](17-hardening.md);
  [doc 16 §3](16-security.md)). A refused read still sends `len` bytes of uninitialised stack.
- **`61` never checks `len`.** One request copies up to 0xffff bytes of RAM (0x20b1b0.., including the key-field
  copy and the heap) into flash.
- **`60` never checks `end`**, so it can erase the history.
- Offset 0x27000 reaches the SpO2 store at 0x877000. A raw read like this is the only way to get SpO2 older than
  3 days. 6E40 `c0` at 0x877000-0x877fff (512 bytes per request) reaches it too. Both work on vendor and u1 only: h1 refuses
  `60`-`63`, and its `c0` allow-list excludes 0x877000 ([doc 17 §2](17-hardening.md)).

`60`-`63` are on the single forbidden list (the app spec (not published)), so `62` is **not a research path**:
never send `60`, `61` or `62`. Older SpO2 is read, if at all, with a full flash read; a flash dump already contains
the store. Treat any wider dump as key material and keep it private ([doc 16 §4](16-security.md)).

### 4.12 Stubs and oddities (confirmed)

- `28`: reply `[00]`. The data source (`de5b_cmd28_read_stub`) returns 0 (compiled out).
- `5b`: the per-day reader `de5b_cmd5b_day_read_stub` is empty, so the handler formats uninitialised stack memory.
  Layout `[count]{[daysAgo][2n+2][n+1 pairs]}`. The garbage `n` (up to 255) is not bounded, so 7 days can write past
  the 1024-byte stack buffer, and it may crash the ring. Do not use.
- `7b`: it looks like an unfinished "data since time t" query.
  - A payload under 5 bytes gives `[sub][00 00 00][00 1e 00 00]` (the `1e` only for sub 1/2).
  - `7b 01 <t>` is silent.
  - `7b 02 <t>` echoes `[02][t LE32][1e 00 00]`.
  - Any other sub echoes `[sub][t LE32][00 00 00]`.
- `21-24` reply status 2. `13 29 2c 3b 47 4b 5f` and the frame-layer drops `10 46` are silent, so a client waiting
  for them must time out.

---

## 5. Data structures in RAM (confirmed)

### 5.1 Receive state (0x20a670..0x20ab87)

| Address | Size | Name | Meaning |
|---|---|---|---|
| 0x20a670 | 1 | de5b_rx_activity_flag | write seen since last tick |
| 0x20a671 | 1 | de5b_pkt_timer_flags | bit0 running, bits 1-7 idle ticks |
| 0x20a674 | 4 | de5b_pkt_timer | timer handle |
| 0x20a67c | 1 | de5b_rx_state | 0 idle, 1 collecting |
| 0x20a67d | 1 | de5b_rx_cmd | |
| 0x20a67e | 2 | de5b_rx_got | |
| 0x20a680 | 2 | de5b_rx_len | |
| 0x20a682 | 2 | de5b_rx_crc | |
| 0x20a684 | 0x504 | de5b_rx_buf | |

### 5.2 Transmit ring

| Address | Name | Meaning |
|---|---|---|
| 0x20a660 (u16) | de5b_tx_rd_idx | 0..7 |
| 0x20a662 (u16) | de5b_tx_wr_idx | 0..7 |
| 0x20a664 u8[8] | de5b_tx_slot_len | bytes in each slot |
| 0x20a66c | de5b_tx_ring | pointer = 0x20aba4, 8 x 182 bytes |

### 5.3 Mailbox and touch-panel block (0x20b7a8, 0x40 bytes)

| Offset | Name | Meaning |
|---|---|---|
| +0x00 | tp_state | TP transfer state |
| +0x01 | de5b_mbox_cmd | queued command, 0 = none |
| +0x04 | de5b_mbox_payload | pointer to 0x20b1a8 |
| +0x0a | tp_last_seq | |
| +0x0c | de5b_mbox_len | |
| +0x10 | tp_bytes_rx | |
| +0x14 | tp_flash_wp | |
| +0x18 | tp_total_size | |
| +0x1d | tp_type | |
| +0x1e | tp_file_name[0x22] | |

### 5.4 OTA block (0x20ab88..)

Reference: [07 §7](07-ble.md) and [07 §11](07-ble.md). 07 §13.3 calls `ota_status_cb` the "event callback", and the
Ghidra global is `ota_event_cb_ptr`. This section summarises the vendor code. On u1 the receive bound keeps rx_buf
writes out of this block (box under the title, [17 §2](17-hardening.md)).

| Address | Name | Meaning |
|---|---|---|
| 0x20ab88 | `ota_reboot_timer` | |
| 0x20ab8c | `ota_type` | |
| 0x20ab8d | `ota_state` | 0 idle, 2 init, 3 receiving, 4 verified, 5 finishing |
| 0x20ab8e | `ota_file_crc16` | |
| 0x20ab90 | `ota_file_sum16` | |
| 0x20ab92 | `ota_last_seq` | |
| 0x20ab94 | `ota_file_size` | |
| 0x20ab98 | `ota_bytes_written` | |
| 0x20aba0 | `ota_status_cb` | = `de5b_ota_status_cb` |
| 0x20aba4 | `ota_chunk_buf` | |

---

## 6. History storage

The canonical record layouts are in [doc 04 §4](04-storage.md) (the storage chapter, aligned with the tables below).
The tables here stay because the command sections refer to them. If the two ever differ, re-check the code and fix
both.

### 6.1 Storage engine (confirmed)

Each history type is a circular store described by a 12-byte descriptor in flash:

```
struct store_desc { u32 base; u32 size; u16 erase_block; u16 record_size; };
```

| Descriptor | Base | Size | Erase block | Record | Slots | Contents | Head pointer |
|---|---|---|---|---|---|---|---|
| 0x845998 | 0x874000 | 8 KB | 4 KB | 512 | 16 | hourly activity | 0x20bd3c |
| 0x8459b0 | 0x876000 | 2 KB | 1 KB | 128 | 16 | naps | 0x20bd44 |
| 0x8459a4 | 0x876800 | 2 KB | 1 KB | 128 | 16 | main sleep | 0x20bd40 |
| 0x8459ec | 0x877000 | 4 KB | 2 KB | 128 | 32 | SpO2 | 0x20c0bc |
| 0x8459f8 | 0x878000 | 8 KB | 4 KB | 512 | 16 | heart rate (6E40 `15`) | 0x20c0d0 |
| 0x845a30 | 0x87b000 | 4 KB | 2 KB | 256 | 16 | stress (6E40 `37`, confirmed doc 13 §3.5) | 0x20c0f4 |
| 0x845a3c | 0x87c000 | 4 KB | 2 KB | 256 | 16 | HRV (6E40 `39`, confirmed doc 13 §3.5) | 0x20c0fc |
| 0x845a48 | 0x87d000 | 4 KB | 2 KB | 256 | 16 | temperature | 0x20c110 |
| (code) | 0x872000 | 8 KB | 4 KB | 256 | 32 | workouts (own ring buffer) | 0x20bd35/36 |

No store references 0x87a000-0x87afff.

Every record starts with a **u32 key**: the local day number (`local_seconds_since_2000 /
86400`), or `day | 0xbb0000` for naps. Days without data have no record, so the retention below counts days that had
data.

The storage work names these functions `ring_find` (0x82993a), `ring_write` (0x829892), `ring_find_or_alloc`
(0x8299b8), `ring_erase_unit` (0x829a48), `ring_erase_all` (0x82984e) and `ring_find_last` (0x829982); see
`tools/ghidra/symbols/04-storage.csv` and [doc 04 §3](04-storage.md). These are also the Ghidra names.

```
store_find(desc, head, key):                       # ring_find 0x82993a
    if head.key == key: return head
    p = head - record_size if head is inside the store else base + size/2
    repeat size/record_size times:
        if p.key == key: return p
        p -= record_size; if p < base: p += size
    return NULL

store_write(desc, &head, key, offset, data, len):  # ring_write 0x829892 / ring_find_or_alloc 0x8299b8
    slot = head if head.key == key
           else the slot whose key == key
           else the first erased slot (key == 0xffffffff)
           else (store full) erase the whole store and use base
    if slot is the last one in its erase block and the next slot is in use:
        erase the next erase block                 # makes room ahead: drops the oldest days
    head = slot
    if slot.key is erased: write key
    if the target bytes are not erased:
        if equal to data: return
        read-modify-write the 4 KB sector, setting bytes offset..record end to 0xff
    write data at slot+offset
```

Details checked in the disassembly (verifier):

- A new key always takes the **lowest-address** erased slot, not the slot after `head`.
- "Last slot in its erase block" is computed as `((slot mod erase_block) / record_size) ==
  erase_block / record_size - 1` (0x829a00-0x829a24).
- In `store_find`, a `head` equal to `base` exactly counts as "outside", so the search starts at `base + size/2`
  instead.
- Erase blocks smaller than 4 KB (1 KB and 2 KB) are emulated by a read-modify-write of the whole 4 KB sector.

**Retention (corrected (verifier)):** take a store whose erase block holds k slots. Writing the last slot of a block
erases the next block when that block is in use. So a store of S slots holds between **S - k and S - 1** day records
once it has wrapped. It never holds all S.

- Activity, main sleep, naps, HR, stress, HRV and temperature keep **8-15** days with data.
- SpO2 keeps **16-31**.

The "store full" fallback (`ring_erase_all`) erases whole 4 KB sectors. For the 2 KB sleep stores this also wipes the
other sleep store in the same sector (0x876000-0x876fff), and its emptiness scan reads 32 slots, past the end of the
store. The erase-ahead normally prevents this path. Factory reset (6E40 `ff 66 66`) erases every store with the same
function.

Records are written slot by slot as the day goes on (one byte or one entry at a time). So a record is partly erased
(0xff) until the day ends. Every reader turns 0xff into 0 except `12`, which returns raw bytes.

### 6.2 Sleep record, 100 bytes (confirmed layout; building rules likely; meanings as noted)

The live copy is at RAM 0x20ce08. Stored copies sit in 128-byte slots (bytes 100-127 unused). `11` returns the record
raw; `27`/`3e` return part of it.

| Off | Size | Field | Notes |
|---|---|---|---|
| 0x00 | u32 | key | day number of the latest segment (wake day); nap store: day \| 0xbb0000 |
| 0x04 | u8 | state | 0 none, 1 main sleep in progress, 2 main sleep ended, 3 nap in progress, 4 nap ended |
| 0x05 | u8 | segments | number of sleep blocks joined into this record (>= 1) |
| 0x06 | u16 | total_min | total sleep minutes (sum of segment lengths) |
| 0x08 | u16 | deep_min | sum of stage 3 (filled when the record is saved) |
| 0x0a | u16 | light_min | sum of stage 2 |
| 0x0c | u16 | awake_min | sum of stage 5 (REM is not summed) |
| 0x0e | u16 | start | minutes after midnight |
| 0x10 | u16 | end | minutes after midnight |
| 0x12 | u8 | hr_baseline | carried night to night; restores the sleep detector threshold (41..81) at boot (inferred meaning) |
| 0x13 | u8 | n | number of stage entries (room for 40; the limit is not enforced, see below) |
| 0x14 | u8[40] | stage | 0 gap, 2 light, 3 deep, 4 REM, 5 awake |
| 0x3c | u8[40] | minutes | length of each entry (a gap longer than 255 min is split) |

How records are built (likely):

- The sleep detector (`sleep_record_add` 0x844d0c) appends segments `(start, length, stage)`.
- A gap of 120 minutes or more since the last segment becomes stage-0 entries. A shorter gap becomes stage 5 (awake).
- When the session ends:
  - State 2 means saved to the main store (first save of the day only). A later main session on the same day goes
    through `sleep_store_nap` instead.
  - State 4 means saved to the nap store, merged by `sleep_merge_sessions`.
- **Merging (corrected (verifier)):** `sleep_merge_sessions` adds `total_min` and `segments`, sets `end` to the new
  end, fills the gap with stage-0 entries and appends the stages. It does **not** add `deep_min`, `light_min` or
  `awake_min`, so a merged nap record keeps the first nap's per-stage totals. Recompute them from the stage list.
- **No 40-entry limit (corrected (verifier)):** neither the stage appender (`sleep_stage_fill` 0x844c80, Ghidra
  `sleep_fill_minutes`; `sleep_record_add` 0x844d0c, earlier name `sleep_segment_add`) nor the merge (0x831508)
  checks `n` against 40. The disassembly has no compare with 0x28. The only use of 40 is in the snapshot
  (0x84435c), which recounts non-zero minute entries up to 40 when `segments > 1`. If more than 40 entries are made,
  stages spill into the minutes array and beyond. A client should clamp `n` to 40 and check that the minutes add up
  to `end - start`.

**Synthetic sleep:** 6E40 opcode `fe <minutes>` (`cmd_fe_target`, 0x844248) builds a random night (random start
20:00-01:59, random stage lengths) and saves it as a real main-sleep record. It is a demo/factory command. A sleep
record produced this way cannot be told apart from a real one. Never send `fe`.

### 6.3 Hourly activity record (confirmed layout)

A 512-byte slot holds `u32 key` + 24 entries of 12 bytes (bytes 292-511 unused).

| Entry off | Size | Field | Source |
|---|---|---|---|
| 0 | u16 | steps in the hour | 0x20bd4c delta |
| 2 | u16 | movement count: accelerometer peaks, +1 for a peak swing > 799 raw units and +1 more if > 2999 (0x20cc65, taken by `step_take_intensity` 0x843d18). The same value feeds the sleep detector (inferred meaning (verifier)) | 0x20bd80 delta |
| 4 | u16 | distance, metres | 0x20bd64 (cm) / 100 |
| 6 | u16 | calories, 0.01 kcal (corrected, doc 13 §3.4) | 0x20bd5c (cal) / 10 |
| 8 | u8 | active minutes (minutes with any steps) | 0x20bd78 delta |
| 9-11 | - | unused: stale stack bytes, not 0xff (confirmed (verifier)) | |

When entries are written:

- Entry `h` is written when hour `h` ends (at minute 0 of hour h+1).
- The 23:00 entry goes into the previous day's record at midnight.
- A partial entry for the current hour is also written when the ring saves state (for example before power-off).

`activity_sleep_day_reload` rebuilds the day totals from these entries at boot, so **day totals survive a reboot only
at hourly granularity**.

### 6.4 SpO2 record (confirmed)

A 128-byte slot holds `u32 key` + 24 x `[max, min]` (48 bytes). `spo2_hour_flush` writes it when the hour changes.
The current hour lives in RAM (0x20c0c0..c5) and is merged into the reply.

### 6.5 Temperature record (confirmed)

A 256-byte slot holds `u32 key` + 48 bytes, one per 30 minutes, encoded as in 4.3. `temp_store_slot` writes it once
per measurement and also pushes 6E40 `73 27 <value>`.

### 6.6 Workout record, 128 bytes (layout and units confirmed, doc 13 §3.3)

The RAM image is at 0x20bca0 while a workout runs. At the end it is written to the next 256-byte slot of the
0x872000-0x873fff ring (`sport_log_append` 0x8310de) and announced with 6E40 `73 07`.

| Off | Size | Field |
|---|---|---|
| 0x00 | u32 | start time, "UTC+8 epoch" (local secs since 2000 + 946,656,000, + 3). At save, if it is below 630,720,000 (clock not set when the workout began), it is recomputed as now - paused - duration + 3 (confirmed, disasm 0x830a08 (verifier)) |
| 0x04 | u16 | magic 0x1951 (slot in use) |
| 0x06 | u8 | sport type |
| 0x07 | u8 | average HR |
| 0x08 | u8 | min HR |
| 0x09 | u8 | max HR |
| 0x0a | u8 | average cadence = steps x 60 / duration (step-counting types only) |
| 0x0c | u16 | HR sample interval, seconds (1, doubled each time the buffer fills) |
| 0x0e | u16 | paused seconds |
| 0x10 | u16 | elapsed second at which HR first locked |
| 0x12 | s16 | duration, seconds |
| 0x14 | u16 | distance, metres |
| 0x16 | u16 | average speed = (+0x14) / (+0x12), integer (TLV 05) |
| 0x18 | u16 | max speed, cm/s (confirmed) |
| 0x1c | u32 | calories, cal (÷1000 = kcal) |
| 0x20-0x2b | u32 x 3 | never written (always 0) and not sent (doc 13 §3.3) |
| 0x2c | u32 | steps |
| 0x30 | u8[80] | HR samples, bpm |

HR samples outside 40..220 do not count towards the average.

A workout is saved only if it lasted at least 60 seconds and flag 0x208c4a is 1 (`sport_finalize` 0x8309ec).
*(corrected, doc 13 §3.3)* 0x208c4a is `time_valid` (set once the app has sent opcode 01; doc 01), not a wear flag.
The same flag gates every automatic measurement.

### 6.7 Stores read by 6E40 commands (summary, likely)

- **Heart rate** (0x878000): `u32 key` + 288 bytes, slot = `(seconds of day) / 300` (5 minutes). Values 10..190 are
  stored; readers zero anything outside 40..220.
- **Stress** (0x87b000) and **HRV** (0x87c000): `u32 key` + 48 bytes (30-minute slots), 0/0xff = none. Written with
  pushes `73 2c` / `73 2b`.

---

## 7. Time base (confirmed)

- `time_now_s2000` 0x827a8e (earlier name here `time_local_secs2000`) is the ring's clock, in **local** seconds since
  2000-01-01 00:00 (set by 6E40 `01`).
- Day number = `time_local_secs2000 / 86400`. Minute of day = `(secs / 60) % 1440`.
- `daysAgo` in every reply is relative to the ring's current day. If the ring's clock is wrong, every day is shifted.
- Workout times use `time_now_unix_cn` 0x827af0 = `time_now_s2000 + 946,656,000`. That is a Unix timestamp computed
  as if local time were UTC+8. To get the local wall-clock time, use
  `wall = datetime(2000,1,1) + timedelta(seconds = t - 946656000)`, or equivalently
  `utcfromtimestamp(t + 28800)` read as local time.
- `unix_to_y2k_seconds` 0x827afc converts a real Unix time to seconds since 2000. An input of 0 or 0xffffffff leaves
  the output unchanged, and 1..946684800 gives 0 ([doc 01 §7.1](01-boot-os.md)). It has two callers:
  - 6E40 `15` (`cmd_15_hr_history` 0x82c29c). This is why `15` needs a Unix timestamp
    ([doc 02 §5.4](02-cmd-6e40.md)).
  - the unfinished DE5B `7b 02` (`de5b_cmd7b_sub2_echo` 0x834fda).

---

## 8. How the stored values are produced (accuracy; confidence per row)

The history handlers return what the measurement code stored. In several cases that code **substitutes invented
values**. These rules come from the measurement timers. The HR module itself is covered by [doc 05](05-hr-spo2.md),
and its automatic jobs by doc 05 §6.6.

| Metric | Rule in the firmware | Confidence |
|---|---|---|
| SpO2 | a result <= 93 % is replaced by random 93..96; > 100 becomes 100 | confirmed (disasm 0x834308) |
| SpO2 | worn but no result after 64 s: a random 93..99 is stored | confirmed (disasm 0x8343ba) |
| Temperature | worn but no result after 50 s: 36.0 or 36.1 degC is stored | confirmed (disasm 0x834f0a) |
| HRV | no result after 60 s, or result outside 30..50 ms: random 30..49 | confirmed ([doc 01 §7.2](01-boot-os.md), [doc 13 §3.1/§3.5](13-verification.md)) |
| Stress | no result after ~51 s, or outside 20..65: random 30..49 | confirmed (doc 01 §7.2, doc 13 §3.1/§3.5) |
| Heart rate (automatic, awake) | < 40 becomes random 40..49; > 120 with little recent walking becomes random 95..104; with no lock by tick 50 the previous valid HR from any earlier measurement (possibly hours old) is used, then clamped as above ([doc 05 §6.6](05-hr-spo2.md)) | confirmed (doc 01 §7.2, doc 13 §3.1/§3.5) |

Measurements stop early (nothing stored) when the wear check fails during the first ~10-15 s. So these substitutes
appear only when the ring is worn but the sensor gives no usable value.

What this means:

- The SpO2 history can never show a value below 93 %. An SpO2 of 93-99 may be invented, so do not use it for health
  alerts.
- A stored temperature of exactly 36.0 / 36.1 degC (raw 160/161) is suspect.
- Stored HRV is always 30..50 ms. It carries little information.
- Stored auto-HR values can be stale copies of an earlier reading.
- Live 6E40 `69` results use their own substitution rules: [doc 02 §5.3](02-cmd-6e40.md),
  [doc 05 §6.1](05-hr-spo2.md).

---

## 9. Interactions with other subsystems (confirmed call graph; preemption inferred from task priorities 2 vs 1)

- **BLE**: `de5b_service_register` (0x82da3e, Ghidra `de5b_add_service`) registers the service. It is called from
  `app_le_profile_init` 0x82d6d8. The MTU (0x209e1d) comes from the GAP layer. Link profile requests go through
  `ble_conn_param_set_mode` 0x82f52e. 6E40 code calls `de5b_link_relax`.
- **Tasks** (corrected (verifier)): `qc_app` (`qc_app_task_main` 0x8272ce, priority 1) runs `de5b_dispatch` on event
  0xb0. The BLE task (`app_main_task` 0x826804, priority 2) runs `ble_tx_drain` (Ghidra `ble_tx_flush`; shared with
  the 6E40 queue).
- **Storage**: flash driver `flash_read` 0x8296a2, `flash_write_wrapper` 0x8296d8 / `flash_write` 0x829678,
  `flash_erase_sector` 0x829630. Store engine `ring_find` 0x82993a / `ring_write` 0x829892 / `ring_find_last`
  0x829982.
- **Sleep detector**: live record 0x20ce08, state machine 0x20cdcc, snapshot `sleep_record_export` 0x84435c.
  `sleep_state_get` 0x8443ec returns the record state.
- **Activity**: counters 0x20bd4c.. fed by the step task (`gs_app_process` 0x832fd4). Hourly save
  `activity_write_hour` 0x8314ae; minute tick `activity_minute_tick` 0x8316e8.
- **HR module**: SpO2 (user bit 0x80), stress (0x200), HRV (0x100), temperature (0x1000) and auto-HR (0x10) open and
  close the HR module through `hr_open`/`hr_close`. Results arrive from `hr_process` 0x83557c.
- **6E40 pushes** after each store: `73 01` HR, `73 03` SpO2, `73 04` activity hour, `73 07` workout, `73 27`
  temperature, `73 2b` HRV, `73 2c` stress. The value byte for 27/2b/2c is the newly stored value.

---

## 10. What this means for our app (recommendations derived from the confirmed code)

### Data the ring keeps that the app does not fetch today

1. **Naps:** send `bc2702008180ff01` instead of `bc270100ff00ff`. Accept a `3e` frame (naps, same layout) before
   the `27` frame.
2. **Older sleep and sleep totals:** `11 <daysAgo>` gives the full 100-byte record (total, deep, light and awake
   minutes, segment count) for up to 15 stored nights. `27` stops at 7.
3. **Hourly activity with more fields, up to 15 days:** `12 <daysAgo>` adds active minutes and the movement count,
   and reaches older days than 6E40 `43`. Ignore bytes 9-11 of each entry.
4. **Workouts:** `41 00000000` lists up to 10 workouts (summary TLVs). `43 <type> <start>` gives each one's HR
   samples.
5. **More temperature days:** send `bc2501003f4206` (6 days back + today = 7 frames) instead of `02`. Avoid
   `07`/`ff` (`bc250100fe8207`): with 8 stored days the reply depends on the ring draining between frames (2.4).
6. **SpO2 older than 3 days** is stored at 0x877000, but `2a` does not reach it. Only the forbidden raw flash read
   `62` or a full `c0` read reach it (vendor and u1, not h1). See §4.11 for the risks.

Status (reported by a review, not re-checked here): colmi-ring-tools still sends `bc270100ff00ff` (no naps, item 1) and
`bc2501003e8102` (2 temperature days, item 5); see `colmi_ring_tools/protocol.py` in colmi-ring-tools.

### Fixes to the current decoders

A review reports the first three fixes done in `colmi_ring_tools/history.py` in colmi-ring-tools (not re-checked here). They are
fixes F2, F4 and F5 of the app spec (not published).

- (Done: activity uses 3600 s slots and hour = quarter // 4. The 6E40 `43` "quarter index" is always `hour x 4`, and
  the values cover the whole hour.)
- (Done: `decode_spo2` reads the pair as (max, min).)
- (Done: sleep stage 0 maps to "gap".)
- Temperature: today's frame can be just `[00][1e]` (no values). The current decoder already copes.
- Treat raw 0xff in `12` entries as "no data". Flag stored SpO2 93-99, temperature 36.0/36.1 and HRV as possibly
  invented (section 8).
- Workout start times need the UTC+8 correction (section 7). colmi-ring-tools has no workout decoder yet (reported by a
  review).

### Rules for a reliable client

- Split every frame into GATT writes of at most 182 bytes (never more than 255). The ring keeps only the low 8 bits
  of each write length (§2.2, [doc 07 §7](07-ble.md)).
- Negotiate MTU >= 185 before using DE5B. A single reply frame of 8 or more chunks is lost: only the last `N mod 8`
  chunks arrive, or nothing when N is a multiple of 8. At the default MTU that limit is 140 bytes on the air per
  frame.
- Send exactly `len` payload bytes. Trailing padding is copied past the reassembly buffer when the frame is near
  1284 bytes. This is vendor-image behaviour, but the rule still applies, because any restore of the vendor image
  lacks u1's bound.
- When merging nap records, recompute deep/light/awake from the stage list. Clamp the stage count to 40.
- One request at a time. Wait for the reply or a timeout. Silent commands: `10 13 29 2c 3b 46 47 4b 5f`, `7b 01`,
  `05` on success.
- Never send `5a 02`, `5a 04`, `60`-`62`, `01`-`05`, `31`-`33` from normal app code, nor any frame with
  length > 1284. Also never send 6E40 `fe` (it writes a fake sleep record). The single maintained forbidden list is
  the app spec (not published); it also covers `63`, `07`, `30`-`34` and `5b`.

### Ready-made requests (CRC included)

```
sleep 7 nights            bc270100ff00ff
sleep 7 nights + naps     bc2702008180ff01
raw sleep, today          bc110100bf4000
raw sleep, 1 day ago      bc1101007e8001
raw sleep, 7 days ago     bc110100fe8207
hourly activity, today    bc120100bf4000
hourly activity, 1 ago    bc1201007e8001
temperature, 6 days+today bc2501003f4206   (safe maximum; avoid 07/ff = bc250100fe8207)
temperature, 2 days       bc2501003e8102
raw sleep, 14 days ago    bc1101003e840e
SpO2, 3 days              bc2a0100ff00ff
workout list (all)        bc410400002400000000
device info (custom)      bc5a01007e8001
device info (defaults)    bc5a0100ff4103
OTA status                bc070000ffff
```

For other values the header is `bc <cmd> <len LE16> <crc16-modbus(payload) LE16> <payload>`.

---

## 11. Open questions

1. The physical meaning of the hourly movement count (entry +2). The code that produces it is known, see 6.3.
   Workout record words 0x20-0x2b are never written (doc 13 §3.3). TLV 05 is distance/duration (integer m/s).
2. Whether the 8-slot TX overflow happens on the air as predicted. `12` at MTU 23 should deliver only 7 headerless
   chunks; that part is certain from the code. Whether multi-frame replies (`25 07` with 8 stored days, `3e` + `27`)
   survive depends on the BLE task (priority 2) preempting qc_app (priority 1) and on the stack's TX credits. One
   capture of `25 07` at a large MTU would settle it.
3. `de5b_attr_read_cb` answers attribute index 7, but the DE5B table has 6 attributes. Probably dead template code.
4. `63` layout table values: possibly partition sizes for a resource or touch-panel area.
5. The boot-time copy in `activity_sleep_day_reload` looks up the nap store with a plain day key. It probably never
   matches (nap keys carry 0xbb0000). Harmless.
6. ~~Exact wear/charging conditions under which each automatic measurement runs.~~ Resolved:
   [doc 01 §7.2](01-boot-os.md) and [doc 05 §6.6](05-hr-spo2.md) (enable bit, time valid, sys_state 3, not lockout,
   not charging, wear window per job).
7. ~~Whether the stress/HRV store mapping (0x87b000 / 0x87c000) matches 6E40 `37`/`39`.~~ Resolved: confirmed by
   dispatch, reader descriptor, writer chain and capture (doc 13 §3.5).

---

## 12. Function index (this subsystem)

| Address | Name (this chapter) | Ghidra name, where different | Role |
|---|---|---|---|
| 0x82d9a0 | de5b_attr_read_cb | | GATT read (index 7 only) |
| 0x82d9ca | de5b_attr_write_cb | | GATT write -> reassembly |
| 0x82da20 | de5b_cccd_update_cb | | log only |
| 0x82da3e | de5b_service_register | de5b_add_service | registers service |
| 0x82da78 | de5b_notify | de5b_notify_send | notification send |
| 0x82ddf2 | ble_tx_kick | | post drain event |
| 0x82de12 | ble_tx_kick_if_pending | cmd6e40_tx_kick_if_pending | |
| 0x82de78 | ble_tx_drain | ble_tx_flush | send 6E40 + DE5B queues |
| 0x82df24 | ble_tx_queues_init | | |
| 0x82df48 | de5b_send_frame | | frame + chunk into ring |
| 0x82e068 | de5b_send_status | | 1-byte status frame |
| 0x82e09c | de5b_ota_status_cb | | OTA replies |
| 0x82e102 / 0x82e126 / 0x82e1b8 / 0x82e238 / 0x82e300 / 0x82e33c / 0x82e34c | de5b_pkt_timer_* , de5b_rx_activity, de5b_rx_reset, de5b_link_relax | de5b_pkt_timer_restart, cmd6e40_activity_hook, ble_packet_timer_cb, de5b_rx_reset, de5b_pkt_timer_create, fast_connection_request, ble_packet_timer_stop (in address order) | idle timer |
| 0x82e14e | de5b_frame_complete | de5b_rx_complete | CRC + routing |
| 0x82e252 | de5b_rx_fragment | de5b_rx_write | reassembly (u1 adds the receive bound, box under the title) |
| 0x82e38c / 0x82e3ae | crc16_modbus / _update | | CRC |
| 0x82e3d4 / 0x82e3d8 / 0x82e3e6 / 0x82e3fa | ota_chunk_buf_get, ota_reboot_timer_start/_cb, de5b_ota_module_init | 0x82e3e6 = reset_reboot_cb | OTA support |
| 0x82e41c..0x82e696 | de5b_cmd01..07_ota_* | de5b_cmd01_ota_start, de5b_cmd02_ota_init, de5b_ota_data (03, 0x82e4ca), de5b_cmd04_ota_check, de5b_ota_finish (05, 0x82e63c), de5b_cmd07_ota_status | OTA commands |
| 0x82e4a8 / 0x82e6a8 / 0x82e6b2 | ota_progress_percent, ota_state_reset, ota_status_get | | |
| 0x82e720 / 0x82e7a6 | de5b_mailbox_init / _post | | mailbox |
| 0x82e7b8..0x82e92c | de5b_cmd30..34_tp_*, tp_progress_percent | | touch-panel (disabled) |
| 0x82e9c0..0x82eaaa | de5b_cmd60..63_flash_* | | raw flash |
| 0x82eb4c | de5b_cmd12_hourly_activity | de5b_12_activity_raw | |
| 0x82ebe2 | de5b_cmd11_sleep_raw | de5b_11_sleep_raw | |
| 0x82ec26 | de5b_cmd5b_stub_days | | |
| 0x82ecca / 0x82ecde / 0x82edd0 | tlv_put, devinfo_set_field, de5b_cmd5a_devinfo | 0x82ecde = de5b_identity_apply_tlvs, 0x82edd0 = de5b_cmd5a_identity | identity |
| 0x82efca | de5b_cmd27_sleep | de5b_27_sleep | |
| 0x82f0fc | de5b_dispatch | | |
| 0x82f3fa | flash_erase_if_sector_head | rawflash_write | |
| 0x82fb6e / 0x82fb74 / 0x82fd1a / 0x830292 | lzo_ptr_add, lzo_config_check, lzo_init_v2, lzo1x_decompress | | LZO 2.09 |
| 0x830dec / 0x830ea6 | sport_tlv_field, sport_record_to_tlv | | workout TLVs |
| 0x830f14 / 0x831004 | de5b_cmd43_sport_detail, de5b_cmd41_43_sport | | |
| 0x8311b6 / 0x831206 | sport_find_by_time, sport_read_newer | sport_log_find_by_time, sport_log_get_after | workout ring |
| 0x831508 / 0x8315ae / 0x831828 | sleep_merge_sessions, sleep_store_nap, sleep_nap_read_day | sleep_merge, sleep_store_secondary, sleep_get_secondary | naps |
| 0x8318e8 / 0x82770e | activity_sleep_day_reload (+thunk) | activity_restore_today / activity_sleep_day_reload_thunk | boot/day change |
| 0x834308..0x834514 | spo2_* , de5b_cmd2a_spo2 | 0x8344c4 = de5b_2a_spo2 | SpO2 hourly store |
| 0x834df0 / 0x834e2a / 0x834e58 / 0x834f8c | temp_store_slot, temp_count_days, temp_read_day, temp_store_init | temp_hist_write, temp_days_with_data, (same), temp_hist_init | temperature store |
| 0x834fda / 0x834aac | de5b_cmd7b_sub2_echo, de5b_cmd7b_sub1_stub | | `7b` |
| 0x834542 / 0x834832 / 0x834d62 / 0x830902 / 0x829fa8 | stubs for `5f 28 47 4b 5b` | de5b_cmd5f_stub, de5b_cmd28_read_stub, de5b_cmd47_stub, de5b_cmd4b_stub, de5b_cmd5b_day_read_stub | |
| 0x833a28 | tp_capability_get | | always 0 |
| 0x826f16 / 0x826f2a / 0x3ed1a | dfu_mark_image_ready, dfu_verify_and_activate, rom_dfu_set_image_ready | dfu_set_image_ready, dfu_check_and_activate, (same) | OTA activation |
| 0x8308ec / 0x830900 / 0x827c5c / 0x828384 | OTA hook stubs, sys_mode_get | ota_finish_hook_stub, ota_init_hook_stub, ota_mode_hook_stub, sys_mode_get | |
| 0x83de80 | strncmp | | |
| 0x84443c / 0x844c68 | sleep_hr_baseline_set, sleep_nap_in_progress | | |
| 0x82d130 | ble_mtu_payload_get | gap_mtu_payload | |

Partition coverage: all 84 functions the partitioner put in `bulk_de5b` are named. Another 19 DE5B functions that had
been placed in `ble`/`cmd_6e40` are added here (service registration, notify, TX drain, idle timer, `5a` handler and
helpers).

---

## 13. Verification log (adversarial review)

Each claim was re-read in the Ghidra decompilation (`tools/ghidra/out/decomp`) and in the capstone disassembly
(`tools/disasm.py`), and matched against our captures where possible (`tools/de5b_captures.py`).

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | Frame header, CRC-16/MODBUS, table at 0x8456f4 | held | table bytes `0000 c0c1 c181 0140`; loop at 0x82e38c; all 14 ready-made requests recomputed |
| 2 | Reassembly: >= 6 bytes, 0xBC, len <= 0x504, bad len -> status with cmd 02 | held + added | 0x82e274-0x82e2b6. Added: the timer is not started on that path; the append has no bound, so trailing bytes overflow |
| 3 | frame_complete: CRC over `len`, fast-link cmds `01 02 21 31 35 36 61`, drop `10 46` | held | 0x82e14e-0x82e1b6 |
| 4 | Idle timer 1 s, 3 ticks discard, 15 ticks relax | corrected | created at 2000 ms and restarted at 1000 ms; at 15 ticks profile 1 -> 0 and the timer keeps running, otherwise stop -> 2 |
| 5 | TX ring 8 x 182, no full check, "safe 154 bytes" | corrected | rd == wr means empty, so at most 7 chunks per frame (140 bytes at MTU 23); the drain runs in a different, higher-priority task |
| 6 | Dispatcher map (`21-24` status 2, silent set, unknown -> status 0) | held | decompiler of 0x82f0fc |
| 7 | `25` format, days > 6 -> 7, temperature encoding v/10+20, accepted range 20.1..44.9 | held | 0x834eaa (`v-201 < 249`), capture `011e..9e00a09ca7a4` |
| 8 | Recommended `bc250100fe8207` | corrected | can queue 8 frames; recommend `bc2501003f4206` |
| 9 | `27`/`3e` layout, days > 6 -> 6, flag must equal 1, oldest first | held | 0x82efca; capture `0100283700d101...` = 410 min |
| 10 | `2a` (max, min) order, days capped at 2, empty payload when no data | held | `spo2_hour_update` 0x83433a; capture of 98 bytes = 2 blocks |
| 11 | `12`: 289 bytes, status-frame fallback, entry layout | corrected (layout held) | bytes 9-11 are stack garbage, not 0xff (0x831406 writes only 0-8) |
| 12 | Store descriptors (9 rows) | held | hexdump 0x845998..0x845a53; no literal in 0x87a000-0x87afff |
| 13 | Retention 8-16 / 16-32 days | corrected | erase-ahead in 0x8299b8 keeps S-k .. S-1, so 8-15 / 16-31 |
| 14 | Sleep record layout and per-stage totals | held | live record 0x20ce08 offsets in 0x84435c |
| 15 | "Record limited to 40 entries" | removed | no compare with 0x28 in 0x844c80, 0x844d0c or 0x831508 |
| 16 | Nap merge "totals added" | corrected | only total_min and segments are added; deep/light/awake are not |
| 17 | Nap rule "<= 120 min ending 08:00-23:00" | corrected | start: <= 120 min, window 481..1379 and flag; end: < 181 min -> nap (0x840818) |
| 18 | SpO2 invented values (<= 93 -> 93..96; 64 s -> 93..99) and temperature 36.0/36.1 | held | 0x834308, 0x834378, 0x834f0a-0x834f22 |
| 19 | Workout time base +946,656,000 (+3), TLV map, 10-record limit, `43` chunking | held + added | 0x827af0 = `+0x386cd300`; TLV 05 = distance/duration, cadence = steps*60/duration; start time recomputed when the clock was unset |
| 20 | `5a 02`/`5a 04` "change identity and reboot", reply `[02][01]` | corrected | `5a 04` has no reset; `5a 02` resets before its reply is queued |

Totals: 20 checked. 9 held as written, 2 held with additions (rows 2, 19), 8 were corrected (rows 4, 5, 8, 11, 13, 16,
17, 20) and 1 was removed (row 15).

Also added by the review:

- the BLE/qc_app task split and the request-loss race;
- the oversize-length stuck state being cleared only on disconnect;
- trailing-byte overflow;
- the movement-count source;
- the `5b` stack overflow;
- the `ring_erase_all` 4 KB side effect on the sleep stores.
