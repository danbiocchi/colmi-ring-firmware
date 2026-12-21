# 05 - Heart rate, SpO2, HRV, stress and temperature subsystem

**In plain words.** This doc explains how the ring measures heart rate, blood oxygen (SpO2), HRV, stress and
temperature, and how those numbers reach the phone. An optical sensor chip does the light readings, and a small
temperature sensor is read through the same chip. The main finding is that many reported values are not real
measurements. When a reading fails a range check or never arrives, the stock firmware puts a random number in its
place, or reuses an old reading. Automatic SpO2 values are 96-99 whatever the optical signal, or a random 93-99 on timeout. Almost every HRV
and stress value is a random 30-49. Blood pressure and "blood sugar" are not measured at all: they are made up from
HR or SpO2, fixed constants and random numbers. Live heart rate (opcode `1e`) is the most honest heart-rate output,
but it freezes while the chip measures SpO2. The doc ends with advice for an app and ideas for firmware fixes.

Firmware: `RT09CR2_3.00.03_260929.bin` (Colmi R09, Realtek RTL8762E, ARMv6-M).
Address = file offset - 0x50 + 0x826000.

Function and variable names match the Ghidra project (`tools/ghidra/out/functions.csv` and `globals.csv`), so a
G (go to) search in Ghidra (the disassembler and decompiler used for this work) finds them. The input was the chapter CSV
`tools/ghidra/symbols/05-hr_spo2.csv`. Where that CSV used another name, the Ghidra plate comment usually lists it
under `[reconciled ... alternatives: ...]`. Renamed functions show the old name in brackets at first use.

This was static analysis only. Nothing was run or emulated, and no ring was contacted.

Confidence tags used below:

- **[confirmed]**: read directly from the decompiler output and checked in the disassembly
  where it mattered.
- **[likely]**: the code clearly points this way, but some detail (an argument, a unit) is
  inferred.
- **[inferred]**: a reasoned guess from names, constants or usage.

**Verification pass (adversarial review).** 20 main claims were re-checked against four sources:

- the decompiler output;
- the raw disassembly (`tools/disasm.py`);
- the firmware tables (`hr_hexdump.py`);
- the real captures (live and raw streams, our capture database).

Statements that were corrected or added are marked **(verified)** or **(corrected)**. Main corrections:

- The HRV library's synthetic RR is **not** quantised to 40 ms. RR_base = trunc(60000/HR) (5.2).
- The HRV library emits nothing until 60 RR values or 80 s have been collected. So most stress
  and HRV values are the random 30-49 fallback (5.2, 6.6). The stored history confirms this.
- The index used by the SpO2 substitution tables is the **raw slot-1 PPG sample value**, not a
  sample counter. The manual-mode 90/91/92 substitution covers 80-89, not 80-84 (5.3).
- An unpaired SpO2 user bit is left set ("leaked") on several `69 0e` exit paths, so the sensor
  stays on in SpO2 mode (6.1).
- `1e` reports a **stale** bpm while the chip is in SpO2 mode (6.2).
- New: the `a1` notification layouts (confirmed against a capture), the `a1 07/08` temperature
  calibration, `c5` framing, and the meaning of 0x82f52e (6.3, 6.4, 6.1).

---

## 1. Overview [confirmed]

A few terms used throughout:

- **PPG** (photoplethysmography) is the optical pulse signal. An LED shines into the finger and a photodiode
  measures how much light comes back.
- **SpO2** is blood oxygen saturation, in percent.
- **RR interval** is the time between two heartbeats. **HRV** (heart-rate variability) is computed from RR
  intervals. **SDNN** and **RMSSD** are two standard HRV statistics.
- The **VC30F** is the optical sensor chip. It talks to the CPU over I2C (a two-wire chip-to-chip bus) and
  buffers samples in a FIFO (a first-in, first-out queue).
- The **NTC** is a small resistor whose resistance changes with temperature (a thermistor). The ring reads skin
  temperature through it, by way of the VC30F.
- An **opcode** is the first byte of a command frame, for example `69` (manual measurement) or `1e` (live HR).
  Commands and replies travel on **6E40**, the ring's command service ([doc 02](02-cmd-6e40.md)). **DE5B** is
  the ring's bulk data service ([doc 03](03-bulk-de5b.md)).
- **u8 / u16 / s16** are unsigned or signed 8- and 16-bit integers. **LE** and **BE** mean little-endian and
  big-endian byte order.

The subsystem has five layers:

1. **VC30F driver** (Vcare `core30fx_v0.23`, driver name `vc30fx_sc`, I2C address 0x33).
   - Covers register access, LED slots, LED current control, FIFO reading and clock-drift
     correction.
   - Code range is about 0x83504e-0x838720.
2. **HR module**: `hr_module_start` / `hr_module_stop` / `hr_process`.
   - Runs inside the hub task (the firmware task that routes sensor messages), message type 3.
   - Owns a 16-bit **user mask**. Each feature that needs the optical sensor sets its own bit.
   - The chip runs while any bit is set.
   - The mask also picks the chip mode: HR (green LED), SpO2 (two LEDs) or factory.
3. **Algorithm libraries** (all from Vcare):
   - The **HR algorithm**: 0x83f404-0x843786. It uses adaptive motion cancellation from the
     accelerometer and a bank of resonators.
   - The **HRV/stress library** `VC_HRV_16Bit_integration_6.0_addRMSSD`.
   - The **SpO2 library** `spo2_VC30F_S_int_limit_ed01`.
4. **Measurement front ends**:
   - Opcode `69` / `6a` (manual measurements) and `1e` (live HR).
   - `a1` (raw/factory).
   - `c5` (raw streaming flag).
   - Five **automatic background measurements**: HR, SpO2, HRV, stress and temperature. The
     minute scheduler starts them.
5. **Result post-processing**. Most of the values the ring reports go through range checks.
   - When a value fails the check, or no value arrives in time, the firmware **puts a random
     number in its place**. It does not report a failure.
   - BP (blood pressure) and "blood sugar" (69 type 9) are not measured at all. They are made up from HR or
     SpO2, fixed constants and `rand()`.

Data flow:

```
VC30F IRQ -> hub msg type 3 sub 0 -> hr_on_data_ready -> hr_process (direct BL from 0x8359f4; the ops table is never dispatched, doc 13 §3.8)
  mode 0 (HR):   fetch PPG block (slot0) + matching accelerometer samples (LIS3DH-family driver; test ring's chip likely LIS2DW12, doc 06 §2)
                 -> [c5 raw frames if 0x208c4b] -> hr_run_algorithms
                 -> HR / RR / SDNN / RMSSD / stress into ctx 0x208550
                 -> hr_state / hr_bpm, HRV/stress/temperature stores by user bit
                 -> [69 per-sample frames if 69 type 0d/0e]
  mode 1 (SpO2): slot0 + slot1 -> spo2_run_algorithm -> spo2_set_result
  mode 7 (factory a1): hr_process_factory
Front ends poll hr_get_state / hr_get_bpm / stores on their own 500 ms or 1 s timers.
```

Sources for the block: [doc 13 §3.8](13-verification.md)
(ops table), [doc 06 §2](06-accel.md) (accelerometer chip).

---

## 2. HR module core

### 2.1 Hub messages [confirmed]

| Function | Posts | Meaning |
|---|---|---|
| `hr_open(bits)` 0x833f78 | 0x00010003, arg bits | start / add users |
| `hr_close(bits)` 0x833f5e | 0x00020003, arg bits | remove users |
| `hr_post_sensor_irq_msg` 0x83403c | type 9 | sensor interrupt |
| `hr_post_aux_msg` 0x83405c | 0x00010009 | aux |

`hr_hub_msg_handler` 0x833fac dispatches by sub-message:

- sub 0 goes to `hr_on_data_ready` (0x835a00, which calls the driver process op);
- sub 1 goes to start, sub 2 to stop, and sub 3 to a nop.

Type 9 goes to `hr_hub_type9_handler` 0x834006, which only logs unknown subtypes.

### 2.2 User mask `hr_user_mask` (u16 at 0x20c024) [confirmed unless marked]

| Bit | Owner (sets / clears) | Chip mode |
|---|---|---|
| 0x0001 | `69` types 01, 02, 05, 06, 0d (HR, BP, ...) | HR |
| 0x0002 | `wear_check_start` 0x8340ac (2.5 s wear probe; sleep engine via 0x831cc0, doc 06 §6.1) | HR |
| 0x0010 | auto HR (`hr_auto_start` [auto_hr_start] 0x834694, also `auto_hr_start_sleep` 0x834790) | HR |
| 0x0020 | `69` 03 (SpO2) and `69` 0e | **SpO2** |
| 0x0040 | `a1` 01 / 06 / 07 raw/factory | **factory (7)**; also blocks re-config |
| 0x0080 | auto SpO2 (`spo2_auto_start` 0x8343dc) | **SpO2** |
| 0x0100 | HRV (`69` 0a, auto HRV 0x834ccc) | HR |
| 0x0200 | stress (`69` 08, auto stress 0x834b36) | HR |
| 0x0400 | `69` 09 ("blood sugar") | HR |
| 0x0800 | `a1` 04 | **factory (7)** |
| 0x1000 | temperature (`69` 0b, auto temperature 0x834f32) | HR (NTC read in HR mode) |
| 0x2000 | "stress2" consumer in `hr_process`. **No opener was found** [likely dead] | HR |
| 0x4000 | `1e` live HR (`cmd_1e_live_hr` 0x82ae4e) | HR |

Combined masks seen in the code:

- `69` 0c (health check) opens 0x1301 (HR + HRV + stress + temperature).
- 0x1701 is used to close 0d / 0e and friends.
- 0xffff means close all (`hr_auto_abort` [hr_abort_all] 0x8346ee, and `a1` 01/06 before raw mode).

### 2.3 hr_module_start(bits) 0x835a76 [confirmed] (corrected)

```
seq(0x20c118) = 0
if mask == 0:
    if vc_probe_chip_id() fails (ID not 0x25/0x27):    # 0x835a20 sets 0x20c014 = 1
        hr_not_worn = 1; hr_state = 3; return
    if bits & 0xa0:                  cfg = {param 400, mode 1}    # SpO2
    elif bits == 0x40 or bits == 0x800: cfg = {param 200, mode 7} # factory / raw (exact match)
    else:                            cfg = {param 200, mode 0}    # HR
    hralg_reset(); spo2_reset(); vc_sensor_config(&cfg)
    hr_state = 1; hr_bpm = 0; hr_rr = 0          # hr_last_bpm (0x20c030) is NOT cleared
elif mask & 0x40:           return    # raw a1 01/06 owns the chip; `bits` are NOT added to the mask
elif (bits & 0xa0) and !(mask & 0xa0):
    reconfigure to mode 1 (SpO2), param 400; hr_state = 1; 0x20c031 = 0   # hr_bpm NOT cleared
mask |= bits
```

Consequences (verified):

- The only reconfiguration on a running chip is "switch to SpO2". A user that joins while the
  chip is in SpO2 mode (1) or factory mode (7, from `a1 04` / 0x800) gets that mode, not HR.
  - For example, `1e 01` during `a1 04` never produces an HR value.
  - HR users that join during an SpO2 run get the stale `hr_bpm` (see 6.2).
- While 0x40 is set, other users' bits are silently dropped. Their later `hr_close` calls are
  then no-ops.

### 2.4 hr_module_stop(bits) 0x835b2a [confirmed]

```
if chip probe failed: return
mask &= ~bits
if mask == 0:  vc_stop()  (reg 0x7b = 0xa5 then 0x00); clear 0x20c119, hr_manual_flag; hr_state = 0
elif SpO2 bits were removed and remaining users have no 0xa0:
    vc_stop(); clear 0x20c119; if hr_state == 2: hr_state = 1
    reconfigure to mode 0 (HR)      # param stays 400 (not reset to 200)  (verified)
```

`vc_stop` is 0x8370f2. It writes reg 0x7b = 0xa5, then 0x00 (through 0x8386de). (verified)

Two functions stop the chip and clear the state no matter which users remain: `hr_force_stop` 0x835a0e and
`hr_force_stop_b` 0x835b84. `hr_mask_clear` 0x8359bc zeroes the mask and state.

### 2.5 HR module state [confirmed]

| Address | Name | Type | Meaning |
|---|---|---|---|
| 0x20c014 | hr_chip_probe_failed | u8 | 1 if the chip ID check failed |
| 0x20c024 | hr_user_mask | u16 | see 2.2 |
| 0x20c026 | hr_bpm | u8 | latest HR, bpm |
| 0x20c027 | hr_not_worn | u8 | 1 = no signal / not worn (`hr_is_worn` returns !this) |
| 0x20c028 | g_hr_state | u8 | 0 off, 1 measuring, 2 valid result, 3 error / not worn |
| 0x20c02a | hr_rr_ms | u16 | RR interval, ms (synthetic, see 5.2) |
| 0x20c030 | hr_last_bpm | u8 | last valid HR (kept after stop) |
| 0x20c118 | hr_sample_seq | u8 | per-sample counter used in streaming frames |
| 0x20c119 | hr_c119_flag | u8 | cleared on stop, read in `hr_on_data_ready` [role unclear] |
| 0x20c11a | hr_manual_flag | u8 | 1 = manual `69` run, set by `hr_c11a_set` [hr_set_manual_flag] 0x835a08 |

Accessors:

- `hr_get_state` 0x8359a0
- `hr_get_bpm` 0x8359a6: returns hr_bpm if the state is 2, otherwise hr_last_bpm.
- `hr_get_rr` 0x8359b6
- `hr_is_worn` 0x835990

`hr_manual_flag` picks the SpO2 library mode (1 = manual, 2 = background; see 5.3). It also
changes the HR algorithm's option byte (0 vs 0x1a in ctx+0x7) [likely].

---

## 3. VC30F driver

### 3.1 Driver context `hr_drv_ctx` 0x208550 [confirmed]

| Offset | Address | Field |
|---|---|---|
| +0x06 | 0x208556 | running flag (1 after `vc_op_start`) |
| +0x07 | 0x208557 | algorithm option |
| +0x09 | 0x208559 | mode (0 HR, 1 SpO2, 2-6 other, 7/8 factory) |
| +0x0a | 0x20855a | result type of last read (2 = block with PPG ready) |
| +0x0c | 0x20855c | device pointer |
| +0x10 | 0x208560 | ops table pointer (0x845a7c) |
| +0x14 | 0x208564 | HR, bpm (int) |
| +0x18 | 0x208568 | SpO2, % |
| +0x1c | 0x20856c | RMSSD, ms |
| +0x20 | 0x208570 | stress, 0-100 |
| +0x24 | 0x208574 | SDNN, ms |
| +0x28 | 0x208578 | RR, ms (synthetic) |
| +0x34 | 0x208584 | temperature, degC x 10 |

The start config `hr_start_cfg` 0x20854c holds {u16 param 200|400, u8 mode}.

The ops table at 0x845a7c has **11 word slots** (corrected; checked in the raw bytes):

| Slot | Offset | Entry |
|---|---|---|
| 0 | +0x00 | init `vc_sensor_config` 0x83539c |
| 1 | +0x04 | get_id 0x835492 |
| 2 | +0x08 | start 0x8354a2 (control 1) |
| 3 | +0x0c | stop 0x8354b2 (control 0) |
| 4 | +0x10 | suspend 0x8354c2 (control 2) |
| 5 | +0x14 | NULL |
| 6 | +0x18 | 0x8354dc `vc_op_last_read_is_ppg` (returns `hr_drv_ctx+0xa == 2`); defined but unreachable: no code dispatches through this table ([doc 13 §3.8](13-verification.md)) |
| 7 | +0x1c | NULL |
| 8 | +0x20 | LED calibration apply 0x8354d2 |
| 9 | +0x24 | process `hr_process` 0x83557c |
| 10 | +0x28 | read temperature 0x8354ec |

The mode table `vc_mode_table` begins right after it, at 0x845aa8. None of the 11 slots
points to the name string "vc30fx_sc", so the earlier claim that the table references it was
dropped. Where the string is referenced was not re-checked.

### 3.2 Device and config structs [likely; offsets confirmed, some roles inferred]

`vc_dev` lives at 0x20c300 (pointer at 0x20859c) and is 0x540 bytes:

| Offset | Meaning |
|---|---|
| +0x00 | variant: 1 when ID = 0x25 (FIFO 0x80 bytes), 0 when ID = 0x27 (FIFO 0x60 bytes) |
| +0x01 | revision (0x10 or 0x30) |
| +0x08..0x0b | extra-channel enables |
| +0x0e | NTC gain index (into `ntc_gain_table` 0x845a54) |
| +0x0f | extra sample count |
| +0x10, +0x12 | ambient / proximity (PS) values. +0x12 is sent in `c5` frames |
| +0x14 | difference value |
| +0x18, +0x1a | NTC ADC reference / NTC ADC value |
| +0x1c, +0x5c | extra-channel sample arrays |
| +0x9c + n*0x18c | **slot n** (n = 0, 1, 2), see below |

Each slot (0x18c bytes) holds:

| Offset | Meaning |
|---|---|
| +0 | enable |
| +1, +2 | flags |
| +4 | LED current code |
| +5 | gain |
| +6 | u16 current (slot 0: dev+0xa2, fed to the HR algorithm) |
| +0xa | sample count (slot 0: dev+0xa6; slot 1: dev+0x232) |
| +0xc | u16 samples[64] (slot 0: dev+0xa8; slot 1: dev+0x234; slot 2: dev+0x3c0) |

dev+0x3bc is a slot-2 field and is sent in `c5` frames.

`vc_cfg` lives at 0x20c8a4 (pointer at 0x2085a8):

| Offset | Meaning |
|---|---|
| +0 | mode |
| +4 | u16 period |
| +6, +7 | FIFO parameters |
| +8 | flags |
| +0xa, +0xb | FIFO read / write pointers |
| +0x14 | current |
| +0x16 | 10 |
| +0x17 | 9 or 6 |
| +0x18..0x1b | flags |
| +0x1a | data-ready flag |

Other pointers:

- 0x2085a0 points to status 0x20c858.
- 0x2085a4 points to the LED auto-current state 0x20c868.
- 0x2085ac points to {0x20c840, 0x20c84c}.
- 0x20c228 points to the current mode table entry.

Constants set by `vc_sensor_config`: 0x208594 = 32000 (clock base), 0x208596 = 200,
0x208598 = 0xa0.

### 3.3 Sample rate and FIFO set-up (`vc_sensor_config` 0x83539c) [confirmed]

```
Fs = 25 Hz; if mode in (2,4): Fs = 100; if mode == 3: Fs = 50
period = 20000 / Fs           # 20 kHz sensor clock -> 800 at 25 Hz; mode 5 forces 800
FIFO (a,b) = (5,4) @25 Hz, (10,2) @50 Hz, (20,1) @100 Hz;  mode 1 -> 2;  modes 0/5 -> cfg*50/10000;
             modes 7/8 -> 1;  mode 5 -> (5,10)
vc_core_init(ctx, mode, period, a, b)
```

**HR and SpO2 both sample at 25 Hz (40 ms).** The HR algorithm is told the period is 40 ms.
The 25 Hz figure follows from 20000/Fs. The 20 kHz sensor tick is inferred, because nothing in
the captures shows the PPG rate.

**Block size (corrected / likely).** `hr_start_cfg.param` (200 for HR, 400 for SpO2) works as the
processing block period in ms:

- `hr_fetch_accel_samples` reads `param / 40` accelerometer samples per block: 5 in HR mode,
  10 in SpO2 mode.
- If the PPG block holds more samples than that, the last accelerometer sample is repeated for
  the rest of the block. If it holds fewer, the first N are used (the index tables
  0x845a5c / 0x845a66 are the identity).
- `hr_process` drops any block with 41 or more samples. This is a guard, not the usual size.
- The accelerometer samples are the newest ones in the accelerometer ring buffer
  ([doc 06 §2.3](06-accel.md)). Its output rate is 25 Hz (CTRL1 = 0x32;
  CTRL1 data-rate table in ST's LIS2DW12 datasheet DS11811; [doc 06 §2.2](06-accel.md); corrected
  2026-12-05). That is the same 40 ms period this code assumes. In low-power mode every sample is the same frozen
  one (7.2).
- Rates measured on the test ring: not recorded. No capture so far gives the PPG or
  accelerometer sample rate.

### 3.4 Start sequence (`vc_core_init` 0x837066 -> `vc_core_start` 0x836402) [confirmed]

1. Clear `vc_dev`, read the ID (regs 0x00/0x01), and look up the mode in `vc_mode_table`
   0x845aa8. Entries are 12 bytes: {mode, init, process}.
2. reg 0x7b = 0xa5 (halt).
3. `vc_write_timing_regs`: reg 0x4c, regs 0x4d-0x50 (period - 1 as a big-endian u16, plus 2
   bytes), reg 0x52.
4. Call the mode's init function (table below).
5. `vc_led_autocur_defaults`: auto-current parameters 0x15 / 0 / 0x7f / 0.
6. Read regs 0x40-0x57 back. Write reg 0x51 = two nibbles (10 and 9-or-6), the FIFO
   thresholds.
7. reg 0x7b = 0x5a (run).

| Mode | init | process | LED set-up |
|---|---|---|---|
| 0, 2, 3 | 0x836122 | 0x836fbe | slot 0 LED code 0x40 gain 9 (green HR); slot 2 code 0x0b (proximity); extra channels on |
| 1 | 0x836182 | 0x836fbe | slots 0 and 1 both code 0x40 gain 9 (two wavelengths for SpO2) |
| 4 | 0x836216 | 0x836fbe | [inferred] accel/aux mode |
| 5 | 0x836276 | 0x836fbe | slot 2 only (wear/proximity) |
| 6 | 0x8363c4 | 0x836fbe | temperature |
| 7 | 0x8362b0 | 0x836ff8 | LED code 0x7f / 0x0b, slots 0+1, reg 0x4c, reg 0x52 = 0x0e (factory) |
| 8 | 0x83633a | 0x836ff8 | factory variant |
| 10 | 0x8363fe | 0x837062 | [unknown] |

### 3.5 VC30F register map (as used) [confirmed for access; meanings likely]

All access goes through `vc_i2c_read` 0x83504e and `vc_i2c_write` 0x835086. Both take the
mutex at 0x208c9c and use I2C address 0x33.

| Reg | Writer / reader | Use |
|---|---|---|
| 0x00 | `vc_read_id_regs` | chip ID: 0x25 or 0x27 accepted |
| 0x01 | " | revision |
| 0x40+4n | `vc_reg_slot_enable` (bit 7), `vc_reg_slot_ctrl` (bits 6-4, 3-0) | slot n control |
| 0x41+4n..0x43+4n | `vc_reg_led_current` (table 0x845b30, 3-byte entries, index <= 0x15) | LED drive current |
| 0x42 / 0x46 / 0x4a | `vc_reg42_46_4a_write` | per-slot gain/config |
| 0x48 | `vc_reg48_write` | |
| 0x49 bit 7 | `vc_reg49_bit7` | |
| 0x4c | `vc_reg4c_write` | timing/config |
| 0x4d-0x4e | `vc_reg4d_period` | sample period - 1, big-endian u16 (20 kHz ticks) |
| 0x4f-0x50 | `vc_reg4d_50_write` | |
| 0x51 | `vc_reg51_nibbles` | FIFO thresholds (two nibbles) |
| 0x52 | `vc_reg52_irq_enable` | interrupt enables |
| 0x53, 0x54 | `vc_reg53_54_write`; 0x54 bits 7-3 = 5-bit current (`vc_reg54_current5`, variant 1 only) | |
| 0x55 | `vc_reg55_write` | |
| 0x56 / 0x53 | `vc_reg56_53_write` | |
| 0x7b | `vc_reg7b_ctrl` | 0x5a run, 0xa5 halt, 0x00 idle |
| 0xfe | `vc_fifo_distribute` | FIFO read pointer |
| 0xff | `vc_fifo_distribute` | FIFO data (big-endian u16 samples, spread over the enabled slots) |

### 3.6 Run-time behaviour [likely]

- `vc_read_and_process` 0x836aa2 calls `vc_status_irq_read` 0x836ca2.
  - `vc_status_irq_read` reads the status registers and timestamps each read with the
    free-running timer 0x40000130.
  - Then come `vc_preprocess` and the mode's process function.
- **FIFO**:
  - `vc_fifo_distribute` 0x837bdc splits the FIFO data into slots.
  - `vc_slot_overflow` 0x837ee4 keeps overflow bookkeeping.
  - `vc_fifo_error_recover` 0x83783c handles FIFO errors by nudging the LED current by ±1
    and re-syncing (`vc_resync` 0x83745e).
- **LED auto-current**:
  - `vc_led_adjust_a/b/c/d` keep each slot's DC level (the steady, non-pulsing part of the signal) within a
    window by stepping the current code. 0x8378b2 and 0x8378f6 use the PS (proximity) value.
  - `vc_led_current_calibrate` 0x835fee and `vc_led_cal_*` run a binary search on the LED
    current against the ambient/PS reading. The result is saved to `vc_led_cal` 0x208a02
    (16 bytes).
- **Clock drift**: `vc_clock_drift_check` 0x837234 compares how often samples arrive with the
  CPU timer (base 32000) to correct the sensor's clock.
- **Wear detection**:
  - The driver's PS and proximity channel (slot 2), together with the LED adjust logic,
    decide signal versus no signal.
  - At module level, a block whose result type is not 2 gives `hr_not_worn` = 1 and
    `hr_state` = 3. The algorithms are also reset.
  - There is no separate wear threshold in the app code. The front ends treat "state 3 for N
    seconds" as not worn. [likely]

---

## 4. Data processing (`hr_process` 0x83557c) [confirmed]

### 4.1 Mode 0 (HR)

```
n = slot0.count (dev+0xa6); if n >= 41: skip
hr_fetch_accel_samples(n)        # reads param/40 samples via 0x832ea6, >> 5, resampled to n
                                 # (last sample repeated), into 0x20c124/0x20c174/0x20c1c4
if accel present: hr_motion_detect (|dx|+|dy|+|dz| > 39 -> motion flag)
if c5_stream_enable (0x208c4b, set by opcode c5 01):
    for each sample: send c5 frame (layout 7.3)
if result type == 2:
    HR = hr_run_algorithms()      # ctx+0x14
    hr_not_worn = 0; state = 1
    if HR > 0: state = 2; hr_bpm = HR; hr_rr = ctx.RR; hr_last_bpm = HR
    if RMSSD != 0 and mask & 0x100: hrv_value_set(RMSSD & 0xff)
    if stress != 0:
        if mask & 0x200: stress_value_set(stress & 0xff)
        if mask & 0x2000: v = clamp(stress + rand%10 - 5, 1, 100); stress2_store(101 - v, (101-v+9)/10)
    if 69 type is 0d/0e: for each sample send 69 stream frame (layout 7.2)
    if mask & 0x1000: temp_read_ntc(); if T10 > 100:
        T' = T10 < 360 ? (T10 - 280)/8 + 360 : T10 + 10;  T' = max(T', 345)
        temp_set_value(T')
else:
    HR = 0; hr_not_worn = 1; state = 3; hrv_reset(); hralg_reset()
```

The temperature correction maps a raw skin reading of 28.0-36.0 degC to 36.0-37.0 degC. Above 36.0 it
adds 1.0 degC. So the ring reports a "body-like" figure, not skin temperature [confirmed arithmetic; the purpose
is inferred].

### 4.2 Mode 1 (SpO2)

- Uses slot 0 and slot 1 (slot1.count is at dev+0x232).
- `spo2_run_algorithm` 0x835b9a feeds each sample pair to `spo2_process_sample`. The pair is
  slot 1 (first argument) and slot 0. The mode is 1 (manual) or 2 (background).
- If the result is > 90: state = 2 and the result goes to `spo2_set_result` 0x834308.
- In 69 0d/0e mode the 69 stream frames carry slot 1 at bytes 7-8.
- A block without data resets the SpO2 library and sets state 3.

### 4.3 Other modes

- Modes 2-4 only pull accelerometer data.
- Mode 5 runs motion detection.
- Mode 6 reads the NTC and, when `c5` is on, sends one `c5` frame per call. The temperature
  sits in the PPG field and the extra byte is (T10 + 0x38) & 0xff.
- Mode 7 calls `hr_process_factory` 0x835516 (corrected):
  - At most once every 190 ms (by `rtc_now_ms` 0x827acc) it runs two min/max trackers
    (0x8341dc). Each tracker takes 10-sample means and rejects steps larger than its limit:
    - Tracker B (0x20c078) on dev+0x12 (u16, ambient/PS), step limit 20. When user 0x40 is set,
      `a1_cal_ps_update` 0x83416a stores min/max/|diff| into 0x2089de / 0x2089e0 / 0x2089e2,
      but only if |diff| > 100.
    - Tracker A (0x20c040) on the **low byte** of dev+0x3bc (the slot-2 field, 0-255), step
      limit 8. When user 0x40 is set, `a1_cal_s2_update` 0x834128 stores min/max/|diff| into
      0x2089e8 / 0x2089ec / 0x2089f0, but only if |diff| > 40.
    - (The earlier text had the two store functions and their sources the other way round, and
      called the second source "PPG". It is the slot-2 field, not slot-0 PPG.)
  - It reads the NTC and stores the **raw (uncorrected) temperature x10** in 0x20c01e
    (`hr_temp_raw_set` 0x83423c). This is not a counter. `a1 05` frames report it (6.3).

### 4.4 Temperature (NTC through the VC30F) [confirmed]

`temp_read_ntc` 0x835362 and `ntc_to_celsius_x10` 0x835bf6:

```
ratio = (dev[0x18] * 200) / (dev[0x1a] * ntc_gain_table[dev[0xe]])   # __aeabi_fdiv(a*200, b*gain) in 0x835362; gain table 0,2,4,8,12,16,20,24
R     = ratio / 10   (resistance relative to 10 k; 0x835bf6 divides by 10.0f)
T     = 1 / ( ln(R) / 3380 + 1/298.15 ) - 273.15                       # NTC, B = 3380, R25 = 10 k
ctx.temp_x10 = T * 10
```

(Corrected: the ratio was printed upside down.) Reference for the conversion, the body
remap and the inverse table: [doc 08 §7.1-7.2](08-power.md).

The stored byte comes from `temp_set_value(v)`: byte = v - 200 when 201 <= v <= 449, so **degC =
byte / 10 + 20**.

---

## 5. Algorithms

### 5.1 HR algorithm (0x83f404 reset, 0x83f508 per sample, body 0x83f5bc) [likely]

The library uses Q8 fixed point (integers scaled by 256 to hold fractions). It takes its input from
`hr_run_algorithms` 0x83526c. For each sample it receives `{accX, accY, accZ, ppg_slot0, led_current(dev+0xa2)}`,
with a period of 40 ms. Its option byte is 0 or 0x1a.

Every 25 samples (1 s) it runs a block:

1. `hralg_jump_comp` 0x841fe8: removes DC steps caused by LED current changes.
2. `hralg_input_filters` 0x841cf4: band filtering on 5 channels (PPG plus 3 accelerometer
   axes plus magnitude).
3. `hralg_accel_saturation` 0x8436d0: if any axis exceeds 0x7ff, output is held for 75
   samples (3 s).
4. `hralg_nlms_motion_cancel` 0x8419c8: an NLMS (normalised least mean squares) adaptive filter with 10 taps
   per accelerometer axis. It removes the motion part from the PPG.
5. `hralg_agc` / envelopes (0x84137c, 0x841358, 0x8412f4, 0x84207c, 0x843504).
6. `hralg_resonator_bank` 0x8413f4: **12 resonators**.
   - Their starting periods are in table 0x846974 (Q8 samples, 7343 .. 1805, about 52-213 bpm in about
     14.6 bpm steps).
   - The coefficients are in 0x846854 / 0x846884.
   - The period limits are in 0x8468b4 / 0x8468e4 / 0x846914 / 0x846944.
7. `hralg_candidate_weight` 0x841940, then `hralg_select_best` 0x841708 (best bin, with
   continuity), then `hralg_harmonic_merge` 0x843564 (folds harmonics together and gives a
   confidence).
8. `hralg_tracker` 0x842c14: a state machine with a 10-entry HR history ring (`hrhist_*`
   0x840cb0-0x840e00; values capped at 220 bpm Q8, with mean and variance).
   `hralg_history_check` 0x8420ec runs a consistency check against tables 0x8467d4 /
   0x846804.

Verified details:

- The 12 periods in 0x846974 are 7343, 5742, 4714, 3998, 3471, 3067, 2747, 2487, 2273, 2092, 1938 and 1805.
- As Q8 samples at 25 Hz they give 52.3, 66.9, 81.5, 96.1, 110.6, 125.2, 139.8, 154.4, 168.9, 183.5, 198.1 and
  212.7 bpm.
- `hr_run_algorithms` calls the HR library with period 0x28 = 40 and the option byte ctx+0x7.
- The HRV library is called once per sample.
- The inner stages 1-8 were not re-verified.

`hralg_get_result` 0x840000 returns (verified):

- bpm = (0x2086d4 + 128) >> 8
- quality = 0x208678 × 100 / 256
- stillness flag = 0x2086f0

`hr_run_algorithms` then:

- calls the HRV library (5.2);
- returns bpm, or -1, which resets the HR algorithm.

Accuracy notes:

- The resonator bank only covers about 52-213 bpm, and the grid is coarse (about 14.6 bpm per
  resonator). Values between the grid points come from the tracker.
- The quality value is computed but never used to reject a result. The front ends use their
  own fixed ranges instead (section 6).

### 5.2 HRV / stress library `VC_HRV_16Bit_integration_6.0_addRMSSD` (0x8401ec) [confirmed]

**There is no beat detection. The RR intervals are synthetic.**

```
called once per PPG sample (25 Hz) by hr_run_algorithms, with mode 3
input: HR (ctx+0x14, from the previous block), ppg = slot-0 sample value,
       accel (zeroed: 0x20d030..38 = 0 before hrv_motion_filter)
stillness check always passes after 40 samples (motion input is zero)
RR_base = (int)(60000.0 / HR / 40.0 * 40.0)      # = trunc(60000/HR) ms  (corrected, see below)
RR      = RR_base + (ppg % 6) * 10 - 30 + hrv_rr_jitter_table[ppg % 50]   # table: 50 ints within +/-52
next "beat" after (RR_base + 10) / 40 samples    # integer division; uses RR_base, not RR
store RR while (samples < 2000 and count < 60)   # samples count only once HR >= 1
when 60 RR values or 2000 samples (80 s) are reached, compute on every later sample:
if count < 46: status 4 (not ready), outputs 0
else:
    SDNN  = hrv_sdnn(RR[])   # std-dev with 3-sigma trimming; halved while > 150
    RMSSD = hrv_rmssd(RR[])
    stress = hrv_stress_from_sdnn(SDNN):
        SDNN <= 100: 100 - SDNN - (SDNN > 40 ? SDNN % 8 + 5 : 0)
        SDNN  > 100: SDNN % 10 + SDNN % 8
output 0x20d03c = {status 0..4, RR, SDNN, stress, RMSSD}  -> ctx +0x28, +0x24, +0x20, +0x1c
```

**Correction (confirmed in disassembly at 0x8402dc-0x8402f4 and 0x840318-0x84033a):** the
"/40 then x40" is done in double precision.

- The code calls `__aeabi_ddiv` 0x83e540 twice, then `__aeabi_dmul` 0x83ea94, and only then `d2iz` 0x83e988.
- The helpers were identified from the NTC routine, which divides by 3380.0 with 0x83e540, and from 0x83ea94's
  add-exponents structure.
- So **RR_base is trunc(60000/HR), not a multiple of 40 ms**. Only the timing of the synthetic beats is quantised
  to whole 40 ms samples.
- The stress formula also takes the absolute value at the end (verified).

The "HRV" (RMSSD) and "stress" values come from the low bits of the raw PPG sample and a fixed
table, scaled around the HR. They do not measure heart-rate variability.

**Timing consequence (corrected / likely):**

- Nothing is output until 60 synthetic RR values exist (60 beats at the current HR) or 80 s of
  valid HR have passed. Collection starts only once HR is valid, which the `1e` capture shows
  takes about 16 s.
- Auto stress reads its value at 51 s. Reaching 60 beats in about 35 s needs HR above about
  100 bpm. So at rest the value is still 0 and the firmware substitutes rand 30-49 (6.6).
- Auto HRV waits until 60 s (needs HR above about 80 bpm). `69 08` reads at 25.5-30 s.
- **In practice almost every HRV and stress value is the random 30-49 fallback.** The stored
  history agrees. For this firmware build, our capture database holds 13/13 HRV values in
  31-49 and 18/21 stress values in 30-49. The other three, 51, 60 and 64, are the only computed
  ones.

### 5.3 SpO2 library `spo2_VC30F_S_int_limit_ed01` (0x83ab4c reset, 0x83aca0 per sample) [likely]

- 250-sample windows (10 s at 25 Hz), with 1-second DC means. The buffers are 31-int vectors
  at 0x20dc60 / 0x20dd0c / 0x20ddd8 / 0x20de88.
- There are FIR (finite impulse response) filters with tables 0x846e40 / 0x846dc4, window quality checks
  (0x83d4c8, 0x83d5c8), a peak tracker 0x83d744 and the ratio step 0x83d25c.
- R is in Q9 (integers scaled by 512). The curve:
  `SpO2 = (7160*R*R/512 + 30525*R + 0x2580789) / 512 / 512`,
  roughly `150 + 59.6 r + 14 r^2` with r = R/512. The sign of R is not established.
- Smoothing gain is 0x1c5 / 2048.
- **Output cadence (verified):** a value is produced only on every 25th sample. That is once per
  second, when the 1-second DC accumulator 0x20df14 reaches 25. Every other call returns -1,
  which `spo2_run_algorithm` ignores. A ratio needs a full 250-sample window (about 10 s) and at
  least 10 s of history (0x20df08 >= 10).
- **Smoothing target substitution (corrected).** The curve result C goes into a smoother
  (0x20de84, Q9, gain 0x1c5/2048 per second). Before smoothing:

| Curve result C | Smoothing target |
|---|---|
| 95.0 or more | C |
| 93.0-94.99 | always [96, 95, 94][p % 3] |
| 92.0-92.99 | C |
| below 92.0 | [96, 95, 94][p % 3] for the first 5 consecutive seconds, then C |

- **Output substitution tables, applied inside the library** [confirmed in disassembly
  0x83af32-0x83af5a and table bytes]:

| Condition (on the smoothed value) | Output |
|---|---|
| >= 99.0 | [97, 98, 99][p % 3] (0x83b124) |
| integer part == 95 | [96, 97, 96, 97, 97, 97][p % 6] (0x83b130) |
| **mode 2 (background), any computed result** | **[99, 98, 97, 96][p % 4]** (0x846db4) |
| no valid ratio seen yet (0x20df0c == 0) after 16 s, or a result <= 0 after 16 s | [99, 98, 97, 96][p % 4] |
| manual (mode 1) and 90.0-95.99 | +3 in Q9, that is +0.006 %: in effect a no-op (probably meant +3 %) |
| manual (mode 1) and **80.0-89.99** (corrected; it was given as 80-84) | [90, 91, 92][p % 3] (0x83b154) |

  **p is the raw slot-1 PPG sample value** passed as the first argument (corrected; it was
  described as a sample counter). The pick is therefore pseudo-random, not a fixed cycle.
- Then `spo2_set_result` 0x834308 replaces values below 94 (that is, <= 93) with rand%4 + 93
  and clamps at 100. It stores the result in 0x20c0b0. `hr_process` calls it only for results
  above 90.

So **every automatic (background) SpO2 value is one of 96-99, picked by the raw sample value**,
whatever the optical signal.

- The auto front end stops at the first stored value, after about 10-16 s.
- The stored history agrees: for this firmware build, all 16 spo2_max and spo2_min values in our capture database
  are in 96-99.
- Manual readings can show at least 90, and are pushed to 93 or above before storage.

### 5.4 Synthetic BP (`bp_estimate_calc` 0x834982) [confirmed]

```
bp_base_calc 0x83485e(HR, age = 25 fixed):
  first call (or age changed):
    base = bp_base_table 0x845a18[ bracket(25) via 0x845a04 ] + rand%21 + 100     # -> 0x20c0e0
    x    = (int)(base +/- 0.45 * |HR - 65|)      # sign follows HR vs 65
    sys0 = (base + x) / 2                         # = base + ~0.225*(HR-65)  -> 0x20c0e4
  later calls: sys0 = prev +/- (int)(0.45*|HR - prevHR|) +/- rand%5,
               state 0x20c0e4 = (0x20c0e0 + new + prev) / 3
sys = sys0;  sys > 139 -> 140 - rand%5 (136..140);  sys < 91 -> 90 + rand%5 (90..94)
dia = (sys - 90)*25/50 + rand%8 + 59;  dia > 89 -> 90 - rand%5;  dia < 61 -> 60 + rand%5
-> 0x20c0dc (sys), 0x20c0dd (dia)
```

(Corrected: the earlier summary added 0.45 x (HR - 65) directly. The firmware averages it with
the base, which halves the HR slope. It also drifts from the previous value on later calls.)

### 5.5 "Blood sugar" (69 type 9, `blood_sugar_calc` 0x834d64) [likely]

- **The input x is the stored SpO2 byte 0x20c0b0 (verified).** `69 09` opens user 0x400, which
  runs the chip in **HR mode**, so no SpO2 is measured during the run. x is whatever the last
  SpO2 measurement left behind, and 0 is raised to 93.
- base 0x20c105 = (100 - max(x, 93)) × 10 + 70. It is computed only while 0x20c104 == 0.
- Then 0x20c104 = ((base - 70) % 70) / 40 × (profile byte 0x208b5e - 20) + rand%10. These are
  float operations. The order of the helper calls is likely but was not traced in full.

No sensor input is involved apart from that stale SpO2 value.

---

## 6. Front ends and state machines

### 6.1 Opcode 69 / 6a (manual measurement) [confirmed]

- **Handlers**: `cmd_69_measure_start` 0x82b2a8 and `cmd_6a_measure_stop` 0x82b13c.
- **Timer**: `m_heart_rate_timer_id`, 500 ms (`measure69_timer_create` 0x82a742).
  - The callback 0x82a726 calls `measure69_type6_tick` 0x82a51c for type 6.
  - For every other type it calls `measure69_result_tick` 0x82a0d6.
- **Globals**:

| Address | Meaning |
|---|---|
| 0x209d3b | type |
| 0x209d3c | sub |
| 0x209d3e | duration |
| 0x209d40 | ticks (500 ms) |
| 0x209d36 | BP flag |
| 0x209d44 | timer |
| 0x209d50 | float HR (type 6) |

**Start (69 t ...):**

```
if charging: reply 69 t 01   (type 6: 69 06 02)
if a1 calibration missing (0x2089e2 == 0 or 0x2089f0 == 0): reply 69 t 02
hr_c11a_set(1); hr_open(bits for type); start 500 ms timer; ticks = 0
```

**Tick (types other than 6):**

```
ticks++                                   # in the timer callback 0x82a726
if ticks > 6 (from 3.5 s) and (not worn OR charging): send 69 t 01, close the type's users, stop
if type is 0d/0e: if ticks >= duration*2: close (0e: 0x20, 0d: 0x1701); 0x82f52e(0, 6000);
                  stop timer; type = 1 (not 0); return
if 1 <= ticks <= 50: send 69 t 00 00 .. with RR (hr_rr_ms) in bytes 6-7   # progress frame
if 51 <= ticks <= 60: if state != 2: no frame; else send a result frame, on EVERY tick:
    byte 3 = value, bytes 6-7 = RR
    HR types: hr_get_bpm outside 40..220 -> rand%4 + 95 (95..98)
    type 03 (SpO2): byte 4 = 1; value 0x20c0b0; 0 -> rand 95..98
    type 09: value = blood_sugar (5.5); 0 -> rand 95..98
    type 0a (HRV): nonzero and outside 30..50 -> rand 30..49; 0 is sent as 0
    type 08 (stress): outside 20..65 (0 included) -> rand 30..49
    type 0b (temperature byte): < 150 -> 160..169 (36.0-36.9 degC); 0 is sent as is
    type 0c: byte3 HR, byte4 HRV, byte5 stress, byte8 temperature, bytes 9-10 BP
    types 02/05: bytes 4-5 BP from bp_estimate_calc (first time), then 0x83483c
ticks >= 61:
    type 0a: send an HRV frame each tick until HRV != 0; from tick 121 (60.5 s), 0 -> rand 30..49
    type 0c: same, until both HRV and stress are nonzero; forced random at tick 121
    others: close (03: 0x20, else 0x1701), stop timer, type = 0
```

Corrections (verified):

- The wear and charging check starts at tick 7 (3.5 s), not tick 6.
- A result frame goes out every 500 ms while the state is 2 during ticks 51-60, so the app can get up to 10 result
  frames.
- `69 0c` behaves like `69 0a` after 30 s.
- The `0d`/`0e` duration is a **u16 LE in seconds at bytes 2-3** (byte 2 doubles as the "sub" byte), with a minimum
  of 10.

**`0d`/`0e` are a raw stream, not a measurement.** [Doc 02 §5.3](02-cmd-6e40.md)
numbers these types in decimal (13/14).

- Their 500 ms timer above sends no progress or value frames (only `69 t 01` for not worn or charging).
- The data comes from `hr_process` instead: one 16-byte `69 0d`/`69 0e` frame per PPG sample, about 25 frames/s
  (layout and rate in 7.2; `hr_process` 0x83557c -> `hr69_send_sample_frame` 0x82c84c).
- These types never give a result value.

**`0x82f52e(0, 6000)` (resolved):** this is `ble_conn_param_set_mode` ([doc 07 §8.4](07-ble.md),
summary in [doc 08 §8.3](08-power.md)). It requests Bluetooth connection profile 0 (interval 25-50 ms,
latency 4) and reverts after 6 s. At the start of `0d`/`0e`, 0x82e33c stops the DE5B packet timer and requests
profile 0 as well.

**User-bit leaks (confirmed bugs).** Several exit paths close a user bit that was never opened,
and leave the one that was opened:

| Situation | Bits closed | Bit left set |
|---|---|---|
| `69 0e` ends by "not worn" | 0x1 | 0x20 (SpO2) |
| `6a 0e` | 0x1701, then 0x1 | 0x20 (SpO2) |
| a new `69` arrives while `0e` runs | 0x1 | 0x20 (SpO2) |
| a new `69` arrives while `0c` runs | 0x1 | 0x1300 |

A leaked 0x20 keeps the VC30F running in SpO2 mode, with both LEDs on, until something closes
0x20. That can be `69 03` finishing, `6a 03`, or `hr_auto_abort`. `6a 03` closes 0x1701 and then
0x20, so it also cleans up after `0e`.

**Type 6** reports `HR + rand%3 - 1` every tick.

**6a t:**

- If fewer than 60 ticks: close the user and stop the timer.
- If fewer than 50 ticks: type = 0 and there is no reply.
- Otherwise reply `6a t 00 value` (type 0c sends several values).

### 6.2 Opcode 1e (live HR) [confirmed]

- **Handler**: `cmd_1e_live_hr` 0x82ae4e. Byte 1 is the sub-command.
  - **01 start**: if idle, countdown = 60, `hr_open(0x4000)`, 1 s timer 0x209d48.
  - **02 stop**: countdown = 0, `hr_close(0x4000)`, delete the timer.
  - **03 keep-alive**: if running, countdown = 60.
- **Tick**: `live_hr_tick` 0x82ae10, every 1 s.
  - Sends `1e <bpm>` with the checksum in byte 15.
  - bpm = `hr_get_bpm()` if the state is 2, else 0.
  - When the countdown reaches 1 it stops the timer and calls `hr_close(0x4000)`.
- **Live HR does not go through the 40-220 random substitution.** A 0 means "no valid value
  yet". It is the most honest HR output on the ring.
- Details (verified in the disassembly):
  - The countdown is the u8 at 0x208c50.
  - `1e 01` while a session is already running does nothing. It does not reset the countdown.
  - On the tick where the countdown reaches 1, no frame is sent.
- **Capture check (confirmed):** `20261201-185519-live1.jsonl` (a capture made with an earlier version of
  colmi-ring-tools) shows this sequence:
  - `1e 01`;
  - `1e 00 .. 1e` once a second for about 16 s;
  - then `1e 51 .. 6f` (81 bpm) and onwards.

  A keep-alive `1e 03` every 20 s kept the session running, and `1e 02` stopped it. The checksum is the byte sum.
- **Caveat (new, confirmed from code):** `hr_process` mode 1 (SpO2) sets state 2 whenever the
  SpO2 result is above 90, but it never updates `hr_bpm`.
  - While the chip is in SpO2 mode (auto SpO2 at minute 32, `69 03`, `69 0e`, or a leaked 0x20 bit), `1e` keeps
    reporting the **last HR-mode bpm, frozen**. If the SpO2 run started from idle it reports 0 (`hr_bpm` is
    cleared only on a cold start).
  - Any auto-HR measurement that overlaps an SpO2 run reads the same stale or 0 value, and 0 is then replaced by
    rand 40-49.
  - Joining users do not switch the chip back to HR mode (2.3).
  - Under `a1 04` (mode 7) the state stays 1, so `1e` sends 0.
  - An app should treat a run of identical `1e` values as suspect.

### 6.3 Opcode a1 (raw / factory) [confirmed]

Handler `cmd_a1_raw_sensor` 0x828104. It uses a 1 s stream timer 0x209cc4 (tick `raw_stream_tick`
0x827e46). The state 0x209cb5 holds the sub that started it (1, 4, 6 or 0). (verified, extended)

| Sub | Action |
|---|---|
| any, while charging | reply `a1 ff`, state = 0 |
| 01 | *(corrected, [doc 13 §2.3](13-verification.md))* **First a full wipe** (off the charger): `user_cfg_invalidate`, `history_erase_all`, `activity_sleep_erase_all`, `sport_log_reset`, `time_clear`. All health history, the sport log and the saved clock are lost, and user settings return to defaults at the next boot. Then: back up the calibration triplets (0x2089de.. into 0x209ccc.., 0x2089e8.. into 0x209cd4..), **zero them**, clear trackers (0x8341b4), close all (0xffff), open 0x40 (factory mode 7); also `stub_83ab48(100, 10000)` (empty). **Never send from the app.** |
| 06 | the same calibration session as 01 **without the wipe** (and without the empty stub calls) |
| 02 | restore any triplet that is still zero from the backup, close 0x40, stop the timer |
| 04 | close all (0xffff), open 0x800 (factory mode 7), state = 4, 0x209cb4 = 1 |
| 05 | close 0x800, 0x209cb4 = 0, state = 0, stop the timer |
| 07 | **temperature calibration**: target T x10 = u16 LE at bytes 2-3 -> 0x208a16; open 0x40 and start the timer if idle; clear 0x208a18 and the raw temperature |
| 08 | close 0x40, stop the timer; reply `a1 08 <offset BE16> <target BE16>` (0x208a18, 0x208a16) |

**Stream notifications (confirmed: decompiled from 0x827e46, and every field matches
`20261201-201133-raw1.jsonl`).** Each second the ring sends four frames. All values are
u16 **big-endian**, and byte 15 is the checksum.

| Frame | Bytes 2-3 | 4-5 | 6-7 | 8-9 | 10 |
|---|---|---|---|---|---|
| `a1 01` | last low byte of dev+0x3bc (slot-2 field, 0-255; 0x20c06c) | cal min 0x2089e8 | cal max 0x2089ec | cal diff 0x2089f0 | diff != 0 |
| `a1 02` | last dev+0x12 (ambient/PS, u16; 0x20c0a4) | cal min 0x2089de | cal max 0x2089e0 | cal diff 0x2089e2 | diff != 0 (forced 0 in state 4) |
| `a1 03` | accel axis 0 (s16, raw, **not** >> 5) | axis 1 | axis 2 | 0 | 0 |
| `a1 05` | raw NTC temperature x10 (0x20c01e, uncorrected) | 0 | 0 | 0 | value != 0 |

Capture example (`a1 04` session):

- `a1 01 0088 00e0 0067 0079 01` and `a1 02 3624 3635 3587 00ae 00`.
- `a1 03 f344 1d34 fdf8` is about (-102, 234, -16) after >> 5, so |a| is about 256. 1 g is about
  8192 raw, or 256 after >> 5. This is likely a ±4 g left-justified scale.
- `a1 05 00e7 .. 01` reads 23.1 °C, rising to 28.2 °C over 35 s as the ring warms on the finger.
- The `a1 03` axis order is the same as in the `c5` and `69 0d` frames. Doc 02's community
  "Y, Z, X with 12-bit nibble packing" description does not match this build.

**Session end (verified):**

- Charging ends any session.
- In state 4 (`a1 04`) the tick returns early and never ends by itself, so only `a1 05` stops
  it.
- In states 1 and 6 the session ends itself as soon as both calibration triplets are nonzero
  again. It then closes 0x40, stops the timer and saves (0x829798).
- Otherwise the session ends after 120 ticks, restoring the backup.
- For `a1 07`: once the temperature has been read for 2 ticks, offset 0x208a18 = target - raw
  T x10, and the result is saved.

**The temperature offset 0x208a18 is not read anywhere outside the `a1` code** (searched the
whole decompilation). It is not applied to reported temperatures in this build [likely; access
through a pointer is not excluded].

While bit 0x40 is set, `hr_module_start` drops other users (2.3). So a raw `a1 01` / `a1 06`
session blocks normal HR and SpO2 until it ends. Under `a1 04` (0x800), other users are
registered, but the chip stays in factory mode 7, so they get no HR or SpO2 values until
`a1 05`.

### 6.4 Opcode c5 (raw stream flag) [confirmed]

- `c5 01` sets 0x208c4b. While the chip is in HR mode (or mode 6), **every PPG sample (25
  Hz)** then produces one `c5` notification (layout 7.3).
- It does not start the sensor by itself. The app must also start a measurement, for example
  `1e 01` or `69 01`.
- Any `c5` value other than `01` clears the flag (verified in stage-1 dispatch 0x82b8a4). The
  flag is plain RAM, so a reboot clears it. Whether a disconnect clears it was not found.
- **Framing (resolved):** the generic sender 0x82a76a (`mem_read_stream`, shared with `c0`)
  splits a payload into chunks of up to 14 bytes. The 11-byte `c5` payload therefore always fits
  in **one** 16-byte 6E40 notification: `c5 <payload 0..10> 00 00 00 <sum of bytes 0-14>`.
  That is 25 notifications per second per running HR measurement.

### 6.5 Wear check [confirmed]

- `wear_check_start(ptrs)` 0x8340ac opens user 0x2 and arms a 2.5 s timer 0x20c034.
- `wear_check_done` 0x834078 writes `hr_is_worn()` to the caller's pointers (0x20c038 /
  0x20c03c) and closes 0x2.
- Callers:
  - `wear_check_request` 0x831cc0, from the sleep engine (`sleep_minute_tick` 0x844454,
    `sleep_state_monitor` 0x844858; [doc 06 §6.1](06-accel.md)).
  - The sleep states read the result through `gesture_wear_check` 0x844bec (Ghidra name;
    alternative `sleep_hr_result_ready`), which calls `is_worn` [wear_is_worn_thunk] 0x831cca. It
    does not start a check itself. (Corrected: these callers are the sleep engine, not
    gesture or screen code.)

### 6.6 Automatic measurements [confirmed]

The minute scheduler `minute_scheduler` 0x8271b2 (another subsystem, [doc 04 §6](04-storage.md))
runs once per minute. It acts only when 0x208c4a == 1 and 0x208c48 == 3. In the table, t is the seconds counter
0x208be8 and m = (t / 60) % 60:

| Measurement | When | Enable (0x208ab1 bit) | Config opcode |
|---|---|---|---|
| auto HR `hr_auto_start` 0x834694 | t % (interval × 60) == 0; interval = 0x208ab0 minutes, default 30 | bit 0 | 16 |
| auto SpO2 `spo2_auto_start` 0x8343dc | m == 32 (once per hour) | bit 1 | 2c |
| auto HRV `hrv_auto_start` [auto_hrv_start] 0x834ccc | m == 0 (once per hour) | bit 3 | 38 |
| auto stress `stress_auto_start` [auto_stress_start] 0x834b36 | m % 30 == 0 | bit 2 | 36 |
| auto temperature `meas_temp_start` 0x834f32 | m % 30 == 0 | bit 4 | 3a |

Each starter also checks:

- its enable bit;
- 0x208c4a == 1 and 0x208c48 == 3;
- sleep-state byte 0x20bd48 != 1 (meaning below);
- not charging;
- not already running.

**The sleep-state byte.** `sleep_state_cached` 0x20BD48 is a once-a-minute copy of
the sleep-engine state 0x20CDCC ([doc 06 §6.3](06-accel.md);
[doc 13 §3.1](13-verification.md)).
It lags by up to 1 min. Values:

- 0 = monitor (awake).
- **1 = LOCKOUT**: off the finger for 2+ min, or activity < 2/min for more than 150 min (or a sleep
  onset rejected after 86+ still minutes). All automatic HR, SpO2, stress, HRV and temperature
  starts are skipped. Moving the ring (activity > 4 in a minute) starts a wear check, and a worn
  result re-arms them.
- 2-4 = asleep (light / deep / REM segment).
- 5 = wake candidate.

"Skipped while the byte is 1" means skipped in LOCKOUT, not during sleep. In the auto-HR fallback
below, "byte ≠ 0" normally means asleep or wake candidate.

Each measurement uses its own 1 s timer and HR user bit. Several can run at once on the same chip (for
example at minute 0).

| Measurement | User | Tick | Behaviour | Store |
|---|---|---|---|---|
| HR | 0x10 | 0x8345f8 | ticks 4-14: stops (nothing stored) on the first not-worn tick; from tick 15 waits for state 2 up to tick 50, then reads `hr_get_bpm()` (see below) | `hr_hist_write` [hr_sample_store] 0x834558 keeps only 10-190, 5-min slot = (t % 86400) / 300, record 0x8459f8, push `73 01` |
| SpO2 | 0x80 | 0x834378 | ticks 3-14: not worn -> stop; stores the first value `spo2_set_result` leaves in 0x20c0b0 (in practice 96-99 after about 10-16 s); at tick 65 with none -> `spo2_set_result(rand%7 + 93)`, so 93-99 (93 becomes 93-96) | hourly max/min 0x20c0c4 / 0x20c0c5, push `73 03`, store 0x8459ec |
| stress | 0x200 | 0x834aca | ticks 4-50: not worn -> stop, worn -> keep waiting; at tick 51: 0 -> rand 30-49 (stored next tick); outside 20-65 -> rand 30-49 | 30-min slot, store 0x845a30, push `73 2c` |
| HRV | 0x100 | 0x834c54 | ticks 4-50 as stress; from tick 51: nonzero outside 30-50 -> rand 30-49; still 0 at tick 60 -> rand 30-49 | slot, store 0x845a3c, push `73 2b` |
| temperature | 0x1000 | 0x834ec8 | ticks 4-9: not worn -> stop; no value by tick 50 -> 360 or 361 (36.0 / 36.1 degC) | 30-min slot, store 0x845a48, push `73 27` |

**Auto-HR result logic (corrected, verified in 0x8345f8):**

```
v = hr_get_bpm()        # if state != 2 at tick 50 this is hr_last_bpm: the last valid HR from
                        # ANY earlier measurement (possibly hours old), or 0 if there never was one
if sleep_state (0x20bd48) == 0:            # sleep engine in monitor state (awake); 1 = lockout, 2-5 = asleep/wake candidate
    if v < 40: v = 40 + rand%10
    elif v > 120 and 0x831788() < 30 and sport_state (0x20bc64) != 2: v = 95 + rand%10
else if v > 69 and retry flag 0x20c0c9 == 0:
    retry flag = 1; tick = 4; continue      # one retry when not in state 0
if store flag 0x20c0c8: hr_hist_write(start_time 0x20c0d4, v)
stop (0x8347ec: close 0x10, delete timer 0x20c0cc, store flag = 0)
```

So a failed auto-HR measurement stores either a stale earlier HR or a random 40-49. It never
stores "no value". In the stored history for this build, 31 of 175 HR samples fall in 95-103,
which fits the high fallback (inferred: it is not possible to say which individual ones are
fallbacks).

`auto_hr_start_sleep` 0x834790 is a second auto-HR entry (corrected):

- It is called from 0x84453c and 0x844c24 (sleep engine: `sleep_state_wake_candidate`,
  `sleep_hr_request_5min`; corrected).
- It shares the same timer 0x20c0cc and tick function, and runs only when that timer is idle.
- It does **not** set the store flag 0x20c0c8 or reset the retry flag, so its result is never
  stored. It only runs the sensor (and refreshes `hr_last_bpm`).

`hr_hist_read_day` [hr_day_record_get] 0x834596 sets stored values outside 40-220 to 0 when they
are read back.

---

## 7. Byte layouts

### 7.1 69 progress / result frames [confirmed from doc 02 plus code]

- Progress: `69 t 00 00 .. RR_lo RR_hi ..` with RR in bytes 6-7 (ms, synthetic).
- Error: `69 t 01` (not worn / busy) or `69 t 02` (a1 calibration missing).
- Result frames: [02 §5.3](02-cmd-6e40.md) and 6.1 above. The community description in
  the protocol notes (not published) predates this analysis and its error codes differ
  (`69 t 02` = a1 calibration missing, not "temporary").

### 7.2 69 per-sample stream frame (types 0d / 0e) [confirmed]

Built by `hr69_send_sample_frame` 0x82c84c (16 bytes):

| Byte | HR mode (0d) | SpO2 mode (0e) |
|---|---|---|
| 0 | 0x69 | 0x69 |
| 1 | type (0x0d / 0x0e) | type |
| 2 | 0 | 0 |
| 3 | seq (0x20c118, wraps) | seq |
| 4 | current HR (low byte of ctx+0x14) | current SpO2 |
| 5-6 | PPG slot 0, u16 LE | PPG slot 0, u16 LE |
| 7-8 | 0 | PPG slot 1, u16 LE |
| 9-10 | accel X, s16 LE (raw >> 5) | accel X |
| 11-12 | accel Y | accel Y |
| 13-14 | accel Z | accel Z |
| 15 | checksum | checksum |

The rate is 25 frames/s, sent in bursts: one frame per PPG sample of each processed block. That is
usually about 5 per 200 ms in HR mode and about 10 per 400 ms in SpO2 mode [likely; 3.3].

- The byte layout was checked against the builder's byte packing and needed no correction.
- Accelerometer fields repeat the last fresh sample when a PPG block is longer than `param/40` (3.3).
- Seq (0x20c118) counts every frame, and is reset when a sensor user starts.

These frames are the only output of `69 0d`/`0e`. The 500 ms timer sends no progress or value
frames for them (6.1; [02 §5.3](02-cmd-6e40.md) numbers them 13/14). The rate on the test ring
has not been measured from a capture (not recorded).

**Frozen accelerometer fields.** Accelerometer fields come from
`gs_get_latest_samples` 0x832ea6, which returns the newest param/40 samples.

- The accelerometer can be in low-power wake-on-motion mode (`gs_active` = 0). That happens when the step engine
  counted 125 still samples and no tap mode is armed with a phone connected ([doc 06 §3](06-accel.md) step 5).
- In that mode it returns **one frozen sample repeated**, and an HR or SpO2 start does not wake it.
- So during a still measurement the XYZ fields of `c5` and `69 0d/0e` frames, and the HR algorithm's motion
  input, may not change at all. [confirmed code; effect inferred]

### 7.3 c5 raw frame [confirmed]

The 11-byte payload goes out through the generic sender 0x82a76a with opcode 0xc5, as one
notification: `c5 <payload> 00 00 00 <checksum>`. The payload starts at notification byte 1.
(verified)

| Payload byte | Content |
|---|---|
| 0-1 | PPG slot 0, u16 LE (if user 0x1000 is active: temperature x 10) |
| 2-3 | dev+0x12 u16 (ambient / PS channel) |
| 4-5 | accel X s16 |
| 6-7 | accel Y s16 |
| 8-9 | accel Z s16 |
| 10 | low byte of dev+0x3bc (slot-2 field), or (temperature x 10 + 0x38) when 0x1000 |

### 7.4 1e live frame [confirmed]

`1e <bpm> 00 .. 00 <checksum>`. bpm is 0 when there is no valid value.

### 7.5 Units summary

| Value | Unit / scale |
|---|---|
| HR | bpm, integer |
| SpO2 | %, integer |
| RMSSD ("HRV") | ms, integer (synthetic) |
| SDNN | ms (synthetic) |
| stress | 0-100 (derived from synthetic SDNN) |
| RR | ms (synthetic: trunc(60000/HR) plus jitter; corrected, it is not a multiple of 40) |
| temperature in ctx | degC x 10 |
| temperature stored byte | degC = byte/10 + 20 |
| 69 0b temperature reply | 160-169 fallback means 36.0-36.9 -> degC x 10 - 200 |
| accel in frames | accelerometer raw >> 5 (s16) in `c5` / `69 0d/0e`, about 256 per g; raw s16 BE in `a1 03`, about 8192 per g (from the capture at rest). In low-power mode the fields repeat one frozen sample (7.2). Accelerometer output rate: 25 Hz (CTRL1 0x32, ST DS11811 data-rate table, [06 §2.2](06-accel.md); corrected); not measured on the test ring |
| PPG | VC30F raw u16 |

---

## 8. Interactions with other subsystems [confirmed]

- **Hub task** (0x82741c): message type 3 (HR) and type 9 (sensor IRQ).
- **Accelerometer**: `hr_fetch_accel_samples` reads LIS3DH-family samples through
  `gs_get_latest_samples` 0x832ea6 so they line up with the PPG block (frozen in low-power mode,
  7.2; [doc 06 §2-3](06-accel.md)). The step count 0x831788 is used by the auto-HR fallback.
- **Minute scheduler** 0x8271b2: starts the auto measurements (6.6).
- **Charging** (0x828dae, bit 0 of 0x209cec): blocks 69 and the auto measurements.
- **Sleep state** `sleep_state_cached` 0x20bd48 (getter 0x831a16): auto measurements skip when it
  is 1 (LOCKOUT, not sleep; see 6.6).
- **Record stores** ([04 §4.3-§4.5](04-storage.md); summary in [03 §6](03-bulk-de5b.md)): HR
  (5-min), SpO2 (hourly max/min), stress, HRV and temperature (30-min) day records.
  - Read with 6E40 `15` (HR), `37` (stress), `39` (HRV) ([02 §5.4](02-cmd-6e40.md)).
  - Read with DE5B `2a` (SpO2), `25` (temperature)
    ([03 §4.3, §4.5](03-bulk-de5b.md)).
- **Push notifications** `73 xx` (`push73_status` 0x82c6da).
- **Sleep engine** 0x844454 / 0x844858 / 0x844bec: wear check ([doc 06 §6.1](06-accel.md); corrected).

---

## 9. Implications for the app

1. **Raw data**: two paths give the app the raw 25 Hz PPG plus the accelerometer, so it can
   run its own HR, HRV and SpO2 algorithms:
   - `c5 01` followed by a measurement start such as `1e 01`. This gives PPG, ambient/PS and
     XYZ.
   - `69 0d` / `69 0e`. This gives PPG (and the second PPG in SpO2 mode), XYZ, sequence
     number and the firmware's current value: one frame per PPG sample, about 25 frames/s, and
     never a result value (6.1, 7.2; [02 §5.3](02-cmd-6e40.md) calls them types 13/14).

   This is the only way to get real HRV: RR intervals can be found from the PPG peaks. The XYZ
   fields may be one frozen sample while the ring is still (7.2).
2. **Treat these values as unreliable or fabricated:**
   - automatic SpO2: always 96-99, picked from the raw sample value (or 93-99 random on
     timeout);
   - SpO2 values of 93-99;
   - HRV (RMSSD) and stress: synthetic RR, and in practice mostly the rand 30-49 fallback
     (5.2);
   - auto HR after a failed measurement: a stale earlier HR (6.6);
   - BP: synthetic;
   - "blood sugar": synthetic;
   - temperature 36.0 / 36.1 when no value arrived, and 69 0b replies of 160-169;
   - auto-HR values of 40-49 (low fallback) and 95-104 (high-at-rest fallback);
   - 69 HR, SpO2 (03) and 09 results of 95-98 (the 0-fallback).

   Label these in the UI, or drop them.
3. The **RR bytes in 69 progress frames are synthetic**. Do not use them for HRV.
4. **`69 t 02` means the a1 factory calibration values are zero.** It is not "busy".
5. **Live HR (`1e`) is the most honest HR output**: it sends 0 when there is no valid value.
   - It needs a keep-alive (`1e 03`) well inside 60 s, for example every 30 s. The stream stops
     on the 60th 1 s tick after the start or the last keep-alive (59 frames), so a 60 s interval
     races the stop (6.2; [02 §5.3](02-cmd-6e40.md)).
   - Prefer it for spot checks and filter on the app side.
   - Its value freezes while the chip is in SpO2 mode (6.2). Avoid minute 32 of the hour, and
     discard long runs of identical values.
6. After `69 0e`, stop with **`6a 03`**, not `6a 0e`. Only `6a 03` (or the normal timeout)
   releases the SpO2 user bit (6.1). Expect up to 10 result frames from one `69` measurement.
7. `a1` stream frames are big-endian. `a1 05` carries the raw skin temperature x10, and
   `a1 03` carries raw accelerometer data at about 8192 per g (6.3).
8. A raw `a1 06` calibration session blocks every other optical feature until `a1 02`, or until
   it ends on its own (both calibration triplets nonzero again, or 120 s; 6.3).
   - `a1 01` does the same but **first wipes all history and settings**: never send it (6.3).
   - The h1 hardening image refuses `a1 01/06/07` ([doc 17 §2](17-hardening.md)).
   - Always send `a1 02` on disconnect or timeout.
   - An `a1 04` stream never ends by itself and needs `a1 05` (6.3).
9. Stored HR history excludes values outside 10-190 when written. It sets values outside
   40-220 to 0 when read back.
10. The auto-HR interval is in minutes (opcode 16) and fires when the seconds counter
    modulo (interval × 60) is 0. SpO2 runs at minute 32 of each hour, HRV at minute 0, and
    stress and temperature at minutes 0 and 30.

(Items are numbered 1-10 in reading order. The old source numbering was 1-5, 9, 10,
6, 7, 8.)

## 10. Firmware changes that would improve accuracy [inferred]

- Remove the substitution tables in the SpO2 library and the random fallbacks in the front
  ends. Report "no value" instead (for example 0, as `1e` does).
- Mode 2 background SpO2 discards the measured value. Using the manual path (mode 1) for auto
  SpO2 would give real readings.
- Feed real accelerometer data to the HRV library's motion check (it is zeroed today). Better
  still, add real beat detection to the HR path and compute RR from it.
- Use the HR algorithm's quality output (`hralg_get_result`) to reject low-confidence results.
- The 25 Hz sample rate limits RR resolution to 40 ms. 50 or 100 Hz modes exist (modes 2-4
  set 50/100 Hz) and could be used for HRV.
- Temperature: report skin temperature, or document the 28-36 -> 36-37 degC mapping.

**Where these ideas went (roadmap):**

- R1, report "no value" instead of substitutes. Drafts exist for SpO2,
  auto HR, stress, HRV and temperature in `tools/patches/drafts/r1-*.patch`. The SpO2
  library tables and `69` are not drafted yet.
- R2, real background SpO2. One-byte draft at 0x835bca. Do not flash
  until replayed real red/IR data shows mode 1 tracks the signal.
- R9, raw data, RR export, 50/100 Hz during HRV and real accelerometer input to the HRV motion
  check.
- HR quality gating (roadmap item).
- All drafts are untested on hardware. None of them is in u1 or h1, the two hardening
  images ([doc 17 §2](17-hardening.md)). The 1.0 firmware later took several of them up: [doc 20](20-r09-1.0-changes.md).

## 11. Open questions

- What does `hr_c119_flag` 0x20c119 do? (The ops entry 0x8354dc is answered: `vc_op_last_read_is_ppg`, unreachable, [doc 13 §3.8](13-verification.md).)
- The meanings of chip modes 4, 6, 8 and 10, and of reg 0x4c / 0x55 / 0x56.
- The exact sign convention of R in the SpO2 curve, and which LED is slot 0 versus slot 1
  (green/red/IR).
- Bit 0x2000 ("stress2") has a consumer but no opener in this build.
- Whether the a1 calibration stored by `a1 01/06` (0x2089de / 0x2089e8) is ever used by the
  algorithms, or only checked by `69` for being non-zero. No algorithm reference was found in
  the review.
- ~~0x208ab2 (opcode 2c parameter)~~: resolved in [doc 02 §5.2](02-cmd-6e40.md). It is stored and reported, never
  used. Auto SpO2 is fixed at minute 32 (most likely a planned interval setting).
- Physical meaning of dev+0x12 and dev+0x3bc, the two `a1` calibration sources.
- Whether `c5` streaming (0x208c4b) is cleared on disconnect.
- Resolved in the verification pass: the `c5` framing (6.4) and 0x82f52e (6.1).

## 12. Summary: what the stock R09 stores when a measurement fails

Each value the stock R09 invents, with its trigger. Firmware 1.0 and 1.1 store the computed value or "no value"
instead.

| Measurement | When | What the stock firmware stores |
|---|---|---|
| Heart rate, automatic, awake | measured below 40 bpm, which includes "no result" | random 40-49 |
| Heart rate, automatic, awake | above 120 bpm with fewer than 30 steps in the current and previous minute | random 95-104 |
| Stress | no result by tick 51, or outside 20-65 | random 30-49 |
| HRV | no result by tick 60, or outside 30-50 | random 30-49 |
| Skin temperature | no reading by tick 50 | 36.0 or 36.1 °C, from `rand` |
| Skin temperature | every reading | remapped to a "body" value: real skin at 28.0-36.0 °C is squeezed into 36.0-37.0 °C |
| Sleep stages | every asleep stretch | type (light, deep, REM) and length drawn by `rand()` |
| SpO2 | every reading | a stand-in from a short list (hourly: 96-99 in practice, or a random 93-99 when the run times out); see [r09-1.1-spo2-fix.md](r09-1.1-spo2-fix.md) |

A tick is one second of an automatic measurement run: tick 51 is 51 seconds after the run started. At rest the HRV
library needs more beats than the run waits for, so in practice almost every stored HRV and stress value is the random
30-49 fallback.

Sources: [doc 04](04-storage.md) §6.1, [doc 06](06-accel.md) §6.5, [doc 20](20-r09-1.0-changes.md) T1-6.
