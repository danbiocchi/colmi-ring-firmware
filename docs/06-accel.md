# 06 - Accelerometer, steps, activity, sleep and gestures

**In plain words:** the ring has one motion sensor (an accelerometer), and this doc follows its data from the chip to
the app. The ring counts steps from the length of the motion vector. A new walk only shows up once 12 steps in a row
pass by day (25 at night), and then the held steps are added at once. Activity is stored in hourly blocks. Sleep
onset, wake time, total sleep and awake periods are measured, but the split into light, deep and REM sleep comes from
a random number generator. Calories in the live `73 12` frame are small calories, so the app must divide by 1000 to
get kcal.

Firmware: `RT09CR2_3.00.03_260929.bin` (Colmi R09, RTL8762E, ARMv6-M Thumb).

Address mapping: address = file offset - 0x50 + 0x826000.

Method: static reading of the Ghidra decompilation and the raw bytes only. Nothing was run, emulated or sent to a ring.

Symbols:

- Names match the Ghidra project (`tools/ghidra/out/functions.csv` and `globals.csv`). These are the names a G search
  in Ghidra finds.
- The input was the chapter CSV `tools/ghidra/symbols/06-accel.csv`. Where that CSV used another name, the Ghidra plate
  comment usually lists it under `[reconciled ... alternatives: ...]`.
- Renamed functions show the old name in brackets at first use.
- For four addresses Ghidra kept a wrong name from `02-cmd_6e40.csv`. Section 12 lists them.

Confidence tags:

| Tag | Meaning |
|---|---|
| **[confirmed]** | read directly from code or bytes and checked against captures |
| **[likely]** | clear from the code but not checked on a device |
| **[inferred]** | best interpretation, could be wrong |

---

## 1. Overview [confirmed]

The accelerometer feeds four features:

| Feature | Where | Output to the app |
|---|---|---|
| Step counting, distance, calories | `step_*` (0x843728-0x8441ec) | `73 12` live totals, hourly records via the bulk channel |
| Activity history | `activity_*` (0x831406-0x831c30) | hourly 12-byte records in a day record, `73 04` hour notice |
| Sleep detection | `sleep_*` (0x840818-0x844f28) | sleep record (bulk `bc 27`), nap frame `0x3e` |
| Gestures | `gs_gesture_*`, `gesture_*`, `hid_*` | BLE HID (media keys, swipes) or `73 29` / `73 30 01` / `02 02` on 6E40 |

BLE HID is the Bluetooth profile for keyboards, mice and remotes. With it the ring sends media keys and swipes to the
phone. 6E40 is the ring's command service (doc 02).

The data path, in one line:

accel FIFO -> ring buffer (82 samples) -> per-sample step detector -> per-batch totals -> per-minute activity/sleep tick
-> per-hour flash record.

(The FIFO is the chip's own small sample queue.)

Sample rate: the test ring samples at **25 Hz** while streaming.

- CTRL1 = 0x32. ODR (output data rate) bits 0011 = 25 Hz, low-power mode 3.
- Source: the CTRL1 data-rate table in ST's LIS2DW12 datasheet DS11811. See 2.2.
- Corrected: earlier text said 12.5 Hz.

After about 5 s (125 samples) without movement the chip drops to a low-power wake-on-motion mode. So the step code
only runs when you move.

## 2. Hardware and driver [register writes confirmed from code; test ring's chip = 'D' path **confirmed**: `gs_chip_id` = 0x44 in a RAM dump (section 13)]

The driver's source string is `..\qc_code\app_module\gsensor\lis3dh_spi.c`. Despite the name, it uses I2C. It supports
several chips, and the detected chip id lives in `gs_chip_id` 0x20bda0:

| id | Chip (inferred from registers) | I2C addr | Status |
|---|---|---|---|
| `0x44` 'D' | ST LIS2DW12 (WHO_AM_I 0x44) | 0x19 | **test ring** |
| `0x11` | LIS3DH / SC7A20 compatible (any 0x19 device whose WHO_AM_I is not 0x44) | 0x19 | supported |
| `0x23` '#' | Sensortek STK8321 (soft reset 0x14=0xB6, chip id at reg 0) | 0x1f | supported |
| `0x48` 'H' | unidentified, FIFO with tag bytes (regs 0x40/0x41) | 0x20 | supported |
| `0x28`, `0x33`, `0x15` | referenced but never assigned | - | dead code |

Why the test ring has a LIS2DW12:

- In captured `a1 03` frames the low 2 bits of every axis are 0, so the data is 14-bit.
- The low 4 bits are not always 0, so it is not 12-bit.
- The resting vector length is 0.998 g at 8192 LSB/g.

That matches the 'D' path (LP mode 3, 14-bit, +-4 g).

There are two direct checks:

- `gs_chip_id` in the RAM dump (section 13). This needs no ring contact.
- A `c7` read of WHO_AM_I (0x0f, section 9.2). This needs ring contact, and it stops working once h1 is installed
  ([doc 17 §2](17-hardening.md)).

Other devices on the same bus:

- HR sensor VC30F at 0x33.
- PMIC/charger at 0x07.

Bus access goes through `i2c_read_reg(dev, reg, buf, len)` [i2c_read] 0x833f42 and `i2c_write_reg` [i2c_write] 0x833e3e.
Mutex 0x208c9c protects the bus. Accelerometer interrupt INT1 is on **GPIO22** (ISR, the interrupt handler, at
0x831de2).

### 2.1 Detection (`gs_detect_chip` 0x8323de)

```
if read(0x19, reg 0x70) ok:
    write 0x19 CTRL2(0x21) = 0x44         ; soft reset + auto-increment
    wait 50 ms
    id = (read 0x19 WHO_AM_I(0x0f) == 0x44) ? 'D' : 0x11
elif STK8321 soft reset (0x1f reg 0x14 = 0xB6), wait 100, read reg 0 ok:
    id = '#'
else:
    write 0x20 reg 0x3e = 1, wait 25, read 0x0f twice; if 'H': reg 0x10 |= 0x20
```

`gs_start` 0x832dd2 retries detection every 30 s, at most 10 times (`gs_detect_retries` 0x20bda5).

### 2.2 Register configurations for the LIS2DW12 ('D')

| Mode | Function | Writes | Meaning |
|---|---|---|---|
| Streaming | `gs_config_active` 0x83225e | 0x25=0x10, 0x3f=0, 0x25=0x50, 0x2e=0xdf, 0x20=0x32, 0x23=0, 0x22=0 | +-4 g, BW=ODR/4; FIFO continuous, threshold 31; **ODR 25 Hz** (CTRL1 0x32, ODR bits 0011; CTRL1 data-rate table in ST DS11811, which also gives 0x62 = 200 Hz, as below; matches the HR code's param/40 = one sample per 40 ms); LP mode 3 (14-bit) (corrected; the original decode said 12.5 Hz) |
| Wake-on-motion | `gs_config_lowpower_wake` 0x832b54 | 0x25=0 (+-2 g), 0x20=0x02 then 0x62, 0x22=0, 0x3f=0, 0x35=0x40, 0x34=0x41, 0x23=0x20, 0x3f=0x20, 0x22=0x10 | 200 Hz LP; wake threshold 1 LSB (about 31 mg), SLEEP_ON; wake-up event on INT1; interrupts enabled, latched |
| Tap gesture | `gs_gesture_enable` 0x8327c8 | 0x32=0xE0, 0x30=t, 0x31=t, 0x32=0xE0\|t, 0x33=0x0c then 0x0e, 0x34&=0x7f, 0x23\|=0x40, 0x3f=0x20, 0x22=0x10 | single tap (SINGLE_DOUBLE_TAP=0) on **X, Y and Z** (TAP_THS_Z bits 7:5 = TAP_X/Y/Z_EN), threshold t on each axis, INT1_SINGLE_TAP; QUIET=3, SHOCK=2 |
| Clear int | `gs_clear_interrupt` 0x832216 | read 5 bytes from 0x37 (ALL_INT_SRC...) | releases latched INT |

The tap threshold table (index = sensitivity) is `00 03 08 0c 0e 11 14 16 18 1a 1f`. Sensitivity is forced to 1, so
t = 3 (about 375 mg at +-4 g).

The other chips behave differently:

- The LIS3DH-compatible path streams at 25 Hz (0x20=0x37, 0x23=0x90 BDU +-4 g, FIFO stream mode). It wakes on a click
  interrupt (CLICK_THS 5).
- The STK8321 uses its slope (any-motion) interrupt for both wake and taps.

### 2.3 FIFO and ring buffer (`gs_fifo_read_to_ring` 0x8324f4) [confirmed]

- 'D': count = reg 0x2f & 0x3f (max 32). For each sample the driver reads 6 bytes from 0x28 (X, Y, Z int16 LE,
  left-justified).
- Samples go into `gs_ring_buf` 0x20bddc: 492 bytes = **82 samples x 6 bytes**. The write index is at 0x20bdd8 and
  the read index at 0x20bdda.
- `gs_fifo_watchdog` 0x8324ce: after 10 consecutive empty FIFO reads while streaming, the driver re-probes and
  reconfigures the chip.

## 3. Accelerometer state machine [confirmed]

`gs_init` 0x833240 (called from boot 0x827282) creates two timers:

| Timer | Handle | Period | Callback |
|---|---|---|---|
| `gsensor_read_timer_id` | 0x20bdb0 | created 2000 ms periodic; every wake (and tap arming) calls `os_timer_restart(…, 800)` | posts hub message 0 -> `gs_hub_tick` |
| `gsensor_shake_flag_timer_id` | 0x20bdb4 | created 2000 ms one-shot, always started with 3000 ms | clears shake lockout |

Note on the ROM timer calls and the read timer period [likely]:

- ROM function 0x136bc stops a timer. It is labelled `rom_os_timer_start` in 00-known.csv; 01-boot_os.csv already
  corrected it. It is used on the stop and low-power paths and before `os_timer_restart`, and elsewhere it is followed
  by a delete.
- 0x13694 restarts a timer with a new period.
- Because the restart passes a new period, the read timer most likely keeps polling every **800 ms** while streaming,
  not 2000 ms. This is inferred from the shape of the ROM API.
- It fits the live capture, where `73 12` frames arrive every 0.7 to 1.2 s during walking.

`gs_hub_tick` 0x832d2c runs in the sensor hub task. It handles one request per tick, in this priority order:

```
if req_start  (0x20bdd3): config_active; streaming=1; active=1; req_lowpower=1(armed); last_motion=now
elif req_stop (0x20bdd4): clear all requests; stop timer; flush ring; power_down       ; reboot / power-off / OTA
elif req_wake (0x20bdd5): config_active; streaming=1; restart read timer 800 ms
elif req_lowpower (0x20bdd6): clear_interrupt; config_lowpower_wake; if ok: streaming=0; stop timer
else (streaming): fifo_read_to_ring; signal app task 0x5f8
```

`gs_app_process` 0x832fd4 runs in the app task on each wake:

1. Interrupt seen (0x20bda2): if a tap gesture is armed, it is handled as a tap (section 8). Otherwise the interrupt is
   cleared.
2. Not streaming, and the wake flag is set or the INT pin is high: request wake, set the step confirm threshold (12
   between 07:00 and 21:59, else 25) and restart the read timer.
3. Streaming with new samples. For each sample:
   - skip it if Z == 0 or Z == -1 (bad read)
   - remap the axes before the step code: 'D' -> (X, Y, -Z); '#' -> (Y, X, Z); others -> (X, -Y, Z). The step code
     only uses the vector length, so the remap has no effect on counts.
   - `step_feed_sample(x, y, z)`
   - shake-for-photo check (section 8.3)
4. After the batch, **if not charging**: take steps, distance, calories and intensity from the step engine, add them to
   the day totals and to the sleep minute inputs, and send `73 12`. While charging, all motion is discarded.
5. If the step engine reports 125 still samples (5 s at 25 Hz) and `gesture_inactive` 0x833716 is true (not connected,
   or tap mode 0): request low-power mode. So the only thing that keeps the accelerometer streaming while the ring is
   still is a connected phone with a tap mode armed.

## 4. Step algorithm [confirmed from code, constants exact]

All step state is in RAM 0x20cc64-0x20cdcc. The input is the vector length, not a single axis.

### 4.1 Pre-processing (`step_feed_sample` 0x843c34, `step_detect_extrema` 0x843da8)

```
m    = isqrt((x/8)^2 + (y/8)^2 + (z/8)^2)          ; x/8 truncates toward zero
filt = (filt == 0) ? m*8 : (filt*3 + m*56) / 10    ; IIR low-pass, x8 scale (0x20cdac)
s    = mean of last 3 filt values                  ; stored in a 9-entry ring 0x20cc96
mean = mean of last 75 filt values                 ; 0x20cd0e ring, sum 0x20cda4 (3 s at 25 Hz)
                                                   ; (verified: the 75-ring stores filt, not s)
still_count++ (to 125)                             ; reset by a peak with amp > 799
```

(isqrt is an integer square root. The IIR low-pass is a simple smoothing filter that mixes each new value into a
running value.)

`step_window_extremum` 0x8440b8 looks at the 9-entry ring of `s` values:

- It scans the 8 entries **before** the newest one. The newest is not included.
- The entry 5 samples back from the newest is a **peak** if it is the maximum of those 8. Ties go to the later entry.
- Otherwise it is a **valley** if it is the minimum.
- Detection latency is therefore about 5 samples (0.2 s).

This was verified in the decompilation: start = (idx+1)%9, centre = (idx+4)%9, and the loop stops before idx.

When `still_count` reaches 125, the stride and calories-per-step reset to profile defaults (0x843da8):

- stride = adjusted height × 0.42 cm (double constant 0x3fdae147ae147ae1 = 0.42)
- cal/step = 28 × weight_factor / 100

`step_update_coeffs` recomputes both when a walk is confirmed, and then every 20 steps.

### 4.2 Peak/valley state machine (state byte 0x20cc70)

```
state 0 (init):     on peak -> remember mean as last valley; state 2
state 2 (want valley): on valley -> depth = mean - valley; valley_validate(depth, samples since last valley); state 1
state 1 (want peak):   on peak  -> amp = peak - mean
                        amp > 799  -> intensity += 1 (2 in total if amp > 2999); still_count = 0
                        if peak - min(last 3 valleys) > 1799 and amp >= 0:
                            peak_validate(p2v, samples since last peak); on 0 -> pending_add(0) (a miss)
more than 79 samples (3.2 s) without an accepted peak -> memset 0x20cc70..0x20cdcb (whole
    step context, including the confirmation run, so the next walk must pass the threshold again)
```

### 4.3 Validation

Both validators use a period window that depends on how hard you move. Amplitude is in raw x8 units. The reference
amplitude is:

- for peaks: the mean of the two amplitude-bucket averages
- for valleys: the current valley depth

| reference amplitude | allowed period (samples) | at 25 Hz |
|---|---|---|
| < 4000 | 7 .. 37 | 0.28 .. 1.48 s |
| < 6000 | 6 .. 32 | 0.24 .. 1.28 s |
| >= 6000 | 5 .. 30 | 0.20 .. 1.20 s |

Periods shorter than 5 samples are always rejected.

`step_peak_validate` 0x843890 (corrected by the verifier):

- It smooths the amplitude: `amp_s = (amp_s*7 + amp*3)/10`.
- The peak goes into the low bucket if amp < 0.75·amp_s, otherwise into the high bucket. Each bucket keeps a 4-entry
  average.
- It returns 0 (rejected) **only** when the period is under 5 samples.
- In every other case the peak becomes the new reference peak, and the result goes into the tentative-step accounting:
  - If |amp - bucket avg| ≥ clamp(avg/2, 2700, 7000): `pending_add(1)`. This is a tentative step that also counts as a
    miss.
  - Else, if the run has already reached the threshold or amp > 2199:
    - period within the window: peaks-since-valley += 1
    - period longer than the window: `pending_add(1)`
  - Else: `pending_add(0)`, a miss.

Peaks never credit steps directly. Steps are credited only from valley validation.

`step_valley_validate` 0x8439e8:

- A depth below 880 is ignored, and a period under 5 samples is rejected.
- It keeps a 4-entry history of valley periods.

Double-step logic (corrected):

- No period history yet: if at least 2 peaks have been seen since the last valley and period > 2×min period, count
  **2 steps** and halve the period.
- With history, ratio = period×100/avg period:
  - ratio < 50: rejected (a miss)
  - fewer than 2 peaks since the valley, ratio > 160 and period > 2×min: add one *tentative* step
  - 2 or more peaks, ratio > 75 and period > 2×min: **2 steps**
- A valley shallower than average by at least min(avgDepth×0.4, 7000) only goes to `pending_add` (tentative).
  Otherwise, a period inside the window goes to `step_commit`, and a period outside it is a miss.

### 4.4 Confirmation threshold (`step_commit` 0x843810, `step_pending_add` 0x843b78)

New walking is not counted until `threshold` steps in a row pass. The threshold is `step_confirm_threshold` 0x2085ee,
clamped to 10..40.

- **12 between 07:00 and 21:59, 25 at night.** The test is minute-of-day 420 ≤ m < 1320 in 0x832fa6. It is set on
  every wake from low power.
- At boot, `step_algo_init` writes 15. `gs_init` overrides it with 12 right away (0x833240 calls
  `step_set_threshold(12)` after `step_algo_init`), so the boot value is effectively 12 (corrected).
- When the run reaches the threshold, all held steps are credited at once (retroactively). After that every step is
  counted directly.
- The miss counter 0x20cc73 goes up on every `pending_add` and down by 1 on every commit. When it exceeds 4, the run
  and the tentative steps are dropped.

So the ring behaves like a phone pedometer: the first steps appear late, then the count jumps. Short shuffles (fewer
than 12/25 steps) are never counted.

### 4.5 Distance and calories (`step_update_coeffs` 0x8408c0, `step_accumulate` 0x84409c)

The user profile is set by `step_set_profile` 0x843ff0, fed by opcode `0a` via 0x82780c:

```
height = clamp(height, 80, 250); if height < 160: height += (160 - height)/2
weight = clamp(weight, 20, 220)
weight_factor (0x2085fc):
    sex == 1:  w > 50 ? min(101 + (w-50)*50/15, 200) : 100      ; probably female
    else:      w > 65 ? min(101 + (w-65)*50/20, 200) : 100
defaults: step_algo_init 0x843d7c sets sex 0 / 170 cm / 70 kg, but gs_init 0x833240 then
          applies the stored user_cfg profile (0x208AA4-0x208AA7; defaults sex 0, 170 cm, 65 kg),
          so on a ring that never received `0a` the effective profile is 170 cm / 65 kg
```

(Corrected; for the user_cfg defaults see [doc 04 §5.3](04-storage.md).)

The speed factor f comes from the smoothed amplitude A:

| sport mode (0x2085f2) | f | stride cm | calories per step (small cal) |
|---|---|---|---|
| 0-2 (walking / default) | A>3750: 125; A<2850: 95; else A*100/3000 | f*h*39/10000 | f*29*wf/10000 |
| 3-4 (running types) | A>6750: 135; A<4750: 95; else A*100/5000 | f*h*41/10000 | f*31*wf/10000 |
| >= 5 (other sports) | walk f | f*h*38/10000 | 0, uses heart rate instead |

The constants 29 and 31 are `0x2085ec`+1 and +3, where 0x2085ec = 28 comes from init data. All divisions are integer
and truncate. Stride and cal/step are stored as u8.

Worked example: a 170 cm, 70 kg male on a normal walk (f=100, wf=113) gets a stride of 66 cm and 32 cal per step (32.77
truncated).

Capture check (section 10):

- In the live capture each new step adds **29 cal** and about 65 cm.
- That matches f·wf ≈ 10000 (for example f=100 with wf=100, which is any weight up to 65 kg male or 50 kg female) and
  f·h ≈ 16700.
- The capture matches the user_cfg defaults exactly (170 cm, 65 kg male: wf 100, stride 66 cm, 29 cal per step at
  f = 100), unless the app had sent a different profile with `0a`.
- Whether the stored profile equals the defaults can be checked in the RAM dump (`…-D`, 0x208AA4-0x208AA7) or in the
  FTL of a B dump. `ftlcheck.py` does not print values.
- Height and weight are personal data. Record only whether they equal the defaults.
- The day averages (33.2 cal, 78.6 cm per step) mix in earlier coefficients.

Heart-rate calories in other sports (`hr_calories_per_second` 0x840970) are computed every second:

- `d = hr - ref`.
- ref comes from the `77` handler: 65 when the user sex (0x208aa4) is 0, 70 otherwise.
- `step_set_sport_mode` replaces any ref outside 40..100 with 65. It does not clamp.
- If `d <= 0` the result is 5. Otherwise it is `d*2.5` (step_sex 0x2085f1 ≠ 0) or `d*2.9` (sex 0).
- The unit is small calories per second.

### 4.6 Units [confirmed by capture]

- Calories everywhere are **small calories (cal)**. kcal = value / 1000.
- Distance is kept in **cm** internally. `73 12` sends **meters**.
- Day steps are capped at 99999.

## 5. Activity history [confirmed]

### 5.1 Day totals (RAM)

| Address | Meaning | Unit |
|---|---|---|
| 0x20bd4c | steps today | steps |
| 0x20bd5c | calories today | cal |
| 0x20bd64 | distance today | cm |
| 0x20bd78 | active minutes today (minutes with >= 1 step) | min |
| 0x20bd80 | intensity points today | points |
| 0x20bd50/60/68/7c/84 | the same values at the start of the current hour | |
| 0x20bd88[6] | step totals of the previous 6 days | steps |
| 0x208acc[24] | active minutes per hour (index (hour+23)%24), cleared at midnight | min |

### 5.2 Hour record

`activity_minute_tick` [minute_tick_activity_sleep] 0x8316e8 runs every minute, called from `minute_scheduler`
0x8271b2. At minute % 60 == 0 it builds a 12-byte record of the hour that just ended (`activity_hour_entry_build`
[activity_hour_record_build] 0x831406):

| Offset | Size | Field |
|---|---|---|
| 0 | u16 | steps |
| 2 | u16 | intensity points |
| 4 | u16 | distance, meters |
| 6 | u16 | calories, units of 10 cal (= kcal x 100) |
| 8 | u8 | active minutes |
| 9..11 | - | padding |

What happens to the record:

- It is written into the day record in flash (store descriptor 0x845998, key = day number). A day record is a 4-byte
  header + 24 x 12 = 292 bytes.
- The 00:00 write goes to the previous day, slot 23.
- Then the ring sends `73 04`.
- A partial hour is saved before reboot, power-off and OTA (0x831636).

Consequence: **the ring has hourly resolution only**. The 6E40 `43` history reply labels each hour with quarter index
hour*4 ([04 §4.1.1](04-storage.md)), which is why all history rows fall on the hour. DE5B `12` returns the same hourly
store indexed by hour ([03 §4.2](03-bulk-de5b.md)).

### 5.3 `73 12` live totals frame [confirmed]

| Byte | Field |
|---|---|
| 0..1 | `73 12` |
| 2..4 | steps today, BE24 |
| 5..7 | calories today, BE24, small calories (kcal = /1000) |
| 8..10 | distance today, BE24, meters |
| 11..14 | 0 |
| 15 | checksum |

BE24 is a 3-byte big-endian number. The ring sends this frame after each processed accelerometer batch, while steps
change and the ring is not charging.

## 6. Sleep detection [confirmed from code]

Sleep detection runs once per minute (`sleep_minute_tick` 0x844454). Its inputs are accelerometer activity, step
counts, charger state, a wear check and occasional heart-rate readings.

### 6.1 Inputs (`sleep_input_event` 0x8443f8)

| case | effect |
|---|---|
| 0 | minute activity += step intensity points |
| 1 | minute steps += steps |
| 2 | activity += 60 (every minute on the charger, and on plug-in) |
| 3 | no-op (default case; `gs_app_process` calls it behind the always-0 stub 0x844f70) |
| 4 / 5 | set / clear "on charger" flag |
| 6 | activity += 30 (added by the verifier; caller not traced) |

The "still minute" counter 0x20cde2 counts consecutive minutes with activity < 2 (capped at 1440).

Wear check (corrected). The wear check uses the PPG (the optical heart-rate sensor) to tell whether the ring is on a
finger.

- While the ring is not worn, the counter 0x20cdd4 counts not-worn minutes up to 32.
- The PPG wear check (`wear_check_request` 0x831cc0, which calls `wear_check_start` 0x8340ac,
  [doc 05 §6.5](05-hr-spo2.md)) runs at not-worn minutes 1-8 and then at 10, 15, 20, 25 and 30.
- **After that this path stops.** A new check comes only from the lockout state, when a minute has activity > 4.
- While worn, a check runs whenever still_minutes % 30 == 29 (and the state is not lockout).

### 6.2 Time-of-day classes (`sleep_window_class` 0x844ce0, table 0x846581) [confirmed: bytes `2e 0a 08 06 3c 12 05 08 14 06 03 14`]

| class | minutes of day | fall-asleep minutes | prior stillness | wake points | re-sleep quiet minutes |
|---|---|---|---|---|---|
| 0 night | 23:00-08:00 (outside 481-1379) | 46 | 10 | 8 | 6 |
| 1 day | 08:01-22:59 | 60 | 18 | 5 | 8 |
| 2 nap | 11:30-14:30 (690-870) | 20 | 6 | 3 | 20 |

### 6.3 States (0x20cdcc) [confirmed from code]

`sleep_record_add` 0x844d0c writes the state byte as the **type of the current segment**. So 2, 3 and 4 all mean
asleep (light, deep or REM), and all three use the same handler.

```
0 MONITOR (sleep_state_monitor 0x844858)
    reject minute if activity > 29, any step, or on charger (one tolerance when HR is low)
    16-minute cooldown after a sleep ends (0x20cdce = 16)
    not worn for 2+ minutes -> LOCKOUT
    still_minutes > 150 (2.5 h with activity < 2) -> LOCKOUT, event 7   (added by verifier)
    candidate_minutes++ ; target = table fall-asleep minutes
    HR reference defaults: baseline 58 (kept if 41..81), high 68 (kept if 51..91)
    after 6 quiet minutes: at minute-of-day % 5 == 0 start an HR measurement (hr_open user 0x10;
        not gated by the user's HR setting, but needs time set, system running, not charging,
        state != LOCKOUT); the result is read next minute
        hr <= baseline+2 -> "HR low" flag, target shrinks by half the remaining gap
        hr <  high-3     -> target shrinks by a quarter
        hr >= high+15    -> target +3 ; >= high+30 -> +6 ; both clear HR-low
    more than 8 restless minutes (activity >= 8), or average activity > 5/min after 5 minutes -> restart
    candidate_minutes == target -> start a wear check
    candidate_minutes > target and worn and (HR low or long prior stillness):
        -> ASLEEP (event 1); sleep start is back-dated to when the quiet period began
       otherwise, if still_minutes >= 86 -> LOCKOUT

1 LOCKOUT (not worn / ring lying still): a minute with activity > 4 starts a wear check;
    leave (event 6) when that check says worn.
    NOTE: while the cached state 0x20bd48 == 1, the automatic HR, SpO2, stress, HRV and
    temperature schedulers (0x834694, 0x8343dc, 0x834b36, 0x834ccc, 0x834f32) do not start.

2/3/4 ASLEEP (sleep_state_asleep 0x844684)
    activity < 25: add one asleep minute
    from 180 asleep minutes until 8 samples are collected: HR 41..81 every 5 min;
        baseline = mean of the 4 lowest; high = baseline+10 (also written to record offset 18)
    otherwise each quiet minute: if latest HR in 41..81 and <= baseline+2 -> set HR-low
    not worn 3+ minutes -> end (trim back by still minutes), LOCKOUT
    still_minutes > 150 while worn -> discard the session, LOCKOUT, event 7 (corrected: this is
        stillness, not "no wear")
    longer than 899 min -> end, 16-minute cooldown
    activity >= 25:
        nap window and total < 120 -> end (woke)
        total > 59 or HR low or (no steps and activity < 90) -> WAKE CANDIDATE
        else discard the block

5 WAKE CANDIDATE (sleep_state_wake_candidate 0x84453c)
    active minute (activity > 14): wake points +1 (+2 with steps); >= threshold -> woke up, trim to last asleep minute
    quiet minute: counter++ (HR every 2nd minute nudges it); counter > target -> fell asleep again:
        gap < 2 min is merged into sleep, else recorded as an awake segment
```

### 6.4 Sleep record (RAM 0x20ce08, 100 bytes) [confirmed]

How the record is kept up to date:

- Offsets 8, 10 and 12 are recomputed on every export (`sleep_record_export` 0x84435c) from the segment list. REM has
  no total.
- With more than one session, the export also truncates the segment count at the first zero-length segment.
- The day number at offset 0 is set to the current day on every appended minute (0x844d0c), and again at
  finalisation.

| Offset | Size | Field |
|---|---|---|
| 0 | u32 | day number |
| 4 | u8 | state: 0 none, 1 night in progress, 2 night done, 3 nap in progress, 4 nap done |
| 5 | u8 | session count |
| 6 | u16 | total minutes |
| 8 | u16 | deep total |
| 10 | u16 | light total |
| 12 | u16 | awake total (computed on export) |
| 14 | u16 | start, minute of day |
| 16 | u16 | end, minute of day |
| 18 | u8 | HR baseline |
| 19 | u8 | segment count (max 40) |
| 20 | u8[40] | segment type: 0 gap, 2 light, 3 deep, 4 REM, 5 awake |
| 60 | u8[40] | segment minutes |

Gaps of 120 minutes or more between sessions are stored as type 0 segments, in chunks of up to 255 minutes. Shorter
gaps become awake segments.

### 6.5 Light/deep/REM are generated randomly [confirmed]

When asleep minutes are added (`sleep_fill_minutes` 0x844c80), the stage type and length of each segment come from
`sleep_stage_generate_random` 0x844acc.

The random source is `prng_random` 0x8267cc, the armcc C-library `rand()` (a PRNG, pseudo-random number generator).
Corrected: this is not glibc.

- It is an additive lagged-Fibonacci generator, x(n) = x(n-55) + x(n-24).
- It uses a 55-word table at 0x20db54, with the front pointer 31 words ahead.
- `srand` 0x83de44 fills the table with an LCG (a simple multiply-and-add generator: ×0x10dcd + 0x66d619e1).

Seeding [likely]. This answers an earlier open question and uses 01-boot_os.csv.

- `app_main_init` [main] 0x82698c calls `srand(random_seed_value 0x20c8f8)`, a hardware random value taken at boot.
- The BP/HR helper 0x83485e also calls `srand(rand())` at run time.
- The same stream feeds the HR/SpO2/BP estimate code.

So the stage pattern is **not repeatable**: it changes per boot and depends on other measurements.

```
first segment: light
after deep, REM or awake: light
after light:
    if >= 3 segments and the one before last was deep: deep (1 in 3, only if 1 deep so far) else REM
    deep count <= 3: deep
    deep count 4..8: deep unless rand % (8 - deepCount) == 0, then REM
    deep count > 8: REM
duration: lo 9, hi 39 (total < 180 min) or 59; after 30 segments lo 29, hi +20
    deep: first [19,49]; up to 3rd [lo-3, hi-18]; later [lo-5, hi-28]
    REM: [lo + deepCount, hi] (lo halved if hi/2 <= lo)
    light: [lo, hi]
```

Only these parts are measured: **sleep onset, wake time, total duration, awake periods inside the night, and gaps**.
The split into light, deep and REM is a plausible-looking pattern, not a measurement. HR is used for onset and wake
decisions and for a baseline value, not for staging.

### 6.6 Finalisation and export [likely; branch logic re-read by the verifier]

`sleep_record_add` sets the record state at offset 4:

- 1 (night) when the total is at least 121 minutes or the end minute is in the night window.
- Otherwise 3 (nap) when the current window is the nap window.

`sleep_record_finalize` 0x840818 runs every minute. "Not asleep" below means engine state 0 or 1.

- **Valid record** (total >= 120 min, or 60-119 min with the HR-low flag). It closes in state 1 or 3, in the daytime
  (08:01-22:59), when not asleep, and at least 60 minutes after the last sleep minute. The result is state **4 if
  total <= 180, otherwise 2**. The record is re-keyed to today, that is, the morning date.
- **Invalid night** (state 1 that failed the validity test). It still closes, as **state 2**, under the same daytime
  and 60-minute conditions, and keeps its day number. Corrected: the earlier text said only valid records close.
- **Nap** (state 3). It closes as soon as the user is not asleep, with no 60-minute wait and no daytime condition: 4 if
  total <= 180, otherwise 2.
- The per-minute tick (0x8316e8) then saves and resets:
  - State 2 goes to `sleep_store_night` 0x8315f4. That writes to the night store (descriptor 0x8459a4), or to the
    **nap store** if a night record already exists for today.
  - State 4 always goes to the nap store (descriptor 0x8459b0, key = day | 0xbb0000).
  - **So any closed sleep of 180 minutes or less, and a second night on the same day, appears in the nap (`0x3e`)
    data, not the main sleep record.**
- Before finalisation, the bulk sleep request for today returns the in-progress record (`sleep_get_main`
  [sleep_record_get_day] 0x8317e4).
- Naps are sent as the `0x3e` frame before the main sleep data ([03 §4.4](03-bulk-de5b.md)).
- Sleep events 1 (fell asleep) and 7 (discarded) request a BLE connection-parameter change (0x831cd2 -> 0x82f7c0, slow
  mode 3 while connected in mode 0; [07 §8.4](07-ble.md)).

### 6.7 Opcode `fe` - demo sleep [confirmed]

`cmd_fe_demo_sleep` 0x844248 writes a fake sleep of N minutes (max 900) with random stages straight into the sleep
store:

- It first wipes the in-progress sleep context and record (`sleep_engine_reset` 0x844a80, called through
  `sleep_state_clear` 0x831aae).
- start = 20:00 + rand % 360 min
- Segments: light 30-119, deep 15-44, REM 10-29, awake 5-24 and gap (type 0) 30-59 minutes. After 5 segments in a
  single-session record, the first non-light roll inserts a 70-99 minute gap and starts a second session.
- It saves through `sleep_store_night`.

It is a factory/demo command. **The app must never send `fe`.**

## 7. Sport mode interaction [likely]

The `77` sport command (see [02 §5.5](02-cmd-6e40.md)) sets the step engine's sport mode and reference HR
(`step_set_sport_mode` 0x843fd4).

- Sport type to mode: 8->1, 3->2, 4->4, 7->3, 9->5, 0x16->6, 0x18->7, other->10.
- Types 4, 7 and 8 count steps.
- A 1-second timer (`tmr_sport_data` 0x209d4c, OS timer name 'app_ring_sport_data_id') sends `78` frames:

| Byte | Field |
|---|---|
| 1 | sport type |
| 2 | St: 1 running (sport_state 2), 2 paused (sport_state 1), 3 stopped (sport_state 0) |
| 3..4 | elapsed seconds BE16 (paused seconds not counted) |
| 5 | heart rate (0 if outside 40..220 or no lock) |
| 6..8 | steps BE24 (types 4/7/8 only) |
| 9..11 | distance m BE24 (types 4/7/8 only) |
| 12..14 | calories, cal (1/1000 kcal) BE24 |

*(corrected, [doc 13 §3.2](13-verification.md))* `sport_state` 0x20bc64 is 0 off, **1 paused**, **2 running**.

While a sport is running (0x20bc64 == 2), `gs_app_process` adds steps to the day totals but not distance or calories.
It leaves those in the step engine, where `sport_tick` 0x830bf8 collects them for the workout (`cmp r0,#2; beq` at
0x833158; corrected).

## 8. Gestures [confirmed from code]

### 8.1 Opcode `3b` - gesture settings

The reply echoes the request with byte 0 = `3b`.

| Request | Meaning |
|---|---|
| `3b 01 00` | read touch settings: reply [3] function, [4] timeout minutes, [5] extra (touch panel module, absent on R09) |
| `3b 02 00 <func> <min 1..30>` | write touch settings |
| `3b 01 01` | read tap settings: reply [3] mode, [4] sensitivity |
| `3b 02 01 <mode> <x> <p5>` | set tap mode; byte 4 is ignored and the handler always passes sensitivity 1 (the setter 0x833694 would accept 1..10). Mode 0 disables the chip tap interrupt. |

The tap mode is **not stored in flash** (corrected):

- It lives only in RAM (0x20bfcc). It is set to 0 at boot (0x833670 from 0x827282), and also when `7c 02` sets a
  different 12-byte user ID (0x82c51a).
- It is **not** cleared on disconnect. The disconnect handler 0x82d28e clears the HID CCCD flags (the phone's
  "notifications on" switches for HID). If a tap mode is set and the link still counts as connected, it also turns off
  the chip's tap interrupt. On the next connection, 0x82d2aa re-arms the chip with the stored mode.
- `gesture_cfg_set` returns "unchanged" when the requested mode equals the current one. The handler then skips the chip
  configuration, so re-sending the same mode does nothing.
- Taps are only acted on while connected (`gesture_inactive` 0x833716).

Tap modes (`gesture_tap_action` 0x83893c):

| mode | action | transport |
|---|---|---|
| 1 | Next Track | HID consumer |
| 2 | vertical swipe (touch digitizer if phone mode 2, else mouse) | HID |
| 3 | nothing (stub) | - |
| 4 | horizontal swipe | HID |
| 5 | Volume Down | HID consumer |
| 6 | Play/Pause | HID consumer |
| 7 | **`73 29` notification** | 6E40 |
| 8 | nothing (stub) | - |
| 9 | nothing | - |
| 10 | **`73 30 01` notification** | 6E40 |

HID reports need an encrypted (bonded) link and HID notifications enabled.

Swipe tables:

- touch up 0x845b72 (y 2872 -> 112, 6 steps at 60 ms)
- touch down 0x845b96
- touch left 0x845bba (x 3584 -> 500)
- touch right 0x845be4
- mouse versions 0x845c0e/0x845c76/0x845cde/0x845d3e (12-13 steps at 40 ms)

### 8.2 Tap detection

Arming a mode forces the accelerometer into streaming and configures the chip's single-tap interrupt. On the LIS2DW12
that means X, Y and Z axes enabled and threshold index 1 = 3 LSB, about 375 mg at ±4 g with FS/32 per LSB. While a
tap mode is armed and the phone is connected, the chip never enters low-power mode.

The tap path:

1. A tap raises GPIO22.
2. `gesture_event_post` [gesture_irq_signal] 0x8336f6 signals it.
3. `gesture_irq_handle` 0x833732 queues event 13.
4. A 1 s cooldown (10 x 100 ms) follows before the interrupt is re-armed.

The chip runs at 25 Hz in this mode (2.2; corrected), which is low for tap detection.

### 8.3 Shake for photo (opcode `02`)

`02 04` or `02 05` enables it, and `02 06` disables it.

Corrected: the handler 0x82b550 returns **without any reply** while charging, or when the system state 0x208c48 is not
3 (running). Otherwise it applies the setting and replies `02`.

While enabled, during streaming:

- More than 10 samples with step amplitude >= 2001 -> the ring sends **`02 02`**, then a 3 s lockout.
- More than 5 quiet samples resets the count.

## 9. Other commands owned here

### 9.1 `a1 03` raw accelerometer [confirmed]

The `a1` realtime tick sends this frame using `gs_get_latest_samples(n=1)`:

| Byte | Field |
|---|---|
| 0..1 | `a1 03` |
| 2..3 | X, int16 BE |
| 4..5 | Y, int16 BE |
| 6..7 | Z, int16 BE |

- The values are raw chip axes (no remap), left-justified 16-bit, +-4 g -> 8192 LSB/g. The low 2 bits are always 0
  on the LIS2DW12.
- Byte order was verified in 0x827e46 and in all 31 captured frames (93 axis values, every low-2-bit field 0).
- If the accelerometer is in low-power mode, the value is the **last stored sample (frozen)**. `a1` does not wake it.
- While streaming, `gs_get_latest_samples` first drains the chip FIFO into the ring buffer itself, so the value is
  current.

Cross-reference: the HR module (0x8350c4) also calls `gs_get_latest_samples` and keeps the samples >> 5 at
0x20c124/0x20c174/0x20c1c4, apparently as motion input to the PPG code. See [05 §3.3, §4.1](05-hr-spo2.md).

### 9.2 `c7` accelerometer register access [confirmed code, reply format likely]

Format: `c7 <rw> <reg> <value|len>`.

- rw nonzero = read `len` (max 6) bytes from `reg` (sent as reg|0x80). Otherwise, write `value`.
- Only chips '#' and 'D' are supported.
- The reply comes through the memory-read stream with opcode `c7` (`mem_read_stream(0xc7, buf, len)`).

Caveat added by the verifier: the read goes to register `reg|0x80`, so `c7 01 0f 01` reads sub-address 0x8f. The
driver itself never sets bit 7 on the LIS2DW12 (it relies on IF_ADD_INC), and the firmware does not show whether the
chip ignores bit 7. So a reply of `44` is plausible but not guaranteed, and a different reply would not by itself
disprove LIS2DW12.

**Writes go to `reg` unmodified and can break the accelerometer until reboot. Use `c7` only for reads.**

## 10. Capture check of units [confirmed]

Capture `20261201-185519-live1.jsonl` (corrected file name; the a1 03 frames are in
`20261201-201133-raw1.jsonl`; both made with an earlier version of colmi-ring-tools). The first of 11 `73 12` frames
is `73120007d10103d80006240000000063`:

- steps 0x0007d1 = 2001
- calories 0x0103d8 = 66520
- distance 0x000624 = 1572 m

Day averages: 66520 / 2001 = 33.2 cal per step and 78.6 cm per step.

Across the 11 frames (2001 to 2018 steps), each step adds exactly 29 cal, and distance grows 11 m over 17 steps. So
the per-step coefficients in use were 29 cal and about 65 cm (section 4.5).

With /1000 this is 66.5 kcal for 2001 steps, which is realistic. With the app's current /10 it would be 6652 kcal.

Frames arrive about every 0.8 s while steps change (the read-timer period after a wake).

## 11. What this means for the app [derived from the sections above]

1. **Calories in `73 12`** are in cal: kcal = be24(packet, 5) / 1000 (app fix F1 in the app spec (not published); app
   status is tracked there, not here). Distance at bytes 8..10 is meters (already right).
   `colmi_ring_tools/history.py` in colmi-ring-tools already uses the correct scale.
2. Activity history is hourly. Do not show it as 15-minute data.
3. Sleep:
   - Show onset, wake, total and awake time as measured. Treat light/deep/REM as an estimate (or hide them).
   - Handle stage type 0 (gap) segments (app fix F5, same spec §5).
   - Expect the night to be dated to the morning, and to appear only about 60 minutes after waking in the day. Before
     that, today's request returns a partial record.
   - Handle the `0x3e` nap frame.
4. Send the user profile (`0a`: sex, height, weight) after pairing. Stride and calories depend on it.
5. Gestures that reach the app without HID: `3b 02 01 07 ..` -> `73 29`, `3b 02 01 0a ..` -> `73 30 01`.
   - The mode survives disconnects (it is re-armed on connect) but not a reboot or a `7c` user-ID change.
   - Re-sending it after every connect is harmless. Re-sending the same mode is a no-op.
   - To force the chip to be reconfigured, send mode 0 and then the wanted mode.
   - This may explain the two 2026-11-30 gesture tests on the Colmi R12 (ring C, the hardware notes (not published),
     "First contact, 2026-11-30 (ring C, the R12)"), where no 6E40 packets were seen. But the R12 runs different
     firmware (RT11CR_1.00.08_250514), so this is not confirmed there.
6. Camera remote: `02 04` -> the ring sends `02 02` on shake.
7. `a1 03` axes are X, Y, Z in that order. The value freezes when the ring is still. Scale 8192 LSB/g.
8. Expect delayed step counts (12 steps by day, 25 at night must pass first) and no steps while charging.
9. Sleep detection turns on the PPG every 5 minutes during candidate sleep and after 3 h of sleep (until 8 samples are
   collected), and every 2nd minute in the wake-candidate state. This is independent of the HR interval setting, and it
   costs battery.
10. Never send `fe` (fake sleep) or `c7` writes.
11. Sleeps of 180 minutes or less, and a second night on the same day, are stored as naps. They arrive in the `0x3e`
    nap data, not in the main sleep record (section 6.6).
12. When the ring lies still for more than 2.5 h, or is off the finger for 2+ minutes, the sleep engine enters
    LOCKOUT. All automatic HR, SpO2, stress, HRV and temperature measurements are suppressed until a movement-triggered
    wear check finds the ring worn. Gaps in automatic data after the ring sat on a table are expected.
13. Shake-for-photo (`02 04`) gets no reply while charging.

Firmware improvement ideas, if a custom build is ever made:

- raise ODR while a tap mode is armed
- expose tap sensitivity (hard-coded to 1)
- replace the random stage generator with real staging from HR and motion
- persist the tap mode
- fix the finalize logic so that valid short nights are not filed as naps while invalid nights are kept as nights

Roadmap status:

- The random stage generator is R3 (draft `r6-sleep-no-random-stages.patch`, untested on hardware).
- Tap sensitivity and persisting the tap mode are a later roadmap item.
- Raising ODR and the nap-finalize fix have no roadmap item yet.

## 12. Naming corrections vs other symbol files [confirmed: spot-checked 0x831f48 (read), 0x832e44 (c7), 0x8332c8, 0x84453c/0x844684/0x844858, 0x840818]

`02-cmd_6e40.csv` labels these as HR or sleep-stage functions. They are really accelerometer or sleep-state functions,
and the 06 file wins:

| Address | What it really is |
|---|---|
| 0x831e50, 0x831eb6 | accel reads @0x19, not HR |
| 0x831f48 | read, not write |
| 0x8321aa/0x8321c6 | STK8321 config |
| 0x832b2a | accel chip id |
| 0x832e44 | `c7` accel register |
| 0x8332c8 | shake-photo enable |
| 0x84453c / 0x844684 / 0x844858 | wake-candidate / asleep / monitor states, not light/deep/wake |
| 0x840818 | record finalize, not onset check |
| 0x8336f6, 0x838a3e, 0x8389e6 | gesture event path |

**Status after the final merge:** the reconciliation ([doc 13 §5](13-verification.md)) kept the 02 names for four of
these. Those Ghidra names are wrong:

| Address | Ghidra name | What it really is |
|---|---|---|
| 0x831eb6 | `hr_reg_read` | an accel read of 1 byte at 0x19 |
| 0x831f48 | `i2c_write_bus19` | a READ at 0x19 |
| 0x832b2a | `hr_sensor_id_get` | the accelerometer chip id 0x20bda0 |
| 0x832e44 | `cmd_c7_sensor_reg` (plate comment says HR sensor) | the accelerometer |

- The 06 names are in each plate comment as alternatives (`tools/ghidra/symbols/10-gap4.csv`).
- In Ghidra, 0x8336f6 is `gesture_event_post` and 0x838a3e is `hid_report_queue`.
- Fixing the Ghidra names needs rows in `tools/ghidra/symbols/11-final.csv` and a re-run. This is not done.

## 13. Open questions

- Identity of chip 'H' (I2C 0x20, tag-based FIFO).
- (Answered: PRNG seeding. It is seeded from a boot-time hardware random value and re-seeded by the BP helper, so the
  pattern is not repeatable; see 6.5.)
- Exact ROM semantics of 0x13694 (`os_timer_restart`): does the 800 ms period persist (likely)?
- Caller of `sleep_input_event` case 6 (+30 activity).
- Whether the LIS2DW12 ignores bit 7 of the sub-address (affects the `c7` WHO_AM_I check).
- Exact distribution of `sleep_random_split` [sleep_rand_duration] 0x840e2c (uses a square root, roughly triangular).
- Exact reply layout of `c7` reads.
- Who reads the per-hour active-minute array 0x208acc (maybe a bulk command).
- Names of sport types used by `77`.
- 2-sample axis averages written to 0x2085f4/f6/f8 have no readers.
- Meaning of the `a1 05` value (0x834242).
- ~~LIS2DW12 identity~~: **confirmed.** The byte at offset 0xBDA0 of a RAM dump of the test ring (`gs_chip_id`
  0x20BDA0, not published) is **0x44**. So the driver read WHO_AM_I = 0x44 at I2C 0x19: LIS2DW12. It was read offline
  with `python -I`, printing only that byte, with no ring contact.

  Original note, kept for reference:
  - LIS2DW12 identity can be settled offline, with no ring contact. `gs_detect_chip` 0x8323de stores 0x44 ("D") in
    `gs_chip_id` (RAM 0x20BDA0) only after reading WHO_AM_I (reg 0x0f) = 0x44 at I2C 0x19.
  - Read the single byte at file offset 0xBDA0 of the gate-3 RAM dump, a ring dump (not published) (base 0x200000,
    vendor image running).
  - Values: 0x44 = LIS2DW12 path; 0x11 = another 0x19 device (LIS3DH-compatible); 0x23 = STK8321; 0x48 = chip "H";
    0x00 = not detected (any other value: detection fell through, see 2.1).
  - Print only that byte, because dump D also holds pairing data.
  - The `c7 01 0f 01` route (bit-7 caveat, 9.2) needs an explicit go-ahead and is refused once h1 is installed
    ([doc 17 §2](17-hardening.md)).
  - Status at the time of that note: not done yet.
- Accelerometer ODR on the D path. (Answered: 25 Hz from the datasheet table, see 2.2; not yet measured from a capture.
  The Ghidra symbol comment in `tools/ghidra/symbols/06-accel.csv` still says 12.5 Hz.)

## 14. Verification log (adversarial pass)

The verifier re-read 21 claims (12 held, 9 fixed). The sources were the Ghidra decompilation
(`tools/ghidra/out/decomp`), raw Thumb disassembly (`tools/disasm.py`, `hexdump.py`) and our captures (`a1 03` and
`73 12` frames). (Counts corrected to match the list below; the original notes were not re-checked.)

- **Held (12):**
  - LIS2DW12 streaming and wake register values (the register values held; the ODR reading of 0x32 was corrected to
    25 Hz, see 2.2)
  - 82-sample ring buffer
  - isqrt/IIR filter constants
  - validator period windows
  - 07:00-21:59 threshold window and 10..40 clamp
  - stride/calorie formulas (constant 28+1/28+3 from init data)
  - day-step cap 99999
  - hour record layout, `73 04` and slot math
  - `73 12` layout and units (capture)
  - sleep window table bytes
  - `a1 03` layout (code and capture)
  - tap-mode action table and HID bit mapping
- **Fixed (9):**
  - tap axes (X/Y/Z, not Z only)
  - 75-sample mean of filt, not s
  - extremum window position and latency
  - peak validation (outliers are tentative, not rejected) and the double-step rule
  - boot threshold (12, not 15)
  - tap mode survives disconnect
  - sleep-engine details: lockout on more than 150 still minutes, stillness-not-wear discard, wear-check schedule,
    `sleep_input_event` cases 3 and 6
  - finalisation branches and nap-store filing
  - PRNG identity (armcc lagged-Fibonacci, not glibc) and seeding; capture file name and per-step capture values; `02`
    reply conditions; `c7` read caveat
- **Removed:** the claim that 33.2 cal/step "fits" the 170 cm / 70 kg example (replaced by the per-step capture
  values).
