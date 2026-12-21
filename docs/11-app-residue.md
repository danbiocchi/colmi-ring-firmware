# 11 - Gap package 2: calendar helpers, name formatting, module hook stubs, touch/gesture residue, chip 'H' code, and the "GPIO21" (VC30F) module

**In plain words.** This doc covers a mixed set of R09 firmware functions that earlier docs left unexplained. It
shows how the ring counts days and dates (local time, no time zone), how it builds its Bluetooth name, and where
empty "hook" functions sit that custom firmware can use to add behaviour. It also shows that a block thought to be a
generic GPIO module is the heart-rate sensor module, and it lists dead code that never runs on the ring: touch-panel
and gesture code that most likely comes from watch products, and two unused functions for an accelerometer chip
('H') that the test ring does not use.

Firmware: `RT09CR2_3.00.03_260929.bin` (test R09, hw RT09CR2_V3.0). Static analysis only.
Symbols: `tools/ghidra/symbols/10-gap2.csv`. Address = file offset - 0x50 + 0x826000.

Confidence tags:
- **[confirmed]**: read from disassembly or bytes.
- **[inferred]**: best interpretation.

"Dead" below means no reference of any kind was found:
- no BL call (BL is the ARM call instruction), either from flash code or from the RAM-copied init code at
  0x846fb0 -> 0x207c00;
- no literal pointer (addr or addr|1);
- no ADR (an address loaded relative to the program counter);
- no 16-bit B/Bcc tail branch. This last check uses the new script `tools/brefs.py`.

Other terms: **DLPS** is the chip's deep low-power sleep state. A **qc module** is one unit of the vendor's app
framework. Its descriptor holds five hooks: init, DLPS enter, DLPS exit, DLPS allowed and wake check (doc 01 §8.2).
The **hub** is the firmware task that routes sensor messages (doc 01).

## 1. Summary

| Group | Functions | State | Why it matters |
|---|---|---|---|
| Calendar / time math | 0x8283a4-0x82877c: 20 functions (17 analysed here + `secs_to_date`, `rtc_get_day_index`, `day_number_to_date` from earlier docs) + tables 0x8452a8/0x8452d8 | of the 17: 6 live, 11 dead (all 3 earlier ones are live) | Defines the day index, the date fields and the weekday that history records and replies use |
| Formatting | `snprintf` 0x83db70, `dbg_hexdump_format_unused` 0x830896 | live / dead | `snprintf` builds the advertised and GAP name (`O_%s_%01X...`) |
| Module hook stubs | 0x829f82, 0x829f98, 0x829f9a, 0x829fa6, 0x829fb2/ba/c2, 0x8308ee, 0x8308f0, 0x831abe, 0x834838, 0x833a18 | live (called) but empty | Natural insertion points for custom firmware |
| Misc dead wrappers | 0x831a5e, 0x82afd4 | dead | none |
| Chip 'H' accelerometer | 0x8332d2 config, 0x8335b0 FIFO stream | dead | Answers part of the doc 06 open question |
| Touch panel / HID residue | 0x8337a0, 0x8337a6, 0x8338ba, 0x833908, 0x833a14, and `hid_active_push` 0x833990 | dead | Explains the 0x20bfd4 block and doc 01 Q7 |
| "GPIO21 module" = VC30F HR sensor qc module | 0x833ab4-0x833ce6 | live (except 0x833c6c, 0x833c84) | Shows how the HR sensor interrupt and DLPS work |

## 2. Calendar and time math [confirmed]

### 2.1 Data formats

All calendar code uses one time base: **local wall-clock seconds since 2000-01-01 00:00:00** (`secs2000`). The
firmware has no time zone and no DST (see doc 01 §7.1, doc 04 §8). Three byte-struct formats are used:

| Name | Bytes | Meaning |
|---|---|---|
| `ymd` | `yy mm dd` | yy = year - 2000 (0..99), mm 1..12, dd 1..31, all binary (not BCD) |
| `datetime6` | `yy mm dd hh mi ss` | binary |
| `hms` | `hh mi ss` | binary |

Two numbering schemes exist for days, and they differ by one:

- **day number** (`date_to_day_number` 0x8283fe): 2000-01-01 = **1**.
- **day index** (`rtc_get_day_index` 0x828696 = secs2000/86400, `date_to_day_index` 0x82868a,
  `day_number_to_date` 0x8286ea): 2000-01-01 = **0**. The history stores use this one (activity ring lookup by
  day, `cmd_43` reply date).

### 2.2 Functions

| Address | Name | Behaviour |
|---|---|---|
| 0x8283a4 | `date_is_leap_year(year)` | Gregorian rule: %400, or %4 and not %100 |
| 0x8283cc | `date_days_in_month(yy, m)` | Feb 28/29; months 1-7: odd = 31; months 8-12: even = 31; else 30 |
| 0x8283fe | `date_to_day_number(ymd*)` | Sum of the year lengths since 2000, the earlier month lengths and dd. **Writes clamped values back into the caller's buffer**: yy>99 -> 99, mm>12 -> 12, dd>month length -> last day. dd=0 or mm=0 are accepted (dd=0 means the last day of the previous month; mm=0 counts like January but clamps dd to 30, because `date_days_in_month(yy, 0)` = 30). 6 caller functions |
| 0x82847a | `date_month_seconds(year, m)` | Table lookup: 0x8452a8 (normal) or 0x8452d8 (leap), u32 seconds per month |
| 0x82876a | `date_year_seconds(year)` | 31 536 000 or 31 622 400 |
| 0x8284ca | `secs_to_date(out6, secs)` (named in 04) | Subtracts whole years from 2000, then whole months. dd = rem/86400+1, then h, m, s. Writes `yy` as `(year+0x30)&0xff`, the same as year-2000 |
| 0x828618 | `datetime_to_secs2000(dt6*)` (**rename** of `bcd_datetime_to_seconds`) | (day_number-1)*86400 + h*3600 + m*60 + s. The input is binary: `cmd_01` converts BCD with 0x82e02c first. Also clamps the buffer |
| 0x8286ea | `day_number_to_date(day_index, out3)` (named in 02) | Takes a 0-based day index and produces `yy mm dd` |
| 0x828498 | `date_weekday(yy, mm, dd)` | (day_number+4)%7+1, **ISO 1 = Monday .. 7 = Sunday** (2000-01-01 = 6, Saturday). Dead |
| 0x8286be / 0x8286d6 | `rtc_weekday_now()` / `secs2000_weekday(s)` | (s/86400+5)%7+1, the same ISO convention. Dead |
| 0x8284b4 | `date_diff_days(a, b)` | s16 day_number difference. Dead |
| 0x82854a | `date_minus_days(ymd*, n)` | Returns the date n days earlier, packed as u32 `yy | mm<<8 | dd<<16`. Dead |
| 0x828578 | `datetime_add_hours(hours, dt6*, out6*)` | Shifts by whole hours. This looks like a time-zone helper, but **nothing calls it**. Dead |
| 0x828650 / 0x828662 | `rtc_now_to_datetime(out6)` / `rtc_now_to_hms(out3)` | Dead |
| 0x828754 / 0x828564 | `time_hms_to_secs` / `time_hms_diff_secs` | Dead (the second is the only caller of the first) |

Live callers:
- `secs_to_date` is called from `minute_scheduler` 0x8271b2, `sport_log_list` 0x83124a and the dead helpers.
- `day_number_to_date` is called from `cmd_43_activity_history` 0x82c36e, which converts the reply date to BCD with
  0x82e04a.
- `datetime_to_secs2000` is called from `cmd_01_set_time` 0x82a96a.

### 2.3 What the app needs from this

1. **Day boundaries are local midnight** of whatever clock the app last set with `01` (BCD local time). The day
   index is `floor(secs2000 / 86400)`. `daily_midnight_tasks` runs when `secs2000 % 86400 == 0` (doc 01). If the
   phone changes time zone, the ring's "day" moves only after the next `01`.
2. **Invalid dates are corrected, not rejected.** `01` with, for example, 31 Feb stores 28/29 Feb. The clamp writes
   back into the parsed buffer before the seconds are computed. Day 0 also passes. Send valid dates.
3. **Range:** yy is clamped to 99, so the calendar ends at 2099-12-31. The leap rule is correct over the whole
   range.
4. **Weekday convention** (if a future command reports one): ISO 1 = Mon .. 7 = Sun. No live code in this build
   computes a weekday.
5. **Time zone:** the firmware never applies an offset itself. The only fixed offset in the image is the UTC+8
   "unix" time used for workout timestamps (`+946 656 000`, docs 03 section 7 and 04 section 8.3).
   `sport_log_list` reverses it with `-946 656 000` before calling `secs_to_date`. `datetime_add_hours` would be
   the obvious place for a configurable offset in custom firmware.

## 3. Formatting

**`snprintf` 0x83db70** is the armcc library routine `snprintf(buf, size, fmt, ...)`.
- It uses the formatter core 0x83f09a with a put-char callback 0x83f0ca that stops at `buf+size-1`, then writes a
  NUL terminator (0x83f0c0). With size 0 it writes nothing. It returns the formatted length.
- It has 4 call sites. Three are BL sites in `adv_data_build` 0x82d2e8, each with size 0x18. They are shared by
  four formats: `O_%s_%01X%01X%01X%01X`, `%s_%01X%01X%01X%01X`, plain `%s` at 0x82d74c (setting byte 0xa2 or mode
  4) and `O_%s` (see doc 07). The fourth is the function below.
- The name buffer 0x208c53 is 24 bytes, so **the snprintf paths cut names at 23 characters**.

*(Corrected in verification.)* That bound does not cover every path:
- `adv_data_build` also builds the name with `strcat` 0x83df20 (optional `O_` + the string at 0x208a56 + `_XXXX`,
  when `(0x208a76 & 3) == 1`).
- It also uses `sprintf` 0x83db48 (`"%s"` "COLMI Ring 2", and `_%02X` at 0x208c5a). Neither the `strcat` nor the
  `sprintf` path is bounded.
- In the snprintf paths that take the name from settings 0x2089b8, the `%s` source is 8 bytes copied into a zeroed
  0x1c-byte stack buffer, so those names are at most 15 characters.
- The paths that use the string at 0x2089c7 have no visible length limit.
- After the 0xa5 `O_%s_...` form, `adv_data_build` checks `strlen > 12` (0x82d444).

**`dbg_hexdump_format_unused` 0x830896**(?, ?, buf, n) allocates `n*8+8` bytes. For each byte it formats
`"(%02d)%02x"` (1-based index and hex byte, 6 characters) at a stride of 6. Then it frees the buffer **without
printing it**: the log call was removed at build time. It is dead and has no effect on the advertising data. Its
only link to `adv_data_build` is that both use `snprintf`.

## 4. Module hook stubs (hook points for custom firmware) [confirmed]

These are the 2-byte (`bx lr`) and 8-byte (flag store) functions that the vendor's qc framework still calls at fixed
lifecycle points. Replacing one with a BL or B to new code is the least invasive way to add behaviour, because the
call site already exists at the right moment.

| Hook | Called from | Moment | Notes |
|---|---|---|---|
| 0x829f98 `hook_bound_start_a` | `bound_modules_start` 0x82751c (first) | (a) boot, when the clock is already valid (`qc_app_task_main` 0x827362); (b) the first `01` that makes the clock valid (`cmd_01` -> thunk 0x827534); (c) resume from soft power-off with a valid clock (0x8276a6). *(Corrected in verification: the thunk is not a day-rollover path; its only caller is `cmd_01`.)* | pair of 0x829f9a |
| 0x829fba `feat_flag_209d30_set` | `bound_modules_start` (2nd) | same | sets u8 0x209d30 = 1 |
| 0x8308f0 `hook_bound_start_b` | `bound_modules_start` (last, after `gs_start`) | same | pair of 0x8308ee |
| 0x829f9a `hook_stop_a` | `pwr_stop_activities` 0x8274ec | power off, reboot, factory reset, OTA | |
| 0x829fc2 `feat_flag_209d30_clear_stop` | `pwr_stop_activities` | same | 0x209d30 = 0 |
| 0x831abe `hook_activity_stop` | `pwr_stop_activities` | same | in the activity module, next to `sleep_state_clear` 0x831aae |
| 0x833a18 `hook_hid_peripheral_off` | `pwr_stop_activities` (live). There is also a BL at 0x8339bc in `hid_active_push` 0x833990 case 2, but that function has no caller | same | inferred: screen/touch/motor off in the watch build. *(Corrected in verification: there is no live `3b` mode-switch path.)* |
| 0x8308ee `hook_stop_b` | `pwr_stop_activities` (last) | same | |
| 0x829fb2 `feat_flag_209d30_clear_init` | `qc_modules_init` 0x827282; `cmd_7c_stage2` 0x82c51a (unreachable) | boot; bind-ID change | 0x209d30 = 0 |
| 0x829fa6 `hook_day_data_flush` | `daily_midnight_tasks` 0x8275f6 (before `activity_daily_reset`); `pwr_flush_history` 0x827606 (after `activity_flush`) | local midnight; before power off, reboot or OTA (`pwr_flush_history` reason 1/2/3) when the time is valid | next to the compiled-out 5b day reader stub 0x829fa8: inferred hook of a removed per-day summary store |
| 0x829f82 `hook_hour_commit_a(reason)` | `hourly_history_commit` / `spo2_hour_tick` 0x834752 | minute 0 of each hour and a `01` time change (r0 = 0), and the power-off / reboot / OTA flush (r0 = 1 / 2 / 3), passed through | after `spo2_flush_hour` 0x834514 |
| 0x834838 `hook_hour_commit_b()` | same, last call | same | |

`feat_running_flag_209d30` (u8 at 0x209d30) is **written but never read**. It is the run flag of a removed module,
and a free RAM byte that already follows the start/stop lifecycle.

Two more dead wrappers sit here:
- 0x831a5e `activity_find_days_ago(n)` = `activity_find_day(day_index - n)`.
- 0x82afd4 `cmd_0d_stage2_unused` = `stub_op0d_noop` + the `0d` reply sender 0x82afa6. Stage 1 inlines the same
  sequence at 0x82badc/0x82bae0, so this copy is unreachable. The `0d` stack-leak note in doc 02 is unchanged.

## 5. The "GPIO21 module" is the VC30F HR-sensor qc module [confirmed]

The 04-storage CSV called 0x833ab4-0x833ce6 "gpio21_mod_*", which was a misclassification. Pin number 0x21 is
**P4_1** (`GPIO_GetPin`: 0x21 -> bit 29). That is the interrupt line of the VC30F, the heart-rate sensor (doc 01
vector table: GPIO_Group1 bit 29). The functions are the entries of `mod_desc_hr` 0x8459d8:

```
0x8459d8  +0x00 init          0x833b53  vc30f_mod_init        -> vc30f_int_gpio_init + i2c0_init
          +0x04 dlps_enter    0x833bfd  vc30f_mod_dlps_enter
          +0x08 dlps_exit     0x833c35  vc30f_mod_dlps_exit
          +0x0c dlps_allowed  0x833b5f  returns i2c_idle (u8 0x208544)
          +0x10 wake_check    0x833bfb  thunk -> vc30f_mod_wake_check 0x833bb6
```

The module is registered by `vc30f_mod_register` 0x833ce6, the first call of `qc_modules_register_all` 0x83086e.

- **`vc30f_int_gpio_init` 0x833ab4** runs these steps:
  - Pinmux(P4_1, 0x5a);
  - Pad_Config(P4_1, SW mode, power on, pull arg 1 = pull-down, output off);
  - GPIO clock on;
  - GPIO_Init: input, interrupt enabled, edge triggered, polarity field 1, no debounce;
  - NVIC IRQ 29 at priority 3;
  - `System_WakeUpPinEnable(P4_1, pol 0, no debounce)`;
  - clear pending.

  The function ends with the pin interrupt **masked**. The ISR re-enable path and the wake check unmask it.
- **`vc30f_int_isr` 0x833b64** is called from the RAM `GPIO_Group1_Handler` at 0x207d0e and from the wake check. It
  disables, masks and clears the pin interrupt. Then it posts hub message `{type 3, sub 0, param 0}`, which is "HR
  sample ready" (`hr_on_data_ready`, doc 05). The second argument 0x59 is passed to `send_msg_to_hub_task`. Then it
  re-enables and unmasks the interrupt.
- **`vc30f_mod_wake_check` 0x833bb6** checks whether P4_1 caused the DLPS wake.
  - If it did, it clears the wake-pending bit and reads the pin.
    - Pin high: re-arm the wake for low (pol 1) and return 1.
    - Pin low: re-arm the wake for high (pol 0), call `vc30f_int_isr`, and return 1.
  - If P4_1 did not cause the wake, return 0.

  This gives a both-edge wake. The sample-ready post happens on the wake that finds the pin low, which makes up for
  the GPIO edge lost while in DLPS [inferred].
- **DLPS enter 0x833bfc:** the I2C0 pads P2_4/P2_5 go to SW mode with pull arg 0 (pull-up, per doc 08 and
  10-gap1), output off, so the bus idles high. P4_1 goes to SW mode with pull-down.
- **DLPS exit 0x833c34:** the same pads go back to pinmux mode (I2C0 and GPIO).
- **Dead driver API:** `vc30f_int_set_enabled(en)` 0x833c84 and `vc30f_data_ready_post_unused` 0x833c6c (a hub
  type-3 post without GPIO handling, argument 0x66).
- **Observation:** init leaves P4_1 in SW pad mode. Pinmux mode is first restored by `dlps_exit`. Because the ring
  enters DLPS within moments of boot, this does no harm. Keep it in mind if DLPS is ever disabled in a custom build.

For the app: the HR data flow is interrupt-driven. Each VC30F INT pulse becomes one hub type-3 message, even across
DLPS. The ring cannot enter DLPS while an I2C transfer is running (`dlps_allowed` = `i2c_idle`).

## 6. Chip 'H' accelerometer code (dead) [confirmed code, inferred purpose]

Doc 06 lists a supported chip 'H' (id 0x48, I2C device 0x20, FIFO with tag bytes). Two more functions for it exist,
and neither has a caller.

**`gsH_config_unused` 0x8332d2** spans 0x8332d2-0x8335a6. Ghidra cut it at 0x833518, because a literal pool is
embedded at 0x8334fc-0x83358b and `b 0x83358c` at 0x8334fa jumps over it. Every step is a read-modify-write through
`gs_i2c_read_20` / `gs_i2c_write_20(reg, value)`:

```
0x47 |= 0x1a
0x16  = 0x80
0x15  = (v & 0x2f) | 0x0e
0x13 |= 0x08
0x30 &= 0xe7
0x31  = (v & 0x81) | 0x1e
0x32  = v                        (rewrite)
0x31 |= 0x01 ; 0x32 &= 0xfe ; delay 10 ms ; 0x12 = (v & 0xfb) | 0x04 ; 0x32 &= 0xfe ; delay 10 ms
0x13 |= 0x20 ; 0x10 |= 0x10
0x31 |= 0x01 ; 0x32 |= 0x01 ; delay 10 ms ; 0x12 = (v & 0xfb) | 0x04 ; 0x32 &= 0xfe ; delay 10 ms
0x14  = (v & 0x03) | 0x94
0x12  = (v & 0xfb) | 0x04
```

**`gsH_fifo_tag1e_stream_unused` 0x8335b0** sits in the "undefined" range 0x833518-0x833670:

```
n = read(0x27) & 0x3f, capped at 32
repeat n: tag = read(0x40); if (tag >> 3) == 0x1e:
    b[6] = read(0x41, 6); x = (s16)(b0 | b1<<8)
    v = (u16)(int)(x / 1311.0 * 1000.0 + 32768.0)
    if idx(0x20bdaa) >= 14: send 6E40 frame opcode 0x31 with 14 bytes of 0x20bdc0; idx = 0
    append v big-endian to 0x20bdc0
```

So chip H has a second FIFO channel (tag 0x1e). Its first 16-bit word is scaled by 1/1311 and offset to an unsigned
32768-centred value. It was once streamed to the app as `31` frames of 7 big-endian samples. **This build never
sends `31` frames.**

Identity hint [inferred, unverified]: WHO_AM_I at 0x0f, CTRL at 0x10-0x16, a device-enable register at 0x3e, a FIFO
tag at 0x40 and data at 0x41-0x46 match the layout of ST's newer tagged-FIFO accelerometers (LIS2DUX family). The
extra channel would fit their analog (Qvar/electrode) input. The id 0x48 checked here was not matched to a
datasheet. The test ring uses the LIS2DW12 ('D') path, so none of this runs.

The rest of 0x833518-0x833670 is:
- the tail of the pool (strings `gsensor_read_timer_id`, `gsensor_shake_flag_timer_id`,
  `..\..\..\qc_code\app_module\gsensor\lis3dh_spi.c`);
- the end of 0x8332d2 at 0x83358c-0x8335a6;
- `gs_config_active_alias` 0x8335a8 (already named);
- the FIFO reader above, and its pool at 0x833664.

No hidden live code is there.

## 7. Touch-panel / HID residue at 0x20bfd4 and doc 01 Q7 [confirmed code, inferred origin]

The unit at 0x83378c-0x833a2a holds the hub type-5 handler, HID (human interface device) key and tap helpers, and
stubs. The unit also contains **touch controller code**:

- `tp_i2c_read_stub` 0x833a14 `(reg, buf, len)` always returns 0. No touch bus exists on the ring.
- `tp_chip_id_probe` 0x8337a6 reads register 0xA7. IDs 0xB4 -> type 2, and 0xB5/0xB6/0xB7/0xB9 -> type 3, are
  stored in `tp_chip_type` 0x20bfd5. The getter is 0x8337a0. These are the chip-ID values of the CST816 family of
  capacitive touch controllers.
- `tp_gesture_read` 0x833908 (**rename**: 02 called it `hid_release_report`) reads 8 bytes from touch register
  0x01. Through `gesture_event_post` 0x838a3e it maps gesture codes:
  - 1/2 (swipe up/down) -> event 6 with +1/-1;
  - 5 or 0x0B (click / double click) -> event 1;
  - 0x0C (long press) -> event 2.

  These are CST816 gesture IDs.
- `tp_timer_active_mark` 0x8338ba: if the timer at 0x20bfdc is running, set 0x20bff8 = 5. Neither global is used
  anywhere else.
- All of these are dead. The key and tap helpers 0x8337ec/0x833814/0x833838/0x833860/0x8338a2/0x8338ea in the same
  block also have no callers.

*(Corrected in verification.)* `hid_active_push` 0x833990 is dead too. It has no BL, B or Bcc reference, no literal
(addr or addr|1) and no reference from the RAM-copied block. It is the only writer of `hid_active` 0x20bfd8 and of
the hid flag 0x20bfd7, so `hid_active` stays 0 and `hid_active_get` 0x833902 always returns 0.

The live parts of the block are:
- `hub_post_type5` 0x833966;
- the sleep latch 0x833984/0x83398a;
- `hid_flag_get` 0x83397e;
- `hid_active_get` 0x833902;
- `hook_nop_833964` (boot);
- the hook 0x833a18 (from `pwr_stop_activities` only);
- `stub_833a10` (from 0x833d64);
- `tp_capability_get` 0x833a28.

Doc 08's "gesture/sensor mode switch (0x833990)" LED row describes code that never runs in this build (doc 02 §5.2
`3b 01` already says `hid_active` is always 0; updated).

Layout of the 0x20bfd4 block:

| Offset | Content |
|---|---|
| +0 | touch-event pending |
| +1 | tp_chip_type |
| +2 | tap count |
| +3 | hid flag |
| +4 | hid_active |
| +5 | sleep-notify latch |
| +8 | unused timer handle |
| +0xc | key timer |
| +0x10 | tap timer |
| +0x14..0x17 | key code, state and timer-running flag |
| +0x24 | unused state byte |

**Q7 (hub type 5 empty handler):** the handler lives in the same compilation unit as the stubbed touch-panel and HID
code. This shared watch/ring "UI" module had its display, touch and haptics parts stubbed out for the ring. The most
likely reading [inferred] is that type-5 events (sleep-state change, gesture-mode change, DE5B events, and so on)
were UI notifications (screen or vibration) in watch products. They are dropped on purpose here. The handler is a
good place for custom firmware to react to those events, for example with LED feedback.

## 8. Corrections for other partitions

- `bcd_datetime_to_seconds` 0x828618 (01/02): the input is binary, so the function is renamed
  `datetime_to_secs2000`.
- `hid_release_report` 0x833908 (02): renamed `tp_gesture_read`. It is a dead touch-panel reader.
- 04-storage `gpio21_mod_*` 0x833ab4-0x833ce6: this is the VC30F module (section 5), not a platform GPIO module.
- 02 `i2c_access_bus20` / `delay_ms_wrapper` agree with 06 `gs_i2c_read_20` / `gs_delay_ms`. They are the
  accelerometer driver's shared helpers. *(Corrected in verification: an earlier version said 0x8332d2 was their
  only caller outside the probe.)*
  - 0x831fae / 0x831fe2 are also called by `gs_config_active` 0x83225e, `gs_detect_chip` 0x8323de,
    `gs_fifo_read_to_ring` 0x8324f4 (read only) and the dead 0x8335b0 (read only).
  - `gs_delay_ms` 0x832014 is also called by `gs_detect_chip` and `gs_probe_and_reset` 0x832488.
- 02 `hid_active_push` 0x833990 is dead (section 7). The `3b` gesture-mode handling in doc 02 does not go through
  it.

## 9. Open questions

1. The exact part number of chip 'H' (WHO_AM_I 0x48 at I2C 0x20). The meaning of FIFO tag 0x1e and of the 1/1311
   scale.
2. The polarity semantics of the GPIO_Init field for P4_1 (rising or falling edge in active mode). The DLPS path is
   both-edge.
3. What the removed module behind 0x209d30 and the hooks 0x829fa6 / 0x829f82 / 0x834838 did. Nothing in the image
   shows it. A per-day summary store fits 0x829fa6 and the empty 5b reader.
