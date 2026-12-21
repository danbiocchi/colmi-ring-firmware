# 08 - Battery, charging, temperature and peripherals

**In plain words.** This doc explains how the R09 firmware handles power: how it measures the battery, how it
charges, how it powers off, how it drives its LEDs and how it reads skin temperature. The battery percent the ring
reports is a heavily smoothed estimate, while the raw battery voltage is available from the `a0` command. `08 01`
powers the ring off and `08 00` reboots it (an earlier audit had these two swapped). The skin temperature is remapped so
it never reads below 34.5 °C. When no reading arrives in time, or a live reading is below 35.0 °C, the firmware
reports a random value instead.

Firmware: `RT09CR2_3.00.03_260929` (Colmi R09, hardware RT09CR2_V3.0). Static analysis only.

Addresses are Ghidra/flash addresses (file offset − 0x50 + 0x826000). Names are this chapter's working names (mostly
from `tools/ghidra/symbols/08-power.csv`). The Ghidra project and `tools/ghidra/out/` use the final names
(`symbols/10-gap4.csv`, `11-final.csv`). Where they differ, search by address; the table in §12.1 lists them.

**Which image this describes.** The vendor image 3.00.03. u1 (the vendor image plus a receive bound on the update
path) and h1 (the hardening image) are test images. Everything here applies unchanged to u1, because u1 and h1 do not
change the power code. h1 refuses `9c` (§5.1) and `a1 01/06/07`. `08 00` / `08 01`
keep working ([doc 17 §2](17-hardening.md)).

Confidence tags:
- **confirmed**: read directly from the instructions and cross-checked.
- **likely**: clear from the code, but a detail (the meaning of a register bit, a colour, a vendor enum) is not
  proven.
- **inferred**: a reasoned guess.

Terms used in this doc:
- **ADC**: the chip's analog-to-digital converter. It reads the battery voltage.
- **I2C**: the two-wire bus the chip uses to talk to the charger, the accelerometer and the heart-rate sensor.
- **VC30F**: the heart-rate/SpO2 sensor chip. Its LEDs are the PPG LEDs (PPG is the optical heart-rate measurement).
- **DLPS**: Realtek's deep low-power state.
- **NTC**: a thermistor, a resistor whose value changes with temperature.
- **Ship mode**: the charger turns the battery off, and the ring wakes only when it is put on the charger.
- **Shown %**: the battery percent the ring reports.
- **OTA**: an over-the-air firmware update.
- **FTL**: flash translation layer, the ROM's record store in flash.
- **6E40, DE5B**: the ring's two Bluetooth channels. 6E40 carries commands ([doc 02](02-cmd-6e40.md)); DE5B carries
  bulk data and updates ([doc 03](03-bulk-de5b.md)).

---

## 1. Overview

| Area | What the firmware does | Confidence |
|---|---|---|
| Battery voltage | ADC channel 3 in bypass (0-0.9 V) mode on pad P2_7, scaled ×4.845 for an external divider. 10 conversions per reading, min and max dropped, 8 averaged. | confirmed |
| Battery % | 11-point voltage table, then heavy smoothing: the shown value falls at most 1 % per minute and rises at most ~1.48 % per minute while charging. Kept in the settings block, which reaches flash only on `01` set-time, `08`, `9c`, OTA finish, factory reset and at 0 % (not on every change). | confirmed |
| Charger | An I2C linear-charger IC at 7-bit address **0x07** on I2C0. Interrupt pin P4_0. The firmware sets 16 mA charge current, 4.245 V charge voltage, 500 mA input limit. | confirmed (part number unknown) |
| Charge state machine | Runs in the main `qc_app` task. Polls the charger at 1 Hz only while on the charger. Turns the PPG LEDs into a charge indicator. | confirmed |
| Low battery | No low-battery mode. A "<21 %" flag is written but never read. At 0 % the ring powers itself off (ship mode). | confirmed |
| Power off / reboot | `08 01` = **power off** (charger ship mode, wakes only on the charger). `08 00` = **reboot** after 2 s. The audit had these two swapped. Opcode `9c` (wipe) also ends in **power off**, not a reboot. | confirmed (dispatch, flow); register-bit meaning of "ship mode": likely |
| Skin temperature | 10 kΩ / B3380 NTC read through the VC30F sensor chip. Measured every 30 min. The result is remapped so it never goes below 34.5 °C. If no reading arrives within 50 s, **36.0 or 36.1 °C is made up from a random number**. Live readings below 35.0 °C are replaced by a random 36.0-36.9 °C. | confirmed |
| LEDs | There is no separate status LED. The two PPG LED channels of the VC30F are driven as "colour 1" and "colour 2" indicators (boot, find-device, charging, power-off = 2 fast blinks, opcode 51 custom patterns). | confirmed (which physical colour is which: inferred) |
| Pins | I2C0 SCL P2_4, SDA P2_5; accelerometer INT P2_6; battery ADC P2_7; charger INT P4_0; VC30F INT P4_1. | confirmed |
| I2C | One bus (I2C0, 300 kHz) shared by charger 0x07, accelerometer 0x19 (also 0x1f / 0x20 variants), VC30F 0x33. Automatic bus recovery after 10 consecutive errors. | confirmed |
| Low-power | Realtek DLPS (deep low-power state) with a 4-module callback table. DLPS is blocked while raw-sensor mode 4 (`a1 04`) is active. | confirmed / likely |
| Radio | Advertising every 1000 ms (connectable, all 3 channels). Five connection-parameter profiles, from 7.5 ms up to 250-312.5 ms with latency 5. | confirmed (switching rules confirmed, [07 §8](07-ble.md)) |

---

## 2. Pin and bus map (confirmed)

Realtek pad numbering: `P<port>_<bit>` = port×8 + bit.

| Pad | Name | Use | Set up by |
|---|---|---|---|
| 0x14 | P2_4 | I2C0 SCL (pinmux func 5), pull-up | `i2c0_init` 0x833a2c |
| 0x15 | P2_5 | I2C0 SDA (pinmux func 6), pull-up | `i2c0_init` |
| 0x16 | P2_6 | Accelerometer interrupt (GPIO, DLPS wake pin) | 0x831d14 (accel module) |
| 0x17 | P2_7 | Battery voltage, analog (ADC channel 3, bypass mode), pull-down when sleeping | `battery_adc_init` 0x828c5e |
| 0x20 | P4_0 | Charger IC interrupt: GPIO input, falling edge, NVIC IRQ 29 priority 3, DLPS wake pin | `chg_int_gpio_init` 0x82878c |
| 0x21 | P4_1 | VC30F interrupt (GPIO, DLPS wake pin) | 0x833ab4 (HR module) |

Every GPIO pin uses pinmux value 0x5a (likely "DWGPIO"). The GPIO ISR `GPIO_Group1_Handler` runs from RAM
(0x207cd4). In it, GPIO bit 13 is the charger INT and bit 29 is the VC30F INT.

The factory command `ce` (see audit §3.1a) can read and drive any pad and read or write any I2C address. Nothing
else in normal operation touches other pads.

Logging:
- This image does not set up the UART log pins.
- It does make log calls. 77 functions call the ROM logger `rom_log_buffer` 0x5aa8 (75 in the app's flash code, 2 in
  its RAM-resident code), and 7 call `rom_log_direct` 0x5a06 (`tools/ghidra/out/functions.csv`).
- The Bluetooth stack image hex-dumps SMP key material to the same trace log ([doc 15 §2](15-system-images.md)).
- None of this goes over BLE. Whether it reaches a wired log pin on this PCB is open
  ([doc 15 §7](15-system-images.md)).

**I2C0** (base 0x40015000) is configured by `i2c0_init` 0x833a2c:
- 40 MHz source clock, 300 kHz bus, master mode (field 0x41), 7-bit addresses, ACK on.
- All users take the same mutex `i2c_mutex` (0x208c9c) with a 100 ms wait.
- Transfers wait up to 5 s for the bus to go idle. `i2c_write` / `i2c_write_read` return 0 = ok, 1 = NAK,
  2 = TX-not-ready timeout, 3 = busy timeout.
- `i2c_error_count` 0x833d64 counts consecutive failures (u8 `i2c_err_consec` 0x20c018). At the 10th failure it
  pulses SCL nine times, pulses SDA once and re-initialises the bus (`i2c0_bus_recover` 0x833cf0).
- **Any successful transfer resets both the failure counter and the recovery counter** (`i2c_recover_count`
  0x20c019).
- After a recovery the failure counter continues from 11. If the bus stays dead, the next recovery comes only after
  the u8 wraps (~256 more failures). So the cap of 10 recoveries applies to one unbroken run of failures, not to the
  whole boot. (Verified: decompile + the `param == 0` reset branch. The older reading "at most 10 per boot" is wrong.)

| 7-bit address | Device | Access functions |
|---|---|---|
| 0x07 | Charger IC | `chg_reg_read` 0x828e18 / `chg_reg_write` 0x828e46 |
| 0x19 | accelerometer (SA0 = 1); driver named lis3dh, test ring's chip most likely an ST LIS2DW12 (WHO_AM_I 0x44 path; [doc 06 §2](06-accel.md), inferred from capture data; can be settled offline, [06 §13](06-accel.md)) | 0x831e50 / 0x831e84, 0x831f48 / 0x831f7c |
| 0x1f, 0x20 | Alternative accelerometer parts probed by the gsensor driver (inferred) | 0x831ee2 / 0x831f16, 0x831fae / 0x831fe2 |
| 0x33 | VC30F HR/SpO2 sensor | 0x83504e / 0x835086 |

---

## 3. Battery measurement

### 3.1 ADC read (confirmed)
`battery_adc_read_mv` 0x82893a:

```
ADC_BypassCmd(channel 3, ENABLE)          // AON reg 0x118 bit 3: 0..~0.9 V range
ADC one-shot on schedule slot 0 (all 16 slots are channel 3)
wait for the one-shot-done flag (0x10), read the raw 12-bit value, stop
if batt_adc_cal_ok:                        // factory ADC calibration accepted at boot (flash 0x8002f2, see below)
    mv_pin = ADC_GetVoltage(mode 2, raw)   // Realtek ROM/SDK routine, float
else:
    mv_pin = raw * 0.2511 - 32.7247        // fallback linear fit (double)
return (uint32)(mv_pin * 4.845161)         // external resistor divider
```

The calibration is 31 bytes at flash 0x8002f2 (`flash_adc_calib`, in the system-config/FT sector,
[doc 15 §1](15-system-images.md); also [doc 04 §2](04-storage.md)). It is in flash, not in eFuse. `adc_cal_load`
0x83c930 reads it from `battery_adc_init` 0x828c5e and stores the result in `batt_adc_cal_ok` 0x209ce4.

**On this ring the calibration is accepted.** `batt_adc_cal_ok` is **1** in the gate-3 RAM dump (offset 0x9CE4 of a
RAM dump of the test ring, vendor image running; read offline, only that byte printed). So the ring converts with
`ADC_GetVoltage` and its factory calibration, not with the 0.2511/−32.72 fallback fit. This closes the calibration
part of section 11 question 3.

`battery_adc_average` 0x8289d2 takes 10 readings, drops the largest and the smallest, and returns `sum_of_8 >> 3`.
That is the battery voltage in mV, stored as s16 in `batt_mv` (0x209cee).

Full scale is about 0.9 V × 4.845 ≈ 4.36 V, so a fully charged cell (4.245 V) fits.

### 3.2 Voltage to percent (confirmed)
`battery_mv_to_percent` 0x828a10 uses the table `batt_ocv_table` at 0x845330:

| % | 100 | 90 | 80 | 70 | 60 | 50 | 40 | 30 | 20 | 10 | 0 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| mV | 4080 | 3986 | 3877 | 3858 | 3823 | 3798 | 3765 | 3731 | 3701 | 3581 | 3150 |

```
if mv >= T[0]: return 100
for i in 1..10:
    if mv >= T[i]:
        p = 100 - 10*i + 10*(mv - T[i]) / (T[i-1] - T[i])   // integer division
        return clamp(p, 0, 100)
return 0
```

Note the shape of the table:
- 80 % → 50 % covers only 79 mV.
- Above 4.08 V it always reads 100 %.
- So a small voltage sag under load moves the reading a lot in the middle of the range.

### 3.3 Displayed percent: the filter (confirmed)
The state is in the block at 0x209ce4 (see section 9). There are three entry points.

**At boot**: `charger_probe` arms a 400 ms one-shot timer. Its callback `battery_percent_init` 0x828a7a does:
```
v = mv_to_percent(average_mv())
saved = settings_batt_percent        // 0x208bf0, part of the 100-byte settings block in flash
if |saved - v| <= 20  or  charging:  shown = saved
else:                                 shown = v
if shown < 21: batt_low_flag = 1
saved = shown
```

**Every minute**: `minute_scheduler` 0x8271b2 calls `battery_percent_update` 0x828abe when the clock reaches a whole
minute.
```
v = mv_to_percent(average_mv())               // also stores batt_mv
if not charging:
    if shown != 0:
        if shown <= v:                         // voltage supports the shown value
            if shown < 30 and v > 60:          // recovery jump, e.g. just unplugged
                shown += 1; saved = shown; push 73 0c
            goto done
        shown -= 1                              // voltage lower: step down one
    if saved != shown:
        saved = shown
        if shown == 0: settings_save()
    push 73 0c
    if shown < 21:
        batt_low_flag = 1
        if shown == 0 and raw_sensor_mode != 4: system_power_off()
else:  // charging
    notify sleep module (0x8443f8 event 2)
    if shown < v:
        accum += 1481.48                        // u16, 1000 = 1 %
        if accum >= 1000:
            if shown < 99: shown = min(shown + accum/1000, 99)
            elif shown == 99 and charger_full: shown = 100
            accum %= 1000
            creep = 0; saved = shown; push 73 0c
    elif shown != 100 and shown > 50:
        creep += 1
        if creep >= 5: shown = min(shown+1, 100); creep = 0; saved = shown; push 73 0c
    if shown >= 21: batt_low_flag = 0
done:
    wake the qc_app task
```

What this means:
- While discharging, the shown value can only go **down**, by 1 % per minute at most. The one exception is the
  recovery jump: if the shown value is below 30 % and the voltage reads above 60 %, it goes up by 1 %.
- While charging, it rises by 1 % about every 40.5 s while the voltage supports it. 1481.48 = 100 000 / 67.5, so a
  full 0→99 % takes at least 67.5 minutes. Above 50 % it also creeps up 1 % per 5 minutes, even when the voltage does
  not support it.
- 100 % needs the charger's "charge done" status (section 4.4) or the creep.
- A reboot keeps the old value unless the voltage is more than 20 points away.
- The ±20 rule is why users see 10-15 point jumps after a reboot or a load change.
- **Persistence (confirmed, added by verifier):**
  - `settings_batt_percent` is updated in RAM every time the shown % changes.
  - The settings block is written to flash (`settings_save` 0x829816) only by: `01` set time (0x82a96a),
    `08 00` / `08 01`, `9c`, OTA finish, factory reset, first-boot init, and the 0 % path above.
  - After a crash, watchdog reset or brown-out, the ring restarts from the % saved at the last of these events. That
    is usually the last app connection, because the app sends `01` on connect. Then it applies the ±20 rule.

### 3.4 Reporting (confirmed)
**`03` reply.** `03` → `03 <pct> <charging 0/1> 00 … <crc>` (`cmd_03_battery` 0x82aaa4). `pct` is clamped to 100.

**`73 0c <pct> <charging>` push.** The ring sends it:
- when external power is connected or removed;
- every minute in which the shown % fell (and every minute while it sits at 0);
- whenever it rose while charging.

It is not sent every minute when nothing changed.

Every call of `set_charging_flag` 0x828dba pushes. Unplugging is handled over two state-machine passes about 1 s
apart, so an unplug produces **two** identical `73 0c <pct> 00` frames (read from code).

Captures:
- The R09 capture `20261130-160056-after-fw-sync.jsonl` (made with an earlier version of colmi-ring-tools; firmware
  RT09CR2_3.00.03_260929) matches: `73 0c 64 00` twice about 1 s apart (21:01:05Z / 21:01:06Z, the two-pass unplug),
  then `73 0c 64 01` at 21:01:14Z (found in a review).
- `20261130-154942-r12-gestures-enabled.jsonl` shows the same doubled push, `73 0c 5c 00` x2 then
  `73 0c 5b 00`. But it comes from the R12 (ring label C), firmware RT11CR_1.00.08 (the hardware notes (not
  published) "Our rings"), so it is not evidence for this firmware.

**`a0` gives the raw battery voltage** (confirmed, byte layout re-checked in the decompile):
`a0 <chg id> <0x23 accel ok> <0x21 HR ok> <pct> <mV hi> <mV lo> <calA lo8> <calB hi> <calB lo> … <crc>`
(`cmd_a0_hw_status` 0x827dc6).
- It is a read-only factory status frame with no side effects.
- `chg id` is the charger ID nibble (0x0e when the probe succeeded, 0 if the charger never answered).
- Bytes 7-9 are the two PPG calibration values: byte 7 = low byte of `0x2089f0`, bytes 8-9 = `0x2089e2` big-endian.
  Both are part of the sensor calibration block loaded from FTL 0x000.
- **If either value is 0, every `69` measurement except type 6 is refused with `69 <type> 02`** (0x82b2a8). So a
  zero in bytes 7 or 8-9 explains a ring that answers `69` with error 2.
- The `a1` raw flow can zero them and later restore them (see [05 §6.3](05-hr-spo2.md)).

### 3.5 Timing and cost (confirmed for the schedule; "negligible" is inferred)
One reading is 10 ADC conversions, taken once a minute plus once at boot. The cost is negligible.

---

## 4. Charger IC and the charging state machine

### 4.1 Charger IC (register map confirmed from code; part number unknown)
The charger is at I2C address 0x07. `charger_probe` accepts it only when the high nibble of register 0x0A reads 0xE.
The layout looks like a 1-cell linear charger for wearables (for example the Awinic AW32001 family), but the address
and the ID do not match that part. The meaning of each field comes from the value ranges the firmware writes, so the
bit names are "likely".

| Reg | Bits | Written by | Formula / value | Meaning (likely) |
|---|---|---|---|---|
| 0x00 | 7:4 | `chg_set_vin_dpm_mv` | (mV−3880)/80; set to 4600 → 9 | Input voltage regulation (DPM) |
| 0x00 | 3:0 | `chg_set_iin_limit_ma` | (mA−50)/30; 500 → 15 | Input current limit |
| 0x01 | 3 | `chg_set_charge_enable` | 0 = charge enabled | Charge enable (active low) |
| 0x01 | 2:0 | `chg_set_vbat_low_mv` | (mV−2400)/90, clamp 0..7; 2760 → 4 | Battery low / UVLO threshold |
| 0x02 | 7 | `chg_set_reg2_bit7` | set to 1 once at probe | unknown |
| 0x02 | 5:0 | `chg_set_charge_current_ma` | (mA−8)/8; **16 mA → 1** | Fast-charge current (8..512 mA) |
| 0x03 | 7:4 | `chg_set_discharge_limit_ma` | (mA−200)/200; 2000 → 9 | Battery discharge current limit |
| 0x03 | 3:0 | `chg_set_term_current_ma` | (mA−1)/2; 2 → 0 (= 1 mA) | Termination current |
| 0x04 | 7:2 | `chg_set_vbat_reg_mv` | (mV−3600)/15; 4250 → 43 = **4245 mV** | Charge voltage |
| 0x04 | 1 / 0 | `chg_set_reg4_bit1/0` | bit1 = 1, bit0 = 0 | precharge / recharge options |
| 0x05 | 7 | `chg_set_reg5_bit7` | 0 | unknown |
| 0x05 | 6:5 | `chg_set_watchdog_s` | 0 (off) | I2C watchdog |
| 0x05 | 4 | `chg_set_reg5_bit4` | 1 | termination enable |
| 0x05 | 2:1 | `chg_set_safety_timer_h` | 5 h → code 1 | safety timer |
| 0x06 | 7 | `chg_set_reg6_bit7` | 0 | unknown |
| 0x06 | 5 | `charger_set_ship_mode` | 1 = ship mode | Battery FET off ("ship mode") |
| 0x07 | 7 | `chg_set_reg7_bit7` | 1 | unknown |
| 0x07 | 3:0 | `chg_set_reg7_mv` | (mV−4200)/50; 4500 → 6 | system / OVP voltage |
| 0x08 | 1 | read | 1 = input power good | status: power good |
| 0x08 | 4:3 | read | 0 idle, 1 precharge, 2 fast charge, 3 done | status: charge state |
| 0x0A | 7:4 | read | must be 0xE | chip ID |
| 0x0A | 2 | `chg_set_reg10_bit2` | 1 | unknown |

`charger_apply_defaults` 0x8292b8 writes the whole set above. Of reg 0x0A only bit 2 is ever written, and
`charger_reset_config` writes it a second time. 16 mA ≈ 1 C for the 15-18 mAh cell.

Verification note:
- **Confirmed:** every field position, mask and formula in this table was re-read from the setter decompiles and the
  argument constants in 0x8292b8 (4600, 500, 2760, 16, 2000, 2, 4250, 5, 4500).
- **Likely:** the *physical* meaning of each field and the code→value mapping (for example that ITERM code 0 means
  1 mA, or that safety-timer code 1 means 5 h). These are inferred from the conversion formulas only.
- The values in the "Formula / value" column are what the firmware asks for, not proven charger behaviour.

`charger_no_input` 0x829288 reads reg 8 up to three times. It returns **0** when the read works and "power good" is
set (on the charger), and **1** otherwise. So an I2C failure looks like "no charger".

### 4.2 Events (confirmed)
- Charger INT (P4_0, falling edge) → `chg_int_gpio_isr` 0x8288f8. On wake from DLPS, `chg_int_wake_check` 0x8288e0
  does the same. Both call `charger_post_event` 0x8293a6, which sets `chg_event_pending` and wakes the `qc_app` task.
- A poll timer (`tmr_charger_poll` 0x209d08) posts the same event. It runs at 100 ms periodic after boot until the
  first run, then at 1000 ms periodic while on the charger. It is stopped when unplugged.
- `qc_app` (`app_task_main` 0x8272ce) calls `charger_state_machine` 0x82943a in every loop pass.

### 4.3 State machine (confirmed)
Variables: `chg_charging` (0x209cfe), `chg_configured` (0x209cfd), `chg_full` (0x209d00).

```
charger_state_machine():
  if !chg_event_pending: return
  chg_event_pending = 0
  if chg_charging and chg_configured:            // steady state while on charger
      if charger_no_input() == 0:                 // still on charger
          charger_led_and_full_update(); chg_poll_count++
      else:                                       // just removed
          charger_set_input_state(0)              // push 73 0c, notify sleep module
          led_steady_on(prio 1, colour 0, 10 ms)  // short "off", then LED driver stops
          chg_poll_count = 0
      return
  // not charging, or not yet configured
  pwr_resume_from_soft_off()                      // only acts if sys_state == 1
  try reading reg 8 up to 5 times (10 ms apart); on 5 failures stop the poll timer, return
  if !chg_configured:
      chg_configured = 1
      charger_apply_defaults()
      if charger_no_input() == 0:
          chg_set_charge_enable(1)
          0x8346ee: stop periodic HR and hr_close(0xffff) (all users, LEDs off)
          stop sport mode if active (0x830ad6)
          restart poll timer at 1000 ms periodic
  if charger_no_input() == 0:                      // plugged in
      charger_set_input_state(1)                   // push 73 0c 1
      adv_restart_inhibit = 0                      // undo a1 04
      ble_adv_start_default (0x82cada)             // advertise again: "wake on charger"
  else:                                            // not plugged
      stop poll timer
      charger_reset_config()                       // defaults + reg10 bit2, configured = 0
      charger_set_input_state(0)
      chg_full = 0
```

This was verified against the decompile of 0x82943a. The pseudo-code hides two details:
- The HR stop, the sport stop and the 1 s poll restart happen only on the pass that first configures the charger.
- An unplug takes **two passes**. The steady-state branch only clears `chg_charging` and blanks the LED; the 1 s poll
  timer keeps running and `chg_configured` stays 1. The next poll then stops the timer and resets the charger
  configuration. Each pass pushes `73 0c … 00`.

### 4.4 Charge indicator and "full" (confirmed)
`charger_led_and_full_update` 0x829588 runs once a second while charging:

| reg 8 [4:3] | Action |
|---|---|
| 0 (not charging) | LED off (`led_steady_on(1, 0xff, 10)`) |
| 1, 2 (pre / fast charge) | colour 2 steady for 2 s (refreshed every second, so it looks continuous); `chg_done_count = 0` |
| 3 (done) | colour 2 until `chg_done_count` passes 4 (≈5 s), then `chg_full = 1`; colour 1 once `chg_full` and the shown % is 100 |

The indicator has priority 1, the lowest, so find-device and other blinks override it. Like every LED indicator, it
is skipped while any HR-module user is active (section 6.3).

### 4.5 Effects of being on the charger (confirmed)
While `is_charging()`:
- All automatic measurements are skipped (periodic HR 0x834694, SpO2 0x8343dc, stress 0x834b36, HRV 0x834ccc,
  temperature 0x834f32, 0x834790).
- `69` one-off measurements are refused: reply `69 <type> 01 …` (`02` for type 6).
- `a1` raw sensor is refused: `a1 ff`.
- Plugging in releases **every** HR-module user: 0x8346ee calls `hr_close(0xffff)`, which switches the PPG LEDs off.
  This is the mechanism behind "the charger stops raw mode". The `a1` stream timer (0x827e46) also sees
  `is_charging()` and clears `raw_sensor_mode`.
- Plugging in clears `adv_restart_inhibit` and restarts advertising.
- Added by verifier (confirmed from the `is_charging` callers; effects on the app: likely):
  - `02` (shake/photo mode, 0x82b550) is ignored with **no reply** while charging.
  - `77` sport start (0x82c160) is refused while charging (it stops a running session and starts none).
  - The wear check (0x8340ac, HR user 0x2) is not started while charging.
  - The accelerometer processing (`gs_app_process` 0x832fd4) skips the step-feeding block while charging, so **no
    steps are counted on the charger**.
  - A live `69` measurement already running is aborted with `69 <type> 01` once the ring is put on the charger
    (timer 0x82a0d6, the same path as "not worn").

---

## 5. Power off, reboot and low battery

### 5.1 `08 01` = power off (confirmed; corrects the audit)
The stage-2 dispatcher (0x82c5a0, re-checked) sends `08 00` → 0x8276ac and `08 01` → 0x827626. The audit called
these "power off" and "reboot". The code shows the opposite. Gadgetbridge also uses `08 01` for power off.
`00-known.csv` and its generator also use `system_power_off` 0x827626 and `system_reboot` 0x8276ac (final merge),
and the Ghidra project carries these names.

`system_power_off` 0x827626:
```
if is_charging(): return                       // refused on the charger
sys_state = 1
pwr_disconnect_and_stop_adv()                   // disconnect if connected, stop advertising
pwr_stop_activities()                           // sport, HR, LEDs, ...
os_delay(100)
led_pattern_start(prio 0xd2, colour 2, pattern 3 (100 ms on/off), 2 repeats)   // r3 = 2 in the disassembly
settings_save(); pwr_flush_history(1)
wait while the LED pattern runs (max 1 s)
HR LEDs off
charger_ship_mode_power_off():                 // 0x829548
    charger_apply_defaults()
    up to 3 tries: reg6 bit5 = 1 (ship mode), 20 ms apart
    while charger_no_input(): os_delay(100)     // power disappears here
    WDG_SystemReset(1, 0xd0)                    // only reached if a charger is present
```
Once the battery FET is off, the ring stays dead until power comes back from the charger. Expect "**2** quick
colour-2 blinks (~0.4 s), then gone; reappears only on the charger". (Verifier's check: the call at 0x827644 loads
r3 = 2 repeats, not 3. The decompiler dropped the 4th argument.)

That reg 6 bit 5 is a "ship mode / BATFET off" bit is **likely** (inferred from the behaviour). The outcome does not
depend on it. Even if the bit did nothing, the app task would sit in the `while charger_no_input()` loop with
advertising stopped and the link dropped. So the ring would still look dead until it is put on the charger, and then
reset.

**`9c` also ends here (added by verifier, confirmed).** `cmd_9c` 0x827cb0 handles `9c` and `9c 9c` (which also wipes
all history). It acks, stops the raw timer, clears the HR user mask and then calls 0x827626. So it **powers the ring
off**; it does not reboot it, despite the older label 'wipe + reboot'. On the charger 0x827626 returns at once, so
`9c` then just leaves the ring running. h1 refuses `9c` ([doc 17 §2](17-hardening.md)).

### 5.2 `08 00` = reboot (confirmed)
`system_reboot` 0x8276ac runs, in order:
1. `pwr_stop_activities`;
2. disconnect / stop advertising (0x82d1f6);
3. `adv_mgr_disable`;
4. `pwr_flush_history(2)`;
5. `settings_save`;
6. restarts the 2000 ms one-shot timer `m_ota_write_flag_id` (0x20ab88). Its callback 0x82e3e6 saves the clock into
   0x208be8 and calls `WDG_SystemReset(1, 0xd3)`.

There is no LED. Unlike power off, reboot is **not** refused on the charger.

### 5.3 Low battery (confirmed)
- Below 21 %, `batt_low_flag` (0x209cfb) is set, but **nothing reads it**. There is no low-power mode, no warning push
  and no reduced measuring.
- At 0 %, `battery_percent_update` calls `system_power_off`, unless raw-sensor mode 4 is active. In that case the
  ring runs until the cell's own protection cuts in. Charging and voltage recovery do not matter here, because the
  shown % only falls while discharging.
- The firmware writes 2760 mV into reg1[2:0], which is probably the charger's own battery-low threshold (meaning:
  inferred). The 0 % point of the table is 3150 mV.

### 5.4 System state `sys_state` (0x208c48) (confirmed)
| Value | State |
|---|---|
| 0 | at boot |
| 3 | once `qc_app` is running |
| 1 | while powering off |
| 5 | during factory reset |

`pwr_resume_from_soft_off` 0x827688 brings state 1 back to 3 if a charger event arrives. In practice this is only
reachable if ship mode failed.

### 5.5 Boot indication (confirmed)
`app_task_main` blinks colour 1 twice. The blinks are 100 ms if the stored user config (flash 0x400) was valid, and
300 ms if it had to be rebuilt (first boot / after reset).

---

## 6. LEDs / indicators

### 6.1 Hardware path (confirmed)
There is no separate indicator LED. `led_set` 0x829b1a drives the VC30F's two LED channels through
`FUN_0083748e(100, en0, cur0, en1, cur1)` (HR module):
- colour 1 → LED slot 0, colour 2 → slot 1, colour 3 → both, all at current code 0x29;
- 0 → both channels off; 0xff → LED driver stopped (`0x835a0e`);
- 4 / 8 → "breathing" on slot 0 / slot 1. Brightness ramps 0→90→0 in steps of 2×`led_breath_speed` every 100 ms.
  Nothing in this build uses it.

Which physical colour (green / red / IR) each slot is has not been checked. Inferred: colour 2 = charging (often
red) and colour 1 = full / OK (often green). Checking by eye on the charger would settle it.

### 6.2 Indicator engine (confirmed)
A 100 ms timer runs `led_pattern_tick` 0x829b7a. A request carries a priority, and it replaces the running indicator
only if its priority is ≥ the running one's.

- `led_steady_on(prio, colour, ms)`: on for `max(ms,100)/100` ticks.
- `led_pattern_start(prio, colour, pattern, repeats)`: byte patterns. Each byte gives a step length in 100 ms ticks
  (bits 6..0). Bit 7 set means the LEDs are off for that step. 0xFF ends one cycle.

| Pattern id | Address | Bytes | Meaning |
|---|---|---|---|
| 1 | 0x845350 | `02 82 ff` | 200 ms on, 200 ms off |
| 2 | 0x845356 | `03 83 ff` | 300 ms on, 300 ms off |
| 3 | 0x845353 | `01 81 ff` | 100 ms on, 100 ms off |
| 4 | 0x208520 (RAM) | `<on> <off\|0x80> ff` | custom (opcode `51 08`) |

Users of the engine:

| Trigger | Call | Result |
|---|---|---|
| Boot | prio 0x1e, colour 1, pattern 3 or 2, ×2 | 2 short blinks |
| `50` find device (any payload; the firmware does not check the `55 aa` bytes) | prio 0x14, colour 1, pattern 1, ×25 | **10 s** of 200 ms blinks; no reply |
| `10` | prio 0x14, colour 1, pattern 1, ×2 | 0.8 s; reply `10` |
| `51 01` | prio 0x14, colour 2, pattern 2, ×8 | 4.8 s; reply `51` |
| `51 08 p m r on off` | `led_custom_pattern` 0x829cd2 | custom (below); reply `51` |
| `51 09 …` | vibration stub | nothing (no motor; reply `51`) |
| Power off | prio 0xd2, colour 2, pattern 3, ×2 | 2 fast blinks (0.4 s) |
| Charging | prio 1, colour 2 / 1, steady 2 s, refreshed | see 4.4 |
| ~~Gesture/sensor mode switch (0x833990)~~ | prio 0x14, colour 2 (mode 4) or 1 (mode 5), 1 s | **dead code**: `hid_active_push` 0x833990 has no callers in this build, so this flash never happens ([11 §7](11-app-residue.md)) |

`51 08` layout: `51 08 <priority> <mode> <repeats> <on> <off> …`.
- `mode`: 1 = stop the running indicator, 2 = colour 1, 3 = colour 2.
- `repeats` must be ≥ 1.
- `on` is 1..127 ticks of 100 ms. `off` is 0..127 (0 = no off step).
- The request is accepted only if `priority` ≥ the running one. The stored priority is reset to 0 when an indicator
  finishes.
- A running measurement does not block mode 1 (stop). Modes 2/3 go through `led_pattern_start`, so a measurement
  blocks them.

Verification:
- The arguments of every caller in this table were re-read in the disassembly where the decompiler dropped the 4th
  argument: power off 0x827644: r3 = 2; `51 01` 0x82b854: r3 = 8; `51 08` 0x82b86c: bytes 2..5 in r0..r3 and byte 6
  on the stack.
- The pattern bytes at 0x845350 were dumped from the file: `02 82 ff 01 81 ff 03 83 ff`. Confirmed.

### 6.3 Interaction with measurements (confirmed)
`led_pattern_start` and `led_steady_on` return without doing anything if `hr_user_mask` (0x20c024) is non-zero,
because then the LEDs belong to the PPG measurement. `hr_module_start` 0x835a76 cancels any running indicator. So
**find-device does nothing while a measurement or raw stream is running**. A periodic HR measurement that starts
mid-blink cuts the blink short.

---

## 7. Skin temperature

### 7.1 Sensor and conversion (confirmed)
The temperature comes from the VC30F's temperature channel (HR-module user bit 0x1000). `hr_ntc_temperature`
0x835362 takes two counts from the sensor frame (`a` = u16 at +0x18, `b` = u16 at +0x1a, gain index at +0xe):
```
ratio = (a * 200) / (b * ntc_gain_table[idx])   // table 0x845a54: 0,2,4,8,12,16,20,24
R     = ratio / 10                              // resistance relative to 10 kOhm
T_K   = 1 / (ln(R) / 3380 + 1/298.15)           // beta equation, B = 3380 K, R25 = 10 kOhm
t_dC  = (int16)((T_K - 273.15) * 10)            // 0.1 deg C, stored at 0x208584
```
This is a standard 10 kΩ, B = 3380 NTC thermistor.

### 7.2 Remapping to a "body" value (confirmed)
In the HR frame handler (0x83557c), while user bit 0x1000 is set and `t_dC > 100` (10.0 °C):
```
if t_dC < 360: out = (t_dC - 280) / 8 + 360      // C division, truncates toward zero
else:          out = t_dC + 10
if out < 346:  out = 345
temp_store_value(out):  raw = out - 200 if 201 <= out <= 449 else 0
```
The stored byte follows the known rule **°C = raw / 10 + 20**.

The remap runs only in HR-module mode 0 frames whose status byte 0x20855a == 2 (the same "worn" frames that clear
0x20c027), and only when the sensor value is above 10.0 °C.

The table below converts a reported value back to the sensor (finger-skin) temperature. The C division truncates
toward zero, so the bucket at exactly 36.0 °C is twice as wide (1.5 °C) as the others (0.8 °C). The verifier
recomputed these ranges from the exact integer formula (0.1 °C steps):

| Reported | Sensor temperature |
|---|---|
| 34.5 °C | ≤ 16.0 °C (clamped) |
| 34.6 °C | 16.1-16.8 °C |
| 35.0 °C | 19.3-20.0 °C |
| 35.6 °C | 24.1-24.8 °C |
| 35.9 °C | 26.5-27.2 °C |
| 36.0 °C | 27.3-28.7 °C |
| 36.1 °C | 28.8-29.5 °C |
| 36.8 °C | 34.4-35.1 °C |
| 36.9 °C | 35.2-35.9 °C |
| ≥ 37.0 °C | reported − 1.0 °C (exact) |

Inverse for the app, with `n = round((rep − 36.0) × 10)` (exact bucket, 0.1 °C sensor steps):
- `rep ≥ 37.0`: `skin = rep − 1.0`.
- `n = 0` (36.0): `skin ∈ [27.3, 28.7]`, centre 28.0.
- `1 ≤ n ≤ 9` (36.1-36.9): `skin ∈ [28.0 + 0.8n, 28.7 + 0.8n]`, centre `28.35 + 0.8n`.
- `−14 ≤ n ≤ −1` (34.6-35.9): `skin ∈ [27.3 + 0.8n, 28.0 + 0.8n]`, centre `27.65 + 0.8n`.
- `rep = 34.5`: "16.0 °C or colder".

An older approximation, "28.0 + (rep − 36.0) × 8, ±0.4", is the same line but biased by 0.35 °C toward 36.0. An older
mapping of 34.5 ↔ "≤ 16.8 °C" is off by one bucket.

**Cross-check with our capture database** (re-run by the verifier, metric `skin_temp_c`):
- 29 stored readings (2026-11-30 21:30Z to 2026-12-01 14:30Z), all on :00/:30 slots.
- All are between 35.6 and 36.9 °C, and none is ≥ 37.0.
- Distribution: 35.6×1, 35.8×2, 36.0×2, 36.1×1, 36.3×1, 36.4×3, 36.6×3, 36.7×5, 36.8×9, 36.9×2.

That fits a finger at about 33-35.9 °C pushed through this mapping (and a cold finger around 24 °C for the 35.6).
Three of the 29 (36.0, 36.0, 36.1) are values the 50 s fallback could also have produced.

### 7.3 Scheduled measurement every 30 min (confirmed)
`minute_scheduler` calls `meas_temp_start` 0x834f32 at minutes :00 and :30. It runs only if all of these hold:
- auto temperature is on (`3a`; bit 4 of config byte 0x208ab1);
- the clock was set;
- `sleep_state_cached` 0x20bd48 ≠ 1 (1 = sleep-engine LOCKOUT: off the finger 2+ min, or nearly motionless for
  150+ min; [doc 13 §3.1](13-verification.md));
- not charging;
- the day index ≠ 0.

Then it calls `hr_open(0x1000)`, sets `temp_raw = 0`, and starts a 1 s tick `meas_temp_tick` 0x834ec8:
```
tick++
ticks 1..3: wait
ticks 4..9: if worn (0x20c027 == 0): keep waiting; else stop, hr_close(0x1000)   // not worn -> no value
tick >= 10:
    if temp_raw != 0: temp_store_slot(temp_raw); stop; hr_close(0x1000)
    elif tick >= 50:  temp_store_value(rand() % 2 + 360)    // 36.0 or 36.1, no sensor value
                       // stored at the next tick
```
(Verified in the disassembly of 0x834ec8, including that r0 = `temp_raw` is passed to 0x834df0.)

How the value is stored:
- Every worn frame overwrites `temp_raw`, so at tick 10 the slot gets the **latest** value, not the first one.
- The slot index is `minute_of_day / 30` (+4 byte header) in the day record 0x845a48.
- `temp_store_slot` 0x834df0 writes the byte into today's 30-minute slot (the `bc 25` history) and pushes
  **`73 27 <raw>`**.
- The protocol notes listed `73 05` as the temperature push. On this build it is `73 27`.

**The 36.0/36.1 fallback is fabricated data.** `rand` 0x8267cc is the C library random number generator. Any history
slot that reads exactly 36.0 or 36.1 °C may be such a placeholder, although a real reading can produce those values
too.

A normal session lasts about 10-11 s of PPG/LED activity. The worst case is about 51 s.

### 7.4 Live temperature `69 0b` (confirmed)
`69 0b 01` resets the value and opens HR user 0x1000. The 500 ms measurement timer (0x82a0d6) then works like this:
- Ticks 1-50 (the first 25 s): it sends progress frames with value 0.
- Ticks 51-60: when the sensor reports "worn", it sends `69 0b 00 <raw> …`. **If raw < 150 (below 35.0 °C, which
  includes "no value yet"), raw is replaced by `160 + rand() % 10` (36.0-36.9 °C).**
- `6a 0b` stops it (hr_close 0x1000), and the reply carries the current raw value.
- Added by verifier (confirmed, 0x82a0d6): from tick 7 on, if the sensor reports "not worn" (0x20c027 ≠ 0) **or the
  ring is on the charger**, the timer sends `69 0b 01`, closes user 0x1000 and ends the measurement.
- If nobody sends `6a 0b`, the measurement **ends by itself** at tick 61 (≈ 30.5 s). The timer calls
  `hr_close(0x1701)` (releasing 0x1000 together with 0x400/0x200/0x100/0x1), calls 0x834cc2 (a reset helper also used
  when HRV/`0c` measurements start) and returns to idle (type byte 0x209d3b = 0). No final frame is sent at that
  point.

So a live reading below 35.0 °C is never shown, and values from 36.0 to 36.9 may be random.

### 7.5 Setting (confirmed)
- `3a 03 01` → reply `3a 03 01 <0|1>`.
- `3a 03 02 <v>` → sets bit 4 of 0x208ab1, and the ring echoes the request frame back unchanged.

The bit is in the user-config block, which is saved to flash every hour.

---

## 8. Power management and radio settings

### 8.1 DLPS module table (confirmed; ROM call meanings likely)
`pwr_mgr_init` 0x826946 registers `app_dlps_check_cb` 0x830806 and the enter/exit callbacks 0x8307be / 0x8307e2. It
also registers RAM-resident store/restore routines (0x207e88, 0x207f48) and sets the low-power mode (`rom_0d754(2)`,
likely DLPS).

`qc_modules_register_all` 0x83086e registers four descriptors `{init, dlps_enter, dlps_exit, dlps_allowed, wake_check}`:

| Module | Descriptor | Enter / exit | Allowed | Wake check |
|---|---|---|---|---|
| HR / I2C | 0x8459d8 | P2_4, P2_5, P4_1 pads to SW mode / back | `i2c_idle` (no transfer running) | P4_1 → VC30F handler |
| Charger INT | 0x845308 | P4_0 pad | 1 | P4_0 → `charger_post_event` |
| Battery ADC | 0x84531c | P2_7 pad | 1 | none |
| Accelerometer | 0x8459bc | P2_6 pad | 1 | P2_6 |

`app_dlps_check_cb` refuses DLPS while `raw_sensor_mode == 4` (`a1 04`). That mode, with the PPG LEDs on
continuously, is the largest avoidable drain.

### 8.2 Advertising (confirmed)
- Interval 0x640 = 1600 × 0.625 ms = **1000 ms** (min = max), connectable undirected, all three channels, no filter.
  The boot setup is in `app_le_gap_init` 0x82d514 and `ble_adv_start_default` 0x82cada (the older working names are
  `gap_bond_setup` and `ble_adv_start`; see §12.1).
- After a disconnect, advertising restarts unless `adv_restart_inhibit` (set by `a1 04`) is set.
- Plugging in the charger always restarts it.
- **No advertising timeout was found.** The only stops are power off, reboot, factory reset, OTA finish
  (`adv_mgr_disable`), and the inhibit flag.
- The "adv manager" at 0x82f410-0x82f4d2 is mostly dead. Its timer has the misleading name
  `battery_sample_power_on` (15 s). Its init (`adv_mgr_init` 0x82f488, which creates that timer) has no caller, and
  the timer is never armed.
- So this build does not explain the reported "R09 stops advertising ~30 s after disconnect". A slow 1 s interval
  plus PC scan behaviour, or a raw-mode inhibit left set, would explain it.

### 8.3 Connection parameters (confirmed; summary of doc 07 §8, which is the reference)
Reference: [07 §8](07-ble.md).

`ble_conn_param_set_mode(mode, revert_ms)` 0x82f52e (`FUN_0082f52e` in older notes) requests
`le_update_conn_param(min, max, latency, timeout 500 = 5 s)` from a 4-byte profile `{latency, flag, min, max}`
(units of 1.25 ms):

| Mode | Profile | Interval | Latency | Used for |
|---|---|---|---|---|
| 4 | 0x845910 `00 01 06 06` | 7.5 ms | 0 | `c3 01` (sticky until disconnect: `c3 02` does not leave mode 4) |
| 1 | RAM 0x208c04, default 0x845914 `00 01 0a 0c` | 12.5-15 ms | 0 | DE5B `01`/`02` (OTA start/init), `21` (status 2 only), `31` (touch-panel update, disabled), `35`, `36` and `61` (raw flash write) ([07 §8.4](07-ble.md), [03 §3](03-bulk-de5b.md)). History requests (`11`, `12`, `25`, `27`, `2a`, `41`, `43`) do **not** select it. Per-phone sets in table 0x845930; iOS rule and fallback sets in [07 §8.5](07-ble.md) |
| 0 | 0x845924 `04 00 14 28` | 25-50 ms | 4 | after 6E40 commands |
| 2 | 0x845928 `04 00 50 64` | 100-125 ms | 4 | idle; restored after timeouts, on disconnect |
| 3 | 0x84592c `05 00 c8 fa` | 250-312.5 ms | 5 | sleep events 1 (fell asleep) and 7 (discarded), via 0x831cd2 → 0x82f7c0, only while connected and in mode 0 ([06 §6.6](06-accel.md), [07 §8.4](07-ble.md)) |

`c3 xx 01` (third byte 1) also disconnects.

### 8.4 Sensor duty cycle summary (confirmed from `minute_scheduler`; measurement details in doc 05 §6.6)
Reference: [05 §6.6](05-hr-spo2.md).

| Job | When | HR-module user |
|---|---|---|
| Battery reading | every minute | none (ADC) |
| Periodic HR | every N min (config 0x208ab0, default 30, app sets 5-60) | 0x10 |
| Stress | minute :00 and :30 | 0x200 |
| Skin temperature | minute :00 and :30 | 0x1000 |
| HRV | minute :00 (hourly) | 0x100 |
| SpO2 | minute :32 (hourly) (confirmed, doc 05 §6.6) | 0x80 |

All are skipped while charging, before the clock is set, or in LOCKOUT (0x20bd48 == 1,
[doc 13 §3.1](13-verification.md)).

---

## 9. Data structures (confirmed)

Battery block, base 0x209ce4:

| Addr | Size | Name | Meaning |
|---|---|---|---|
| 0x209ce4 | u8 | batt_adc_cal_ok | ADC calibration loaded |
| 0x209ce5 | u8 | batt_last_reported | last % for the change check |
| 0x209ce6 | u16 | batt_charge_accum | charging progress, 1000 = 1 % |
| 0x209ce8 | ptr | tmr_batt_sample | 400 ms boot timer |
| 0x209cec | u8 | batt_flags | bit0 = charging |
| 0x209cee | s16 | batt_mv | battery mV |
| 0x209cf8 | u8 | batt_percent | shown % |
| 0x209cfa | u8 | batt_creep_count | charging creep minutes |
| 0x209cfb | u8 | batt_low_flag | <21 % (never read) |
| 0x208bf0 | u8 | settings_batt_percent | persisted % (settings block, flash 0x200) |

Charger block, base 0x209cfc:

| Offset | Field |
|---|---|
| +0 | `chg_chip_id` |
| +1 | `chg_configured` |
| +2 | `chg_charging` |
| +3 | `chg_event_pending` |
| +4 | `chg_full` |
| +5 | `chg_done_count` |
| +8 | u32 `chg_poll_count` |
| +0xc | `tmr_charger_poll` |

LED block, base 0x209d10:

| Offset | Field |
|---|---|
| +0 | breath level |
| +1 | breath direction |
| +2 | breath hold |
| +4 | pattern timer |
| +8 | breathing timer |
| +0xc | breath mode |
| +0x10 | `led_state` (0/1/3) |
| +0x11 | repeats left |
| +0x12 | ticks left |
| +0x13 | colour |
| +0x14 | priority |
| +0x18 | pattern start pointer |
| +0x1c | pattern cursor |

Also 0x20851f `led_breath_speed` and 0x208520 the custom pattern buffer.

Temperature: 0x20c108 `temp_raw`, 0x20c10a `temp_tick`, 0x20c10c timer; 0x208584 `hr_ntc_temp_dc`.

---

## 10. What this means for our app

1. **Battery %** is a smoothed estimate with 1 % steps and a slow response. For battery-life measurements, **poll
   `a0` and log the millivolts** (bytes 5-6, big-endian). It is read-only and cheap. Use the table in 3.2 if you want
   your own % curve.
2. **There is no low-battery warning from the ring.** Warn the user yourself (for example below 20 %, or below about
   3.70 V from `a0`). At 0 % the ring switches itself off and comes back only on the charger.
3. **`08` labels:** `08 01` = power off (ship mode), `08 00` = reboot. The audit, the chapters and colmi-ring-tools already
   use these (final merge); check any app label against this.
   - Power off is refused while on the charger.
   - **Never send `9c` expecting a reboot.** It wipes (with `9c 9c`, all history) and then powers the ring off.
   - Related: if `69` keeps answering error 2, read `a0`. Bytes 7 and 8-9 (PPG calibration) are probably 0.
4. **Do not schedule measurements on the charger.** Automatic ones do not run. `69` returns error 1 (a running one is
   aborted with error 1), `a1` returns `ff`, `77` sport start is refused, `02` gets no reply, and steps are not
   counted.
5. **Skin temperature:**
   - Treat it as a trend, not an absolute value.
   - Convert with the inverse mapping in 7.2 if a skin estimate is wanted.
   - Mark history values of exactly 36.0/36.1 °C as "possibly synthetic".
   - Mark live `69 0b` values from 36.0 to 36.9 °C as unreliable.
   - A live `69 0b` ends by itself after ≈ 30.5 s; send `6a 0b` earlier if you want the reply value.
   - Listen for the `73 27 <raw>` push, not `73 05`.
   - Resolution is 0.1 °C reported, but about 0.8 °C of real temperature per step below 37.0 °C.
6. **Raw mode (`a1 04`) must always be closed with `a1 05`.** While it is open: no DLPS, the PPG LEDs stay on, there
   is no 0 % shutdown, and no advertising after a disconnect until the charger is used.
7. **LED feedback:**
   - `51 08 <prio> <2|3> <repeats> <on> <off>` gives a fully programmable blink.
   - `51 01` and `10` are short canned blinks; `50` (any payload) gives 10 s.
   - None of them work while a measurement is running. Check, or stop the measurement first.
8. **Bulk sync speed:** `c3 01` requests 7.5 ms intervals for the rest of the connection (more power, faster sync).
   Use it only for large transfers, and disconnect afterwards.
9. Advertising never times out in this build. If the ring seems invisible, check for a left-over raw-mode inhibit, or
   scan longer (1 s interval).

---

## 11. Open questions

1. The exact charger part (I2C 0x07, ID nibble 0xE). The meaning of reg2 bit7, reg5 bit7, reg6 bit7, reg7 bit7/3:0
   and the reg10 bits.
2. The physical colours of LED slot 0 and slot 1 (check on the charger: charging = colour 2, full = colour 1).
3. The Realtek enum for `ADC_GetVoltage` mode 2 (assumed bypass single-ended), and whether `adc_cal_load` 0x83c930
   accepts the factory calibration at flash 0x8002f2 on this ring.
   - The bytes are present in the system-area dump (see 3.1). They are in flash, not in eFuse.
   - The answer is the byte `batt_adc_cal_ok` 0x209ce4 in the gate-3 RAM dump (offset 0x9CE4 in `D/ram.bin`, print
     only that byte). If it is 0, the 0.2511/−32.72 fit is used.
   - **Calibration part answered: the byte is 1, so the factory calibration is accepted and used (section 3.1).**
     The `ADC_GetVoltage` mode-2 enum is still open.
4. ~~Meaning of the wear/motion state 0x20bd48 == 1~~: resolved ([doc 13 §3.1](13-verification.md)): sleep-engine
   LOCKOUT (off the finger 2+ min, or nearly motionless for 150+ min).
5. Why find-device was observed to stop on disconnect. No disconnect hook stops the LED engine. A measurement start,
   or the HR module taking the LEDs, is more likely.
6. Whether the real ring confirms "no advertising timeout".
7. ~~What the sleep/activity module does with the charging notifications (0x8443f8 events 2/4/5)~~: answered in
   [doc 06 §6.1](06-accel.md). Event 2 adds 60 activity points (every minute on the charger and at plug-in); events
   4/5 set/clear its "on charger" flag.
8. Byte 1 of the connection-parameter profiles: tracked in [07 §17](07-ble.md) item 6.

---

## 12. Function index (this chapter)

Partition `power` (18/18 covered): 0x827536, 0x827542, 0x827626, 0x8276ac, 0x8293a6, 0x8293ba, 0x82951e, 0x829548,
0x829dc0, 0x82d21a, 0x82d23c, 0x82f410, 0x82f420, 0x82f43a, 0x82f458, 0x82f478, 0x82f488, 0x82f4d2.

Mis-partitioned functions taken into this chapter:

| Group | Addresses | Count |
|---|---|---|
| Charger driver | 0x828dae-0x829588 | 42 |
| Battery ADC and charger-INT | 0x82878c-0x828d94 | 24 |
| LED engine | 0x829ac4-0x829dc8 | 9 |
| DLPS manager | 0x826946, 0x830788-0x83086e | 8 |
| I2C0 | 0x833a2c-0x834258 | 9 |
| Temperature | 0x82789a, 0x8278a6, 0x82bfae, 0x834df0, 0x834eaa-0x834f32, 0x835362, 0x835bf6 | 11 |
| Power flow | 0x8274ec, 0x827606, 0x827688 | |
| Command handlers | 03, 10, 51, a0 | |
| Vibration stubs | 0x83ab46/0x83ab4a | |

See `tools/ghidra/symbols/08-power.csv` for the one-line description of each.

### 12.1 Chapter name → Ghidra name

This chapter keeps its working names. The Ghidra project and `tools/ghidra/out/` use the final names
(`symbols/10-gap4.csv`, `11-final.csv`). Search by address when a name is not found.

| Address | Chapter name | Ghidra name |
|---|---|---|
| 0x82d514 | `gap_bond_setup` | `app_le_gap_init` |
| 0x82cada | `ble_adv_start` | `ble_adv_start_default` |
| 0x82f52e | `FUN_0082f52e` | `ble_conn_param_set_mode` |
| 0x833a2c | `i2c0_init` | `periph_test_init` |
| 0x835362 | `hr_ntc_temperature` | `temp_read_ntc` |
| 0x834df0 | `temp_store_slot` | `temp_hist_write` |
| 0x834eaa | `temp_store_value` | `temp_encode` |
| 0x826946 | `pwr_mgr_init` | `pm_init` |
| 0x83086e | `qc_modules_register_all` | `modules_init` |
| 0x8274ec | `pwr_stop_activities` | `modules_stop_all` |
| 0x829816 | `settings_save` | `settings_block_save` |
| 0x8292b8 | `charger_apply_defaults` | `charger_ic_apply_defaults` |
| 0x208bf0 | `settings_batt_percent` | `sys_batt_pct` |
| 0x20c108 | `temp_raw` | `temp_result_enc` |
| 0x20ab88 | `m_ota_write_flag_id` | `tmr_ota_write_flag` |
| 0x82f488 | `battery_sample_power_on` (the timer's name) | `adv_mgr_init` (the function that creates it) |
| 0x20bd48 | "wear state" / "wear/motion state" | `sleep_state_cached` |

---

## 13. Verification log (adversarial pass)

Each claim below was re-checked against:
- the Ghidra decompile (`tools/ghidra/out/decomp`);
- the raw Thumb disassembly (`tools/disasm.py`, `xrefs.py`);
- byte dumps of the tables in the image;
- where possible, our captures and our capture database.

| # | Claim | Result |
|---|---|---|
| 1 | `08 00` → 0x8276ac (reboot), `08 01` → 0x827626 (power off) | held (stage-2 dispatcher 0x82c5a0) |
| 2 | Power off refused on charger; ship-mode write ×3 tries; spin until charger, then WDG 0xd0 | held; "ship mode" meaning downgraded to likely |
| 3 | Power-off LED = 3 fast blinks | **fixed**: 2 repeats (r3 = 2 at 0x827644) |
| 4 | Reboot = 2000 ms timer → WDG 0xd3 | held (timer 0x20ab88, cb 0x82e3e6); added 0x82d1f6 step |
| 5 | ADC ×4.845161, fallback raw×0.2511−32.7247, 10 samples minus min/max >> 3 | held (float/double constants decoded) |
| 6 | OCV table 0x845330 values | held (bytes dumped) |
| 7 | mv→% interpolation | held |
| 8 | Displayed-% filter (−1/min, +1481.48/1000 per min, creep 5 min above 50 %, <30→>60 jump, ±20 at boot) | held |
| 9 | "Saved in flash across reboots" | **qualified**: only flushed on 01/08/9c/OTA/factory reset/0 % |
| 10 | `a0` layout, mV at bytes 5-6 BE | held; bytes 7-9 identified (PPG calibration, gate `69` error 2) |
| 11 | Charger 0x07, ID nibble 0xE, register formulas and default values | held (formulas); meanings stay likely |
| 12 | `charger_no_input` semantics | held |
| 13 | Charge-indicator states reg8[4:3] | held (disassembly; decompiler had removed the branches) |
| 14 | Charging effects (`69` err 1/2, `a1 ff`, hr_close(0xffff), adv restart) | held; four more gates added |
| 15 | NTC: ratio = 200a/(b·gain), B = 3380, R25 = 10 k | held (double constants decoded) |
| 16 | Remap formula (t−280)/8+360, +10, clamp 345 | held; **inverse table fixed** (34.5 ↔ ≤ 16.0 °C, ranges) |
| 17 | 50 s fallback rand()%2+360; `69 0b` raw<150 → 160+rand()%10 | held (disassembly) |
| 18 | Temperature push `73 27 <raw>` | held (push builder 0x82c6da case 0x27 = `temperature_get`) |
| 19 | Find device = `50 55 aa`, 25×400 ms | **fixed**: payload not checked |
| 20 | I2C 300 kHz; recovery "at most 10 per boot" | 300 kHz held; **recovery cap fixed** |
| 21 | DLPS refused in raw mode 4; 0 % shutdown skipped in mode 4 | held |
| 22 | Advertising 0x640 = 1000 ms; adv manager init dead | held (0 BL/literal refs to 0x82f488) |
| 23 | Temperature at :00/:30, battery every minute | held (minute scheduler 0x8271b2) |

Totals: 23 claims checked. 17 held as written, 5 were corrected (3, 9, 16, 19, 20), and 1 was downgraded in confidence
(2). Nothing was removed.

Added during the pass:
- `9c` ends in power off;
- the `a0` calibration bytes and the `69` error-2 gate;
- extra charging gates (`02`, `77`, wear check, steps, live-`69` abort);
- live `69 0b` self-terminates at ≈ 30.5 s;
- the two-pass unplug and the doubled `73 0c` push (seen in R09 capture 20261130-160056; the capture first cited was
  from the R12, see 3.4).

---

## See also: pad, wake-pin, clock and I2C driver details (gap package 1)

`10-peripheral-drivers.md` documents the SDK driver layer under the pin map in section 2. It covers:
- the pad register bit layout;
- the wake-status table 0x845efa and the wake polarity used for each pin;
- the I2C_Init timing for 300 kHz (FS_HCNT 52 / FS_LCNT 69, strong pull-ups);
- the RCC divider registers, and the fact that RTC_DeInit runs at every boot.

Symbols: `tools/ghidra/symbols/10-gap1.csv`.
