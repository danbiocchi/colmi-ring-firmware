# 10 - Gap package 1: Realtek peripheral driver layer (pads, wake pins, clocks, I2C init, RTC registers, DFU helpers)

**In plain words.** This doc covers the low-level driver code inside the R09 firmware: the code that sets up the
chip's pins, decides which pins can wake the ring from sleep, runs the clocks, starts the I2C bus, and talks to the
real-time clock (RTC). Most of these driver functions are never called: the vendor linked whole SDK driver files and
used only a few functions. Two results matter for firmware work. The RTC counter restarts at 0 on every boot, so the
time after a reset comes only from the settings block in flash. And a pin added in custom firmware must get the right
power and pull settings, or the floating input costs sleep current.

Firmware: `RT09CR2_3.00.03_260929` (Colmi R09, hardware RT09CR2_V3.0). This is static analysis only: capstone
disassembly with `tools/disasm.py`, call and literal references with `xrefs.py`, and Ghidra decompile exports.

Addresses are flash addresses (file offset - 0x50 + 0x826000). Names are in `tools/ghidra/symbols/10-gap1.csv`.
Where the code matches the pattern, they follow the Realtek RTL876x SDK driver naming (`rtl876x_pinmux.c`,
`rtl876x_rcc.c`, `rtl876x_i2c.c`, `rtl876x_rtc.c`, `rtl876x_tim.c`, `dfu_api.c`). The SDK is Realtek's software
kit for the chip.

Terms used throughout:
- **AON** (always-on) is the part of the chip that stays powered in sleep. Its registers are reached through ROM
  routines and are called "btaon" registers here.
- **DLPS** is the chip's deep low-power sleep state.
- **Pad** is the physical pin. **Pinmux** decides which peripheral drives it.
- **BL** is the ARM call instruction. **ADR** loads an address relative to the program counter.
- **I2C** is the two-wire bus from the chip to the sensors and the charger ([doc 08](08-power.md)).
- **RCC** is the block that turns peripheral clocks on and off and sets their dividers.
- **RTC** is the real-time clock block, the counter that keeps time while the ring runs.
- **DFU** and **OTA** both mean a firmware update.

Confidence tags:
- **confirmed**: read from the instructions.
- **likely**: the behaviour is confirmed, and the SDK name or the meaning of a bit is very probable.
- **inferred**: a reasoned guess.

---

## 1. Summary

| Area | Finding | Confidence |
|---|---|---|
| Dead code | 24 of the 33 listed functions have **no BL call site and no literal or ADR reference** anywhere in the image (`xrefs.py`). The SDK driver objects were linked whole. The 9 live ones are `Pad_PullConfigValue`, `Pad_WKDebounceConfig`, `Pad_ClearWakeupINTPendingBit`, `RCC_I2CClkDivConfig`, `I2C_Init`, `I2C_StructInit`, `I2C_Cmd`, `RTC_WriteReg` and `RTC_DeInit`. The neighbouring wake helpers `System_WakeUpPinEnable`, `Pad_WakeupEnableValue`, `Pad_WKPolarityValue` and `Pad_WakeupInterruptValue` are live too. | confirmed |
| Pad register layout | Each pad has one 16-bit btaon (AON) register. The pad-to-register map is a table at 0x845eac. The bit layout is fully decoded (section 2). | confirmed (bit names likely) |
| Wake status | A second table at 0x845efa gives each pad's wake-status bit (AON regs 0x9a / 0xae / 0xd2 / 0xf4, write 1 to clear). | confirmed |
| Wake pins | Charger INT P4_0 wakes on **low**. Accelerometer INT P2_6 wakes on **high**. VC30F INT P4_1 is re-armed after every wake with the opposite polarity of its current level, which gives a both-edge wake. Wake debounce is never enabled. | confirmed |
| I2C0 | Clock divider 1 (40 MHz). DesignWare core in fast mode: IC_CON 0x65, FS_SCL_HCNT 52, FS_SCL_LCNT 69, SDA hold 8 cycles (200 ns), polled (no interrupts, no DMA). Strong pull-ups are enabled on P2_4 and P2_5. | confirmed |
| Clocks | Map of the RCC registers 0x40000210-0x40000238 and 0x4000035c / 0x40000360 (section 4). UART, SPI and PWM clock dividers exist but are never used. | confirmed / likely |
| `0x839110` | This is **not** an AON (btaon) writer. It is `RTC_WriteReg`, the indirect write port of the RTC/LP block (0x400001f0 data / 0x400001f4 offset / 0x400001f8 strobe). | confirmed |
| RTC at boot | `rtc_init` starts with `RTC_DeInit`. That zeroes the counter, the prescaler and all comparators on **every** boot, so time cannot survive a reset in the RTC itself. This agrees with doc 01 "Time across a reset". | confirmed |
| DFU helpers | `0x826bb0` = AES block-decrypt loop using ROM hardware AES, and `0x826c9a` = `dfu_checkbufcrc` (XOR-16). Both are dead. `0x826b30` / `0x826b6c` are `dfu_set_ota_mode_flag` / `dfu_switch_to_ota_mode` (AON reg 2 bit 5, reset reason 0xd3). Those are dead too. | confirmed (names likely) |

---

## 2. Pads (pinmux driver, 0x838df4-0x8390d0)

### 2.1 Pad register table (confirmed)

`pad_aon_reg_table` 0x845eac is a `u16[39]` indexed by pin number:
- `P<port>_<bit>` = port×8 + bit;
- 32-35 = P4_0..P4_3;
- 36-38 = H_0..H_2.

Each entry is the btaon register index. The register is accessed through the ROM routines `btaon_fast_read_safe`
0x32f94 and `btaon_fast_write_safe` 0x33038. The code reads only the low byte of the entry (`ldrb`).

| Pin | Reg | Pin | Reg | Pin | Reg | Pin | Reg |
|---|---|---|---|---|---|---|---|
| P0_0 | 0xe0 | P1_0 | 0xea | P2_0 | 0xc0 | P3_0 | 0x86 |
| P0_1 | 0xe2 | P1_1 | 0xec | P2_1 | 0xc2 | P3_1 | 0x88 |
| P0_2 | 0xe4 | P1_2 | 0xee | P2_2 | 0xc4 | P3_2 | 0x8a |
| P0_3 | 0xe6 | P1_3 | 0xf0 | P2_3 | 0xc6 | P3_3 | 0x8c |
| P0_4 | 0xe8 | P1_4 | 0xf2 | **P2_4** (I2C SCL) | 0xc8 | P3_4 | 0x8e |
| P0_5 | 0xa0 | P1_5 | 0x80 | **P2_5** (I2C SDA) | 0xca | P3_5 | 0x90 |
| P0_6 | 0xa2 | P1_6 | 0x82 | **P2_6** (accel INT) | 0xcc | P3_6 | 0x92 |
| P0_7 | 0xa4 | P1_7 | 0x84 | **P2_7** (batt ADC) | 0xce | P3_7 | none (0) |
| **P4_0** (chg INT) | 0xa6 | **P4_1** (VC30F INT) | 0xa8 | P4_2 | 0xaa | P4_3 | 0xac |
| H_0 | 0xd0 | H_1 | 0x96 | H_2 | 0x98 | | |

### 2.2 Pad register bits (confirmed from the setter functions and from `Pad_Config` 0x838df4)

| Bit | Setter | Meaning |
|---|---|---|
| 0 | `Pad_OutputControlValue` 0x838f58 | output level (used in software mode) |
| 1 | `Pad_OutputEnableValue` 0x838f7e | output enable |
| 2 | `Pad_PullEnableValue` 0x838fa4 | pull enable |
| 3 | `Pad_PullUpOrDownValue` 0x838fca | pull direction. `Pad_Config` maps pull argument 0 → bits 2 (=0x4), argument 1 → bits 2+3 (=0xC), anything else → no pull. Argument 0 is the pull-up used for I2C (doc 08). |
| 4 | `Pad_PullConfigValue` 0x838ff0 | pull strength, 1 = strong (SDK `PAD_STRONG_PULL`, likely; the ~10 kΩ vs ~100 kΩ values are inferred and do not come from this image) |
| 5 | `Pad_WakeupEnableValue` 0x838e54 | wake-from-DLPS/power-down enable |
| 6 | `Pad_WKPolarityValue` 0x838ea2 | wake polarity: 0 = high, 1 = low (likely; P4_0, active-low charger INT, uses 1) |
| 8 | `Pad_PowerOrShutDownValue` 0x839016 | pad power on (0 = shut down) |
| 9 | `Pad_ControlSelectValue` 0x83903e | 1 = pinmux mode (peripheral/GPIO drives the pad), 0 = software mode (AON register holds the level) |
| 10 | `Pad_WKDebounceConfig` 0x838e7a | wake debounce enable |

`Pad_Config(pin, mode, pwr, pull, out_en, out_val)` works like this:
- it keeps bits 4..7 and 10..15;
- it rebuilds bits 0..3 and sets bit 9 from `mode`;
- it writes with bit 8 = 1, then writes a second time with bit 8 = 0 when `pwr == 0`.

So `Pad_Config` does **not** touch the pull strength, the wake bits or the debounce bit.

Every individual setter has the same shape:
`r = btaon_read(tbl[pin].lo); r = en ? r|BIT : r&~BIT; btaon_write(tbl[pin].lo, r)`.

### 2.3 Wake status and debounce (confirmed)

`pad_wake_status_table` 0x845efa (= 0x845eac + 0x4e) is a `u16[39]`. In each entry the low 12 bits are the AON
register and the high 4 bits are the bit index.

| AON reg | Bits → pins |
|---|---|
| 0xf4 | 0-4 → P0_0..P0_4, 5-9 → P1_0..P1_4 |
| 0xae | 0-2 → P0_5..P0_7, 3-6 → P4_0..P4_3 |
| 0x9a | 0-2 → P1_5..P1_7, 3-9 → P3_0..P3_6, 11 → H_1, 12 → H_2 |
| 0xd2 | 0-7 → P2_0..P2_7, 8 → H_0 |

- `Pad_WakeupInterruptValue` 0x838f2e (thunk 0x838f56) returns 1 if the pin's status bit is set. The thunk has
  three callers: the module wake hooks 0x8288e0 (P4_0), 0x831e24 (P2_6) and 0x833bb6 (P4_1).
- `Pad_ClearWakeupINTPendingBit` 0x839066 ORs the bit back in (write 1 to clear). It is called only for P2_6 and
  P4_1.
- `Pad_ClearAllWakeupINT` 0x83908e writes `0x9a |= 0x1bff`, `0xae |= 0x7f`, `0xd2 |= 0x1ff` and `0xf4 |= 0x3ff`.
  These are exactly the bits in the table. It is dead.
- `System_WakeUpDebounceTime` 0x838ee8 uses AON reg 0x2a: bits 8..13 hold the time (0..63), plus bit 14 (enable,
  inferred) and bit 15. It is dead.
- `System_DebounceWakeupStatus` 0x838f0c (thunk 0x838f2c) returns AON 0x2a bit 15 and writes it back as 1 (clear).
  Both are dead.

### 2.4 Wake pins used by this image (confirmed)

`System_WakeUpPinEnable(pin, polarity, debounce)` 0x838ec8 sets the polarity, then the debounce, then the wake
enable.

| Caller | Pin | Polarity | Debounce |
|---|---|---|---|
| `chg_int_gpio_init` 0x82878c (0x828838) | P4_0 | 1 (low) | 0 |
| accel init 0x831d14 (0x831daa) | P2_6 | 0 (high) | 0 |
| HR init 0x833ab4 (0x833b34) | P4_1 | 0 (high) | 0 |
| VC30F DLPS wake check 0x833bb6 (0x833be2 / 0x833bee) | P4_1 | 1 if the GPIO input (0x40001050) reads high now, else 0 | 0 |

The module wake hooks sit in descriptor slot +0x10 and are called from `System_Handler` (doc 01 §8.3). There are
three:
- 0x8288e0 (charger, P4_0);
- 0x831e24 (P2_6);
- 0x833bb6 (P4_1, reached through the thunk 0x833bfa).

All three test `Pad_WakeupInterruptValue`. The P2_6 and P4_1 hooks then clear the bit with
`Pad_ClearWakeupINTPendingBit`. The charger hook only posts the charger event (0x8293ba → 0x8293a6).

No code in this image clears the P4_0 status bit, because `Pad_ClearAllWakeupINT` is dead. Whether the ROM or the
hardware clears it is unknown.

For P4_1 the polarity is then flipped to the opposite of the current level, so the next edge in either direction
wakes the chip.

**Low-power note for firmware work (corrected in verification).**
- The pad registers live in the AON domain and probably keep their values through DLPS (likely).
- The DLPS save/restore code is part of this image, not the ROM. `DLPS_IORegister` is flash code at 0x838cc4. It
  registers `DLPS_IO_EnterDlpsCb` and `DLPS_IO_ExitDlpsCb`, which run from RAM at 0x207e88 and 0x207f48. Both are
  copied at boot from the init data at flash 0x846fb0 (doc 01 §2.5; the callbacks are described in doc 01 §8.2).
- The enter callback:
  - saves the NVIC (interrupt controller) and SCB (system control block) state, the ten pinmux words 0x40000280..0x400002a4, and the GPIO,
    TIM, I2C and SPI registers into 0x20c938 / 0x20ca3c;
  - calls the user enter callback;
  - switches pads to software mode with `Pad_Config`: the pin at `[0x200320+0x78] & 0x3f` always, and P1_0/P1_1
    when bit 0 of `[0x200320+0x14]` is set.
- The exit callback puts those pads back into pinmux mode and restores everything it saved.
- `0x833b52` is the HR module's **init** hook (slot +0x00 of `mod_desc_hr` 0x8459d8), not its DLPS-exit hook. The
  module-init loop 0x83079a calls it, and that loop has a single caller, 0x83086e. 0x833b52 runs the P4_1 setup
  (0x833ab4) and `i2c0_init` 0x833a2c.
- The HR module's real hooks only call `Pad_Config`:
  - DLPS-exit hook 0x833c34: puts P2_4/P2_5 back into pinmux mode and re-applies the P4_1 pad configuration. It
    does **not** re-run `i2c0_init`.
  - Enter hook 0x833bfc: P2_4/P2_5 go to software mode, held high with the pull-up. P4_1 goes to software mode
    with pull argument 1.
- So after a wake, the I2C0 registers come back from the `DLPS_IO_ExitDlpsCb` restore, not from `i2c0_init`.
  `i2c0_init` also has two other callers, 0x82ab06 and 0x833cf0.
- **A modified firmware that adds a pin must give it `Pad_Config` with the right power and pull settings.**
  Otherwise the floating input costs sleep current. If the pin must wake the chip, it also needs
  `System_WakeUpPinEnable`, a module wake hook, and a `Pad_ClearWakeupINTPendingBit` call in that hook.

---

## 3. I2C0 bring-up (`i2c0_init` 0x833a2c, confirmed)

`i2c0_init` sets up the bus in this order:

```
Pinmux_Config(P2_4, 5 /*SCL*/); Pinmux_Config(P2_5, 6 /*SDA*/)
Pad_Config(P2_4|P2_5, PINMUX_MODE, PWR_ON, pull 0 (up), out_en 0, out_val 1)
Pad_PullConfigValue(P2_4, 1); Pad_PullConfigValue(P2_5, 1)      // strong pull-ups
RCC_I2CClkDivConfig(I2C0, 0)                                     // 0x4000035c[16:15] = 0 -> /1
RCC_PeriphClockCmd(0x08010000, 0x60000001, ENABLE)
I2C_StructInit(&s); s.clock = 40 MHz; s.speed = 300000; s.mode = 0x41; s.addr_mode = 0; s.ack = 1
I2C_Init(I2C0, &s); I2C_Cmd(I2C0, ENABLE)
```

`I2C_InitTypeDef` layout (from `I2C_StructInit` 0x839818 and `I2C_Init` 0x83967c):

| Off | Type | Field | Default |
|---|---|---|---|
| 0x00 | u32 | source clock Hz | 40 000 000 |
| 0x04 | u32 | bus speed Hz | 400 000 (ring: 300 000) |
| 0x08 | u16 | device mode (0x41 = master + slave-disable) | 0x41 |
| 0x0a | u16 | address mode (0 = 7-bit, 1 = 10-bit) | 0 |
| 0x0c | u16 | slave / target address | 0 |
| 0x0e | u16 | ACK (slave: ANDed into ACK_GENERAL_CALL) | 1 |
| 0x10 | u32 | TX FIFO threshold (IC_TX_TL) | 0 |
| 0x14 | u32 | RX FIFO threshold (IC_RX_TL) | 0 |
| 0x18 | u16 | TX DMA enable | 0 |
| 0x1a | u16 | RX DMA enable | 0 |
| 0x1c | u8 | DMA TX water level | 15 |
| 0x1d | u8 | DMA RX water level | 1 |

`I2C_Init` uses the DesignWare register offsets. It clears IC_ENABLE 0x6c first.
- Master mode sets IC_CON = mode | 0x20 (restart) | addr_mode<<4 and IC_TAR = addr | addr_mode<<12.
- Slave mode instead sets IC_CON = mode | addr_mode<<3, IC_SAR, SDA_SETUP (0x94) = 2 and ACK_GENERAL_CALL.
- Both modes set SDA_HOLD (0x7c) = 8 and INTR_MASK (0x30) = 0.

Speed bands, with `k = clock/10000`:

| Speed | IC_CON speed | HCNT | LCNT |
|---|---|---|---|
| ≤ 100 kHz | standard | SS: k·4000/speed + 20 | k·4700/speed + 20 |
| 200 kHz | fast | FS: k·2400/speed + 32 | k·5200/speed |
| 400 kHz | fast | k·2400/speed + 8 | k·5200/speed + 1 |
| other ≤ 400 kHz (**ring: 300 kHz**) | fast | k·2400/speed + 20 = **52** | k·5200/speed = **69** |
| > 400 kHz | high (speed clamped to 3.4 MHz) | HS: k·1800/speed + 8 | k·3600/speed + 1 |

52 + 69 = 121 cycles at 40 MHz is about 330 kHz before rise time and clock stretching, so the bus runs at roughly
300 kHz. `I2C_Cmd` 0x83983e sets or clears IC_ENABLE bit 0.

---

## 4. Clock control (RCC, 0x83936c-0x839648)

The RCC base is 0x40000200 (Realtek "PERI_ON" / system block). The map below comes from `RCC_PeriphClockCmd` 0x83936c (already named in doc 01) and its
two halves:

- `RCC_PeriFunctionConfig` 0x839468 (the Ghidra entry 0x83946a is 2 bytes late). The APBPeriph word selects
  register 0x40000210 + 4·((p>>26)&3), and bits `p & 0xf3ffffff` are the block enable bits. The values 1 / 2 / 4
  go to 0x40000220 instead. Dead.
- `RCC_PeriClockConfig` 0x8394bc. The APBPeriph_Clock word selects register 0x4000022c + 4·((c>>29)&3). For each
  bit b in `c & 0x9fffffff` it sets both b and b<<1 (likely the run clock and the sleep clock). The values
  0x10 / 0x120 / 0x140 go to 0x40000220. Dead.
- On ENABLE only, `RCC_PeriphClockCmd` also sets extra bits for some clock IDs:
  - 0x4000020c bit 26 plus bit 29 for clock 0x60000040;
  - bit 26 plus bits 22 and 28 for 0x61000000 or 0x40001000;
  - bit 26 plus bit 27 for 0x60000010 or 0x60010000;
  - 0x40000360 bit 9 for the timer clock 0x20004000.

Clock dividers. Each divider has a gate bit that is turned off around the change.

| Function | Peripheral | Gate bit | Divider field |
|---|---|---|---|
| `RCC_UARTClkDivConfig` 0x8395f4 | 0x40012000 | 0x40000234 bit 0 | 0x4000035c bits 9-10 |
| | 0x40011000 | 0x40000230 bit 12 | 0x4000035c bits 11-12 |
| `RCC_I2CClkDivConfig` 0x839520 | I2C0 0x40015000 | 0x40000238 bit 0 | 0x4000035c bits 15-16 |
| | I2C1 0x40015400 | 0x40000238 bit 2 | 0x4000035c bits 17-18 |
| `RCC_SPIClkDivConfig` 0x839578 | SPI0 0x40013000 | 0x40000234 bit 16 | 0x4000035c bits 19-20 |
| | SPI1 0x40013400 | 0x40000234 bit 18 | 0x4000035c bits 21-22 |
| `RCC_ClkField360Config` 0x8395c6 (n, v) | timer clock (inferred, weak) | 0x40000230 bit 14 | 0x40000360 3-bit field at bit 7+3n (v not masked) |

For n = 0 the 0x8395c6 field (bits 7-9) overlaps 0x40000360 bit 9, which `RCC_PeriphClockCmd` sets for the timer
clock. So the "timer clock" reading of 0x8395c6 is weak.

Only the I2C0 divider is used. There is no UART, SPI or PWM in this build.

Other deinit and PWM helpers, all dead:
- `GPIO_DeInit` 0x839ad4 = `RCC_PeriphClockCmd(0x0c000100, 0x21000000, 0)`;
- `TIM_DeInit` 0x839f74 = `RCC_PeriphClockCmd(0x10000, 0x20004000, 0)`;
- `TIM_PWMChangeFreqAndDuty` 0x83a0a2 = `TIMx->LoadCount = low; LoadCount2[0x400020b0 + 4·idx] = high`, with
  idx = (TIMx - 0x40002000)/0x14.

---

## 5. RTC register access (0x839110-0x839352, confirmed)

`RTC_WriteReg(addr, value)` 0x839110 is the only code in this image that stores to the RTC block at 0x40000100
(`stores.py`). It has 15 calling functions:
- 32 BL sites in 9 functions, including `rtc_set_compare` 0x827b16 in the app region;
- 6 tail-call `b` sites in 0x8391f0, 0x8391fa, 0x839212, 0x839226, 0x83923a (CR0 bit 30 set/clear) and 0x83924c
  (CR0 bit 29 set/clear).

On the first call after boot it sets bit 9 of 0x40000014 (inferred: this enables the fast write port) and records
that in u8 0x20cb08. Then it writes:

```
*(0x400001f0) = value
*(0x400001f4) = addr - 0x40000100     // register offset inside the RTC block
*(0x400001f8) = 1                     // write strobe
```

Reads go straight to the MMIO (memory-mapped register) addresses. For example, `RTC_GetINTStatus` reads
0x40000108. The registers it writes:

| Reg | Use |
|---|---|
| 0x100 CR0 | bit 0 start, bit 1 counter reset, bit 2 prescaler-counter reset, bits 16+ comparator interrupt enables, bit 29 system wake-up enable (`0x83924c`), bit 30 (also cleared by DeInit; likely the interrupt output to the NVIC) |
| 0x104 INT_CLR | interrupt clear, pulsed (bit 0 tick, bit 1 overflow, bit 8+n comparator n) |
| 0x108 | interrupt status (read directly) |
| 0x10c | prescaler |
| 0x110-0x11c, 0x120-0x12c, 0x138 | comparators 0-3, the comparator-GT set, and one more compare/backup register, all zeroed by DeInit |

Functions:
- `RTC_DeInit` 0x839136 is live, called from `rtc_init`.
- These are dead: `RTC_ResetCounter` 0x839260, `RTC_ResetPrescalerCounter` 0x839280, `RTC_ClearINTPendingBit`
  0x8392b2, `RTC_ClearWakeupStatusBit` 0x8392e0 and `RTC_ClearTickINT` 0x839338.

0x8392e0 runs the same instructions as 0x8392b2, with the same literal and the same BL target. It is not
byte-identical, because the PC-relative offsets differ.

**Consequence.** `rtc_init` 0x827998 calls `RTC_DeInit` first, so the RTC counter restarts at 0 on every boot. The
wall clock after any reset comes only from the settings block in flash, as described in doc 01.

The reset record (btaon 0x1c0..0x1d6) is in a different address space (a btaon index, not RTC MMIO 0x400001c0).
Nothing in this package reads or writes it.

---

## 6. DFU helpers next to `dfu_reset` (0x826b30-0x826cde)

| Addr | Name | What it does | Callers |
|---|---|---|---|
| 0x826b30 | `dfu_set_ota_mode_flag` (likely) | btaon reg 2 bit 5 = arg, then a log | only 0x826b6c |
| 0x826b6c | `dfu_switch_to_ota_mode` (likely) | log, set flag, `WDG_SystemReset(1, 0xd3)` | none (dead) |
| 0x826b8a | `dfu_reset` (doc 01 §9.2) | `WDG_SystemReset(3, arg ? 0xd4 : 0xd5)` | |
| 0x826bb0 | `dfu_aes_decrypt_buf` | `rom_11dfe(0x20039c, 0, 2, (u8@0x200500>>3)&1)` (hardware AES setup with the key slot in ROM RAM; the flag is likely "key from eFuse"), then `rom_069ec(dst+i, src+i)` for each whole 16-byte block. Its key slot 0x20039c is the RAM copy of OEM config cfg+0x238; security view in doc 16 §3 (Low row) | none (dead) |
| 0x826c9a | `dfu_checkbufcrc` | odd length → 0x251. Otherwise XOR all LE u16 words, `rev16`, compare with the expected value; 0 = OK, mismatch → 0x260. Logs | none (dead) |

So in this build, reset reason 0xd3 / "OTA mode" (AON reg 2 bit 5) is set only by unreachable code. The vendor
OTA path neither decrypts the image nor checks this XOR-16 value.

The image check path is `dfu_check_and_activate` → ROM 0x8a5c → SHA-256 path 0x3eee6
([doc 13 §1.1](13-verification.md); the digest algorithm is SHA-256, see [doc 07 §11](07-ble.md)).

This answers part of the open question about boot-mode bits: AON reg 2 bit 5 is the SDK "switch to ROM OTA mode on
next boot" flag, and this image never sets it (likely).

---

## 7. Not covered here

- 0x8390d2 / 0x8390e8 set or clear bits 24 / 16 of 0x400002a8 (just past the pinmux registers). They are not
  analysed. They look like SDK pinmux extras (for example SWD or debug-port control).
- The meaning of 0x40000014 bit 9 and of the RTC CR0 bit 30 comes from SDK structure, not from a datasheet.

## 8. Verification pass

All 33 functions were re-checked against the capstone disassembly, `xrefs.py`, `brefs.py` (16-bit `b` tail calls)
and `stores.py`, and against the Ghidra decompile exports.

Confirmed:
- the dead and live split (24 dead, 9 live; no 16-bit branch reaches any of the 24);
- the pad bit layout and `Pad_Config` behaviour;
- both pad tables (dumped in full);
- the `Pad_ClearAllWakeupINT` masks;
- the debounce register 0x2a;
- the wake-pin polarities;
- the `I2C_Init` and `I2C_StructInit` layout and the ring values (IC_CON 0x65, HCNT 52, LCNT 69);
- the RCC divider fields and the RCC halves;
- `RTC_WriteReg` and `RTC_DeInit`;
- the DFU helpers.

Corrected:
- §2.4 low-power note: the DLPS IO save/restore is image code, and 0x833b52 is the module init hook, not the
  DLPS-exit hook.
- The missing charger wake hook 0x8288e0, which does not clear its status bit.
- The `RTC_WriteReg` caller count.
- "byte-identical" for 0x8392e0.
- The pull-strength resistor values are now marked inferred.
- The weak timer-clock reading of 0x8395c6.
