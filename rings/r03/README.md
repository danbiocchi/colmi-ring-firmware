# R03

**Status:** not started for `RY03_V3.0`, `RY03R_V3.0`.

> [!WARNING]
> **Nothing in this repo runs on this ring yet.** Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and
> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string
> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six
> bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../../docs/18-prior-work.md) §3).

## What the ring is

- On Colmi's store: yes ([colmi.info/products/colmi-r03-smart-ring](https://www.colmi.info/products/colmi-r03-smart-ring))
- At least two boards are known.
- Bluetooth names: `R03_XXXX`
- Features: Charging case; 5 ATM; STK8321 accelerometer, VC30F heart-rate sensor; BLE 5.0; HRV and REM sleep sync from firmware 3.0.0.10 (Gadgetbridge); No skin temperature (Nosh118 #5).

Worth knowing:

- Colmi's spec table repeats the R02's contradiction ("BlueX Micro" and "REALTEK RTL8762E").
- Gadgetbridge and CitizenOneX still describe the R03 as R02 hardware (BlueX), so early R03s may have been BlueX (inferred).
- The BlueX mod is refused on RY03 rings with "Rx wrong CRC!", which is harmless (ATC #16).

## Board `RY03_V3.0`

| | |
|---|---|
| Hardware string | `RY03_V3.0` |
| Chip | Realtek, reported |
| Firmware strings | `RY03_3.00.10_240809`, `RY03_3.00.24_241227` |
| This repo | not started |
| Progress | 1/10 |

- atc1441: "They do not use the BlueX SoC". Realtek is likely from the RY prefix, but no chip photo or ROM read was found.

### Checklist

- [x] **1. Hardware string known.** Reported in ATC #16.
- [ ] **2. Stock firmware file.**
- [ ] **3. Code mapped.**
- [ ] **4. Invented-data audit.**
- [ ] **5. Security audit.**
- [ ] **6. Hardened image.**
- [ ] **7. Honest-data image.**
- [ ] **8. Emulator tests.**
- [ ] **9. On a real ring.**
- [ ] **10. In build.py.**

### Others' public work

- None found.

## Board `RY03R_V3.0`

| | |
|---|---|
| Hardware string | `RY03R_V3.0` |
| Chip | Realtek, reported |
| Firmware strings | `RY03R_3.01.00_250611` |
| This repo | not started |
| Progress | 1/10 |

- Same reasoning as RY03_V3.0: not BlueX, Realtek likely, not confirmed.

### Checklist

- [x] **1. Hardware string known.** Reported in Nosh118 #5 and PulseLoopAndroid #9.
- [ ] **2. Stock firmware file.**
- [ ] **3. Code mapped.**
- [ ] **4. Invented-data audit.**
- [ ] **5. Security audit.**
- [ ] **6. Hardened image.**
- [ ] **7. Honest-data image.**
- [ ] **8. Emulator tests.**
- [ ] **9. On a real ring.**
- [ ] **10. In build.py.**

### Others' public work

- None found.

## How to help

If you own this ring, its hardware and firmware strings are the most useful thing you can send. See
[How to help](../../rings/README.md#how-to-help) for how to read them without writing anything to the ring, and what to put in an issue.

## Sources

- [colmi.info/products/colmi-r03-smart-ring](https://www.colmi.info/products/colmi-r03-smart-ring)
- [codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/f...](https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/yawell/ring/ColmiR03Coordinator.java)
- [gadgetbridge.org/gadgets/rings/yawell](https://gadgetbridge.org/gadgets/rings/yawell/)
- [github.com/CitizenOneX/colmi_r06_fbp](https://github.com/CitizenOneX/colmi_r06_fbp)
- [colmi.puxtril.com](https://colmi.puxtril.com/)
- [github.com/atc1441/ATC_RF03_Ring/issues/16](https://github.com/atc1441/ATC_RF03_Ring/issues/16)
- [github.com/atc1441/ATC_RF03_Ring/issues/28](https://github.com/atc1441/ATC_RF03_Ring/issues/28)
- [github.com/Nosh118/colmi-ring-tools/issues/5](https://github.com/Nosh118/colmi-ring-tools/issues/5)
- [github.com/foureight84/PulseLoopAndroid/issues/9](https://github.com/foureight84/PulseLoopAndroid/issues/9)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
