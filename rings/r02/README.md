# R02

**Status:** stock research only for `RT02CR_V3.1`, no build; not started for `R02_V3.0`, `RY02_V3.0`, `RT02R_V3.1`.

> [!WARNING]
> **Nothing in this repo runs on this ring yet.** Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and
> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string
> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six
> bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../../docs/18-prior-work.md) §3).

## What the ring is

- On Colmi's store: yes ([colmi.info/products/colmi-r02-smart-ring](https://www.colmi.info/products/colmi-r02-smart-ring))
- The original hackable Colmi ring, and the one most people mean by "Colmi ring". It has shipped on at least four boards and two chip makers under the same retail name.
- Bluetooth names: `R02_XXXX`, `COLMI R02_XXXX`. Newer Realtek units advertise COLMI R02_XXXX. XXXX comes from the ring's address.
- Features: No screen; Heart rate, SpO2, sleep, steps; STK8321 accelerometer, VC30F heart-rate sensor; BLE 5.0, IP68 and 5 ATM; QRing app.

Worth knowing:

- Colmi's spec table lists both "BlueX Micro" and "REALTEK RTL8762E" as the chip. That reflects the switch from BlueX to Realtek during the R02's life.
- Colmi's vendor server also has an image R02_1.00.05_211220 for a hardware string R02_V1.0. One secondary survey says it is a Realtek-format wristband image. Unconfirmed: no ring has been seen reporting R02_V1.0.

## Board `R02_V3.0`

| | |
|---|---|
| Hardware string | `R02_V3.0` |
| Chip | BlueX RF03, confirmed |
| Firmware strings | `R02_3.00.02_240327`, `R02_3.00.06_240523`, `R02_3.00.17_240903` |
| This repo | not started |
| Progress | 1/10 |

- atc1441: BlueX Micro RF03, 200 KB RAM, 512 KB flash; SWD on P00/P01.

### Checklist

- [x] **1. Hardware string known.** Read from a stock ring by an owner (tahnok/colmi_r02_client #6).
- [ ] **2. Stock firmware file.** Vendor files R02_3.00.06_240523 and R02_3.00.17_240903 are listed in atc1441's OTA_firmwares folder; no sha256 is pinned here.
- [ ] **3. Code mapped.**
- [ ] **4. Invented-data audit.**
- [ ] **5. Security audit.**
- [ ] **6. Hardened image.**
- [ ] **7. Honest-data image.**
- [ ] **8. Emulator tests.**
- [ ] **9. On a real ring.**
- [ ] **10. In build.py.**

### Others' public work

- **atc1441** (shown): FasterRawValuesMOD: a one-byte timer change raises the raw-sensor rate (2024), with a web flasher. [Source](https://github.com/atc1441/ATC_RF03_Ring/issues/7)
- **halsbox** (shown): EvenFaster build: streams fast, the link drops after 30-60 s. [Source](https://github.com/atc1441/ATC_RF03_Ring/issues/24)
- **harryaskham** (claimed): Accelerometer-only patch, about 40 Hz. [Source](https://github.com/atc1441/ATC_RF03_Ring/issues/39)

## Board `RY02_V3.0`

| | |
|---|---|
| Hardware string | `RY02_V3.0` |
| Chip | Realtek (chip photo marked 8762ESF), confirmed |
| Firmware strings | `RY02_3.00.30_241028`, `RY02_3.00.31_241207`, `RY02_3.00.33_250117`, `RY02_3.00.38_250403` |
| This repo | not started |
| Progress | 1/10 |

- An owner photographed the chip; the BlueX image failed with a CRC error. atc1441: "The RY02 is indeed a new SoC".

### Checklist

- [x] **1. Hardware string known.** Reported with its firmware strings in ATC #43 and forgering.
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

- **gdwrd (circa-health)** (shown): Patched RY02_3.00.33 runs after pre-clearing not_ready: 942 samples in 40 s, none lost. [Source](https://github.com/gdwrd/circa-health/blob/main/NEXTSTEPS.md)
- **languel (forgering)** (claimed): A 40 ms build that ran on hardware; no measured rate. [Source](https://github.com/languel/forgering/blob/main/docs/ring-firmware.md)
- **karamjb, ottohouco** (claimed): Modified images rejected; a commenter says clearing not_ready fixed it. [Source](https://github.com/atc1441/ATC_RF03_Ring/issues/43)
- **Francesco-Carlucci, smithandrewk, aimindseye** (failed): The ring accepted patched images, but the patch never took effect. [Source](https://github.com/smithandrewk/colmi-r02-data-collector)

## Board `RT02R_V3.1`

| | |
|---|---|
| Hardware string | `RT02R_V3.1` (also reported as `RT02R12_V3.1`) |
| Chip | Realtek RTL8762E, confirmed |
| Firmware strings | `RT02R_3.11.00_250611`, `RT02R12_3.12.00_251125` |
| This repo | not started |
| Progress | 1/10 |

- After Nosh118's image the ring reports RT02R12_V3.1 (ATC #40).
- ATC #40: "Chip = Realtek RTL8762E"; an owner says RTL8762ESF.

### Checklist

- [x] **1. Hardware string known.** Reported in ATC #40 and in Nosh118's research notes.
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

- **Nosh118** (shown): Low-latency image at about 50 Hz and a Web Bluetooth flasher for RT02R and RT02CR rings on the 3.1 family; confirmed by several owners. [Source](https://github.com/Nosh118/colmi-ring-tools/issues/1)

## Board `RT02CR_V3.1`

| | |
|---|---|
| Hardware string | `RT02CR_V3.1` |
| Chip | Realtek RTL8762E, confirmed |
| Firmware strings | `RT02CR_3.12.00_251205`, `RT02CR_3.12.01_260428`, `RT02CR_3.12.02_260824` |
| This repo | stock research only, no build |
| Progress | 3/10 |

- ATC #40: "Chip = Realtek RTL8762E"; an owner says RTL8762ESF.

### Checklist

- [x] **1. Hardware string known.** Reported in ATC #40. Proof: [Owner report](https://github.com/danbiocchi/colmi-ring-firmware/issues/1).
- [x] **2. Stock firmware file.** Vendor 3.12.02 package identified for this board. Proof: [File name and SHA-256](../../rings/r02/rt02cr-stock.md#vendor-file).
- [x] **3. Code mapped.** Startup, both Bluetooth channels, storage, sensors and power. Proof: [3.12.02 and 3.12.01 application map](../../rings/r02/rt02cr-stock.md#selected-application-paths).
- [ ] **4. Invented-data audit.**
- [ ] **5. Security audit.**
- [ ] **6. Hardened image.**
- [ ] **7. Honest-data image.**
- [ ] **8. Emulator tests.**
- [ ] **9. On a real ring.**
- [ ] **10. In build.py.**

### Others' public work

- **Nosh118** (shown): Low-latency image at about 50 Hz and a Web Bluetooth flasher; confirmed by several owners. [Source](https://github.com/Nosh118/colmi-ring-tools/issues/1)
- **lachlanmcalpine** (claimed): Injected code on the low-latency base; a measured accelerometer ceiling of 352 Hz unfiltered / 270 Hz filtered. [Source](https://github.com/lachlanmcalpine/colmi-ring)
- **TheFSilver** (claimed): Patched images to reach raw PPG, about 33 Hz. [Source](https://github.com/Nosh118/colmi-ring-tools/issues/3)

## How to help

If you own this ring, its hardware and firmware strings are the most useful thing you can send. See
[How to help](../../rings/README.md#how-to-help) for how to read them without writing anything to the ring, and what to put in an issue.

## Sources

- [colmi.info/products/colmi-r02-smart-ring](https://www.colmi.info/products/colmi-r02-smart-ring)
- [codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/f...](https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/yawell/ring/ColmiR02Coordinator.java)
- [github.com/atc1441/ATC_RF03_Ring/issues/40](https://github.com/atc1441/ATC_RF03_Ring/issues/40)
- [github.com/Nosh118/colmi-ring-tools/issues/5](https://github.com/Nosh118/colmi-ring-tools/issues/5)
- [github.com/atc1441/ATC_RF03_Ring/tree/main/OTA_firmwares](https://github.com/atc1441/ATC_RF03_Ring/tree/main/OTA_firmwares)
- [github.com/akashanand617/R02Ring/blob/main/docs/PUBLIC_FAMILIES_SURVEY.md](https://github.com/akashanand617/R02Ring/blob/main/docs/PUBLIC_FAMILIES_SURVEY.md)
- [github.com/tahnok/colmi_r02_client/issues/6](https://github.com/tahnok/colmi_r02_client/issues/6)
- [github.com/atc1441/ATC_RF03_Ring](https://github.com/atc1441/ATC_RF03_Ring)
- [github.com/atc1441/ATC_RF03_Ring/issues/15](https://github.com/atc1441/ATC_RF03_Ring/issues/15)
- [gadgetbridge.org/gadgets/rings/yawell](https://gadgetbridge.org/gadgets/rings/yawell/)
- [github.com/atc1441/ATC_RF03_Ring/issues/26](https://github.com/atc1441/ATC_RF03_Ring/issues/26)
- [github.com/atc1441/ATC_RF03_Ring/pull/27](https://github.com/atc1441/ATC_RF03_Ring/pull/27)
- [github.com/atc1441/ATC_RF03_Ring/issues/43](https://github.com/atc1441/ATC_RF03_Ring/issues/43)
- [github.com/languel/forgering/blob/main/docs/ring-firmware.md](https://github.com/languel/forgering/blob/main/docs/ring-firmware.md)
- [github.com/gdwrd/circa-health/blob/main/NEXTSTEPS.md](https://github.com/gdwrd/circa-health/blob/main/NEXTSTEPS.md)
- [github.com/Nosh118/colmi-ring-tools/blob/main/docs/research.md](https://github.com/Nosh118/colmi-ring-tools/blob/main/docs/research.md)
- [github.com/Nosh118/colmi-ring-tools](https://github.com/Nosh118/colmi-ring-tools)
- [github.com/lachlanmcalpine/colmi-ring](https://github.com/lachlanmcalpine/colmi-ring)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
