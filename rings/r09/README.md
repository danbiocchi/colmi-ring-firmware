# R09

**Status:** done for hardware `RT09CR2_V3.0`; not started for `RT09_V3.1`.

> [!WARNING]
> **Nothing in this repo runs on R09 rings with hardware `RT09_V3.1` yet.** Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and
> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string
> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six
> bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../../docs/18-prior-work.md) §3).

## What the ring is

- On Colmi's store: yes ([colmi.info/products/colmi-r09-smart-ring](https://www.colmi.info/products/colmi-r09-smart-ring), [colmi.com/collections/colmi-rings](https://www.colmi.com/collections/colmi-rings))
- Two QRing boards are known. This repo's R09 firmware is for one of them, RT09CR2_V3.0.
- Bluetooth names: `R09_XXXX`, `COLMI Ring 2`. This repo's README names COLMI Ring 2 and R09_XXXX as the stock R09 names (tools/r09_find.py picks both). Do not confuse that advertised name with the separate retail Ring 2, which reports an RT12CR2 board.
- Features: Concave shell; Skin temperature sensor; Gestures (Gadgetbridge: present, not implemented there); STK8321 accelerometer, VC30F heart-rate sensor; BLE 5.2, IP68 and 5 ATM; 200 mAh charging case; QRing app.

Worth knowing:

- Some rings sold as Colmi R09 ship with the SmartHealth app, advertise R99 XXXX (with a space), speak a different protocol and use a JieLi chip (reported by one project). That is a different platform; see the look-alikes list.
- A claim of "CFW support confirmed" for the R09 in stansz/smart-ring is unsupported (doc 18 §2.2).

## Board `RT09CR2_V3.0`

| | |
|---|---|
| Hardware string | `RT09CR2_V3.0` |
| Chip | Realtek RTL8762E, confirmed |
| Firmware strings | `RT09CR2_3.00.03_260929`, `RT09CR2_3.00.02_260916`, `RT09CR2_3.00.03_RL1.00` (this repo's 1.0), `RT09CR2_3.00.03_RL1.10` (this repo's 1.1) |
| This repo | done: h1, 1.0, 1.1, named 1.1 |
| Progress | 10/10 |

- The ROM read back from the ring is Realtek's mask ROM, and the vendor image is built for the RTL8762E (doc 15, doc 01).
- Stock 3.00.03_260929 is the file the builders take. The installer also accepts a ring on 3.00.02_260916 with --from-302.

### Checklist

- [x] **1. Hardware string known.** The R09 installer reads it from Device Information and refuses any other string before it writes. Proof: [README: supported hardware](../../README.md#supported-hardware-and-firmware), [doc 18 §2.1](../../docs/18-prior-work.md).
- [x] **2. Stock firmware file.** RT09CR2_3.00.03_260929.bin, sha256 eb1641f2... pinned in the README and in build.py. Proof: [README: supported hardware](../../README.md#supported-hardware-and-firmware), [build.py](../../build.py).
- [x] **3. Code mapped.** The app image mapped subsystem by subsystem: boot, both Bluetooth channels, storage, sensors, power, libraries and the other images in flash. Proof: [README: how it was checked](../../README.md#how-it-was-done-and-how-it-was-checked), [docs 01-15](../../docs/).
- [x] **4. Invented-data audit.** 48 rand() call sites behind invented heart rate, SpO2, HRV, stress, skin temperature and sleep stages; the SpO2 sign error. Proof: [doc 05](../../docs/05-hr-spo2.md), [doc 20](../../docs/20-r09-1.0-changes.md), [1.1 SpO2 note](../../docs/r09-1.1-spo2-fix.md).
- [x] **5. Security audit.** No pairing, memory reads and writes, raw flash, the update receive overflow, unsigned updates. The identity-field finding came later from the R12 review. Proof: [doc 16](../../docs/16-security.md), [doc 19 §9.2](../../docs/19-r12-audit.md).
- [x] **6. Hardened image.** h1. Updates stay unsigned; reboot, power-off and factory reset stay open; no cap yet on the identity-field copies. Proof: [doc 17](../../docs/17-hardening.md), [CHANGELOG: h1](../../CHANGELOG.md).
- [x] **7. Honest-data image.** 1.0 (no invented values) and 1.1 (SpO2 sign fix, HRV and stress waits, sleep bound). The 1.1 SpO2 calibration is not validated against an oximeter. Proof: [doc 20](../../docs/20-r09-1.0-changes.md), [1.1 SpO2 note](../../docs/r09-1.1-spo2-fix.md), [1.1 sleep and HR note](../../docs/r09-1.1-sleep-hr-fixes.md).
- [x] **8. Emulator tests.** test_hardening.py (75 passed, 0 failed), test_rxbound.py, test_v1_emu.py, test_v11_spo2.py, test_v11_sleep.py. The tests cannot show boot, watchdog, real flash, Bluetooth timing or accuracy. Proof: [README: the test numbers](../../README.md#how-it-was-done-and-how-it-was-checked), [doc 17 §5](../../docs/17-hardening.md), [doc 20 §6](../../docs/20-r09-1.0-changes.md).
- [x] **9. On a real ring.** h1, 1.0 and 1.1 were each installed on a real R09 and read back byte for byte; each (1.1 as the build with a custom name) also took the next update (stock or h1 sent through its own update code). A second R09 went from factory 3.00.02 to 1.0. Proof: [install record](../../docs/ring-install-record.md), [doc 18 §2.1](../../docs/18-prior-work.md), [doc 17](../../docs/17-hardening.md), [README: how it was checked](../../README.md#how-it-was-done-and-how-it-was-checked).
- [x] **10. In build.py.** python build.py r09 --stock ... builds h1, 1.0, 1.1 (and a named 1.1) and compares h1, 1.0 and 1.1 with the published sha256. Proof: [build.py](../../build.py), [README: build](../../README.md#4-build).

These images are for hardware `RT09CR2_V3.0` only. The installer reads the ring's hardware string and refuses any other before it writes anything.

To install: the window program ([Easy updater](../../README.md#easy-updater)) or the command line ([Quick start](../../README.md#quick-start)). Read [Should you install this?](../../README.md#should-you-install-this) first: there is no wired recovery.

### Others' public work

- None found.
- No public report of anyone else running modified firmware on any R09, as of December 2026 (doc 18 §2.1).

## Board `RT09_V3.1`

| | |
|---|---|
| Hardware string | `RT09_V3.1` |
| Chip | Realtek (RTL8762 ESF per Colmi), official |
| Firmware strings | `RT09_3.10.18_250331`, `RT09_3.10.21_251107` |
| This repo | not started |
| Progress | 1/10 |

- Colmi's spec says RTL8762 ESF; the image format is Realtek's (reported).
- This repo's README also names firmware 3.10.22 for this board.

### Checklist

- [x] **1. Hardware string known.** Reported in tahnok/colmi_r02_client #32; firmware strings also in ATC PR #36 and ha-colmi-ble #70.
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
- Nothing public. The ATC images are for BlueX RF03 and fail the CRC on Realtek rings (doc 18 §2.2).

## How to help

If you own this ring, its hardware and firmware strings are the most useful thing you can send. See
[How to help](../../rings/README.md#how-to-help) for how to read them without writing anything to the ring, and what to put in an issue.

## Sources

- [colmi.info/products/colmi-r09-smart-ring](https://www.colmi.info/products/colmi-r09-smart-ring)
- [codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/f...](https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/yawell/ring/ColmiR09Coordinator.java)
- [gadgetbridge.org/gadgets/rings/yawell](https://gadgetbridge.org/gadgets/rings/yawell/)
- [github.com/tahnok/colmi_r02_client/issues/32](https://github.com/tahnok/colmi_r02_client/issues/32)
- [github.com/atc1441/ATC_RF03_Ring/pull/36](https://github.com/atc1441/ATC_RF03_Ring/pull/36)
- [github.com/saksham2001/PulseLoopiOS/blob/main/docs/hardware/colmi.md](https://github.com/saksham2001/PulseLoopiOS/blob/main/docs/hardware/colmi.md)
- [github.com/stansz/smart-ring/blob/main/docs/RESEARCH.md](https://github.com/stansz/smart-ring/blob/main/docs/RESEARCH.md)
- [github.com/CristianPale/ringlife](https://github.com/CristianPale/ringlife)
- [github.com/carloalbertogiordano/ring0](https://github.com/carloalbertogiordano/ring0)
- [github.com/DavidWAbrahams/ha-colmi-ble/issues/70](https://github.com/DavidWAbrahams/ha-colmi-ble/issues/70)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
