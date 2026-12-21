# R10

**Status:** not started for `RY03CR_V1.0`.

> [!WARNING]
> **Nothing in this repo runs on this ring yet.** Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and
> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string
> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six
> bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../../docs/18-prior-work.md) §3).

## What the ring is

- On Colmi's store: yes ([colmi.info/products/colmi-r10-smart-ring](https://www.colmi.info/products/colmi-r10-smart-ring))
- One board known. Some rings sold as R10 are reported to be clones or SmartHealth rings.
- Bluetooth names: `COLMI R10_XXXX`, `R10_XXXX`. Gadgetbridge matches plain R10_XXXX as the Yawell R10; one owner's "Colmi R10" advertised that way.
- Features: Stainless steel; 200 mAh charging case, "up to 39 days" with the case (Colmi); STK8321 accelerometer, VC30F heart-rate sensor; BLE 5.0; QRing app.

Worth knowing:

- ha-colmi-ble's author says both R10s they ordered were "incompatible clones".
- PulseLoop lists a SmartHealth R10 as implemented but untested.

## Board `RY03CR_V1.0`

| | |
|---|---|
| Hardware string | `RY03CR_V1.0` |
| Chip | Realtek RTL8762E family, confirmed |
| Firmware strings | `RY03CR_1.00.06_241212` |
| This repo | not started |
| Progress | 1/10 |

- Colmi's spec (RTL8762 ESF) plus forgering's analysis of Realtek SDK docs and ROM symbols.

### Checklist

- [x] **1. Hardware string known.** Reported on a ring "sold as a ColMi r10" (ATC #26) and in forgering.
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

- **languel (forgering)** (claimed): A 40 ms timer build booted and reported its own version tag; rate not measured. Earlier builds with a stale digest reverted to stock. [Source](https://github.com/languel/forgering/blob/main/docs/ring-firmware.md)

## How to help

If you own this ring, its hardware and firmware strings are the most useful thing you can send. See
[How to help](../../rings/README.md#how-to-help) for how to read them without writing anything to the ring, and what to put in an issue.

## Sources

- [colmi.info/products/colmi-r10-smart-ring](https://www.colmi.info/products/colmi-r10-smart-ring)
- [codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/f...](https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/yawell/ring/ColmiR10Coordinator.java)
- [codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/f...](https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/yawell/ring/YawellR10Coordinator.java)
- [github.com/DavidWAbrahams/ha-colmi-ble/issues/70](https://github.com/DavidWAbrahams/ha-colmi-ble/issues/70)
- [github.com/saksham2001/PulseLoopiOS/blob/main/docs/hardware/colmi.md](https://github.com/saksham2001/PulseLoopiOS/blob/main/docs/hardware/colmi.md)
- [github.com/atc1441/ATC_RF03_Ring/issues/26](https://github.com/atc1441/ATC_RF03_Ring/issues/26)
- [github.com/languel/forgering/blob/main/docs/ring-firmware.md](https://github.com/languel/forgering/blob/main/docs/ring-firmware.md)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
