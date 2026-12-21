# Ring 2 Pro

**Status:** not started (hardware string unknown).

> [!WARNING]
> **Nothing in this repo runs on this ring yet.** Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and
> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string
> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six
> bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../../docs/18-prior-work.md) §3).

## What the ring is

- On Colmi's store: yes ([colmi.com/products/colmi-ring-2-pro](https://www.colmi.com/products/colmi-ring-2-pro))
- On colmi.com since September 2026. Colmi's roadmap page still calls it a future line, so that page is out of date.
- Bluetooth names: `COLMI Ring 2 Pro`. No address suffix. One report (PulseLoopAndroid PR #100).
- Features: Titanium alloy; Charging case; On-demand HRV, stress and temperature (reported); LIS3DH accelerometer and a PPG sensor (reported); Same QRing protocol as the R02 family (reported).

Worth knowing:

- Reported by one author's firmware analysis: sleep stages are "generated with rand()" (PulseLoopAndroid PR #100). Not checked by this repo.

## Board: hardware string unknown

| | |
|---|---|
| Hardware string | unknown |
| Chip | Realtek "Bee", reported |
| Firmware strings | `RY10HCR_*` (prefix only; the full string is not published) |
| This repo | not started |
| Progress | 0/10 |

- One source (PulseLoopiOS). "Bee" is Realtek's name for the RTL876x line.

### Checklist

- [ ] **1. Hardware string known.** Not published. The firmware prefix RY10HCR_ is known; the full hardware string is not.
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

- [colmi.com/products/colmi-ring-2-pro](https://www.colmi.com/products/colmi-ring-2-pro)
- [colmi.com/pages/product-roadmap](https://www.colmi.com/pages/product-roadmap)
- [github.com/foureight84/PulseLoopAndroid/pull/100](https://github.com/foureight84/PulseLoopAndroid/pull/100)
- [github.com/saksham2001/PulseLoopiOS/blob/main/docs/hardware/colmi.md](https://github.com/saksham2001/PulseLoopiOS/blob/main/docs/hardware/colmi.md)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
