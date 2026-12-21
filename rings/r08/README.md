# R08

**Status:** not started (hardware string unknown).

> [!WARNING]
> **Nothing in this repo runs on this ring yet.** Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and
> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string
> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six
> bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../../docs/18-prior-work.md) §3).

## What the ring is

- On Colmi's store: no
- Unconfirmed as an official Colmi model. It is not on colmi.info or colmi.com (both checked 2026-12-19). Owners describe a "Colmi R08" that pairs with QRing, and R08 is in atc1441's list of OEM Bluetooth name prefixes.
- Bluetooth names: Not published.
- Features: Unknown.

Worth knowing:

- The ha-colmi-ble README lists the R08 among "the newer realtek chipset (R08, R09, R10, ?)", with its own question mark.

## Board: hardware string unknown

| | |
|---|---|
| Hardware string | unknown |
| Chip | unknown |
| Firmware strings | not published |
| This repo | not started |
| Progress | 0/10 |

- One README guesses Realtek, with a question mark.

### Checklist

- [ ] **1. Hardware string known.** Not published. No public source quotes this board's hardware string.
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

- [github.com/DavidWAbrahams/ha-colmi-ble/issues/70](https://github.com/DavidWAbrahams/ha-colmi-ble/issues/70)
- [github.com/saksham2001/PulseLoopiOS/pull/71](https://github.com/saksham2001/PulseLoopiOS/pull/71)
- [github.com/DavidWAbrahams/ha-colmi-ble](https://github.com/DavidWAbrahams/ha-colmi-ble)
- [github.com/atc1441/ATC_RF03_Ring/blob/main/Known_BLE_OEM_Ring_Names.txt](https://github.com/atc1441/ATC_RF03_Ring/blob/main/Known_BLE_OEM_Ring_Names.txt)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
