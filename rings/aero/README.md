# AERO

**Status:** not started (hardware string unknown).

> [!WARNING]
> **Nothing in this repo runs on this ring yet.** Never install the R09 or R12 images on it. They are built for hardware `RT09CR2_V3.0` and
> `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`) read the ring's hardware string
> over Bluetooth and refuse any other string before they write anything. Do not work around that check. Six
> bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../../docs/18-prior-work.md) §3).

## What the ring is

- On Colmi's store: no
- Not on Colmi's store. Colmi's roadmap mentions a "premium AERO platform" and "Future AERO 2 generations", and one European retailer lists a "COLMI AERO". Whether it is a new board or a renamed ring is unknown.
- Bluetooth names: Unknown.
- Features: From a retailer listing seen in search results (the page refused automated reads): black stainless steel, no screen, 5 ATM, QRing app.

## Board: hardware string unknown

| | |
|---|---|
| Hardware string | unknown |
| Chip | unknown |
| Firmware strings | not published |
| This repo | not started |
| Progress | 0/10 |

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

- [colmi.com/pages/product-roadmap](https://www.colmi.com/pages/product-roadmap)
- [powerplanetonline.com/es/smartring-colmi-aero-size-7-negro](https://www.powerplanetonline.com/es/smartring-colmi-aero-size-7-negro)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
