# R12

**Status:** in progress for hardware `RT11CR_V1.0` (7 of 10 steps done, 1 partial).

## What the ring is

- On Colmi's store: yes ([colmi.info/products/colmi-r12-smart-ring](https://www.colmi.info/products/colmi-r12-smart-ring))
- One board known, RT11CR_V1.0, and this repo's R12 firmware is for it.
- Bluetooth names: `COLMI R12_XXXX`. The name carries the last two bytes of the ring's address.
- Features: Screen (5 cells) and a tap pad on the ring; Wireless charging pad; ST accelerometer ("LIS2DOC" on Colmi's page), VC30F heart-rate sensor; BLE 5.2, IP68 and 5 ATM; QRing app; No temperature feature (doc 19).

Worth knowing:

- The firmware drives a send-only serial link that carries display content, and one wake input, on the two pads the R09 docs suspect are the debug pads. That a display receives the link, and that the input is a button or touch pad, is inferred (doc 19 §3, §9.3).
- Two R12s are publicly reported bricked: one by luki34567780, one by Snoarlax during an SWD attempt through the epoxy. InnerFireZ reported three more bricked rings in the R12 thread (ATC #34) without naming the model; their later write-up is about RT11C rings (doc 18 §3).
- luki34567780 calls the board "Colmi r11cr (officially called the Colmi R12)", which fits the RT11CR hardware string.

## Board `RT11CR_V1.0`

| | |
|---|---|
| Hardware string | `RT11CR_V1.0` |
| Chip | Realtek RTL8762 family, confirmed |
| Firmware strings | `RT11CR_1.00.08_250514`, `RT11CR_1.00.09_260424` |
| This repo | in progress: r12h1, r12g2 built; missing: invented-data audit; honest-data image |
| Progress | 7/10, 1 partial |

- The ring's mask ROM and boot-time system images, read back, are byte-identical to the R09's (doc 19). The exact part is disputed: Colmi says RTL8762 ESF, Snoarlax reads RTL8762ESF-CG off the chip but calls it not confirmed, luki34567780 treats it as RTL8762C.
- The builders take 1.00.08_250514 only. The vendor server offers 1.00.09_260424 as a newer release (Snoarlax); no doc in this repo covers it.

### Checklist

- [x] **1. Hardware string known.** The R12 installer and reader accept only this string and refuse any other before they write or read memory. Proof: [README: supported hardware](../../README.md#supported-hardware-and-firmware), [doc 19 §5.6](../../docs/19-r12-audit.md).
- [x] **2. Stock firmware file.** RT11CR_1.00.08_250514.bin, sha256 3223c2a3... pinned in the README and in build.py. One public copy differs from the vendor's in one byte. Proof: [README: supported hardware](../../README.md#supported-hardware-and-firmware), [doc 19 §1](../../docs/19-r12-audit.md), [build.py](../../build.py).
- [x] **3. Code mapped.** Mapped by comparison with the R09: boot path, memory map, hardware, a function-name map and the command reference, each independently checked. About 13.7 KB of R12 code has no R09 counterpart; its step-counter, sensor and sleep parts were not reviewed in depth (doc 19 §4, §9.3). Proof: [doc 19 §2-§5](../../docs/19-r12-audit.md).
- [ ] **4. Invented-data audit.** Doc 19 does not look for invented values. The R12 shares most of its code with the R09 (doc 19 §4), so the R09's findings may apply; nobody has checked.
- [x] **5. Security audit.** Every R09 finding is present and reachable the same way; the receive overflow's effect is inferred, not tested. R12-only sensor and sleep code was not reviewed in depth. Proof: [doc 19 §9](../../docs/19-r12-audit.md).
- [x] **6. Hardened image.** r12h1: the h1 hardening ported line by line, c0 reads limited to the app slot. No identity-field cap yet. r12g2 adds a greeting on top. Proof: [CHANGELOG: r12h1](../../CHANGELOG.md), [doc 19 §9.1](../../docs/19-r12-audit.md), [tools/build_r12fix.py](../../tools/build_r12fix.py).
- [ ] **7. Honest-data image.** No 1.x-style image for the R12. The R12 images change security only (and add the greeting).
- [ ] **8. Emulator tests.** (partial: the stock R12 code runs in the emulator, and the R12 reader and the installer's --emu mode are tested against it. The r12h1 and r12g2 images are not run there: the emulated R12 executes only the stock file, and this repo has no emulator test of either image.) Proof: [doc 19 §6](../../docs/19-r12-audit.md), [README: safety rules](../../README.md#safety-rules-for-the-tools).
- [x] **9. On a real ring.** r12u1, r12h1, r12g1 and r12g2 were each installed on the test R12 and read back byte for byte, and each was proven able to take the next update through its own update code. The R12 runs r12g2. Proof: [install record](../../docs/ring-install-record.md), [doc 19, status](../../docs/19-r12-audit.md), [README: how it was checked](../../README.md#how-it-was-done-and-how-it-was-checked).
- [x] **10. In build.py.** python build.py r12 --stock ... builds r12h1 (and r12g2 with --greeting) and compares r12h1 with the published sha256; r12g2 is compared by hand. Proof: [build.py](../../build.py), [README: build](../../README.md#4-build).

These images are for hardware `RT11CR_V1.0` only. The installer reads the ring's hardware string and refuses any other before it writes anything.

To install: the window program ([Easy updater](../../README.md#easy-updater)) or the command line ([Quick start](../../README.md#quick-start)). Read [Should you install this?](../../README.md#should-you-install-this) first: there is no wired recovery.

### Others' public work

- **luki34567780** (claimed): Patched OTA images with code hooks; one test ring bricked, which the author's notes put down to stale SHA-256 fields (doc 19 §7 judges the stale hash not the cause by itself, inferred). [Source](https://github.com/luki34567780/colmi_r11cr_reverse_engineering)
- **DevanMetz** (claimed): Adds the standard BLE Heart Rate Service for Zwift, with a stock-recovery image; "tested on hardware", no logs. [Source](https://github.com/DevanMetz/colmi-r12-zwift)

## Sources

- [colmi.info/products/colmi-r12-smart-ring](https://www.colmi.info/products/colmi-r12-smart-ring)
- [codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/f...](https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/yawell/ring/ColmiR12Coordinator.java)
- [github.com/Snoarlax/colmi-r12-hacking](https://github.com/Snoarlax/colmi-r12-hacking)
- [github.com/JakobLeander/colmi-ring](https://github.com/JakobLeander/colmi-ring)
- [github.com/luki34567780/colmi_r11cr_reverse_engineering](https://github.com/luki34567780/colmi_r11cr_reverse_engineering)

Every fact on this page is from [rings.json](../../rings/rings.json), checked 2026-12-19. Confidence words: [what they mean](../../rings/README.md#confidence-words).
