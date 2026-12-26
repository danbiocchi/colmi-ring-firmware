# Install record: the images that went onto real rings

**In plain words:** this is the list of the firmware installs on real rings in this project, from the first security
images (u1, r12u1) on, and what the read-back showed. A read-back reads the app image out of the ring's memory and
compares it with the file, byte for byte. Every install below ended with the ring running exactly the image that was
sent. Every "go back" step went through the new image's own update code. Every image was proven able to take the next
update; for 1.1 that was the build with a custom name.

Two R09 rings (hardware `RT09CR2_V3.0`) and one R12 (hardware `RT11CR_V1.0`) were used. Up to 2026-12-19 each
install was a separate run of `tools/fwupdate.py` (R09) or `tools/r12update.py` (R12) with `--expect-sha`, followed by a
phase A read-back with `tools/ringread.py` or `tools/r12read.py`. The procedure asks for the ring on its charger and the
phone app disconnected. Read-back files stay private: they hold the ring's address.

"In flash" is the sha256 of the app image as read back from the ring. It differs from the file's sha256 because the
file has a wrapper and the ROM clears one bit (`not_ready`) when it accepts an image.

## R09, first ring

| Date | Step | Install | Read-back |
|---|---|---|---|
| 2026-12-05 | u1 (the receive-bound fix alone), stock restored through u1's own update code, u1 again | exit 0 each | each matched ([doc 18](18-prior-work.md) §2.1) |
| 2026-12-15 | h1 over u1 (`4d8cf7790aab…`) | exit 0, 136 chunks, about 4.2 KB/s | match: 139,040 B, in flash `360e7eaa…` |
| 2026-12-15 | stock, **through h1's own update code** (`eb1641f23b29…`) | exit 0 | match: 138,764 B, in flash `ff92f06a…` |
| 2026-12-15 | h1 again | exit 0 | match: `360e7eaa…` |
| 2026-12-18 | 1.0 over h1 (`12e265b220c1…`) | exit 0, 141 frames | match: 139,120 B, in flash `9f33020c…`; DIS firmware `RT09CR2_3.00.03_RL1.00` |
| 2026-12-18 | h1, **through 1.0's own update code** | exit 0 | match: `360e7eaa…` |
| 2026-12-18 | 1.0 again | exit 0 | match: `9f33020c…` |
| 2026-12-19 | 1.0 with a custom broadcast name (`build.py r09 --name`) | exit 0 | match; the new name heard on air |
| 2026-12-19 | 1.1 with the same custom name | exit 0 | match: "the ring runs exactly the analysed image"; DIS firmware `RT09CR2_3.00.03_RL1.10`; the name still heard on air |

## R09, second ring

This ring arrived with the older factory firmware `RT09CR2_3.00.02_260916` on the same hardware.

| Date | Step | Install | Read-back |
|---|---|---|---|
| 2026-12-19 | factory app image read whole (any version) | none | double read equal, in flash `1ecb8d2c…` |
| 2026-12-19 | 1.0 over factory 3.00.02 (`fwupdate.py --from-302`) | exit 0 | match: in flash `9f33020c…` = the 1.0 build; DIS `…_RL1.00` |
| 2026-12-19 | 1.0 with a custom broadcast name | exit 0 | match; the new name heard on air |

## R12

| Date | Step | Install | Read-back (`r12read.py` exit: 19 = the ring equals the non-stock image, 0 = it equals the stock file) |
|---|---|---|---|
| 2026-12-15 | r12u1 (the receive-bound fix alone, `635425070567…`) | exit 0, 144 frames, 1,817 B/s | 19: 141,296 B, in flash `03e9b6df61d0…` = r12u1, double read equal |
| 2026-12-15 | stock, **through r12u1's own update code** (`3223c2a33c9b…`) | exit 0 | 0: 141,188 B, in flash `751316f5ef48…` = the audited stock image |
| 2026-12-15 | r12u1 again | exit 0 | 19: `03e9b6df61d0…` |
| 2026-12-15 | r12h1 through r12u1's code (`a9d505d7d56f…`) | exit 0, 1,866 B/s | 19: 141,416 B, in flash `6c462656e25f…` = r12h1 |
| 2026-12-15 | stock, **through r12h1's own update code** | exit 0 | 0: `751316f5ef48…` = stock |
| 2026-12-15 | r12h1 again | exit 0 | 19: `6c462656e25f…` |
| 2026-12-15 | r12g1 (a first-tap greeting, superseded by r12g2) over r12h1 | exit 0 | 19: 141,628 B, in flash `8c2ed1ded315…` |
| 2026-12-15 | r12h1, **through r12g1's own update code** | exit 0 | 19: `6c462656e25f…` |
| 2026-12-15 | r12g1 again | exit 0 | 19: `8c2ed1ded315…` |
| 2026-12-15 | r12g2 over r12g1 | exit 0, 1,916 B/s | 19: 141,660 B, in flash `d5b3e0e16e7c…`, double read equal |
| 2026-12-15 | r12h1, **through r12g2's own update code** | exit 0 | 19: `6c462656e25f…` |
| 2026-12-15 | r12g2 again | exit 0 | 19: `d5b3e0e16e7c…` |

The r12g2 installed on 2026-12-15 carried the project's original greeting text (file sha256 `6089bc5f…`).
`build.py r12 --greeting` builds the same image with `HELLO` by default (`645edac2…`); only the 25-byte text differs.

On r12h1 and r12g2, phases B, C and D of `r12read.py` are refused by design (exit 11), because the `c0` allow-list
covers only the app slot. Restore stock first for a full read.

## Since 2026-12-21: installs with Colmi Ring Updater

The window program ([guide](updater.md)) reads the ring, builds the image, sends it with `tools/ringupdate.py`, then reads
the ring back with `tools/ringcheck.py` and compares every byte. The R09 here is the first ring above. One install was
made on the command line, as marked.

| Date | Ring | Step | Made with | Read-back |
|---|---|---|---|---|
| 2026-12-21 | R12 | stock, **through r12g2's own update code** | updater 1.0.0 | match: in flash `751316f5ef48…` = stock |
| 2026-12-22 | R12 | r12g2 with another greeting, over stock | updater 1.0.0 | match; the first read-back broke off part-way, the second one was complete |
| 2026-12-22 | R09 | stock, **through 1.1's own update code** (the build with a custom name) | updater 1.0.0 | match: in flash `ff92f06a…` = stock |
| 2026-12-22 | R09 | 1.1 with a custom name, over stock | updater 1.0.0 | match |
| 2026-12-22 | R12 | r12g2 with a custom name, over r12g2 | `tools/r12update.py` | match, double read equal; the new name heard on air |
| 2026-12-25 | R12 | r12g2 with the same name and another greeting, **through the named build's own update code** | updater 1.2.0 | match |

Rows with a custom name or greeting list no sha256, because it depends on the text.

## What this does not show

- 1.1 has run on one ring since 2026-12-19, apart from about 80 minutes of stock during the tests of 2026-12-22. There is
  no long-term record of battery, sleep or SpO2 on it yet.
- r12h1 and r12g2 have no emulator tests in this repo; their checks are the builder checks and these installs.
- Installs with a weak battery were not tried.
- The test installs before u1 and r12u1 (stock sent again, one dead byte, a version mark) are not in the tables.
