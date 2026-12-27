# Firmware for every Colmi ring

<p align="center">
  <img src="../docs/img/ring-matrix.svg" width="100%" alt="Checklist of the 10 firmware steps for every known Colmi ring board. The R09 with hardware RT09CR2_V3.0 has all 10 done. The R12 with hardware RT11CR_V1.0 has 7 done and 1 partial. The R02 with hardware RT02CR_V3.1 has 3 done and no build.">
</p>

The goal is replacement firmware for every Colmi ring: security fixes, and health data the ring really
measured instead of numbers it made up. This page tracks that goal ring by ring.

**What is done today:**
- **R09 with hardware `RT09CR2_V3.0`**: all 10 steps. Firmware h1 (security), 1.0 (real data only) and 1.1 (SpO2
  sign fix, sleep and heart-rate fixes). Test images and the u1 security image were installed on a real ring and
  read back byte for byte ([doc 18](../docs/18-prior-work.md) §2.1); h1 and 1.0 followed, then 1.1 as a named build
  ([install record](../docs/ring-install-record.md)).
- **R12 with hardware `RT11CR_V1.0`**: the security image r12h1 (and r12g2, which adds a greeting). No
  invented-data audit and no honest-data image yet.
- **R02 with hardware `RT02CR_V3.1`**: [stock file and application map](r02/rt02cr-stock.md). No build.

Only the R09 and R12 boards listed above have firmware builds. All boards use the same 10-step checklist.

> [!CAUTION]
> **Never install the R09 or R12 images on any other ring**, not even another R09 or R12 board. They are built
> for hardware `RT09CR2_V3.0` and `RT11CR_V1.0` only. The installers (`tools/fwupdate.py`, `tools/r12update.py`)
> read the ring's hardware string over Bluetooth and refuse any other string before they write anything. Do
> not work around that check.

## Why the list follows the hardware string, not the model name

One retail name can hide several boards and even several chip makers. The R02 has shipped on at least four
boards from two chip makers (BlueX and Realtek). The R03 has at least two boards. The R09 has two QRing boards,
plus a variant sold with another app and reported to use a JieLi chip. Firmware is built for one board, so this
list is keyed on the **hardware string** the ring reports over Bluetooth (Device Information, characteristic
0x2A27), for example `RT09CR2_V3.0`. The model name is only a label. The internal numbers do not even follow the
retail ones: the R12 reports `RT11CR_V1.0` and the Ring 2 reports `RT12CR2_V1.0`.

## Progress

One row per board. Progress counts the [10 steps](#the-10-steps) that are done.

| Model | Hardware string | Chip | Progress | This repo | Others' public work |
|---|---|---|---|---|---|
| [R02](r02/README.md) | `R02_V3.0` | BlueX RF03, confirmed | 1/10 | not started | [atc1441](https://github.com/atc1441/ATC_RF03_Ring/issues/7) (shown), [halsbox](https://github.com/atc1441/ATC_RF03_Ring/issues/24) (shown), [harryaskham](https://github.com/atc1441/ATC_RF03_Ring/issues/39) (claimed) |
| [R02](r02/README.md) | `RY02_V3.0` | Realtek (chip photo marked 8762ESF), confirmed | 1/10 | not started | [gdwrd (circa-health)](https://github.com/gdwrd/circa-health/blob/main/NEXTSTEPS.md) (shown), [languel (forgering)](https://github.com/languel/forgering/blob/main/docs/ring-firmware.md) (claimed), [karamjb, ottohouco](https://github.com/atc1441/ATC_RF03_Ring/issues/43) (claimed), [Francesco-Carlucci, smithandrewk, aimindseye](https://github.com/smithandrewk/colmi-r02-data-collector) (failed) |
| [R02](r02/README.md) | `RT02R_V3.1` | Realtek RTL8762E, confirmed | 1/10 | not started | [Nosh118](https://github.com/Nosh118/colmi-ring-tools/issues/1) (shown) |
| [R02](r02/README.md) | `RT02CR_V3.1` | Realtek RTL8762E, confirmed | 3/10 | stock research only, no build | [Nosh118](https://github.com/Nosh118/colmi-ring-tools/issues/1) (shown), [lachlanmcalpine](https://github.com/lachlanmcalpine/colmi-ring) (claimed), [TheFSilver](https://github.com/Nosh118/colmi-ring-tools/issues/3) (claimed) |
| [R03](r03/README.md) | `RY03_V3.0` | Realtek, reported | 1/10 | not started | none found |
| [R03](r03/README.md) | `RY03R_V3.0` | Realtek, reported | 1/10 | not started | none found |
| [R06](r06/README.md) | hardware string unknown | BlueX RF03, confirmed | 0/10 | not started | [atc1441 (run by two R06 owners)](https://github.com/atc1441/ATC_RF03_Ring/issues/7) (shown), [halsbox](https://github.com/atc1441/ATC_RF03_Ring/issues/24) (shown) |
| [R07](r07/README.md) | hardware string unknown | JieLi JL7073A, official | 0/10 | not started | none found |
| [R08](r08/README.md) | hardware string unknown | unknown | 0/10 | not started | none found |
| [R09](r09/README.md) | `RT09CR2_V3.0` | Realtek RTL8762E, confirmed | 10/10 | done: h1, 1.0, 1.1, named 1.1 | none found |
| [R09](r09/README.md) | `RT09_V3.1` | Realtek (RTL8762 ESF per Colmi), official | 1/10 | not started | none found |
| [R10](r10/README.md) | `RY03CR_V1.0` | Realtek RTL8762E family, confirmed | 1/10 | not started | [languel (forgering)](https://github.com/languel/forgering/blob/main/docs/ring-firmware.md) (claimed) |
| [R11](r11/README.md) | hardware string unknown | unknown (Colmi lists "Realtek" and "AB2026") | 0/10 | not started | none found |
| [R12](r12/README.md) | `RT11CR_V1.0` | Realtek RTL8762 family, confirmed | 7/10, 1 partial | in progress: r12h1, r12g2 built; missing: invented-data audit; honest-data image | [luki34567780](https://github.com/luki34567780/colmi_r11cr_reverse_engineering) (claimed), [DevanMetz](https://github.com/DevanMetz/colmi-r12-zwift) (claimed) |
| [Ring 2](ring-2/README.md) | `RT12CR2_V1.0` | Realtek RTL8762 family, reported | 1/10 | not started | [covdetbaba](https://github.com/covdetbaba/modal-ring-android/blob/main/docs/FIRMWARE.md) (shown) |
| [Ring 2 Pro](ring-2-pro/README.md) | hardware string unknown | Realtek "Bee", reported | 0/10 | not started | none found |
| [AERO](aero/README.md) | hardware string unknown | unknown | 0/10 | not started | none found |

"Others' public work" is modified firmware by other people. shown: there is a log, a measurement or an
independent confirmation. claimed: the author says it worked, with no evidence. failed: reported as not
working. The full record is in [doc 18](../docs/18-prior-work.md) §3.

### The checklist at a glance

✓ done · ~ partial · - not started

| Model | Hardware string | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 |
|---|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| [R02](r02/README.md) | `R02_V3.0` | ✓ | - | - | - | - | - | - | - | - | - |
| [R02](r02/README.md) | `RY02_V3.0` | ✓ | - | - | - | - | - | - | - | - | - |
| [R02](r02/README.md) | `RT02R_V3.1` | ✓ | - | - | - | - | - | - | - | - | - |
| [R02](r02/README.md) | `RT02CR_V3.1` | ✓ | ✓ | ✓ | - | - | - | - | - | - | - |
| [R03](r03/README.md) | `RY03_V3.0` | ✓ | - | - | - | - | - | - | - | - | - |
| [R03](r03/README.md) | `RY03R_V3.0` | ✓ | - | - | - | - | - | - | - | - | - |
| [R06](r06/README.md) | hardware string unknown | - | - | - | - | - | - | - | - | - | - |
| [R07](r07/README.md) | hardware string unknown | - | - | - | - | - | - | - | - | - | - |
| [R08](r08/README.md) | hardware string unknown | - | - | - | - | - | - | - | - | - | - |
| [R09](r09/README.md) | `RT09CR2_V3.0` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| [R09](r09/README.md) | `RT09_V3.1` | ✓ | - | - | - | - | - | - | - | - | - |
| [R10](r10/README.md) | `RY03CR_V1.0` | ✓ | - | - | - | - | - | - | - | - | - |
| [R11](r11/README.md) | hardware string unknown | - | - | - | - | - | - | - | - | - | - |
| [R12](r12/README.md) | `RT11CR_V1.0` | ✓ | ✓ | ✓ | - | ✓ | ✓ | - | ~ | ✓ | ✓ |
| [Ring 2](ring-2/README.md) | `RT12CR2_V1.0` | ✓ | - | - | - | - | - | - | - | - | - |
| [Ring 2 Pro](ring-2-pro/README.md) | hardware string unknown | - | - | - | - | - | - | - | - | - | - |
| [AERO](aero/README.md) | hardware string unknown | - | - | - | - | - | - | - | - | - | - |

## The 10 steps

Every board gets the same steps, in this order. A step is done only when a doc or the code in this repo
proves it; the model pages link that proof.

1. **Hardware string known** (`hw`). The hardware string this board reports in Device Information (characteristic 0x2A27) is identified.
2. **Stock firmware file** (`stock`). A vendor update file for this board is identified and its sha256 is pinned in this repo.
3. **Code mapped** (`mapped`). Static analysis of the app image: boot, the Bluetooth commands, storage, sensors and power.
4. **Invented-data audit** (`invented`). Every place where the firmware makes up a value instead of measuring it is found.
5. **Security audit** (`security`). What a nearby device can do to the ring over Bluetooth, without pairing.
6. **Hardened image** (`hardened`). An h1-style image that closes memory writes and reads, raw flash, the update overflow and the destructive commands.
7. **Honest-data image** (`honest`). A 1.x-style image that stores only real measurements, or no value.
8. **Emulator tests** (`emulator`). The images run in this repo's emulator test suite before they go near a ring.
9. **On a real ring** (`ring`). An image is installed on a real ring and read back byte for byte.
10. **In build.py** (`build`). One command builds the images from the stock file and checks them.

States: **done**: finished, with the doc that proves it; **partial**: started; the note says what is missing; **todo**: not started; **n/a**: does not apply to this board.

## How to help

If you own a Colmi ring that is not done, the first step needs nothing more than your ring's strings.

### 1. Read your ring's hardware and firmware strings

This repo has no command for reading them from other rings. The PC tool
[colmi-ring-tools](https://github.com/danbiocchi/colmi-ring-tools) has no command that only reads them
either: `crt info` prints both strings, but it also writes to the ring (it sets the clock and sends an
introduction, a raw-sensor stop and a battery request), and it was made for the R09 and R12.

A general Bluetooth LE scanner app (the nRF Connect kind) shows them without writing anything:
1. Close the ring's phone app, so the ring is free to connect.
2. In the scanner, find the ring by its Bluetooth name and connect.
3. Open the **Device Information** service (0x180A) and read **Hardware Revision String** (0x2A27) and
   **Firmware Revision String** (0x2A26). Note the Bluetooth name too.
4. Only read. Do not write to any characteristic and do not use any firmware-update feature.

### 2. Open an issue

Open a [New ring issue](https://github.com/danbiocchi/colmi-ring-firmware/issues/new?template=new-ring.yml) in this repo with:
- the retail model and where you bought it (Colmi's store or another shop);
- the Bluetooth name; if it ends in four hex characters (as in `R09_XXXX`), replace them with `XXXX`, because
  they come from your ring's address;
- the hardware string and the firmware string, exactly as read;
- the phone app the ring came with (QRing, Da Rings, SmartHealth or another).

Do not post your ring's Bluetooth address. If you have the vendor's update file for your ring, give its file
name and sha256, not the file.

### 3. Never install the R09 or R12 images on another ring

They are for hardware `RT09CR2_V3.0` and `RT11CR_V1.0` only, and the installers refuse any other hardware
string before they write. There is no wired recovery for the R09, and none has been tried on the R12. Six
bricked Colmi rings are reported publicly and none is reported recovered ([doc 18](../docs/18-prior-work.md) §3).

## Look-alikes and excluded models

These are not on the list. Each needs its own hardware string before it could be added.

| Name | Why it is not on the list | Source |
|---|---|---|
| R01 | A vendor image R01_1.00.01_231229 for hardware R01_V1.0 exists, and R01 is in atc1441's OEM name list, but no Colmi-branded R01 was found on either Colmi store. Probably an OEM model, not Colmi. | [1](https://github.com/atc1441/ATC_RF03_Ring/tree/main/OTA_firmwares), [2](https://github.com/atc1441/ATC_RF03_Ring/blob/main/Known_BLE_OEM_Ring_Names.txt) |
| R04 | Only an OEM Bluetooth name prefix in atc1441's list. No Colmi R04 found. | [1](https://github.com/atc1441/ATC_RF03_Ring/blob/main/Known_BLE_OEM_Ring_Names.txt) |
| R05 | A Yawell ring in Gadgetbridge (R05_XXXX, "mostly the same hardware as the Colmi R09"). No Colmi R05 found. | [1](https://github.com/atc1441/ATC_RF03_Ring/blob/main/Known_BLE_OEM_Ring_Names.txt), [2](https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/yawell/ring/YawellR05Coordinator.java) |
| R11C (and the Yawell R11) | A Bluetooth name variant of the Yawell R11 in Gadgetbridge, with a display, plus generic marketplace listings. Not a Colmi store model. Probably R12-class hardware (inference); not the Colmi R11. InnerFireZ reports modified firmware running on an R11C (stock firmware RT11C_1.00.12_250610, chip marked 8762ESF) and published a map of its UART pads (claimed, doc 18 §3). Their write-up does not give the full hardware string. | [1](https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/yawell/ring/YawellR11Coordinator.java), [2](https://gadgetbridge.org/gadgets/rings/yawell/), [3](https://innerfirez.github.io/posts/automating-reverse-engineering-pwnring/), [4](https://github.com/InnerFireZ/pwnring) |
| R09 sold with the SmartHealth app | Advertises R99 XXXX (space, not underscore), speaks a different protocol (Yucheng YCBT) and uses a JieLi chip (reported by one project). A different platform: nothing for QRing rings applies to it. | [1](https://github.com/saksham2001/PulseLoopiOS/blob/main/docs/hardware/colmi.md) |
| R10 sold with the SmartHealth app, and R10 "clones" | PulseLoop lists a SmartHealth R10; one owner says both R10s they ordered were incompatible clones. Not the RY03CR_V1.0 board. | [1](https://github.com/saksham2001/PulseLoopiOS/blob/main/docs/hardware/colmi.md), [2](https://github.com/DavidWAbrahams/ha-colmi-ble/issues/70) |
| Yawell R10, R11, H59, Y27 | Yawell makes the QRing platform and Colmi is a licensed brand. H59 is a band and Y27 a watch pad, not rings. | [1](https://github.com/saksham2001/PulseLoopiOS/blob/main/docs/hardware/colmi.md), [2](https://gadgetbridge.org/gadgets/rings/yawell/) |
| TCH QRing R20 | R20_XXXX with firmware RT09R20_1.00.00_250318; the subject of CVE-2026-89034. A QRing ring, not a Colmi one (doc 18 §4). | [1](../docs/18-prior-work.md) |
| Rollme R11 and R11 Ultra | A different brand that reuses the R11 number. | [1](https://www.notebookcheck.net/R11-Ultra-smart-ring-with-display-launches-for-just-50.1049855.0.html) |
| "COLMI Ring 1" | Only on Colmi's roadmap, as "The first consumer-facing smart ring generation". Probably an umbrella name for the R-series, not a separate product. | [1](https://www.colmi.com/pages/product-roadmap) |
| "R02 Pro", "R03 Pro", "R06 Pro", "R15"-"R22" | Named only in a search-result summary of a manuals.plus document whose page refused to load. Brand unknown. Not verified. | search results only |
| OEM rebrands of the same platform | atc1441's list includes VK-5098, MERLIN, Hello Ring, RING1, boAtring, TR-R02, SE, EVOLVEO, GL-SR2, Blaupunkt, KSIX RING, iGET, Kogan, FITNESS, Fyri, OneRing SR01, BOK, 9FSM, STF, Newgen, SSR, SEEKEN and MXSR. Not Colmi; some may share a Colmi board, but each needs its own hardware string. | [1](https://github.com/atc1441/ATC_RF03_Ring/blob/main/Known_BLE_OEM_Ring_Names.txt) |

### Hardware strings with no known retail model

| Hardware string | Chip | What is known | Source |
|---|---|---|---|
| `RT12COL_V1.0` | Realtek RTL8762E (per the author), reported | Reported on a "tighter-fitting ring"; the retail model is not stated. An RT02CR image booted on it but the accelerometer did not answer, and a later experimental build of the author's own bricked it. This repo's prior-work chapter judges it probably not an R12 (doc 18 §3). Which retail ring this is: unconfirmed. | [1](https://github.com/lachlanmcalpine/colmi-ring), [2](../docs/18-prior-work.md) |
| `R02_V1.0` | unknown (Realtek format per one secondary survey), unconfirmed | Colmi's vendor server has an image R02_1.00.05_211220 for this hardware string. One survey says it holds wristband strings, so probably not a ring. No ring has been seen reporting it. | [1](https://github.com/atc1441/ATC_RF03_Ring/tree/main/OTA_firmwares), [2](https://github.com/akashanand617/R02Ring/blob/main/docs/PUBLIC_FAMILIES_SURVEY.md) |

## Confidence words

- **confirmed**: shown by two or more independent sources, or by hardware evidence (a chip photo, a ROM read-back, firmware that only runs on that chip).
- **official**: stated on Colmi's own store pages; Colmi's spec tables contain errors, so official is not the same as confirmed.
- **reported**: one source says so, not checked further.
- **unconfirmed**: weak, conflicting or inferred; treat as a guess.
- **unknown**: no source found.

## How this page is made

Everything here comes from [rings.json](rings.json), checked 2026-12-19 against public pages and this
repo's docs. Edit rings.json, then run `python -I -B rings/make_pages.py` to rewrite this page and the model
pages.
