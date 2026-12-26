<p align="center"><sub>You're reading the README for people. AI agents: read <a href="AGENTS.md">AGENTS.md</a>.</sub></p>

<p align="center">
  <img src="docs/img/hero.svg" width="100%" alt="colmi-ring-firmware: reverse engineering and replacement firmware for Colmi smart rings. Built so far: R09 and R12. Goal: every Colmi ring. 48 places where the stock R09 firmware asks for a random number. 0 stock R09 SpO2 values that came from the sensor signal. 1 crafted Bluetooth message lets anyone nearby overwrite almost any part of a stock R09's storage.">
</p>

<p align="center">
  <img src="docs/img/ring-matrix.svg" width="100%" alt="Checklist of 10 firmware steps for every known Colmi ring: 12 models and 17 boards. R09 RT09CR2_V3.0: 10 of 10 steps done. R12 RT11CR_V1.0: 7 of 10 steps done, 1 partial. The other 15 boards are not started; for 9 of them only the hardware string is known, and for 6 not even that.">
</p>

<p align="center"><b>The goal is firmware for every Colmi ring. 15 of the 17 known boards are not started: help is wanted.</b><br>
Own one of those rings? Read its hardware and firmware strings with a Bluetooth scanner app (read only, nothing is
installed) and <a href="https://github.com/danbiocchi/colmi-ring-firmware/issues/new?template=new-ring.yml">open an issue</a>.<br>
Have code or findings for a board? Open a pull request.<br>
<a href="rings/README.md#how-to-help">How to help</a> · <a href="rings/README.md#the-10-steps">What each board needs</a> · <a href="CONTRIBUTING.md">Contributing</a></p>

<p align="center">
  <a href="LICENSE"><img alt="Code license: MIT" src="https://img.shields.io/badge/code-MIT-3fb950?style=for-the-badge&labelColor=161b22"></a>
  <a href="docs/"><img alt="Docs license: CC BY 4.0" src="https://img.shields.io/badge/docs-CC%20BY%204.0-58a6ff?style=for-the-badge&labelColor=161b22"></a>
  <a href="requirements.txt"><img alt="Python 3, tested with 3.14" src="https://img.shields.io/badge/python-3.14%20tested-58a6ff?style=for-the-badge&logo=python&logoColor=e6edf3&labelColor=161b22"></a>
  <br>
  <a href="#supported-hardware-and-firmware"><img alt="Rings: R09 and R12" src="https://img.shields.io/badge/rings-R09%20%7C%20R12-bc8cff?style=for-the-badge&labelColor=161b22"></a>
  <a href="#the-images"><img alt="R09 firmware 1.1" src="https://img.shields.io/badge/R09%20firmware-1.1-3fb950?style=for-the-badge&labelColor=161b22"></a>
  <a href="#not-a-medical-device"><img alt="Not a medical device" src="https://img.shields.io/badge/medical-not%20a%20medical%20device-d29922?style=for-the-badge&labelColor=161b22"></a>
</p>

<p align="center">
  <a href="#what-was-found"><b>Findings</b></a> ·
  <a href="#what-the-patched-firmware-does"><b>What 1.1 fixes</b></a> ·
  <a href="#firmware-for-every-colmi-ring"><b>Every Colmi ring</b></a> ·
  <a href="#should-you-install-this"><b>Should you install?</b></a> ·
  <a href="#easy-updater"><b>Easy updater</b></a> ·
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#how-it-was-done-and-how-it-was-checked"><b>How it was checked</b></a> ·
  <a href="#docs"><b>Docs</b></a> ·
  <a href="#faq"><b>FAQ</b></a>
</p>

Reverse engineering and replacement firmware for Colmi smart rings. The stock R09 firmware stores a random number
when a measurement fails. The stock R09 and R12 let anyone nearby read and write the ring's memory while your phone
is not connected. This repo documents both and builds patched firmware from your own copy of the vendor's file:
security and data-honesty fixes for the **R09**, and security fixes for the **R12**. The goal is every Colmi ring.

Everything was found by reading the firmware's code without running it. The R09 images were then tested in a CPU
emulator (a program that runs the firmware's code on a PC); the R12 images are not run in it. Each image (1.1 as a
named build, r12g2 with another greeting text) was installed on a real ring and read back byte for byte. PC tools for
the ring (the `crt` command) are in [danbiocchi/colmi-ring-tools](https://github.com/danbiocchi/colmi-ring-tools).

## The short version

| Topic | In short |
|---|---|
| **Rings** | Colmi R09 with hardware `RT09CR2_V3.0` and COLMI R12 with hardware `RT11CR_V1.0`, nothing else yet |
| **Invented data (stock R09)** | A failed measurement is stored as a random number in a believable range. Sleep stages are drawn at random |
| **SpO2, blood oxygen (stock R09)** | The SpO2 formula has a sign error, so no stock SpO2 value came from the sensor signal |
| **No access control (R09 and R12)** | While your phone is not connected, anyone nearby can read and write the ring's memory, wipe it or install any firmware |
| **What firmware 1.1 does (R09)** | A failed measurement is "no value", never a random number. SpO2 comes from the signal. Blood pressure and blood sugar are still formulas, not measurements. Closes most of the security holes |
| **What firmware r12h1 does (R12)** | The same security fixes, ported to the R12. No invented-data audit and no honest-data image yet |
| **What it does not fix** | Updates are still unsigned. Anyone nearby can still reboot, power off or factory-reset the ring. SpO2 is not validated |
| **The risk** | No wired recovery. A bad update can leave the ring unable to take another one |

## Choose your path

| I want to know what my ring does | I want to install it | I want the engineering | I own another Colmi ring |
|---|---|---|---|
| Read [What was found](#what-was-found). | Read [Should you install this?](#should-you-install-this), then the [Easy updater](#easy-updater) or the [Quick start](#quick-start). | Start at [How it was checked](#how-it-was-done-and-how-it-was-checked), then pick from the [docs](#docs). | Read [Firmware for every Colmi ring](#firmware-for-every-colmi-ring): your ring's two strings are the first step. |

## What was found

These findings are about the stock firmware, the one the vendor ships. SpO2 is blood-oxygen saturation in %, and HRV
is heart-rate variability. The patched images are called h1, 1.0 and 1.1 on the R09 (1.x means 1.0 and 1.1) and r12h1
and r12g2 on the R12: [The images](#the-images) says what each one is.

### The stock firmware invents values

When a measurement on the stock R09 fails, the firmware stores a random number in a plausible range instead of "no
value". The phone app cannot tell it from a real one. 48 places in the code ask for a random number.

<p align="center">
  <img src="docs/img/invented-values.svg" width="100%" alt="Chart of what the stock R09 stores when a measurement fails: heart rate random 40-49 or 95-104, stress and HRV random 30-49, skin temperature 36.0 or 36.1 °C, every skin temperature remapped to a body value (skin at 28.0-36.0 °C squeezed into 36.0-37.0 °C), sleep stages drawn at random, hourly SpO2 values a pick from 96-99 in practice, or a random 93-99 when the run times out. 48 rand() call sites in all. Firmware 1.0 and 1.1 store the computed value or no value.">
  <br>
  <em>Red marks what the stock R09 stores in place of a measured value. 1.0 and 1.1 store the value the code computed, or nothing.</em>
</p>

At rest, almost every stored HRV and stress value is the random fallback, because the HRV library needs more beats
than the run waits for. The trigger for each value is in [doc 05](docs/05-hr-spo2.md) §12.

### Every stock SpO2 reading was made up

The sensor shines two LEDs into your finger and measures the light. The SpO2 library turns the ratio of the two
signals, R, into a percentage with a curve. The vendor's curve has a plus where its own checks need a minus, so every
real result comes out at 150 % or more. The firmware throws that away and reports a stand-in from a short list.

<p align="center">
  <img src="docs/img/spo2-curve.svg" width="100%" alt="Chart of SpO2 against the light ratio R. The stock curve, 150 + 59.6 R + 14 R², is at least 150 % for every R, so the stock firmware stored picks of 96-99 instead. Firmware 1.1 flips the sign and gives 96, 92 and 87 % at R 1.3, 1.5 and 1.8 in the emulator, with no value at R 2.0 and above. Not yet checked against an oximeter.">
  <br>
  <em>The stock curve (red) never drops below 150 %, so no stock SpO2 value came from the sensor signal. The corrected 1.1 curve (green) falls below 100 % once R passes about 1.15; it is not yet checked against an oximeter.</em>
</p>

> [!IMPORTANT]
> The 1.1 SpO2 values are not validated against a reference oximeter. The curve now has the sign its own checks
> expect, but its constants are the vendor's, and which channel is red is inferred. See
> [Is my SpO2 accurate now?](#is-my-spo2-accurate-now).

How 1.1 decides what to store: [r09-1.1-spo2-fix.md](docs/r09-1.1-spo2-fix.md).

### Blood pressure and blood sugar are formulas

Neither is measured. Blood pressure is computed from heart rate, with the age fixed at 25. "Blood sugar" is computed
from a profile value and the last stored SpO2. The stock firmware adds random noise to both; 1.x removes the noise
([doc 05](docs/05-hr-spo2.md) §5.4, §5.5).

### The ring has no access control

While your phone is not connected, anyone within Bluetooth range (about 10 m) can connect without pairing and:
- read and write any memory, including the pairing keys shared with your phone;
- erase or write flash (the ring's storage) directly;
- overflow a receive buffer with one crafted frame, then erase and write almost any part of flash or run code. No
  public source found mentions this bug ([doc 18](docs/18-prior-work.md) §4);
- wipe the ring, or rewrite its Bluetooth address or name;
- install any firmware: updates are not signed.

<p align="center">
  <img src="docs/img/attack-surface.svg" width="100%" alt="Diagram: any nearby device, without pairing, reaches the ring over 6E40 (commands such as bf, c0, 08 00) and DE5B (bulk data and updates such as 60, 62, 5a 02) while the phone is not connected. A table lists each hole, its risk, and its state on stock and on h1 and 1.x: memory writes, raw flash, the receive overflow and the wipe are closed, c0 reads are limited to an allow-list, unsigned updates and reboot, power-off and factory reset stay open.">
  <br>
  <em>Every hole needs two things: a device in range and your phone not connected. h1 closes most of them; unsigned updates, reboot, power-off and factory reset stay open.</em>
</p>

6E40 and DE5B are the ring's two Bluetooth channels: 6E40 carries commands (one byte names the command, for example
`bf`), and DE5B carries history and firmware updates. Each hole, its risk and its evidence:
[doc 16](docs/16-security.md) §3. The fixes: [doc 17](docs/17-hardening.md).

**The R12 is the same.** It runs nearly the same code, and every security finding applies to it
([doc 19](docs/19-r12-audit.md)); for the overflow, the effect on the R12 is inferred, not tested.

**Keep your phone connected, also after you install a fix.** Updates stay unsigned on every image here, so anyone
nearby can still install firmware while your phone is not connected. The R09 accepts one connection at a time, so
while your phone holds it, nobody else can connect. Whether the R12 does the same is unknown.

### What the overflow can reach

A firmware update replaces only the app image, the main firmware program in flash. On stock firmware, the overflow
can reach almost all of the R09's 512 KB flash, including the Bluetooth pairing keys and your health history.

<p align="center">
  <img src="docs/img/flash-map.svg" width="100%" alt="To-scale map of the R09's 512 KB flash, 0x800000-0x87ffff: boot and system images, the Bluetooth stack, the app image at 0x826000, the settings store, the update temp bank and the history. The stock receive overflow can erase and write every sector except the write-protected system config at 0x800000-0x800fff. Patched firmware changes only the app slot, and the overflow is closed in h1, 1.0 and 1.1.">
  <br>
  <em>A patched image changes only the app slot. On stock firmware, one crafted frame can reach every sector but the write-protected system config.</em>
</p>

The full flash map is in [doc 15](docs/15-system-images.md) §1 and [doc 04](docs/04-storage.md).

## What the patched firmware does

### Stock against 1.1

| Situation | Stock R09 firmware | 1.1 |
|---|---|---|
| Heart rate, no reading while awake | ✗ random 40-49 | ✓ nothing stored (a gap) |
| Heart rate of 30-39 bpm | ✗ awake: replaced by a random 40-49; asleep: dropped | ✓ stored as measured |
| Heart rate above 120 while sitting still | ✗ random 95-104 | ✓ kept as measured |
| SpO2 | ✗ a stand-in, whatever the signal | ✓ computed from the signal; "no value" if the run fails |
| HRV and stress | ✗ random 30-49 when there is no result in time | ✓ the library's value, or nothing |
| Skin temperature | ✗ remapped to a "body" value; 36.0 or 36.1 °C when there is no reading | ✓ as measured, or nothing |
| Sleep stages | ✗ light, deep and REM drawn at random | ✓ no random split; sleep and wake times measured as before |
| Blood pressure, blood sugar | ✗ formula plus random noise | ~ the same formula without noise; still not measurements |
| A live measurement that fails | ✗ a random fill, or no answer | ✓ "no value" |
| A long, broken-up night | ✗ the sleep record can overflow | ✓ never written past its end |
| Memory writes, raw flash, receive overflow, wipe, address and name rewrite | ✗ open to anyone nearby | ✓ closed |
| Memory reads | ✗ open to anyone nearby | ~ one command limited to an allow-list, the others closed |
| Reboot, power-off, factory reset, firmware updates | ✗ open to anyone nearby | ✗ still open |

✓ fixed · ~ partly · ✗ stock behaviour or still open

### The images

| Image | Ring | What it is |
|---|---|---|
| h1 | R09 | Stock 3.00.03 plus the security fixes |
| 1.0 | R09 | h1 plus the data-honesty changes: a real value or "no value", no random sleep stages, no noise on BP and blood sugar |
| 1.1 | R09 | 1.0 plus fixes for SpO2, HRV, stress, sleep and heart rate |
| named 1.1 | R09 | 1.1 advertising a name you choose instead of `COLMI Ring 2`, so you can tell several rings apart |
| r12h1 | R12 | Stock 1.00.08 plus the same security fixes as h1 |
| r12g2 | R12 | r12h1 plus a greeting on a long press |

1.x refuses no command and switches no feature off on top of h1. u1 (R09) and r12u1 (R12) were the first security
images: the receive-buffer fix alone.

The full change lists are in [CHANGELOG.md](CHANGELOG.md), [doc 17](docs/17-hardening.md) (h1),
[doc 20](docs/20-r09-1.0-changes.md) (1.0) and the two 1.1 notes ([SpO2](docs/r09-1.1-spo2-fix.md),
[sleep and HR](docs/r09-1.1-sleep-hr-fixes.md)).

### The R12 greeting (r12g2)

<p align="center">
  <img src="docs/img/r12-greeting.svg" width="100%" alt="Animated drawing of the COLMI R12 screen on firmware r12g2: hold the tap pad for about 2 s and HELLO scrolls across the 5-cell 7-segment screen, one cell every 380 ms for 21 steps, about 8 s. The text is set at build time with --greeting, 1-16 characters a 7-segment cell can show.">
  <br>
  <em>Hold the tap pad for about 2 s and your own text scrolls across the R12's 5-cell screen. A drawing, not a photo.</em>
</p>

### What is not fixed

- Updates are still unsigned ([doc 17](docs/17-hardening.md) §8 has a design for signed ones). Anyone in range can
  still reboot, power off or factory-reset the ring.
- Live heart-rate, SpO2 and raw pulse data stay readable on the R09, because the read-back tool needs them
  ([doc 17](docs/17-hardening.md) §1).
- A ring that already holds an over-long identity field stays exposed: h1 closes the route that writes one, but no
  image caps the later copies yet ([doc 17](docs/17-hardening.md) §9).
- HRV, stress and the live beat interval come from heart rate alone; the library has no beat detection
  ([doc 20](docs/20-r09-1.0-changes.md) §0).

## Firmware for every Colmi ring

The goal is security fixes and honest health data for every Colmi ring. The chart at the top is the plan: 12 models,
17 boards, and the same 10-step checklist for each board. One R09 board is done and the R12 board is in progress.
The other 15 are not started.

The list follows the hardware string, not the model name, because one retail model can ship on several boards. Every
model has a page with what is publicly known about it: [rings/](rings/README.md).

**To help with a board:** read your ring's hardware and firmware strings with a Bluetooth scanner app (it only reads),
then open a [new ring issue](https://github.com/danbiocchi/colmi-ring-firmware/issues/new?template=new-ring.yml).
Never post a ring's Bluetooth address, and never upload a vendor firmware file: give its name and sha256. The steps
are in [How to help](rings/README.md#how-to-help) and [CONTRIBUTING.md](CONTRIBUTING.md).

> [!CAUTION]
> **Nothing here runs on any ring but these two boards yet.** Never install the R09 or R12 images on another ring
> or another board, not even another R09 revision (for example hardware `RT09_V3.1` with firmware 3.10.22). The
> installers read the ring's hardware string over Bluetooth and refuse any string but `RT09CR2_V3.0` (R09) or
> `RT11CR_V1.0` (R12) before they write anything.

## Should you install this?

Only if you own one of the two supported rings and accept the risk below. The [Easy updater](#easy-updater) needs no
Python; the [Quick start](#quick-start) does.

> [!CAUTION]
> **🧱 Brick risk.** There is no wired recovery for the R09. Its boot ROM (the chip's built-in start-up code) cannot
> be replaced, and no debug pads have been located. An image that faults at boot, before Bluetooth is up, makes the
> ring unrecoverable: it can no longer take an update. The builders and tests exist to prevent that, but they cannot
> prove it. A wired recovery for the R12 has not been tried.

Six bricked Colmi rings are reported publicly, and none is reported recovered ([doc 18](docs/18-prior-work.md) §3).
The two with a known cause had stale hash fields, or new code that failed at boot. This project checks for both, which
lowers the risk but does not remove it ([details](docs/how-it-was-checked.md#brick-risk-image-by-image)). 1.1 has run
on one ring since 2026-12-19. There is no long-term record of battery, sleep or SpO2 on it yet
([install record](docs/ring-install-record.md)).

### Supported hardware and firmware

| Ring | Hardware string | Stock firmware the builders take |
|---|---|---|
| R09 | `RT09CR2_V3.0` | `RT09CR2_3.00.03_260929.bin` |
| R12 | `RT11CR_V1.0` | `RT11CR_1.00.08_250514.bin` |

The sha256 (a fingerprint of the file) of each stock file:

```text
eb1641f23b2987a2f0ef8c4aaa1eafaac1098f3186cc9972bdc14a40f83d573d  RT09CR2_3.00.03_260929.bin
3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28  RT11CR_1.00.08_250514.bin
```

A stock R09 calls itself `COLMI Ring 2` over Bluetooth. That is only its name: the retail Ring 2 is a different ring
and is not supported. How to read your ring's hardware string:
[build and install guide](docs/build-and-install.md#learn-your-rings-hardware-string).

### Battery life

<p align="center">
  <img src="docs/img/battery.svg" width="100%" alt="Model estimate, not a measurement: stock is taken as 7 days per charge; R09 firmware 1.0 gives about 4.4-6.6 days with only heart rate on and about 3.4-5.9 days in the typical case with every automatic measurement on, because a heart-rate run lasts about 30 s instead of about 17 s and SpO2 runs longer.">
  <br>
  <em>Real values need longer sensor runs, so the model gives 1.0 fewer days per charge than the assumed stock 7. Model outputs, not measurements.</em>
</p>

1.0 switches nothing on, but an automatic heart-rate run lasts about 30 s instead of 17 s, because the value is read
after the sensor settles. 1.1 can keep the sensor on up to 1.5 min an hour longer when no HRV or stress value comes.
Taking stock as 7 days, the model gives 1.0 about 4.4-6.6 days with only heart rate on, and 3.4-5.9 days with every
automatic measurement on ([doc 20](docs/20-r09-1.0-changes.md) §4).

### Not a medical device

> [!IMPORTANT]
> **This is not a medical device. Do not use it for medical decisions. This project is not affiliated with COLMI.**

## Easy updater

Colmi Ring Updater is a window program for Windows 11 (not Windows 10), macOS 11 or later and Linux, for people who do
not want the command line. You find your ring, choose the firmware and confirm. The program reads the firmware on your
ring, proves it comes from COLMI's published file, builds the new one on your computer, installs it and reads it back.
You need no stock file, and nothing leaves your computer.

**Get it from the [Releases page](../../releases).** The test version 1.0.0 updated an R09 and an R12 from a Windows 11
PC, and version 1.2.0 an R12. Every install was read back byte for byte
([install record](docs/ring-install-record.md)). If the Releases page does not list it yet, it is not out yet. Until
then there is only the [Quick start](#quick-start), which needs Python, the command line and your own copy of COLMI's
firmware file.

<table>
<tr>
<td width="50%"><img src="docs/img/updater/2-your-ring.png" width="100%" alt="The Your ring screen. Model R09, hardware RT09CR2_V3.0 (supported), firmware Original COLMI 3.00.03, battery 84 %, charging. What do you want to install: 1.1, honest data (recommended), with an optional ring name; h1, security fixes only; and the original COLMI firmware 3.00.03, greyed out because the ring already runs it. About 13 minutes. Buttons: Install, Copy details, Back."><br><sub>1. It finds your ring and you choose the firmware</sub></td>
<td width="50%"><img src="docs/img/updater/3-confirm.png" width="100%" alt="The confirm screen: Install 1.1, honest data on your R09? The program checked that the ring is charging, the computer is plugged in and will not fall asleep by itself, and no restart is needed. You tick that Bluetooth is off on your phone and that you understand the risk. It says there is a small risk that new firmware fails to start and that the ring cannot be repaired then."><br><sub>2. You confirm once</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/img/updater/4-updating.png" width="100%" alt="The Updating your R09 screen with five steps: read the firmware on your ring (done), build the new firmware (done), send it (running, 54 of 136), wait for the ring to restart, read it back and compare."><br><sub>3. It reads, builds, sends, and reads back</sub></td>
<td width="50%"><img src="docs/img/updater/5-done.png" width="100%" alt="The result screen: Done. Your ring now runs 1.1, honest data. We read it back and every byte matches. You can turn your phone's Bluetooth back on."><br><sub>4. Every byte is compared before it says Done</sub></td>
</tr>
</table>

<sub>Made-up example ring on Windows 11. The program looks a little different on macOS and Linux.</sub>

The release notes say which systems it has updated a real ring from. Installs from a Mac or Linux computer are
untested on a real ring. The [brick risk](#should-you-install-this) applies. The full guide:
[docs/updater.md](docs/updater.md). Not affiliated with COLMI. Not a medical device.

## Quick start

<p align="center">
  <img src="docs/img/pipeline.svg" width="100%" alt="Flow from your stock file to a verified ring. The stock file must match its published sha256. The builders make h1, then 1.0, then 1.1, then an optional named 1.1, each checking old bytes, instructions, branch targets and the update path and building twice. The installer runs a dry run, an optional emulated update, then the install over Bluetooth after checking the hardware and firmware strings, and a phase A read-back compares the ring's memory with the image byte for byte. The R12 follows the same gates with r12h1 and the optional r12g2.">
  <br>
  <em>Every step checks before it acts, and only the read-back proves what the ring runs.</em>
</p>

Steps 5 and 6 are for the R09. The R12 install and read-back, the tests, every option and what each check does are
in the [build and install guide](docs/build-and-install.md).

### 1. What you need

Python 3 (tested with 3.14) and a PC with Bluetooth. Tested on Windows 11 only. On macOS the commands that take a
Bluetooth address will not work as written.

### 2. Get your own stock file

The stock file is the vendor's own firmware update file for your ring. This repo does not include it or download it.
The builders accept only the exact file in the [table above](#supported-hardware-and-firmware) and refuse a near-copy.
If you do not have that file, stop here: you cannot build an image without it.

### 3. Set up Python

```sh
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 4. Build

```sh
python build.py r09 --stock PATH/RT09CR2_3.00.03_260929.bin [--name "My R09"]
python build.py r12 --stock PATH/RT11CR_1.00.08_250514.bin [--greeting [TEXT]] [--name "Blue R12"]
```

`build.py r09` builds h1, 1.0 and 1.1 (and a named 1.1 with `--name`) into `out/`, checks every step, and compares
h1, 1.0 and 1.1 with their published sha256. `build.py r12` builds r12h1 and compares it the same way. If an image
differs, `build.py` ends with an error: do not install it before you know why.

`--greeting` also builds r12g2, which `build.py` does not compare. With the default text `HELLO`, compare its sha256
by hand with the [guide](docs/build-and-install.md#4-build). A named 1.1 or another greeting has no published sha256.

### 5. Install

Put the ring on its charger and turn off Bluetooth on your phone. IMG is the 1.1 image from step 4,
`out/test-images/RT09CR2_3.00.03_260929-v1.1.bin` (or `-v1.1-named.bin` if you used `--name`).

```sh
python -I -B tools/r09_find.py                          # find the ring's address; never connects
python -I -B tools/fwupdate.py --image IMG --dry-run    # check the image without Bluetooth
python -I -B tools/fwupdate.py --image IMG --address AA:BB:CC:DD:EE:FF --expect-sha <first 16 hex of IMG's sha256>
```

`--expect-sha` takes the start of the value on the image's `sha256` line in the `build.py` output, not the `in flash`
line. The update takes a few minutes. Any error stops it; the old firmware keeps running until the new image is
complete and checked by the ring.

If it stops because your R09 reports the older factory firmware `RT09CR2_3.00.02_260916`, run it again with
`--from-302` (done once, with 1.0, on the second test R09).

### 6. Verify

Only a read-back proves what the ring runs. It reads the app image from the ring and compares it with the file, byte
for byte.

```sh
python -I -B tools/ringread.py --phase A --address AA:BB:CC:DD:EE:FF --fw IMG --any-version
```

It ends with `RESULT: the ring runs exactly the analysed image` when they match.

> [!IMPORTANT]
> Read-backs go to `out/ring-dumps/`. They hold your ring's address and can hold health data and pairing keys: keep
> them private.

To go back to stock, install the stock file the same way. This was done on real rings from h1 and r12h1, and with the
updater from 1.1 and r12g2. A restore straight from 1.0 has not been tried
([guide](docs/build-and-install.md#go-back-to-stock)).

## How it was done and how it was checked

<p align="center">
  <img src="docs/img/proof.svg" width="100%" alt="Four steps: read (static analysis of the vendor files), patch (builders with byte checks), prove (emulator tests), verify (read-back on the ring). Highlights: 103 patch lines for 1.0, 0 of 48 rand() call sites reach a stored or sent value in 1.x, hardening tests 75 passed and 0 failed, receive-bound attacks 17 and 0, and in 294 sleep edge cases 1.1 wrote nothing outside the record where 1.0 overran or faulted in 131.">
  <br>
  <em>Read, patched with byte checks, run in an emulator, then read back on the ring. u1, h1, 1.0 and 1.1 passed the emulator before they went onto a ring; r12h1 and r12g2 are not run in it.</em>
</p>

1. **Read.** The vendor's R09 file was mapped part by part. The R12 was audited against it.
2. **Patch.** Each change names the old bytes it expects. The builder stops if any differ, checks every changed
   instruction and branch, and builds twice to prove the result is identical.
3. **Prove.** The patched code runs in an emulator sandbox. It cannot show boot, real flash, Bluetooth timing or
   accuracy.
4. **Verify.** Each image (1.1 as a named build, r12g2 with another greeting text) was installed on a real ring and
   read back byte for byte. Each one was also shown able to take the next update
   ([install record](docs/ring-install-record.md)).

The test numbers and the full method: [how-it-was-checked.md](docs/how-it-was-checked.md). Claims in the docs are
labelled confirmed, likely or inferred.

## Safety rules for the tools

1. Firmware code runs only inside the emulator sandbox (`tools/emu.py`), never on your PC directly.
2. The builders read the stock file and write only to `out/`.
3. Only the two installers write firmware to a ring, and only with `--expect-sha`; the updater runs one of them. They
   can send only the five update commands. The read-back tools send only a read command and a battery request (and,
   in one R09 phase, a timed SpO2 start).

The exact rules: [build and install guide](docs/build-and-install.md#safety-rules-for-the-tools).

## Docs

Start with these. The full index is [docs/README.md](docs/README.md).

- [Updater guide](docs/updater.md): the window program, step by step, and what each message means.
- [Build and install guide](docs/build-and-install.md): every step, option and check, and the repo layout.
- [How it was checked](docs/how-it-was-checked.md): the method, the test numbers and the brick risk.
- [Doc 16](docs/16-security.md): what a nearby device can do to a stock ring.
- [Doc 20](docs/20-r09-1.0-changes.md): every data-honesty change in 1.0.
- [Doc 19](docs/19-r12-audit.md): the R12, and how much of the R09 work carries over.
- [Doc 18](docs/18-prior-work.md): who did what on Colmi rings, and the brick record.

## FAQ

<details>
<summary><a id="will-it-work-on-my-ring"></a><b>Will it work on my ring?</b></summary>

Only on an R09 that reports hardware `RT09CR2_V3.0` or an R12 that reports hardware `RT11CR_V1.0`
([Supported hardware and firmware](#supported-hardware-and-firmware)). The model name is not enough: one retail model
can ship on several boards. The installers read the ring's hardware and firmware strings and stop before they write
if either is not a supported one. Nothing here runs on any other Colmi ring yet;
[Firmware for every Colmi ring](#firmware-for-every-colmi-ring) says where each one stands and how to help.

</details>

<details>
<summary><a id="does-it-work-with-the-official-app"></a><b>Does it work with the official app?</b></summary>

For h1, the vendor app (QRing) is expected to sync, change settings and measure as before, but that is inferred: no
QRing traffic was captured. Power-off and reset still work from it; a few commands, such as rename, do not
([doc 17](docs/17-hardening.md) §6). On 1.x a failed measurement arrives as "no value" instead of a made-up number; how
the vendor app shows that has not been tested.

</details>

<details>
<summary><a id="is-my-spo2-accurate-now"></a><b>Is my SpO2 accurate now?</b></summary>

Not proven. 1.1 computes SpO2 from the sensor signal with the vendor's own curve and the sign its checks expect. It
has not been compared with a reference oximeter. If your ring's ratio sits below about 1.15 at normal saturation,
the curve gives more than 100 and SpO2 stays "no value" ([r09-1.1-spo2-fix.md](docs/r09-1.1-spo2-fix.md)).

</details>

## Companion app

[RingLab](https://github.com/danbiocchi/colmi-ring-app) is an Android app for the R09 and R12 (GPL-3.0, signed APKs on
its Releases page). It marks estimates as rough, says when a value is not validated on the ring, and keeps values the
stock firmware may have made up out of your trends.

<p align="center">
  <img src="docs/img/app-preview.png" width="70%" alt="Two screens of the companion Android app. Home shows last night's time in bed, resting heart rate and steps, each marked rough estimate and not validated on this ring. Resting heart rate shows a 7-night average of 57 bpm and a 4-week chart of nightly values against the usual range, with a gap marked no data.">
  <br>
  <em>Screens from an early build, showing sample data, not readings from a real ring.</em>
</p>

## Prior work and credits

Modified firmware on Colmi rings is not new. People have run it on BlueX RF03 R02 rings since July 2024, and on
Realtek rings since May 2026 (the R02, then the R12, the R10 and the Ring 2). On the R09 (RT09CR2 branch), as of
December 2026, nobody had shown it publicly; an unpublished attempt cannot be ruled out
([doc 18](docs/18-prior-work.md) §0, §2).

This project used and cross-checked public work by:
- [Nosh118/colmi-ring-tools](https://github.com/Nosh118/colmi-ring-tools) (a separate project, not the companion
  tool above): the first Realtek Colmi mod and its image build steps;
- [gdwrd/circa-health](https://github.com/gdwrd/circa-health): the R02 Realtek flash dump layout;
- [languel/forgering](https://github.com/languel/forgering): digest ranges, a cross-check of the header-digest result;
- [atc1441/ATC_RF03_Ring](https://github.com/atc1441/ATC_RF03_Ring): custom firmware for BlueX rings and the main
  public forum; [atc1441/ATC_RTL_BLE_OEPL](https://github.com/atc1441/ATC_RTL_BLE_OEPL): public RTL8762E SDK pieces;
- [Gadgetbridge](https://codeberg.org/Freeyourgadget/Gadgetbridge),
  [tahnok/colmi_r02_client](https://github.com/tahnok/colmi_r02_client) and
  [Puxtril/colmi-docs](https://github.com/Puxtril/colmi-docs): protocol details;
- [luki34567780/colmi_r11cr_reverse_engineering](https://github.com/luki34567780/colmi_r11cr_reverse_engineering),
  [Snoarlax/colmi-r12-hacking](https://github.com/Snoarlax/colmi-r12-hacking) and
  [JakobLeander/colmi-ring](https://github.com/JakobLeander/colmi-ring): R12 notes.

The full list, with what each project achieved and what was used from it, is [doc 18](docs/18-prior-work.md) §1.
That research read public pages only: nobody was contacted and nothing was downloaded from these projects.

## License

Code: MIT (see [LICENSE](LICENSE)). Docs (`docs/`, README, CHANGELOG): CC BY 4.0
(https://creativecommons.org/licenses/by/4.0/). The figures in `docs/img/` are docs (CC BY 4.0); the scripts in
`docs/img/src/` that draw them are code (MIT).

The firmware and tools come with no warranty (see LICENSE): you install them at your own risk. This is not a
medical device, and this project is not affiliated with COLMI.
