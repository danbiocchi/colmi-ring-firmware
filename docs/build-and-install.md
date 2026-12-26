# Build, install and verify: the full guide

**In plain words:** this is the step-by-step guide for building the images, testing them, putting one on a ring and
proving what the ring runs. The [README](../README.md#quick-start) has the short version. Read
[Should you install this?](../README.md#should-you-install-this) first: there is no wired recovery.

If you do not want the command line, use the window program instead: [updater guide](updater.md).

Each step checks before it acts; any failed check stops the chain. The R12 path is the same with r12h1 (and
optionally r12g2) in place of h1 -> 1.0 -> 1.1.

## 1. What you need

- Python 3 (tested with 3.14).
- A PC with Bluetooth, for the install and read-back steps. Building and testing need no Bluetooth.
- Your own copy of the stock firmware file for your ring (step 2).
- For the install: the ring on its charger and Bluetooth turned off on your phone.

Tested on Windows 11 only. Not tried on Linux or macOS. macOS does not give apps Bluetooth addresses, so the commands
that take an address will not work there as written.

## 2. Get your own stock file

The stock file is the vendor's own firmware update file for your ring (`RT09CR2_3.00.03_260929.bin` or
`RT11CR_1.00.08_250514.bin`). This repo does not include it and does not download it for you. The builders check its
sha256: they take only the exact file in the
[README's supported hardware table](../README.md#supported-hardware-and-firmware) and refuse anything else. A near-copy
is not enough: one public copy of the R12 file differs from the vendor's in one byte ([doc 19](19-r12-audit.md) §1).

### Learn your ring's hardware string

DIS (the Device Information service) is where the ring reports its hardware and firmware strings over Bluetooth.

Two safe ways to read it: the companion tool's `crt info` command
([colmi-ring-tools](https://github.com/danbiocchi/colmi-ring-tools); it sends only allow-listed commands, and it sets
the ring's clock), or any Bluetooth scanner app: open Device Information and read "Hardware Revision String"
(0x2A27). This repo has no command that only reads it on the R09. The R09 installer reads it from DIS right after
connecting, prints it (`connected: firmware ..., hardware ...`), and stops before sending anything if it is not the
supported one. If the strings match, it goes on and installs, so do not run it only to check. On the R12,
`r12read.py --phase A` only reads; it checks the same two strings before it reads any memory and stops with exit 14
if they differ. `r09_find.py` picks rings by advertised name only, so it does not tell R09 revisions apart.

A stock R09 on the supported board advertises the Bluetooth name `COLMI Ring 2` ([doc 07](07-ble.md)). That is only
its name: the separate retail Ring 2 (hardware `RT12CR2_V1.0`) is a different ring and is not supported.

## 3. Set up Python

```sh
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

`requirements.txt` pins capstone (a disassembler, used by the build checks), unicorn (the CPU emulator) and bleak
(Bluetooth). Keep the venv active for the steps below, so that `python` is the one with these packages.

## 4. Build

```sh
python build.py r09 --stock PATH/RT09CR2_3.00.03_260929.bin [--name "My R09"]
python build.py r12 --stock PATH/RT11CR_1.00.08_250514.bin [--greeting [TEXT]] [--name "Blue R12"]
```

`build.py r09` runs h1 -> 1.0 -> 1.1 (-> named) and `build.py r12` builds r12h1 (-> r12g2) (-> named). Each step is a separate
builder in tools/ with its own checks (old bytes, decoding of every changed instruction, branch targets, the update
path untouched except where intended, two builds byte-identical); a failed check stops the chain. Images go to `out/`.
Each image's sha256 is printed. `build.py` compares h1, 1.0, 1.1 and r12h1 with the published values below; compare
r12g2 by hand:

| Image | sha256 |
|---|---|
| h1 | `4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada` |
| 1.0 | `12e265b220c1a8adb86c6eccbd74d73ec51f92fe4d4c96e978aeb903a5c58ba1` |
| 1.1 | `8d17482d3e3c58beabff2eaddde74ad98c6e4d7ef1fe893ae13e3622297a8f7f` |
| r12h1 | `a9d505d7d56f57cedab2d68421ef1c4208a85f7b0294cbd6418b5f2c274144e2` |
| r12g2, greeting `HELLO` | `645edac22c60ca365b636d02bf4571a3d08674a5459416d35a54761f862f1f57` |

> [!WARNING]
> A named build or another greeting gives its own sha256, which has no published value. The builders never run
> firmware code. If h1, 1.0, 1.1 or r12h1 differs from the published value, `build.py` says so and exits with an
> error: do not install it before you know why.

- `--name`: printable ASCII, 1-15 characters for an R09, 1-19 for an R12 (no `%`, and not the name of another ring).
- `--greeting`: 1-16 characters a 7-segment cell can show; `--greeting` alone means `HELLO`.
- The images (the folder names are historical): `out/test-images/RT09CR2_3.00.03_260929-v1.1.bin` (and
  `-h1-security`, `-v1.0`, `-v1.1-named`), `out/r12/r6/images/RT11CR_1.00.08_250514-r12h1-security.bin` and
  `out/r12/greet2/images/RT11CR_1.00.08_250514-r12g2-longpress.bin` (named R12 builds: `out/r12/named/images/`).

## 5. Run the tests (optional)

The emulator tests run firmware functions inside `tools/emu.py` (Unicorn, a Cortex-M0 model) with all memory mapped
by the script and every ROM or hardware call answered by a Python stub; the code cannot reach your PC, files, network
or Bluetooth. They run only on the stock file, h1 and the 1.0 / 1.1 builds the emulator wrapper lists (rule 1 in
[Safety rules for the tools](#safety-rules-for-the-tools)).

```sh
python -I -B tools/test_v11_spo2.py --image out/test-images/RT09CR2_3.00.03_260929-v1.1.bin
python -I -B tools/test_v11_sleep.py --image out/test-images/RT09CR2_3.00.03_260929-v1.1.bin
python -I -B tools/build_v1.py STOCK.bin --tier1      # needed once by the next two tests
python -I -B tools/test_build_v1.py STOCK.bin
python -I -B tools/test_v1_emu.py
python -I -B tools/test_hardening.py STOCK.bin
```

The results of these tests are in [How it was checked](how-it-was-checked.md#the-test-numbers).

## 6. Install on an R09

In the commands below, IMG is the image you built in step 4 (for example
`out/test-images/RT09CR2_3.00.03_260929-v1.1.bin`) and STOCK.bin is your stock file.

1. Find the ring's address: `python -I -B tools/r09_find.py`. It scans the way a phone does and never connects. It
   picks the stock names `COLMI Ring 2` and `R09_XXXX`; for a ring that runs a named build, add `--name "My R09"`.
   If you own a second ring, add `--not-address` with its address so it is never picked.
2. Check the image without Bluetooth: `python -I -B tools/fwupdate.py --image IMG --dry-run`. Optionally, run the
   whole update against an emulated ring: `python -I -B tools/fwupdate.py --image IMG --emu STOCK.bin`.
3. Put the ring on its charger, turn off Bluetooth on your phone, and install:

   ```sh
   python -I -B tools/fwupdate.py --image IMG --address AA:BB:CC:DD:EE:FF --expect-sha <first 16 hex of IMG's sha256>
   ```

   `--expect-sha` takes the first 12 or more hex digits of the sha256 that `build.py` printed in step 4. The update
   takes a few minutes. Any error stops it at once; the old firmware keeps running until the new image is complete
   and checked by the ring's boot ROM. A record of the run goes to `out/updates/`.

   If a run stops part-way, the old firmware keeps running. If the next run then stops because the ring's update
   state is not idle, do what the installer's message says: put the ring on the charger to reboot it, then run the
   same command again. If the installer stops because your ring reports firmware `RT09CR2_3.00.02_260916`, add
   `--from-302` (done once, on the second test R09).

Why the charger and Bluetooth off on the phone: on the charger no automatic measurement starts, and the installer
sends no 6E40 command, so the measurement code does not run during the update (inferred,
[doc 20](20-r09-1.0-changes.md)).

## 7. Verify on an R09

Only a read-back proves what the ring runs. The reader reads the app image from the ring's memory with the `c0`
command and compares it with the file, byte for byte.

```sh
python -I -B tools/ringread.py --phase A --address AA:BB:CC:DD:EE:FF --fw IMG --any-version
```

It ends with `RESULT: the ring runs exactly the analysed image` when they match. The only allowed difference is one
bit (`not_ready`), which the ROM clears when it accepts an image. `--any-version` is needed because a 1.x build
reports its own firmware string.

## 8. Install and verify on an R12

```sh
python -I -B tools/r12update.py --image IMG --dry-run
python -I -B tools/r12update.py --image IMG --emu STOCK_R12.bin
python -I -B tools/r12update.py --image IMG --address AA:BB:CC:DD:EE:FF --expect-name "COLMI R12_EEFF" --expect-sha <first 16 hex> --confirm "install r12h1" --not-address <another device's address>
```

The R12's name carries the last two bytes of its address. `--not-address` (at least one, for example your R09 or your
phone) names devices that must never be contacted; `r12update.py` stops if a ring-like device is near and not listed.
`--confirm` is a short note of your own, saved in the run's private record. `--emu` takes only the stock R12 file.
The repo has no R12 scanner; the companion tool's `crt scan` lists the R12's name and address.

> [!NOTE]
> Exit 0 from `r12update.py` means "update sent, ring disconnected", not "installed": the R12 does not confirm an
> install, so only the read-back does.

```sh
python -I -B tools/r12read.py --phase A --fw IMG --allow-non-stock-file --address AA:BB:CC:DD:EE:FF --expect-name "COLMI R12_EEFF" --not-address <another device's address> --confirm "read back"
```

| Read-back exit code | Meaning |
|---|---|
| 19 | the ring equals IMG (an image that is not the stock file) |
| 0 | the ring equals the stock file |
| 17 | the ring differs from the file |

An R12 with a custom name is read back the same way: give `--expect-name` the name it has now, exactly as you built it
(for example `--expect-name "Blue R12"`), and `--address` its address. After you install a named image, that is the new
name, not the one you gave `r12update.py`. A custom name does not carry the address, so only the device at that address
with exactly that name is used, and the run stops if another device has the same name. As for every ring, the hardware
string must be the R12's before anything is read from its memory.

`r12update.py` still takes only the original name (`COLMI R12_EEFF`). To update a ring that has a custom name, use the
updater program ([updater guide](updater.md)).

## Keep the read-backs private

> [!IMPORTANT]
> Read-backs go to `out/ring-dumps/` (git-ignored), and so do the R12 updater's records. They hold your ring's
> address and, for phases B, D and E, memory with health data and pairing keys: keep them private.

## Go back to stock

Install the stock file the same way (`--image` is your stock file), then read it back. This was done on real rings.
On the test R09, stock was restored through u1's and through h1's own update code, and 1.0 took h1 back through its
own update code. On the test R12, stock was restored through r12u1's and r12h1's update code. Each step was read back
byte for byte ([install record](ring-install-record.md)). With the updater program, stock was also restored straight from
1.1 (the build with a custom name) and from r12g2. Not tried on a ring: a restore to stock straight from 1.0. The R09
installer accepts a ring running any of this project's builds; the R12 installer accepts
the R12 builds because they keep the stock firmware string.

## What the installers check before they write

### R09 (`tools/fwupdate.py`): image, DIS strings, MTU and update state

- Before it connects, it checks the image file. It refuses an image that fails the format checks, has the wrong
  wrapper hardware string (anything but `RT09CR2_V3.0`), image id, UUID, control flag or CRC field, does not fit the
  ring's size limits or app slot, has a bad digest, or branches into flash past its own end (a hook without its
  code). A real run also needs `--expect-sha`: at least 12 hex digits that the image's sha256 must start with.
- After it connects and before it sends anything, it reads DIS. It refuses a hardware string other than exactly
  `RT09CR2_V3.0`, and a firmware string other than `RT09CR2_3.00.03_260929`, one of this project's builds
  `RT09CR2_3.00.03_RL1.xx`, or (only with `--from-302`) `RT09CR2_3.00.02_260916`. Then it refuses an MTU (the largest
  Bluetooth packet the link allows) outside 185-255.
- Its first command asks for the ring's update state (`07`). If the ring is already in the middle of an update, it
  stops before any firmware data is sent.

### R12 (`tools/r12update.py`): image, nearby devices, DIS strings, MTU and update state

- Before it connects, it runs the same kinds of image checks (with the R12's hardware string `RT11CR_V1.0`), and
  also refuses an image whose wrapper firmware string is not `RT11CR_1.00.08_250514` or that contains the text
  `RT09` anywhere. A real run needs `--address`, `--expect-name`, `--expect-sha` (at least 12 hex digits),
  `--not-address` (at least one) and `--confirm`.
- It listens for nearby devices (an active scan) and stops before connecting if a device with a ring-like name is
  advertising from an address not given with `--not-address`, if the R12's name does not carry the last two bytes
  of its address, if more than one R12 matches, or if another device advertises the same name.
- After it connects, it accepts only hardware exactly `RT11CR_V1.0` and firmware exactly `RT11CR_1.00.08_250514`,
  then only an MTU of 185-255, before it subscribes or writes anything. A ring in the middle of an update is refused
  at the `07` query (with `--restart-stale`, a ring in update state 2, 3 or 4 is started again from the beginning).

## Safety rules for the tools

1. Firmware code runs only inside `tools/emu.py`. Nothing executes the firmware on the host, loads it as a library or
   opens it with anything else that runs its code. The R09 emulator wrapper (`tools/v1emu_ring.py`) refuses any image
   that is not the stock file, h1 or a listed 1.0 / 1.1 build; the R12 fakes execute only the R12 vendor code.
2. The builders read the stock file and write only to `out/`. They refuse to write into a `data/` folder.
3. Only `fwupdate.py` and `ringupdate.py` write firmware to a ring: `r12update.py` and the updater's install step
   run `ringupdate.py`. Each needs the image's expected sha256 (`--expect-sha`; the updater checks all 64 digits).
   `ringread.py` and `ringcheck.py` (which `r12read.py` and the updater's reads run) send only the `c0` read command
   and the `03` battery request (and, in `ringread.py` phase E only, a timed SpO2 start).

The installers can send only the five update commands (`02`, `03`, `04`, `05`, `07`), each through a single write
function that refuses anything else.

## Repo layout

| Path | What |
|---|---|
| `build.py` | front door: builds the R09 and R12 images |
| `tools/build_h1.py`, `build_v1.py`, `build_v11.py`, `build_named.py` | R09 builders |
| `tools/build_r12fix.py`, `build_r12greet2.py` (+ `build_r12greet.py`) | R12 builders |
| `tools/fwbuild.py`, `thumbasm.py` | image format (wrapper, header, digest) and a small Thumb assembler |
| `tools/branchcheck.py`, `pathcheck.py`, `r12branchcheck.py` | static checks: dangling branches, changes on the boot and update paths |
| `tools/fwinfo.py`, `disasm.py`, `patchview.py` | inspection |
| `tools/fwupdate.py`, `ringupdate.py` (`r12update.py` is a shim over it) | Bluetooth installers |
| `tools/ringread.py`, `ringcheck.py` (`r12read.py` is a shim over it), `r09_find.py` | read-back and scan |
| `tools/ringlink.py`, `sysble.py`, `models.py`, `knownbuilds.py`, `stockrebuild.py`, `toolrun.py`, `keepawake.py` | the engine the installers, the read-backs and the updater share |
| `updater/` | Colmi Ring Updater, the window program ([guide](updater.md)), its tests and its packaging |
| `requirements/`, `.github/workflows/` | hash-pinned package lists, the test and release workflows |
| `tools/emu.py`, `fakering_*.py`, `v1emu_ring.py` | emulator sandbox and emulated rings |
| `tools/test_*.py` | build and emulator tests |
| `tools/patches/` | patch files: `drafts/` (h1 parts), `v1/` and `v1r2/` (1.0), `v11/` (1.1), `r12-r6/` (r12h1) |
| `tools/*.s` | appended code: receive bound, `c0` guard, `69` gate, R12 greeting |
| `tools/ref/` | reference tables the checks read (`rev2-sites.md`, the pinned R12 dispatcher trace) |
| `rings/` | one page per Colmi ring model with its 10-step checklist; `rings.json` holds the data and `make_pages.py` writes the pages |
| `docs/` | the analysis |
| `docs/img/` | the figures in the README; `docs/img/src/` holds the Python scripts that draw them (standard library only). `fig_hero_tools.py` and `fig_tools_dataflow.py` there draw the figures of the companion repo colmi-ring-tools; those two scripts live only in this repo |

Comments in the tools cite internal design notes (PLAN sections, probe names, review tags) that are not published;
the docs here cover the findings they rely on.
