# AGENTS.md: colmi-ring-firmware for AI agents

This file is for AI coding and research agents. It maps the whole repo in one read. People should start at
[README.md](README.md). Every path, command and number below was taken from the repo; where a fact lives in one file,
that file is named. If this file and a source file disagree, the source file wins.

| Section | Use it to |
|---|---|
| 1. Purpose, status, safety model | learn what works, what is unvalidated, and what an agent must never do |
| 2. Repo map | find a file |
| 3. Commands | build, test, rehearse an update offline, read exit codes |
| 4. Invariants and hard rules | check a rule and its source before you act |
| 5. Key facts and constants | look up a Bluetooth frame, a file format, an address or a sha256 |
| 6. Doc index | pick the doc that answers a question |
| 7. Glossary | decode a project term |
| 8. Known limits and open questions | see what is not fixed or not known |
| 9. Changing things safely | choose the tests for the area you changed |

Other files cite these sections by number (`CONTRIBUTING.md` cites section 9): keep the numbers stable.

## 1. Purpose, status, safety model

Reverse engineering and replacement firmware for Colmi smart rings. Python tools build patched app images from the
vendor's own update file, check them statically, run changed code in a CPU emulator (Unicorn), install them over
Bluetooth and read them back.

| Ring | Board (DIS hardware string) | Stock file the builders take | Images | State |
|---|---|---|---|---|
| R09 | `RT09CR2_V3.0` | `RT09CR2_3.00.03_260929.bin` | h1, 1.0, 1.1, named 1.1 | done: built, emulator-tested, installed, read back |
| R12 | `RT11CR_V1.0` | `RT11CR_1.00.08_250514.bin` | r12h1, r12g2 | partial: built, installed, read back; no emulator tests of the images, no invented-data audit, no honest-data image |
| 15 other boards | see `rings/rings.json` | none | none | not started; pages and a 10-step checklist only |

### State of the evidence

| State | What | Source |
|---|---|---|
| Works on real rings | h1, 1.0, 1.1 on R09; r12h1, r12g2 on R12. Each install was read back byte for byte. 1.1 has run on one ring since 2026-12-19; there is no long-term record of battery, sleep or SpO2 on it yet | `docs/ring-install-record.md` |
| Experimental or unvalidated | 1.1 SpO2 values (no reference oximeter) | `docs/r09-1.1-spo2-fix.md` |
| Experimental or unvalidated | battery figures are model outputs | `docs/20-r09-1.0-changes.md` §4 |
| Experimental or unvalidated | the 1.1 sleep and HR items had no separate review | `docs/r09-1.1-sleep-hr-fixes.md` |
| Untested | restore to stock straight from 1.0, 1.1 or r12g2 | `docs/build-and-install.md` "Go back to stock" |
| Untested | Linux and macOS (Windows 11 only) | `docs/build-and-install.md` §1 |
| Untested | vendor app (QRing) behaviour on patched images (inferred) | `docs/17-hardening.md` §6 |

### Safety model in short

1. Firmware code runs only inside `tools/emu.py`.
2. Builders only read the stock file and write `out/`.
3. Only `tools/fwupdate.py` and `tools/r12update.py` write firmware, and only after image, sha256 prefix, hardware
   string, firmware string, MTU and update-state checks.
4. Read-back tools send only the `c0` memory read (plus a timed SpO2 start in `ringread.py` phase E).
5. There is no wired recovery for the R09: an image that faults at boot bricks it.

No firmware binaries are in the repo. Stock files are the user's own; everything built goes to `out/` (git-ignored,
with `*.bin`, `data/`, `.venv/`).

### Hard stops for agents

- Do not run a command that contacts a real ring unless the ring's owner asks for that exact run. The Bluetooth
  tools table in section 2 lists each tool's offline modes: use those.
- Do not execute firmware code, load it as a library or open it with anything that runs it, outside `tools/emu.py`.
- Do not add firmware binaries, vendor files, read-backs, real Bluetooth addresses or personal names to the repo.
- Do not add anything that writes to a ring outside the installers, and do not loosen an allow-list or a
  hardware-string check (`CONTRIBUTING.md`).
- Do not install any image except these: the stock file for that ring (sha256 in section 5), or an image from a
  `build.py` run that exited 0. That run compares h1, 1.0, 1.1 and r12h1 with their published sha256. It does not
  compare a named 1.1 or r12g2; compare r12g2 with greeting `HELLO` with section 5 by hand.
- Never install tier1, mod1, mod2 or an image you changed. The installers check the format and the board, not whether
  the image is a published one. A bad image can brick the ring.
- Do not search for the unpublished files listed at the end of section 2.

Every rule, with its source: section 4.

## 2. Repo map

### Top level

| Path | What it is |
|---|---|
| `README.md` | human README: findings, figures, short install path, FAQ |
| `AGENTS.md` | this file |
| `CHANGELOG.md` | every image, newest first, with sha256 prefix and builder |
| `CONTRIBUTING.md` | how outsiders help: ring strings first (read only), then issues and pull requests; never post addresses, never upload vendor files or dumps |
| `.github/ISSUE_TEMPLATE/new-ring.yml` | issue form for a new board: model, masked Bluetooth name, hardware and firmware strings, app, vendor file name and sha256 |
| `LICENSE` | MIT license text (code). Docs, README, CHANGELOG and the figures are CC BY 4.0; that split is stated in README "License", not in this file |
| `build.py` | front door: `r09` runs h1 -> 1.0 -> 1.1 (-> named); `r12` runs r12h1 (-> r12g2). Checks stock sha256, compares outputs with `PUBLISHED` |
| `requirements.txt` | `capstone==5.0.9`, `unicorn==2.1.4`, `bleak==3.1.0` |
| `.gitignore` | `out/`, `*.bin`, `.venv/`, `__pycache__/`, `data/` |
| `.gitattributes` | `tools/ref/p2_dispatch_trace.txt -text` (bytes pinned by sha256) |

### tools/: builders

| Path | What it is |
|---|---|
| `tools/build_h1.py` | R09 h1 (`--variant h1`) and u1 (`--variant u1`, receive bound alone). Turns `#hook` lines into BLs |
| `tools/build_v1.py` | R09 1.0 revision 2 from h1 (`--full` or `--tier1`); also writes `out/v1/build.json`, `rand-report.txt`, `patchview-v1.txt` |
| `tools/build_v11.py` | R09 1.1 = 1.0 full + every file in `tools/patches/v11/` + tag `RL1.10`. Input must be 1.0 (`12e265b2...`) |
| `tools/build_named.py` | 1.1 (or 1.0 with `--v10`) with a custom advertised name; changes only the 16-byte name slot at 0x82d788 and the digest |
| `tools/build_r12fix.py` | R12 r12u1 / r12h1 (`--variant u1` or `--variant h1`). Blocks Bluetooth imports in its process. Pins `TRACE_SHA` |
| `tools/build_r12greet2.py` | R12 r12g2 (long-press greeting) from r12h1; source `tools/r12_greet2.s` |
| `tools/build_r12greet.py` | R12 r12g1 (first-tap greeting, superseded); imported by `build_r12greet2.py` |
| `tools/fwbuild.py` | image format library and CLI: `info`, `test`, `build` (`--patch`, `--append`), `bl`, `mkpatch`. Refuses to write into `data/firmware` |
| `tools/thumbasm.py` | dependency-free ARMv6-M Thumb assembler (`assemble`, `assemble_listing`, CLI `--base`) |
| `tools/fwlib.py` | shared read-only helpers |

### tools/: static checks and inspection

| Path | What it is |
|---|---|
| `tools/branchcheck.py` | R09: check D (BL into flash past the image end = dangling hook) and V (`--vendor`, every changed branch) |
| `tools/r12branchcheck.py` | same checks with the R12 RAM-copy table; `--refs` lists references into a range |
| `tools/pathcheck.py` | refuses patch bytes on the boot or update path except reviewed `KNOWN` entries; exit 0 = clean |
| `tools/fwinfo.py` | dump wrapper and Realtek header |
| `tools/disasm.py` | Thumb disassembly with the right flash base |
| `tools/patchview.py` | before/after disassembly of patch files, writes nothing |
| `tools/c0lite_proto.py` | prototype and emulator tests of the `c0` allow-list design |

### tools/: emulator and fake rings (no Bluetooth)

| Path | What it is |
|---|---|
| `tools/emu.py` | the sandbox: Unicorn Cortex-M0, all memory mapped by the script, ROM calls stubbed. The only place firmware code runs |
| `tools/v1emu_ring.py` | R09 1.x harness; admits only vendor, h1 and the builds in `readme_builds()` |
| `tools/fakering_emu.py` | fake R09 for `ringread.py` (6E40 dispatch in the emulator, fault injection) |
| `tools/fakering_ota.py` | fake R09 for updates: the image's own DE5B code plus Python models of the ROM check and copy |
| `tools/h1_de5b_emu.py` | DE5B gate checks; `GateRing` with synthetic secret markers |
| `tools/fakering_r12_emu.py` | fake R12 for `r12read.py`; executes only the stock R12 file |
| `tools/fakering_r12_ota.py` | fake R12 for updates; executes only the stock R12 file, received images are data |

### tools/: Bluetooth tools (contact a real ring; see section 4)

| Path | What it is | Offline modes (no Bluetooth) | Real-ring mode |
|---|---|---|---|
| `tools/fwupdate.py` | R09 installer | `--dry-run`, `--emu STOCK` | `--address` with `--expect-sha`: connects and writes firmware |
| `tools/r12update.py` | R12 installer | `--dry-run`, `--emu STOCK_R12` | `--address`, `--expect-name`, `--expect-sha`, `--confirm`: passive scan, connects and writes firmware |
| `tools/ringread.py` | R09 read-back, phases A, B, C1, C2, C3, D, E | `--dry-run`, `--emu FW` | `--address`: connects and sends `c0` reads (phase E also `69 0e d0 d1`; phase C2 may reboot the ring) |
| `tools/r12read.py` | R12 read-back (`c0` only), phases A, B, C, D | `--dry-run` | `--address`, `--expect-name`, `--confirm`: passive scan, connects and sends `c0` reads |
| `tools/r09_find.py` | R09 scan by advertised name | `--self-test` | default run: active scan, never connects |

### tools/: tests

| Path | Covers | Needs |
|---|---|---|
| `tools/test_hardening.py STOCK` | h1: build checks, 6E40 and DE5B sweeps, `c0` guard, update round trip | stock R09 |
| `tools/test_rxbound.py STOCK` | u1 receive bound, attacks X1-X8, 3,072 legitimate frames | stock R09 |
| `tools/test_branchcheck.py STOCK` | dangling-hook finding and every patch file built alone | stock R09 |
| `tools/test_emu.py STOCK` | draft patches side by side with stock | stock R09 and `out/test-images/RT09CR2_3.00.03_260929-mod1-deadbyte.bin` |
| `tools/test_build_v1.py STOCK` | build_v1 static checks, doc 20 §2.0 table parsed against the patches | stock R09, h1, 1.0 and tier1 in `out/test-images/` |
| `tools/test_v1_emu.py` | 1.0 behaviour on h1, full, tier1 (`--v11`: h1, full, 1.1) | those images in `out/test-images/` |
| `tools/test_v11_spo2.py --image V11` | 1.1 SpO2 sign fix, HRV/stress wait | 1.0 and h1 in `out/test-images/` |
| `tools/test_v11_sleep.py --image V11` | 1.1 sleep bound, sensor-fault HR, HR 30-39 | 1.0 in `out/test-images/` |

### tools/: patch files and appended code

| Path | What it is |
|---|---|
| `tools/patches/drafts/` | h1 parts (`r4-*`, `h1-*`) plus unused drafts (`r1-*`, `r2-*`, `r6-*`, `r10-*`) that `test_emu.py` exercises |
| `tools/patches/v1/` | 1.0 kept items (T1-1, T1-2, T1-6, T1-8, T1-9, T1-10, T2-2, T2-3) |
| `tools/patches/v1/withdrawn/` | withdrawn revision-1 items; `build_v1.py` reads them only to prove they are absent |
| `tools/patches/v1r2/` | 1.0 revision-2 items R2-1 .. R2-20 |
| `tools/patches/v11/` | 1.1 items: SpO2 curve sign, HRV/stress wait, B-001, B-002, B-008 |
| `tools/patches/r12-r6/` | r12h1 lines |
| `tools/patches/step1-deadbyte.patch`, `step2-version-mark.patch` | early test-ladder images mod1 and mod2 |
| `tools/h1_rx_bound.s`, `tools/h1_c0_guard.s` | h1 appended code: receive bound (0x847e0c, 108 B), `c0` allow-list (0x847e78, 168 B) |
| `tools/v1_cmd69_gate.s` | 1.0 T1-10 `69` stub (appended at 0x847f20) |
| `tools/r12_rx_bound.s`, `tools/r12_c0_guard.s` | r12h1 appended code (0x848784, 0x8487f0) |
| `tools/r12_greet.s`, `tools/r12_greet2.s` | r12g1 and r12g2 greeting code |
| `tools/ref/rev2-sites.md` | 1.0 site tables: edit list, all 48 `rand()` callers, `69` types, battery model |
| `tools/ref/p2_dispatch_trace.txt` | pinned R12 dispatcher trace read by `build_r12fix.py` |

### docs/ and rings/

| Path | What it is |
|---|---|
| `docs/README.md` | human index of the docs |
| `docs/build-and-install.md` | full build, install, verify and restore guide; installer checks; safety rules; repo layout |
| `docs/how-it-was-checked.md` | method, test numbers, brick risk per image |
| `docs/*.md` (numbered and named) | the analysis; index in section 6 |
| `docs/img/*.svg`, `docs/img/app-preview.png` | README figures. The SVGs are generated: do not hand-edit them. The PNG shows screens from a development build of the companion app, with sample data |
| `docs/img/updater/*.png` | README pictures of Colmi Ring Updater (in testing, no release yet; its code is on the `updater` branch). Drawn there by `updater/window_shots.py --docs` with a made-up ring: do not hand-edit |
| `docs/img/src/fig_*.py` | one script per figure; `fig_hero_tools.py` and `fig_tools_dataflow.py` draw figures for the companion repo colmi-ring-tools |
| `docs/img/src/svgkit.py`, `make_all.py`, `STYLE.md` | drawing kit, regenerate-all runner, figure rules |
| `rings/rings.json` | single source of truth for every Colmi model, board, chip, checklist state and source |
| `rings/make_pages.py` | writes `rings/README.md` and `rings/<slug>/README.md` from the JSON |
| `rings/<slug>/README.md` | one page per model: `r02 r03 r06 r07 r08 r09 r10 r11 r12 ring-2 ring-2-pro aero` |

### Not in this repo

These are unpublished: do not search for them.

- Docs 09 and 14 (the numbering keeps their place).
- `out/` design notes and PLAN files cited in tool comments.
- Many helper scripts named in docs and comments: `romcheck.py`, `xrefs.py`, `brefs.py`, `test_patches.py`,
  `test_r12read_emu.py`, `test_r12update.py`, `review_h1_*.py` and others.

The PC tool `crt` is in the companion repo `danbiocchi/colmi-ring-tools`.

## 3. Commands

Run from the repo root. The tools use `python -I -B` (isolated mode, no bytecode). Paths in angle brackets are
yours. STOCK is `RT09CR2_3.00.03_260929.bin`, STOCK_R12 is `RT11CR_1.00.08_250514.bin`.

### Setup

```sh
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### Offline: no stock file needed

```sh
python -I -B build.py --help
python -I -B rings/make_pages.py --check        # exit 1 if a ring page is out of date with rings.json
python -I -B rings/make_pages.py                # rewrite the ring pages
python -I -B docs/img/src/make_all.py [name...] # regenerate figures (writes docs/img/*.svg)
python -I -B tools/thumbasm.py --help
```

### Build (needs the stock file; writes only `out/`)

```sh
python -I -B build.py r09 --stock <STOCK> [--name "My R09"]
python -I -B build.py r12 --stock <STOCK_R12> [--greeting [TEXT]]
python -I -B tools/build_h1.py <STOCK> --variant u1   # u1 image, needed for the 17th test_rxbound check
python -I -B tools/build_v1.py <STOCK> --tier1        # tier1 image, needed by test_build_v1 and test_v1_emu
python -I -B tools/fwbuild.py build <STOCK> -o out/test-images/RT09CR2_3.00.03_260929-mod1-deadbyte.bin --patch tools/patches/step1-deadbyte.patch   # needed by test_emu.py
```

Outputs:

| Image | Path |
|---|---|
| h1, 1.0, 1.1, named 1.1 | `out/test-images/RT09CR2_3.00.03_260929-{h1-security,v1.0,v1.1,v1.1-named}.bin` |
| tier1, u1 | `out/test-images/RT09CR2_3.00.03_260929-{v1.0-tier1,u1-rxbound}.bin` |
| r12h1 | `out/r12/r6/images/RT11CR_1.00.08_250514-r12h1-security.bin` |
| r12g2 | `out/r12/greet2/images/RT11CR_1.00.08_250514-r12g2-longpress.bin` |

`build.py` exits 1 if h1, 1.0, 1.1 or r12h1 differs from its published sha256. It prints each image's file sha256
and its in-flash sha256 (`file[0x50:]` with ctrl_flag bit 7 cleared).

### Tests (offline, firmware code only inside `emu.py`; build first)

```sh
python -I -B tools/test_v11_spo2.py --image out/test-images/RT09CR2_3.00.03_260929-v1.1.bin
python -I -B tools/test_v11_sleep.py --image out/test-images/RT09CR2_3.00.03_260929-v1.1.bin
python -I -B tools/test_build_v1.py <STOCK>
python -I -B tools/test_v1_emu.py [--v11]
python -I -B tools/test_hardening.py <STOCK>     # part (e) is wall-clock timed: run it alone
python -I -B tools/test_rxbound.py <STOCK>
python -I -B tools/test_branchcheck.py <STOCK>
python -I -B tools/test_emu.py <STOCK>
python -I -B tools/fwbuild.py test <STOCK>
python -I -B tools/pathcheck.py <STOCK> <PATCH...>
python -I -B tools/branchcheck.py <IMG> --vendor <STOCK>
```

Update rehearsals with no Bluetooth (fakes only):

```sh
python -I -B tools/fwupdate.py --image <IMG> --dry-run
python -I -B tools/fwupdate.py --image <IMG> --emu <STOCK>
python -I -B tools/r12update.py --image <IMG> --dry-run
python -I -B tools/r12update.py --image <IMG> --emu <STOCK_R12>     # --emu takes only the stock R12 file
python -I -B tools/ringread.py --phase A --emu <FW> --label test --fw <FW>
python -I -B tools/r12read.py --phase A --fw <STOCK_R12> --dry-run
```

Last full run (2026-12-21, Windows 11, Python 3.14, in a copy of the repo; `pathcheck.py` and `branchcheck.py` ran
inside the suites, not on their own):

| Command | Result |
|---|---|
| `build.py r09`, `build.py r12` | every published sha256 matched |
| `test_hardening.py` | 75 passed, 0 failed (about 90 s) |
| `test_rxbound.py` | 16 passed, 0 failed; 17 when the u1 file is on disk |
| `test_branchcheck.py` | 29 passed, 0 failed |
| `test_emu.py` | 36 passed, 0 failed (needs mod1, see Build) |
| `test_build_v1.py` | 107 passed, 0 failed |
| `test_v1_emu.py` | PASS in about 20 min (tier1 fails 2 Tier 2 tests by design) |
| `test_v11_spo2.py`, `test_v11_sleep.py` | PASS (spo2 about 150 s) |
| `fwbuild.py test` | PASS |
| `fwupdate.py` and `r12update.py` `--dry-run` and `--emu` | exit 0 |
| `ringread.py --emu` phase A | "the ring runs exactly the analysed image" |
| `r12read.py --dry-run` | exit 0 |
| `rings/make_pages.py --check` | exit 0 |

Inputs and outputs of the tests:

- The builders and tests need the stock file or built images in `out/`. A missing input stops them with an error; no
  test skips itself.
- Two fall back: `test_hardening.py` and `test_rxbound.py` use an in-memory build when their image is not on disk.
- `ringread.py --emu` writes its dump to `out/ring-dumps/<label>/`.
- The R12 has no emulator tests of r12h1 or r12g2 in this repo; its checks are the builder checks,
  `r12update.py --emu` and the installs (`docs/ring-install-record.md`).

### Bluetooth: real rings (do not run as an agent unless the ring's owner asks for that exact run)

Follow `docs/build-and-install.md` sections 6 and 7 (R09) or section 8 (R12) in order.

- Before an install, ask the owner to confirm that the ring is charged and on its charger, and that Bluetooth is off
  on the phone. Installs with a weak battery were not tried (`docs/ring-install-record.md`).
- Run the installer with `--dry-run` first.
- Allow at least 15 minutes for an install and 25 for a phase A read-back. Never kill a run that is in progress.
- If an install stops, report its message and ask the owner before you try again.
- Ask the owner to approve the phase A read-back together with the install, and run it after every install. A match is
  `RESULT: the ring runs exactly the analysed image` (R09) or exit 19 (R12; exit 0 for the stock file). Until it
  matches, say that the install is not confirmed.

```sh
python -I -B tools/r09_find.py [--name "My R09"] [--not-address AA:BB:CC:DD:EE:01]
python -I -B tools/fwupdate.py --image <IMG> --address AA:BB:CC:DD:EE:FF --expect-sha <12+ hex> [--from-302]
python -I -B tools/ringread.py --phase A --address AA:BB:CC:DD:EE:FF --fw <IMG> --any-version
python -I -B tools/r12update.py --image <IMG> --address AA:BB:CC:DD:EE:FF --expect-name "COLMI R12_EEFF" --expect-sha <12+ hex> --confirm "<note>" [--not-address ...] [--restart-stale]
python -I -B tools/r12read.py --phase A --fw <IMG> --allow-non-stock-file --address AA:BB:CC:DD:EE:FF --expect-name "COLMI R12_EEFF" --confirm "<note>"
```

### Exit codes

No exit code proves an install. Only a phase A read-back does.

| Tool | Codes | Source |
|---|---|---|
| `build.py` | 0 ok, 1 a step failed or a published image differs | `build.py` `main`, `run` |
| `fwupdate.py` | 0 dry run done, or `05` sent with no stop (real run or `--emu`; NOT proof of install); 1 refused (`REFUSED: ...`) or stopped (`STOPPED: ...`); 2 bad args | `tools/fwupdate.py` `main`, `parse` |
| `ringread.py` | 0 is NOT a match: a run that reads exits 0 whatever it found, including `RESULT: DIFFERENT from the analysed image ...` and `STOPPED: ...`. Read the `RESULT:` line (phase A), or `matches_vendor_file` in the run's `manifest.json`. 1 refused with a message (phase A without `--fw`, phase C3 without `--rom-end`, an output folder under a `firmware` directory, or a ring whose firmware string lacks `3.00.03_260929` when `--any-version` is not given); 2 bad args | `tools/ringread.py` `main`, `run`, `parse` |
| `r09_find.py` | 0 one candidate, 2 none, 3 more than one, 5 scan failed | tool docstring |
| `r12read.py` | 0 phase A equals stock, 19 equals a non-stock file, 17 differs, 2 bad args, 10 refused before contact, 11 stopped after connecting, 12 scan failed, 13 connect failed, 14 identity gate refused, 15 record not written, 16 watchdog, 18 file refused, 20 interrupted | tool docstring |
| `r12update.py` | 0 dry run done or `05` sent and ring disconnected (NOT proof of install), 2 bad args, 10-18 as r12read (17 = MTU refused, 18 = image refused), 20 interrupted, 21 ring mid-update, 22 `05` refused, 23 no disconnect within 10 s | tool docstring |
| `rings/make_pages.py --check` | 0 pages up to date, 1 a page is out of date with `rings.json` | tool docstring |
| `pathcheck.py` | 0 no patch byte on the boot or update path apart from `KNOWN`, 1 any other direct hit | tool docstring |
| `branchcheck.py`, `r12branchcheck.py` | 0 no check D or check V problem in any image (last line `RESULT: PASS`), 1 a problem or an image that cannot be parsed (`RESULT: FAIL`) | tool docstring; `main` |

## 4. Invariants and hard rules

| Rule | Source |
|---|---|
| An agent does not run a command that contacts a real ring (the real-ring modes in the section 2 Bluetooth tools table) unless the ring's owner asks for that exact run | section 3 "Bluetooth: real rings" |
| Firmware code runs only inside `tools/emu.py`. Never execute, load as a library or open firmware with anything that runs its code | "Safety rules for the tools" rule 1 (README, `docs/build-and-install.md`); `tools/emu.py` docstring |
| The R09 emulator wrapper admits only the stock file, h1 (`4d8cf779...`) and the builds in `readme_builds()`. A new build is refused until deliberately added there | `tools/v1emu_ring.py` `readme_builds`, `checked_image` |
| R12 fakes execute only the stock R12 bytes (`3223c2a3...`); images sent to them are data, instruction fetches outside vendor code are refused | `tools/fakering_r12_emu.py`, `tools/fakering_r12_ota.py` docstrings |
| Builders read the stock file and write only to `out/`. Never write into `data/` or a firmware folder | "Safety rules for the tools" rule 2; `tools/fwbuild.py` (refuses `data/firmware`); `tools/thumbasm.py`; every `build_*.py` docstring |
| Only `fwupdate.py` and `r12update.py` write firmware, only with `--expect-sha` (12+ hex digits). They send only DE5B `07`, `02`, `03`, `04`, `05`, through one write function | "Safety rules for the tools" rule 3; `tools/fwupdate.py` docstring (`Updater._send_frame`) |
| `ringread.py` sends only `c0`, plus `69 0e d0 d1` in phase E; peripheral and system-register space always refused. `r12read.py` sends only `c0` (`Link.send_c0`) | `tools/ringread.py`, `tools/r12read.py` docstrings |
| Images are for `RT09CR2_V3.0` (R09) and `RT11CR_V1.0` (R12) only. Never install on another board, including R09 `RT09_V3.1` | README "Firmware for every Colmi ring" caution; `rings/README.md` "How to help" §3 |
| Install only the stock file or an image from a `build.py` run that exited 0. Never tier1, mod1, mod2 or a changed image: the installers do not check for a published sha256 | section 1 "Hard stops for agents"; `build.py` `PUBLISHED`; `tools/fwupdate.py` `preflight` |
| R09 installer accepts DIS firmware `RT09CR2_3.00.03_260929`, `RT09CR2_3.00.03_RL1.xx`, or `RT09CR2_3.00.02_260916` only with `--from-302`; MTU 185-255; refuses a ring not idle at `07` | `tools/fwupdate.py` docstring |
| R12 installer accepts only hardware `RT11CR_V1.0` and firmware `RT11CR_1.00.08_250514`, refuses images containing `RT09`, stops if an unlisted R09-like device is advertising | `docs/build-and-install.md` "What the installers check before they write"; `tools/r12update.py` docstring |
| Hooks into appended code are `#hook` directives. Only `build_h1.py` (and the R12 builders) turn them into BLs. Never hand-write a BL to appended code in a patch file | `docs/17-hardening.md` §2; `tools/branchcheck.py` docstring |
| No patch byte on the boot or update path unless `pathcheck.py` has a reviewed `KNOWN` entry for it | `tools/pathcheck.py` docstring; `docs/17-hardening.md` §5.2 |
| The app image must end below 0x84a000 (FTL start); the ROM refuses a longer app | `docs/15-system-images.md` §1.1; `tools/build_v11.py` checks |
| Every patch line states the old bytes; a builder stops if any differs. Two builds must be byte-identical | `docs/how-it-was-checked.md` §2; builder docstrings |
| Published images are reproducible. Changing a patch that feeds h1, 1.0, 1.1 or r12h1 changes its sha256 and `build.py` will report it: that needs a new version, CHANGELOG entry and new published value | `build.py` `PUBLISHED`; `CHANGELOG.md` |
| `tools/ref/p2_dispatch_trace.txt` bytes are pinned (`TRACE_SHA`); never reformat or change its line endings | `.gitattributes`; `tools/build_r12fix.py` |
| Read-backs and R12 update records go to `out/ring-dumps/` and are private (addresses, health data, pairing keys). Never copy them into docs | `docs/build-and-install.md` "Keep the read-backs private"; `tools/r12read.py` docstring |
| No real Bluetooth addresses, personal names, emails or user paths in docs or figures; use `AA:BB:CC:DD:EE:FF` style fakes | `docs/img/src/STYLE.md` rule 10 |
| Claims in docs carry a label: confirmed, likely or inferred (doc 20 and rev2-sites also use [V], [R], [I]). Keep labels when editing | `docs/README.md`; `docs/20-r09-1.0-changes.md` "Labels" |
| 1.x design rule: refuse nothing new, switch nothing off; every invented value becomes "no value" (0 in history, status 03 live); every session ends by itself | `docs/20-r09-1.0-changes.md` §1 |
| Ring pages are generated: edit `rings/rings.json`, then run `rings/make_pages.py` | `rings/make_pages.py` docstring |
| Figures are generated: edit `docs/img/src/fig_*.py` and follow `STYLE.md` (no em or en dashes, no external resources, text never below 12 px) | `docs/img/src/STYLE.md` |

## 5. Key facts and constants

### Bluetooth

| Item | Value | Source |
|---|---|---|
| 6E40 command channel | service `6e40fff0`, write `6E400002`, notify `6E400003` | `docs/02-cmd-6e40.md` §1, `tools/r12read.py` |
| 6E40 frame | 16 bytes; `[0]` opcode; `[15]` = sum of `[0..14]` & 0xFF; error reply sets bit 7 of the opcode; unknown opcode -> `{op\|0x80, 0xEE, ...}`; the ring never checks the incoming checksum | `docs/02-cmd-6e40.md` §1-2 |
| DE5B bulk channel | service `de5bf728-...`, write `de5bf72a`, notify `de5bf729` | `docs/03-bulk-de5b.md` §1 |
| DE5B frame | `BC`, cmd, len u16 LE (request max 0x504), CRC-16/MODBUS of payload u16 LE, payload. CRC init 0xFFFF, poly 0xA001 reflected, no final XOR | `docs/03-bulk-de5b.md` §2.1 |
| DE5B writes | length truncated to 8 bits by the firmware; tools write pieces of at most 180 bytes | `docs/07-ble.md` §5.2; `tools/fwupdate.py` |
| DE5B update commands | `01` start, `02` init (9 bytes), `03` data, `04` check, `05` finish (reboots), `07` status `[00][state][written LE32]` | `docs/03-bulk-de5b.md` §3, `docs/07-ble.md` §11 |
| `c0` read request | 16 bytes: `c0`, address BE bytes 1-4, length BE bytes 5-8 (1-512), six zero bytes, checksum | `tools/r12read.py` docstring; same on R12, `docs/19-r12-audit.md` §5.3 |
| DIS | Hardware Revision 0x2A27; R09 default `RT09CR2_V3.0`; firmware built from three parts, each replaceable by a stored `5a` field | `docs/07-ble.md` §5.3; `docs/19-r12-audit.md` §5.6 |
| Advertised names | stock R09 `COLMI Ring 2` or `R09_XXXX`; R12 `COLMI R12_XXXX` (last two address bytes); named builds use their own name | `tools/r09_find.py`; `tools/r12update.py` docstring |
| Connections | the R09 accepts one connection at a time; unknown for the R12 | README "The ring has no access control"; `docs/17-hardening.md` §1 |

Full opcode references: 6E40 in `docs/02-cmd-6e40.md` §5, DE5B in `docs/03-bulk-de5b.md` §3-4, R12 differences in
`docs/19-r12-audit.md` §5.2.

### Gated commands (h1, r12h1)

| Group | Commands | Source |
|---|---|---|
| 6E40 debug | `bf` (8-byte memory write), `cd`, `ce`, `0c`, `0d`, `fe`, `c7`, `18 01` | `docs/17-hardening.md` §2 |
| `c0` reads (R09) | allowed only in 7 windows: 0x826000-0x84a000, 0x84e000-0x872000, and RAM 0x208550-0x208560, 0x20c118-0x20c12c, 0x20c39c-0x20c3f8, 0x20c528-0x20c584, 0x20dc5c-0x20df20; else `c0 ee` | `tools/h1_c0_guard.s` |
| `c0` reads (R12) | app slot 0x826000-0x84a000 only | `CHANGELOG.md` r12h1 |
| DE5B | raw flash `60`-`63`, touch panel `30`-`34`, `5b` | `docs/17-hardening.md` §2 |
| Destructive (refused) | `9c`, `81`, `c6 6c`, `a1 01/06/07`, `18 02/12/22/32`, DE5B `5a 02/04` | `docs/17-hardening.md` §2 |
| Receive bound | each fragment stores at most `min(declared, 0x504)`; update chunk refused unless `written + bytes <= 0x24000` | `docs/17-hardening.md` §2 |
| Still open | unsigned updates; `08 00` reboot, `08 01` power off, `ff 66 66` factory reset | `docs/17-hardening.md` §1 |

### Image file format (`tools/fwbuild.py`, `docs/07-ble.md` §11.1)

| File offset | Content |
|---|---|
| 0x000 | 0x50-byte QRing wrapper: magic bytes `E5 C3 BD 81`, body_len, body_len copy, sum32(body), firmware string[32], hardware string[32] |
| 0x050 | Realtek image header, 0x400 bytes (flash 0x826000): ctrl_flag 0x0981 (bit 7 `not_ready`), image_id 0x2793, exe_base 0x826400, digest at header +0x174 |
| 0x450 | payload (flash 0x826400) |

- Digest (header +0x174): SHA-256 over header[0x0c:0x174] + header[0x194:0x2f0] + header[0x3f0:0x400] + payload.
  Builders recompute it.
- The ROM clears `not_ready` on accept, so the in-flash image differs from the file in that bit
  (`docs/ring-install-record.md`).
- Patch line format: `<flash address | @file offset> <old hex> -> <new hex>`; `#` starts a comment; old and new have
  equal non-zero length; header bytes need `--allow-header` (`tools/fwbuild.py` `parse_patch_file`).

### R09 flash map (512 KB, 0x800000-0x87ffff; `docs/15-system-images.md` §1)

| Range | What |
|---|---|
| 0x800000-0x800fff | system config, write-protected |
| 0x801000-0x801fff | OEM config |
| 0x802000-0x802fff | OTA header |
| 0x803000-0x80cfff | ROM patch |
| 0x80d000-0x80dfff | boot stub |
| 0x80e000-0x825fff | Bluetooth upper stack |
| 0x826000-0x849fff | app slot (stock app ends 0x847e0b; h1 ends 0x847f1f) |
| 0x84a000-0x84dfff | FTL: settings, pairing keys. Never touch |
| 0x84e000-0x871fff | OTA temp bank (144 KB); bootloader copies, does not swap |
| 0x872000-0x87dfff | history: workouts, activity, sleep, SpO2, HR, stress, HRV, temperature |
| 0x87a000-0x87afff, 0x87e000-0x87ffff | free for data |

The R12 uses the same OEM layout: app slot 0x826000/0x24000, FTL 0x84a000/0x4000, temp bank 0x84e000/0x24000
(`docs/19-r12-audit.md` §7 Q2). Its stock image ends at 0x848783.

### Known files (sha256)

| File | sha256 | Size | Source |
|---|---|---|---|
| stock R09 `RT09CR2_3.00.03_260929.bin` | `eb1641f23b2987a2f0ef8c4aaa1eafaac1098f3186cc9972bdc14a40f83d573d` | 138,844 | `build.py` |
| stock R12 `RT11CR_1.00.08_250514.bin` | `3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28` | 141,268 | `build.py`; `docs/19-r12-audit.md` §1 |
| u1 | `d91c09d0875dd0fe6fd19a37c771a20a3998ba6e405a47839e1c5dd0736156f6` | 138,952 | `docs/17-hardening.md` §1 |
| h1 | `4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada` | 139,120 | `build.py` |
| 1.0 (full) | `12e265b220c1a8adb86c6eccbd74d73ec51f92fe4d4c96e978aeb903a5c58ba1` | 139,200 | `build.py` |
| 1.0 tier1 (tests only) | `c674b7abc39a1a9cb5728f43f8cfb9132be68db09cf365ca33f0d998677803ec` | 139,200 | `tools/v1emu_ring.py` |
| 1.1 | `8d17482d3e3c58beabff2eaddde74ad98c6e4d7ef1fe893ae13e3622297a8f7f` | 139,200 | `build.py` |
| r12h1 | `a9d505d7d56f57cedab2d68421ef1c4208a85f7b0294cbd6418b5f2c274144e2` | 141,496 | `build.py` |
| r12g2, greeting `HELLO` | `645edac22c60ca365b636d02bf4571a3d08674a5459416d35a54761f862f1f57` | 141,740 | `docs/build-and-install.md` §4; `CHANGELOG.md` (prefix) |
| named 1.1, other greetings | no published value; each name or text gives its own sha256 | | `docs/build-and-install.md` §4 |

### DIS firmware strings

| Firmware on the ring | DIS firmware string |
|---|---|
| stock R09; h1 and u1 (they keep the stock string) | `RT09CR2_3.00.03_260929` |
| 1.0 | `RT09CR2_3.00.03_RL1.00` |
| 1.1 and named 1.1 | `RT09CR2_3.00.03_RL1.10` |
| older factory R09 | `RT09CR2_3.00.02_260916` |
| R12 stock and R12 builds | `RT11CR_1.00.08_250514` |

The wrapper firmware string of 1.x files stays `RT09CR2_3.00.03_260929` (`fwupdate.py --dry-run` output).

### Ring models

| Item | Value |
|---|---|
| Data file | `rings/rings.json`: 12 models, 17 boards |
| Top-level keys | `about`, `checked`, `confidence_words`, `states`, `mod_strength`, `steps`, `models`, `unassigned_hardware`, `lookalikes` |
| Per model | `boards[]`, each with `hardware`, `chip`, `chip_confidence`, `checklist`, `firmware_strings`, `others_public_mods`, `sources`, `this_repo` |
| The 10 steps (number, id) | 1 `hw`, 2 `stock`, 3 `mapped`, 4 `invented`, 5 `security`, 6 `hardened`, 7 `honest`, 8 `emulator`, 9 `ring`, 10 `build` |
| Step states | `done`, `partial`, `todo`, `n/a` |
| Supported boards | R09 `RT09CR2_V3.0` (done), R12 `RT11CR_V1.0` (partial) |
| Name trap | the retail Ring 2 (`RT12CR2_V1.0`) is a different ring from the R09's advertised name `COLMI Ring 2` |

### Stock behaviour the patches change (R09)

- 48 `rand()` call sites (0x8267cc) feed invented HR, SpO2, HRV, stress, skin temperature and sleep stages
  (`tools/ref/rev2-sites.md` §2; `docs/04-storage.md` §6.1).
- SpO2 curve `150 + 59.6 R + 14 R^2` has a sign error; 1.1 uses `150 - 59.6 R + 14 R^2`, no value for R >= 2.0, stored
  only if 70-100 after at least 14 smoother updates (`docs/r09-1.1-spo2-fix.md`).
- Sleep record: segment count at record +0x13, bounded to 40 in 1.1 (`docs/r09-1.1-sleep-hr-fixes.md`).
- Built-in UTC+8 offset (`docs/04-storage.md` §8.3).

## 6. Doc index

| File | Answers |
|---|---|
| `docs/README.md` | which doc to read for which question (human index) |
| `docs/build-and-install.md` | every build, install, verify and restore step and option; what each installer checks; safety rules; repo layout |
| `docs/how-it-was-checked.md` | static analysis, builder checks, emulator test numbers, read-backs, brick risk per image |
| `docs/01-boot-os.md` | boot sequence, vector table, overlays, RAM layout, tasks (`app`, `hub`, `qc_app`), timers, power states, watchdog |
| `docs/02-cmd-6e40.md` | every 6E40 opcode, framing, queues and loss, settings block, `69` and `1e` state machines, value substitution |
| `docs/03-bulk-de5b.md` | DE5B framing, command map, history formats (sleep, activity, temperature, SpO2, workouts), OTA, raw flash |
| `docs/04-storage.md` | flash map detail, day-record ring, history records, FTL structures, measurement scheduler, substituted values, time, wipe paths |
| `docs/05-hr-spo2.md` | HR module, VC30F sensor driver, HR/HRV/SpO2 algorithms, synthetic BP and blood sugar, `69`/`1e`/`a1`/`c5` front ends |
| `docs/06-accel.md` | accelerometer (LIS2DW12 path), steps, activity, sleep detection and random stages, gestures |
| `docs/07-ble.md` | GAP, advertising and name modes, GATT services, DIS, flow control, connection parameters, pairing, OTA end to end, image format |
| `docs/08-power.md` | battery ADC and percent, charger state machine, power off/reboot, LEDs, skin temperature, DLPS |
| `docs/10-peripheral-drivers.md` | pads, wake pins, I2C0, clocks, RTC registers, DFU helpers |
| `docs/11-app-residue.md` | calendar math, name formatting, module hook stubs, dead chip 'H' code, touch/HID residue |
| `docs/12-libraries.md` | minilzo, printf, soft-float, ROM veneers, reclaimable flash |
| `docs/13-verification.md` | checks of high-impact open questions: OTA activation (copy, not swap), destructive paths, app correctness, symbol de-confliction |
| `docs/15-system-images.md` | every byte of flash, Bluetooth stack image, ROM patch, boot stub, config sectors, recovery (UART MP mode, SWD) |
| `docs/16-security.md` | what an unpaired nearby device can do, ranked; fixed AES key; user mitigations; planned fixes |
| `docs/17-hardening.md` | h1 design, contents, new findings, tests and counts, update-path review, open issues, later work (H1b, H2) |
| `docs/18-prior-work.md` | outside projects, whether R09 custom firmware existed before, mods on other rings, brick record, security overlap |
| `docs/19-r12-audit.md` | R12 file, memory map, R09->R12 function map, command differences, `c0`, update path, security review incl. the `5a 02` identity-field overflow |
| `docs/20-r09-1.0-changes.md` | 1.0 change list: edit inventory, tiers, failure reporting, battery model, build and test plan |
| `docs/r09-1.1-spo2-fix.md` | SpO2 sign error cause and fix, HRV/stress wait, tests |
| `docs/r09-1.1-sleep-hr-fixes.md` | B-002 sleep bound, B-001 sensor-fault HR, B-008 HR 30-39 |
| `docs/ring-install-record.md` | every install on a real ring with read-back result and in-flash sha256 prefix |
| `docs/img/src/STYLE.md` | rules for figures |
| `rings/README.md` | per-hardware-string list, the 10 steps, how to report a ring, look-alikes, confidence words |
| `tools/ref/rev2-sites.md` | 1.0 site tables, `rand()` callers, battery model arithmetic, residuals |

## 7. Glossary

| Term | Meaning |
|---|---|
| 6E40 / DE5B | the ring's command channel (16-byte frames) and bulk channel (history and updates) |
| DIS | Device Information service; reports hardware and firmware strings |
| app image / app slot | the main firmware at 0x826000; the only part an update replaces |
| temp bank | 0x84e000-0x871fff, where an update is staged before the bootloader copies it |
| FTL | the ROM's flash record store (settings, pairing keys) at 0x84a000 |
| `not_ready` | ctrl_flag bit 7; set in files, cleared by the ROM on accept |
| in-flash sha256 | sha256 of `file[0x50:]` with `not_ready` cleared; what a read-back compares |
| phase A-E | `ringread.py` read sets: A app image, B flash outside it, C1-C3 ROM, D RAM, E timed SpO2 capture |
| u1, r12u1 | receive-bound fix alone; the first security images |
| h1, r12h1 | hardening images (gates, `c0` allow-list, receive bound, destructive commands refused) |
| 1.0, 1.1, 1.x | R09 honest-data images on h1; 1.x means both |
| full, tier1 | 1.0 profiles: full = Tier 1 + T2-2 + T2-3 (published); tier1 = Tier 1 only (tests) |
| named 1.1 | 1.1 advertising a custom name |
| r12g1, r12g2 | R12 greeting images: first tap (superseded), long press (current) |
| mod1, mod2 | early test-ladder images: one dead byte, a version mark |
| RL1.xx | version tag in the DIS firmware string of 1.x builds |
| T1-n, T2-n, R2-n | 1.0 items: plan version 1 Tier 1/Tier 2, revision 2 (`docs/20-r09-1.0-changes.md`) |
| B-nnn | backlog item ids used in 1.1 notes |
| H1a, H1b, H2 | destructive-command removal (in h1); key for `08`/`ff` (designed, not built); signed updates (designed, not built) |
| class A-D | code classes by brick risk; B time-gated, C runs only on a phone command, D measurement (`docs/r09-1.1-sleep-hr-fixes.md`); A covers the boot path and the stage-1 dispatcher (as used in `docs/20-r09-1.0-changes.md`; the defining text is not published) |
| fill, pick, substitution | a made-up value stored in place of a failed measurement; picks are the SpO2 library's fixed stand-ins |
| tick | one second of an automatic measurement run |
| stage 1 / stage 2 | 6E40 dispatch in the Bluetooth callback / later in the `qc_app` task |
| `#hook`, blob | patch directive for a BL into appended code; the appended assembled code |
| check D / check V | branchcheck: dangling BL past image end / every changed branch against the vendor image |
| `KNOWN` | reviewed exceptions in `pathcheck.py` |
| confirmed / likely / inferred | doc claim labels; [V] checked, [R] from an unpublished reader report, [I] inferred |
| stock | the vendor file or the vendor firmware running on a ring |

## 8. Known limits and open questions (as the repo states them)

- Updates are unsigned; reboot, power-off and factory reset work for anyone nearby while the phone is not connected
  (`docs/17-hardening.md` §1).
- Live HR, SpO2 and PPG RAM stays readable through `c0` on the R09 because phase E needs it (`docs/17-hardening.md` §1).
- A ring that already holds an over-long identity field stays exposed; no image caps the later copies; r12h1 has no
  cap (`docs/17-hardening.md` §9, `docs/19-r12-audit.md` §9.2).
- HRV, stress and beat interval come from HR alone; BP and blood sugar are formulas (`docs/20-r09-1.0-changes.md` §0).
- 1.1 SpO2 calibration not validated; which channel is red is inferred (`docs/r09-1.1-spo2-fix.md`).
- Emulator tests cannot show boot, watchdog, real flash, Bluetooth timing, races or accuracy
  (`docs/20-r09-1.0-changes.md` §6.2). 6E40 `01` stops in emulation at a ROM RAM vector (`docs/17-hardening.md` §9).
- `branchcheck.py` hard-codes the 3.00.03 RAM-copied block 0x846fb0-0x847e0b; `fwbuild.py build` still accepts a
  hand-built hook without its blob (`fwupdate.py` refuses it) (`docs/17-hardening.md` §9).
- No wired recovery for the R09: the P0_3 (UART MP mode) and P1_0/P1_1 (likely SWD) pads are not located
  (`docs/15-system-images.md` §6). The R12 serial-port pads are untried as recovery (`docs/19-r12-audit.md` §0, §7 Q4-Q5).
- R12 open questions: what uses 0x87e000 and 0x87d000; HR sensor without interrupt; meaning of some stage-2 frames;
  whether P1_0/P1_1 are debug pads (`docs/19-r12-audit.md` §7).
- Per-doc lists: the "Open questions" (or "Open points") sections of docs 01, 02, 04, 06, 08, 11, 12, 15, 16, 19.
- No long-term record of battery, sleep or SpO2 on 1.1; weak-battery installs untried
  (`docs/ring-install-record.md`).

## 9. Changing things safely

Before any change: build both rings and confirm the published hashes. After it, run the tests for the area you
touched. A change to a published image's inputs must produce a new version, not a silent new hash.

| Area changed | Run |
|---|---|
| `tools/fwbuild.py`, `tools/thumbasm.py`, `tools/fwlib.py` | `fwbuild.py test`, `build.py r09` and `r12` (hashes must match), every suite below |
| h1 parts: `tools/patches/drafts/r4-*`, `h1-*`, `h1_*.s`, `build_h1.py` | `test_hardening.py` (alone), `test_rxbound.py`, `test_branchcheck.py`, `pathcheck.py`, `build.py r09` |
| 1.0: `tools/patches/v1*/`, `v1_cmd69_gate.s`, `build_v1.py`, doc 20 §2.0 table | `build_v1.py --tier1`, `test_build_v1.py`, `test_v1_emu.py`, `build.py r09` |
| 1.1: `tools/patches/v11/`, `build_v11.py`, `build_named.py` | `test_v11_spo2.py`, `test_v11_sleep.py`, `test_v1_emu.py --v11`, `build.py r09 --name X` |
| Unused drafts (`r1-*`, `r2-*`, `r6-*`, `r10-*`) | `test_emu.py` (needs mod1), `test_branchcheck.py` |
| `tools/emu.py`, `fakering_*.py`, `h1_de5b_emu.py`, `v1emu_ring.py` | every emulator suite; `fwupdate.py --emu`, `r12update.py --emu` |
| `tools/branchcheck.py`, `pathcheck.py`, `r12branchcheck.py` | `test_branchcheck.py`, `test_hardening.py`, both builds |
| R12: `tools/patches/r12-r6/`, `r12_*.s`, `build_r12*.py` | `build.py r12 --greeting` (r12h1 hash must match), `r12branchcheck.py IMG --vendor STOCK_R12`, `r12update.py --image IMG --emu STOCK_R12` |
| `tools/fwupdate.py`, `r12update.py`, `ringread.py`, `r12read.py` | their `--dry-run` and `--emu` modes; `test_hardening.py` (runs fwupdate preflight and ringread on fakes). Keep the single write function and its allow-list |
| `rings/rings.json` | `rings/make_pages.py`, then `--check` |
| `docs/img/src/` | `make_all.py`, then view each SVG on light and dark backgrounds (`STYLE.md` rule 14) |
| `docs/` text | keep labels (confirmed, likely, inferred), section numbers that other docs cite, and no private data |
| `README.md` headings | these are link targets from `rings/rings.json`, `rings/make_pages.py`, `docs/build-and-install.md`, `docs/how-it-was-checked.md` and `CONTRIBUTING.md`: "Should you install this?", "Supported hardware and firmware", "Quick start", "4. Build", "How it was done and how it was checked", "Safety rules for the tools", "License". The companion repo's README links to "Battery life". Keep their text, or change every link. The figure scripts in `docs/img/src/` cite README headings by name in their comments |
