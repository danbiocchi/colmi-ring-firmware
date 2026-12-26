# Changelog

**In plain words:** this is every firmware version in this repo, newest first. The R09 line is h1 (security
hardening), then 1.0 (no more invented health values), then 1.1 (fixes for SpO2, HRV, stress, sleep and heart rate).
The R12 line is r12h1 (the same hardening, ported to the R12), then r12g2 (adds a greeting on a long press).

Every firmware image here is built from the stock vendor file by a builder in tools/. The same inputs always give the
same bytes. Each sha256 is of the image file.

The updater is a program, not firmware. It has its own version numbers and its own entries, "Colmi Ring Updater", below.
Its versions 1.0.0 and 1.1.0 were used for tests on real rings and were not released.

## Colmi Ring Updater 1.2.0

- The program looks longer for your ring: up to a minute with Find my ring, and up to 3 minutes before it reads the ring
  and before it sends. 1.0.0 and 1.1.0 gave up after 24 seconds, and a computer can miss a healthy ring for that long.
  The search still ends once your ring is heard.
- Stop ends a search at once, also with Find my ring. Only the search right before sending has no Stop, like the rest
  of that step.
- A ring marked "Not mine" no longer ends the search. Once your ring is chosen, no other ring does. In 1.0.0 and 1.1.0
  any ring nearby made the program give up after the first 12 seconds.
- A ring marked "Not mine" stays hidden when its signal is weak. In 1.0.0 and 1.1.0 it could show up again and had to be
  marked a second time. Marks made by those versions still count. On a Mac such a ring can show up one last time: mark
  it again and it stays hidden.
- The check after the update keeps looking for its 3 minutes when it hears your ring only in part, or another ring next
  to it. In 1.0.0 and 1.1.0 it stopped at the first try.
- Command line: `r12read.py` and `ringcheck.py` read back a ring that has a custom name: give that name with
  `--expect-name`. `r12update.py` still takes only the original name, so a ring with a custom name is updated with the
  updater program.

## Colmi Ring Updater 1.1.0

- R12 with a custom name: the program now finds it, recognises its firmware, updates it and restores the original COLMI
  firmware. Version 1.0.0 took such a ring for an R09 and stopped before changing anything.
- R12: an optional ring name (1 to 19 characters) for r12h1 and r12g2, next to the greeting.
- A ring may have its own model number in its name ("Blue R12" on an R12). Names that look like another ring are still
  refused.
- `build.py r12 --name` and `tools/build_r12named.py` build the same images on the command line.

## Colmi Ring Updater 1.0.0 (a program for Windows 11, macOS and Linux)

The first version. It installs the firmware below without the command line ([guide](docs/updater.md)):
- It finds the ring and shows its model, hardware, firmware and battery.
- R09: installs 1.1 (with an optional ring name), h1, or the original COLMI firmware 3.00.03.
- R12: installs r12h1, r12g2 with your own greeting, or the original COLMI firmware 1.00.08.
- You need no stock file. It reads the firmware on the ring and proves it comes from COLMI's published file.
- It builds the new firmware on your computer. A published build must equal its published sha256. A build with your own
  ring name or greeting is made twice, and both must be identical.
- It sends the firmware, waits for the ring to restart, reads it back and compares every byte.
- If the end of an update was not checked, it installs nothing else on that ring until a check has found out what runs.
- It never uses the network, and its files contain no firmware.

It is not signed for Windows or notarized for macOS yet, so both show a warning the first time. The release notes say
which systems it has updated a real ring from.

## r12g2 (COLMI R12)

r12h1 plus a greeting on a long press of the tap pad (held about 2 s).
- A text scrolls across the 5-cell screen in 21 steps of 380 ms.
- Short taps behave as stock. A tap during the scroll ends it.
- The greeting is not shown on the call page, during a live measurement or while charging.
- The text is a build option: `--greeting`, 1-16 characters that a 7-segment cell can show, default `HELLO`.

sha256 `645edac2…` with the default text. Source: tools/r12_greet2.s. Builder: tools/build_r12greet2.py.

## r12h1 (COLMI R12)

Stock RT11CR_1.00.08_250514 plus the R09 h1 hardening, ported line by line:
- a receive bound on the update path;
- debug, raw-flash, touch-panel and `5b` commands gated;
- destructive commands refused;
- `c0` reads limited to the app slot 0x826000-0x84a000.

No identity-field cap yet (docs/19-r12-audit.md §9.2). sha256 `a9d505d7…`. Builder: tools/build_r12fix.py.

## 1.1 (R09, firmware string RT09CR2_3.00.03_RL1.10)

1.0 plus:
- SpO2: the sign of the library's calibration curve is fixed, so SpO2 comes from the signal. A ratio past the curve's
  turning point gives no value (docs/r09-1.1-spo2-fix.md).
- HRV and stress: the automatic runs wait long enough for the library's first value.
- Sleep: the segment count of the sleep record is bounded (the stock code could write past the record).
- HR: a failed sensor chip-ID probe clears the old heart rate. 30-39 bpm is kept instead of dropped
  (docs/r09-1.1-sleep-hr-fixes.md).
- Optional per-ring name (`build_named.py --name`).

sha256 `8d17482d…`. Builder: tools/build_v11.py.

## 1.0 (R09, firmware string RT09CR2_3.00.03_RL1.00)

h1 plus the data-honesty changes:
- every invented value (random fills for HR, SpO2, HRV, stress, skin temperature) is "no value";
- no random sleep stages;
- vendor SpO2 picks removed;
- random noise removed from BP and blood sugar;
- HR read from 30 s after the sensor starts;
- the `69` measurement command keeps every session closing what it opened.

Nothing is refused or switched off. Full list: docs/20-r09-1.0-changes.md. sha256 `12e265b2…`. Builder:
tools/build_v1.py.

## h1 (R09)

Stock RT09CR2_3.00.03_260929 plus hardening (6E40 and DE5B are the ring's two Bluetooth services that take commands;
see docs/02-cmd-6e40.md and docs/03-bulk-de5b.md):
- a bound on the DE5B receive buffer and on update writes (this closes a buffer overflow, reachable before pairing,
  that allowed arbitrary flash writes);
- 6E40 debug commands (`bf`, `cd`, `ce`, `0c`, `0d`, `fe`, `c7`, `18 01`) gated;
- DE5B raw flash (`60`-`63`), touch panel (`30`-`34`) and `5b` gated;
- destructive commands refused;
- `c0` reads limited to an allow-list.

sha256 `4d8cf779…`. Builder: tools/build_h1.py. Details: docs/17-hardening.md.
