# How it was done and how it was checked

**In plain words:** the work went in four steps. The vendor's files were read without running them, every change was
built by a script that checks each byte it touches, the patched code was run in an emulator, and each image was read
back from a real ring after it was installed. The [README](../README.md#how-it-was-done-and-how-it-was-checked) has
the short version and the figure.

u1, h1, 1.0 and 1.1 passed the emulator before they went onto a ring; r12h1 and r12g2 are not run in it. u1 (R09) and
r12u1 (R12) were the first security images: the receive-buffer fix alone.

## 1. Static analysis of the vendor update files

The R09 app image was disassembled and mapped subsystem by subsystem: boot, the two Bluetooth channels, storage,
sensors, power, the libraries and the other images in flash (docs 01-15). The R12 was audited by comparison: 1,389 of
the R09's 1,571 functions have an R12 address, 110 tiny ones are not verified and 72 have no confident match
([doc 19](19-r12-audit.md) §4). Three independent checkers re-derived its command reference
([doc 19](19-r12-audit.md)). Claims in the docs carry labels: confirmed, likely or inferred.

## 2. Patch builders with byte checks

Every change is a patch line with the old bytes it expects. A builder stops if any old byte differs, decodes every
changed instruction, checks every branch target, refuses branches into missing code, compares the update path with
the stock code, and builds twice to prove the bytes are identical. 1.0 is 103 lines on top of h1, each with the h1
bytes it expects ([doc 20](20-r09-1.0-changes.md) §2.0). After 1.0, no `rand()` result reaches a stored or sent value
at any of the 48 call sites.

## 3. Emulator tests

The real firmware code runs in Unicorn, inside a sandbox that maps all memory and answers every hardware call.

### The test numbers

- h1, `test_hardening.py`: 75 passed, 0 failed. 3,871 6E40 frames per image; 104 named `c0` cases plus 4,159 model
  pairs; 3,840 DE5B frames per image; an update round trip from stock to h1 and back.
- The receive-bound attacks (`test_rxbound.py`): 17 / 0, and 3,072 legitimate frames behave exactly as on stock.
- A stateful fuzz (300×25 6E40 and 150×20 DE5B frame sequences) found no secret read and no fault. Deliberately
  broken versions of the guard, the bound and the branch checker were all caught. Both were run with review scripts
  that are not in this repo ([doc 17](17-hardening.md) §5.1).
- The 1.1 sleep bound: 1,393 normal-night calls leave RAM byte-identical to 1.0. In 294 edge cases nothing is written
  outside the record; 1.0 overruns or faults in 131 of the same cases.
- The 1.1 SpO2 fix: on a synthetic pulse wave, h1 gives only picks, 1.0 only values above 100, and 1.1 values that
  follow the curve. In the end-to-end automatic runs every run closes its sensor user, and `rand` is never called.

**What these tests cannot show:** boot, watchdog, real flash, Bluetooth timing, races and accuracy
([doc 20](20-r09-1.0-changes.md) §6.2).

## 4. Read-back on the ring

A phase A read of the test R09's whole app image matched the vendor file apart from the `not_ready` bit, so the
analysis is of the code the ring really ran. Then test images and the u1 security image were installed, the vendor
image was restored through u1's own update code, and u1 was reinstalled; each install was read back and compared
([doc 18](18-prior-work.md) §2.1). h1 and 1.0 followed, then 1.1 as a named build, each read back byte for byte; all
three also took the next update through their own update code. On the R12, a phase A read showed the ring ran
exactly the analysed stock file, and its ROM and boot-time system images are byte-identical to the R09's; then r12h1
and r12g2 were installed, read back and proven able to take the next update the same way. Every step from u1 and
r12u1 on is in the [install record](ring-install-record.md).

**How long the images have run.** The first test R09 got h1 on 2026-12-15, 1.0 on 2026-12-18 and 1.1 (with a custom
name) on 2026-12-19, and runs 1.1. The second test R09 got 1.0 on 2026-12-19. The test R12 got r12h1 and r12g2 on
2026-12-15 and runs r12g2. 1.1 has run on one ring since 2026-12-19, and there is no long-term record of battery,
sleep or SpO2 on it yet.

## Brick risk, image by image

There is no wired recovery for the R09, and an image that faults at boot ends it. The byte checks, the emulated
updates and the installer's checks exist to make that unlikely; they cannot rule it out.

- h1 changes the update path (the receive bound), which is why that bound was first installed alone as u1, restored
  to stock and reinstalled.
- 1.0 adds no new code to the core paths (boot, Bluetooth receive and dispatch, update, flash helpers) apart from a
  few named exceptions, and its update code is byte-identical to h1's ([doc 20](20-r09-1.0-changes.md) §0).
- 1.1's sleep bound is in the sleep engine, which runs every minute, so a fault there would repeat every minute; the
  three sleep and HR items of 1.1 had no separate review and no mutation run
  ([r09-1.1-sleep-hr-fixes.md](r09-1.1-sleep-hr-fixes.md)).

Six bricked Colmi rings are reported publicly, and none is reported recovered ([doc 18](18-prior-work.md) §3). The two
with a known cause had stale hash fields, or new code that misbehaved at boot before any connection. This project
checks for both: the builders recompute the digest, an image can be rehearsed on an emulated ring before it is sent
(`--emu`), and h1's changed paths are checked in emulation. That lowers the risk; it does not remove it.
