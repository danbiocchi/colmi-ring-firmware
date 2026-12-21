# 19. R12 offline audit (RT11CR 1.00.08_250514)

**In plain words:** this is a check of the COLMI R12's stock firmware, done by comparing it with the R09 firmware
that docs 01-08 already took apart. The two are sibling builds for the same ROM, so most of what is known about the
R09 carries over. The R12 has the same security holes as the R09, and every R09 fix has a matching place in the R12
code. The review also found one new hole, present on both rings (§9.2). A bad firmware image should be treated as a
lost ring, because no working wired recovery is known (§3).

This is static analysis of the firmware file: nothing was executed for it, and no ring was contacted for it. The file
was later also run in the `emu.py` sandbox (the project's emulator, which runs firmware code on a PC) to test the R12
reader. The results here stay static unless a row says otherwise.

The audit works by comparison, the way docs 01-08 worked for the R09. Most results are "the same as the R09" or
"differs here". Every R12 address below was derived from the R12 file, not copied from the R09.

**Status.** Stage 1 is done, and every part of it is independently checked:
- the boot path, memory map and chip interface (§2, §3);
- the function-name map (§4);
- the command reference (§5). This was checked last, by three independent checkers. They made 24 corrections, none
  to an address or to a main conclusion. All are applied.

The security review (§9) is done and independently checked too.

What came after stage 1:
- The R12 reader (`r12read.py`) was built and reviewed offline.
- The R12 file ran in the emulator, and the unmodified reader passed its tests against the firmware's own code.
- The reader then read the test ring's app image: **the ring ran exactly this file** (only the `not_ready` bit
  differs). So everything in this audit is about the code on the test R12.
- The ring's flash, RAM and ROM were then read too: **the ROM and the boot-time system images are byte-identical to
  the R09's**.

Terms used in this doc:
- **Image:** the firmware code as it sits in flash. Here it is the part of the file after its 0x50-byte outer wrapper
  (§1).
- **ROM** or mask ROM: the chip's built-in boot code. It cannot be changed.
- **`not_ready` bit:** a flag in the image header (`ctrl_flag`). The file has it set; the ROM clears it when it
  accepts an image (§7 question 3).
- **6E40 and DE5B:** the ring's two Bluetooth services that the phone writes commands to, named by the start of their
  ids. FEE7 and Device Information are two more services.
- **DIS** (Device Information service): where the ring reports its hardware and firmware strings.
- **Dispatcher:** the code that routes each command byte to its handler.
- **u1 and h1:** two R09 images. u1 adds the bound on the DE5B receive buffer; h1 is the full R09 hardening
  ([doc 17](17-hardening.md)).
- **Phase A:** the first read-back of the test ring, which compared its app image with this file.

## 0. Short answer

| Question | Answer | Status |
|---|---|---|
| Is the file the vendor's firmware? | Yes. `RT11CR_1.00.08_250514.bin` is the vendor's own copy (not published) | confirmed |
| Does the ring run it? | Its version and its Bluetooth service tables match what the ring reported. Byte-for-byte proof came later from a read-back (phase A) | confirmed later (see the status above) |
| Same chip family as the R09? | The image is linked against the same ROM build: the same 80 ROM entry points, the same 182 ROM-API ids, the same ROM RAM addresses, the same SDK build | confirmed for the image; the chip itself is inferred |
| Same memory layout? | Same image base, same RAM code block, same vector layout, same flash constants. Addresses of the firmware's own code and data are shifted | confirmed |
| How much of the R09 knowledge carries over? | 1,452 of the R09's 1,570 named functions have an R12 counterpart. About 13.7 KB of R12 code has none | confirmed (map), see §4 for its error rate |
| Is there a read-back command (needed to verify an install)? | Yes: the R12 dispatcher routes command `c0` to a handler, and its streaming helper is instruction-identical to the R09's. The handler has the same request format, limits and reply framing (§5.3) | confirmed, independently checked |
| Same update path? | In the app image, yes: same staging address, limits, checks and handover to the ROM; only the hardware string differs (§5.5). What the ROM does with a staged image is not in the file | confirmed, independently checked |
| Same debug surface? | Yes: every item of the R09 hardening plan is present in the R12, most with identical code (§5.4) | confirmed, independently checked |
| Does the R12 need the same fixes? | Yes, in the same order: the receive bound first, then the command gates. Every patch line of the R09 fix has a matching place on the R12 (§9.1). One weakness is new, on both rings (§9.2) | confirmed, independently checked; effects inferred where marked |
| What is different in hardware? | A serial port and a wake line that the R09 does not have, on the two pads the R09 docs suspect are the debug pads. No temperature feature. No interrupt from the heart-rate sensor | confirmed (code); purpose inferred |

## 1. The file

- Name: `RT11CR_1.00.08_250514.bin`, 141,268 bytes.
- sha256: `3223c2a3…` (vendor's copy; not published).
- A public repository copy differs from it in one byte.
- The image part is file 0x50..end, which is flash 0x826000..0x848783. Every result below refers to it.

## 2. Boot path, memory map and chip interface

Source: the boot and ROM working notes (not published). An independent checker re-derived each item. Its corrections
are included here.

| Fact | R09 | R12 | Same? | Status |
|---|---|---|---|---|
| Image base / entry stub | 0x826000 / 0x826400 | the same; stub jumps to reset handler 0x826664 | same | confirmed |
| Start-up code 0x826400..0x826903 | - | the same instructions at the same addresses, apart from 11 call targets and 14 literal words (47 bytes differ). Not byte-for-byte: the emulator work showed these differences. The start-up copy reads the R12's own literals, so the emulator's start-up step is right for the R12 | same code, own addresses | confirmed |
| First differing function | - | 0x826904 (passes 0xa4 where the R09 passes 0x64); everything after it is shifted | - | confirmed |
| Initial stack pointer | 0x203800 | 0x203800 | same | confirmed |
| `.data` copy 1 (RAM code block) | 0x846fb0 → 0x207c00, 0x8b0 bytes | 0x8478e0 → 0x207c00, 0x8b0 bytes | same RAM address and size | confirmed |
| `.data` copy 2 | 0x847860 → 0x2084b0, 0x4e4 bytes | 0x848190 → 0x2084b0, 0x52c bytes | same RAM address, longer | confirmed |
| `.bss` | 0x208994, 0x5da8 bytes | 0x2089dc, 0x5bc4 bytes (ends 0x20e59f) | different | confirmed |
| BootOnce overlay | flash 0x847d44 → RAM 0x20e73c | flash 0x8486bc → RAM 0x20e5a0 (0xc8 bytes) | different address, same code | confirmed |
| Vector table | 0x846ec8 | 0x8477f8, 58 words, the same slots filled, no new interrupt | same layout | confirmed |
| `main` / app main | 0x82698c / 0x838b46 | 0x826988 / 0x838336 | same structure: ten calls in the same order | confirmed |
| Tasks | app, qc_app, hub | the same three, same stack sizes and priorities | same | confirmed |
| Code end / image end | 0x84524c / 0x847e0c | 0x845b54 / 0x848784 | - | confirmed |
| ROM entry points called | 80 | the same 80, none on one side only | same | confirmed |
| ROM-API ids (dispatcher 0x4926) | 182 call sites | the same 182 ids | same | confirmed |
| ROM RAM addresses used | 18 literals, 27 load/store addresses | the same sets | same | confirmed |
| Instruction set | ARMv6-M only | ARMv6-M only (45,908 16-bit and 3,875 32-bit instructions; no ARMv7-M forms) | same | confirmed |
| SDK markers | SDK 1.4.1, commit 0x1201a39e, build string of 17 March 2022 | identical | same | confirmed |
| Chip part number | not in the file | not in the file | - | unknown |

What this shows and what it does not:
- **Shown:** the R12 image is built for the same mask-ROM build and the same memory layout as the R09 image. A
  different chip family would not have 80 identical ROM entry addresses.
- **Not shown:** the ROM's bytes, the chip's part number, and the other flash images (boot stub, ROM patch,
  Bluetooth stack, configuration). Those are not in the file. A read-only ROM and flash read (R3) would settle them.
- "Cortex-M0 class" is a loose label for both rings. The BootOnce code reads the vector-table offset register, which
  a plain Cortex-M0 does not have (inferred).

### 2.1 Flash outside the image

The same flash constants appear in both images, with two differences:

| Address | R09 meaning (docs 04, 15) | R12 |
|---|---|---|
| 0x84e000 | update staging area (temp bank) | the R12 update writer uses the same literal (0x82e1de; erase and write paths at 0x82e206, 0x82e214). So the app stages updates at the same address. What the ROM and the configuration sector make of it is not in the file |
| 0x874000 .. 0x87c000 | history areas | the same descriptors |
| 0x87d000 | temperature history | **used by different code**: an hourly 2-byte record (writer 0x829d78). Do not carry the R09 meaning over |
| 0x87e000 | free | **new**: a history descriptor `{0x87e000, 0x1000, …}` at 0x846314, used by 0x834078..0x834266. It stores values 0x28..0xdc with a 16-bit time (role inferred, not determined) |

The FTL (flash translation layer, a managed storage area in flash) has different block sizes too:
- offset 0x200: 0xa4 on the R12, 0x64 on the R09;
- offset 0x400: 0x138 against 0x160.

The FTL address and the end of the app slot are in the configuration sector, not in the image. If the slot ends at
0x84a000 as on the R09, 6,268 bytes are free behind the R12 image. The staging address means that app slot plus FTL
end at or below 0x84e000 (inferred). §7 question 2 has the later answer from a flash dump.

## 3. Hardware the R12 firmware drives

| Item | R09 | R12 | Status |
|---|---|---|---|
| I2C bus, accelerometer interrupt, battery ADC, charger interrupt | pads 0x14/0x15, 0x16, 0x17, 0x20 | the same pads | confirmed |
| I2C device addresses | 0x33 (heart-rate sensor), 0x19/0x1f/0x20 (accelerometer variants), 0x07 (charger) | the same | confirmed |
| Heart-rate sensor interrupt (pad P4_1) | interrupt handler and wake hook | **none**: the interrupt slot is an empty function, no wake hook. How the firmware learns that data is ready is open (timer polling?) | confirmed / open |
| Serial port | none in the app | **new**: a UART at 0x40012000 on pads P1_0 and P4_1, sending 18-byte frames that start `55 aa` (init 0x83aa50, send 0x83ab1c). The 16 payload bytes are display content: digit codes for the time, steps, battery, heart rate and a daily counter (§9.3). Nothing is received. About 9,600 baud is inferred | code confirmed; a display as the receiver is inferred |
| Wake line | - | **new**: pad P1_1 is an input with interrupt and wake, with its own power-management module (the R12 registers five, the R09 four). Its interrupt reads the pin and starts a 250 ms timer that changes display pages or posts a notification (§9.3) | confirmed; a button or touch input is inferred |
| Temperature feature | present | the temperature functions are stubbed out (`temperature_get` returns 0) | confirmed |

The file does not name the parts at the other end of the serial port (UART) and the wake line. The content fits a
small display with one input (inferred).

**For recovery planning.** The R09 docs name P1_0 and P1_1 as the probable debug pads: SWD, the chip's wired debug
port (marked inferred there). The R12 application uses exactly those two pads. If they are the debug pads, wired
debug is unavailable while the R12 application runs (inferred).

[Doc 18](18-prior-work.md) §3 records two reports from others:
- one author's statement that serial recovery of a bricked R12 is not feasible (no test points);
- one attempt to attach wired debug through the epoxy, which cost the ring.

**Either way: treat a bad image as a lost ring.**

## 4. Function-name map (R09 → R12)

The tool is `tools/r12map.py` (tests: `r12map_test.py`, 53 checks). It decodes both images, masks address-dependent
operands and matches functions in rounds:
1. unique identical code;
2. then call and pointer slots;
3. then similarity inside a neighbour window.

**The current map is the second version.** Its CSV outputs are not published.

| Measure | Version 2 (current) | First run |
|---|---|---|
| R09 functions | 1,571 (1,570 named) | the same |
| Exact / propagated / fuzzy | 1,184 / 142 / 50 | 1,262 / 149 / 42 |
| Reviewed by hand | 13 with an address, 4 marked "no counterpart" | - |
| Tiny, not verified (4 tokens or fewer; candidates listed) | 110 | - |
| None | 68 | 118 |
| R09 functions with an R12 address | 1,389 | 1,453 |
| R12 function starts | 1,794 | 1,821 |
| R12 code with no R09 counterpart | about 194 function starts, 13.7 KB (first review's estimate) | 368 starts, 16.2 KB (overstated) |
| Self-check | the R09 against itself: 1,526 identical at their own address, 45 tiny not verified, none elsewhere. Against the patched u1 image: 1,524 and 45 | 1,571 of 1,571; 1,569 of 1,569 |

**What changed between the two versions.** All of these came from the first review:
- A bug in the handling of switch tables with an even number of cases dropped the instruction after the table. It
  cut both R12 command dispatchers into pieces. Fixed, with a regression test.
- Functions of 1 to 3 instructions look alike once addresses are masked. 7 such rows were wrong in the first run,
  all marked "exact". Version 2 accepts a tiny function only when its callers agree call site for call site.
  Otherwise it lists the function as "tiny-unverified" with its candidates. This costs 71 rows the first run had (5
  of them known right).
- Hand-verified corrections are applied last from `overrides.csv` and marked "reviewed".
- `ram_map.csv` now gives the address of the variable itself where it can (column `basis` starts with
  `effective`), not only the literal-pool anchor.

**How far to trust version 2.** These are the second checker's hand checks:
- `symbols.csv`: 0 wrong of 66 matched rows checked (46 tiny, 20 changed rows). In the first run: 0 wrong of 45 for
  functions longer than 4 instructions.
- `ram_map.csv`: use `r12_value` only where `basis` starts with `effective` (14 of 14 checked rows right). Rows with
  basis `anchor` and offsets marked `DIFFER` are unreliable (3 of 3 checked were wrong as addresses).
- Struct layouts changed in places, so every R09 global or field must be re-checked before a patch uses it.
- "Exact" means the same instructions after masking addresses, not the same behaviour. 8 exact pairs differ in a
  masked operand. For example, `dfu_prep_state_clear` calls ROM 0x3f914 in the R09 and 0x3f918 in the R12.
- "None" and "tiny-unverified" mean no confident match, not "absent".

**Known limits of version 2.** The second checker found these; they are not fixed yet:
- `stub_83ab38` and `stub_83ab3c` are recorded as "no counterpart". The honest label is "unresolved" (one of them
  may be R12 0x83add8).
- Three notes of the first review are not carried into `symbols.csv`:
  - `hr_feature_stub_ret0_a` → 0x829d72 is a real getter on the R12, not a stub;
  - the inferred candidates for `hr_process` and `vc_mode_init_hr`;
  - the ROM-call difference in `dfu_prep_state_clear`.
- Some rows stay "tiny-unverified" although an identical call sequence makes the counterpart plain (five stubs
  called from `modules_init`). These are gaps, not errors.
- The `PERIPH` class of `ram_map.csv` still contains halves of floating-point constants. It is not a list of
  peripheral addresses. No peripheral address differs between the images.

**What the R12 lacks or changed.** This comes from the unmatched R09 functions and the command comparison:
- the temperature feature is stubbed out (`temperature_get` returns 0);
- parts of the heart-rate sensor driver are rewritten (the interrupt path is gone, and several mode functions have no
  identical counterpart);
- a battery scale constant differs (1481.48 in the R09, 1616.16 in the R12; meaning inferred).

**What the R12 adds.** These are the largest functions without an R09 counterpart:
- a 1.4 KB function in the step counter (0x844544);
- a 0.9 KB function next to the accelerometer init (0x837260);
- the serial-port code (0x839922..0x83ab8c);
- gesture code around 0x837fde;
- code in the sleep engine (0x8451d0, 0x84542c).

## 5. Commands

Source: the command working notes (not published). Tool: `r12_cmdref.py`.

Review: three independent checkers re-derived the tables, the read-back command and the update path from the bytes
of both images. The check covered:
- all 256 values of each of the three dispatchers, on both images;
- every handler address;
- more than 80 table rows, by reading both handlers;
- the whole `c0` path;
- every update handler;
- every row of the hardening list.

One point is left open: how much the `a1` handler changed beyond the differences named.

### 5.1 Services and dispatchers

- The file's GATT tables (the lists of Bluetooth services and characteristics) are the ones the ring showed: Device
  Information, DE5B, 6E40 and FEE7, characteristic by characteristic.
- Two more tables are compiled in (A00A and the battery service), as on the R09.
- Both write characteristics have the same permission value as on the R09 (0x10).
- 6E40: write callback 0x82d7b6 → receive filter 0x82b96c → stage 1 at **0x82b592**. Queued commands run later in
  stage 2 at **0x82c2ee** (called from the task loop).
- DE5B: write callback 0x82d69e → receive 0x82df26 → completion 0x82de22 fills a mailbox. The task loop then calls
  the dispatcher at **0x82edb2**.

### 5.2 What differs from the R09 command set

| Service | R09 | R12 | Difference |
|---|---|---|---|
| 6E40 stage 1 | 82 values handled | 79 | `1e` (live heart-rate stream), `51` and `52` are gone; they get the unknown-command reply (`command + 0x80`, then `ee`), as any unknown value does on both rings |
| 6E40 stage 2 | the same 20 values are queued on both; 19 have a case | 20 have a case | `05` is new: `05 04` stores a small record (flags and two times of day), `05 03` reads it back. Its meaning is not in the file |
| DE5B | 38 values handled | 34 | `25` (temperature history), `2c`, `5f` and `7b` now get the default "status 0" reply. `28` has a real data source: it reads the new history area at 0x87e000 (§2.1), up to 30 entries of 3 bytes for a day |

Handlers whose behaviour changed (each confirmed by reading both handlers):

| Command | Change on the R12 |
|---|---|
| `01` (stage 1, capability) | different capability bytes (§5.6) |
| `01` (stage 2, set time) | no longer calls the settings save. The settings block grew from 0x64 to 0xa4 bytes |
| `0a` | no time-format field |
| `2c` | one stored byte gone |
| `3c` | different constant bitmap |
| `3b` | new mode 2, which stores one byte in the same record that `05` writes |
| `50` | also sends a `69 0c 01` frame |
| `69` / `6a` | no timed raw types 13 and 14; does not stop a running measurement before starting a new one |
| `77` | handler equal, but the step coefficients under it differ |
| `7a`, `7b` | three empty R09 hooks are real code; `7b` handles only sub-id 1 |
| `9c` | powers off; **no longer tests byte 1 and no longer wipes history** |
| `a1`, `c6 6c`, `ff 66 66` | the erase helpers changed: temperature erase is empty, the new history area is erased too |
| `fe` | one block of the R09 handler is gone |

Most other handlers are identical or differ only in layout (register choice, a shared exit, field offsets).

**For the phone app.** The R12:
- does not answer `1e`, `51` or `52`;
- has no temperature history;
- reports different capability bytes;
- answers `9c` with a plain power-off.

R12 support in the app needs these differences. This is outside the firmware work.

### 5.3 The read-back command `c0`

| Item | R09 | R12 | Same? |
|---|---|---|---|
| Path to the handler | write callback → filter → stage 1 | the same chain; the handler has exactly one caller | same |
| Conditions | frame of exactly 16 bytes; system state not "off" | the same | same |
| Reply only while connected | the send queue drops every frame unless the connection state is "connected" | the same (state byte 0x209e71 must be 2; added from the emulation) | same |
| Checks | no checksum check on the request, no check on the address | the same | same |
| Handler | 0x82a928 | 0x82a870 | same computation. The R12 has one extra unconditional jump over a block of constants (a literal pool of the code before it; nothing jumps into it) and one load moved |
| Request | address in bytes 1-4 (big-endian), length in bytes 5-8 | the same | same |
| Limits | length 0 means 16; above 512 is cut to 512 | the same | same |
| Reply | frames of 14 data bytes: `c0`, data, checksum; the last frame zero-padded; no address, no sequence number | the same | same |
| Sender, checksum, send queue and its drain | - | equal to the R09's apart from call targets and RAM addresses | same |

**So the R09's read-back protocol applies to the R12 unchanged.** An R12 reader must do these things differently
from `ringread.py`:
- check for the R12 version string, not the R09's;
- take the image end from the R12 file (last byte 0x848783). `ringread.py` falls back to the R09's end when no file
  is given, which would put a later read range inside the R12 image;
- use R12 RAM addresses for any RAM range (they are shifted, §4);
- expect this hash of the app as it sits in flash: sha256 `751316f5…`. That is the file's image part with the "not
  ready" bit cleared, recomputed by the checker. The file does not show that the R12's ROM clears this bit when it
  accepts an image, as the R09's does.

**`ringread.py` itself must never be pointed at the R12.**

### 5.4 The items of the R09 hardening plan

Every item of [doc 16](16-security.md) and [doc 17](17-hardening.md) is present in the R12, at these addresses.

| Item | R12 | Compared with the stock R09 |
|---|---|---|
| `bf` (memory write) | 0x82a83a | identical |
| `c0` (memory read) | 0x82a870 | same (§5.3) |
| `cd`, `0c`, `0d`, `81` | `cd` 0x82abe6, `0c` 0x82af00 | identical |
| `ce`, `c7`, `18` | `ce` 0x82aab2, `c7` 0x8328da | same handler; a helper differs only in layout |
| DE5B `60`-`63` (raw flash), `30`-`34`, `5b` | - | identical |
| DE5B receive path | write 0x82df26, completion 0x82de22 | identical, including the missing bound on the append: this is the function the u1 image patches on the R09 |
| `08` | - | handlers identical, helpers differ |
| `9c`, `a1`, `fe`, `c6`, `ff` | - | changed (§5.2); `ff` keeps the same `66 66 66` test |

The R09's u1 and h1 images hook the stock code in three places. The code around each of them is identical on the
R12:

| Hook | R09 | R12 |
|---|---|---|
| the `c0` case in stage 1 | 0x82bbe0 | 0x82b908 |
| the append in the DE5B receive function | 0x82e2de | 0x82dfb2 |
| the staging-address load in update command `03` | 0x82e51e | 0x82e1de |

On the R12 the update state block sits directly behind the DE5B receive buffer, as on the R09 (receive buffer
0x20a6e0..0x20abe3, update state from 0x20abe4). So the receive overrun would reach the update state at the same
offset. This is inferred from identical code and layout, not tested. The R12 needs the receive bound as much as the
R09 did. Whether the `18 01` stack overflow is reachable is also inferred from identical code.

The public R12 repository says its RAM-only loader uses "the stock 0xBF memory-write command" on this firmware
version. The file is consistent with that.

### 5.5 Update path in the app image

This is the same code as the R09's, re-derived from the R12 bytes:

| Step | R12 | Same as the R09? |
|---|---|---|
| `02` start | type must be 1 or 4; 10,240 ≤ size < 147,537 | same; one call to an empty hook is gone |
| `03` data | staging at 0x84e000; chunk at most 0x600 bytes; first chunk: wrapper magic, then the hardware string | same code; the string is `RT11CR_V1.0` (11 bytes; R09: `RT09CR2_V3.0`, 12 bytes) |
| `04` end | bytes written must equal size − 0x50 | same |
| `05` activate | hands image id 0x2793 to the ROM, then reboots after 1 s | same. The app does not test the ROM's result on either ring |

- **The hardware-string check runs only for start type 1.** With type 4, neither ring's app compares the string, so
  the app alone would not stop the other model's image (inferred). `fwupdate.py` sends type 1 only and refuses
  anything else. Keep it that way on both rings.
- The vendor's R12 file fits the size window. Its image part (141,188 bytes) fits the 0x24000 bound that u1 uses.
- The file does not show whether the R12's ROM runs the same digest check before it activates a staged image, or
  where the ROM thinks the staging area is (§7).

### 5.6 Capability reply and version strings

- Reply to `01`: R12 `01 00 00 00 02 00 00 00 00 01 00 20 01 00 30 55`; R09 `01 01 00 00 02 00 00 00 00 01 00 20 00
  00 30 55`. Each byte was derived from the code by two passes.
- Device Information (DIS) is built in the read callback 0x82d4ae. Hardware is a copy of `RT11CR_V1.0`. Firmware is
  `RT11CR_` + `1.00.08_` + `250514`. As on the R09, each part can be replaced by a stored field when its flag is set.

## 6. What this means for the R12 plan

| Stop condition | State after stage 1 |
|---|---|
| No read-back command, so an install could not be verified | **Not triggered.** The `c0` command is present and its protocol is the R09's (§5.3, independently checked) |
| The bootloader does not keep the old app when it rejects a new one | **Not triggered on the evidence**: the R12's ROM and its boot-time system images (ROM patch, boot stub, Bluetooth stack) are byte-identical to the R09's, so the R09's known behaviour applies. **Later work confirmed it for the R12:** its own update code (receive, `02`-`07`, the activation) is the R09's token for token apart from two harmless differences, it ran in the emulator, and every rejection path keeps the old app. The ROM side is models of the ROM code, which is the R09's; the reject path has never run on either ring. The community loss is explained by other causes (§7 question 8) |
| The file cannot be shown to match the ring | **Not triggered**: the phase A read showed that the ring's app image equals the vendor file, apart from the `not_ready` bit |

Offline work before any ring contact:
1. **Done:** the R12 reader, `tools/r12read.py`. It has tests against a fake ring and a mutation check, and was
   reviewed in three rounds. It does everything §5.3 lists. Its first ring run (phase A) matched the file.
2. **Done:** the emulator on the R12 image, so the R12 could be tested in a safe environment before the ring.
   - `emu.py` runs it unchanged.
   - `fakering_r12_emu.py` wires the firmware's own 6E40 path (write callback to notify call) to a fake connection.
   - The unmodified `r12read.py` passed its tests against it, reviewed by three reviewers and a final checker.
   - The update path (DE5B) was wired in later (`fakering_r12_ota.py`), with the R12 writer `r12update.py` tested
     against it.

Also done: the security review per item (§9).

No R09 patch can be reused as it is, because every address differs. The place of every patch line is known (§9.1).

## 7. Open questions

1. ~~Is the R12's mask ROM byte-identical to the R09's?~~ Answered: yes. All 0x41000 bytes were read, and the flash
   system images 0x802000-0x825fff are identical too.
2. Where do the FTL and the app slot end on the R12, and where does the ROM think the staging area is?
   (Configuration sector; a read-only flash read.)
   - *Partly answered:* the flash dump shows the FTL in use at 0x84a000-0x84bfff and this image staged at 0x84e000.
   - *Answered (from a flash dump, offsets only):* the OEM layout is the R09's: app slot 0x826000/0x24000, FTL
     0x84a000/0x4000, temp bank 0x84e000/0x24000. All 11 OTA-table rows (OTA: over-the-air update)
     match. One OEM config entry differs (cfg+0x033, probably the device address, inferred).
3. ~~Does the R12's ROM clear the "not ready" bit when it accepts an image, as the R09's does?~~ Answered: yes. On
   the ring, `ctrl_flag` at 0x826002 is 0x01 where the file has 0x81, and that is the only difference.
4. Which parts do the serial port and the P1_1 wake line connect to? (The content is display output and one input,
   §9.3. The parts are not named in the file.)
5. Are P1_0 and P1_1 the debug pads on this chip?
6. What does the new history area at 0x87e000 store? (DE5B `28` reads it; a factory reset erases it.) What uses
   0x87d000 now? *(On the test R12 both were still erased, as was all of 0x871000-0x87ffff.)*
7. How does the R12 read the heart-rate sensor without its interrupt?
8. ~~Why did a stale hash brick a community R12 if the ROM keeps the old app on the R09?~~ *Answered (inferred):*
   the stale hash was not the cause by itself. On this ROM a stale image has two possible outcomes:
   - it is refused and the old app is kept (`not_ready` set: the `05` check fails; bit 9 set: the boot-time scan
     checks the digest);
   - or it is copied unchecked and run as built (`not_ready` pre-cleared, bit 9 clear).

   A loss needs one of these: code that fails at boot, a pre-cleared `not_ready` together with broken code, an
   accepted wrong image id, or a write that bypasses the bootloader (DE5B `60`-`63`, 6E40 `bf`). The R12 writer
   refuses all of these except a boot crash, and the two test images change no code that runs.
9. What do stage-2 command `05`, `3b` mode 2 and the `69 0c 01` frame sent by `50` mean to the phone app?
10. ~~Does the command that stores the hardware-string field guarantee an end marker?~~ Answered: no (§9.2).
11. How much did `a1` change beyond the differences named? (Three tools give different similarity scores.)

## 8. Files and how to re-run

All commands run with `python -I`. `$F09` and `$F12` are the two vendor firmware files (not published; get them from
the vendor's own update). Everything is static decoding; nothing is executed. Tools marked * are not in this export.

| What | Command or file |
|---|---|
| Header and wrapper checks | `fwinfo.py $F12`, `fwbuild.py info $F12` |
| GATT tables | `gatt.py`* `$F12` |
| Name map | `r12map.py`*, tests `r12map_test.py`* (53 checks); review scripts `r12_review*.py`*, `r12v2chk_*.py`* |
| Boot, ROM interface and hardware | `r12_boot.py`, `r12_extrefs.py`, `r12_isa.py`, `r12_strdiff.py`, `r12_fnmatch.py`, `r12_hw.py` (library `r12lib.py`), all *; check scripts `r12_vfy_*.py`* |
| Command reference | `r12_cmdref.py`*, `r12_cmdref_sub.py`*; check scripts `r12chk_*.py`* |
| R12 reader (not part of the static audit) | `r12read.py`; tests `test_r12read.py`*, `mutate_r12read.py`*; identity-bytes check `r12_gatecheck.py`* |

Tool limits met on the R12 file:
- `hexdump.py` and `vfy_gap2.py` have the R09 `.data` source address built in. Do not use them for RAM addresses.
- `dispatch.py` has the R09 switch-helper address built in. Use `r12_cmdref.py` instead.
- `romtargets.py` gives two false ROM targets and misses one.
- `xrefs.py` fails on an address outside the image.

## 9. Security review

This is a defensive review. It asks three things: which of the R09's weaknesses the R12 has, where the R09's fixes
would go, and whether the code only the R12 has adds new ones. It is static only. Two analysts did it and two
independent checkers checked it. Both parts came back "sound with corrections", and the corrections are included
here.

Sources: the security working notes and checker notes (not published).

### 9.1 The R09's findings and fixes, item by item

Every weakness of the stock R09 app image ([doc 16](16-security.md) §3) is in the R12, in the same code, and
reachable the same way: both write characteristics need no pairing. The complete patch bytes for the R12 are in
`tools/patches/r12-r6/`. In short:

| Item | On the R12 | Fix needed? |
|---|---|---|
| No access control (write without pairing) | same | later, with the signed-update work |
| Unsigned firmware update | same | later (not in h1 on the R09 either) |
| DE5B receive overflow | same code and the same memory layout behind the buffer (effect inferred, not tested) | **yes, first** (the R09's u1 step) |
| `bf` memory write; `c0`, `cd` memory reads | same | yes |
| DE5B `60`-`63` raw flash, `30`-`34`, `5b` | same handlers; the dispatcher is laid out differently | yes |
| `ce`, `0c`, `0d`, `fe`, `c7`, `18 01` | same (the `fe` handler changed, its entry is the same) | yes |
| `9c` power off | changed: any `9c` frame powers the ring off, and nothing is wiped | yes, but little value: `08 01` still powers off |
| `81`, `c6 6c`, `a1 01/06/07`, `18 02/12/22/32` | same routes; some helpers changed (a factory reset also erases the new history area) | yes |
| DE5B `5a 02/04` identity fields | same, byte for byte | yes; see §9.2, this one is more than "destructive" |
| The fixed key in the Bluetooth stack | the app never calls it, as on the R09; the stack image is not in the file | no |

What this means for building an R12 fix:
- **All 36 patch lines of the R09's h1 image (33 in-place changes and 3 hooks) have an R12 place where the original
  bytes and the surrounding code match.** Both passes verified each one against the file, with no mismatch. Six use
  the same bytes as on the R09.
- The 6E40 gates are simpler on the R12, because its default path reloads the command byte itself. The DE5B gates go
  on the compare branches, because the dispatcher tree is laid out differently.
- In the appended patch code only data changes:
  - RAM addresses (receive state 0x20a6d8, receive buffer 0x20a6e0, update chunk buffer 0x20ac00);
  - the two vendor functions the `c0` guard calls (0x82a6f8, 0x82aa8e);
  - the address the update refusal returns to (0x82e1d2).
- Two parts of the R09's `c0` allow-list must not be copied. Its app-slot window must stop at the image end until the
  R12's slot end is known. Its RAM windows (made for an R09 test) have no R12 counterpart.
- Space: the image ends at 0x848784. The update size window allows exactly 6,268 more bytes. The R09's patches need
  108 bytes (receive bound), 276 (all of h1) or 436 (with the later step). They fit. From the file alone, that the
  slot really ends at 0x84a000 is inferred.
- Later, from the R6 plan (the plan for the R12 fix):
  - The slot end 0x84a000 is confirmed from the ring's own OEM config, so the `c0` app-slot window can be
    0x826000-0x84a000.
  - The plan puts the DE5B gates on single-entry jump stubs ("trampolines") instead of the compare branches. That way
    no dispatcher instruction that update commands 01-05/07 run changes.
  - With one `c0` window the R12 h1 appends 228 bytes, not 276.
- Not in the file, so unknown for the R12: whether it accepts only one connection, whether its ROM accepts a longer
  image, and the size of the staging area.

### 9.2 New: the identity-field store has no length limit (both rings)

This review found it, and the checker confirmed it in the code of both images. It was not in
[doc 16](16-security.md). The R09 documents listed DE5B `5a 02/04` only as "destructive" (it rewrites the ring's
identity block).

- **What is missing.** `5a 02` stores fields taken from the frame. Each field has a fixed size in RAM (20, 24 and 6
  bytes for the three checked). But the store copies the length given in the frame, up to 255 bytes, and writes no
  end marker. The code is the same on both rings (R12 0x82ea0a..0x82ea1c, R09 0x82ed4a..0x82ed5c).
- **Where it bites.** Four places later copy such a field by its own length into a fixed buffer:
  - the first data chunk of an update (`03`, a 32-byte stack buffer);
  - the Device Information read;
  - the `5a 01` read-back;
  - the routine that builds the advertising name at every start.

  On the R12 the update path overwrites a saved pointer that the same function then uses as a copy destination. On
  the R09 the saved registers are nearer the buffer.
- **It persists.** The identity block is saved to flash with the settings, so a bad field survives a restart. The
  advertising-name copy runs again at every start (a fault at every start is inferred, not tested).
- **Who can reach it.** Any nearby device while the phone is not connected, like every other item of §9.1. On a
  ring where `bf` and the update are still open this adds little that is new, except that the damage is stored.
- **Status.** The missing limit and the four copy sites are confirmed in code. How far an overrun gets (the saved
  pointer, the return address) is inferred from the stack layout. Nothing was run.
- **Fix.** The R09's h1 image already refuses `5a 02/04` (H1a), which closes the route. At the time of this review
  h1 was not installed: the R09 ran u1, which does not include it. For both rings the fix should also cap those
  copies at the buffer size (or write an end marker when the block is loaded). Then a ring that already holds a bad
  field is safe.
- **A second radio writer.** This was found in the R6 planning and confirmed by disassembly on both rings.
  - 6E40 `18` with the second part of a long name (`18 x2`) copies frame byte 2 minus 12 bytes (1 to 243) from the
    frame to 0x208a1b (R12 0x82be34..0x82be3e; R09 0x82c094..0x82c0fa, same bytes).
  - Nothing checks that length against the 23-byte name field.
  - The source runs past the 16-byte frame (what it copies from there is inferred).
  - The write covers every identity field and both flag bytes, and the block is then saved.
  - h1's H1a gate on `18 02/12/22/32` closes this route too, so that gate is a memory-safety gate as well.
  - A load-time cap is designed in the R6 plan, but it sits on the boot path. The plan keeps it out of R6.

### 9.3 Code only the R12 has

| Item | Result |
|---|---|
| Serial port | No problem found. Send only; every frame is `55 aa` plus a fixed 16-byte payload of display content (digit codes for the time, steps, battery, heart rate, a daily counter). Nothing reads the receive side |
| Wake line (P1_1) | No problem found. The interrupt reads one pin and starts a 250 ms timer that changes display pages or posts a notification. No buffer, nothing destructive |
| New history area, read path (DE5B `28`) | No problem found. The day is limited to 0..2 and at most 90 bytes go into a 100-byte buffer |
| New history area, write path | A bug, low severity, not reachable from the radio: from the 31st entry of a day the value is written one slot past the 30-slot array and overwrites the blood-pressure estimate byte; that entry never reaches flash. Fix (checker's version): use slot 29 at 0x8340c0 and 0x8340c8 and leave the count at 30 |
| New history area, loader | A data bug, not a security one: after a restart the entry count is restored from the first 3 slots only, so later entries of that day can be overwritten |
| Stage-2 `05` and `3b` mode 2 | No problem found. Every frame byte is reduced to a flag, limited to 1..5, or stored as a time that is only compared |
| `7a 02 01` | New, low: resets today's hourly record with no check (on the R09 these hooks were empty) |
| `2c` | The setting is now saved to flash on every change (wear, not security) |
| Other changed handlers (`01`, `0a`, `3c`, `50`, `69`/`6a`, `7b`, `a1`, `fe`) | None adds or removes a limit on a length or index taken from a frame |
| Not reviewed in depth | The step counter, sensor FIFO parser, heart-rate driver operations, accelerometer and sleep code that only the R12 has. They are fed by sensors and timers; no command passes them a frame byte as a length or index (callers traced one or two levels up, not a full proof) |

### 9.4 What follows

- The R12 needs the R09's fixes in the R09's order: first the receive bound, as the smallest change on the update
  path, then the command gates. It also needs the cap of §9.2.
- The R09's h1 image should get the same cap before it is installed, and its `5a` gate is now a memory-safety gate.
  This is recorded in [doc 16](16-security.md) §3 and [doc 17](17-hardening.md) §9.
- The emulator runs the R12 file (§6), including the 6E40 command path and the update path
  (`fakering_r12_ota.py`). So an R12 fix can be tested offline end to end.
- At the time of this audit the only images built for the R12 were two test images (one dead byte, one
  version-text byte). The R12 fix patches came later (`tools/patches/r12-r6/`, `tools/build_r12fix.py`).
