# rev2-sites - full site tables for doc 20 revision 2 (R09 firmware 1.0)

**In plain words:** this file is the detailed reference behind revision 2 of doc 20, the change list for R09 firmware
1.0. It lists the byte edits made to the h1 image, all 48 `rand()` callers, and the table picks, clamps and
stale values found in the code, with how revision 2 handles each one. It also traces how each measurement session
starts and ends, lists the code of the small added stub, estimates battery life, and names the problems that remain.
Labels in square brackets say how a claim was checked.

Date 2026-12-18. Static reading only, from these inputs:

- the h1 bytes (`out/test-images/RT09CR2_3.00.03_260929-h1-security.bin`, sha256 `4d8cf779…`);
- disasm.py, xrefs.py and brefs.py;
- the planner's checker `out/v1/scratch/rev2check.py`, with its output in `out/v1/scratch/rev2check-out.txt`. It
  reads h1, checks every old byte and decodes every new byte with capstone (a disassembler). It lists every B/Bcc/BL
  (branch, conditional branch, branch-with-link call) and every literal word that lands inside an edited range or
  inside a range the edit makes dead.

Nothing was built, emulated, flashed or sent. The summary and the reasons are in
`docs/20-r09-1.0-changes.md` (revision 2).

Labels:

- **[V]** checked on the h1 bytes for this file;
- **[R x]** taken from a reader report, not re-checked;
- **[I]** inferred.

Classes of finding:

- (a) fill → no value;
- (b) noise → removed;
- (c) session-end trigger → end (live: status 03, then close; automatic: stop, close, store nothing);
- (d) unreachable or irrelevant, with the evidence.

Terms used below:

- h1 is the hardened image these edits start from ([doc 17](../../docs/17-hardening.md)).
- `69` starts a live measurement session from the app, and `6a` stops one. `t` in a frame such as `69 t 01` is the
  measurement type.
- A tick is one call of a session's timer callback. Live `69` sessions tick every 500 ms (§4).
- Users are the bit flags a session passes to `hr_open` and `hr_close` to claim and release the sensor module, so
  "close 0x1701" releases those bits. A close map picks the bits to release from the session type.
- S is the live session state at 0x209d34; S+5 and S+8 are bytes at those offsets. ctx is a measurement context in
  RAM: ctx+0x18 is 0x208568 (the SpO2 wrapper's replay word) and ctx+0x34 is 0x208584 (the temperature word).

Checker result [V]: 58 in-place edits and 0 old-byte mismatches. No branch, BL or literal lands inside any multi-byte
edit. This holds as of the first revision-2 check; build_v1 checks the later rounds. There were four hits in "dead
after the edit" ranges, all explained:

- 0x83b00e → 0x83afda (C15: 0x83afda is a shared live tail, still reached from 0x83b00e; only 0x83afa4-0x83afd9 is
  bypassed);
- 0x82a24c → 0x82a230 (the 08 branch that R2-12 removes);
- 0x82a568 → 0x82a4be (false hit: second half of the BL at 0x82a566);
- 0x82a53a → 0x82a630 (live code outside the edit; the edit is the 2 bytes at 0x82a62e only).

Critique round (2026-12-18, doc 20 §11 "Revision 2 critique"): `out/v1/scratch/rev2b_check.py` (output
`rev2b_check-out.txt`) checks the 16 lines added or changed. It found 0 old-byte mismatches and decoded every new
instruction. No reference lands in a new or dead range except 0x82b346 → 0x82b296, which is the second half of
`bl 0x13694` at 0x82b344 (a false hit, like 0x82a568). The table below is the full list after that round (72 in-place
lines). `out/v1/scratch/inv_check.py` checks doc 20 §2.0 (the builder's inventory) against h1 and both checkers.

---

## 1. Edit list (in place, h1 → 1.0 revision 2)

Kept from revision 1 unchanged (bytes in `patches/v1/`, checked again by the build): T1-1 (0x835abc, 0x835abe,
0x835b28), T1-2 (0x834654, 0x834676), T1-6 (0x8357a8, 0x834f0e, 0x82a2d2), T1-8 (0x83430e, 0x834314, 0x8343c0,
0x83585e), T1-9 (0x827f58, 0x82d988, 0x82f3a0), T2-2 (0x844acc, 12 B), T2-3 (0x83460a). Withdrawn: T1-3 (0x8343dc),
T1-4 (0x834ccc, 0x834b36), T1-5 (0x8359b8), T1-7 revision 1 (0x82a2ec, 8 B; replaced by R2-10).

Review fixes (2026-12-18, out/v1/fix-log-rev2.md; bytes in the patch files and doc 20 §2.1, not in the table below):
T1-1 gains 0x8359ae (hr_get_bpm: ldrb of hr_last_bpm becomes movs r0,#0, so no lock gives 0); T1-6's 0x8357a8 line
grows to 8 bytes (the temperature word ctx+0x34 is set to 0 right before it is stored); the stub gets a 2-byte nop
pad after its last instruction (§6).

Second fix round (2026-12-18, out/v1/fix-log-rev2b.md): R2-2 gains four lines (rows below: an SpO2 value is used
only after 14 smoother updates since the last library reset, review finding honesty F2, option (a)); T1-6 (a)
is reworked: 0x8357a8 is the 2-byte `b 0x8357da` again, and the temperature word ctx+0x34 is set to 0 right before
each block's read instead (0x83579c `bl 0x8357b0`, 6 B at 0x8357b0; bytes in doc 20 §2.0 and the T1-6 patch file),
so `c5` frames carry this run's value again (recheck N1).

Third fix round (2026-12-18, out/v1/fix-log-rev2b.md §7; recheck-rev2b S1/S2): R2-2 gains three lines (rows below:
the SpO2 mid-run reset also clears the SpO2 byte 0x20c0b0); T1-6 (a) gains three lines (0x835ac2 `bl 0x83afbc` in
`hr_module_start`'s join tail, the 16-byte clear of ctx+0x34 for user 0x1000 at 0x83afbc and its literal at
0x83afd0; bytes in doc 20 §2.0 and the T1-6 patch file), so the first `c5` frame of a temperature run carries 0.
C15's dead range is now 0x83afd4-0x83afd9 only (0x83afa4-0x83afd3 hold the count routine, the two clears and their
two literal words).

| Item | Address | Old → new | Decode (new) | Targets / evidence |
|---|---|---|---|---|
| R2-1 SpO2 mode 1 | 0x835bca | `02 22` → `01 22` | `movs r2,#1` | wrapper 0x835b9a picks mode 1 if [0x20c11a] ≠ 0 (0x835bc6) else 2; now always 1. 0x83aca0 has one caller, 0x835bd6 [V xrefs]. Same as draft `r2-background-spo2-mode1` |
| R2-2 SpO2 settle | 0x834388 | `0e 28` → `1e 28` | `cmp r0,#0x1e` | wear-check window ticks 3-30 |
| | 0x834392 | `05 d1` → `0a d0` | `beq 0x8343aa` | not worn → close 0x80, stop timer, store nothing |
| | 0x834394 | `20 1d f5 f7 4b fd` → `00 20 20 70 14 e0` | `movs r0,#0; strb r0,[r4]; b 0x8343c4` | worn, ticks 3-30: clear 0x20c0b0, then clear ctx+0x18 and wait. r4 = 0x20c0b0 (0x83437a) [V]. 0x83439a-0x83439f become dead; no reference lands there [V] (changed in the critique round, M2) |
| | 0x8343c4 | `07 21 09 f0 ea fd 5d 31 c8 b2 ff f7 9b ff` → `3b 21 09 02 48 31 61 1a 08 60 00 bf 00 bf` | `movs r1,#0x3b; lsls r1,r1,#8; adds r1,#0x48; subs r1,r4,r1; str r0,[r1]; nop; nop` | r1 = 0x20c0b0 − 0x3b48 = 0x208568 = ctx+0x18 (the wrapper's replay word, a word: `ldr`/`str` at 0x835ba8, 0x835828, 0x83547e) ← 0; falls into h1's `pop {r4,pc}` at 0x8343d2. The 14 B were reached only from 0x8343c0, which T1-8 makes `b 0x8343aa`; no branch lands in 0x8343c4-0x8343d1 [V] (M2) |
| | 0x83ab72 | `05 70` → `05 80` | `strh r5,[r0]` | smoother reset 0x83ab4c (r0 = 0x20df0c from h1's pool, r5 = 0): clears the library flag byte 0x20df0c and the new update counter 0x20df0d in one store; 0x20df0c is 2-aligned; h1 touches 0x20df0d nowhere [V scan, fix-log-rev2b §3] (second fix round) |
| | 0x83ac26 | `05 70` → `05 80` | `strh r5,[r0]` | the same in the reset twin 0x83ac10 (no caller [V]; kept in step) |
| | 0x835be2 | `00 99 00 29 00 d1` → `05 f0 df f9 00 d3` | `bl 0x83afa4; blo 0x835bea` | wrapper loop, after the gate `cmp r0,#0x64; bgt`: replaces `ldr r1,[sp]; cmp r1,#0; bne` ([sp] is always 0: its only store is 0x835ba2 `str r1,[sp]` with r1 = 0 [V]). Count routine: fewer than 14 updates → skip `mov r6,r0` at 0x835be8 (the value is not used) |
| | 0x83afa4 | `03 21 07 98 02 f0 f9 ff ff 20 c6 30 01 22 92 02` → `56 49 4a 78 0e 2a 02 d2 01 32 4a 70 0e 2a 70 47` | `ldr r1,[pc,#0x158]; ldrb r2,[r1,#1]; cmp r2,#0xe; bhs 0x83afb2; adds r2,#1; strb r2,[r1,#1]; cmp r2,#0xe; bx lr` | count routine in C15's dead bytes (R2-3's 0x83afa2 `b 0x83afde` jumps over 0x83afa4-0x83afdd; refs-checked). Pool word 0x83b100 = 0x20df0c (h1's, the library's own). Counter byte 0x20df0d saturates at 14; the carry flag = "count reached" (`cmp` sets C when r2 ≥ 14). Called once per library output 0..100, i.e. once per smoother update [V reading 0x83aca0: every output ≥ 0 comes after an update] |
| | 0x83580c | `05 f0 9e f9` → `05 f0 d2 fb` | `bl 0x83afb4` | third fix round (recheck-rev2b S1): the mid-run reset (block status ≠ 2, `hub`, class D; r6 = ctx, ctx+0x18 = 0 first) calls the clear below instead of the smoother reset 0x83ab4c directly [V] |
| | 0x83afb4 | `42 43 89 00 59 4b 59 58` → `05 49 00 22 0a 70 c7 e5` | `ldr r1,[pc,#0x14]; movs r2,#0; strb r2,[r1]; b 0x83ab4c` | third fix round: SpO2 byte 0x20c0b0 = 0 (literal 0x83afcc), then a tail branch into the smoother reset (no argument; returns to 0x835810 through lr; no stack added) [V]. In the rest of C15's dead bytes, after the count routine; refs-checked: only the BL from 0x83580c [V build_v1] |
| | 0x83afcc | `18 60 53 49` → `b0 c0 20 00` | data word 0x0020c0b0 | third fix round: literal of 0x83afb4 only [V refs] |
| R2-3 C10 | 0x83b066 | `07 db` → `07 e0` | `b 0x83b078` | smoother ≥ 99 no longer replaced by [97,98,99]; state 0x20de84 already stored (0x83b05e/0x83afcc/0x83b002), only r0 changes |
| R2-3 C11 | 0x83b080 | `07 d1` → `07 e0` | `b 0x83b092` | = 95 no longer replaced by [96,97,96,97,97,97]; r5 is not read after 0x83b092 [V] |
| R2-3 C12 | 0x83af4a | `07 d8` → `07 e0` | `b 0x83af5c` | mode-1 80.0-89.99 no longer replaced by [90,91,92] |
| R2-3 C13 | 0x83af18 | `0b d1` → `0b e0` | `b 0x83af32` | "no valid result after 16 blocks" pick [99,98,97,96] skipped; the computed r0 (= r5) goes on |
| R2-3 C14 | 0x83af70 | `0a d0` → `0a e0` | `b 0x83af88` | result ≤ 0 is returned as is (no pick). Needed with C13: with C13 alone r4 = 1 (0x83af08) and C14 would fire |
| R2-3 C15 | 0x83afa2 | `1c d1` → `1c e0` | `b 0x83afde` | computed target 93-95 (r1 in [-0xe40789, -0xdc0789)) → 0x83afde: r2 = (r1+0xe80789)>>18 ∈ {1,2} → 0x83b016 → r1 > -0xe8078a → 0x83b048: counter 0x20dd94 = 0, smoother update with the computed target [V arithmetic] |
| R2-3 C16 | 0x83b02a | `07 da` → `07 e0` | `b 0x83b03c` | first 5 low updates use the computed target, not [96,95,94]; counter still counts |
| R2-4 stress auto | 0x834b08 | `14 28` → `01 28` | `cmp r0,#1` | accept 1-100 (draft `r1-stress-no-substitute`) |
| | 0x834b0c | `41 28` → `64 28` | `cmp r0,#0x64` | |
| | 0x834b10 | `f1 f7 5c fe` → `ee e7 00 bf` | `b 0x834af0; nop` | > 100 → stop, close 0x200, nothing stored |
| | 0x834b26 | `f1 f7 51 fe` → `e3 e7 00 bf` | `b 0x834af0; nop` | 0 at tick 51 → stop (was: rand stored at tick 52) |
| R2-5 HRV auto | 0x834c90 | `1e 2a` → `01 2a` | `cmp r2,#1` | accept 1-254 (draft `r1-hrv-no-substitute` used 200; 254 here because readers treat 0xFF as empty) |
| | 0x834c94 | `32 2a` → `fe 2a` | `cmp r2,#0xfe` | |
| | 0x834c98 | `f1 f7 98 fd` → `ed e7 00 bf` | `b 0x834c76; nop` | 255 → stop, close 0x100, nothing stored |
| | 0x834cb2 | `f1 f7 8b fd` → `e0 e7 00 bf` | `b 0x834c76; nop` | 0 at tick 60 → stop |
| R2-6 HRV word guard | 0x8356ca | `00 28 06 d0 5f 49 09 88 c9 05 02 d5 c0 b2` → `41 1e fd 29 05 d8 5e 49 09 88 c9 05 01 d5` | `subs r1,r0,#1; cmp r1,#0xfd; bhi 0x8356dc; ldr r1,[pc,#0x178]; ldrh r1,[r1]; lsls r1,r1,#0x17; bpl 0x8356dc` | the literal is still 0x83584c (= 0x20c024) [V]; the BL at 0x8356d8 is unchanged and now gets r0 = 1..254 only (word ≤ 0 or > 254 skipped instead of `uxtb`-wrapped) |
| R2-7 BP helper `srand(rand())` | 0x834876 | `f1 f7 a9 ff` → `00 bf 00 bf` | `nop; nop` | `bl rand` removed (critique S2) |
| | 0x83487a | `09 f0 e3 fa` → `00 bf 00 bf` | `nop; nop` | `bl srand` removed; nothing reads the seed except `rand`, which no value path calls any more |
| | 0x8348fe | `f1 f7 65 ff` → `00 bf 00 bf` | `nop; nop` | as 0x834876 (init path) |
| | 0x834902 | `09 f0 9f fa` → `00 bf 00 bf` | `nop; nop` | as 0x83487a |
| R2-7 BP helper noise | 0x8348a8 | `f1 f7 90 ff` → `00 21 02 e0` | `movs r1,#0; b 0x8348b2` | skips `movs r1,#5; bl divmod`; result = r5 |
| | 0x8348da | `f1 f7 77 ff` → `00 21 02 e0` | `movs r1,#0; b 0x8348e4` | result = r5 |
| | 0x834906 | `f1 f7 61 ff` → `00 21 02 e0` | `movs r1,#0; b 0x834910` | base = table2[1] + 100 = 105 (tables [V]: 0x845a04 = 20,30,40,50,60; 0x845a18 = -10,5,15,20,25; argument 25 → index 1) |
| R2-8 BP HR 0 and sys clamp → no pair | 0x834988 | 26 B `19 21 ff f7 68 ff 04 46 8c 28 06 db f1 f7 1a ff 05 21 09 f0 00 fb 8c 20 44 1a` → `00 28 05 d0 19 21 ff f7 66 ff 04 46 8c 28 04 db 00 24 00 21 2d e0 00 bf 00 bf` | `cmp r0,#0; beq 0x834998; movs r1,#0x19; bl 0x83485e; mov r4,r0; cmp r0,#0x8c; blt 0x8349a2; movs r4,#0; movs r1,#0; b 0x8349fa; nop; nop` | HR (r0) 0 → pair (0,0) without calling the helper, so its state (average, previous HR) does not move (critique S3); sys ≥ 140 → (0,0). Replaces revision 2's line at 0x834994. 0x8349a2 is h1's `blt` target, unchanged [V] |
| | 0x8349a6 | `f1 f7 11 ff 05 21` → `00 24 00 21 26 e0` | same, `b 0x8349fa` | sys ≤ 90 → (0,0) |
| | 0x8349b4 | `f1 f7 0a ff` → `00 20 00 bf` | `movs r0,#0; nop` | dia noise rand%8 → 0 |
| | 0x8349dc | `f1 f7 f6 fe 05 21` → `00 24 00 21 0b e0` | same, `b 0x8349fa` | dia ≥ 90 → (0,0); unreachable after the other edits (dia ≤ 83), edited anyway |
| | 0x8349ee | `f1 f7 ed fe 05 21` → `00 24 00 21 02 e0` | same, `b 0x8349fa` | dia ≤ 60 → (0,0) |
| R2-9 blood sugar noise | 0x834db2 | `f1 f7 0b fd` → `70 bd 00 bf` | `pop {r4,r5,r6,pc}; nop` | prologue is `push {r4,r5,r6,lr}` (0x834d64) [V]; value already stored at 0x834db0 |
| R2-10 no-lock frames | 0x82a18a | `de d1` → `00 bf` | `nop` | ticks 51-60 build a frame whether or not the HR state is 2, so no lock also ends with status 03 at tick 60 (critique S1) |
| R2-10 `69` value 0 (replaces T1-7) | 0x82a2f2 | `0b 28` → `0c 28` | `cmp r0,#0xc` | 0a and 0c exempt (they have their own late phase); 0b no longer exempt |
| | 0x82a2f6 | `fc f7 69 fa c1 17 89 0f 09 18 89 08 89 00 40 1a 69 46 5f 30 c8 70` → `b8 89 3c 28 17 d3 69 46 03 20 88 70 13 e0 00 bf 00 bf 00 bf 00 bf` | `ldrh r0,[r7,#0xc]; cmp r0,#0x3c; blo 0x82a32c; mov r1,sp; movs r0,#3; strb r0,[r1,#2]; b 0x82a32c; nop×4` | ticks 51-59: progress frame (status 0, value 0); tick 60: `69 t 03 00`; close at tick 61 as before. Nothing lands in 0x82a2f7-0x82a30b [V] |
| R2-11 `69 0a` range | 0x82a22e | `59 d3` → `59 e0` | `b 0x82a2e4` | any non-zero HRV byte flows |
| R2-12 `69 08` range | 0x82a24c | `f0 d2` → `00 bf` | `nop` | any stress byte flows; 0 → R2-10 |
| R2-13 `69 0c` ranges | 0x82a28c | `09 d3` → `09 e0` | `b 0x82a2a2` | HRV field flows |
| | 0x82a2ac | `1a d3` → `1a e0` | `b 0x82a2e4` | stress field flows |
| R2-14 `69 0a` late | 0x82a3ac | `fc f7 0e fa 14 21 13 f0 f4 fd 68 46 1e 31 c1 70` → `69 46 03 20 88 70 14 e0 00 bf 00 bf 00 bf 00 bf` | `mov r1,sp; movs r0,#3; strb r0,[r1,#2]; b 0x82a3de; nop×4` | tick ≥ 121, value 0 → status 03, send. 0x82a3bc (target of 0x82a3a6) is outside the edit [V] |
| | 0x82a3cc | `07 d3` → `07 e0` | `b 0x82a3de` | any non-zero value flows |
| | 0x82a3f2 | `c8 78` → `48 88` | `ldrh r0,[r1,#2]` | close test = status or value non-zero, so a status-03 frame also closes (0x82a502 → 0x82a506) |
| R2-15 `69 0c` late | 0x82a474 | 48 B (0x82a474-0x82a4a3) → `69 46 08 79 00 28 02 d0 48 79 00 28 10 d1 03 20 88 70 0f 21 68 46 ff f7 ad fd 69 46 c8 73 68 46 03 f0 d6 fc 35 e0 00 bf 00 bf 00 bf 00 bf 00 bf` | `mov r1,sp; ldrb r0,[r1,#4]; cmp r0,#0; beq 0x82a482; ldrb r0,[r1,#5]; cmp r0,#0; bne 0x82a4a4; movs r0,#3; strb r0,[r1,#2]; movs r1,#0xf; mov r0,sp; bl 0x829fe8; mov r1,sp; strb r0,[r1,#0xf]; mov r0,sp; bl 0x82de44; b 0x82a506; nop×5` | entered only at tick ≥ 121 (0x82a472). HRV or stress still 0 → `69 0c 03 …` (measured fields kept), checksum, send, close 0x1701, stop. Both non-zero → normal path. The two BLs are the checksum and send calls of 0x82a4e8/0x82a4f2 with the same arguments [V] |
| | 0x82a4ae | `09 d3` → `09 e0` | `b 0x82a4c4` | HRV field flows |
| | 0x82a4ce | `09 d3` → `09 e0` | `b 0x82a4e4` | stress field flows |
| R2-16 default close 0x21 | 0x82a13a | `01 20` → `21 20` | `movs r0,#0x21` | `69` tick not-worn/charging close for types without a case (01, 02, 04-07, 0d, 0e, unknown): closes 0x20 too → fixes the 0e leak |
| | 0x82b304 | `01 20` → `21 20` | `movs r0,#0x21` | `69` start: closing the running session |
| R2-17 `6a` | 0x82b158 | `16 d2` → `00 bf` | `nop` | at tick ≥ 60 the stop no longer skips close/stop/type 0 |
| | 0x82b192 | `e0 71` → `00 bf` | `nop` | the reply path no longer stores `6a` byte 1 as the session type |
| | 0x82b172 | `01 20` → `21 20` | `movs r0,#0x21` | `6a` close map default |
| | 0x82b1ac | `01 20` → `21 20` | `movs r0,#0x21` | `6a` reply-path close map default (closes 0x20 for `6a 0e`) |
| | 0x82b20c | `01 17 00 00` → `21 17 00 00` | data word 0x1721 | the `6a` 0d/0e close literal now includes 0x20 (critique M4); readers only 0x82b1d8 and 0x82b1de [V] |
| | 0x82b1e2 | `6f 31` → `4f 31` | `adds r1,#0x4f` | second reader: 0x1721 + 0x4f = 6000, as before, for 0x82f52e [V] |
| | 0x82b1b8 | `88 70` → `8f 70` | `strb r7,[r1,#2]` | reply value 0; r7 = 0 for the whole handler (0x82b148), callees save it (critique M5) |
| | 0x82b1aa | `63 d0` → `00 bf` | `nop` | `6a 0c` takes the default reply (close 0x21, value 0); 0x82b274-0x82b2a7 (with the BP call) no longer reached: 0x82b272 is `b 0x82b1b6`, the only scan hit is a BL half (M5) |
| R2-18 type 06 | 0x82a56a | `0b f0 1c fa` → `00 20 00 bf` | `movs r0,#0; nop` | not-worn end (ticks 7-20): value 0, not the held bpm |
| | 0x82a570 | `fc f7 2c f9` → `01 21 02 e0` | `movs r1,#1; b 0x82a57a` | ±1 noise removed (value = bpm + 1 - 1) |
| | 0x82a600 | `fc f7 e4 f8` → `01 21 02 e0` | `movs r1,#1; b 0x82a60a` | worn, locked: value = bpm |
| | 0x82a632 | `0b f0 b8 f9` → `00 20 00 bf` | `movs r0,#0; nop` | not worn after tick 20: value 0 |
| | 0x82a638 | `fc f7 c8 f8` → `01 21 02 e0` | `movs r1,#1; b 0x82a642` | |
| | 0x82a6dc | `0b f0 63 f9` → `00 20 00 bf` | `movs r0,#0; nop` | sub 3, not worn: value 0 |
| | 0x82a6e2 | `fc f7 73 f8` → `01 21 02 e0` | `movs r1,#1; b 0x82a6ec` | |
| | 0x82a5b8 | `65 71` → `00 bf` | `nop` | tick 20 no longer resets the frame budget S+5 (the stub resets it per `69 06` frame) |
| | 0x82a5cc | `60 71` → `00 bf` | `nop` | worn no longer re-arms S+5 at 56 |
| | 0x82a5f6 | `e5 61 a7 e5` → `00 20 0b e0` | `movs r0,#0; b 0x82a612` | worn, no lock: send `69 06 00 00` and count (was: silent, uncounted) |
| | 0x82a62e | `3b e0` → `20 e0` | `b 0x82a672` | worn value frame goes through the S+5 counter: 60 frames → close 1, stop, `69 06 02` |
| | 0x82b444 | `27 d1` → `12 d1` | `bne 0x82b46c` | `69 06` with sub ∉ {1..4}: stop the timer as sub 2, close nothing (critique M6; the critic's `2d d1` would close user 1, which this sub never opened) |
| R2-19 HRV library RR | 0x84036e | `1e 3a 08 18 16 18` → `00 bf 00 bf 06 46` | `nop; nop; mov r6,r0` | RR = `[sp]` = base(HR), 60000/HR in 40 ms steps; the table offset `table[n%50] + 10·(n%6) − 30` is gone (critique M1) |
| R2-19 stress of 0 | 0x84415c | `02 46 c0 17 40 0f 80 18 10 b5 c0 08 c0 00 14 1a` → `10 b5 02 46 00 28 14 d0 07 24 04 40 00 bf 00 bf` | `push {r4,lr}; mov r2,r0; cmp r0,#0; beq 0x84418e; movs r4,#7; ands r4,r0; nop; nop` | input 0 → 0 (h1: 100); else r2 = x and r4 = x & 7 (= x % 8 where it is read, x > 40); r0 is rewritten on both paths (0x844172, 0x84417c) [V]. One caller, 0x840400 |
| R2-20 0d/0e duration | 0x82b414 | `e0 78 a1 78 00 02 08 43 70 81` → `e0 78 40 06 40 0c a1 78 08 43` | `ldrb r0,[r4,#3]; lsls r0,#25; lsrs r0,#17; ldrb r1,[r4,#2]; orrs r0,r1` | duration = (byte 3 & 0x7f)·256 + byte 2; < 10 → 10 (0x82b41e → 0x82b406); stored at 0x82b422 on both paths (critique M3) |
| T1-10 rev 2 hook | 0x82ba88 | `ff f7 0e fc` → `1c f0 4a fa` | `bl 0x847f20` | as revision 1 (pathcheck KNOWN entry exists) |
| T1-10 rev 2 stub | 0x847f20-0x847f6d (+ pad 0x847f6e-0x847f6f) | appended, 78 B + 2 B nop pad (review fix) | §6 | body 0x21f70 ≤ 0x235ad, a multiple of 4 [V build_v1.py] |

---

## 2. All 48 `rand()` callers (0x8267cc) [V xrefs; list as in `out/v1/rand-report.txt`]

| Site | Function | Feeds | Class | Revision-2 handling |
|---|---|---|---|---|
| 0x82a230 | `69` tick, 0a/08 range fill (ticks 51-60) | live | (a) | bypassed: R2-11 and R2-12 remove both branches to it (only refs 0x82a22e, 0x82a24c [V]) |
| 0x82a292 | `69 0c` HRV field fill | live | (a) | bypassed by R2-13 (0x82a28c) |
| 0x82a2b2 | `69 0c` stress field fill | live | (a) | bypassed by R2-13 (0x82a2ac) |
| 0x82a2d4 | `69 0b` < 35.0 °C fill | live | (a) | bypassed by T1-6c |
| 0x82a2f6 | `69` value-0 fill 95-98 | live | (a)+(c) | removed by R2-10: status 03 at tick 60 |
| 0x82a3ac | `69 0a` tick ≥ 121, value 0 | live | (c) | removed by R2-14: status 03, send, close |
| 0x82a3ce | `69 0a` late range fill | live | (a) | bypassed by R2-14 (0x82a3cc) |
| 0x82a47c | `69 0c` late, HRV 0 at tick ≥ 121 | live | (c) | removed by R2-15 fail block |
| 0x82a494 | `69 0c` late, stress 0 at tick ≥ 121 | live | (c) | removed by R2-15 fail block |
| 0x82a4b4 | `69 0c` late HRV range fill | live | (a) | bypassed by R2-15 (0x82a4ae) |
| 0x82a4d4 | `69 0c` late stress range fill | live | (a) | bypassed by R2-15 (0x82a4ce) |
| 0x82a570 | type-06 not-worn end ±1 | live | (b) | R2-18 skip; value forced 0 (0x82a56a) |
| 0x82a600 | type-06 value ±1 | live | (b) | R2-18 skip: value = bpm |
| 0x82a638 | type-06 not-worn ±1 | live | (b) | R2-18 skip; value 0 (0x82a632) |
| 0x82a6e2 | type-06 sub-3 not-worn ±1 | live | (b) | R2-18 skip; value 0 (0x82a6dc) |
| 0x834314 | `spo2_set_result` ≤ 93 fill | stored + live | (a) | removed by T1-8 (kept) |
| 0x8343c0 | `spo2_auto_tick` tick 65 fill | stored | (c) | removed by T1-8 (kept): stop, store nothing. Reachable again in revision 2 (auto SpO2 on) |
| 0x834654 | `hr_auto_tick` awake < 40 | stored | (c) | removed by T1-2 (kept) |
| 0x834676 | `hr_auto_tick` > 120 at rest | stored | (a) | removed by T1-2 (kept): measured value kept |
| 0x834876 | BP helper `srand(rand())` | - | (d) | reseeds only; removed anyway by R2-7 (nops, critique S2) |
| 0x8348a8 | BP helper +rand%5 | live | (b) | R2-7 |
| 0x8348da | BP helper -rand%5 | live | (b) | R2-7 |
| 0x8348fe | BP helper init `srand(rand())` | - | (d) | reseeds only; removed by R2-7 (nops) |
| 0x834906 | BP helper base +rand%21 | live | (b) | R2-7 (base 105) |
| 0x834994 | BP sys ≥ 140 → 136-140 | live | (a) | R2-8 (block at 0x834988): pair (0,0) |
| 0x8349a6 | BP sys ≤ 90 → 90-94 | live | (a) | R2-8: pair (0,0) |
| 0x8349b4 | BP dia +rand%8 | live | (b) | R2-8: + 0 |
| 0x8349dc | BP dia ≥ 90 → 86-90 | live | (a) | R2-8: pair (0,0) (unreachable after the other edits) |
| 0x8349ee | BP dia ≤ 60 → 60-64 | live | (a) | R2-8: pair (0,0) |
| 0x834b10 | stress auto outside 20-65 | stored | (a) | R2-4: 1-100 stored, > 100 stop |
| 0x834b26 | stress auto 0 at tick 51 | stored | (c) | R2-4: stop |
| 0x834c98 | HRV auto outside 30-50 | stored | (a) | R2-5: 1-254 stored, 255 stop |
| 0x834cb2 | HRV auto 0 at tick 60 | stored | (c) | R2-5: stop |
| 0x834db2 | blood sugar +rand%10 | live | (b) | R2-9: return before it |
| 0x834f0e | temperature tick 50 fill | stored | (c) | removed by T1-6b (kept) |
| 0x8356f8 | `hr_process` stress2 (user 0x2000) | - | (d) | no `hr_open` passes 0x2000: all 21 BL sites [V callargs: 0x82ae76 passes 0x4000, the rest 1, 2, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000] |
| 0x840e48 | `sleep_random_split` | stored | (d) | only callers 0x844b86/0x844bbe/0x844bda inside the generator, which T2-2 makes return at 0x844ad6 [R rand-report, map-honesty H2] |
| 0x840eae | `sleep_random_split` | stored | (d) | same |
| 0x84426c, 0x844298, 0x8442a8, 0x8442c4, 0x8442de, 0x8442f2, 0x844306, 0x84431c | `cmd_fe_demo_sleep` 0x844248 | stored | (d) | only caller 0x82ba04 behind the `fe` case that h1 sends to the default case (0x82b9fc `b 0x82b9f0`) [R rand-report] |
| 0x844b26, 0x844b48 | `sleep_stage_generate_random` | stored | (a) | removed by T2-2 (kept; Tier 2). If T2-2 is dropped they stay reachable: the doc says so |

After revision 2, no `rand()` result reaches a stored or sent value, provided T2-2 is in. [V for the in-place sites
above; the build's rand report must show it again.]

With the `srand(rand())` nops, `rand` is not called at all on the `69`/`6a` paths and the automatic measurement paths
[I until the emulator's break on 0x8267cc shows it].

---

## 3. Table picks, clamps and stale values (not `rand`)

| Site | What | Class | Revision 2 |
|---|---|---|---|
| C9 0x83b092-0x83b0b0 | mode 2 result → [99,98,97,96] | (d) | mode is always 1 after R2-1 (0x835bc6/0x835bca both give 1; single caller) |
| C10-C16 | SpO2 library picks | (a) | R2-3 (seven branch flips). Each pick only replaced r0 or the smoothing target; no flip skips a state store except the C15 counter handling: in the C15 band the flipped path always reaches 0x83b048 (counter = 0); h1 set 0 for counts 1-4 and decremented counts ≥ 5 (the decrement 0x83b00e → 0x83afda belongs to the band below) [V]. C12's band is [80, 90) in 1/512 % (`adds r1,r0,#-0xa000; lsrs #10; cmp #4; bhi`) [V] |
| C17 0x83af36-0x83af40 | mode-1 90-96 → +3/512 | (d) | +0.006 %; the stored byte is the integer part; leave [V arithmetic] |
| smoother start 0x83ab68 | state = 99·512 at reset | (a) since the second fix round | the gap to 99 shrinks by 0.779 per update (gain 0x1c5/2048) [V]. The library also resets mid-run on any block with status ≠ 2 (0x835802-0x835818). Second fix round (review finding honesty F2, option (a)): the wrapper uses a library value only after 14 updates since the last reset (counter 0x20df0d, cleared by the reset itself); 0.779^14 × 29 = 0.88 < 1 point for true 70-99 [V arithmetic]; before that the session has no value (0 stored, live status 03 at tick 60) |
| wrapper 0x835bd8-0x835be4 | library −1 or > 100 → previous value of this session | residual | keeps this session's earlier output, ctx+0x18 (stale within the session). R2-2 clears ctx+0x18 every second of the automatic run's ticks 3-30, so the replay cannot carry a pre-tick-31 value past tick 30, except after a lost clear [I race, §8 item 1]. Gate ≥ 70 blocks 0 and negatives [V] |
| `spo2_set_result` 0x834308 | > 100 → 100 | (d) | the wrapper never passes > 100 [V] |
| 0x20c0b0 (SpO2 byte) | read by `69 03`, `6a 03`, blood sugar | stale | T1-10c clears it at each `69 03` start; R2-2 clears it (and ctx+0x18) every second of ticks 3-30 of the auto run, and (third fix round) at every mid-run library reset (0x83580c → 0x83afb4) [V H2c]; `spo2_auto_start` clears it [V 0x834406-0x834408 per revision 1]. Blood sugar can still read the last value of another session (formula input); `6a 03` now replies 0 (R2-17) |
| `hr_last_bpm` | stale HR | (a) | T1-1 (kept) + review fix 0x8359ae: hr_get_bpm gives 0 without a lock (the clears alone missed warm joins and a lock lost in the same run) |
| ctx+0x34 temperature word 0x208584 | stale temperature (never cleared between runs) | (a) | T1-6 (a), second fix round: set to 0 right before each block's read (0x83579c → 0x8357b0), so the store and the `73 27` push see only this block's read. Writer: 0x835398 (in `temp_read_ntc`, only when dev+0xd ≠ 0 and the gain ≠ 0) and the new clear 0x8357b2. Readers: 0x8357a2 (store path), 0x835618 (mode-0 `c5` loop, runs before the read in the same call), 0x835572 (factory mode 7), 0x83592a (mode 6). (Corrected: the first fix round said only 0x835398 writes and 0x8357a2 reads; recheck N1.) Third fix round (recheck-rev2b S2): also set to 0 when user 0x1000 joins in `hr_module_start` (0x835ac2 → 0x83afbc), so the first `c5` frame of a run carries 0, no longer the previous run's last read [V emulator B2f]. Before: the first `c5` frame of a run carries the word left by the previous run's last read, as in h1 [V emulator, test_v1_emu B2e] |
| HRV word `uxtb` 0x8356d6 | wraps > 255 | (a) | R2-6 guard |
| stress word `uxtb` 0x8356ec | wraps > 255 | (d) | stress ≤ 100 by the library formula [R map-accuracy §4] |
| `69` ranges 0a 30-50, 08 20-65, 0c, 0b < 150 | fills | (a) | R2-11..R2-15, T1-6c |
| BP clamps 140/90, dia 90/60 | clamp into band | (a) | R2-8: pair (0,0) |
| BP helper memory (avg, previous HR, base) | earlier calls | residual | part of the formula; carries over between sessions until reboot (marker 0x208548 reset by 0x834848). HR 0 no longer updates it (R2-8, 0x834988). Label as formula |
| BS input `max(spo2,93)` | formula input clamp | residual | formula; BS = profile u16 at 0x208b5e − 20, +40 if the last SpO2 byte ≤ 93 or 0 [V 0x834d64-0x834db0] |
| temperature remap | squeeze to 36-37 °C | (a) | T1-6a (kept) |
| `6a` reply values | last value of any session | stale | removed: the reply value is 0 (R2-17, 0x82b1b8, 0x82b1aa) |
| RR bytes 6-7 of `69` frames (0x8359b6) | library RR, built from HR + table[n%50] + 10·(n%6) − 30 | (b) | R2-19: the table offset removed; RR = 60000/HR in 40 ms steps flows. Label "derived from HR" |
| HRV / stress library outputs | statistics of the RR series | flows | after R2-19: 0 at steady HR (no value: not copied, not stored); stress(0) = 0 (R2-19, 0x84415c); other values flow as labelled formulas from HR changes |

---

## 4. `69` types: start → users → end → values [V unless marked]

The start handler is `cmd_69_measure_start` (0x82b2a8), reached through the stub. It runs these steps:

1. Charging/not-worn check 0x828dae. If it fails, reply `69 t 01` (type 06: `69 06 02`) and return with no change.
2. If a type is already running, close it by map and stop the timer. The map is 3 → 0x20, 9 → 0x400, a → 0x100,
   8 → 0x200, b → 0x1000, and default 0x21 with R2-16. Type 0 skips the close.
3. Set type = byte 1 and S+8 = byte 2. For type 06, byte 2 is a sub-command.
4. Calibration check. If it fails, reply `69 t 02 00` and open nothing (the type stays set).
5. Otherwise set tick 0, start a 500 ms timer (0x82a742: period 0xff+0xf5 = 500 [V]), open the users for the type and
   reply `69 t 00`.

The tick callback 0x82a726 does tick++, then hands type 06 to 0x82a51c and every other type to 0x82a0d6.

After R2-10's 0x82a18a line, ticks 51-60 build a frame whatever the HR state. So the column "Value at ticks 51-60"
applies with or without a lock. For HR types the value is then the current lock's HR or 0. Since the T1-1 review fix,
hr_get_bpm gives 0 without a lock. Before that fix, a warm join or a lock lost earlier in the session gave an old
lock.

| Type | Opens | Value at ticks 51-60 (state 2) | End | Close | Live "no value" |
|---|---|---|---|---|---|
| 00 | 1 | bpm 40-220 else 0 | tick 61 | 0x1701 | 03 at tick 60. Residual: a new `69` while it runs skips the close (type 0) → user 1 left on until the next `6a 01`, the end of the next `69` session other than 03/0e, the end of a workout, or charging (§8 item 6) |
| 01, 04, 07, unknown (0f-ff) | 1 | bpm 40-220 else 0 | tick 61 | 0x1701 | 03 at tick 60 (also with no lock, R2-10) |
| 02, 05 | 1 | bpm; first frame computes BP (R2-7/8), later frames repeat the pair (0x83483c) | tick 61 | 0x1701 | HR 0 → 03 at tick 60; BP out of band → fields 0,0 with status 00 |
| 03 | 0x20 | 0x20c0b0 (cleared at start by T1-10c) | tick 61 | 0x20 | 03 at tick 60 |
| 06 | 1 (sub 1/3) | type-06 tick, §4.1 | ≤ 60 counted frames (R2-18) or not-worn or app sub 2/4; another sub stops the timer (0x82b444) | 1 | value 0 with status 01/02 |
| 08 | 0x200 | stress byte, any | tick 61 | 0x1701 | 0 → 03 at tick 60 |
| 09 | 0x400 | BS formula (R2-9) | tick 61 | 0x1701 | never 0 in practice |
| 0a | 0x100 | HRV byte, any (R2-11); 0 → progress | late: value ≠ 0 → send and close; tick ≥ 121 with 0 → 03 and close (R2-14) | 0x1701 | 03 at tick 121 (60.5 s) |
| 0b | 0x1000 | temperature byte as is (T1-6c) | tick 61 | 0x1701 | 0 → 03 at tick 60 |
| 0c | 0x1301 | HR, HRV, stress, temperature, BP (R2-13); HR 0 → progress | late: both HRV and stress ≠ 0 → close; tick ≥ 121 → 03 if either is 0 (R2-15) | 0x1701; stub closes 0x1300 if a new `69` arrives | 03 at tick 121 |
| 0d | 1 | raw stream (0x82e33c) | duration·2 ticks (duration = (byte3 & 0x7f)·256 + byte2, min 10 s, ≤ 32,767 s, R2-20) or not worn | 0x1701 | n/a (stream) |
| 0e | 0x20 | raw red/IR stream | as 0d | 0x20 (0x82a1fc); not-worn and new-`69` closes now include 0x20 (R2-16) | n/a |

Not worn or charging after tick 6 (any type except 06): the ring sends `69 t 01 00`, closes by map, stops the timer
and sets type 0 [V 0x82a0da-0x82a148].

Every non-06 session ends by tick 61, or by tick 121 for 0a/0c, or by the end of its duration (≤ 32,767 s) for
0d/0e.

The "Close" column is the end close at 0x82a506-0x82a51a. It is 0x1701 for every type but 03, which closes 0x20 [V].
The 0x1701 comes from the literal at 0x82a8ec, not from the `6a` pool word 0x82b20c. The not-worn/charging close uses
the map 0x82a120-0x82a13a (03 → 0x20, 09 → 0x400, 0a → 0x100, 08 → 0x200, 0b → 0x1000, 0c → its own, default 0x21
with R2-16) [V].

### 4.1 Type 06 (0x82a51c) after R2-18

The type-06 paths, by sub-command and tick:

- **Sub 1, ticks 1-20:** not worn after tick 6 → close 1, stop, `69 06 02 00`.
- **Ticks > 20** (the tick is held at 22):
  - not worn → `69 06 01 00`, close 1, S+4 = 1, S+5++;
  - worn again with S+4 = 1 → reopen 1, tick 0;
  - worn with S+4 = 0, every 2nd tick: locked → `69 06 00 bpm`, no lock → `69 06 00 00`, and S+5++ either way.
- **S+5 reaches 60** → close 1, tick 0, stop, `69 06 02 v`.
- **Sub 3** at tick > 20 turns into sub 1 (S+8 = 1, tick 22).
- **Sub 2 and 4:** the start's own close (user 1, timer) runs first.
- **Any other sub (0, 5-ff):** the start now stops the timer (0x82b444 `bne 0x82b46c`, the sub-2 path) and closes
  nothing.

The stub sets S+5 to 0 for every `69 06` frame. So one `69 06 01` gives at most 60 counted frames: about 70 s while
worn, and at most about 60 × 10.5 s with pathological wear cycling [V paths; I timing].

Today's app never sends `69 06` [V allow-list 01/03/08/0a/0b].

### 4.2 `6a` (0x82b13c) after R2-17

- **0d/0e:** close 0x1721 (was 0x1701; now includes 0x20, R2-17/M4), call 0x82f52e(0, 6000), stop, set type 1, then
  take the reply path.
- **Other types:** close by map (0c via r6 = 0x1301, default 0x21), stop, set type 0 (now also at tick ≥ 60).
- **Tick ≥ 50** (the tick is not cleared at close) → reply `6a t 00`. The reply path closes again by the byte-1 map
  (0c now takes the default, 0x21; 0x82b1aa). Byte 2 is always 0 (0x82b1b8 `strb r7`, r7 = 0) [V].

The 0c reply block with its BP call (0x82b274-0x82b2a7) is no longer reached. No `rand` and no earlier session's value
remains on any `6a` path.

---

## 5. Automatic ticks: every path stops its timer and closes its user [V]

| Tick | Paths after revision 2 | Bound |
|---|---|---|
| HR 0x8345f8 (user 0x10) | ≤ 3 wait; 4-29 not worn → 0x8347ec (close 0x10, stop); > 29: no lock and tick < 50 → wait; else read: asleep, ≥ 70 and retry 0 → tick 4 once; else store (40-220) or T1-2 → 0x834616 stop | 50 s (+ one retry ≤ 46 s asleep) |
| Stress 0x834aca (0x200) | ≤ 3 wait; 4-50 not worn → 0x834af0 (stop 0x20c0f0, close 0x200, value 0); tick 51: 0 → 0x834af0; 1-100 → store 0x834a30 then 0x834af0; > 100 → 0x834af0 | 51 s |
| HRV 0x834c54 (0x100) | ≤ 3 wait; 4-50 not worn → 0x834c76 (stop 0x20c0f8, close 0x100); > 50: 1-254 → store 0x834bbc then 0x834c76; 255 → 0x834c76; 0 and tick < 60 → wait; 0 at 60 → 0x834c76 | 60 s |
| Temperature 0x834ec8 (0x1000) | ≤ 9 not worn → stop/close; > 9 value → store, stop; tick 50 no value → T1-6b 0x834eea stop | 50 s |
| SpO2 0x834378 (0x80) | < 3 wait; 3-30 not worn → 0x8343aa (close 0x80, stop); 3-30 worn → clear 0x20c0b0 and ctx+0x18 (0x8343c4), wait; ≥ 31 value ≠ 0 → hour max/min 0x83433a, close, stop; 0 and < 65 → wait; 65 → T1-8 0x8343aa | 65 s |

Each automatic start clears its value bytes before the timer starts [I from the start code read for this file
(0x834cfc-0x834d08, 0x834b66-0x834b74); the emulator test checks it].

---

## 6. T1-10 revision 2 stub (appended at 0x847f20, 78 B, assembled in memory with `thumbasm.py` [V]; since the review fix followed by one unreachable `nop` pad `00 bf` at 0x847f6e, 80 B in the image)

```
0x847f20  1f b5        push {r0, r1, r2, r3, r4, lr}
0x847f22  41 78        ldrb r1, [r0, #1]        ; type
0x847f24  20 23        movs r3, #0x20
0x847f26  1b 02        lsls r3, r3, #8
0x847f28  9d 33        adds r3, #0x9d
0x847f2a  1b 02        lsls r3, r3, #8
0x847f2c  34 33        adds r3, #0x34           ; r3 = 0x209d34 (session S)
0x847f2e  06 29        cmp r1, #6
0x847f30  0e d0        beq 0x847f50             ; 06: byte 2 = sub-command
0x847f32  0d 29        cmp r1, #0xd
0x847f34  0e d0        beq 0x847f54             ; 0d: byte 2 = duration low byte
0x847f36  0e 29        cmp r1, #0xe
0x847f38  0c d0        beq 0x847f54             ; 0e: byte 2 = duration low byte
0x847f3a  82 78        ldrb r2, [r0, #2]        ; KEEPALIVE-BEGIN (unchanged text from revision 1)
0x847f3c  03 2a        cmp r2, #3
0x847f3e  14 d0        beq 0x847f6a             ; KEEPALIVE-END: 69 t 03 ignored
0x847f40  03 29        cmp r1, #3
0x847f42  07 d1        bne 0x847f54
0x847f44  83 22        movs r2, #0x83
0x847f46  92 03        lsls r2, r2, #0xe
0x847f48  b0 32        adds r2, #0xb0           ; r2 = 0x20c0b0
0x847f4a  00 21        movs r1, #0
0x847f4c  11 70        strb r1, [r2]            ; T1-10c
0x847f4e  01 e0        b 0x847f54
0x847f50  00 22        movs r2, #0
0x847f52  5a 71        strb r2, [r3, #5]        ; S+5 = 0 (type-06 frame budget)
0x847f54  da 79        ldrb r2, [r3, #7]        ; running type
0x847f56  0c 2a        cmp r2, #0xc
0x847f58  03 d1        bne 0x847f62
0x847f5a  13 20        movs r0, #0x13
0x847f5c  00 02        lsls r0, r0, #8
0x847f5e  eb f7 fe ff  bl 0x833f5e              ; hr_close(0x1300)
0x847f62  0f bc        pop {r0, r1, r2, r3}
0x847f64  e3 f7 a0 f9  bl 0x82b2a8              ; cmd_69_measure_start(frame)
0x847f68  10 bd        pop {r4, pc}
0x847f6a  04 b0        add sp, #0x10
0x847f6c  10 bd        pop {r4, pc}
```
Bytes: `1fb5417820231b029d331b02343306290ed00d290ed00e290cd08278032a14d0032907d183229203b0320021117001e0`
`00225a71da790c2a03d113200002ebf7feff0fbce3f7a0f910bd04b010bd`. No refusal, no reply of its own, no literal pool,
no loop.

The stub stores to two places only: 0x20c0b0 (type 03 starts) and 0x209d39 (type 06 frames). The first BL (0x847f5e)
runs at sp = entry − 24. The second (0x847f64, after `pop {r0-r3}`) runs at entry − 8. Both are 8-byte aligned
(critique N1). `--no-keepalive` still drops exactly the three KEEPALIVE lines.

---

## 7. Battery model (map-schedule §8-§9 method; `life = 7 d / ((1 − s) + s·D/D0)`, SpO2 seconds ×2)

D is the sensor time in seconds per hour, with SpO2 seconds counted twice. One revision-2 hour adds up as:

- 10 HR spots × 30 s (T2-3) = 300;
- :00 HR + temperature + stress + HRV = 60 (HRV stops by tick 60 with no value, critique N5; 51 with a value);
- :30 HR + temperature + stress = 51;
- :32 SpO2 31 s (value from tick 31) to 65 s (no value), ×2;
- wear checks 5.

| Case | D (s/h) | D/D0 = 320 | s 0.4 / 0.6 / 0.8 (days) | D/D0 = 209 | s 0.4 / 0.6 / 0.8 (days) |
|---|---|---|---|---|---|
| typical: 300 + 60 + 51 + 31×2 + 5 | 478 | 1.494 | 5.85 / 5.40 / 5.02 | 2.287 | 4.62 / 3.95 / 3.45 |
| SpO2 never gives a value: 300 + 60 + 51 + 65×2 + 5 | 546 | 1.706 | 5.46 / 4.92 / 4.47 | 2.612 | 4.26 / 3.56 / 3.06 |
| best (HRV value by 51): 300 + 51 + 51 + 31×2 + 5 | 469 | 1.466 | 5.90 / 5.47 / 5.10 | 2.244 | 4.67 / 4.01 / 3.51 |
| only HR on: 12 × 30 + 5 (= revision 1 option B) | 365 | 1.141 | 6.63 / 6.46 / 6.29 | 1.746 | 5.39 / 4.83 / 4.38 |

All rows but the last assume every automatic measurement is on in the ring's settings. 1.0 switches nothing on
(critique N6). The rows were recomputed with Python [V arithmetic].

Example: typical, D0 = 320, s = 0.6: 7 / (0.4 + 0.6 × 478/320) = 7 / (0.4 + 0.896) = 5.40 days. Sensor-on time is
about 447 s/h (12.4 %). Each failed HR spot adds 20 s (50 instead of 30).

Not modelled: the sleep engine's own HR runs and the asleep retry (both lengthened by T2-3), and `69` sessions from the
app. s and the factor 2 are assumptions.

---

## 8. Residuals after revision 2 (kept, labelled, not hidden)

1. SpO2: 99 % smoother start.
   - Fixed in the second fix round (review finding honesty F2, option (a)). A library value is used only after 14
     smoother updates since the last reset, including a mid-run reset on a block with status ≠ 2. So the remaining
     pull toward 99 % is below 1 point for true 70-99 % (≤ 0.88; stored integer ≤ true + 0.875) [V arithmetic,
     emulator].
   - A reset too late in a session leaves no value (0 stored; live status 03). This also holds for a live `69 03`
     that had settled before the reset (third fix round: the reset clears 0x20c0b0) [V H2c].
   - Joining an SpO2 module that already runs does not reset the library, so the count goes on [V].
   - The wrapper still returns its "previous value of this session" on −1/> 100. R2-2 clears that value during ticks
     3-30, but the clear runs in the timer task. It can be lost if it preempts `hub` between 0x835ba8 and 0x835828,
     which moves the boundary back about 1 s per lost clear [I race].
   - There is no oximeter check. App label: "SpO2 (library, unvalidated)".
2. HRV, stress and RR: the library has no beat detection. After R2-19, RR = 60000/HR in 40 ms steps, and HRV and
   stress are statistics of HR changes. There is no value at steady HR, and stress is 60-99 for small changes
   (formula 100 − x for x ≤ 40) [V formula; I how often]. Label "derived from HR changes, not beat-to-beat".
3. BP and blood sugar are formulas. BP comes from HR now, the HR at the previous BP call, a running average and base
   105. Blood sugar comes from the profile value at 0x208b5e and the last SpO2 byte. Label "formula, not measured".
4. (Removed in the critique round: `6a` replies now carry value 0, R2-17.) A `6a` sent after a session ended still
   gets a reply when the old tick is ≥ 50 (the tick is not cleared at close); the reply holds no value.
5. Shared user bits.
   - A `69` or `6a` end closes by map (0x21, 0x1301, 0x1721, …). That also closes automatic HRV/stress/temperature
     (0x100/0x200/0x1000) and a workout's user 1 (`77`) if they run at that moment, and those runs then end with no
     value [V close maps; I how often].
   - The stub's (d) close of 0x1300 belongs here too, because it runs before `cmd_69_measure_start`'s checks. If that
     start fails on calibration (0x82b322-0x82b32e, reply 02), the 0c session was closed anyway (0x82b304) and its
     type overwritten (0x82b314). If it replies 01 (not worn) first, the 0c session runs on without 0x1300 and ends
     by its own bound (critique S6).
   - Nothing is left unbounded.
6. `69 00` interrupted by another `69` leaves user 1 on, because type 0 makes the start skip the close at 0x82b2ec.
   User 1 stays on until the first of:
   - the next `6a` with byte 1 ∉ {03, 08-0c} (the app sends `6a 01` after each measurement
     [V `RingConnection.kt` 1072]);
   - the normal end of the next `69` session other than 03/0e (end close 0x1701 includes user 1,
     0x82a506-0x82a51a);
   - the end of a `77` workout;
   - charging (`hr_abort_all`) [V close maps].

   With `69 06 <0|5-ff>` as the interrupting frame, the timer is now stopped (R2-18, 0x82b444). Today's app never
   sends `69 00`. A fix needs a session-active flag or a type rewrite (doc 20 §2.3).
7. (Removed in the critique round: no lock now ends with status 03 at tick 60, R2-10 0x82a18a.)
8. A `69 03` and the hourly automatic SpO2 at the same time share 0x20c0b0 and ctx+0x18 [I rare].
9. Type 06 restarts on re-wear within one request (bounded by the 60-frame budget).
10. 0d/0e last up to the duration the app asks for, at most 32,767 s (9.1 h, R2-20); they still close on not worn.
