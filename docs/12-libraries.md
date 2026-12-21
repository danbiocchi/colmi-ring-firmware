# 12 - Library code, veneers and reclaimable flash (gap package 3)

**In plain words:** this doc names 39 functions in the R09 firmware that earlier passes left unnamed. None of them is
Colmi's own app logic: they are a compression library (minilzo), parts of the compiler's C library (printf, floating
point, memory copy) and small stubs that call into the chip's ROM. Many of them are dead: no live code ever reaches
them. The dead code and its strings add up to about 2.7 KB of flash that a modified firmware can overwrite in place
with new code. This doc lists those blocks and the few words inside them that must stay.

Firmware: `RT09CR2_3.00.03_260929.bin` (R09, hw RT09CR2_V3.0). Static analysis only.

Symbols: `tools/ghidra/symbols/10-gap3.csv`.

Reference-scan tool: `tools/gap3_refs.py` (new).

The package covers 39 functions that the earlier subsystem passes left unnamed. All of them are third-party library
code or compiler/SDK glue, not Colmi application logic:

| Group | Functions | Origin | Live? |
|---|---|---|---|
| LZO | 0x82fa00..0x82fb5a, 0x82fdc4, 0x8300c8, 0x83048c | **minilzo 2.09** (Feb 04 2015), compiled in full | Only `lzo_init_v2`, `_lzo_config_check`, `u2p` and `lzo1x_decompress` are used, and only by the disabled touch-panel transfer. Everything else here is dead |
| C string glue | 0x83df38, 0x83df44, 0x83df50, 0x83f108, 0x83f14e | armcc C library `memcpy`/`memmove`/`memset`, `__aeabi_memmove(4)` | Dead. They are reached only from the dead LZO wrappers |
| printf | 0x83dba8..0x83dd0c, 0x840808, 0x83efe0, 0x83f09a, 0x83f0c0, 0x83f100, 0x83f19e | armcc standard library (armlib) `__2sprintf`/`__2snprintf` printf engine | Live. Used by `sprintf` 0x83db48 and `snprintf` 0x83db70 to build the advertising name |
| soft-float / errno | 0x83e1e8, 0x83e30a, 0x83e970, 0x83efca, 0x83f358, 0x845188 | armcc fplib (v6-M) and errno helpers | The dadd/dsub cores, `_fsub_mag` and `__aeabi_errno_addr` are live. `__aeabi_drdiv`, `__read_errno` and the `__aeabi_fsub` entry are dead |
| ROM API veneers | 0x83b958, 0x83c17c, 0x83c428, 0x83c652, 0x83c694, 0x83c6c6 | Realtek SDK romapi shims that Ghidra split in the wrong place | All dead |

Terms used below:

- **Live** code is reached (by a call, branch or pointer) from other live code. **Dead** code has no references at
  all, or only references from code that is itself dead (see §1).
- A **veneer** or **shim** is a tiny function that only forwards a call, here into the chip's mask ROM.
- **Soft-float** is floating-point math done in software, because the CPU has no floating-point unit.

## 1. Method (confirmed)

`gap3_refs.py <fw> <addr>...` proves a function dead. It scans the whole image, including the RAM init-data copy at
0x846fb0 and every literal pool, for each way code can reach an address:

- 32-bit BL and B.W, decoded at every halfword
- 16-bit B and B<cond>
- 32-bit words equal to the address or address|1 (function-pointer tables, structs, init data)
- `adr` instructions
- `ldr rX,[pc,#k]` followed by `add rX,pc` pairs. armcc builds the function pointers it passes to printf this way
  (position-independent). The scan finds sprintf's `_sputc` at 0x83db50, snprintf's `_snputc` at 0x83db82 and the
  format reader at 0x83f0a8, which shows it handles that case.

"Dead" below means 0 references of any kind, or references only from code that is itself dead.

The mask ROM cannot call application code except through pointers the app registers. Every such registration would
show up as a literal or PC-relative reference.

## 2. LZO: minilzo 2.09 (confirmed)

The layout matches minilzo.c 2.09 exactly, in source order:

| Address | Name | Notes | Status |
|---|---|---|---|
| 0x82fa00 | `__lzo_ptr_linear` | returns the pointer as an integer | dead (only caller is 0x82fa06) |
| 0x82fa06 | `__lzo_align_gap(ptr,size)` | 0 unless size is a power of 2 ≥ 2 | dead |
| 0x82fa38 | `lzo_copyright` | returns "2.09". minilzo defines the copyright string as the version string, which is why "2.09" appears twice at 0x845980/0x845985 | dead |
| 0x82fa3c | `lzo_version` | returns 0x2090 | dead |
| 0x82fa40 / 0x82fa48 | `lzo_version_string` / `_lzo_version_string` | "2.09" | dead |
| 0x82fa44 / 0x82fa4c | `lzo_version_date` / `_lzo_version_date` | "Feb 04 2015" | dead |
| 0x82fa50 | `lzo_adler32` | NMAX 5552, BASE 65521, unrolled ×16 | dead |
| 0x82fb1e..0x82fb5a | `lzo_memcmp/memcpy/memmove/memset` | thin wrappers over libc | dead (`lzo_memset` is called only by the dead compressor) |
| 0x82fb6e | `u2p` (already `lzo_ptr_add`) | | live (config check) |
| 0x82fb74 | `_lzo_config_check` (already named) | | live |
| 0x82fd1a | `__lzo_init_v2` (already named) | checks sizes 2,4,4,4,4,4,4,4,24 | live (`de5b_mailbox_init` 0x82e74a) |
| 0x82fdc4 | `lzo1x_1_do_compress` | LZO1X-1 core, 1<<14 u16 hash dictionary | dead (only caller is 0x8300c8) |
| 0x8300c8 | `lzo1x_1_compress` | blocks of ≤ 49152 bytes, `lzo_memset(wrkmem,0,32768)`, end marker `11 00 00` | dead |
| 0x830292 | `lzo1x_decompress` (already named) | unchecked decoder | live (DE5B `32`, 0x82e8da) |
| 0x83048c | `lzo1x_decompress_safe` | bounds-checked. Returns -4 input overrun, -5 output overrun, -6 look-behind overrun, -8 input not consumed | dead |

The earlier guess was right. The two functions with no callers are:

- the LZO1X-1 **compressor** (0x8300c8, with its core at 0x82fdc4)
- **`lzo1x_decompress_safe`** (0x83048c)

The vendor linked the whole of minilzo, and armcc did not drop the unused functions. It was not built with per-function
sections.

Notes for firmware work:

- The touch-panel path (DE5B `30`-`34`, doc 03 §4.10) uses the **unchecked** `lzo1x_decompress` on data received over
  BLE, even though `lzo1x_decompress_safe` is already in the image.
  - The path is disabled (`tp_capability_get` always returns 0), so this does not matter on this ring.
  - If a modified firmware ever enables it, change the BL at 0x82e8da to call 0x83048c instead.
  - Both functions take the same arguments, but the safe one reads `*out_len` as the size of the output buffer, so the
    caller must set it first.
- If touch-panel support stays disabled, `lzo1x_decompress`, `__lzo_init_v2` and `_lzo_config_check` are dead in
  practice too (about 1.1 KB more). They still have references, so removing them also means removing the call from
  `de5b_mailbox_init` and the DE5B `32` handler.

## 3. printf engine (confirmed behaviour; armlib names inferred from behaviour and sizes)

`sprintf` (0x83db48, already `ble_sprintf`) and `snprintf` (0x83db70) are armlib `__2sprintf` / `__2snprintf`. That is
the "variant 2" printf the compiler picks when no format uses floating point. The conversions it supports are linked in
as `.ARM.Collect$$_printf_percent` sections at the very start of the code, which is why `_printf_percent` sits at
0x826410.

```
sprintf/snprintf -> _printf_char_common 0x83f09a (state on the stack, getc 0x83f090, putc _sputc/_snputc)
  -> __printf 0x83dd0c  (flags, width, precision, '*', upper-case -> flag 0x800)
       -> _printf_percent 0x826410: 'd' -> _printf_int_dec 0x83dc48 -> __rt_udiv10 0x83f19e
                                    'x' -> _printf_int_hex 0x83dcb4
                                    's' -> _printf_string 0x83f100 -> _printf_cs_common 0x83f0da -> _printf_str 0x83dbf6
       int paths -> _printf_int_common 0x83efe0;  padding: _printf_pre_padding 0x83dba8 / _printf_post_padding 0x83dbd4
```

The printf state is 0x3c bytes on the stack:

| Offset | Field |
|---|---|
| +0x00 | flags: 1 `-`, 2 `+`, 4 space, 8 `#`, 0x10 `0`, 0x20 precision given, 0x800 upper case |
| +0x04 / +0x08 | putc function and its argument |
| +0x0c / +0x10 | getc function (0x83f090) and the format pointer |
| +0x14 | wide-char mode (the wide path is compiled out) |
| +0x18 | width |
| +0x1c | precision |
| +0x20 | characters written |
| +0x24 | digit buffer |

Tables:

- The flag table is at 0x8469fa (indexed by character from 0x20).
- The digit tables are at 0x8469d2 `0123456789ABCDEF@0X` and 0x8469e6 `0123456789abcdef@0x`.
- The sign strings `""`, `"-"`, `"+"`, `" "` are at 0x83dca4.

**Practical consequence for modified firmware:** only `%d`, `%x`/`%X` and `%s` work, with flags, width and precision
(`%02X` and `%-8s` are fine).

- `%u`, `%c`, `%p`, length modifiers such as `%ld` (not parsed) and all floating-point formats print the conversion
  letter literally.
- `_printf_int_dec` contains a `%u` path and `_printf_char` (0x83f0f0) exists, but `_printf_percent` never dispatches
  to them. To add one, extend the compare chain at 0x826410.
- The upper-case handling in `__printf` (0x83ddf0) has two side effects: `%D` and `%S` work like `%d` and `%s`, and an
  unknown upper-case conversion is printed in lower case (`%U` prints `u`).
- An unknown conversion consumes no argument and drops the `%`, flags and width. `%%` prints `%` this way.

## 4. Soft-float, errno and string glue (confirmed)

- `__aeabi_dadd` / `__aeabi_dsub` / `__aeabi_drsub` (0x83e4e0 / 0x83e4fa / 0x83e510) look at the operand signs. They
  call either `_dadd_mag` 0x83e1e8 (magnitudes add) or `_dsub_mag` 0x83e30a (magnitudes subtract, then renormalise).
  Both are live. The armlib-internal symbol names are not recoverable, so these names are descriptive.
- `__aeabi_fadd` 0x845040 calls 0x845188 when the signs differ. 0x845188 is the body of **`__aeabi_fsub` (entry
  0x84517c, which Ghidra missed)** after its sign test.
  - `__aeabi_fsub` itself has no callers.
  - Only two pieces are dead: its 12-byte prologue 0x84517c-0x845187, and the 6-byte opposite-sign stub
    0x8451ce-0x8451d3 (`eors r1,r5; bl 0x84504c`, into the same-sign path of `__aeabi_fadd`).
  - `_fsub_mag` is live, and so is 0x8451d4-0x8451e7. The `beq` at 0x8451ca (the rounding tie check) jumps there, just
    as 0x845070 in `__aeabi_fadd` reaches 0x845094 right after its own BL.
  - The body ends at 0x845247. Ghidra's FUN_00845188 (186 bytes) misses the tail 0x845242-0x845247, which 0x84519e
    branches to.
- `__aeabi_drdiv` 0x83e970 (swaps the operands, then calls `__aeabi_ddiv`) is dead.
- errno is at 0x20dc38. `__aeabi_errno_addr` 0x83f358 (4 bytes) is live through `__set_errno` 0x83efd4.
  `__read_errno` 0x83efca is dead.
- `memcpy` 0x83df38, `memmove` 0x83df44 and `memset` 0x83df50 are C wrappers that return `dst`. They wrap:
  - ROM `__aeabi_memcpy` 0x3f848
  - the app's `__aeabi_memmove` 0x83f14e / `__aeabi_memmove4` 0x83f108
  - the ROM word-fill 0x3f8f6 `(dst, n, word)`

  The application calls the ROM routines directly everywhere. So this whole chain is used only by the dead
  `lzo_memcpy/memmove/memset` wrappers, and it is dead too.

## 5. ROM API veneers (confirmed)

Each of the six 10-byte "veneers" really starts earlier than Ghidra thinks. armcc moved the argument shuffle and
`ldr r0,=<group base>` in front of the `push`, and Ghidra started the function at the `push`.

- Four shims start 4 bytes early (`mov r1,r0; ldr`).
- 0x360d starts 2 bytes early (only the `ldr`, no argument moved).
- 0x3a02 starts 6 bytes early (`mov r2,r1; mov r1,r0; ldr`, two arguments).

In every case the halfword before the true entry is a `pop {..,pc}` or an unconditional `b`, so the entry cannot be
reached by falling through:

| Ghidra address | True entry | API id | Group |
|---|---|---|---|
| 0x83b958 | 0x83b954 | 0x3002 (1 arg) | 0x30xx le_gap |
| 0x83c17c | 0x83c17a | 0x360d (no arg forwarded) | 0x36xx bond manager |
| 0x83c428 | 0x83c424 | 0x3802 (1 arg) | 0x38xx (unknown) |
| 0x83c652 | 0x83c64e | 0x390f (1 arg) | 0x39xx (unknown) |
| 0x83c694 | 0x83c68e | 0x3a02 (2 args) | 0x3axx (unknown) |
| 0x83c6c6 | 0x83c6c2 | 0x3a05 (1 arg) | 0x3axx (unknown) |

A scan for the same pattern (`tools/vfy_gap3.py <fw> --shims`) finds exactly one more shim,
`romapi_3104_server_register_app_cb` at 0x83bac4. It is already named at its true entry and is live (BL from 0x82d70e).

All six shims above have 0 references at the Ghidra address, at the true entry, and (for 0x3a02) at 0x83c690. So the
earlier shim inventory (203 shims, doc 07 §1) missed these six unused ids. They do not change the list of used ROM
APIs.

## 6. Reclaimable flash (confirmed sizes; space can be reused in place without relinking)

The canonical free-space numbers are in doc 15 §1.1. This table lists reclaimable code inside the app.

Planned use so far: H2 (designed, not built) would put its code in the LZO compressor block at 0x82fe3c-0x830291, with
a key window at 0x830270-0x83028f ([doc 17 §8](17-hardening.md)).

The flash image has little free room:

- Code ends at 0x845247 (one literal word follows at 0x845248).
- Tables run up to 0x846fb0.
- The RAM init data follows, up to the image end.
- The only free app-slot space is 0x847e0c-0x849fff (doc 15 §1.1).

A patched firmware cannot easily delete code from the middle, because every PC-relative BL after it would move. Dead
code can instead be **overwritten in place** with new functions. Each block below is contiguous:

| Block | Bytes | Must keep inside the block |
|---|---|---|
| 0x82fa00-0x82fb6d (LZO ptr, version, adler32, str wrappers) | 366 | nothing |
| 0x82fdc4-0x830291 (LZO1X-1 compressor) | 1230 | words at **0x82fe34** (0x00008180) and **0x82fe38** (0x83828180). Live `_lzo_config_check` loads them (0x82fc2a, 0x82fcfc) |
| 0x83048c-0x830787 (`lzo1x_decompress_safe`) | 764 | word at **0x830708** (0x00000801). Live `lzo1x_decompress` loads it (0x830328) |
| 0x83df38-0x83df6b (memcpy/memmove/memset wrappers) | 52 | nothing |
| 0x83f108-0x83f19d (`__aeabi_memmove4`/`__aeabi_memmove`) | 150 | nothing |
| 0x83e970-0x83e983 (`__aeabi_drdiv`) | 20 | nothing (0x83e984 is a literal of `__aeabi_ddiv`, outside the block) |
| 0x83efca-0x83efd3 (`__read_errno`) | 10 | nothing |
| 0x83f0f0-0x83f0ff (`_printf_char`) | 16 | nothing |
| 0x84517c-0x845187 + 0x8451ce-0x8451d3 (`__aeabi_fsub` entry and its opposite-sign stub) | 18 | nothing (0x845188-0x8451cd and 0x8451d4 onward are live) |
| six romapi shims (0x83b954, 0x83c17a, 0x83c424, 0x83c64e, 0x83c68e, 0x83c6c2) | 84 | their literal slots are shared with live shims and sit outside the shims |
| strings 0x845980-0x845995 ("2.09", "2.09", "Feb 04 2015") | 22 | nothing |
| **Total** | **2732 bytes (≈ 2.7 KB)** | the largest single block is 1.2 KB |

The block contents were checked with `tools/vfy_gap3.py <fw>`. It looks for branches, PC-relative literal loads and
pointer words from outside each block that land anywhere inside it, not only at the entry. The only hits are:

- the ones listed under "must keep"
- the dead-to-dead calls
- the live `beq` 0x8451ca -> 0x8451d4 (the reason that block shrank to 6 bytes)
- one false positive: string bytes at 0x82f9d4 that happen to decode as an `ldr`

If touch-panel support stays off, removing `lzo1x_decompress`, `__lzo_init_v2`, `_lzo_config_check` and `u2p` frees
about 1.1 KB more (506 + 170 + 422 + 6 bytes) (see §2). Then the three "must keep" words no longer matter, and
0x82fa00-0x830787 becomes one free run of about 3.4 KB.

## 7. Open points

- The armlib-internal names of the dadd/dsub/fsub cores. The behaviour is clear, but the original symbols are not in
  the image.
- What ROM API ids 0x3802, 0x390f, 0x3a02, 0x3a05 and 0x360d do. They are never called, so this only matters for
  future firmware that wants to use them.
