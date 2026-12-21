# 16 - Security audit: the fixed key, and what anyone within Bluetooth range can do

**In plain words:** this doc asks what a stranger near the ring can do to it. The fixed encryption key found in the
Bluetooth stack is not a risk on this ring, because no code that handles incoming Bluetooth data can reach it. The
real problem is that the ring has no access control. While your phone is not connected, anyone in Bluetooth range can
install any firmware, read or write its memory, and erase or write almost any flash sector (the last one through an
update-channel bug that our u1 image closes). Keeping the phone connected blocks this, because the ring accepts
only one connection. Every fix fits in the app image.

This is a static, defensive audit of the test R09. It uses the vendor image and dumps of the ring. Nothing was sent
to the ring for this work.

The audit followed three lines of investigation:

- what the key is for;
- whether incoming Bluetooth data can reach it;
- where secrets are stored.

Two independent checks then repeated the reachability result. The main claims below were re-checked by hand and are
marked ✔.

The working notes and the read-only scripts (`key_*.py`, `key_check_*.py`) are not published. **No key bytes,
Bluetooth address or bond values appear in this doc.**

Labels: **confirmed** means seen in code or data at the given address. **inferred** means a reasoned guess.

Terms used below:

- **6E40** (the command channel) and **DE5B** (the bulk channel) are the two channels the phone app uses to talk to
  the ring ([doc 02](02-cmd-6e40.md), [doc 03](03-bulk-de5b.md)). DE5B also carries firmware updates.
- **FTL** (flash translation layer) is Realtek's small flash store. It holds the settings, the user config and the
  Bluetooth bond keys.
- **LTK** (long-term key) and **IRK** (identity resolving key) are the pairing keys the ring and phone share.
- **h1** is the hardened app image and **u1** its update-path step ([doc 17](17-hardening.md)).

---

## 1. Bottom line

1. **The fixed key in the Bluetooth stack is not a risk on this ring.** It belongs to a Realtek feature, the "Vendor
   Service" handshake, that this ring does not use. No code that handles incoming Bluetooth data can reach it.
2. **The real exposure is elsewhere: the ring has no access control at all.** While your phone is *not* connected,
   anyone within Bluetooth range can connect without pairing. They can then:
   - install any firmware. The update is not signed and needs no pairing; we did exactly this in steps 0-3b without
     pairing.
   - write to any memory address with 6E40 `bf`.
   - read any memory with `c0` or `cd`, including the pairing keys shared with your phone.
   - erase or write almost any flash sector, or crash the ring, through a buffer overflow in the update channel,
     without installing anything ([doc 17](17-hardening.md) §3). The only sectors out of reach are the
     write-protected system config, 0x800000-0x800fff ([doc 15](15-system-images.md) §1). *(Closed by u1; still
     present in the vendor image.)*
   - store over-long identity fields with DE5B `5a 02` (found during the R12 audit). The ring later copies these
     fields by their own length into fixed buffers, and saves the bad field to flash (section 3 and
     [doc 19](19-r12-audit.md) §9.2). Not closed by u1.
3. All of this can be fixed in the app image alone. The fixes go into the existing R4 roadmap item, extended (section
   5). Until then, **keeping the phone connected blocks other devices**, because the ring accepts only one
   connection.

---

## 2. The fixed key (stack image, 0x80e748)

**What it computes (confirmed).** Stack API 0x0003 (0x80e70c) works in place on a 16-byte buffer:
`X := AES256-Encrypt_K(AES256-Decrypt_K(X) + 1 in every byte)`, where K is the 32-byte constant.

- ROM 0x6926 is AES-256 decrypt and ROM 0x68ca is AES-256 encrypt. Each handles one block on the hardware AES engine
  at 0x40014000. There are no software AES tables anywhere.
- The ROM image loader proves the direction: it decrypts the ROM patch with direction 0.
- ✔ The handler copies K with `adr` at 0x80e716.

**What it is for (inferred, strong).** It is `BTIF_VendorGetResponse`, the challenge-response step of the "Vendor
Service" handshake in Realtek's remote-control SDK. A peer writes a 16-byte challenge to characteristic 0xA001 and
gets this response back. The evidence:

- the signature and the 16-byte size;
- the neighbouring BTIF ids;
- its position after the AES routines in public RTL8762C ROM symbol lists.

**Not reachable (confirmed by the investigator and by both independent checks).**

- The only call with id 3 is the app shim at 0x83b7fc (`movs r0,#3; bl 0x4926`), and nothing calls that shim.
- All 182 calls to the API dispatcher are in the app and use constant ids. None takes its id from received data.
- No word anywhere equals 0x80e70c/0x80e70d. The only branch to it is the dispatcher's own id-3 case.
- It is never reached from the stack's receive handlers (HCI and vendor events, L2CAP, ATT/GATT, SMP) or from any app
  GATT callback (all 7 services).
- The Vendor Service UUID and characteristic 0xA001 don't exist on this ring.

**Limits of the proof:**

- ROM above 0x41000 and any heap above 0x20ffff were not dumped. Where the heap starts is an open question
  ([doc 01](01-boot-os.md) §14).
- The app slot was analysed from the vendor file, and that file is what ran on the ring. Phase A read the ring's whole
  app image, 0x826000-0x847e0b, and it equals the file apart from the `not_ready` bit at 0x826002. u1, installed
  later, is this image plus the DE5B receive bound ([doc 17](17-hardening.md)).
- The proof covers code paths, not memory corruption. With `bf` (section 3) anything can be redirected anyway.

**Also (confirmed):**

- K occurs nowhere else, and neither do its halves or quarters, in any byte order, in any image, config, FTL or RAM.
- It is not derived per device, so **it is the same on every ring with this stack build** (inferred). It protects
  nothing on this ring.

---

## 3. What a nearby device can do today (ranked)

Every row needs two things: the attacker is within Bluetooth range (about 10 m), and the ring is not connected to the
phone. The stack allows only **1 connection** ([doc 15](15-system-images.md) §2). Parts of the protocol are public,
through community projects for Colmi rings.

| Risk | What | Evidence | Effect |
|---|---|---|---|
| **High** | **Unsigned firmware update** over DE5B, no pairing needed | confirmed (SHA-256 digest only, no signature); RX characteristics have permission 0x10 = write with no security (✔ 0x845588 6E40, 0x8454c4 DE5B; stack check 0x816838 treats it as no requirement); our steps 0-3b ran unpaired | someone can replace the firmware: fake readings, data theft, or a broken image (a brick if it also breaks Bluetooth) |
| **High** | **6E40 `bf`: write up to 8 bytes to any address** | ✔ confirmed: handler 0x82a8ca takes a big-endian address from bytes 1-4 and `memcpy`s bytes 6.. (length ≤ 8) | can overwrite RAM function pointers, so running arbitrary code is likely (inferred); also a crash or reboot |
| **High** (added, [doc 17](17-hardening.md) §3) | **DE5B receive overflow:** one crafted frame (sent as several GATT writes) overruns the 0x504-byte reassembly buffer into the update state | confirmed in emulation on the vendor image: it overwrites `ota_status_cb` (a call to any address) or forges the update counters, so the next `03` chunk erases and writes **almost any flash sector** (all but the write-protected system config 0x800000-0x800fff, [doc 15](15-system-images.md) §1: FTL keys, OEM config, app header) | a brick, code execution, or key theft, with no pairing and without installing an image. Fixed by u1; every other row still applies to u1 |
| **Medium-high** | **Read any memory:** `c0` (≤ 512 bytes), 6E40 `cd 01` (≤ 14 bytes), DE5B `62`, DE5B `5b` (stack) | `c0`: confirmed, no address check (our dumps prove it reads ROM, RAM and all flash; unmapped addresses reboot the ring). `cd 01` 0x82ac3a: confirmed. DE5B `62`: **confirmed in emulation** (wrapping 32-bit add from 0x850000; the ROM-patch hook only checks the 512 KB bound; `61` can first copy 64 KB of RAM into flash). `5b`: sends uninitialised stack ([doc 17](17-hardening.md) §3) | exposes the **pairing keys shared with your phone** (in the FTL, page 0x84b000: ring LTK, phone LTK, phone IRK), health history, Bluetooth address and factory key fields |
| **High** (added, [doc 19](19-r12-audit.md) §9.2; effect inferred) | **DE5B `5a 02`: identity fields stored without a length limit** | confirmed in code by two independent static passes: the store at 0x82ed4a..0x82ed5c copies the frame's length byte (up to 255) into fixed fields (20, 24, 6 bytes) with no end marker. Later copies by string length into fixed buffers: update `03` (32-byte stack buffer, saved registers 56 bytes away), the Device Information read 0x82d884..0x82d894, `5a 01`, and the advertising-name build at every start. **Not tested in emulation.** How far an overrun gets is inferred from the stack layout | a crash, possibly at every start because the field is saved to flash (inferred); code execution cannot be ruled out. **Still open in u1.** h1's H1a gate refuses `5a 02/04` and closes the route; h1 should also cap the copies. *(Later: a second radio writer of the same block, 6E40 `18 x2`, copies up to 243 bytes; h1's `18 02/12/22/32` gate closes it; [doc 19](19-r12-audit.md) §9.2.)* |
| Low | The fixed AES constant (section 2) | confirmed unreachable | none on this ring |
| Low | OEM config cfg+0x238 (32 bytes) | read only by the dead function `dfu_aes_decrypt_buf` 0x826bb0 (no callers). It probably equals the public Realtek SDK default OTA key (inferred) | none in this build |
| Low | Boot-time image key (ROM patch decryption) | derived from factory fields FT1/FT2 (0x80032b, 0x80033d) and a ROM constant at 0x41140 | the patch code is the same on every ring of this build; decrypting it gains nothing |

**What the pairing keys mean (inferred):** with the LTKs, someone who recorded the phone↔ring radio traffic could
decrypt it, or pretend to be the phone or the ring.

**Not stored:** the ring's own IRK (FTL logical 0x2c) is empty. Privacy is off, so the ring uses its fixed public
address ([doc 07](07-ble.md) §4).

---

## 4. What you can do now, without new firmware

- **Keep the phone connected.** The ring accepts one connection, so while the phone is connected nobody else can
  connect (inferred from max links = 1: no second link is possible).
- **Don't leave the ring unconnected for long** in crowded places. Where needed, use the vendor app's power-off rather
  than leaving it advertising.
- **Keep any flash dump private.** It contains the pairing keys.

---

## 5. Fixes in the app image (item 1 built into h1; items 2-3 not built)

> **Update:** item 1, plus a bound for the receive overflow, is designed, built and emulation-tested as
> the **h1** image (and its update-path step **u1**). Item 2 is designed as H2, not built. See
> [doc 17](17-hardening.md).

The items are ranked by benefit against risk. Each one can be done in the app image alone.

1. **Extend the `r4-debug-gate` draft**:
   - disable `bf`, `cd`, `ce` (already in the draft);
   - **add DE5B `60`-`63`** in `patches/drafts/r4-de5b-raw-flash-gate.patch`. It has four sites. For `62` the edit is
     0x82f2a4 `92 e0` → `86 e7`, `b 0x82f1b4`, a branch to the dispatcher's default status reply. It is part of h1,
     emulation-tested and covered by the update-path review ([doc 17](17-hardening.md) §2, §5.1-5.2);
   - **turn `c0` into an allow-list instead of removing it.** It would allow only the app slot, the temp bank and the
     exact phase-E RAM windows. That excludes the FTL, 0x800000-0x801fff, the flash alias, peripherals and the RAM
     copies of key fields (0x20d234-0x20d241, 0x20039c, 0x202cf1).

   Low risk; nothing on the update path changes.
2. **Authenticate firmware updates.** The ring would require a user key before it accepts DE5B `02`: a
   challenge-response with a key compiled into the user's image.
   - This touches the **update path**, the one place where a mistake can lose the way back. So it needs a full design,
     the fake-ring tests (including "wrong key is refused, right key works, restore still works"), and a pathcheck
     review.
   - It ships only after items 1 and 3 have run for a while.
3. **Require encryption on the two RX characteristics** (permission 0x10 → 0x80).
   - It stops drive-by connections. But with Just Works pairing (pairing with no PIN or confirmation step), anyone can
     still pair while the phone is away.
   - The ring has one bond slot, so the PC tools would have to pair and would push the phone out.
   - It is useful only together with item 2.

**Impact on our own tools:**

- The `c0` allow-list keeps ringread phase A, phase E and the post-update check reads (0x826174, 0x82fa60, 0x84e000).
  It breaks phases B, C and D.
- Removing `c0` entirely breaks all of them.
- `fwupdate.py` is unaffected by item 1. It needs the key for item 2, and pairing for item 3.

---

## 6. Open questions

- ~~Confirm DE5B `62`'s wrap-around read in the emulator~~ Done: confirmed, and gated in h1 ([doc 17](17-hardening.md)).
- Is FT1 different on another R09? Comparing only a hash of 0x80032b..+16 between two rings would settle it.
- What does the stack do with the single bond slot when a second device pairs? Item 3 of section 5 needs this answer
  first.
- Can `c0` read the hardware AES key registers (0x40014010-0x40014027)? Not tested: it would need peripheral reads.
- ROM above 0x41000 and any heap above 0x20ffff were not dumped. The reachability proof in section 2 is complete for
  everything that was dumped.
- Confirm the `5a 02` identity-field overrun (section 3) in the emulator, on the vendor image and on h1. Then decide
  the cap for the copies ([doc 17](17-hardening.md) §9).
