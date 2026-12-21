"""knownbuilds.py -- every build this project knows, by sha256, and which of them a ring may run, receive or be given.
Data plus small pure functions; no Bluetooth. The only I/O is self_check() reading build.py's PUBLISHED table
(parsed with ast, never run). Owner: M2. Interfaces: scratch interfaces.md section 3.1.

    m = identify("r09", inflash_bytes)                 # D6: exact sha256, or undo only the name / greeting text
    h = identify_by_header("r12", dis, header)         # C7: the Realtek digest at header +0x174 (Screen 2)

A build is "exact" (one sha256) or a "family" (text = "name" / "greeting": any valid text in TEXT_SLOTS[model];
its parent is the exact build that holds the default text). Values: the install record, build.py PUBLISHED, research
2 (every chain step rebuilt and named), docs/firmware/22 Appendix B; every full value was recomputed from the
project's own build files and the stock files (r12g2 HELLO: the r12g2 build with the HELLO text put back).
A4: self_check() keeps this table consistent with models.py and build.py; it runs at import.
"""
import ast
import hashlib
import os
import struct
from dataclasses import dataclass
from types import MappingProxyType

import fwbuild
import models

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@dataclass(frozen=True)
class Build:
    """One known build. sha256 values are full 64-hex strings; a family has None in all three."""
    model: str                    # "r09" | "r12"
    key: str                      # "stock", "u1", "h1", "v10", "v11", "v10-named", "v11-named",
                                  # "r12u1", "r12h1", "r12g1", "r12g2", "r12g2-orig", "r12g2-text"
    label: str                    # screen text for the firmware line
    file_sha256: object           # str | None: the file (wrapper + header + payload)
    inflash_sha256: object        # str | None: file[0x50:] with ctrl_flag bit 7 cleared (what a c0 read returns)
    header_digest: object         # str | None: Realtek digest at header +0x174
    end: int                      # address after the payload (in-flash length = end - 0x826000)
    dis_firmware: str             # DIS 2a26 string the ring reports while running this build (D7)
    proven_receiver: bool         # took an update through its own update code on a real ring (D8); 1.1: its update
                                  # path is 1.0's byte for byte (owner decision, V11_PROVEN_RECEIVER)
    offered: bool                 # the program may install it (decision 2; E6)
    parent: object                # str | None: the build one layer below (family: the default-text build)
    text: object = None           # None (exact) | "name" | "greeting" (family)


@dataclass(frozen=True)
class TextSlot:
    """The bytes a family may change: the R09 advertised name, the R12 greeting text."""
    model: str
    kind: str                     # "name" | "greeting"
    address: int                  # flash address of the slot
    default: bytes                # the slot in the parent build (its length is the slot length)


@dataclass(frozen=True)
class Layer:
    """The edits that turn `build` into `parent` when undone, newest first (stockrebuild). All or nothing."""
    build: str
    parent: str
    patches: tuple                # ((repo-relative patch file, frozenset of addresses the builder skips), ...)
    edits: tuple                  # builders' in-code edits: ((address, old bytes, new bytes or None = a BL hook), ...)
    cut_end: object               # int | None: payload end after undoing (the parent's end); None = unchanged
    append_start: object          # int | None: this layer's hooks branch to this address or above


@dataclass(frozen=True)
class Match:
    """identify(): the build a ring runs. text = the slot bytes the ring holds when build is a family."""
    build: Build
    text: object = None           # bytes | None


@dataclass(frozen=True)
class HeaderMatch:
    """identify_by_header(): exact by digest, else a family guess ("probably", confirmed by the full read)."""
    build: object = None          # Build | None
    guess: object = None          # Build | None


R09_DIS, R09_DIS_10, R09_DIS_11 = models.R09.firmware
R12_DIS = models.R12.firmware[0]

# ---- owner switches (D8). True only on the evidence named here; nowhere else.
# 1.1 (v11, v11-named), owner decision 2026-12-21: a receiver on a static proof that its update path is 1.0's byte for
# byte (1.0 and named 1.0 took updates through their own code). Checked: 1.0 -> 1.1 and 1.0 -> named 1.1 PASS; the
# control stock -> h1 FAILs at h1's receive bound. 1.1 has not yet taken an update on a ring: T5 stays a release item.
# code-proven: update path byte-identical to 1.0 (tools/check_update_path.py); release only after real-ring test T5
V11_PROVEN_RECEIVER = True
# r12g2 (HELLO, other texts): docs/ring-install-record.md line 54: on 2026-12-15 r12h1 went in through r12g2's own
# update code, exit 0, read back as r12h1 (in flash 6c462656e25f...). That r12g2 carried the original text
# (r12g2-orig); the builds differ only in the greeting text (record line 58; the files differ only in the wrapper
# checksum, the header digest and the greeting slot at 0x848940).
R12G2_PROVEN_RECEIVER = True

KNOWN = MappingProxyType({
    "r09": MappingProxyType({b.key: b for b in (
        Build("r09", "stock", "Original COLMI 3.00.03", models.R09.stock_file_sha256, models.R09.stock_inflash_sha256,
              models.R09.stock_header_digest, models.R09.stock_end, R09_DIS, True, True, None),
        Build("r09", "u1", "u1 (receive bound)",
              "d91c09d0875dd0fe6fd19a37c771a20a3998ba6e405a47839e1c5dd0736156f6",
              "d9aac6127719a886f8320a90939ab463476b3eb6d0530d5796ea6edcd074fa33",
              "0fe1255bec849d8ec25162ee717ff52f1ddfb03285aa490a8a5a7ebd289e26ac", 0x847E78, R09_DIS, True, False,
              "stock"),
        Build("r09", "h1", "h1, security fixes",
              "4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada",
              "360e7eaa9f59bad212ab518726adea2277173670dfe0cac7ee9b9e37efbf272e",
              "e3697a071af533c40fda6349f495e0c51b008f35336f2937d36cf0a663ef2c9a", 0x847F20, R09_DIS, True, True, "u1"),
        Build("r09", "v10", "1.0",
              "12e265b220c1a8adb86c6eccbd74d73ec51f92fe4d4c96e978aeb903a5c58ba1",
              "9f33020c0d0feead35d1e6c84615348d847cca7677b8ca8d241e53226d7003f5",
              "89d8087bafe236ad1c3ab5fbe9d4a6b3df74a76af66bd08c66a580b377564855", 0x847F70, R09_DIS_10, True, False,
              "h1"),
        Build("r09", "v10-named", "1.0 with a custom name", None, None, None, 0x847F70, R09_DIS_10, True, False, "v10",
              "name"),
        Build("r09", "v11", "1.1, honest data",
              "8d17482d3e3c58beabff2eaddde74ad98c6e4d7ef1fe893ae13e3622297a8f7f",
              "e1e9c50770fa4a73c0d22a30ae6976f6444a16ff3ef8eaddaac511c8469e3f7d",
              "901370aab59149b5429ee8c29c5b36a97b986acc9893e04a6b0ff0e9a28bf649", 0x847F70, R09_DIS_11,
              V11_PROVEN_RECEIVER, True, "v10"),
        Build("r09", "v11-named", "1.1 with a custom name", None, None, None, 0x847F70, R09_DIS_11,
              V11_PROVEN_RECEIVER, True, "v11", "name"),
    )}),
    "r12": MappingProxyType({b.key: b for b in (
        Build("r12", "stock", "Original COLMI 1.00.08", models.R12.stock_file_sha256, models.R12.stock_inflash_sha256,
              models.R12.stock_header_digest, models.R12.stock_end, R12_DIS, True, True, None),
        Build("r12", "r12u1", "r12u1 (receive bound)",
              "635425070567a7c6b96a1a13e07a78af2ac034687511c3157a089ff7b1f85b4f",
              "03e9b6df61d0f45eeee16ef0f080e1c10554e0b49be7be87632565c5537518d9",
              "40f34ab5d89e1d60bdeeb33fac97e782dc6a2d098b57886b68929879644fb1bf", 0x8487F0, R12_DIS, True, False,
              "stock"),
        Build("r12", "r12h1", "r12h1, security fixes",
              "a9d505d7d56f57cedab2d68421ef1c4208a85f7b0294cbd6418b5f2c274144e2",
              "6c462656e25fec2d9f6784b5139d362f875e99d3cc07e2859083023ca866174f",
              "fb30bf259e3a28c310163a6683b2750042a01fb592902dc86f37c3b85020a31a", 0x848868, R12_DIS, True, True,
              "r12u1"),
        Build("r12", "r12g1", "r12g1, greeting (first version)",
              "1ff1d99507ae0b39d5d75777891622a5483d7510901ad368e70d1dc594f87c78",
              "8c2ed1ded315402211d2d89945bf730de0cc64e5df01877d5a5f26cb41f0ee59",
              "fc3921d52edefc8a3f60070ed04771e1f86f4c34060f7c5e44d385571650d72f", 0x84893C, R12_DIS, True, False,
              "r12h1"),
        Build("r12", "r12g2", "r12g2 with the greeting HELLO",
              "645edac22c60ca365b636d02bf4571a3d08674a5459416d35a54761f862f1f57",
              "6692c019162b6ef4b5fd52d6570bd5487bcd79c010386181b6725fab55bb5816",
              "e95193e6434ccb53d4c88d87b9c03d97cb41ddd40cd34b28ae4bb169fc4660ab", 0x84895C, R12_DIS,
              R12G2_PROVEN_RECEIVER, True, "r12h1"),
        Build("r12", "r12g2-orig", "r12g2 with a greeting",
              "6089bc5f18fdddb768e49d95b1dbed46e81e6154c772d9d2869ba38be33daa78",
              "d5b3e0e16e7c787f7c06967b53f6dfdbbd7d765f8bde47fc2953fef2e3636ff9",
              "043f7594ce9438e1aeb1980f895034843e0fec9ab967e2b24c271cc9b365977a", 0x84895C, R12_DIS, True, False,
              "r12h1"),
        Build("r12", "r12g2-text", "r12g2 with a greeting", None, None, None, 0x84895C, R12_DIS,
              R12G2_PROVEN_RECEIVER, True, "r12g2", "greeting"),
    )}),
})

RECOMMENDED = MappingProxyType({"r09": "v11", "r12": "r12h1"})
OFFER_ORDER = MappingProxyType({"r09": ("v11", "h1", "stock"), "r12": ("r12h1", "r12g2", "stock")})

# build_r12greet.SEG7 values: the bytes a 7-segment greeting cell can hold (test_stockrebuild pins this set)
SEG7_VALUES = frozenset((0x00, 0x06, 0x07, 0x08, 0x10, 0x1C, 0x1E, 0x30, 0x38, 0x39, 0x3D, 0x3E, 0x3F, 0x40, 0x4F,
                         0x50, 0x54, 0x58, 0x5B, 0x5C, 0x5E, 0x66, 0x67, 0x6D, 0x6E, 0x6F, 0x71, 0x73, 0x74, 0x76,
                         0x77, 0x78, 0x79, 0x7C, 0x7D, 0x7F))
GREETING_PRE, GREETING_POST = 4, 5                         # blank cells around the 16 text cells (build_r12greet)

TEXT_SLOTS = MappingProxyType({
    "r09": TextSlot("r09", "name", 0x82D788, b"COLMI Ring 2" + bytes(4)),                  # build_named.SLOT
    "r12": TextSlot("r12", "greeting", 0x848940,                                           # build_r12greet2 TEXT
                    bytes(4) + bytes.fromhex("767938383f") + bytes(11) + bytes(5)),        # HELLO, 25 bytes
})

# ---- revert layers (stockrebuild): the repo's patch files as each builder applies them, plus the builders' in-code
# edits. test_stockrebuild pins these lists against build_h1 / build_r12fix COMPONENTS, build_v1 ITEMS, build_v11
# PATCH_DIR and TAG_SLOTS, build_r12greet EDIT_A / HOOK_B and build_r12greet2 HOOK_C.
_R09_H1 = (("tools/patches/drafts/r4-debug-gate.patch", frozenset({0x82BBDE})),
           ("tools/patches/drafts/r4-de5b-raw-flash-gate.patch", frozenset()),
           ("tools/patches/drafts/r4-de5b-tp-gate.patch", frozenset()),
           ("tools/patches/drafts/r4-de5b-5b-gate.patch", frozenset()),
           ("tools/patches/drafts/h1-destructive-remove.patch", frozenset()),
           ("tools/patches/drafts/h1-security-gate.patch", frozenset()))
_R09_V10 = tuple((f"tools/patches/v1/{f}.patch", frozenset()) for f in (
    "v1-t1-01-hr-stale-clear", "v1-t1-02-hr-auto-no-substitute", "v1-t1-06-temp-skin",
    "v1-t1-08-spo2-no-fill-gate-70", "v1-t1-09-version-tag", "v1-t1-10-cmd69-gate")) + tuple(
    (f"tools/patches/v1r2/v1r2-r2-{f}.patch", frozenset()) for f in (
        "01-spo2-mode1", "02-spo2-settle", "03-spo2-lib-picks", "04-stress-auto", "05-hrv-auto", "06-hrv-word-guard",
        "07-bp-helper", "08-bp-calc", "09-bs-noise", "10-69-status03", "11-69-0a-range", "12-69-08-range",
        "13-69-0c-ranges", "14-69-0a-late", "15-69-0c-late", "16-default-close", "17-6a", "18-type06", "19-hrv-lib",
        "20-0d0e-duration")) + tuple((f"tools/patches/v1/{f}.patch", frozenset()) for f in (
            "v1-t2-02-sleep-no-random-stages", "v1-t2-03-hr-settle-30s"))
_R09_V11 = tuple((f"tools/patches/v11/{f}.patch", frozenset()) for f in (
    "v11-b001-sensor-fault-hr", "v11-b002-sleep-bound", "v11-b008-hr-30", "v11-hrv-01-hrv-stress-wait",
    "v11-spo2-01-curve-sign"))
_R09_TAG = tuple((a, b"RL1.00", b"RL1.10") for a in (0x827F58, 0x82D988, 0x82F3A0))     # build_v11.TAG_SLOTS
_R12_H1 = (("tools/patches/r12-r6/r12-debug-gate.patch", frozenset({0x82B906})),
           ("tools/patches/r12-r6/r12-de5b-raw-flash-gate.patch", frozenset()),
           ("tools/patches/r12-r6/r12-de5b-tp-gate.patch", frozenset()),
           ("tools/patches/r12-r6/r12-de5b-5b-gate.patch", frozenset()),
           ("tools/patches/r12-r6/r12-destructive-remove.patch", frozenset()),
           ("tools/patches/r12-r6/r12-security-gate.patch", frozenset()))
_R12_G1 = ((0x83A944, bytes.fromhex("0860"), bytes.fromhex("00bf")),                   # build_r12greet.EDIT_A
           (0x83AC18, bytes.fromhex("fff787fe"), None))                               # build_r12greet.HOOK_B
_R12_G2 = ((0x83ABFC, bytes.fromhex("fdf728fb"), None),) + _R12_G1                    # build_r12greet2.HOOK_C

LAYERS = MappingProxyType({
    "r09": MappingProxyType({l.build: l for l in (
        Layer("v11", "v10", _R09_V11, _R09_TAG, None, None),
        Layer("v10", "h1", _R09_V10, (), 0x847F20, 0x847F20),
        Layer("h1", "u1", _R09_H1, (), 0x847E78, 0x847E78),
        Layer("u1", "stock", (("tools/patches/drafts/h1-de5b-rx-bound.patch", frozenset()),), (), 0x847E0C, 0x847E0C),
    )}),
    "r12": MappingProxyType({l.build: l for l in (
        Layer("r12g2", "r12h1", (), _R12_G2, 0x848868, 0x848868),
        Layer("r12g2-orig", "r12h1", (), _R12_G2, 0x848868, 0x848868),
        Layer("r12g1", "r12h1", (), _R12_G1, 0x848868, 0x848868),
        Layer("r12h1", "r12u1", _R12_H1, (), 0x8487F0, 0x8487F0),
        Layer("r12u1", "stock", (("tools/patches/r12-r6/r12-de5b-rx-bound.patch", frozenset()),), (), 0x848784,
              0x848784),
    )}),
})


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def header_problems(header):
    """The fixed header fields outside the digest (D4, C7): ic type, image id, exe and image base, header + payload
    inside the app slot. `header` = at least the 0x400 header bytes. [] when right, else plain words."""
    if not isinstance(header, (bytes, bytearray)) or len(header) < models.HDR:
        return ["not a 0x400-byte header"]
    probs = []
    if header[0] != models.IC_TYPE:
        probs.append(f"ic type 0x{header[0]:02x}")
    if struct.unpack_from("<H", header, 4)[0] != models.IMAGE_ID:
        probs.append("image id")
    if _u32(header, models.EXE_BASE_OFF) != models.EXE_BASE or _u32(header, models.IMAGE_BASE_OFF) != models.IMAGE_BASE:
        probs.append("exe / image base")
    if models.HDR + _u32(header, models.PAYLOAD_LEN_OFF) > models.APP_SLOT:
        probs.append("header + payload larger than the app slot")
    return probs


def image_problems(inflash):
    """D4 for an in-flash image (header + payload): header_problems, then the length must be exactly 0x400 +
    payload_len. [] when right."""
    probs = header_problems(inflash)
    if not probs and len(inflash) != models.HDR + _u32(inflash, models.PAYLOAD_LEN_OFF):
        probs.append(f"{len(inflash)} bytes, the header says {models.HDR + _u32(inflash, models.PAYLOAD_LEN_OFF)}")
    return probs


def digest_ok(inflash):
    """D5: the Realtek digest stored at header +0x174 equals the digest of these bytes (image_problems() == [])."""
    d = fwbuild.image_digest(bytes(inflash[:models.HDR]), bytes(inflash[models.HDR:]))
    return d == bytes(inflash[models.DIGEST_OFF:models.DIGEST_OFF + models.DIGEST_LEN])


def inflash_form(file_bytes):
    """The in-flash form of an image file: file[0x50:] with ctrl_flag bit 7 (not_ready) cleared. ValueError if the
    wrapper magic is missing, the length disagrees with the wrapper or the wrapper byte sum is wrong."""
    if not isinstance(file_bytes, (bytes, bytearray)) or \
            not models.WRAP + models.HDR <= len(file_bytes) <= models.MAX_IMAGE_READ:
        raise ValueError("not an image file of a plausible length")
    if bytes(file_bytes[:4]) != models.MAGIC:
        raise ValueError("wrapper magic missing")
    body = bytearray(file_bytes[models.WRAP:])
    if _u32(file_bytes, 4) != len(body) or _u32(file_bytes, 8) != len(body):
        raise ValueError("wrapper body length disagrees with the file length")
    if _u32(file_bytes, 0x0C) != fwbuild.sum32(body):
        raise ValueError("wrapper byte sum wrong")
    body[models.CTRL_FLAG_OFF] &= ~models.NOT_READY & 0xFF
    return bytes(body)


def by_key(model, key):
    """The Build `key` of `model`; KeyError if unknown."""
    return KNOWN[model][key]


def by_inflash(model, sha256_hex_):
    """The exact Build whose in-flash sha256 is `sha256_hex_` (64 hex), or None."""
    return next((b for b in KNOWN[model].values() if b.text is None and b.inflash_sha256 == sha256_hex_), None)


def by_file(model, sha256_hex_):
    """The exact Build whose file sha256 is `sha256_hex_` (64 hex), or None."""
    return next((b for b in KNOWN[model].values() if b.text is None and b.file_sha256 == sha256_hex_), None)


def _slot_range(inflash, slot):
    """(start, stop) offsets of `slot` in `inflash`, or None unless the image is sound and the slot in its payload."""
    start = slot.address - models.IMAGE_BASE
    stop = start + len(slot.default)
    if image_problems(inflash) or start < models.HDR or stop > len(inflash):
        return None
    return start, stop


def with_text(inflash, slot, text):
    """`inflash` with `text` (exactly len(slot.default) bytes) at slot.address and the Realtek digest recomputed.
    ValueError if the slot is outside the payload (or the image fails image_problems)."""
    if not isinstance(text, (bytes, bytearray)) or len(text) != len(slot.default):
        raise ValueError(f"the {slot.kind} text must be {len(slot.default)} bytes")
    where = _slot_range(inflash, slot)
    if where is None:
        raise ValueError(f"the {slot.kind} slot is outside the payload")
    b = bytearray(inflash)
    b[where[0]:where[1]] = text
    b[models.DIGEST_OFF:models.DIGEST_OFF + models.DIGEST_LEN] = fwbuild.image_digest(bytes(b[:models.HDR]),
                                                                                     bytes(b[models.HDR:]))
    return bytes(b)


def text_valid(slot, text):
    """True if `text` is a slot value a builder can make: name = 1-15 printable ASCII then NUL padding (build_named);
    greeting = 4 zero bytes, 16 cells each a build_r12greet.SEG7 value with at least one non-zero, 5 zero bytes."""
    if not isinstance(text, (bytes, bytearray)) or len(text) != len(slot.default):
        return False
    if slot.kind == "name":
        name = text.split(b"\0", 1)[0]
        lo, hi = models.CUSTOM_NAME_LEN
        return lo <= len(name) <= hi and all(0x20 <= c < 0x7F for c in name) and not any(text[len(name):])
    if slot.kind == "greeting":
        cells = text[GREETING_PRE:len(text) - GREETING_POST]
        return (len(cells) == models.GREETING_MAX and not any(text[:GREETING_PRE])
                and not any(text[len(text) - GREETING_POST:]) and all(c in SEG7_VALUES for c in cells) and any(cells))
    return False


def identify(model, inflash):
    """D6. The build `inflash` (header + payload as read from flash) is, or None ("not recognised").
    1. sha256(inflash) equals an exact build's inflash_sha256: Match(build).
    2. else, if TEXT_SLOTS[model] holds a valid text other than the default and the stored Realtek digest is right
       (D5): put the default back (with_text); if the result is exactly the in-flash value of a family's parent,
       Match(family, text=the ring's slot bytes).
    3. else None. Never guesses; D7 (DIS agrees) and D8 (proven receiver) are the caller's checks.
    ValueError for a model this program does not know."""
    if model not in KNOWN:
        raise ValueError(f"unknown model {model!r}")
    if image_problems(inflash):                                           # D4: header fields, exact length
        return None
    exact = by_inflash(model, sha256_hex(inflash))                        # D6 step 1
    if exact is not None:
        return Match(exact)
    if not digest_ok(inflash):                                            # D5 before any text is undone
        return None
    slot = TEXT_SLOTS[model]
    where = _slot_range(inflash, slot)
    if where is None:
        return None
    text = bytes(inflash[where[0]:where[1]])
    if text == slot.default or not text_valid(slot, text):
        return None
    back = sha256_hex(with_text(inflash, slot, slot.default))             # D6 step 2: only the text undone
    fams = [b for b in KNOWN[model].values() if b.text == slot.kind and KNOWN[model][b.parent].inflash_sha256 == back]
    return Match(fams[0], text) if len(fams) == 1 else None


def identify_by_header(model, dis_firmware, header):
    """C7, display only. `header` = the 0x400 bytes at 0x826000. HeaderMatch(build) when the digest at +0x174 equals an
    exact build's header_digest, its dis_firmware equals `dis_firmware` and the header's payload end is the build's;
    else HeaderMatch(guess) when exactly one family has this dis_firmware and payload end (header payload_len); else
    HeaderMatch(). Either needs the fixed header fields right (header_problems). The full read (D6) decides.
    ValueError unless `header` is 0x400 bytes and `model` is known."""
    if not isinstance(header, (bytes, bytearray)) or len(header) != models.HDR:
        raise ValueError("the header must be exactly 0x400 bytes")
    if model not in KNOWN:
        raise ValueError(f"unknown model {model!r}")
    if header_problems(header):                                           # C7: fields outside the digest
        return HeaderMatch()
    end = models.IMAGE_BASE + models.HDR + _u32(header, models.PAYLOAD_LEN_OFF)
    digest = bytes(header[models.DIGEST_OFF:models.DIGEST_OFF + models.DIGEST_LEN]).hex()
    builds = KNOWN[model].values()
    exact = [b for b in builds if b.text is None and b.header_digest == digest and b.dis_firmware == dis_firmware
             and b.end == end]
    if len(exact) == 1:                                                   # C7: digest + DIS + end name the build
        return HeaderMatch(build=exact[0])
    fams = [b for b in builds if b.text is not None and b.dis_firmware == dis_firmware and b.end == end]
    return HeaderMatch(guess=fams[0]) if len(fams) == 1 else HeaderMatch()


def offered(model):
    """The Builds the program may install on `model`, in OFFER_ORDER (families after their parent)."""
    out = []
    for key in OFFER_ORDER[model]:
        out.append(KNOWN[model][key])
        out += [b for b in KNOWN[model].values() if b.text is not None and b.parent == key and b.offered]
    return out


def _need(cond, text):
    """A4 checks raise AssertionError explicitly: an `assert` statement would vanish under python -O."""
    if not cond:
        raise AssertionError(text)


def published_sha256(build_py=None):
    """The values of build.py's PUBLISHED dict, read with ast (build.py is never run); None if build.py is absent.
    AssertionError if PUBLISHED is not one dict of string constants."""
    path = build_py or os.path.join(ROOT, "build.py")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read(), path)
    found = [n.value for n in tree.body if isinstance(n, ast.Assign)
             and [getattr(t, "id", None) for t in n.targets] == ["PUBLISHED"]]
    _need(len(found) == 1 and isinstance(found[0], ast.Dict), "build.py: PUBLISHED is not one dict")
    vals = [v.value if isinstance(v, ast.Constant) else None for v in found[0].values]
    _need(vals and all(isinstance(v, str) for v in vals), "build.py: a PUBLISHED value is not a string")
    return vals


def _is_sha(v):
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _check_build(model, builds, b):
    m, slot = models.MODELS[model], TEXT_SLOTS[model]
    _need(b.model == model and builds.get(b.key) is b, f"{model} {b.key}: model or key wrong")
    _need(b.dis_firmware in m.firmware, f"{model} {b.key}: DIS string not in models.py")
    _need(m.stock_end <= b.end <= models.APP_END_MAX and b.end % 4 == 0, f"{model} {b.key}: end out of range")
    hashes = (b.file_sha256, b.inflash_sha256, b.header_digest)
    if b.text is None:
        _need(all(_is_sha(h) for h in hashes), f"{model} {b.key}: a sha256 is not 64 lower-case hex")
        _need(b.key == "stock" or b.key in LAYERS[model], f"{model} {b.key}: exact build without a Layer")
    else:
        p = builds.get(b.parent)
        _need(hashes == (None, None, None) and slot.kind == b.text, f"{model} {b.key}: family row wrong")
        _need(p is not None and p.text is None and (p.end, p.dis_firmware) == (b.end, b.dis_firmware),
              f"{model} {b.key}: family parent wrong")
        _need(b.proven_receiver == p.proven_receiver and (p.offered or not b.offered),
              f"{model} {b.key}: family flags disagree with its parent")
        _need(models.HDR <= slot.address - models.IMAGE_BASE and slot.address + len(slot.default) <= p.end,
              f"{model} {b.key}: text slot outside the parent's payload")
    seen, k = set(), b.key
    while k != "stock":                                        # every chain ends at stock, no loops
        _need(k not in seen and builds.get(k) is not None, f"{model} {b.key}: parent chain broken")
        seen.add(k)
        k = builds[k].parent
    return [h for h in hashes if h is not None]


def _check_model(model, builds):
    stock, m = builds["stock"], models.MODELS[model]
    _need((stock.file_sha256, stock.inflash_sha256, stock.header_digest, stock.end, stock.parent, stock.text) ==
          (m.stock_file_sha256, m.stock_inflash_sha256, m.stock_header_digest, m.stock_end, None, None),
          f"{model}: the stock row differs from models.py")
    shas = [h for b in builds.values() for h in _check_build(model, builds, b)]
    _need(len(shas) == len(set(shas)), f"{model}: a sha256 appears twice")
    for key, lay in LAYERS[model].items():
        b = builds.get(key)
        _need(b is not None and b.text is None and lay.build == key and lay.parent == b.parent,
              f"{model} layer {key}: build or parent wrong")
        parent_end = builds[lay.parent].end
        _need((lay.cut_end if lay.cut_end is not None else b.end) == parent_end,
              f"{model} layer {key}: cut_end is not the parent's end")
        _need(lay.append_start in (None, parent_end), f"{model} layer {key}: append_start is not the parent's end")
        _need(lay.patches or lay.edits, f"{model} layer {key}: no edits")
    off = [b.key for b in offered(model)]
    _need(set(off) == {b.key for b in builds.values() if b.offered} and len(off) == len(set(off)),
          f"{model}: OFFER_ORDER disagrees with the offered flags")
    _need(RECOMMENDED[model] in off, f"{model}: the recommended build is not offered")


def self_check(build_py=None):
    """A4. Raise AssertionError (explicitly, also under python -O) unless: every sha is 64 lower-case hex and unique
    per model; every parent exists and every chain ends at "stock"; stock rows equal models.py; every exact non-stock
    build has a Layer (cut end and append start = its parent's end) and every family a TextSlot; offered families
    have an offered parent; build.py PUBLISHED values (when build.py is present) are the file sha256 of builds in
    this table."""
    _need(set(KNOWN) == set(models.MODELS) == set(LAYERS) == set(TEXT_SLOTS), "model keys differ")      # A4
    for model, builds in KNOWN.items():
        _check_model(model, builds)
    pub = published_sha256(build_py)
    if pub is not None:
        files = {b.file_sha256 for builds in KNOWN.values() for b in builds.values()}
        missing = [v[:12] for v in pub if v not in files]
        _need(not missing, f"build.py PUBLISHED values not in the known-build table: {missing}")


self_check()                                                   # A4 at import: a broken table never runs
