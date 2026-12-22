"""stockrebuild.py -- the stock firmware file, rebuilt from what a ring's flash holds (plan section 5). No vendor file
is read: every wrapper field is derived from the image itself (and must equal the models.py constants), the edits to
undo come from knownbuilds.LAYERS (the repo's own patch files and builder constants). Pure bytes; no I/O beyond
reading those repo patch files, no Bluetooth. Owner: M2.

    stock_file, chain = stock_from_ring("r09", inflash)    # D6 + D9: chain = ("v11-named", "v11", ..., "stock")

The one check that decides (D9): sha256 of the result equals models.MODELS[model].stock_file_sha256, else StockError
and nothing may be sent. Interfaces: scratch interfaces.md section 3.2. Method and proof on real read-backs: research
2 (rebuild.py); check_stockrebuild_real.py repeats that proof through this module.
"""
import os
import re
import struct

import fwbuild
import knownbuilds
import models

HOOK_RE = re.compile(r"^#hook\s+(0x[0-9a-fA-F]+)\s+([0-9a-fA-F ]+?)\s*->\s*bl\s+([A-Za-z_]\w*)\s*(#.*)?$")  # build_h1
CTRL_IN_FLASH = models.CTRL_FLAG & ~models.NOT_READY & 0xFFFF       # 0x0901: the ROM cleared not_ready on install
STR_MAX = models.WRAP_STR_LEN - 1                                    # a wrapper string keeps at least one NUL


class StockError(Exception):
    """The stock file cannot be proven from these bytes. .step names where it stopped (a family key when its text
    cannot be undone, "identify", "layer:<key>", "rebuild"); the message is plain text for the record, never
    containing image bytes, and always ends with "Nothing was changed." (plan 5.1 step 6)."""

    def __init__(self, step, text):
        super().__init__(f"{step}: {text}. Nothing was changed.")
        self.step = step


def _sha(b):
    return knownbuilds.sha256_hex(bytes(b))


def _set_payload_end(b, end):
    """Cut `b` (bytearray, in-flash form) at flash address `end`, set payload_len, recompute the Realtek digest."""
    del b[end - models.IMAGE_BASE:]
    struct.pack_into("<I", b, models.PAYLOAD_LEN_OFF, len(b) - models.HDR)
    b[models.DIGEST_OFF:models.DIGEST_OFF + models.DIGEST_LEN] = fwbuild.image_digest(bytes(b[:models.HDR]),
                                                                                     bytes(b[models.HDR:]))


# ------------------------------------------------------------------------------------------------ layers
def _hook_lines(path, rel):
    """The "#hook <site> <old hex> -> bl <symbol>" directives of a patch file as (site, old, None, source). A line
    that starts with "#hook" but does not parse is an error, as in build_h1 / build_v1."""
    out = []
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if line.startswith("#hook"):
                m = HOOK_RE.match(line)
                if not m or len(bytes.fromhex(m.group(2))) != 4:
                    raise ValueError(f"{rel}:{ln}: malformed #hook directive")
                out.append((int(m.group(1), 0), bytes.fromhex(m.group(2)), None, f"{rel}:{ln} (#hook)"))
    return out


def _file_edits(path, rel, skip):
    """The active lines of one patch file without the addresses the builder skips (every skipped address must be
    in the file), then its #hook directives: [(address, old, new or None, source)]."""
    out, skipped = [], set()
    for where, old, new, src in fwbuild.parse_patch_file(path):
        addr = int(where, 0)                       # ValueError for a file-offset ("@") line: not undone by address
        if addr in skip:
            skipped.add(addr)
        else:
            out.append((addr, old, new, f"{rel.rsplit('/', 1)[-1]}:{src.rsplit(':', 1)[-1]}"))
    if skipped != set(skip):
        raise ValueError(f"{rel}: a line the builder skips is not in the file")
    return out + _hook_lines(path, rel)


def _patch_lines(rel, skip):
    """_file_edits of the repo file `rel`. Errors are ValueError naming `rel` only: the absolute path may hold the
    user's home folder, and StockError text goes into records and "Copy details"."""
    path = os.path.join(knownbuilds.ROOT, *rel.split("/"))
    try:
        return _file_edits(path, rel, skip)
    except OSError as e:
        raise ValueError(f"{rel}: {e.strerror or 'cannot be read'}") from None
    except ValueError as e:
        text = str(e).replace(path, rel)
        raise ValueError(text if rel in text else f"{rel}: {text}") from None


def layer_edits(model, layer):
    """Every edit of `layer`: the patch files' active lines and #hook directives, then the builder's in-code edits,
    as [(address, old bytes, new bytes or None for a BL hook, source)]. StockError("layer:<build>") when a file is
    missing or malformed, two edits overlap, an edit lies outside the parent's payload or a hook has no append
    start: the table and the repo disagree, so nothing can be proven."""
    step = f"layer:{layer.build}"
    try:
        edits = [e for rel, skip in layer.patches for e in _patch_lines(rel, skip)]
    except ValueError as e:
        raise StockError(step, f"the repo's edit list cannot be read ({e})") from None
    edits += [(a, old, new, f"{layer.build} builder edit at 0x{a:x}") for a, old, new in layer.edits]
    parent_end = knownbuilds.by_key(model, layer.parent).end
    spans = sorted((a, a + len(old)) for a, old, _, _ in edits)
    if any(nxt[0] < cur[1] for cur, nxt in zip(spans, spans[1:])):
        raise StockError(step, "two edits of the layer overlap")
    if any(a < models.EXE_BASE or a + len(old) > parent_end for a, old, _, _ in edits):
        raise StockError(step, "an edit lies outside the parent's payload")
    if any(new is None and (layer.append_start is None or len(old) != 4) for _, old, new, _ in edits):
        raise StockError(step, "a hook without an append start")
    return edits


def _in_new_state(b, layer, addr, old, new):
    """One edit is in place: a patch line's new bytes are there; a hook is a BL to append_start or above, inside the
    current payload."""
    cur = bytes(b[addr - models.IMAGE_BASE:addr - models.IMAGE_BASE + len(old)])
    if new is None:
        target = fwbuild.bl_decode(addr, cur)
        return target is not None and layer.append_start <= target < models.IMAGE_BASE + len(b)
    return cur == new


def _undo_layer(model, b, layer):
    """Undo one layer of `b` (bytearray, in-flash form of layer.build) in place: all or nothing (plan 5.1 step 4),
    then the result must be exactly the parent's in-flash image."""
    step = f"layer:{layer.build}"
    edits = layer_edits(model, layer)
    absent = [src for addr, old, new, src in edits if not _in_new_state(b, layer, addr, old, new)]
    if absent:                                                     # D9: a half-present layer stops
        raise StockError(step, f"{len(absent)} of {len(edits)} edits are not in place (first: {absent[0]})")
    for addr, old, _, _ in edits:
        b[addr - models.IMAGE_BASE:addr - models.IMAGE_BASE + len(old)] = old
    _set_payload_end(b, layer.cut_end if layer.cut_end is not None else models.IMAGE_BASE + len(b))
    parent = knownbuilds.by_key(model, layer.parent)
    if _sha(b) != parent.inflash_sha256:                           # D9: each step lands on a known sha256
        raise StockError(step, f"undoing it does not give {parent.key} (sha256 {_sha(b)[:12]})")


def revert_to_stock(model, inflash):
    """Undo our edits, newest first, all or nothing per layer (plan 5.1 step 4).
    `inflash` = header + payload exactly as read from flash (not_ready cleared).
    1. knownbuilds.identify(model, inflash); None -> StockError("identify").
    2. A family: put the default of each of its text slots back in one step (knownbuilds.with_defaults); must equal
       the parent's in-flash sha256, else StockError(<family key>).
    3. Then for each Layer from the current build down: every edit of the layer must be in its new state (a patch
       line's new bytes present; a hook = a BL to append_start or above), else StockError("layer:<build>"); put the
       old bytes back, cut the payload at cut_end, set payload_len, recompute the Realtek digest; the result's sha256
       must equal the parent's inflash_sha256.
    Returns (stock in-flash bytes, chain): chain = the build keys from the running build to "stock", inclusive."""
    if model not in knownbuilds.KNOWN:
        raise StockError("identify", f"unknown model {model!r}")
    match = knownbuilds.identify(model, inflash)                   # D6
    if match is None:
        what = f"sha256 {_sha(inflash)[:12]}" if isinstance(inflash, (bytes, bytearray)) else "not bytes"
        raise StockError("identify", f"not a build this program knows ({what})")
    build, chain = match.build, [match.build.key]
    b = bytearray(inflash)
    if build.texts:                                                # D6 step 2 again, checked here on its own
        b = bytearray(knownbuilds.with_defaults(model, b, build.texts))
        build = knownbuilds.by_key(model, build.parent)
        if _sha(b) != build.inflash_sha256:
            raise StockError(match.build.key, f"putting the default {' and '.join(match.build.texts)} back does not "
                                              f"give {build.key}")
        chain.append(build.key)
    while build.key != "stock":
        layer = knownbuilds.LAYERS[model][build.key]
        _undo_layer(model, b, layer)
        build = knownbuilds.by_key(model, layer.parent)
        chain.append(build.key)
    return bytes(b), tuple(chain)


# ------------------------------------------------------------------------------------------------ wrapper strings
def _cstr_at(b, off):
    """The printable NUL-terminated string at `off` (1-31 characters), or None."""
    end = b.find(b"\0", off, off + models.WRAP_STR_LEN)
    s = b[off:end] if end > off else b""
    return s.decode("ascii") if s and all(0x20 <= c < 0x7F for c in s) else None


def _align4(x):
    return (x + 3) & ~3


def _dis_blocks(b, hw):
    """Device Information string blocks: `hw`, then prefix / version / date, each NUL-terminated and 4-aligned."""
    found = []
    pat = hw.encode() + b"\0"
    for m in re.finditer(re.escape(pat), b):
        if m.start() % 4:
            continue
        p1 = _align4(m.end())
        s1 = _cstr_at(b, p1)
        if not s1 or not hw.startswith(s1) or not s1.endswith("_"):
            continue
        p2 = _align4(p1 + len(s1) + 1)
        s2 = _cstr_at(b, p2)
        if not s2 or not re.fullmatch(r"\d\.\d\d\.\d\d_", s2):
            continue
        s3 = _cstr_at(b, _align4(p2 + len(s2) + 1))
        if s3 and len(s3) == 6:
            found.append((s1, s1 + s2 + s3))
    return found


def image_strings(inflash):
    """(firmware, hardware) wrapper strings derived from the image alone (research 2 section 2 step 4): the hardware
    string is the one the image's own OTA check compares (8 bytes after the only copy of the magic literal) and opens
    the only Device Information block; the firmware string is that block's prefix + version + date, and every full
    copy kept elsewhere in the image (R09 0x8273d0) must read the same. StockError("rebuild") if any is ambiguous."""
    b = bytes(inflash)
    magic = [m.start() for m in re.finditer(re.escape(models.MAGIC), b)]
    if len(magic) != 1:
        raise StockError("rebuild", f"the update check's magic literal is in the image {len(magic)} times")
    hw = _cstr_at(b, magic[0] + 8)
    blocks = _dis_blocks(b, hw) if hw else []
    if len(blocks) != 1:
        raise StockError("rebuild", f"{len(blocks)} Device Information string blocks found (want 1)")
    prefix, fw = blocks[0]
    full = {prefix + m.group(1).decode()
            for m in re.finditer(re.escape(prefix.encode()) + rb"(\d\.\d\d\.\d\d_[0-9A-Za-z.]{6})\0", b)}
    if full - {fw} or len(fw) > STR_MAX or len(hw) > STR_MAX:
        raise StockError("rebuild", "the image's firmware strings disagree")
    return fw, hw


# ------------------------------------------------------------------------------------------------ rebuild
def rebuild_stock(model, inflash):
    """The stock FILE from the stock in-flash bytes: header fields (D4) and Realtek digest (D5) checked, ctrl_flag
    must be the in-flash 0x0901, set ctrl_flag bit 7 (not_ready) at body byte 2 again, prepend the 0x50 wrapper
    (magic, body length twice, byte sum32, firmware string at 0x10 and hardware string at 0x30, NUL padded; both
    strings derived from the image and equal to models wrapper_fw / wrapper_hw). Returns the file bytes;
    StockError("rebuild") unless sha256 == models.MODELS[model].stock_file_sha256 (D9)."""
    m = models.MODELS.get(model)
    if m is None:
        raise StockError("rebuild", f"unknown model {model!r}")
    probs = knownbuilds.image_problems(inflash)
    if probs:                                                      # D4
        raise StockError("rebuild", "header: " + "; ".join(probs))
    if not knownbuilds.digest_ok(inflash):                         # D5
        raise StockError("rebuild", "the Realtek digest does not match the bytes")
    ctrl = struct.unpack_from("<H", inflash, models.CTRL_FLAG_OFF)[0]
    if ctrl != CTRL_IN_FLASH:
        raise StockError("rebuild", f"ctrl_flag 0x{ctrl:04x}, flash holds 0x{CTRL_IN_FLASH:04x}")
    fw, hw = image_strings(inflash)
    if (fw, hw) != (m.wrapper_fw, m.wrapper_hw):
        raise StockError("rebuild", f"the image's strings are not the {m.label} stock strings")
    body = bytearray(inflash)
    body[models.CTRL_FLAG_OFF] |= models.NOT_READY
    wrap = bytearray(models.WRAP)
    wrap[:4] = models.MAGIC
    struct.pack_into("<III", wrap, 4, len(body), len(body), fwbuild.sum32(body))
    wrap[models.WRAP_FW_OFF:models.WRAP_FW_OFF + len(fw)] = fw.encode()
    wrap[models.WRAP_HW_OFF:models.WRAP_HW_OFF + len(hw)] = hw.encode()
    out = bytes(wrap) + bytes(body)
    if len(out) != m.stock_file_len or _sha(out) != m.stock_file_sha256:      # D9: the one check that decides
        raise StockError("rebuild", f"the rebuilt file (sha256 {_sha(out)[:12]}) is not the published {m.label} "
                                    f"stock file {m.stock_file_sha256[:12]}")
    return out


def stock_from_ring(model, inflash):
    """revert_to_stock then rebuild_stock. Returns (stock file bytes, chain). The runner calls only this."""
    stock_inflash, chain = revert_to_stock(model, inflash)
    return rebuild_stock(model, stock_inflash), chain
