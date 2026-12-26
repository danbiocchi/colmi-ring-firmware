"""test_stockrebuild.py -- offline tests of knownbuilds.py and stockrebuild.py (M2: stock from the ring). No ring, no
Bluetooth (fakebleak guard, no world), no firmware run, no vendor bytes: every image here is synthetic (filler bytes,
a valid Realtek header and digest, synthetic edit layers written as patch files in a temp folder). The real table is
checked only against sha256 constants, the repo's own patch files, the builders' constants, build.py and the install
record. Real read-backs: check_stockrebuild_real.py (local).

    python -I -B tools/test_stockrebuild.py          (exit 0 = every check passed)

Gates: A4 (self_check, also under python -O), C7 (identify_by_header), D4 / D5 (header bounds, digest), D6
(identify), D9 (stockrebuild: each layer all or nothing, each step on a known sha256, the final sha256 equals the
published stock file). Also: check_stockrebuild_real.py on synthetic files, StockError text without absolute paths,
and a pin of every table value (TABLE_SHA256).
"""
import dataclasses
import hashlib
import io
import operator
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from contextlib import contextmanager, redirect_stdout
from types import MappingProxyType

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)                       # -I implies -P
import fakebleak                               # noqa: E402
fakebleak.install()                            # no world: any BleakScanner / BleakClient use raises at once

import fwbuild                                 # noqa: E402
import knownbuilds as K                        # noqa: E402  (runs self_check at import: A4)
import models                                  # noqa: E402
import stockrebuild as S                       # noqa: E402

fails, passes = [], 0
BASE, EXE, HDR = models.IMAGE_BASE, models.EXE_BASE, models.HDR


def check(cond, msg, detail=""):
    global passes
    if cond:
        passes += 1
        print(f"[PASS] {msg}")
    else:
        fails.append(msg)
        print(f"[FAIL] {msg} {detail}")
    return cond


def raises(fn, exc, step=None):
    """The exception `fn()` raises if it is `exc` (and, for StockError, has .step == step), else None."""
    try:
        fn()
    except exc as e:
        return e if step is None or getattr(e, "step", None) == step else None
    return None


def sha(b):
    return hashlib.sha256(bytes(b)).hexdigest()


# ------------------------------------------------------------------------------------------------ synthetic images
HW, FW = "RT99CR_V9.9", "RT99CR_9.99.99_991231"
STOCK_PAYLOAD = 0x2000
STOCK_END = EXE + STOCK_PAYLOAD
SLOT_ADDR = EXE + 0x400
NAME_DEFAULT = b"SYN Ring 2" + bytes(6)
GREET_DEFAULT = K.text_slot("r12", "greeting").default     # 4 blank, HELLO, 11 blank, 5 blank
FMT_DEFAULT = K.text_slot("r12", "name").default           # the R12's name slot: a format text, 20 bytes


def filler(n, seed):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(seed + i.to_bytes(4, "little")).digest()
        i += 1
    return bytearray(out[:n])


def put(b, addr, data):
    b[addr - BASE:addr - BASE + len(data)] = data


def finish(b):
    """Set payload_len and the Realtek digest of an in-flash image (bytearray) in place; return bytes."""
    struct.pack_into("<I", b, models.PAYLOAD_LEN_OFF, len(b) - HDR)
    b[models.DIGEST_OFF:models.DIGEST_OFF + 32] = fwbuild.image_digest(bytes(b[:HDR]), bytes(b[HDR:]))
    return bytes(b)


def dis_block():
    out = b""
    for s in (HW, "RT99CR_", "9.99.99_", "991231"):
        out += s.encode() + b"\0"
        out += bytes((-len(out)) % 4)
    return out


def stock_inflash(slot_default, full_copy=FW):
    b = bytearray(HDR) + filler(STOCK_PAYLOAD, b"syn-stock")
    b[0] = models.IC_TYPE
    struct.pack_into("<H", b, models.CTRL_FLAG_OFF, models.CTRL_FLAG & ~models.NOT_READY)
    struct.pack_into("<H", b, 4, models.IMAGE_ID)
    b[models.UUID_OFF:models.UUID_OFF + 16] = models.IMAGE_UUID
    struct.pack_into("<I", b, models.EXE_BASE_OFF, EXE)
    struct.pack_into("<I", b, models.IMAGE_BASE_OFF, BASE)
    put(b, EXE + 0x100, models.MAGIC + bytes(4) + HW.encode() + b"\0")    # the update check: magic, then hw
    put(b, EXE + 0x200, dis_block())                                      # Device Information block
    if full_copy:
        put(b, EXE + 0x300, full_copy.encode() + b"\0")                   # a full copy (as the R09 keeps one)
    put(b, SLOT_ADDR, slot_default)
    return finish(b)


def file_form(inflash, fw=FW, hw=HW):
    body = bytearray(inflash)
    body[models.CTRL_FLAG_OFF] |= models.NOT_READY
    w = bytearray(models.WRAP)
    w[:4] = models.MAGIC
    struct.pack_into("<III", w, 4, len(body), len(body), sum(body) & 0xFFFFFFFF)
    w[0x10:0x10 + len(fw)] = fw.encode()
    w[0x30:0x30 + len(hw)] = hw.encode()
    return bytes(w) + bytes(body)


class Spec:
    """One synthetic layer: patch lines, skipped lines, #hook sites, in-code edits (with hooks), appended blob."""

    def __init__(self, key, parent, lines=(), skipped=(), hooks=(), code=(), code_hooks=(), blob=0):
        self.key, self.parent = key, parent
        self.lines, self.skipped, self.hooks = list(lines), list(skipped), list(hooks)
        self.code, self.code_hooks, self.blob = list(code), list(code_hooks), blob


def flip(data):
    return bytes(x ^ 0xA5 for x in data)


def forward(prev, spec):
    """Build spec.key from the in-flash image `prev`: old bytes taken from prev, new bytes = flipped; hooks BL to
    the appended blob. Fills spec's lists with (addr, old, new) and returns the new in-flash image."""
    b = bytearray(prev)
    start = BASE + len(b)
    cur = lambda a, n: bytes(b[a - BASE:a - BASE + n])
    spec.lines = [(a, cur(a, n), flip(cur(a, n))) for a, n in spec.lines]
    spec.skipped = [(a, cur(a, n), flip(cur(a, n))) for a, n in spec.skipped]
    spec.hooks = [(a, cur(a, 4)) for a in spec.hooks]
    spec.code = [(a, cur(a, n), flip(cur(a, n))) for a, n in spec.code]
    spec.code_hooks = [(a, cur(a, 4), off) for a, off in spec.code_hooks]
    for a, _, new in spec.lines + spec.code:
        put(b, a, new)
    for a, _ in spec.hooks:
        put(b, a, fwbuild.bl_encode(a, start))
    for a, _, off in spec.code_hooks:
        put(b, a, fwbuild.bl_encode(a, start + off))
    if spec.blob:
        b += filler(spec.blob, spec.key.encode())
    return finish(b)


def patch_text(spec, extra=""):
    out = [f"# synthetic layer {spec.key}"]
    out += [f"0x{a:x}  {o.hex(' ')} -> {n.hex(' ')}   # line" for a, o, n in spec.lines + spec.skipped]
    out += [f"#hook 0x{a:x} {o.hex(' ')} -> bl {spec.key}_entry" for a, o in spec.hooks]
    return "\n".join(out) + "\n" + extra


class World:
    """A synthetic model "syn": stock -> a1 (append + 2 hooks) -> b1 (skip line, hook, in-code edit and hook, a line
    over an a1 byte) -> c1 (no append) -> family c1-text (kind name or greeting)."""

    def __init__(self, kind):
        self.kind = kind
        self.default = NAME_DEFAULT if kind == "name" else GREET_DEFAULT
        self.root = tempfile.mkdtemp(prefix="test-stockrebuild-")
        self.images = {"stock": stock_inflash(self.default)}
        a1 = Spec("a1", "stock", lines=[(EXE + 0x500, 2), (EXE + 0x520, 4)], hooks=[EXE + 0x600, EXE + 0x640],
                  blob=0x40)
        b1 = Spec("b1", "a1", lines=[(EXE + 0x500, 2), (EXE + 0x700, 4)], skipped=[(EXE + 0x720, 2)],
                  hooks=[EXE + 0x800], code=[(EXE + 0x900, 3)], code_hooks=[(EXE + 0x980, 0x10)], blob=0x30)
        c1 = Spec("c1", "b1", lines=[(EXE + 0xA00, 6)], code=[(EXE + 0xA40, 6)])
        self.specs = {}
        for spec in (a1, b1, c1):
            self.images[spec.key] = forward(self.images[spec.parent], spec)
            self.specs[spec.key] = spec
        self.write_patches()
        self.stock_file = file_form(self.images["stock"])

    def write_patches(self, extra=None):
        extra = extra or {}
        os.makedirs(os.path.join(self.root, "tools", "patches", "syn"), exist_ok=True)
        for key, spec in self.specs.items():
            with open(self.patch_path(key), "w", encoding="utf-8") as f:
                f.write(patch_text(spec, extra.get(key, "")))

    def patch_path(self, key):
        return os.path.join(self.root, "tools", "patches", "syn", f"{key}.patch")

    def end(self, key):
        return BASE + len(self.images[key])

    def build(self, key, parent, proven=True, offered=True):
        img = self.images[key]
        return K.Build("syn", key, key, sha(file_form(img)), sha(img), img[0x174:0x194].hex(), self.end(key), FW,
                       proven, offered, parent)

    def tables(self):
        builds = [self.build("stock", None), self.build("a1", "stock", offered=False), self.build("b1", "a1"),
                  self.build("c1", "b1"),
                  K.Build("syn", "c1-text", "c1 with a text", None, None, None, self.end("c1"), FW, True, True, "c1",
                          (self.kind,))]
        layers = []
        for key, cut, app in (("a1", STOCK_END, STOCK_END), ("b1", self.end("a1"), self.end("a1")),
                              ("c1", None, None)):
            spec = self.specs[key]
            rel = f"tools/patches/syn/{key}.patch"
            code = tuple((a, o, n) for a, o, n in spec.code) + tuple((a, o, None) for a, o, _ in spec.code_hooks)
            layers.append(K.Layer(key, spec.parent, ((rel, frozenset(a for a, _, _ in spec.skipped)),), code, cut,
                                  app))
        model = dataclasses.replace(
            models.R09, key="syn", label="SYN", hardware=HW, firmware=(FW,), shown_only=(), wrapper_fw=FW,
            wrapper_hw=HW, stock_file_sha256=sha(self.stock_file), stock_inflash_sha256=sha(self.images["stock"]),
            stock_header_digest=self.images["stock"][0x174:0x194].hex(), stock_file_len=len(self.stock_file),
            stock_end=STOCK_END)
        return ({"syn": {b.key: b for b in builds}}, {"syn": {l.build: l for l in layers}},
                {"syn": (K.TextSlot("syn", self.kind, SLOT_ADDR, self.default),)}, {"syn": model})

    @contextmanager
    def active(self, known=None, layers=None, slots=None, mdl=None):
        """Swap the module tables for this world's (or the given mutated ones); restore afterwards."""
        t = self.tables()
        nested = lambda d: MappingProxyType({m: MappingProxyType(x) for m, x in d.items()})
        new = {"KNOWN": nested(known or t[0]), "LAYERS": nested(layers or t[1]),
               "TEXT_SLOTS": MappingProxyType(slots or t[2]), "OFFER_ORDER": MappingProxyType({"syn": ("c1", "b1",
                                                                                                   "stock")}),
               "RECOMMENDED": MappingProxyType({"syn": "c1"}), "ROOT": self.root}
        saved = {k: getattr(K, k) for k in new}
        saved_models = models.MODELS
        try:
            for k, v in new.items():
                setattr(K, k, v)
            models.MODELS = MappingProxyType(mdl or t[3])
            yield
        finally:
            for k, v in saved.items():
                setattr(K, k, v)
            models.MODELS = saved_models

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)


def with_name(img, text):
    return K.with_text(img, K.TextSlot("syn", "name", SLOT_ADDR, NAME_DEFAULT), text)


def corrupt(img, addr, digest=True):
    """`img` with one byte flipped at `addr`; digest recomputed unless digest=False."""
    b = bytearray(img)
    b[addr - BASE] ^= 0xFF
    return finish(b) if digest else bytes(b)


def wrapped(body):
    """A file form whose wrapper agrees with `body` (magic, lengths, byte sum)."""
    w = bytearray(models.WRAP)
    w[:4] = models.MAGIC
    struct.pack_into("<III", w, 4, len(body), len(body), sum(body) & 0xFFFFFFFF)
    return bytes(w) + bytes(body)


def last_digit(sha_hex):
    """`sha_hex` with its last hex digit changed: equal in every prefix a person reads, different in full."""
    return sha_hex[:-1] + ("0" if sha_hex[-1] != "0" else "1")


def not_private(e, w, rel="tools/patches/syn/b1.patch"):
    """StockError text goes into records: it names the repo-relative file, never the absolute path (home folder)."""
    text = str(e)
    return rel in text and os.path.basename(w.root) not in text and "Nothing was changed." in text


# ------------------------------------------------------------------------------------------------ tests: synthetic
def test_layers_and_chain(w):
    """D9: exact stock, each layer undone, the chain, the stock file byte for byte."""
    stock_file = w.stock_file
    for key, chain in (("stock", ("stock",)), ("a1", ("a1", "stock")), ("b1", ("b1", "a1", "stock")),
                       ("c1", ("c1", "b1", "a1", "stock"))):
        out, got = S.stock_from_ring("syn", w.images[key])
        check(out == stock_file and got == chain, f"[{w.kind}] D9 {key}: stock file rebuilt byte for byte, chain "
                                                   f"{' > '.join(got)}")
    inf, chain = S.revert_to_stock("syn", w.images["c1"])
    check(inf == w.images["stock"] and K.inflash_form(stock_file) == inf,
          f"[{w.kind}] revert_to_stock gives the stock in-flash image; inflash_form(stock file) round-trips")
    check(K.identify("syn", w.images["b1"]).build.key == "b1" and not K.identify("syn", w.images["b1"]).texts,
          f"[{w.kind}] D6 step 1: an exact build is identified by its in-flash sha256")


def test_family(w):
    """D6 step 2 and the text undo: a valid text other than the default lands on the family's parent."""
    slot = K.TEXT_SLOTS["syn"][0]
    text = b"My ring" + bytes(9) if w.kind == "name" else bytes(4) + bytes([0x76, 0x77]) + bytes(14) + bytes(5)
    img = K.with_text(w.images["c1"], slot, text)
    m = K.identify("syn", img)
    check(m is not None and m.build.key == "c1-text" and dict(m.texts) == {w.kind: text},
          f"[{w.kind}] D6 step 2: a custom {w.kind} on c1 is the family c1-text, with the ring's text")
    out, chain = S.stock_from_ring("syn", img)
    check(out == w.stock_file and chain == ("c1-text", "c1", "b1", "a1", "stock"),
          f"[{w.kind}] D9 from the family: chain {' > '.join(chain)}, stock file byte for byte")
    bad = bytes(len(text))                                                   # empty name / blank greeting
    check(K.identify("syn", K.with_text(w.images["c1"], slot, bad)) is None,
          f"[{w.kind}] D6: an invalid text (all zero) is not recognised")
    on_b1 = K.with_text(w.images["b1"], slot, text)
    check(K.identify("syn", on_b1) is None and raises(lambda: S.stock_from_ring("syn", on_b1), S.StockError,
                                                      "identify"),
          f"[{w.kind}] D6: a custom text on a build that has no family (b1) is not recognised; StockError(identify)")
    broken = corrupt(img, EXE + 0x40, digest=False)
    check(K.identify("syn", broken) is None, f"[{w.kind}] D5 before the text undo: a family image whose digest is "
                                             f"wrong is not recognised (with_text would have hidden the damage)")
    other = corrupt(img, EXE + 0x40)
    check(K.identify("syn", other) is None, f"[{w.kind}] D6: a custom text plus any other change is not recognised")
    saved = K.identify
    K.identify = lambda model, inflash: K.Match(K.KNOWN["syn"]["c1-text"], {w.kind: text})     # wrong
    try:
        e = raises(lambda: S.stock_from_ring("syn", other), S.StockError, "c1-text")
    finally:
        K.identify = saved
    check(e is not None, f"[{w.kind}] D9: the text undo must land on the family's parent by itself (a wrong identify "
                         f"stops at StockError(c1-text))")


def test_half_present(w):
    """Plan 5.1 step 4: a layer is undone only if every edit is present; a half-present layer stops."""
    spec = w.specs["b1"]
    a, old, _ = spec.lines[1]
    partial = bytearray(w.images["b1"])
    put(partial, a, old)
    partial = finish(partial)
    check(raises(lambda: S.stock_from_ring("syn", partial), S.StockError, "identify") is not None,
          f"[{w.kind}] D6: b1 with one line undone is not a known build: StockError(identify)")
    a2 = EXE + 0x1000
    extra = f"0x{a2:x}  {w.images['b1'][a2 - BASE:a2 - BASE + 2].hex(' ')} -> 00 00   # a line the image lacks\n"
    w.write_patches({"b1": extra})
    try:
        e = raises(lambda: S.stock_from_ring("syn", w.images["c1"]), S.StockError, "layer:b1")
        check(e is not None and "1 of" in str(e) and "Nothing was changed." in str(e),
              f"[{w.kind}] D9: the repo's b1 list has a line the image lacks: half-present layer stops at layer:b1",
              str(e))
    finally:
        w.write_patches()
    t = w.tables()
    lay = t[1]["syn"]["b1"]
    with w.active(layers={"syn": {**t[1]["syn"], "b1": dataclasses.replace(lay, append_start=w.end("b1"))}}):
        e = raises(lambda: S.stock_from_ring("syn", w.images["b1"]), S.StockError, "layer:b1")
        check(e is not None, f"[{w.kind}] D9: a hook whose BL lands below the layer's append start is not in place")
    with w.active(layers={"syn": {**t[1]["syn"], "a1": dataclasses.replace(t[1]["syn"]["a1"], cut_end=STOCK_END + 4)}}):
        e = raises(lambda: S.stock_from_ring("syn", w.images["a1"]), S.StockError, "layer:a1")
        check(e is not None and "does not give stock" in str(e),
              f"[{w.kind}] D9: a step that does not land on the parent's sha256 stops (wrong cut end)")
    good = t[0]["syn"]
    a1 = good["a1"]
    with w.active(known={"syn": {**good, "a1": dataclasses.replace(a1, inflash_sha256=last_digit(a1.inflash_sha256))}}):
        e = raises(lambda: S.stock_from_ring("syn", w.images["b1"]), S.StockError, "layer:b1")
        check(e is not None and K.identify("syn", w.images["a1"]) is None,
              f"[{w.kind}] D6 / D9 compare full sha256 values: a1's value changed in its last digit, a1 is not "
              f"recognised and undoing b1 no longer lands on it")


def test_layer_table(w):
    """layer_edits refuses a repo that disagrees with the table: nothing is guessed."""
    t = w.tables()
    lay = t[1]["syn"]["b1"]
    cases = [
        ("a missing patch file", dataclasses.replace(lay, patches=(("tools/patches/syn/none.patch", frozenset()),))),
        ("a skipped address not in the file", dataclasses.replace(lay, patches=(
            (lay.patches[0][0], frozenset({EXE + 0x724})),))),
        ("two overlapping edits", dataclasses.replace(lay, edits=lay.edits + ((EXE + 0x701, b"\0\0", b"\1\1"),))),
        ("an edit outside the parent's payload", dataclasses.replace(lay, edits=lay.edits + (
            (w.end("a1") + 4, b"\0\0", b"\1\1"),))),
        ("an edit in the header", dataclasses.replace(lay, edits=lay.edits + ((BASE + 0x10, b"\0\0", b"\1\1"),))),
        ("a hook with no append start", dataclasses.replace(lay, append_start=None)),
        ("an in-code hook that is not 4 bytes", dataclasses.replace(lay, edits=lay.edits + (
            (EXE + 0xB00, b"\0\0", None),))),
    ]
    for what, bad in cases:
        with w.active(layers={"syn": {**t[1]["syn"], "b1": bad}}):
            check(raises(lambda: S.layer_edits("syn", bad), S.StockError, "layer:b1") is not None,
                  f"[{w.kind}] layer_edits refuses {what}")
    for what, text in (("a malformed #hook directive", "#hook 0x826800 zz -> bl x\n"),
                       ("a file-offset line", "@0x900 00 -> 01\n"), ("a malformed patch line", "0x826800 zz\n")):
        w.write_patches({"b1": text})
        try:
            with w.active():
                e = raises(lambda: S.layer_edits("syn", K.LAYERS["syn"]["b1"]), S.StockError, "layer:b1")
                check(e is not None and not_private(e, w), f"[{w.kind}] layer_edits refuses {what}; the text names "
                                                           f"the repo-relative file, no absolute path", str(e))
        finally:
            w.write_patches()
    with w.active(layers={"syn": {**t[1]["syn"], "b1": cases[0][1]}}):
        e = raises(lambda: S.stock_from_ring("syn", w.images["c1"]), S.StockError, "layer:b1")
        check(e is not None and not_private(e, w, "tools/patches/syn/none.patch"),
              f"[{w.kind}] a missing patch file: StockError names the repo-relative file, no absolute path", str(e))
    with w.active():
        edits = S.layer_edits("syn", K.LAYERS["syn"]["b1"])
        check(len(edits) == 2 + 1 + 1 + 1 and EXE + 0x720 not in [e[0] for e in edits]
              and sum(1 for e in edits if e[2] is None) == 2,
              f"[{w.kind}] b1 edits: 2 lines + 1 #hook + 1 in-code edit + 1 in-code hook; the skipped line is left out")


def test_rebuild(w):
    """rebuild_stock: D4, D5, the not_ready bit, the strings, D9."""
    st = w.images["stock"]
    check(S.rebuild_stock("syn", st) == w.stock_file, f"[{w.kind}] rebuild_stock: the stock file byte for byte")
    ready = bytearray(st)
    ready[models.CTRL_FLAG_OFF] |= models.NOT_READY
    other = bytearray(st)
    other[models.CTRL_FLAG_OFF + 1] ^= 0x01
    for what, img in (("not_ready already set (file form, not flash)", bytes(ready)), ("another ctrl_flag bit",
                                                                                       bytes(other))):
        check(raises(lambda: S.rebuild_stock("syn", img), S.StockError, "rebuild") is not None,
              f"[{w.kind}] wrong bit: {what}: StockError(rebuild)")
    e = raises(lambda: S.rebuild_stock("syn", corrupt(st, EXE + 0x40, digest=False)), S.StockError, "rebuild")
    check(e is not None and "digest" in str(e), f"[{w.kind}] D5 digest mismatch: StockError(rebuild) names it")
    for what, img in (("truncated", st[:-4]), ("longer than the header says", st + b"\xff" * 4)):
        e = raises(lambda: S.rebuild_stock("syn", img), S.StockError, "rebuild")
        check(e is not None and "header" in str(e) and K.image_problems(img),
              f"[{w.kind}] D4 {what}: image_problems names it, StockError(rebuild)")
    e = raises(lambda: S.rebuild_stock("syn", w.images["a1"]), S.StockError, "rebuild")
    check(e is not None and "not the published" in str(e) and "Nothing was changed." in str(e),
          f"[{w.kind}] D9: a sound image that is not stock rebuilds to another sha256: StockError(rebuild)", str(e))
    t = w.tables()
    mdl = t[3]["syn"]
    with w.active(mdl={"syn": dataclasses.replace(mdl, stock_file_sha256=last_digit(mdl.stock_file_sha256))}):
        check(raises(lambda: S.rebuild_stock("syn", st), S.StockError, "rebuild") is not None,
              f"[{w.kind}] D9 compares the full sha256: a published value that differs in its last digit refuses")
    check(raises(lambda: S.rebuild_stock("r99", st), S.StockError, "rebuild") is not None,
          f"[{w.kind}] rebuild_stock of an unknown model: StockError(rebuild)")
    for field, val in (("wrapper_fw", "RT99CR_9.99.98_991231"), ("wrapper_hw", "RT99CR_V9.8")):
        with w.active(mdl={"syn": dataclasses.replace(t[3]["syn"], **{field: val})}):
            check(raises(lambda: S.rebuild_stock("syn", st), S.StockError, "rebuild") is not None,
                  f"[{w.kind}] wrong strings: the image's strings differ from models {field}: StockError(rebuild)")


def test_strings(w):
    """image_strings: derived from the image; any ambiguity refuses."""
    st = w.images["stock"]
    check(S.image_strings(st) == (FW, HW), f"[{w.kind}] image_strings derives ({FW}, {HW}) from the image")
    check(S.image_strings(stock_inflash(w.default, full_copy=None)) == (FW, HW),
          f"[{w.kind}] image_strings without a full copy: from the Device Information parts (as the R12)")
    variants = [("a second magic literal", lambda b: put(b, EXE + 0x1800, models.MAGIC)),
                ("a second Device Information block", lambda b: put(b, EXE + 0x1900, dis_block())),
                ("a full copy that disagrees", lambda b: put(b, EXE + 0x1A00, b"RT99CR_9.99.98_991231\0")),
                ("no Device Information block", lambda b: put(b, EXE + 0x200, bytes(4))),
                ("no magic literal", lambda b: put(b, EXE + 0x100, bytes(4)))]
    for what, change in variants:
        b = bytearray(st)
        change(b)
        img = finish(b)
        check(raises(lambda: S.image_strings(img), S.StockError, "rebuild") is not None
              and raises(lambda: S.rebuild_stock("syn", img), S.StockError, "rebuild") is not None,
              f"[{w.kind}] wrong strings: {what}: StockError(rebuild)")
    hw = HW.encode() + b"\0"
    decoys = [("a prefix that does not start the hardware string", (hw, b"XX99CR_", b"9.99.99_", b"991231"), 0),
              ("a version that is not d.dd.dd_", (hw, b"RT99CR_", b"9.9.99_", b"991231"), 0),
              ("a date that is not 6 characters", (hw, b"RT99CR_", b"9.99.99_", b"99123"), 0),
              ("a date with an unprintable byte", (hw, b"RT99CR_", b"9.99.99_", b"99123\x7f"), 0),
              ("a block whose hardware string is not 4-aligned", (hw, b"RT99CR_", b"9.99.99_", b"991231"), 1)]
    for what, parts, shift in decoys:
        at = EXE + 0x1900 + shift
        b = bytearray(st)
        for x in parts:                                  # each part NUL-terminated, the next one 4-aligned after it
            x = x.rstrip(b"\0") + b"\0"
            put(b, at, x)
            at = (at + len(x) + 3) & ~3
        check(S.image_strings(finish(b)) == (FW, HW),
              f"[{w.kind}] image_strings ignores a look-alike that is no Device Information block: {what}")
    long_hw = "RT99CR" + "X" * 15 + "_V9.9"                         # firmware string 22 + 8 + 6 = 36 > 31
    b = bytearray(st)
    put(b, EXE + 0x100, models.MAGIC + bytes(4) + long_hw.encode() + b"\0")
    blk = b""
    for x in (long_hw, long_hw[:-4], "9.99.99_", "991231"):
        blk += x.encode() + b"\0"
        blk += bytes((-len(blk)) % 4)
    put(b, EXE + 0x200, blk)
    check(raises(lambda: S.image_strings(finish(b)), S.StockError, "rebuild") is not None,
          f"[{w.kind}] image_strings refuses a firmware string longer than its 31-character wrapper field")


def test_identify_refusals(w):
    """D4 / D6: truncated read, unknown build, digest mismatch, unknown model."""
    st = w.images["stock"]
    cases = [("a truncated read", st[:-1]), ("a read longer than the header says", st + b"\xff" * 16),
             ("a header shorter than 0x400", st[:0x3FF]), ("an unknown build (valid digest)", corrupt(st, EXE + 0x40)),
             ("a digest mismatch", corrupt(st, EXE + 0x40, digest=False)), ("not bytes", "abc")]
    for what, img in cases:
        check(K.identify("syn", img) is None and raises(lambda: S.stock_from_ring("syn", img), S.StockError,
                                                        "identify") is not None,
              f"[{w.kind}] {what}: not recognised, StockError(identify)")
    named = K.with_text(w.images["c1"], K.TEXT_SLOTS["syn"][0], b"Name" + bytes(12) if w.kind == "name"
                        else bytes(4) + b"\x06" + bytes(20))
    for what, img in (("cut short by 4 bytes", named[:-4]), ("4 bytes longer", named + bytes(4))):
        b = bytearray(img)
        struct.pack_into("<I", b, models.PAYLOAD_LEN_OFF, len(named) - HDR)
        check(K.image_problems(bytes(b)) and K.identify("syn", bytes(b)) is None,
              f"[{w.kind}] D4 a family image {what} than its header says: image_problems names it, not recognised")
    check(raises(lambda: S.stock_from_ring("r99", st), S.StockError, "identify") is not None
          and raises(lambda: K.identify("r99", st), ValueError) is not None,
          f"[{w.kind}] unknown model: StockError(identify); identify raises ValueError")
    for what, off, val in (("ic type", 0, b"\x0d"), ("image id", 4, b"\x94\x27"), ("exe base", 0x1C, b"\0\0\0\0"),
                           ("image base", 0x28, b"\0\0\0\0"), ("payload_len past the slot", 8,
                                                                struct.pack("<I", models.APP_SLOT))):
        b = bytearray(st)
        b[off:off + len(val)] = val
        check(K.header_problems(bytes(b[:HDR])) and K.image_problems(bytes(b)) and K.identify("syn", bytes(b)) is None,
              f"[{w.kind}] D4 header field {what} wrong: header_problems names it alone, not recognised")


def test_header(w):
    """C7: identify_by_header (display only)."""
    st, c1 = w.images["stock"], w.images["c1"]
    check(K.identify_by_header("syn", FW, st[:HDR]).build.key == "stock"
          and K.identify_by_header("syn", FW, c1[:HDR]).build.key == "c1",
          f"[{w.kind}] C7: the header digest names stock and c1 exactly")
    text = b"Other" + bytes(11) if w.kind == "name" else bytes(4) + b"\x3f" + bytes(20)
    fam = K.with_text(c1, K.TEXT_SLOTS["syn"][0], text)
    with w.active():
        h = K.identify_by_header("syn", FW, fam[:HDR])
        check(h.build is None and h.guess is not None and h.guess.key == "c1-text",
              f"[{w.kind}] C7: an unknown digest with the family's DIS string and end is a guess (c1-text)")
        check(K.identify_by_header("syn", "RT99CR_9.99.98_991231", c1[:HDR]) == K.HeaderMatch(),
              f"[{w.kind}] C7: a known digest with another DIS string is neither build nor guess")
        bad = bytearray(c1[:HDR])
        bad[0] = 0x0D
        check(K.identify_by_header("syn", FW, bytes(bad)) == K.HeaderMatch(),
              f"[{w.kind}] C7: a header field outside the digest wrong (ic type): not recognised")
        moved = bytearray(c1[:HDR])
        struct.pack_into("<I", moved, 8, len(c1) - HDR + 4)
        check(K.identify_by_header("syn", FW, bytes(moved)).build is None,
              f"[{w.kind}] C7: a known digest with another payload length is not that build")
        check(raises(lambda: K.identify_by_header("syn", FW, c1[:HDR - 1]), ValueError) is not None
              and raises(lambda: K.identify_by_header("r99", FW, c1[:HDR]), ValueError) is not None,
              f"[{w.kind}] C7: a header that is not 0x400 bytes or an unknown model raises ValueError")
    good = w.tables()[0]["syn"]
    twin = dataclasses.replace(good["c1-text"], key="c1-text2")
    with w.active(known={"syn": {**good, "c1-text2": twin}}):
        check(K.identify_by_header("syn", FW, fam[:HDR]) == K.HeaderMatch(),
              f"[{w.kind}] C7: two families with this DIS string and end: no guess")


def test_self_check(w):
    """A4 on the synthetic table: passes, and each broken form is refused."""
    t = w.tables()
    bp = os.path.join(w.root, "build.py")
    good = t[0]["syn"]

    def write_build_py(values):
        with open(bp, "w", encoding="utf-8") as f:
            f.write("X = 1\nPUBLISHED = {\n" + "".join(f"    'k{i}': {v!r},\n" for i, v in enumerate(values)) + "}\n")

    write_build_py([good["b1"].file_sha256])
    with w.active():
        check(raises(lambda: K.self_check(bp), AssertionError) is None, f"[{w.kind}] A4: the synthetic table passes")
    rep = dataclasses.replace
    mutants = [
        ("a sha256 used twice", {**good, "c1": rep(good["c1"], header_digest=good["b1"].header_digest)}),
        ("a sha256 in upper case", {**good, "c1": rep(good["c1"], file_sha256=good["c1"].file_sha256.upper())}),
        ("a parent that does not exist", {**good, "c1": rep(good["c1"], parent="zz")}),
        ("a parent loop", {**good, "a1": rep(good["a1"], parent="c1")}),
        ("a family offered with its parent not offered", {**good, "c1": rep(good["c1"], offered=False)}),
        ("a family more proven than its parent", {**good, "c1": rep(good["c1"], proven_receiver=False)}),
        ("a family with a sha256", {**good, "c1-text": rep(good["c1-text"], file_sha256="5" * 64)}),
        ("a family whose parent has another end", {**good, "c1-text": rep(good["c1-text"], end=w.end("c1") + 4)}),
        ("a stock row that differs from models", {**good, "stock": rep(good["stock"], header_digest="4" * 64)}),
        ("a DIS string not in models", {**good, "b1": rep(good["b1"], dis_firmware="RT99CR_x")}),
        ("an exact build without a layer", {**good, "d1": rep(good["c1"], key="d1", file_sha256="1" * 64,
                                                                inflash_sha256="2" * 64, header_digest="3" * 64,
                                                                offered=False)}),
        ("an offered build missing from OFFER_ORDER", {**good, "a1": rep(good["a1"], offered=True)}),
        ("a family of a kind without a slot", {**good, "c1-text": rep(good["c1-text"], texts=("other",))}),
        ("texts that are not a tuple", {**good, "c1-text": rep(good["c1-text"], texts=[w.kind])}),
        ("two families with the same parent and texts", {**good, "c1-2": rep(good["c1-text"], key="c1-2",
                                                                             guess_label="c1 with some text")}),
        ("a guess label on an exact build", {**good, "c1": rep(good["c1"], guess_label="c1?")}),
    ]
    for what, table in mutants:
        with w.active(known={"syn": table}):
            check(raises(lambda: K.self_check(bp), AssertionError) is not None, f"[{w.kind}] A4 refuses {what}")
    slot = t[2]["syn"][0]
    bad_slots = [("no slot", ()), ("a slot that is not in a tuple", slot), ("a slot of another model", (rep(
        slot, model="r09"),)), ("the same kind twice", (slot, rep(slot, address=SLOT_ADDR + 0x40))),
        ("a slot in the header", (rep(slot, address=BASE + 0x10),)),
        ("a slot past the parent's payload", (rep(slot, address=w.end("c1") - 4),))]
    if w.kind == "name":
        bad_slots += [("a name slot longer than models.name_len", (rep(slot, default=NAME_DEFAULT + bytes(4)),)),
                      ("a format-text name slot models does not know", (rep(slot, default=b"%s" + bytes(14)),))]
    for what, slots in bad_slots:
        with w.active(slots={"syn": slots}):
            check(raises(lambda: K.self_check(bp), AssertionError) is not None, f"[{w.kind}] A4 refuses {what}")
    low = STOCK_END - 4                                 # a1 ends below the stock end; b1's layer agrees with it
    lay = t[1]["syn"]
    with w.active(known={"syn": {**good, "a1": rep(good["a1"], end=low)}},
                  layers={"syn": {**lay, "b1": rep(lay["b1"], cut_end=low, append_start=low)}}):
        check(raises(lambda: K.self_check(bp), AssertionError) is not None,
              f"[{w.kind}] A4 refuses a build whose end is below the stock end")
    for field in ("cut_end", "append_start"):
        with w.active(layers={"syn": {**lay, "a1": dataclasses.replace(lay["a1"], **{field: STOCK_END + 4})}}):
            check(raises(lambda: K.self_check(bp), AssertionError) is not None,
                  f"[{w.kind}] A4 refuses a layer whose {field} is not its parent's end")
    with w.active():
        write_build_py(["9" * 64])
        check(raises(lambda: K.self_check(bp), AssertionError) is not None,
              f"[{w.kind}] A4 refuses a build.py PUBLISHED value that is not in the table")
        for what, text in (("a dict of string constants", "V = 'x'\nPUBLISHED = {'a': V}\n"),
                           ("one dict", f"PUBLISHED = {{'a': {good['b1'].file_sha256!r}}}\nPUBLISHED = {{}}\n")):
            with open(bp, "w", encoding="utf-8") as f:
                f.write(text)
            check(raises(lambda: K.self_check(bp), AssertionError) is not None,
                  f"[{w.kind}] A4 refuses a PUBLISHED that is not {what}")
        check(raises(lambda: K.self_check(os.path.join(w.root, "absent.py")), AssertionError) is None,
              f"[{w.kind}] A4 without build.py: the table checks alone")


def test_real_check_script(w):
    """check_stockrebuild_real.py (run locally on the real read-backs) on synthetic files: MATCH needs the stock proof
    and the build's table row in full; nothing unreadable prints an absolute path."""
    import check_stockrebuild_real as R
    out = io.StringIO()
    with redirect_stdout(out):
        code = R.main([])
    check(code == 0 and "skipped" in out.getvalue(), "check_stockrebuild_real without paths: skipped, exit 0")
    rec = os.path.join(w.root, "dumps", "ring", "20260101-000000-A")
    os.makedirs(rec)
    text = b"Real ring" + bytes(7) if w.kind == "name" else bytes(4) + b"\x3f\x06" + bytes(19)
    other = bytearray(w.stock_file)
    other[0x40] = 0x58                                   # wrapper padding: same in-flash bytes, another file
    files = {"app": (os.path.join(rec, "app.bin"), K.with_text(w.images["c1"], w.tables()[2]["syn"][0], text)),
             "c1": (os.path.join(w.root, "c1.bin"), w.images["c1"]), "stock": (os.path.join(w.root, "s.bin"),
                                                                             w.stock_file),
             "other": (os.path.join(w.root, "o.bin"), bytes(other)),
             "bad": (os.path.join(w.root, "bad.bin"), corrupt(w.images["b1"], EXE + 0x40, digest=False))}
    for path, data in files.values():
        with open(path, "wb") as f:
            f.write(data)
    path = {k: v[0] for k, v in files.items()}
    good = w.tables()[0]["syn"]
    out = io.StringIO()
    with redirect_stdout(out):
        with w.active():
            res = {k: R.check(path[k], 1) for k in ("app", "c1", "stock", "other", "bad")}
            res["missing"] = R.check(os.path.join(w.root, "absent.bin"), 1)
            codes = (R.main([path["app"], path["stock"]]), R.main([path["app"], path["bad"]]))
        for field, val in (("header_digest", "0" * 64), ("end", w.end("c1") + 4)):
            with w.active(known={"syn": {**good, "c1": dataclasses.replace(good["c1"], **{field: val})}}):
                res[f"c1 {field} row"] = R.check(path["c1"], 1)
    lines = out.getvalue()
    check(res == {"app": True, "c1": True, "stock": True, "other": False, "bad": False, "missing": False,
                  "c1 header_digest row": False, "c1 end row": False} and codes == (0, 1),
          f"[{w.kind}] check_stockrebuild_real: a family read-back, an exact read-back and the stock file MATCH "
          f"(exit 0); another file of the same in-flash bytes, a damaged read (exit 1), a missing file and a table "
          f"row with another header digest or end do not", res)
    check("ring/20260101-000000-A" in lines and lines.count("row DIFFERS") == 3
          and os.path.basename(w.root) not in lines,
          f"[{w.kind}] check_stockrebuild_real prints <folder>/<record> labels, names a differing row, no "
          f"absolute path")


def run_synthetic(kind):
    w = World(kind)
    try:
        with w.active():
            for t in (test_layers_and_chain, test_family, test_half_present, test_layer_table, test_rebuild,
                      test_strings, test_identify_refusals, test_header):
                t(w)
        test_self_check(w)
        test_real_check_script(w)
    finally:
        w.close()


# ------------------------------------------------------------------------------------------------ tests: two text slots
class TwoSlots(World):
    """The R12's case: a name slot (a format text) in every build, a greeting slot only in c1's appended bytes.
    Families: b1-named on b1; c1-text, c1-named and c1-text-named on c1."""

    def __init__(self):
        super().__init__("name")
        self.kind, self.default = "two slots", FMT_DEFAULT
        self.images = {"stock": stock_inflash(self.default)}
        a1 = Spec("a1", "stock", lines=[(EXE + 0x500, 2)], hooks=[EXE + 0x600], blob=0x40)
        b1 = Spec("b1", "a1", lines=[(EXE + 0x700, 4)], hooks=[EXE + 0x800], blob=0x30)
        c1 = Spec("c1", "b1", lines=[(EXE + 0xA00, 6)], hooks=[EXE + 0xA40], blob=0x60)
        self.specs = {}
        for spec in (a1, b1, c1):
            self.images[spec.key] = forward(self.images[spec.parent], spec)
            self.specs[spec.key] = spec
        self.greet_addr = self.end("b1") + 0x20
        b = bytearray(self.images["c1"])
        put(b, self.greet_addr, GREET_DEFAULT)
        self.images["c1"] = finish(b)
        self.write_patches()
        self.stock_file = file_form(self.images["stock"])

    def tables(self):
        known, layers, _slots, mdl = super().tables()
        builds = {k: b for k, b in known["syn"].items() if not b.texts}
        for key, parent, texts, guess in (("b1-named", "b1", ("name",), None), ("c1-text", "c1", ("greeting",), None),
                                          ("c1-named", "c1", ("name",), None),
                                          ("c1-text-named", "c1", ("name", "greeting"), "c1 with a name or greeting")):
            builds[key] = K.Build("syn", key, f"label {key}", None, None, None, self.end(parent), FW, True, True,
                                  parent, texts, guess)
        lay = dict(layers["syn"])
        lay["c1"] = dataclasses.replace(lay["c1"], cut_end=self.end("b1"), append_start=self.end("b1"))
        slots = (K.TextSlot("syn", "name", SLOT_ADDR, FMT_DEFAULT),
                 K.TextSlot("syn", "greeting", self.greet_addr, GREET_DEFAULT))
        model = dataclasses.replace(mdl["syn"], name_len=models.R12.name_len, name_is_format=True)
        return {"syn": builds}, {"syn": lay}, {"syn": slots}, {"syn": model}


NAME20, CELLS = b"Blue R12" + bytes(12), bytes(4) + bytes([0x76, 0x30]) + bytes(14) + bytes(5)


def test_two_slots(w):
    """D6 / D9 with two slots: every combination, nothing outside the exact rule."""
    name, greet = K.TEXT_SLOTS["syn"]
    b1, c1 = w.images["b1"], w.images["c1"]
    combos = [("b1-named", "b1", b1, {"name": NAME20}), ("c1-named", "c1", c1, {"name": NAME20}),
              ("c1-text", "c1", c1, {"greeting": CELLS}),
              ("c1-text-named", "c1", c1, {"name": NAME20, "greeting": CELLS})]
    slot = {"name": name, "greeting": greet}
    for key, parent, img, texts in combos:
        built = K.with_texts(img, [(slot[k], t) for k, t in texts.items()])
        m = K.identify("syn", built)
        check(m is not None and m.build.key == key and dict(m.texts) == texts,
              f"[two slots] D6: {' and '.join(texts)} on {parent} is {key}, with exactly those texts")
        check(m is not None and raises(lambda: operator.setitem(m.texts, "name", b""), TypeError) is not None
              and isinstance(hash(m), int), f"[two slots] {key}: Match.texts is read only")
        out, chain = S.stock_from_ring("syn", built)
        rest = ("c1", "b1", "a1", "stock") if parent == "c1" else ("b1", "a1", "stock")
        check(out == w.stock_file and chain == (key, *rest),
              f"[two slots] D9: {' > '.join(chain)}, stock file byte for byte")
        check(K.identify("syn", corrupt(built, EXE + 0x40, digest=False)) is None,
              f"[two slots] D5: {key} with a wrong digest is not recognised")
        check(K.identify("syn", corrupt(built, EXE + 0x40)) is None,
              f"[two slots] D6: {key} with any other byte changed is not recognised")
        h = K.identify_by_header("syn", FW, built[:HDR])
        want = "b1-named" if parent == "b1" else "c1-text-named"
        check(h.build is None and h.guess is not None and h.guess.key == want,
              f"[two slots] C7: the header of {key} is a guess ({want})")
    both = K.with_texts(c1, ((name, NAME20), (greet, CELLS)))
    bad = [("a name with a %", {"name": b"50% off" + bytes(13)}),
           ("an unprintable name", {"name": b"A\x01" + bytes(18)}),
           ("a blank greeting", {"greeting": bytes(25)}), ("a name of 20 characters", {"name": b"n" * 20}),
           ("another format text", {"name": b"%s%02X" + bytes(14)}),
           ("a good name and an invalid greeting", {"name": NAME20, "greeting": bytes(4) + b"\x80" + bytes(20)}),
           ("a good greeting and an invalid name", {"name": b"%d" + bytes(18), "greeting": CELLS})]
    for what, texts in bad:
        built = K.with_texts(c1, [(slot[k], t) for k, t in texts.items()])
        check(K.identify("syn", built) is None and raises(lambda: S.stock_from_ring("syn", built), S.StockError,
                                                          "identify") is not None,
              f"[two slots] D6: {what} is not recognised")
    for key in ("stock", "a1"):
        check(K.identify("syn", K.with_text(w.images[key], name, NAME20)) is None,
              f"[two slots] D6: a named {key} has no family: not recognised")
    check(raises(lambda: K.with_text(b1, greet, CELLS), ValueError) is not None
          and K.with_defaults("syn", both, ("name", "greeting")) == c1
          and K.with_defaults("syn", both, ("greeting",)) == K.with_text(c1, name, NAME20)
          and raises(lambda: K.with_defaults("syn", b1, ("greeting",)), ValueError) is not None,
          "[two slots] b1 has no greeting slot (ValueError); with_defaults puts back exactly the kinds asked for")
    saved = K.identify
    for key, texts in (("c1-named", {"name": NAME20}), ("c1-text", {"greeting": CELLS})):
        K.identify = lambda model, inflash: K.Match(K.KNOWN["syn"][key], texts)          # one changed slot missed
        try:
            e = raises(lambda: S.stock_from_ring("syn", both), S.StockError, key)
        finally:
            K.identify = saved
        check(e is not None, f"[two slots] D9: undoing only {key}'s text of an image with both changed stops there")
    good = w.tables()[0]["syn"]
    without = {k: b for k, b in good.items() if k != "c1-text-named"}
    with w.active(known={"syn": without}):
        check(K.identify("syn", both) is None and K.identify_by_header("syn", FW, both[:HDR]) == K.HeaderMatch(),
              "[two slots] both changed, no family of both kinds: not recognised; no guess between two equals")


def test_two_slots_check(w):
    """A4 with two slots."""
    good, rep = w.tables()[0]["syn"], dataclasses.replace
    name, greet = w.tables()[2]["syn"]
    absent = os.path.join(w.root, "absent.py")
    with w.active():
        check(raises(lambda: K.self_check(absent), AssertionError) is None, "[two slots] A4: the table passes")
    top = good["c1-text-named"]
    for what, table in (
            ("a family of a slot its parent does not have", {**good, "b1-text": rep(good["b1-named"], key="b1-text",
                                                                                   texts=("greeting",))}),
            ("texts in another order than the slots", {**good, "c1-text-named": rep(top, texts=("greeting", "name"))}),
            ("a guess for three families without its own label", {**good, "c1-text-named": rep(top, guess_label=None)}),
            ("a guess label that is just the label", {**good, "c1-text-named": rep(top, guess_label=top.label)})):
        with w.active(known={"syn": table}):
            check(raises(lambda: K.self_check(absent), AssertionError) is not None, f"[two slots] A4 refuses {what}")
    with w.active(slots={"syn": (name, rep(greet, address=SLOT_ADDR + 19))}):
        check(raises(lambda: K.self_check(absent), AssertionError) is not None,
              "[two slots] A4 refuses overlapping slots")
    mdl = w.tables()[3]["syn"]
    for field, val in (("name_len", (1, 20)), ("name_len", (0, 19)), ("name_is_format", False)):
        with w.active(mdl={"syn": rep(mdl, **{field: val})}):
            check(raises(lambda: K.self_check(absent), AssertionError) is not None,
                  f"[two slots] A4 refuses models {field} {val!r} against the 20-byte format slot")


def run_two_slots():
    w = TwoSlots()
    try:
        with w.active():
            test_two_slots(w)
        test_two_slots_check(w)
    finally:
        w.close()


def test_real_families():
    """The R12's text families as the table has them, and what a guess says."""
    fam = {k: b for k, b in K.KNOWN["r12"].items() if b.texts}
    check({k: (b.parent, b.texts, b.label) for k, b in fam.items()} == {
        "r12h1-named": ("r12h1", ("name",), "r12h1 with a custom name"),
        "r12g2-text": ("r12g2", ("greeting",), "r12g2 with a greeting"),
        "r12g2-named": ("r12g2", ("name",), "r12g2 with a custom name"),
        "r12g2-text-named": ("r12g2", ("name", "greeting"), "r12g2 with a custom name and greeting")},
          "R12 families: parent, texts and label of all four", fam)
    greet, h1, g1 = K.text_slot("r12", "greeting"), K.by_key("r12", "r12h1"), K.by_key("r12", "r12g1")
    check(greet.address >= max(h1.end, g1.end), "the greeting slot lies past r12h1 and r12g1 (skipped there)")
    for key, want, shown in (("r12h1", "r12h1-named", "r12h1 with a custom name"),
                             ("r12g2", "r12g2-text-named", "r12g2 with a custom name or greeting"),
                             ("r12u1", None, None), ("r12g1", None, None), ("stock", None, None)):
        b = K.by_key("r12", key)
        h = K.identify_by_header("r12", b.dis_firmware, header_of(b.end))
        got = h.guess
        check(h.build is None and (got.key if got else None) == want
              and ((got.guess_label or got.label) if got else None) == shown,
              f"C7: an unknown digest at {key}'s end is {'a guess: ' + shown if want else 'no guess'}")


def header_of(end):
    """A sound 0x400-byte header for a payload that ends at `end`, with a digest no build has."""
    b = bytearray(HDR)
    b[0] = models.IC_TYPE
    struct.pack_into("<H", b, 4, models.IMAGE_ID)
    struct.pack_into("<I", b, models.EXE_BASE_OFF, EXE)
    struct.pack_into("<I", b, models.IMAGE_BASE_OFF, BASE)
    struct.pack_into("<I", b, models.PAYLOAD_LEN_OFF, end - EXE)
    b[models.DIGEST_OFF:models.DIGEST_OFF + 32] = b"\x5a" * 32
    return bytes(b)


# ------------------------------------------------------------------------------------------------ tests: pure helpers
def test_helpers():
    name, name12, greet = K.text_slot("r09", "name"), K.text_slot("r12", "name"), K.text_slot("r12", "greeting")
    for text, ok in ((b"A" + bytes(15), True), (b"x" * 15 + b"\0", True), (b"y" * 16, False), (bytes(16), False),
                     (b"\x01" + bytes(15), False), (b"AB\0C" + bytes(12), False), (b"A" + bytes(14), False),
                     ("A", False)):
        check(K.text_valid(name, text) is ok, f"text_valid name {text!r}: {ok}")
    check(K.text_valid(name, b"50% off" + bytes(9)), "text_valid R09 name: a % is fine (its slot is no format text)")
    for text, ok in ((b"Blue R12" + bytes(12), True), (b"x" * 19 + b"\0", True), (b"y" * 20, False), (bytes(20), False),
                     (b"50% off" + bytes(13), False), (b"%" + bytes(19), False), (b"%%" + bytes(18), False),
                     (b"A\0%" + bytes(17), False), (name12.default, False), (b"A" + bytes(18), False),
                     (b"caf\xe9" + bytes(16), False)):
        check(K.text_valid(name12, text) is ok, f"text_valid R12 name {text!r}: {ok}")
    check(raises(lambda: K.text_slot("r09", "greeting"), KeyError) is not None
          and raises(lambda: K.text_slot("r99", "name"), KeyError) is not None,
          "text_slot: KeyError for a slot or a model that is not known")
    hello = greet.default
    for what, text, ok in (("HELLO", hello, True), ("blank", bytes(25), False),
                           ("a cell no 7-segment character makes", hello[:5] + b"\x80" + hello[6:], False),
                           ("a non-zero lead cell", b"\x76" + hello[1:], False),
                           ("a non-zero tail cell", hello[:24] + b"\x76", False), ("24 bytes", hello[:24], False)):
        check(K.text_valid(greet, text) is ok, f"text_valid greeting {what}: {ok}")
    st = stock_inflash(NAME_DEFAULT)
    f = file_form(st)
    check(K.inflash_form(f) == st, "inflash_form: file[0x50:] with not_ready cleared")
    bad_sum = bytearray(f)
    bad_sum[0x0C] ^= 1
    bad_len = bytearray(f)
    struct.pack_into("<II", bad_len, 4, len(st) + 4, len(st) + 4)
    for what, data in (("no magic", b"\0" + f[1:]), ("a short file", f[:0x100]), ("a wrong body length", f[:-4]),
                       ("a wrong byte sum", bytes(bad_sum)), ("not bytes", "x"),
                       ("wrapper lengths that disagree with the file (sum right)", bytes(bad_len)),
                       ("a consistent file shorter than wrapper + header", wrapped(bytes(0x100))),
                       ("a consistent file longer than any image", wrapped(bytes(models.MAX_IMAGE_READ)))):
        check(raises(lambda: K.inflash_form(data), ValueError) is not None, f"inflash_form refuses {what}")
    slot = K.TextSlot("syn", "name", SLOT_ADDR, NAME_DEFAULT)
    check(raises(lambda: K.with_text(st, slot, b"A"), ValueError) is not None
          and raises(lambda: K.with_text(st, K.TextSlot("syn", "name", STOCK_END, NAME_DEFAULT), NAME_DEFAULT),
                     ValueError) is not None
          and raises(lambda: K.with_text(st, K.TextSlot("syn", "name", BASE + 0x10, NAME_DEFAULT), NAME_DEFAULT),
                     ValueError) is not None
          and raises(lambda: K.with_text(st[:-1], slot, NAME_DEFAULT), ValueError) is not None,
          "with_text refuses a wrong-length text, a slot past the payload or in the header and an unsound image")
    two = K.TextSlot("syn", "greeting", SLOT_ADDR + 0x40, bytes(25))
    zed, cells = b"Zed" + bytes(13), bytes(4) + b"\x06" + bytes(20)
    both = K.with_texts(st, ((slot, zed), (two, cells)))
    check(both == K.with_text(K.with_text(st, two, cells), slot, zed) and K.digest_ok(both),
          "with_texts writes several slots in one step, the digest once: the same bytes as one after the other")
    for what, pairs in (("two slots that overlap", ((slot, zed), (dataclasses.replace(two, address=SLOT_ADDR + 8),
                                                                 cells))),
                        ("the same slot twice", ((slot, zed), (slot, zed))), ("no slot at all", ()),
                        ("a second text of the wrong length", ((slot, zed), (two, cells[:-1])))):
        check(raises(lambda: K.with_texts(st, pairs), ValueError) is not None, f"with_texts refuses {what}")
    img = bytearray(0x1000)
    put(img, EXE + 0x10, fwbuild.bl_encode(EXE + 0x10, BASE + 0x900))
    put(img, EXE + 0x20, fwbuild.bl_encode(EXE + 0x20, BASE + 0x1000))
    lay = K.Layer("x", "stock", (), (), None, BASE + 0x800)
    check([S._in_new_state(img, lay, a, bytes(4), None) for a in (EXE + 0x10, EXE + 0x20, EXE + 0x30)]
          == [True, False, False], "a hook is in place only as a BL from append_start up to the image end")
    again = with_name(with_name(st, b"Zed" + bytes(13)), NAME_DEFAULT)
    check(again == st and K.digest_ok(with_name(st, b"Zed" + bytes(13))),
          "with_text recomputes the digest; putting the default back gives the original bytes")


# ------------------------------------------------------------------------------------------------ tests: real table
R09_PROVEN = {"stock", "u1", "h1", "v10", "v10-named", "v11", "v11-named"}
R12_PROVEN = {"stock", "r12u1", "r12h1", "r12h1-named", "r12g1", "r12g2", "r12g2-orig", "r12g2-text", "r12g2-named",
              "r12g2-text-named"}
V11_NOTE = ("# code-proven: update path byte-identical to 1.0 (tools/check_update_path.py); release only after "
            "real-ring test T5")
# research 2 (rebuild.py check-repo): edits per layer and BL hooks among them
LAYER_COUNTS = {("r09", "v11"): (18, 0), ("r09", "v10"): (103, 1), ("r09", "h1"): (31, 1), ("r09", "u1"): (5, 2),
                ("r12", "r12g2"): (3, 2), ("r12", "r12g2-orig"): (3, 2), ("r12", "r12g1"): (2, 1),
                ("r12", "r12h1"): (31, 1), ("r12", "r12u1"): (5, 2)}


def test_build_with():
    """The texts a base may be given, and the build that is a base with exactly those texts changed."""
    for model, takes in (("r09", {"v11": ("name",)}), ("r12", {"r12h1": ("name",), "r12g2": ("name", "greeting")})):
        for key, b in K.KNOWN[model].items():               # 1.0 has a named family that is not offered: takes none
            check(K.text_kinds(model, key) == takes.get(key, ()), f"text_kinds {model} {key}: {takes.get(key, ())}",
                  K.text_kinds(model, key))
            check(K.build_with(model, key, ()) is b, f"build_with {model} {key} and no text: the build itself")
    for model, base, kinds, want in (("r09", "v11", ("name",), "v11-named"), ("r12", "r12h1", ("name",), "r12h1-named"),
                                     ("r12", "r12g2", ("greeting",), "r12g2-text"),
                                     ("r12", "r12g2", ("name",), "r12g2-named"),
                                     ("r12", "r12g2", ("name", "greeting"), "r12g2-text-named"),
                                     ("r12", "r12g2", ("greeting", "name"), "r12g2-text-named")):
        got = K.build_with(model, base, kinds)
        check(got is K.KNOWN[model][want], f"build_with {model} {base} {kinds}: {got.key}")
    for args in (("r09", "h1", ("name",)), ("r09", "stock", ("name",)), ("r09", "v11", ("greeting",)),
                 ("r12", "r12h1", ("greeting",)), ("r12", "r12h1", ("name", "greeting")), ("r12", "stock", ("name",)),
                 ("r12", "r12g2-orig", ("name",)), ("r12", "r12g2-named", ("greeting",)), ("r12", "v11", ()),
                 ("r99", "stock", ())):
        check(raises(lambda: K.build_with(*args), KeyError) is not None, f"build_with refuses {args}")
    for args in (("r12", "v11"), ("r99", "stock")):
        check(raises(lambda: K.text_kinds(*args), KeyError) is not None, f"text_kinds refuses {args}")


def test_real_table():
    check(raises(K.self_check, AssertionError) is None, "A4: the real table passes self_check with the repo's build.py")
    pub = K.published_sha256()
    keys = {f"{m}:{K.by_file(m, v).key}" for v in pub for m in K.KNOWN if K.by_file(m, v)}
    must = {"r09:h1", "r09:v10", "r09:v11", "r12:r12h1"}
    check(len(keys) == len(pub) and must <= keys <= must | {"r12:r12g2"},
          f"build.py PUBLISHED names the table's h1, 1.0, 1.1, r12h1 (and r12g2 HELLO), each once: {sorted(keys)}")
    for model, proven in (("r09", R09_PROVEN), ("r12", R12_PROVEN)):
        got = {b.key for b in K.KNOWN[model].values() if b.proven_receiver}
        check(got == proven, f"D8 {model}: proven receivers are exactly {sorted(proven)} (1.1 code-proven, r12g2 by "
                             f"the install record)", sorted(got))
    with open(K.__file__, encoding="utf-8") as f:
        src = f.read().splitlines()
    i = src.index("V11_PROVEN_RECEIVER = True") if "V11_PROVEN_RECEIVER = True" in src else -1
    check((K.V11_PROVEN_RECEIVER, K.R12G2_PROVEN_RECEIVER) == (True, True) and i > 0 and src[i - 1] == V11_NOTE
          and any("docs/ring-install-record.md line 54" in s for s in src)
          and os.path.isfile(os.path.join(HERE, "check_update_path.py")),
          "owner switches: V11_PROVEN_RECEIVER True with the code-proof note (T5 before release), "
          "R12G2_PROVEN_RECEIVER True citing the install record; the proof tool is in tools/")
    check([b.key for b in K.offered("r09")] == ["v11", "v11-named", "h1", "stock"]
          and [b.key for b in K.offered("r12")] == ["r12h1", "r12h1-named", "r12g2", "r12g2-text", "r12g2-named",
                                                      "r12g2-text-named", "stock"],
          "offered (decision 2): R09 1.1, 1.1 named, h1, stock; R12 r12h1, r12g2, their named / greeting forms, stock")
    test_build_with()
    test_real_families()
    for model, m in models.MODELS.items():
        check(K.identify_by_header(model, m.firmware[0], bytes(HDR)) == K.HeaderMatch(),
              f"C7 {model}: an all-zero header is not recognised")


# every value of the table that a real file proves: sha256 values, ends, DIS strings, parents, layers, text slots
# (not labels or the owner switches). Change it only together with the table, after check_stockrebuild_real.py on
# the real read-backs and build files prints "row ok" and MATCH for every one.
TABLE_SHA256 = "055bc11ee42f5d8ac6d314e818ad71b75e61982a9727408787e2e26b4924433e"


def table_fingerprint():
    rows = []
    for m in sorted(K.KNOWN):
        for k in sorted(K.KNOWN[m]):
            b = K.KNOWN[m][k]
            rows.append(("build", m, k, b.file_sha256, b.inflash_sha256, b.header_digest, b.end, b.dis_firmware,
                         b.parent, b.texts))
        for k in sorted(K.LAYERS[m]):
            lay = K.LAYERS[m][k]
            rows.append(("layer", m, k, lay.parent, tuple((p, tuple(sorted(s))) for p, s in lay.patches),
                         tuple((a, o.hex(), n.hex() if n is not None else None) for a, o, n in lay.edits),
                         lay.cut_end, lay.append_start))
        rows += [("slot", m, slot.kind, slot.address, slot.default.hex()) for slot in K.TEXT_SLOTS[m]]
    return hashlib.sha256(repr(rows).encode()).hexdigest()


def test_table_pin():
    got = table_fingerprint()
    check(got == TABLE_SHA256, "every table value (sha256, end, DIS, parent, layer, slot) is the one the real files "
                               "proved (TABLE_SHA256)", got)


def test_optimized():
    """A4 must hold under python -O, where assert statements vanish: the A4 tests again in an optimized child."""
    r = subprocess.run([sys.executable, "-O", "-I", "-B", os.path.abspath(__file__), "--a4-only"],
                       capture_output=True, text=True, timeout=300)
    check(r.returncode == 0 and "optimized: yes" in r.stdout and " 0 failed" in r.stdout,
          "A4 under python -O: every self_check refusal still raises", r.stdout[-600:] + r.stderr[-600:])


def a4_only():
    """--a4-only (run by test_optimized under python -O)."""
    print(f"optimized: {'yes' if sys.flags.optimize else 'no'}")
    for kind in ("name", "greeting"):
        w = World(kind)
        try:
            test_self_check(w)
        finally:
            w.close()
    w = TwoSlots()
    try:
        test_two_slots_check(w)
    finally:
        w.close()
    check(raises(K.self_check, AssertionError) is None, "A4: the real table passes self_check")


def test_import_check():
    """A4 runs at import: a knownbuilds module whose table disagrees with models.py does not load."""
    import importlib.util
    saved = models.MODELS
    models.MODELS = MappingProxyType({**saved, "r99": models.R09})
    try:
        spec = importlib.util.spec_from_file_location("knownbuilds_import_check", K.__file__)
        e = raises(lambda: spec.loader.exec_module(importlib.util.module_from_spec(spec)), AssertionError)
    finally:
        models.MODELS = saved
    check(e is not None and "model keys differ" in str(e), "A4 at import: a table that disagrees with models.py "
                                                           "stops the import", str(e))


def test_install_record():
    path = os.path.join(K.ROOT, "docs", "ring-install-record.md")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    exact = [(m, b) for m in K.KNOWN for b in K.KNOWN[m].values() if not b.texts]
    prefixes = sorted(set(re.findall(r"`([0-9a-f]{8,64})\u2026`", text)))
    bad = []
    for p in prefixes:
        hits = {(m, b.key) for m, b in exact for h in (b.file_sha256, b.inflash_sha256) if h.startswith(p)}
        if len(hits) != 1 and p != "1ecb8d2c":                     # factory 3.00.02 slot: no stock source (plan 5.3)
            bad.append((p, sorted(hits)))
    check(len(prefixes) >= 10 and not bad, f"install record: each of its {len(prefixes)} sha256 prefixes names exactly "
                                           f"one known build (factory 3.00.02 excepted)", bad)
    lengths = sorted({int(s.replace(",", "")) for s in re.findall(r"(\d{3},\d{3}) B", text)})
    ends = {b.end - BASE for _, b in exact}
    check(len(lengths) == 8 and set(lengths) <= ends,
          f"install record: the {len(lengths)} image lengths it lists are the table's build ends", lengths)


def test_builder_pins():
    import build_h1, build_r12fix, build_v1, build_v11, build_named, build_r12greet
    import build_r12greet2, build_r12named
    L09, L12 = K.LAYERS["r09"], K.LAYERS["r12"]

    def files(layer):
        return [(p.rsplit("/", 1)[-1], set(s)) for p, s in layer.patches]

    for name, mod, h1, u1 in (("build_h1", build_h1, L09["h1"], L09["u1"]),
                              ("build_r12fix", build_r12fix, L12["r12h1"], L12["r12u1"])):
        comps = [(f, set(s)) for f, s in mod.COMPONENTS]
        rx = [c for c in comps if c[0].endswith("rx-bound.patch")]
        check(files(h1) == [c for c in comps if c not in rx] and files(u1) == rx and len(rx) == 1,
              f"{name}.COMPONENTS: h1 layer = every component but rx-bound (skipped line kept), u1 = rx-bound")
        check(mod.EXPECT_FIRST == u1.cut_end == u1.append_start,
              f"{name}.EXPECT_FIRST = the u1 layer's cut end and append start {mod.EXPECT_FIRST:#x}")
    full = [(folder, n) for i, folder, n, _, _ in build_v1.ITEMS]
    check([p for p, _ in L09["v10"].patches] == [os.path.relpath(os.path.join(f, n), K.ROOT).replace(os.sep, "/")
                                                 for f, n in full],
          f"build_v1.ITEMS: the 1.0 layer is its {len(full)} patch files, in order")
    check(build_v1.STUB_BASE == L09["v10"].append_start == L09["v10"].cut_end,
          "build_v1.STUB_BASE = the 1.0 append start")
    v11 = sorted(n for n in os.listdir(build_v11.PATCH_DIR) if n.endswith(".patch") and n not in build_v11.EXCLUDED)
    check([n for n, _ in files(L09["v11"])] == v11, f"build_v11.PATCH_DIR: the 1.1 layer is its {len(v11)} files")
    check(L09["v11"].edits == tuple((a, build_v11.TAG_OLD, build_v11.TAG_NEW) for a in build_v11.TAG_SLOTS),
          "build_v11.TAG_SLOTS / TAG_OLD / TAG_NEW: the 1.1 layer's in-code edits")
    name09, name12 = K.text_slot("r09", "name"), K.text_slot("r12", "name")
    check((name09.address, len(name09.default)) == (build_named.SLOT, build_named.SLOT_LEN)
          and name09.default == b"COLMI Ring 2" + bytes(4), "build_named.SLOT: the R09 name slot")
    check((name12.address, len(name12.default), name12.default) == (build_r12named.SLOT, build_r12named.SLOT_LEN,
                                                                   build_r12named.SLOT_OLD)
          and name12.address == 0x82D430 and name12.default == b"%s%01X%01X%01X%01X\0\0",
          "build_r12named.SLOT / SLOT_OLD: the R12 name slot (the format text of the stock name)")
    check({k: K.by_key("r12", v).parent for k, v in build_r12named.FAMILY.items()}
          == {"r12h1": "r12h1", "r12g2": "r12g2", "r12g2-text": "r12g2"}
          and all(K.by_key("r12", v).texts == ("name",) + tuple(t for t in K.by_key("r12", k).texts)
                  for k, v in build_r12named.FAMILY.items()),
          "build_r12named.FAMILY: each input's build with the name added, nothing else")
    ea, hb, hbo = build_r12greet.EDIT_A, build_r12greet.HOOK_B, build_r12greet.HOOK_B_OLD
    check(L12["r12g1"].edits == (ea, (hb, hbo, None))
          and L12["r12g2"].edits == ((build_r12greet2.HOOK_C, build_r12greet2.HOOK_C_OLD, None), ea, (hb, hbo, None))
          and L12["r12g2-orig"].edits == L12["r12g2"].edits,
          "build_r12greet EDIT_A / HOOK_B and build_r12greet2 HOOK_C: the r12g layers")
    check(build_r12greet.H1_END == L12["r12g2"].append_start == L12["r12g1"].cut_end,
          "build_r12greet.H1_END = the r12g layers' append start and cut end")
    check(GREET_DEFAULT == build_r12greet.encode_greeting("HELLO")
          and set(build_r12greet.SEG7.values()) == K.SEG7_VALUES
          and build_r12greet.GREETING_CELLS == models.GREETING_MAX,
          "build_r12greet: the greeting slot default is HELLO and SEG7_VALUES is its SEG7 set")
    check(S.HOOK_RE.pattern == build_h1.HOOK_RE.pattern, "stockrebuild.HOOK_RE is build_h1.HOOK_RE")
    for (model, key), (n, hooks) in LAYER_COUNTS.items():
        e = S.layer_edits(model, K.LAYERS[model][key])
        got = (len(e), sum(1 for x in e if x[2] is None))
        check(got == (n, hooks), f"layer_edits {model} {key}: {got[0]} edits, {got[1]} hooks (research 2: {n}, "
                                 f"{hooks})")


def main():
    if sys.argv[1:] == ["--a4-only"]:
        a4_only()
        print(f"\n{passes} passed, {len(fails)} failed")
        return 1 if fails or not sys.flags.optimize else 0
    for kind in ("name", "greeting"):
        run_synthetic(kind)
    run_two_slots()
    test_helpers()
    test_real_table()
    test_import_check()
    test_table_pin()
    test_install_record()
    test_builder_pins()
    test_optimized()
    try:
        fakebleak.assert_clean()
        check(True, "fakebleak guard: no real Bluetooth module loaded, no violation")
    except AssertionError as e:
        check(False, "fakebleak guard", str(e))
    print(f"\n{passes} passed, {len(fails)} failed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
