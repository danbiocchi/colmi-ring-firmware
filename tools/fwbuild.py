"""fwbuild.py -- parse, rebuild and patch a Colmi R09 (RT09CR2) QRing/Realtek OTA image. Static only.

Reads and writes bytes. It never executes, emulates or uploads anything, and it refuses to write into
data/firmware. Run it with `python -I` and pass paths as arguments.

  python -I fwbuild.py info  FW                       field-by-field dump + checks
  python -I fwbuild.py test  FW                       automated round-trip / patch / checksum self-test
  python -I fwbuild.py build FW -o OUT [--patch P]... [--clear-not-ready] [--force]
  python -I fwbuild.py build FW -o OUT --append BLOB  add code/data after the current image end (4-aligned)
  python -I fwbuild.py bl    SRC DST                  encode a Thumb BL at SRC that calls DST (for patch files)
  python -I fwbuild.py mkpatch FW ADDR BLOB           print a patch line that writes BLOB at ADDR (old bytes
                                                      taken from FW), e.g. for a gcc-linked code blob

Image layout (see docs/15-system-images.md and docs/01-boot-os.md):
  file 0x000  0x50-byte QRing wrapper: magic e5c3bd81, body_len, body_len (copy), sum32(body), fw string[32],
              hw string[32]
  file 0x050  Realtek T_IMG_HEADER_FORMAT, 0x400 bytes (flash 0x826000)
  file 0x450  payload, payload_len bytes (flash 0x826400 = exe_base)

Checksums this tool recomputes: header payload_len; the Realtek image digest (header +0x174, file 0x1c4) =
SHA-256 over header[0x0c:0x174] + header[0x194:0x2f0] + header[0x3f0:0x400] + payload[0:payload_len] (Realtek
SDK `check_image_sha256`; reproduces the vendor value); or, if the header crc16 is non-zero, CRC-16/ARC over the
same ranges without the digest exclusion; the wrapper body_len (x2) and sum32. The 12-byte control header
(ic_type .. payload_len, including ctrl_flag/not_ready) is NOT covered by the digest. It also prints the whole-file
CRC-16/MODBUS and 16-bit byte sum that an OTA "init" (DE5B 02) frame carries (stored, not checked by the ring).

Patch file format (one patch per line, '#' starts a comment):
  <where> <old hex bytes> -> <new hex bytes>
  <where> is a flash address (0x826000..) or '@' + file offset (e.g. @0x9ab0). The old bytes must match the
  input image exactly, so a patch never lands on the wrong build. Old and new must have the same length.
  Patches inside the wrapper or the Realtek header (file < 0x450) are refused unless --allow-header is given.
"""
import sys, os, struct, hashlib, argparse

WRAP = 0x50
HDR = 0x400
PAY = WRAP + HDR
MAGIC = bytes.fromhex("e5c3bd81")
OTA_TOTAL_MAX = 0x24050          # de5b_ota_init accepts 0x2800 <= total <= 0x24050 (doc 07 11.3)
BODY_SAFE_MAX = 0x235AD          # larger bodies risk the OTA erase-ahead overrun into 0x872000 (doc 13 1.3)
NOT_READY = 1 << 7

# (name, header offset, size, kind). Every byte of the 0x400-byte header belongs to exactly one field, so
# rebuilding from fields reproduces the original bytes even where the meaning is unknown.
HDR_FIELDS = [
    ("ic_type", 0x000, 1, "u8"),
    ("secure_version", 0x001, 1, "u8"),
    ("ctrl_flag", 0x002, 2, "u16"),
    ("image_id", 0x004, 2, "u16"),
    ("crc16", 0x006, 2, "u16"),
    ("payload_len", 0x008, 4, "u32"),
    ("uuid", 0x00C, 16, "raw"),
    ("exe_base", 0x01C, 4, "u32"),
    ("load_base", 0x020, 4, "u32"),
    ("load_len", 0x024, 4, "u32"),
    ("image_base", 0x028, 4, "u32"),
    ("fsbl_ext_img_id", 0x02C, 2, "u16"),
    ("fsbl_ext_load_pattern", 0x02E, 2, "u16"),
    ("magic_pattern", 0x030, 4, "u32"),
    ("dec_key", 0x034, 16, "raw"),
    ("ota_magic_pattern", 0x044, 4, "u32"),
    ("rsvd1", 0x048, 24, "raw"),
    ("version", 0x060, 4, "u32"),
    ("commit_id", 0x064, 4, "u32"),
    ("customer_name", 0x068, 8, "raw"),
    ("rsa_n", 0x070, 0x100, "raw"),
    ("rsa_e", 0x170, 4, "raw"),
    ("digest", 0x174, 32, "raw"),
    ("rsvd2", 0x194, 0x44, "raw"),
    ("app_cb_signature", 0x1D8, 4, "u32"),
    ("app_cb_table_base", 0x1DC, 4, "u32"),
    ("payload_signature", 0x1E0, 0x100, "raw"),
    ("payload_mac", 0x2E0, 0x10, "raw"),
    ("header_signature", 0x2F0, 0x100, "raw"),
    ("header_mac", 0x3F0, 0x10, "raw"),
]
DIGEST_OFF = 0x174
_FMT = {"u8": "<B", "u16": "<H", "u32": "<I"}

CTRL_BITS = {0: "xip", 1: "enc", 2: "load_when_boot", 3: "enc_load", 4: "enc_key_select0",
             5: "enc_key_select1", 6: "enc_key_select2", 7: "not_ready", 8: "not_obsolete",
             9: "integrity_check_en_in_boot", 10: "compressed_not_ready", 11: "compressed_not_obsolete",
             12: "rsvd12", 13: "image_type0", 14: "image_type1", 15: "image_type2"}


def sum32(b):
    return sum(b) & 0xFFFFFFFF


def sum16(b):
    return sum(b) & 0xFFFF


def image_digest(header, payload):
    """Realtek SHA-256 image digest (SDK check_image_sha256): skips the 12-byte control header, the digest
    field itself and header_signature (0x2f0..0x3ef). Verified against the vendor 3.00.03 image."""
    return hashlib.sha256(header[0x0C:0x174] + header[0x194:0x2F0] + header[0x3F0:0x400] + payload).digest()


def crc16_arc(b, crc=0):
    """CRC-16/ARC (reflected 0xA001, init 0) = Realtek btxfcs with BTXFCS_INIT 0."""
    for x in b:
        crc ^= x
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def image_crc16(header, payload):
    """Realtek CRC image check (used only when header crc16 != 0): header[0x0c:0x2f0] + header[0x3f0:] + payload."""
    return crc16_arc(header[0x0C:0x2F0] + header[0x3F0:0x400] + payload)


def crc16_modbus(b):
    crc = 0xFFFF
    for x in b:
        crc ^= x
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def _cstr(b):
    return b.split(b"\0", 1)[0].decode("ascii", "replace")


class Image:
    """All parts of an image. Unknown regions are kept as raw bytes so build() is exact."""

    def __init__(self, data):
        data = bytes(data)
        if len(data) < PAY:
            raise ValueError("file shorter than wrapper + Realtek header")
        if data[:4] != MAGIC:
            raise ValueError("wrapper magic is not e5 c3 bd 81")
        w = data[:WRAP]
        self.w_magic = w[0:4]
        self.w_body_len, self.w_body_len2, self.w_sum32 = struct.unpack_from("<III", w, 4)
        self.w_fw = w[0x10:0x30]
        self.w_hw = w[0x30:0x50]
        h = data[WRAP:PAY]
        self.hdr = {}
        for name, off, size, kind in HDR_FIELDS:
            raw = h[off:off + size]
            self.hdr[name] = struct.unpack(_FMT[kind], raw)[0] if kind in _FMT else bytes(raw)
        self.payload = data[PAY:]
        self.trailer = b""
        plen = self.hdr["payload_len"]
        if plen < len(self.payload):          # keep bytes past the declared payload, if any
            self.payload, self.trailer = self.payload[:plen], self.payload[plen:]

    # ---- serialisation
    def header_bytes(self):
        out = bytearray(HDR)
        for name, off, size, kind in HDR_FIELDS:
            v = self.hdr[name]
            raw = struct.pack(_FMT[kind], v) if kind in _FMT else v
            if len(raw) != size:
                raise ValueError(f"header field {name} must be {size} bytes")
            out[off:off + size] = raw
        return bytes(out)

    def body(self):
        return self.header_bytes() + self.payload + self.trailer

    def build(self):
        w = bytearray(WRAP)
        w[0:4] = self.w_magic
        struct.pack_into("<III", w, 4, self.w_body_len, self.w_body_len2, self.w_sum32)
        w[0x10:0x30] = self.w_fw
        w[0x30:0x50] = self.w_hw
        return bytes(w) + self.body()

    def recompute(self):
        """Recompute every checksum/length this tool understands. Returns {field: (old, new)} for changes."""
        changes = {}

        def setv(store, key, new, label):
            old = store[key] if isinstance(store, dict) else getattr(store, key)
            if old != new:
                changes[label] = (old, new)
            if isinstance(store, dict):
                store[key] = new
            else:
                setattr(store, key, new)

        setv(self.hdr, "payload_len", len(self.payload), "hdr.payload_len")
        if self.hdr["crc16"]:
            setv(self.hdr, "crc16", image_crc16(self.header_bytes(), self.payload), "hdr.crc16")
        else:
            setv(self.hdr, "digest", image_digest(self.header_bytes(), self.payload), "hdr.digest")
        body = self.body()
        setv(self, "w_body_len", len(body), "wrap.body_len")
        setv(self, "w_body_len2", len(body), "wrap.body_len2")
        setv(self, "w_sum32", sum32(body), "wrap.sum32")
        return changes

    # ---- address helpers
    @property
    def base(self):
        return self.hdr["image_base"]

    def addr2off(self, addr):
        return addr - self.base + WRAP

    def off2addr(self, off):
        return off - WRAP + self.base

    # ---- checks
    def checks(self):
        """List of (level, message). level is OK / WARN / FAIL."""
        r = []
        body = self.body()
        n = WRAP + len(body)
        ok = lambda c, m, bad="FAIL": r.append(("OK" if c else bad, m))
        ok(self.w_magic == MAGIC, "wrapper magic e5 c3 bd 81")
        ok(self.w_body_len == len(body), f"wrapper body_len 0x{self.w_body_len:x} == body 0x{len(body):x}")
        ok(self.w_body_len2 == self.w_body_len, "wrapper body_len copy matches")
        ok(self.w_sum32 == sum32(body), f"wrapper sum32 0x{self.w_sum32:08x} == calc 0x{sum32(body):08x}")
        ok(self.hdr["payload_len"] == len(self.payload), "header payload_len == payload bytes")
        ok(not self.trailer, f"no bytes after payload_len (trailer {len(self.trailer)})", "WARN")
        ok(self.hdr["image_id"] == 0x2793, f"image_id 0x{self.hdr['image_id']:04x} == 0x2793 (app)")
        ok(self.hdr["image_base"] == 0x826000, "image_base 0x826000")
        ok(self.hdr["exe_base"] == self.base + HDR, "exe_base == image_base + 0x400")
        ok(self.hdr["ctrl_flag"] & NOT_READY, f"ctrl_flag 0x{self.hdr['ctrl_flag']:04x} keeps not_ready (bit 7) set",
           "WARN")
        ok(self.hdr["crc16"] == 0, "header crc16 is 0 (SHA-256 digest mode)", "WARN")
        if self.hdr["crc16"]:
            c = image_crc16(self.header_bytes(), self.payload)
            ok(self.hdr["crc16"] == c, f"header crc16 0x{self.hdr['crc16']:04x} == CRC-16/ARC 0x{c:04x}")
        else:
            dg = image_digest(self.header_bytes(), self.payload)
            ok(self.hdr["digest"] == dg, f"header digest == SHA-256(hdr[0xc:0x174]+hdr[0x194:0x2f0]+hdr[0x3f0:]+payload)"
               + ("" if self.hdr["digest"] == dg else f" (calc {dg.hex()})"))
        ok(0x2800 <= n <= OTA_TOTAL_MAX, f"OTA total 0x{n:x} within 0x2800..0x{OTA_TOTAL_MAX:x}")
        ok(len(body) <= BODY_SAFE_MAX, f"body 0x{len(body):x} <= 0x{BODY_SAFE_MAX:x} (safe vs. erase overrun)",
           "WARN")
        p = self.hdr["app_cb_table_base"]
        po = self.addr2off(p)
        inside = PAY <= po <= n - 4
        ok(inside, f"app_cb_table_base 0x{p:08x} points inside the payload")
        if inside:
            m = struct.unpack_from("<I", self.build(), po)[0]
            ok(m == self.hdr["app_cb_signature"],
               f"word at app_cb_table_base 0x{m:08x} == app_cb_signature 0x{self.hdr['app_cb_signature']:08x}")
        ok(_cstr(self.w_hw) == "RT09CR2_V3.0", f"wrapper hw string '{_cstr(self.w_hw)}'", "WARN")
        return r


def flag_names(v):
    return ",".join(CTRL_BITS[b] for b in range(16) if v >> b & 1) or "-"


def info(img, path=None):
    data = img.build()
    if path:
        print(f"file        {path}")
    print(f"size        {len(data)} (0x{len(data):x})  sha256 {hashlib.sha256(data).hexdigest()}")
    print("\n-- QRing wrapper (file 0x00..0x4f) --")
    print(f"0x00 magic        {img.w_magic.hex(' ')}")
    print(f"0x04 body_len     0x{img.w_body_len:x}")
    print(f"0x08 body_len2    0x{img.w_body_len2:x}")
    print(f"0x0c sum32        0x{img.w_sum32:08x}  (byte sum of file[0x50:])")
    print(f"0x10 fw string    '{_cstr(img.w_fw)}'")
    print(f"0x30 hw string    '{_cstr(img.w_hw)}'")
    print("\n-- Realtek header (file 0x50..0x44f = flash 0x826000..0x8263ff) --")
    for name, off, size, kind in HDR_FIELDS:
        v = img.hdr[name]
        fo = WRAP + off
        if kind in _FMT:
            extra = f"  [{flag_names(v)}]" if name == "ctrl_flag" else ""
            if name == "version":
                extra = f"  (SDK {v & 0xf}.{(v >> 4) & 0xff}.{(v >> 12) & 0x7fff})"
            print(f"0x{fo:03x} +0x{off:03x} {name:<22} 0x{v:0{size*2}x}{extra}")
        else:
            nz = any(v)
            ff = all(x == 0xFF for x in v)
            desc = "all 0xff" if ff else (v.hex(" ") if size <= 32 else ("non-zero!" if nz else "all zero"))
            if name == "customer_name":
                desc += f"  '{v.decode('ascii', 'replace')}'"
            print(f"0x{fo:03x} +0x{off:03x} {name:<22} [{size:3d}] {desc}")
    print(f"\npayload     file 0x{PAY:x}..0x{PAY+len(img.payload)-1:x}  flash 0x{img.off2addr(PAY):x}.."
          f"0x{img.off2addr(PAY+len(img.payload)-1):x}  sha256 {hashlib.sha256(img.payload).hexdigest()}")
    print(f"OTA init    total 0x{len(data):x}  crc16-modbus(file) 0x{crc16_modbus(data):04x}  "
          f"sum16(file) 0x{sum16(data):04x}  (informational: stored, not checked by the ring)")
    print("\n-- checks --")
    for lvl, msg in img.checks():
        print(f"[{lvl:4}] {msg}")


# ---------------------------------------------------------------- patches
def parse_patch_file(path):
    patches = []
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                where, rest = line.split(None, 1)
                old, new = (bytes.fromhex(x.strip()) for x in rest.split("->"))
            except ValueError:
                raise ValueError(f"{path}:{ln}: expected '<where> <old hex> -> <new hex>'")
            if len(old) != len(new) or not old:
                raise ValueError(f"{path}:{ln}: old and new must be the same non-zero length")
            patches.append((where, old, new, f"{os.path.basename(path)}:{ln}"))
    return patches


def apply_patches(img, patches, allow_header=False):
    data = bytearray(img.build())
    log = []
    for where, old, new, src in patches:
        off = int(where[1:], 0) if where.startswith("@") else img.addr2off(int(where, 0))
        if off < 0 or off + len(old) > len(data):
            raise ValueError(f"{src}: {where} is outside the image")
        if off < PAY and not allow_header:
            raise ValueError(f"{src}: {where} (file 0x{off:x}) is in the wrapper/header; use --allow-header")
        cur = bytes(data[off:off + len(old)])
        if cur != old:
            raise ValueError(f"{src}: bytes at file 0x{off:x} are {cur.hex(' ')}, patch expects {old.hex(' ')}")
        data[off:off + len(new)] = new
        log.append((off, old, new, src))
    return Image(data), log


def bl_encode(src, dst):
    """Thumb BL (T1 encoding of BL, two halfwords) at address src calling dst. Range +-4 MB."""
    off = (dst & ~1) - (src + 4)
    if off % 2 or not -(1 << 22) <= off < (1 << 22):
        raise ValueError("BL target out of range or misaligned")
    imm = (off >> 1) & 0x3FFFFF
    hi = 0xF000 | (imm >> 11)
    lo = 0xF800 | (imm & 0x7FF)
    return struct.pack("<HH", hi, lo)


def bl_decode(src, b):
    hi, lo = struct.unpack("<HH", b[:4])
    if hi & 0xF800 != 0xF000 or lo & 0xF800 != 0xF800:
        return None
    imm = ((hi & 0x7FF) << 11) | (lo & 0x7FF)
    if imm & (1 << 21):
        imm -= 1 << 22
    return src + 4 + (imm << 1)


def diff(a, b):
    """List of (offset, old bytes, new bytes) runs."""
    runs, i, n = [], 0, max(len(a), len(b))
    while i < n:
        if i >= len(a) or i >= len(b) or a[i] != b[i]:
            j = i
            while j < n and (j >= len(a) or j >= len(b) or a[j] != b[j]):
                j += 1
            runs.append((i, a[i:j], b[i:j]))
            i = j
        else:
            i += 1
    return runs


# ---------------------------------------------------------------- self-test
def selftest(path):
    orig = open(path, "rb").read()
    fails = []

    def check(cond, msg):
        print(f"[{'PASS' if cond else 'FAIL'}] {msg}")
        if not cond:
            fails.append(msg)

    img = Image(orig)
    check(img.build() == orig, "parse -> build reproduces the file byte for byte")
    check(sum(size for _, _, size, _ in HDR_FIELDS) == HDR, "header field table covers all 0x400 bytes")
    check(img.recompute() == {} and img.build() == orig, "recompute() changes nothing on the vendor image")
    check(all(l != "FAIL" for l, _ in img.checks()), "all hard checks pass on the vendor image")
    check(image_digest(orig[WRAP:PAY], orig[PAY:]) == orig[0x1C4:0x1E4],
          "SHA-256 over hdr[0xc:0x174]+hdr[0x194:0x2f0]+hdr[0x3f0:]+payload reproduces the vendor digest")
    i3 = Image(orig); i3.hdr["ctrl_flag"] ^= NOT_READY
    check(image_digest(i3.header_bytes(), i3.payload) == orig[0x1C4:0x1E4], "digest does not cover ctrl_flag")
    # a field edit and its inverse round-trip
    i2 = Image(orig)
    i2.hdr["ctrl_flag"] ^= NOT_READY
    i2.hdr["ctrl_flag"] ^= NOT_READY
    check(i2.build() == orig, "toggling a header field twice restores the file")
    # patch, then reverse patch
    a = 0x82FA60
    old = orig[img.addr2off(a):img.addr2off(a) + 2]
    p1, _ = apply_patches(img, [(hex(a), old, bytes([old[0] ^ 0x03, old[1]]), "t1")])
    p1.recompute()
    b1 = p1.build()
    d = diff(orig, b1)
    offs = [o for o, _, _ in d]
    check(len(d) == 3 and d[0][0] == 0x0C and 0x1C4 <= d[1][0] < 0x1E4 and d[2][0] == img.addr2off(a)
          and len(d[2][1]) == 1, f"1-byte patch changes that byte, the digest and the wrapper sum32 {[hex(o) for o in offs]}")
    check(image_digest(b1[WRAP:PAY], b1[PAY:]) == b1[0x1C4:0x1E4], "patched image carries a correct digest")
    check(Image(b1).checks() and all(l != "FAIL" for l, _ in Image(b1).checks()), "patched image passes checks")
    p2, _ = apply_patches(Image(b1), [(hex(a), bytes([old[0] ^ 0x03, old[1]]), old, "t2")])
    p2.recompute()
    check(p2.build() == orig, "reverse patch + recompute restores the original byte for byte")
    # append keeps every check green and recomputes lengths + digest; truncating restores the original
    i4 = Image(orig); i4.payload += bytes([0xFF]) * ((-len(i4.payload)) % 4) + bytes(range(16)); i4.recompute()
    b4 = i4.build()
    check(all(l != "FAIL" for l, _ in Image(b4).checks()) and len(b4) == len(orig) + 16 + (-len(img.payload)) % 4,
          "appended blob: lengths, digest and sum32 recomputed, checks pass")
    i4.payload = i4.payload[:len(img.payload)]; i4.recompute()
    check(i4.build() == orig, "removing the appended blob restores the original byte for byte")
    # wrong old bytes are refused
    try:
        apply_patches(img, [(hex(a), b"\x00\x00", b"\x01\x01", "t3")])
        check(False, "mismatching old bytes are refused")
    except ValueError:
        check(True, "mismatching old bytes are refused")
    try:
        apply_patches(img, [("@0x52", b"\x81", b"\x01", "t4")])
        check(False, "header patch without --allow-header is refused")
    except ValueError:
        check(True, "header patch without --allow-header is refused")
    # sum32 algorithm reproduces the vendor value independently
    check(sum(orig[WRAP:]) & 0xFFFFFFFF == struct.unpack_from("<I", orig, 0x0C)[0], "sum32 = byte sum of file[0x50:]")
    # BL encoder against real call sites (first 2000 BLs found in the payload)
    n_bl = bad = 0
    for off in range(PAY, len(orig) - 4, 2):
        src = img.off2addr(off)
        t = bl_decode(src, orig[off:off + 4])
        if t is not None and img.base <= t < img.base + len(orig):
            n_bl += 1
            if bl_encode(src, t) != orig[off:off + 4]:
                bad += 1
            if n_bl >= 2000:
                break
    check(n_bl > 100 and bad == 0, f"bl_encode reproduces {n_bl} BL instructions found in the payload")
    print("\nRESULT:", "FAIL" if fails else "PASS")
    return 1 if fails else 0


# ---------------------------------------------------------------- CLI
def _refuse_data_dir(out):
    p = os.path.realpath(out).lower().replace("\\", "/")
    if "/data/firmware/" in p or p.endswith("/data/firmware"):
        sys.exit("refusing to write into data/firmware (untrusted vendor files stay read-only)")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("info"); s.add_argument("fw")
    s = sub.add_parser("test"); s.add_argument("fw")
    s = sub.add_parser("bl"); s.add_argument("src"); s.add_argument("dst")
    s = sub.add_parser("mkpatch"); s.add_argument("fw"); s.add_argument("addr"); s.add_argument("blob")
    s = sub.add_parser("build")
    s.add_argument("fw"); s.add_argument("-o", "--out", required=True)
    s.add_argument("--patch", action="append", default=[], help="patch file (repeatable)")
    s.add_argument("--allow-header", action="store_true", help="allow patches at file offsets < 0x450")
    s.add_argument("--append", action="append", default=[],
                   help="binary blob appended after the payload (4-byte aligned, padded with 0xff); repeatable")
    s.add_argument("--clear-not-ready", action="store_true",
                   help="clear ctrl_flag bit 7 (marks the image ready WITHOUT the ROM check; not needed and not "
                        "recommended now that the digest is recomputed; see the image-format notes)")
    s.add_argument("--force", action="store_true", help="write even if a hard check fails")
    a = ap.parse_args(argv)

    if a.cmd == "bl":
        src, dst = int(a.src, 0), int(a.dst, 0)
        print(f"{src:#x} BL {dst:#x}: {bl_encode(src, dst).hex(' ')}")
        return 0
    data = open(a.fw, "rb").read()
    if a.cmd == "test":
        return selftest(a.fw)
    if a.cmd == "mkpatch":
        img = Image(data); addr = int(a.addr, 0); blob = open(a.blob, "rb").read()
        off = img.addr2off(addr)
        if off < PAY or off + len(blob) > len(data):
            sys.exit("blob does not fit inside the payload (use build --append for code past the end)")
        print(f"# {os.path.basename(a.blob)} at {addr:#x} ({len(blob)} bytes)")
        for i in range(0, len(blob), 16):
            print(f"{addr+i:#x}  {data[off+i:off+i+16][:len(blob)-i].hex(' ')} -> {blob[i:i+16].hex(' ')}")
        return 0
    img = Image(data)
    if a.cmd == "info":
        info(img, a.fw)
        return 0
    # build
    _refuse_data_dir(a.out)
    patches = []
    for p in a.patch:
        patches += parse_patch_file(p)
    img, log = apply_patches(img, patches, a.allow_header)
    for path in a.append:
        blob = open(path, "rb").read()
        pad = (-len(img.payload)) % 4
        addr = img.off2addr(PAY + len(img.payload) + pad)
        img.payload += bytes([0xFF]) * pad + blob
        print(f"append {path}: {len(blob)} bytes at flash {addr:#x} (link the blob for this address)")
    if a.clear_not_ready:
        img.hdr["ctrl_flag"] &= ~NOT_READY & 0xFFFF
    changes = img.recompute()
    out = img.build()
    for off, old, new, src in log:
        print(f"patch {src}: file 0x{off:x} (flash 0x{img.off2addr(off):x}) {old.hex(' ')} -> {new.hex(' ')}")
    for k, (o, n) in changes.items():
        fmt = lambda v: v.hex() if isinstance(v, bytes) else f"{v:#x}"
        print(f"recomputed {k}: {fmt(o)} -> {fmt(n)}")
    hard = [m for l, m in img.checks() if l == "FAIL"]
    for l, m in img.checks():
        if l != "OK":
            print(f"[{l}] {m}")
    if hard and not a.force:
        sys.exit("hard check failed; nothing written (use --force to override)")
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "wb") as f:
        f.write(out)
    print(f"wrote {a.out}  size {len(out)}  sha256 {hashlib.sha256(out).hexdigest()}")
    for off, o, n in diff(data, out):
        where = f"flash 0x{img.off2addr(off):06x}" if off >= WRAP else "wrapper"
        print(f"  diff file 0x{off:05x} ({where}): {o.hex(' ')} -> {n.hex(' ')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
