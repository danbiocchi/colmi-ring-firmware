"""models.py -- the two rings this project updates, as data: identity strings, names, image layout, limits, time
limits and the published stock sha256 values, plus the pure text rules (name_key, claimed_model, name_problem,
may_advertise, seg7_cell, greeting_problem). No I/O, no Bluetooth: ringlink, ringupdate, ringcheck, sysble,
stockrebuild, knownbuilds and the updater read every ring fact from here, and test_models.py pins each value against
the tools that already use it (build.py, fwbuild.py, r12update.py, r12read.py, fwupdate.py, r09_find.py).

    import models
    m = models.MODELS["r09"]          # or models.R09 / models.R12
    m.hardware, m.firmware, m.stock_file_sha256, m.after_05_wait, m.restart_proven

Sources: docs/07-ble.md (advertising, scan response, GATT), docs/09 and fwbuild.py (wrapper and Realtek header),
docs/13-verification.md 1.3 (erase-ahead limit), docs/19-r12-audit.md, r12update.py and r12read.py (limits and time
limits, run-proven on the R12), build.py (stock sha256), the install record (real-ring results).

Owner switch: Model.restart_proven. R12 True (a cut-off update was restarted with 02 on a real ring and in the
emulator). R09 False until the R09 emulator proof (M1) and real-ring test T6b pass; then set it to True here, and
nowhere else (I11).
"""
import re
from dataclasses import dataclass
from types import MappingProxyType

# ---- GATT: the only services and characteristics the tools use (both rings)
DIS_SERVICE = "0000180a-0000-1000-8000-00805f9b34fb"
CHAR_FW_REV = "00002a26-0000-1000-8000-00805f9b34fb"
CHAR_HW_REV = "00002a27-0000-1000-8000-00805f9b34fb"
READ_ALLOWED = (CHAR_HW_REV, CHAR_FW_REV)                 # nothing else is ever read; hardware first (C3)
CMD_SERVICE = "6e40fff0-b5a3-f393-e0a9-e50e24dcca9e"
CMD_WRITE = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"         # write without response
CMD_NOTIFY = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"
OTA_SERVICE = "de5bf728-d711-4e47-af26-65e3012a5dc7"
OTA_WRITE = "de5bf72a-d711-4e47-af26-65e3012a5dc7"         # write with response
OTA_NOTIFY = "de5bf729-d711-4e47-af26-65e3012a5dc7"

# ---- commands: everything the tools may send (refusal list item 12)
CMD_BATTERY, CMD_READ = 0x03, 0xC0                        # 6E40: battery, flash read (app slot only)
CMD_ALLOWED = (CMD_BATTERY, CMD_READ)
CMD_FRAME_LEN = 16                                        # 6E40 frame: opcode, 14 bytes, byte sum & 0xff
OTA_QUERY, OTA_INIT, OTA_DATA, OTA_CHECK, OTA_FINISH = 0x07, 0x02, 0x03, 0x04, 0x05
OTA_ALLOWED = (OTA_INIT, OTA_DATA, OTA_CHECK, OTA_FINISH, OTA_QUERY)
OTA_REPLY_CMD = MappingProxyType({0x02: 0x02, 0x03: 0x03, 0x04: 0x04, 0x07: 0x07})    # 05 has no reply
OTA_REFUSED_05 = bytes.fromhex("bc040100")                # + crc16 + status 03: the ring refused 05 (I15)
OTA_INIT_TYPE = 1                                         # 02 payload type: a whole image

# ---- c0 read (r12read.py; run-proven on both rings' allow-list)
READ_FRAME_DATA = 14                                      # data bytes per reply frame
READ_BLOCK = 112                                          # bytes per request: 8 full frames
READ_MAX_LEN = 512                                        # largest length the ring accepts
READ_PASSES = 2                                           # every block read twice and equal (decision 7)

# ---- the image file: 0x50-byte wrapper + 0x400-byte Realtek header + payload (fwbuild.py)
WRAP = 0x50
HDR = 0x400
MAGIC = bytes.fromhex("e5c3bd81")
WRAP_FW_OFF, WRAP_HW_OFF, WRAP_STR_LEN = 0x10, 0x30, 32  # NUL-padded strings in the wrapper
IC_TYPE = 0x0C
IMAGE_ID = 0x2793                                         # header +4
CTRL_FLAG = 0x0981                                        # header +2 in the file; flash holds 0x0901
CTRL_FLAG_OFF, NOT_READY = 2, 0x80                        # body byte 2 bit 7: set in the file, cleared in flash
IMAGE_UUID = bytes.fromhex("f94c6b7e11c5eb118282f74a0c0cef5b")    # header +0x0C
PAYLOAD_LEN_OFF, UUID_OFF, EXE_BASE_OFF, IMAGE_BASE_OFF = 0x08, 0x0C, 0x1C, 0x28
DIGEST_OFF, DIGEST_LEN = 0x174, 32                        # Realtek SHA-256 at header +0x174 (fwbuild.image_digest)
IMAGE_BASE = 0x826000                                     # app slot start: the header
EXE_BASE = 0x826400                                       # first payload byte
APP_SLOT = 0x24000                                        # header + payload fit in this
APP_END_MAX = IMAGE_BASE + APP_SLOT                       # 0x84a000: c0 reads and images stay below it (D2, D4)
TOTAL_MIN, TOTAL_MAX = 0x2800, 0x24050                    # 02 total the ring accepts (wrapper included)
BODY_SAFE_MAX = 0x235AD                                   # erase-ahead limit (doc 13 1.3; U11)
MAX_IMAGE_READ = 0x30000                                  # bytes of an image file read at most

# ---- DE5B write site (r12update.py; I9, I10)
OTA_MAX_PAYLOAD = 0x504                                   # largest frame payload
OTA_CHUNK = 0x400                                         # image bytes per 03 frame
OTA_WRITE_SIZE = 180                                      # bytes per GATT write, with response
OTA_EXTRA_FRAMES = 5                                      # 07, 02, 07, 04, 05 around the 03 frames (E7)
MTU_RANGE = (185, 255)                                    # inclusive (C9, I6)
MTU_DEFAULT = 23                                          # what a system reports before the exchange

# ---- time limits in seconds (the tests shorten them; test_models.py pins these values)
CONNECT_TIMEOUT, CONNECT_MARGIN = 20.0, 5.0               # connect within 25 s (C2, I3)
GATT_TIMEOUT = 5.0                                        # each DIS read, subscription and GATT write (C3, I7, I10)
OTA_REPLY_TIMEOUT = 6.0                                   # each DE5B reply (I12)
READ_REPLY_TIMEOUT = 3.0                                  # each c0 reply frame (D3)
READ_EXTRA_WAIT, READ_QUIET_FACTOR, READ_QUIET_MAX = 0.03, 2.0, 0.3   # quiet time after a reply (D3)
READ_RANGE_QUIET = 1.0                                    # quiet time after the last block of a range
DISCONNECT_TIMEOUT = 10.0
AFTER_05_WAIT = 10.0                                      # watch the link this long after 05 (I15)
MTU_WAIT = 5.0                                            # Windows: wait while the MTU is still the default (I6)
POLL = 0.1
OTA_SESSION_BASE, OTA_PER_FRAME, OTA_SESSION_MAX = 60.0, 1.0, 600.0   # install budget min(600, 60 + 1 per frame) (I2)
READ_SESSION_BASE, READ_PER_REQUEST, READ_SESSION_MAX = 60.0, 0.5, 3600.0
OTA_WATCHDOG_EXTRA, READ_WATCHDOG_EXTRA = 30.0, 60.0      # hard end this long after the budget (I2, D3)
CLOSE_GRACE, HARD_GRACE = 20.0, 5.0
SCAN_SECONDS, SCAN_MARGIN = 12.0, 10.0                    # one active scan (S2)
# A search is several scans, at most this many (S2). One is not enough: on the test PC 7 of 28 missed a healthy ring. A
# ring sends about once a second and a computer listens only part of the time; while a link is still held, the ring is
# silent. A check is short because the runner repeats it (CHECK_SCAN_SECONDS).
SCANS = MappingProxyType({"identify": 5, "preread": 15, "install": 15, "check": 2, "command line": 2})
CHECK_SCAN_SECONDS = 180.0                                # look for the ring after the restart (V2)

# ---- host and plan rules (H3, H4, D10, C8)
RING_BATTERY_MIN = 20                                     # percent, and the ring must report charging
HOST_BATTERY_MIN = 30                                     # percent when the computer is not plugged in
PLAN_FRESH_SECONDS = 20 * 60                              # install starts within 20 min of the pre-read
OS_FLOOR = MappingProxyType({"windows": 22000, "macos": (11, 0), "linux": (5, 62)})   # Windows build, macOS, BlueZ

# ---- advertising: the scan response's manufacturer data = FE E7 + 6 address bytes, MSB first (docs/07-ble.md 4.2).
# Both models send exactly this (seen on a real R12 on 2026-12-22): it says "a ring", never which one.
RING_ADV_COMPANY = 0x1234
RING_ADV_PREFIX = bytes.fromhex("fee7")

# ---- names (S3, S4, S6; E4)
RINGLIKE = re.compile(r"COLMI|\bR[01]\d_|\bR[01]\d\b", re.I)      # any name that may be a ring (r12update U16)
STOCK_LIKE = re.compile(r"COLMI R1|COLMI Ring|RING 2", re.I)      # in no custom name, either model (E4)
GREETING_DEFAULT, GREETING_MAX = "HELLO", 16              # characters, each one a key of SEG7 in either case

# ---- the characters a 7-segment cell of the R12's screen can show, and their segment bits (a=0x01 b=0x02 c=0x04
# d=0x08 e=0x10 f=0x20 g=0x40). build_r12greet.py holds its own copy on purpose (E4); test_runner.py compares the two.
SEG7 = MappingProxyType({
    " ": 0x00, "-": 0x40, "_": 0x08, "0": 0x3F, "1": 0x06, "2": 0x5B, "3": 0x4F, "4": 0x66, "5": 0x6D, "6": 0x7D,
    "7": 0x07, "8": 0x7F, "9": 0x6F, "A": 0x77, "b": 0x7C, "C": 0x39, "c": 0x58, "d": 0x5E, "E": 0x79, "F": 0x71,
    "G": 0x3D, "H": 0x76, "h": 0x74, "I": 0x30, "i": 0x10, "J": 0x1E, "L": 0x38, "n": 0x54, "O": 0x3F, "o": 0x5C,
    "P": 0x73, "q": 0x67, "r": 0x50, "S": 0x6D, "t": 0x78, "U": 0x3E, "u": 0x1C, "y": 0x6E})
KEY_RE = re.compile(r"[0-9A-F]{4}")                       # a ring key: last two address bytes, upper-case hex

SYSTEMS = ("windows", "macos", "linux")


@dataclass(frozen=True)
class Model:
    """One supported ring. Every string is compared exactly (no prefix or pattern matching)."""
    key: str                      # "r09" | "r12"
    label: str                    # shown on screen
    hardware: str                 # DIS 2a27, exactly (C3)
    firmware: tuple               # DIS 2a26 strings this program may change, exactly (C4)
    shown_only: tuple             # DIS 2a26 strings shown on screen, never changed
    family: str                   # in every string of this model ("RT09" / "RT11")
    mirror: str                   # never in this model's hardware, firmware or image (C3, E5)
    name_re: object               # fullmatch: a stock name of this model; group "key" = the name's key if any
    like_re: object               # search: a name that claims this model (r12update R09_NAME / R12_NAME)
    other_re: object              # search: the other model's number, in no custom name of this model (E4)
    name_len: tuple               # characters of a custom name: 1 to the name slot's length - 1 (E4)
    name_is_format: bool          # the name slot is a format text itself, so a custom name may hold no % (E4)
    adv_company: int              # manufacturer data company id carrying the address
    adv_prefix: bytes             # manufacturer data value: prefix + 6 address bytes, MSB first
    wrapper_fw: str               # wrapper string at 0x10 of every image of this model (E5)
    wrapper_hw: str               # wrapper string at 0x30
    stock_file_sha256: str        # the vendor file (build.py)
    stock_inflash_sha256: str     # the same image as it sits in flash after an install
    stock_header_digest: str      # Realtek digest at header +0x174 of the stock image
    stock_file_len: int
    stock_end: int                # address after the stock payload
    after_05_wait: float          # seconds before looking for the ring after an install (V1)
    restart_proven: bool          # Start again from a cut-off update is proven on a real ring (I11; owner switch)


R09 = Model(
    key="r09", label="R09",
    hardware="RT09CR2_V3.0",
    firmware=("RT09CR2_3.00.03_260929", "RT09CR2_3.00.03_RL1.00", "RT09CR2_3.00.03_RL1.10"),
    shown_only=("RT09CR2_3.00.02_260916",),
    family="RT09", mirror="RT11",
    name_re=re.compile(r"COLMI Ring 2|R09_(?P<key>[0-9A-Fa-f]{4})"),       # r09_find.STOCK_NAME
    like_re=re.compile(r"R09|RING\s*2\b", re.I),
    other_re=re.compile(r"R12|RT11", re.I),                                # RT11: the image gate (E5) refuses it
    name_len=(1, 15), name_is_format=False,                                # build_named.SLOT, 16 bytes
    adv_company=RING_ADV_COMPANY, adv_prefix=RING_ADV_PREFIX,
    wrapper_fw="RT09CR2_3.00.03_260929", wrapper_hw="RT09CR2_V3.0",
    stock_file_sha256="eb1641f23b2987a2f0ef8c4aaa1eafaac1098f3186cc9972bdc14a40f83d573d",
    stock_inflash_sha256="ff92f06aff04b7f1d164f813b3e3ea5b48654a2a14169a875dfdb2c9fbff7b07",
    stock_header_digest="52b3880283e1f7d1d10f4e784f9998b2751694487b72ed401bcce61871a7b555",
    stock_file_len=138844, stock_end=0x847E0C,
    after_05_wait=20.0,
    restart_proven=False,         # owner: True only after the R09 emulator proof and real-ring test T6b
)

R12 = Model(
    key="r12", label="R12",
    hardware="RT11CR_V1.0",
    firmware=("RT11CR_1.00.08_250514",),
    shown_only=("RT11CR_1.00.09_260424",),
    family="RT11", mirror="RT09",
    name_re=re.compile(r"(?:COLMI )?R12_(?P<key>[0-9A-F]{4})", re.I),     # r12update.R12_NAME
    like_re=re.compile(r"(?:COLMI )?R12_([0-9A-F]{4})", re.I),
    other_re=re.compile(r"R09|RT09", re.I),                               # RT09: the image gate (E5) refuses it
    name_len=(1, 19), name_is_format=True,                                # build_r12named.SLOT, 20 bytes
    adv_company=RING_ADV_COMPANY, adv_prefix=RING_ADV_PREFIX,
    wrapper_fw="RT11CR_1.00.08_250514", wrapper_hw="RT11CR_V1.0",
    stock_file_sha256="3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28",
    stock_inflash_sha256="751316f5ef4863e4c101f608ac154e2a8096f69acfc1927f6eb20a6a4d3fc9e7",
    stock_header_digest="24eb9c22b9666bd8f1a18a6b94d055acc390d53db2088c6c9b0589b7250f4380",
    stock_file_len=141268, stock_end=0x848784,
    after_05_wait=45.0,
    restart_proven=True,          # restarted with 02 on a real R12 and in the emulator
)

MODELS = MappingProxyType({R09.key: R09, R12.key: R12})


# ---- what an advertised name says (S3), and which names a ring may be given (E4). Pure functions.
def name_key(name):
    """(model, key) a name claims: R09_XXXX -> ("r09", "XXXX"), (COLMI )R12_XXXX -> ("r12", "XXXX"),
    "COLMI Ring 2" -> ("r09", None), anything else -> (None, None). Keys upper-case."""
    for m in MODELS.values():
        hit = m.name_re.fullmatch(name or "")
        if hit:
            key = hit.group("key")
            return m.key, key.upper() if key else None
    return None, None


def claimed_model(name):
    """The model a name claims: a stock name first, else the first model whose like_re finds it (r12update U16)."""
    model = name_key(name)[0]
    if model or not name:
        return model
    return next((m.key for m in MODELS.values() if m.like_re.search(name)), None)


def name_problem(model_key, name):
    """E4. Why `name` cannot be the custom name of a `model_key` ring, or None. The only copy of the rule (build.py,
    the name builders and the updater call it). KeyError for an unknown model.
      "length"   not name_len characters                "chars"   not printable ASCII 0x20-0x7e
      "percent"  a % where the slot is a format text    "blank"   only spaces
      "model"    a stock name of any model (any case), "COLMI R1", "COLMI Ring" or "RING 2" in it, the other model's
                 number, or a name the scan would read as the other model. A ring may carry its own number
                 ("Blue R12" on an R12)."""
    m = MODELS[model_key]
    if not isinstance(name, str):
        return "chars"
    if not m.name_len[0] <= len(name) <= m.name_len[1]:
        return "length"
    if not all(0x20 <= ord(c) < 0x7F for c in name):
        return "chars"
    if m.name_is_format and "%" in name:
        return "percent"
    if not name.strip(" "):
        return "blank"
    stock = any(re.fullmatch(x.name_re.pattern, name, re.I) for x in MODELS.values())       # in any case
    if (stock or STOCK_LIKE.search(name) or m.other_re.search(name)
            or claimed_model(name) not in (None, model_key)):
        return "model"
    return None


def may_advertise(model_key, name):
    """May a `model_key` ring advertise `name`: a stock name of that model (as written), or a custom name that
    name_problem accepts. KeyError for an unknown model."""
    stock = isinstance(name, str) and MODELS[model_key].name_re.fullmatch(name)
    return bool(stock) or name_problem(model_key, name) is None


# ---- the R12's greeting (E4). Pure functions.
def seg7_cell(ch):
    """The cell value for one character: its own, else its upper case's, else its lower case's (the screen shows some
    letters in one case only). None when a cell cannot show it; 0 is the space."""
    return next((SEG7[c] for c in (ch, ch.upper(), ch.lower()) if c in SEG7), None)


def greeting_problem(text):
    """E4. Why `text` cannot be the R12's greeting, or None.
      "length"   not 1 to GREETING_MAX characters       "chars"   a character a 7-segment cell cannot show
      "blank"    only spaces"""
    if not isinstance(text, str):
        return "chars"
    if not 1 <= len(text) <= GREETING_MAX:
        return "length"
    if any(seg7_cell(c) is None for c in text):
        return "chars"
    if not text.strip(" "):
        return "blank"
    return None
