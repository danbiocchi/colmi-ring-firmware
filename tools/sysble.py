"""sysble.py -- the per-system Bluetooth layer: active scan, ring candidates, the one-ring selection (S1-S6), Not-mine
tokens and the MTU read (I6). bleak is imported only inside scan(); select_one() and the token functions are pure.
Never prints or returns a full address: Candidate keeps the OS handle and the R09 scan-response address in memory
only (repr hides them). Owner: M4. Interfaces: scratch interfaces.md section 3.3.

Systems: "windows" and "linux" give the device address; "macos" gives a CoreBluetooth UUID per Mac, so the key there
comes from the R09 scan response or the name suffix only (S5).
"""
import asyncio
import hashlib
import re
import sys
from dataclasses import dataclass, field

import models


class ScanRefused(Exception):
    """A find gate said no. code = Appendix A code (S1-S6, D1, I2, V2); kind = one of KINDS; text = plain words."""

    def __init__(self, code, kind, text):
        super().__init__(f"{code} {kind}: {text}")
        self.code, self.kind, self.text = code, kind, text


KINDS = ("off", "denied", "missing", "scan_failed", "none", "many", "not_candidate", "mismatch", "no_key", "twins",
         "other_ring")

STOCK_SHARED_NAME = "COLMI Ring 2"                        # every stock R09 advertises it (S6 exception)
MAC_RE = re.compile(r"[0-9A-Fa-f]{2}([:-]?)[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}")
ADDR_NAME_RE = re.compile(r"[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}")   # BlueZ Alias, no name

# S1: BleakBluetoothNotAvailableReason member name -> kind (an unknown reason reads as "off": turn it on, try again;
# so the "off" text does not claim more than that)
UNAVAILABLE = {"POWERED_OFF": "off", "UNKNOWN": "off",
               "DENIED_BY_USER": "denied", "DENIED_BY_SYSTEM": "denied", "DENIED_BY_UNKNOWN": "denied",
               "NO_BLUETOOTH": "missing", "NO_BLE_CENTRAL_ROLE": "missing"}
UNAVAILABLE_TEXT = {"off": "Bluetooth is off or not ready on this computer.",
                    "denied": "This program is not allowed to use Bluetooth.",
                    "missing": "This computer has no Bluetooth adapter that can scan for rings."}


@dataclass(frozen=True)
class Candidate:
    """One advertising device seen by the scan. Nothing here is written anywhere except name, key, rssi, model."""
    handle: object = field(repr=False, compare=False)    # OS device object (bleak BLEDevice); this sequence only
    name: str = ""                                        # advertised local name ("" if none)
    rssi: object = None                                   # int | None
    model: object = None                                  # "r09" | "r12" | None: from the name or the R09 data
    key: object = None                                    # agreed ring key (4 upper hex) or None
    os_key: object = None                                 # last two bytes of the OS address (None on macOS)
    adv_addr: object = field(default=None, repr=False)    # bytes(6) | None: R09 scan response, MSB first
    ring_like: bool = False                               # models.RINGLIKE name, R09 data, or a known name
    candidate: bool = False                               # S3: a stock name, an R12 name, a known name, R09 data
    problem: object = None                                # None | "mismatch" | "no_key" (S5)


def system():
    """"windows" | "macos" | "linux" from sys.platform; anything else raises ScanRefused("A2", "missing", ...)."""
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    raise ScanRefused("A2", "missing", "This program runs on Windows, macOS and Linux only.")


def _system(system_name):
    name = system_name or system()
    if name not in models.SYSTEMS:
        raise ScanRefused("A2", "missing", "This program runs on Windows, macOS and Linux only.")
    return name


# ---------------------------------------------------------------------------------------------- names and data (S3)
def name_key(name):
    """(model, key) a name claims: R09_XXXX -> ("r09", "XXXX"), (COLMI )R12_XXXX -> ("r12", "XXXX"),
    "COLMI Ring 2" -> ("r09", None), anything else -> (None, None). Keys upper-case."""
    for m in models.MODELS.values():
        hit = m.name_re.fullmatch(name or "")
        if hit:
            key = hit.group("key")
            return m.key, key.upper() if key else None
    return None, None


def _claimed_model(name):
    """The model a name claims: a stock name first, else the first model whose like_re finds it (r12update U16)."""
    model = name_key(name)[0]
    if model or not name:
        return model
    return next((m.key for m in models.MODELS.values() if m.like_re.search(name)), None)


def _model_of(name, adv_addr):
    """S3. The model a device claims: its name first, else "r09" for a well-formed R09 scan response."""
    return _claimed_model(name) or ("r09" if adv_addr is not None else None)


def _device_name(device, adv):
    """The advertised name, else the OS name, "" if none. BlueZ names a nameless device by its address (the Alias):
    an address-shaped name counts as no name, so it is never shown, stored or compared as one."""
    name = getattr(adv, "local_name", None) or getattr(device, "name", None) or ""
    return "" if not isinstance(name, str) or ADDR_NAME_RE.fullmatch(name) else name


def _r09_data(manufacturer_data):
    """The raw R09 manufacturer-data value (company 0x1234, starting FE E7) or None. Malformed values count too."""
    value = (manufacturer_data or {}).get(models.R09.adv_company)
    if isinstance(value, (bytes, bytearray)) and bytes(value).startswith(models.R09.adv_prefix):
        return bytes(value)
    return None


def adv_address(manufacturer_data):
    """S3/S5. The 6 address bytes (MSB first) from bleak's manufacturer_data {company: bytes} when it holds exactly
    company models.R09.adv_company with value adv_prefix + 6 bytes; else None."""
    value = _r09_data(manufacturer_data)
    if value is None or len(value) != len(models.R09.adv_prefix) + 6:
        return None
    return value[len(models.R09.adv_prefix):]


def _mac_bytes(address):
    """6 bytes of a MAC-style OS address, or None (a macOS UUID, or anything unexpected)."""
    if not isinstance(address, str) or not MAC_RE.fullmatch(address):
        return None
    return bytes.fromhex(re.sub(r"[:-]", "", address))


def _key_of(six):
    return six[4:6].hex().upper()


def _problem(name, adv_addr, os_bytes, system_name):
    """S5. None, "mismatch" (name suffix, R09 scan-response address and OS address disagree) or "no_key"."""
    name_k = name_key(name)[1]
    if system_name == "macos":
        adv_k = _key_of(adv_addr) if adv_addr else None
        if adv_k and name_k and adv_k != name_k:
            return "mismatch"
        return None if (adv_k or name_k) else "no_key"
    if os_bytes is None:                                  # Windows / Linux always give a MAC; anything else: refuse
        return "no_key"
    if name_k and name_k != _key_of(os_bytes):
        return "mismatch"
    if adv_addr and adv_addr != os_bytes:
        return "mismatch"
    return None


def _ring_key(name, adv_addr, os_bytes, system_name):
    """The agreed key: the OS address on Windows / Linux; on macOS the R09 scan-response address, else the name."""
    if system_name != "macos":
        return _key_of(os_bytes) if os_bytes else None
    if adv_addr:
        return _key_of(adv_addr)
    return name_key(name)[1]


def _os_bytes(device, system_name):
    """The 6 OS address bytes on Windows / Linux; None on macOS (a CoreBluetooth UUID is not an address)."""
    return None if system_name == "macos" else _mac_bytes(getattr(device, "address", None))


def _candidate(device, adv, known_names, system_name):
    """S3, S5. A Candidate from one bleak (BLEDevice, AdvertisementData) pair."""
    name = _device_name(device, adv)
    raw = _r09_data(getattr(adv, "manufacturer_data", None))
    addr = adv_address(getattr(adv, "manufacturer_data", None))
    os_bytes = _os_bytes(device, system_name)
    known = name in known_names
    model = _model_of(name, addr) or ("r09" if raw is not None else None)
    problem = _problem(name, addr, os_bytes, system_name)
    if raw is not None and addr is None:                  # R09 data that is not FE E7 + 6 bytes: fail closed
        problem = "mismatch"
    return Candidate(
        handle=device, name=name, rssi=getattr(adv, "rssi", None), model=model,
        key=_ring_key(name, addr, os_bytes, system_name),
        os_key=_key_of(os_bytes) if os_bytes else None, adv_addr=addr,
        ring_like=bool(name and models.RINGLIKE.search(name)) or model is not None or known,
        candidate=name_key(name)[0] is not None or known or addr is not None,
        problem=problem)


# ------------------------------------------------------------------------------------------------ scan (S1, S2, S3)
async def _discover_once(scanner_cls, seconds):
    return await asyncio.wait_for(
        scanner_cls.discover(timeout=seconds, return_adv=True, scanning_mode="active"),   # S2: active everywhere
        seconds + models.SCAN_MARGIN)


async def scan(seconds=models.SCAN_SECONDS, *, known_names=(), system_name=None):
    """S1, S2, S3. One ACTIVE scan (scanning_mode="active", return_adv=True) of `seconds`, hard time limit
    seconds + models.SCAN_MARGIN; when it finds no ring-like device, one more scan (models.SCAN_RETRIES).
    Returns every device seen as a Candidate (ring_like and candidate set; key and problem from S5 rules).
    Raises ScanRefused("S1", "off" | "denied" | "missing") from BleakBluetoothNotAvailableError reasons, and
    ScanRefused("S2", "scan_failed") on any other bleak error or the time limit. bleak is imported here only."""
    name = _system(system_name)
    known = frozenset(known_names)
    from bleak import BleakScanner
    from bleak.exc import BleakBluetoothNotAvailableError
    cands = []
    for _ in range(1 + models.SCAN_RETRIES):
        try:
            found = await _discover_once(BleakScanner, seconds)
        except BleakBluetoothNotAvailableError as ex:                       # S1
            kind = UNAVAILABLE.get(getattr(getattr(ex, "reason", None), "name", ""), "off")
            raise ScanRefused("S1", kind, UNAVAILABLE_TEXT[kind]) from None
        except Exception as ex:                                             # S2: any other error or the time limit
            raise ScanRefused("S2", "scan_failed", f"The Bluetooth scan failed ({type(ex).__name__}).") from None
        cands = [_candidate(d, adv, known, name) for d, adv in found.values()]
        if any(c.ring_like for c in cands):
            break
    return cands


# ------------------------------------------------------------------------------------------------ tokens
def _salt(salt):
    if not isinstance(salt, (bytes, bytearray)):
        raise TypeError("salt must be bytes")
    return bytes(salt)


def _handle_ident(cand):
    """The OS handle's address as bytes: 6 MAC bytes, or the macOS UUID upper-case. ScanRefused if it has none."""
    address = getattr(cand.handle, "address", None)
    if not isinstance(address, str) or not address:
        raise ScanRefused("S5", "no_key", "A device without a system handle cannot be told apart.")
    six = _mac_bytes(address)
    return (b"os:" + six) if six is not None else (b"uuid:" + address.upper().encode("ascii", "replace"))


def handle_ref(cand, salt):
    """64-hex sha256(salt + b"h" + OS handle address) of `cand`: names the same device across child processes of
    one sequence without revealing its address. `salt` = bytes.fromhex(session handle_salt)."""
    return hashlib.sha256(_salt(salt) + b"h" + _handle_ident(cand)).hexdigest()


def mark_token(cand, salt):
    """64-hex Not-mine token sha256(salt + identity), identity = b"adv:" + R09 scan-response address, else
    b"os:" + OS address, else b"uuid:" + macOS UUID. A device seen without its usual source gets another token and
    so counts again (fail closed). `salt` = the persistent mark salt."""
    ident = b"adv:" + bytes(cand.adv_addr) if cand.adv_addr else _handle_ident(cand)
    return hashlib.sha256(_salt(salt) + ident).hexdigest()


# ------------------------------------------------------------------------------------------------ selection (S4-S6)
def _marked(cand, salt, banned):
    try:
        return mark_token(cand, salt) in banned
    except ScanRefused:                                   # no identity: cannot be marked, so it counts (fail closed)
        return False


def _same_name(a, b):
    return a.casefold() == b.casefold()                  # stricter than r12update's exact compare: more twins


def select_one(cands, *, not_mine=frozenset(), mark_salt=b"", model=None, key=None, ref=None, handle_salt=b"",
               system_name=None):
    """S4-S6 (and D1, I2, V2 when key/ref are given). The one device to contact, or ScanRefused:
      ring = ring-like devices whose mark_token is not in not_mine
      none -> S4 "none"; more than one -> S4 "many"; not a candidate -> S4 "not_candidate"
      problem "mismatch" -> S5 "mismatch" (name suffix, R09 scan-response address and OS address disagree);
      problem "no_key" -> S5 "no_key" (macOS: no source of the last two bytes)
      model given and the device claims another model -> "other_ring" (code "D1"; ringupdate and the check
      re-label it I2 / V2)
      key given and cand.key != key, or ref given and handle_ref(cand, handle_salt) != ref -> "other_ring"
      another device (Not-mine marked or not) advertising the same name -> S6 "twins", except the shared stock name
      "COLMI Ring 2" on a device that is Not-mine marked; another ring-like device (marked or not) with the same
      key -> S6 "twins" (on macOS the key comes from the name or the scan response, so two devices claiming one key
      cannot be told apart, and a check after a restart matches by key alone).
    S5 is checked again here from the candidate's own fields (key and model re-derived from the name, the scan
    response and the OS handle): a Candidate built elsewhere is not trusted."""
    name = _system(system_name)
    banned = {str(t).lower() for t in not_mine}
    marked = [_marked(c, mark_salt, banned) for c in cands]
    ring = [c for c, m in zip(cands, marked) if c.ring_like and not m]
    if not ring:                                                                               # S4
        raise ScanRefused("S4", "none", "No ring was found. Put it on its charger, close to this computer.")
    if len(ring) > 1:                                                                          # S4
        raise ScanRefused("S4", "many", f"{len(ring)} devices that look like rings are nearby. Mark the ones that "
                          "are not yours as Not mine, or take them away.")
    cand = ring[0]
    if not cand.candidate:                                                                     # S4 (S3)
        raise ScanRefused("S4", "not_candidate", "The ring-like device nearby is not a ring this program supports.")
    os_bytes = _os_bytes(cand.handle, name)
    problem = cand.problem or _problem(cand.name, cand.adv_addr, os_bytes, name)
    if problem is None and (cand.key != _ring_key(cand.name, cand.adv_addr, os_bytes, name)
                            or cand.model != _model_of(cand.name, cand.adv_addr)):             # S5 re-derived
        problem = "mismatch"
    if problem == "mismatch":                                                                  # S5
        raise ScanRefused("S5", "mismatch", "The ring's name and its Bluetooth address do not agree.")
    if problem is not None:                                                                    # S5
        raise ScanRefused("S5", "no_key", "This ring cannot be told apart from others on this computer.")
    if model is not None and cand.model is not None and cand.model != model:                   # D1 / I2 / V2
        raise ScanRefused("D1", "other_ring", "The ring found is a different model from the one chosen.")
    if key is not None and cand.key != key:                                                    # D1 / I2 / V2
        raise ScanRefused("D1", "other_ring", "The ring found is not the one chosen earlier.")
    if ref is not None and handle_ref(cand, handle_salt) != ref:                               # D1 / I2 / V2
        raise ScanRefused("D1", "other_ring", "The ring found is not the one chosen earlier.")
    for other, m in zip(cands, marked):                                                        # S6
        if other is cand:
            continue
        other_key = _ring_key(other.name, other.adv_addr, _os_bytes(other.handle, name), name)
        if other.ring_like and other_key == cand.key:                                          # S6: key twins
            raise ScanRefused("S6", "twins", "Two devices nearby claim the same ring address. Move one away and try "
                              "again.")
        if not cand.name or not _same_name(other.name, cand.name):
            continue
        if m and _same_name(other.name, STOCK_SHARED_NAME):
            continue
        raise ScanRefused("S6", "twins", "Two devices nearby use the same name. Move one away and try again.")
    return cand


# ------------------------------------------------------------------------------------------------ MTU (I6, C9)
def _as_int(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _mtu_now(client, char_uuid, system_name):
    """One reading of the ATT MTU; anything unreadable gives models.MTU_DEFAULT (refused by the range)."""
    try:
        if system_name == "linux":                       # BlueZ GattCharacteristic1 "MTU" (5.62+); missing: 20 + 3
            char = client.services.get_characteristic(char_uuid)
            size = _as_int(char.max_write_without_response_size) if char is not None else None
            return models.MTU_DEFAULT if size is None else size + 3
        mtu = _as_int(client.mtu_size)                   # windows: GattSession.MaxPduSize; macos: write length + 3
        return models.MTU_DEFAULT if mtu is None else mtu
    except Exception:
        return models.MTU_DEFAULT


async def read_mtu(client, char_uuid, *, system_name=None):
    """I6, C9. The ATT MTU of a connected bleak client, as an int (the caller checks models.MTU_RANGE):
      windows: client.mtu_size
      macos:   client.mtu_size
      linux:   BlueZ's per-characteristic MTU property, read as
               client.services.get_characteristic(char_uuid).max_write_without_response_size + 3
               (a missing property gives 23 and is refused by the range); never _acquire_mtu(), never mtu_size.
    On every system it waits up to models.MTU_WAIT while the value is still models.MTU_DEFAULT or less (the
    exchange may finish after the connect); a value it cannot read counts as models.MTU_DEFAULT."""
    name = _system(system_name)
    loop = asyncio.get_running_loop()
    end = loop.time() + models.MTU_WAIT
    mtu = _mtu_now(client, char_uuid, name)
    while mtu <= models.MTU_DEFAULT and loop.time() < end:                                     # I6
        await asyncio.sleep(models.POLL)
        mtu = _mtu_now(client, char_uuid, name)
    return mtu
