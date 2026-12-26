"""records.py -- the updater's own files on this computer: the per-user folder R (user-only), settings (Not-mine
marks as salted tokens, names this program built), run records, the Copy-details text and the scrubber every
message passes through. No Bluetooth, no network: "Report" only opens a web page in the browser (the window does
that); the program itself sends nothing. Owner: M5. Interfaces: scratch interfaces2.md section 3.

Folders (3.1): Windows %LOCALAPPDATA%\\ColmiRingUpdater, macOS ~/Library/Application Support/ColmiRingUpdater, Linux
$XDG_STATE_HOME/colmi-ring-updater (absolute only) else ~/.local/state/colmi-ring-updater. Inside: instance.lock,
settings.json, journal/, records/, work/<sequence>/. POSIX: umask 077, folders 0700, files 0600 (ringlink.write_private).
Windows: the profile's own access list; nothing here changes an access list. Never a full address, a custom name or
greeting text, a path or bytes in a record or in Copy details.
"""
import datetime
import getpass
import json
import ntpath
import os
import platform
import posixpath
import re
import secrets as _secrets
import shutil
import socket
import sys
from dataclasses import dataclass, field

import models                                               # tools/ is on sys.path (runner.py puts it there)
import ringlink

APP_FOLDER = {"windows": "ColmiRingUpdater", "macos": "ColmiRingUpdater", "linux": "colmi-ring-updater"}
SETTINGS_VERSION = 1
MAX_MARKS = 256                   # = the session's not_mine limit (ringlink._session_problem)
MAX_KNOWN_NAMES = 64              # = the session's known_names limit
KEEP_RECORDS = 200                # newest record files kept at start
DETAILS_MAX = 8192                # characters of Copy details at most
LINE_MAX = 200                    # characters per scrubbed line at most
SHA_PREFIX = 12                   # hex digits of a sha256 shown in records and Copy details
DETAILS_FIELDS = (                # Copy details, in this order (interfaces2.md 3.6); nothing else
    "app", "flavor", "system", "bleak", "python", "model", "hardware", "firmware", "build_now", "target", "name",
    "greeting", "battery", "mtu", "step", "outcome", "stop_code", "exit_codes", "old_inflash", "stock_file",
    "target_file", "target_inflash", "check_inflash", "timings", "restart", "journal_state", "hidden_count")
DETAILS_LABELS = {
    "app": "App", "flavor": "Flavor", "system": "System", "bleak": "bleak", "python": "Python", "model": "Model",
    "hardware": "Hardware", "firmware": "Firmware (DIS)", "build_now": "Build now", "target": "Target",
    "name": "Name", "greeting": "Greeting", "battery": "Battery", "mtu": "MTU", "step": "Step reached",
    "outcome": "Outcome", "stop_code": "Stop", "exit_codes": "Exit codes", "old_inflash": "Old in flash",
    "stock_file": "Stock file", "target_file": "Target file", "target_inflash": "Target in flash",
    "check_inflash": "Check in flash", "timings": "Timings (s)", "restart": "Restart", "journal_state": "Journal",
    "hidden_count": "Hidden rings"}
SHA_FIELDS = ("old_inflash", "stock_file", "target_file", "target_inflash", "check_inflash")
SUBFOLDERS = ("journal", "records", "work")
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX32 = re.compile(r"[0-9a-f]{32}")
UUID_RE = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
GATT_UUIDS = frozenset(v.lower() for k, v in vars(models).items()
                       if isinstance(v, str) and k.isupper() and UUID_RE.fullmatch(v))
HEX_RUN = re.compile(r"[0-9a-fA-F]{33,}")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# six 2-hex groups with mixed separators (_ . space), which ringlink.scrub does not take: it masks one separator
# throughout, also glued to other letters (a Windows device id "BluetoothLE#BluetoothLE<adapter>-<ring>", R2)
ADDR_MORE = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[_ .]){4}([0-9a-f]{2})[_ .]([0-9a-f]{2})(?![0-9a-f])")
SECRET_MARK = re.compile(r"(<custom text, \d+ characters>)")
RECORD_RE = re.compile(r"\d{8}-\d{6}-[a-z]+-[0-9A-FX]{4}(-\d+)?\.json")


class FolderError(Exception):
    """R cannot be made or used (unset LOCALAPPDATA, a link, no permission). .why = plain words; the window shows
    blocked.folder."""

    def __init__(self, why):
        super().__init__(why)
        self.why = why


@dataclass(frozen=True)
class Paths:
    """Every place the updater writes. All absolute."""
    root: str                     # R
    instance_lock: str            # R/instance.lock (A1, hostcheck.single_instance(root))
    settings: str                 # R/settings.json
    journal_dir: str              # R/journal (journal/<KEY>.json, ringupdate's .lock next to each)
    records_dir: str              # R/records (children's and the runner's records)
    work_dir: str                 # R/work (one subfolder per sequence; A6)


@dataclass(frozen=True)
class Hidden:
    """One Not-mine mark for About, Hidden rings. label = texts.ring_label(model, key) or "a device" when unknown."""
    token: str                    # 64 hex (salted; never an address): sysble.mark_token, or the form 1.0.0 and 1.1.0
                                  # stored; sysble.is_marked knows both
    model: object                 # "r09" | "r12" | None
    key: object                   # 4 upper hex | None
    added: str                    # YYYY-MM-DD


@dataclass
class Settings:
    """R/settings.json (3.4). mark_salt made once (secrets.token_hex(16)); not_mine at most MAX_MARKS; known_names
    at most MAX_KNOWN_NAMES (the custom names this program built: the check scan accepts them, S3)."""
    mark_salt: str
    not_mine: list = field(default_factory=list)          # [Hidden]
    known_names: list = field(default_factory=list)       # [str]


@dataclass(frozen=True)
class AppInfo:
    """Version and commit as the build attestation records them (from the bundled manifest); source checkout:
    version "source", commit "source", flavor "source"."""
    version: str
    commit: str
    flavor: str                   # "release" | "rehearsal" | "source"
    issues_url: object            # str | None (no Report button without it)
    tools_url: object             # str | None
    frozen: bool


def this_system():
    """"windows" | "macos" | "linux" for this computer."""
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _is_link(path):
    """True when `path` is a symlink or a Windows junction (a folder that points somewhere else)."""
    try:
        if os.path.islink(path):
            return True
        isj = getattr(os.path, "isjunction", None)
        return bool(isj and isj(path))
    except OSError:
        return True


def _make_dir(path):
    """Make one user-only folder (0700 on POSIX, chmod if it exists). FolderError for a link or an OSError."""
    if _is_link(path):
        raise FolderError("a folder of the program is a link to somewhere else")
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
        if _is_link(path) or not os.path.isdir(path):
            raise FolderError("a folder of the program is a link to somewhere else")
        if os.name != "nt":
            os.chmod(path, 0o700)
    except OSError as ex:
        raise FolderError(f"the folder cannot be made or used ({type(ex).__name__})") from None


def root_for(system_name=None, env=None):
    """R for `system_name` from `env` (no folder is made). FolderError when it cannot be named."""
    name = system_name or this_system()
    env = os.environ if env is None else env
    if name == "windows":
        base = env.get("LOCALAPPDATA") or ""
        if not ntpath.isabs(base) or not re.match(r"^([A-Za-z]:[\\/]|\\\\)", base):
            raise FolderError("LOCALAPPDATA is not set to an absolute folder")
        return ntpath.join(base, APP_FOLDER["windows"])
    home = env.get("HOME") or ""
    if not posixpath.isabs(home):
        raise FolderError("HOME is not set to an absolute folder")
    if name == "macos":
        return posixpath.join(home, "Library", "Application Support", APP_FOLDER["macos"])
    if name == "linux":
        state = env.get("XDG_STATE_HOME") or ""
        base = state if posixpath.isabs(state) else posixpath.join(home, ".local", "state")
        return posixpath.join(base, APP_FOLDER["linux"])
    raise FolderError(f"unknown system {name!r}")


def paths(system_name=None, env=None):
    """Paths for this user on `system_name` (default: this system) using `env` (default os.environ) and the home
    folder. Makes R and its subfolders (0700 on POSIX, chmod if they exist). FolderError when R cannot be used, or
    R or a subfolder is a link (symlink or junction) to somewhere else."""
    root = root_for(system_name, env)
    if (system_name or this_system()) == this_system():
        _make_dir(root)
        for sub in SUBFOLDERS:
            _make_dir(os.path.join(root, sub))
    j = os.path.join
    return Paths(root, j(root, "instance.lock"), j(root, "settings.json"), j(root, "journal"), j(root, "records"),
                 j(root, "work"))


# ------------------------------------------------------------------------------------------ settings and marks
def _today():
    return datetime.date.today().isoformat()


def _new_settings():
    return Settings(mark_salt=_secrets.token_hex(16))


def _parse_settings(d):
    """Settings from a parsed JSON dict; ValueError when anything is malformed (fail closed: a new file)."""
    if not isinstance(d, dict) or d.get("v") != SETTINGS_VERSION:
        raise ValueError("version")
    salt = d.get("mark_salt")
    if not (isinstance(salt, str) and HEX32.fullmatch(salt)):
        raise ValueError("mark_salt")
    marks = []
    for m in d.get("not_mine") or []:
        if not isinstance(m, dict) or not (isinstance(m.get("token"), str) and HEX64.fullmatch(m["token"])):
            raise ValueError("not_mine")
        model = m.get("model") if m.get("model") in models.MODELS else None
        key = m.get("key") if isinstance(m.get("key"), str) and models.KEY_RE.fullmatch(m["key"]) else None
        added = m.get("added") if isinstance(m.get("added"), str) and re.fullmatch(r"\d{4}-\d\d-\d\d",
                                                                                     m["added"]) else _today()
        if m["token"] not in [x.token for x in marks]:
            marks.append(Hidden(m["token"], model, key, added))
    names = []
    for n in d.get("known_names") or []:
        if not (isinstance(n, str) and 1 <= len(n) <= 32 and n.isascii() and n.isprintable()):
            raise ValueError("known_names")
        if n not in names:
            names.append(n)
    return Settings(salt, marks[:MAX_MARKS], names[-MAX_KNOWN_NAMES:])


def load_settings(p):
    """Settings from p.settings; a missing file gives new settings (new salt) and saves them. An unreadable or
    malformed file is renamed settings.json.bad-<stamp> and replaced (every hidden ring shows again: fail closed)."""
    try:
        with open(p.settings, encoding="utf-8") as f:
            return _parse_settings(json.loads(f.read(1 << 20)))
    except FileNotFoundError:
        pass
    except (OSError, ValueError, UnicodeError):
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        try:
            os.replace(p.settings, f"{p.settings}.bad-{stamp}")
        except OSError:
            pass
    s = _new_settings()
    try:
        save_settings(p, s)
    except OSError:
        pass                                                # marks then live for this run only
    return s


def save_settings(p, settings):
    """Atomic write (ringlink.write_private: temp, flush, fsync, replace), 0600."""
    d = {"v": SETTINGS_VERSION, "mark_salt": settings.mark_salt,
         "not_mine": [{"token": h.token, "model": h.model, "key": h.key, "added": h.added}
                      for h in settings.not_mine[:MAX_MARKS]],
         "known_names": list(settings.known_names[-MAX_KNOWN_NAMES:])}
    ringlink.write_private(p.settings, json.dumps(d, indent=1))


def add_mark(p, settings, token, model, key):
    """Add a Not-mine mark (64-hex token from the identify child's candidates row) and save. ValueError for a token
    that is not 64 hex or when MAX_MARKS is reached. The same token twice is stored once."""
    if not (isinstance(token, str) and HEX64.fullmatch(token)):
        raise ValueError("a mark token is 64 hex digits")
    if any(h.token == token for h in settings.not_mine):
        return settings
    if len(settings.not_mine) >= MAX_MARKS:
        raise ValueError("too many hidden rings")
    model = model if model in models.MODELS else None
    key = key if isinstance(key, str) and models.KEY_RE.fullmatch(key) else None
    settings.not_mine.append(Hidden(token, model, key, _today()))
    save_settings(p, settings)
    return settings


def remove_mark(p, settings, token):
    """Remove a mark (About, Show again) and save."""
    settings.not_mine[:] = [h for h in settings.not_mine if h.token != token]
    save_settings(p, settings)
    return settings


def add_known_name(p, settings, name):
    """Remember a custom name this program is about to install (before step 3), so later scans accept it (S3). The
    oldest name goes when MAX_KNOWN_NAMES is reached."""
    if not (isinstance(name, str) and 1 <= len(name) <= 32 and name.isascii() and name.isprintable()):
        raise ValueError("a known name is 1-32 printable ASCII characters")
    if name in settings.known_names:
        settings.known_names.remove(name)
    settings.known_names.append(name)
    del settings.known_names[:-MAX_KNOWN_NAMES]
    save_settings(p, settings)
    return settings


def app_info(bundle_root=None):
    """AppInfo from <bundle_root>/updater_manifest.json when frozen (startcheck.load_manifest), else the source
    values. Never runs git."""
    frozen = bool(getattr(sys, "frozen", False))
    if frozen and bundle_root:
        from ringupdater import startcheck                  # lazy: startcheck imports this module
        try:
            m = startcheck.load_manifest(bundle_root)
        except ValueError:
            m = None
        if m:
            return AppInfo(str(m.get("version", "?"))[:32], str(m.get("commit", "?"))[:40],
                           str(m.get("flavor", "?"))[:16], _url(m.get("issues_url")), _url(m.get("tools_url")), True)
        return AppInfo("unknown", "unknown", "unknown", None, None, True)
    return AppInfo("source", "source", "source", None, None, False)


def _url(v):
    return v if isinstance(v, str) and re.fullmatch(r"https://github\.com/[\w.\-]+/[\w.\-]+(/[\w.\-/]*)?", v) else None


# ------------------------------------------------------------------------------------------ run records
def _stamp():
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")


def _clean(v):
    """A record value: strings scrubbed, containers walked, bytes refused (TypeError)."""
    if isinstance(v, (bytes, bytearray)):
        raise TypeError("bytes never go into a record")
    if isinstance(v, str):
        return scrub(v)
    if isinstance(v, dict):
        return {scrub(str(k)): _clean(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_clean(x) for x in v]
    if v is None or isinstance(v, (bool, int, float)):
        return v
    return scrub(str(v))


class RunRecord:
    """records/<YYYYMMDD-HHMMSS>-run-<KEY>.json for one sequence or check (3.5), rewritten atomically after each step.
    Holds ids, codes, counts, sha256 prefixes and timings only; every string passes scrub()."""

    def __init__(self, p, kind, key):
        self.p, self.kind = p, kind
        self.key = key if isinstance(key, str) and models.KEY_RE.fullmatch(key) else "XXXX"
        self.path = None
        self.data = {"kind": kind, "key": self.key, "started": datetime.datetime.now().isoformat(timespec="seconds"),
                     "steps": {}}
        self.secrets = ()

    def set(self, **facts):
        """Top-level facts (app version, system, model, outcome, journal states, ...)."""
        self.data.update(facts)

    def step(self, name, **facts):
        """Add or update one step's facts (start, seconds, exit code, refused / stopped code and kind, ...)."""
        self.data["steps"].setdefault(name, {}).update(facts)

    def save(self):
        """Write the record. Returns False on an OSError (never raises: a record problem is shown in Copy details,
        the run's own journal writes are what stop a sequence)."""
        try:
            text = json.dumps(_clean_secret(self.data, self.secrets), indent=1)
            if self.path is None:
                os.makedirs(self.p.records_dir, mode=0o700, exist_ok=True)
                base = os.path.join(self.p.records_dir, f"{_stamp()}-{self.kind}-{self.key}")
                for k in range(1, 100):
                    path = base + ("" if k == 1 else f"-{k}") + ".json"
                    try:
                        ringlink.write_private(path, text, exclusive=True)
                    except FileExistsError:
                        continue
                    self.path = path
                    return True
                return False
            ringlink.write_private(self.path, text)
            return True
        except (OSError, TypeError, ValueError):
            return False


def _clean_secret(v, secrets):
    if isinstance(v, str):
        return scrub(v, secrets=secrets)
    if isinstance(v, dict):
        return {scrub(str(k)): _clean_secret(x, secrets) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_clean_secret(x, secrets) for x in v]
    return _clean(v)


def prune_records(p, keep=KEEP_RECORDS):
    """Delete all but the newest `keep` files in records/. Returns the number deleted."""
    try:
        names = [n for n in os.listdir(p.records_dir) if os.path.isfile(os.path.join(p.records_dir, n))]
    except OSError:
        return 0
    names.sort(key=lambda n: (os.path.getmtime(os.path.join(p.records_dir, n)), n), reverse=True)
    gone = 0
    for n in names[keep:]:
        try:
            os.remove(os.path.join(p.records_dir, n))
            gone += 1
        except OSError:
            pass
    return gone


def delete_records(p, keep_keys=()):
    """About, Delete my records: delete records/, the work leftovers and every journal of a free state; keep the
    journals of `keep_keys` (non-free states guard A5). Returns (deleted_count, kept_keys)."""
    deleted, kept = 0, []
    for folder in (p.records_dir, p.work_dir):
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for n in names:
            path = os.path.join(folder, n)
            try:
                if os.path.isdir(path) and not _is_link(path):
                    shutil.rmtree(path)
                else:
                    os.remove(path)
                deleted += 1
            except OSError:
                pass
    try:
        names = os.listdir(p.journal_dir)
    except OSError:
        names = []
    for n in names:
        m = re.fullmatch(r"([0-9A-F]{4})\.json(\.lock)?", n)
        if not m:
            continue
        if m.group(1) in keep_keys:
            if m.group(1) not in kept:
                kept.append(m.group(1))
            continue
        try:
            os.remove(os.path.join(p.journal_dir, n))
            deleted += 1
        except OSError:
            pass
    return deleted, tuple(kept)


# ------------------------------------------------------------------------------------------ Copy details
@dataclass
class Details:
    """What Copy details may show (DETAILS_FIELDS), filled by the runner as the sequence goes. sha256 values are
    stored in full here and cut to SHA_PREFIX by details_text()."""
    values: dict = field(default_factory=dict)
    secrets: tuple = ()           # the custom name and greeting of this sequence (scrubbed wherever they appear)


def greeting_for_record(text):
    """"HELLO (default)" or "custom greeting, N characters"."""
    if not text:
        return ""
    if text == models.GREETING_DEFAULT:
        return f"{text} (default)"
    return f"custom greeting, {len(text)} characters"


def _value(name, v):
    if name in SHA_FIELDS:                                  # the scrubber cuts 64 hex to 12 + "..." (a bare 12-hex
        v = str(v)                                          # prefix would read as an address and be masked)
        return v if HEX64.fullmatch(v) else "?"
    if name == "name":
        return ringlink.name_for_record(str(v))
    if name == "greeting":
        return greeting_for_record(str(v))
    if isinstance(v, dict):
        return ", ".join(f"{k} {x}" for k, x in v.items())
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v)
    return str(v)


def details_text(details):
    """The Copy-details text: "Field: value" lines in DETAILS_FIELDS order, only fields with a value, each line
    through scrub(secrets=details.secrets), at most DETAILS_MAX characters. A name shows as the stock name or
    "custom name, N characters" (ringlink.name_for_record); a greeting as "HELLO (default)" or "custom greeting, N
    characters"."""
    lines = []
    for name in DETAILS_FIELDS:
        v = details.values.get(name)
        if v is None or v == "" or isinstance(v, (bytes, bytearray)):
            continue
        lines.append(scrub(f"{DETAILS_LABELS[name]}: {_value(name, v)}", secrets=details.secrets))
    return "\n".join(lines)[:DETAILS_MAX]


# ------------------------------------------------------------------------------------------ the scrubber
def _home_forms():
    """The home folder as given and resolved, with both slash styles (longest first)."""
    forms = set()
    for h in (os.path.expanduser("~"), os.environ.get("HOME"), os.environ.get("USERPROFILE")):
        if not h or len(h) < 3:
            continue
        for x in (h, os.path.realpath(h)):
            x = x.rstrip("\\/")
            if len(x) >= 3:
                forms.update({x, x.replace("\\", "/"), x.replace("/", "\\")})
    return sorted(forms, key=len, reverse=True)


def _words():
    """(login name, host name) worth replacing, or empty strings."""
    try:
        user = getpass.getuser() or ""
    except Exception:                                       # no login name available
        user = ""
    try:
        host = socket.gethostname() or ""
    except OSError:
        host = ""
    host = host.split(".")[0]
    return (user if len(user) >= 2 else ""), (host if len(host) >= 2 else "")


def _personal(text, secrets):
    for s in sorted((x for x in secrets if isinstance(x, str) and x), key=len, reverse=True):
        pat = re.escape(s)
        if len(s.strip()) < 4:                              # a short text ("HI") only as a word, else every
            pat = rf"(?<![A-Za-z0-9]){pat}(?![A-Za-z0-9])"   # "Hidden" and "r12" in Copy details would be cut up
        parts = SECRET_MARK.split(text)                     # never inside an earlier marker ("1" in "1 characters")
        for i in range(0, len(parts), 2):
            parts[i] = re.sub(pat, f"<custom text, {len(s)} characters>", parts[i], flags=re.I)
        text = "".join(parts)
    for h in _home_forms():
        text = re.sub(re.escape(h), "~", text, flags=re.I if os.name == "nt" else 0)
    user, host = _words()
    if user:
        text = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(user)}(?![A-Za-z0-9_])", "<user>", text, flags=re.I)
    if host:
        text = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(host)}(?![A-Za-z0-9_])", "<host>", text, flags=re.I)
    return text


def _uuid(m):
    return m.group(0) if m.group(0).lower() in GATT_UUIDS else "<uuid>"


def _line(text, secrets):
    text = _personal(text, secrets)
    text = CONTROL.sub("", text)
    text = text.encode("ascii", "backslashreplace").decode("ascii")
    text = _personal(text, secrets)                         # again: a control character may have split one
    text = UUID_RE.sub(_uuid, text)
    text = ADDR_MORE.sub(lambda m: f"..:{m.group(1).upper()}:{m.group(2).upper()}", text)   # forms ringlink skips
    # ringlink.scrub: every one-separator form, also glued to other letters (R2)
    text = ringlink.scrub(text)
    text = HEX_RUN.sub(lambda m: m.group(0)[:SHA_PREFIX] + "...", text)
    return text[:LINE_MAX]


def scrub(text, *, secrets=()):
    """`text` safe to show, store or copy (3.6): ringlink.scrub (addresses -> "..:EE:FF"); UUIDs other than the GATT
    UUIDs in models -> "<uuid>"; the home folder (as given and resolved, any case on Windows) -> "~"; the login name
    and the host name (word bounded) -> "<user>" / "<host>"; each string in `secrets` -> "<custom text, N
    characters>"; runs of 33+ hex digits -> first 12 + "..."; control characters removed; non-ASCII escaped; at most
    LINE_MAX characters per line and DETAILS_MAX in all. TypeError for bytes."""
    if isinstance(text, (bytes, bytearray, memoryview)):
        raise TypeError("scrub takes text, never bytes")
    lines = re.split(r"\r\n|\r|\n", str(text))
    return "\n".join(_line(x, tuple(secrets)) for x in lines)[:DETAILS_MAX]
