"""journal.py -- the runner's side of journal/<KEY>.json (interfaces.md section 6, interfaces2.md 3.2): read and
classify every journal at start (A5), write the runner's own states (preparing before step 1; new / old / unexpected
after the check, V6; stopped_before_02 / stopped_after_02 only when the child could not). The file format, the
atomic write (temp, flush, fsync, replace, folder fsync) and the lock are ringlink's (journal_save, journal_load,
journal_lock): one implementation for the runner and ringupdate. The runner takes the lock only for its own short
writes and never while an install child runs. Owner: M5.

Classes (A5): free -> Install allowed; check_first (05_pending, unreadable) -> Check first, Install refused;
holding (02_pending, stopped_after_02) -> holding text, Start again only where models restart_proven; blocked
(unexpected) -> no installs until a check finds old or new; busy (lock held) -> "An update is still being finished".
"""
import datetime
import os
import re
from dataclasses import dataclass

import models                                               # tools/ is on sys.path (runner.py puts it there)
import ringlink

RUNNER_STATES = ("preparing", "new", "old", "unexpected", "stopped_before_02", "stopped_after_02")
FREE = (None, "preparing", "connecting", "stopped_before_02", "new", "old")
CHECK_FIRST = ("05_pending", "unreadable")
HOLDING = ("02_pending", "stopped_after_02")
BLOCKED = ("unexpected",)
URGENCY = ("busy", "check_first", "blocked", "holding", "free")      # most urgent first (the Screen 1 notice)
HISTORY_MAX = 50
NOTE_MAX = 80
FILE_RE = re.compile(r"([0-9A-F]{4})\.json")
SEQUENCE_RE = re.compile(r"[0-9a-f]{32}")


class JournalWriteError(Exception):
    """A runner state could not be written (OSError) or the lock is held (busy). For "preparing" the sequence stops
    before step 1 (result.record / result.journal_busy); for a verdict the journal keeps 05_pending (check first)."""

    def __init__(self, text, busy=False):
        super().__init__(text)
        self.busy = busy


@dataclass(frozen=True)
class JournalStatus:
    """One ring's journal as found on disk."""
    key: str                      # 4 upper hex (the file name)
    path: str                     # R/journal/<KEY>.json
    state: object                 # a ringlink.JOURNAL_STATES value, "unreadable", or None (no file)
    cls: str                      # "free" | "check_first" | "holding" | "blocked" | "busy"
    model: object                 # "r09" | "r12" | None
    record: object                # the dict, or None (no file or unreadable)
    at: object                    # ISO UTC of the last write, or None
    why: object = None            # plain words when unreadable


def utc_now():
    """UTC now as "YYYY-MM-DDTHH:MM:SSZ" (the journal's time format)."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def path_for(paths, key):
    """R/journal/<KEY>.json; ValueError unless key matches models.KEY_RE."""
    if not (isinstance(key, str) and models.KEY_RE.fullmatch(key)):
        raise ValueError("a ring key is 4 upper-case hex digits")
    return os.path.join(paths.journal_dir, f"{key}.json")


def classify(state, lock_held=False):
    """The class of a state (see the module docstring); "busy" whenever lock_held. An unknown state counts as
    check_first (fail closed)."""
    if lock_held:
        return "busy"
    if state in FREE:
        return "free"
    if state in HOLDING:
        return "holding"
    if state in BLOCKED:
        return "blocked"
    return "check_first"                                    # 05_pending, unreadable, anything unknown (A5)


def lock_held(path):
    """True when another process holds ringlink.journal_lock(path) (an install child still runs). Tries the lock
    and releases it at once; never waits. A lock file that cannot be opened raises ringlink.JournalError."""
    try:
        with ringlink.journal_lock(path):
            return False
    except ringlink.JournalError as ex:
        if str(ex) == "busy":
            return True
        raise


def _record_problem(rec, key):
    """Why a journal record cannot be trusted, or None."""
    if rec.get("v") != 1 or type(rec.get("v")) is not int:
        return "the journal has an unknown version"
    if rec.get("key") != key:
        return "the journal's key differs from its file name"
    if rec.get("model") not in models.MODELS:
        return "the journal names no known model"
    for f in ("old", "target"):
        if rec.get(f) is not None and not isinstance(rec.get(f), dict):
            return f"the journal's {f} is malformed"
    if rec.get("history") is not None and not isinstance(rec.get("history"), list):
        return "the journal's history is malformed"
    if rec.get("at") is not None and not (isinstance(rec["at"], str) and ringlink.ISO_UTC.fullmatch(rec["at"])):
        return "the journal's time is malformed"
    if rec.get("sequence") is not None and not (isinstance(rec["sequence"], str)
                                                and SEQUENCE_RE.fullmatch(rec["sequence"])):
        return "the journal's sequence is malformed"
    return None


def status(paths, key):
    """JournalStatus of one key: ringlink.journal_load (JournalError -> state "unreadable", cls check_first); a
    record whose key or model disagrees with its file name or whose fields are malformed is unreadable too. A held
    lock gives cls "busy" whatever the file says (A5)."""
    path = path_for(paths, key)
    try:
        held = lock_held(path)
    except ringlink.JournalError as ex:
        return JournalStatus(key, path, "unreadable", "check_first", None, None, None, str(ex))
    try:
        rec = ringlink.journal_load(path)
    except ringlink.JournalError as ex:
        return JournalStatus(key, path, "unreadable", classify("unreadable", held), None, None, None, str(ex))
    if rec is None:
        return JournalStatus(key, path, None, classify(None, held), None, None, None)
    why = _record_problem(rec, key)
    if why:
        return JournalStatus(key, path, "unreadable", classify("unreadable", held), None, None, None, why)
    return JournalStatus(key, path, rec["state"], classify(rec["state"], held), rec["model"], rec, rec.get("at"))


def scan(paths):
    """JournalStatus of every journal/<KEY>.json (other names ignored), most urgent first (URGENCY, then the
    newest)."""
    try:
        names = sorted(os.listdir(paths.journal_dir))
    except FileNotFoundError:
        return []
    found = [status(paths, m.group(1)) for m in map(FILE_RE.fullmatch, names) if m]
    found.sort(key=lambda j: j.at or "", reverse=True)
    found.sort(key=lambda j: URGENCY.index(j.cls))
    return found


def write(paths, key, state, *, model, sequence, old=None, target=None, note=None, previous=None):
    """Write a runner state (RUNNER_STATES; ValueError otherwise) under ringlink.journal_lock, through
    ringlink.journal_save: v 1, key, model, sequence (32 hex), state, at (UTC "YYYY-MM-DDTHH:MM:SSZ"), writer
    "runner", old / target (the session's dicts or None), note (ASCII, at most NOTE_MAX), history = previous history
    + [state, at, "runner"] (last HISTORY_MAX). `previous` = the record on disk (its sequence, old and target are
    kept when not given; read here under the lock when None). JournalWriteError on OSError or a held lock."""
    if state not in RUNNER_STATES:
        raise ValueError(f"not a state the runner writes: {state!r}")
    return _write(paths, key, state, model=model, sequence=sequence, old=old, target=target, note=note,
                  previous=previous)


def _write(paths, key, state, *, model, sequence, old=None, target=None, note=None, previous=None):
    """write() without the RUNNER_STATES rule: also used by settle_after_child for its one fail-closed
    "05_pending" (A5)."""
    if model not in models.MODELS:
        raise ValueError("unknown model")
    path = path_for(paths, key)
    try:
        with ringlink.journal_lock(path):
            if previous is None:
                try:
                    previous = ringlink.journal_load(path)
                except ringlink.JournalError:
                    previous = None
                if previous is not None and _record_problem(previous, key):
                    previous = None
            prev = previous or {}
            seq = sequence or prev.get("sequence")
            if not (isinstance(seq, str) and SEQUENCE_RE.fullmatch(seq)):
                raise ValueError("a sequence is 32 hex digits")
            at = utc_now()
            hist = [h for h in (prev.get("history") or []) if isinstance(h, list)]
            rec = {"v": 1, "key": key, "model": model, "sequence": seq, "state": state, "at": at,
                   "writer": "runner",
                   "old": old if old is not None else prev.get("old"),
                   "target": target if target is not None else prev.get("target"),
                   "history": (hist + [[state, at, "runner"]])[-HISTORY_MAX:]}
            if note:
                rec["note"] = note.encode("ascii", "replace").decode("ascii")[:NOTE_MAX]
            ringlink.journal_save(path, rec)
            return rec
    except ringlink.JournalError as ex:
        raise JournalWriteError(f"the journal is busy or cannot be locked ({ex})", busy=str(ex) == "busy") from None
    except OSError as ex:
        raise JournalWriteError(f"the journal could not be written ({type(ex).__name__})") from None


def settle_after_child(paths, key, *, sent_02, sent_05, model, sequence, old=None, target=None):
    """After an install child has ended (lock free). The file decides, the child's flags can only make it more
    cautious: preparing / connecting with no sent_02 flag -> stopped_before_02; preparing / connecting with a
    sent_02 flag, or 02_pending -> stopped_after_02. `sent_05` (the flag, or an exit code that means 05 went out)
    over a file that does not say 05_pending -> the runner writes 05_pending itself (A5: the ring counts as 05 maybe
    sent; the next start checks first and never offers Install, whatever the check after it finds or not; review2
    fix: before, the file kept a free or holding state). 05_pending and an unreadable file are never changed here
    (only a check may). Returns the state now on disk ("unreadable" or "busy" when it cannot be read)."""
    st = status(paths, key)
    if st.cls == "busy":
        return "busy"
    if sent_05:                                                                          # A5 / I14
        if st.state in CHECK_FIRST:
            return st.state
        try:
            _write(paths, key, "05_pending", model=model, sequence=sequence, old=old, target=target,
                   note="05 maybe sent; the file did not say so", previous=st.record)
        except (JournalWriteError, ValueError):
            return st.state                                 # the caller still checks (05 maybe sent)
        return "05_pending"
    if st.state in ("preparing", "connecting", "02_pending"):
        new = "stopped_after_02" if (sent_02 or st.state == "02_pending") else "stopped_before_02"
        try:
            write(paths, key, new, model=model, sequence=sequence, previous=st.record)
        except JournalWriteError:
            return st.state                                 # the caller decides from the old state (cautious)
        return new
    return st.state
