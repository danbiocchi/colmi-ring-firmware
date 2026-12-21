"""test_journal.py -- the runner's side of the journal (M5). Plain script: exit 0 = pass.

classify (every state, unknown fails closed), status (missing, unreadable, malformed, key/model mismatch, busy),
scan order, write (only runner states, keeps sequence/old/target, history cap, note ASCII, lock busy), settle after a
child (every state x flags), and the hand-over with ringupdate's own Journal (its sequence kept, A5 refusals).
"""
import json
import os
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("M5_REPO_ROOT") or os.path.dirname(HERE), "tools"))
sys.path.insert(0, HERE)
import fakebleak                                            # noqa: E402

fakebleak.install()
import ringlink                                             # noqa: E402
from ringupdater import journal, records                    # noqa: E402

PASS, FAIL = [0], []
SEQ = "a" * 32


def check(cond, what):
    if cond:
        PASS[0] += 1
    else:
        FAIL.append(what)
        print("FAIL:", what)


def fresh():
    d = tempfile.mkdtemp(prefix="m5-journal-")
    return records.paths(records.this_system(), env={"LOCALAPPDATA": d, "HOME": d})


def raw(p, key, rec):
    path = journal.path_for(p, key)
    with open(path, "w", encoding="utf-8") as f:
        f.write(rec if isinstance(rec, str) else json.dumps(rec))


def base(key="EE01", state="new", **kw):
    r = {"v": 1, "key": key, "model": "r12", "sequence": SEQ, "state": state, "at": "2026-12-21T10:00:00Z",
         "writer": "ringupdate", "old": None, "target": None, "history": []}
    r.update(kw)
    return r


def held(path):
    """A thread holding the journal lock (like a running install child)."""
    ready, release = threading.Event(), threading.Event()

    def run():
        with ringlink.journal_lock(path):
            ready.set()
            release.wait(30)
    th = threading.Thread(target=run)
    th.start()
    ready.wait(5)
    return release, th


def main():
    # classify
    want = {None: "free", "preparing": "free", "connecting": "free", "stopped_before_02": "free", "new": "free",
            "old": "free", "02_pending": "holding", "stopped_after_02": "holding", "05_pending": "check_first",
            "unreadable": "check_first", "unexpected": "blocked", "something_else": "check_first"}
    for st, cls in want.items():
        check(journal.classify(st) == cls, f"classify {st} -> {cls}")
        check(journal.classify(st, lock_held=True) == "busy", f"classify {st} busy")
    check(set(ringlink.JOURNAL_STATES) <= set(want), "every ringlink state classified here")
    # path_for
    p = fresh()
    for bad in ("ee01", "EE0", "../EE01", "EE01.json", None):
        try:
            journal.path_for(p, bad)
            check(False, f"path_for refuses {bad!r}")
        except ValueError:
            check(True, "")
    # status
    check(journal.status(p, "EE01").state is None and journal.status(p, "EE01").cls == "free", "no file: free")
    for name, rec in (("not JSON", "{"), ("v 2", base(v=2)), ("v True", base(v=True)), ("other key", base(key="EE02")),
                      ("no model", base(model="r13")), ("old not dict", base(old="x")),
                      ("history not list", base(history="x")), ("bad time", base(at="yesterday")),
                      ("bad sequence", base(sequence="xyz")), ("bad state", base(state="flashing"))):
        raw(p, "EE01", rec)
        st = journal.status(p, "EE01")
        check(st.cls == "check_first", f"status {name}: check_first ({st.state}, {st.cls})")
    for state in ringlink.JOURNAL_STATES:
        raw(p, "EE01", base(state=state))
        st = journal.status(p, "EE01")
        check(st.state == state and st.cls == journal.classify(state) and st.model == "r12", f"status {state}")
    raw(p, "EE01", base(state="new"))
    rel, th = held(journal.path_for(p, "EE01"))
    check(journal.status(p, "EE01").cls == "busy", "a held lock is busy whatever the file says")
    check(journal.lock_held(journal.path_for(p, "EE01")), "lock_held")
    try:
        journal.write(p, "EE01", "old", model="r12", sequence=SEQ)
        check(False, "write refuses while busy")
    except journal.JournalWriteError as ex:
        check(ex.busy, "write busy flag")
    check(journal.settle_after_child(p, "EE01", sent_02=False, sent_05=False, model="r12", sequence=SEQ) == "busy",
          "settle busy")
    rel.set()
    th.join()
    check(not journal.lock_held(journal.path_for(p, "EE01")), "lock free again")
    # scan order: busy, check_first, blocked, holding, free; newest first inside a class
    p = fresh()
    raw(p, "0001", base("0001", "new", at="2026-12-21T09:00:00Z"))
    raw(p, "0002", base("0002", "stopped_after_02"))
    raw(p, "0003", base("0003", "unexpected"))
    raw(p, "0004", base("0004", "05_pending"))
    raw(p, "0005", base("0005", "old", at="2026-12-21T11:00:00Z"))
    with open(os.path.join(p.journal_dir, "notes.txt"), "w") as f:
        f.write("x")
    raw(p, "0006", "{")
    keys = [j.key for j in journal.scan(p)]
    check(keys[:2] in (["0004", "0006"], ["0006", "0004"]) and keys[2:] == ["0003", "0002", "0005", "0001"],
          f"scan order {keys}")
    # write
    p = fresh()
    for st in ("connecting", "02_pending", "05_pending", "flashing"):
        try:
            journal.write(p, "EE01", st, model="r12", sequence=SEQ)
            check(False, f"write refuses {st}")
        except ValueError:
            check(True, "")
    for bad in (dict(model="r13", sequence=SEQ), dict(model="r12", sequence="short")):
        try:
            journal.write(p, "EE01", "new", **bad)
            check(False, f"write refuses {bad}")
        except ValueError:
            check(True, "")
    old, tgt = {"build": "stock"}, {"build": "r12h1"}
    r1 = journal.write(p, "EE01", "preparing", model="r12", sequence=SEQ, old=old, target=tgt)
    check(r1["writer"] == "runner" and r1["history"][-1][0] == "preparing" and r1["v"] == 1, "write preparing")
    r2 = journal.write(p, "EE01", "new", model="r12", sequence=None, note="checked caf\u00e9 " + "x" * 200)
    check(r2["sequence"] == SEQ and r2["old"] == old and r2["target"] == tgt, "write keeps sequence, old, target")
    check(r2["note"].isascii() and len(r2["note"]) <= journal.NOTE_MAX, "note ASCII, short")
    check([h[0] for h in r2["history"]] == ["preparing", "new"], "history appended")
    for _ in range(journal.HISTORY_MAX + 5):
        r3 = journal.write(p, "EE01", "old", model="r12", sequence=SEQ)
    check(len(r3["history"]) == journal.HISTORY_MAX, "history capped")
    check(journal.status(p, "EE01").state == "old", "status after write")
    # a malformed record on disk is not carried forward
    raw(p, "EE01", base(old="bad", sequence="b" * 32))
    r4 = journal.write(p, "EE01", "new", model="r12", sequence=SEQ, old={"build": "x"})
    check(r4["sequence"] == SEQ and r4["history"] == [["new", r4["at"], "runner"]], "a bad previous record dropped")
    # write OSError -> JournalWriteError (journal folder replaced by a file)
    p2 = fresh()
    os.rmdir(p2.journal_dir)
    with open(p2.journal_dir, "w") as f:
        f.write("x")
    try:
        journal.write(p2, "EE01", "new", model="r12", sequence=SEQ)
        check(False, "write OSError")
    except journal.JournalWriteError as ex:
        check(not ex.busy, "write OSError not busy")
    check(journal.status(p2, "EE01").cls == "check_first", "a lock that cannot be opened: check first")
    # settle_after_child: every state x flags
    table = [("preparing", False, False, "stopped_before_02"), ("preparing", True, False, "stopped_after_02"),
             ("connecting", False, False, "stopped_before_02"), ("connecting", True, False, "stopped_after_02"),
             ("02_pending", False, False, "stopped_after_02"), ("02_pending", True, False, "stopped_after_02"),
             # 05 went out (flag or exit code) but the file does not say so: the runner writes 05_pending (A5,
             # review2 fix: the file used to keep a free or holding state, and Install came back at the next start)
             ("02_pending", True, True, "05_pending"), ("connecting", True, True, "05_pending"),
             ("preparing", False, True, "05_pending"), ("stopped_before_02", False, True, "05_pending"),
             ("stopped_after_02", True, True, "05_pending"), (None, False, True, "05_pending"),
             ("05_pending", False, False, "05_pending"), ("05_pending", True, True, "05_pending"),
             ("stopped_before_02", False, False, "stopped_before_02"), ("stopped_after_02", False, False,
                                                                        "stopped_after_02"),
             ("new", False, False, "new"), ("unexpected", False, False, "unexpected"), (None, False, False, None)]
    for st, s2, s5, want_st in table:
        p = fresh()
        if st is not None:
            raw(p, "EE01", base(state=st))
        got = journal.settle_after_child(p, "EE01", sent_02=s2, sent_05=s5, model="r12", sequence=SEQ)
        check(got == want_st and journal.status(p, "EE01").state == want_st,
              f"settle {st} sent_02={s2} sent_05={s5} -> {got} (want {want_st})")
    p = fresh()
    raw(p, "EE01", "{")
    check(journal.settle_after_child(p, "EE01", sent_02=False, sent_05=False, model="r12", sequence=SEQ) ==
          "unreadable", "settle unreadable")
    p = fresh()
    raw(p, "EE01", "{")
    check(journal.settle_after_child(p, "EE01", sent_02=True, sent_05=True, model="r12", sequence=SEQ) ==
          "unreadable" and journal.status(p, "EE01").cls == "check_first", "settle unreadable with 05: kept")
    # the 05_pending the runner writes keeps the sequence's target and old (a later Check my ring needs them)
    p = fresh()
    raw(p, "EE01", base(state="connecting"))
    tg, od = {"build": "r12h1", "inflash_sha256": "1" * 64}, {"build": "stock", "inflash_sha256": "2" * 64}
    journal.settle_after_child(p, "EE01", sent_02=False, sent_05=True, model="r12", sequence=SEQ, old=od, target=tg)
    st = journal.status(p, "EE01")
    check(st.state == "05_pending" and st.cls == "check_first" and st.record["target"] == tg and
          st.record["old"] == od and st.record["writer"] == "runner", "settle 05: target and old kept")
    try:
        journal.write(p, "EE01", "05_pending", model="r12", sequence=SEQ)
        check(False, "write() still refuses 05_pending (only settle writes it)")
    except ValueError:
        check(True, "")
    # hand-over with ringupdate's Journal: it keeps the runner's sequence; A5 refusals on 05_pending / unexpected
    import importlib
    ru = importlib.import_module("ringupdate")
    for st, refused in (("preparing", False), ("stopped_before_02", False), ("new", False), ("old", False),
                        ("05_pending", True), ("unexpected", True)):
        p = fresh()
        journal.write(p, "EE01", "preparing", model="r12", sequence=SEQ, old={"build": "stock"},
                      target={"build": "r12h1"})
        if st != "preparing":
            rec = ringlink.journal_load(journal.path_for(p, "EE01"))
            rec["state"] = st
            ringlink.journal_save(journal.path_for(p, "EE01"), rec)
        rec = ringlink.journal_load(journal.path_for(p, "EE01"))
        sess = {"key": "EE01", "model": "r12", "restart": False}
        got = ru._journal_problem(sess, ru.models.R12, rec)
        check(bool(got) == refused, f"ringupdate A5 on a runner-written {st}: {got}")

        class Ev:
            def emit(self, *a, **k):
                pass
        j = ru.Journal(journal.path_for(p, "EE01"), rec, Ev())
        j.set("connecting")
        back = ringlink.journal_load(journal.path_for(p, "EE01"))
        check(back["sequence"] == SEQ and back["old"] == {"build": "stock"} and journal.status(p, "EE01").cls ==
              "free", f"ringupdate keeps the runner's sequence and old ({st})")
    # restart (I11) only from a holding state the runner can read
    for st, ok in (("stopped_after_02", True), ("02_pending", True), ("stopped_before_02", False), ("new", False)):
        rec = base(state=st)
        got = ru._journal_problem({"key": "EE01", "model": "r12", "restart": True}, ru.models.R12, rec)
        check((got is None) == ok, f"I11 restart from {st}: {got}")
        check(journal.classify(st) == ("holding" if ok else "free"), f"runner class of {st} agrees with I11")
        got = ru._journal_problem({"key": "EE01", "model": "r09", "restart": True}, ru.models.R09,
                                  base(state=st, model="r09"))
        check(got is not None, f"R09 restart refused ({st})")
    print(f"test_journal: {PASS[0]} passed, {len(FAIL)} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
