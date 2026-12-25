"""mutate_runner.py -- mutation check of the M5 gates and state transitions. Plain script: exit 0 = every mutant died.

    .venv/Scripts/python.exe -I -B updater/mutate_runner.py [--list] [--jobs N] [NAME ...]

Each mutant weakens one gate or changes one transition in a COPY of updater/ (temp folder; the repo is never
edited), then runs the tests named for it against the copy (M5_REPO_ROOT points the copy's tests at the real tools,
read only). A mutant dies when a test fails or hangs past its limit. No Bluetooth: the tests use fakebleak only.
--list prints the names and checks that every mutant's old text still occurs exactly once and that its tests exist
(exit 2 if not).
--jobs N runs N mutants (and N baseline test sets) at once, each in its own copy (default 1).
"""
import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY = sys.executable
LIMIT = 900                                                 # seconds per mutant (a hang counts as killed)

R, J, RC, SC, T, W = "ringupdater/runner.py", "ringupdater/journal.py", "ringupdater/records.py", \
    "ringupdater/startcheck.py", "ringupdater/texts.py", "ringupdater/window.py"
S = "ringupdater/ringscreen.py"
PURE = [("test_runner.py", ["test_pure", "test_gates", "test_decide_tables"])]
SEARCH = [("test_runner.py", ["test_search"])]
SCREEN = [("test_ringscreen.py", [])]                       # each entry names the test that kills it
WIN = [("test_window.py", ["test_two_fields", "test_details_install"])]      # needs a display

# (name, file, old text, new text, tests); or (name, file, [(old, new), ...], None, tests). Every old text
# must occur exactly once.
MUTANTS = [
    # ---- texts and choices (E4)
    ("E4 name length", S, "            return msg(NAME_WHY[why], most=models.MODELS[model].name_len[1])",
     "            return None", SCREEN),                # test_text_errors
    ("E4 name chars, percent and blank", S, "        return msg(NAME_WHY[why]) if why is not None else None",
     "        return None", SCREEN),                # test_text_errors
    ("E4 name imitates a model", S, "            return msg(NAME_WHY[why], refused=words, factory=factory)",
     "            return None", SCREEN),                # test_text_errors
    ("E4 the other model's name rule", S, "why = models.name_problem(model, text) if text else None",
     "why = models.name_problem(\"r09\", text) if text else None", SCREEN),                # test_text_errors
    ("E4 a text the model does not take", R, "    if given:\n        raise ValueError(\"a text this model's",
     "    if False:\n        raise ValueError(\"a text this model's", PURE),
    # the greeting rule itself (models.greeting_problem) has its mutants in tools/mutate_ringupdate.py
    ("E4 greeting length", S, "            return msg(\"text.greeting_length\")", "            return None", SCREEN),                # test_text_errors
    ("E4 greeting chars", S, "            return msg(\"text.greeting_chars\", chars=bad.encode(\"ascii\", \"backslashreplace\").decode(\"ascii\"))",
     "            return None", SCREEN),                # test_text_errors
    ("E4 greeting blank", S, "            return msg(\"text.greeting_blank\")", "            return None", SCREEN),                # test_text_errors
    # ---- battery, grey reasons
    ("D10 percent", R, "percent >= models.RING_BATTERY_MIN       # D10", "percent >= 0       # D10", PURE),
    ("D10 charging", R, "return bool(charging) and isinstance(percent, int)", "return isinstance(percent, int)",
     PURE),
    ("decision 6 tick", R, "        return bool(tick_on_charger)\n", "        return True\n", PURE),
    ("grey damaged", S, "    if damaged:                                                                           # A3 / A4",
     "    if False:", SCREEN),                                # test_grey, as the next nine
    ("grey C3 / C4", S, "    if not ring.identity.get(\"supported\") or ring.model not in models.MODELS:             # C3 / C4",
     "    if False:", SCREEN),
    ("grey A5 check first", S, "    if journal_cls not in (\"free\", \"holding\"):", "    if journal_cls not in (\"free\", \"holding\", \"check_first\"):",
     SCREEN),
    ("grey A5 busy or unknown", S, "    if journal_cls not in (\"free\", \"holding\"):", "    if journal_cls == \"check_first\":", SCREEN),
    ("grey A5 unexpected", S, "    if journal_cls == \"blocked\":                                                          # A5 (V6 unexpected)",
     "    if False:", SCREEN),
    ("grey D8", S, "    if not ring.build.proven_receiver:                                                    # D8",
     "    if False:", SCREEN),
    ("grey C7", S, "    if ring.build is None:                                                                # C7 / D6\n        return msg(\"grey.not_recognised\")",
     "    if ring.build is None:\n        return None", SCREEN),
    ("grey D10 charging", S, "        if not charging:\n", "        if False:\n", SCREEN),
    ("grey D10 percent", S, "percent >= models.RING_BATTERY_MIN):", "percent >= 0):", SCREEN),
    ("grey same", S, "    if ring.exact is not None and ring.exact.key == target:", "    if False:", SCREEN),
    ("grey text error", S, "    return text_error                                                                     # E4",
     "    return None", SCREEN),                              # test_grey, test_text_errors
    # ---- pre-read gates (D6-D10, E6, D9)
    ("app.bin vs image event", R, "            or _sha(inflash) != image_event.get(\"inflash_sha256\"):",
     "            or False:", PURE),
    ("D6", R, "    if match is None:\n        return stop(\"result.not_recognised\")",
     "    if False:\n        return stop(\"result.not_recognised\")", PURE),
    ("D7", R, "if firmware != match.build.dis_firmware:", "if False:", PURE),
    ("D8", R, "    if not match.build.proven_receiver:                                                   # D8",
     "    if False:", PURE),
    ("D10 gate", R, "if not battery_ok(battery, tick_on_charger):", "if False:", PURE),
    ("E6 already runs", R, "if not tb.texts and tb.inflash_sha256 == _sha(inflash):", "if False:", PURE),
    ("E6 already runs with the same texts", R, "if match.build.key == target and dict(match.texts) == want:", "if False:",
     PURE),
    ("D9 sha", R, "if _sha(stock) != _stock_build(model).file_sha256 or not chain or chain[-1] != \"stock\":",
     "if not chain:", PURE),
    ("D9 exception", R, "    except Exception:                                       # StockError or any doubt: nothing is sent\n        return stop(\"result.stock_unproven\")",
     "    except Exception:\n        return match, b\"\", (\"stock\",)", PURE),
    # ---- build gates (E3, E4, E6, E8)
    ("E8 rehash", R, "    if sha != built.get(\"sha256\"):                                                        # E8: re-hashed",
     "    if False:", PURE),
    ("E3 published", R, "if sha != tb.file_sha256 or built.get(\"published\") != \"match\":",
     "if sha != tb.file_sha256:", PURE),
    ("E4 twice", R, "if not isinstance(out2_file, (bytes, bytearray)) or bytes(out_file) != bytes(out2_file):",
     "if False:", PURE),
    ("E4 exact texts", R, "if dict(match.texts) != slot_texts(model, target, texts):",
     "if not slot_texts(model, target, texts):", PURE),
    ("E4 exact texts without the name", R, "if dict(match.texts) != slot_texts(model, target, texts):",
     "if dict(match.texts, name=0) != dict(slot_texts(model, target, texts), name=0):", PURE),
    ("E4 exact texts without the greeting", R, "if dict(match.texts) != slot_texts(model, target, texts):",
     "if dict(match.texts, greeting=0) != dict(slot_texts(model, target, texts), greeting=0):", PURE),
    ("E4 parent of a named R12", R, "\"r12g2-named\": \"r12g2\",\n", "\"r12g2-named\": \"r12h1\",\n", PURE),
    ("the r12named step", R, "\"r12g2-named\": \"r12named\",", "\"r12g2-named\": \"r12g2\",",
     [("test_runner.py", ["test_build_codes"])]),
    ("E4 revert chain", R, "if len(chain) < 2 or chain[1] != TEXT_PARENT[target] or chain[-1] != \"stock\" \\",
     "if chain[-1] != \"stock\" \\", PURE),
    ("E4 revert stock sha", R, "                or _sha(back) != _stock_build(model).inflash_sha256:",
     "                or False:", PURE),
    ("E6 offered", R, [("if match is None or match.build.key != target or not match.build.offered:",
                        "if match is None or match.build.key != target:"),
                       ("    tb = knownbuilds.KNOWN[model].get(target)\n    if tb is None or not tb.offered:\n        return stop(\"result.build_failed\")\n    if not isinstance(out_file",
                        "    tb = knownbuilds.KNOWN[model].get(target)\n    if tb is None:\n        return stop(\"result.build_failed\")\n    if not isinstance(out_file")],
     None, PURE),
    ("E6 build not running", R, "if running_inflash is None or in_sha == _sha(running_inflash):", "if False:", PURE),
    ("stock target running", R, "if running_inflash is None or _sha(inflash) == _sha(running_inflash):",
     "if False:", PURE),
    # ---- host checks (H1-H4)
    ("H1", R, "        blocking.append(msg(\"fix.awake\"))", "        pass", PURE),
    ("H2 required", R, "if rs in hostcheck.RESTART_REFUSED or rs not in hostcheck.RESTART_STATES:",
     "if rs == \"required\":", PURE),
    ("H2 an unreadable state shown as required", R,
     "msg(\"check.restart_waiting\" if rs == \"required\" else \"check.restart_unknown\")",
     "msg(\"check.restart_waiting\")", PURE),
    ("H3", R, "        blocking.append(msg(\"fix.plug_in\"))", "        pass", PURE),
    ("H4", R, "if age is None or not 0 <= age <= models.PLAN_FRESH_SECONDS:", "if age is None:", PURE),
    ("H4 future", R, "not 0 <= age <= models.PLAN_FRESH_SECONDS", "not age <= models.PLAN_FRESH_SECONDS", PURE),
    # ---- decisions (2.6 tables)
    ("install sent_05 first", R, "if flags.get(\"sent_05\") or journal_after in (\"05_pending\", \"unreadable\", \"busy\") or code in (0, 22, 23):",
     "if code in (0, 22, 23):", PURE),
    ("install unreadable is 05", R, "journal_after in (\"05_pending\", \"unreadable\", \"busy\")",
     "journal_after in (\"05_pending\",)", PURE),
    ("install holding", R, "    if flags.get(\"sent_02\") or journal_after in journal.HOLDING:",
     "    if journal_after in journal.HOLDING:", PURE),
    ("I11 R09 holding", R, "    return \"result.holding\" if models.MODELS[model].restart_proven else \"result.holding_r09\"",
     "    return \"result.holding\"", PURE),
    ("install 21", R, "        if journal_before in journal.HOLDING:\n            return Decision(outcome=holding_outcome(model))\n        return Decision(outcome=\"result.mid_update_foreign\")",
     "        return Decision(outcome=\"result.mid_update_foreign\")", PURE),
    ("install A5", R, "        if rcode == \"A5\":\n            return Decision(outcome=\"result.check_first\")",
     "        if False:\n            return Decision(outcome=\"result.check_first\")", PURE),
    ("check 17 to verdict", R, "    if code in (0, 19, 17):", "    if code in (0, 19):", PURE),
    ("check 24 unexpected", R, "    if code in (24, 14):\n        return Decision(outcome=\"result.unexpected\", journal=\"unexpected\")",
     "    if code in (24, 14):\n        return Decision(outcome=\"result.check_stopped\")", PURE),
    ("V2 retry", R, "        if elapsed < models.CHECK_SCAN_SECONDS:", "        if False:", PURE),
    ("V2 half heard", R, '    if code == 10 and kind in ("no_key", "not_candidate", "many") and elapsed',
     '    if code == 10 and kind in ("no_key", "many") and elapsed', PURE),
    ("V2 not alone", R, '    if code == 10 and kind in ("no_key", "not_candidate", "many") and elapsed',
     '    if code == 10 and kind in ("no_key", "not_candidate") and elapsed', PURE),
    ("V2 hour", R, "hour = since_05 is not None and since_05 > NOT_BACK_HOUR", "hour = since_05 is not None", PURE),
    ("V6 old", R, "    if old and inflash_sha256 == old.get(\"inflash_sha256\"):                               # V6\n        return \"old\"",
     "    if old and inflash_sha256 == old.get(\"inflash_sha256\"):\n        return \"new\"", PURE),
    ("V6 length", R, "if not (isinstance(inflash_sha256, str) and len(inflash_sha256) == 64):",
     "if not isinstance(inflash_sha256, str):", PURE),
    ("V7", R, "    if v == \"new\":\n        return \"result.done\"", "    if v in (\"new\", \"old\"):\n        return \"result.done\"",
     PURE),
    ("E7 frames", R, "if fr is not None and fr.get(\"total\") == dryrun_frames(length) and type(fr.get(\"total\")) is int:",
     "if fr is not None:", PURE),
    ("build E4 refused", R, "ref.get(\"kind\") in (\"name\", \"greeting\"):", "ref.get(\"kind\") in (\"name\",):", PURE),
    ("identify stop", R, "    if result.stop_pressed:\n        return Decision(screen=\"find\")\n", "", SEARCH),
    ("a search without its seconds", R,
     "if item is None and step is not None and res.events and ringlink.is_scan(res.events[-1]):", "if False:", SEARCH),
    ("the seconds of a search begin again with each scan", R, "        if ringlink.is_scan(ev):\n",
     "        if ringlink.is_scan(ev):\n            self.step_at = CLOCK.monotonic()\n", SEARCH),
    ("the seconds of a search go on after it", R, "and ringlink.is_scan(res.events[-1]):",
     "and any(map(ringlink.is_scan, res.events)):", SEARCH),
    ("a search not in the record", R, ", search=ringlink.search_of(res.events))", ")", SEARCH),
    ("preread stop", R, "        out = \"result.stopped_by_you\" if result.stop_pressed else \"result.read_stopped\"",
     "        out = \"result.read_stopped\"", PURE),
    # ---- the sequence (runner class): A5 again, S7, preparing, E1, V5, A6, decision 3, I16
    ("A5 at sequence start", R, "        if st.cls in (\"check_first\", \"blocked\"):\n            return self._result(\"result.check_first\")",
     "        if False:\n            return self._result(\"result.check_first\")",
     [("test_runner.py", ["test_a5_race"])]),
    ("S7 ticks", R, "if c[\"blocking\"] is not None or not c[\"ticks\"] <= ticks:", "if c[\"blocking\"] is not None:",
     [("test_runner.py", ["test_confirm_rules"])]),
    ("S7 blocking", R, "if c[\"blocking\"] is not None or not c[\"ticks\"] <= ticks:", "if not c[\"ticks\"] <= ticks:",
     [("test_runner.py", ["test_confirm_rules"])]),
    ("preparing over holding", R, "        if st.cls == \"free\":                                                               # never over holding",
     "        if True:", [("test_runner.py", ["test_child_crash"])]),
    ("E1 runner side", R, "        if _sha(again) != _stock_build(model).file_sha256:", "        if False:",
     [("test_runner.py", ["test_tamper"])]),
    ("restart only proven", R, "restart = st.cls == \"holding\" and models.MODELS[model].restart_proven              # I11",
     "restart = st.cls == \"holding\"              # I11", [("test_runner.py", ["test_install_codes"])]),
    ("Start again label only proven", S, "restart = status.cls == \"holding\" and models.MODELS[ring.model].restart_proven \\",
     "restart = status.cls == \"holding\" \\", SCREEN),        # test_interrupted: a holding R09 shows Install
    ("V5 check.bin vs event", R, "        if data is None or not ev or _sha(data) != ev.get(\"inflash_sha256\"):",
     "        if data is None:", [("test_runner.py", ["test_tamper"])]),
    ("A6 at the end", R, "            shutil.rmtree(seq[\"work\"], ignore_errors=True)                                 # A6 at the end",
     "            pass", [("test_runner.py", ["test_preread_codes"])]),
    ("decision 3 button", R, "        buttons = tuple(b for b in buttons if b != \"start_again\")",
     "        pass", PURE),
    ("Report only with a link", R, "if b != \"report\" or issues_url)", ")", PURE),
    ("I16 close during send", R, [("            self._set_close(False)                                                         # I16",
                                   "            pass"),
                                  ("        self._set_close(False)              # I16: refused before the last poll",
                                   "        pass              # I16: refused before the last poll")],
     None, [("test_runner.py", ["test_stop"])]),     # both guards go (review 2 added the earlier one)
    # ---- review 2 (each mutant restores the builder's behaviour at one fixed point)
    ("A5 exit code means 05", R, "        sent_05 = bool(res.flags.get(\"sent_05\")) or res.code in (0, 22, 23)",
     "        sent_05 = bool(res.flags.get(\"sent_05\"))", [("test_runner.py", ["test_review2"])]),
    ("I16 close before the last poll", R, "        self._set_close(False)              # I16: refused before the last poll",
     "        pass              # I16: refused before the last poll", [("test_runner.py", ["test_review2"])]),
    ("Check again after check_bt", R, "\"result.check_stopped\", \"result.check_bt\", \"result.unexpected\"",
     "\"result.check_stopped\", \"result.unexpected\"", [("test_runner.py", ["test_review2"])]),
    ("Check again while busy", R, "        if self._journal_of(key).cls == \"busy\":           # A5",
     "        if False:           # A5", [("test_runner.py", ["test_review2"])]),
    ("identity check context", R,
     "        self.last = {\"model\": model, \"key\": key, \"ref\": self.ring[\"ref\"], \"salt\": salt, \"install_code\": None}",
     "        pass", [("test_runner.py", ["test_review2"])]),
    ("D10 offered tick only", R, "\"ring_on_charger\" in c[\"ticks\"] & ticks)", "\"ring_on_charger\" in ticks)",
     [("test_runner.py", ["test_review2"])]),
    ("S3 name before step 3", R, "                    records.add_known_name(self.paths, self.settings, new_name)",
     "                    pass", [("test_runner.py", ["test_e2e"])]),
    # ---- review 3 (each mutant restores the behaviour before the second 1.0.0 draft at one point)
    ("greeting by its cells", S, "    return _cells(text) == _cells(models.GREETING_DEFAULT)", "    return text == models.GREETING_DEFAULT",
     SCREEN),                                               # test_default_greeting
    ("a greeting padded to the ring's cells", S, "+ [0] * (models.GREETING_MAX - len(text))", "", SCREEN),       # test_default_greeting
    ("a text choice stays open", S, "same = ring.exact is not None and not kinds and", "same = ring.exact is not None and",
     SCREEN),                                               # test_same_firmware
    ("another ring gets the kept choice", S, "if kept is not None and kept[:2] == (ring.key, ring.model):",
     "if kept is not None:", SCREEN),                       # test_keep: another key, another model
    ("Try again keeps the choice", S, "            wanted, self._texts = kept[2:]", "            wanted = None", SCREEN),       # test_keep
    ("the kept choice is used up", S, "        kept, self._kept = self._kept, None\n", "        kept = self._kept\n", SCREEN),  # test_keep
    ("a closed choice is never selected", S, "        if wanted not in is_open:", "        if wanted is None:", SCREEN),  # test_interrupted
    ("Start again offers the cut firmware", S, "            wanted = _interrupted_base(ring, status)", "            wanted = None",
     SCREEN),                                               # test_interrupted
    ("a build with texts counts as its base", S, "    return build.parent if build is not None and build.texts else key", "    return key",
     SCREEN),                                               # test_interrupted
    ("an exact build is its own base", S, "if build is not None and build.texts else key", "if build is not None else key",
     SCREEN),                                               # test_interrupted: r12g2 is not r12h1, stock is not none
    ("another firmware is not Start again", S, "            and _interrupted_base(ring, status) in (None, base)\n", "            and True\n",
     SCREEN),                                               # test_interrupted
    ("view changes nothing", S, "        base, target = self._choice, self.target()\n",
     "        base, target = self._choice, self.target()\n        self._choice = _interrupted_base(ring, status) or base\n",
     SCREEN),                                               # test_view
    ("S7 a Target follows the typing", S, "        return Target(_target_key(self._ring.model, self._choice, given), MappingProxyType(given))",
     "        self._texts = dict(self._texts, **given)\n        return Target(_target_key(self._ring.model, self._choice, given), MappingProxyType(self._texts))",
     SCREEN),                                               # test_target_fixed
    ("leave remembers for Try again only", R, "self.ring_screen.leave(remember=self.screen == \"result\")", "self.ring_screen.leave()",
     [("test_runner.py", ["test_review3"])]),
    ("busy: no second ring", R, "other = j.cls == \"check_first\"", "other = True",
     [("test_runner.py", ["test_review3"])]),
    ("a check finds its hidden ring", R, "h.key != but if h.key else keyless", "True",
     [("test_runner.py", ["test_review3"])]),
    ("a check goes with and without marks without a key", R, "keyless=attempt % 2 == 1", "keyless=True",
     [("test_runner.py", ["test_review3"])]),
    ("a check goes with the marks without a key only once", R, "keyless=attempt % 2 == 1", "keyless=attempt == 1",
     [("test_runner.py", ["test_review3"])]),
    ("a check starts with all other marks", R, "keyless=attempt % 2 == 1", "keyless=False",
     [("test_runner.py", ["test_review3"])]),
    ("a hidden ring stays out of the list", R, " or raw.get(\"marked\") is True:", ":",
     [("test_runner.py", ["test_identify_codes"])]),
    ("identity check starts empty", R,
     "        self.ring_screen.forget()                                                      # another ring may answer",
     "        pass", [("test_runner.py", ["test_review3"])]),
    # ---- several text fields
    ("a guess says only what is known", S, "sure = not several or bool(name and is_stock_name(name))", "sure = True",
     SCREEN),                                               # test_notes
    ("a text only for the choice's own fields", S, "or kind not in text_fields(self._ring.model, self._choice) or not",
     "or not", SCREEN),                                     # test_fields
    ("an error in any field", S, "error = next((f.error for f in fields if f.error is not None), None)",
     "error = fields[0].error if fields else None", SCREEN),      # test_fields
    ("the confirm dialog takes no choice", R, "        if self.screen != \"details\" or self.ring is None or not self.ring[\"facts\"].supported \\\n                or not self.ring_screen.choose(build):",
     "        if self.ring is None or not self.ring[\"facts\"].supported \\\n                or not self.ring_screen.choose(build):",
     [("test_runner.py", ["test_fields"])]),
    ("two fields: a timer each", W, "        self._stop_timer(kind)                                   # its own",
     "        for k in list(self._text_afters):\n            self._stop_timer(k)  # its own", WIN),
    ("two fields: Install waits for both", W, "        self._text_pending.discard(kind)", "        self._text_pending.clear()",
     WIN),
    ("two fields: a text typed meanwhile stays", W, "if f.kind in keep and f.kind in self._text_pending else f.text",
     "if False else f.text", WIN),
    ("a field with an error in the window", W, "and all(f.error is None for f in v.fields)", "and True", WIN),
    # ---- journal
    ("classify unknown", J, "    return \"check_first\"                                    # 05_pending, unreadable, anything unknown (A5)",
     "    return \"free\"", [("test_journal.py", [])]),
    ("classify busy", J, "    if lock_held:\n        return \"busy\"", "    if False:\n        return \"busy\"",
     [("test_journal.py", [])]),
    ("journal key check", J, "    if rec.get(\"key\") != key:", "    if False:", [("test_journal.py", [])]),
    ("journal model check", J, "    if rec.get(\"model\") not in models.MODELS:", "    if False:", [("test_journal.py", [])]),
    ("settle sent_02", J, "new = \"stopped_after_02\" if (sent_02 or st.state == \"02_pending\") else \"stopped_before_02\"",
     "new = \"stopped_after_02\" if st.state == \"02_pending\" else \"stopped_before_02\"", [("test_journal.py", [])]),
    ("settle sent_05", J, "    if sent_05:                                                                          # A5 / I14",
     "    if False:", [("test_journal.py", []), ("test_runner.py", ["test_review2"])]),
    ("settle 05_pending", J, "    if st.state in (\"preparing\", \"connecting\", \"02_pending\"):",
     "    if st.state in (\"preparing\", \"connecting\", \"02_pending\", \"05_pending\"):",
     [("test_journal.py", [])]),
    ("write runner states only", J, "    if state not in RUNNER_STATES:", "    if False:", [("test_journal.py", [])]),
    ("scan urgency", J, "    found.sort(key=lambda j: URGENCY.index(j.cls))", "    pass", [("test_journal.py", [])]),
    # ---- records (privacy)
    ("scrub addresses", RC, "    text = ringlink.scrub(text)\n", "", [("test_records.py", [])]),
    ("scrub mixed address separators", RC, "    text = ADDR_MORE.sub(", "    text = (lambda *a: text)(",
     [("test_records.py", [])]),                        # one-separator and glued forms: ringlink.scrub (R2)
    ("scrub secrets", RC, "    for s in sorted((x for x in secrets if isinstance(x, str) and x), key=len, reverse=True):",
     "    for s in ():", [("test_records.py", [])]),
    ("scrub short secret as a word", RC, "        if len(s.strip()) < 4:", "        if False:", [("test_records.py", [])]),
    ("scrub not inside a marker", RC, "        parts = SECRET_MARK.split(text)", "        parts = [text]",
     [("test_records.py", [])]),
    ("scrub home", RC, "    for h in _home_forms():", "    for h in ():", [("test_records.py", [])]),
    ("scrub user", RC, "    if user:\n", "    if False:\n", [("test_records.py", [])]),
    ("scrub hex runs", RC, "    text = HEX_RUN.sub(", "    text = (lambda *a: text)(", [("test_records.py", [])]),
    ("scrub uuids", RC, "    text = UUID_RE.sub(_uuid, text)", "    pass", [("test_records.py", [])]),
    ("scrub control", RC, "    text = CONTROL.sub(\"\", text)", "    pass", [("test_records.py", [])]),
    ("details sha prefix", RC, "        return v if HEX64.fullmatch(v) else \"?\"", "        return v",
     [("test_records.py", [])]),
    ("details name count", RC, "        return ringlink.name_for_record(str(v))", "        return str(v)",
     [("test_records.py", [])]),
    ("settings fail closed", RC, "            os.replace(p.settings, f\"{p.settings}.bad-{stamp}\")", "            pass",
     [("test_records.py", [])]),
    ("mark token check", RC, "    if not (isinstance(token, str) and HEX64.fullmatch(token)):", "    if False:",
     [("test_records.py", [])]),
    ("url github only", RC, "r\"https://github\\.com/[\\w.\\-]+/[\\w.\\-]+(/[\\w.\\-/]*)?\"", "r\"https?://.*\"",
     [("test_records.py", [])]),
    # ---- startcheck (A1-A6)
    ("A2", SC, "    if not floor.ok:", "    if False:", [("test_startcheck.py", [])]),
    ("A3 damaged", SC, "    damaged = list(verify_bundle(root))", "    damaged = []", [("test_startcheck.py", [])]),
    ("A4", SC, "        damaged.append(f\"the known-build table does not agree with build.py ({type(ex).__name__})\")",
     "        pass", [("test_startcheck.py", [])]),
    ("A6 busy skip", SC, "    if any(j.cls == \"busy\" for j in journals):", "    if False:", [("test_startcheck.py", [])]),
    ("A3 never files", SC, "        why = _never(rel)", "        why = None", [("test_startcheck.py", [])]),
    ("A3 firmware suspect", SC, "    if models.MAGIC in data:", "    if False:", [("test_startcheck.py", [])]),
    ("A3 manifest sha", SC, "and _sha_file(os.path.join(root, *rel.split(\"/\"))) == want", "",
     [("test_startcheck.py", [])]),
    ("M8 rehearsal files in a release copy", SC,
     "    if flavor != \"rehearsal\":\n        return [\"the manifest of this copy lists rehearsal files\"], set()",
     "    if False:\n        return [], set()", [("test_startcheck.py", [])]),
    ("M8 rehearsal manifest without its files", SC,
     "return ([\"a rehearsal manifest lists no rehearsal files\"] if flavor == \"rehearsal\" else []), set()",
     "return [], set()", [("test_startcheck.py", [])]),
    ("M8 rehearsal sha", SC, "ok = isinstance(want, str) and HEX64.fullmatch(want) and _sha_file(path) == want",
     "ok = True", [("test_startcheck.py", [])]),
    ("M8 rehearsal path rule", SC, "        if rel in listed or not _rehearsal_path(rel):",
     "        if rel in listed:", [("test_startcheck.py", [])]),
    ("M8 rehearsal files accepted", SC, "        allowed = set(files) | accepted", "        allowed = set(files)",
     [("test_startcheck.py", [])]),
    ("A3 frozen extra", SC, "                probs.append(f\"an extra program file: {rel}\")", "                pass",
     [("test_startcheck.py", [])]),
    ("A3 window tools", SC, "    for rel in tuple(toolrun.TOOLS.values()) + WINDOW_TOOLS:",
     "    for rel in tuple(toolrun.TOOLS.values()):", [("test_startcheck.py", [])]),
    ("A3 lazy only", SC, "                if not lazy:", "                if False:", [("test_startcheck.py", [])]),
    ("A1 running", SC, "        yield texts.msg(\"blocked.a1_running\" if \"already open\" in ex.text else \"blocked.a1_lock\")\n        return",
     "        yield None\n        return", [("test_startcheck.py", [])]),
    # ---- texts
    ("render reason", T, "    fields = {k: (TEXT[v] if isinstance(v, str) and v.startswith(\"reason.\") and v in TEXT else v)",
     "    fields = {k: (v if isinstance(v, str) and v.startswith(\"reason.\") and v in TEXT else v)",
     [("test_texts.py", [])]),
    ("no dead-end result", T, "_F = (\"finish\",)", "_F = ()", [("test_texts.py", [])]),
    ("key2 two bytes", T, "    if isinstance(key, str) and re.fullmatch(r\"[0-9A-F]{4}\", key):",
     "    if isinstance(key, str):", [("test_texts.py", [])]),
]


def copy_updater(dest):
    """updater/*.py and updater/ringupdater/*.py only (no build output, never firmware)."""
    os.makedirs(os.path.join(dest, "ringupdater"))
    for name in os.listdir(HERE):
        if name.endswith(".py"):
            shutil.copy2(os.path.join(HERE, name), os.path.join(dest, name))
    for name in os.listdir(os.path.join(HERE, "ringupdater")):
        if name.endswith(".py"):
            shutil.copy2(os.path.join(HERE, "ringupdater", name), os.path.join(dest, "ringupdater", name))


def pairs(m):
    """[(old, new)]: one replacement, or several when a gate has a second, redundant guard (both go)."""
    return list(m[2]) if isinstance(m[2], list) else [(m[2], m[3])]


def apply(dest, m):
    name, rel = m[0], m[1]
    path = os.path.join(dest, *rel.split("/"))
    with open(path, encoding="utf-8") as f:
        s = f.read()
    for old, new in pairs(m):
        n = s.count(old)
        if n != 1:
            raise SystemExit(f"mutant {name!r}: the text occurs {n} times in {rel}")
        s = s.replace(old, new, 1)
    with open(path, "w", encoding="utf-8") as f:
        f.write(s)


def run_tests(dest, tests):
    env = dict(os.environ, M5_REPO_ROOT=ROOT)
    for script, args in tests:
        t0 = time.time()
        try:
            r = subprocess.run([PY, "-I", "-B", os.path.join(dest, script)] + list(args), cwd=ROOT, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=LIMIT)
        except subprocess.TimeoutExpired:
            return "killed (hang)", f"{script} {' '.join(args)} past {LIMIT} s"
        if r.returncode != 0:
            first = next((ln for ln in r.stdout.splitlines() if ln.startswith(("FAIL", "Traceback"))), "")
            return "killed", f"{script} exit {r.returncode} in {time.time() - t0:.0f} s: {first[:120]}"
    return "SURVIVED", "all tests passed"


def parse(argv):
    """(list, jobs, names) from the command line; SystemExit(2) for a bad --jobs."""
    listing, jobs, names, it = False, 1, [], iter(argv)
    for a in it:
        if a == "--list":
            listing = True
        elif a == "--jobs" or a.startswith("--jobs="):
            v = a.split("=", 1)[1] if "=" in a else next(it, "")
            if not v.isdigit() or int(v) < 1:
                print("--jobs needs a whole number of 1 or more", file=sys.stderr)
                raise SystemExit(2)
            jobs = int(v)
        elif not a.startswith("--"):
            names.append(a)
    return listing, jobs, names


def run_mutant(m):
    dest = tempfile.mkdtemp(prefix="m5-mutant-")
    try:
        copy_updater(dest)
        apply(dest, m)
        return run_tests(dest, m[4])
    finally:
        shutil.rmtree(dest, ignore_errors=True)


def anchors_fit(todo):
    """True if every old text of `todo` occurs exactly once in its file; the others are printed."""
    good = True
    for m in todo:
        with open(os.path.join(HERE, *m[1].split("/")), encoding="utf-8") as f:
            body = f.read()
        for old, _new in pairs(m):
            if body.count(old) != 1:
                print(f"BAD MUTANT {m[0]!r}: text occurs {body.count(old)} times")
                good = False
    return good


def tests_exist(todo):
    """True if every test script named by `todo` exists and holds each test function named with it; the others are
    printed. (An unknown name would run nothing.)"""
    good = True
    for m in todo:
        for script, args in m[4]:
            path = os.path.join(HERE, script)
            body = ""
            if os.path.isfile(path):
                with open(path, encoding="utf-8") as f:
                    body = f.read()
            for name in [a for a in args if f"\ndef {a}(" not in body] if body else [script]:
                print(f"BAD MUTANT {m[0]!r}: no test {name} in {script}")
                good = False
    return good


def main(argv):
    listing, jobs, only = parse(argv)
    if listing:
        for m in MUTANTS:
            print(m[0])
        good = all([anchors_fit(MUTANTS), tests_exist(MUTANTS)])
        print(f"mutate_runner: {len(MUTANTS)} mutants, "
              f"{'every old text fits and every test exists' if good else 'some do not fit'}")
        return 0 if good else 2
    todo = [m for m in MUTANTS if not only or m[0] in only]
    if not all([anchors_fit(todo), tests_exist(todo)]):
        return 2
    # the unmutated copy must pass first (else a "kill" proves nothing)
    base = tempfile.mkdtemp(prefix="m5-mutate-base-")
    copy_updater(base)
    sets = []
    for m in todo:
        for t in m[4]:
            if t not in sets:
                sets.append(t)
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        base_runs = list(pool.map(lambda t: (t, run_tests(base, [t])), sets))
    for (script, args), (st, why) in base_runs:
        if st != "SURVIVED":
            print(f"BASELINE FAILS: {script} {args}: {why}")
            return 2
    shutil.rmtree(base, ignore_errors=True)
    killed, survived = 0, []
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = {pool.submit(run_mutant, m): m for m in todo}
        for fut in concurrent.futures.as_completed(futures):
            m = futures[fut]
            st, why = fut.result()
            print(f"{st:14} {m[0]}: {why}", flush=True)
            if st.startswith("killed"):
                killed += 1
            else:
                survived.append(m[0])
    print(f"mutate_runner: {killed} of {len(todo)} mutants killed, {len(survived)} survived {survived}")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
