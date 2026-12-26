"""texts.py -- every user-facing string of the Colmi Ring Updater, by id. The runner puts ids and fields into its
views (Message); the window renders them with render() and t(). English only in release 1. Plain, calm, short sentences;
ASCII only; no emojis. Only "result.done" says "Done" or names the new firmware as running (V7). Owner: M5.
Interfaces: scratch interfaces2.md sections 2.3 and 2.6.

    from ringupdater import texts
    texts.t("result.already_runs", target="1.1")
    texts.render(texts.msg("result.already_runs", target="1.1"))

Fields used in the strings: ring (texts.ring_label), model, key2 ("EE:01"), name, hardware, firmware, current,
target, percent, minimum, minutes, read, done, total, seconds, step, chars, reason, need, found, version, commit,
why, rssi, most (characters), refused (words), factory (a factory name).
"""
import re
from dataclasses import dataclass

MODEL_LABELS = ("r09", "r12")

TEXT = {
    # ---- app and Screen 1
    "app.title": "Colmi Ring Updater",
    "app.rehearsal": "REHEARSAL - no real rings",
    "app.subtitle": "Updates the firmware of a COLMI R09 or R12 smart ring and shows its details.",
    "app.disclaimer": "Not made by or affiliated with COLMI. Not a medical device.",
    "start.checking": "Checking this computer.",
    "find.before": "Before you start:",
    "find.step1": "1. Put your ring on its charger, close to this computer.",
    "find.step2": "2. Turn off Bluetooth on your phone. Closing the ring app is not enough.",
    "find.step3": "3. Take other smart rings and COLMI bands away, or mark them \"Not mine\".",
    "find.busy": "Looking for your ring. This can take about a minute.",
    "ring.label": "{model}, address ends in {key2}",
    "notice.check_first": ("An earlier update on a ring ({ring}) was not checked yet. Until it is checked, nothing "
                           "can be installed on that ring."),
    "notice.holding_restart": ("An earlier update on a ring ({ring}) stopped while sending. That ring still runs its "
                               "old firmware and works normally. Press Find my ring, then Start again."),
    "notice.holding_r09": ("An earlier update on a ring ({ring}) stopped while sending. That ring still runs its old "
                           "firmware and works normally. It can be updated again after it has restarted by itself."),
    "notice.unexpected": ("At the last check, a ring ({ring}) ran firmware this program did not expect. Installs on "
                          "it stay off until a check finds the old or the new firmware."),
    "notice.hidden": "Hidden. Press Look again.",
    "notice.deleted": "Records deleted.",
    "notice.shown_again": "This ring is shown again.",
    "notice.identity_checked": "The ring ({ring}) was checked. Press Find my ring.",
    "notice.kept": "Kept: the note about an unfinished or unchecked update on {ring}.",
    "find.none": ("No ring found. Is the ring on its charger, close to this computer? Is Bluetooth off on your "
                  "phone? If you just closed the ring app or ran an update, wait two minutes."),
    "find.twins": ("Two devices use the same name, so the program cannot tell them apart. Take the other ring away, "
                   "then try again. Nothing was changed."),
    "find.not_candidate": ("The ring nearby is not an R09 or an R12, so this program cannot update it. Nothing was "
                           "changed."),
    "find.other_ring": "Find my ring is for another ring only.",
    "find.mismatch": ("The program cannot tell which ring this is: its name and its Bluetooth address do not agree. "
                      "Nothing was changed."),
    "find.bt_off": "Bluetooth is off or not ready on this computer. Turn it on, then try again.",
    "find.bt_denied_windows": ("Windows did not allow this program to use Bluetooth. Check Settings, Bluetooth and "
                               "devices, then try again."),
    "find.bt_denied_macos": ("This program is not allowed to use Bluetooth. Open System Settings, Privacy and "
                             "Security, Bluetooth, turn on Colmi Ring Updater, then quit and reopen it."),
    "find.bt_denied_linux": ("This program is not allowed to use Bluetooth. Turn Bluetooth on in Settings. If it "
                             "still does not work, ask for your user to be added to the bluetooth group, then log "
                             "out and in."),
    "find.bt_missing": "This computer has no Bluetooth adapter that can scan for rings.",
    "find.scan_failed": "The scan for rings did not work. Try again.",
    "find.connect": ("Could not connect to the ring. Usually a phone is still connected to it. Turn off Bluetooth on "
                     "your phone, wait 30 seconds, then try again. Nothing was changed."),
    "find.read": ("Could not read the ring's details. Keep the ring close to this computer and try again. Nothing "
                  "was changed."),
    "find.internal": "Something went wrong inside the program. Nothing was changed. Copy the details and report this.",
    "list.title": "More than one ring nearby",
    "list.text": ("This program works with one ring at a time. Mark every ring that is not yours as Not mine, then "
                  "press Look again. The program never picks a ring by itself."),
    "list.row": "{name}   {model}   address ends in {key2}   signal {rssi}",
    "list.row_no_model": "{name}   address ends in {key2}   signal {rssi}",
    "list.no_name": "(no name)",
    "list.cannot_hide": "This device cannot be hidden. Take it away, then try again.",
    "list.unknown": "unknown",
    "wait.child": "An update is still being finished. Please wait.",
    "blocked.a1_running": "Colmi Ring Updater is already open.",
    "blocked.a1_lock": "The program cannot lock its records folder, so it cannot make sure only one copy runs.",
    "blocked.a2_floor": "This program needs {need} or later. This computer has {found}.",
    "blocked.folder": "The program cannot use its records folder: {why}",
    "blocked.internal": ("Something went wrong inside the program, so it cannot start. Nothing was changed. "
                         "Download it again from the Releases page."),

    # ---- Screen 2
    "details.title": "Your ring",
    "details.model": "Model",
    "details.name": "Name",
    "details.hardware": "Hardware",
    "details.firmware": "Firmware",
    "details.battery": "Battery",
    "details.name_value": "{name} (address ends in {key2})",
    "details.supported": "supported",
    "details.not_supported": "not supported",
    "details.battery_charging": "{percent} %, charging",
    "details.battery_not_charging": "{percent} %, not charging",
    "details.battery_unknown": "not read",
    "details.choose": "What do you want to install?",
    "details.time": "About {minutes} minutes. Keep the ring on its charger.",
    "fw.not_recognised": "not recognised",
    "fw.build": "{current}",
    "fw.unknown": "not read",
    "fw.guess": "{current} (the full read confirms it)",
    "choice.v11": "1.1, honest data (recommended)",
    "choice.h1": "h1, security fixes only",
    "choice.stock_r09": "Original COLMI firmware 3.00.03",
    "choice.r12h1": "r12h1, security fixes (recommended)",
    "choice.r12g2": "r12g2, security fixes and a greeting on a long press",
    "choice.stock_r12": "Original COLMI firmware 1.00.08",
    "field.name": "Ring name (optional):",
    "field.greeting": "Greeting:",
    "note.name_add": "To give your ring a name, type it above.",
    "note.name_removed": "Your ring has a custom name. An empty field removes it. To keep it, type it again.",
    "note.name_maybe": "If your ring has a custom name, an empty field removes it. To keep it, type it again.",
    "note.greeting_change": "To change the greeting, type a new one above.",
    "note.greeting_replaced": "Your ring has a greeting already. Installing replaces it with the text above.",
    "note.greeting_maybe": "If your ring has its own greeting, installing replaces it with the text above.",
    "grey.hardware": ("This ring reports hardware {hardware}. This program supports the R09 (RT09CR2_V3.0) and the "
                      "R12 (RT11CR_V1.0) only."),
    "grey.factory_r09": ("This R09 has the older factory firmware 3.00.02. Update it once with the official COLMI "
                         "app, then come back."),
    "grey.fw_shown_only": "This ring runs COLMI firmware {firmware}, which this program does not update.",
    "grey.fw_unknown": "This ring runs firmware {firmware}, which this program does not know.",
    "grey.layout": "This ring's Bluetooth services are not as expected, so the program does not update it.",
    "grey.not_recognised": "The program does not recognise the firmware on this ring.",
    "grey.not_proven": "The firmware on this ring has not yet been proven to take an update.",
    "grey.not_charging": "Put the ring on its charger, then press Back and Find my ring again.",
    "grey.low_battery": ("The ring's battery is below {minimum} %. Leave it on its charger for a while, then press "
                         "Back and Find my ring again."),
    "grey.same": "Your ring already runs this firmware.",
    "grey.check_first": "An earlier update on this ring was not checked yet. Press Check again first.",
    "grey.unexpected": ("At the last check this ring ran firmware the program did not expect. No installs until a "
                        "check finds the old or the new firmware."),
    "grey.damaged": "This copy of the program is damaged or incomplete. Download it again from the Releases page.",
    "text.name_length": "A ring name has 1 to {most} letters, digits or signs.",
    "text.name_chars": "Use only plain letters, digits, spaces and common signs.",
    "text.name_percent": "A name for this ring cannot have a % sign.",
    "text.name_model": ("This name looks like another ring. Leave out {refused}, COLMI R1, COLMI Ring and RING 2, and "
                        "do not use a factory name like {factory}."),
    "text.greeting_length": "A greeting has 1 to 16 characters.",
    "text.greeting_chars": "The ring cannot show these characters: {chars}",
    "text.name_blank": "A ring name needs at least one letter, digit or sign, not only spaces.",
    "text.greeting_blank": "A greeting needs at least one character the ring can show, not only spaces.",

    # ---- confirm dialog (the one approval for the whole sequence, S7)
    "confirm.title": "Install {target} on your {model} (address ends in {key2})?",
    "confirm.now": "Now: {current}",
    "confirm.checked": "Checked by the program:",
    "confirm.please": "Please confirm:",
    "confirm.what": ("What happens: 1. read the firmware on your ring (about {read} min)  2. build the new firmware "
                     "on this computer (about 1 min)  3. send it (about 2 min)  4. wait for the ring to restart  "
                     "5. read it back and compare (about {read} min)."),
    "confirm.risk": ("Steps 1 and 2 change nothing; a problem there stops before anything is sent. A problem in "
                     "step 3 leaves your ring on its old firmware, unless it comes at the very last command: then "
                     "the program checks the ring. There is a small risk that new firmware fails to start; the ring "
                     "cannot be repaired then."),
    "check.ring_charging": "Your ring is charging ({percent} %)",
    "check.ring_not_charging": "Your ring is not charging, or its battery is below {minimum} %",
    "check.ring_unknown": "The ring did not say whether it is charging",
    "check.not_plugged": "This computer is on battery below {minimum} %",
    "check.not_awake": "This computer cannot be kept awake",
    "check.restart_waiting": "Windows Update needs a restart to finish",
    "check.restart_unknown": "The program cannot tell whether Windows Update needs a restart",
    "check.plugged": "This computer is plugged in",
    "check.battery": "This computer's battery is at {percent} %",
    "check.awake": "This computer will not fall asleep by itself (keep a laptop's lid open)",
    "check.no_restart": "No restart is needed to finish an update",
    "warn.restart_pending": ("A restart is pending on this computer. The update can go ahead, but do not restart "
                             "until it has finished."),
    "tick.phone_bt_off": "Bluetooth is off on my phone",
    "tick.first_on_system": "I understand this program has not yet updated a ring on this system",
    "tick.ring_on_charger": "My ring is on its charger",
    "tick.understand": "I understand and want to update this ring",
    "fix.plug_in": "Plug in your computer",
    "fix.ring_charger": "Put the ring on its charger",
    "fix.restart_windows": "Restart your computer first: Windows Update needs a restart to finish",
    "fix.restart_unknown": ("Restart your computer first: the program cannot tell whether Windows Update needs a "
                            "restart"),
    "fix.awake": "This computer cannot be kept awake. Close programs that control sleep, then try again.",

    # ---- Screen 3
    "updating.title": "Updating your {model}",
    "step.read": "Read the firmware on your ring",
    "step.build": "Build the new firmware",
    "step.send": "Send it",
    "step.restart": "Wait for the ring to restart",
    "step.check": "Read it back and compare",
    "progress.read": "Reading {done:,} of {total:,}",
    "progress.build": "Building {step}",
    "progress.send": "Sending {done:,} of {total:,}",
    "progress.wait": "Waiting {seconds} s",
    "progress.look": "Looking for your ring ({seconds} s). This can take a few minutes.",
    "progress.left": "About {minutes} min left",
    "close.refused": "The update is being sent and will finish in a few minutes. Please wait.",
    "close.ask": "Stop and close? Nothing has been sent to your ring yet.",
    "close.check": "You can close the program now. The next time you start it, check this ring first.",

    # ---- result panel: labels and "Is my ring OK?"
    "result.what_label": "What happened",
    "result.ok_label": "Is my ring OK?",
    "result.todo_label": "What to do",
    "ok.unchanged": "Yes. Nothing was changed.",
    "ok.holding": ("Yes. It still runs its old firmware and works normally. It holds an unfinished update until it "
                   "restarts."),
    "ok.holding_foreign": "Yes. It still runs its old firmware and works normally.",
    "ok.refused_05": "Yes. It keeps its old firmware.",
    "ok.restarting": "It is restarting, or a phone holds it.",
    "ok.not_back_hour": "Not known. It has not answered for an hour.",
    "ok.old": "Yes. Nothing changed.",
    "ok.answers": "It answers, so it starts up.",
    "ok.check_unknown": "Not known yet. The check only reads, so you can repeat it safely.",

    # ---- results (what, todo); the success text is the only one with "Done"
    "result.done": ("Done. Your ring now runs {target}. We read it back and every byte matches. You can turn your "
                    "phone's Bluetooth back on."),
    "result.linux_phone": ("If your phone no longer connects to the ring, forget the ring in your phone's Bluetooth "
                           "settings and connect it again from the ring app."),
    "result.stopped_by_you": "You stopped the update before anything was sent.",
    "todo.when_ready": "Press Try again when you are ready.",
    "result.read_stopped": "The connection dropped while reading the ring.",
    "todo.keep_close": "Keep the ring close to this computer, then try again.",
    "result.connect": "Could not connect to the ring.",
    "todo.phone_off": "Turn off Bluetooth on your phone, wait 30 seconds, then try again.",
    "result.not_found": "Your ring was not found again.",
    "todo.on_charger": ("Keep it on its charger, close to this computer, and keep Bluetooth off on your phone. Then "
                        "try again."),
    "result.many": "More than one ring is nearby.",
    "result.twins": "Two devices use the same name.",
    "todo.others_away": "Take the other rings away or mark them Not mine, then try again.",
    "todo.other_away": "Take the other ring away, then try again.",
    "result.mismatch": "The program could not tell which ring this is.",
    "result.not_same_ring": "The ring or its firmware is not the same as on the previous screen.",
    "todo.from_find": "Start again from Find my ring.",
    "result.not_recognised": "The program does not recognise the firmware on your ring.",
    "todo.not_recognised": ("It only updates rings that run the original COLMI firmware or one of this project's "
                            "builds. Copy the details and report this if you think it should."),
    "result.not_proven": "The firmware on your ring has not yet been proven to take an update.",
    "todo.later_release": "A later release of this program may support it.",
    "result.dis_mismatch": "The firmware name the ring reports does not match the firmware it holds.",
    "result.battery": "The ring is not charging, or its battery is below {minimum} %.",
    "todo.charge": "Leave it on its charger for a while, then try again.",
    "result.stock_unproven": "The program could not make an exact copy of your ring's original firmware.",
    "result.already_runs": "Your ring already runs {target}.",
    "todo.nothing": "There is nothing to do.",
    "result.build_failed": "A safety check failed while preparing the firmware.",
    "result.name_refused": "The name or greeting cannot be used.",
    "todo.other_text": "Choose another one, then try again.",
    "result.image_refused": "The prepared firmware did not pass its last check before sending.",
    "result.mtu": "This computer's Bluetooth connection is too small to carry the update safely.",
    "todo.other_computer": "Another computer or another Bluetooth adapter may work.",
    "result.host_restart": ("Windows Update needs a restart to finish, or the program cannot tell whether it "
                            "does."),
    "todo.restart_first": "Restart your computer first, then try again.",
    "result.host_power": "This computer is on battery below {minimum} %.",
    "todo.plug_in": "Plug in your computer, then try again.",
    "result.host_awake": "This computer could not be kept awake for the update.",
    "result.stale": "More than 20 minutes passed since your ring was read.",
    "result.record": "The program could not save its progress file.",
    "todo.disk": "Check that this computer has free disk space, then try again.",
    "result.journal_busy": "An earlier update is still being finished.",
    "todo.wait_minute": "Wait a minute, then try again.",
    "result.check_first": "An earlier update on this ring was not checked yet.",
    "todo.check_first": "Press Check again first.",
    "result.mid_update_foreign": "Your ring is holding an unfinished update from another program.",
    "result.stopped_before_02": "The update stopped before anything was sent.",
    "todo.try_again": "Try again.",
    "result.internal_unchanged": "Something went wrong inside the program.",
    "todo.report": "Copy the details and report this.",
    "result.bt_off": "Bluetooth is off or not ready on this computer.",
    "result.bt_denied": "This program is not allowed to use Bluetooth.",
    "result.bt_missing": "This computer has no Bluetooth adapter that can scan for rings.",
    "result.scan_failed": "The scan for rings did not work.",
    "result.holding": "The update stopped while sending.",
    "todo.start_again": "Press Start again. You will be asked to confirm again.",
    "todo.after_restart": "It can be updated again after it has restarted by itself.",
    "result.refused_05": "The ring refused the last step.",
    "result.not_back": "Your ring has not come back after the restart yet.",
    "todo.look_again": ("Leave it on its charger, keep Bluetooth off on your phone, wait a few minutes, then press "
                        "Look again."),
    "result.not_back_hour": "Your ring has not come back. It may not be starting up.",
    "todo.issue": "Please open an issue and attach the details. Press Look again if you want to keep looking.",
    "result.old": "The check found the old firmware.",
    "todo.later_report": "Try again later. Copy the details and report this.",
    "result.unexpected": "The check found firmware the program did not expect.",
    "todo.unexpected": ("Do not install anything else on this ring for now. Copy the details and report this. "
                        "Check again may find the old or the new firmware later."),
    "result.check_stopped": "Could not finish checking. {reason}",
    "todo.check_again": "Press Check again.",
    "todo.bt_then_check": "Turn Bluetooth on, then press Check again.",
    "reason.none": "",
    "reason.many": "More than one ring is nearby.",
    "reason.twins": "Two devices use the same name.",
    "reason.mismatch": "The program could not tell which ring this is.",
    "reason.bt_off": "Bluetooth is off or not ready on this computer.",
    "reason.bt_denied": "This program is not allowed to use Bluetooth.",
    "reason.bt_missing": "This computer has no Bluetooth adapter that can scan for rings.",

    # ---- buttons
    "btn.find": "Find my ring",
    "btn.check_my_ring": "Check my ring",
    "btn.try_again": "Try again",
    "btn.look_again": "Look again",
    "btn.check_again": "Check again",
    "btn.start_again": "Start again",
    "btn.install": "Install",
    "btn.cancel": "Cancel",
    "btn.back": "Back",
    "btn.stop": "Stop",
    "btn.stop_close": "Stop and close",
    "btn.keep_going": "Keep going",
    "btn.not_mine": "Not mine",
    "btn.copy_details": "Copy details",
    "btn.report": "Report",
    "btn.finish": "Finish",
    "btn.quit": "Quit",
    "btn.about": "About",
    "btn.show_again": "Show again",
    "btn.open_records": "Open the records folder",
    "btn.delete_records": "Delete my records",

    # ---- About
    "about.title": "About",
    "about.version": "Version {version}, commit {commit}",
    "about.licence": "Firmware tools: MIT licence. Bluetooth library: bleak (MIT). Window: Tk.",
    "about.tools": "For health data from your ring, see colmi-ring-tools (crt).",
    "about.hidden": "Hidden rings",
    "about.hidden_none": "No rings are hidden.",
    "about.hidden_device": "A device hidden on {added}",
    "details.battery_rule": "Install needs the ring on its charger, charging, with at least {minimum} % battery.",
    "notice.copied": "Details copied. Paste them into your report.",
    "about.delete_ask": ("Delete the program's records on this computer? Notes about unchecked or unfinished updates "
                         "are kept, because they protect your ring."),
}


@dataclass(frozen=True)
class Outcome:
    """One result panel: what happened, is my ring OK, what to do, buttons (runner.BUTTONS ids). success only for
    result.done."""
    what: str
    ring_ok: str                  # an "ok.*" id; "" for result.done
    todo: str
    buttons: tuple
    success: bool = False


_U, _R, _C = "ok.unchanged", ("copy_details", "report"), ("copy_details",)
_F = ("finish",)                  # back to Screen 1 where no other button leads on (review2: no dead ends)
OUTCOMES = {
    "result.done": Outcome("result.done", "", "", ("finish",), True),
    "result.stopped_by_you": Outcome("result.stopped_by_you", _U, "todo.when_ready", ("try_again",)),
    "result.read_stopped": Outcome("result.read_stopped", _U, "todo.keep_close", ("try_again",) + _C),
    "result.connect": Outcome("result.connect", _U, "todo.phone_off", ("try_again",)),
    "result.not_found": Outcome("result.not_found", _U, "todo.on_charger", ("try_again",)),
    "result.many": Outcome("result.many", _U, "todo.others_away", ("try_again",)),
    "result.twins": Outcome("result.twins", _U, "todo.other_away", ("try_again",)),
    "result.mismatch": Outcome("result.mismatch", _U, "todo.report", ("try_again",) + _R),
    "result.not_same_ring": Outcome("result.not_same_ring", _U, "todo.from_find", ("try_again",)),
    "result.not_recognised": Outcome("result.not_recognised", _U, "todo.not_recognised", _R + _F),
    "result.not_proven": Outcome("result.not_proven", _U, "todo.later_release", _C + _F),
    "result.dis_mismatch": Outcome("result.dis_mismatch", _U, "todo.report", _R + _F),
    "result.battery": Outcome("result.battery", _U, "todo.charge", ("try_again",)),
    "result.stock_unproven": Outcome("result.stock_unproven", _U, "todo.report", _R + _F),
    "result.already_runs": Outcome("result.already_runs", _U, "todo.nothing", ("finish",)),
    "result.build_failed": Outcome("result.build_failed", _U, "todo.report", _R + _F),
    "result.name_refused": Outcome("result.name_refused", _U, "todo.other_text", ("try_again",)),
    "result.image_refused": Outcome("result.image_refused", _U, "todo.report", _R + _F),
    "result.mtu": Outcome("result.mtu", _U, "todo.other_computer", _C + _F),
    "result.host_restart": Outcome("result.host_restart", _U, "todo.restart_first", ("try_again",)),
    "result.host_power": Outcome("result.host_power", _U, "todo.plug_in", ("try_again",)),
    "result.host_awake": Outcome("result.host_awake", _U, "todo.report", ("try_again",) + _R),
    "result.stale": Outcome("result.stale", _U, "todo.from_find", ("try_again",)),
    "result.record": Outcome("result.record", _U, "todo.disk", ("try_again",)),
    "result.journal_busy": Outcome("result.journal_busy", _U, "todo.wait_minute", ("try_again",)),
    "result.check_first": Outcome("result.check_first", _U, "todo.check_first", ("check_again",)),
    "result.mid_update_foreign": Outcome("result.mid_update_foreign", "ok.holding_foreign", "todo.after_restart",
                                          _C + _F),
    "result.stopped_before_02": Outcome("result.stopped_before_02", _U, "todo.try_again", ("try_again",) + _C),
    "result.internal_unchanged": Outcome("result.internal_unchanged", _U, "todo.report", ("try_again",) + _R),
    "result.bt_off": Outcome("result.bt_off", _U, "todo.try_again", ("try_again",)),
    "result.bt_denied": Outcome("result.bt_denied", _U, "todo.try_again", ("try_again",)),
    "result.bt_missing": Outcome("result.bt_missing", _U, "todo.try_again", ("try_again",)),
    "result.scan_failed": Outcome("result.scan_failed", _U, "todo.try_again", ("try_again",)),
    "result.holding": Outcome("result.holding", "ok.holding", "todo.start_again", ("start_again",) + _R),
    "result.holding_r09": Outcome("result.holding", "ok.holding", "todo.after_restart", _R + _F),
    "result.refused_05": Outcome("result.refused_05", "ok.refused_05", "todo.report", _R + _F),
    "result.not_back": Outcome("result.not_back", "ok.restarting", "todo.look_again", ("look_again",) + _C + _F),
    "result.not_back_hour": Outcome("result.not_back_hour", "ok.not_back_hour", "todo.issue",
                                    ("look_again",) + _R + _F),
    "result.old": Outcome("result.old", "ok.old", "todo.later_report", ("try_again",) + _R),
    "result.unexpected": Outcome("result.unexpected", "ok.answers", "todo.unexpected", ("check_again",) + _R + _F),
    "result.check_stopped": Outcome("result.check_stopped", "ok.check_unknown", "todo.check_again",
                                    ("check_again",) + _C + _F),
    "result.check_bt": Outcome("result.check_stopped", "ok.check_unknown", "todo.bt_then_check",
                               ("check_again",) + _F),
}


@dataclass(frozen=True)
class Message:
    """A text id of TEXT and its fields as (name, value) pairs, sorted by name (msg does that): t(id, **dict(fields))."""
    id: str
    fields: tuple = ()


def msg(text_id, **fields):
    return Message(text_id, tuple(sorted(fields.items())))


def t(text_id, **fields):
    """The text for `text_id` with `fields` filled in (str.format). KeyError for an unknown id or a missing field:
    test_texts renders every id with its documented fields, so the window never shows a raw id."""
    return TEXT[text_id].format(**fields)


def key2(key):
    """"EE:01" from "EE01" (the last two address bytes, the most any screen shows). Anything else: "??:??"."""
    if isinstance(key, str) and re.fullmatch(r"[0-9A-F]{4}", key):
        return f"{key[:2]}:{key[2:]}"
    return "??:??"


def ring_label(model, key):
    """"R12, address ends in EE:01" from a model key ("r12") and a ring key ("EE01"); never more of the address."""
    name = model.upper() if model in MODEL_LABELS else "Ring"
    return t("ring.label", model=name, key2=key2(key))


def render(message):
    """A Message (id, fields) as text. A field value that is itself a "reason." text id (result.check_stopped's
    reason) is replaced by its text."""
    fields = {k: (TEXT[v] if isinstance(v, str) and v.startswith("reason.") and v in TEXT else v)
              for k, v in message.fields}
    return t(message.id, **fields)
