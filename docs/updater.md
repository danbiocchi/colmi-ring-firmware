# Colmi Ring Updater

A program for Windows 11, macOS and Linux that updates the firmware of a COLMI R09 or R12 smart ring, and goes back to
the original COLMI firmware. You do not need Python, a stock file or any commands. You download one file from this
repo's [Releases page](../../../releases), start it and follow three screens.

If the Releases page does not list Colmi Ring Updater yet, it is not out yet. Until then there is only the
[Quick start](../README.md#quick-start), which needs Python, the command line and your own copy of COLMI's firmware file.

Not made by or affiliated with COLMI. Not a medical device.

Read [Should you install this?](../README.md#should-you-install-this) in the README first. The short version: there is
no wired recovery for the R09. There is a small risk that new firmware fails to start, and the ring cannot be repaired
then.

## Contents

- [What it does](#what-it-does)
- [What it never does](#what-it-never-does)
- [Which rings it works with](#which-rings-it-works-with)
- [What you need](#what-you-need)
- [Download and first start](#download-and-first-start)
- [Check your download](#check-your-download)
- [The three screens](#the-three-screens)
- [When something goes wrong](#when-something-goes-wrong)
- [If the update was cut off or the program closed](#if-the-update-was-cut-off-or-the-program-closed)
- [Go back to the original firmware](#go-back-to-the-original-firmware)
- [Your records and privacy](#your-records-and-privacy)
- [Honest limits](#honest-limits)
- [How a release is made](#how-a-release-is-made)

## What it does

1. It finds your ring over Bluetooth and shows its details: model, name, hardware, firmware and battery.
2. It reads the firmware that is on your ring now, all of it.
3. From that read it makes the Original COLMI firmware file on your computer. It undoes this project's changes if the
   ring runs one of its builds, and then checks that the result is byte for byte COLMI's published file (by its
   sha256, a 64-digit fingerprint of a file).
4. It builds the firmware you chose from that file, on your computer, and checks it against the published values.
5. It sends the new firmware to the ring.
6. It waits for the ring to restart, reads the firmware back and compares it with what it sent, byte for byte.

Only when that last comparison matches does it say "Done".

The download holds no firmware. Every image contains COLMI's code, so this project publishes the recipe, never the
images. The program follows the same rule: the original firmware comes from your own ring, every time.

## What it never does

- **It never sends your ring anything but read requests and the five update commands.** The reads are the ring's
  device information, its battery level and a read of the firmware area. The update uses the ring's five update
  commands, in their fixed order. It never asks to pair with the ring (Linux may try by itself, see
  [Linux](#linux)), never sets the clock, never changes settings, never sends the rename command, never restarts the
  ring by command and never syncs health data. A custom ring name is part of the firmware you choose.
- **It never uses the network.** No update check, no upload, no usage data. Nothing leaves your computer. The Report
  button only opens this repo's issue page in your browser; you decide what to paste there.
- **It never takes a firmware file from you or from the internet.** There is no file picker. It sends only what it
  built in this run from the firmware it read off your ring. New firmware arrives as a new release of the program.
- **It never repeats an update by itself.** Every retry is a click, and every install needs a new confirmation.
- **It never chooses between rings.** If more than one ring is nearby, you mark the others "Not mine".
- **It never shows or stores your ring's full Bluetooth address.** Screens and records show only the last two parts
  ("address ends in EE:01").

## Which rings it works with

| Ring | Hardware string | Firmware it can update | What you can install |
|---|---|---|---|
| R09 | `RT09CR2_V3.0` | COLMI 3.00.03, and this project's R09 builds (1.1 see below) | 1.1, honest data (recommended, with an optional ring name); h1, security fixes only; Original COLMI firmware 3.00.03 |
| R12 | `RT11CR_V1.0` | COLMI 1.00.08, and this project's R12 builds (r12g2 see below) | r12h1, security fixes (recommended); r12g2, security fixes and a greeting on a long press; both with an optional ring name; Original COLMI firmware 1.00.08 |

A ring updates itself with the update code of the firmware it runs now. The program updates a ring only if that
firmware is proven to take an update. r12g2 took one on a real ring, and so did 1.1 with a ring name
([install record](ring-install-record.md)). A greeting or ring name this program sets changes only that text, not the
update code.
Firmware this program does not know is never updated: Install stays greyed out, with "The program does not
recognise the firmware on this ring".

What the builds change is in the README: [What the patched firmware does](../README.md#what-the-patched-firmware-does).

The program shows the details of a ring that calls itself an R09, an R12 or "COLMI Ring 2". It installs nothing on:

- other hardware behind those names, such as the RT09_V3.1 board or the retail Ring 2;
- an R09 with the factory firmware 3.00.02. Update it once with the official COLMI app, then come back. The program
  cannot make the Original COLMI 3.00.03 file from a 3.00.02 ring;
- an R12 with COLMI firmware 1.00.09;
- a ring whose firmware it does not recognise, or whose firmware is not proven to take an update (every build this
  release knows is proven, as above).

For other COLMI models (R02, R06, R10, R11 and so on) it only says that the ring is not an R09 or an R12. It does not
connect to them.

**Ring name (R09 with 1.1; R12 with r12h1 or r12g2).** Plain letters, digits, spaces or common signs: 1 to 15 on an
R09, 1 to 19 on an R12 (there without a % sign). A name that looks like another ring is refused, in capitals or not:
the other model's number (R12 on an R09, R09 on an R12), COLMI R1, COLMI Ring, RING 2, or a factory name such as
R12_12AB. The ring's own number is fine, for example "Blue R12" on an R12. Leave the field empty for COLMI's usual name.
If your ring already has a custom name, type it again: an empty field removes it.

Version 1.0.0 of this program cannot update an R12 that has a custom name. It takes the ring for an R09, refuses it and
changes nothing. Use 1.1.0 or later for that ring.

**Greeting (R12, r12g2 only).** 1 to 16 characters that the ring's display can show. The default is HELLO. The program
tells you which characters it cannot show. The field starts with HELLO, also when your ring has another greeting.

## What you need

- A computer with Bluetooth: Windows 11, macOS 11 or later, or Linux with systemd and BlueZ 5.62 or later (Ubuntu 22.04
  or later, Debian 12 or later). Windows 10 is not supported.
- Your ring **on its charger**, close to the computer, with **at least 20 %** battery. The ring must report that it is
  charging.
- **Bluetooth off on your phone.** Closing the ring app is not enough: the phone can still hold the ring.
- Other smart rings and COLMI bands away from the computer, or marked "Not mine" in the program.
- Your computer **plugged in**, or its battery at 30 % or more. The program keeps the computer from falling asleep by
  itself. It cannot stop a closed lid or the sleep button: **leave a laptop open** and do not press the sleep or power
  button until the program is finished.
- On Windows, no restart that Windows Update needs to finish an update. If it needs one, restart first: the program
  refuses to start the update until then, and also when it cannot read whether a restart is needed. Any other pending
  restart (for example after installing a program, or on Linux when the system recommends one) only shows a warning:
  the update can go ahead, but do not restart until it has finished.
- Time: about 15 to 20 minutes for an R09 and about 25 minutes for an R12 on Windows. The program's own estimate is a
  little shorter. Most of it is the two full reads. The send itself takes about half a minute on an R09 and about 1.5
  minutes on an R12. Macs are expected to be slower.

## Download and first start

Download only from this repo's [Releases page](../../../releases). Pick the file for your system:

| System | File |
|---|---|
| Windows 11 | `colmi-ring-updater-<version>-windows-x64.exe` (one file). If a virus scanner blocks it, use `...-windows-x64.zip` instead |
| Mac with an Apple chip (M1 and later) | `colmi-ring-updater-<version>-macos-arm64.dmg` |
| Mac with an Intel processor | `colmi-ring-updater-<version>-macos-x86_64.dmg` |
| Linux | `colmi-ring-updater-<version>-linux-x86_64.AppImage`, or `...-linux-x86_64.tar.gz` |

The program is not signed yet, so each system warns the first time. The steps below are the same as in each release's
notes.

### Windows

1. Download the `.exe`. If the browser says the file is not commonly downloaded, choose Keep. The wording differs by
   browser; in Edge it is in the "..." menu of the download.
2. Double-click it. On the blue "Windows protected your PC" screen, click **More info**, then **Run anyway**.
3. If Windows says **Smart App Control** blocked the program, it cannot run on that computer until it is signed. There
   is no way around this for one program. Do not turn Smart App Control off for this.
4. If your virus scanner removes the `.exe`, download the `.zip`, unpack it and start `ColmiRingUpdater.exe` inside
   the unpacked folder.

Windows does not ask for Bluetooth permission. Bluetooth must be on.

### macOS

1. Check your Mac: Apple menu, About This Mac. "Chip: Apple M..." needs the `macos-arm64` file. "Processor: Intel"
   needs the `macos-x86_64` file.
2. Open the `.dmg` and drag Colmi Ring Updater to Applications.
3. Open Applications and double-click the program. macOS says it cannot verify it. Click **Done**, not Move to Trash.
4. Open Apple menu, System Settings, Privacy & Security. Scroll down to Security. Next to the line about Colmi Ring
   Updater, click **Open Anyway**, then enter your password or use Touch ID.
5. In the next dialog, click **Open Anyway** or **Open**. From now on the program opens normally. On macOS 12 or
   earlier, steps 4 and 5 are in System Preferences, Security & Privacy, General.
6. Press **Find my ring**. macOS asks whether the program may use Bluetooth. Click **Allow**. If you clicked Don't
   Allow: System Settings, Privacy & Security, Bluetooth, turn Colmi Ring Updater on, then quit and reopen it.

The program is built so that macOS asks about Bluetooth when you press Find my ring, not during an update. This has
not been tried on a real Mac yet.

### Linux

1. Download the `.AppImage`.
2. Right-click it, Properties, Permissions, and turn on **Allow executing file as program**. Or in a terminal:
   `chmod +x colmi-ring-updater-<version>-linux-x86_64.AppImage`.
3. Double-click it.
4. If the program says it may not use Bluetooth: turn Bluetooth on in Settings. If it still does not work, your user
   must be in the `bluetooth` group (`sudo usermod -aG bluetooth $USER`), then log out and in.

**Without FUSE.** An AppImage normally needs FUSE. Where it is missing (some containers and minimal systems), it can
run unpacked: `APPIMAGE_EXTRACT_AND_RUN=1 ./colmi-ring-updater-<version>-linux-x86_64.AppImage`. In that mode the
update step runs from its own unpacked copy in a new folder under `/tmp`, so closing the window cannot remove files
it needs; that folder's contents are deleted when the update step ends, and an empty folder named
`colmi-ring-updater-child-...` stays until the next restart. If that folder cannot be made, the update does not
start. The `.tar.gz` needs no FUSE at all: unpack it and run
`colmi-ring-updater-<version>-linux-x86_64/ColmiRingUpdater`.

**Pairing on Linux.** The program never asks to pair. Linux itself will probably try to pair with the ring when the
program connects, because the ring offers an input-device service. You may see a pairing dialog from the system. This
has not been tested on a real ring yet. If the program stops after such a dialog, its result panel says whether
anything was changed. Afterwards your phone may no longer connect to the ring. If so, forget the ring in your phone's
Bluetooth settings and connect it again from the ring app.

## Check your download

Each release has a `SHA256SUMS` file and a build attestation (a signed record of which repo, workflow and commit
built each file). Checking is optional, and it shows that the file you have is the one the release built.

Compare the file's sha256 with its line in `SHA256SUMS`:

```text
Windows (PowerShell):  Get-FileHash .\colmi-ring-updater-<version>-windows-x64.exe -Algorithm SHA256
macOS (Terminal):      shasum -a 256 colmi-ring-updater-<version>-macos-arm64.dmg
Linux (terminal):      sha256sum -c SHA256SUMS --ignore-missing
```

With the GitHub command-line tool `gh`, on any system:

```text
gh attestation verify colmi-ring-updater-<version>-windows-x64.exe --repo <owner>/colmi-ring-firmware
```

`<owner>/colmi-ring-firmware` is this repo, as in its web address. The About window shows the program's version and
git commit, the same values the attestation records.

## The three screens

The pictures show a made-up ring on Windows 11. The program looks a little different on macOS and Linux.

### Screen 1: Find your ring

<img src="img/updater/1-find.png" width="600" alt="The first screen of Colmi Ring Updater. Before you start: put your ring on its charger, close to this computer; turn off Bluetooth on your phone; take other smart rings and COLMI bands away, or mark them Not mine. Button: Find my ring.">

The window lists three things to do first: put the ring on its charger close to the computer, turn off Bluetooth on
your phone, take other rings away or mark them "Not mine". Then press **Find my ring**. The program listens for 12
seconds at a time until it hears your ring, for up to a minute. **Stop** ends the search.

- One ring found: Screen 2 opens.
- Several ring-like devices: a list with name, model, the end of the address and the signal. Press **Not mine** on
  every device that is not yours, then **Look again**. The program never picks one by itself. Hidden devices are listed
  under About, Hidden rings, where you can show them again.
- Nothing found, or a Bluetooth problem: a short message says what to do, and you try again.
- If an earlier update on a ring was not checked yet, a yellow line says so and the main button becomes **Check my
  ring**. **Find my ring** is then a second button, for another ring only.

### Screen 2: Your ring

This screen only reads. It takes about 15 seconds.

<img src="img/updater/2-your-ring.png" width="600" alt="The Your ring screen. Model R09, hardware RT09CR2_V3.0 (supported), firmware Original COLMI 3.00.03, battery 84 %, charging. What do you want to install: 1.1, honest data (recommended), with an optional ring name; h1, security fixes only; and the original COLMI firmware 3.00.03, greyed out because the ring already runs it. About 13 minutes. Buttons: Install, Copy details, Back.">

The Firmware line names what runs now, for example Original COLMI, h1, 1.0, 1.1, 1.1 with a custom name, r12h1,
r12g2 with a custom name or greeting, or "not recognised".

To change only the ring name or the greeting, pick the same firmware again and type the new text. This is a full update
like any other. If the ring already has exactly that text, nothing is sent.

If **Install** is greyed out, one sentence under it says why. The reasons are in
[Install is greyed out](#install-is-greyed-out).

### The confirm window

**Install** opens one confirm window. It is the only approval for the whole update.

<img src="img/updater/3-confirm.png" width="600" alt="The confirm screen: Install 1.1, honest data on your R09? The program checked that the ring is charging, the computer is plugged in and will not fall asleep by itself, and no restart is needed. You tick that Bluetooth is off on your phone and that you understand the risk. It says there is a small risk that new firmware fails to start and that the ring cannot be repaired then.">

- **Checked by the program:** your ring is charging, this computer is plugged in (or its battery level), the computer
  will not fall asleep by itself, no restart is needed to finish an update. A pending restart that does not block shows
  a warning instead.
- **Please confirm:** Bluetooth is off on my phone. On a Mac or Linux there is one more tick: "I understand this
  program has not yet updated a ring on this system". If the ring's charging state cannot be read, or a full ring
  reports "not charging", a tick "My ring is on its charger" takes the place of the charging check.
- **What happens:** 1. read the firmware on your ring, 2. build the new firmware on this computer (about 1 minute),
  3. send it (about 2 minutes), 4. wait for the ring to restart, 5. read it back and compare. In our tests the first
  read took about 10 minutes on both rings, also on the R09, where the window says about 5. The read-back took about 4
  minutes on the R09 and 8 to 10 minutes on the R12.
- Steps 1 and 2 change nothing. A problem there stops before anything is sent. A problem in step 3 leaves your ring on
  its old firmware, unless it comes at the very last command: then the program cannot know, and it checks the ring.
  There is a small risk that new firmware fails to start; the ring cannot be repaired then.

Tick "I understand and want to update this ring" and press **Install**. If something blocks the start, the button is
replaced by the fix, for example "Plug in your computer" or "Put the ring on its charger".

### Screen 3: Updating

<img src="img/updater/4-updating.png" width="600" alt="The Updating your R09 screen with five steps: read the firmware on your ring (done), build the new firmware (done), send it (running, 54 of 136), wait for the ring to restart, read it back and compare.">

Five steps with ticks, a bar and the time left ("Reading 812 of 2,478", "Sending 54 of 136").

- Steps 1, 3 and 5 begin with a search for your ring: "Looking for your ring (24 s)". It ends as soon as the program
  hears your ring, usually after 12 seconds, and takes up to 3 minutes.
- **Stop** is there in steps 1, 2 and 5. Those steps change nothing on the ring.
- Step 3 (send) has no Stop, also not while it still looks for the ring, and the window refuses to close: "The update
  is being sent and will finish in a few minutes. Please wait." If the program is ended anyway, the sending part
  finishes by itself.
- In steps 4 and 5 you may close the window. The next time you start the program, check that ring first: press
  **Check my ring**. If that button is not there, press **Find my ring**, then **Check again**.

### The result

<img src="img/updater/5-done.png" width="600" alt="The result screen: Done. Your ring now runs 1.1, honest data. We read it back and every byte matches. You can turn your phone's Bluetooth back on.">

Success reads, for example: "Done. Your ring now runs 1.1, honest data. We read it back and every byte matches. You can
turn your phone's Bluetooth back on." Only this message ever says "Done".

Every problem uses the same three lines: **What happened**, **Is my ring OK?**, **What to do**. The next section lists
them.

## When something goes wrong

### Messages on Screen 1

While it finds your ring and reads its details, the program only reads. None of these change your ring.

| Message | What to do |
|---|---|
| No ring found | Put the ring on its charger, close to the computer. Turn off Bluetooth on your phone: a ring that is connected to anything cannot be found. If you just closed the ring app or ran an update, wait two minutes. Try again. |
| More than one ring nearby | Mark every ring that is not yours as Not mine, then press Look again. A device that cannot be hidden must be taken away. |
| Two devices use the same name | Take the other ring away, then try again. Marking it Not mine does not help here. |
| The ring nearby is not an R09 or an R12 | The program does not support that ring. If yours is an R09 or an R12, put it on its charger, close to the computer, and take the other one away. |
| Its name and its Bluetooth address do not agree | The program cannot tell which ring this is. Take other rings away and try again. If it stays, copy the details and report it. |
| Bluetooth is off or not ready on this computer | Turn Bluetooth on, then try again. |
| This program is not allowed to use Bluetooth | Windows: Settings, Bluetooth and devices. macOS: System Settings, Privacy & Security, Bluetooth, turn on Colmi Ring Updater, then quit and reopen it. Linux: see [Linux](#linux). |
| No Bluetooth adapter that can scan for rings | This computer cannot be used. Another computer or Bluetooth adapter may work. |
| The scan for rings did not work | Try again. |
| Could not connect to the ring | Usually a phone is still connected to it. Turn off Bluetooth on your phone, wait 30 seconds, then try again. |
| Could not read the ring's details | Keep the ring close to the computer and try again. |
| Something went wrong inside the program | Copy the details and report it. |

### Install is greyed out

| Reason shown | What it means |
|---|---|
| This ring reports hardware ... | Not an R09 with `RT09CR2_V3.0` or an R12 with `RT11CR_V1.0`. The program does not update it. |
| This R09 has the older factory firmware 3.00.02 | Update it once with the official COLMI app, then come back. |
| This ring runs COLMI firmware ..., which this program does not update | For example an R12 with 1.00.09. Details only. |
| This ring runs firmware ..., which this program does not know | Details only. |
| This ring's Bluetooth services are not as expected | Details only. |
| The program does not recognise the firmware on this ring | It updates only the original COLMI firmware or one of this project's builds. |
| The firmware on this ring has not yet been proven to take an update | The program never sends an update through update code that is not proven. Every build this release knows is proven, so this should not appear; if it does, copy the details and report it. |
| Put the ring on its charger | The ring does not report charging. Put it on its charger, then press Back and Find my ring again. |
| The ring's battery is below 20 % | Leave it on its charger for a while, then press Back and Find my ring again. |
| Your ring already runs this firmware | Choose another one, type another ring name or greeting, or there is nothing to do. |
| An earlier update on this ring was not checked yet | Press Check again first. |
| At the last check this ring ran firmware the program did not expect | No installs until a check finds the old or the new firmware. |
| This copy of the program is damaged or incomplete | Download it again from the Releases page. Ring details still work. |

### Before the update starts

The confirm window replaces the Install button with the fix:

- **Plug in your computer.** It is on battery below 30 %.
- **Put the ring on its charger.**
- **Restart your computer first.** Windows Update needs a restart to finish, or the program cannot tell whether it
  does. A restart during an update once cut an install short. Any other pending restart does not block the update:
  the confirm window warns about it instead, and you must not restart until the update has finished.
- **This computer cannot be kept awake.** Close programs that control sleep, then try again.

### The result panel

| What happened | Is my ring OK? | What to do |
|---|---|---|
| You stopped the update before anything was sent | Yes. Nothing was changed. | Try again when you are ready. |
| The connection dropped while reading the ring | Yes. Nothing was changed. | Keep the ring close to the computer, then try again. |
| Could not connect to the ring | Yes. Nothing was changed. | Turn off Bluetooth on your phone, wait 30 seconds, then try again. |
| Your ring was not found again, more than one ring is nearby, or two devices use the same name | Yes. Nothing was changed. | Keep it on its charger and close, with Bluetooth off on your phone. Take other rings away. Try again. |
| The program could not tell which ring this is | Yes. Nothing was changed. | Copy the details and report it. |
| Bluetooth is off, not allowed or missing, or the scan did not work | Yes. Nothing was changed. | See [Messages on Screen 1](#messages-on-screen-1), then try again. |
| The ring or its firmware is not the same as on the previous screen | Yes. Nothing was changed. | Start again from Find my ring. |
| The program does not recognise the firmware, or it has not yet been proven to take an update | Yes. Nothing was changed. | A later release may support it. Copy the details and report it if you think it should. |
| The firmware name the ring reports does not match the firmware it holds | Yes. Nothing was changed. | Copy the details and report it. |
| The ring is not charging, or its battery is below 20 % | Yes. Nothing was changed. | Leave it on its charger for a while, then try again. |
| The program could not make an exact copy of your ring's original firmware | Yes. Nothing was changed. | Copy the details and report it. |
| Your ring already runs this firmware | Yes. Nothing was changed. | Nothing to do. |
| A safety check failed while preparing the firmware, or the prepared firmware did not pass its last check | Yes. Nothing was changed. | Copy the details and report it. |
| The name or greeting cannot be used | Yes. Nothing was changed. | Choose another one, then try again. |
| This computer's Bluetooth connection is too small to carry the update safely | Yes. Nothing was changed. | Another computer or Bluetooth adapter may work. |
| Windows Update needs a restart (or the program cannot tell whether it does), or the computer is on battery below 30 % | Yes. Nothing was changed. | Restart or plug in the computer, then try again. |
| This computer could not be kept awake for the update | Yes. Nothing was changed. | Copy the details and report it. You can try again. |
| More than 20 minutes passed since your ring was read | Yes. Nothing was changed. | Start again from Find my ring. The update must start soon after the read, so the read still describes the ring. |
| The program could not save its progress file | Yes. Nothing was changed. | Check that the computer has free disk space, then try again. |
| An earlier update is still being finished | Yes. Nothing was changed. | Wait a minute, then try again. |
| The update stopped before anything was sent | Yes. Nothing was changed. | Try again. |
| The update stopped while sending | Yes. It still runs its old firmware and works normally. It holds an unfinished update until it restarts. | R12: press **Start again** (you confirm again). R09: it can be updated again after it has restarted by itself. |
| Your ring is holding an unfinished update from another program | Yes. It still runs its old firmware and works normally. | It can be updated again after it has restarted by itself. |
| The ring refused the last step | Yes. It keeps its old firmware. | Copy the details and report it. |
| Your ring has not come back after the restart yet | It is restarting, or a phone holds it. | The program looks for 3 minutes by itself. Then leave the ring on its charger, keep Bluetooth off on your phone, wait a few minutes and press **Look again**. |
| Your ring has not come back. It may not be starting up | Not known. It has not answered for an hour. | Open an issue and attach the details. You can keep pressing Look again. |
| The check found the old firmware | Yes. Nothing changed. | Try again later. Copy the details and report it. |
| The check found firmware the program did not expect | It answers, so it starts up. | Do not install anything else on this ring for now. Copy the details and report it. Check again may find the old or the new firmware later. |
| Could not finish checking | Not known yet. The check only reads, so you can repeat it safely. | Press **Check again**. If Bluetooth was off, turn it on first. |
| Something went wrong inside the program | Yes. Nothing was changed. | Copy the details and report it. |

The program never calls a ring "broken". After the restart it waits and looks; it asks you to report only after an
hour without an answer.

**Copy details** puts a short text on the clipboard. **Report** opens this repo's GitHub issue page in your browser.
Paste the details there yourself. The program sends nothing.

## If the update was cut off or the program closed

The program keeps a small progress note for each ring on your computer. It writes the note before it contacts the ring
and before each important step of the send. When it starts again, it reads these notes:

- **The last step may have been sent.** Press **Check my ring**. The program does not offer Install on that ring until
  a check has found the old or the new firmware. Other rings are not affected: **Find my ring** is for them. If the
  ring never comes back, the yellow line stays.
- **The update stopped while sending.** The ring still runs its old firmware and works normally. It holds the
  unfinished update until it restarts. On an R12, find the ring and press **Start again**: the same firmware is
  selected, and the whole update runs again from the read, with a new confirm. Look at the greeting first: after
  **Back**, or after the program was closed, the field shows HELLO again and you type your own once more. The program
  does not store it. On an R09 this is not offered yet; the ring can be updated again after it has restarted by
  itself, and nobody knows yet when that happens.
- **The last check found unexpected firmware.** No installs on that ring until a check finds the old or the new
  firmware.

Why an interrupted send does not damage the ring: the ring checks every piece it receives, and its start-up code checks
the whole new image before it switches to it. A failed check keeps the old firmware. The program never sends a restart
command.

## Go back to the original firmware

On Screen 2, choose **Original COLMI firmware 3.00.03** (R09) or **Original COLMI firmware 1.00.08** (R12), then
Install.

The program reads your ring's firmware and undoes this project's changes layer by layer, newest first. It stops unless
the result is byte for byte COLMI's published file:

```text
eb1641f23b2987a2f0ef8c4aaa1eafaac1098f3186cc9972bdc14a40f83d573d  R09, RT09CR2_3.00.03_260929.bin
3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28  R12, RT11CR_1.00.08_250514.bin
```

If it cannot prove that, it says "The program could not make an exact copy of your ring's original firmware" and
changes nothing. It never uses a COLMI file from the internet or from you, and it keeps no copy between runs.

The undo was proven offline on saved reads of real rings (stock, h1, 1.0, named 1.0, named 1.1 on the R09; r12h1,
r12g2 and older builds on the R12): every one came back to the published file. Each release's notes say which restores
this program itself has done on a real ring.

## Your records and privacy

The program keeps its notes in one folder in your user profile. On macOS and Linux only your user can read it; on
Windows it has the same access rules as the rest of your profile.

| System | Folder |
|---|---|
| Windows | `%LOCALAPPDATA%\ColmiRingUpdater` |
| macOS | `~/Library/Application Support/ColmiRingUpdater` |
| Linux | `$XDG_STATE_HOME/colmi-ring-updater`, or `~/.local/state/colmi-ring-updater` |

- **What is there.** Settings, one progress note per ring, and a short record of each run. The settings hold the
  hidden "Not mine" devices (stored as salted fingerprints, not addresses) and the custom ring names this program
  installed, so that it can find a renamed ring again. The records hold versions, system, model, firmware strings,
  build names, battery, signal strength, steps, timings, how many scans a search took, how many Bluetooth devices it
  heard (only the number) and sha256 values. A sha256 is a fingerprint of a firmware file, not the file.
- **What is never there.** A full Bluetooth address, a greeting text, health data or a firmware copy. A ring is known
  by the last two parts of its address only. Records show a custom ring name only as "custom name, 9 characters".
- **Firmware during a run.** The read of your ring, the rebuilt original file and the new firmware exist only in a
  work folder inside that folder. It is deleted at the end of the run and again at the next start. It is never
  uploaded and never part of a report.
- **Copy details** gives versions, system, model, firmware strings, build names, battery, the step reached, the
  outcome, sha256 prefixes, timings and the Bluetooth packet size. A custom name shows as "custom name, 9 characters".
- **About** has **Open the records folder** and **Delete my records**. Deleting removes the run records and the
  progress notes. It keeps any note about an unfinished or unchecked update, because that note protects your ring.
  It also keeps the settings (hidden devices and ring names). To remove everything, first make sure no update is
  unfinished or unchecked, then quit the program and delete the folder.

## Honest limits

- **Mac and Linux installs are untested on a real ring.** There was no Mac or Linux machine for testing, and the
  build servers have no Bluetooth. They prove the program builds, starts and passes every test with a simulated ring
  on each system. They cannot prove scanning, pairing, the reconnect after the restart or the speed. Firmware from
  this project has been installed on real rings only from Windows 11. Each release's notes list which systems that
  release installed on a real ring.
- **Why that is not an extra brick risk.** The firmware sent is the same published image on every system. A
  system-specific problem can stop the program before it sends, or stop a send part-way, which leaves the old
  firmware running. It cannot make a damaged image start. The brick risk is the image itself, and that is the same as
  on Windows.
- **Windows 10 is not supported.** The Bluetooth library the program uses supports Windows 11 only.
- **Factory 3.00.02 R09s** must update once with the official COLMI app first.
- **Start again after a cut-off R09 update** is not offered yet. The R09 can be updated again after it has restarted
  by itself.
- **Not signed yet.** Windows shows a SmartScreen warning, and PCs with Smart App Control on cannot run it. macOS needs
  the Open Anyway steps.
- **Screen readers** do not work with the program's window yet.
- **English only.**
- **Intel Mac builds** end when GitHub retires its Intel Mac build machines (announced for autumn 2027).
- **The program does not check for updates.** Look at the Releases page for new versions.

## How a release is made

For maintainers. Pushing a tag `updater-v<version>` runs the tests on Windows, macOS and Linux, builds the files on
each system, runs a self-test of each built program (no Bluetooth), checks that no file contains a firmware image,
writes `SHA256SUMS` and the build attestation, and makes a **draft** release with the notes from
[updater/RELEASE_NOTES.md](../updater/RELEASE_NOTES.md). Then it deletes the run's own copies of the files, so only the
draft holds them. Nothing is published automatically. The owner tests the
draft's Windows file on real rings, fills in the status table of the notes, and publishes. Immutable releases are a
repository setting the owner turns on; with it, `gh release verify-asset` also works on each file.
