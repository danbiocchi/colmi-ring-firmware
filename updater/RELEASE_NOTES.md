<!--
Template for the release notes of Colmi Ring Updater. The release job replaces three placeholders in curly braces:
version (the tag without "updater-v"), commit (40 hex, GITHUB_SHA) and repo (OWNER/REPO, GITHUB_REPOSITORY). It
attaches the result to the draft release. The template holds no other curly braces.
Before publishing, the owner replaces every status cell marked as still to be filled in (the capital-letter marker
in the tables below) with the result of the real-ring tests of this draft (plan section 9). A draft whose tables
still show that marker must not be published. This comment never contains the marker itself.
-->

# Colmi Ring Updater {version}

Updates the firmware of a COLMI R09 or R12 smart ring, and goes back to the original COLMI firmware. Built from commit
`{commit}`.

Not made by or affiliated with COLMI. Not a medical device. There is no wired recovery for the R09: there is a small
risk that new firmware fails to start, and the ring cannot be repaired then. Read the
[guide](https://github.com/{repo}/blob/updater-v{version}/docs/updater.md) before you start.

These files contain no firmware. The program reads the original firmware from your own ring, proves it is COLMI's
published file, builds the new firmware on your computer, sends it and reads it back.

## New since 1.0.0

- An R12 with a custom name can be updated and restored. 1.0.0 took such a ring for an R09 and refused it.
- An R12 can get a ring name (1 to 19 characters), with r12h1 or r12g2, next to the greeting.
- A name may hold the ring's own model number, for example "Blue R12" on an R12.
- The program looks longer for your ring: up to a minute at the start, and up to 3 minutes before it reads the ring and
  before it sends. 1.0.0 gave up after 24 seconds, and a computer can miss a healthy ring for that long. Stop ends a
  search at once, except the one right before sending.
- A ring marked "Not mine" stays hidden when its signal is weak, and it no longer ends the search for yours.
- The check after the update keeps looking for 3 minutes when it hears your ring only in part, or another ring next to
  it.

The code that sends firmware to the ring (`tools/ringupdate.py`) has not changed since 1.0.0. The search for the ring
before it connects has.

## Which systems installed on a real ring

| System | Status for this release |
|---|---|
| Windows 11 x64 | TO BE FILLED IN BEFORE PUBLISHING (this version: an update of an R12 with a custom name, result and date). Version 1.0.0 did four installs on two real rings, 2026-12-21 and 2026-12-22: an R12 and an R09, each to the original firmware and back. Every byte matched |
| macOS, Apple chip | First on this system: not yet tested on a real ring |
| macOS, Intel | First on this system: not yet tested on a real ring |
| Linux x86_64 | First on this system: not yet tested on a real ring |

A ring is updated by the update code of the firmware it runs now, so the program updates a ring only if that
firmware is proven to take an update. This release updates every build it knows: r12g2 took an update on a real ring,
and 1.1 has byte for byte the update code of 1.0, which took updates on a real ring. Version 1.0.0
updated a real ring from each. An update of an R12 with a custom name is a release check for this version; it is not
published unless that passed.

| Firmware on the ring | Can this release update it? |
|---|---|
| R09 1.1, with or without a custom name | Yes. Tested on a real ring with version 1.0.0, 2026-12-22: from 1.1 with a custom name to the original firmware, every byte matched. 1.1 without a name has the same update code |
| R12 r12g2 with another greeting | Yes. Tested on a real ring with version 1.0.0, 2026-12-21: from r12g2 to the original firmware, every byte matched. A greeting changes only the text, not the update code |
| R12 r12h1 or r12g2 with a custom name | TO BE FILLED IN BEFORE PUBLISHING (real-ring test: an update from r12g2 with a custom name and greeting, result and date). A name changes only the text, not the update code |

On a system marked "first on this system", the program asks you to confirm that you understand it has not yet updated
a ring there. A problem on such a system can stop an update before or during the send; the ring then keeps its old
firmware. If the connection drops at the very last command, the program cannot know which firmware runs and checks the
ring. The firmware sent is the same on every system.

Not supported: Windows 10. R09 rings with the factory firmware 3.00.02 must update once with the official COLMI app
first.

## Before you start

- Ring on its charger, close to the computer, at least 20 % battery.
- Bluetooth off on your phone. Closing the ring app is not enough.
- Other smart rings away, or marked "Not mine" in the program.
- Computer plugged in (or battery at 30 % or more). Leave a laptop open, and do not press the sleep or power button
  until the program is finished. On Windows, no restart that Windows Update needs: the program refuses to start the
  update until you restart. Other pending restarts only show a warning.
- About 15 to 20 minutes for an R09 and about 25 minutes for an R12 on Windows. The program's own estimate is a little
  shorter.
- Leave the ring on its charger until the program says Done.

## Windows 11

File: `colmi-ring-updater-{version}-windows-x64.exe`. If a virus scanner blocks it, use
`colmi-ring-updater-{version}-windows-x64.zip`, unpack it and start `ColmiRingUpdater.exe` inside the folder.

The program is not signed yet. The first time:

1. If the browser says the file is not commonly downloaded, choose Keep. In Edge this is in the "..." menu of the
   download.
2. Double-click the file. On the blue "Windows protected your PC" screen, click **More info**, then **Run anyway**.
3. If Windows says **Smart App Control** blocked it, this build cannot run on that computer. There is no way around
   this for one program. Please do not turn Smart App Control off for this; wait for a signed build.

## macOS 11 or later

Files: `colmi-ring-updater-{version}-macos-arm64.dmg` for a Mac with an Apple chip, and
`colmi-ring-updater-{version}-macos-x86_64.dmg` for a Mac with an Intel processor (Apple menu, About This Mac).

The program is not notarized yet. The first time:

1. Open the `.dmg` and drag Colmi Ring Updater to Applications.
2. Double-click it in Applications. macOS says it cannot verify the program. Click **Done**, not Move to Trash.
3. Apple menu, System Settings, Privacy & Security. Scroll down to Security. Next to the line about Colmi Ring
   Updater, click **Open Anyway**, then enter your password or use Touch ID.
4. In the next dialog, click **Open Anyway** or **Open**. From now on it opens normally. On macOS 12 or earlier,
   steps 3 and 4 are in System Preferences, Security & Privacy, General.
5. Press **Find my ring** and click **Allow** when macOS asks about Bluetooth. If you clicked Don't Allow: System
   Settings, Privacy & Security, Bluetooth, turn Colmi Ring Updater on, then quit and reopen it.

## Linux x86_64

Files: `colmi-ring-updater-{version}-linux-x86_64.AppImage`, or `colmi-ring-updater-{version}-linux-x86_64.tar.gz`.
Needs systemd and BlueZ 5.62 or later (Ubuntu 22.04 or later, Debian 12 or later).

1. Right-click the AppImage, Properties, Permissions, and turn on **Allow executing file as program**. Or:
   `chmod +x colmi-ring-updater-{version}-linux-x86_64.AppImage`
2. Double-click it.
3. If it may not use Bluetooth: turn Bluetooth on in Settings. If that is not enough, add your user to the
   `bluetooth` group (`sudo usermod -aG bluetooth $USER`), then log out and in.

No FUSE on your system: use the `.tar.gz` (unpack it, run
`colmi-ring-updater-{version}-linux-x86_64/ColmiRingUpdater`), or run the AppImage with `APPIMAGE_EXTRACT_AND_RUN=1`;
the update step then runs from its own unpacked copy.

The program never asks to pair, but Linux itself will probably try to pair with the ring when the program connects.
You may see a pairing dialog from the system; this has not been tested on a real ring yet. Afterwards your phone may
no longer connect to the ring. If so, forget the ring in your phone's Bluetooth settings and connect it again from the
ring app.

## Check your download

Compare the file's sha256 with its line in `SHA256SUMS`:

```text
Windows (PowerShell):  Get-FileHash .\colmi-ring-updater-{version}-windows-x64.exe -Algorithm SHA256
macOS (Terminal):      shasum -a 256 colmi-ring-updater-{version}-macos-arm64.dmg
Linux (terminal):      sha256sum -c SHA256SUMS --ignore-missing
```

Check the build attestation (which repo, workflow and commit built the file) with the GitHub command-line tool:

```text
gh attestation verify colmi-ring-updater-{version}-windows-x64.exe --repo {repo}
```

Use the name of the file you downloaded. The program's About window shows version {version} and commit `{commit}`.

## Firmware this release builds

The program builds these on your computer from the original firmware it reads off your ring. Each must equal its
published sha256, or the program stops before anything is sent.

| Firmware | sha256 of the file |
|---|---|
| R09 Original COLMI 3.00.03 | `eb1641f23b2987a2f0ef8c4aaa1eafaac1098f3186cc9972bdc14a40f83d573d` |
| R09 h1, security fixes | `4d8cf7790aabb14ddcd4db1a4b994e119f190becdb436d47d0ff1da03154aada` |
| R09 1.0 (built on the way to 1.1, not offered) | `12e265b220c1a8adb86c6eccbd74d73ec51f92fe4d4c96e978aeb903a5c58ba1` |
| R09 1.1, honest data | `8d17482d3e3c58beabff2eaddde74ad98c6e4d7ef1fe893ae13e3622297a8f7f` |
| R12 Original COLMI 1.00.08 | `3223c2a33c9b313e53c03902ff72d9e80c21107076d5502ac09386392cf8fe28` |
| R12 r12h1, security fixes | `a9d505d7d56f57cedab2d68421ef1c4208a85f7b0294cbd6418b5f2c274144e2` |
| R12 r12g2, greeting HELLO | `645edac22c60ca365b636d02bf4571a3d08674a5459416d35a54761f862f1f57` |

A build with a custom ring name, or an r12g2 with another greeting, has its own sha256. The program builds it twice,
requires both builds to be identical, and checks that undoing the text gives back the published image above.

## What the program never does

It sends the ring only read requests (device information, battery, the firmware area) and the five update
commands. It never pairs, sets the clock, changes settings or restarts the ring by command. It never uses the
network: no update check, no upload. It never takes a firmware file from you or the internet. Report only opens the
issue page in your browser.
