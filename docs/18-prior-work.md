# 18. Prior work

**In plain words.** Other people have already run modified firmware on several Colmi rings, so this project is not
the first to do that. As of December 2026, nobody else has shown in public a modified firmware running on a Colmi
R09. This project has run its own images on one (section 2.1). This chapter lists the outside projects these docs
cite, who ran what on which ring, the rings that were reported bricked and why, and the security reports that
overlap with this project. It rests on public pages, and some places could not be searched, so an unpublished or
unindexed R09 attempt cannot be ruled out.

- **Scope:** other people's work on Colmi rings and on the Realtek RTL8762 chips. For each project: what it
  achieved, what this project used from it, and the evidence behind any "first" claim.
- **Date:** everything here was checked in **December 2026**, unless a row says otherwise. Projects change, so
  re-check a row before you rely on it. Section 8 says how.
- **Status:** research only. Nobody was contacted. Nothing was downloaded from these projects: no firmware, no apps,
  no vendor pages. Only public pages were read.

Terms used here:
- **OTA**: an over-the-air firmware update, sent to the ring over Bluetooth (BLE, Bluetooth Low Energy).
- **CFW**: custom firmware.
- **`not_ready`**: a flag in the image header. Vendor images ship with it set, and the ring clears it only after its
  own image check passes ([doc 13 §1.2](13-verification.md)).
- **DE5B**: the ring's bulk-data Bluetooth channel, which also receives OTA images.
- **SWD**: the chip's debug port.
- **CVE**: a public ID for a reported security flaw.

## 0. Short answer

- **Modified firmware on Colmi rings is not new.** People have run modified images on BlueX RF03 R02 rings since
  July 2024. On Realtek rings they have done it since May 2026. The order: first the R02 (RT02R and RT02CR), then
  R02 rings with RY02 boards, the R12, the R10, the Ring 2 and the R11C. See section 3.
- **On the R09 (RT09CR2 branch), nobody has publicly shown it.** Two independent searches ran, and a skeptic
  opened every link. They found only questions, a plan that was never followed up, and one unsupported "CFW
  confirmed" table. One project, circa-health, says plainly that no custom firmware exists for the R09. See
  section 2.
- **So "never been done before" is true only in a narrow sense.** It is true of this ring. As far as public
  records show, it is also true of the R09 model and its RT09CR2 firmware branch. It is not true of Colmi rings in
  general, or of the RTL8762 chip family.
- **Security.** No public report describes a memory-safety bug in the Colmi OTA receive path. This project found
  and fixed one: the DE5B overflow ([16](16-security.md), [17](17-hardening.md)). The only CVE for a QRing ring,
  CVE-2026-89034, is a missing-authentication flaw on a different ring. See section 4.
- **This rests on absence of evidence.** GitHub code search needs a sign-in, and Reddit, Discord and Telegram
  could not be searched fully. An unpublished or unindexed R09 attempt cannot be ruled out.

## 1. Outside projects the docs cite

These are the outside projects named anywhere in the project's docs. In the "Last checked" column:
- **re-checked** means the December 2026 research opened the project's pages;
- **cited only** means nobody has re-read the project since the doc that cites it was written.

### 1.1 Firmware, image format and SDK

| Project | Rings / chip | What they achieved | What we used | Last checked |
|---|---|---|---|---|
| [languel/forgering](https://github.com/languel/forgering) | R02, R10 (RTL8762E family; R10 = RY03CR) | Re-hashed R10 image booted on 2026-11-15 and reported its own version tag; the rate was not measured | Digest ranges and coverage, as a cross-check of our own header-digest result | re-checked |
| [Nosh118/colmi-ring-tools](https://github.com/Nosh118/colmi-ring-tools) | R02 RT02R / RT02CR (RTL8762ESF) | First Realtek Colmi mod: about 50 Hz low-latency image and a Web Bluetooth flasher (2026-05-21); others confirmed it | Image build steps (payload SHA-256 refreshed, `not_ready` cleared, outer sum), OTA framing, the DE5B timer note | re-checked |
| [gdwrd/circa-health](https://github.com/gdwrd/circa-health) | R02 RY02_V3.0 (Realtek) | Patched RY02_3.00.33_circaA ran after `not_ready` was pre-cleared: 942 samples in 40 s, none lost. States that no custom firmware exists for the R09 | R02 Realtek flash dump layout | re-checked |
| [atc1441/ATC_RF03_Ring](https://github.com/atc1441/ATC_RF03_Ring) | R02 / R06 (BlueX RF03); its issues also cover Realtek R02s, the R09 and the R12 | Custom firmware for BlueX rings since 2024; FasterRawValuesMOD (2024-07) | Raw-rate issues #24, #40, #42, #43; the issue tracker is the main public forum | re-checked |
| [aimindseye/colmi-r02-firmware](https://github.com/aimindseye/colmi-r02-firmware) | R02 RY02_3.00.38 (Realtek) | One-byte timer patch completed OTA, but the ring still streamed at 1 Hz; work halted at offline analysis | Background for the audit's image-format notes | re-checked |
| [atc1441/ATC_RTL_BLE_OEPL](https://github.com/atc1441/ATC_RTL_BLE_OEPL) | RTL8762E e-paper tags (directory `ATC_RTL_BLE_OEPL_8762ESL`) | Public RTL8762E SDK pieces and a serial loader | `patch_header_check.h`, `system_rtl876x.c`, GCC Makefile, `prepend_header` usage, `rtl8762_loader.py` (ROM download mode) | mentioned in research; files cited only |
| [GeFengthe/RTL8762](https://github.com/GeFengthe/RTL8762) | RTL8762C SDK mirror | SDK source | `silent_dfu_flash.c`: SHA-256 check re-implementation | cited only |
| [dj140/RTL8762D](https://github.com/dj140/RTL8762D) | RTL8762D SDK | SDK source | `dfu_flash.c` | cited only |
| [realmcu/HoneyDesigner](https://github.com/realmcu/HoneyDesigner) | Realtek tools | Realtek's CRC tool | `crc.py` (leaves out the 12-byte control header and the header signature) | cited only |

Realtek's own manuals (RTL8762E SDK User Guide §9.2, RTL8762C OTA User Manual, RTL87x2x Quick Start Guide) are
cited from realmcu.com. They are documents, not projects, so they are not in the table.

### 1.2 Protocol, apps and hardware notes

| Project | What it is | What we used | Last checked |
|---|---|---|---|
| [Gadgetbridge](https://codeberg.org/Freeyourgadget/Gadgetbridge) ([device page](https://gadgetbridge.org/gadgets/rings/yawell/)) | Open-source Android companion with Yawell/Colmi ring support | Command table, history format, connect order; issues #4491, #4711, #4881, #6408, #7301, pull 5241 | re-checked |
| [tahnok/colmi_r02_client](https://github.com/tahnok/colmi_r02_client) | Python client and protocol notes | Protocol details; issue #32 (R09 firmware strings) | re-checked |
| [Puxtril/colmi-docs](https://github.com/Puxtril/colmi-docs) ([site](https://colmi.puxtril.com/)) | Protocol notes | Protocol cross-checks | re-checked |
| [edgeimpulse/example-data-collection-colmi-r02](https://github.com/edgeimpulse/example-data-collection-colmi-r02) | Raw-data logger | Raw stream handling | re-checked |
| [mk590901/colmi-r09-r12](https://github.com/mk590901/colmi-r09-r12) | Client tested on the R09 and R12 | R09/R12 behaviour | re-checked |
| [stansz/smart-ring](https://github.com/stansz/smart-ring) | R09 behaviour notes | R09 behaviour. Its "CFW confirmed" claim is **not** supported (section 2.2) | re-checked |
| [JakobLeander/colmi-ring](https://github.com/JakobLeander/colmi-ring) | R12 client | R12 notes | re-checked |
| [Snoarlax/colmi-r12-hacking](https://github.com/Snoarlax/colmi-r12-hacking) | R12 hardware notes and OTA lookup | R12 hardware notes | re-checked |
| [luki34567780/colmi_r11cr_reverse_engineering](https://github.com/luki34567780/colmi_r11cr_reverse_engineering) | Decompiled vendor SDK and protocol doc (R12 RT11CR) | Protocol background. Its chip name (RTL8762C) conflicts with other sources (RTL8762E/ESF) | re-checked |
| [DavidWAbrahams/ha-colmi-ble](https://github.com/DavidWAbrahams/ha-colmi-ble) | Home Assistant integration (R09 support added Nov 2026) | Integration behaviour | re-checked |
| [andreykats/nap-time-ios](https://github.com/andreykats/nap-time-ios) | iOS app | Its per-beat claim (noted, not adopted) | re-checked |
| [foureight84/PulseLoopAndroid](https://github.com/foureight84/PulseLoopAndroid) | Android app | Pull 15: R09 heart-rate settings and the pairing bit | re-checked |
| [CristianPale/ringlife](https://github.com/CristianPale/ringlife) | Self-hosted R09 dashboard on the same `RT09CR2_3.00.03` firmware | Its report that the short write `16 02 01 05` arms 5-minute heart rate (not yet tried here) | re-checked |

Doc 01 also cites non-project sources: the Colmi product pages, an archived colmi.com R12 page, a manual
aggregator, FCC ID pages and a FitMesh blog post. They are listed in doc 01 of the project (not published) and were
not re-checked.

## 2. Custom firmware on the R09 (RT09CR2)

### 2.1 Verdict

As of December 2026, there is no public report of anyone running a modified firmware image on a Colmi R09. This
holds for both R09 branches:
- the older RT09_V3.1 / RT09_3.10.x;
- the newer RT09CR2_V3.0 / RT09CR2_3.00.03, which this ring runs.

Every R09 item found is a plan, a request, a negative statement or an unsupported claim. None of them shows or
measures a modified image.

This project's own result, in order:
1. Test images were installed on an R09.
2. The u1 security image was installed.
3. Vendor firmware was restored from u1, and u1 was reinstalled.

Each install was read back and compared. Later the h1 hardening image ([doc 17](17-hardening.md)) and the 1.0
firmware ([doc 20](20-r09-1.0-changes.md)) followed.

### 2.2 What exists for the R09

| Date | Who / where | What it is | Strength |
|---|---|---|---|
| 2025-05-09, bumped 2026-08-11 | podriscoll, DaryeDev: [ATC_RF03_Ring #33](https://github.com/atc1441/ATC_RF03_Ring/issues/33) | Asks whether the R09 is supported and wants the faster-raw-values mod on one. No flash reported | request |
| 2025-10-10 | dakhnod: [Gadgetbridge PR #3896 comment](https://codeberg.org/Freeyourgadget/Gadgetbridge/pulls/3896#issuecomment-7662130) | Asks for an R09/R10/R11/R12 OTA package. One researcher called this an "anonymous commenter"; the skeptic found the named account | question |
| 2025-12-19 | jamesgasek: [ATC_RF03_Ring PR #36](https://github.com/atc1441/ATC_RF03_Ring/pull/36) | Adds `R09_F307` to the known BLE names with "It's compatible". No flash log, image or measurement. Unmerged | unsupported claim |
| 2026-05-26 | QuantumKuba, same PR | On RT09_3.10.21_251107: "will give it a go". No follow-up. The ATC images are for BlueX RF03 and fail the CRC on Realtek rings ([ATC #30](https://github.com/atc1441/ATC_RF03_Ring/issues/30)) | plan |
| 2026-07-03 to 09-17 | [stansz/smart-ring RESEARCH.md](https://github.com/stansz/smart-ring/blob/main/docs/RESEARCH.md) | Table says R09 "CFW support confirmed" and calls the chip BlueX RF03. The same repo records RT09_V3.1 / RT09_3.10.21 (Realtek), and its TASKS.md lists custom firmware only as a roadmap item | unsupported claim |
| 2026-08-17 | andreypimenta: [ATC_RF03_Ring #42](https://github.com/atc1441/ATC_RF03_Ring/issues/42) | Stock R09 only. Asks whether anyone has dumped or flashed the R09 branch. No replies | question |
| 2026-11-10 | [gdwrd/circa-health NEXTSTEPS.md](https://github.com/gdwrd/circa-health/blob/main/NEXTSTEPS.md) | States that no custom firmware exists for the R09 and that it does no firmware work on the R09 | negative statement |
| to December 2026 | [tingo's R09 log](http://tingo.homedns.org/gadgets/colmi_r09/), [carloalbertogiordano/ring0](https://github.com/carloalbertogiordano/ring0) (RT09CR2_3.00.03) | Stock firmware only. Ring0 has a no-flashing policy | stock only |

**Naming traps.** These led researchers astray. They are recorded here so nobody repeats them.
- **"Ring 2".** [open-ring's protocol doc](https://github.com/gabrielbsandim/open-ring/blob/main/docs/protocols/realsil-colmi.md)
  calls its target "COLMI R09 ("COLMI Ring 2")" on 3.00.03. But covdetbaba's modified "COLMI Ring 2" is
  hardware RT12CR2_V1.0, not an RT09 board. So it is not an R09 result.
- **"RY09".** The "RY09_3.10.21" in ATC #42 is probably a typo for RT09, since the build string matches. This is
  not proven: RY and RT are separate hardware lines on other models.
- **R09 chip.** R09 rings are Realtek, not BlueX RF03. The evidence: the seller spec on tingo's page says
  RTL8762 ESF. This project's vendor image is built for the RTL8762E ([01](01-boot-os.md)), and the ROM read back
  from the ring is Realtek's mask ROM ([15](15-system-images.md)).

### 2.3 What would change the verdict

Any one of these would change it:
- a public post with an RT09 or RT09CR2 version string read back after a modified image;
- a measured change in behaviour;
- a published RT09 patch with a flash log.

To re-check, search the places in 2.4 again, and also any new forks of Nosh118/colmi-ring-tools and
atc1441/ATC_RF03_Ring.

### 2.4 Search log

Two searches ran independently (61 and 34 queries). A third pass, the skeptic, tried to refute both answers and
opened every link.

| Where | What was searched | Result |
|---|---|---|
| GitHub repositories (API, no sign-in) | colmi r09, RT09, RY09, colmi firmware, colmi ring ota, rtl8762 ring, rtl8762e, qring, smart ring firmware/ota, colmi r06/r10/r11/r12, ring 2, yawell, kogan aura | client apps and non-R09 firmware projects only |
| GitHub issues and PRs | RT09, RT09CR, RT09CR2, RT09_V3.1, RT09_3.10, RY09, R09 firmware / OTA / DFU / flash / patched / custom / low-latency, rtl8762 colmi, qring ota, RT11CR, RT12CR2, RT02R12 | 0 hits for RT09CR2 and RT09_3.10; the rest were PR #36, ATC #42, tahnok #32 and app issues |
| GitHub code search | "RT09_3.10", "RT09CR", "RT09CR2", "RY09_3", "RT09_V3", "R09" "patch_fw", per firmware-mod repo | needs sign-in; partial only |
| GitHub forks and issue lists | forks and commit feeds of atc1441/ATC_RF03_Ring and Nosh118/colmi-ring-tools; all issues of both | no R09 image |
| Codeberg | Gadgetbridge issue API (R09, Colmi firmware, Colmi OTA, R10 firmware, R12); issues 5573, 7301, 4872 and PR 3896 comments. Codeberg repo search was rate-limited (HTTP 429, not processed) | questions only |
| GitLab | project search: colmi, qring, rtl8762, smart ring firmware, colmi r09, yawell | nothing |
| Web search | about 30 queries (standard and extended): R09 custom/modded/flashed firmware, RT09 OTA patch, RTL8762 ring OTA, Reddit, Hackaday, Hackster, YouTube, Mastodon, Lemmy, HN, CVE | nothing new |
| Forums and social | Home Assistant community (search API; topics 742480, 1032650); HN Algolia; Mastodon #colmi on mastodon.social and fosstodon.org; Lemmy on lemmy.world, lemmy.ml, programming.dev | nothing for the R09 |
| Pages read in full | Hackaday smart-ring tag and four articles; hackaday.io project 182205; mrvar0x post and whitepaper; tingo's R09 log; seclists 2026/Aug/105; NVD and CVE APIs | see section 4 |
| Not searchable | Reddit (blocked), Discord, Telegram, infosec.exchange and chaos.social (need sign-in), hackaday.io search (login wall), Hackster (403), ResearchGate (403) | not covered |

## 3. Modified firmware on other Colmi rings

This table lists who has run what, from the December 2026 research. In the "Strength" column:
- **shown** means there is a log, a measurement or an independent confirmation;
- **claimed** means the author says it worked but gives no evidence;
- **failed** means the attempt is reported as not working.

| Date | Ring (chip) | Who | What was shown | Strength | Source |
|---|---|---|---|---|---|
| 2024-07-01 | R02 / R06 (BlueX RF03) | atc1441 | FasterRawValuesMOD: one byte raises the raw-sensor rate; an R06 owner confirms it works (17 Jul) | shown | [ATC_RF03_Ring #7](https://github.com/atc1441/ATC_RF03_Ring/issues/7) |
| 2025-01-04 | R02 / R06 (BlueX RF03) | halsbox | EvenFaster build (delay 0x04): streams fast, the link drops after 30-60 s | shown | [ATC_RF03_Ring #24](https://github.com/atc1441/ATC_RF03_Ring/issues/24) |
| 2025-10-27 | R02 RY02 (Realtek RTL8762ESF) | Francesco-Carlucci, smithandrewk, aimindseye | Oct 2025 to Jul 2026: the ring accepted patched images, but the patch never took effect (still 1 Hz) | failed | [smithandrewk/colmi-r02-data-collector](https://github.com/smithandrewk/colmi-r02-data-collector) |
| 2026-03-02 | R02 (BlueX RF03) | harryaskham | Accelerometer-only patch, about 40 Hz | claimed | [ATC_RF03_Ring #39](https://github.com/atc1441/ATC_RF03_Ring/issues/39) |
| 2026-05-21 | R02 RT02R / RT02CR (Realtek RTL8762ESF) | Nosh118 | Low-latency image at about 50 Hz plus a Web Bluetooth flasher; confirmed by others on 22-24 May, later on three rings at 50.1 Hz (denisboborukhin) | shown | [Nosh118/colmi-ring-tools #1](https://github.com/Nosh118/colmi-ring-tools/issues/1) |
| 2026-07-10 | R12 RT11CR (Realtek) | luki34567780 | Patched OTA images with code hooks; one test ring bricked by a stale SHA-256 | claimed | [luki34567780/colmi_r11cr_reverse_engineering](https://github.com/luki34567780/colmi_r11cr_reverse_engineering) |
| 2026-07-21 | R02 RT02CR (Realtek RTL8762E) | TheFSilver | Patched images to reach raw PPG; streams about 33 Hz with real values | claimed | [Nosh118/colmi-ring-tools #3](https://github.com/Nosh118/colmi-ring-tools/issues/3) |
| 2026-07-24 | R02 RT02CR (Realtek RTL8762E) | lachlanmcalpine | Injected code on the low-latency base; measured a 352 Hz accelerometer ceiling; one unit (labelled RT12COL) bricked by the author's own I2C-sweep build sending at boot | claimed | [lachlanmcalpine/colmi-ring](https://github.com/lachlanmcalpine/colmi-ring) |
| 2026-08-09 | R12 RT11CR (Realtek) | DevanMetz | Adds the standard BLE Heart Rate Service for Zwift, with a stock-recovery image; "tested on hardware", no logs | claimed | [DevanMetz/colmi-r12-zwift](https://github.com/DevanMetz/colmi-r12-zwift) |
| 2026-09-03 | R02 RY02_V3.0 | karamjb, ottohouco | Every modified image was rejected; a commenter says clearing the `not_ready` flag fixed it | claimed | [ATC_RF03_Ring #43](https://github.com/atc1441/ATC_RF03_Ring/issues/43) |
| 2026-11-13 | R02 RY02_V3.0 (Realtek) | gdwrd | Patched RY02_3.00.33_circaA runs after pre-clearing `not_ready`: 942 samples in 40 s, none lost | shown | [circa-health NEXTSTEPS.md](https://github.com/gdwrd/circa-health/blob/main/NEXTSTEPS.md) |
| 2026-11-15 | R10 RY03CR (Realtek RTL8762E family) | languel | 40 ms timer build booted and reported its own version tag; rate not yet measured | claimed | [forgering ring-firmware.md](https://github.com/languel/forgering/blob/main/docs/ring-firmware.md) |
| 2026-11-27 | Ring 2 RT12CR2 (Realtek RTL8762 family) | covdetbaba | Stage H flashed over the air; 12.5 to 100 Hz with no samples missed | shown | [modal-ring-android FIRMWARE.md](https://github.com/covdetbaba/modal-ring-android/blob/main/docs/FIRMWARE.md) |
| 2026-11-27 | not stated (posted in the R12 thread) | InnerFireZ | Three rings bricked while writing firmware. Their later RT11C build is the 2026-12-06 row | failed | [ATC_RF03_Ring #34](https://github.com/atc1441/ATC_RF03_Ring/issues/34) |
| 2026-12-04 | R09 RT09CR2 (Realtek RTL8762E) | this project | Test images, then the u1 security image, with a verified restore to vendor and a reinstall; every install read back and compared | shown | [doc 17](17-hardening.md) |
| 2026-12-06 | R11C RT11C (Realtek, chip marked 8762ESF) | InnerFireZ | PwnRing: the stock firmware plus a small C layer that turns the ring into a Bluetooth keyboard, installed over Bluetooth from their own Android app. Source, photos and GIFs are public; the logs are described but not published | claimed | [write-up](https://innerfirez.github.io/posts/automating-reverse-engineering-pwnring/), [InnerFireZ/pwnring](https://github.com/InnerFireZ/pwnring) |

**The image checks differ by branch.** The skeptic refuted the idea of one shared recipe:

| Branch or ring | Who | Recipe used |
|---|---|---|
| RT02R / RT02CR 3.1 | Nosh118 | Refreshes a nested payload SHA-256, clears `not_ready` (0x0981 to 0x0901) and recomputes the outer sum |
| RT12CR2 | covdetbaba | A byte sum at 0x0C, the same flag change, a CRC-16/ARC at 0x56 and a counter at 0xB0, with no SHA-256 |
| RY02 | circa-health, ottohouco | Needed only the flag change plus a sum32 |
| R10 | languel | Kept the stock flag and recomputed an inner digest |

So no community recipe can be assumed for the RT09. This project measured its own branch instead.

**Bricks.** Six rings are reported bricked, a count re-checked against the sources. None of the six is reported
recovered.

| Who | Ring | Cause, per the source | Stated or inferred |
|---|---|---|---|
| luki34567780 | one R12 test ring | Own rebuilt image, sent over OTA, with stale SHA-256 fields. The handover calls the ring permanently bricked and says UART recovery is not feasible. It does not explain why the bootloader did not fall back | the brick and the stale hashes are stated (in `handover.md` at commit 83c5c29, deleted 2026-11-03); "own image" and "over BLE" are inferred |
| lachlanmcalpine | one unit labelled `RT12COL_V1.0` | First, the author's own RT02CR image ran on it. Then an experimental build of their own sent a report **at boot, before any BLE connection**, and that corrupted the GATT server past OTA recovery. The unit was bought as a sacrificial unit. The author calls RT12COL a cosmetic label on the same RTL8762E silicon as the R02, so it is **probably not an R12** | stated |
| InnerFireZ | three rings, model not stated (posted in the R12 thread) | One sentence: three rings bricked, with "no success after 2 days of writing firmware with help of AI". No tool, method or failure is given. Their later write-up is about RT11C rings. It says the project used up three rings and reports no brick, so whether these are the same rings is open | that their own firmware caused it is the natural reading, not stated |
| Snoarlax | one R12 | An attempt to attach SWD through the epoxy. No firmware was written: their helper only downloads the vendor image | stated; physical damage, not a write over SWD, is the likely reading |

So five of the six bricks followed firmware the owners wrote or modified themselves and installed after purchase
(one R12, InnerFireZ's three rings and the RT12COL unit). One followed a hardware attempt.

**Wired access on the RT11C.** InnerFireZ's
[write-up](https://innerfirez.github.io/posts/automating-reverse-engineering-pwnring/#finding-the-uart-pins)
maps five pads on that board (GND, 3V3, RX, TX and LOG) and reads the boot log from LOG at 2 Mbaud. It also describes
a boot-strap line that starts the chip in programming mode when it is held low at power-up. It does not say which pad
that line connects to, and it reports no ring rewritten or recovered over the wire. The RT11C is not the R09 or R12
board, so this does not locate the pads on those two ([doc 15 §6](15-system-images.md)).

**No report was found of an official vendor update bricking a Colmi ring.** Sources searched:
- all 37 atc1441 issues;
- the flashing tools' issue trackers;
- Gadgetbridge through its API (partial);
- about 500 Apple App Store reviews of QRing and Da Rings, read through Apple's public review feeds;
- Trustpilot and web searches.

Findings and limits:
- Reviews do complain about official updates: lost features, worse connectivity, failed update attempts, and in one
  Da Rings review (brand not named) sensors that stopped working. None reports a ring that is dead or will not power on.
- Reddit, Google Play, Amazon, AliExpress, Discord and Facebook could not be searched, so this is not proof that no
  such case exists.
- Gadgetbridge has no Colmi firmware-install code.
- Failed community flashes on other rings (CRC rejections in atc1441 #16, #26, #28 and #40, and rejected images in
  #43) left those rings on their old firmware.

What this means for this project:
- The two bricks with a known cause match failure modes this project checks before any flash. One is wrong hash
  fields: `fwbuild.py` recomputes the digest and the image is rehearsed on a fake ring.
  The other is new code that misbehaves at boot or before a connection: this project treats a boot crash as
  the real brick risk, and h1's paths are checked in emulation ([17 §5](17-hardening.md)).
- These checks lower the risk, but they do not remove it. That is why each install step was done on its own, with a
  tested restore path.

## 4. Security overlap

| Item | Date | What it covers | Overlap with this project |
|---|---|---|---|
| [CVE-2026-89034](https://cveawg.mitre.org/api/cve/CVE-2026-89034) (VulnCheck, CWE-306) | 2026-09-16 | TCH QRing R20_B006 on RT09R20_1.00.00_250318: unauthenticated BLE UART gives access to battery, live HR and stored HR/SpO2 | Same class as the open 6E40 / DE5B commands in [16](16-security.md). A different ring, and not OTA |
| [mrvar0x whitepaper](https://mrvar0x.com/wp-content/uploads/2026/07/Reverse-Engineering-Hidden-Capabilities-in-Smart-Ring-Ecosystems-WhitePaper.pdf) (cited by that CVE) | 2026-07 | Section "Firmware Signing Not Observed": says injection "may theoretically become possible". Speculative: no modified image, no overflow | Consistent with [doc 16](16-security.md): no signature, only integrity checks |
| [CVE-2026-135772](https://cveawg.mitre.org/api/cve/CVE-2026-135772) (TWCERT) | 2026-11-26 | RTL8762C voltage/clock glitch bypasses SWD debug authentication (physical access) | Chip-level; not a BLE path |
| RTL8762E BLE SDK v1.4.0 CVEs: CVE-2024-48290, CVE-2025-44531, CVE-2025-44559, CVE-2025-44526 ([NVD search](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=RTL8762)) | 2024-11 to 2025-07 | BLE-stack denial of service | The ring's BLE stack is in the ROM ([07](07-ble.md)); not fixable by an app image |
| ["The Rings of Tracking"](https://doi.org/10.1109/acsacw65225.2024.00027) (ACSAC Workshops) | 2024-12-09 | Five unnamed rings, 29 tests; abstract reports "unauthenticated firmware updates" | Rings not named; full text not reachable (403) |
| [CMU "Smart Rings, Smarter Threats"](https://kilthub.cmu.edu/articles/report/Smart_Rings_Smarter_Threats_The_BLE_Security_Perspective/28098791) | 2025-01-10 | General BLE threat analysis | None specific |
| [Hackaday on the R02](https://hackaday.com/2024/06/16/new-part-day-a-hackable-smart-ring/) | 2024-06-16 | BlueX R02 accepts user firmware over BLE with "no signing, no encryption" | Design weakness, not an overflow |
| [Nosh118 research.md](https://github.com/Nosh118/colmi-ring-tools/blob/main/docs/research.md), [covdetbaba FIRMWARE.md](https://github.com/covdetbaba/modal-ring-android/blob/main/docs/FIRMWARE.md) | 2026-05 / 2026-11 | Realtek OTA integrity model: hashes, sums and flags, no signature | Matches [doc 07 §11](07-ble.md) |
| [lachlanmcalpine/colmi-ring](https://github.com/lachlanmcalpine/colmi-ring) | 2026-07-24 | Says the vendor OTA server answers on a predictable URL without authentication | This project never contacts vendor servers |

**No public report of an OTA receive overflow.** The closest is
[ATC #30](https://github.com/atc1441/ATC_RF03_Ring/issues/30), where a Realtek ring refuses an RF03 image with "Rx
wrong CRC!". That is the safe failure. The unpaired DE5B receive overflow ([16](16-security.md),
[17](17-hardening.md)) does not appear in any public source found. u1 and h1 fix it.

## 8. Method and limits

- **How the research was done.**
  1. Five searches ran from different angles: firmware, community, clients, reverse engineering and data. They found
     99 unique candidates.
  2. A second pass opened every item and checked dates, links and claims.
  3. A completeness critic looked for gaps, and those were researched the same way. Result: 115 items; 3 dropped
     and 10 duplicates merged.
  4. A third pass re-checked every help ask and its route, and every firmware claim.
  5. Two independent searches and a skeptic answered the R09 question. 3 items came from that pass.
- **Rules.** Public pages only. No firmware or app downloads, no vendor sites, nobody contacted.
- **Limits.** A few start years were inferred from repository push dates. Private work, Discord and Telegram are not
  covered. Section 2.4 lists the places that could not be searched.
- **To re-check.** Re-run the searches in 2.4 and re-open each row's link. Update sections 1-4 here and
  record the new check date at the top of this chapter.
