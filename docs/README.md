# Docs

**In plain words:** this is the index of the analysis. Pick a doc by what you want to know. Claims in the docs carry
labels: confirmed, likely or inferred. Docs 09 and 14 are not in this repo; the numbering keeps their place.

| Doc | Read this if you want |
|---|---|
| [updater](updater.md) | the window program for people who do not want the command line: what it does, each screen and each message |
| [build and install](build-and-install.md) | every step, option and check for building, installing and verifying, the safety rules for the tools and the repo layout |
| [how it was checked](how-it-was-checked.md) | the method, the test numbers and the brick risk per image |
| [16](16-security.md) | what a nearby device can do to a stock ring |
| [17](17-hardening.md) | the design and test record of the security fixes (h1) |
| [20](20-r09-1.0-changes.md) | every data-honesty change in 1.0, with its bytes, reason and test |
| [1.1 SpO2](r09-1.1-spo2-fix.md), [1.1 sleep/HR](r09-1.1-sleep-hr-fixes.md) | the SpO2 sign error, the HRV and stress waits, or the sleep bound |
| [install record](ring-install-record.md) | proof that each image ran on a real ring, and which ones took the next update |
| [19](19-r12-audit.md) | the R12, and how much of the R09 work carries over |
| [18](18-prior-work.md) | who did what on Colmi rings, and the brick record |
| [05](05-hr-spo2.md) | the sensor, the algorithms and where the invented values come from |
| [04](04-storage.md) | the flash map, the history records or the substitution table |
| [02](02-cmd-6e40.md) | every 6E40 command, if you are writing an app |
| [03](03-bulk-de5b.md) | the DE5B history formats or the update protocol |
| [07](07-ble.md) | advertising, the GATT services, connection handling or the update flow end to end |
| [01](01-boot-os.md) | the boot sequence, tasks, timers and power states |
| [06](06-accel.md) | steps, activity, sleep detection or gestures |
| [08](08-power.md) | battery, charging, skin temperature or the LEDs |
| [15](15-system-images.md) | every byte of flash, the other code on the chip, and what is known about recovery |
| [10](10-peripheral-drivers.md), [11](11-app-residue.md), [12](12-libraries.md), [13](13-verification.md) | gap analyses and verification: the leftover code, the libraries, free flash, or the checks of the high-impact open questions |

The figures in the README are in [img/](img/); [img/src/](img/src/) holds the Python scripts that draw them.
