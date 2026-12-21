# 01 - Boot, OS, tasks, timers and power states

**In plain words.** This doc follows the R09 ring's firmware from power-on to normal running, and then shows how it
organises its work. The firmware runs three tasks of its own under the chip's built-in OS. A clock interrupt wakes the
main loop once a minute. Every automatic health measurement starts from that minute tick: heart rate, SpO2 (blood
oxygen), stress, HRV (heart rate variability) and skin temperature. The findings that matter most for an app are in
section 13: set the time on every connection, expect the ring to lose time after an unexpected reset while still
saying its time is valid, and know that automatic measurements sometimes store random "plausible" values or replace
real readings that fall outside fixed ranges.

- **Firmware:** `RT09CR2_3.00.03_260929.bin` (R09 ring, Realtek RTL8762E, Cortex-M0+ / ARMv6-M, AppPatch image id
  0x2793).
- **Source:** static analysis only. That means the Ghidra export in `tools/ghidra/out` and raw disassembly with
  `tools/disasm.py` and `tools/ovldis.py`. The firmware was never run.
- **Symbols:** `tools/ghidra/symbols/01-boot_os.csv` (about 320 rows: functions, data, ROM names).

Terms used in this doc:

| Term | Meaning |
|---|---|
| ROM | Code built into the chip by Realtek. The firmware image calls into it for the OS, the Bluetooth stack and flash access. |
| RTC | Real-time clock: a low-power counter that keeps running while the chip sleeps. |
| DLPS | Deep low-power state: the chip's sleep mode between events. |
| FTL | Realtek's flash store for small blocks (settings, config, Bluetooth bond keys). |
| OTP | One-time-programmable configuration in the chip. |
| AON | The chip's always-on register domain. |
| ISR | Interrupt handler: code that runs when the hardware raises an interrupt. |
| NVIC | The Cortex-M interrupt controller. |
| BLE, GAP, GATT | Bluetooth Low Energy. GAP covers advertising and connections, GATT covers the data services. |
| MTU | The largest Bluetooth packet size agreed with the phone. |
| 6E40, DE5B | The ring's two Bluetooth channels. 6E40 carries commands ([doc 02](02-cmd-6e40.md)). DE5B carries bulk history data and firmware updates ([doc 03](03-bulk-de5b.md)). |
| HR, SpO2, HRV | Heart rate, blood oxygen saturation, heart rate variability. |
| OTA | Over-the-air firmware update. |
| BCD | Binary-coded decimal: each hex digit holds one decimal digit, so 0x26 means 26. |
| qc | The vendor's framework layer on top of the Realtek SDK. |

Names in this chapter are the doc-01 names. After the final reconciliation ([doc 13 §5](13-verification.md)), Ghidra
shows the effective name, and that name is different for many addresses. Navigate by address (G + address), or look
the address up in `tools/ghidra/out/functions.csv`. The main differences, checked against `functions.csv`:

| Doc-01 name | Name in Ghidra |
|---|---|
| main | `app_main_init` |
| global_data_init | `settings_block_init` |
| task_init | `tasks_init` |
| pwr_mgr_init | `pm_init` |
| wdg_kick_timer_init | `hw_timer_init` |
| qc_app_task_init | `app_os_objects_init` |
| app_ble_vars_init | `ble_state_init` |
| qc_app_wakeup | `app_task_signal` |
| rtc_get_time | `time_now_s2000` |
| rtc_set_next_minute_compare | `rtc_rebase` |
| rtc_check_compare | `rtc_check` |
| rtc_set_compare | `rtc_set_comp` |
| rtc_get_day_index | `day_index` |
| RTC_Handler | `rtc_isr` |
| daily_midnight_tasks | `midnight_rollover` |
| settings_load/save | `settings_block_load`/`settings_block_save` |
| ftl_load_sensor_calib | `dev_cfg_load` |
| cfg400_set_defaults | `user_cfg_defaults` |
| qc_modules_register_all | `modules_init` |
| ringlog_find_backward/first_used | `ring_find`/`ring_find_last` |
| ota_reboot_timer_cb | `reset_reboot_cb` |
| bcd_datetime_to_seconds | `datetime_to_secs2000` |

Confidence marks used below:
- **confirmed**: read directly from code or data, with the whole path checked.
- **likely**: the code is clear, but a name or purpose depends on matching the Realtek SDK.
- **inferred**: an educated guess from call patterns, constants or strings.

> **Verification pass (adversarial review).** 20 main claims were checked again against the Ghidra decompile and the
> raw capstone disassembly (`disasm.py`, `ovldis.py`, plus the new reader `tools/vfy01.py` for the vector, overlay
> and descriptor tables). Where a claim showed up on air, it was also checked against the real captures. Corrected
> passages are marked *(corrected)*. The main corrections:
> - The minute scheduler only runs after an RTC minute interrupt.
> - The "charge_state_poll" is really a sleep-state edge detector.
> - The measurement start conditions and timeouts.
> - The fallback logic also **replaces out-of-range real readings**.
> - The reset-caller table: 0x829548 is the ship-mode power-off, not a MAC change.
> - Time persistence across resets, which does **not** add the RTC delta.

---

## 1. Overview (confirmed)

The application is a standard Realtek Bee3 "AppPatch" image. The vendor built its own framework (the "qc" layer) on
top. Three tasks run under the ROM's FreeRTOS-based OS:

| Task | Priority | Stack (bytes) | Entry | Job |
|---|---|---|---|---|
| `app` | 2 | 0x400 | `app_main_task` 0x826804 | Realtek BLE app task. Handles GAP events and IO messages (wristband requests, watchdog kick). |
| `hub` | 2 | 0xa00 | `hub_task_main` 0x827462 | Sensor message router. Handles accelerometer reads and HR sensor start, stop and data. |
| `qc_app` | 1 | 0xe00 | `qc_app_task_main` 0x8272ce | Vendor main loop. Runs once each time its semaphore is given. Dispatches commands, runs the minute scheduler and polls the charger. |

(Verified: `os_task_create(handle, name, entry, param, stack_bytes, prio)` calls at 0x82687e, 0x8273ac, 0x827488.)

The ROM also runs its own BLE stack tasks, plus the timer and idle tasks. They are not in this image.

The RTC (32 kHz) keeps the time. It raises one interrupt per whole minute, and that interrupt wakes `qc_app`. All
periodic work runs from this minute tick or from OS software timers. Between events the chip sits in DLPS. Four
peripheral "modules" (HR sensor, charger detect, battery ADC, accelerometer) vote on whether sleep is allowed, and
they handle wake-up.

TIM5 keeps the hardware watchdog alive. Every 2 s it posts a message to the `app` task, and the `app` task kicks the
watchdog. If the `app` task hangs, the chip resets.

---

## 2. Boot sequence (confirmed, except where marked)

### 2.1 Entry points

| Step | Called by | Function | Address |
|---|---|---|---|
| 0 | ROM boot, from the image header exe_base / vector 1 | `image_entry` | 0x826400 (`ldr r0,=0x826665; bx r0`) |
| 1 | image_entry | `reset_handler` (Realtek `SystemInit`) | 0x826664 |
| 2 | ROM, via callback `0x2011d0` | `app_pre_main` | 0x826612 |
| 3 | ROM, via callback `0x2011d8` | `app_main_entry` | 0x838b46 |
| 4 | app_main_entry | `__main` -> `__rt_entry` -> `main` | 0x826408 -> 0x82643c -> 0x82698c |
| 5 | main | `os_sched_start` (never returns) | ROM 0x131c2 |

### 2.2 `reset_handler` (0x826664)

```
if rom_boot_mode_check() != 0:  return          // special boot mode (HCI / DFU): skip app (inferred)
if !(rom_otp_cfg[0x1c] & 1):    return          // OTP bit: "run application" (likely)
rom_cb_app_pre_main     (0x2011d0) = app_pre_main | 1
rom_cb_upperstack_entry (0x2011d4) = get_image_entry_by_id(0x279a)   // BLE upper-stack image
rom_cb_app_main         (0x2011d8) = app_main_entry | 1
rom_cb_user_hook        (0x201514) = user_hook_trampoline | 1
rom_sys_mem_config(0x7000, 0x7400, 0)            // meaning inferred (RAM split / heap)
patch OTP/config shadow:
    [0x200404] = 0x01000000 ; [0x200408] = 0x00800000
    [0x20034d] &= ~0x08 ; [0x20034f] = 6 ; [0x200378] |= 0x26
    [0x20039a] &= ~0x01 ; [0x200334] &= ~0x01 ; [0x200379] = 0x1f ; [0x20037a] |= 0xdf
    [0x20050c..0x20050f] = f0 3c c8 ff
data_bss_init()                                  // see 2.5
if user_hook_system_init (0x20c8f4): call it     // always NULL in this build (.bss, never written)
```

The meaning of each OTP shadow byte is unknown. They are ROM configuration values (flash, clock, log and power
options) that the SDK lets an image override.

### 2.3 `app_pre_main` (0x826612)

```
cpsid i
boot_reset_record_log()            // 0x826512, see section 9.3
scatter_init_empty_region()        // region at 0x216000, length 0 in this build
overlay_load(0)                    // "BootOnce" -> RAM 0x20e73c (section 4)
setlocale(LC_ALL, "C")
log "Thu Mar 17 10:58:10 2022", "1.4.1.0"   // build date and app SDK version strings
bootonce_install_vectors()         // 0x20e73c (RAM)
if user_hook_pre_main (0x20c8f0): call it   // always NULL
```

### 2.4 `app_main_entry` (0x838b46)

```
rom_ftl_init(rom_flash_partition_addr_get(7), (u8)(rom_flash_partition_size_get(7) / [0x2003dc]))
                                   // FTL init over flash partition 7 (likely, doc 13 §1.1);
                                   // the FTL is at 0x84a000-0x84dfff, doc 04 §2
[0x20039b] |= 0x80
random_seed_value = rom_platform_random(0xffffffff)
if app enabled (same OTP bit):
    print "sdk lib version: 1.2.0.7, commit ID: c6e7bc3e"
    __main()                       // C runtime -> main(), never returns
else:
    WDG_Disable()
    os_sched_start()               // (corrected) still starts the ROM scheduler, but no app tasks exist
```

### 2.5 C runtime and RAM init

- `data_bss_init` 0x826450:
  - copies `.data` from flash 0x846fb0 to 0x207c00 (0x8b0 bytes). This includes the RAM ISRs and the DLPS code.
  - copies flash 0x847860 to 0x2084b0 (0x4e4 bytes). This includes the overlay table and initialised variables.
  - zeroes `.bss` from 0x208994 for 0x5da8 bytes, ending at 0x20e73b.
- `__rt_entry` 0x82643c:
  - sets SP = 0x203800
  - calls `__rt_lib_init`, which calls `_rand_init` = `srand(1)`
  - calls `main()`, then `exit()` (ROM 0x409b8, never reached)

### 2.6 `main` (0x82698c)

```
srand(random_seed_value)
global_data_init()          // settings_load (else create), time_valid_flag, rtc_init, qc_modules_register_all
ftl_load_sensor_calib()     // FTL 0x000, 0xe4 bytes
le_gap_init(1)              // ROM API 0x3001, one link
gap_lib_init()              // 0x83b7ae
app_le_gap_init()           // device name, adv data, bond setup 0x82d514 (other subsystem)
app_le_profile_init()       // 0x82d6d8: GATT services (other subsystem)
pwr_mgr_init()              // section 8
task_init()                 // wdg_kick_timer_init, app_ble_vars_init, app/qc_app/hub task create, DE5B init
os_sched_start()
```

`task_init` (0x826970) runs these in order:
1. `wdg_kick_timer_init`
2. `app_ble_vars_init` (0x82d08c; the default ATT payload is 20)
3. `app_task_init`
4. `qc_app_task_init`: creates the 3 mutexes and `qc_app_sem` (initial 1, max 1)
5. `hub_task_init`
6. `0x82e720` (DE5B/OTA protocol init)

---

## 3. Vector table (confirmed)

The vector table is the list of handler addresses the CPU jumps to for each exception and interrupt. The flash copy is
at 0x846ec8 (58 words). BootOnce installs it into the RAM table at 0x200000 (VTOR, the register that points the CPU
at the active table).

| Index | Name | Handler | Notes |
|---|---|---|---|
| 0 | Initial SP | 0x00203800 | |
| 1 | Reset | 0x826401 | image_entry |
| 2..15 | NMI, HardFault, SVC, PendSV, SysTick, ... | 0x838ae1 or 0 | Default_Handler. Reserved entries are 0, so the ROM handler stays. |
| 16 | System (IRQ0) | 0x83083d | `System_Handler`: DLPS wake dispatcher |
| 29 | RTC (IRQ13) | 0x8279cf | `RTC_Handler` |
| 42 | GPIO_Group3 | 0x207c45 | RAM. All bits go to Default_Handler. |
| 43 | GPIO_Group2 | 0x207c8d | RAM. Bit 22 (P2_6, accelerometer INT) -> 0x831de2 |
| 45 | GPIO_Group1 | 0x207cd5 | RAM. Bit 13 (P4_0, charger detect) -> 0x8288f8. Bit 29 (P4_1, HR sensor INT) -> 0x833b64. |
| 46 | GPIO_Group0 | 0x207d15 | RAM. All bits go to Default_Handler. |
| 49 | TIM5 | 0x207c01 | RAM. Watchdog kick (section 9). |
| others | | 0x838ae1 | `Default_Handler`: logs "Error! Please implement your ISR Handler for IRQ" with the IPSR value (ROM log 0x5a07) and spins (`b .`). The watchdog then resets the chip. HardFault, NMI, SVC, PendSV and SysTick also point here. |

(Verified entry by entry with `vfy01.py <fw> vec 0x846ec8 58`. The names come from the firmware's own name tables.)

How the numbering works:
- Vectors 0..31 are the 16 exceptions plus 16 NVIC lines.
- Vectors 32 and up are second-level peripheral interrupts. The ROM dispatches them from a shared NVIC line. For
  example, TIM5 (vector 49) arrives on NVIC line 8, which the name table calls "Timer4-5" (vector 24).

The GPIO group handlers read the GPIO interrupt status at 0x40001040, mask it to their group's bits, and call a
per-pin handler. The group is the GPIO number mod 4: group 2 holds bits 2, 6, 10, ...; group 1 holds bits 1, 9, 13,
..., 29. The RAM copy shows that group 1 does not test bit 5, and that any unexpected pending bit calls
Default_Handler, which hangs until the watchdog resets the chip.

Name tables for the BootOnce log: `vec_names_exceptions` 0x845dc4 (16 entries) and `vec_names_irqs` 0x845e04 (42
entries, System .. TRNG).

---

## 4. Overlays and the "ROM patch" call to 0x20e73c (confirmed)

The audit's open question 3 asked what the call at 0x826654 to RAM 0x20e73c does, and what its "pointer table" is.
**It is not a ROM patch.** It is a small code overlay: a piece of code copied from flash into a shared RAM area, run
from there, and then no longer needed.

### 4.1 Overlay table, `overlay_table` at 0x2084b0 (RAM, initialised from flash)

The table has 3 entries of 0x24 bytes each:

| Offset | Field |
|---|---|
| +0x00 | pointer to an 8-byte name |
| +0x04 | code load address (flash) |
| +0x08 | data load address |
| +0x0c | code run address |
| +0x10 | data run address |
| +0x14 | bss address |
| +0x18 | code length |
| +0x1c | data length |
| +0x20 | bss length |

| Index | Name (address) | Code | Data / bss |
|---|---|---|---|
| 0 | "BootOnce" (0x846b20) | 200 bytes, 0x847d44 -> 0x20e73c | none |
| 1 | "Scene_B" (0x846b10) | empty, run address 0x20e73c | empty |
| 2 | "Scene_C" (0x846b18) | empty, run address 0x20e73c | empty |

The "7 pointers to 0x20e73c" found earlier are the run-address and bss fields of these entries. 0x20e73c is the first
byte after `.bss`. It is the shared overlay region, and later it can also become heap.

- `overlay_load(i)` (0x8269e4): if the 8-byte `overlay_current_id` (0x208c76) differs from the entry's name, it
  copies the code and data, clears the bss, and then stores the name.
- `overlay_get_current` (0x826a2e): returns 0..2, or 3 when no overlay matches.

### 4.2 BootOnce code (`bootonce_install_vectors`, RAM 0x20e73c)

To disassemble it, run `tools/ovldis.py <fw> 0x847d44 0x20e73c 0xc8`. It was checked again instruction by
instruction, including the 0x47e7 test.

```
if SCB->VTOR != 0x00200000:  rom_34d0()          // relocate / initialise RAM vector table (inferred)
for v in 2 .. 57:
    h = app_vector_table[v]
    if h == 0: continue                           // keep ROM handler
    if h == Default_Handler(0x838ae1) and ram_vector_table[v] != 0x47e7: continue
                                                  // only replace the ROM's own default (0x47e7)
    ram_vector_table[v] = h
    log "Update vector %s", name(v)
```

It runs exactly once per boot. After that, the overlay area is free. No later code loads Scene_B or Scene_C.

---

## 5. RAM layout (confirmed for app regions; ROM regions likely)

| Range | Content |
|---|---|
| 0x200000-0x2000e7 | RAM vector table (58 words) |
| 0x2001ec | `rom_lp32k_is_rc`: 32 kHz source flag (0 = crystal 32768 Hz, otherwise RC 32000 Hz) |
| 0x2002c0-0x20050f | ROM OTP/config shadow (`rom_otp_cfg`), partly patched by reset_handler |
| 0x2011d0-0x2011d8 | ROM boot callbacks (pre_main, upper stack, app main) |
| 0x201514 | ROM user hook pointer |
| ...-0x203800 | Main stack. The initial MSP is 0x203800. The ROM owns the rest of this area. |
| 0x207400-0x207867 | RAM of the Bluetooth upper-stack image 0x279a. App code must not use it ([doc 15 §2](15-system-images.md)). |
| 0x207c00-0x2084af | `.data` part 1 (copied, 0x8b0). Holds the RAM ISRs (TIM5, GPIO groups), the DLPS store/restore code and its helpers. |
| 0x2084b0-0x208993 | `.data` part 2 (copied, 0x4e4). Holds the overlay table and initialised app variables. |
| 0x208994-0x20e73b | `.bss` (0x5da8 = 23,976 bytes). Task handles, queues, FTL images, timers, protocol buffers. |
| 0x20e73c- | Overlay region (BootOnce, 200 bytes). After boot it may be used as heap (inferred; where the heap starts is open, see below). |
| 0x216000 | Empty scatter region (length 0) |

The OS heap comes from the ROM `os_mem_*` allocator. `malloc`, `calloc`, `realloc` and `free` (0x838b90..) are thin
wrappers that use RAM type 0. The ROM and `rom_sys_mem_config(0x7000, 0x7400, 0)` set the heap's base and size. This
is not confirmed.

**Where the heap starts is open.** Two answers exist, and neither is confirmed:
- This section puts it right after `.bss` at 0x20e73c, inside RAM dump D.
- Earlier text in docs 15 and 16 put it at 0x210000+, outside the RAM dump 0x200000-0x20ffff. Their evidence is a
  stack link-table pointer to 0x2131a0 (audit notes, not published).

Do not use any RAM from 0x20e73c up. To settle it, read `rom_sys_mem_config` (ROM 0x4a78, inside the ROM dump), then
update Q1/Q10 in section 14 and the 0x20e73c row above.

### 5.1 Main `.bss` objects of this subsystem

| Address | Name | Notes |
|---|---|---|
| 0x208994 | app_task_handle | |
| 0x208998 | app_evt_queue | 0x40 x u8 |
| 0x20899c | app_io_queue | 0x20 x T_IO_MSG |
| 0x2089a0 | sensor_calib_block | FTL 0x000, 0xe4 bytes |
| 0x208a84 | user_cfg_block | FTL 0x400, 0x160 bytes |
| 0x208be4 | settings_block | FTL 0x200, 100 bytes |
| 0x208c48 | sys_state | 0 at boot (.bss), 3 = running (set by qc_app), 1 = powering off (0x827626), 5 = factory reset in progress *(corrected)* |
| 0x208c4a | time_valid_flag | 1 after the phone sets the time |
| 0x208c76 | overlay_current_id | 8 bytes |
| 0x208c8c | qc_loop_stage | 0..8 |
| 0x208c90 / 0x208c94 | qc_app task / semaphore | |
| 0x208c98 / 9c / a0 | mutexes | 0x208c9c guards I2C |
| 0x208ca4 / a5 | hub_last_type / subtype | |
| 0x208ca8 / ac | hub task / queue | |
| 0x209cb0 | rtc_pending_seconds | |
| 0x20bc10 / 14 | qc_module_count / table | |
| 0x20c8ec..0x20c904 | hooks, random seed, SetActiveTimer, DLPS user callbacks | |
| 0x20db54..0x20dc38 | rand table, rand pointers, errno | |

---

## 6. Tasks and messages

### 6.1 Message format (confirmed)

The app IO queue and the hub queue both use the Realtek `T_IO_MSG`, which is 8 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | u16 | type |
| 2 | u16 | subtype |
| 4 | u32 | param (value or pointer) |

### 6.2 `app` task (confirmed; GAP sub-names likely)

```
app_main_task:
    os_msg_queue_create(&app_evt_queue, 0x40, 1)
    os_msg_queue_create(&app_io_queue, 0x20, 8)
    gap_start_bt_stack(app_evt_queue, app_io_queue, 0x20)    // ROM API 0x0100
    driver_init()                                            // OTA/DE5B timers + event callback
    loop:
        os_msg_recv(app_evt_queue, &ev, forever)
        if ev == 2 (EVENT_IO_TO_APP):
            if os_msg_recv(app_io_queue, &msg, 0): app_handle_io_msg(msg)
        else:
            gap_handle_msg(ev)                               // ROM API 0x0107
```

`app_send_msg_to_apptask(msg)` (0x826898) puts the message on the IO queue, then posts event 2.

`app_handle_io_msg` (0x82cebe):

| Type | Subtype | Handler | Action | Senders |
|---|---|---|---|---|
| 0x00 | 1 | app_handle_gap_msg | device state change (stack ready, adv state) | ROM stack |
| 0x00 | 2 | | connection state (connected / disconnected) | ROM |
| 0x00 | 3 | | connection parameters updated | ROM |
| 0x00 | 4 | | MTU info: stores MTU-3 as the notify payload size (0x209e1d) | ROM |
| 0x00 | 5 | | authentication state | ROM |
| 0x00 | 6 / 7 | | passkey display / input | ROM |
| 0x00 | 10 | | just-works confirm | ROM |
| 0x0e | 1 | wristband_sub1_nop 0x82f8cc | nothing (`bx lr`; the switch8 table at 0x82d0e8 was decoded by hand) | 0x82f864 (conn-param timer A) |
| 0x0e | 2 | (not handled) | dropped | 0x82f8ac (conn-param timer B) |
| 0x0e | 4 | app_handle_wristband_msg | disconnect if connected (le_disconnect) | 0x82d1f6, 0x82d21a |
| 0x0e | 5 | | advertising stop (romapi 0x3303, inferred) | 0x82d21a, 0x82d250 |
| 0x0e | 6 | | advertising start (romapi 0x3302) | 0x82d23c |
| 0x0e | 7 | | advertising data update (romapi 0x3304) | 0x82d264 |
| 0x0e | 10 | | connection parameter update (0x82f710) | 0x82f528 |
| 0x0e | 11 | | romapi 0x3306(0, param) (an adv/GAP parameter set) | 0x82d278 |
| 0x0e | 13 | | flush notify queues (0x82de78): drains the 6E40 ring (128 x 16 B at 0x209e5e) and the DE5B ring (8 x 0xb6). Retries up to 20 times with 20 ms delays. | 0x82ddf2, 0x82de12 |
| 0x11 | any | | ignored | |
| 0x19 | any | | `WDG_Restart()`: watchdog kick | TIM5 ISR 0x207c00 |

### 6.3 `hub` task (confirmed)

`hub_task_main` waits forever on `hub_queue` (0x20 x 8) and calls `hub_msg_dispatch` (0x82741c). That function first
stores the low bytes of the type and subtype in 0x208ca4/5. Other code sends messages with `send_msg_to_hub_task`
(0x8274b8), which does not wait.

| Type | Subtype | Handler | Meaning | Posted by |
|---|---|---|---|---|
| 0 | 0 | 0x832d2c | Accelerometer: read FIFO, update steps and activity, wake qc_app | `gsensor_read_timer` callback 0x832fba (every 2 s, or 0.8 s) |
| 3 | 0 | 0x835a00 | HR sensor data ready: read the sample block | HR INT ISR 0x833b64, 0x833c6c |
| 3 | 1 | hr_module_start(param = user bit) | Power the HR sensor on for a user | `hr_open` |
| 3 | 2 | hr_module_stop(param = user bit) | Release a user. Powers off when no users remain. | `hr_close` |
| 3 | 3 | 0x835b82 | *(corrected)* **empty** (`bx lr`) | 0x833f92, which has **no callers** (dead code) |
| 3 | other | | logs an error | |
| 0 | other | | logs an error (lis3dh_spi.c) | |
| 5 | 2 | `hub_type5_nop` 0x83378c | Notification events with param 1..4. **The handler is empty** (`bx lr`), and nothing else reads `hub_last_type`, so these events are dropped. | `hub_post_type5` 0x833966. Callers: sleep_state_flag_set (2) / clear (3) (section 7.2, *corrected*: not the charger), 0x82beb2, 0x82c51a, DE5B 0x82e82e, 0x833d64, and the timer 0x838728 |
| 9 | 0 / 1 | 0x834006 | accepted, no action (other subtypes log an error) | 0x83403c / 0x83405c |

The top-level dispatch in 0x82741c sends type 0 → 0x833298, 3 → 0x833fac, 5 → 0x83378c and 9 → 0x834006. It
ignores any other type without logging. **(confirmed, disassembly)**

The HR sensor is shared by reference count. Each job that needs it holds a "user bit" while it runs. *(corrected:
the meanings are now tied to the user-config enable bits that the start functions test.)*

| User bit | Job | Enable bit tested (user cfg byte 0x208ab1) |
|---|---|---|
| 0x2 | wear check | |
| 0x10 | periodic HR | bit 0 (0x827722) |
| 0x80 | **SpO2**, hourly at minute 32 | bit 1 (0x827766) |
| 0x200 | **stress**, at minutes 0 and 30 | bit 2 (0x827772) |
| 0x100 | **HRV**, hourly at minute 0 | bit 3 (0x82787c) |
| 0x1000 | **skin temperature**, at minutes 0 and 30 | bit 4 (0x82789a) |
| 0x4000 | live HR session (60 s) | |

The full mask, including 0x1/0x20/0x40/0x400/0x800/0x2000, is in [doc 05 §2.2](05-hr-spo2.md).

The default config written by `cfg400_set_defaults` (0x82754a) sets 0x208ab1 = 0x40. So **every automatic
measurement is off** until the app turns it on. The default HR interval byte (0x208ab0) is 30. **(confirmed)**

### 6.4 `qc_app` task (confirmed)

```
qc_app_task_main:
    valid = cfg400_load_or_defaults()
    qc_modules_init()                 // 0x827282
    sys_state = 3
    if time_valid_flag: bound_modules_start(); 0x82770e()
    else:               gsensor_start (0x832dd2)
    pattern_play(0x1e, 1, valid ? 3 : 2, 2)   // 0x829c18: start-up indication pattern
    qc_printf("power ok ...")         // stub, prints nothing
    loop:
        os_sem_take(qc_app_sem, forever)
        stage=0: cmd6e40_dispatch_stage2()     // 0x82c5a0: handle queued 6E40 commands
        stage=1: gsensor_process 0x832fd4
        stage=2: de5b_dispatch 0x82f0fc
        stage=3: minute_scheduler() 0x8271b2
        stage=4: charger_poll 0x82943a
        stage=6: gesture_event_queue 0x8389e6
        stage=7: hook_nop
        stage=8
```

`qc_app_wakeup` (0x827128) is `os_sem_give(qc_app_sem)`. These call it:
- RTC_Handler (every minute)
- the charger timer (0x8293a6)
- accelerometer code (0x83321e, 0x832d2c)
- the 6E40 stage-2 queue 0x82acc0; gesture events 0x8336f6 and the HID report queue 0x838a3e;
  `battery_percent_update` 0x828abe
- DE5B (0x82e14e) and 0x82e752

The semaphore is binary, so several gives in a row collapse into one pass. Each pass runs every stage.

---

## 7. Time keeping and the minute scheduler

### 7.1 RTC (confirmed)

| Register | Address |
|---|---|
| control / clear | 0x40000104 |
| interrupt status | 0x40000108 |
| comparator 0 | 0x40000110 |
| counter | 0x40000130 |

- The clock (`clk`) is 32768 Hz, or 32000 Hz when `rom_lp32k_is_rc` is set. The prescaler is 0.
- The NVIC IRQ is 13, priority 3.
- `sys_time_y2k` (0x208be8) is seconds since 2000-01-01 00:00:00. It holds whatever time the app last sent. No time
  zone is applied here, so the app decides whether it is local time or UTC.
- *(corrected)* **Opcode 01 sets the clock with a BCD local date and time, not a Unix value.**
  - `cmd_01_set_time` (0x82a96a) decodes the six BCD bytes with `bcd_to_bin` (0x82e02c).
  - It converts the binary result into seconds since 2000 with `datetime_to_secs2000` (0x828618, binary input;
    [doc 11 §2.2 and §8](11-app-residue.md)).
  - The real capture `20261201-094156-overnight.jsonl` (made with an earlier version of colmi-ring-tools) confirms it:
    tx `01 26 12 01 09 42 04 …` at 14:42 UTC is 09:42:04 local time.
  - The ring replies `2f f4`: payload size 244 = MTU 247 - 3. The firmware sends 0x14 when the payload size is below
    0x33.
- `unix_to_y2k_seconds` (0x827afc) is used only by the history request path (opcode 15, 0x82c29c) and by 0x834fda.
  It is not part of setting the time. **(confirmed)** What it does:
  - input 0 or 0xffffffff: leaves `*out` unchanged
  - input 1..946684800: stores 0
  - any other input: stores `unix - 946684800`

How opcode 01 applies a new time *(added, confirmed from 0x82a96a)*:

```
new = bcd_to_y2k(pkt[1..6]);  old = rtc_get_time()
if new == old: nothing
elif !time_valid_flag:                       // first sync since flash was blank / factory reset
    time_set(new); time_valid_flag = 1; settings.time_valid = 1
    activity_sleep_day_reload(); settings_save(); bound_modules_start()
elif old/900 == new/900: time_set(new)       // same 15-minute slot: just adjust
elif new > old:                              // jump forward to another slot
    time_set((old/900 + 1) * 900); activity_minute_tick()   // close the current slot first
    hourly_history_commit(0); time_set(new); activity_sleep_day_reload(); 0x829f74()
elif old - new < 3: nothing                  // ignore small backward corrections
else:                                        // jump backwards by 3 s or more
    hourly_history_commit(0); time_set(new); activity_sleep_day_reload(); 0x829f74()
if pkt[7] != 0xff: last_sync_time_set(now)
```

In this path, `settings_save` (which writes the time to flash) runs only on the **first** sync. Later syncs change RAM
only (see 7.3).

```
rtc_set_next_minute_compare():          // 0x827948, after time set and at init
    comp0 = counter + clk * (60 - sys_time % 60)
    rtc_counter_at_sync = counter ; rtc_pending_seconds = 0 ; enable comp0 int

RTC_Handler():                          // 0x8279ce
    if comp0 int:
        rtc_pending_seconds += 60 - sys_time % 60
        rtc_counter_at_sync = counter
        qc_app_wakeup()
        comp0 += clk * 60
        clear comp0 int
    if overflow int: clear it

rtc_get_time() = sys_time_y2k + (counter - rtc_counter_at_sync) / clk + rtc_pending_seconds
rtc_check_compare():                    // 0x827a38, start of each scheduler pass
    if comp0 is more than 100 s ahead of, or more than 10 s behind, the counter: reprogram it
```

Helpers:
- `rtc_get_day_index` = t / 86400
- `minute_of_day` (0x8286a6) = (t / 60) % 1440. The sleep engine has a second copy, `sleep_minute_of_day`
  0x840edc.

All of 7.1 was checked again against the disassembly: the 32768 / 32000 selection on byte 0x2001ec, the IRQ 13 at
priority 3, the comparator +60 s step, and the -10 s / +100 s window. **(confirmed)**

Edge case *(inferred from the code, never observed)*: `RTC_Handler` adds `60 - sys_time_y2k % 60` using the base
time, and only the scheduler advances that base. Suppose two minute interrupts arrive before `qc_app` runs the
scheduler once, right after a mid-minute time set. Then the partial step is counted twice, and the clock is off by
the missing part of a minute until the next sync. One scheduled minute is also skipped. For this to happen, `qc_app`
has to be blocked for more than 60 s.

### 7.2 Minute scheduler, `minute_scheduler` 0x8271b2 (confirmed against disassembly 0x8271b2-0x827280; meanings confirmed via the enable bits)

```
rtc_check_compare()
if rtc_pending_seconds == 0: return               // (corrected) nothing below runs unless an RTC minute
                                                  //  interrupt happened since the last pass
sys_time_y2k += rtc_pending_seconds; rtc_pending_seconds = 0
secs_to_date(rtc_get_time())                      // 0x8284ca into a stack struct; result unused
t = sys_time_y2k
if t % 60 == 0:
    hook_nop_829fe4()
    battery_percent_update()                        // 0x828abe (corrected: battery, not command bookkeeping);
                                                    //  at 0 %, not charging and raw stream != 4 it calls
                                                    //  power-off 0x827626
    if time_valid_flag == 1:
        m = (t / 60) % 60
        if sys_state == 3:
            if t % (cfg_hr_interval_min * 60) == 0: periodic_hr_start()     // 0x834694, user 0x10
            if   m == 32: spo2_auto_start()                                 // 0x8343dc, user 0x80
            elif m == 0:  hrv_auto_start()                                  // 0x834ccc, user 0x100
            if m % 30 == 0: stress_auto_start() (0x834b36, user 0x200); temp_auto_start() (0x834f32, user 0x1000)
            hook_nop_829fac(); hook_nop_829fd6()
        if m == 0: hourly_history_commit(0); cfg400_save_if_changed()
        activity_minute_tick()                      // 0x8316e8: activity buckets, sleep engine 0x844454
    if t % 86400 == 0: daily_midnight_tasks()       // 0x8275f6 (runs even when the time is not valid)
    sleep_state_edge_poll()                         // 0x827170 (corrected: was "charge_state_poll")
```

Other wake-ups (commands, accelerometer, charger) also start `qc_app` passes. Those passes run the scheduler too, but
it returns at once because `rtc_pending_seconds` is 0. So the scheduled work runs exactly once per RTC minute.
**(confirmed)**

`cfg_hr_interval_min` is not checked for 0 here. A value of 0 would divide by zero in `__aeabi_uidivmod` (inferred;
the opcode 16 handler may reject it, see the commands doc).

*(corrected)* **`sleep_state_edge_poll` (0x827170)** does nothing unless the time is valid and `sys_state` == 3.
What it does:
- It reads `sleep_state_cached` (0x20bd48), which the sleep engine 0x844454 writes every minute.
- It keeps its own edge latch in 0x208c8d.
- When the value changes to something other than 0 or 1, it calls `sleep_state_flag_set` (0x827138) once. That
  function acts only when user-config byte 0x208b48 (the opcode 3B / gesture-function byte) is non-zero and a second
  latch, 0x20bfd9, is clear. It then sets that latch and posts hub type 5 with param 2.
- When the value returns to 0 or 1, `sleep_state_flag_clear` clears 0x20bfd9 and posts param 3.

Hub type 5 is dropped (6.3), so this has **no visible effect**. It has nothing to do with the charger.

*(corrected)* Each automatic start function checks these conditions before it powers the sensor (0x8343dc,
0x834694, 0x834ccc, 0x834b36 and 0x834f32 were all read):
- its enable bit in 0x208ab1 is set (table in 6.3)
- `time_valid_flag` is set
- `sys_state` == 3 (all except temperature, which is only called from inside the `sys_state == 3` branch anyway)
- `sleep_state_cached` (0x20bd48, getter `sleep_state_cached_get` 0x831a16) != 1. The values are:
  - 1 = LOCKOUT. The ring enters it when it is not worn for 2+ minutes, when activity is < 2/min for more than 150
    minutes, or when a sleep onset is rejected after 86+ still minutes.
  - 0 = awake/monitor
  - 2-4 = asleep (current segment type)
  - 5 = wake candidate

  ([doc 13 §3.1](13-verification.md), [doc 06 §6.3](06-accel.md).) So the automatic jobs run during real sleep and
  stop only in lockout. That fits the overnight capture with HR every 5 minutes. *(settled; see Q11 in section 14)*
- `is_charging()` (0x828dae) == 0
- temperature only: `rtc_get_day_index()` != 0

There is **no "sensor busy" check**. The HR sensor is reference-counted per user bit, so jobs can overlap.

The job then calls `hr_open(user)` and starts a 1000 ms periodic timer. On each tick a counter n goes up:

| Job (tick fn) | Wear window: abort (no value stored) if `hr_is_worn()` == 0 | Gives up / falls back at |
|---|---|---|
| HR 0x8345f8 | n = 4..14 | n ≥ 15: waits for algorithm state 2, or n = 50 |
| SpO2 0x834378 | n = 3..14 | n > 64 |
| stress 0x834aca | n = 4..50 | n ≥ 51 |
| HRV 0x834c54 | n = 4..50 | n ≥ 60 |
| temperature 0x834ec8 | n = 4..9 | n ≥ 50 |

**Fallback and clamping (confirmed in code).** If the ring is worn but no value arrives in time, the job stores a
random "plausible" value instead of an error. Several jobs **also replace real readings that fall outside a fixed
range** *(added)*:

| Job | No result | Real result replaced |
|---|---|---|
| SpO2 (0x80) | `rand()%7 + 93`, which is then passed through the setter below, so 94..99 or 93..96 | setter 0x834308, also used for live results from 0x83557c: any value **< 94 becomes `rand()%4 + 93` (93..96)**; > 100 becomes 100. A real SpO2 below 94 % can never be reported. |
| stress (0x200) | `rand()%20 + 30` (30..49) | value < 20 or > 65 becomes 30..49 |
| HRV (0x100) | `rand()%20 + 30` (30..49) | value < 30 or > 50 becomes 30..49 |
| temperature (0x1000) | `rand()%2 + 360` (36.0 / 36.1 °C in tenths) | setter 0x834eaa keeps 201..449 (20.1..44.9 °C) and stores the byte `value − 200` (matches the protocol's `raw/10 + 20` °C); anything else is stored as 0 = none |
| HR (0x10) | the HR value is read anyway; 0 counts as "< 40" | only when `sleep_state_cached` == 0: < 40 becomes `rand()%10 + 40` (40..49); > 120 becomes 95..104 when 0x831788() < 30 and 0x20bc64 != 2. When the state is not 0 and the value is > 69, the measurement restarts once (n = 4). |

### 7.3 Settings and FTL blocks (confirmed layout; most field meanings in other subsystem docs)

All three blocks use ROM `ftl_load` / `ftl_save` with logical offsets:

| FTL offset | RAM | Size | Valid marker | Owner functions |
|---|---|---|---|---|
| 0x000 | 0x2089a0 | 0xe4 | byte 0 == 4 | ftl_load_sensor_calib (sensor calibration: PS and BIO values printed at boot) |
| 0x200 | 0x208be4 | 100 | u32 0xa1b2c3e5 | settings_load / settings_save |
| 0x400 | 0x208a84 | 0x160 | byte 0 == 5 | cfg400_load / _or_defaults / _save_if_changed / _invalidate / _set_defaults |

The physical store:
- The ROM FTL is at flash 0x84a000-0x84dfff: 16 KB, 4 pages of 4 KB, with one page kept erased for garbage
  collection. The OEM config (cfg+0x290/0x294) sets this range.
- It holds these three blocks and the Bluetooth bond keys.
- Format and record CRC-8: [doc 04 §2.1](04-storage.md) (`tools/ftlcheck.py`). Flash map:
  [doc 15 §1](15-system-images.md).
- It lies past the app slot end and before the OTA temp bank 0x84e000. So neither the update data (written to the
  temp bank) nor the bootloader copy lands there. The OTA finish handler only appends a settings record through
  `settings_save` (see the caller list below, [doc 04 §10](04-storage.md)).

Settings block (0x200) layout:

| Offset | Size | Field |
|---|---|---|
| +0 | u32 | magic 0xa1b2c3e5 |
| +4 | u32 | sys_time_y2k |
| +8 | u32 | rtc_counter_at_sync |
| +0xc | u8 | battery % |
| +0xd | u8 | time_valid copy |

Other subsystems use the rest.

The user config is saved at most once an hour, at minute 0, and only if it changed. So changes made by the app can be
lost if the ring resets within the hour. Other subsystems may also save it right away; check the commands doc.

**Time across a reset** *(added; confirmed from global_data_init 0x826904, rtc_init 0x827998 → 0x827948, and every
caller of settings_save 0x829816)*:
- `settings_block` is in `.bss`. It is zeroed and then reloaded from FTL 0x200 at every boot. The restored time is
  therefore whatever was last **written to flash**. Then `rtc_set_next_minute_compare` overwrites
  `rtc_counter_at_sync` with the current counter. **No RTC delta is added.** The time between that save and the boot
  is lost.
- `time_valid` is restored from settings +0xd. A ring that was ever synced therefore boots with `time_valid_flag` =
  1, **even when the restored time is stale**.
- Only these call `settings_save`:
  - `global_data_init` 0x826904 at boot, when the stored block is invalid (it saves a zeroed block with the magic)
  - the first time sync (opcode 01 while not yet valid)
  - power-off 0x827626
  - reboot 0x8276ac
  - factory reset 0x8276ce
  - OTA finish 0x82e63c
  - `battery_percent_update`, when the shown battery value reaches 0

  Later time syncs, the minute tick and the hourly save (block 0x400) do not write the time. `sys_time_y2k` only
  advances at whole minutes, so even a planned reboot loses the seconds since the last minute, plus about 1-2 s.
- The result: after an **unplanned** reset (watchdog, a fault spinning in Default_Handler, a brown-out with RAM loss),
  the clock falls back to the last save point. That can be days earlier, while the ring still reports a valid time.
  History written before the next sync gets wrong timestamps.

---

## 8. Power management (DLPS) and wake sources

### 8.1 Setup, `pwr_mgr_init` 0x826946 (confirmed calls; ROM names likely)

```
platform_pm_register_cb(app_dlps_check_cb, 0)          // dlps_check_cb_reg
dlps_user_enter_cb = app_enter_dlps_config
dlps_user_exit_cb  = app_exit_dlps_config
DLPS_IORegister()      // stage 1: DLPS_IO_EnterDlpsCb (RAM 0x207e88); stage 5: DLPS_IO_ExitDlpsCb (RAM 0x207f48)
bt_power_mode_set(0)   // inferred: allow BT deep sleep
lps_mode_set(2)        // inferred: LPM_DLPS_MODE
```

### 8.2 Module registry (confirmed)

`qc_module_register` (0x830788) appends descriptors to `qc_module_table` (0x20bc14). Each descriptor holds five
function pointers:

| Offset | Field |
|---|---|
| +0x00 | init |
| +0x04 | dlps_enter |
| +0x08 | dlps_exit |
| +0x0c | dlps_allowed |
| +0x10 | wake |

| Descriptor | init | enter | exit | allowed | wake | Pin |
|---|---|---|---|---|---|---|
| HR 0x8459d8 | 0x833b52 | 0x833bfc | 0x833c34 | 0x833b5e: `[0x208544]` | 0x833bfa | I2C0 P2_4/P2_5, INT P4_1 |
| charger 0x845308 | 0x82878c | 0x8288ac | 0x8288c4 | 0x8288da: `[0x20851d]` | 0x8288e0 | P4_0 (GPIO13) |
| ADC 0x84531c | 0x828cf2 | 0x828d62 | 0x828d78 | 0x828d8e: `[0x20851e]` | none | P2_7 battery ADC |
| gsensor 0x8459bc | 0x831d14 | 0x831db2 | 0x831dc8 | 0x831dde: always 1 | 0x831e24 | P2_6 (GPIO22) |

(The descriptor words and the allowed callbacks were read again from flash with `vfy01.py words` and the disassembly.
**confirmed**)

- `app_dlps_check_cb` (0x830806) refuses sleep while the a1 raw-sensor stream state (0x209cb5) == 4, or while any
  module's `dlps_allowed` returns 0.
- `app_enter_dlps_config` and `app_exit_dlps_config` call every module's enter or exit hook. These hooks switch the
  pins between wake-capable inputs and their normal function.
- `DLPS_IO_EnterDlpsCb` saves the following into 0x20c938 / 0x20ca3c:
  - the NVIC enable and priority registers
  - SCB
  - the pinmux block 0x40000280
  - GPIO, TIM, I2C and SPI registers

  It then calls the user enter callback and sets the pads for wake. It reconfigures the SWD pins P1_0/P1_1 only when
  a flag is set.
- `DLPS_IO_ExitDlpsCb` restores everything, calls the user exit callback, re-enables the System IRQ
  (`NVIC_Init({0, prio 3, enable})`), and logs pending wake IRQs.

### 8.3 Wake sources (likely)

1. **RTC comparator:** every minute, plus OS timers (the ROM programs its own wake from the timer list).
2. **GPIO pads**, through the System IRQ. `System_Handler` (vector 16) disables IRQ0, calls each module's `wake` hook
   until one returns non-zero (which claims the wake), then clears pending.
   - accelerometer INT P2_6 (taps, motion, FIFO)
   - charger detect P4_0 (plug in or out)
   - HR sensor INT P4_1 (data ready)
3. **BLE radio events:** the ROM stack handles these.

`lps_pause_for_ms` (0x838c68) uses a "SetActiveTimer" to keep the chip awake for a set time. It is present but never
called.

---

## 9. Watchdog and reset

### 9.1 Watchdog kick (confirmed)

- `wdg_kick_timer_init` (0x8270c8) sets up TIM5 at 0x40002064:
  - period 0x04c4b3ff = 79,999,999 counts. At a 40 MHz timer clock that is 2.0 s. The 40 MHz figure is likely (SDK
    default), not read from the image.
  - interrupt enabled, NVIC line 8 ("Timer4-5" shared line; TIM5 is second-level vector 49), priority 3
- `TIM5_Handler_wdg_kick` (RAM 0x207c00) stops TIM5, calls `app_send_msg_to_apptask({type 0x19})`, then restarts
  TIM5.
- The `app` task handles type 0x19 by calling `WDG_Restart()` (ROM 0x129ee).
- The DE5B flash-erase loop also calls `WDG_Restart` directly.

The ROM or OTP sets the watchdog timeout itself. This image does not configure it, apart from the boot sequence in
9.3.

### 9.2 Software resets (confirmed calls, reason meanings inferred)

`WDG_SystemReset(mode, reason)` is ROM 0x29c. *(corrected: the table is now built from every call site in the
callgraph, 7 in total.)*

| Caller | Mode | Reason | Context |
|---|---|---|---|
| `cmd_81_set_mac` 0x82c100 | 1 | 0xd0 | after a new MAC address is written |
| `gap_bond_setup` / app_le_gap_init 0x82d514 | 1 | 0xd0 | at boot (from main): if the wanted BD address (custom identity, calibration block or default) differs from the current one, it writes the new address (0x84052c) and resets once |
| DE5B 0x5a identity write 0x82edd0 | 1 | 0xd0 | after the custom identity TLVs are saved |
| `charger_ship_mode_power_off` 0x829548 | 1 | 0xd0 | **power off** (opcode `08 01`, opcode `9c`, battery at 0 %): applies charger defaults, sets the charger IC ship mode (battery FET off, 3 tries, 20 ms apart), then waits while there is no input power. The reset happens only if a charger is connected meanwhile. Without a charger, the chip simply loses power. |
| `m_ota_write_flag` timer cb 0x82e3e6 | 1 | 0xd3 | copies `rtc_get_time()` into `sys_time_y2k` (RAM only, then lost; see 7.3) and resets. Armed for **1000 ms** by OTA finish (0x82e63c) and factory reset (0x8276ce), and for **2000 ms** by **reboot** 0x8276ac (opcode `08 00`). |
| 0x826b6e (**no callers**, dead code) | 1 | 0xd3 | sets bit 5 of AON register 2 first. Probably the SDK's "switch to OTA/DFU mode" (inferred). |
| `dfu_reset` 0x826b8a | 3 | 0xd4 (arg != 0) / 0xd5 (arg 0) | called from the GAP disconnect handler 0x82cb2a when the pending flag 0x209df8 is set |

Mode 1 most likely means "reset everything except the AON domain", and mode 3 "reset all" (Realtek `T_WDG_MODE`,
likely). The names of reasons 0xd0..0xd5 in the ROM are unknown.

*(corrected)* "Power off" is a real power-off through the charger IC's ship mode, not a reset into standby.
- The power-off routine 0x827626 sets `sys_state` = 1 only for the short time before the battery is disconnected.
- On the charger it returns at once and does nothing.
- After any reset, `qc_app_task_main` sets `sys_state` = 3 again. The other values are 1 (powering off) and 5
  (factory reset in progress, 0x8276ce).

Since the final merge, `00-known.csv`, `tools/ghidra/out/functions.csv` and the Ghidra project use the correct names:
`system_power_off` = 0x827626 (opcode `08 01`) and `system_reboot` = 0x8276ac (opcode `08 00`)
([doc 08 §5.1](08-power.md)).

### 9.3 Reset record (inferred)

`boot_reset_record_log` (0x826512) reads 16-bit AON registers 0x1c0..0x1d6.

- If the word at 0x1c4/0x1c6 is zero (cold boot), it runs a short WDG sequence: clock enable, config(1, 0, 0),
  enable, ROM call 0x200120(1), disable, ROM call 0x20011c(150), then it restores WDG_CTL. This looks like a
  watchdog/AON initialisation dance.
- Otherwise it logs `rom_get_reset_reason()` and six values. Some of them look like code addresses shifted right by
  one (PC/LR of the last fault).

This is the Realtek "hardfault record" feature. It helps with crash diagnosis, but only through the log UART.

---

## 10. Software timer inventory (confirmed creation, period and callback; roles likely)

Every create site was listed again from the decompile. All handles, periods, reload flags and callbacks in the table
below match, apart from the m_ota_write_flag restart values, now fixed. **confirmed**

ROM OS timer API. Several names in `00-known.csv` were wrong. The corrected names fit every use: create is always
followed by 0x13670, `qc_timer_delete` calls 0x136bc then 0x136e0, and the 2-argument 0x13694 takes the new period.
**likely**:

| Address | Function |
|---|---|
| 0x13634 | create(p_handle, name, id, ms, reload, cb) |
| 0x13670 | start |
| 0x13694 | restart(ms) |
| 0x136bc | stop (was "start") |
| 0x136e0 | delete (was "stop") |
| 0x13722 | state_get |

The vendor helper `qc_timer_restart(p_handle, cb, ms, reload)` (0x829e04) creates a timer named "qc_timer_restart"
the first time. After that it restarts the timer with a new period. `qc_timer_delete` stops the timer and deletes it.

| Handle | Name | Period | Reload | Callback | Role |
|---|---|---|---|---|---|
| 0x209cc0 | qc_timer_restart | 1000 | yes | 0x827bce (empty) | keep-alive tick, started 0x827bd0, stopped 0x828378 |
| 0x209cc4 | qc_timer_restart | 1000 | yes | 0x827e46 | a1 raw-sensor stream |
| 0x209cbc | qc_timer_restart | 2000 | no | 0x828348 (empty) | |
| 0x209ce8 | qc_timer_restart | 400 | no | 0x828a7a | battery % sample |
| 0x209d08 | qc_timer_restart | 100, then 1000 | yes | 0x8293a6 | charger poll, wakes qc_app |
| 0x209d14 | qc_timer_restart | 100 | yes | 0x829b7a | indication pattern player |
| 0x209d18 | qc_timer_restart | 100 | yes | 0x829ac4 -> 0x835a64 | breathing ramp |
| 0x209d44 | m_heart_rate_timer_id | 500 | yes | 0x82a726 | HR command reporting |
| 0x209d48 | qc_timer_restart | 1000 | yes | 0x82ae10 | live HR session: 60 ticks, user 0x4000, sends opcode 0x1e |
| 0x209d4c | app_ring_sport_data_id | 1000 | yes | 0x82a0a0 | sport real-time data |
| 0x209e00 | qc_timer_restart | 2000 | no | 0x82c982 | after authentication: connection-parameter mode 0 for 10 s |
| 0x20a674 | m_ble_packet_timer_id | 2000 (restart 1000) | yes | 0x82e1b8 | DE5B multi-packet reassembly timeout |
| 0x20ab88 | m_ota_write_flag_id | 2000 at create; restarted with 1000 (OTA finish, factory reset) or 2000 (reboot `08 00`) | no | 0x82e3e6 | copy time to RAM, then WDG_SystemReset(1, 0xd3) |
| 0x20bbec | battery_sample_power_on | 15000 | no | 0x82f410 | battery sample after boot |
| 0x20bbf0 | qc_timer_restart | caller | no | 0x82f4aa | delayed le_bond_pair |
| 0x20bbf4 | qc_timer_restart | caller | no | 0x82f5c8 | connection-parameter revert (0x82f52e(2, 0)) |
| 0x20bbf8 | qc_timer_restart | 5000 | no | 0x82f5ee | connection-parameter update guard |
| 0x20bc08 | con paramter update timer | 20000 (restart 5000) | no | 0x82f864 | posts IO 0x0e/1 |
| 0x20bc0c | con paramter update timer | 5000 (restart 20000) | no | 0x82f8ac | posts IO 0x0e/2 |
| 0x20bc58 | sports_mode_timer | 2000 (restart 1000) | yes | 0x830d92 | sport mode |
| 0x20bdb0 | gsensor_read_timer_id | 2000 (restart 800) | yes | 0x832fba | posts hub 0/0 |
| 0x20bdb4 | gsensor_shake_flag_timer_id | 2000 (restart 3000) | no | 0x832f62 | clear shake flag |
| 0x20bdb8 | qc_timer_restart | 30000 | no | 0x832dd2 | accelerometer start retry, at most 10 times |
| 0x20bfc8 | qc_timer_restart | 100 | yes | 0x8336cc | gesture countdown |
| 0x20bfe4 | qc_timer_restart | 250 | no | 0x8338d6 | multi-tap window |
| 0x20c020 | qc_timer_restart | 2500 | yes | 0x834078 | wear check (user 0x2) |
| 0x20c0b4 | qc_timer_restart | 1000 | yes | 0x834378 | SpO2 at minute 32 (user 0x80) |
| 0x20c0cc | qc_timer_restart | 1000 | yes | 0x8345f8 | periodic HR (user 0x10) |
| 0x20c0f0 | qc_timer_restart | 1000 | yes | 0x834aca | stress at minutes 0/30 (user 0x200) |
| 0x20c0f8 | qc_timer_restart | 1000 | yes | 0x834c54 | HRV at minute 0 (user 0x100) |
| 0x20c10c | qc_timer_restart | 1000 | yes | 0x834ec8 | temperature at minutes 0/30 (user 0x1000) |
| 0x20c8c4 | qc_timer_restart | 40 / 60 | yes | 0x838830 | HID swipe playback |
| 0x20c8c8 | qc_timer_restart | cfg_timer_minutes x 60000 | no | 0x838728 | configurable timer, posts hub type 5 |
| 0x20c8cc | qc_timer_restart | | | | only ever stopped |
| 0x20c8fc | SetActiveTimer | caller | no | 0x838c50 | unused |
| (TIM5) | hardware | 2000 | yes | 0x207c00 | watchdog kick |

---

## 11. ROM API names (likely unless the table says otherwise)

| ROM | Name | ROM | Name |
|---|---|---|---|
| 0x029c | WDG_SystemReset | 0x12958 | WDG_ClockEnable |
| 0x02a8 | memcpy (low) | 0x12976 | WDG_Config |
| 0x4926 | rom_api_call (romapi dispatcher) | 0x129ba / d4 / ee | WDG_Enable / Disable / Restart |
| 0x4a78 | sys mem config (inferred) | 0x12b70 | get reset reason |
| 0x53a4 | get OTA header addr | 0x12c30 / 8a / 0x12d4c | os_mem_alloc / zalloc / free |
| 0x5a06 / 0x5aa8 | log direct / log buffer | 0x12de0 / 0x12ed6 / 0x12f32 | os_msg_queue_create / send / recv |
| 0x5dde / 0x5e6a | trace bdaddr / string | 0x13146 | os_delay |
| 0x7b1e / 0x7b32 | ftl_load / ftl_save | 0x131c2 / fe / 0x1321c | os_sched_start / suspend / resume |
| 0x7c44 / 0x80b8 / 0x813a | ftl_init / flash_partition_addr_get / flash_partition_size_get (likely, doc 13 §1.1) | 0x13310 / 60 / 88 | os_sem_create / take / give |
| 0x8a46 | boot mode check (inferred) | 0x133ac / f4 / 0x1341c | os_mutex_create / take / give |
| 0x8a82 / 0x8ae2 | header valid / header by image id | 0x13468 | os_task_create |
| 0x8d3e | platform_random | 0x13634..0x13722 | os_timer_* (section 10) |
| 0xd206 / 0xd210 | lps_mode_pause / resume | 0x32f94 / 0x32fda / 0x33038 | btaon_fast_read_safe / write / write_safe |
| 0xd754 | lps_mode_set | 0x3df42 | bt_power_mode_set (inferred) |
| 0xd7c8 | platform_pm_register_callback | 0x3f794 | setlocale |
| 0x3f7a8.. | memcmp, strlen, memcpy, memset, memclr | 0x409b8 | exit |

The romapi numbers (called through `rom_api_call`, likely) are:

| Number | Name |
|---|---|
| 0x0100 | gap_start_bt_stack |
| 0x0107 | gap_handle_msg |
| 0x3001 | le_gap_init |
| 0x3108 | server_send_data |
| 0x3300..0x3304 | adv set_param / get / start / stop / update |
| 0x3306 | (GAP parameter set) |
| 0x3500 | le_get_conn_param |
| 0x3506 | le_disconnect |
| 0x350f | le_update_conn_param |
| 0x3600 | bond_set_param |
| 0x3602 | le_bond_pair |
| 0x3603..0x3607 | bond key / confirm functions |

---

## 12. Interactions with other subsystems (confirmed)

- **BLE / protocol (6E40, DE5B):**
  - Commands arrive in GATT write callbacks, which queue them and call `qc_app_wakeup`. `qc_app` then runs them in
    stage 0 (6E40) or stage 2 (DE5B).
  - Notifications go out through rings that `app` IO 0x0e/13 can flush.
  - Advertising and disconnect requests go to the `app` task as IO 0x0e.
- **Health sensors:** only hub messages of type 3 start and stop the HR sensor. The minute scheduler starts the
  periodic measurements.
- **Accelerometer:** a timer triggers a read every 2 s through hub type 0, then qc_app stage 1 processes it. Its INT
  pin is a DLPS wake source.
- **Charger / battery:** a module in the registry. Its 100 ms / 1 s poll timer wakes qc_app (stage 4). The
  per-minute `battery_percent_update` runs from the minute scheduler. *(corrected)* The sleep-state edge, not the
  charge state, feeds `hub_post_type5` (dropped).
- **Storage:** the FTL blocks in 7.3. History rings use `ringlog_find_*`.
- **OTA:** DE5B OTA finish, factory reset and reboot (`08 00`) all end through the `m_ota_write_flag` timer and a
  0xd3 reset. *(corrected)* Power-off (`08 01`) does not; it uses charger ship mode.

---

## 13. What this means for our app (confirmed unless marked)

1. **Set the time first, on every connection** (confirmed).
   - Opcode 01 carries the **local** date and time as BCD (`01 YY MM DD hh mm ss <b7>`). The firmware converts it to
     seconds since 2000-01-01 itself. The app does not send a Unix value here. `unix - 946684800` is only used for
     the opcode 15 history request.
   - Until the first sync, `time_valid_flag` is 0. In that state no automatic HR, SpO2, stress, HRV, temperature or
     hourly-history work runs at all, and `bound_modules_start` is skipped.
   - *(corrected)* A reset does **not** keep the time plus the RTC delta. The ring restores the time last written to
     flash (first sync, or the last planned reboot, power-off, OTA or factory reset). It keeps `time_valid` = 1, so a
     stale clock still looks valid. Re-syncing on every connection is the only protection. Treat history recorded
     between an unexpected reset and the next sync as possibly mis-timed.
   - Moving the time to another 15-minute slot (any forward jump, or a backward jump of 3 s or more) commits the
     current hour's history first (7.1). Avoid needless large corrections.
2. **Automatic measurement timing** (confirmed). All jobs are aligned to the whole minute. Each runs only if its
   enable bit is set, and the firmware default has them all off:
   - HR every `cfg_hr_interval_min` minutes (default 30; the overnight capture shows 5-minute HR samples on the test
     ring)
   - SpO2 at minute 32, HRV at minute 0
   - stress and temperature at minutes 0 and 30
   - Nothing starts while charging, while `sys_state` != 3, or while `sleep_state_cached` == 1. Temperature also
     never runs on day index 0. A job whose wear check fails stores nothing.
3. **Be careful with automatic values** (confirmed).
   - When the ring is worn but the algorithm gives no result, the jobs store random plausible values: SpO2 93..99,
     temperature 36.0/36.1, HR 40..49 or 95..104, stress/HRV 30..49.
   - They also **overwrite real readings outside fixed windows**: SpO2 below 94 → 93..96 (also for live SpO2),
     stress outside 20..65 → 30..49, HRV outside 30..50 → 30..49.
   - The app cannot tell these apart from real readings. Show such auto values as "estimates", never alert on low
     SpO2 from this ring, and treat HRV/stress values as low-information.
   - When accuracy matters, prefer the live HR session that the app starts (user 0x4000, 60 s).
4. **Config persistence:** user config changes are written to flash at most hourly, unless the command path saves
   them itself. After changing settings, avoid forcing a reboot right away. If you must reboot, re-send the settings
   afterwards.
5. **Watchdog and resets** *(corrected)*:
   - A ring whose `app` task stops for longer than the watchdog timeout resets by itself.
   - Reboot (`08 00`) resets about 2 s after the command. OTA finish and factory reset reset about 1 s after it. A
     MAC/identity change resets at once. The app should expect the link to drop, and should reconnect.
   - Power-off (`08 01`, and also `9c`) really switches the ring off through ship mode until it is put on a charger.
     It does nothing while the ring is charging.
6. **Battery:** the ring spends most of its time in DLPS. It wakes every minute, plus on sensor and charger
   interrupts. A live raw-sensor stream (a1 state 4) blocks DLPS completely, so keep those sessions short.
7. **Notifications** on the 6E40 path are limited to the MTU-3 negotiated payload (default 20). Request a larger MTU
   for faster history sync.

---

## 14. Open questions

The ROM 0x0-0x40fff is now dumped (not published; tools `romdis.py`, `romxrefs.py`). So Q1, Q4, Q5, Q9 and Q12 can
now be checked statically. ROM above 0x41000 was not read. The items are in number order. The numbers stay fixed
because other docs cite them (for example doc 11 cites Q7).

1. `rom_sys_mem_config(0x7000, 0x7400, 0)` (ROM 0x4a78): is it the heap or RAM split, and where exactly is the OS
   heap? Where the heap starts is open: see section 5.
2. The meaning of the OTP shadow patches in reset_handler.
3. Is OTP bit 0x2002dc.0 really "run application" (its clear path disables the watchdog and skips main)?
   [Doc 15 §2](15-system-images.md): the ROM calls the upper-stack entry stored in [0x2011d4] when bit 0 of
   [0x2002dc] is set.
4. The layout of the AON reset record 0x1c0..0x1d6, and the purpose of the cold-boot WDG sequence with ROM calls
   0x200120 / 0x20011c.
5. The value of the `lps_mode_set(2)` enum, and the argument meaning of `bt_power_mode_set(0)`.
6. ~~What users 0x100 and 0x200 measure.~~ Resolved by the enable bits: 0x100 = HRV (bit 3), 0x200 = stress (bit
   2), 0x80 = SpO2 (bit 1), 0x1000 = temperature (bit 4).
7. Hub type 5 events are posted but have an empty handler. Was a feature (vibration or LED feedback?) compiled out?
   Answered in [doc 11 §7](11-app-residue.md): the handler sits in a watch-UI unit whose display/touch/haptics parts
   are stubbed. The events are dropped on purpose (origin inferred). It is a good hook point for LED feedback.
8. IO type 0x0e subtype 2 (from conn-param timer B) is not handled. This may be a leftover.
9. The actual watchdog timeout value (ROM/OTP).
10. Whether 0x20e73c onward is given to the heap after BootOnce runs. Open: see section 5 (heap start) and Q1.
11. ~~What `sleep_state_cached` (0x20bd48) value 1 means.~~ Resolved (doc 13 §3.1): 1 = **lockout** (off the finger
    2+ min, or activity < 2/min for more than 150 min). Asleep is 2-4, so HR all night is expected.
12. Whether the ROM `os_timer_delete` clears the handle. `qc_timer_restart` re-creates the timer only when the handle
    is 0.

---

## Appendix A: function list for this subsystem (see the CSV for all rows)

- **Startup:**
  - image_entry 0x826400, __main 0x826408, __rt_lib_init 0x826434, __rt_entry 0x82643c
  - data_bss_init 0x826450, scatter_init_empty_region 0x826470, get_image_entry_by_id 0x826490
  - rom_param_200484_set 0x8264de (unused), user_hook_trampoline 0x826506, boot_reset_record_log 0x826512
  - app_pre_main 0x826612, reset_handler 0x826664, app_main_entry 0x838b46
  - random_seed_init 0x838b34, print_sdk_lib_version 0x8441f8, bootonce_install_vectors 0x20e73c
- **Main / init:**
  - main 0x82698c, global_data_init 0x826904, driver_init 0x826938, pwr_mgr_init 0x826946
  - task_init 0x826970, overlay_load 0x8269e4, overlay_get_current 0x826a2e
- **Tasks:**
  - app_main_task 0x826804, app_task_init 0x82687e, app_send_msg_to_apptask 0x826898
  - app_handle_io_msg 0x82cebe, app_handle_gap_msg 0x82cdc0, app_handle_wristband_msg 0x82d0de
  - app_req_disconnect 0x82d1f6, app_ble_vars_init 0x82d08c
  - qc_app_task_init 0x827372, qc_app_task_main 0x8272ce, qc_modules_init 0x827282, qc_app_wakeup 0x827128
  - hub_task_init 0x827488, hub_task_main 0x827462, hub_msg_dispatch 0x82741c, send_msg_to_hub_task 0x8274b8
  - hub_type5_nop 0x83378c, hub_post_type5 0x833966
- **Time:**
  - rtc_init 0x827998, rtc_set_next_minute_compare 0x827948, RTC_Handler 0x8279ce
  - rtc_check_compare 0x827a38, rtc_get_time 0x827a8e, rtc_set_compare 0x827b16
  - unix_to_y2k_seconds 0x827afc, rtc_get_day_index 0x828696, minute_of_day 0x8286a6
  - RTC_GetINTStatus 0x8392a0, RTC_ClearCompINT 0x8392fc, RTC_ClearOverflowINT 0x83931c
  - minute_scheduler 0x8271b2, daily_midnight_tasks 0x8275f6
  - sleep_state_edge_poll 0x827170, sleep_state_flag_set/clear 0x827138/0x827158 (renamed from charge_state_*)
  - (other subsystems, referenced here) cmd_01_set_time 0x82a96a, datetime_to_secs2000 0x828618 (was
    bcd_datetime_to_seconds), bcd_to_bin 0x82e02c, time_set 0x827a80, battery_percent_update 0x828abe
- **Reset paths:** charger_ship_mode_power_off 0x829548, ota_reboot_timer_cb 0x82e3e6, dfu_switch_reset_unused
  0x826b6e, aon_reg2_bit5_set 0x826b30, dfu_reset 0x826b8a
- **Storage:** settings_load/save 0x8297f6/0x829816, cfg400_* 0x8296f4..0x829768 and 0x82754a,
  ftl_load_sensor_calib 0x8297ac, ringlog_find_backward/first_used 0x82993a/0x829982.
- **Power:**
  - System_Handler 0x83083c, app_dlps_check_cb 0x830806, app_enter/exit_dlps_config 0x8307be/0x8307e2
  - qc_module_register 0x830788, qc_modules_call_init 0x83079a, qc_modules_register_all 0x83086e
  - DLPS_IORegister 0x838cc4, DLPS_IO_Enter/ExitDlpsCb 0x207e88/0x207f48
  - lps_pause_for_ms 0x838c68, lps_pause_timeout_cb 0x838c50
- **ISRs:** TIM5_Handler_wdg_kick 0x207c00, GPIO_Group3/2/1/0_Handler 0x207c44/8c/0x207cd4/0x207d14,
  Default_Handler 0x838ae0, wdg_kick_timer_init 0x8270c8.
- **Timers:** qc_timer_restart 0x829e04, qc_timer_delete 0x829e30, cmd_timers_init 0x82a75e.
- **Drivers:**
  - NVIC_Init 0x838ce0, Pinmux_Config 0x838dd6, Pad_Config 0x838df4, RCC_PeriphClockCmd 0x83936c
  - GPIO_* 0x839ae4..0x839be2, ADC_* 0x839c68..0x839e6e, TIM_* 0x839f84..0x83a090
- **Libc / runtime:**
  - malloc/calloc/realloc/free 0x838b90..0x838c3c, rand 0x8267cc, srand 0x83de44, _rand_init 0x83de70
  - strcat 0x83df20, __set_errno 0x83efd4, __ARM_common_switch8 0x8405c0
  - __aeabi_* division and floating point (CSV)
- **Empty hooks:** hook_nop_* (17), hook_ret0/ret1, qc_printf_stub.
