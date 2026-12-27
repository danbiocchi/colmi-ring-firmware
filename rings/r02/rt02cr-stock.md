# COLMi R02 RT02CR_V3.1 stock application map

[Owner report #1](https://github.com/danbiocchi/colmi-ring-firmware/issues/1)
records hardware `RT02CR_V3.1` and firmware `RT02CR_3.12.01_260428` from
Device Information. The vendor package below is a later version for the
same board string. This map traces application startup, both Bluetooth services, storage,
sensor reporting and power on these two builds only. No custom image or
installation is proposed.

## Vendor file

| Reference | Bytes | SHA-256 |
|---|---:|---|
| 3.12.02 vendor package `RT02CR_3.12.02_260824.bin` | 138016 | `b58fd30355d9c88ff7a8331c83e4c3d2808fa0463d8f03f27f4d7191a5b750b0` |
| 3.12.01 peer application `rt02cr-installed-partition.bin` | 136956 | `764da64eb02b56b090a8e9f4372a5e1f6f4c7ff13107513eaa7543a1abca58d9` |

The [vendor file record](https://github.com/akashanand617/R02Ring/blob/b5deb0fc724bc09b36c55daffad763d2e33377a0/firmware/PROVENANCE.md)
agrees with the digest calculated on two computers. In the vendor file
the firmware string begins at 0x10, the board string at 0x30 and the
application at 0x50. The earlier application comes from a
[separate ring](https://github.com/akashanand617/R02Ring/tree/b5deb0fc724bc09b36c55daffad763d2e33377a0/firmware/research/2026-10-10).
Its version comes from the accompanying reports. A digest identifies
the file. It cannot establish the contents of the owner's ring.

## Check a local copy

This read-only check needs Python 3.8 or newer and just one of the two
files. Run it beside the vendor file as shown. For the peer application,
change the first line to `python3 -I -B - rt02cr-installed-partition.bin <<'PY'`.
It checks the file, the application header and two Bluetooth service tables,
the battery and sleep command branches, a day record descriptor and
fourteen direct Thumb calls. Eleven use file offsets, two target absolute ROM addresses and one executes
from a startup copy in RAM. All multibyte fields are little-endian.
The addresses alone cannot prove the roles assigned to the routines below.

```sh
python3 -I -B - <<'PY'
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from uuid import UUID
import sys

if len(sys.argv) > 2:
    raise SystemExit("Give one reference file")
path = Path(sys.argv[1] if len(sys.argv) == 2 else "RT02CR_3.12.02_260824.bin")
with path.open("rb") as f:
    data = f.read(138017)
pins = {
    (138016, "b58fd30355d9c88ff7a8331c83e4c3d2808fa0463d8f03f27f4d7191a5b750b0"): 80,
    (136956, "764da64eb02b56b090a8e9f4372a5e1f6f4c7ff13107513eaa7543a1abca58d9"): 0,
}
prefix = pins.get((len(data), sha256(data).hexdigest()))
if prefix is None:
    raise SystemExit("Different file")
if prefix and not (data.startswith(b"RT02CR_3.12.02_260824", 16)
                   and data.startswith(b"RT02CR_V3.1", 48)):
    raise SystemExit("Different revision")
if unpack_from("<4I", data, prefix+28) != (0x826400, 0x826400, 0, 0x826000):
    raise SystemExit("Different application header")
bias = 0x826000 - prefix

def check_call(site, target, pc=None):
    # Decode a Thumb BL immediate at an even file offset. Target is absolute.
    a, b = unpack_from("<HH", data, site)
    if site % 2 or a & 0xf800 != 0xf000 or b & 0xd000 != 0xd000:
        raise SystemExit(f"Expected BL at {site:#x}")
    sign = (a >> 10) & 1
    i1 = 1 ^ sign ^ ((b >> 13) & 1)
    i2 = 1 ^ sign ^ ((b >> 11) & 1)
    delta = (i1 << 23) | (i2 << 22) | ((a & 1023) << 12) | ((b & 2047) << 1)
    actual = (bias + site if pc is None else pc) + 4 + delta - (sign << 24)
    if actual != target:
        raise SystemExit(f"At {site:#x} got {actual:#x}, expected {target:#x}")

# The service UUID is referenced from row 0. The write callback is
# the second Thumb pointer immediately following six 28-byte rows.
def service(table, callback, suffix, primary, write, notify):
    def uuid(short):
        return UUID(short + suffix).bytes[::-1]
    address, = unpack_from("<I", data, table+20)
    if address != bias+table-16 or data[table-16:table] != uuid(primary):
        raise SystemExit("Unexpected service UUID")
    rows = [(0x800, b"\x00\x28", 16), (2, b"\x03\x28\x0c", 1),
            (5, uuid(write), 0), (2, b"\x03\x28\x10", 1),
            (5, uuid(notify), 0), (18, b"\x02\x29", 2)]
    for i, (flags, value, size) in enumerate(rows):
        if unpack_from("<H16sH", data, table+28*i) != (flags, value.ljust(16, b"\0"), size):
            raise SystemExit(f"Unexpected attribute {i}")
    if unpack_from("<I", data, table+6*28+4)[0] != bias+callback+1:
        raise SystemExit("Unexpected write callback")

service(0x1f25c if prefix else 0x1ee40, 0x7ace if prefix else 0x7852,
        "-b5a3-f393-e0a9-e50e24dcca9e", "6e40fff0", "6e400002", "6e400003")
service(0x1f198 if prefix else 0x1ed7c, 0x79b6 if prefix else 0x773a,
        "-d711-4e47-af26-65e3012a5dc7", "de5bf728", "de5bf72a", "de5bf729")

def case(table, count, index, entry):
    if data[table] != count or not 0 <= index < count:
        raise SystemExit("Unexpected switch bounds")
    if table + 2*data[table+1+index] != entry:
        raise SystemExit("Unexpected case target")

case(0x58a8 if prefix else 0x563c, 39 if prefix else 40, 3, 0x5a54 if prefix else 0x57e8)
case(0x90b2 if prefix else 0x8e32, 11 if prefix else 9, 0x27-0x22, 0x91b6 if prefix else 0x8eac)
descriptor = 0x1f6c8 if prefix else 0x1f2ac
if unpack_from("<IIHH", data, descriptor) != (0x876000, 4096, 2048, 128):
    raise SystemExit("Unexpected day record descriptor")

# File offsets in each pair. Columns are .02 and .01 respectively.
calls = [
    ((0x758, 0x4a0), (0x708, 0x450)),       # initialization
    ((0x7b0a, 0x5c22), (0x788e, 0x59a4)),   # UART
    ((0x5a56, 0x4aa0), (0x57ea, 0x4950)),   # battery builder
    ((0x79f4, 0x823e), (0x7778, 0x7fc2)),   # history
    ((0x91c4, 0x8faa), (0x8eba, 0x8d2c)),   # day builder
    ((0x8fe0, 0xb61c), (0x8d62, 0xb328)),   # record lookup
    ((0x1df58, 0x1a958), (0x1db3c, 0x1a53c)), # configuration
    ((0x1f14, 0xcc32), (0x1e70, 0xc93e)),   # motion
    ((0xf370, 0xee50), (0xefa8, 0xeaa0)),   # optical report
    ((0xa00, 0x996), (0x9b0, 0x946)),       # power setup
    ((0x152e, 0xcb5e), (0x14be, 0xc86a)),   # wake request
]
for pair in calls:
    site, target = pair[0 if prefix else 1]
    check_call(site, bias + target)
check_call(0x37b4 if prefix else 0x36d4, 0x7b1e)  # ROM load
check_call(0x9ba if prefix else 0x96a, 0xd754)     # ROM power mode

# The GPIO call executes from RAM. Its source offset alone gives the wrong PC.
length, source, ram = unpack_from("<3I", data, prefix + 0x718)
vectors, handler = (0x20be0, 0xbb6a) if prefix else (0x207c0, 0xb876)
pointer, = unpack_from("<I", data, vectors + 4*(16+27))
offset = (pointer & ~1) - ram
if pointer != 0x207c8d or not 0 <= offset <= length - 0x36:
    raise SystemExit("Unexpected RAM vector")
check_call(source-bias+offset+0x32, bias+handler, ram+offset+0x32)
print("3.12.02 vendor" if prefix else "3.12.01 peer", "matched header, services, cases, descriptor and 14 calls")
PY
```

## Selected application paths

Compare either file with the digest above. Inspect the 3.12.02 startup stub with GNU Arm binutils.

```sh
arm-none-eabi-objdump -D -b binary -m arm -Mforce-thumb \
  --start-address=0x450 --stop-address=0x458 RT02CR_3.12.02_260824.bin
```

The map covers boot inside the application, normal Bluetooth traffic,
persistent state, sensor acquisition and power. It does not claim an
exhaustive opcode catalog or establish ROM behavior, recovery, charger
safety or compatibility with another board.

The Python check above uses only static bytes. The emulation observations
below are supplementary results from separate local tests. The fixtures
are outside this submission. The check does not reproduce those runs.

## Application startup and tasks

Hex **file offsets** include the 80-byte prefix on .02 only. For Thumb
pointers into flash code, clear bit zero and subtract
`0x825fb0` (.02) or `0x826000` (.01). ROM names follow the
[Realtek SDK symbols](https://github.com/atc1441/ATC_RTL_BLE_OEPL/blob/6b3b782c2781bc8adccef9a68485b1b58cda068a/ATC_RTL_BLE_OEPL_8762ESL/sdk/lib/rom_symbol_gcc.axf).

| Landmark | 3.12.02 vendor | 3.12.01 application |
|---|---|---|
| Entry stub → routine | 450 → 6b4 | 400 → 664 |
| Pre-main and main callback targets | 662, 128fe | 612, 124e2 |
| Initialization call → routine, descriptor table | 758 → 4a0, 768 | 708 → 450, 718 |
| Two copy calls, clear call | 4a8, 4b2, 4ba | 458, 462, 46a |
| Main → runtime stub, stack setup → initializer | 12938 → 458, 494 → 9dc | 1251c → 408, 444 → 98c |
| BLE, power, task registration and scheduler calls | 9fc, a00 → 996, a04, a08 | 9ac, 9b0 → 946, 9b4, 9b8 |
| Creation calls → entry arguments for `app`, `qc_app`, `hub` | 8e2 → 854, 13e6 → 131e, 14b6 → 1466 | 892 → 804, 1386 → 12c6, 1446 → 13f6 |
| `qc_app` wait, dispatch, motion consumer, loop back | 135c, 1366, 136e, 139a | 12fc, 1306, 130e, 133a |

Entry returns if `check_hci_mode_flag` returns nonzero or bit zero
at RAM address `0x2002dc` is clear. Otherwise it registers callbacks for
ROM and calls initialization. Two table triples (length, source,
destination) specify copies to RAM at `0x207c00` and
`0x2084b0`. The next pair specifies a clear ending at
`0x20e734` (.02) or `0x20e71c` (.01), exclusive.

Main retests the bit before runtime setup. `os_task_create` takes
the name in R1 and entry in R2. A zero semaphore result repeats the wait.
A nonzero result reaches dispatch and motion processing. ROM handoff and scheduling remain
unverified.

## Configuration and persistent application state

| Landmark | 3.12.02 vendor | 3.12.01 application |
|---|---|---|
| Reader call → lookup, item comparison | 1df58 → 1a958, 1a9aa | 1db3c → 1a53c, 1a58e |
| Item call → builder, builder call → writer | 1a322 → 1a770, 1a8e2 → 1a4f0 | 19f06 → 1a354, 1a4c6 → 1a0d4 |
| FTL load, save at logical offset 0 (228 bytes) | 37b4, 37a6 | 36d4, 36c6 |
| Startup loader and conditional save calls | 956 → 37f6, 96c → 3816 | 906 → 3716, 91c → 3736 |
| FTL load, save at 512 (100 bytes) | 3800, 3826 | 3720, 3746 |
| FTL load, save at 1024 (352 bytes) | 3700, 3738 | 3620, 3658 |
| Clock word store, separate 352-byte save call | 121c, 3760 | 11cc, 3680 |

Configuration lookup compares tag, width and the second of two equal-length
spans. The reader retrieves the first on a match. The writer
copies neighboring data in a shared sector outside both files. The
builder returns success without checking the writer's result.

The startup loader compares the first word of the 100-byte record with
0xa1b2c3e5. On mismatch it clears the RAM buffer, restores the marker
and requests a save. The load and save calls for the 228-byte record
target absolute ROM addresses 0x7b1e and 0x7b32.

The [flash translation layer](https://github.com/atc1441/ATC_RTL_BLE_OEPL/blob/6b3b782c2781bc8adccef9a68485b1b58cda068a/ATC_RTL_BLE_OEPL_8762ESL/sdk/inc/platform/ftl.h#L107-L136)
(FTL) uses logical offsets and byte counts, shown in decimal. The clock
updates a word at +4 in the 100-byte RAM buffer. A separate 352-byte comparison skips
saving on equality. Neither path establishes physical placement, record
ownership, atomicity or recovery after interruption.

## Bluetooth command channel (6E40)

The first service, `6e40fff0`, has six attributes including
`6e400002` at index 2 (write with or without response),
`6e400003` at index 4 (notify) and the configuration descriptor at index 5.
All three UUIDs end in `-b5a3-f393-e0a9-e50e24dcca9e`.
Each service has six 28-byte rows. The declaration rows at indices 1
and 3 have property bytes 0x0c (write) and 0x10 (notify). The UUID
bytes in the following rows are in reverse order relative to the UUID
text. For both services the second callback pointer at table + 172
(decimal) points to the write callback with the Thumb bit set.
The write callback forwards attribute 2. A state flag and a length
check gate the 16-byte dispatcher. Opcode 3 branches to the battery
reply builder and 0x69 calls the measurement handler. The A1 path
copies a frame to a ten-slot input queue. Each packet starts at queue base + 4 +
16 times the slot index. The task reads its first byte as the opcode.

| Landmark | 3.12.02 vendor | 3.12.01 application |
|---|---|---|
| First registration, attribute table | 76c2 → 7b40, 1f25c | 7446 → 78c4, 1ee40 |
| Add service wrapper call | 7b5a → 15824 | 78de → 15408 |
| Write callback, attribute 2 call | 7ace, 7b0a → 5c22 | 7852, 788e → 59a4 |
| Gate, state byte (RAM) | 5c22, 208c44 | 59a4, 208c40 |
| Command dispatcher, measurement call | 5882, 5a66 → 52a0 | 5616, 5812 → 50a8 |
| A1 input enqueue, queue (RAM) | 5c0c → 4cbc, 209d50 | 598e → 4b6c, 209d40 |
| Battery byte-zero switch, case 3, builder | 5894, 5a54, 4aa0 | 5628, 57e8, 4950 |
| qc_app dispatcher, A1 handler | 1366 → 657c, 6688 → 2104 | 1306 → 6300, 640c → 2060 |
| A1 timer helper call, reporting callback | 22a4 → 3e04, 1e4a | 2200 → 3cb8, 1da6 |
| Raw read, subtype 3 enqueue | 1f14 → cc32, 1f7a → 7e30 | 1e70 → c93e, 1ed6 → 7bb4 |
| Measurement handler, mode 13 branch target | 52a0, 53f8 | 50a8, 51b8 |
| Start work constructor, queue call, dispatcher | dd04, 14d2, 1420 | da14, 1462, 13b0 |
| Report callback, two serializer calls | f308, f524, f662 | ef42, f114, f252 |
| Frame constructor, checksum, enqueue | 6828, 3fe8, 7e30 | 65ac, 3e98, 7bb4 |
| App case 13 calls queue consumer | 70f4 → 7e64 | 6e78 → 7be8 |
| App message dispatcher, fixed queue (RAM) | 6e9a, 209e54 | 6c1e, 209e44 |
| Notification helper, send wrapper | 7e7a → 7dc4, 7dd8 → 158ee | 7bfe → 7b48, 7b5c → 154d2 |
| Registered callback, follow-up helper | 6f28, 7dfe | 6cac, 7b82 |

For opcode 3, start at the byte-zero switch. The helper at
1a378 / 19f5c reads the count byte at 58a8 / 563c and uses a
halfword offset for each case. For example, on 3.12.02 the byte at
58a8 + 1 + 3 is d6. Thus 58a8 + 2 * d6 = 5a54. The call at 5a56
enters the battery builder. The history switch below uses the same
helper with a different index.

Battery opcode `0x03` returns a stored level capped at
100 and a separate flag in bytes 1 and 2. Fixed reports carry the low byte
of the sum of bytes 0 through 14 at byte 15.

A1 checks the same bit returned in battery byte 2. With that bit
clear, subcommand 4 requests a 1000 ms timer and calls the report
directly. Subtype 3 packs three big-endian 16-bit words in bytes
2 through 7. Physical orientation remains unknown.

Mode 13 starts with opcode `0x69`. Synthetic runs show byte 3 advancing even when the signed
little-endian vector in bytes 9 through 14 repeats.

The fixed queue copies 16 bytes when link state equals
2 and can schedule app work (14, 13). An immediate send result of 1
advances its read cursor. A later callback can repost pending work.
Neither establishes receipt or sample freshness.

### UART callback cross-check

On each build, emulated writes to attribute 2 exercised five battery,
five A1 and five mode 13 cases. A gate value of 1 stopped the tested
battery and A1 requests before dispatch. With the gate clear, a link
state of zero allowed frame construction but prevented outgoing queue copies.

For A1 subcommand 4 the callback queued the request without emitting
a report. Running the input task once with the battery flag clear
posted hub work (3, 2, 65535) and (3, 1, 2048), requested the timer
and emitted subtypes 1, 2, 3 and 5 in order. With the flag set the
only response began with A1 FF. An immediate second task pass generated
no new reports. Tests included the wrap from input slot 9 to 0 and
output slot 127 to 0.

For battery and A1, replaying captured app work through the dispatcher
passed the queued bytes in order to a simulated notification call.
For mode 13, four sensor configurations produced identical five-frame
sequences via the write callback and direct handler entry for the same
synthetic input. A separate unready case returned status 2.

The tests use synthetic RAM and manual task scheduling. They substitute
ROM services, timer and sensor operations and the radio. The A1 vector
is injected at the reader and the hub task is not run. Mode 13 uses
simulated peripheral reads and a fixed scalar metric. No timing or
delivery on hardware is inferred.

## Bluetooth history channel (DE5B)

The second GATT service has six attributes. Its UUID starts with
`de5bf728`. Index 2 (`de5bf72a`) accepts writes and index 4
(`de5bf729`) supports notifications. The common suffix is
`-d711-4e47-af26-65e3012a5dc7`. Index 5 configures notifications.

| Landmark | 3.12.02 vendor | 3.12.01 application |
|---|---|---|
| Registration call, attribute table | 76ce → 7a2a, 1f198 | 7452 → 77ae, 1ed7c |
| Registration wrapper, write callback | 7a44 → 15824, 79b6 | 77c8 → 15408, 773a |
| Index 2 call, frame marker comparison | 79f4 → 823e, 8266 | 7778 → 7fc2, 7fea |
| Frame comparison calls | 82ac and 82dc → 813a | 8030 and 8060 → 7ebe |
| Conditional command staging | 8192 → 878e | 7f16 → 8512 |
| Command state (RAM), task dispatch | 20b7a4, 1374 → 905c | 20b794, 1314 → 8dde |
| Switch table, case 0x27, builder call | 90b2, 91b6, 91c4 → 8faa | 8e32, 8eac, 8eba → 8d2c |
| Current day, record lookup | 8fc2 → 2696, 8fe0 → b61c | 8d44 → 25f2, 8d62 → b328 |
| Response framing, outgoing queue (RAM) | 9050 → 7f34, 20a65c | 8dd2 → 7cb8, 20a64c |
| Queue consumer call, notification wrapper | 7ed0 → 7a64, 7a78 → 158ee | 7c54 → 77e8, 77fc → 154d2 |

For an ordinary sleep-history frame the first byte is `0xbc` and the
second is `0x27`. The staging routine stores the command at state + 1,
copies the payload through the pointer at +4 and stores its length at
+12. The task dispatches on the stored command. Subtracting 0x22 from 0x27 gives
index 5. After the count byte the table holds offsets in halfwords
relative to the table. On 3.12.02 the byte at 90b2 + 1 + 5 is 82,
so 90b2 + 2 * 82 = 91b6. On 3.12.01 the byte at 8e32 + 1 + 5 is
3d, so 8e32 + 2 * 3d = 8eac. The selected case passes the first payload byte
to the builder.

The builder caps the requested age at six and visits each day through
today. It skips empty days. Payload byte zero counts records. Each
record carries age, body length (4 + twice the pair count), two
little-endian 16-bit fields interpreted as times, then byte pairs from
two separate arrays.
The day index wraps at 16 bits.

### Sleep record lookup

| Landmark | 3.12.02 vendor | 3.12.01 application |
|---|---|---|
| Day reader, status test, current record producer | b61c, 1e994, 1e0f4 | b328, 1e578, 1dcd8 |
| Status byte, record cursor (RAM) | 20ce04, 20bd3c | 20cdec, 20bd2c |
| Record descriptor, lookup call | 1f6c8, b646 → 393a | 1f2ac, b352 → 385a |
| Copy call on hit, clear call on miss | b652, b65c | b35e, b368 |
| Task stores zero at command state + 1 | 932e | 9040 |

For today's key and status 1 or 2 the reader calls a separate producer.
Otherwise it checks the 32-bit key at the record cursor. The descriptor
gives base 0x876000, span 4096 bytes and stride 128 bytes. For a miss at
an interior slot it searches backward, wrapping at the base. For a miss
at the base it starts the scan at slot 16. A hit requests a 100-byte
copy via ROM 0x2a8. A miss requests a 100-byte clear via ROM 0x3f918.

Eight emulated lookups per build checked the sequence of key reads and
the selected source, including duplicate keys, wrap and a full miss.
Five response fixtures (empty, current, sparse, day wrap and seven days)
ran three ways on each build. The first two entered the builder directly
or dispatched an already staged one-byte request with a mock day reader.
The third dispatched through the stock lookup over a synthetic page.
Each checked the payload at the framing call. A second dispatch on the
same RAM without a new request made no further lookup or framing call.

The clock, current record producer, ROM copy and clear, and framing
were simulated where reached. These tests establish application logic.
They cannot establish physical storage contents, concurrent behavior,
radio delivery or the accuracy of sleep estimates.

## Sensors and power

### Motion acquisition and reporting

| Landmark | 3.12.02 | 3.12.01 |
|---|---|---|
| Probe, target 0x1f read, ID comparison | c16a, c1ba, c1c0 | be76, bec6, becc |
| Selector, ID 0x23 initializer | c214, bf50 | bf20, bc5c |
| Motion state (RAM), ID 0x23 producer path | 20bd98, c356 | 20bd88, c062 |
| FIFO status, count limit, burst read | c360, c372, c39a | c06c, c07e, c0a6 |
| Compare end, split copy calls, cursor store | c440, c32c, c344, c4e8 | c14c, c038, c050, c1f4 |
| Raw reader, active FIFO call, inactive repeat | cc32, cc46, cc92 | c93e, c952, c99e |
| A1 timer request, callback, reader call, enqueue call | 22a4, 1e4a, 1f14, 1f7a | 2200, 1da6, 1e70, 1ed6 |

The target 0x19 probe can bypass 0x1f. At 0x1f, the unchecked
register-zero read could leave a stale 0x23 in the shared ID byte.
Alternatives include 0x44 and 0x48. The fitted part remains unknown.

On the ID 0x23 path both reads call bc6a / b976. On success the
producer shifts the register 0x0c byte left and right by 25 bits,
keeping the low seven bits, and caps the count at 32. Zero skips
publication. For a nonempty batch it multiplies the count by six
before requesting that many bytes from register 0x3f.

The producer and consumer cursors are halfwords at motion state +56
and +58. The buffer starts at +60 (decimal byte offsets). The code
compares the proposed end with 255 + 237 = 492 bytes. At or beyond
that limit the copy splits. For example, two complete frames starting
at byte 486 put six bytes at the tail and six at the head. The new
producer cursor is 6. A full lap can leave the cursors equal.

With the battery flag clear, A1 subcommand 4 requests a 1000 ms timer.
The callback packs one vector high byte first. Inactive reads repeat the previous buffer
entry. Active reads attempt FIFO acquisition. The packet omits sample
sequence and reader status, so freshness remains unknown.

### Optical selection and measurement reports

| Landmark | 3.12.02 | 3.12.01 |
|---|---|---|
| ID check, driver entry, selector table | f7ce, 10e1e, 1f7c0 | f3b6, 10a06, 1f3a4 |
| Initializers for selectors 0 and 1 | feda, ff3a | fab6, fb16 |
| Register 0x7b argument, write wrapper | 124be, ee12 | 120a6, ea62 |
| FIFO parser, motion helper call, serializer call | 11994, f370, f524 | 1157c, efa8, f114 |

Optical target 0x33 shares the motion I2C controller. Register 0x7b control selects
zero, 0x5a or 0xa5. In simulated idle starts for mode 13, optical
IDs 0x25 and 0x27 with variants 0x10 or 0x30
selected initializer zero. A later invalid ID could skip initialization
despite acknowledgement. In a simulation with five motion slots and ten
reports, the final five repeated the fifth vector. Physical output and
radio delivery remain unknown.

### Sleep and battery

| Landmark | 3.12.02 | 3.12.01 |
|---|---|---|
| Motion stop, wake, deferred service | cbb0, cb5e, cab8 | c8bc, c86a, c7c4 |
| Stop, wake and deferred service calls | 150a, 152e, d04e | 149a, 14be, cd60 |
| Wake and stop flag stores | cbac, cbcc | c8b8, c8d8 |
| Deferred wake test, configuration call, ID 0x23 initializer call | cac0, cacc, c040 | c7cc, c7d8, bd4c |
| Deferred stop test, cursor copy, shutdown selector call | cae0, cafa, cafc | c7ec, c806, c808 |
| ID 0x23 register 0x11 write, read, comparison | be44, be50, be5a | bb50, bb5c, bb66 |
| Vector source, system interrupt, GPIO group 2 before RAM copy | 20be0, a798, 20d54 | 207c0, a4a8, 20934 |
| Bit 22 handler, motion state helper | bb6a, cfaa | b876, ccbc |
| Power setup, STORE and PEND before RAM copy | 996, 20f50, 21010 | 946, 20b30, 20bf0 |
| Battery builder, level getter, flag getter | 4aa0, 2c36, 2dae | 4950, 2b76, 2cee |
| Status poll, event branch | 3288, 34d0 | 31b8, 33e2 |
| Stored level reload, repeated poll, ROM call | 2bea, 356e, 3582 | 2ae4, 348a, 349e |

The flag block starts at motion state +48 (decimal). The wake path
copies the producer cursor to the consumer and sets flag byte 3.
The stop request sets byte 4. When both are set, deferred service
clears byte 3, calls configuration and returns before testing byte 4.
The ID 0x23 configuration calls the initializer at bf50 / bc5c.

When the service handles stop it also aligns the cursors. Either
alignment can discard unread motion. For ID 0x23 the shutdown path
requests 0x80 at register 0x11, reads it back and compares the result
with 0x40. The reason for the different values is unknown. The
comparison cannot establish that the device suspended.

System interrupt callbacks for pads 33 and 32 can return early before
the pad 22 check.
The [GPIO group 2 vector](https://github.com/atc1441/ATC_RTL_BLE_OEPL/blob/6b3b782c2781bc8adccef9a68485b1b58cda068a/ATC_RTL_BLE_OEPL_8762ESL/sdk/src/mcu/rtl876x/arm/startup_rtl876x_gcc.s#L55-L103)
at IRQ 27 separately points to 0x207c8d. The copied handler tests bit
22 and can set motion state. This does not identify the physical source
of a particular wake.

At 9ba / 96a the app requests mode 2 (DLPS PFM) via ROM 0xd754. STORE and PEND request
software and pinmux control changes on pads 20 through 22. Physical
switching and sleep entry remain unverified.

The command 3 reply contains a stored level capped at 100 and a separately read
flag bit. Poll errors and clear bits can follow the same branch.
Before setting the flag on this path, 3.12.01 adds a second check at
3270. Neither field establishes cell voltage, charging or protection.

A stored level of zero can lead to a separate wait if the mode is not
4 and the flag is clear. After earlier checks, this loop repeats the
status poll until it observes bit 1 set. It then calls ROM 0x29c with
arguments 1 and 208. The application bytes do not show what ROM does.
