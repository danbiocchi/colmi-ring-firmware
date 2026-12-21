"""ringread.py -- READ-ONLY memory reads from a Colmi R09 over Bluetooth, (read plan: not published).

Sends only `c0` (memory read) and, in phase E only, `69 0e d0 d1` (timed SpO2). Nothing else can be sent: the
allow-list is checked in Reader._send, the single place a frame is written. Every read must lie wholly inside the
ranges of the phase being run; peripheral and system-register space is refused always.

    python -I ringread.py --phase A --address AA:BB:CC:DD:EE:FF --label spare --fw FW
    python -I ringread.py --phase A --emu FW --label test --fw FW      (fake ring, no Bluetooth)
    python -I ringread.py --phase B --dry-run --fw FW                   (print frames, send nothing)

Phases: A app image | B flash outside it | C1 ROM 0x0-0x40fff | C2 probe ROM end (may reboot the ring) |
C3 ROM 0x41000-<--rom-end> | D RAM 0x200000-0x20ffff | E timed-SpO2 sample capture (ring worn).
Output: out/ring-dumps/<label>/<timestamp>-<phase>/ (.bin per range + manifest.json). Never uploaded.
"""
import argparse, asyncio, datetime, hashlib, json, math, os, struct, sys, time

C0, OP69, SPO2_TIMED = 0xC0, 0x69, 0x0E
MAX_LEN, FRAME_DATA = 512, 14
CTRL_FLAG_OFF, NOT_READY = 2, 0x80          # image header ctrl_flag low byte, bit 7 not_ready (doc 09 section 1)
CHAR_WRITE = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"
CHAR_NOTIFY = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"
CHAR_FW_REV = "00002a26-0000-1000-8000-00805f9b34fb"
EXPECTED_FW = "3.00.03_260929"
IMAGE_BASE, FILE_HDR = 0x826000, 0x50
FORBIDDEN = [(0x40000000, 0x50000000), (0xE0000000, 0x100000000)]
RAM = (0x200000, 0x210000)
ROM_KNOWN_END, ROM_MAX = 0x41000, 0x80000
PROBE_STEP = 0x1000
REPLY_TIMEOUT = 3.0
HDR_CTX = 0x208550                     # hr_drv_ctx; +0x0c = current sample block pointer B
LIB_STATE = (0x20DC5C, 0x20DF20)       # SpO2 library state (smoother 0x20de84, valid flag 0x20df0c)
MODE_FLAG = 0x20C11A                   # hr_manual_flag: library mode 1 if set, else 2


class UnsafeCommand(Exception):
    pass


class RingLost(Exception):
    """The ring stopped answering or disconnected (after a read of an address with nothing behind it, it reboots)."""


class ReadFailed(Exception):
    pass


def frame(body):
    b = bytes(body) + bytes(15 - len(body))
    return b + bytes([sum(b) & 0xFF])


def c0_frame(addr, n):
    return frame(bytes([C0]) + struct.pack(">II", addr, n))


def frames_for(n):
    return math.ceil((n or 16) / FRAME_DATA)


def app_end(fw_bytes):
    return IMAGE_BASE + len(fw_bytes) - FILE_HDR


def phase_ranges(phase, fw_len=None, rom_end=None):
    """(name, start, end) ranges a phase reads; end is exclusive."""
    end = IMAGE_BASE + (fw_len - FILE_HDR if fw_len else 0x21E0C)
    return {
        "A": [("app", IMAGE_BASE, end)],
        "B": [("flash_low", 0x800000, IMAGE_BASE), ("flash_high", end, 0x880000)],
        "C1": [("rom_known", 0x0, ROM_KNOWN_END)],
        "C2": [("rom_probe", ROM_KNOWN_END, ROM_MAX)],
        "C3": [("rom_rest", ROM_KNOWN_END, rom_end or ROM_KNOWN_END)],
        "D": [("ram", RAM[0], RAM[1])],
        "E": [("ram", RAM[0], RAM[1])],
    }[phase]


class Reader:
    def __init__(self, transport, phase, allowed, log=print, chunk=MAX_LEN):
        if not 1 <= chunk <= MAX_LEN:
            raise UnsafeCommand(f"chunk {chunk} outside 1..{MAX_LEN}")
        self.t, self.phase, self.allowed, self.log, self.chunk = transport, phase, allowed, log, chunk
        self.sent = 0
        self.other_frames = []          # notifications that were not c0 replies (kept for the manifest)
        self.retries = 0

    def _guard(self, addr, n):
        if not (1 <= n <= MAX_LEN):
            raise UnsafeCommand(f"length {n} outside 1..{MAX_LEN}")
        a, b = addr, addr + n
        for lo, hi in FORBIDDEN:
            if a < hi and b > lo:
                raise UnsafeCommand(f"0x{a:x}..0x{b:x} touches forbidden range 0x{lo:x}..0x{hi:x}")
        if not any(lo <= a and b <= hi for _, lo, hi in self.allowed):
            raise UnsafeCommand(f"0x{a:x}..0x{b:x} is outside phase {self.phase} ranges")

    async def _send(self, f):
        """THE ONLY PLACE A FRAME IS WRITTEN TO THE RING. Re-checks the allow-list and the address guard."""
        if len(f) != 16 or sum(f[:15]) & 0xFF != f[15]:
            raise UnsafeCommand("malformed frame")
        if f[0] == C0:
            addr, n = struct.unpack(">II", f[1:9])
            if any(f[9:15]):
                raise UnsafeCommand("c0 frame with non-zero tail")
            self._guard(addr, n)
        elif f[0] == OP69 and f[1] == SPO2_TIMED and self.phase == "E" and not any(f[4:15]):
            pass
        else:
            raise UnsafeCommand(f"frame {f.hex()} is not on the allow-list for phase {self.phase}")
        self.sent += 1
        await self.t.write(f)

    async def _next(self, timeout):
        try:
            return await asyncio.wait_for(self.t.queue.get(), timeout)
        except asyncio.TimeoutError:
            return None

    async def _drain(self, wait):
        end = time.monotonic() + wait
        while time.monotonic() < end:
            f = await self._next(max(0.01, end - time.monotonic()))
            if f is not None and f[:1] != bytes([C0]):
                self.other_frames.append(f.hex())

    async def read(self, addr, n):
        self._guard(addr, n)
        need = frames_for(n)
        for attempt in (1, 2):
            if not self.t.connected:
                raise RingLost(f"disconnected before reading 0x{addr:x}")
            await self._send(c0_frame(addr, n))
            data = bytearray()
            got = 0
            while got < need:
                f = await self._next(REPLY_TIMEOUT)
                if f is None:
                    break
                if len(f) != 16 or f[0] != C0:
                    self.other_frames.append(f.hex())
                    continue
                if sum(f[:15]) & 0xFF != f[15]:
                    self.log(f"  bad checksum in reply to 0x{addr:x}: {f.hex()}")
                    break
                data += f[1:15]
                got += 1
            if got == need:
                return bytes(data[:n])
            if not self.t.connected:
                raise RingLost(f"ring disconnected while reading 0x{addr:x} ({got}/{need} frames)")
            self.retries += 1
            self.log(f"  0x{addr:x}: {got}/{need} frames, retrying once")
            await self._drain(1.5)             # let late frames of the failed attempt arrive and discard them
        if not self.t.connected:
            raise RingLost(f"ring disconnected while reading 0x{addr:x}")
        raise ReadFailed(f"no complete reply for 0x{addr:x} after one retry")

    async def read_range(self, start, end, progress=None):
        out = bytearray()
        a = start
        while a < end:
            n = min(self.chunk, end - a)
            out += await self.read(a, n)
            a += n
            if progress:
                progress(a - start, end - start)
        return bytes(out)


# ------------------------------------------------------------------------------------------------ phases
async def dump(reader, ranges, outdir, manifest, double=True, log=print):
    for name, start, end in ranges:
        t0 = time.monotonic()
        last = [0]

        def prog(done, total, name=name):
            pct = done * 100 // total
            if pct >= last[0] + 10 or done == total:
                last[0] = pct
                log(f"  {name}: {done}/{total} bytes ({pct} %)")
        first = await reader.read_range(start, end, prog)
        rec = {"start": hex(start), "end": hex(end), "bytes": len(first), "sha256": hashlib.sha256(first).hexdigest(),
               "seconds": round(time.monotonic() - t0, 1)}
        rec["bytes_per_s"] = round(len(first) / max(rec["seconds"], 0.001))
        if double:
            log(f"  {name}: second pass")
            second = await reader.read_range(start, end, prog)
            c = reader.chunk
            bad = [hex(start + i) for i in range(0, len(first), c) if first[i:i + c] != second[i:i + c]]
            rec["double_read"] = "match" if not bad else {"mismatched_chunks": bad}
        write(outdir, f"{name}.bin", first)
        manifest["ranges"][name] = rec
        log(f"  {name}: {len(first)} bytes, sha256 {rec['sha256'][:16]}..., {rec['bytes_per_s']} B/s"
            + (f", double read {rec['double_read'] if isinstance(rec['double_read'], str) else 'MISMATCH'}"
               if double else ""))


async def phase_c2(reader, outdir, manifest, log=print):
    probes = {}
    end = ROM_MAX
    for a in range(ROM_KNOWN_END, ROM_MAX, PROBE_STEP):
        try:
            probes[hex(a)] = (await reader.read(a, 16)).hex()
        except (RingLost, ReadFailed) as ex:
            end = a
            probes[hex(a)] = f"FAULT: {ex}"
            log(f"  probe 0x{a:x}: no answer -> ROM ends at or below 0x{a:x}; the ring has probably rebooted")
            break
    manifest["rom_probe"] = {"first_fault": hex(end) if end < ROM_MAX else None, "probes": probes}
    log(f"  probe result: ROM readable up to 0x{end:x}. Next: --phase C3 --rom-end 0x{end:x}")


async def phase_e(reader, duration, outdir, manifest, log=print, poll_hz=4.0):
    reply = None
    for attempt in range(4):
        await reader._send(frame(bytes([OP69, SPO2_TIMED]) + struct.pack("<H", duration)))
        t_end = time.monotonic() + REPLY_TIMEOUT
        while time.monotonic() < t_end:
            f = await reader._next(t_end - time.monotonic())
            if f and f[:2] == bytes([OP69, SPO2_TIMED]):
                reply = f[2]
                break
            if f:
                reader.other_frames.append(f.hex())
        log(f"  69 0e start reply: {reply}")
        if reply == 0:
            break
        if reply == 1:
            raise ReadFailed("ring is charging or not worn (69 0e 01)")
        await asyncio.sleep(3)
    if reply != 0:
        raise ReadFailed(f"timed SpO2 did not start (last reply {reply})")
    t0 = time.monotonic()
    blocks, lib, torn, polls, last = [], [], 0, 0, None
    next_lib = 0.0
    while time.monotonic() - t0 < duration:
        tp = time.monotonic()
        ctx = await reader.read(HDR_CTX, 16)
        B = struct.unpack_from("<I", ctx, 0x0C)[0]
        if not (RAM[0] <= B and B + 0x228 + 0x5C <= RAM[1]):
            log(f"  block pointer 0x{B:x} outside RAM; skipping")
            torn += 1
        else:
            ch1 = await reader.read(B + 0x9C, 0x5C)
            ch2 = await reader.read(B + 0x228, 0x5C)
            again = await reader.read(B + 0x9C, 0x0E)
            n = ch1[0x0A]
            if again[0x0A] != n or n > 40 or ch2[0x0A] != n:
                torn += 1
            else:
                s1 = list(struct.unpack_from(f"<{n}H", ch1, 0x0C))
                s2 = list(struct.unpack_from(f"<{n}H", ch2, 0x0C))
                if (s1, s2) != last:
                    blocks.append({"t": round(tp - t0, 3), "n": n, "ch1": s1, "ch2": s2})
                    last = (s1, s2)
        polls += 1
        if tp - t0 >= next_lib:
            st = await reader.read_range(*LIB_STATE)
            mode = (await reader.read(MODE_FLAG, 16))[0]
            lib.append({"t": round(tp - t0, 3), "state": st.hex(), "manual_flag": mode,
                        "smoother_q9": struct.unpack_from("<i", st, 0x20DE84 - LIB_STATE[0])[0],
                        "valid_flag": struct.unpack_from("<i", st, 0x20DF0C - LIB_STATE[0])[0]})
            next_lib += 1.0
        await asyncio.sleep(max(0.0, 1 / poll_hz - (time.monotonic() - tp)))
    elapsed = time.monotonic() - t0
    captured = sum(b["n"] for b in blocks)
    cov = captured / (25 * elapsed) if elapsed else 0
    manifest["spo2_capture"] = {"seconds": round(elapsed, 1), "polls": polls, "blocks": len(blocks),
                                "samples": captured, "coverage_vs_25Hz": round(cov, 3), "torn_or_skipped": torn,
                                "verdict": "usable" if cov >= 0.9 else "too many missed blocks: use the c5 fallback"}
    write(outdir, "spo2_capture.json", json.dumps({"blocks": blocks, "lib": lib}, indent=1).encode())
    log(f"  captured {captured} samples in {len(blocks)} blocks over {elapsed:.0f} s: coverage {cov:.0%} "
        f"({manifest['spo2_capture']['verdict']})")


# ------------------------------------------------------------------------------------------------ plumbing
def write(outdir, name, data):
    with open(os.path.join(outdir, name), "wb") as f:
        f.write(data)


def out_dir(base, label, phase):
    here = os.path.dirname(os.path.abspath(__file__))
    base = base or os.path.join(here, "..", "out", "ring-dumps")
    if "firmware" in os.path.normpath(os.path.abspath(base)).split(os.sep):
        raise SystemExit("refusing to write under a 'firmware' directory")
    stem = os.path.join(base, label, datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + f"-{phase}")
    d, k = stem, 1
    while os.path.exists(d):            # never overwrite an earlier dump
        k += 1
        d = f"{stem}-{k}"
    os.makedirs(d)
    return d


class BleTransport:
    def __init__(self, address):
        self.address = address
        self.queue = asyncio.Queue()
        self.connected = False
        self._c = None

    def _on_disconnect(self, _):
        self.connected = False

    def _on_notify(self, _sender, data):
        self.queue.put_nowait(bytes(data))

    async def connect(self):
        from bleak import BleakClient
        self._c = BleakClient(self.address, disconnected_callback=self._on_disconnect, timeout=20.0)
        await self._c.connect()
        self.connected = True
        await self._c.start_notify(CHAR_NOTIFY, self._on_notify)

    async def fw_revision(self):
        try:
            return bytes(await self._c.read_gatt_char(CHAR_FW_REV)).decode(errors="replace").strip("\0 ")
        except Exception as ex:
            return f"unreadable ({type(ex).__name__})"

    async def write(self, f):
        await self._c.write_gatt_char(CHAR_WRITE, f, response=False)

    async def close(self):
        if self._c is not None:
            try:
                await self._c.disconnect()
            except Exception:
                pass
        self.connected = False


async def run(args, transport, log=print):
    fw = open(args.fw, "rb").read() if args.fw else None
    if args.phase == "A" and fw is None:
        raise SystemExit("phase A needs --fw (the vendor image to compare with)")
    if args.phase == "C3" and not args.rom_end:
        raise SystemExit("phase C3 needs --rom-end (from the C2 probe)")
    ranges = phase_ranges(args.phase, len(fw) if fw else None, args.rom_end)
    allowed = ranges
    if args.dry_run:
        rd = Reader(None, args.phase, allowed, log, args.chunk)
        total = 0
        for name, s, e in ranges:
            n = e - s
            total += n
            c = min(args.chunk, n)
            log(f"{name}: 0x{s:x}..0x{e:x} ({n} bytes) = {math.ceil(n / args.chunk)} requests of {frames_for(c)} "
                f"reply frames, first {c0_frame(s, c).hex()}")
            rd._guard(s, c)
        if args.phase == "E":
            log("E start frame: " + frame(bytes([OP69, SPO2_TIMED]) + struct.pack("<H", args.duration)).hex())
        log(f"dry run: {total} bytes; nothing sent")
        return None
    outdir = out_dir(args.out, args.label, args.phase)
    manifest = {"phase": args.phase, "label": args.label, "started": datetime.datetime.now().isoformat(timespec="seconds"),
                "tool": "tools/ringread.py", "chunk": args.chunk, "ranges": {}}
    reader = Reader(transport, args.phase, allowed, log, args.chunk)
    await transport.connect()
    try:
        rev = await transport.fw_revision()
        manifest["fw_revision"] = rev
        log(f"connected; firmware revision: {rev}")
        if EXPECTED_FW not in rev and not args.any_version:
            raise SystemExit(f"firmware '{rev}' is not {EXPECTED_FW}; stopping (the plan assumes it; --any-version overrides)")
        if args.phase in ("A", "B", "C1", "C3"):
            await dump(reader, ranges, outdir, manifest, double=True, log=log)
        elif args.phase == "D":
            await dump(reader, ranges, outdir, manifest, double=False, log=log)
        elif args.phase == "C2":
            await phase_c2(reader, outdir, manifest, log)
        elif args.phase == "E":
            await phase_e(reader, args.duration, outdir, manifest, log)
        if args.phase == "A":
            body = fw[FILE_HDR:]
            got = open(os.path.join(outdir, "app.bin"), "rb").read()
            # ctrl_flag (image byte 2) bit 7 is not_ready: set in every OTA file, cleared by the ROM once the image
            # passes its update check (doc 09 section 2). A ring that runs the file therefore differs in that one bit.
            activated = bytearray(body)
            activated[CTRL_FLAG_OFF] &= ~NOT_READY & 0xFF
            cleared = got == bytes(activated) and got != body
            same = got == body or cleared
            manifest["matches_vendor_file"] = same
            manifest["not_ready_cleared"] = cleared
            if not same:
                runs, i, n = [], 0, max(len(body), len(got))
                while i < n and len(runs) < 50:          # differing byte runs: [address, length]
                    if i >= len(got) or i >= len(body) or got[i] != body[i]:
                        j = i
                        while j < n and (j >= len(got) or j >= len(body) or got[j] != body[j]):
                            j += 1
                        runs.append([hex(IMAGE_BASE + i), j - i])
                        i = j
                    else:
                        i += 1
                manifest["first_differences"] = runs
            log(("RESULT: the ring runs exactly the analysed image"
                 + (" (only ctrl_flag not_ready is cleared, as the ROM does when it accepts an image)" if cleared else ""))
                if same else
                f"RESULT: DIFFERENT from the analysed image, first differences {manifest['first_differences']}")
    except (RingLost, ReadFailed) as ex:
        manifest["stopped"] = str(ex)
        log(f"STOPPED: {ex}")
    finally:
        manifest["frames_sent"] = reader.sent
        manifest["retries"] = reader.retries
        manifest["other_notifications"] = reader.other_frames[:200]
        manifest["finished"] = datetime.datetime.now().isoformat(timespec="seconds")
        write(outdir, "manifest.json", json.dumps(manifest, indent=1).encode())
        await transport.close()
        log(f"saved to {outdir}")
    return outdir, manifest


def parse(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--phase", required=True, choices=["A", "B", "C1", "C2", "C3", "D", "E"])
    g = p.add_mutually_exclusive_group()
    g.add_argument("--address", help="ring Bluetooth address (find it with: r09_find.py)")
    g.add_argument("--emu", metavar="FW", help="fake ring backed by the emulator (no Bluetooth)")
    p.add_argument("--label", default="ring", help="folder name for the output, e.g. spare / main")
    p.add_argument("--fw", help="vendor image file (needed for phase A)")
    p.add_argument("--rom-end", type=lambda s: int(s, 0), help="end of readable ROM, from phase C2 (phase C3)")
    p.add_argument("--duration", type=int, default=180, help="phase E seconds (10..600)")
    p.add_argument("--out", help="output base folder (default out/ring-dumps)")
    p.add_argument("--dry-run", action="store_true", help="print what would be sent; connect to nothing")
    p.add_argument("--chunk", type=int, default=112,
                   help="bytes per c0 request (1..512, default 112 = 8 reply frames). The ring's 6E40 send loop "
                        "can drop frames of long bursts (doc 03, TX ring); a 512-byte read is 37 frames")
    p.add_argument("--any-version", action="store_true", help="continue even if the firmware revision differs")
    a = p.parse_args(argv)
    if not 1 <= a.chunk <= MAX_LEN:
        p.error(f"--chunk must be 1..{MAX_LEN}")
    if not 10 <= a.duration <= 600:
        p.error("--duration must be 10..600")
    if not (a.dry_run or a.address or a.emu):
        p.error("give --address (real ring), --emu (fake ring) or --dry-run")
    return a


def main(argv=None):
    a = parse(argv)
    if a.emu:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from fakering_emu import EmuRing
        t = EmuRing(open(a.emu, "rb").read())
    elif a.address:
        t = BleTransport(a.address)
    else:
        t = None
    asyncio.run(run(a, t))


if __name__ == "__main__":
    main()
