"""ringcheck.py -- READ-ONLY checks of a COLMI R09 or R12 over Bluetooth: the details (phase I), the pre-read and the
after-install check (phase A), and, from the command line only, the memory reads of r12read.py (phases A-D). It
never writes firmware. r12read.py is a shim over this file (same arguments, same exit codes).

What it can send, and nothing else (ringlink.Link refuses the rest): the 6E40 battery request 03 and the c0 memory
read (16 bytes: c0, address BE32, length BE32 1..512, six zero bytes, sum), each without response, only after the
identity gate (C3, C4), the GATT layout check (C5) and the one 6E40 subscription (C6). In session mode c0 reads stay
inside the app slot 0x826000-0x849fff (D2); the command line's phases B-D read their own ranges, never peripheral or
system-register space. It reads exactly two characteristic values: Device Information hardware 2a27, then firmware
2a26. It never pairs. The scan is active (S2).

Reading (D3): one request in flight; a reply is ceil(n/14) frames "c0 + 14 data bytes + sum" with no address and no
sequence number, so every checksum is verified, frames are counted, the last frame's padding must be zero, nothing
may arrive before a request or after its last frame (quiet time: at least 30 ms and at least twice the longest gap,
at most 0.3 s), each reply has 3 s, and after the last block of a range a 1 s quiet time must pass with no frame.
Every block is read twice and both reads must be equal (the command line's phase D lists blocks that changed).
No retries: on any doubt the run stops.

Session mode (`--session-stdin`, the updater's children; interfaces.md 4): the session object is the first stdin line;
events are JSON lines on stdout; a later "stop" line or the end of stdin ends the run with exit 20 (at once during the
search, then checked between requests). Phase I = identify (Screen 2): scan, select, connect, identity; only when C3-C5
passed: layout, 6E40 subscription, battery, the 0x400-byte header read twice (C7, named by
knownbuilds.identify_by_header), MTU (display only). Phase A = preread (writes work/app.bin) or check (writes
work/check.bin, verdict new / old / unexpected). Both read the header (D4), then exactly header + payload, then check
the Realtek digest (D5); a wrong header or digest exits 24. The runner decides D6-D10 and V6 from app.bin / check.bin
(stockrebuild, knownbuilds).

    python -I -B tools/ringcheck.py --model r12 --phase A --fw STOCK.bin --dry-run
    python -I -B tools/ringcheck.py --model r12 --phase A --fw STOCK.bin --address AA:BB:CC:DD:EE:FF
        --expect-name "COLMI R12_EEFF" --not-address AA:BB:CC:DD:EE:01 --confirm "phase A read"

A real command-line run needs --confirm, --address, --expect-name and a non-empty --not-address list (the devices
that must never be contacted, restored rule; plan 4.2). --expect-name is the name the ring advertises now: the original
one, or its custom name (models.may_advertise). Records: out/ring-dumps/<model>/<stamp>-<phase>/ (manifest
with the address tail only); session records: <records>/<stamp>-<kind>-<KEY>.json.
Exit codes: 0 done (phase A: equals the stock image / the target) | 2 bad arguments | 10 refused, nothing contacted |
11 stopped after connecting | 12 scan failed | 13 connection failed | 14 identity refused, no c0 sent | 15 record not
written | 16 ended by the watchdog | 17 the ring differs from the expected image | 18 firmware file refused |
19 equals the expected image, which is NOT stock | 20 interrupted | 24 image read but header or digest wrong.
"""
import argparse, asyncio, datetime, hashlib, math, os, struct, sys, threading

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import fwbuild                                              # noqa: E402
import knownbuilds                                          # noqa: E402
import models                                               # noqa: E402
import ringlink                                             # noqa: E402
from ringlink import Refused, Stopped, RecordFailed, CliRefused, ScanFailed, safe, mask, norm_addr  # noqa: E402

TOOL_VERSION = "2.0"
EXIT = ringlink.EXIT_CHECK
NAMES = {v: k for k, v in EXIT.items()}
DEFAULT_CHUNK = MIN_CHUNK = models.READ_BLOCK
PHASES_CLI, PHASES_SESSION = ("A", "B", "C", "D"), ("I", "A")
FLASH_START, FLASH_END = 0x800000, 0x880000
ROM_START, ROM_KNOWN_END = 0x0, 0x41000
RAM_START, RAM_END = 0x200000, 0x210000
VERSION_PARTS = {"r09": (b"RT09CR2_", b"3.00.03_"), "r12": (b"1.00.08_", b"250514")}
STRAY_NOTE = ("a stray c0 frame was seen (before a request, after a reply or in the end-of-range quiet time): the "
              "blocks may be shifted by one frame; do not use this data")
PARTIAL_NOTE = ("each block's two reads were equal, but the range was not completed or its end-of-range quiet check "
                "did not finish")
CHANGED_NOTE = ("some blocks differed between the two reads (listed in double_read; the first read is kept), and the "
                "range was not completed or its end-of-range quiet check did not finish")


class FileRefused(Exception):
    """The command line's firmware file is not this model's app image (Q1)."""


class ReadDoubt(Stopped):
    """D3: a reply that cannot be trusted. `frame` (possibly ring memory) is never in the text; records only."""

    def __init__(self, kind, text, frame=None):
        super().__init__("D3", kind, text)
        self.frame = frame


class Interrupted(Exception):
    """A stop line or the end of stdin (session mode)."""


# ------------------------------------------------------------------------------------------ the image (D4, D5)
def header_problems(header):
    """D4 (C7 display): the fixed header fields. [] when ic type, image id, both bases and header + payload <= the
    app slot are right."""
    h = bytes(header)
    if len(h) < models.HDR:
        return ["the header is shorter than 0x400 bytes"]
    p = []
    if h[0] != models.IC_TYPE:                                                    # D4
        p.append(f"ic type 0x{h[0]:02x}")
    if struct.unpack_from("<H", h, 4)[0] != models.IMAGE_ID:                     # D4
        p.append("image id")
    if (struct.unpack_from("<I", h, models.IMAGE_BASE_OFF)[0] != models.IMAGE_BASE
            or struct.unpack_from("<I", h, models.EXE_BASE_OFF)[0] != models.EXE_BASE):   # D4
        p.append("image or exe base")
    plen = struct.unpack_from("<I", h, models.PAYLOAD_LEN_OFF)[0]
    if plen == 0 or models.HDR + plen > models.APP_SLOT:                          # D4
        p.append("header + payload outside the app slot")
    return p


def payload_len(header):
    return struct.unpack_from("<I", bytes(header), models.PAYLOAD_LEN_OFF)[0]


def digest_ok(inflash):
    """D5: the Realtek digest at header +0x174 equals the digest of header and payload."""
    b = bytes(inflash)
    return fwbuild.image_digest(b[:models.HDR], b[models.HDR:]) == b[models.DIGEST_OFF:models.DIGEST_OFF +
                                                                       models.DIGEST_LEN]


def _cstr(b):
    return b.split(b"\0", 1)[0]


def load_fw(path, model):
    """Q1. Read and check the command line's firmware file; a dict, or FileRefused unless it is `model`'s app image."""
    try:
        with open(path, "rb") as f:
            d = f.read(models.WRAP + models.APP_SLOT + 1)
    except OSError as ex:
        raise FileRefused(f"cannot read the firmware file ({type(ex).__name__})")
    if len(d) < models.WRAP + models.HDR + 16:
        raise FileRefused("file too short for wrapper, header and payload")
    if models.IMAGE_BASE + len(d) - models.WRAP > models.APP_END_MAX:
        raise FileRefused(f"image would end past 0x{models.APP_END_MAX:x}")
    if d[:4] != models.MAGIC:
        raise FileRefused("wrapper magic is not e5 c3 bd 81")
    body_len, body_len2, sum32 = struct.unpack_from("<III", d, 4)
    if body_len != len(d) - models.WRAP or body_len2 != body_len:
        raise FileRefused("wrapper body lengths do not match the file size")
    if sum32 != sum(d[models.WRAP:]) & 0xFFFFFFFF:
        raise FileRefused("wrapper sum32 is wrong")
    if model.mirror.encode() in d.upper():
        raise FileRefused(f"the file contains {model.mirror} (the other model's string)")
    for off, want, what in ((models.WRAP_HW_OFF, model.wrapper_hw, "hardware"),
                            (models.WRAP_FW_OFF, model.wrapper_fw, "firmware")):
        if d[off:off + models.WRAP_STR_LEN] != want.encode().ljust(models.WRAP_STR_LEN, b"\0"):
            raise FileRefused(f"wrapper {what} string is {safe(_cstr(d[off:off + 32]))}, not {want}")
    body = d[models.WRAP:]
    p = header_problems(body)
    if p:
        raise FileRefused("header: " + ", ".join(p))
    if models.HDR + payload_len(body) != len(body):
        raise FileRefused("header payload_len does not reach the end of the file")
    if not digest_ok(body):
        raise FileRefused("the image digest in the header is wrong")
    if not all(part in body for part in VERSION_PARTS[model.key]):
        raise FileRefused("the image does not hold the version parts of " + model.wrapper_fw)
    act = bytearray(body)
    act[models.CTRL_FLAG_OFF] &= ~models.NOT_READY & 0xFF
    sha = hashlib.sha256(d).hexdigest()
    return {"path": path, "name": os.path.basename(path), "size": len(d), "sha256": sha, "body": body,
            "end": models.IMAGE_BASE + len(body), "expected_sha256": hashlib.sha256(act).hexdigest(),
            "is_stock_file": sha == model.stock_file_sha256}


def compare_app(model, body, got, limit=50):
    """Q10 / V6 on the command line. The only allowed difference is ctrl_flag bit 7 (not_ready) cleared."""
    def same(i):
        if i >= len(got) or i >= len(body):
            return False
        if i == models.CTRL_FLAG_OFF:
            return got[i] in (body[i], body[i] & ~models.NOT_READY & 0xFF)
        return got[i] == body[i]
    runs, i, n = [], 0, max(len(body), len(got))
    while i < n and len(runs) < limit:
        if same(i):
            i += 1
            continue
        j = i
        while j < n and not same(j):
            j += 1
        runs.append([hex(models.IMAGE_BASE + i), j - i])
        i = j
    match = not runs and len(got) == len(body)
    sha = hashlib.sha256(got).hexdigest()
    return {"matches_file": match, "not_ready_cleared": match and got[models.CTRL_FLAG_OFF] !=
            body[models.CTRL_FLAG_OFF], "sha256": sha, "equals_stock_flash_sha256": sha ==
            model.stock_inflash_sha256, "differences": runs}


def phase_ranges(phase, app_end):
    """(name, start, end) ranges of a command-line phase; end exclusive."""
    if not models.IMAGE_BASE < app_end <= models.APP_END_MAX:
        raise Refused("D2", "range", f"image end 0x{app_end:x} outside the app slot")
    table = {"A": [("app", models.IMAGE_BASE, app_end)],
             "B": [("flash_low", FLASH_START, models.IMAGE_BASE), ("flash_high", app_end, FLASH_END)],
             "C": [("rom_known", ROM_START, ROM_KNOWN_END)],
             "D": [("ram", RAM_START, RAM_END)]}
    if phase not in table:
        raise Refused("D2", "range", f"no phase {phase!r}")
    return table[phase]


def n_requests(ranges, chunk):
    return models.READ_PASSES * sum(math.ceil((hi - lo) / chunk) for _n, lo, hi in ranges)


def session_budget(ranges, chunk):
    return min(models.READ_SESSION_MAX, models.READ_SESSION_BASE + n_requests(ranges, chunk) * models.READ_PER_REQUEST)


# ------------------------------------------------------------------------------------------ reading (D3)
class Reader:
    def __init__(self, link, chunk, keep_changed=False, stop=None):
        if not MIN_CHUNK <= chunk <= models.READ_MAX_LEN:
            raise Refused("D3", "chunk", f"chunk {chunk} outside {MIN_CHUNK}..{models.READ_MAX_LEN}")
        self.link, self.chunk, self.keep_changed, self.stop = link, chunk, keep_changed, stop
        self.other = []                    # notifications that are not c0 frames (records only)
        self.partial = {}                  # range name -> bytes read so far (both reads equal)
        self.changed = {}                  # range name -> blocks that differed between the reads (phase D)
        self.stray = False
        self.requests = 0

    def _queued(self, where):
        """Take what is already queued without waiting. Any c0 frame here belongs to no request: stop (D3)."""
        while True:
            item = self.link.get_nowait()          # Stopped("I12", "link_lost") if the link dropped
            if item is None:
                return
            _svc, f = item
            if f[:1] == bytes([models.CMD_READ]):
                self.stray = True
                raise ReadDoubt("stray", f"a c0 frame arrived {where}", frame=f)
            self.other.append(f.hex())

    async def _frame(self, deadline, what):
        left = deadline - asyncio.get_running_loop().time()
        if left <= 0:
            raise ReadDoubt("timeout", f"{what}: no complete reply within {models.READ_REPLY_TIMEOUT:g} s")
        try:
            return await self.link.next_frame(left)
        except Stopped as ex:
            if ex.kind == "timeout":
                raise ReadDoubt("timeout", f"{what}: no complete reply within {models.READ_REPLY_TIMEOUT:g} s") \
                    from None
            raise

    async def _quiet(self, gap, where):
        await asyncio.sleep(max(models.READ_EXTRA_WAIT, min(models.READ_QUIET_MAX, models.READ_QUIET_FACTOR * gap)))
        self._queued(where)

    def _check_stop(self):
        if self.stop is not None and self.stop.is_set():
            raise Interrupted()

    async def request(self, addr, n):
        """One c0 request and its complete, checked reply (D3: exact frame count, checksums, padding, quiet)."""
        self._check_stop()
        need = math.ceil(n / models.READ_FRAME_DATA)
        await asyncio.sleep(0)
        self._queued(f"before the request for 0x{addr:x}")
        await self.link.send_cmd(ringlink.read_request(addr, n, self.link.read_ranges))
        self.requests += 1
        loop = asyncio.get_running_loop()
        deadline = loop.time() + models.READ_REPLY_TIMEOUT
        data, got, times = bytearray(), 0, []
        while got < need:
            _svc, f = await self._frame(deadline, f"0x{addr:x} ({got} of {need} frames)")
            if f[:1] != bytes([models.CMD_READ]):
                self.other.append(f.hex())
                continue
            if len(f) != models.CMD_FRAME_LEN:
                raise ReadDoubt("bad_frame", f"0x{addr:x}: a reply frame of {len(f)} bytes", frame=f)
            if sum(f[:15]) & 0xFF != f[15]:
                raise ReadDoubt("bad_checksum", f"0x{addr:x}: bad checksum in reply frame {got + 1}", frame=f)
            data += f[1:15]
            got += 1
            times.append(loop.time())
        gap = max((b - a for a, b in zip(times, times[1:])), default=0.0)
        await self._quiet(gap, f"after the last reply frame for 0x{addr:x}")
        if any(data[n:]):
            raise ReadDoubt("padding", f"0x{addr:x}: padding of the last reply frame is not zero")
        return bytes(data[:n])

    async def read_range(self, name, start, end, progress=None):
        """Every block read twice in a row; both reads must be equal (phase D on the command line: listed)."""
        self.partial[name] = out = bytearray()
        a = start
        while a < end:
            n = min(self.chunk, end - a)
            first = await self.request(a, n)
            second = await self.request(a, n)
            if first != second:
                if not self.keep_changed:
                    raise ReadDoubt("changed", f"0x{a:x}: the two reads of this block differ")
                self.changed.setdefault(name, []).append(hex(a))
            out += first
            a += n
            if progress:
                progress(a - start, end - start)
        await asyncio.sleep(models.READ_RANGE_QUIET)     # a one-frame lag always leaves one frame behind
        self._queued(f"in the quiet time after the last block of {name}")
        return bytes(out)

    async def battery(self):
        """C8 / D10: one 03 request; the first 03 frame within 3 s is the reply."""
        self._check_stop()
        await asyncio.sleep(0)
        self._queued("before the battery request")
        await self.link.send_cmd(ringlink.battery_request())
        deadline = asyncio.get_running_loop().time() + models.READ_REPLY_TIMEOUT
        while True:
            _svc, f = await self._frame(deadline, "battery")
            if f[:1] == bytes([models.CMD_READ]):
                self.stray = True
                raise ReadDoubt("stray", "a c0 frame arrived while the battery reply was pending", frame=f)
            if f[:1] == bytes([models.CMD_BATTERY]):
                result = ringlink.parse_battery(f)
                await self._quiet(0.0, "after the battery reply")
                return result
            self.other.append(f.hex())


# ------------------------------------------------------------------------------------------ session mode
def _watch_stdin(stream, stop):
    """A stop line or the end of stdin sets `stop`."""
    def run():
        try:
            while True:
                line = stream.readline()
                if not line or line.strip() == ringlink.STOP_LINE:
                    break
        except (OSError, ValueError):
            pass
        stop.set()
    threading.Thread(target=run, daemon=True).start()


def _image_event(events, name, inflash, ok):
    events.emit("image", file=name, length=len(inflash), inflash_sha256=hashlib.sha256(inflash).hexdigest(),
                header_digest=bytes(inflash[models.DIGEST_OFF:models.DIGEST_OFF + 32]).hex(), digest_ok=ok)


async def _read_image(reader, events, m):
    """D4, then exactly header + payload, then D5. Returns the in-flash bytes; Refused("D4" | "D5") -> exit 24."""
    events.emit("step", name="header")
    header = await reader.read_range("header", models.IMAGE_BASE, models.IMAGE_BASE + models.HDR)
    p = header_problems(header)
    m["header_problems"] = p
    if p:
        raise Refused("D4", "header", "the image header is not an app image header: " + ", ".join(p))
    total = models.HDR + payload_len(header)
    n_all = n_requests([("h", 0, models.HDR), ("p", models.HDR, total)], reader.chunk)
    events.emit("step", name="read")
    last = [0]

    def prog(done, _all):
        k = reader.requests
        if k - last[0] >= 20 or done == _all:
            last[0] = k
            events.emit("progress", done=k, total=n_all, unit="request")
    rest = await reader.read_range("payload", models.IMAGE_BASE + models.HDR, models.IMAGE_BASE + total, prog)
    inflash = header + rest
    ok = digest_ok(inflash)                                                       # D5
    m["digest_ok"] = ok
    return inflash, ok


async def _identify_steps(link, reader, events, fw, m):
    """Phase I after identity and layout: subscribe, battery, header (C7), MTU (display only)."""
    model = link.model
    events.emit("step", name="subscribe")
    await link.subscribe("6e40")                                                  # C6
    events.emit("step", name="battery")
    pct, charging = await reader.battery()                                        # C8
    events.emit("battery", percent=pct, charging=charging)
    m["battery"] = [pct, charging]
    events.emit("step", name="header")
    header = await reader.read_range("header", models.IMAGE_BASE, models.IMAGE_BASE + models.HDR)   # C7: twice
    p = header_problems(header)
    hm = knownbuilds.identify_by_header(model.key, fw, header) if not p else None
    events.emit("header", ok=not p, ic_type=header[0], image_id=struct.unpack_from("<H", header, 4)[0],
                payload_len=payload_len(header), length=models.HDR + payload_len(header),
                digest=header[models.DIGEST_OFF:models.DIGEST_OFF + 32].hex(),
                build=hm.build.key if hm and hm.build else None, guess=hm.guess.key if hm and hm.guess else None,
                problems=p)
    m["header"] = {"problems": p, "build": hm.build.key if hm and hm.build else None}
    events.emit("step", name="mtu")
    mtu = await link.mtu()                                                        # C9: display only in phase I
    events.emit("mtu", value=mtu, ok=models.MTU_RANGE[0] <= mtu <= models.MTU_RANGE[1])
    return EXIT["ok"]


async def _phase_a_steps(link, reader, events, s, m):
    """Pre-read or check after identity and layout: subscribe, battery (D10 report), the image (D4, D5), the file."""
    events.emit("step", name="subscribe")
    await link.subscribe("6e40")
    events.emit("step", name="battery")
    pct, charging = await reader.battery()                                        # D10 (the runner decides)
    events.emit("battery", percent=pct, charging=charging)
    m["battery"] = [pct, charging]
    inflash, ok = await _read_image(reader, events, m)
    name = ringlink.WORK_FILES[s["kind"]]
    _image_event(events, name, inflash, ok)
    if not ok:
        raise Refused("D5", "digest", "the Realtek digest does not match the bytes read")
    try:
        ringlink.write_private(os.path.join(s["work"], name), inflash)
    except OSError as ex:
        raise RecordFailed(f"{name} could not be written ({type(ex).__name__})") from None
    sha = hashlib.sha256(inflash).hexdigest()
    m["image"] = {"file": name, "length": len(inflash), "inflash_sha256": sha}
    if s["kind"] == "preread":
        return EXIT["ok"]
    verdict = ("new" if sha == s["target"]["inflash_sha256"] else                 # V6 (the runner recomputes)
               "old" if sha == s["old"]["inflash_sha256"] else "unexpected")
    events.emit("verdict", result=verdict, inflash_sha256=sha)
    m["verdict"] = verdict
    if verdict != "new":
        return EXIT["different"]
    return EXIT["ok"] if s["target"]["build"] == "stock" else EXIT["not_stock"]


async def _until_stop(search, stop, dog):
    """The result of the coroutine `search`, or Interrupted as soon as Stop is pressed: a search can take minutes, and
    nothing is connected yet. The scan that runs then is ended first; one that hangs is left to the watchdog."""
    task = asyncio.ensure_future(search)
    while not task.done():
        if stop.is_set():
            dog.arm(models.SCAN_MARGIN)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            raise Interrupted()
        await asyncio.wait({task}, timeout=models.POLL)
    return task.result()


async def _session_contact(s, events, stop, m, rec, state):
    kind = s["kind"]
    model = models.MODELS[s["model"]] if s["model"] else None
    cand = await _until_stop(ringlink.session_find(s, events, {"preread": "D1", "check": "V2"}.get(kind, "S4")), stop,
                             state["dog"])
    m.update(key=cand.key, model=cand.model or s["model"], name=ringlink.name_for_record(cand.name), rssi=cand.rssi)
    rec.save(m)
    if model is None and cand.model is not None:          # C3: the hardware must agree with the name's model
        model = models.MODELS[cand.model]
    link = state["link"] = ringlink.Link(model, cand.handle, events)
    budget = session_budget([("slot", models.IMAGE_BASE, models.APP_END_MAX)], models.READ_BLOCK)
    state["dog"].arm(budget + models.READ_WATCHDOG_EXTRA)
    state["deadline"] = asyncio.get_running_loop().time() + budget
    return await asyncio.wait_for(_session_link(link, s, events, stop, m, state), budget)


async def _session_link(link, s, events, stop, m, state):
    kind = s["kind"]
    if stop.is_set():
        raise Interrupted()
    events.emit("step", name="connect")
    await link.connect()                                                          # C2 / V3
    m["connected"] = True
    events.emit("step", name="identity")
    expect_code = {"preread": "D1", "check": "V4"}.get(kind)
    _k, _hw, fw = await link.identity(s["expect"], expect_code or "D1")           # C3, C4 (D1, V4)
    m.update(strings=dict(link.strings), model=_k)        # a custom name claims no model: the hardware gave it
    events.emit("step", name="layout")
    link.layout()                                                                 # C5
    m["identity"] = "ok"
    reader = state["reader"] = Reader(link, models.READ_BLOCK, stop=stop)
    if kind == "identify":
        return await _identify_steps(link, reader, events, fw, m)
    return await _phase_a_steps(link, reader, events, s, m)


async def run_session(s, events, stop):
    """One session (phase I or A). Returns the exit code; every outcome ends with an "exit" event."""
    m = {"tool": "tools/ringcheck.py", "tool_version": TOOL_VERSION, "kind": s["kind"], "model": s["model"],
         "key": s["key"], "started": datetime.datetime.now().isoformat(timespec="seconds"), "connected": False,
         "identity": None, "stopped": None, "disconnect": None}
    rec = ringlink.SessionRecord(s["records"], s["kind"], s["key"])
    state = {"link": None, "reader": None}
    try:
        events.emit("step", name="record")
        rec.save(m)                                                               # C1: before any contact
    except RecordFailed as ex:
        events.emit("refused", code="C1", kind="record", text=str(ex))
        return _end(events, EXIT["record"])

    def bark():
        m["stopped"] = m.get("stopped") or "ended by the watchdog"
        events.emit("stopped", code="D3", kind="watchdog", text="ended by the watchdog", sent_02=False,
                    sent_05=False)
        events.emit("exit", code=EXIT["hung"], name="hung")
        _save_quiet(rec, m)
    state["dog"] = dog = ringlink.Watchdog(ringlink.scan_limit(models.SCAN_SECONDS) + models.READ_WATCHDOG_EXTRA,
                                           lambda _t: None, bark, EXIT["hung"])
    code = None
    try:
        code = await _session_contact(s, events, stop, m, rec, state)
    except Interrupted:
        m["stopped"] = "interrupted (stop line or end of stdin)"
        events.emit("stopped", code="D3", kind="interrupted", text=m["stopped"], sent_02=False, sent_05=False)
        code = EXIT["interrupted"]
    except asyncio.TimeoutError:
        m["stopped"] = "the session deadline was reached"
        events.emit("stopped", code="D3", kind="deadline", text=m["stopped"], sent_02=False, sent_05=False)
        code = EXIT["stopped"]
    except (Refused, ScanFailed) as ex:
        m["stopped"] = f"refused {ex.code} {ex.kind}"
        events.emit("refused", code=ex.code, kind=ex.kind, text=ex.text)
        code = _session_refused_exit(ex, m)
    except Stopped as ex:
        m["stopped"] = f"stopped {ex.code} {ex.kind}"
        if isinstance(ex, ReadDoubt) and ex.frame is not None:
            m["doubt_frame"] = ex.frame.hex()                 # private record only; never an event
        events.emit("stopped", code=ex.code, kind=ex.kind, text=ex.text, sent_02=False, sent_05=False)
        code = EXIT["connect"] if not m["connected"] else EXIT["stopped"]
    except RecordFailed as ex:
        events.emit("stopped", code="C1", kind="record", text=str(ex), sent_02=False, sent_05=False)
        code = EXIT["record"]
    finally:
        link = state.get("link")
        if link is not None:
            dog.arm(models.DISCONNECT_TIMEOUT + models.CLOSE_GRACE)
            events.emit("step", name="close")
            m["disconnect"] = await link.close()
        dog.cancel()
        m["search"] = ringlink.search_of(events.sent)
        if state.get("reader") is not None:
            m["other_notifications"] = state["reader"].other[:200]
            m["requests"] = state["reader"].requests
    m["exit"] = code
    if not _save_quiet(rec, m) and code == EXIT["ok"]:
        code = EXIT["record"]
    return _end(events, code)


def _session_refused_exit(ex, m):
    """Exit code of a refusal or scan failure in session mode (interfaces.md 4.4)."""
    if isinstance(ex, ScanFailed):
        return EXIT["scan"]
    if ex.code in ("D4", "D5"):
        return EXIT["inconsistent"]
    if ex.code == "C2":
        return EXIT["connect"]
    if not m["connected"]:
        return EXIT["refused"]
    return EXIT["identity"] if m.get("identity") is None else EXIT["stopped"]


def _save_quiet(rec, m):
    try:
        rec.save(m)
        return True
    except RecordFailed:
        return False


def _end(events, code):
    events.emit("exit", code=code, name=NAMES.get(code, "stopped"))
    return code


def session_main(args, stdin=None, stdout=None):
    events = ringlink.Events(stdout, enabled=True)
    stdin = stdin if stdin is not None else sys.stdin
    try:
        s = ringlink.read_session(stdin, "ringcheck")
    except Refused as ex:
        events.emit("hello", tool="ringcheck", version=TOOL_VERSION, protocol=ringlink.PROTOCOL, kind=None,
                    model=None)
        events.emit("refused", code="args", kind=ex.kind, text=ex.text)
        return _end(events, EXIT["args"])
    events.emit("hello", tool="ringcheck", version=TOOL_VERSION, protocol=ringlink.PROTOCOL, kind=s["kind"],
                model=s["model"])
    want = "I" if s["kind"] == "identify" else "A"
    if args.phase != want or (args.model or None) != s["model"]:
        events.emit("refused", code="args", kind="session", text="--phase / --model disagree with the session")
        return _end(events, EXIT["args"])
    stop = threading.Event()
    _watch_stdin(stdin, stop)
    try:
        return asyncio.run(run_session(s, events, stop))
    except KeyboardInterrupt:
        return _end(events, EXIT["interrupted"])


# ------------------------------------------------------------------------------------------ command line
def dry_run(args, ranges, log):
    """Print every frame a real run would send, each through the send site's guard. Sends nothing."""
    total = 0
    for name, lo, hi in ranges:
        log(f"{name}: 0x{lo:x}..0x{hi:x} ({hi - lo} bytes), blocks of up to {args.chunk} bytes, each read twice")
        a = lo
        while a < hi:
            n = min(args.chunk, hi - a)
            f = ringlink.read_request(a, n, [(lo, hi) for _n, lo, hi in ranges])
            log(f"  {f.hex()}  x2")
            total += 2
            a += n
    log(f"dry run: {total} c0 frames would be sent, plus one notification subscription; nothing was sent")
    return EXIT["ok"]


def keep_partials(reader, m, rec, state):
    """Write each range read so far once, as <range>.partial.bin, with a note (stray frame / changed / partial)."""
    if reader is None:
        return
    for name, buf in list(reader.partial.items()):
        if buf and name not in state["partials"]:
            data = bytes(buf)
            rec.write_bin(f"{name}.partial.bin", data)
            state["partials"].add(name)
            changed = reader.changed.get(name)
            m["partial"][name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                  "note": STRAY_NOTE if reader.stray else CHANGED_NOTE if changed else PARTIAL_NOTE}
            if changed:
                m["partial"][name]["double_read"] = {"changed_blocks": changed[:200], "count": len(changed)}


async def cli_session(link, args, fw, ranges, m, rec, log, state):
    """Connect, identity gate, layout, subscribe, read, compare. Always saves, then disconnects, in `finally`."""
    reader = None
    try:
        try:
            await link.connect()
        except (Refused, Stopped) as ex:
            m["connect_error"] = f"{ex.code} {ex.kind}"
            return
        m["connected"] = True
        try:
            await link.identity()                                                 # C3, C4 (Q2, Q3)
            link.layout()                                                         # C5 (Q4)
        except (Refused, Stopped) as ex:
            m["strings"] = dict(link.strings)
            m["identity"] = f"refused: {ex.code} {ex.kind}"
            m["stopped"] = f"identity gate: {ex.text}"
            return
        m["identity"], m["strings"] = "ok", dict(link.strings)
        log(f"identity: hardware {m['strings']['hardware']}, firmware {m['strings']['firmware']}: ok")
        await link.subscribe("6e40")                                              # C6 (Q5)
        reader = state["reader"] = Reader(link, args.chunk, keep_changed=(args.phase == "D"))
        for name, lo, hi in ranges:
            last = [0]

            def prog(done, total, name=name):
                pct = done * 100 // total
                if pct >= last[0] + 10 or done == total:
                    last[0] = pct
                    log(f"  {name}: {done}/{total} bytes ({pct} %)")
            t0 = asyncio.get_running_loop().time()
            data = await reader.read_range(name, lo, hi, prog)
            secs = asyncio.get_running_loop().time() - t0
            rec.write_bin(f"{name}.bin", data)
            m["ranges"][name] = {"start": hex(lo), "end": hex(hi), "bytes": len(data),
                                 "sha256": hashlib.sha256(data).hexdigest(), "seconds": round(secs, 1),
                                 "double_read": "equal" if name not in reader.changed else
                                 {"changed_blocks": reader.changed[name][:200], "count": len(reader.changed[name])}}
            del reader.partial[name]
            if args.phase == "A":
                m["result"] = compare_app(link.model, fw["body"], data)
    except (Stopped, Refused, RecordFailed) as ex:
        m["stopped"] = f"{type(ex).__name__}: {getattr(ex, 'text', ex)}"
        if getattr(ex, "frame", None) is not None:
            m["doubt_frame"] = ex.frame.hex()                 # private record only; never on screen
        if isinstance(ex, RecordFailed):
            state["record_failed"] = True
    except asyncio.CancelledError:
        deadline = state.get("deadline_at")
        m["stopped"] = m.get("stopped") or ("the session deadline was reached" if deadline is not None and
                                            asyncio.get_running_loop().time() >= deadline - 0.1 else
                                            "interrupted (the run was cancelled, for example by Ctrl+C)")
        raise
    except Exception as ex:
        m["stopped"] = f"unexpected {type(ex).__name__}"
    finally:
        try:
            cli_finish(link, reader, m, rec, log, state)
        finally:
            if state.get("dog") is not None:
                state["dog"].arm(models.DISCONNECT_TIMEOUT + models.CLOSE_GRACE)
            m["disconnect"] = await link.close()
            try:
                rec.save(m)
            except RecordFailed:
                state["record_failed"] = True


def cli_finish(link, reader, m, rec, log, state):
    """Keep what was read, save the manifest and show the result: all before the disconnect."""
    try:
        keep_partials(reader, m, rec, state)
    except RecordFailed as ex:
        state["record_failed"] = True
        log(f"could not keep the partial read: {ex}")
    if reader is not None:
        m["other_notifications"] = reader.other[:200]
    m["frames_sent"] = link.frames_sent
    m["finished"] = datetime.datetime.now().isoformat(timespec="seconds")
    try:
        rec.save(m)
    except RecordFailed as ex:
        state["record_failed"] = True
        log(f"could not write the record: {ex}")
    state["shown"] = True
    if m.get("stopped"):
        log(f"STOPPED: {m['stopped']}")
    for name, r in m["ranges"].items():
        dr = r["double_read"]
        log(f"  {name}: {r['bytes']} bytes, sha256 {r['sha256'][:16]}..., double read "
            + (dr if isinstance(dr, str) else f"{dr['count']} blocks changed"))
    res = m.get("result")
    if res:
        if res["matches_file"]:
            log("RESULT: the ring's app image equals the file"
                + (" (only ctrl_flag not_ready is cleared, as the ROM does when it accepts an image)"
                   if res["not_ready_cleared"] else "")
                + ("; it IS the stock image" if m["fw_file"]["is_stock_file"] else
                   "; the file is NOT the stock image")
                + f"; sha256 {res['sha256']}")
        else:
            log(f"RESULT: DIFFERENT from the file; differing runs [address, length]: {res['differences']}")
    log(f"{link.frames_sent} frames sent; record: {rec.dir} (private)")


def emergency_save(link, m, rec, state):
    """Called by the watchdog from its own thread just before the hard exit: best effort, never raises."""
    try:
        m["stopped"] = m.get("stopped") or "ended by the watchdog"
        m["frames_sent"] = link.frames_sent
        keep_partials(state.get("reader"), m, rec, state)
    finally:
        rec.save(m)


def real_run_problem(args, model):
    """run() re-checks what parse() checks for a real run, so no caller can skip it (restored: a non-empty
    never-contact list)."""
    go = getattr(args, "confirm", None)
    if not isinstance(go, str) or not go.strip() or len(go) > 2000:
        return "a real run needs --confirm (your own note for this run, recorded in its manifest)"
    name = getattr(args, "expect_name", None)
    if not models.may_advertise(model.key, name):
        return ("a real run needs --expect-name with the name the ring advertises: the original "
                f"{model.label} name, or the custom name it was given")
    try:
        target = norm_addr(getattr(args, "address", None))
        banned = {norm_addr(a) for a in (getattr(args, "not_address", None) or [])}
    except ValueError:
        return "a real run needs the ring's address (--address) and valid --not-address addresses"
    if not banned:
        return "a real run needs the never-contact list (--not-address, at least one address)"
    if target in banned:
        return "the ring's address is also given as --not-address"
    chunk = getattr(args, "chunk", None)
    if type(chunk) is not int or not MIN_CHUNK <= chunk <= models.READ_MAX_LEN:
        return f"a real run needs a chunk of {MIN_CHUNK}..{models.READ_MAX_LEN} bytes"
    return None


async def run(args, log=print):
    """The command-line tool (r12read.py's behaviour, both models)."""
    show = log

    def log(text):                                # every screen line of a run passes scrub() here
        show(ringlink.scrub(text))
    model = models.MODELS[args.model]
    try:
        fw = load_fw(args.fw, model)
    except FileRefused as ex:
        log(f"firmware file refused: {ex}. Nothing was contacted.")
        return EXIT["file"]
    if not fw["is_stock_file"] and not getattr(args, "allow_non_stock_file", False):
        log(f"firmware file refused: it is a consistent {model.label} image but NOT the stock file; pass "
            "--allow-non-stock-file to read against it. Nothing was contacted.")
        return EXIT["file"]
    ranges = phase_ranges(args.phase, fw["end"])
    log(f"firmware file {safe(fw['name'])}: {fw['size']} bytes, sha256 {fw['sha256'][:16]}...; image "
        f"0x{models.IMAGE_BASE:x}..0x{fw['end']:x}; expected in flash: sha256 {fw['expected_sha256'][:16]}..."
        + (" (the stock file)" if fw["is_stock_file"] else " (NOT the stock file)"))
    if args.dry_run:
        return dry_run(args, ranges, log)
    why = real_run_problem(args, model)
    if why:
        log(f"not connecting: {why}. Nothing was contacted.")
        return EXIT["refused"]
    try:
        dev, name, rssi, target = await ringlink.cli_find(args.scan_seconds, model, args.not_address, args.address,
                                                           args.expect_name, log)
    except ScanFailed as ex:
        log(f"scan failed: {ex.kind}. Is Bluetooth on? Nothing was contacted.")
        return EXIT["scan"]
    except CliRefused as ex:
        log(f"not connecting: {ex}")
        return EXIT["refused"]
    log(f"target: {safe(name)} ({mask(target)}), rssi {rssi}; phase {args.phase}")
    rec = ringlink.Record(args.out or ringlink.DEFAULT_OUT, (model.key,), f"-{args.phase}")
    m = {"tool": "tools/ringcheck.py", "tool_version": TOOL_VERSION, "model": model.key, "phase": args.phase,
         "confirm": args.confirm, "started": datetime.datetime.now().isoformat(timespec="seconds"),
         "fw_file": {k: fw[k] for k in ("name", "size", "sha256", "expected_sha256", "is_stock_file")}
         | {"image_end": hex(fw["end"])}, "scan": "active", "name": ringlink.name_for_record(name),
         "address": mask(target), "rssi": rssi, "chunk": args.chunk,
         "planned_ranges": [[n, hex(lo), hex(hi)] for n, lo, hi in ranges], "connected": False, "identity": None,
         "strings": {}, "ranges": {}, "partial": {}, "frames_sent": 0, "stopped": None, "disconnect": None}
    try:
        rec.open()
        rec.save(m)                               # the record exists before any contact (C1)
    except RecordFailed as ex:
        log(f"not connecting: {ex}")
        return EXIT["record"]
    state = {"shown": False, "record_failed": False, "reader": None, "partials": set(), "dog": None}
    link = ringlink.Link(model, dev, ringlink.Events(enabled=False), read_ranges=[(lo, hi) for _n, lo, hi in ranges])
    budget = session_budget(ranges, args.chunk)
    log(f"connecting (read-only; at most {budget:g} s) ...")
    state["dog"] = dog = ringlink.Watchdog(budget + models.READ_WATCHDOG_EXTRA, log,
                                           lambda: emergency_save(link, m, rec, state), EXIT["hung"])
    state["deadline_at"] = asyncio.get_running_loop().time() + budget
    try:
        await asyncio.wait_for(cli_session(link, args, fw, ranges, m, rec, log, state), budget)
    except Exception as ex:                       # the session deadline (TimeoutError) or an unexpected error
        m["stopped"] = m["stopped"] or (f"{type(ex).__name__}: session deadline"
                                        if isinstance(ex, asyncio.TimeoutError) else f"unexpected {type(ex).__name__}")
        if not state["shown"]:
            try:
                cli_finish(link, state["reader"], m, rec, log, state)
            except Exception:
                pass
    finally:
        dog.cancel()
    try:
        rec.save(m)
    except RecordFailed:
        state["record_failed"] = True
    log("disconnected." if m["disconnect"] == "ok" else
        f"disconnect: {m['disconnect']} (the link drops when this program exits)")
    if not m["connected"]:
        log(f"connection failed: {m.get('connect_error') or m['stopped']}. This tool never pairs.")
        return EXIT["connect"]
    if m["identity"] != "ok":
        return EXIT["identity"]
    if state["record_failed"]:
        return EXIT["record"]
    if m["stopped"]:
        return EXIT["stopped"]
    if args.phase == "A" and not m["result"]["matches_file"]:
        return EXIT["different"]
    if args.phase == "A" and not m["fw_file"]["is_stock_file"]:
        return EXIT["not_stock"]
    return EXIT["ok"]


class _Parser(argparse.ArgumentParser):
    def error(self, message):                       # argparse echoes stray values; never echo an address
        super().error(ringlink.scrub(message))


def parse(argv=None, model=None):
    """Arguments. `model` fixes --model (the r12read.py shim passes "r12")."""
    p = _Parser(description="Read-only checks of a COLMI R09 / R12. See the module docstring.", allow_abbrev=False)
    if model is None:
        p.add_argument("--model", choices=tuple(models.MODELS))
    p.add_argument("--phase", required=True, choices=PHASES_CLI + ("I",))
    p.add_argument("--session-stdin", action="store_true", help="the updater's child mode (interfaces.md 4)")
    p.add_argument("--fw", help="the firmware file the ring should run (command line, no default)")
    p.add_argument("--allow-non-stock-file", action="store_true", help="accept a consistent image that is not stock")
    p.add_argument("--dry-run", action="store_true", help="print the frames; scan, connect and send nothing")
    p.add_argument("--confirm", metavar="TEXT", help="your own note for this run, recorded in its manifest (real runs)")
    p.add_argument("--not-address", metavar="ADDR", action="append", default=[],
                   help="an address that must never be contacted (repeatable; a real run needs at least one)")
    p.add_argument("--address", metavar="ADDR", help="the ring's Bluetooth address (real runs)")
    p.add_argument("--expect-name", metavar="NAME", help="the name the ring advertises, original or custom (real runs)")
    p.add_argument("--scan-seconds", type=float, default=models.SCAN_SECONDS)
    p.add_argument("--chunk", type=int, default=DEFAULT_CHUNK, help=f"bytes per c0 request, {MIN_CHUNK}..512")
    p.add_argument("--out", help="output base folder (default out/ring-dumps); never a firmware folder")
    args = p.parse_args(argv)
    if model is not None:
        args.model = model
    if args.session_stdin:
        given = [o for o, v in (("--fw", args.fw), ("--allow-non-stock-file", args.allow_non_stock_file or None),
                                ("--dry-run", args.dry_run or None), ("--confirm", args.confirm),
                                ("--not-address", args.not_address or None), ("--address", args.address),
                                ("--expect-name", args.expect_name), ("--out", args.out)) if v is not None]
        if given or args.chunk != DEFAULT_CHUNK or args.scan_seconds != models.SCAN_SECONDS:
            p.error("--session-stdin takes no address, name, confirm, file, output or reading argument")
        if args.phase not in PHASES_SESSION or (args.phase == "I") != (args.model is None):
            p.error("--session-stdin: --phase I (no --model) or --phase A --model r09|r12")
        return args
    if args.model is None or args.phase == "I" or not args.fw:
        p.error("the command line needs --model, --phase A-D and --fw")
    if not MIN_CHUNK <= args.chunk <= models.READ_MAX_LEN:
        p.error(f"--chunk must be {MIN_CHUNK}..{models.READ_MAX_LEN}")
    if not 2.0 <= args.scan_seconds <= 60.0:
        p.error("--scan-seconds must be 2..60")
    if args.out:
        why = ringlink.out_problem(args.out)
        if why:
            p.error(f"--out is not allowed: {why}")
    if args.dry_run:
        return args
    mdl = models.MODELS[args.model]
    if args.confirm is None or not args.confirm.strip() or len(args.confirm) > 2000:
        p.error("a real run needs --confirm with a short note for this run (or use --dry-run)")
    if not args.address:
        p.error("a real run needs --address (the ring's Bluetooth address)")
    if not args.not_address:
        p.error("a real run needs --not-address (at least one device that must never be contacted)")
    try:
        banned = {norm_addr(a) for a in args.not_address}
        if norm_addr(args.address) in banned:
            p.error("the --address address is also given as --not-address")
    except ValueError:
        p.error("addresses must be six hex bytes separated by colons")
    if not models.may_advertise(mdl.key, args.expect_name):
        p.error("a real run needs --expect-name with the name the ring advertises: the original "
                f"{mdl.label} name, or the custom name it was given")
    return args


def main(argv=None, model=None):
    ringlink.quiet_console()
    args = parse(argv, model)
    if args.session_stdin:
        return session_main(args)
    try:
        return asyncio.run(run(args))
    except KeyboardInterrupt:
        sys.stderr.write("interrupted; the record keeps what was read (see its manifest)\n")
        return EXIT["interrupted"]


if __name__ == "__main__":
    sys.exit(main())
