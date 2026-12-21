"""fwupdate.py -- firmware update (OTA) for a Colmi R09 (hardware RT09CR2_V3.0) over DE5B (docs/03-bulk-de5b.md,
docs/07-ble.md section 11).

*** THIS WRITES FIRMWARE TO A RING. *** There is no wired recovery for the R09: if a bad image boots, the ring may be
lost. Use it on a real ring only with --expect-sha matching the image you built and checked. --emu runs the whole
update against fakering_ota.py (the installed image's own DE5B code in the emulator + models of the ROM's check and
copy) and touches nothing. --dry-run checks the image and prints the frames; it loads no Bluetooth library.

Refuses, before connecting:
  - any image that fails fwbuild's checks, has the wrong hardware string, image id, UUID or ctrl_flag (must be 0x0981:
    not_ready set), a bad digest, or does not fit the ROM's app slot (0x400 + payload <= 0x24000), or has a BL into
    flash past its own end (a hook without its appended blob; branchcheck.py check D);
  - a sha256 that does not start with --expect-sha (at least 12 hex digits).
Refuses, after connecting and before sending anything: a ring whose Device Information hardware revision is not
exactly RT09CR2_V3.0, or whose firmware revision is not a known base: RT09CR2_3.00.03_260929 (stock), one of this
project's builds RT09CR2_3.00.03_RL1.xx, or (only with --from-302) exactly RT09CR2_3.00.02_260916, whose update path
is the same code as 3.00.03's, only moved. Other R09 revisions exist (for example hardware RT09_V3.1 with firmware
3.10.22); these images are built for RT09CR2_V3.0 only and are never sent to anything else. Also refused: an ATT MTU
outside 185..255, or an OTA state that is not idle.
Sends only DE5B 07 (query), 02 (init), 03 (data), 04 (check), 05 (finish): the allow-list is enforced in
Updater._send_frame, the single place a frame is written. Never more data than declared; every frame is written in
pieces of at most 180 bytes (the ring truncates write lengths to 8 bits). Waits for each status; any status other
than 0, a bad reply CRC, a 6 s silence or a disconnect stops the update at once (the old app keeps running: an
unfinished temp image has not_ready set and the ROM ignores it).

    python -I tools/fwupdate.py --image IMG --dry-run
    python -I tools/fwupdate.py --image IMG --emu STOCK/RT09CR2_3.00.03_260929.bin
    python -I tools/fwupdate.py --image IMG --address AA:BB:CC:DD:EE:FF --expect-sha 5136366b0a55
"""
import argparse, asyncio, datetime, hashlib, json, math, os, re, struct, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fwbuild
import branchcheck

CHAR_WRITE = "de5bf72a-d711-4e47-af26-65e3012a5dc7"
CHAR_NOTIFY = "de5bf729-d711-4e47-af26-65e3012a5dc7"
CHAR_FW_REV = "00002a26-0000-1000-8000-00805f9b34fb"
CHAR_HW_REV = "00002a27-0000-1000-8000-00805f9b34fb"
HW_REV, FW_PREFIX = "RT09CR2_V3.0", "RT09CR2_3.00.03_"
FROM_302 = "RT09CR2_3.00.02_260916"     # accepted only with --from-302 (exact string)
# known firmware bases a ring may run before an update: the stock 3.00.03 build and this project's 1.x builds
KNOWN_FW = re.compile(r"RT09CR2_3\.00\.03_(260929|RL1\.[0-9]{2})")


def firmware_known(fw, from_302=False):
    """True if the ring's DIS firmware revision is a base these images may replace."""
    return bool(KNOWN_FW.fullmatch(fw)) or (from_302 and fw == FROM_302)
WRAP, HS = 0x50, 0x400
APP_SLOT = 0x24000
UUID = bytes.fromhex("f94c6b7e11c5eb118282f74a0c0cef5b")
ALLOWED = {0x02, 0x03, 0x04, 0x05, 0x07}
MAX_PAYLOAD, CHUNK, WRITE_SIZE = 0x504, 0x400, 180
REPLY_TIMEOUT = 6.0
MTU_RANGE = (185, 255)      # below: DE5B frames > 140 bytes break and 180-byte writes need long writes; 256+: the
                            # ring keeps only the low byte of MTU-3 (doc 07 sections 6.2, 6.4, 16 item 3)


class Refused(Exception):
    pass


class Stopped(Exception):
    pass


def frame(cmd, payload=b""):
    return bytes([0xBC, cmd]) + struct.pack("<HH", len(payload), fwbuild.crc16_modbus(payload)) + payload


def preflight(data):
    """Problems with an image file (empty list = fine), and facts about it."""
    p = []
    try:
        img = fwbuild.Image(data)
    except ValueError as ex:
        return [f"not a parsable OTA image: {ex}"], {}
    p += [f"fwbuild check: {m}" for lvl, m in img.checks() if lvl == "FAIL"]
    body = data[WRAP:]
    if data[0x30:0x30 + len(HW_REV) + 1] != HW_REV.encode() + b"\0":
        p.append(f"wrapper hardware string is not {HW_REV}")
    if not 0x2800 <= len(data) <= WRAP + APP_SLOT:
        p.append(f"total size 0x{len(data):x} outside the ring's 0x2800..0x{WRAP + APP_SLOT:x}")
    ic, sv, flag, iid, crc, plen = struct.unpack_from("<BBHHHI", body, 0)
    if ic != 0x0C or iid != 0x2793:
        p.append(f"ic_type 0x{ic:x} / image_id 0x{iid:x} is not the R09 app (0x0c / 0x2793)")
    if body[0x0C:0x1C] != UUID:
        p.append("image UUID differs from the one the ROM requires")
    if flag != 0x0981:
        p.append(f"ctrl_flag 0x{flag:04x} is not 0x0981 (not_ready must be set; doc 09 section 2.4)")
    if crc != 0:
        p.append("crc16 field is not 0 (the ROM would take its CRC path)")
    if HS + plen > APP_SLOT or HS + plen != len(body):
        p.append(f"header + payload 0x{HS + plen:x} does not fit the app slot 0x{APP_SLOT:x} or the file length")
    elif fwbuild.image_digest(body[:HS], body[HS:HS + plen]) != body[0x174:0x194]:
        p.append("digest does not match (the ROM would refuse the image)")
    if not p:
        # A BL into flash past the payload end runs erased or stale flash on the ring (a hook built without its
        # appended blob). On the update path that loses the way back, so refuse it here (branchcheck.py check D).
        try:
            bad = branchcheck.dangling(data)
        except Exception as ex:                         # never let a checker bug turn into "accepted"
            bad = [(0, "?", 0, f"branchcheck could not decode the image: {ex}")]
        p += [f"BL at 0x{a:x} -> 0x{t:x}: {why} (branchcheck.py)" for a, _, t, why in bad]
    i = data.find(FW_PREFIX.encode())
    facts = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
             "fw_string": data[i:i + 22].split(b"\0")[0].decode(errors="replace") if i >= 0 else None,
             "chunks": math.ceil(len(data) / CHUNK)}
    return p, facts


class Updater:
    def __init__(self, transport, total, log=print):
        self.t, self.total, self.log = transport, total, log
        self.seq = 0
        self.data_sent = 0
        self.frames = 0
        self.writes = 0
        self.other = []

    async def _send_frame(self, f):
        """THE ONLY PLACE ANYTHING IS WRITTEN TO THE RING."""
        if len(f) < 6 or f[0] != 0xBC or f[1] not in ALLOWED:
            raise Refused(f"frame {f[:8].hex()} is not on the allow-list")
        n, crc = struct.unpack_from("<HH", f, 2)
        payload = f[6:]
        if n != len(payload) or n > MAX_PAYLOAD or crc != fwbuild.crc16_modbus(payload):
            raise Refused("malformed DE5B frame")
        if f[1] == 0x03:
            seq = struct.unpack_from("<H", payload, 0)[0]
            if seq != self.seq + 1 or self.data_sent + n - 2 > self.total:
                raise Refused("03: wrong sequence or more data than declared")
            self.seq, self.data_sent = seq, self.data_sent + n - 2
        elif f[1] == 0x02 and (len(payload) != 9 or payload[0] != 1
                               or struct.unpack_from("<I", payload, 1)[0] != self.total):
            raise Refused("02: only init type 1 (hardware check on) with the declared total")
        elif f[1] in (0x04, 0x05, 0x07) and n:
            raise Refused("04/05/07 carry no payload")
        if not self.t.connected:
            raise Stopped("ring disconnected")
        for i in range(0, len(f), WRITE_SIZE):
            self.writes += 1
            try:
                await self.t.write(f[i:i + WRITE_SIZE])
            except Exception as ex:            # link loss, GATT error: stop, never retry
                raise Stopped(f"write failed ({type(ex).__name__}: {ex})")
        self.frames += 1

    async def _reply(self, cmd, timeout=REPLY_TIMEOUT):
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0 or not self.t.connected and self.t.queue.empty():
                raise Stopped(f"no reply to {cmd:02x}" + ("" if self.t.connected else " (disconnected)"))
            try:
                r = await asyncio.wait_for(self.t.queue.get(), min(left, 0.5))
            except asyncio.TimeoutError:
                continue
            if len(r) >= 6 and r[0] == 0xBC and r[1] == cmd:
                n, crc = struct.unpack_from("<HH", r, 2)
                if len(r) != 6 + n or fwbuild.crc16_modbus(r[6:]) != crc:
                    raise Stopped(f"reply to {cmd:02x} has a bad length or CRC: {r.hex()}")
                return r[6:]
            self.other.append(r.hex())

    async def status(self, cmd, payload=b""):
        await self._send_frame(frame(cmd, payload))
        r = await self._reply(cmd if cmd != 0x05 else 0x04)
        if len(r) != 1:
            raise Stopped(f"{cmd:02x}: unexpected reply {r.hex()}")
        return r[0]

    async def query(self):
        await self._send_frame(frame(0x07))
        r = await self._reply(0x07)
        if len(r) != 6:
            raise Stopped(f"07: unexpected reply {r.hex()}")
        return r[1], struct.unpack_from("<I", r, 2)[0]

    async def upload(self, data):
        state, written = await self.query()
        if state != 0:
            raise Stopped(f"ring OTA state is {state}, not idle; put it on the charger to reboot it, then retry")
        st = await self.status(0x02, struct.pack("<BIHH", 1, self.total, fwbuild.crc16_modbus(data), fwbuild.sum16(data)))
        if st:
            raise Stopped(f"02 init: status {st}")
        n = math.ceil(len(data) / CHUNK)
        t0 = time.monotonic()
        for k in range(n):
            chunk = data[k * CHUNK:(k + 1) * CHUNK]
            st = await self.status(0x03, struct.pack("<H", self.seq + 1) + chunk)
            if st:
                raise Stopped(f"03 chunk {k + 1}/{n}: status {st}")
            if (k + 1) % 20 == 0 or k + 1 == n:
                self.log(f"  {k + 1}/{n} chunks, {self.data_sent} bytes, "
                         f"{self.data_sent / max(time.monotonic() - t0, 0.001):.0f} B/s")
        state, written = await self.query()
        if state != 3 or written != len(data) - WRAP:
            raise Stopped(f"after the data: state {state}, written {written}, expected 3 / {len(data) - WRAP}")
        st = await self.status(0x04)
        if st:
            raise Stopped(f"04 check: status {st}")
        await self._send_frame(frame(0x05))
        end = time.monotonic() + 10
        while self.t.connected and time.monotonic() < end:
            await asyncio.sleep(0.1)
        return not self.t.connected


class BleTransport:
    def __init__(self, address):
        self.address = address
        self.queue = asyncio.Queue()
        self.connected = False
        self.client = None

    async def connect(self):
        from bleak import BleakClient
        self.client = BleakClient(self.address, disconnected_callback=self._lost)
        await self.client.connect()
        self.connected = True
        await self.client.start_notify(CHAR_NOTIFY, lambda _, d: self.queue.put_nowait(bytes(d)))
        for _ in range(50):                     # Windows negotiates the MTU by itself; wait up to 5 s for it
            if self.client.mtu_size > 23:
                break
            await asyncio.sleep(0.1)

    @property
    def mtu(self):
        return self.client.mtu_size if self.client and self.connected else None

    def _lost(self, _):
        self.connected = False

    async def read_dis(self):
        fw = (await self.client.read_gatt_char(CHAR_FW_REV)).decode(errors="replace").rstrip("\0")
        hw = (await self.client.read_gatt_char(CHAR_HW_REV)).decode(errors="replace").rstrip("\0")
        return {"firmware": fw, "hardware": hw}

    async def write(self, data):
        await self.client.write_gatt_char(CHAR_WRITE, data, response=True)

    async def close(self):
        if self.client and self.connected:
            try:
                await self.client.disconnect()
            except Exception:
                pass
        self.connected = False


async def run(args, transport, log=print):
    data = open(args.image, "rb").read()
    problems, facts = preflight(data)
    log(f"image {args.image}: {facts.get('size')} bytes, sha256 {facts.get('sha256')}, version '{facts.get('fw_string')}'")
    if problems:
        for p in problems:
            log(f"  REFUSED: {p}")
        raise Refused("image failed the preflight checks")
    if args.dry_run:
        log(f"dry run: would send 07, 02 (type 1, total 0x{len(data):x}), {facts['chunks']} x 03 (0x{CHUNK:x} bytes), "
            f"07, 04, 05; first 03 frame starts {frame(3, struct.pack('<H', 1) + data[:CHUNK])[:24].hex()}; nothing sent")
        return None
    if not args.emu and not (args.expect_sha and len(args.expect_sha) >= 12
                             and facts["sha256"].startswith(args.expect_sha.lower())):
        raise Refused("--expect-sha (at least 12 hex digits of the image's sha256) is required and must match")
    manifest = {"image": os.path.basename(args.image), "sha256": facts["sha256"], "started":
                datetime.datetime.now().isoformat(timespec="seconds"), "target": "emu" if args.emu else "ring"}
    await transport.connect()
    up = Updater(transport, len(data), log)
    try:
        dis = await transport.read_dis()
        manifest["before"] = dis
        log(f"connected: firmware {dis['firmware']}, hardware {dis['hardware']}")
        if dis["hardware"] != HW_REV:
            raise Refused(f"hardware revision {dis['hardware']!r} is not {HW_REV}: these images are for that "
                          "hardware only; stopping before sending anything")
        if not firmware_known(dis["firmware"], getattr(args, "from_302", False)):
            raise Refused(f"firmware revision {dis['firmware']!r} is not a known base (RT09CR2_3.00.03_260929, "
                          "RT09CR2_3.00.03_RL1.xx, or RT09CR2_3.00.02_260916 with --from-302); stopping before "
                          "sending anything")
        mtu = getattr(transport, "mtu", None)
        manifest["mtu"] = mtu
        log(f"ATT MTU {mtu}")
        if mtu is None or not MTU_RANGE[0] <= mtu <= MTU_RANGE[1]:
            raise Refused(f"ATT MTU {mtu} outside {MTU_RANGE[0]}..{MTU_RANGE[1]} (doc 07 sections 6.2, 6.4); "
                          "stopping before sending anything")
        done = await up.upload(data)
        manifest["finished_05"] = True
        manifest["disconnected_after_05"] = done
        log("05 sent; ring disconnected, it reboots and the ROM installs the image" if done else
            "05 sent but the ring did not disconnect within 10 s")
    except (Stopped, Refused) as ex:
        manifest["stopped"] = str(ex)
        log(f"STOPPED: {ex}")
    finally:
        manifest.update(frames=up.frames, writes=up.writes, data_sent=up.data_sent, other_notifications=up.other[:50])
        await transport.close()
    if manifest.get("finished_05"):
        await asyncio.sleep(args.settle)
        try:
            await transport.connect()
            manifest["after"] = await transport.read_dis()
            log(f"reconnected: firmware {manifest['after']['firmware']}")
            await transport.close()
        except Exception as ex:
            manifest["after"] = f"reconnect failed: {ex}"
            log(f"reconnect failed: {ex} (wait, put it on the charger, and try again)")
    manifest["ended"] = datetime.datetime.now().isoformat(timespec="seconds")
    if not args.emu:
        d = os.path.join(os.path.dirname(HERE), "out", "updates")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + ".json"), "w") as fh:
            json.dump(manifest, fh, indent=1)
    return manifest


def parse(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--image", required=True)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--address", help="ring Bluetooth address (a real ring: this writes firmware)")
    g.add_argument("--emu", metavar="INSTALLED_FW", help="fake ring running this installed image (no Bluetooth)")
    p.add_argument("--expect-sha", help="first 12+ hex digits of the image sha256 (required for a real ring)")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--from-302", action="store_true",
                   help="also accept a ring on exactly RT09CR2_3.00.02_260916")
    p.add_argument("--settle", type=float, default=15.0, help="seconds to wait before reconnecting after 05")
    a = p.parse_args(argv)
    if not (a.dry_run or a.address or a.emu):
        p.error("give --dry-run, --emu or --address")
    return a


def main(argv=None):
    a = parse(argv)
    if a.emu:
        from fakering_ota import OtaRing
        t = OtaRing(open(a.emu, "rb").read())
        a.settle = 0
    elif a.address:
        t = BleTransport(a.address)
    else:
        t = None
    try:
        m = asyncio.run(run(a, t))
    except Refused as ex:
        sys.exit(f"REFUSED: {ex}")
    if a.emu and m:
        print("fake ring boot log:", t.boots, "| installed app sha256:",
              hashlib.sha256(t.flash.app_image()).hexdigest()[:16])
    sys.exit(0 if m is None or (m.get("finished_05") and "stopped" not in m) else 1)


if __name__ == "__main__":
    main()
