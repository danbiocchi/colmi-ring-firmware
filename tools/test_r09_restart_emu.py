"""test_r09_restart_emu.py -- does a new 02 restart an interrupted R09 update cleanly, on the R09's own update code?
LOCAL ONLY: needs the stock R09 file (and, for h1 / 1.1, the images build.py makes in out/test-images). Without them
every case is skipped and the script exits 0 (CI has no files).

    python -I -B tools/test_r09_restart_emu.py --stock STOCK/RT09CR2_3.00.03_260929.bin [--images out/test-images]

Each running image (stock, h1, 1.1; README rule 1 admits exactly these, checked by sha256 before the emulator starts)
receives an update through the engine (ringlink.Link + ringupdate.drive, fakebleak in front of fakering_ota.OtaRing:
the installed image's own DE5B code in emu.py). The link is cut (a) right after 02, (b) after some whole 03 frames,
(c) in the middle of a 03 frame; then a second contact with restart=True sends 07, a new 02 and the whole image.
Proven when the second contact ends with 05 and a disconnect and the emulated flash holds exactly the target.
Also: without restart the second contact stops at 07 (exit 21, nothing but 07 written).
A cut inside a 03 frame leaves its first pieces in the app's DE5B reassembly buffer (this model keeps RAM across the
cut): the next 07 is taken as more of that frame and never answered. The expected result there is a SAFE stop: exit
11 after the 07 alone, the old app untouched. So the emulator proves the restart only for cuts between frames.

What this does NOT model (so it does not flip models.R09.restart_proven): the R09 RAM state the app's disconnect
handler would reset on a real ring (conn_state and the DE5B reassembly buffer stay as the cut left them), the
supervision timeout, a reboot between the contacts, and the radio. The report line names each case's result.
"""
import argparse, asyncio, hashlib, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fakebleak                                            # noqa: E402

fakebleak.install()
import models                                               # noqa: E402
import ringlink                                             # noqa: E402
import ringupdate                                           # noqa: E402

RESULTS = []
PIECES_03 = -(-(models.OTA_CHUNK + 8) // models.OTA_WRITE_SIZE)     # writes per full 03 frame


def check(ok, name, detail=""):
    RESULTS.append((bool(ok), name, detail))
    print(("PASS " if ok else "FAIL ") + name + (f" -- {detail}" if detail else ""))


def admitted(path, stock_sha):
    """README rule 1 by sha256 (v1emu_ring.readme_builds, h1, the stock file); None if absent or not admitted."""
    if not path or not os.path.isfile(path):
        return None
    with open(path, "rb") as f:
        data = f.read()
    sha = hashlib.sha256(data).hexdigest()
    if sha != stock_sha and not ringupdate.r09_emu_admitted(sha):
        return None
    return data


def inflash_sha(data):
    body = bytearray(data[models.WRAP:])
    body[models.CTRL_FLAG_OFF] &= ~models.NOT_READY & 0xFF
    return hashlib.sha256(body).hexdigest()


async def contact(ring, data, restart):
    """One engine contact (identity, layout, MTU, DE5B subscription, update) against `ring`. Returns (exit, m)."""
    from fakebleak import World, from_ota
    world = fakebleak.install(World("windows"))
    dev = world.add(from_ota(ring), name="R09_2C01", address="AA:BB:CC:DD:2C:01")
    link = ringlink.Link(models.R09, dev, ringlink.Events(enabled=False), install=True)
    m = {"connected": False, "identity": None}
    lines = []
    rc = await ringupdate.drive(link, data, hashlib.sha256(data).hexdigest(), restart, m, None, lines.append)
    return rc, m


async def scenario(running, target, cut, ring_cls):
    """Cut the first contact after `cut` writes, then a contact without restart, then one with restart."""
    ring = ring_cls(running)
    ring.cut_after_writes = cut
    rc1, m1 = await contact(ring, target, restart=False)
    ring.cut_after_writes = None
    rc_no, m_no = await contact(ring, target, restart=False)                  # without restart: refused at 07
    rc2, m2 = await contact(ring, target, restart=True)
    return {"first": (rc1, m1.get("phase"), m1.get("sent_02")), "no_restart": (rc_no, m_no.get("mid_update"),
            m_no.get("frames")), "restart": (rc2, m2.get("frames"), m2.get("after_05"), m2.get("stopped")),
            "app": hashlib.sha256(ring.flash.app_image()).hexdigest()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stock", help="the stock R09 file (local only)")
    ap.add_argument("--images", default=os.path.join(os.path.dirname(HERE), "out", "test-images"))
    args = ap.parse_args()
    stock = admitted(args.stock, models.R09.stock_file_sha256)
    if stock is None or hashlib.sha256(stock).hexdigest() != models.R09.stock_file_sha256:
        print("SKIP: no stock R09 file given (--stock); nothing to run")
        return 0
    from fakering_ota import OtaRing
    base = "RT09CR2_3.00.03_260929"
    h1 = admitted(os.path.join(args.images, f"{base}-h1-security.bin"), models.R09.stock_file_sha256)
    v11 = admitted(os.path.join(args.images, f"{base}-v1.1.bin"), models.R09.stock_file_sha256)
    pairs = [("stock", stock, h1 or stock), ("h1", h1, v11 or stock), ("1.1", v11, h1 or stock)]
    cuts = (("after 02", 2), ("after 5 whole 03 frames", 2 + 5 * PIECES_03),
            ("inside the 6th 03 frame", 2 + 5 * PIECES_03 + 3))
    for name, running, target in pairs:
        if running is None:
            print(f"SKIP: running image {name} not found or not admitted (README rule 1)")
            continue
        for k, (cut_name, cut) in enumerate(cuts):
            r = asyncio.run(scenario(running, target, cut, OtaRing))
            label = f"{name} ring, cut {cut_name}"
            check(r["first"][0] == ringupdate.EXIT["stopped"] and r["first"][2], f"{label}: first contact stops after "
                  "02 (exit 11)", str(r["first"]))
            if k < 2:                                    # between frames: the restart is proven in this model
                check(r["no_restart"][0] == ringupdate.EXIT["mid_update"] and r["no_restart"][2] == 1,
                      f"{label}: without restart the next contact stops at 07 (exit 21, one frame)",
                      str(r["no_restart"]))
                check(r["restart"][0] == ringupdate.EXIT["ok"] and r["restart"][2] == "ring disconnected"
                      and r["app"] == inflash_sha(target), f"{label}: restart with a new 02 installs the target",
                      f"{r['restart'][:3]}, app {r['app'][:16]}...")
            else:                                        # inside a frame: the 07 is swallowed; a safe stop
                for key in ("no_restart", "restart"):
                    check(r[key][0] == ringupdate.EXIT["stopped"] and r[key][1 if key == "restart" else 2] == 1,
                          f"{label}: {key.replace('_', ' ')}: 07 unanswered, safe stop after one frame (exit 11)",
                          str(r[key]))
                check(r["app"] == inflash_sha(running), f"{label}: the old app is untouched", r["app"][:16])
    fakebleak.assert_clean()
    bad = [r for r in RESULTS if not r[0]]
    print(f"\n{len(RESULTS) - len(bad)}/{len(RESULTS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
