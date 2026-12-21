"""fakerun.py -- TEST ONLY. Runs ringcheck.py or ringupdate.py as a child process against a fake Bluetooth world of
pure-Python rings (fakering_py.PyRing), so the runner's tests start real children without any Bluetooth
(interfaces.md 5.4). Production code has no switch that turns on fakes; this launcher is the only way in.

    python -I -B tools/fakerun.py WORLD.json ringcheck --phase I --session-stdin

WORLD.json: {"system": "windows" | "macos" | "linux",
             "rings": [{"model": "r12", "inflash": PATH, "hardware": "...", "firmware": "...", "name": "R12_EE01",
                        "address": "AA:BB:CC:DD:EE:01", "rssi": -50, "manufacturer_data": {"4660": HEX},
                        "battery": [84, true], "faults": [[...], ...], "mtu": 247, "firmware_after": null,
                        "trap": false}],
             "state_out": PATH or null}
`inflash` = a file holding header + payload as the flash would (synthetic images only). With state_out, the rings'
state (app sha256, OTA state, boots, the operation log) is written there as JSON when the tool ends.
Exit code: the tool's; 2 for a bad world file or tool name; 3 if the guard saw a real Bluetooth use.
"""
import atexit, hashlib, json, os, runpy, sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import fakebleak                                            # noqa: E402  (before any tool module)

TOOLS = ("ringcheck", "ringupdate")


def build_world(spec):
    from fakering_py import PyRing
    world = fakebleak.World(spec.get("system", "windows"))
    rings = []
    for r in spec["rings"]:
        with open(r["inflash"], "rb") as f:
            inflash = f.read()
        ring = PyRing(r["model"], inflash, hardware=r["hardware"], firmware=r["firmware"],
                      battery=tuple(r.get("battery", (84, True))), faults=tuple(tuple(x) for x in r.get("faults", ())),
                      mtu=r.get("mtu", 247), firmware_after=r.get("firmware_after"))
        md = {int(k): bytes.fromhex(v) for k, v in (r.get("manufacturer_data") or {}).items()}
        world.add(ring, name=r["name"], address=r["address"], rssi=r.get("rssi", -50), manufacturer_data=md,
                  trap=bool(r.get("trap", False)))
        rings.append(ring)
    return world, rings


def dump_state(path, world, rings):
    out = {"rings": [{"app_sha256": hashlib.sha256(r.app_image()).hexdigest(), "state": r.state,
                      "boots": list(r.boots), "log": [list(map(str, x)) for x in r.log]} for r in rings],
           "world_log": [list(x) for x in world.log], "violations": list(fakebleak.VIOLATIONS),
           "traps": list(fakebleak.TRAPS)}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f)


def main(argv):
    if len(argv) < 2 or argv[1] not in TOOLS:
        sys.stderr.write("usage: fakerun.py WORLD.json ringcheck|ringupdate ARGS...\n")
        return 2
    try:
        with open(argv[0], encoding="utf-8") as f:
            spec = json.load(f)
        world, rings = build_world(spec)
    except (OSError, ValueError, KeyError, TypeError) as ex:
        sys.stderr.write(f"fakerun: bad world file ({type(ex).__name__})\n")
        return 2
    fakebleak.install(world)
    if spec.get("state_out"):
        atexit.register(dump_state, spec["state_out"], world, rings)
    sys.argv = [os.path.join(HERE, argv[1] + ".py")] + argv[2:]
    try:
        runpy.run_path(sys.argv[0], run_name="__main__")
        code = 0
    except SystemExit as ex:
        code = ex.code if isinstance(ex.code, int) else (0 if ex.code is None else 1)
    try:
        fakebleak.assert_clean()
    except AssertionError as ex:
        sys.stderr.write(f"fakerun: {ex}\n")
        return 3
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
