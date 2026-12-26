"""r12update.py -- the R12 firmware update, kept as a thin shim over ringupdate.py (the one writer for both models).
Same arguments and exit codes as before, plus one restored rule: a real run needs at least one --not-address (a
device that must never be contacted). Every gate (U1-U32, Appendix A I1-I16) lives in ringupdate.py.

    python -I -B tools/r12update.py --image IMG --dry-run
    python -I -B tools/r12update.py --image IMG --emu STOCK/RT11CR_1.00.08_250514.bin
    python -I -B tools/r12update.py --image IMG --address AA:BB:CC:DD:EE:FF --expect-name "COLMI R12_EEFF"
        --not-address AA:BB:CC:DD:EE:01 --expect-sha <12+ hex> --confirm "install r12h1" [--restart-stale]

Exit codes: 0 05 sent and the ring disconnected (NOT installed) | 2 bad arguments | 10 refused, nothing contacted |
11 stopped | 12 scan failed | 13 connection failed | 14 identity refused | 15 record not written | 16 watchdog |
17 MTU refused | 18 image refused | 20 interrupted | 21 mid-update | 22 05 refused | 23 no disconnect after 05.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import models                                               # noqa: E402
import ringupdate                                           # noqa: E402


def preflight(data):
    """U1-U12 for an R12 image (the builders' check): ringupdate.preflight(models.R12, data)."""
    return ringupdate.preflight(models.R12, data)


def main(argv=None):
    return ringupdate.main(argv, model="r12")


if __name__ == "__main__":
    sys.exit(main())
