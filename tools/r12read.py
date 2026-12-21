"""r12read.py -- the R12 read-only checks (phases A-D), kept as a thin shim over ringcheck.py. Same arguments and
exit codes as before, plus one restored rule: a real run needs at least one --not-address (a device that must never
be contacted). Every gate (Q1-Q10, Appendix A C1-C9, D2, D3) lives in ringcheck.py and ringlink.py.

    python -I -B tools/r12read.py --phase A --fw STOCK.bin --dry-run
    python -I -B tools/r12read.py --phase A --fw STOCK.bin --address AA:BB:CC:DD:EE:FF --expect-name "COLMI R12_EEFF"
        --not-address AA:BB:CC:DD:EE:01 --confirm "phase A read"

Exit codes: 0 done (phase A: equals the stock image) | 2 bad arguments | 10 refused, nothing contacted | 11 stopped |
12 scan failed | 13 connection failed | 14 identity refused | 15 record not written | 16 watchdog | 17 different
from the file | 18 file refused | 19 equals the file, which is NOT stock | 20 interrupted.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import models                                               # noqa: E402
import ringcheck                                            # noqa: E402


def load_fw(path):
    """The R12 firmware file check (the builders' check): ringcheck.load_fw(path, models.R12)."""
    return ringcheck.load_fw(path, models.R12)


def main(argv=None):
    return ringcheck.main(argv, model="r12")


if __name__ == "__main__":
    sys.exit(main())
