"""Regenerate every figure: runs main() of each fig_*.py in this folder.

Usage (from anywhere):
    python -I -B docs/img/src/make_all.py            # all figures
    python -I -B docs/img/src/make_all.py hero flow  # only fig_hero.py, fig_flow.py

Each fig_<name>.py must define main(out=None) that builds its figure and
writes it with svgkit.save(). Standard library only. Exit code 1 if any
figure fails; the others are still built.
"""

import glob
import importlib
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def main(only=None):
    names = sorted(os.path.basename(p)[:-3] for p in glob.glob(os.path.join(HERE, "fig_*.py")))
    if only:
        names = [n for n in names if n[4:] in only or n in only]
    failed = []
    for name in names:
        try:
            mod = importlib.import_module(name)
            mod.main()
        except Exception:  # report and carry on with the next figure
            failed.append(name)
            print("FAILED %s" % name, file=sys.stderr)
            traceback.print_exc()
    print("%d figures, %d failed%s" % (len(names), len(failed),
                                       (": " + ", ".join(failed)) if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
