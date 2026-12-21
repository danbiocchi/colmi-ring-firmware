"""check_stockrebuild_real.py PATH... -- run stockrebuild on real read-backs and build files, locally (research 2's
proof, repeated through the updater's own module). Static only: reads each file, never writes, never runs firmware,
never opens Bluetooth. CI has no such files: without paths it prints "skipped" and exits 0.

    python -I -B tools/check_stockrebuild_real.py DUMPS/spare/20261219-185401-A/app.bin out/.../some-build.bin

PATH: a phase A app.bin (header + payload as read from flash) or an image file (wrapper first; converted with
knownbuilds.inflash_form). Prints per file: label, model, identified build, whether the build's table row agrees with
the bytes in full (an exact build: header digest, end and, for a file, the file sha256; a family: end), chain,
rebuilt stock sha256 prefix and MATCH / FAIL (with the step that stopped). Labels are <folder>/<record> for app.bin,
"input N" for other files; no address, name or image byte is printed (manifests are not read). Exit 0 when every
file rebuilt to stock and every row agreed, else 1.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.modules.setdefault("bleak", None)          # static tool: any Bluetooth import in this process fails
import knownbuilds                             # noqa: E402
import models                                  # noqa: E402
import stockrebuild                            # noqa: E402


def label_of(path, n):
    parts = os.path.normpath(os.path.abspath(path)).split(os.sep)
    return "/".join(parts[-3:-1]) if parts[-1] == "app.bin" else f"input {n}"


def load(path):
    """(in-flash bytes, form, file sha256 or None) of one file."""
    with open(path, "rb") as f:
        data = f.read(models.MAX_IMAGE_READ + 1)
    if data[:4] == models.MAGIC:
        return knownbuilds.inflash_form(data), "file", knownbuilds.sha256_hex(data)
    return data, "read-back", None


def row_agrees(build, inflash, file_sha):
    """The table row of `build` against the real bytes, in full: end; an exact build also its header digest and,
    for a file, its file sha256 (its in-flash sha256 is what identified it)."""
    if build.end != models.IMAGE_BASE + len(inflash):
        return False
    if build.text is not None:
        return True
    digest = bytes(inflash[models.DIGEST_OFF:models.DIGEST_OFF + models.DIGEST_LEN]).hex()
    return digest == build.header_digest and file_sha in (None, build.file_sha256)


def model_of(inflash):
    """The model whose table identifies this image, else the model named by the image's hardware string, else "?"."""
    for model in knownbuilds.KNOWN:
        if knownbuilds.identify(model, inflash) is not None:
            return model
    try:
        hw = stockrebuild.image_strings(inflash)[1]
    except stockrebuild.StockError:
        return "?"
    return next((k for k, m in models.MODELS.items() if m.hardware == hw), "?")


def check(path, n):
    label = label_of(path, n)
    try:
        inflash, form, file_sha = load(path)
    except (OSError, ValueError) as e:
        print(f"{label:28} unreadable: {e.strerror if isinstance(e, OSError) else e}")     # no absolute path
        return False
    model = model_of(inflash)
    m = knownbuilds.identify(model, inflash) if model in knownbuilds.KNOWN else None
    build = m.build.key if m else "not recognised"
    row = m is not None and row_agrees(m.build, inflash, file_sha)
    head = f"{label:28} {form:9} {len(inflash):7} B  in flash {knownbuilds.sha256_hex(inflash)[:12]}  {model:3}  " \
           f"{build:14} {'row ok' if row else 'row DIFFERS' if m else '-':11}"
    try:
        stock, chain = stockrebuild.stock_from_ring(model, inflash)
    except stockrebuild.StockError as e:
        print(f"{head} FAIL  {e}")
        return False
    ok = knownbuilds.sha256_hex(stock) == models.MODELS[model].stock_file_sha256 and row
    print(f"{head} {' > '.join(chain)}  stock {knownbuilds.sha256_hex(stock)[:12]}  {'MATCH' if ok else 'FAIL'}")
    return ok


def main(argv):
    if not argv:
        print("no paths given: nothing to check (skipped)")
        return 0
    results = [check(p, n) for n, p in enumerate(argv, 1)]
    print(f"{sum(results)} of {len(results)} files rebuilt to the published stock file, their table rows agreeing")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
