"""test_branchcheck.py FW -- offline tests for the review finding "an h1 hook draft builds without its blob using the
standard tools; the result passes preflight and the ring can no longer be updated". No ring, no Bluetooth: firmware code
runs only inside emu.py (through fakering_ota). Every image is built in memory or in a temp dir that is deleted
afterwards; nothing is written under data/ or patches/. Prints addresses and match results only.

    python -I test_branchcheck.py STOCK/RT09CR2_3.00.03_260929.bin

The fix: the hooks that call appended code are "#hook" directives in the drafts (comments to fwbuild.py), and only
build_h1.py turns them into BLs, from the blob it appends. branchcheck.py is a new preflight that refuses a dangling BL.

  b  branchcheck.py: the vendor image, mod1, mod2 and the h1 / u1 builds pass (D and V); the dangerous forms are refused
     at exactly the hook sites: the old rx draft with its hooks but no blob (the finding's image), the c0 hook without
     its blob, h1 with only the first blob, all h1 lines without blobs, a truncated rx blob; check V alone catches a hook
     retargeted below the app (flash 0x800000 area), which check D does not cover
  s  every patch file in patches/ and patches/drafts/, built ALONE with fwbuild.py's CLI (no --append, temp dir): it is
     written, and branchcheck D+V accepts it; fwbuild reads no line at a "#hook" site; h1-security-gate.patch alone is
     the vendor image byte for byte; h1-de5b-rx-bound.patch alone changes only its three active sites
  d  build_h1.py refuses or flags a broken draft (temp copy of patches/drafts, build_h1.DRAFTS pointed at it): a "#hook"
     whose blob is not appended, a hook put back as an active line, a "#hook" naming another symbol, wrong vendor
     bytes, a wrong "#requires-append" address, a malformed directive; the real drafts give no such error
  u  the finding's scenario, now: `fwbuild.py build FW -o T --patch patches/drafts/h1-de5b-rx-bound.patch` (CLI), then
     fwupdate.py + fakering_ota: the vendor OTA code installs it, and ITS own OTA code restores the vendor image (the
     same round trip as test_rxbound part u). Positive control: the old form (hooks without blob) still loses the
     update path in the same harness, so the round trip does detect the failure.
"""
import sys, os, io, re, glob, shutil, tempfile, hashlib, contextlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fwbuild
import build_h1
import branchcheck as BC

fails, passes = [], 0
RX_DRAFT = "h1-de5b-rx-bound.patch"
H1_DRAFT = "h1-security-gate.patch"
HOOK_SITES = {0x82E2DE, 0x82E51E, 0x82BBE0}


def check(cond, msg, detail=""):
    global passes
    if cond:
        passes += 1
        print(f"[PASS] {msg}")
    else:
        fails.append(msg)
        print(f"[FAIL] {msg} {detail}")
    return cond


def mem_build(fw, pats, blobs=()):
    img, _ = fwbuild.apply_patches(fwbuild.Image(fw), pats)
    for b in blobs:
        img.payload += bytes([0xFF]) * ((-len(img.payload)) % 4) + b
    img.recompute()
    return img.build()


def sites(p):
    return sorted(hex(a) for a, _, _, _ in p)


def cli_build(fwpath, out, patch_files):
    """fwbuild.py's own `build` command, in-process. Returns (rc, stdout)."""
    argv = ["build", fwpath, "-o", out]
    for p in patch_files:
        argv += ["--patch", p]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            rc = fwbuild.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, buf.getvalue()


def old_form(fw, res, names):
    """The pre-fix drafts: active lines of `names` plus their hook BLs (as the old files had them)."""
    pats = []
    for n in names:
        pats += fwbuild.parse_patch_file(os.path.join(build_h1.DRAFTS, n)) + build_h1.hook_lines(n, res["blobs"])
    return pats


# ------------------------------------------------------------------------------------------------ b
def t_branchcheck(fw, here, h1res, u1res, check=check):
    print("\n== b: branchcheck.py on good and bad images")
    goods = [("vendor", fw), ("h1 (build_h1)", h1res["image"]), ("u1 (build_h1)", u1res["image"])]
    for n in ("RT09CR2_3.00.03_260929-mod1-deadbyte.bin", "RT09CR2_3.00.03_260929-mod2-versionmark.bin"):
        p = os.path.join(os.path.dirname(here), "out", "test-images", n)
        if os.path.exists(p):
            goods.append((n, open(p, "rb").read()))
    nbl = sum(1 for o in range(BC.PAY, len(fw) - 3, 2) if (r := BC.wide(fw, o, BC.run_pc(o - BC.WRAP + BC.BASE)))
              and r[1] == "bl")
    res = {n: BC.problems(b, fw) for n, b in goods}
    check(all(not v for v in res.values()) and nbl > 4000,
          f"branchcheck D+V accepts {', '.join(n for n, _ in goods)} (D decoded {nbl} BL patterns in the vendor "
          f"payload, none into flash past its end)", str({k: sites(v) for k, v in res.items() if v}))
    rx_old = mem_build(fw, old_form(fw, h1res, [RX_DRAFT]))
    c0_old = mem_build(fw, old_form(fw, h1res, [H1_DRAFT]))
    h1_pats = h1res["patches"]
    only_rx = mem_build(fw, h1_pats, [h1res["blobs"]["rx"]["blob"]])
    no_blob = mem_build(fw, h1_pats)
    short = mem_build(fw, u1res["patches"], [u1res["blobs"]["rx"]["blob"][:0x2A]])
    cases = [("the finding's image: rx draft lines + its 2 hooks, no blob", rx_old, ["0x82e2de", "0x82e51e"]),
             ("the c0 hook without the guard blob", c0_old, ["0x82bbe0"]),
             ("all h1 lines, only the first (rx) blob appended", only_rx, ["0x82bbe0"]),
             ("all h1 lines, no blob", no_blob, ["0x82bbe0", "0x82e2de", "0x82e51e"]),
             ("u1 lines, rx blob cut before ota03_check (0x2a of 0x6c bytes)", short, ["0x82e51e"])]
    for label, img, want in cases:
        d, v = sites(BC.dangling(img)), sites(BC.problems(img, fw))
        check(d == want and v == want, f"refused: {label} -> REFUSE at {want} (D {d}, D+V {v})")
    # a hook that lands BELOW the app (factory / OEM flash): only check V sees it
    low = mem_build(fw, [("0x82e2de", bytes.fromhex("11f4b3f2"), fwbuild.bl_encode(0x82E2DE, 0x800100), "t")])
    check(not BC.dangling(low) and sites(BC.problems(low, fw)) == ["0x82e2de"],
          "check V (changed bytes vs vendor) refuses a hook retargeted to 0x800100 (flash below the app), which "
          "check D (past the end only) does not cover")
    tmp = tempfile.mkdtemp(prefix="bc-cli-")
    try:
        pb, pg, pv = (os.path.join(tmp, n) for n in ("bad.bin", "good.bin", "vendor.bin"))
        open(pb, "wb").write(rx_old)
        open(pg, "wb").write(h1res["image"])
        open(pv, "wb").write(fw)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rb = BC.main([pb, "--vendor", pv])
            rg = BC.main([pg, "--vendor", pv])
        check(rb == 1 and rg == 0 and out.getvalue().count("REFUSE") == 2,
              "branchcheck.py CLI (--vendor): exit 1 on the finding's image (2 REFUSE lines), exit 0 on h1")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------------------------------------ s
def t_standalone(fwpath, fw, here, check=check):
    print("\n== s: every patch file built ALONE with fwbuild.py's CLI (no --append)")
    files = sorted(glob.glob(os.path.join(here, "patches", "*.patch"))) + \
        sorted(glob.glob(os.path.join(here, "patches", "drafts", "*.patch")))
    tmp = tempfile.mkdtemp(prefix="bc-alone-")
    built, bad = {}, []
    try:
        for p in files:
            name = os.path.basename(p)
            out = os.path.join(tmp, name + ".bin")
            rc, log = cli_build(fwpath, out, [p])
            if rc not in (0, None) or not os.path.exists(out):
                bad.append((name, f"fwbuild rc {rc}"))
                continue
            img = open(out, "rb").read()
            built[name] = img
            pr = BC.problems(img, fw)
            if pr:
                bad.append((name, sites(pr)))
        check(len(built) == len(files) and not bad,
              f"all {len(files)} patch files build alone with fwbuild's CLI and branchcheck D+V accepts each one",
              str(bad))
        lines = {n: fwbuild.parse_patch_file(os.path.join(build_h1.DRAFTS, n)) for n in (RX_DRAFT, H1_DRAFT)}
        hk = {n: build_h1.directives(os.path.join(build_h1.DRAFTS, n))[0] for n in (RX_DRAFT, H1_DRAFT)}
        at_hook = [(n, p[0]) for n, ls in lines.items() for p in ls if int(p[0], 0) in HOOK_SITES]
        check(not at_hook and sorted(s for v in hk.values() for s, _, _, _ in v) == sorted(HOOK_SITES),
              "the 3 hooks are '#hook' directives (2 in the rx draft, 1 in the h1 file) and fwbuild's parser reads no "
              "patch line at a hook site", str(at_hook))
        check(built.get(H1_DRAFT) == fw, "h1-security-gate.patch alone (fwbuild CLI) is the vendor image byte for byte "
                                         "(it has no active line)")
        rx = built.get(RX_DRAFT, b"")
        ch = sorted({o - 0x50 + 0x826000 for o in range(0x450, len(rx)) if rx[o] != fw[o]}) if len(rx) == len(fw) else None
        check(ch == [0x82E276, 0x82E27C, 0x82E2BA, 0x82E2BB],
              "h1-de5b-rx-bound.patch alone changes only its 3 active sites (0x82e276, 0x82e27c, 0x82e2ba/bb: the "
              "'declared > 0x504' reset) and the digest / sum32; the hook sites keep the vendor bytes",
              str([hex(a) for a in ch or []]))
        return os.path.join(tmp, RX_DRAFT + ".bin"), tmp
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


# ------------------------------------------------------------------------------------------------ d
def t_directives(fw, check=check):
    print("\n== d: build_h1.py refuses broken hook directives (temp copy of patches/drafts)")
    real = build_h1.DRAFTS
    tmp = tempfile.mkdtemp(prefix="bc-drafts-")
    try:
        for f in glob.glob(os.path.join(real, "*.patch")):
            shutil.copy(f, tmp)
        build_h1.DRAFTS = tmp
        res = build_h1.build(fw)
        check(all(ok for ok, _ in res["checks"]), "the unmodified temp copy builds h1 with every check OK (the "
                                                    "harness itself does not cause the failures below)")
        u1 = build_h1.build(fw, "u1")
        try:
            build_h1.compose(build_h1.COMPONENTS, {"rx": u1["blobs"]["rx"]})
            check(False, "a '#hook' whose blob is not appended (h1 drafts, rx blob only) is a BuildError")
        except build_h1.BuildError as e:
            check("c0_guard" in str(e), f"a '#hook' whose blob is not appended (h1 drafts with the rx blob only) is a "
                                        f"BuildError: {str(e)[:110]}...")

        def mutate(name, old, new):
            path = os.path.join(tmp, name)
            s = open(path, encoding="utf-8").read()
            assert s.count(old) == 1, old
            open(path, "w", encoding="utf-8").write(s.replace(old, new))
            return path, s

        def flagged(variant="h1"):
            try:
                r = build_h1.build(fw, variant)
            except (build_h1.BuildError, ValueError) as e:
                return f"{type(e).__name__}: {str(e)[:90]}"
            bad = [m for ok, m in r["checks"] if not ok]
            return f"{len(bad)} failed check(s): {bad[0][:90]}" if bad else None

        muts = [(RX_DRAFT, "#hook 0x82e2de  11 f4 b3 f2 -> bl rx_append",
                 "0x82e2de  11 f4 b3 f2 -> 19 f0 95 fd  #", "hook put back as an active line"),
                (RX_DRAFT, "78 4e 6e 49 -> bl ota03_check", "78 4e 6e 49 -> bl rx_append", "'#hook' naming another symbol"),
                (H1_DRAFT, "#hook 0x82bbe0  fe f7 a2 fe", "#hook 0x82bbe0  fe f7 a2 ff", "'#hook' with wrong vendor bytes"),
                (H1_DRAFT, "#requires-append h1_c0_guard.s at 0x847e78", "#requires-append h1_c0_guard.s at 0x847e7c",
                 "'#requires-append' with a wrong address"),
                (RX_DRAFT, "#requires-append h1_rx_bound.s at 0x847e0c", "#", "'#requires-append' removed"),
                (RX_DRAFT, "#hook 0x82e51e  78 4e 6e 49 -> bl ota03_check", "#hook 0x82e51e  78 4e 6e 49 => bl ota03_check",
                 "malformed '#hook'")]
        for name, old, new, label in muts:
            path, orig = mutate(name, old, new)
            try:
                got = {v: flagged(v) for v in (["h1", "u1"] if name == RX_DRAFT else ["h1"])}
            finally:
                open(path, "w", encoding="utf-8").write(orig)
            check(all(got.values()), f"{label} ({name}): build_h1 refuses it in "
                                     f"{', '.join(got)} -> {next(iter(got.values()))}", str(got))
        check(not flagged("h1") and not flagged("u1"), "after restoring the temp copy, h1 and u1 build clean again")
    finally:
        build_h1.DRAFTS = real
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------------------------------------ u
def t_update(fwpath, fw, alone_path, h1res, check=check):
    import test_rxbound as RB
    print("\n== u: the finding's scenario: the rx draft built alone with fwbuild, installed and restored in fakering_ota")
    img = open(alone_path, "rb").read()
    import fwupdate as U
    probs, _ = U.preflight(img)
    check(not probs, "fwupdate.py preflight accepts the standalone build (a valid image)", str(probs))
    RB.update_roundtrip(fwpath, fw, alone_path, img, "rx-draft-alone", check=check)
    # positive control: the old form in the same harness still loses its update path
    tmp = tempfile.mkdtemp(prefix="bc-old-")
    try:
        old = mem_build(fw, old_form(fw, h1res, [RX_DRAFT]))
        p = os.path.join(tmp, "old.bin")
        open(p, "wb").write(old)
        probs_old, _ = U.preflight(old)
        # fwupdate.py's preflight refuses this image since 2026-12-05 (branchcheck check D). To show what it would do
        # on the ring, switch that one check off for this round trip only, then put it back.
        sink = []
        buf = io.StringIO()
        real = U.branchcheck.dangling
        U.branchcheck.dangling = lambda data: []
        try:
            with contextlib.redirect_stdout(buf):
                RB.update_roundtrip(fwpath, fw, p, old, "old-form",
                                    check=lambda c, m, d="": sink.append(bool(c)) or c)
        finally:
            U.branchcheck.dangling = real
        check(len(sink) == 4 and sink[0] and not sink[1] and bool(probs_old)
              and any("0x82e2de" in x for x in probs_old) and any("0x82e51e" in x for x in probs_old),
              f"positive control: the OLD form (hooks, no blob; {len(old)} bytes, sha256 "
              f"{hashlib.sha256(old).hexdigest()[:16]}..) is refused by fwupdate.py's preflight at 0x82e2de and "
              f"0x82e51e; with that check switched off it installs but cannot restore in the same harness "
              f"(install {sink[0]}, restore {sink[1] if len(sink) > 1 else None})", str(probs_old))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    fwpath = sys.argv[1]
    fw = open(fwpath, "rb").read()
    check(hashlib.sha256(fw).hexdigest() == build_h1.VENDOR_SHA, "vendor file is the known 3.00.03 image")
    h1res, u1res = build_h1.build(fw), build_h1.build(fw, "u1")
    t_branchcheck(fw, HERE, h1res, u1res)
    alone, tmp = t_standalone(fwpath, fw, HERE)
    try:
        t_directives(fw)
        if "--quick" not in sys.argv:
            t_update(fwpath, fw, alone, h1res)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    check(hashlib.sha256(open(fwpath, "rb").read()).hexdigest() == build_h1.VENDOR_SHA, "vendor file unchanged")
    print(f"\n{passes} passed, {len(fails)} failed")
    print("RESULT:", "PASS" if not fails else "FAIL")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main()
