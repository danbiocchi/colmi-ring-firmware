"""pathcheck.py FW [PATCH...] -- static check that patches stay out of the code that brings the ring up and the
code that installs firmware updates (doc 09 section 5.1: a broken boot or OTA path is the one brick risk the ROM
cannot undo). Reads files only.

Two root sets (addresses from docs 01, 03, 07):
  boot    image entry .. main, the BLE task app_main_task and its init, GAP init, the GAP disconnect path
  update  DE5B GATT write -> reassembly -> CRC -> mailbox -> de5b_dispatch (OTA cases only) -> OTA handlers
          01/02/03/04/05/07 -> dfu_check_and_activate / dfu_set_image_ready -> reboot timer; status/notify/TX path

From the roots it follows every BL/B.W call (and, in the second "+pointers" pass, which always runs -- there is no option -- every code pointer in a reached function's
literal pool, which over-approximates: e.g. timer callbacks a function registers). A function's extent runs from its
start to the next known start, so unknown functions are absorbed into the one before them (conservative).
For each patch file, every changed byte inside a reached extent is reported with the root that reaches it.
Exit 0 = no patch byte on either path by direct calls, apart from the reviewed cases in KNOWN (string data, or one
immediate value with the instruction unchanged). Any other direct hit exits 1.

    python -I pathcheck.py STOCK/RT09CR2_3.00.03_260929.bin patches/*.patch patches/drafts/*.patch
"""
import sys, os, struct, glob
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fwbuild

BASE, HDR = 0x826000, 0x50
BOOT = {0x826400: "image_entry", 0x826408: "__main", 0x826434: "__rt_lib_init", 0x82643c: "__rt_entry",
        0x826450: "startup_copy", 0x826612: "app_pre_main", 0x826664: "reset_handler", 0x838b46: "app_main_entry",
        0x82698c: "main", 0x82687e: "app_task_init", 0x826804: "app_main_task", 0x82d52a: "app_le_gap_init",
        0x82cdc0: "app_handle_gap_msg", 0x82cb2a: "gap_disconnect", 0x82cebe: "app_handle_io_msg"}
UPDATE = {0x82d9ca: "de5b_attr_write_cb", 0x82e252: "de5b_rx_fragment", 0x82e14e: "de5b_frame_complete",
          0x82e7a6: "de5b_mailbox_post", 0x82f0fc: "de5b_dispatch", 0x826f2a: "dfu_check_and_activate",
          0x826f16: "dfu_set_image_ready", 0x82e3e6: "ota_reboot_timer_cb", 0x826b8a: "dfu_reset",
          0x82e068: "de5b_send_status", 0x82df48: "de5b_send_frame", 0x82ddf2: "ble_tx_kick",
          0x82de78: "ble_tx_drain", 0x82da78: "de5b_notify"}
OTA_RANGE = (0x82e3e6, 0x82e6a0)        # de5b_dispatch is followed only into the OTA handlers
NARROW = {0x82f0fc: OTA_RANGE}
KNOWN = {   # reviewed direct hits: patch file -> (changed addresses allowed on a path, why)
    "step2-version-mark.patch": ({0x827f5d, 0x82d98d, 0x82f3a5},
                                 "version-string data next to the code, no instruction changed"),
    "r10-adv-interval-2s.patch": ({0x82d52a},
                                  "immediate of `movs r1, #0x19` -> #0x32 in GAP init (advertising interval); "
                                  "same instruction, value in the valid BLE range"),
    # Reviewed 2026-12-05 (doc 17 section 5): disassembly of the vendor compare tree 0x82f0fc..0x82f1b6 plus a
    # branch scan of the whole payload. Each changed instruction is reached only when r7 == its own gated command
    # (a `beq` right after `cmp r7, #cmd`, or fall-through after `cmp r7, #cmd; bne 0x82f1b4`), and its new target
    # 0x82f1b4 is the existing default exit (`movs r1, #0; b 0x82f30c`: status reply). OTA commands 01-05/07 never
    # take a changed branch: test_hardening part c shows their executed dispatcher instructions are unchanged.
    "r4-de5b-raw-flash-gate.patch": ({0x82F1A6, 0x82F1A7, 0x82F26C, 0x82F26D, 0x82F2A4, 0x82F2A5, 0x82F2A6, 0x82F2A7},
                                     "DE5B 60-63 case branches -> default exit 0x82f1b4; single entry each "
                                     "(0x82f1a4 bne / 0x82f192 / 0x82f1aa / 0x82f1ae beq)"),
    "r4-de5b-tp-gate.patch": ({0x82F206, 0x82F207, 0x82F248, 0x82F249, 0x82F24A, 0x82F24B, 0x82F24C, 0x82F24D,
                               0x82F17C, 0x82F17D},
                              "DE5B 30-34 case branches -> default exit 0x82f1b4; single entry each "
                              "(0x82f114 / 0x82f16e / 0x82f172 / 0x82f176 beq, 0x82f17a bne)"),
    "r4-de5b-5b-gate.patch": ({0x82F19C},
                              "target byte of `beq` after `cmp r7, #0x5b` -> default exit 0x82f1b4; condition and "
                              "flags unchanged, so it changes only what 5b does"),
    # de5b_rx_fragment 0x82e252: the two "ignore this write" exits (0x82e276 blo, 0x82e27c bne) move from the pop at
    # 0x82e2ba to the identical `pop {r4, r5, r6, pc}` at 0x82e2d2 (no other branch to 0x82e2ba), and 0x82e2ba itself
    # becomes `b 0x82e2f4`, a jump into the vendor's own state reset 0x82e2f4 after the "declared > 0x504" status
    # reply (r6 = 0x50c survives the bl 0x82e068). test_rxbound X4/X8 and the 3072-frame sweep: legitimate frames
    # identical. NOT covered here: the two generated hooks 0x82e2de-e1 / 0x82e51e-21 (pathcheck reads `#hook` as a
    # comment); they were reviewed with their blob h1_rx_bound.s on the same date and test_hardening part f pins them.
    "h1-de5b-rx-bound.patch": ({0x82E2BA, 0x82E2BB, 0x82E276, 0x82E27C},
                               "rx exits -> identical pop 0x82e2d2; 'declared > 0x504' error path -> vendor reset "
                               "0x82e2f4"),
    # R09 1.0 (docs/20-r09-1.0-changes.md T1-9, T1-10), added 2026-12-18 by build_v1's builder. Both are pinned to
    # their exact new bytes by KNOWN_NEW below: any other byte value at these addresses is NOT REVIEWED.
    # T1-9: the 6-char date "260929" -> "RL1.00" in version slot 2 (0x82d988, DIS Firmware Revision, read at GATT
    # set-up; it lies in the extent of 0x82d922, boot path) and slot 3 (0x82f3a0, DE5B 5a identity; data after the code
    # of de5b_dispatch 0x82f0fc, update path). Data next to code, no instruction changed, same length, NULs kept; the
    # same kind of change as step2-version-mark.patch, which ran on the ring (doc 09 5.7). Slot 1 (0x827f58, the `93`
    # reply, read by the ADR at 0x827d3a in the function near 0x827cf6 -- map-safety 3.6 names 0x827e46, which is only
    # the extent pathcheck assigns, not the reader) is on no direct path.
    "v1-t1-09-version-tag.patch": (set(range(0x82D988, 0x82D98E)) | set(range(0x82F3A0, 0x82F3A6)),
                                   "version-string data (\"RL1.00\") next to the code, no instruction changed"),
    # T1-10: the BL at 0x82ba88 in the stage-1 dispatcher's 69 case (bl 0x82b2a8 -> bl v1_cmd69_gate 0x847f20). The
    # active line exists only in the temp copy build_v1.py writes from the "#hook" directive (the real file has none).
    # On 2026-12-18 pathcheck found this byte on neither path (the dispatcher is not reached by direct calls); the
    # entry pins the exact bytes in case the graph changes.
    "v1-t1-10-cmd69-gate.patch": (set(range(0x82BA88, 0x82BA8C)),
                                  "the 69 case BL -> v1_cmd69_gate (0x847f20); same r0-r3 reach cmd_69_measure_start"),
}
# Exact new byte values for some KNOWN entries (address -> byte). For a file listed here, a direct hit at an allowed
# address whose new byte differs is reported NOT REVIEWED. Files not listed keep the address-only rule above.
KNOWN_NEW = {
    "v1-t1-09-version-tag.patch": {**{0x82D988 + i: b for i, b in enumerate(b"RL1.00")},
                                   **{0x82F3A0 + i: b for i, b in enumerate(b"RL1.00")}},
    "v1-t1-10-cmd69-gate.patch": {0x82BA88 + i: b for i, b in enumerate(bytes.fromhex("1cf04afa"))},
}


def load(path):
    b = open(path, "rb").read()
    return b, b[HDR:]


def bl_at(body, a):
    o = a - BASE
    if o < 0 or o + 4 > len(body):
        return None
    hi, lo = struct.unpack_from("<HH", body, o)
    if hi & 0xF800 != 0xF000 or lo & 0xD000 not in (0xD000, 0x9000):   # BL or B.W
        return None
    s = (hi >> 10) & 1
    j1, j2 = (lo >> 13) & 1, (lo >> 11) & 1
    i1, i2 = 1 - (j1 ^ s), 1 - (j2 ^ s)
    off = (s << 24) | (i1 << 23) | (i2 << 22) | ((hi & 0x3FF) << 12) | ((lo & 0x7FF) << 1)
    if s:
        off -= 1 << 25
    return a + 4 + off


class Graph:
    def __init__(self, body):
        self.body = body
        self.end = BASE + len(body)
        starts = set(BOOT) | set(UPDATE)
        for a in range(BASE, self.end - 3, 2):
            t = bl_at(body, a)
            if t is not None and BASE <= t < self.end:
                starts.add(t)
        for a in range(BASE, self.end - 3, 4):           # code pointers in literal pools
            v = struct.unpack_from("<I", body, a - BASE)[0]
            if v & 1 and BASE + 0x400 <= v < self.end:
                starts.add(v & ~1)
        self.starts = sorted(starts)
        self.next = {s: (self.starts[i + 1] if i + 1 < len(self.starts) else self.end)
                     for i, s in enumerate(self.starts)}

    def extent(self, f):
        return f, min(self.next[f], f + 0x2000)

    def callees(self, f, pointers):
        a0, a1 = self.extent(f)
        out = set()
        for a in range(a0, a1 - 3, 2):
            t = bl_at(self.body, a)
            if t is not None and BASE <= t < self.end and t in self.next:
                out.add(t)
        if pointers:
            for a in range((a0 + 3) & ~3, a1 - 3, 4):
                v = struct.unpack_from("<I", self.body, a - BASE)[0]
                if v & 1 and (v & ~1) in self.next:
                    out.add(v & ~1)
        if f in NARROW:
            lo, hi = NARROW[f]
            out = {t for t in out if lo <= t < hi}
        return out

    def reach(self, roots, pointers=False):
        seen = {r: name for r, name in roots.items()}
        work = list(roots)
        while work:
            f = work.pop()
            for t in self.callees(f, pointers):
                if t not in seen:
                    seen[t] = seen[f]
                    work.append(t)
        return seen            # function -> root name that reached it


def changed_addrs(fw, patch_path):
    img = fwbuild.Image(fw)
    pat = fwbuild.parse_patch_file(patch_path)
    new, log = fwbuild.apply_patches(img, pat)
    out = []
    for off, old, nb, src in log:
        for k in range(len(nb)):
            if old[k] != nb[k]:
                out.append(off - HDR + BASE + k)
    return out


def changed_bytes(fw, patch_path):
    """{flash address: new byte} for every byte the patch file changes (same rule as changed_addrs)."""
    img = fwbuild.Image(fw)
    new, log = fwbuild.apply_patches(img, fwbuild.parse_patch_file(patch_path))
    return {off - HDR + BASE + k: nb[k] for off, old, nb, src in log for k in range(len(nb)) if old[k] != nb[k]}


def owner(g, a):
    import bisect
    i = bisect.bisect_right(g.starts, a) - 1
    return g.starts[i] if i >= 0 else None


def main():
    fw, body = load(sys.argv[1])
    g = Graph(body)
    paths = {}
    for name, roots in (("boot", BOOT), ("update", UPDATE)):
        for ptr in (False, True):
            r = g.reach(roots, ptr)
            paths[(name, ptr)] = r
            size = sum(g.extent(f)[1] - g.extent(f)[0] for f in r)
            print(f"{name:6s} {'+pointers' if ptr else 'direct  '}: {len(r):4d} functions, {size:6d} bytes")
    bad = []
    for p in sys.argv[2:]:
        base = os.path.basename(p)
        addrs = changed_addrs(fw, p)
        print(f"\n{base}: {len(addrs)} changed bytes")
        allowed, why = KNOWN.get(base, (set(), ""))
        if base in KNOWN_NEW:          # pinned entries: an allowed address counts only with its exact new byte
            nb = changed_bytes(fw, p)
            allowed = {a for a in allowed if a in KNOWN_NEW[base] and nb.get(a) == KNOWN_NEW[base][a]}
        for (name, ptr), r in paths.items():
            on = [a for a in addrs if owner(g, a) in r]
            hits = sorted({(owner(g, a), r[owner(g, a)]) for a in on})
            if hits:
                print(f"  ON {name} path ({'+pointers' if ptr else 'direct'}): "
                      + ", ".join(f"func 0x{f:x} (via {root})" for f, root in hits))
                if not ptr:
                    unknown = [a for a in on if a not in allowed]
                    if unknown:
                        bad.append(base)
                        print("    NOT REVIEWED: " + ", ".join(f"0x{a:x}" for a in unknown))
                    else:
                        print(f"    reviewed: {why}")
        if not any(owner(g, a) in r for r in paths.values() for a in addrs):
            print("  not on either path")
    bad = sorted(set(bad))
    print("\nRESULT: " + ("FAIL, unreviewed direct hits in " + ", ".join(bad) if bad else "PASS"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main()
