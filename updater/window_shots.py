"""window_shots.py -- renders every screen and every result of the window over the scripted runner and saves one PNG
each, so a person can look at them (M6 done-when; CI uploads them from windows-latest). No Bluetooth: fakebleak's
guard is installed first with an empty world, and the world must show no scan and no contact at the end. Windows
only (the capture uses the system's own PrintWindow through ctypes; PNG written with zlib); elsewhere it says so and
exits 0. TEST ONLY, never bundled.

    .venv/Scripts/python.exe -I -B updater/window_shots.py [--out] [OUT_FOLDER]      (default: out/window-shots)
    .venv/Scripts/python.exe -I -B updater/window_shots.py --docs [OUT_FOLDER]       (default: docs/img/updater)

--docs renders only the pictures of the guide and the README: one made-up R09 from the first screen to the result.
"""
import dataclasses
import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)
import fakebleak                                                 # noqa: E402

WORLD = fakebleak.install(fakebleak.World(system_name="windows"))


# ------------------------------------------------------------------------------------------------ capture
def _win32():
    import ctypes
    from ctypes import wintypes as wt
    u, g = ctypes.windll.user32, ctypes.windll.gdi32
    vp = ctypes.c_void_p
    u.GetWindowDC.restype, u.GetWindowDC.argtypes = vp, (vp,)
    u.ReleaseDC.argtypes = (vp, vp)
    u.GetWindowRect.argtypes = (vp, ctypes.POINTER(wt.RECT))
    u.PrintWindow.argtypes = (vp, vp, ctypes.c_uint)
    g.CreateCompatibleDC.restype, g.CreateCompatibleDC.argtypes = vp, (vp,)
    g.CreateCompatibleBitmap.restype, g.CreateCompatibleBitmap.argtypes = vp, (vp, ctypes.c_int, ctypes.c_int)
    g.SelectObject.restype, g.SelectObject.argtypes = vp, (vp, vp)
    g.GetDIBits.argtypes = (vp, vp, ctypes.c_uint, ctypes.c_uint, vp, vp, ctypes.c_uint)
    g.BitBlt.argtypes = (vp, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, vp, ctypes.c_int, ctypes.c_int,
                         ctypes.c_uint)
    g.DeleteObject.argtypes = (vp,)
    g.DeleteDC.argtypes = (vp,)
    return ctypes, wt, u, g


def capture(top):
    """(width, height, BGRA bytes top-down) of a Tk toplevel, without its invisible resize border."""
    ctypes, wt, u, g = _win32()
    top.update()
    hwnd = int(top.wm_frame(), 16)
    r = wt.RECT()
    u.GetWindowRect(hwnd, ctypes.byref(r))
    w, h = r.right - r.left, r.bottom - r.top
    vis = wt.RECT()
    try:                                                          # DWMWA_EXTENDED_FRAME_BOUNDS = 9
        ctypes.windll.dwmapi.DwmGetWindowAttribute(ctypes.c_void_p(hwnd), 9, ctypes.byref(vis), ctypes.sizeof(vis))
    except OSError:
        vis = r
    hdc = u.GetWindowDC(hwnd)
    mdc = g.CreateCompatibleDC(hdc)
    bmp = g.CreateCompatibleBitmap(hdc, w, h)
    old = g.SelectObject(mdc, bmp)
    if not u.PrintWindow(hwnd, mdc, 2):                           # PW_RENDERFULLCONTENT
        g.BitBlt(mdc, 0, 0, w, h, hdc, 0, 0, 0x00CC0020)
    bmi = struct.pack("<IiiHHIIiiII", 40, w, -h, 1, 32, 0, 0, 0, 0, 0, 0)
    bmi_buf = ctypes.create_string_buffer(bmi, 44)
    buf = ctypes.create_string_buffer(w * h * 4)
    g.GetDIBits(mdc, bmp, 0, h, buf, bmi_buf, 0)
    g.SelectObject(mdc, old)
    g.DeleteObject(bmp)
    g.DeleteDC(mdc)
    u.ReleaseDC(hwnd, hdc)
    x0, y0 = max(vis.left - r.left, 0), max(vis.top - r.top, 0)
    x1, y1 = min(vis.right - r.left, w), min(vis.bottom - r.top, h)
    if x1 - x0 < 50 or y1 - y0 < 50:
        x0, y0, x1, y1 = 0, 0, w, h
    raw = buf.raw
    rows = [raw[(y * w + x0) * 4:(y * w + x1) * 4] for y in range(y0, y1)]
    return x1 - x0, y1 - y0, b"".join(rows)


def png(path, w, h, bgra):
    """A plain RGB PNG from BGRA rows (pure Python: zlib and struct)."""
    rgb = bytearray(w * h * 3)
    rgb[0::3], rgb[1::3], rgb[2::3] = bgra[2::4], bgra[1::4], bgra[0::4]
    stride = w * 3
    data = b"".join(b"\x00" + bytes(rgb[y * stride:(y + 1) * stride]) for y in range(h))

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    out += chunk(b"IDAT", zlib.compress(data, 9)) + chunk(b"IEND", b"")
    with open(path, "wb") as f:
        f.write(out)


# ------------------------------------------------------------------------------------------------ shots
def main(argv):
    if sys.platform != "win32":
        print("window_shots: the capture runs on Windows only; nothing to do here")
        return 0
    args = list(argv)
    docs = args[:1] == ["--docs"]
    if docs or args[:1] == ["--out"]:                              # CI (test.yml) passes --out FOLDER
        args = args[1:]
    if len(args) > 1 or (args and args[0].startswith("-")):
        print("usage: window_shots.py [--out | --docs] [OUT_FOLDER]", file=sys.stderr)
        return 2
    default = ("docs", "img", "updater") if docs else ("out", "window-shots")
    out = os.path.abspath(args[0] if args else os.path.join(ROOT, *default))
    os.makedirs(out, exist_ok=True)
    from ringupdater import runner as R
    from ringupdater import window as W
    import fakerunner
    from fakerunner import ScriptedRunner, sample_views, M
    W.sharp_text()
    import tkinter as tk

    class Info:
        version, commit, flavor = "1.0.0", "0123456789ab", "release"
        issues_url = fakerunner.ISSUES_URL
        tools_url = "https://github.com/OWNER/colmi-ring-tools"
        frozen = False

    saved = []

    def shoot(app, name, top=None):
        for _ in range(4):
            app._poll()
            app.root.update()
        w, h, data = capture(top or app.root)
        path = os.path.join(out, name + ".png")
        png(path, w, h, data)
        saved.append(path)

    def session(system_name, items, size="760x600"):
        root = tk.Tk()
        root.geometry(size + "+40+40")
        fr = ScriptedRunner(system_name=system_name)
        app = W.App(root, fr, system_name=system_name, info=Info())
        for name, view, extra in items:
            root.geometry(size)
            fr.emit(view)
            for e in extra:
                fr.emit(e)
            for _ in range(3):
                app._poll()
                root.update()
            shoot(app, name)
        return root, fr, app

    def finish():
        fakebleak.assert_clean()
        if WORLD.scan_calls or WORLD.log:
            print("window_shots: Bluetooth was used", WORLD.scan_calls, WORLD.log)
            return 1
        for p in saved:
            print(p)
        print(f"window_shots: {len(saved)} PNG files in {out}")
        return 0

    views = sample_views("windows")
    if docs:                                                     # as the program shows it (M8 rehearsal)
        choices = tuple(dataclasses.replace(c, enabled=False, reason=M("grey.same")) if c.build == "stock" else c
                        for c in views["details_r09"].choices)
        ring = fakerunner.details("r09", choices=choices,
                                  firmware_label=M("fw.build", current="Original COLMI 3.00.03"))
        root, fr, app = session("windows", [
            ("1-find", views["find"], ()),
            ("2-your-ring", ring, ())], size="760x560")
        if app.roles["install"].instate(["disabled"]):
            print("window_shots: Install is greyed out on the picture of Screen 2")
            return 1
        fr.emit(fakerunner.confirm("r09", title=M("confirm.title", target="1.1, honest data", model="R09",
                                                  key2="EE:01")))
        app._poll()
        for var in app.ticks.values():
            var.set(True)
        app._ticks_changed()
        shoot(app, "3-confirm")
        fr.emit(fakerunner.progress_view(3, "r09"))
        fr.progress(fakerunner.PROGRESS[3])
        shoot(app, "4-updating")
        fr.emit(fakerunner.result("result.done", target="1.1, honest data"))
        shoot(app, "5-done")
        app.destroy()
        return finish()

    items = []
    for name, view in views.items():
        extra = ()
        if isinstance(view, R.ProgressView):
            extra = (R.UiEvent("progress", progress=fakerunner.PROGRESS[view.step]),)
        items.append(("%02d_%s" % (len(items) + 1, name), view, extra))
    root, fr, app = session("windows", items)

    # close refused during the send (I16), "Stop and close?" in step 1, About with a hidden ring
    fr.emit(fakerunner.progress_view(3))
    fr.progress(fakerunner.PROGRESS[3])
    app._poll()
    app.on_close()
    shoot(app, "90_close_refused_step3")
    fr.emit(fakerunner.progress_view(1))
    fr.progress(fakerunner.PROGRESS[1])
    app._poll()
    app.on_close()
    shoot(app, "91_stop_and_close_step1")
    app._clear_bar()
    fr.hidden_rings = (type("H", (), {"token": "ab" * 32, "model": "r12", "key": "EE01", "added": "2026-12-21"}),)
    fr.emit(views["find"])
    app._poll()
    app.show_about()
    app.about.geometry("+820+40")
    shoot(app, "92_about", app.about)
    app.roles["delete_records"].invoke()
    shoot(app, "93_about_delete_question", app.about)
    app.about.destroy()
    fr.emit(views["details_r09"])
    app._poll()
    fr.notice(M("notice.hidden"))
    shoot(app, "94_notice")
    app.destroy()

    for system_name in ("macos", "linux"):
        root, fr, app = session(system_name, [
            (f"95_confirm_{system_name}_first_on_system", fakerunner.confirm("r12"), ()),
            (f"96_done_{system_name}", fakerunner.result("result.done", system_name), ()),
            (f"97_bt_denied_{system_name}", R.FindView(None, "find", M(f"find.bt_denied_{system_name}"), False,
                                                       False), ())])
        app.destroy()

    return finish()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
