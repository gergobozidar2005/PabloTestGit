"""Compare what two programs look like: capture a window, diff two screenshots.

Needs Pillow (``pip install reforge[visual]``).
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from typing import Any

from .binary import TargetError, clean_path


def _pil():
    try:
        from PIL import Image, ImageChops, ImageGrab, ImageStat  # noqa: F401
    except ImportError as exc:
        raise TargetError("this tool needs Pillow: pip install pillow") from exc
    import PIL

    return PIL


def _window_box(title: str) -> tuple[int, int, int, int]:
    """Screen rectangle of the first visible window whose title contains ``title``."""
    want = title.lower()
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        # declare the handle parameters: without this ctypes passes 32-bit integers
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        user32.ClientToScreen.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)  # real pixels, not scaled ones
        except Exception:
            pass
        found: list[tuple[int, int, int, int]] = []

        @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def each(hwnd, _):
            if not user32.IsWindowVisible(hwnd):
                return True
            buf = ctypes.create_unicode_buffer(512)
            user32.GetWindowTextW(hwnd, buf, 512)
            if want in buf.value.lower():
                rect = wintypes.RECT()
                # the client area, so title bar and borders do not count as differences
                user32.GetClientRect(hwnd, ctypes.byref(rect))
                origin = wintypes.POINT(0, 0)
                user32.ClientToScreen(hwnd, ctypes.byref(origin))
                if rect.right > 0 and rect.bottom > 0:
                    found.append((origin.x, origin.y, origin.x + rect.right, origin.y + rect.bottom))
                    return False
            return True

        user32.EnumWindows(each, 0)
        if found:
            return found[0]
    else:
        box = _x11_window_box(want)
        if box is not None:
            return box
    raise TargetError(
        f"no visible window with {title!r} in its title. Leave window empty to capture the whole "
        "screen."
    )


def _x11_window_box(want: str) -> tuple[int, int, int, int] | None:
    """Find a mapped X11 window by title using libX11 directly (no extra tools needed)."""
    import ctypes
    import ctypes.util

    lib = ctypes.util.find_library("X11")
    if not lib or not os.environ.get("DISPLAY"):
        return None
    x = ctypes.CDLL(lib)
    W = ctypes.c_ulong
    x.XOpenDisplay.restype = ctypes.c_void_p
    x.XOpenDisplay.argtypes = [ctypes.c_char_p]
    x.XDefaultRootWindow.restype = W
    x.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
    x.XQueryTree.argtypes = [ctypes.c_void_p, W, ctypes.POINTER(W), ctypes.POINTER(W),
                             ctypes.POINTER(ctypes.POINTER(W)), ctypes.POINTER(ctypes.c_uint)]
    x.XFetchName.argtypes = [ctypes.c_void_p, W, ctypes.POINTER(ctypes.c_char_p)]
    x.XFree.argtypes = [ctypes.c_void_p]
    x.XCloseDisplay.argtypes = [ctypes.c_void_p]
    x.XGetGeometry.argtypes = [ctypes.c_void_p, W, ctypes.POINTER(W)] + \
        [ctypes.POINTER(ctypes.c_int)] * 2 + [ctypes.POINTER(ctypes.c_uint)] * 4
    x.XTranslateCoordinates.argtypes = [ctypes.c_void_p, W, W, ctypes.c_int, ctypes.c_int,
                                        ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
                                        ctypes.POINTER(W)]

    class Attributes(ctypes.Structure):  # only the leading fields and map_state are read
        _fields_ = [("x", ctypes.c_int), ("y", ctypes.c_int), ("width", ctypes.c_int),
                    ("height", ctypes.c_int), ("border", ctypes.c_int), ("depth", ctypes.c_int),
                    ("visual", ctypes.c_void_p), ("root", W), ("cls", ctypes.c_int),
                    ("bit_gravity", ctypes.c_int), ("win_gravity", ctypes.c_int),
                    ("backing_store", ctypes.c_int), ("backing_planes", ctypes.c_ulong),
                    ("backing_pixel", ctypes.c_ulong), ("save_under", ctypes.c_int),
                    ("colormap", ctypes.c_ulong), ("map_installed", ctypes.c_int),
                    ("map_state", ctypes.c_int), ("pad", ctypes.c_char * 64)]

    x.XGetWindowAttributes.argtypes = [ctypes.c_void_p, W, ctypes.POINTER(Attributes)]
    dpy = x.XOpenDisplay(None)
    if not dpy:
        return None
    try:
        root = x.XDefaultRootWindow(dpy)
        todo = [(root, 0)]
        while todo:
            win, depth = todo.pop(0)
            name = ctypes.c_char_p()
            if win != root and x.XFetchName(dpy, win, ctypes.byref(name)) and name.value:
                title = name.value.decode("utf-8", "replace").lower()
                x.XFree(name)
                attrs = Attributes()
                if want in title and x.XGetWindowAttributes(dpy, win, ctypes.byref(attrs)) \
                        and attrs.map_state == 2 and attrs.width > 1 and attrs.height > 1:
                    ax, ay, child = ctypes.c_int(), ctypes.c_int(), W()
                    x.XTranslateCoordinates(dpy, win, root, 0, 0, ctypes.byref(ax),
                                            ctypes.byref(ay), ctypes.byref(child))
                    return (ax.value, ay.value, ax.value + attrs.width, ay.value + attrs.height)
            if depth >= 4:
                continue
            r, parent, kids, n = W(), W(), ctypes.POINTER(W)(), ctypes.c_uint()
            if x.XQueryTree(dpy, win, ctypes.byref(r), ctypes.byref(parent),
                            ctypes.byref(kids), ctypes.byref(n)):
                todo.extend((kids[i], depth + 1) for i in range(n.value))
                if n.value:
                    x.XFree(kids)
    finally:
        x.XCloseDisplay(dpy)
    return None


def capture(out: str, window: str = "", command: str | list[str] = "", delay: float = 2.0,
            keep_running: bool = False) -> dict[str, Any]:
    """Save a screenshot; optionally start a program first and close it afterwards."""
    _pil()
    from PIL import ImageGrab

    from .project import _argv

    path = clean_path(out)
    if not path.lower().endswith(".png"):
        path += ".png"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    proc = None
    if command:
        try:
            proc = subprocess.Popen(_argv(command), stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            raise TargetError(f"could not start {command!r}: {exc}") from exc
    try:
        time.sleep(max(0.0, min(float(delay), 120.0)))
        if proc is not None and proc.poll() is not None:
            raise TargetError(f"the program exited (code {proc.returncode}) before the screenshot was taken")
        box = _window_box(window) if window else None
        try:
            img = ImageGrab.grab(bbox=box, all_screens=True) if sys.platform == "win32" \
                else ImageGrab.grab(bbox=box)
        except Exception as exc:
            raise TargetError(
                f"could not read the screen: {exc}. On a Linux server without a monitor, run Jarvis "
                "under a virtual display (xvfb-run) so there is a screen to capture."
            ) from exc
        img.save(path)
    finally:
        if proc is not None and not keep_running:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    return {"file": path, "width": img.width, "height": img.height,
            "captured": f"window {window!r}" if window else "whole screen",
            "program": "left running" if proc is not None and keep_running else
                       "closed" if proc is not None else "none started"}


def compare(original: str, rebuild: str, out: str = "", tolerance: int = 24, grid: int = 4) -> dict[str, Any]:
    """Score how alike two screenshots are and say where they differ."""
    _pil()
    from PIL import Image, ImageChops, ImageStat

    imgs = []
    for label, p in (("original", original), ("rebuild", rebuild)):
        full = clean_path(p)
        try:
            imgs.append(Image.open(full).convert("RGB"))
        except (OSError, ValueError) as exc:
            raise TargetError(f"cannot read the {label} image {full}: {exc}") from exc
    a, b = imgs
    result: dict[str, Any] = {"original_size": list(a.size), "rebuild_size": list(b.size)}
    if a.size != b.size:
        result["size_note"] = (
            f"sizes differ; the rebuild was scaled to {a.width}x{a.height} for comparison. "
            "Matching the window size is the first thing to fix."
        )
        b = b.resize(a.size)
    diff = ImageChops.difference(a, b).convert("L")
    mean = ImageStat.Stat(diff).mean[0]
    hist = diff.histogram()
    total = a.width * a.height
    changed = sum(hist[tolerance + 1 :]) / total
    mask = diff.point(lambda v: 255 if v > tolerance else 0)
    box = mask.getbbox()
    cells = []
    g = max(1, min(int(grid), 12))
    for row in range(g):
        for col in range(g):
            cell = (col * a.width // g, row * a.height // g,
                    (col + 1) * a.width // g, (row + 1) * a.height // g)
            if cell[2] <= cell[0] or cell[3] <= cell[1]:
                continue
            frac = ImageStat.Stat(mask.crop(cell)).mean[0] / 255
            if frac > 0.01:
                def colour(img):
                    r, gr, bl = (int(x) for x in ImageStat.Stat(img.crop(cell)).mean)
                    return f"#{r:02x}{gr:02x}{bl:02x}"

                cells.append({"row": row + 1, "column": col + 1, "box": list(cell),
                              "different": round(frac, 3),
                              "average_colour": {"original": colour(a), "rebuild": colour(b)}})
    cells.sort(key=lambda c: -c["different"])
    result.update({
        "similarity": round(1 - mean / 255, 4),
        "pixels_different": round(changed, 4),
        "match": changed < 0.001 and "size_note" not in result,
        "verdict": "identical" if changed == 0 else
                   "nearly identical: a few stray pixels" if changed < 0.001 else
                   "small differences: text, numbers or small sprites differ" if changed < 0.02 else
                   "partly different" if changed < 0.25 else "mostly different",
        "tolerance": tolerance,
        "changed_area": list(box) if box else None,
        "grid": f"{g}x{g}, rows and columns counted from the top-left",
        "worst_regions": cells[:8],
    })
    if out:
        path = clean_path(out)
        if not path.lower().endswith(".png"):
            path += ".png"
        os.makedirs(os.path.dirname(path), exist_ok=True)
        heat = Image.merge("RGB", (mask, diff, Image.new("L", a.size, 0)))
        sheet = Image.new("RGB", (a.width * 3 + 20, a.height), "white")
        for i, img in enumerate((a, b, Image.blend(a.convert("L").convert("RGB"), heat, 0.6))):
            sheet.paste(img, (i * (a.width + 10), 0))
        sheet.save(path)
        result["diff_image"] = path
        result["diff_image_layout"] = "left: original, middle: rebuild, right: differences in red/yellow"
    return result
