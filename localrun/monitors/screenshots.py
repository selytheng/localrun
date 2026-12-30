"""Pictures of the screen during a run. A picture is kept only when the screen
changed; LocalRun's own window (its live list changes all the time) does not
count as a change. Nothing is injected or started: LocalRun reads the desktop
picture with GDI in its own process."""

from __future__ import annotations

import datetime as dt
import threading
from dataclasses import dataclass
from pathlib import Path

GRID = (64, 36)                 # the screen is compared as this many cells
CELL_DIFFERENCE = 24            # brightness (0-255) that makes a cell "changed"
CELLS_CHANGED = 3


@dataclass
class Frame:
    width: int
    height: int
    pixels: bytes               # 32-bit BGRX, top row first
    own: frozenset = frozenset()   # cells that show LocalRun's own window


def _image(frame: Frame):
    from PySide6.QtGui import QImage
    return QImage(frame.pixels, frame.width, frame.height, frame.width * 4, QImage.Format_RGB32)


def cells(frame: Frame) -> bytes:
    """Brightness of every cell."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QImage
    small = _image(frame).scaled(*GRID, Qt.IgnoreAspectRatio, Qt.SmoothTransformation).convertToFormat(QImage.Format_Grayscale8)
    data, line = bytes(small.constBits()), small.bytesPerLine()
    return b"".join(data[y * line:y * line + GRID[0]] for y in range(GRID[1]))


def changed(before: tuple[bytes, frozenset] | None, now: tuple[bytes, frozenset]) -> bool:
    if before is None:
        return True
    skip = before[1] | now[1]
    n = sum(1 for i, (a, b) in enumerate(zip(before[0], now[0])) if abs(a - b) > CELL_DIFFERENCE and i not in skip)
    return n >= CELLS_CHANGED


class Recorder:
    def __init__(self, folder: Path, grab, settings: dict | None = None):
        s = settings or {}
        self.folder, self.grab = Path(folder), grab
        self.every = max(0.5, float(s.get("every_seconds", 2)))
        self.max_count = max(1, int(s.get("max_count", 30)))
        self.max_width = max(320, int(s.get("max_width", 1280)))
        self.shots: list[dict] = []        # file, time (UTC)
        self.problem = ""
        self._last = None
        self._lock = threading.Lock()

    def take(self, now: dt.datetime, final: bool = False) -> bool:
        """One look at the screen. The last place is kept for the picture at Stop."""
        from localrun.run.events import format_time
        with self._lock:
            if len(self.shots) >= self.max_count - (0 if final else 1) and self.shots:
                return False
            try:
                frame = self.grab()
                state = (cells(frame), frame.own)
                if not changed(self._last, state):
                    return False
                from PySide6.QtCore import Qt
                img = _image(frame)
                if img.width() > self.max_width:
                    img = img.scaledToWidth(self.max_width, Qt.SmoothTransformation)
                self.folder.mkdir(parents=True, exist_ok=True)
                name = f"{len(self.shots) + 1:02}_{now:%H-%M-%S}.jpg"
                if not img.save(str(self.folder / name), "JPG", 75):
                    raise RuntimeError("the picture could not be saved")
            except Exception as exc:  # noqa: BLE001 - e.g. a UAC prompt or a locked screen
                self.problem = str(exc) or type(exc).__name__
                return False
            self._last = state
            self.shots.append({"file": name, "time": format_time(now)})
            return True


def grab_screen() -> Frame:  # pragma: no cover - Windows only
    """The whole desktop (all monitors)."""
    import ctypes
    import os
    from ctypes import wintypes as w

    user32, gdi32 = ctypes.WinDLL("user32", use_last_error=True), ctypes.WinDLL("gdi32", use_last_error=True)
    user32.GetDC.restype, user32.GetDC.argtypes = w.HDC, [w.HWND]
    user32.ReleaseDC.argtypes = [w.HWND, w.HDC]
    user32.WindowFromPoint.restype, user32.WindowFromPoint.argtypes = w.HWND, [w.POINT]
    user32.GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
    gdi32.CreateCompatibleDC.restype, gdi32.CreateCompatibleDC.argtypes = w.HDC, [w.HDC]
    gdi32.CreateCompatibleBitmap.restype = w.HBITMAP
    gdi32.CreateCompatibleBitmap.argtypes = [w.HDC, ctypes.c_int, ctypes.c_int]
    gdi32.SelectObject.restype, gdi32.SelectObject.argtypes = w.HGDIOBJ, [w.HDC, w.HGDIOBJ]
    gdi32.BitBlt.argtypes = [w.HDC] + [ctypes.c_int] * 4 + [w.HDC, ctypes.c_int, ctypes.c_int, w.DWORD]
    gdi32.GetDIBits.argtypes = [w.HDC, w.HBITMAP, w.UINT, w.UINT, ctypes.c_void_p, ctypes.c_void_p, w.UINT]
    gdi32.DeleteObject.argtypes, gdi32.DeleteDC.argtypes = [w.HGDIOBJ], [w.HDC]

    left, top, width, height = (user32.GetSystemMetrics(i) for i in (76, 77, 78, 79))   # the virtual screen
    if width <= 0 or height <= 0:
        raise RuntimeError("there is no desktop to capture")
    own, me, pid = set(), os.getpid(), w.DWORD()
    for y in range(GRID[1]):
        for x in range(GRID[0]):
            hwnd = user32.WindowFromPoint(w.POINT(left + (2 * x + 1) * width // (2 * GRID[0]),
                                                  top + (2 * y + 1) * height // (2 * GRID[1])))
            if hwnd:
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                if pid.value == me:
                    own.add(y * GRID[0] + x)
    screen = user32.GetDC(None)
    if not screen:
        raise RuntimeError("the desktop cannot be read")
    memory = gdi32.CreateCompatibleDC(screen)
    bitmap = gdi32.CreateCompatibleBitmap(screen, width, height)
    try:
        old = gdi32.SelectObject(memory, bitmap)
        ok = gdi32.BitBlt(memory, 0, 0, width, height, screen, left, top, 0x40CC0020)       # SRCCOPY | CAPTUREBLT
        gdi32.SelectObject(memory, old)
        if not ok:
            raise RuntimeError("the screen could not be read (a UAC prompt or a locked screen hides it)")
        # BITMAPINFOHEADER: 32 bits, top row first
        header = (ctypes.c_uint32 * 10)(40, width, (-height) & 0xFFFFFFFF, 1 | 32 << 16)
        pixels = ctypes.create_string_buffer(width * height * 4)
        if gdi32.GetDIBits(memory, bitmap, 0, height, pixels, header, 0) != height:
            raise RuntimeError("the screen picture could not be read")
        return Frame(width, height, pixels.raw, frozenset(own))
    finally:
        gdi32.DeleteObject(bitmap)
        gdi32.DeleteDC(memory)
        user32.ReleaseDC(None, screen)
