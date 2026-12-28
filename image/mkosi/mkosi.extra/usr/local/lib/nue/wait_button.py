#!/usr/bin/python3
from __future__ import annotations

import ctypes
import sys
import time

POLL_SECONDS = 0.01


def button_mask(button: int) -> int:
    return 1 << (7 + button)


def open_display() -> tuple[ctypes.CDLL, ctypes.c_void_p]:
    x11 = ctypes.CDLL("libX11.so.6")
    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
    x11.XDefaultRootWindow.restype = ctypes.c_ulong
    x11.XQueryPointer.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        *[ctypes.POINTER(ctypes.c_ulong)] * 2,
        *[ctypes.POINTER(ctypes.c_int)] * 4,
        ctypes.POINTER(ctypes.c_uint),
    ]
    display = x11.XOpenDisplay(None)
    if not display:
        raise SystemExit("cannot open the X display")
    return x11, ctypes.c_void_p(display)


def pressed_buttons(x11: ctypes.CDLL, display: ctypes.c_void_p) -> int:
    windows = [ctypes.c_ulong() for _ in range(2)]
    positions = [ctypes.c_int() for _ in range(4)]
    mask = ctypes.c_uint()
    root = x11.XDefaultRootWindow(display)
    x11.XQueryPointer(display, root, *map(ctypes.byref, [*windows, *positions, mask]))
    return mask.value


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in ("1", "2", "3"):
        print("usage: wait_button.py 1 | 2 | 3", file=sys.stderr)
        return 2
    x11, display = open_display()
    mask = button_mask(int(argv[0]))
    while pressed_buttons(x11, display) & mask:
        time.sleep(POLL_SECONDS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
