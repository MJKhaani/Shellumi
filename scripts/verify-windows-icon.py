"""Fail packaging if Windows cannot extract the application's embedded icon."""

import ctypes
from ctypes import wintypes
from pathlib import Path
import sys


def main():
    if sys.platform != "win32" or len(sys.argv) != 2:
        raise SystemExit("Usage (Windows): verify-windows-icon.py <exe>")
    executable = Path(sys.argv[1]).resolve(strict=True)
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    user = ctypes.WinDLL("user32", use_last_error=True)
    extract = shell.ExtractIconExW
    extract.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        ctypes.POINTER(wintypes.HICON),
        ctypes.POINTER(wintypes.HICON),
        wintypes.UINT,
    ]
    extract.restype = wintypes.UINT
    user.DestroyIcon.argtypes = [wintypes.HICON]
    user.DestroyIcon.restype = wintypes.BOOL
    count = extract(str(executable), -1, None, None, 0)
    if count in (0, 0xFFFFFFFF):
        raise SystemExit("No extractable icon group in the Windows executable")
    large, small = wintypes.HICON(), wintypes.HICON()
    try:
        extracted = extract(str(executable), 0, ctypes.byref(large), ctypes.byref(small), 1)
        if extracted in (0, 0xFFFFFFFF) or not large.value or not small.value:
            raise SystemExit("Windows could not extract large and small application icons")
    finally:
        for handle in (large, small):
            if handle.value:
                user.DestroyIcon(handle)
    print("Verified Windows executable icon (large and small)")


if __name__ == "__main__":
    main()
