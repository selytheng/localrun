"""Small registry wrapper so registry logic can be unit tested with a fake."""

from __future__ import annotations

import sys

REG_SZ = 1
REG_EXPAND_SZ = 2
REG_DWORD = 4


class WinRegistry:
    """Reads/writes the 64-bit registry view."""

    def __init__(self):
        if sys.platform != "win32":
            raise RuntimeError("Windows registry is only available on Windows")
        import winreg

        self._w = winreg
        self._hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
        self._view = winreg.KEY_WOW64_64KEY

    def get(self, hive: str, key: str, name: str):
        """Return (exists, type, value)."""
        w = self._w
        try:
            with w.OpenKey(self._hives[hive], key, 0, w.KEY_READ | self._view) as k:
                value, typ = w.QueryValueEx(k, name)
                return True, typ, value
        except FileNotFoundError:
            return False, None, None

    def get_default(self, hive: str, key: str):
        return self.get(hive, key, "")

    def set(self, hive: str, key: str, name: str, typ: int, value) -> None:
        w = self._w
        with w.CreateKeyEx(self._hives[hive], key, 0, w.KEY_SET_VALUE | self._view) as k:
            w.SetValueEx(k, name, 0, typ, value)

    def delete(self, hive: str, key: str, name: str) -> None:
        w = self._w
        try:
            with w.OpenKey(self._hives[hive], key, 0, w.KEY_SET_VALUE | self._view) as k:
                w.DeleteValue(k, name)
        except FileNotFoundError:
            pass


def default_registry():
    return WinRegistry()
