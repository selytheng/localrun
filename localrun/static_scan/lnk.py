"""Windows shortcut (.lnk) parser (MS-SHLLINK). Pure Python, read-only.

Used next to LECmd as a cross-check, and in phase 2 to start the shortcut's
target directly.
"""

from __future__ import annotations

import struct
from dataclasses import asdict, dataclass, field

HAS_ID_LIST = 0x1
HAS_LINK_INFO = 0x2
HAS_NAME = 0x4
HAS_RELATIVE_PATH = 0x8
HAS_WORKING_DIR = 0x10
HAS_ARGUMENTS = 0x20
HAS_ICON_LOCATION = 0x40
IS_UNICODE = 0x80

SHOW_COMMANDS = {1: "normal", 3: "maximized", 7: "minimized (no focus)"}
ENV_BLOCK = 0xA0000001


@dataclass
class LnkInfo:
    target: str = ""            # best target path found
    local_base_path: str = ""
    network_path: str = ""
    env_target: str = ""
    name: str = ""
    relative_path: str = ""
    working_dir: str = ""
    arguments: str = ""
    icon_location: str = ""
    show_command: str = ""
    target_size: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _cstr(data: bytes, off: int, wide: bool = False) -> str:
    if off <= 0 or off >= len(data):
        return ""
    if wide:
        end = off
        while end + 1 < len(data) and data[end:end + 2] != b"\x00\x00":
            end += 2
        return data[off:end].decode("utf-16le", "replace")
    end = data.find(b"\x00", off)
    end = len(data) if end < 0 else end
    return data[off:end].decode("cp1252", "replace")


def parse_lnk(data: bytes) -> LnkInfo:
    info = LnkInfo()
    if len(data) < 0x4C or struct.unpack_from("<I", data, 0)[0] != 0x4C:
        info.errors.append("Not a shortcut file (bad header).")
        return info
    flags = struct.unpack_from("<I", data, 0x14)[0]
    info.target_size = struct.unpack_from("<I", data, 0x34)[0]
    show = struct.unpack_from("<I", data, 0x3C)[0]
    info.show_command = SHOW_COMMANDS.get(show, f"other ({show})")
    pos = 0x4C
    try:
        if flags & HAS_ID_LIST:
            size = struct.unpack_from("<H", data, pos)[0]
            pos += 2 + size
        if flags & HAS_LINK_INFO:
            li = pos
            li_size, li_hdr, li_flags, _vol, lbp, cnrl, cps = struct.unpack_from("<7I", data, li)
            block = data[li:li + li_size]
            if li_flags & 0x1:
                base = _cstr(block, lbp)
                if li_hdr >= 0x24 and len(block) >= 0x24:
                    lbp_u = struct.unpack_from("<I", block, 0x1C)[0]
                    base = _cstr(block, lbp_u, wide=True) or base
                info.local_base_path = base + _cstr(block, cps)
            if li_flags & 0x2 and cnrl:
                net_name_off = struct.unpack_from("<I", block, cnrl + 8)[0]
                info.network_path = _cstr(block, cnrl + net_name_off) + "\\" + _cstr(block, cps)
            pos += li_size
        wide = bool(flags & IS_UNICODE)
        for flag, attr in ((HAS_NAME, "name"), (HAS_RELATIVE_PATH, "relative_path"),
                           (HAS_WORKING_DIR, "working_dir"), (HAS_ARGUMENTS, "arguments"),
                           (HAS_ICON_LOCATION, "icon_location")):
            if flags & flag:
                count = struct.unpack_from("<H", data, pos)[0]
                pos += 2
                nbytes = count * 2 if wide else count
                if pos + nbytes > len(data):
                    raise IndexError(f"{attr} needs {nbytes} bytes, only {len(data) - pos} left")
                raw = data[pos:pos + nbytes]
                setattr(info, attr, raw.decode("utf-16le" if wide else "cp1252", "replace"))
                pos += nbytes
        # Extra data blocks: look for the environment-variable target.
        while pos + 8 <= len(data):
            size, sig = struct.unpack_from("<II", data, pos)
            if size < 8:
                break
            if sig == ENV_BLOCK and size >= 8 + 260 + 520:
                ansi = data[pos + 8:pos + 8 + 260].split(b"\x00", 1)[0].decode("cp1252", "replace")
                uni = data[pos + 268:pos + 268 + 520].decode("utf-16le", "replace").split("\x00", 1)[0]
                info.env_target = uni or ansi
            pos += size
    except (struct.error, IndexError) as exc:
        info.errors.append(f"Shortcut is truncated or damaged: {exc}")
    info.target = info.local_base_path or info.env_target or info.network_path or info.relative_path
    return info


def parse_lnk_file(path) -> LnkInfo:
    with open(path, "rb") as f:
        return parse_lnk(f.read(1024 * 1024))
