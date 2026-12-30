"""Script files: read the text and decode hidden (base64) commands.
Pure Python, read-only."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import asdict, dataclass

# -e, -en, -enc ... -EncodedCommand, and -ec: PowerShell accepts prefixes.
_PS_ENC = re.compile(
    r"(?i)(?:^|[\s'\"])[-/](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)"
    r"\s+['\"]?([A-Za-z0-9+/]{16,}={0,2})")
_FROM_B64 = re.compile(r"(?i)(?:FromBase64String|atob|base64_decode|b64decode)\s*\(\s*['\"]([A-Za-z0-9+/=\s]{16,})['\"]")
_B64_BLOB = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{120,}={0,2})(?![A-Za-z0-9+/])")


# Microsoft Script Encoder (.vbe, .jse, <script language="VBScript.Encode">): "#@~^" + 6 characters + "==",
# the text, 6 characters + "==^#~@". Every character has three replacements; ENC_ORDER picks one by position.
# The tables were made from the output of Windows' own encoder (Scripting.Encoder).
_ENCODED = re.compile(r"#@~\^.{6}==(.*?).{6}==\^#~@", re.S)
_ENC_ORDER = "0120121221210212021200122102122100212120200120210212001220012021"
_ENC_PLAIN = [c for c in (9, *range(32, 128)) if chr(c) not in "<>@"]
_ENC_TABLES = [dict(zip(row, _ENC_PLAIN)) for row in (
    b'7~ZE:yY\'vcbMQSR &Tq+f*X\x7f{01lIx_)$/93o!u(BFJ\\H6K}]jPi#\tpet,wD?m|C8^[nWL4r%VshUG25.dO;-Aaz"`kN=g',
    b'i,er[fuLEv*C3B cJZ8y2Wl+FRO=p{Qz~;GAwV_&xndtg}h5"U:`jqoI\\]\'Y%|#m(19\x7f6T4bN0^s\tKa$MkD!7SXH.P-)?/',
    b'dP"Ja^][B`#e_~ORz!F &c*vG%,)i\'gbAZf2sMCq9|SH1rnpI?Kj.\x7f(5}$-T7{=l4mN+0otkL3V:xWw;D/YE\\h6Xy\tu8UQ')]
_ENC_ESCAPES = {"@&": "\n", "@#": "\r", "@*": ">", "@!": "<", "@$": "@"}


def decode_script(data: str) -> str:
    """The text between the markers of an encoded script."""
    out, n = [], 0
    for m in re.finditer(r"@[&#*!$]|.", data, re.S):
        c = m.group()
        if c in _ENC_ESCAPES:
            out.append(_ENC_ESCAPES[c])
        else:
            code = _ENC_TABLES[int(_ENC_ORDER[n % 64])].get(ord(c))
            out.append(chr(code) if code is not None else c)
        if ord(c[0]) < 128:
            n += 1
    return "".join(out)


@dataclass
class DecodedBlob:
    kind: str       # powershell -EncodedCommand / FromBase64String / encoded script / base64 blob
    location: str
    encoded_preview: str
    decoded: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["decoded"] = self.decoded[:5000]
        return d


def read_text(path, limit: int = 32 * 1024 * 1024) -> str:
    with open(path, "rb") as f:
        raw = f.read(limit)
    return decode_bytes(raw)


def decode_bytes(raw: bytes) -> str:
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", "replace")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", "replace")
    if raw[:200].count(b"\x00") > 40:
        return raw.decode("utf-16-le", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in "\r\n\t")
    return ok / len(s)


def _try_b64(data: str, prefer_utf16: bool) -> str | None:
    data = re.sub(r"\s", "", data)
    data += "=" * (-len(data) % 4)
    try:
        raw = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        return None
    candidates = []
    if prefer_utf16 or raw[1:2] == b"\x00":
        candidates.append(raw.decode("utf-16-le", "replace"))
    candidates.append(raw.decode("utf-8", "replace"))
    for text in candidates:
        if len(text.strip()) >= 4 and _printable_ratio(text) >= 0.85:
            return text
    return None


def find_encoded(text: str, location: str = "script", depth: int = 2) -> list[DecodedBlob]:
    """Decode PowerShell -EncodedCommand, FromBase64String(...), encoded
    VBScript / JScript and long base64 blobs. Decoded text is searched again (up to `depth` levels)."""
    found: list[DecodedBlob] = []
    seen: set[str] = set()
    for m in _ENCODED.finditer(text):
        where = f"{location} line {text.count(chr(10), 0, m.start()) + 1}"
        decoded = decode_script(m.group(1))
        found.append(DecodedBlob("encoded script (VBE / JSE)", where, m.group()[:60] + "...", decoded))
        if depth > 1:
            found.extend(find_encoded(decoded, f"{where} > decoded", depth - 1))
    for rx, kind, utf16 in ((_PS_ENC, "PowerShell -EncodedCommand", True),
                            (_FROM_B64, "FromBase64String / atob", False),
                            (_B64_BLOB, "base64 blob", False)):
        for m in rx.finditer(text):
            enc = m.group(1)
            key = re.sub(r"\s", "", enc)
            if key in seen:
                continue
            decoded = _try_b64(enc, utf16)
            if decoded is None:
                continue
            seen.add(key)
            line = text.count("\n", 0, m.start()) + 1
            blob = DecodedBlob(kind, f"{location} line {line}", key[:60] + ("..." if len(key) > 60 else ""),
                               decoded)
            found.append(blob)
            if depth > 1:
                found.extend(find_encoded(decoded, f"{location} line {line} > decoded", depth - 1))
    return found
