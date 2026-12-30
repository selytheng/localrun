"""PDF: parse pdfid output, and decode Flate streams to read JavaScript and
strings. Pure Python, read-only."""

from __future__ import annotations

import re
import zlib
from dataclasses import asdict, dataclass, field

PDFID_KEYWORDS = ("/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/EmbeddedFiles",
                  "/URI", "/AcroForm", "/XFA", "/RichMedia", "/ObjStm", "/Encrypt", "/JBIG2Decode", "/SubmitForm",
                  "/GoToR", "/GoToE")
IMAGE_FILTERS = ("/DCTDecode", "/JPXDecode", "/JBIG2Decode", "/CCITTFaxDecode")


@dataclass
class PdfInfo:
    header: str = ""
    keywords: dict[str, int] = field(default_factory=dict)
    streams_total: int = 0
    streams_decoded: int = 0
    streams_undecodable: int = 0
    javascript: list[str] = field(default_factory=list)
    texts: list[str] = field(default_factory=list)   # decoded stream text (for strings/IOCs)

    def count(self, kw: str) -> int:
        return self.keywords.get(kw, 0)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("texts")
        d["javascript"] = [j[:2000] for j in self.javascript]
        return d


_PDFID_LINE = re.compile(r"^\s*(/\w+|obj|endobj|stream|endstream|xref|trailer|startxref)\s+(\d+)(?:\((\d+)\))?\s*$")


def parse_pdfid(text: str) -> tuple[str, dict[str, int]]:
    header, counts = "", {}
    for line in text.splitlines():
        if "PDF Header:" in line:
            header = line.split("PDF Header:", 1)[1].strip()
            continue
        m = _PDFID_LINE.match(line)
        if m:
            counts[m.group(1)] = int(m.group(2))
    return header, counts


_STREAM_RE = re.compile(rb"stream\r?\n")
_JS_LITERAL = re.compile(rb"/JS\s*\(")
_JS_HEX = re.compile(rb"/JS\s*<([0-9A-Fa-f\s]+)>")


def _literal_string(data: bytes, start: int, limit: int = 1_000_000) -> bytes:
    """Read a PDF literal string starting after '(' with nested parentheses."""
    depth, i, out = 1, start, bytearray()
    end = min(len(data), start + limit)
    while i < end:
        c = data[i]
        if c == 0x5C and i + 1 < end:  # backslash escape
            out += data[i:i + 2]
            i += 2
            continue
        if c == 0x28:
            depth += 1
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                break
        out.append(c)
        i += 1
    return bytes(out)


def _find_js(blob: bytes) -> list[str]:
    found = []
    for m in _JS_LITERAL.finditer(blob):
        js = _literal_string(blob, m.end())
        found.append(js.decode("latin-1", "replace"))
    for m in _JS_HEX.finditer(blob):
        hexs = re.sub(rb"\s", b"", m.group(1))
        try:
            found.append(bytes.fromhex(hexs.decode()).decode("latin-1", "replace"))
        except ValueError:
            pass
    return found


def analyze_streams(data: bytes, max_streams: int = 2000, max_out: int = 32 * 1024 * 1024) -> PdfInfo:
    info = PdfInfo()
    out_total = 0
    info.javascript.extend(_find_js(data))
    for m in _STREAM_RE.finditer(data):
        if info.streams_total >= max_streams:
            break
        start = m.end()
        end = data.find(b"endstream", start)
        if end < 0:
            break
        info.streams_total += 1
        dict_part = data[max(0, m.start() - 600):m.start()]
        dict_part = dict_part[dict_part.rfind(b"obj") + 3:] if b"obj" in dict_part else dict_part
        raw = data[start:end].rstrip(b"\r\n")
        filters = re.findall(rb"/(\w+Decode)\b", dict_part)
        names = ["/" + f.decode("latin-1") for f in filters]
        if any(n in IMAGE_FILTERS for n in names):
            continue
        if not names:
            decoded = raw
        elif names == ["/FlateDecode"]:
            try:
                decoded = zlib.decompressobj().decompress(raw, max_out - out_total)
            except zlib.error:
                info.streams_undecodable += 1
                continue
        else:
            info.streams_undecodable += 1
            continue
        info.streams_decoded += 1
        out_total += len(decoded)
        info.javascript.extend(_find_js(decoded))
        text = decoded.decode("latin-1", "replace")
        if re.search(r"[A-Za-z]{4}", text):
            info.texts.append(text)
        if out_total >= max_out:
            break
    return info
