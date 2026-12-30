"""Office documents: VBA/XLM macros and auto-run triggers (oletools), plus
external relationships (remote templates) and DDE fields in OOXML files.
Reads the file only; nothing is opened in Office."""

from __future__ import annotations

import re
import zipfile
from dataclasses import asdict, dataclass, field


@dataclass
class Macro:
    container: str
    stream: str
    name: str
    code: str


@dataclass
class OfficeInfo:
    has_vba: bool = False
    has_xlm: bool = False
    macros: list[Macro] = field(default_factory=list)
    autoexec: list[tuple[str, str]] = field(default_factory=list)      # (keyword, description)
    suspicious: list[tuple[str, str]] = field(default_factory=list)
    iocs: list[tuple[str, str]] = field(default_factory=list)
    obfuscation: list[tuple[str, str, str]] = field(default_factory=list)  # (type, keyword, description)
    vba_stomping: bool = False
    external_relationships: list[dict] = field(default_factory=list)
    dde: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    ooxml_texts: list[str] = field(default_factory=list)   # XML text of the parts, for URLs/IPs

    @property
    def macro_text(self) -> str:
        return "\n".join(m.code for m in self.macros)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("ooxml_texts", None)
        d["macros"] = [{"container": m.container, "stream": m.stream, "name": m.name,
                        "lines": m.code.count("\n") + 1} for m in self.macros]
        return d


def analyze_macros(path) -> OfficeInfo:
    from oletools.olevba import VBA_Parser  # type: ignore

    info = OfficeInfo()
    vp = VBA_Parser(str(path))
    try:
        info.has_vba = bool(vp.detect_vba_macros())
        try:
            info.has_xlm = bool(vp.detect_xlm_macros())
        except Exception as exc:  # noqa: BLE001
            info.notes.append(f"XLM detection failed: {exc}")
        if info.has_vba or info.has_xlm:
            for container, stream, name, code in vp.extract_all_macros():
                if isinstance(code, bytes):
                    code = code.decode("latin-1", "replace")
                info.macros.append(Macro(str(container), str(stream), str(name), code or ""))
            for typ, keyword, description in vp.analyze_macros() or []:
                entry = (str(keyword), str(description))
                if typ == "AutoExec":
                    info.autoexec.append(entry)
                elif typ == "Suspicious":
                    info.suspicious.append(entry)
                elif typ == "IOC":
                    info.iocs.append(entry)
                else:
                    info.obfuscation.append((str(typ), str(keyword), str(description)))
            if info.has_vba:
                try:
                    info.vba_stomping = bool(vp.detect_vba_stomping())
                except Exception as exc:  # noqa: BLE001
                    info.notes.append(f"VBA stomping check failed: {exc}")
    finally:
        vp.close()
    return info


_REL_RE = re.compile(r"<Relationship\b[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(r'(\w+)\s*=\s*"([^"]*)"')
_INSTR_RE = re.compile(r"<w:instrText[^>]*>(.*?)</w:instrText>|\binstr=\"([^\"]*)\"", re.DOTALL)
_DDE_RE = re.compile(r"\bDDE(?:AUTO)?\b", re.IGNORECASE)


def _read_member(z: zipfile.ZipFile, name: str, limit: int) -> bytes:
    """Read at most `limit` bytes of a zip member (safe against zip bombs)."""
    with z.open(name) as f:
        return f.read(limit)


def ooxml_extras(path, max_total: int = 64 * 1024 * 1024) -> tuple[list[dict], list[str], list[str]]:
    """External relationships (TargetMode="External"), DDE field codes and
    the text of the XML parts (for URLs / IPs)."""
    rels, dde, texts = [], [], []
    total = 0
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            low = name.lower()
            if total >= max_total:
                break
            if low.endswith(".rels"):
                text = _read_member(z, name, 2 * 1024 * 1024).decode("utf-8", "replace")
                total += len(text)
                texts.append(text)
                for el in _REL_RE.findall(text):
                    attrs = dict(_ATTR_RE.findall(el))
                    if attrs.get("TargetMode", "").lower() == "external":
                        rtype = attrs.get("Type", "").rsplit("/", 1)[-1]
                        rels.append({"part": name, "type": rtype, "target": attrs.get("Target", "")})
            elif low.endswith(".xml"):
                text = _read_member(z, name, 8 * 1024 * 1024).decode("utf-8", "replace")
                total += len(text)
                texts.append(text)
                if not (low.startswith("word/") or low.startswith("xl/")):
                    continue
                field_text = " ".join((a or b) for a, b in _INSTR_RE.findall(text))
                if _DDE_RE.search(field_text):
                    dde.append(f"{name}: {field_text.strip()[:300]}")
                if low.startswith("xl/") and "ddeLink" in text:
                    dde.append(f"{name}: Excel DDE link")
    return rels, dde, texts


def analyze_office(path) -> OfficeInfo:
    info = analyze_macros(path)
    if zipfile.is_zipfile(path):
        info.external_relationships, info.dde, info.ooxml_texts = ooxml_extras(path)
    return info
