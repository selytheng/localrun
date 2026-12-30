"""Office documents: VBA/XLM macros and auto-run triggers (oletools), external
relationships (remote templates), DDE, files and objects embedded in the
document (also in RTF), and slides that start a program.
Reads the file only; nothing is opened in Office."""

from __future__ import annotations

import hashlib
import io
import ntpath
import re
import zipfile
from dataclasses import asdict, dataclass, field

from localrun.static_scan.filetype import BINARY_KINDS, DOCUMENT_KINDS, SCRIPT_EXTENSIONS, detect_stream, file_extension


@dataclass
class Macro:
    container: str
    stream: str
    name: str
    code: str


@dataclass
class Embedded:
    """A file or an object inside the document."""

    where: str
    name: str          # file name, or the object class (e.g. Equation.3)
    kind: str = ""     # type by content
    size: int = 0
    sha256: str = ""
    program: bool = False
    text: str = ""     # scripts only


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
    embedded: list[Embedded] = field(default_factory=list)
    exploit_objects: list[str] = field(default_factory=list)   # object types used by known exploits
    run_actions: list[str] = field(default_factory=list)       # PowerPoint: click / hover starts a program
    unreadable_objects: int = 0
    notes: list[str] = field(default_factory=list)
    ooxml_texts: list[str] = field(default_factory=list)   # XML text of the parts, for URLs/IPs

    @property
    def macro_text(self) -> str:
        return "\n".join(m.code for m in self.macros)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("ooxml_texts", None)
        for x in d["embedded"]:
            x.pop("text")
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
                    continue      # DDE exists only in Word and Excel
                field_text = " ".join((a or b) for a, b in _INSTR_RE.findall(text))
                if _DDE_RE.search(field_text):
                    dde.append(f"{name}: {field_text.strip()[:300]}")
                if low.startswith("xl/") and "ddeLink" in text:
                    dde.append(f"{name}: Excel DDE link")
    return rels, dde, texts


# Files that run when somebody opens them.
_RUNNABLE = ({"exe", "dll", "msi", "msix", "lnk", "scr", "com", "pif", "cpl", "jar", "hta", "wsf", "wsh", "psm1", "reg", "chm",
              "url", "scf", "sct"} | set(SCRIPT_EXTENSIONS))
_EQUATION = b"\x02\xce\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F"     # CLSID of Equation Editor 3.0
MAX_OBJECT = 64 * 1024 * 1024


def _embedded(where: str, name: str, data: bytes) -> Embedded:
    kind = detect_stream(io.BytesIO(data)).kind if data else ""
    ext = file_extension(name)
    program = ext in _RUNNABLE or (kind in BINARY_KINDS and kind not in DOCUMENT_KINDS)
    text = data[:1024 * 1024].decode("latin-1") if kind == "text_script" and program else ""
    return Embedded(where, name, kind, len(data), hashlib.sha256(data).hexdigest() if data else "", program, text)


def _package_name(native) -> str:
    """File name of an embedded package. The names differ in some malware: take the one that runs."""
    names = [ntpath.basename(str(n)) for n in (native.filename, native.temp_path, native.src_path) if n]
    return next((n for n in names if file_extension(n) in _RUNNABLE), names[0] if names else "(no name)")


def ole_objects(data, where: str, info: OfficeInfo) -> None:
    """Embedded files (OLE packages) and Equation Editor objects in an OLE file."""
    import olefile  # type: ignore
    from oletools.oleobj import OleNativeStream  # type: ignore

    with olefile.OleFileIO(data) as ole:
        for parts in ole.listdir(streams=True, storages=False):
            name = parts[-1].lower()
            place = f"{where}{'/'.join(parts[:-1])}".strip("/") or "document"
            if name == "\x01ole10native":
                native = OleNativeStream(bindata=ole.openstream(parts).read(MAX_OBJECT))
                if native.data is not None:
                    info.embedded.append(_embedded(place, _package_name(native), native.data))
            elif name == "equation native":
                info.embedded.append(Embedded(place, "Equation Editor object (also used by the exploit CVE-2017-11882)"))


def ooxml_objects(path, info: OfficeInfo) -> None:
    """The same for docx / xlsx / pptx, plus slides that start a program."""
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            low = name.lower()
            if "/embeddings/" in low or "/activex/" in low:
                data = _read_member(z, name, MAX_OBJECT)
                if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                    try:
                        ole_objects(data, f"{name}/", info)
                    except Exception:  # noqa: BLE001 - damaged on purpose or by accident: counted below
                        info.unreadable_objects += 1
                elif data[:2] == b"MZ":
                    info.embedded.append(_embedded(name, ntpath.basename(name), data))
            elif low.startswith("xl/macrosheets/") and not low.endswith("/") and "/_rels/" not in low:
                info.has_xlm = True             # oletools does not read Excel 4.0 macros in xlsx / xlsm / xlsb
            elif low.startswith("ppt/") and low.endswith(".xml"):
                text = _read_member(z, name, 8 * 1024 * 1024).decode("utf-8", "replace")
                for tag in re.findall(r"<a:hlink(?:Click|MouseOver|Hover)\b[^>]*ppaction://program[^>]*>", text):
                    how = "click" if tag.startswith("<a:hlinkClick") else "mouse movement"
                    rid = re.search(r'\br:id="([^"]+)"', tag)
                    info.run_actions.append(f"{name}: a {how} starts {_target(z, name, rid.group(1) if rid else '')}")


def _target(z: zipfile.ZipFile, part: str, rid: str) -> str:
    folder, _, file = part.rpartition("/")
    try:
        text = _read_member(z, f"{folder}/_rels/{file}.rels", 2 * 1024 * 1024).decode("utf-8", "replace")
    except KeyError:
        return "a program"
    for el in _REL_RE.findall(text):
        attrs = dict(_ATTR_RE.findall(el))
        if attrs.get("Id") == rid:
            return attrs.get("Target", "a program")
    return "a program"


_DOC_FIELD = re.compile(r"\x13\s*(DDE(?:AUTO)?\b[^\x13-\x15]{0,1000})", re.IGNORECASE)


def ole_dde(path) -> list[str]:
    """DDE in old Word (field codes) and Excel (supporting links) files."""
    import olefile  # type: ignore
    from oletools import xls_parser  # type: ignore

    found = []
    with olefile.OleFileIO(str(path)) as ole:
        names = {"/".join(p).lower(): p for p in ole.listdir()}
        if "worddocument" in names:
            data = ole.openstream(names["worddocument"]).read()
            for text in (data.decode("latin-1"), data.decode("utf-16-le", "replace"),
                         data[1:].decode("utf-16-le", "replace")):
                found += [f"Word field: {m.group(1).strip()[:300]}" for m in _DOC_FIELD.finditer(text)]
    if "workbook" in names or "book" in names:
        xls = xls_parser.XlsFile(str(path))
        try:
            for stream in xls.iter_streams():
                if isinstance(stream, xls_parser.WorkbookStream):
                    found += ["Excel DDE link: " + r.virt_path.replace("\x03", " ")[:300] for r in stream.iter_records()
                              if isinstance(r, xls_parser.XlsRecordSupBook)
                              and r.support_link_type == xls_parser.XlsRecordSupBook.LINK_TYPE_OLE_DDE]
        finally:
            xls.close()
    return list(dict.fromkeys(found))


_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
_NARROW = re.compile(rb"[\x20-\x7e]{6,}")


def analyze_rtf(path) -> OfficeInfo:
    """RTF has no macros, but it can carry files, exploit objects, DDE fields and a remote template."""
    from oletools import msodde  # type: ignore
    from oletools.rtfobj import RtfObjParser  # type: ignore

    info = OfficeInfo()
    with open(path, "rb") as f:
        data = f.read()
    parser = RtfObjParser(data)
    parser.parse()
    for n, obj in enumerate(parser.objects, 1):
        where = f"RTF object {n}"
        raw = obj.rawdata or b""
        info.ooxml_texts += [m.decode("utf-16-le") for m in _WIDE.findall(raw)] + [
            m.decode("ascii") for m in _NARROW.findall(raw)]
        name = (obj.class_name or b"").rstrip(b"\0").decode("latin-1") if obj.is_ole else ""
        if name.lower().startswith("equation") or _EQUATION in raw:
            info.exploit_objects.append(f"{where}: Equation Editor ({name or 'by its CLSID'}), e.g. CVE-2017-11882")
        elif name.lower() == "ole2link":
            info.exploit_objects.append(f"{where}: OLE2Link, e.g. CVE-2017-0199")
        if obj.is_package:
            native = type("Native", (), {"filename": obj.filename, "temp_path": obj.temp_path, "src_path": obj.src_path})
            info.embedded.append(_embedded(where, _package_name(native), obj.olepkgdata or b""))
        elif obj.is_ole:
            info.embedded.append(Embedded(where, name or "(no class name)", "object", len(raw)))
            if (obj.oledata or b"")[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                try:
                    ole_objects(obj.oledata, f"{where}/", info)
                except Exception:  # noqa: BLE001
                    info.unreadable_objects += 1
        else:
            info.unreadable_objects += 1
    for m in re.finditer(rb"\{\s*\\\*\s*\\template\s+([^{}]{1,1000})\}", data):
        target = _rtf_text(m.group(1))
        if re.match(r"(https?|ftp|file):|\\\\", target.strip(), re.IGNORECASE):
            info.external_relationships.append({"part": "RTF header", "type": "attachedTemplate", "target": target.strip()})
    try:
        fields = msodde.process_file(str(path), msodde.FIELD_FILTER_DDE)
        info.dde = [f"Word field: {x.strip()[:300]}" for x in fields.splitlines() if x.strip()]
    except Exception as exc:  # noqa: BLE001
        info.notes.append(f"DDE check failed: {exc}")
    return info


def _rtf_text(raw: bytes) -> str:
    r"""Plain text of simple RTF: \'68, \u104? and \\ escapes."""
    def one(m):
        t = m.group()
        if t.startswith(b"\\'"):
            return bytes([int(t[2:4], 16)]).decode("latin-1").encode("utf-8")
        if t.startswith(b"\\u"):
            return chr(int(m.group(1)) & 0xFFFF).encode("utf-8", "replace")
        return t[1:]
    return re.sub(rb"\\'[0-9a-fA-F]{2}|\\u(-?\d{1,5}) ?\??|\\[\\{}]", one, raw).decode("utf-8", "replace")


def analyze_office(path, kind: str = "") -> OfficeInfo:
    if kind == "rtf":
        return analyze_rtf(path)
    info = analyze_macros(path)
    if zipfile.is_zipfile(path):
        info.external_relationships, info.dde, info.ooxml_texts = ooxml_extras(path)
        ooxml_objects(path, info)
    else:
        for name, fn in (("DDE", lambda: info.dde.extend(ole_dde(path))),
                         ("Embedded object", lambda: ole_objects(str(path), "", info))):
            try:
                fn()
            except Exception as exc:  # noqa: BLE001 - the macro results stay useful
                info.notes.append(f"{name} check failed: {exc}")
    return info
