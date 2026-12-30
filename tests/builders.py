"""Build small, harmless test files (docx, msix, lnk) for the static scan
tests. Nothing here is malicious: the files only contain the *patterns* the
rules look for."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

DOCX_CT = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
           '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
           '<Default Extension="xml" ContentType="application/xml"/>'
           '<Override PartName="/word/document.xml" '
           'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
           '</Types>')


def make_docx(path: Path, remote_template: str | None = None, dde: bool = False, text: str = "Hello") -> Path:
    body = f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"
    if dde:
        body += ('<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r>'
                 '<w:instrText xml:space="preserve"> DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe "/k calc.exe" </w:instrText>'
                 '</w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
    doc = ('<?xml version="1.0" encoding="UTF-8"?><w:document '
           'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
           f"<w:body>{body}</w:body></w:document>")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", DOCX_CT)
        z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
                   'Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml", doc)
        if remote_template:
            z.writestr("word/settings.xml", '<?xml version="1.0"?><w:settings '
                       'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>')
            z.writestr("word/_rels/settings.xml.rels",
                       '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                       '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
                       f'Target="{remote_template}" TargetMode="External"/></Relationships>')
    return path


def make_msix(path: Path, files: dict[str, bytes]) -> Path:
    manifest = ('<?xml version="1.0" encoding="utf-8"?><Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">'
                '<Identity Name="LocalRun.Test" Version="1.0.0.0" Publisher="CN=Test"/></Package>')
    ct = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="xml" ContentType="application/vnd.ms-appx.manifest+xml"/></Types>')
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("AppxManifest.xml", manifest)
        for name, data in files.items():
            z.writestr(name, data)
    return path


def make_lnk(target: str, arguments: str = "", working_dir: str = "", show_command: int = 1,
             env_target: str | None = None) -> bytes:
    """Minimal MS-SHLLINK file with LinkInfo (local base path) and Unicode
    StringData, optionally an EnvironmentVariableDataBlock."""
    flags = 0x2 | 0x80  # HasLinkInfo | IsUnicode
    if working_dir:
        flags |= 0x10
    if arguments:
        flags |= 0x20
    header = bytearray(0x4C)
    struct.pack_into("<I", header, 0, 0x4C)
    header[4:20] = bytes.fromhex("0114020000000000C000000000000046")
    struct.pack_into("<I", header, 0x14, flags)
    struct.pack_into("<I", header, 0x3C, show_command)

    base = target.encode("cp1252") + b"\x00"
    volume = struct.pack("<IIII", 0x10, 3, 0, 0x10) + b"\x00"
    li_header = 0x1C
    vol_off = li_header
    base_off = vol_off + len(volume)
    suffix_off = base_off + len(base)
    body = volume + base + b"\x00"
    li_size = li_header + len(body)
    linkinfo = struct.pack("<7I", li_size, li_header, 0x1, vol_off, base_off, 0, suffix_off) + body

    def sd(s: str) -> bytes:
        return struct.pack("<H", len(s)) + s.encode("utf-16le")

    strings = b""
    if working_dir:
        strings += sd(working_dir)
    if arguments:
        strings += sd(arguments)
    extra = b""
    if env_target:
        ansi = env_target.encode("cp1252")[:259].ljust(260, b"\x00")
        uni = env_target.encode("utf-16le")[:518].ljust(520, b"\x00")
        extra += struct.pack("<II", 8 + 260 + 520, 0xA0000001) + ansi + uni
    return bytes(header) + linkinfo + strings + extra + b"\x00\x00\x00\x00"


def make_cfb(path: Path, streams: dict[str, bytes], clsid: str = "") -> Path:
    """Minimal OLE file (Compound File Binary) for olefile. Names may hold one folder ("ObjectPool/x").
    Every stream is padded to 4096 bytes, so no mini stream is needed."""
    import uuid
    folders = sorted({n.split("/")[0] for n in streams if "/" in n})
    entries = [("Root Entry", 5, b"")] + [(f, 1, b"") for f in folders]
    children: dict[int, list[int]] = {0: list(range(1, len(folders) + 1)), **{i + 1: [] for i in range(len(folders))}}
    for name, data in streams.items():
        parent = folders.index(name.split("/")[0]) + 1 if "/" in name else 0
        children[parent].append(len(entries))
        entries.append((name.split("/")[-1], 2, data.ljust(max(4096, -(-len(data) // 512) * 512), b"\0")))
    free, end, none = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFF
    dir_sectors = -(-len(entries) // 4)
    fat, blobs, starts = [0xFFFFFFFD], [], {}
    fat += [i + 2 for i in range(dir_sectors - 1)] + [end]
    for i, (_n, kind, data) in enumerate(entries):
        if kind == 2:
            count = len(data) // 512
            starts[i] = len(fat)
            fat += [len(fat) + k + 1 for k in range(count - 1)] + [end]
            blobs.append(data)
    assert len(fat) <= 128, "test file too big for one FAT sector"
    fat += [free] * (128 - len(fat))
    sibling, child = {}, {}
    for parent, kids in children.items():      # siblings as a simple right-hand chain, in CFB name order
        kids = sorted(kids, key=lambda k: (len(entries[k][0]), entries[k][0].upper()))
        child[parent] = kids[0] if kids else none
        for a, b in zip(kids, kids[1:]):
            sibling[a] = b
    directory = b""
    for i, (name, kind, data) in enumerate(entries):
        raw = name.encode("utf-16-le")
        guid = uuid.UUID(clsid).bytes_le if clsid and i == 0 else bytes(16)
        directory += (raw.ljust(64, b"\0") + struct.pack("<HBBIII", len(raw) + 2, kind, 1, none, sibling.get(i, none),
                                                         child.get(i, none)) + guid + bytes(20)
                      + struct.pack("<IQ", starts.get(i, end if kind == 5 else 0), len(data)))
    directory = directory.ljust(dir_sectors * 512, b"\0")
    header = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
              + struct.pack("<IIIIIIIII", 0, 1, 1, 0, 4096, end, 0, end, 0) + struct.pack("<I", 0) + b"\xff" * (108 * 4))
    path.write_bytes(header + struct.pack("<128I", *fat) + directory + b"".join(blobs))
    return path


def make_ole_package(name: str, data: bytes, with_size: bool = True) -> bytes:
    """An embedded file as Word stores it (\\x01Ole10Native / RTF class "Package")."""
    n = name.encode("cp1252") + b"\0"
    body = b"\x02\x00" + n + b"C:\\src\\" + n + bytes(8) + b"C:\\tmp\\" + n + struct.pack("<I", len(data)) + data
    return (struct.pack("<I", len(body)) if with_size else b"") + body


def make_rtf(objects: list[tuple[str, bytes]] = (), extra: str = "") -> bytes:
    """RTF with embedded OLE 1.0 objects: (class name, native data)."""
    out = "{\\rtf1\\ansi Hello " + extra
    for cls, data in objects:
        c = cls.encode() + b"\0"
        raw = struct.pack("<III", 0x501, 2, len(c)) + c + struct.pack("<III", 0, 0, len(data)) + data
        out += "{\\object\\objemb{\\*\\objdata " + raw.hex() + "}}"
    return (out + "}").encode()
