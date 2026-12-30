import io
import struct
import uuid
import zipfile

import pytest

from localrun.static_scan.filetype import (LNK_CLSID, OLE_MAGIC, check_extension, detect_bytes,
                                           file_extension)


def make_pe(dll=False, machine=0x8664, magic=0x20B) -> bytes:
    data = bytearray(1024)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, machine)
    struct.pack_into("<H", data, 0x80 + 22, 0x2022 if dll else 0x0022)
    struct.pack_into("<H", data, 0x80 + 24, magic)
    return bytes(data)


def make_ole(clsid: uuid.UUID) -> bytes:
    header = bytearray(512)
    header[0:8] = OLE_MAGIC
    struct.pack_into("<H", header, 0x1E, 9)  # 512-byte sectors
    struct.pack_into("<I", header, 0x30, 0)  # first directory sector = 0
    root = bytearray(512)
    root[0x50:0x60] = clsid.bytes_le
    return bytes(header + root)


def make_zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in files.items():
            z.writestr(name, content)
    return buf.getvalue()


def content_types(main: str) -> str:
    return ('<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            f'<Override PartName="/word/document.xml" ContentType="{main}"/></Types>')


def test_pe_exe_and_dll():
    exe = detect_bytes(make_pe())
    assert exe.kind == "exe" and exe.arch == "x64"
    dll = detect_bytes(make_pe(dll=True, machine=0x14C, magic=0x10B))
    assert dll.kind == "dll" and dll.arch == "x86" and "PE32" in dll.description


def test_mz_without_pe_is_unknown():
    data = bytearray(make_pe())
    data[0x80:0x84] = b"XXXX"
    assert detect_bytes(bytes(data)).kind == "unknown"


def test_bad_e_lfanew_does_not_crash():
    data = bytearray(make_pe())
    struct.pack_into("<I", data, 0x3C, 0xFFFFFFF0)
    assert detect_bytes(bytes(data)).kind == "unknown"


def test_ole_msi_and_legacy_word():
    msi = detect_bytes(make_ole(uuid.UUID("000C1084-0000-0000-C000-000000000046")))
    assert msi.kind == "msi"
    doc = detect_bytes(make_ole(uuid.UUID("00020906-0000-0000-C000-000000000046")))
    assert doc.kind == "doc"


@pytest.mark.parametrize("main,kind", [
    ("application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml", "docx"),
    ("application/vnd.ms-word.document.macroEnabled.main+xml", "docm"),
    ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml", "xlsx"),
    ("application/vnd.ms-excel.sheet.macroEnabled.main+xml", "xlsm"),
    ("application/vnd.ms-excel.sheet.binary.macroEnabled.main", "xlsb"),
    ("application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml", "pptx"),
    ("application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml", "pptm"),
    ("application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml", "office_other"),
])
def test_ooxml_types(main, kind):
    assert detect_bytes(make_zip({"[Content_Types].xml": content_types(main)})).kind == kind


def test_docx_with_vba_project_is_flagged():
    data = make_zip({
        "[Content_Types].xml": content_types(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"),
        "word/vbaProject.bin": b"x"})
    info = detect_bytes(data)
    assert info.kind == "docx"
    tc = check_extension("a.docx", info)
    assert any("vbaProject" in w for w in tc.warnings)


def test_msix_and_plain_zip():
    assert detect_bytes(make_zip({"AppxManifest.xml": "<Package/>"})).kind == "msix"
    assert detect_bytes(make_zip({"AppxMetadata/AppxBundleManifest.xml": "<Bundle/>"})).kind == "msix"
    assert detect_bytes(make_zip({"readme.txt": "hi"})).kind == "zip"


def test_broken_zip():
    info = detect_bytes(b"PK\x03\x04" + b"\x00" * 100)
    assert info.kind == "zip" and not info.confirmed


def test_pdf_lnk_text_empty_unknown():
    assert detect_bytes(b"\n\n%PDF-1.7\n...").kind == "pdf"
    lnk = b"\x4c\x00\x00\x00" + LNK_CLSID.bytes_le + b"\x00" * 60
    assert detect_bytes(lnk).kind == "lnk"
    assert detect_bytes(b"@echo off\r\necho hi\r\n").kind == "text_script"
    assert detect_bytes(b"\xff\xfe" + "Write-Host hi".encode("utf-16-le")).kind == "text_script"
    assert detect_bytes(b"").kind == "empty"
    assert detect_bytes(bytes(range(256)) * 4).kind == "unknown"


def test_extension_helpers():
    assert file_extension("C:\\x\\Invoice.PDF.exe") == "exe"
    assert file_extension("noext") == ""


def test_matching_extension_has_no_warning():
    tc = check_extension("calc.exe", detect_bytes(make_pe()))
    assert tc.accepted and tc.effective_type == "exe" and not tc.warnings


def test_mismatch_uses_content_type():
    tc = check_extension("invoice.pdf", detect_bytes(make_pe()))
    assert tc.accepted and tc.effective_type == "exe"
    assert "does not match" in tc.warnings[0]


def test_exe_extension_on_dll_content():
    tc = check_extension("thing.exe", detect_bytes(make_pe(dll=True)))
    assert tc.effective_type == "dll" and tc.warnings


def test_script_extension_used_but_not_confirmed():
    tc = check_extension("run.cmd", detect_bytes(b"@echo off\n"))
    assert tc.effective_type == "cmd" and not tc.needs_script_choice
    assert "cannot confirm" in tc.warnings[0]


def test_text_with_non_script_extension_needs_choice():
    tc = check_extension("notes.txt", detect_bytes(b"WScript.Echo 1\n"))
    assert tc.accepted and tc.needs_script_choice and tc.effective_type is None


def test_legacy_office_accepted_with_mismatch_warning():
    tc = check_extension("report.docx", detect_bytes(make_ole(uuid.UUID("00020906-0000-0000-C000-000000000046"))))
    assert tc.accepted and tc.effective_type == "doc"
    assert "does not match" in tc.warnings[0]
