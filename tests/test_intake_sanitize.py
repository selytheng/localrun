import datetime as dt

import pytest

from localrun.static_scan import intake
from localrun.util.sanitize import safe_filename
from tests.test_filetype import make_pe


@pytest.mark.parametrize("raw,expected", [
    ("invoice.exe", "invoice.exe"),
    ("C:\\Users\\x\\evil file (1).exe", "evil_file_1.exe"),
    ("../../etc/passwd", "passwd"),
    ("invoice\u202Efdp.exe", "invoicefdp.exe"),
    ("CON.txt", "_CON.txt"),
    ("nul", "_nul"),
    ("...", "sample"),
    ("report.pdf.", "report.pdf"),
    ("<script>.js", "script.js"),
])
def test_safe_filename(raw, expected):
    assert safe_filename(raw) == expected


def test_safe_filename_length_keeps_extension():
    name = safe_filename("a" * 300 + ".docm", max_len=50)
    assert len(name) <= 50 and name.endswith(".docm")


def test_working_name_appends_real_extension():
    assert intake.working_name("invoice.pdf", "exe") == "invoice.pdf.exe"
    assert intake.working_name("setup.exe", "exe") == "setup.exe"


def test_prepare_sample_copies_and_hashes(tmp_path):
    src = tmp_path / "in" / "Invoice 2026.pdf"
    src.parent.mkdir()
    src.write_bytes(make_pe())
    tc = intake.inspect(src)
    s = intake.prepare_sample(src, tmp_path / "work", tc, now=dt.datetime(2026, 12, 23, 10, 0, 0))
    assert s.working_path.name == "Invoice_2026.pdf.exe"
    assert s.working_dir.name.startswith("20261223100000-")
    assert s.working_path.read_bytes() == src.read_bytes()
    assert len(s.sha256) == 64
    # A second selection in the same second gets its own folder.
    s2 = intake.prepare_sample(src, tmp_path / "work", intake.inspect(src),
                               now=dt.datetime(2026, 12, 23, 10, 0, 0))
    assert s2.working_dir != s.working_dir


def test_prepare_sample_script_choice(tmp_path):
    src = tmp_path / "notes.txt"
    src.write_text("WScript.Echo 1\n")
    tc = intake.inspect(src)
    with pytest.raises(intake.IntakeError):
        intake.prepare_sample(src, tmp_path / "w", tc)
    s = intake.prepare_sample(src, tmp_path / "w", tc, chosen_script_type="vbs")
    assert s.working_path.name == "notes.txt.vbs"
    assert s.type_check.effective_type == "vbs"


def test_inspect_rejects_empty_and_missing(tmp_path):
    empty = tmp_path / "e.exe"
    empty.write_bytes(b"")
    with pytest.raises(intake.IntakeError):
        intake.inspect(empty)
    with pytest.raises(intake.IntakeError):
        intake.inspect(tmp_path / "missing.exe")


def test_prepare_rejects_unsupported(tmp_path):
    src = tmp_path / "x.bin"
    src.write_bytes(bytes(range(256)) * 8)
    tc = intake.inspect(src)
    assert not tc.accepted
    with pytest.raises(intake.IntakeError):
        intake.prepare_sample(src, tmp_path / "w", tc)
