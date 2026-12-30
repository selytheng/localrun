"""Smoke tests that run only on FLARE-VM (Windows). Run them from an
Administrator prompt: python -m pytest -m windows -v"""

import pytest

from localrun.checks import platform
from localrun.checks.models import Status

pytestmark = pytest.mark.windows


def test_windows_check_ready():
    assert platform.check_windows().status == Status.READY


def test_running_as_admin():
    assert platform.is_admin(), "Run the tests from an Administrator prompt"


def test_vm_detected(cfg):
    r = platform.check_vm(cfg)
    assert r.status == Status.READY, r.detail


def test_flarevm_detected(cfg):
    r = platform.check_flarevm(cfg)
    assert r.status == Status.READY, r.detail


def test_registry_backend_reads_hklm():
    from localrun.util.registry import WinRegistry

    exists, _, value = WinRegistry().get("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName")
    assert exists and "Windows" in value


def _notepad():
    import os

    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")


def test_pefile_reads_notepad():
    from localrun.static_scan.pe_info import analyze_pe, packing_signs

    info = analyze_pe(_notepad())
    assert info.bits == 64 and not info.is_dll and info.import_count > 20
    assert packing_signs(info) == []


def test_authenticode_check():
    """notepad.exe is catalog-signed by Microsoft: Status Valid."""
    from localrun.static_scan import tools_run

    sig = tools_run.run_signature(_notepad(), 120)
    state, text = tools_run.signature_summary(sig)
    assert state == "valid", text
