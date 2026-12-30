"""Pure check logic: VM / FLARE-VM / Defender / network / system settings / gating."""

import json
import os

from localrun.checks import documents, network, platform, system_settings
from localrun.checks.models import CheckReport, CheckResult, Group, Status
from localrun.util.registry import REG_DWORD


# ---------------------------------------------------------------- VM
def test_hypervisor_signatures(cfg):
    sigs = cfg.get("vm_signatures")
    assert platform.match_hypervisor({"Manufacturer": "VMware, Inc.", "Model": "VMware20,1"}, sigs)[0] == "VMware"
    assert platform.match_hypervisor({"Manufacturer": "innotek GmbH", "Model": "VirtualBox"}, sigs)[0] == "VirtualBox"
    assert platform.match_hypervisor({"Manufacturer": "QEMU", "Model": "Standard PC (Q35 + ICH9, 2009)"},
                                     sigs)[0] == "QEMU/KVM"


def test_hyperv_needs_both_fields(cfg):
    sigs = cfg.get("vm_signatures")
    assert platform.match_hypervisor({"Manufacturer": "Microsoft Corporation", "Model": "Virtual Machine"},
                                     sigs)[0] == "Hyper-V"
    # A physical Surface laptop is also made by Microsoft Corporation.
    assert platform.match_hypervisor({"Manufacturer": "Microsoft Corporation", "Model": "Surface Laptop 5"},
                                     sigs)[0] is None


def test_physical_machine_not_matched(cfg):
    info = {"Manufacturer": "Dell Inc.", "Model": "Latitude 7440", "BIOSManufacturer": "Dell Inc.",
            "BIOSVersion": "1.2.3", "BIOSSerial": "ABC123", "HypervisorPresent": True}
    assert platform.match_hypervisor(info, cfg.get("vm_signatures"))[0] is None


# ---------------------------------------------------------------- FLARE-VM
def test_flarevm_requires_two_signals():
    ok, detail = platform.evaluate_flarevm({"common_dir": (True, "x"), "tools_dir": (False, "y"),
                                            "choco_vm_packages": (False, "z")}, 2)
    assert not ok and "1 of 3" in detail
    ok, _ = platform.evaluate_flarevm({"common_dir": (True, "x"), "tools_dir": (True, "y"),
                                       "choco_vm_packages": (False, "z")}, 2)
    assert ok


def test_collect_flarevm_signals(tmp_path, monkeypatch, cfg):
    common = tmp_path / "_VM"
    common.mkdir()
    lib = tmp_path / "choco" / "lib"
    (lib / "capa.vm").mkdir(parents=True)
    (lib / "floss.vm").mkdir()
    monkeypatch.setenv("VM_COMMON_DIR", str(common))
    monkeypatch.delenv("TOOL_LIST_DIR", raising=False)
    monkeypatch.delenv("RAW_TOOLS_DIR", raising=False)
    monkeypatch.setenv("ChocolateyInstall", str(tmp_path / "choco"))
    # Config uses Windows separators; use the local one so the test runs anywhere.
    monkeypatch.setitem(cfg.raw["flarevm"]["signals"], "choco_vm_packages",
                        [os.path.join("%ChocolateyInstall%", "lib", "*.vm")])
    signals = platform.collect_flarevm_signals(cfg)
    assert signals["common_dir"][0] is True
    assert signals["tools_dir"][0] is False
    assert signals["choco_vm_packages"][0] is True and "2 Chocolatey" in signals["choco_vm_packages"][1]


# ---------------------------------------------------------------- Defender
def test_defender_states():
    assert platform.evaluate_defender({"ServiceExists": False})[0] == Status.READY
    assert platform.evaluate_defender({"ServiceExists": True, "ServiceStatus": "Stopped"})[0] == Status.READY
    assert platform.evaluate_defender({"ServiceExists": True, "ServiceStatus": "Running",
                                       "RealTime": False})[0] == Status.READY
    assert platform.evaluate_defender({"ServiceExists": True, "ServiceStatus": "Running",
                                       "RealTime": True})[0] == Status.BROKEN
    # Unknown state is never treated as "off".
    assert platform.evaluate_defender({"ServiceExists": True, "ServiceStatus": "Running",
                                       "Error": "access denied"})[0] == Status.BROKEN
    assert platform.evaluate_defender(None)[0] == Status.BROKEN


# ---------------------------------------------------------------- network
def test_network_isolated_with_host_only_reminder():
    state, detail = network.evaluate_network({"Routes": [], "Adapters": {"Name": "Ethernet0",
                                              "InterfaceDescription": "Intel"}, "FakeNet": []})
    assert state == "Isolated" and "host-only" in detail


def test_network_real_internet():
    data = json.loads('{"Routes":{"InterfaceAlias":"Ethernet0","NextHop":"192.168.1.1",'
                      '"DestinationPrefix":"0.0.0.0/0"},"Adapters":[],"FakeNet":null}')
    assert network.evaluate_network(data)[0] == "Real internet"


def test_network_on_link_default_route_is_not_gateway():
    data = {"Routes": [{"InterfaceAlias": "x", "NextHop": "0.0.0.0"}], "Adapters": [], "FakeNet": []}
    assert network.evaluate_network(data)[0] == "Isolated"


def test_network_simulated_wins():
    data = {"Routes": [{"InterfaceAlias": "x", "NextHop": "10.0.0.1"}], "Adapters": [],
            "FakeNet": [{"Id": 42, "ProcessName": "fakenet"}]}
    assert network.evaluate_network(data)[0] == "Simulated"


# ---------------------------------------------------------------- system settings
WEVTUTIL = """name: Microsoft-Windows-Sysmon/Operational
enabled: true
type: Operational
logging:
  logFileName: %SystemRoot%\\System32\\Winevt\\Logs\\Microsoft-Windows-Sysmon%4Operational.evtx
  retention: false
  autoBackup: false
  maxSize: 67108864
publishing:
  fileMax: 1
"""


def test_sysmon_log_size():
    info = system_settings.parse_wevtutil_gl(WEVTUTIL)
    assert info["maxSize"] == "67108864"
    status, detail = system_settings.evaluate_sysmon_log(info, 1024 * 1024 * 1024)
    assert status == Status.BROKEN and "64 MB" in detail
    info["maxSize"] = str(2 * 1024 ** 3)
    assert system_settings.evaluate_sysmon_log(info, 1024 ** 3)[0] == Status.READY
    info["enabled"] = "false"
    assert system_settings.evaluate_sysmon_log(info, 1024 ** 3)[0] == Status.BROKEN


def test_sbl_evaluation():
    assert system_settings.evaluate_sbl(True, None, False, True)[0] == Status.READY
    assert system_settings.evaluate_sbl(False, None, False, True)[0] == Status.BROKEN
    assert system_settings.evaluate_sbl(True, "C:\\pwsh.exe", False, True)[0] == Status.BROKEN
    assert system_settings.evaluate_sbl(True, "C:\\pwsh.exe", True, False)[0] == Status.BROKEN
    assert system_settings.evaluate_sbl(True, "C:\\pwsh.exe", True, True)[0] == Status.READY


def test_enable_sbl_writes_registry(fake_registry):
    system_settings.enable_script_block_logging(fake_registry, None, True, 10)
    assert fake_registry.get("HKLM", system_settings.PS5_KEY, "EnableScriptBlockLogging") == (True, REG_DWORD, 1)
    assert not fake_registry.get("HKLM", system_settings.PS7_KEY, "EnableScriptBlockLogging")[0]


# ---------------------------------------------------------------- Office macro backup
def test_restore_macro_backup(fake_registry):
    key = r"Software\Microsoft\Office\16.0\Word\Security"
    fake_registry.set("HKCU", key, "VBAWarnings", REG_DWORD, 1)  # changed by the run
    fake_registry.set("HKCU", key, "AccessVBOM", REG_DWORD, 1)  # created by the run
    backup = {"created": "2026-12-23T10:00:00", "entries": [
        {"hive": "HKCU", "key": key, "name": "VBAWarnings", "existed": True, "type": REG_DWORD, "value": 2},
        {"hive": "HKCU", "key": key, "name": "AccessVBOM", "existed": False, "type": None, "value": None},
    ]}
    done = documents.restore_macro_backup(backup, fake_registry)
    assert fake_registry.get("HKCU", key, "VBAWarnings") == (True, REG_DWORD, 2)
    assert not fake_registry.get("HKCU", key, "AccessVBOM")[0]
    assert len(done) == 2


def test_macro_leftover_detected(tmp_path, cfg, monkeypatch):
    backup_file = tmp_path / "office_macro_backup.json"
    monkeypatch.setitem(cfg.raw["documents"], "macro_backup_file", str(backup_file))
    assert documents.check_macro_leftover(cfg) is None
    backup_file.write_text(json.dumps({"created": "x", "entries": [
        {"hive": "HKCU", "key": "K", "name": "VBAWarnings", "existed": True, "type": 4, "value": 2}]}))
    r = documents.check_macro_leftover(cfg)
    assert r.status == Status.BROKEN and r.group == Group.RUN and r.fix.action_id == "restore_office_override"


def test_app_paths_lookup(fake_registry, tmp_path):
    exe = tmp_path / "WINWORD.EXE"
    exe.write_bytes(b"MZ")
    fake_registry.set("HKLM", documents.APP_PATHS + "\\WINWORD.EXE", "", 1, str(exe))
    assert documents.app_path_lookup(fake_registry, "WINWORD.EXE") == str(exe)
    assert documents.app_path_lookup(fake_registry, "EXCEL.EXE") is None


# ---------------------------------------------------------------- gating
def _r(cid, group, status):
    return CheckResult(cid, cid, group, status)


def test_gating_rules():
    base = [_r("windows", Group.PLATFORM, Status.READY), _r("defender", Group.SYSTEM, Status.READY),
            _r("capa", Group.STATIC, Status.READY), _r("sysmon", Group.RUN, Status.READY),
            _r("office_word", Group.DOCUMENT, Status.MISSING),
            CheckResult("network", "Network", Group.NETWORK, Status.INFO, extra={"state": "Isolated"})]
    rep = CheckReport(base)
    assert rep.select_file_allowed and rep.run_allowed
    assert not rep.document_app_ready("office_word")
    assert rep.network_state == "Isolated"

    rep = CheckReport(base[:3] + [_r("sysmon", Group.RUN, Status.BROKEN)])
    assert rep.select_file_allowed and not rep.run_allowed

    rep = CheckReport([_r("capa", Group.STATIC, Status.MISSING)] + base[3:])
    assert not rep.select_file_allowed and not rep.run_allowed

    rep = CheckReport([_r("defender", Group.SYSTEM, Status.BROKEN)] + base[2:])
    assert not rep.select_file_allowed


def test_document_app_local_tools_first(fake_registry, tmp_path, cfg, monkeypatch):
    system_exe = tmp_path / "sys" / "SumatraPDF.exe"
    system_exe.parent.mkdir()
    system_exe.write_bytes(b"MZ")
    fake_registry.set("HKLM", documents.APP_PATHS + "\\SumatraPDF.exe", "", 1, str(system_exe))
    local = tmp_path / "tools"
    (local / "SumatraPDF").mkdir(parents=True)
    local_exe = local / "SumatraPDF" / "SumatraPDF.exe"
    local_exe.write_bytes(b"MZ")
    monkeypatch.setitem(cfg.raw, "local_tools_dir", str(local))
    path, _, source = documents._find_app(cfg, fake_registry, "pdf_reader", ["SumatraPDF.exe"], [], ["SumatraPDF"])
    assert path == str(local_exe) and source == "LocalRun tools folder"
    local_exe.unlink()
    path, _, source = documents._find_app(cfg, fake_registry, "pdf_reader", ["SumatraPDF.exe"], [], ["SumatraPDF"])
    assert path == str(system_exe) and source == "System"


# ---------------------------------------------------------------- optional document apps (Skip)
def test_skipped_app_is_not_checked(fake_registry, cfg, monkeypatch):
    monkeypatch.setattr(cfg, "skipped_apps", {"office_word", "office_excel"})
    results = {r.id: r for r in documents.check_document_apps(cfg, fake_registry)}
    assert results["office_word"].status == Status.SKIPPED
    assert results["office_excel"].status == Status.SKIPPED
    assert results["office_word"].extra["file_types"] == ["docx", "docm", "doc", "rtf"]
    assert results["pdf_reader"].status == Status.MISSING  # not skipped, still checked


def test_skipped_app_blocks_only_its_own_types():
    rep = CheckReport([
        _r("capa", Group.STATIC, Status.READY), _r("sysmon", Group.RUN, Status.READY),
        _r("office_word", Group.DOCUMENT, Status.SKIPPED), _r("pdf_reader", Group.DOCUMENT, Status.READY)])
    assert rep.select_file_allowed and rep.run_allowed
    assert not rep.document_app_ready("office_word")  # Run now stays blocked for docx/docm
    assert rep.document_app_ready("pdf_reader")
    assert rep.get("office_word").ready  # but it does not block anything else


def test_replace_group_keeps_other_results():
    rep = CheckReport([_r("capa", Group.STATIC, Status.READY), _r("office_word", Group.DOCUMENT, Status.MISSING),
                       _r("network", Group.NETWORK, Status.INFO)])
    new = rep.replace_group(Group.DOCUMENT, [_r("office_word", Group.DOCUMENT, Status.SKIPPED)])
    assert [r.id for r in new.results] == ["capa", "office_word", "network"]
    assert new.get("office_word").status == Status.SKIPPED
    assert rep.get("office_word").status == Status.MISSING  # original unchanged
