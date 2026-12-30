"""Phase 2: launch plans, Sysmon event parsing, process tracking, FakeNet
helpers, Office macro override, dropped files and the run session (with a
fake Windows backend). No Windows APIs needed."""

from __future__ import annotations

import datetime as dt
import json
import types
import zipfile
from pathlib import Path

import pytest

from localrun.run import dropped, office, plan
from localrun.run.events import RecordGaps, SysmonEvent, describe, parse_event_xml, parse_time
from localrun.run.fakenet import (NetSnapshot, compare_snapshots, detect_options, interesting_output, parse_listening,
                                  parse_snapshot, ready)
from localrun.run.prechecks import evaluate_msix_trust
from localrun.run.session import REAL, SIMULATED, RunOptions, RunSession
from localrun.run.tracker import (BACKGROUND, INJECTED, LINKED, OWN, POSSIBLY, SAMPLE, ProcessTracker,
                                  parse_sc_create, parse_task_create, program_path)

T0 = dt.datetime(2026, 12, 23, 8, 0, 0)


def at(seconds: float) -> dt.datetime:
    return T0 + dt.timedelta(seconds=seconds)


def ts(seconds: float) -> str:
    return at(seconds).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


_rec = [100]


def ev(event_id: int, t: float, **data) -> SysmonEvent:
    _rec[0] += 1
    data.setdefault("UtcTime", ts(t))
    return SysmonEvent(record_id=_rec[0], event_id=event_id, time=at(t), data={k: str(v) for k, v in data.items()})


def pstart(t, guid, pid, image, parent_guid="", parent_pid=0, parent_image="", cmd=None, parent_cmd=""):
    return ev(1, t, ProcessGuid="{%s}" % guid, ProcessId=pid, Image=image, CommandLine=cmd or f'"{image}"',
              ParentProcessGuid="{%s}" % parent_guid if parent_guid else "", ParentProcessId=parent_pid,
              ParentImage=parent_image, ParentCommandLine=parent_cmd, User="VM\\admin", IntegrityLevel="Medium")


# ------------------------------------------------------------------ events
EVENT_XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>
<Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID><EventRecordID>4242</EventRecordID>
<TimeCreated SystemTime='2026-12-23T08:00:01.1234567Z'/></System><EventData>
<Data Name='UtcTime'>2026-12-23 08:00:01.120</Data><Data Name='ProcessGuid'>{aaaa-1}</Data>
<Data Name='ProcessId'>4321</Data><Data Name='Image'>C:\\s\\evil.exe</Data>
<Data Name='CommandLine'>"C:\\s\\evil.exe" -x</Data><Data Name='ParentProcessGuid'>{bbbb-2}</Data>
<Data Name='RuleName'/></EventData></Event>"""


class TestEvents:
    def test_parse_xml(self):
        e = parse_event_xml(EVENT_XML)
        assert (e.event_id, e.record_id, e.get("ProcessId")) == (1, 4242, "4321")
        assert e.time == dt.datetime(2026, 12, 23, 8, 0, 1, 120000)
        assert e.actor_guid == "AAAA-1"
        assert e.get("RuleName") == ""
        assert describe(e) == '"C:\\s\\evil.exe" -x'

    def test_parse_time_formats(self):
        assert parse_time("2026-12-23T08:00:01.1234567Z") == dt.datetime(2026, 12, 23, 8, 0, 1, 123456)
        assert parse_time("2026-12-23 08:00:01") == dt.datetime(2026, 12, 23, 8, 0, 1)
        assert parse_time("") is None and parse_time("garbage") is None

    def test_actor_fields(self):
        e = ev(10, 1, SourceProcessGUID="{s-1}", SourceProcessId=5, SourceImage="C:\\a.exe",
               TargetProcessGUID="{t-1}", TargetImage="C:\\b.exe", GrantedAccess="0x1410")
        assert (e.actor_guid, e.actor_pid) == ("S-1", 5)
        assert "a.exe -> C:\\b.exe" in describe(e)
        assert ev(20, 1, Name="x").actor_guid == ""

    def test_describe_all_known_ids(self):
        for i in (2, 3, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23, 25, 26, 255, 999):
            assert isinstance(describe(ev(i, 1, TargetFilename="f", Image="i")), str)

    def test_record_gaps(self):
        g = RecordGaps(10)
        for r in (11, 12, 15, 16):
            g.feed(r)
        assert g.lost == [(13, 14)] and g.lost_count == 2
        g.check_oldest(30)
        assert g.lost[-1] == (17, 29) and g.last == 29
        g.feed(30)
        assert g.lost_count == 15


# ----------------------------------------------------------------- tracker
def tracker(kind="exe", **kw) -> ProcessTracker:
    t = ProcessTracker(kind, at(0), own_pid=kw.pop("own_pid", 900))
    t.set_root(4321, at(1.0))
    return t


class TestTracker:
    def test_root_by_pid_and_time_not_name(self):
        t = tracker()
        # same PID but wrong start time (a reused PID): not the ROOT
        assert t.feed(pstart(-50, "old", 4321, "C:\\s\\evil.exe")).origin == BACKGROUND
        # a process with the sample's NAME but another PID: not the ROOT
        assert t.feed(pstart(1.1, "imp", 999, "C:\\s\\evil.exe")).origin == BACKGROUND
        c = t.feed(pstart(1.4, "root", 4321, "C:\\s\\evil.exe", "LR", 900, "C:\\py\\python.exe"))
        assert c.origin == SAMPLE and t.root_guid == "ROOT" and t.root.is_root
        assert "LR" in t.own_guids   # LocalRun's own GUID learned from the ROOT's parent

    def test_descendants_are_sample_others_background(self):
        t = tracker()
        t.feed(pstart(1, "root", 4321, "C:\\s\\evil.exe"))
        assert t.feed(pstart(2, "c1", 10, "C:\\Windows\\System32\\cmd.exe", "root", 4321)).origin == SAMPLE
        assert t.feed(pstart(3, "c2", 11, "C:\\x\\y.exe", "c1", 10)).origin == SAMPLE
        assert t.feed(pstart(3, "bg", 12, "C:\\Windows\\notepad.exe", "explorer", 5)).origin == BACKGROUND
        assert t.feed(ev(11, 4, ProcessGuid="{c2}", ProcessId=11, Image="C:\\x\\y.exe",
                         TargetFilename="C:\\t\\a.dll")).origin == SAMPLE
        assert t.feed(ev(11, 4, ProcessGuid="{bg}", ProcessId=12, TargetFilename="C:\\t\\b")).origin == BACKGROUND
        names = [(p.name, d) for p, d in t.tree()]
        assert names == [("evil.exe", 0), ("cmd.exe", 1), ("y.exe", 2)]

    def test_own_processes_by_pid_and_time(self):
        t = tracker()
        t.add_own(777, at(0.5), "FakeNet-NG")
        t.feed(pstart(1, "root", 4321, "C:\\s\\evil.exe", "LR", 900))
        assert t.feed(pstart(0.6, "fk", 777, "C:\\tools\\fakenet.exe", "LR", 900)).origin == OWN
        assert t.feed(pstart(0.7, "fkchild", 778, "C:\\tools\\fakenet.exe", "fk", 777)).origin == OWN
        # another child of LocalRun (e.g. a PowerShell call): OWN through LocalRun's GUID
        assert t.feed(pstart(5, "ps", 779, "C:\\ps.exe", "LR", 900)).origin == OWN
        # ROOT stays Sample although LocalRun started it
        assert t.root.origin == SAMPLE
        # own processes are never linked, e.g. through WmiPrvSE rules
        assert all(p.origin != OWN for p, _ in t.tree())

    def test_injection_remote_thread(self):
        t = tracker()
        t.feed(pstart(1, "root", 4321, "C:\\s\\evil.exe"))
        before = t.feed(ev(11, 2, ProcessGuid="{exp}", ProcessId=50, Image="C:\\Windows\\explorer.exe",
                           TargetFilename="C:\\a"))
        assert before.origin == BACKGROUND
        t.feed(ev(8, 3, SourceProcessGuid="{root}", SourceProcessId=4321, SourceImage="C:\\s\\evil.exe",
                  TargetProcessGuid="{exp}", TargetProcessId=50, TargetImage="C:\\Windows\\explorer.exe"))
        assert t.procs["EXP"].origin == INJECTED
        after = t.feed(ev(3, 4, ProcessGuid="{exp}", ProcessId=50, Image="C:\\Windows\\explorer.exe",
                          DestinationIp="10.0.0.1"))
        assert after.origin == SAMPLE and after.label.startswith("Injected by sample (CreateRemoteThread")
        child = t.feed(pstart(5, "expchild", 51, "C:\\x\\drop.exe", "exp", 50))
        assert child.origin == LINKED and "injected parent explorer.exe" in child.label
        assert ("explorer.exe", 0) in [(p.name, d) for p, d in t.tree()]
        assert all(p.name != "explorer.exe" for p in t.remaining())   # never offered for killing

    def test_injection_by_process_access_rights(self):
        t = tracker()
        t.feed(pstart(1, "root", 4321, "C:\\s\\evil.exe"))
        read_only = ev(10, 2, SourceProcessGUID="{root}", SourceProcessId=4321, TargetProcessGUID="{lsass}",
                       TargetProcessId=600, TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1010")
        t.feed(read_only)
        assert t.procs.get("LSASS") is None   # reading memory is not injection
        t.feed(ev(10, 3, SourceProcessGUID="{root}", SourceProcessId=4321, TargetProcessGUID="{svc}",
                  TargetProcessId=601, TargetImage="C:\\Windows\\System32\\svchost.exe", GrantedAccess="0x143A"))
        assert t.procs["SVC"].origin == INJECTED

    def test_background_access_does_not_inject(self):
        t = tracker()
        t.feed(ev(8, 3, SourceProcessGuid="{bg}", SourceProcessId=1, TargetProcessGuid="{x}", TargetProcessId=2))
        assert t.procs.get("X") is None

    def test_msi_custom_actions(self):
        t = tracker("msi")
        t.feed(pstart(1, "root", 4321, "C:\\Windows\\System32\\msiexec.exe", cmd="msiexec.exe /i x.msi"))
        t.feed(pstart(2, "svc", 30, "C:\\Windows\\System32\\msiexec.exe", "services", 700,
                      "C:\\Windows\\System32\\services.exe", cmd="C:\\Windows\\system32\\msiexec.exe /V"))
        ca = t.feed(pstart(3, "ca", 31, "C:\\Windows\\System32\\msiexec.exe", "svc", 30,
                           "C:\\Windows\\System32\\msiexec.exe", cmd="msiexec.exe -Embedding 1234"))
        assert ca.origin == LINKED and ca.label == "Linked via msi: started by the Windows Installer service " \
                                                   "during this install"
        grand = t.feed(pstart(4, "cmd", 32, "C:\\Windows\\System32\\cmd.exe", "ca", 31,
                              "C:\\Windows\\System32\\msiexec.exe"))
        assert grand.origin == LINKED and "(child of msiexec.exe PID 31)" in grand.label
        # the same pattern for an exe run: not linked
        t2 = tracker("exe")
        t2.feed(pstart(2, "svc", 30, "C:\\Windows\\System32\\msiexec.exe", cmd="msiexec.exe /V"))
        assert t2.feed(pstart(3, "ca", 31, "C:\\x.exe", "svc", 30,
                              "C:\\Windows\\System32\\msiexec.exe")).origin == BACKGROUND

    def test_msix_folder(self):
        t = tracker("msix")
        t.feed(pstart(1, "root", 4321, "C:\\ps.exe"))
        t.set_msix_location("C:\\Program Files\\WindowsApps\\Pkg_1.0_x64__abc")
        c = t.feed(pstart(3, "app", 40, "C:\\Program Files\\WindowsApps\\Pkg_1.0_x64__abc\\App.exe", "dcom", 3,
                          "C:\\Windows\\System32\\svchost.exe"))
        assert c.origin == LINKED and "msix" in c.label
        assert t.feed(pstart(3, "other", 41, "C:\\Program Files\\WindowsApps\\PkgOther\\a.exe")).origin == BACKGROUND

    def test_service_via_sc(self):
        t = tracker()
        t.feed(pstart(1, "root", 4321, "C:\\s\\evil.exe"))
        t.feed(pstart(2, "sc", 50, "C:\\Windows\\System32\\sc.exe", "root", 4321,
                      cmd='sc.exe create Updater binPath= "C:\\ProgramData\\up.exe -k" start= auto'))
        c = t.feed(pstart(5, "svcp", 51, "C:\\ProgramData\\up.exe", "services", 700,
                          "C:\\Windows\\System32\\services.exe"))
        assert c.origin == LINKED and c.label == "Linked via service 'Updater' (created by sc.exe PID 50)"

    def test_service_via_registry(self):
        t = tracker()
        t.feed(pstart(1, "root", 4321, "C:\\s\\evil.exe"))
        t.feed(ev(13, 2, ProcessGuid="{root}", ProcessId=4321, EventType="SetValue",
                  TargetObject="HKLM\\System\\CurrentControlSet\\Services\\evsvc\\ImagePath",
                  Details="%SystemRoot%\\evsvc.exe"))
        c = t.feed(pstart(5, "s", 60, "C:\\Windows\\evsvc.exe", "services", 700, "C:\\Windows\\System32\\services.exe"))
        assert c.origin == LINKED and "service 'evsvc'" in c.label

    def test_service_not_created_by_sample(self):
        t = tracker()
        t.feed(pstart(2, "sc", 50, "C:\\Windows\\System32\\sc.exe", "explorer", 5,
                      cmd='sc.exe create X binPath= "C:\\up.exe"'))
        assert t.feed(pstart(5, "p", 51, "C:\\up.exe")).origin == BACKGROUND

    def test_scheduled_task(self):
        t = tracker()
        t.feed(pstart(1, "root", 4321, "C:\\s\\evil.exe"))
        t.feed(pstart(2, "st", 52, "C:\\Windows\\System32\\schtasks.exe", "root", 4321,
                      cmd='schtasks /create /tn "Upd" /tr "C:\\Users\\a\\AppData\\x.exe /q" /sc minute'))
        c = t.feed(pstart(70, "task", 53, "C:\\Users\\a\\AppData\\x.exe", "svch", 800,
                          "C:\\Windows\\System32\\svchost.exe"))
        assert c.origin == LINKED and c.label == "Linked via scheduled task 'Upd' (created by schtasks.exe PID 52)"

    def test_wmi_subscription(self):
        t = tracker()
        t.feed(pstart(1, "root", 4321, "C:\\s\\evil.exe"))
        w = t.feed(ev(20, 2, Operation="Created", Name="Bad", Type="Command Line",
                      Destination='"C:\\Windows\\System32\\cmd.exe" /c C:\\x\\p.bat'))
        assert w.origin == LINKED and w.label.startswith("Linked via timing")
        c = t.feed(pstart(9, "wc", 80, "C:\\Windows\\System32\\cmd.exe", "wmi", 81,
                          "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"))
        assert c.origin == LINKED and c.label == "Linked via WMI subscription 'Bad'"

    def test_wmi_without_running_sample_is_background(self):
        t = tracker()
        assert t.feed(ev(20, 2, Operation="Created", Name="X", Type="Command Line",
                         Destination="cmd.exe")).origin == BACKGROUND

    def test_possibly_linked(self):
        t = tracker()
        t.feed(pstart(1, "root", 4321, "C:\\s\\evil.exe"))
        c = t.feed(pstart(5, "pl", 90, "C:\\x\\q.exe", "wmi", 91, "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"))
        assert c.origin == POSSIBLY and c.label == "Possibly linked: started by WmiPrvSE.exe during the run"
        # started before the run: Background
        assert t.feed(pstart(-5, "pre", 92, "C:\\x\\q.exe", "wmi", 91,
                             "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe")).origin == BACKGROUND

    def test_process_end_and_remaining(self):
        t = tracker()
        t.feed(pstart(1, "root", 4321, "C:\\s\\evil.exe"))
        t.feed(pstart(2, "c", 10, "C:\\c.exe", "root", 4321))
        t.feed(ev(5, 3, ProcessGuid="{root}", ProcessId=4321, Image="C:\\s\\evil.exe"))
        assert [p.pid for p in t.remaining()] == [10]
        assert t.root.end == at(3)

    def test_program_path_and_parsers(self):
        assert program_path('"C:\\A B\\x.exe" -k') == "c:\\a b\\x.exe"
        assert program_path("C:\\A B\\x.exe -k") == "c:\\a b\\x.exe"
        assert program_path("\\SystemRoot\\System32\\drv.exe", "C:\\Windows") == "c:\\windows\\system32\\drv.exe"
        assert program_path("system32\\svc.exe", "C:\\Windows") == "c:\\windows\\system32\\svc.exe"
        assert program_path("\\??\\C:\\x.exe") == "c:\\x.exe"
        assert parse_sc_create('sc \\\\host create "My Svc" binpath="C:\\a.exe"') == ("My Svc", "C:\\a.exe")
        assert parse_sc_create("sc query x") is None
        assert parse_task_create('schtasks /Create /TN t1 /TR "\\"C:\\p q\\x.exe\\" -a"') == \
            ("t1", '"C:\\p q\\x.exe" -a')
        assert parse_task_create("powershell New-ScheduledTaskAction -Execute 'C:\\x.exe'") == \
            ("(no name)", "C:\\x.exe")
        assert parse_task_create("schtasks /query") is None


# -------------------------------------------------------------------- plans
SR = "C:\\Windows"


def build(kind, sample="C:\\Users\\a\\Downloads\\LocalRun\\1\\s a.exe", **kw):
    kw.setdefault("exists", lambda p: True)
    return plan.build_plan(kind, sample, system_root=SR, **kw)


class TestPlans:
    def test_exe(self):
        p = build("exe")
        assert p.application == "C:\\Users\\a\\Downloads\\LocalRun\\1\\s a.exe"
        assert p.command_line == '"C:\\Users\\a\\Downloads\\LocalRun\\1\\s a.exe"'
        assert p.cwd == "C:\\Users\\a\\Downloads\\LocalRun\\1"

    def test_dll_bits_and_export(self):
        p = build("dll", "C:\\w\\x.dll", export="DllMain", bits=32)
        assert p.application == "C:\\Windows\\SysWOW64\\rundll32.exe"
        assert p.command_line == 'C:\\Windows\\SysWOW64\\rundll32.exe "C:\\w\\x.dll",DllMain'
        assert build("dll", "C:\\w\\x.dll", export="#1", bits=64).application == "C:\\Windows\\System32\\rundll32.exe"
        for bad in ("", "a b", 'x"y', "a,b", "#"):
            with pytest.raises(plan.PlanError):
                build("dll", "C:\\w\\x.dll", export=bad, bits=64)
        with pytest.raises(plan.PlanError):
            build("dll", "C:\\w\\x.dll", export="X", bits=0)

    def test_msi_scripts(self):
        assert build("msi", "C:\\w\\a b.msi").command_line == 'C:\\Windows\\System32\\msiexec.exe /i "C:\\w\\a b.msi"'
        ps = build("ps1", "C:\\w\\x.ps1")
        assert ps.command_line == ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe "
                                   "-ExecutionPolicy Bypass -File C:\\w\\x.ps1")
        bat = build("bat", "C:\\w\\a & b.bat")
        assert bat.command_line == 'C:\\Windows\\System32\\cmd.exe /d /s /c ""C:\\w\\a & b.bat""'
        assert build("cmd", "C:\\w\\x.cmd").application.endswith("cmd.exe")
        assert build("vbs", "C:\\w\\x.vbs").command_line == "C:\\Windows\\System32\\wscript.exe C:\\w\\x.vbs"
        assert build("js", "C:\\w\\x.js").application.endswith("wscript.exe")

    def test_documents(self):
        apps = {"docm": "C:\\Office\\WINWORD.EXE", "pdf": "C:\\S\\SumatraPDF.exe"}
        p = build("docm", "C:\\w\\inv.docm", doc_apps=apps)
        assert p.command_line == "C:\\Office\\WINWORD.EXE C:\\w\\inv.docm" and p.doc_app_exe == apps["docm"]
        with pytest.raises(plan.PlanError):
            build("xlsx", "C:\\w\\a.xlsx", doc_apps=apps)

    def test_lnk_program(self):
        lnk = {"target": "%SystemRoot%\\System32\\cmd.exe", "arguments": "/c calc", "working_dir": "C:\\nope"}
        p = build("lnk", "C:\\w\\a.lnk", lnk=lnk, environ={"SystemRoot": "C:\\Windows"},
                  exists=lambda x: x != "C:\\nope")
        assert p.application == "C:\\Windows\\System32\\cmd.exe" and p.command_line.endswith("/c calc")
        assert p.cwd == "C:\\w" and "does not exist" in p.notes[0] and not p.confirm

    def test_lnk_document_url_other(self):
        doc = build("lnk", "C:\\w\\a.lnk", lnk={"target": "C:\\d\\x.pdf"}, doc_apps={"pdf": "C:\\S\\Sumatra.exe"})
        assert doc.application == "C:\\S\\Sumatra.exe" and doc.confirm and doc.doc_app_exe
        url = build("lnk", "C:\\w\\a.lnk", lnk={"target": "https://evil.example/x"})
        assert "URL" in url.confirm and url.application.endswith("cmd.exe")
        other = build("lnk", "C:\\w\\a.lnk", lnk={"target": "C:\\d\\x.txt"})
        assert other.confirm and 'start ""' in other.command_line
        ps = build("lnk", "C:\\w\\a.lnk", lnk={"target": "C:\\d\\x.ps1", "arguments": "-a"})
        assert ps.command_line.endswith("-File C:\\d\\x.ps1 -a") and not ps.confirm
        with pytest.raises(plan.PlanError):
            build("lnk", "C:\\w\\a.lnk", lnk={"target": "C:\\missing.exe"}, exists=lambda p: False)
        with pytest.raises(plan.PlanError):
            build("lnk", "C:\\w\\a.lnk", lnk={"target": ""})

    def _msix(self, tmp_path, name="Contoso.App", apps=("App",)):
        m = ('<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">'
             f'<Identity Name="{name}" Version="1.0.0.0" Publisher="CN=X"/><Applications>'
             + "".join(f'<Application Id="{a}" Executable="a.exe"/>' for a in apps) + "</Applications></Package>")
        path = tmp_path / "p.msix"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("AppxManifest.xml", m)
        return path

    def test_msix(self, tmp_path):
        ident = plan.msix_identity(self._msix(tmp_path))
        assert ident == {"name": "Contoso.App", "publisher": "CN=X", "version": "1.0.0.0", "apps": ["App"]}
        p = build("msix", "C:\\w\\it's.msix", msix=ident, run_dir="C:\\w\\run")
        assert p.script_file == "C:\\w\\run\\msix_launch.ps1" and "-File C:\\w\\run\\msix_launch.ps1" in p.command_line
        assert "Add-AppxPackage -Path 'C:\\w\\it''s.msix'" in p.script_text
        assert "Get-AppxPackage -Name 'Contoso.App'" in p.script_text
        assert "shell:AppsFolder" in p.script_text

    def test_msix_rejects_odd_manifest(self, tmp_path):
        with pytest.raises(plan.PlanError):
            build("msix", "C:\\w\\a.msix", msix={"name": "x'; calc;'", "apps": ["App"]}, run_dir="C:\\r")
        with pytest.raises(plan.PlanError):
            build("msix", "C:\\w\\a.msix", msix={"name": "Good.Name", "apps": ["bad id"]}, run_dir="C:\\r")
        empty = tmp_path / "e.msix"
        with zipfile.ZipFile(empty, "w") as z:
            z.writestr("x.txt", "x")
        with pytest.raises(plan.PlanError):
            plan.msix_identity(empty)


# ------------------------------------------------------- fakenet / prechecks
class TestFakeNetHelpers:
    def test_snapshot_compare(self):
        before = parse_snapshot({"Dns": [{"InterfaceAlias": "Ethernet0", "Servers": "192.168.1.1"}],
                                 "Dnscache": "Running", "Gateways": {"InterfaceAlias": "Ethernet0",
                                                                     "NextHop": "192.168.1.1"}})
        same = parse_snapshot({"Dns": {"InterfaceAlias": "Ethernet0", "Servers": "192.168.1.1"},
                               "Dnscache": "Running", "Gateways": [{"InterfaceAlias": "Ethernet0",
                                                                    "NextHop": "192.168.1.1"}]})
        assert compare_snapshots(before, same) == []
        after = parse_snapshot({"Dns": [{"InterfaceAlias": "Ethernet0", "Servers": "127.0.0.1"}],
                                "Dnscache": "Stopped", "Gateways": []})
        diffs = compare_snapshots(before, after)
        assert len(diffs) == 3 and "127.0.0.1" in diffs[0] and "netsh" in diffs[0]
        assert "Dnscache" in diffs[1]
        assert compare_snapshots(NetSnapshot(error="x"), same)[0].startswith("Network settings could not")

    def test_listening(self):
        pids, tcp, udp = parse_listening({"Pids": 5, "Tcp": [80, 443], "Udp": 53})
        assert pids == [5] and ready(tcp, udp, [80], [53]) and not ready(tcp, udp, [8080], [53])
        assert parse_listening(None) == ([], set(), set())

    def test_args(self, cfg, tmp_path):
        from localrun.run.fakenet import FakeNet
        f = FakeNet("C:\\t\\fakenet.exe", tmp_path, cfg)
        a = f.args()
        assert a[0] == "C:\\t\\fakenet.exe" and "--stop-flag" in a and "--log-file" in a and "--no-pause" in a
        assert "fakenet" in f.process_names
        f.options = detect_options("usage: fakenet [-h] [-c CONFIG_FILE] [-f STOP_FLAG] [-l LOG_FILE]\n"
                                   "  -l LOG_FILE, --log-file LOG_FILE\n  -f STOP_FLAG, --stop-flag STOP_FLAG")
        a = f.args()
        assert "--stop-flag" in a and "--log-file" in a and "--no-pause" not in a

    def test_detect_options(self):
        assert detect_options("") == {}
        o = detect_options("--stop-flag X --log-file Y --no-pause --config-file Z")
        assert o == {"stop_flag": "--stop-flag", "log_file": "--log-file", "no_pause": "--no-pause",
                     "config": "--config-file"}

    def test_interesting_output_hides_banner(self):
        text = ("Traceback (most recent call last):\nOSError: [WinError 5] Access is denied\n"
                "  ______      _  ________ _   _ ______ _______     _   _  _____\n"
                " |  ____/\\   | |/ /  ____| \\ | |  ____|__   __|   | \\ | |/ ____|\n"
                "  _____________________________________________________________\n"
                "                        Developed by FLARE Team\n")
        out = interesting_output(text)
        assert "Access is denied" in out and "Traceback" in out
        assert "Developed by FLARE" not in out and "_____" not in out
        assert interesting_output("") == "(no output)"

    def test_msix_trust(self):
        assert evaluate_msix_trust({"Status": "Valid", "DevMode": 0}) == ""
        assert "developer mode is off" in evaluate_msix_trust({"Status": "NotSigned", "DevMode": 0})
        assert "Developer mode is on" in evaluate_msix_trust({"Status": "UnknownError", "DevMode": 1})
        assert evaluate_msix_trust(None)


# ---------------------------------------------------------- office macros
class TestOffice:
    def test_enable_and_restore_exact_values(self, cfg, fake_registry, tmp_path, monkeypatch):
        backup = tmp_path / "state" / "office_macro_backup.json"
        monkeypatch.setattr(office.documents, "macro_backup_path", lambda c: backup)
        key = "Software\\Microsoft\\Office\\16.0\\Word\\Security"
        fake_registry.set("HKCU", key, "VBAWarnings", 4, 2)
        lines = office.enable_macros(cfg, fake_registry, "docm")
        assert backup.exists() and any("VBAWarnings = 1" in x for x in lines)
        assert fake_registry.get("HKCU", key, "VBAWarnings") == (True, 4, 1)
        saved = json.loads(backup.read_text())
        assert saved["entries"] == [{"hive": "HKCU", "key": key, "name": "VBAWarnings", "existed": True,
                                     "type": 4, "value": 2}]
        with pytest.raises(RuntimeError):
            office.enable_macros(cfg, fake_registry, "docm")   # a backup is still there
        office.restore_macros(cfg, fake_registry)
        assert fake_registry.get("HKCU", key, "VBAWarnings") == (True, 4, 2) and not backup.exists()

    def test_value_that_did_not_exist_is_removed(self, cfg, fake_registry, tmp_path, monkeypatch):
        backup = tmp_path / "b.json"
        monkeypatch.setattr(office.documents, "macro_backup_path", lambda c: backup)
        office.enable_macros(cfg, fake_registry, "xlsm")
        key = "Software\\Microsoft\\Office\\16.0\\Excel\\Security"
        assert fake_registry.get("HKCU", key, "VBAWarnings")[0]
        office.restore_macros(cfg, fake_registry)
        assert fake_registry.get("HKCU", key, "VBAWarnings") == (False, None, None)

    def test_zone_identifier_missing(self, tmp_path):
        f = tmp_path / "a.docm"
        f.write_bytes(b"x")
        assert "no Zone.Identifier" in office.remove_zone_identifier(f)


# -------------------------------------------------------------- dropped
class TestDropped:
    def test_candidates(self):
        def c(e, proc="evil.exe (1)"):
            return types.SimpleNamespace(event=e, process=proc)
        items = dropped.candidates([
            c(ev(11, 1, TargetFilename="C:\\a\\one.exe")),
            c(ev(11, 2, TargetFilename="C:\\a\\gone.dll")),
            c(ev(23, 3, TargetFilename="C:\\a\\gone.dll", Archived="true",
                 Hashes="MD5=00,SHA256=" + "AB" * 32 + ",IMPHASH=00")),
            c(ev(11, 4, TargetFilename="C:\\a\\tmp.txt")),
            c(ev(26, 5, TargetFilename="C:\\a\\tmp.txt")),
        ])
        by = {i.path: i for i in items}
        assert by["C:\\a\\one.exe"].how == "exists at Stop"
        assert by["C:\\a\\gone.dll"].how == "deleted, archived by Sysmon"
        assert by["C:\\a\\gone.dll"].sha256.lower() == "ab" * 32
        assert by["C:\\a\\tmp.txt"].how == "deleted, no copy"


# --------------------------------------------------------------- session
class FakeReader:
    def __init__(self, events, first_record):
        self.start_record = first_record - 1
        self.gaps = RecordGaps(first_record - 1)
        self.queue = list(events)
        self.fail = False

    def read_new(self):
        if self.fail:
            raise RuntimeError("log unavailable")
        out, self.queue = self.queue, []
        return out


def xml_of(e: SysmonEvent) -> str:
    data = "".join(f"<Data Name='{k}'>{v.replace('&', '&amp;').replace('<', '&lt;')}</Data>"
                   for k, v in e.data.items())
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            f"<EventID>{e.event_id}</EventID><EventRecordID>{e.record_id}</EventRecordID></System>"
            f"<EventData>{data}</EventData></Event>")


class FakeFakeNet:
    def __init__(self):
        self.stopped = False
        self.forced = False
        self.log_file = Path("fakenet.log")
        self.popen = types.SimpleNamespace(pid=777)

    def alive(self):
        return not self.stopped

    def stop(self, log):
        self.stopped = True
        log("fake FakeNet stopped")

    def tail(self, n=3):
        return ""


class FakeBackend:
    def __init__(self, events, registry, root_start=None):
        self.reader = FakeReader([xml_of(e) for e in events], min([e.record_id for e in events], default=_rec[0] + 1))
        self.registry_obj = registry
        self.running_services = {"Sysmon64", "SysmonDrv"}
        self.alive_pids: set[int] = set()
        self.killed: list[int] = []
        self.fk = None
        self.root_start = root_start or at(1)
        self.snapshots = [NetSnapshot(dns={"E": "1.1.1.1"}, dnscache="Running"),
                          NetSnapshot(dns={"E": "1.1.1.1"}, dnscache="Running")]
        self.saved = None

    def open_reader(self, channel, mode="evtapi"):
        return self.reader

    def service_running(self, name):
        return name in self.running_services

    def create_suspended(self, p, elevated):
        return types.SimpleNamespace(pid=4321, start_utc=self.root_start, integrity="Medium",
                                     user_note="fake token")

    def resume(self, c):
        pass

    def abandon(self, c):
        pass

    def close(self, c):
        pass

    def exit_code(self, c):
        return None

    def is_alive(self, pid, start):
        return pid in self.alive_pids

    def terminate(self, pid, start):
        self.killed.append(pid)
        self.alive_pids.discard(pid)
        return ""

    def running_by_name(self, name):
        return []

    def registry(self):
        return self.registry_obj

    def start_fakenet(self, exe, out_dir, cfg, log_fn):
        self.fk = FakeFakeNet()
        return self.fk

    def net_snapshot(self, timeout):
        return self.snapshots.pop(0)

    def save_dropped(self, items, run_dir, seven_zip, archive_dir, **kw):
        self.saved = items
        return dropped.DropResult(saved=[{"original_path": i.path} for i in items], zip_path=str(run_dir / "z.zip"))

    def scriptblocks(self, since, until):
        return list(getattr(self, "blocks", [])), []

    def export_evtx(self, channel, first, last, out, timeout):
        self.exported = (first, last)
        out.write_bytes(b"ElfFile")
        return ""


def make_sample(tmp_path, kind="exe"):
    wd = tmp_path / "work"
    wd.mkdir()
    sp = wd / f"s.{kind}"
    sp.write_bytes(b"MZ")
    return types.SimpleNamespace(working_dir=wd, working_path=sp, safe_name=sp.name, sha256="00" * 32)


def run_events():
    return [pstart(1.0, "root", 4321, "C:\\w\\s.exe", "LR", 900),
            pstart(2.0, "child", 10, "C:\\w\\drop.exe", "root", 4321),
            ev(11, 2.5, ProcessGuid="{child}", ProcessId=10, Image="C:\\w\\drop.exe", TargetFilename="C:\\t\\a.bin"),
            pstart(3.0, "bg", 55, "C:\\Windows\\notepad.exe", "explorer", 5)]


def session_for(tmp_path, cfg, events, network=SIMULATED, kind="exe", **opts):
    registry = __import__("conftest").FakeRegistry()
    backend = FakeBackend(events, registry)
    p = plan.LaunchPlan(kind, "C:\\w\\s.exe", '"C:\\w\\s.exe"', "C:\\w", "Start the program")
    s = RunSession(cfg, make_sample(tmp_path, kind), p, RunOptions(network_mode=network, **opts),
                   {"fakenet": "C:\\t\\fakenet.exe", "7zip": "C:\\t\\7z.exe"}, backend=backend)
    s.settle_seconds = 0
    s.poll_seconds = 3600       # tests call poll_once() by hand
    s.watchdog_seconds = 3600
    return s, backend


class TestSession:
    @pytest.fixture(autouse=True)
    def _own_pid(self, monkeypatch):
        monkeypatch.setattr("os.getpid", lambda: 900)

    def test_full_run(self, tmp_path, cfg):
        s, b = session_for(tmp_path, cfg, run_events())
        s.tracker.run_start = at(0)
        s.start()
        assert s.state == "Running" and b.fk is not None
        assert s.poll_once() == 4
        assert [c.origin for c in s.sample_events] == [SAMPLE, SAMPLE, SAMPLE]
        assert len(s.background_events) == 1
        rows = s.tree_rows()
        assert [(r["name"], r["depth"]) for r in rows] == [("s.exe", 0), ("drop.exe", 1)]
        b.alive_pids = {10}
        summary = s.stop(kill=True, reason="Stop pressed")
        assert b.killed == [10] and b.fk.stopped
        assert summary["status"] == "COMPLETE" and any("Procmon was not found" in n for n in summary["monitor_notes"])
        assert summary["root"]["guid"] == "ROOT" and summary["root"]["integrity"] == "Medium"
        assert [i.path for i in b.saved] == ["C:\\t\\a.bin"]
        run = tmp_path / "work" / "run"
        assert json.loads((run / "run.json").read_text())["status"] == "COMPLETE"
        lines = (run / "sysmon_events.jsonl").read_text().splitlines()
        assert len(lines) == 4 and json.loads(lines[0])["origin"] == SAMPLE
        assert "ROOT resumed" in (run / "run_log.txt").read_text()
        assert s.state == "Stopped" and not s.active

    def test_real_internet_starts_no_fakenet(self, tmp_path, cfg):
        s, b = session_for(tmp_path, cfg, run_events(), network=REAL)
        s.start()
        assert b.fk is None and "Real internet mode" in s.log_text()
        s.stop(kill=False, reason="test")

    def test_lost_events_mark_incomplete(self, tmp_path, cfg):
        events = run_events()
        events[2].record_id += 50     # a jump in record IDs
        s, b = session_for(tmp_path, cfg, events)
        s.start()
        s.poll_once()
        summary = s.stop(kill=True, reason="t")
        assert summary["status"] == "INCOMPLETE"
        assert any("event(s) lost" in r for r in summary["incomplete_reasons"])

    def test_sysmon_error_event_marks_incomplete(self, tmp_path, cfg):
        s, b = session_for(tmp_path, cfg, run_events() + [ev(255, 4, ID="DriverCommunication",
                                                             Description="Failed")])
        s.start()
        s.poll_once()
        assert any("error event 255" in r for r in s.stop(kill=True, reason="t")["incomplete_reasons"])

    def test_root_not_found_is_incomplete(self, tmp_path, cfg):
        s, b = session_for(tmp_path, cfg, run_events()[1:])
        s.start()
        s.poll_once()
        b.alive_pids = {4321}
        assert [p.pid for p in s.remaining()] == [4321]   # ROOT still offered for killing via its handle
        summary = s.stop(kill=True, reason="t")
        assert any("ROOT process was not found" in r for r in summary["incomplete_reasons"])

    def test_watchdog_failure_and_read_errors(self, tmp_path, cfg):
        s, b = session_for(tmp_path, cfg, run_events())
        s.start()
        b.reader.fail = True
        for _ in range(3):
            s.poll_once()
        assert s.failure.startswith("Sysmon collection failed")
        assert s.stop(kill=True, reason="monitoring failed")["status"] == "INCOMPLETE"

    def test_fakenet_dies(self, tmp_path, cfg):
        s, b = session_for(tmp_path, cfg, [])
        s.start()
        b.fk.stopped = True
        b.running_services.discard("SysmonDrv")
        s._stop_threads.set()       # run one watchdog round by hand
        s.watchdog_seconds = 0
        s._stop_threads.clear()
        import threading
        t = threading.Thread(target=s._watchdog)
        t.start()
        import time
        time.sleep(0.2)
        s._stop_threads.set()
        t.join(5)
        assert "Sysmon failed" in s.failure or "FakeNet-NG failed" in s.failure

    def test_failed_start_restores_everything(self, tmp_path, cfg, monkeypatch):
        backup = tmp_path / "b.json"
        monkeypatch.setattr(office.documents, "macro_backup_path", lambda c: backup)
        s, b = session_for(tmp_path, cfg, [], kind="docm", enable_macros=True)
        s.plan.doc_app_exe = ""

        def boom(p, elevated):
            raise RuntimeError("CreateProcessWithTokenW failed")
        b.create_suspended = boom
        with pytest.raises(RuntimeError):
            s.start()
        assert s.state == "Failed to start" and b.fk.stopped and not backup.exists()
        key = "Software\\Microsoft\\Office\\16.0\\Word\\Security"
        assert b.registry_obj.get("HKCU", key, "VBAWarnings") == (False, None, None)
        assert (tmp_path / "work" / "run" / "run.json").exists()

    def test_sysmon_not_running_refuses(self, tmp_path, cfg):
        s, b = session_for(tmp_path, cfg, [])
        b.running_services = set()
        with pytest.raises(RuntimeError, match="Sysmon service"):
            s.start()
        assert b.fk is None

    def test_own_tool_processes_are_background(self, tmp_path, cfg):
        from localrun.util import proc
        s, b = session_for(tmp_path, cfg, [])
        s.start()
        proc.notify_started(4444, "powershell.exe")      # LocalRun starts a helper during the run
        b.reader.queue.append(xml_of(pstart(1.0, "root", 4321, "C:\\w\\s.exe", "LR", 900)))
        b.reader.queue.append(xml_of(pstart((s.tracker.own_pending[-1].time - T0).total_seconds(),
                                            "helper", 4444, "C:\\ps.exe", "other", 1)))
        s.poll_once()
        assert s.tracker.procs["HELPER"].origin == OWN
        s.stop(kill=True, reason="t")
        assert s._own_started not in proc._start_hooks


# ------------------------------------------------- Sysmon reader self-test
class MarkerReader:
    """A reader that sees the marker event (or not)."""

    def __init__(self, mode, sees, backend):
        self.mode, self.sees, self.backend = mode, sees, backend
        self.start_record = 100
        self.gaps = RecordGaps(100)

    def read_new(self):
        if self.sees and self.backend.token:
            return [f"<Event><System><EventRecordID>101</EventRecordID></System>"
                    f"<EventData><Data Name='CommandLine'>cmd /c rem {self.backend.token}</Data></EventData></Event>"]
        return []


class TestReaderSelfTest:
    def backend(self, tmp_path, cfg, sees):
        s, b = session_for(tmp_path, cfg, run_events())
        b.token = ""
        b.opened = []

        def open_reader(channel, mode="evtapi"):
            b.opened.append(mode)
            return MarkerReader(mode, sees.get(mode, False), b)

        def marker(token):
            b.token = token
        b.open_reader = open_reader
        b.sysmon_marker = marker
        s.reader_test_seconds = 0
        return s, b

    def test_falls_back_to_wevtutil(self, tmp_path, cfg):
        s, b = self.backend(tmp_path, cfg, {"evtapi": False, "wevtutil": True})
        s.sysmon_service = "Sysmon64"
        s._start_sysmon()
        assert b.opened == ["evtapi", "wevtutil"] and s.reader_mode == "wevtutil"
        assert "self-test FAILED (evtapi)" in s.log_text() and "self-test passed (wevtutil)" in s.log_text()

    def test_first_reader_used_when_it_works(self, tmp_path, cfg):
        s, b = self.backend(tmp_path, cfg, {"evtapi": True})
        s._start_sysmon()
        assert b.opened == ["evtapi"] and s.reader_mode == "evtapi"

    def test_no_reader_works_refuses_to_start(self, tmp_path, cfg):
        s, b = self.backend(tmp_path, cfg, {})
        with pytest.raises(RuntimeError, match="cannot read new Sysmon events"):
            s.start()
        assert s.summary()["status"] == "NOT STARTED" and s.created is None


class TestReaderRobustness:
    @pytest.fixture(autouse=True)
    def _own_pid(self, monkeypatch):
        monkeypatch.setattr("os.getpid", lambda: 900)

    def test_bad_event_does_not_stall(self, tmp_path, cfg):
        events = run_events()
        s, b = session_for(tmp_path, cfg, events)
        s.tracker.run_start = at(0)
        s.start()
        bad = "<Event><System><EventRecordID>%d</EventRecordID></System><broken" % (events[-1].record_id + 1)
        b.reader.queue.append(bad)
        s.poll_once()
        assert s.reader.gaps.last == events[-1].record_id + 1 and s.unreadable == 1
        summary = s.stop(kill=False, reason="t")
        assert any("could not be read" in r for r in summary["incomplete_reasons"])
        assert summary["sysmon"]["events_read"] == 4

    def test_zero_events_and_root_near_miss(self, tmp_path, cfg):
        late = pstart(30.0, "root", 4321, "C:\\w\\s.exe", "LR", 900)   # PID right, time 29 s off
        s, b = session_for(tmp_path, cfg, [late])
        s.tracker.run_start = at(0)
        s.start()
        summary = s.stop(kill=False, reason="t")
        reasons = " ".join(summary["incomplete_reasons"])
        assert "ROOT process was not found" in reasons and "more than 2 s apart" in reasons
        (tmp_path / "x").mkdir()
        s2, b2 = session_for(tmp_path / "x", cfg, [])
        s2.start()
        summary = s2.stop(kill=False, reason="t")
        assert any("No Sysmon events were read" in r for r in summary["incomplete_reasons"])


def test_wevtutil_output_split():
    from localrun.run.sysmon_reader import record_id_of, record_query, split_events
    text = ("<Event xmlns='x'><System><EventRecordID>7</EventRecordID></System></Event>\r\n"
            "<Event xmlns='x'><System><EventRecordID>8</EventRecordID></System><EventData>"
            "<Data Name='a'>multi\nline</Data></EventData></Event>\r\n")
    parts = split_events(text)
    assert [record_id_of(p) for p in parts] == [7, 8]
    assert split_events("") == [] and record_id_of("nothing") == 0
    assert record_query(5) == "*[System[(EventRecordID>5)]]"
