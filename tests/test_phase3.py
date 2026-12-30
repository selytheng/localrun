"""Phase 3 and 4: monitor parsers, run rules, final scoring, results, report.
Pure Python: runs anywhere."""

from __future__ import annotations

import datetime as dt
import json
import types

import pytest

from localrun.detection import results as results_mod
from localrun.detection.run_rules import Record, RuleError, RunFacts, RunRules, evaluate
from localrun.detection.scoring import (INCONCLUSIVE, MALICIOUS, NO_THREATS, ORIGIN_BACKGROUND,
                                        ORIGIN_POSSIBLY_LINKED, ORIGIN_SAMPLE, ScoringConfig)
from localrun.monitors import autoruns, fakenet_log, memscan, procmon, scriptblock, sysmon_export, tshark
from localrun.report import builder, html as rhtml
from localrun.run.tracker import SAMPLE
from tests.test_run import at, ev, pstart, session_for


# ----------------------------------------------------------------- autoruns
AUTORUNS_CSV = ("\ufeffTime,Entry Location,Entry,Enabled,Category,Profile,Description,Signer,Company,Image Path,"
                "Version,Launch String,MD5,SHA-1,PESHA-1,PESHA-256,SHA-256,IMP\n"
                "1/1/2026,HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run,OneDrive,enabled,Logon,admin,,,,"
                "c:\\onedrive.exe,1,\"c:\\onedrive.exe\" /background,a,b,c,d,e,f\n"
                "1/1/2026,HKLM\\System\\CurrentControlSet\\Services,Foo,enabled,Services,System-wide,,,,"
                "c:\\foo.sys,1,foo,a,b,c,d,e1,f\n")


class TestAutoruns:
    def test_parse_and_diff(self):
        before = autoruns.parse_csv(AUTORUNS_CSV)
        assert [r["Entry"] for r in before] == ["OneDrive", "Foo"]
        after_text = AUTORUNS_CSV.replace(",e1,", ",e2,") + (
            "1/1/2026,HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run,evil,enabled,Logon,admin,,,,"
            "c:\\users\\admin\\appdata\\evil.exe,,c:\\users\\admin\\appdata\\evil.exe,a,b,c,d,e,f\n")
        after = autoruns.parse_csv(after_text.replace("OneDrive", "OneDrive2"))
        d = autoruns.diff(before, after)
        assert {r["Entry"] for r in d.added} == {"evil", "OneDrive2"}
        assert [r["Entry"] for r in d.removed] == ["OneDrive"]
        assert [c["after"]["Entry"] for c in d.changed] == ["Foo"]
        assert "evil.exe" in autoruns.describe(d.added[-1])

    def test_no_csv(self):
        assert autoruns.parse_csv("") == [] and autoruns.parse_csv("Sysinternals banner only") == []


# ------------------------------------------------------------------ memscan
class TestMemscan:
    def test_pesieve_json(self):
        out = ('PE-sieve v.0.3\n{\n "pid" : 10,\n "scanned" : {\n  "total" : 30,\n  "skipped" : 0,\n'
               '  "modified" : {\n   "total" : 2,\n   "patched" : 1,\n   "implanted_shc" : 1,\n   "replaced" : 0\n'
               '  }\n }\n}\n')
        f = memscan.parse_pesieve(out, 10, "a.exe")
        assert f.suspicious == 2 and f.kinds == {"patched": 1, "implanted_shc": 1}
        assert "a.exe (PID 10): 2 suspicious" in f.summary

    def test_pesieve_text_and_garbage(self):
        assert memscan.parse_pesieve("Total suspicious:   0", 1, "x").suspicious == 0
        assert memscan.parse_pesieve("Could not open process", 1, "x") is None

    def test_hollows(self):
        out = 'banner\n{"scan_time_ms": 5, "scanned_count": 100, "suspicious_count": 1,' \
              ' "suspicious": [{"pid": 4444, "name": "svchost.exe", "replaced": 1, "patched": 0}]}'
        found = memscan.parse_hollows(out)
        assert [(f.pid, f.name, f.suspicious) for f in found] == [(4444, "svchost.exe", 1)]
        assert memscan.parse_hollows('{"suspicious": []}') == []
        assert memscan.parse_hollows("no json") is None


# -------------------------------------------------------------- scriptblock
def sb_xml(pid, when, text, block="b1", n=1, total=1):
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4104</EventID>"
            f"<TimeCreated SystemTime='{when}'/><Execution ProcessID='{pid}' ThreadID='1'/></System><EventData>"
            f"<Data Name='MessageNumber'>{n}</Data><Data Name='MessageTotal'>{total}</Data>"
            f"<Data Name='ScriptBlockText'>{text}</Data><Data Name='ScriptBlockId'>{block}</Data>"
            f"<Data Name='Path'></Data></EventData></Event>")


class TestScriptBlock:
    def test_parse_join_link(self):
        a = scriptblock.parse_4104(sb_xml(10, "2026-12-23T08:00:05.0Z", "IEX (New-Object Net.", n=1, total=2), "c")
        b = scriptblock.parse_4104(sb_xml(10, "2026-12-23T08:00:05.1Z", "WebClient)", n=2, total=2), "c")
        other = scriptblock.parse_4104(sb_xml(99, "2026-12-23T08:00:05.0Z", "Get-Date", block="b2"), "c")
        joined = scriptblock.join_parts([b, a, other])
        assert [x.text for x in joined] == ["IEX (New-Object Net.WebClient)", "Get-Date"]
        proc = types.SimpleNamespace(pid=10, start=at(1), end=None, injected_at=None, name="powershell.exe",
                                     guid="G1")
        kept = scriptblock.link(joined, [proc], at(60))
        assert len(kept) == 1 and kept[0].origin == "Sample" and kept[0].process_guid == "G1"

    def test_not_4104(self):
        assert scriptblock.parse_4104(sb_xml(1, "2026-12-23T08:00:05Z", "x").replace(">4104<", ">4103<"), "c") is None


# -------------------------------------------------------------- fakenet log
FAKENET_LOG = """12/23/26 08:00:05 AM [           DNS Server] Received A request for domain 'evil.example' from s.exe (4321).
12/23/26 08:00:05 AM [           DNS Server] Received A request for domain 'evil.example' from s.exe (4321).
12/23/26 08:00:06 AM [           DNS Server] Received A request for domain 'ctldl.windowsupdate.com'.
12/23/26 08:00:07 AM [             HTTPListener80]   GET /gate.php?id=1 HTTP/1.1
12/23/26 08:00:07 AM [             HTTPListener80]   Host: evil.example
12/23/26 08:00:07 AM [             HTTPListener80]   User-Agent: Mozilla/4.0
"""


class TestFakeNetLog:
    def test_parse(self):
        r = fakenet_log.parse(FAKENET_LOG)
        assert [(d["domain"], d["pid"]) for d in r.dns] == [("evil.example", 4321), ("ctldl.windowsupdate.com", 0)]
        assert r.http[0]["method"] == "GET" and r.http[0]["host"] == "evil.example"
        assert r.http[0]["user_agent"] == "Mozilla/4.0"
        assert fakenet_log.url_of(r.http[0]) == "http://evil.example/gate.php?id=1"


# ------------------------------------------------------------------ procmon
PROCMON_CSV = ('"Time of Day","Process Name","PID","Operation","Path","Result","Detail"\n'
               '"9:00:05.1234567 AM","s.exe","4321","WriteFile","C:\\Users\\a\\doc.txt","SUCCESS","Offset: 0"\n'
               '"9:00:06.0000000 AM","s.exe","4321","ReadFile","C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data'
               '\\Default\\Login Data","SUCCESS",""\n'
               '"9:00:06.5000000 AM","s.exe","4321","ReadFile","C:\\Windows\\win.ini","SUCCESS",""\n'
               '"9:00:07.0000000 AM","s.exe","4321","SetRenameInformationFile","C:\\Users\\a\\doc.txt","SUCCESS",'
               '"ReplaceIfExists: False, FileName: C:\\Users\\a\\doc.txt.locked"\n'
               '"9:00:08.0000000 AM","other.exe","5","WriteFile","C:\\x","SUCCESS",""\n')


class TestProcmon:
    def test_time(self):
        day = dt.date(2026, 12, 23)
        off = dt.timedelta(hours=1)
        assert procmon.parse_time_of_day("9:00:05.1234567 AM", day, off) == dt.datetime(2026, 12, 23, 8, 0, 5, 123456)
        assert procmon.parse_time_of_day("12:00:00 AM", day, dt.timedelta()) == dt.datetime(2026, 12, 23, 0, 0)
        assert procmon.parse_time_of_day("21:15:00.5", day, dt.timedelta()).hour == 21
        assert procmon.parse_time_of_day("bad", day, off) is None

    def test_parse_and_match(self):
        entries = procmon.parse_csv(PROCMON_CSV, dt.date(2026, 12, 23), dt.timedelta(hours=1))
        assert [e.action for e in entries] == ["write", "credential read", "rename", "write"]
        p = types.SimpleNamespace(pid=4321, start=at(1), end=None, injected_at=None, guid="ROOT")
        kept = procmon.match_to_processes(entries, [p], at(60))
        assert len(kept) == 3 and all(e.origin == "Sample" and e.process_guid == "ROOT" for e in kept)
        late = types.SimpleNamespace(pid=4321, start=at(30), end=None, injected_at=None, guid="X")
        assert procmon.match_to_processes(entries, [late], at(60)) == []


# ------------------------------------------------------------------- tshark
class TestTshark:
    def test_interfaces(self):
        out = ("1. \\Device\\NPF_{ABC} (Ethernet0)\n2. \\Device\\NPF_Loopback (Adapter for loopback traffic "
               "capture)\n3. etwdump (Event Tracing for Windows (ETW) reader)\n")
        devs = tshark.parse_interfaces(out)
        assert [d for d, _ in devs] == ["\\Device\\NPF_{ABC}", "\\Device\\NPF_Loopback"]

    def test_fields(self):
        cols = {f: "" for f in tshark.FIELDS}

        def line(**kw):
            row = dict(cols, **kw)
            return "\t".join(row[f] for f in tshark.FIELDS)
        text = "\n".join([
            line(**{"ip.src": "10.0.0.5", "ip.dst": "10.0.0.1", "udp.dstport": "53", "dns.qry.name": "evil.example",
                    "dns.flags.response": "False", "frame.protocols": "eth:ethertype:ip:udp:dns"}),
            line(**{"ip.src": "10.0.0.5", "ip.dst": "203.0.113.9", "tcp.dstport": "80", "http.host": "evil.example",
                    "http.request.method": "POST", "http.request.uri": "/g",
                    "frame.protocols": "eth:ethertype:ip:tcp:http"}),
            line(**{"ip.src": "10.0.0.5", "ip.dst": "203.0.113.9", "tcp.dstport": "443",
                    "tls.handshake.extensions_server_name": "cdn.example",
                    "frame.protocols": "eth:ethertype:ip:tcp:tls"})])
        s = tshark.parse_fields(text)
        assert s.dns[0]["domain"] == "evil.example"
        assert s.http[0]["method"] == "POST" and s.tls[0]["server_name"] == "cdn.example"
        assert ("TCP", "203.0.113.9", "80", "HTTP") in [(f["protocol"], f["dst"], f["port"], f["app_protocol"])
                                                       for f in s.flows]
        assert tshark.app_protocol("eth:ethertype:ip:tcp") == "TCP" and tshark.app_protocol("") == ""


def test_sysmon_export_query():
    assert sysmon_export.export_query(10, 20) == "*[System[(EventRecordID>10) and (EventRecordID<=20)]]"


# ---------------------------------------------------------------- run rules
@pytest.fixture(scope="module")
def rules():
    return RunRules.load()


def rec(event_id, origin=ORIGIN_SAMPLE, source="sysmon", **fields):
    return Record(source, {k: str(v) for k, v in fields.items()}, origin, "s.exe (4321)", "2026-12-23 08:00:05.000",
                  f"event {event_id}", "", [f"k:{event_id}"], event_id)


class TestRunRules:
    def test_shipped_file_loads(self, rules):
        ids = [r.id for r in rules.rules]
        assert len(ids) == len(set(ids)) > 30
        assert set(rules.builtin) >= {"dropped_and_executed", "memory_modified", "possibly_linked"}

    def ids(self, rules, records, facts=None):
        return {h.detection.rule_id for h in evaluate(rules, records, facts)}

    def test_typical_detections(self, rules):
        got = self.ids(rules, [
            rec(13, TargetObject="HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\evil", Details="c:\\e.exe"),
            rec(10, TargetImage="C:\\Windows\\system32\\lsass.exe", GrantedAccess="0x1010"),
            rec(1, Image="C:\\Windows\\System32\\vssadmin.exe", CommandLine="vssadmin delete shadows /all /quiet"),
            rec(1, Image="C:\\p\\powershell.exe", CommandLine="powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA",
                ParentImage="C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"),
            rec(11, TargetFilename="C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.lnk"),
            rec(0, source="scriptblock", ScriptBlockText="[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')"),
        ])
        assert {"run_persistence_run_key", "run_lsass_access", "run_inhibit_recovery", "run_encoded_powershell",
                "run_office_child", "run_persistence_startup_folder", "run_ps_amsi_bypass",
                "run_dropped_executable"} <= got

    def test_where_any_needs_event(self, rules):
        assert "run_persistence_service" in self.ids(rules, [
            rec(1, Image="C:\\Windows\\System32\\sc.exe", CommandLine="sc.exe create evil binPath= c:\\e.exe")])
        assert "run_persistence_service" not in self.ids(rules, [
            rec(1, Image="C:\\Windows\\System32\\sc.exe", CommandLine="sc.exe query")])

    def test_background_ignored_and_possibly_no_sample_origin(self, rules):
        lsass = dict(TargetImage="C:\\Windows\\system32\\lsass.exe", GrantedAccess="0x1010")
        assert self.ids(rules, [rec(10, ORIGIN_BACKGROUND, **lsass)]) == set()
        hits = evaluate(rules, [rec(10, ORIGIN_POSSIBLY_LINKED, **lsass)])
        assert hits[0].detection.origin == ORIGIN_POSSIBLY_LINKED

    def test_min_count_and_not(self, rules):
        few = [rec(0, source="procmon", Action="rename", Path=f"C:\\d\\{i}.txt") for i in range(29)]
        assert "run_mass_rename" not in self.ids(rules, few)
        many = few + [rec(0, source="procmon", Action="rename", Path="C:\\d\\x.txt")]
        assert "run_mass_rename" in self.ids(rules, many)
        temp = [rec(0, source="procmon", Action="rename", Path=f"C:\\Users\\a\\AppData\\Local\\Temp\\{i}")
                for i in range(40)]
        assert "run_mass_rename" not in self.ids(rules, temp)
        assert "run_ads" not in self.ids(rules, [rec(15, TargetFilename="C:\\d\\a.exe:Zone.Identifier")])

    def test_builtins(self, rules):
        recs = [rec(11, TargetFilename="C:\\t\\drop.exe"), rec(1, Image="C:\\T\\DROP.EXE", CommandLine="drop")]
        facts = RunFacts(injected=[{"process": "explorer.exe", "reason": "event 8", "guid": "G"}],
                         possibly=[{"process": "x.exe", "reason": "WmiPrvSE", "guid": "P"}],
                         memory=[{"summary": "bg", "origin": ORIGIN_BACKGROUND, "guid": "", "process": "svchost"}],
                         autoruns_added=[{"summary": "Run\\x", "origin": ORIGIN_BACKGROUND, "reason": "r",
                                          "key": "autorun:x"}])
        hits = {h.detection.rule_id: h.detection for h in evaluate(rules, recs, facts)}
        assert hits["run_builtin_dropped_and_executed"].origin == ORIGIN_SAMPLE
        assert hits["run_builtin_injected_process"].severity == "high"
        assert hits["run_builtin_memory_modified_background"].origin == ORIGIN_BACKGROUND
        assert hits["run_builtin_autorun_added"].origin == ORIGIN_BACKGROUND
        assert hits["run_builtin_possibly_linked"].origin == ORIGIN_POSSIBLY_LINKED

    def test_bad_rules(self, tmp_path):
        f = tmp_path / "r.yaml"
        f.write_text("rules:\n  - {id: a, name: A, severity: huge, source: sysmon}\n")
        with pytest.raises(RuleError):
            RunRules.load(f)
        f.write_text("rules:\n  - {id: a, name: A, severity: low, source: sysmon, where: {Image: '(('}}\n")
        with pytest.raises(RuleError):
            RunRules.load(f)


# ---------------------------------------------------- results and the report
def fake_static(verdict="No threats found", score=0, reasons=(), strong=()):
    sc = types.SimpleNamespace(verdict=verdict, score=score, inconclusive_reasons=list(reasons))
    ev_ = types.SimpleNamespace(strong=list(strong), to_dict=lambda: {"status": "No evasion indicators found"})
    iocs = types.SimpleNamespace(urls=["http://static.example/a"], domains=["static.example"], ips=[])
    return types.SimpleNamespace(detections=[], score=sc, evasion=ev_, iocs=iocs)


def malicious_events():
    return [pstart(1.0, "root", 4321, "C:\\w\\s.exe", "LR", 900),
            pstart(2.0, "ps", 11, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "root", 4321,
                   cmd='powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA <script>alert(1)</script>'),
            ev(13, 3.0, ProcessGuid="{ps}", ProcessId=11, Image="C:\\p\\powershell.exe", EventType="SetValue",
               TargetObject="HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\=evil",
               Details="C:\\Users\\a\\e.exe"),
            ev(10, 3.5, SourceProcessGUID="{ps}", SourceProcessId=11, SourceImage="C:\\p\\powershell.exe",
               TargetProcessGUID="{lsass}", TargetProcessId=700, TargetImage="C:\\Windows\\system32\\lsass.exe",
               GrantedAccess="0x1010"),
            ev(22, 4.0, ProcessGuid="{ps}", ProcessId=11, Image="C:\\p\\powershell.exe", QueryName="evil.example",
               QueryResults="::ffff:192.0.2.1;"),
            ev(3, 4.5, ProcessGuid="{ps}", ProcessId=11, Image="C:\\p\\powershell.exe", Protocol="tcp",
               Initiated="true", DestinationIp="8.8.4.4", DestinationHostname="-", DestinationPort="4444"),
            ev(11, 5.0, ProcessGuid="{ps}", ProcessId=11, Image="C:\\p\\powershell.exe",
               TargetFilename="C:\\Users\\a\\e.exe")]


class TestResults:
    @pytest.fixture(autouse=True)
    def _own_pid(self, monkeypatch):
        monkeypatch.setattr("os.getpid", lambda: 900)

    def finished(self, tmp_path, cfg, events, **kw):
        s, b = session_for(tmp_path, cfg, events, **kw)
        s.tracker.run_start = at(0)
        s.start()
        s.poll_once()
        s.stop(kill=True, reason="test")
        return s, b

    def test_malicious_run_and_report(self, tmp_path, cfg, rules):
        s, b = self.finished(tmp_path, cfg, malicious_events())
        assert b.exported is not None and (s.run_dir / "sysmon.evtx").exists()
        data = __import__("localrun.report.final", fromlist=["run_data"]).run_data(s)
        scoring = ScoringConfig.load()
        res = results_mod.build(data, fake_static(), {"sha256": "ab" * 32, "md5": "cd" * 16}, [], scoring, rules)
        assert res.score.verdict == MALICIOUS and res.score.score >= 60
        ids = {d.rule_id for d in res.score.detections}
        assert {"run_lsass_access", "run_persistence_run_key", "run_encoded_powershell"} <= ids
        # per-item highest severity
        ps = next(p for p in res.processes if p["pid"] == 11)
        assert ps["severity"] == "critical"
        assert next(r for r in res.registry)["severity"] == "medium"
        assert any(n["domain"] == "evil.example" and n["traffic"].startswith("Simulated") for n in res.network)
        types_ = {(i["type"], i["value"]) for i in res.iocs}
        assert ("ip", "8.8.4.4") in types_ and ("domain", "evil.example") in types_
        assert ("sha256", "ab" * 32) in types_ and ("domain", "static.example") in types_
        assert all(i["severity"] and i["reason"] for i in res.iocs)

        out = tmp_path / "report"
        meta = {"file_name": "<img src=x onerror=alert(1)>.exe", "sha256": "ab" * 32, "type": "exe",
                "network_mode": "Simulated"}
        folder = builder.write_report(cfg, res, scoring, meta, s.run_dir, None,
                                      "<html><body><p>static</p></body></html>", folder=out)
        page = (folder / "report.html").read_text(encoding="utf-8")
        assert "Content-Security-Policy" in page and "script-src 'none'" in page
        assert "<script" not in page.lower() and "<img" not in page.lower()
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
        assert MALICIOUS in page and "lsass" in page.lower()
        doc = json.loads((folder / "report.json").read_text(encoding="utf-8"))
        assert doc["verdict"] == MALICIOUS and doc["scoring"]["detections"][0]["severity"]
        assert "logs\\sysmon.evtx" in doc["files"] and "logs\\run_log.txt" in doc["files"]
        csv_text = (folder / "iocs.csv").read_text(encoding="utf-8-sig")
        assert csv_text.startswith("type,value,severity,reason")
        assert not any(line.split(",")[1].startswith("=") for line in csv_text.splitlines()[1:] if "," in line)

    def test_clean_complete_run_is_no_threats(self, tmp_path, cfg, rules):
        s, b = self.finished(tmp_path, cfg, [pstart(1.0, "root", 4321, "C:\\w\\s.exe", "LR", 900)])
        data = __import__("localrun.report.final", fromlist=["run_data"]).run_data(s)
        res = results_mod.build(data, fake_static(), {}, [], ScoringConfig.load(), rules)
        assert res.score.verdict == NO_THREATS and res.score.score == 0

    def test_incomplete_run_never_no_threats(self, tmp_path, cfg, rules):
        evs = [pstart(1.0, "root", 4321, "C:\\w\\s.exe", "LR", 900), ev(255, 2.0, ID="DriverCommunication",
                                                                          Description="lost")]
        s, b = self.finished(tmp_path, cfg, evs)
        data = __import__("localrun.report.final", fromlist=["run_data"]).run_data(s)
        res = results_mod.build(data, fake_static(), {}, [], ScoringConfig.load(), rules)
        assert res.score.verdict == INCONCLUSIVE
        assert any("INCOMPLETE" in r for r in res.score.inconclusive_reasons)

    def test_static_failure_and_missing_static(self, tmp_path, cfg, rules):
        s, b = self.finished(tmp_path, cfg, [pstart(1.0, "root", 4321, "C:\\w\\s.exe", "LR", 900)])
        data = __import__("localrun.report.final", fromlist=["run_data"]).run_data(s)
        res = results_mod.build(data, fake_static(reasons=["Static tool failed: capa"]), {}, ["capa"],
                                ScoringConfig.load(), rules)
        assert res.score.verdict == INCONCLUSIVE
        res = results_mod.build(data, None, {}, [], ScoringConfig.load(), rules)
        assert res.score.verdict == INCONCLUSIVE

    def test_monitors_run_in_order(self, tmp_path, cfg, monkeypatch):
        # The Procmon times below are 9:00 AM at UTC+1: pin the clock and the time zone, so the
        # result does not depend on when and where the tests run.
        monkeypatch.setattr("localrun.run.session.utcnow", lambda: at(600))
        monkeypatch.setattr(procmon, "local_utc_offset", lambda: dt.timedelta(hours=1))
        order = []

        class Mon:
            def __init__(self, name):
                self.name = name
                self.csv = tmp_path / "pm.csv"
                self.popen = None

            def start(self, log):
                order.append(f"start {self.name}")

            def stop(self, log):
                order.append(f"stop {self.name}")

            def alive(self):
                return True

            def export_csv(self, log):
                self.csv.write_text(PROCMON_CSV, encoding="utf-8")
                return True

            def summarize(self):
                order.append("summarize")
                return tshark.CaptureSummary()

            def snapshot(self, name, log):
                order.append(f"autoruns {name}")
                return autoruns.parse_csv(AUTORUNS_CSV)

        class Mem:
            pesieve, hollows, errors = "pe-sieve.exe", "hh.exe", []

            def scan_pid(self, pid, name):
                order.append(f"pesieve {pid}")
                return memscan.MemFinding("PE-sieve", pid, name, 1, {"implanted_shc": 1})

            def hollows_hunter(self):
                order.append("hollows")
                return [memscan.MemFinding("HollowsHunter", 4444, "svchost.exe", 1)]

        s, b = session_for(tmp_path, cfg, [pstart(1.0, "root", 4321, "C:\\w\\s.exe", "LR", 900)])
        s.tools.update({"procmon": "p.exe", "tshark": "t.exe", "autorunsc": "a.exe", "pesieve": "pe.exe",
                        "hollowshunter": "hh.exe"})
        b.procmon = lambda exe, d, c: Mon("procmon")
        b.tshark = lambda exe, d, c: Mon("tshark")
        b.autorunsc = lambda exe, d, c: Mon("autoruns")
        b.memscanner = lambda p, h, d, c: Mem()
        orig = b.start_fakenet

        def fk(*a):
            order.append("start fakenet")
            return orig(*a)
        b.start_fakenet = fk
        s.tracker.run_start = at(0)
        s.start()
        assert order == ["autoruns before", "start procmon", "start fakenet", "start tshark"]
        s.poll_once()
        b.alive_pids = {4321}
        orig_term = b.terminate

        def term(pid, start):
            order.append(f"kill {pid}")
            return orig_term(pid, start)
        b.terminate = term
        summary = s.stop(kill=True, reason="t")
        i = order.index
        assert i("pesieve 4321") < i("hollows") < i("kill 4321") < i("stop procmon") < i("autoruns after")
        assert {f["tool"] for f in summary["memory_findings"]} == {"PE-sieve", "HollowsHunter"}
        hh = next(f for f in summary["memory_findings"] if f["tool"] == "HollowsHunter")
        assert hh["origin"] == "Background"
        assert len(s.procmon_entries) == 3     # PID 4321 inside the ROOT's lifetime
        assert summary["monitors_used"][:2] == ["Autorunsc", "Procmon"]


class TestReportHelpers:
    def test_csv_cell(self):
        assert builder.csv_cell("=cmd|' /C calc'!A0") == "'=cmd|' /C calc'!A0"
        assert builder.csv_cell("@SUM(1)") == "'@SUM(1)" and builder.csv_cell("ok") == "ok"
        assert builder.csv_cell(None) == ""

    def test_folder_name(self, cfg, tmp_path, monkeypatch):
        monkeypatch.setattr("localrun.paths.resolve_app_path", lambda v: tmp_path)
        f = builder.report_folder(cfg, "evil <name>?.exe", dt.datetime(2026, 12, 23, 9, 5, 7))
        assert f.parent == tmp_path and f.name.startswith("20261223090507-")
        assert all(c not in f.name for c in '<>?: ')

    def test_escape(self):
        assert rhtml.e("<b onclick='x'>") == "&lt;b onclick=&#x27;x&#x27;&gt;"
        assert rhtml.table(["a"], [["<script>"]]).count("<script>") == 0


def test_scoring_origin():
    assert results_mod.scoring_origin(SAMPLE) == ORIGIN_SAMPLE
    assert results_mod.scoring_origin("Background") == ORIGIN_BACKGROUND

