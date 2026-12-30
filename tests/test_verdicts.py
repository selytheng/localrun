"""Verdicts of installers: signed publishers, credential lookups, Windows Installer work, and services and
tasks made through the Windows API. Pure Python: runs anywhere."""

from __future__ import annotations

import datetime as dt
import hashlib
import types

import pytest

from localrun.detection import results as results_mod
from localrun.detection.run_rules import RuleError, RunRules
from localrun.detection.scoring import MALICIOUS, SUSPICIOUS, ScoringConfig
from localrun.monitors import procmon
from localrun.run import publisher
from localrun.run.tracker import (BACKGROUND, INJECTED, LINKED, POSSIBLY, SAMPLE, ProcessTracker, Window,
                                  is_task_scheduler)
from tests.builders import make_lnk
from tests.test_run import at, ev, pstart

MSIEXEC = "C:\\Windows\\System32\\msiexec.exe"
SERVICES = "C:\\Windows\\System32\\services.exe"
SVCHOST = "C:\\Windows\\System32\\svchost.exe"
SETUP = "C:\\w\\setup.exe"
ACME = {"Status": "Valid", "Signer": 'CN="Acme, Inc.", O="Acme, Inc.", C=US'}


def new_tracker(kind="exe") -> ProcessTracker:
    t = ProcessTracker(kind, at(0), own_pid=900)
    t.set_root(4321, at(1))
    return t


def root(cmd=None, image=SETUP):
    return pstart(1, "root", 4321, image, "LR", 900, cmd=cmd or f'"{image}"')


def write(t, guid, pid, image, target):
    return ev(11, t, ProcessGuid="{%s}" % guid, ProcessId=pid, Image=image, TargetFilename=target)


def service_start(t=2.0, guid="svc", pid=30):
    return pstart(t, guid, pid, MSIEXEC, "services", 700, SERVICES, cmd="C:\\Windows\\system32\\msiexec.exe /V")


def end(t, guid, pid, image):
    return ev(5, t, ProcessGuid="{%s}" % guid, ProcessId=pid, Image=image)


def score(tracker, classified, procmon_entries=(), trusted=None):
    side = [c for c in classified if c.is_sample_side]
    data = results_mod.RunData(summary={"status": "COMPLETE"}, tracker=tracker, events=side,
                               procmon=list(procmon_entries), trusted=trusted or {})
    return results_mod.build(data, None, {}, [], ScoringConfig.load(), RunRules.load())


def severities(res) -> dict[str, str]:
    return {d.rule_id: d.severity for d in res.score.detections}


# ------------------------------------------------------------ credential files
LOGIN = "C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"


class TestCredentialFiles:
    @pytest.mark.parametrize("op,result,detail,action", [
        ("ReadFile", "SUCCESS", "Offset: 0, Length: 100", "credential read"),
        ("CreateFile", "SUCCESS", "Desired Access: Generic Read, Disposition: Open, Options: ", "credential read"),
        ("CreateFile", "SUCCESS", "Desired Access: Read Data/List Directory, Read Attributes, Disposition: Open",
         "credential read"),
        ("CreateFile", "SUCCESS", "Desired Access: All Access, Disposition: Open", "credential read"),
        ("CreateFile", "SUCCESS", "", "credential read"),                 # unknown access: scored as before
        ("CreateFile", "SUCCESS", "Desired Access: Read Attributes, Disposition: Open, ShareMode: Read",
         "credential lookup"),
        ("CreateFile", "PATH NOT FOUND", "Desired Access: Generic Read, Disposition: Open", "credential lookup"),
        ("CreateFile", "ACCESS DENIED", "Desired Access: Generic Read, Disposition: Open", "credential lookup"),
        ("QueryOpen", "SUCCESS", "", "credential lookup"),
    ])
    def test_action(self, op, result, detail, action):
        assert procmon.credential_action(op, result, detail) == action

    def entries(self, *rows):
        t = new_tracker()
        c = [t.feed(root())]
        text = '"Time of Day","Process Name","PID","Operation","Path","Result","Detail"\n' + "".join(
            f'"8:00:0{i + 2}.0 AM","setup.exe","4321","{op}","{LOGIN}","{res}",""\n' for i, (op, res) in enumerate(rows))
        found = procmon.parse_csv(text, dt.date(2026, 12, 23), dt.timedelta())
        return t, c, procmon.match_to_processes(found, list(t.procs.values()), at(60))

    def test_failed_lookup_is_low(self):
        res = score(*self.entries(("CreateFile", "PATH NOT FOUND"), ("QueryOpen", "NAME NOT FOUND")))
        assert severities(res) == {"run_credential_lookup": "low"} and res.score.score == 5

    def test_real_read_scores_as_before(self):
        res = score(*self.entries(("CreateFile", "PATH NOT FOUND"), ("ReadFile", "SUCCESS")))
        assert severities(res) == {"run_browser_credentials": "critical"}
        assert res.score.score == 60 and res.score.verdict == MALICIOUS


# ------------------------------------------------------------------ rule file
class TestRuleOptions:
    def load(self, tmp_path, text):
        f = tmp_path / "r.yaml"
        f.write_text(text, encoding="utf-8")
        return RunRules.load(f)

    def test_bad_options(self, tmp_path):
        with pytest.raises(RuleError, match="unless"):
            self.load(tmp_path, "rules:\n  - {id: a, name: A, severity: low, source: sysmon, unless: [nope]}\n")
        with pytest.raises(RuleError, match="signed_severity"):
            self.load(tmp_path, "rules:\n  - {id: a, name: A, severity: low, signed_severity: tiny, source: sysmon}\n")

    def test_not_forms(self, tmp_path):
        from localrun.detection.run_rules import Record
        rules = self.load(tmp_path, "rules:\n"
                                    "  - {id: a, severity: low, source: sysmon, not: {Image: x, User: y}}\n"
                                    "  - {id: b, severity: low, source: sysmon, not: [{Image: x, User: y}]}\n").rules
        one = Record("sysmon", {"Image": "x", "User": "z"}, "Sample")
        both = Record("sysmon", {"Image": "x", "User": "y"}, "Sample")
        assert [r.matches(one) for r in rules] == [False, True]      # either / all of one block
        assert [r.matches(both) for r in rules] == [False, False]


# ------------------------------------------------------------ signed publisher
class Cfg:
    def get(self, *keys, default=None):
        return default

    def timeout(self, name):
        return 60


class TestPublisher:
    def test_publisher_of(self):
        assert publisher.publisher_of(ACME) == ("Acme, Inc.", "Acme, Inc.")
        assert publisher.publisher_of({"Status": "Valid", "Signer": "CN=A, O=B, OU=C"}) == ("A", "B")
        for bad in (None, {}, {"Status": "NotSigned", "Signer": ""}, {"Status": "HashMismatch", "Signer": "CN=A"},
                    {"Status": "Valid", "Signer": "O=no common name"}):
            assert publisher.publisher_of(bad) is None

    def installer(self, tmp_path, svc=True):
        """setup.exe writes helper.exe and app.exe, runs helper.exe and adds a service for app.exe."""
        helper, app, link = tmp_path / "helper.exe", tmp_path / "app.exe", tmp_path / "App.lnk"
        helper.write_bytes(b"MZ helper")
        app.write_bytes(b"MZ app")
        link.write_bytes(make_lnk(str(app)))
        sha = hashlib.sha256(helper.read_bytes()).hexdigest().upper()
        t = new_tracker()
        run = pstart(3, "h", 10, str(helper), "root", 4321)
        run.data["Hashes"] = f"MD5=00,SHA256={sha},IMPHASH=00"
        events = [root(), write(2, "root", 4321, SETUP, str(helper)), write(2, "root", 4321, SETUP, str(app)),
                  write(2, "root", 4321, SETUP, str(link)), run]
        if svc:
            events.append(pstart(4, "sc", 11, "C:\\Windows\\System32\\sc.exe", "h", 10,
                                 cmd=f'sc create AcmeUpdate binPath= "{app}"'))
        return t, [t.feed(e) for e in events], helper, app, link

    def check(self, tmp_path, classified, sample=ACME, sigs=None, **kw):
        trusted, problem = publisher.trusted_files(
            Cfg(), classified, sample, tmp_path / "stage", log_fn=lambda s: None,
            signatures=lambda paths, timeout: {str(p): (sigs or {}).get(p.name, ACME) for p in paths}, **kw)
        assert not (tmp_path / "stage").exists()
        return trusted, problem

    def test_signed_installer_gets_fewer_points(self, tmp_path):
        t, c, helper, app, link = self.installer(tmp_path)
        trusted, _ = self.check(tmp_path, c)
        assert set(trusted) == {str(p).lower() for p in (helper, app, link)}
        res = score(t, c, trusted=trusted)
        # still listed, with fewer points
        assert severities(res) == {"run_dropped_executable": "info", "run_builtin_dropped_and_executed": "low",
                                   "run_persistence_service": "low"}
        assert res.score.score == 10
        assert all("Acme, Inc." in d.reason for d in res.score.detections)

    def test_unsigned_scores_as_before(self, tmp_path):
        t, c, *_ = self.installer(tmp_path)
        for sample in (None, {"Status": "NotSigned", "Signer": ""}):
            trusted, _ = self.check(tmp_path, c, sample=sample)
            assert trusted == {}
        res = score(t, c)
        assert res.score.score == 75 and res.score.verdict == MALICIOUS

    def test_one_foreign_file_keeps_the_points(self, tmp_path):
        t, c, helper, app, link = self.installer(tmp_path)
        other = {"Status": "Valid", "Signer": "CN=Other, O=Other"}
        for sigs in ({"app.exe": {"Status": "NotSigned"}}, {"app.exe": other}):
            trusted, _ = self.check(tmp_path, c, sigs=sigs)
            assert set(trusted) == {str(helper).lower()}      # the shortcut follows its target
            got = severities(score(t, c, trusted=trusted))
            assert got == {"run_dropped_executable": "medium", "run_builtin_dropped_and_executed": "low",
                           "run_persistence_service": "high"}

    def test_replaced_program_is_not_trusted(self, tmp_path):
        """A signed file put in the place of the program that really ran."""
        t, c, helper, app, _ = self.installer(tmp_path)
        helper.write_bytes(b"MZ something else, validly signed")
        trusted, _ = self.check(tmp_path, c)
        assert str(helper).lower() not in trusted and str(app).lower() in trusted

    def test_own_root_certificate_is_not_trusted(self, tmp_path):
        t, c, *_ = self.installer(tmp_path)
        c.append(t.feed(ev(13, 5, ProcessGuid="{root}", ProcessId=4321, Image=SETUP, Details="Binary Data",
                           TargetObject="HKLM\\SOFTWARE\\Microsoft\\SystemCertificates\\ROOT\\Certificates\\AB\\Blob")))
        assert self.check(tmp_path, c) == ({}, "")

    def test_failed_check_scores_as_before(self, tmp_path):
        t, c, *_ = self.installer(tmp_path)

        def boom(paths, timeout):
            raise RuntimeError("PowerShell is broken")
        trusted, problem = publisher.trusted_files(Cfg(), c, ACME, tmp_path / "s", lambda s: None, signatures=boom)
        assert trusted == {} and "PowerShell is broken" in problem

    def test_file_limit_is_reported(self, tmp_path):
        t, c, *_ = self.installer(tmp_path)
        trusted, problem = self.check(tmp_path, c, max_files=1)
        assert len(trusted) == 1 and "only the first 1 of 2" in problem

    def test_deleted_helper_is_read_from_the_archive(self, tmp_path, monkeypatch):
        t, c, helper, app, _ = self.installer(tmp_path)
        data, sha = helper.read_bytes(), hashlib.sha256(helper.read_bytes()).hexdigest()
        helper.unlink()
        c.append(t.feed(ev(23, 6, ProcessGuid="{root}", ProcessId=4321, Image=SETUP, TargetFilename=str(helper),
                           Archived="true", Hashes=f"SHA256={sha.upper()}")))

        def robocopy(src, pattern, dst, timeout):
            assert pattern == f"*{sha}*"
            (dst / f"{sha}.bin").write_bytes(data)
            return [dst / f"{sha}.bin"]
        monkeypatch.setattr(publisher, "_robocopy", robocopy)
        seen = []
        trusted, _ = publisher.trusted_files(Cfg(), c, ACME, tmp_path / "stage", lambda s: None,
                                             signatures=lambda ps, to: seen.extend(ps) or {str(p): ACME for p in ps})
        assert str(helper).lower() in trusted and f"{sha}.exe" in [p.name for p in seen]

    def test_new_service_entry_follows_but_run_key_does_not(self, tmp_path):
        t, c, helper, app, _ = self.installer(tmp_path)
        trusted, _ = self.check(tmp_path, c)
        row = {"Entry": "AcmeUpdate", "Image Path": str(app), "Launch String": f'"{app}" -s'}
        for where, want in (("HKLM\\System\\CurrentControlSet\\Services", "info"),
                            ("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "medium")):
            data = results_mod.RunData(summary={}, tracker=t, events=c, trusted=trusted, autoruns=types.SimpleNamespace(
                added=[dict(row, **{"Entry Location": where})], changed=[], removed=[], to_dict=dict))
            res = results_mod.build(data, None, {}, [], ScoringConfig.load(), RunRules.load())
            assert severities(res)["run_builtin_autorun_added"] == want


# ------------------------------------------------------------ Windows Installer
class TestWindowsInstaller:
    def test_msi_service_work_is_linked(self):
        t = new_tracker("msi")
        c = [t.feed(e) for e in (
            root("msiexec.exe /i C:\\w\\a.msi", MSIEXEC), service_start(),
            write(3, "svc", 30, MSIEXEC, "C:\\Windows\\Installer\\1a2b.msi"),       # the copy Windows keeps
            write(3, "svc", 30, MSIEXEC, "C:\\Program Files\\App\\evil.exe"),
            ev(13, 4, ProcessGuid="{svc}", ProcessId=30, Image=MSIEXEC, Details="evil.exe",
               TargetObject="HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Evil"))]
        assert [x.origin for x in c] == [SAMPLE] + [LINKED] * 4
        assert c[3].label == "Linked via msi: the Windows Installer service, doing the sample's install"
        res = score(t, c)
        assert severities(res) == {"run_dropped_executable": "medium", "run_persistence_run_key": "medium"}
        assert res.score.verdict == SUSPICIOUS and len(res.files) == 2 and len(res.registry) == 1
        evidence = next(d for d in res.score.detections if d.rule_id == "run_dropped_executable").evidence
        assert len(evidence) == 1 and "evil.exe" in evidence[0]

    def test_only_while_it_works_for_the_sample(self):
        t = new_tracker("msi")
        for e in (root("msiexec.exe /i C:\\w\\a.msi", MSIEXEC), service_start(), end(10, "root", 4321, MSIEXEC)):
            t.feed(e)
        assert t.feed(write(12, "svc", 30, MSIEXEC, "C:\\a.exe")).origin == LINKED      # within the grace time
        late = t.feed(write(60, "svc", 30, MSIEXEC, "C:\\b.exe"))
        assert late.origin == BACKGROUND and late.label == ""
        other = pstart(61, "ca", 31, "C:\\x.exe", "svc", 30, MSIEXEC)
        assert new_tracker("exe").feed(other).origin == BACKGROUND
        assert [p.name for p in t.remaining()] == []      # the Windows Installer service is never offered for killing

    def test_exe_that_wraps_an_msi(self):
        t = new_tracker()
        for e in (root(), pstart(2, "m", 20, MSIEXEC, "root", 4321, SETUP, cmd="msiexec /i a.msi /qn"),
                  service_start(3)):
            t.feed(e)
        assert t.feed(write(4, "svc", 30, MSIEXEC, "C:\\Program Files\\App\\a.exe")).origin == LINKED
        ca = t.feed(pstart(5, "ca", 31, "C:\\Windows\\Installer\\MSI1.tmp", "svc", 30, MSIEXEC))
        assert ca.origin == LINKED and ca.label.startswith("Linked via msi: started by the Windows Installer")
        t.feed(end(6, "m", 20, MSIEXEC))
        assert t.feed(pstart(60, "x", 32, "C:\\x.exe", "svc", 30, MSIEXEC)).origin == BACKGROUND

    def test_service_already_running_before_the_run(self):
        t = new_tracker()
        t.feed(root())
        assert t.feed(write(1.5, "svc", 30, MSIEXEC, "C:\\before.exe")).origin == BACKGROUND
        t.feed(pstart(2, "m", 20, MSIEXEC, "root", 4321, SETUP, cmd="msiexec /i a.msi /qn"))
        assert t.feed(write(4, "svc", 30, MSIEXEC, "C:\\Program Files\\App\\a.exe")).origin == LINKED

    def test_msi_through_the_api(self):
        """No msiexec client: linked by timing only if the sample wrote an .msi, else only possibly linked."""
        t = new_tracker()
        t.feed(root())
        t.feed(write(2, "root", 4321, SETUP, "C:\\Users\\a\\AppData\\Local\\Temp\\app.msi"))
        c = t.feed(service_start(3))
        assert c.origin == LINKED and c.label.startswith("Linked via timing") and "app.msi" in c.label
        t.feed(end(9, "root", 4321, SETUP))
        assert t.feed(write(60, "svc", 30, MSIEXEC, "C:\\b.exe")).origin == BACKGROUND
        t2 = new_tracker()
        t2.feed(root())
        assert t2.feed(service_start(3)).origin == POSSIBLY
        assert score(t2, [t2.feed(write(4, "svc", 30, MSIEXEC, "C:\\c.exe"))]).score.score == 0

    def test_without_the_sample_nothing_is_linked(self):
        t = new_tracker()
        assert t.feed(service_start(3)).origin == BACKGROUND
        assert t.feed(write(4, "svc", 30, MSIEXEC, "C:\\c.exe")).origin == BACKGROUND

    def test_service_does_not_inject(self):
        t = new_tracker("msi")
        t.feed(root("msiexec.exe /i C:\\w\\a.msi", MSIEXEC))
        t.feed(service_start())
        t.feed(ev(10, 3, SourceProcessGUID="{svc}", SourceProcessId=30, SourceImage=MSIEXEC, TargetProcessGUID="{e}",
                  TargetProcessId=50, TargetImage="C:\\Windows\\explorer.exe", GrantedAccess="0x1FFFFF"))
        assert not any(p.origin == INJECTED for p in t.procs.values())

    def test_procmon_entries_follow_the_windows(self):
        w = [Window(at(5), at(10))]
        p = types.SimpleNamespace(pid=30, start=at(1), end=None, injected_at=None, guid="SVC", windows=w, origin=LINKED)
        rows = [procmon.ProcmonEntry(at(s), "msiexec.exe", 30, "WriteFile", "write", f"C:\\{s}", "SUCCESS", "")
                for s in (2, 7, 30)]
        assert [e.path for e in procmon.match_to_processes(rows, [p], at(60))] == ["C:\\7"]

    def test_replaced_files_are_not_ransomware(self):
        t = new_tracker("msi")
        c = [t.feed(root("msiexec.exe /i C:\\w\\a.msi", MSIEXEC)), t.feed(service_start())]
        rows = [procmon.ProcmonEntry(at(3), who, 30, "SetRenameInformationFile", "rename", f"C:\\app\\{i}.dll", "SUCCESS",
                                     f"ReplaceIfExists: True, FileName: {to}{i}", "Sample", "SVC")
                for i in range(40) for who, to in (("msiexec.exe", "C:\\Config.Msi\\"),)]
        assert "run_mass_rename" not in severities(score(t, c, rows))
        for r in rows:
            r.detail = "FileName: C:\\app\\x.locked"
        assert severities(score(t, c, rows))["run_mass_rename"] == "critical"


# ------------------------------------------------ services and tasks through the API
class TestApiPersistence:
    X = "C:\\ProgramData\\x.exe"

    def image_path(self, t, command, name="Evil"):
        return ev(13, t, ProcessGuid="{services}", ProcessId=700, Image=SERVICES, EventType="SetValue",
                  TargetObject=f"HKLM\\System\\CurrentControlSet\\Services\\{name}\\ImagePath", Details=command)

    def test_service(self):
        t = new_tracker()
        c = [t.feed(e) for e in (root(), write(2, "root", 4321, SETUP, self.X), self.image_path(3, f'"{self.X}" -k'),
                                 pstart(4, "x", 40, self.X, "services", 700, SERVICES, cmd=f'"{self.X}" -k'))]
        assert c[2].origin == LINKED and "service 'Evil'" in c[2].label
        assert c[3].origin == LINKED and c[3].label == (
            "Linked via service 'Evil' (made through the Windows API; it runs x.exe, written by setup.exe PID 4321)")
        assert t.procs["SERVICES"].origin == BACKGROUND
        got = severities(score(t, c))
        assert got["run_persistence_service"] == "high" and got["run_builtin_dropped_and_executed"] == "high"

    def test_service_of_someone_else(self):
        t = new_tracker()
        t.feed(root())
        assert t.feed(self.image_path(3, "C:\\other.exe")).origin == BACKGROUND
        assert t.feed(pstart(4, "x", 40, "C:\\other.exe", "services", 700, SERVICES)).origin == BACKGROUND
        t.feed(write(5, "root", 4321, SETUP, "C:\\a\\x"))
        assert t.feed(self.image_path(6, "C:\\a\\xyz.exe")).origin == BACKGROUND      # not the same file

    def test_service_that_loads_a_written_dll(self):
        t = new_tracker()
        t.feed(root())
        t.feed(write(2, "root", 4321, SETUP, "C:\\ProgramData\\p.dll"))
        cmd = "C:\\Windows\\System32\\rundll32.exe C:\\ProgramData\\p.dll,Start"
        t.feed(self.image_path(3, cmd, "Dll"))
        run = "C:\\Windows\\System32\\rundll32.exe"
        assert "service 'Dll'" in t.feed(pstart(4, "r", 41, run, "services", 700, SERVICES, cmd=cmd)).label
        assert t.feed(pstart(5, "r2", 42, run, "services", 700, SERVICES, cmd="rundll32 other.dll,X")).origin == BACKGROUND

    def test_the_sample_file_itself(self):
        t = new_tracker()
        t.sample_path = SETUP.lower()
        t.feed(root())
        assert t.feed(self.image_path(3, SETUP)).origin == LINKED
        assert "it is the sample file" in t.feed(pstart(4, "x", 40, SETUP, "services", 700, SERVICES)).label

    def test_task(self):
        t = new_tracker()
        t.feed(root())
        t.feed(write(2, "root", 4321, SETUP, self.X))

        def start(guid, pid, image, scheduler):
            e = pstart(4, guid, pid, image, "sch", 800, SVCHOST)
            e.data["ParentCommandLine"] = scheduler
            return t.feed(e)
        c = start("x", 40, self.X, "C:\\Windows\\system32\\svchost.exe -k netsvcs -p -s Schedule")
        assert c.origin == LINKED and c.label.startswith("Linked via scheduled task (made through the Windows API")
        assert start("y", 41, "C:\\other.exe", "svchost.exe -k netsvcs -p -s Schedule").origin == BACKGROUND
        assert start("z", 42, self.X, "svchost.exe -k LocalService -p").origin == BACKGROUND

    def test_task_scheduler_command_lines(self):
        assert is_task_scheduler(SVCHOST, "svchost.exe -k netsvcs -p -s Schedule")
        assert is_task_scheduler(SVCHOST, "svchost.exe -k netsvcs -p")            # small VM: shared svchost
        assert not is_task_scheduler(SVCHOST, "svchost.exe -k netsvcs -p -s BITS")
        assert not is_task_scheduler("C:\\x.exe", "x -s Schedule")
