"""Process Monitor: raw PML during the run, CSV export after Stop.

Only file writes, renames, deletes, and accesses to browser password and other
credential files are kept, matched to Sample processes by PID and time. An
access is a "credential read" when the file was read or opened for reading,
and a "credential lookup" when nothing was read (the file does not exist, the
open failed, or only its attributes were queried).
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import re
import time
from dataclasses import dataclass
from pathlib import Path

from localrun.util import proc

WRITE_OPS = {"WriteFile": "write", "SetRenameInformationFile": "rename", "SetRenameInformationEx": "rename",
             "SetDispositionInformationFile": "delete", "SetDispositionInformationEx": "delete"}
READ_OPS = {"ReadFile", "CreateFile", "QueryOpen"}
CREDENTIAL_READ, CREDENTIAL_LOOKUP = "credential read", "credential lookup"
# CreateFile detail: "Desired Access: Generic Read, Disposition: Open, Options: ..."
_DESIRED_ACCESS = re.compile(r"(?i)desired access:\s*(.*?)(?:,\s*disposition:|$)")
_READ_ACCESS = re.compile(r"(?i)generic (read|all)|read data|all access|maximum allowed")

DEFAULT_CREDENTIAL_PATTERNS = [
    r"\\Google\\Chrome\\User Data\\.*\\(Login Data|Cookies|Web Data|Local State)$",
    r"\\Microsoft\\Edge\\User Data\\.*\\(Login Data|Cookies|Web Data|Local State)$",
    r"\\BraveSoftware\\.*\\(Login Data|Cookies|Local State)$",
    r"\\Mozilla\\Firefox\\Profiles\\.*\\(logins\.json|key[34]\.db|cookies\.sqlite|signons\.sqlite)$",
    r"\\Opera Software\\.*\\(Login Data|Cookies)$",
    r"\\Microsoft\\(Credentials|Vault|Protect)\\",
    r"\\AppData\\Roaming\\.*\\wallet\.dat$",
    r"\\FileZilla\\(recentservers|sitemanager)\.xml$",
    r"\\Thunderbird\\Profiles\\.*\\(logins\.json|key[34]\.db)$",
    r"\\System32\\config\\(SAM|SECURITY|SYSTEM)$",
]


@dataclass
class ProcmonEntry:
    time: dt.datetime | None       # naive UTC
    process: str
    pid: int
    operation: str
    action: str                    # write / rename / delete / credential read / credential lookup
    path: str
    result: str
    detail: str
    origin: str = ""
    process_guid: str = ""

    def to_dict(self) -> dict:
        from localrun.run.events import format_time
        return {"time": format_time(self.time), "process": self.process, "pid": self.pid,
                "operation": self.operation, "action": self.action, "path": self.path, "result": self.result,
                "detail": self.detail, "origin": self.origin}


def parse_time_of_day(text: str, day: dt.date, utc_offset: dt.timedelta) -> dt.datetime | None:
    """Procmon 'Time of Day': '4:24:38.1234567 PM' or '16:24:38.1234567' (local) -> naive UTC."""
    t = (text or "").strip()
    m = re.match(r"^(\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d+))?\s*([AaPp][Mm])?$", t)
    if not m:
        return None
    h, mi, se = int(m.group(1)), int(m.group(2)), int(m.group(3))
    frac = int((m.group(4) or "0")[:6].ljust(6, "0"))
    ampm = (m.group(5) or "").upper()
    if ampm == "PM" and h < 12:
        h += 12
    if ampm == "AM" and h == 12:
        h = 0
    if h > 23:
        return None
    local = dt.datetime.combine(day, dt.time(h, mi, se, frac))
    return local - utc_offset


def credential_action(op: str, result: str, detail: str) -> str:
    """Was the credential file read, or only looked for?"""
    if (result or "SUCCESS").strip().upper() != "SUCCESS" or op == "QueryOpen":
        return CREDENTIAL_LOOKUP
    if op == "CreateFile":
        m = _DESIRED_ACCESS.search(detail or "")
        if m and not _READ_ACCESS.search(m.group(1)):
            return CREDENTIAL_LOOKUP      # opened for its attributes only
    return CREDENTIAL_READ


def parse_csv(text: str, day: dt.date, utc_offset: dt.timedelta, credential_patterns: list[str] | None = None,
              run_start: dt.datetime | None = None) -> list[ProcmonEntry]:
    pats = [re.compile(p, re.I) for p in (credential_patterns or DEFAULT_CREDENTIAL_PATTERNS)]
    out: list[ProcmonEntry] = []
    reader = csv.DictReader(io.StringIO(text.lstrip("﻿")))
    for row in reader:
        op = (row.get("Operation") or "").strip()
        path = (row.get("Path") or "").strip()
        if op in WRITE_OPS:
            action = WRITE_OPS[op]
        elif op in READ_OPS and any(p.search(path) for p in pats):
            action = credential_action(op, row.get("Result") or "", row.get("Detail") or "")
        else:
            continue
        when = parse_time_of_day(row.get("Time of Day", ""), day, utc_offset)
        if when is not None and run_start is not None and when < run_start - dt.timedelta(hours=12):
            when += dt.timedelta(days=1)     # the run crossed midnight
        try:
            pid = int(row.get("PID") or 0)
        except ValueError:
            pid = 0
        out.append(ProcmonEntry(when, (row.get("Process Name") or "").strip(), pid, op, action, path,
                                (row.get("Result") or "").strip(), (row.get("Detail") or "").strip()))
    return out


def match_to_processes(entries: list[ProcmonEntry], procs: list, stop_time: dt.datetime | None,
                       tolerance: float = 2.0) -> list[ProcmonEntry]:
    """Keep entries of Sample-side processes: same PID, inside the process's
    lifetime. procs: ProcInfo objects (origin Sample / Linked / Injected)."""
    by_pid: dict[int, list] = {}
    for p in procs:
        by_pid.setdefault(p.pid, []).append(p)
    tol = dt.timedelta(seconds=tolerance)
    kept = []
    for e in entries:
        for p in by_pid.get(e.pid, []):
            start = (p.injected_at or p.start)
            end = p.end or stop_time
            windows = getattr(p, "windows", None)
            if windows is not None and p.origin != "Injected by sample":
                # the Windows Installer service: only while it works for the sample
                if e.time is None or not any(w.covers(e.time) for w in windows):
                    continue
                start = start or e.time
            if e.time is None or start is None:
                continue
            if start - tol <= e.time <= (end + tol if end else e.time):
                e.origin = "Sample"
                e.process_guid = p.guid
                kept.append(e)
                break
    return kept


class Procmon:
    def __init__(self, exe: str, run_dir: Path, cfg):
        self.exe = exe
        self.pml = Path(run_dir) / "procmon.pml"
        self.csv = Path(run_dir) / "procmon.csv"
        self.cfg = cfg
        pc = cfg.get("procmon", default={}) or {}
        self.filter_pmc = str(pc.get("filter_pmc") or "")
        self.started = False

    def start(self, log) -> None:
        t = self.cfg.timeout("default")
        proc.run([self.exe, "/AcceptEula", "/Terminate"], timeout=t)     # clear a leftover instance
        if self.pml.exists():
            self.pml.unlink()
        proc.Background.start([self.exe, "/AcceptEula", "/Quiet", "/Minimized", "/BackingFile", str(self.pml)])
        idle = proc.run([self.exe, "/AcceptEula", "/WaitForIdle"], timeout=t)
        if idle.timed_out or not idle.started:
            raise RuntimeError("Procmon did not become ready: " + idle.describe_failure()[:400])
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not self.pml.exists():
            time.sleep(0.5)
        if not self.pml.exists():
            raise RuntimeError(f"Procmon started but did not create {self.pml}.")
        self.started = True
        log(f"Procmon capturing to {self.pml}")

    def process_names(self) -> list[str]:
        name = Path(self.exe.replace("\\", "/")).name
        return [name, "Procmon64.exe"] if name.lower() == "procmon.exe" else [name]

    def stop(self, log) -> None:
        if not self.started:
            return
        res = proc.run([self.exe, "/AcceptEula", "/Terminate"], timeout=self.cfg.timeout("default"))
        log("Procmon stopped (/Terminate)." if res.ok or res.returncode is not None and not res.timed_out
            else "Procmon /Terminate failed: " + res.describe_failure()[:300])
        self.started = False

    def export_csv(self, log) -> bool:
        if not self.pml.exists():
            return False
        args = [self.exe, "/AcceptEula", "/Quiet", "/Minimized", "/OpenLog", str(self.pml), "/SaveAs", str(self.csv)]
        if self.filter_pmc:
            args += ["/LoadConfig", str(proc.expand_env(self.filter_pmc))]
        res = proc.run(args, timeout=self.cfg.timeout("procmon_csv"))
        if res.timed_out or not self.csv.exists():
            log("Procmon CSV export failed: " + res.describe_failure()[:300])
            return False
        log(f"Procmon log exported to {self.csv} ({self.csv.stat().st_size:,} bytes).")
        return True


def local_utc_offset() -> dt.timedelta:
    return dt.timedelta(seconds=-(time.altzone if time.localtime().tm_isdst > 0 else time.timezone))


__all__ = ["Procmon", "ProcmonEntry", "credential_action", "parse_csv", "parse_time_of_day", "match_to_processes", "local_utc_offset"]
