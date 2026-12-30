"""One run of the sample (STEP 5 and STEP 6).

Start: Office preparation -> Autorunsc baseline -> Sysmon collection ->
Procmon -> FakeNet-NG (Simulated mode) -> tshark -> create the ROOT
suspended -> record PID and start time -> resume.
While running: a collector thread reads Sysmon every second and feeds the
process tracker; a watchdog thread checks every monitoring tool every
2 seconds (if one fails, the GUI alerts, the sample's processes are stopped,
what was collected is saved and the run is marked INCOMPLETE); a memory scan
thread runs PE-sieve on every Sample process every 30 s and on each new one.
Stop: final PE-sieve and HollowsHunter (BEFORE any kill) -> kill the
remaining sample processes (if chosen) -> last Sysmon read -> Procmon
/Terminate -> FakeNet-NG stop flag -> tshark -> compare network settings ->
Autorunsc again -> restore the Office macro setting -> PowerShell 4104 ->
Sysmon .evtx export -> Procmon CSV -> dropped files (AES-256 zip
"infected") -> save logs. Detections, the score and the report are made
from this by localrun.report.final.
"""

from __future__ import annotations

import collections
import datetime as dt
import json
import logging
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from localrun.monitors import autoruns as autoruns_mod
from localrun.monitors import fakenet_log, procmon as procmon_mod, scriptblock
from localrun.monitors.screenshots import Recorder
from localrun.run import dropped, office
from localrun.run.events import SysmonEvent, format_time, parse_event_xml
from localrun.run.fakenet import FakeNet, compare_snapshots, take_snapshot
from localrun.run.plan import OFFICE_KINDS, LaunchPlan
from localrun.run.tracker import INJECTED, LINKED, SAMPLE, ProcessTracker, TrackerSettings
from localrun.util import proc

log = logging.getLogger(__name__)

SIMULATED = "Simulated"
REAL = "Real internet"

PREPARING, STARTING, RUNNING, STOPPING, STOPPED, FAILED = (
    "Preparing", "Starting monitoring", "Running", "Stopping", "Stopped", "Failed to start")


@dataclass
class RunOptions:
    network_mode: str = SIMULATED
    elevated: bool = False
    enable_macros: bool = False
    max_minutes: float = 10.0


class WindowsBackend:  # pragma: no cover - Windows only
    """Everything that touches Windows, so the session logic can be tested
    with a fake backend."""

    def __init__(self):
        from localrun.run import winproc
        self.w = winproc

    def open_reader(self, channel: str, mode: str = "evtapi"):
        from localrun.run.sysmon_reader import SysmonReader
        return SysmonReader(channel, mode)

    def sysmon_marker(self, token: str) -> None:
        """A harmless process whose Sysmon event 1 proves the reader works."""
        proc.run(["cmd.exe", "/d", "/c", "rem", token], timeout=15)

    def service_running(self, name: str) -> bool:
        import win32serviceutil
        try:
            return win32serviceutil.QueryServiceStatus(name)[1] == 4  # SERVICE_RUNNING
        except Exception:  # noqa: BLE001
            return False

    def create_suspended(self, plan: LaunchPlan, elevated: bool):
        return self.w.create_suspended(plan.application, plan.command_line, plan.cwd, elevated)

    def resume(self, created):
        self.w.resume(created)

    def abandon(self, created):
        self.w.abandon(created)

    def close(self, created):
        self.w.close(created)

    def exit_code(self, created):
        return self.w.exit_code(created)

    def is_alive(self, pid: int, start) -> bool:
        return self.w.is_alive(pid, start)

    def terminate(self, pid: int, start) -> str:
        return self.w.terminate(pid, start)

    def running_by_name(self, name: str) -> list[int]:
        return self.w.running_by_name(name)

    def registry(self):
        from localrun.util.registry import default_registry
        return default_registry()

    def start_fakenet(self, exe: str, out_dir: Path, cfg, log_fn) -> FakeNet:
        fk = FakeNet(exe, out_dir, cfg)
        fk.start(log_fn)
        return fk

    def net_snapshot(self, timeout: float):
        return take_snapshot(timeout)

    def save_dropped(self, items, run_dir, seven_zip, archive_dir, **kw):
        return dropped.save_dropped(items, run_dir, seven_zip, archive_dir, **kw)

    # phase 3 monitors
    def procmon(self, exe: str, run_dir: Path, cfg):
        return procmon_mod.Procmon(exe, run_dir, cfg)

    def tshark(self, exe: str, run_dir: Path, cfg):
        from localrun.monitors.tshark import Tshark
        return Tshark(exe, run_dir, cfg)

    def autorunsc(self, exe: str, run_dir: Path, cfg):
        return autoruns_mod.Autorunsc(exe, run_dir, cfg)

    def memscanner(self, pesieve: str, hollows: str, run_dir: Path, cfg):
        from localrun.monitors.memscan import MemScanner
        return MemScanner(pesieve, hollows, run_dir, cfg)

    def grab_screen(self):
        from localrun.monitors.screenshots import grab_screen
        return grab_screen()

    def scriptblocks(self, since: dt.datetime, until: dt.datetime | None):
        return scriptblock.collect(since, until)

    def export_evtx(self, channel: str, first: int, last: int, out: Path, timeout: float) -> str:
        from localrun.monitors.sysmon_export import export_evtx
        return export_evtx(channel, first, last, out, timeout)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


class RunSession:
    def __init__(self, cfg, sample, plan: LaunchPlan, options: RunOptions, tool_paths: dict[str, str],
                 backend=None, sysmon_service: str = ""):
        self.cfg = cfg
        self.sample = sample
        self.plan = plan
        self.options = options
        self.tools = tool_paths
        self.backend = backend or WindowsBackend()
        rc = cfg.get("run", default={}) or {}
        self.poll_seconds = float(rc.get("sysmon_poll_seconds", 1))
        self.settle_seconds = float(rc.get("stop_settle_seconds", 3))
        self.max_events_kept = int(rc.get("max_events_in_memory", 200000))
        self.watchdog_seconds = float(cfg.get("watchdog_interval_seconds", default=2))
        scfg = cfg.get("sysmon", default={}) or {}
        self.channel = scfg.get("log_name", "Microsoft-Windows-Sysmon/Operational")
        self.sysmon_services = ([sysmon_service] if sysmon_service else []) + [
            s for s in scfg.get("service_names", ["Sysmon64", "Sysmon"]) if s != sysmon_service]
        self.sysmon_driver = scfg.get("driver_name", "SysmonDrv")
        self.run_dir = Path(sample.working_dir) / "run"

        self.lock = threading.RLock()
        self.state = PREPARING
        self.log_lines: list[str] = []
        self.incomplete: list[str] = []
        self.warnings: list[str] = []
        self.failure = ""                 # monitoring tool failure -> GUI stops the run
        self.stop_reason = ""
        self.tracker = ProcessTracker(plan.kind, utcnow(), TrackerSettings.from_config(cfg), own_pid=os.getpid())
        self.tracker.sample_path = str(sample.working_path).lower()
        self.sample_events: list = []     # Classified, Sample side (shown by default)
        self.background_events: collections.deque = collections.deque(maxlen=int(rc.get("background_events_kept",
                                                                                          5000)))
        self.counts: collections.Counter = collections.Counter()
        self.created = None
        self.root_exit: int | None = None
        self.reader = None
        self.sysmon_service = ""
        self.fakenet: FakeNet | None = None
        self.net_before = None
        self.net_after = None
        self.macros_changed = False
        self.started_mono: float | None = None
        self.stopped_mono: float | None = None
        self.started_utc: dt.datetime | None = None
        self.stopped_utc: dt.datetime | None = None
        self.drop_result = None
        self.start_error = ""
        self.remaining_after_stop: list[str] = []
        # phase 3
        mc = cfg.get("monitors", default={}) or {}
        self.use = {k: bool(mc.get(k, True)) for k in ("procmon", "tshark", "autorunsc", "memory_scans",
                                                        "scriptblock_logging")}
        ms = cfg.get("memory_scans", default={}) or {}
        self.pesieve_every = float(ms.get("pesieve_every_seconds", 30))
        self.new_proc_check = float(ms.get("new_process_check_seconds", 2))
        self.stage = ""                   # what Stop is doing now (shown in the GUI)
        self.procmon = None
        self.tshark = None
        self.autoruns = None              # Autorunsc helper
        self.autoruns_before: list[dict] | None = None
        self.autoruns_diff = None
        self.memscan = None
        self.mem_findings: dict[int, object] = {}   # pid -> worst PE-sieve MemFinding
        self.hollows_findings: list = []            # HollowsHunter at Stop
        self._mem_scanned: set[tuple] = set()       # (pid, start) scanned at least once
        self.scriptblocks: list = []
        self.procmon_entries: list = []
        self.fakenet_log = None
        self.capture = None
        self.monitor_notes: list[str] = []          # monitors not used or partly failed
        self.shots: Recorder | None = None          # screenshots
        if mc.get("screenshots", True) and hasattr(self.backend, "grab_screen"):
            self.shots = Recorder(self.run_dir / "screenshots", self.backend.grab_screen, cfg.get("screenshots"))
        self.monitors_used: list[str] = []
        scfg2 = cfg.get("sysmon", default={}) or {}
        modes = scfg2.get("reader_modes", ["evtapi", "wevtutil"])
        self.reader_modes = [str(m) for m in (modes if isinstance(modes, list) else [modes])]
        self.reader_test_seconds = float(scfg2.get("reader_test_seconds", 15))
        self.reader_mode = ""
        self.events_read = 0
        self.unreadable = 0
        self._last_progress = 0.0
        self._stop_threads = threading.Event()
        self._threads: list[threading.Thread] = []
        self._events_file = None
        self._errors_in_row = 0
        self._sysmon_errors_seen: set[str] = set()
        self._lost_reported = 0

    # ------------------------------------------------------------ helpers
    def _log(self, text: str) -> None:
        line = f"{time.strftime('%H:%M:%S')}  {text}"
        with self.lock:
            self.log_lines.append(line)
        log.info("run: %s", text)

    def log_text(self) -> str:
        with self.lock:
            return "\n".join(self.log_lines)

    def _mark_incomplete(self, reason: str) -> None:
        with self.lock:
            if reason not in self.incomplete:
                self.incomplete.append(reason)
        self._log("INCOMPLETE: " + reason)

    def _monitor_failed(self, tool: str, detail: str) -> None:
        with self.lock:
            if self.failure or self.state not in (RUNNING,):
                return
            self.failure = f"{tool} failed at {time.strftime('%H:%M:%S')}: {detail}"
        self._mark_incomplete(self.failure)

    @property
    def elapsed(self) -> float:
        if self.started_mono is None:
            return 0.0
        end = self.stopped_mono if self.stopped_mono is not None else time.monotonic()
        return end - self.started_mono

    @property
    def active(self) -> bool:
        return self.state in (STARTING, RUNNING, STOPPING)

    def _own_started(self, pid: int, note: str = "") -> None:
        with self.lock:
            self.tracker.add_own(pid, utcnow(), note)

    # -------------------------------------------------------------- start
    def start(self) -> "RunSession":
        """Blocking (run it in a worker thread)."""
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self._events_file = open(self.run_dir / "sysmon_events.jsonl", "w", encoding="utf-8")
        proc.add_start_hook(self._own_started)
        self.state = STARTING
        self._log(f"Run of {self.sample.safe_name} (.{self.plan.kind}); results folder {self.run_dir}")
        self._log(f"Network mode: {self.options.network_mode}; "
                  f"{'ELEVATED (as Administrator)' if self.options.elevated else 'unelevated (normal user)'}; "
                  f"maximum run time {self.options.max_minutes:g} min")
        try:
            self._prepare_documents()
            self._sysmon_services_running()      # fail fast, before the slow Autorunsc baseline
            self._start_autoruns()
            self._start_sysmon()
            self._start_procmon()
            if self.options.network_mode == SIMULATED:
                self._start_fakenet()
            else:
                self._log("Real internet mode: FakeNet-NG is not started. The sample can reach the internet.")
            self._start_tshark()
            self._prepare_memscan()
            self._launch()
        except Exception as exc:
            self.start_error = str(exc) or type(exc).__name__
            self._log(f"Start failed: {self.start_error}")
            self._cleanup_after_failed_start()
            self.state = FAILED
            raise
        return self

    def _prepare_documents(self) -> None:
        if self.plan.kind in OFFICE_KINDS:
            self._log(office.remove_zone_identifier(Path(self.sample.working_path)))
            if self.options.enable_macros:
                for line in office.enable_macros(self.cfg, self.backend.registry(), self.plan.kind):
                    self._log(line)
                self.macros_changed = True
        if self.plan.doc_app_exe:
            name = Path(self.plan.doc_app_exe.replace("\\", "/")).name
            pids = self.backend.running_by_name(name)
            if pids:
                raise RuntimeError(f"{name} is already running (PID {', '.join(map(str, pids))}). Close it first: "
                                   "the file would open in the old process and could not be tracked.")

    def _sysmon_services_running(self) -> None:
        if not any(self.backend.service_running(n) for n in self.sysmon_services):
            raise RuntimeError(f"The Sysmon service ({' / '.join(self.sysmon_services)}) is not running.")

    def _start_sysmon(self) -> None:
        for name in self.sysmon_services:
            if self.backend.service_running(name):
                self.sysmon_service = name
                break
        if not self.sysmon_service:
            raise RuntimeError(f"The Sysmon service ({' / '.join(self.sysmon_services)}) is not running.")
        if not self.backend.service_running(self.sysmon_driver):
            raise RuntimeError(f"The Sysmon driver ({self.sysmon_driver}) is not running.")
        self.reader = self._open_working_reader()
        self._log(f"Sysmon collection running: service {self.sysmon_service}, reading {self.channel} "
                  f"({self.reader_mode}) after record {self.reader.start_record}.")

    def _open_working_reader(self):
        """Open a reader and PROVE it returns new events: start a marker
        process and wait for its Sysmon event. The Event Log API is tried
        first, then wevtutil. Never run the sample with a reader that sees
        nothing."""
        problems = []
        for mode in self.reader_modes:
            try:
                reader = self.backend.open_reader(self.channel, mode)
            except Exception as exc:  # noqa: BLE001
                problems.append(f"{mode}: cannot open the log: {exc}")
                self._log(f"Sysmon reader ({mode}) failed to open: {exc}")
                continue
            if not hasattr(self.backend, "sysmon_marker"):
                self.reader_mode = mode
                return reader
            ok, detail = self._reader_sees_marker(reader, mode)
            if ok:
                self.reader_mode = mode
                self._log(f"Sysmon reader self-test passed ({mode}): {detail}")
                return reader
            problems.append(f"{mode}: {detail}")
            self._log(f"Sysmon reader self-test FAILED ({mode}): {detail}")
        raise RuntimeError("LocalRun cannot read new Sysmon events, so the run would record nothing:\n- "
                           + "\n- ".join(problems)
                           + "\nCheck that Sysmon is logging (Event Viewer > Applications and Services Logs > "
                             "Microsoft > Windows > Sysmon > Operational) and send the run log.")

    def _reader_sees_marker(self, reader, mode: str) -> tuple[bool, str]:
        token = f"LocalRun-Reader-Test-{uuid.uuid4().hex[:12]}"
        try:
            self.backend.sysmon_marker(token)
        except Exception as exc:  # noqa: BLE001
            return False, f"could not start the marker process: {exc}"
        deadline = time.monotonic() + self.reader_test_seconds
        seen = 0
        last_error = ""
        while True:
            try:
                xmls = reader.read_new()
                seen = len(xmls)
                if any(token in x for x in xmls):
                    return True, f"marker event found ({seen} new event(s) since record {reader.start_record})"
            except Exception as exc:  # noqa: BLE001
                last_error = str(exc)
            if time.monotonic() >= deadline:
                break
            time.sleep(1)
        return False, (f"the marker process's event did not come back within {self.reader_test_seconds:.0f} s "
                       f"({seen} new event(s) returned after record {reader.start_record})"
                       + (f"; last error: {last_error}" if last_error else ""))

    def _tool(self, key: str, tool_id: str, name: str) -> str:
        """The tool's path if the monitor is turned on; '' (with a note) if it is off or missing."""
        if not self.use.get(key, True):
            self.monitor_notes.append(f"{name} is turned off in config.yaml (monitors: {key}: false).")
            self._log(self.monitor_notes[-1])
            return ""
        exe = self.tools.get(tool_id, "")
        if not exe:
            self.monitor_notes.append(f"{name} was not found (Startup checks): its part of the results is missing.")
            self._log("WARNING: " + self.monitor_notes[-1])
        return exe

    def _start_autoruns(self) -> None:
        exe = self._tool("autorunsc", "autorunsc", "Autorunsc")
        if not exe:
            return
        self.autoruns = self.backend.autorunsc(exe, self.run_dir, self.cfg)
        try:
            self.autoruns_before = self.autoruns.snapshot("before", self._log)
            self.monitors_used.append("Autorunsc")
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"Autorunsc baseline failed: {exc}\n(To run without it, set monitors: autorunsc: "
                               "false in config\\config.yaml.)") from exc

    def _start_procmon(self) -> None:
        exe = self._tool("procmon", "procmon", "Procmon")
        if not exe:
            return
        self.procmon = self.backend.procmon(exe, self.run_dir, self.cfg)
        self.procmon.start(self._log)
        self.monitors_used.append("Procmon")

    def _start_tshark(self) -> None:
        exe = self._tool("tshark", "tshark", "tshark")
        if not exe:
            return
        self.tshark = self.backend.tshark(exe, self.run_dir, self.cfg)
        self.tshark.start(self._log)
        if getattr(self.tshark, "popen", None) is not None:
            self._own_started(self.tshark.popen.pid, "tshark")
        self.monitors_used.append("tshark")

    def _prepare_memscan(self) -> None:
        if not self.use.get("memory_scans", True):
            self.monitor_notes.append("Memory scans are turned off in config.yaml (monitors: memory_scans: false).")
            return
        pes, hh = self.tools.get("pesieve", ""), self.tools.get("hollowshunter", "")
        if not pes and not hh:
            self.monitor_notes.append("PE-sieve and HollowsHunter were not found: no memory scans.")
            return
        if not pes:
            self.monitor_notes.append("PE-sieve was not found: no memory scans during the run.")
        if not hh:
            self.monitor_notes.append("HollowsHunter was not found: no scan of all processes at Stop.")
        self.memscan = self.backend.memscanner(pes, hh, self.run_dir, self.cfg)
        self.monitors_used.append("PE-sieve / HollowsHunter")

    def _start_fakenet(self) -> None:
        exe = self.tools.get("fakenet")
        if not exe:
            raise RuntimeError("FakeNet-NG was not found (Startup checks).")
        names = {Path(exe.replace("\\", "/")).name.lower(), "fakenet.exe"}
        already = [pid for n in names for pid in self.backend.running_by_name(n)]
        if already:
            raise RuntimeError(f"FakeNet-NG is already running (PID {', '.join(map(str, already))}). Close it: "
                               "LocalRun starts and stops its own FakeNet-NG for each run.")
        t = self.cfg.timeout("default")
        self.net_before = self.backend.net_snapshot(t)
        self._log(f"Network settings saved before FakeNet-NG: DNS {self.net_before.dns}, "
                  f"Dnscache {self.net_before.dnscache or '?'}, gateways {self.net_before.gateways or 'none'}")
        self.fakenet = self.backend.start_fakenet(exe, self.run_dir / "fakenet", self.cfg, self._log)
        if getattr(self.fakenet, "popen", None) is not None:
            self._own_started(self.fakenet.popen.pid, "FakeNet-NG")

    def _launch(self) -> None:
        plan = self.plan
        if plan.script_file:
            Path(plan.script_file).write_text(plan.script_text, encoding="utf-8-sig")
            self._log(f"Wrote the launch script {plan.script_file}")
        for n in plan.notes:
            self._log("Note: " + n)
        self._log(f"Creating the ROOT process suspended: {plan.command_line}")
        created = self.backend.create_suspended(plan, self.options.elevated)
        self.created = created
        with self.lock:
            self.tracker.set_root(created.pid, created.start_utc)
        self._log(f"ROOT created: PID {created.pid}, started {format_time(created.start_utc)} UTC, integrity "
                  f"{created.integrity} ({created.user_note})")
        self.backend.resume(created)
        self.started_mono = time.monotonic()
        self.started_utc = utcnow()
        self.state = RUNNING
        self._log("ROOT resumed: the sample is running. Interact with it now; press Stop when done.")
        threads = [(self._collector, "sysmon-collector"), (self._watchdog, "watchdog")]
        if self.memscan is not None and getattr(self.memscan, "pesieve", ""):
            threads.append((self._memscan_loop, "memscan"))
        if self.shots is not None:
            threads.append((self._screenshot_loop, "screenshots"))
        for target, name in threads:
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self._threads.append(t)

    def _cleanup_after_failed_start(self) -> None:
        if self.created is not None and self.state != RUNNING:
            try:
                self.backend.abandon(self.created)
            except Exception:  # noqa: BLE001
                pass
        for m in (self.tshark, self.procmon):
            if m is not None:
                try:
                    m.stop(self._log)
                except Exception as exc:  # noqa: BLE001
                    self._log(f"Stopping a monitor failed: {exc}")
        if self.fakenet is not None:
            self.fakenet.stop(self._log)
        if self.macros_changed:
            self._restore_macros()
        self._finish_files()
        try:
            self._write_json()
        except OSError:
            pass

    def _screenshot_loop(self) -> None:
        while True:
            self.shots.take(utcnow())
            if self._stop_threads.wait(self.shots.every):
                return

    # ----------------------------------------------------- collection loop
    def _collector(self) -> None:
        while not self._stop_threads.wait(self.poll_seconds):
            self.poll_once()
            if time.monotonic() - self._last_progress >= 15:
                self._last_progress = time.monotonic()
                with self.lock:
                    c = dict(self.counts)
                self._log(f"Sysmon: {self.events_read} event(s) read so far (Sample side "
                          f"{sum(v for k, v in c.items() if k not in ('Background', 'LocalRun'))}, Background "
                          f"{c.get('Background', 0) + c.get('LocalRun', 0)}), last record {self.reader.gaps.last}; "
                          f"ROOT {'found' if self.tracker.root_guid else 'NOT found yet'}.")

    def poll_once(self) -> int:
        """Read and classify new Sysmon events. Returns how many."""
        try:
            xmls = self.reader.read_new()
            self._errors_in_row = 0
        except Exception as exc:  # noqa: BLE001
            self._errors_in_row += 1
            self._log(f"Sysmon read error ({self._errors_in_row}): {exc}")
            if self._errors_in_row >= 3:
                self._monitor_failed("Sysmon collection", str(exc))
            return 0
        self._check_msix()
        n = 0
        for x in xmls:
            try:
                ev = parse_event_xml(x)
            except Exception as exc:  # noqa: BLE001
                # never stall on one bad event: move past its record ID
                m = re.search(r"<EventRecordID>\s*(\d+)", x or "")
                if m:
                    self.reader.gaps.feed(int(m.group(1)))
                self.unreadable += 1
                if self.unreadable <= 3:
                    self._log(f"Unreadable Sysmon event skipped: {exc}. Start of its XML: {(x or '')[:300]!r}")
                continue
            self.reader.gaps.feed(ev.record_id)
            self._handle(ev)
            self.events_read += 1
            n += 1
        lost = self.reader.gaps.lost_count
        if lost > self._lost_reported:
            self._lost_reported = lost
            ranges = ", ".join(f"{a}-{b}" for a, b in self.reader.gaps.lost[-5:])
            self._mark_incomplete(f"Sysmon: {lost} event(s) lost (log rollover; record IDs {ranges}) "
                                  f"by {time.strftime('%H:%M:%S')}")
        return n

    def _handle(self, ev: SysmonEvent) -> None:
        with self.lock:
            c = self.tracker.feed(ev)
            self.counts[c.origin] += 1
            if c.is_sample_side:
                if len(self.sample_events) < self.max_events_kept:
                    self.sample_events.append(c)
            else:
                self.background_events.append(c)
        if self._events_file is not None:
            self._events_file.write(json.dumps(c.to_dict(), ensure_ascii=False) + "\n")
        if ev.event_id == 255:
            key = ev.get("ID") or ev.get("Description")
            if key not in self._sysmon_errors_seen:
                self._sysmon_errors_seen.add(key)
                self._mark_incomplete(f"Sysmon error event 255 at {format_time(ev.time)} UTC: "
                                      f"{ev.get('ID')} {ev.get('Description')}".strip())

    def _check_msix(self) -> None:
        if self.plan.kind != "msix" or self.tracker.msix_location:
            return
        f = self.run_dir / "msix_install.json"
        if not f.is_file():
            return
        try:
            data = json.loads(f.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            return
        if data.get("Error"):
            self._log(f"msix install failed: {data['Error']}")
            self.tracker.msix_location = "-"   # do not read again
            return
        loc = str(data.get("InstallLocation") or "")
        with self.lock:
            self.tracker.set_msix_location(loc)
        self._log(f"msix installed: {data.get('PackageFullName')} in {loc}; app {data.get('AppId')} started.")

    def _watchdog(self) -> None:
        while not self._stop_threads.wait(self.watchdog_seconds):
            if self.state != RUNNING:
                continue
            if not self.backend.service_running(self.sysmon_service):
                self._monitor_failed("Sysmon", f"service {self.sysmon_service} is not running")
            elif not self.backend.service_running(self.sysmon_driver):
                self._monitor_failed("Sysmon", f"driver {self.sysmon_driver} is not running")
            if self.fakenet is not None and not self.fakenet.alive():
                self._monitor_failed("FakeNet-NG", "the process exited. Last output: " + self.fakenet.tail(3))
            if self.tshark is not None and not self.tshark.alive():
                self._monitor_failed("tshark", "the capture process exited")
            if self.procmon is not None and not self._procmon_alive():
                self._monitor_failed("Procmon", "no Procmon process is running")
            collector = next((t for t in self._threads if t.name == "sysmon-collector"), None)
            if collector is not None and not collector.is_alive():
                self._monitor_failed("Sysmon collection", "the collector thread stopped")
            if self.created is not None and self.root_exit is None:
                code = self.backend.exit_code(self.created)
                if code is not None:
                    self.root_exit = code
                    self._log(f"ROOT process exited (exit code {code}). Its children may still run.")

    def _procmon_alive(self) -> bool:
        if hasattr(self.procmon, "alive"):
            return self.procmon.alive()
        return any(self.backend.running_by_name(n) for n in self.procmon.process_names())

    # -------------------------------------------------------- memory scans
    def _scan_targets(self) -> list:
        """Running Sample, Linked and Injected processes (PID + start time checked)."""
        with self.lock:
            cands = [p for p in self.tracker.procs.values()
                     if p.origin in (SAMPLE, LINKED, INJECTED) and p.end is None and p.pid
                     and (p.seen_start or p.origin == INJECTED)
                     and (p.windows is None or p.origin == INJECTED)]     # not the Windows Installer service
        return [p for p in cands if self.backend.is_alive(p.pid, p.start)]

    def _pesieve(self, p) -> None:
        try:
            f = self.memscan.scan_pid(p.pid, p.name)
        except Exception as exc:  # noqa: BLE001
            self._log(f"PE-sieve on {p.name} (PID {p.pid}) failed: {exc}")
            return
        self._mem_scanned.add((p.pid, p.start))
        if f is None:
            return
        f.time = format_time(utcnow())
        f.origin, f.label = "Sample", p.label
        with self.lock:
            old = self.mem_findings.get(p.pid)
            if old is None or f.suspicious > old.suspicious:
                self.mem_findings[p.pid] = f
        if f.suspicious:
            self._log(f"PE-sieve: {f.summary}")

    def _memscan_loop(self) -> None:
        last_full = time.monotonic()
        while not self._stop_threads.wait(self.new_proc_check):
            if self.state != RUNNING:
                continue
            full = time.monotonic() - last_full >= self.pesieve_every
            for p in self._scan_targets():
                if self._stop_threads.is_set() or self.state != RUNNING:
                    break
                if full or (p.pid, p.start) not in self._mem_scanned:
                    self._pesieve(p)
            if full:
                last_full = time.monotonic()

    def final_memory_scans(self) -> None:
        """PE-sieve on every running Sample process, then HollowsHunter on all
        processes. Called at Stop BEFORE any process is ended."""
        if self.memscan is None:
            return
        if getattr(self.memscan, "pesieve", ""):
            self.stage = "Final PE-sieve scan of the sample's processes"
            targets = self._scan_targets()
            self._log(f"Final PE-sieve scan of {len(targets)} running sample process(es)...")
            for p in targets:
                self._pesieve(p)
        if getattr(self.memscan, "hollows", ""):
            self.stage = "HollowsHunter scan of all processes"
            self._log("HollowsHunter scan of all processes (this can take a few minutes)...")
            try:
                found = self.memscan.hollows_hunter()
            except Exception as exc:  # noqa: BLE001
                found = []
                self.monitor_notes.append(f"HollowsHunter failed: {exc}")
            sample_pids = {p.pid for p in self._scan_targets()}
            for f in found:
                f.time = format_time(utcnow())
                f.origin = "Sample" if f.pid in sample_pids else "Background"
                f.label = f.origin
            with self.lock:
                self.hollows_findings = list(found)
            self._log(f"HollowsHunter: {len(found)} suspicious process(es)"
                      + (": " + "; ".join(f.summary for f in found[:5]) if found else "."))
        for e in getattr(self.memscan, "errors", [])[:5]:
            if e not in self.monitor_notes:
                self.monitor_notes.append(e)

    def memory_findings(self) -> list:
        with self.lock:
            return list(self.mem_findings.values()) + list(self.hollows_findings)

    # ------------------------------------------------------------ queries
    def remaining(self) -> list:
        """Sample and linked processes that still run (checked by PID AND
        start time, so a reused PID is never touched)."""
        with self.lock:
            cands = list(self.tracker.remaining())
            root_known = bool(self.tracker.root_guid)
        alive = [p for p in cands if self.backend.is_alive(p.pid, p.start)]
        if not root_known and self.created is not None and self.backend.exit_code(self.created) is None:
            from localrun.run.tracker import ProcInfo
            alive.insert(0, ProcInfo(guid="", pid=self.created.pid, image=self.plan.application,
                                     start=self.created.start_utc, origin="Sample", is_root=True))
        return alive

    def tree_rows(self) -> list[dict]:
        with self.lock:
            return [dict(p.to_dict(), depth=d, name=p.name) for p, d in self.tracker.tree()]

    def events_since(self, index: int) -> list:
        with self.lock:
            return self.sample_events[index:]

    def background_snapshot(self) -> list:
        with self.lock:
            return list(self.background_events)

    def status(self) -> dict:
        with self.lock:
            root = self.tracker.root
            return {"state": self.state, "stage": self.stage, "elapsed": self.elapsed,
                    "incomplete": list(self.incomplete),
                    "failure": self.failure, "counts": dict(self.counts),
                    "root": root.to_dict() if root else None, "processes": len(self.tracker.shown())}

    # --------------------------------------------------------------- stop
    def stop(self, kill: bool, reason: str) -> dict:
        """Blocking (run it in a worker thread)."""
        with self.lock:
            if self.state not in (RUNNING, STARTING):
                return self.summary()
            self.state = STOPPING
            self.stop_reason = reason
        self.stopped_mono = time.monotonic()
        self.stopped_utc = utcnow()
        self._log(f"Stop: {reason}")
        if self.shots is not None:
            self.shots.take(self.stopped_utc, final=True)
            self._log(f"Screenshots: {len(self.shots.shots)} saved.")
            if self.shots.problem:
                self.monitor_notes.append(f"Some screenshots are missing: {self.shots.problem}.")
        # 1. final memory scans, BEFORE any kill
        self.final_memory_scans()
        # 2. the sample's remaining processes
        self.stage = "Ending the sample's processes" if kill else "Checking the sample's processes"
        if kill:
            self._kill_remaining()
        else:
            left = self.remaining()
            self.remaining_after_stop = [f"{p.name} (PID {p.pid})" for p in left]
            if left:
                self._log("Left running by your choice: " + ", ".join(self.remaining_after_stop))
        # 3. last Sysmon events, then stop collection
        self.stage = "Reading the last Sysmon events"
        time.sleep(self.settle_seconds)
        self._stop_threads.set()
        for t in self._threads:
            t.join(timeout=30)
        if self.reader is not None:
            self.poll_once()
        if self.reader is not None and self.events_read == 0:
            self._mark_incomplete(f"No Sysmon events were read during the run (reader {self.reader_mode}, "
                                  f"records after {self.reader.start_record}).")
        if self.unreadable:
            self._mark_incomplete(f"{self.unreadable} Sysmon event(s) could not be read (see the run log).")
        if not self.tracker.root_guid and self.created is not None:
            near = self.tracker.root_near_miss
            why = (f" Sysmon has a process start for PID {self.created.pid} at {format_time(near)} UTC, but "
                   f"LocalRun recorded {format_time(self.created.start_utc)} UTC (more than "
                   f"{self.tracker.s.root_tolerance_seconds:g} s apart)." if near else
                   f" {self.events_read} Sysmon event(s) were read; none is the start of PID {self.created.pid}.")
            self._mark_incomplete("The ROOT process was not found in the Sysmon events (PID "
                                  f"{self.created.pid}); the process tree cannot be trusted." + why)
        # 4. monitoring tools
        self.stage = "Stopping the monitoring tools"
        if self.procmon is not None:
            self._safe("Procmon stop", lambda: self.procmon.stop(self._log))
        if self.tshark is not None:
            self._safe("tshark stop", lambda: self.tshark.stop(self._log))
        if self.fakenet is not None:
            self.fakenet.stop(self._log)
            self.net_after = self.backend.net_snapshot(self.cfg.timeout("default"))
            diffs = compare_snapshots(self.net_before, self.net_after)
            if diffs:
                for d in diffs:
                    self.warnings.append(d)
                    self._log("WARNING: " + d)
            else:
                self._log("Network settings after FakeNet-NG match the saved ones."
                          + (" (It had to be force-closed.)" if self.fakenet.forced else ""))
        if self.autoruns is not None and self.autoruns_before is not None:
            self.stage = "Autorunsc after the run"
            self._safe("Autorunsc after the run", self._autoruns_after)
        # 5. Office macro setting
        if self.macros_changed:
            self._restore_macros()
        # 6. logs of the other monitors
        self._collect_after_stop()
        # 7. dropped files
        self.stage = "Saving dropped files"
        self._save_dropped()
        # 8. save
        self.stage = "Saving"
        self.state = STOPPED
        self._finish_files()
        self._log(f"Run saved in {self.run_dir}. Status: {'INCOMPLETE' if self.incomplete else 'complete'}.")
        self._write_json()
        return self.summary()

    def _safe(self, what: str, fn) -> None:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            msg = f"{what} failed: {exc}"
            self.monitor_notes.append(msg)
            self._log("WARNING: " + msg)

    def _autoruns_after(self) -> None:
        after = self.autoruns.snapshot("after", self._log)
        self.autoruns_diff = autoruns_mod.diff(self.autoruns_before, after)
        d = self.autoruns_diff
        self._log(f"Autorunsc differences: {len(d.added)} added, {len(d.changed)} changed, {len(d.removed)} removed.")
        for r in d.added[:10]:
            self._log("  added: " + autoruns_mod.describe(r))

    def _sample_procs(self) -> list:
        with self.lock:
            procs = [p for p in self.tracker.procs.values() if p.origin in (SAMPLE, LINKED, INJECTED)]
            root_known = bool(self.tracker.root_guid)
        if not root_known and self.created is not None:
            # The ROOT's PID and start time are certain (from CreateProcess): Procmon and the
            # PowerShell log can still be matched to it when Sysmon has no event for it.
            from localrun.run.tracker import ProcInfo
            procs.append(ProcInfo(guid="", pid=self.created.pid, image=self.plan.application,
                                  start=self.created.start_utc, origin=SAMPLE, is_root=True))
        return procs

    def _collect_after_stop(self) -> None:
        procs = self._sample_procs()
        if self.use.get("scriptblock_logging", True) and self.started_utc is not None:
            self.stage = "Reading PowerShell script blocks (event 4104)"

            def sb():
                blocks, notes = self.backend.scriptblocks(self.started_utc - dt.timedelta(seconds=5), self.stopped_utc)
                for n in notes:
                    self._log(f"PowerShell log: {n}")
                self.scriptblocks = scriptblock.link(blocks, procs, self.stopped_utc)
                (self.run_dir / "scriptblocks.json").write_text(
                    json.dumps([b.to_dict() for b in self.scriptblocks], indent=2, ensure_ascii=False),
                    encoding="utf-8")
                self._log(f"PowerShell script blocks: {len(blocks)} in the run window, "
                          f"{len(self.scriptblocks)} from sample processes.")
            self._safe("Reading PowerShell event 4104", sb)
        if self.reader is not None and getattr(self.reader, "start_record", None) is not None:
            self.stage = "Exporting the Sysmon events (.evtx)"

            def ex():
                err = self.backend.export_evtx(self.channel, self.reader.start_record, self.reader.gaps.last or 0,
                                               self.run_dir / "sysmon.evtx", self.cfg.timeout("sysmon_export"))
                if err:
                    raise RuntimeError(err)
                self._log("Sysmon events of the run exported to sysmon.evtx.")
            self._safe("Sysmon .evtx export", ex)
        if self.procmon is not None:
            self.stage = "Exporting the Procmon log to CSV"

            def pm():
                if not self.procmon.export_csv(self._log):
                    raise RuntimeError("no CSV (see the run log); the raw procmon.pml is kept")
                pc = self.cfg.get("procmon", default={}) or {}
                pats = list(procmon_mod.DEFAULT_CREDENTIAL_PATTERNS) + list(pc.get("credential_patterns") or [])
                day = (self.started_utc + procmon_mod.local_utc_offset()).date()
                text = Path(self.procmon.csv).read_text(encoding="utf-8-sig", errors="replace")
                entries = procmon_mod.parse_csv(text, day, procmon_mod.local_utc_offset(), pats,
                                                self.started_utc)
                self.procmon_entries = procmon_mod.match_to_processes(entries, procs, self.stopped_utc)
                self._log(f"Procmon: {len(entries)} file write / rename / delete / credential file entries, "
                          f"{len(self.procmon_entries)} by sample processes.")
            self._safe("Procmon CSV", pm)
        if self.tshark is not None:
            self.stage = "Reading the network capture"

            def ts():
                self.capture = self.tshark.summarize()
                if self.capture.error:
                    self.monitor_notes.append("tshark: " + self.capture.error)
                self._log(f"Capture: {len(self.capture.dns)} DNS names, {len(self.capture.flows)} flows.")
            self._safe("Reading the capture", ts)
        if self.fakenet is not None:
            def fl():
                f = Path(self.fakenet.log_file)
                if f.is_file():
                    self.fakenet_log = fakenet_log.parse(f.read_text(encoding="utf-8", errors="replace"))
                    self._log(f"FakeNet-NG log: {len(self.fakenet_log.dns)} DNS requests, "
                              f"{len(self.fakenet_log.http)} HTTP requests.")
            self._safe("Reading the FakeNet-NG log", fl)

    def _kill_remaining(self) -> None:
        left = self.remaining()
        for p in sorted(left, key=lambda p: (p.start or dt.datetime.min), reverse=True):
            err = self.backend.terminate(p.pid, p.start)
            self._log(f"Ended {p.name} (PID {p.pid})" if not err else f"Could not end {p.name}: {err}")
        still = [p for p in left if self.backend.is_alive(p.pid, p.start)]
        self.remaining_after_stop = [f"{p.name} (PID {p.pid})" for p in still]
        if still:
            self.warnings.append("Still running after Stop: " + ", ".join(self.remaining_after_stop))

    def _restore_macros(self) -> None:
        try:
            for line in office.restore_macros(self.cfg, self.backend.registry()):
                self._log(line)
            self.macros_changed = False
        except Exception as exc:  # noqa: BLE001
            msg = (f"Could not restore the Office macro setting: {exc}. The startup checks will offer to restore "
                   "it next time.")
            self.warnings.append(msg)
            self._log("WARNING: " + msg)

    def _save_dropped(self) -> None:
        with self.lock:
            items = dropped.candidates(self.sample_events)
        if not items:
            self._log("Dropped files: none recorded.")
            return
        seven = self.tools.get("7zip", "")
        if not seven:
            self.warnings.append("7-Zip not found: dropped files were not saved.")
            return
        dc = self.cfg.get("run", "dropped_files", default={}) or {}
        self._log(f"Saving {len(items)} dropped file(s) to a zip (password \"{dc.get('zip_password', 'infected')}\")...")
        try:
            res = self.backend.save_dropped(
                items, self.run_dir, seven, dropped.archive_dir_from(self.cfg),
                password=str(dc.get("zip_password", "infected")), max_files=int(dc.get("max_files", 500)),
                max_total_mb=int(dc.get("max_total_mb", 512)), timeout=self.cfg.timeout("7zip_extract"))
        except Exception as exc:  # noqa: BLE001
            self.warnings.append(f"Saving dropped files failed: {exc}")
            self._log(f"WARNING: saving dropped files failed: {exc}")
            return
        self.drop_result = res
        self._log(f"Dropped files: {len(res.saved)} saved in {res.zip_path or '(no zip)'}, {len(res.skipped)} "
                  "skipped (see dropped_files.json).")
        if res.error:
            self.warnings.append(res.error)
            self._log("WARNING: " + res.error)

    def _finish_files(self) -> None:
        proc.remove_start_hook(self._own_started)
        if self._events_file is not None:
            self._events_file.close()
            self._events_file = None
        if self.created is not None:
            try:
                if self.root_exit is None:
                    self.root_exit = self.backend.exit_code(self.created)
                self.backend.close(self.created)
            except Exception:  # noqa: BLE001
                pass
        (self.run_dir / "run_log.txt").write_text(self.log_text() + "\n", encoding="utf-8")

    def summary(self) -> dict:
        with self.lock:
            root = self.tracker.root
            return {
                "status": ("NOT STARTED" if self.state == FAILED else
                           "INCOMPLETE" if self.incomplete else "COMPLETE"),
                "start_error": self.start_error,
                "incomplete_reasons": list(self.incomplete),
                "warnings": list(self.warnings),
                "monitors_used": list(self.monitors_used),
                "screenshots": list(self.shots.shots) if self.shots is not None else [],
                "monitor_notes": list(self.monitor_notes),
                "state": self.state,
                "stop_reason": self.stop_reason,
                "sample": {"name": self.sample.safe_name, "sha256": self.sample.sha256,
                           "working_path": str(self.sample.working_path), "type": self.plan.kind},
                "options": dict(self.options.__dict__),
                "plan": self.plan.to_dict(),
                "root": {"pid": self.created.pid if self.created else None,
                         "start_utc": format_time(self.created.start_utc) if self.created else "",
                         "integrity": self.created.integrity if self.created else "",
                         "token": self.created.user_note if self.created else "",
                         "guid": self.tracker.root_guid, "exit_code": self.root_exit,
                         "found_in_sysmon": bool(root)},
                "started_utc": format_time(self.started_utc), "stopped_utc": format_time(self.stopped_utc),
                "duration_seconds": round(self.elapsed, 1),
                "sysmon": {"service": self.sysmon_service, "reader": self.reader_mode,
                           "events_read": self.events_read, "unreadable": self.unreadable,
                           "start_record": getattr(self.reader, "start_record", None),
                           "last_record": self.reader.gaps.last if self.reader else None,
                           "lost_events": self.reader.gaps.lost_count if self.reader else None},
                "event_counts": dict(self.counts),
                "processes_shown": len(self.tracker.shown()),
                "link_notes": list(self.tracker.notes),
                "remaining_processes": list(self.remaining_after_stop),
                "fakenet": {"forced_close": self.fakenet.forced, "log": str(self.fakenet.log_file)}
                if self.fakenet else None,
                "network_before": self.net_before.to_dict() if self.net_before else None,
                "network_after": self.net_after.to_dict() if self.net_after else None,
                "dropped_files": self.drop_result.to_dict() if self.drop_result else None,
                "autoruns": self.autoruns_diff.to_dict() if self.autoruns_diff else None,
                "memory_findings": [f.to_dict() for f in self.memory_findings()],
                "run_dir": str(self.run_dir),
            }

    def _write_json(self) -> None:
        (self.run_dir / "run.json").write_text(json.dumps(self.summary(), indent=2, default=str), encoding="utf-8")
        with self.lock:
            procs = self.tracker.snapshot()
        (self.run_dir / "processes.json").write_text(json.dumps(procs, indent=2, default=str), encoding="utf-8")

