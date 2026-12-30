"""Phase 2 smoke tests that run only on FLARE-VM, from an Administrator
prompt:  python -m pytest -m windows -v tests\\test_windows_run.py

They start harmless Windows programs (ping to 127.0.0.1) through the same
code that starts the sample, and check the Sysmon side."""

from __future__ import annotations

import os
import time

import pytest

pytestmark = pytest.mark.windows

PING = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "PING.EXE")


def _launch(elevated: bool):
    from localrun.run import winproc
    from localrun.run.plan import LaunchPlan, quote

    p = LaunchPlan("exe", PING, quote([PING, "-n", "3", "127.0.0.1"]), os.environ.get("TEMP", "C:\\"), "test")
    return winproc.create_suspended(p.application, p.command_line, p.cwd, elevated)


def _wait_exit(created, seconds=20):
    from localrun.run import winproc
    deadline = time.time() + seconds
    while time.time() < deadline:
        if winproc.exit_code(created) is not None:
            return winproc.exit_code(created)
        time.sleep(0.2)
    return None


def test_list_processes_sees_explorer():
    from localrun.run import winproc
    assert winproc.running_by_name("explorer.exe"), "explorer.exe must run (log in to the desktop)"


def test_unelevated_launch_is_medium_integrity():
    from localrun.run import winproc
    c = _launch(elevated=False)
    try:
        assert c.integrity_rid < winproc.HIGH_RID, f"started at {c.integrity} ({c.user_note})"
        assert winproc.is_alive(c.pid, c.start_utc), "the suspended process should exist"
        winproc.resume(c)
        assert _wait_exit(c) == 0
    finally:
        winproc.close(c)


def test_elevated_launch_is_high_integrity():
    from localrun.run import winproc
    c = _launch(elevated=True)
    try:
        assert c.integrity_rid >= winproc.HIGH_RID
        winproc.resume(c)
        assert _wait_exit(c) == 0
    finally:
        winproc.close(c)


def test_terminate_checks_start_time():
    from localrun.run import winproc
    import datetime as dt
    c = _launch(elevated=False)
    try:
        wrong = c.start_utc - dt.timedelta(hours=1)
        assert "another process" in winproc.terminate(c.pid, wrong)
        assert winproc.terminate(c.pid, c.start_utc) == ""
        assert _wait_exit(c) is not None
    finally:
        winproc.close(c)


@pytest.mark.parametrize("mode", ["evtapi", "wevtutil"])
def test_sysmon_reader_mode_sees_new_events(cfg, mode):
    """Each reader way must return a process event created after it opened."""
    import uuid

    from localrun.run.sysmon_reader import SysmonReader
    from localrun.util import proc

    reader = SysmonReader(cfg.get("sysmon", "log_name"), mode)
    token = f"LocalRun-Reader-Test-{uuid.uuid4().hex[:12]}"
    proc.run(["cmd.exe", "/d", "/c", "rem", token], timeout=15)
    found, seen = False, 0
    deadline = time.time() + 20
    while time.time() < deadline and not found:
        xmls = reader.read_new()
        seen = len(xmls)
        found = any(token in x for x in xmls)
        time.sleep(1)
    assert found, f"{mode}: marker event not returned ({seen} new events after record {reader.start_record})"


@pytest.mark.parametrize("mode", ["evtapi", "wevtutil"])
def test_sysmon_finds_root_by_pid_and_time(cfg, mode):
    """End to end: Sysmon reader + tracker identify the launched process."""
    from localrun.run import winproc
    from localrun.run.events import parse_event_xml
    from localrun.run.sysmon_reader import SysmonReader
    from localrun.run.tracker import ProcessTracker
    import datetime as dt

    reader = SysmonReader(cfg.get("sysmon", "log_name"), mode)
    tracker = ProcessTracker("exe", dt.datetime.utcnow() - dt.timedelta(seconds=5), own_pid=os.getpid())
    c = _launch(elevated=False)
    try:
        tracker.set_root(c.pid, c.start_utc)
        winproc.resume(c)
        deadline = time.time() + 20
        while time.time() < deadline and not tracker.root_guid:
            for x in reader.read_new():
                e = parse_event_xml(x)
                reader.gaps.feed(e.record_id)
                tracker.feed(e)
            time.sleep(1)
        assert tracker.root_guid, "the ROOT's Sysmon event 1 was not found by PID and start time"
        assert tracker.root.image.lower().endswith("ping.exe")
        assert reader.gaps.lost_count == 0
        _wait_exit(c)
    finally:
        winproc.close(c)


def test_seclogon_service_usable():
    """CreateProcessWithTokenW needs the Secondary Logon service (not Disabled)."""
    from localrun.util import proc
    res = proc.run(["sc.exe", "qc", "seclogon"], timeout=30)
    assert "DISABLED" not in res.stdout.upper(), res.stdout
