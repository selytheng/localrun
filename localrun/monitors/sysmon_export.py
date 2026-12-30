"""Export the run's Sysmon events (record range) as .evtx with wevtutil."""

from __future__ import annotations

from pathlib import Path

from localrun.util import proc


def export_query(first_record: int, last_record: int) -> str:
    return f"*[System[(EventRecordID>{int(first_record)}) and (EventRecordID<={int(last_record)})]]"


def export_evtx(channel: str, first_record: int, last_record: int, out: Path, timeout: float) -> str:
    """Returns '' or an error."""
    if last_record <= first_record:
        return "No Sysmon events in the run."
    if out.exists():
        out.unlink()
    res = proc.run(["wevtutil", "epl", channel, str(out), f"/q:{export_query(first_record, last_record)}"],
                   timeout=timeout)
    if not res.ok or not out.exists():
        return "wevtutil epl failed: " + res.describe_failure()[:300]
    return ""
