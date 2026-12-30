"""MITRE ATT&CK names and tactics for the technique IDs that LocalRun's rules,
YARA rules and capa report. The table is a file in this folder (offline);
IDs that MITRE has replaced are shown with their current ID."""

from __future__ import annotations

import functools
import json
from pathlib import Path


@functools.cache
def _table() -> dict:
    return json.loads(Path(__file__).with_name("attack.json").read_text(encoding="utf-8"))


def technique(tid: str) -> dict:
    """{"id", "was", "name", "tactics"}; an unknown ID keeps its ID and has no name."""
    t = _table()
    tid = tid.strip().upper()
    current = t["replaced"].get(tid, tid)
    name, tactics = t["techniques"].get(current, ["", []])
    if name and "." in current:
        name = f"{t['techniques'][current.split('.')[0]][0]}: {name}"
    return {"id": current, "was": tid if current != tid else "", "name": name, "tactics": list(tactics)}


def overview(detections, origins: tuple) -> list[dict]:
    """Techniques of the detections with these origins, by tactic in ATT&CK order. detections come sorted
    by severity, so the first one seen gives a technique its severity."""
    from localrun.detection.scoring import SEVERITY_ORDER

    found: dict[str, dict] = {}
    for d in sorted(detections, key=lambda d: SEVERITY_ORDER.index(d.severity)):
        if d.origin not in origins:
            continue
        for tid in d.mitre:
            t = technique(tid)
            row = found.setdefault(t["id"], {**t, "severity": d.severity, "detections": []})
            row["was"] = row["was"] or t["was"]
            if d.name not in row["detections"]:
                row["detections"].append(d.name)
    out = []
    for key, name in [*_table()["tactics"].items(), ("", "Other")]:
        rows = [r for r in found.values() if (key in r["tactics"] if key else not r["tactics"])]
        out += [{"tactic": name, **{k: r[k] for k in ("id", "was", "name", "severity", "detections")}}
                for r in sorted(rows, key=lambda r: (SEVERITY_ORDER.index(r["severity"]), r["id"]))]
    return out
