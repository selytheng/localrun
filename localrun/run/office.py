"""Office documents before launch: remove the "downloaded from the internet"
mark (Zone.Identifier) and, if chosen, enable macros for this run only.

The exact prior registry values are saved to disk BEFORE anything is changed
(data/state/office_macro_backup.json). Stop restores them. If LocalRun
crashed mid-run, the startup check finds the file and offers to restore.
"""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path

from localrun.checks import documents
from localrun.static_scan.filetype import OFFICE_APPS

DEFAULT_VALUES = [
    {"hive": "HKCU", "key": "Software\\Microsoft\\Office\\16.0\\Word\\Security", "name": "VBAWarnings",
     "type": 4, "value": 1},
    {"hive": "HKCU", "key": "Software\\Microsoft\\Office\\16.0\\Excel\\Security", "name": "VBAWarnings",
     "type": 4, "value": 1},
    {"hive": "HKCU", "key": "Software\\Microsoft\\Office\\16.0\\PowerPoint\\Security", "name": "VBAWarnings",
     "type": 4, "value": 1},
]


def remove_zone_identifier(path: Path) -> str:
    stream = f"{path}:Zone.Identifier"
    try:
        os.remove(stream)
        return "Removed the Zone.Identifier mark (\"downloaded from the internet\") from the working copy."
    except FileNotFoundError:
        return "The working copy has no Zone.Identifier mark (LocalRun copies only the file content)."
    except OSError as exc:
        return f"Could not check the Zone.Identifier mark: {exc}"


def macro_values(cfg) -> list[dict]:
    return list(cfg.get("office_macros", "values", default=None) or DEFAULT_VALUES)


def enable_macros(cfg, reg, kind: str) -> list[str]:
    """Save the prior values, then set the override. Returns log lines."""
    app = next((a for a, kinds in OFFICE_APPS.items() if kind in kinds), "")
    wanted = [v for v in macro_values(cfg) if f"\\{app}\\" in v["key"]] or macro_values(cfg)
    path = documents.macro_backup_path(cfg)
    if path.exists():
        raise RuntimeError(f"An Office macro backup from an earlier run still exists ({path}). Restore it first "
                           "(Startup checks, \"Office macro setting left by a previous run\").")
    entries = []
    for v in wanted:
        existed, typ, value = reg.get(v["hive"], v["key"], v["name"])
        entries.append({"hive": v["hive"], "key": v["key"], "name": v["name"], "existed": bool(existed),
                        "type": int(typ) if existed else None, "value": value if existed else None})
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"created": dt.datetime.now().isoformat(timespec="seconds"), "entries": entries}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    lines = [f"Saved the current Office macro settings to {path}."]
    for v in wanted:
        reg.set(v["hive"], v["key"], v["name"], int(v["type"]), v["value"])
        lines.append(f"Set {v['hive']}\\{v['key']}\\{v['name']} = {v['value']} for this run.")
    return lines


def restore_macros(cfg, reg) -> list[str]:
    path = documents.macro_backup_path(cfg)
    backup = documents.load_macro_backup(path)
    if backup is None:
        return []
    lines = documents.restore_macro_backup(backup, reg)
    path.unlink()
    return lines + [f"Deleted {path}."]
