"""Office and PDF reader detection, and recovery of an Office macro setting
left changed by a crashed run."""

from __future__ import annotations

import json
import os
from pathlib import Path

from localrun import paths
from localrun.checks import tools
from localrun.checks.models import CheckResult, Fix, Group, Status
from localrun.util import proc
from localrun.util.fileinfo import get_file_version

APP_PATHS = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"
APP_PATHS_WOW = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths"


def app_path_lookup(reg, exe_name: str) -> str | None:
    for hive in ("HKLM", "HKCU"):
        for base in (APP_PATHS, APP_PATHS_WOW):
            exists, _, value = reg.get_default(hive, f"{base}\\{exe_name}")
            if exists and value:
                p = proc.expand_env(str(value)).strip('"')
                if os.path.isfile(p):
                    return p
    return None


def _find_app(cfg, reg, check_id: str, exe_names: list[str], fallbacks: list[str],
              hints: list[str] | None = None) -> tuple[str | None, str, str]:
    """Return (path, how, source). Order: Browse path, LocalRun tools folder,
    App Paths registry, known install locations."""
    manual = cfg.tool_path(check_id)
    if manual:
        p = proc.expand_env(manual)
        if os.path.isfile(p):
            return p, "Path set with Browse", tools.SOURCE_BROWSE
        return None, f"Browse path missing: {manual}", tools.SOURCE_BROWSE
    p = tools.find_in_local_tools(cfg, exe_names, hints or [])
    if p:
        return p, f"Found in the LocalRun tools folder ({tools.local_tools_dir(cfg)})", tools.SOURCE_LOCAL
    for exe in exe_names:
        p = app_path_lookup(reg, exe)
        if p:
            return p, "Found in App Paths registry", tools.SOURCE_SYSTEM
    for fb in fallbacks:
        p = proc.expand_env(fb)
        if not proc.has_unexpanded(p) and os.path.isfile(p):
            return p, "Found at a known location", tools.SOURCE_SYSTEM
    return None, f"Not found ({', '.join(exe_names)}) in the LocalRun tools folder or on the system.", ""


def check_document_apps(cfg, reg) -> list[CheckResult]:
    results = []
    dcfg = cfg.get("documents", default={}) or {}
    for app in dcfg.get("apps", []):
        needed = ", ".join(app.get("file_types", []))
        info = {"file_types": app.get("file_types", []), "suite": app.get("suite")}
        if cfg.is_skipped(app["id"]):
            results.append(CheckResult(
                app["id"], app["name"], Group.DOCUMENT, Status.SKIPPED,
                detail=f"Skipped by you: not needed on this VM, so it is not checked.\n"
                       f"Files of type {needed} can still be selected and scanned, but \"Run now\" is "
                       f"blocked for them.\nPress \"Don't skip\" to check for it again.",
                install=app.get("install", ""), extra={**info, "source": ""}))
            continue
        path, how, source = _find_app(cfg, reg, app["id"], app.get("exe", []), app.get("fallback_paths", []),
                                      app.get("local", []))
        if path:
            results.append(CheckResult(app["id"], app["name"], Group.DOCUMENT, Status.READY, path=path,
                                       version=get_file_version(path) or "",
                                       detail=f"{how}. Needed for: {needed}.", install=app.get("install", ""),
                                       browsable=True, extra={**info, "source": source}))
        else:
            results.append(CheckResult(app["id"], app["name"], Group.DOCUMENT, Status.MISSING,
                                       detail=f"{how} \"Run now\" will be blocked for: {needed}. "
                                              "Other file types are not affected.\n"
                                              "Not needed? Press \"Skip\".",
                                       install=app.get("install", ""), browsable=True,
                                       extra={**info, "source": ""}))
    return results


# --------------------------------------------------------------------------
# Office macro setting backup (written by the launcher in phase 2)
# --------------------------------------------------------------------------


def macro_backup_path(cfg) -> Path:
    return paths.resolve_app_path(cfg.get("documents", "macro_backup_file",
                                          default="data/state/office_macro_backup.json"))


def load_macro_backup(path: Path) -> dict | None:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def restore_macro_backup(backup: dict, reg) -> list[str]:
    """Put every saved Office registry value back exactly as it was.
    Each entry: hive, key, name, existed, type, value."""
    done = []
    for e in backup.get("entries", []):
        where = f"{e['hive']}\\{e['key']}\\{e['name']}"
        if e.get("existed"):
            reg.set(e["hive"], e["key"], e["name"], int(e["type"]), e["value"])
            done.append(f"Restored {where} = {e['value']}")
        else:
            reg.delete(e["hive"], e["key"], e["name"])
            done.append(f"Removed {where} (it did not exist before)")
    return done


def check_macro_leftover(cfg) -> CheckResult | None:
    path = macro_backup_path(cfg)
    try:
        backup = load_macro_backup(path)
    except (OSError, ValueError) as exc:
        return CheckResult("office_macro_leftover", "Office macro setting left by a previous run", Group.RUN,
                           Status.BROKEN, path=str(path),
                           detail=f"A backup file exists but cannot be read: {exc}. Check it by hand.")
    if backup is None:
        return None
    lines = [f"{e['hive']}\\{e['key']}\\{e['name']}: was "
             f"{e['value'] if e.get('existed') else '(not set)'}" for e in backup.get("entries", [])]
    return CheckResult(
        "office_macro_leftover", "Office macro setting left by a previous run", Group.RUN, Status.BROKEN,
        path=str(path),
        detail="A previous run changed the Office macro setting and did not put it back "
               f"(saved {backup.get('created', '?')}). Original values:\n" + "\n".join(lines),
        fix=Fix("restore_office_override", "Restore the original Office macro setting",
                "LocalRun will write back these original values:\n" + "\n".join(lines)))
