"""Check that the YARA rule set (YARA-Forge) and LocalRun's evasion rules
are installed and compile."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

from localrun import paths
from localrun.checks.models import CheckResult, Group, Status

# Some community rules use these external variables. Empty defaults let the
# rules compile; the static scan passes real values.
YARA_EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}

_DATE_PATTERNS = [
    re.compile(r"(?<!\d)(20\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])(?!\d)"),
    re.compile(r"(?<!\d)(20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(?!\d)"),
]
_HEADER_HINT = re.compile(r"(?i)version|release|date|generated|built|created")
_RULE_DECL = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+[A-Za-z_]\w*", re.MULTILINE)


def find_date(text: str) -> dt.date | None:
    for pat in _DATE_PATTERNS:
        m = pat.search(text or "")
        if m:
            try:
                return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            except ValueError:
                continue
    return None


def parse_release_date(version_text: str | None, header_text: str | None,
                       names: list[str]) -> tuple[dt.date | None, str]:
    """Find the rule set release date. Returns (date, where it came from)."""
    if version_text:
        d = find_date(version_text)
        if d:
            return d, "version file"
    if header_text:
        for line in header_text.splitlines()[:80]:
            if _HEADER_HINT.search(line):
                d = find_date(line)
                if d:
                    return d, "rule file header"
    for name in names:
        d = find_date(name)
        if d:
            return d, f"name '{name}'"
    return None, ""


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", text)


def count_rules_in_source(text: str) -> int:
    """Fallback rule counter (used only if yara-python cannot enumerate)."""
    return len(_RULE_DECL.findall(strip_comments(text)))


def rule_files(folder: Path) -> list[Path]:
    if not folder.is_dir():
        return []
    files = [p for p in folder.rglob("*") if p.is_file() and p.suffix.lower() in (".yar", ".yara")]
    return sorted(files)


def compile_files(files: list[Path]):
    """Compile rule files with yara-python. Returns (rules, rule_count)."""
    import yara  # type: ignore

    filepaths = {f"ns{i}_{re.sub(r'[^A-Za-z0-9_]', '_', f.stem)}": str(f) for i, f in enumerate(files)}
    rules = yara.compile(filepaths=filepaths, externals=YARA_EXTERNALS)
    try:
        count = sum(1 for _ in rules)
    except TypeError:
        count = sum(count_rules_in_source(f.read_text(encoding="utf-8", errors="replace")) for f in files)
    return rules, count


def check_yara_ruleset(cfg) -> CheckResult:
    ycfg = cfg.get("yara", default={}) or {}
    folder = paths.resolve_app_path(ycfg.get("ruleset_dir", "rules/yara/forge"))
    name = "YARA rule set (YARA-Forge)"
    install = ycfg.get("ruleset_install", "")
    files = rule_files(folder)
    if not files:
        return CheckResult("yara_rules", name, Group.STATIC, Status.MISSING, path=str(folder),
                           detail=f"No .yar/.yara files in {folder}.", install=install)
    try:
        _, count = compile_files(files)
    except Exception as exc:  # noqa: BLE001
        return CheckResult("yara_rules", name, Group.STATIC, Status.BROKEN, path=str(folder),
                           detail=f"The rule set does not compile:\n{exc}", install=install)

    version_text = None
    for vname in ycfg.get("version_files", ["VERSION.txt"]):
        vf = folder / vname
        if vf.is_file():
            version_text = vf.read_text(encoding="utf-8", errors="replace")[:2000]
            break
    header = files[0].read_text(encoding="utf-8", errors="replace")[:20000]
    names = [p.name for p in files] + [folder.name]
    date, source = parse_release_date(version_text, header, names)
    if date:
        date_text = f"{date.isoformat()} (from {source})"
    else:
        newest = max(f.stat().st_mtime for f in files)
        date_text = (f"unknown - newest rule file modified {dt.date.fromtimestamp(newest).isoformat()} "
                     "(add VERSION.txt with the release tag, see README)")
    extra = {"rule_count": count, "release_date": date.isoformat() if date else None}
    if count == 0:
        return CheckResult("yara_rules", name, Group.STATIC, Status.BROKEN, path=str(folder),
                           version="0 rules", detail="The rule set compiled but contains 0 rules.",
                           install=install, extra=extra)
    detail = f"{len(files)} file(s) compiled, {count} rules. Release date: {date_text}."
    max_age = int(ycfg.get("warn_if_older_than_days", 120))
    if date and (dt.date.today() - date).days > max_age:
        detail += f"\nNote: the rule set is more than {max_age} days old. Update it before the clean snapshot."
    return CheckResult("yara_rules", name, Group.STATIC, Status.READY, path=str(folder),
                       version=f"{count} rules, {date.isoformat() if date else 'date unknown'}",
                       detail=detail, install=install, extra=extra)


def check_evasion_rules(cfg) -> CheckResult:
    ycfg = cfg.get("yara", default={}) or {}
    path = paths.resolve_app_path(ycfg.get("evasion_rules", "rules/yara/evasion.yar"))
    name = "LocalRun evasion rules (evasion.yar)"
    if not path.is_file():
        return CheckResult("evasion_rules", name, Group.STATIC, Status.MISSING, path=str(path),
                           detail="evasion.yar is missing. It ships with LocalRun; restore it from the project.")
    try:
        _, count = compile_files([path])
    except Exception as exc:  # noqa: BLE001
        return CheckResult("evasion_rules", name, Group.STATIC, Status.BROKEN, path=str(path),
                           detail=f"evasion.yar does not compile:\n{exc}")
    if count == 0:
        return CheckResult("evasion_rules", name, Group.STATIC, Status.BROKEN, path=str(path),
                           detail="evasion.yar compiled but contains 0 rules.")
    return CheckResult("evasion_rules", name, Group.STATIC, Status.READY, path=str(path),
                       version=f"{count} rules", detail=f"Compiled, {count} rules.",
                       extra={"rule_count": count})
