"""Autorunsc before the launch and after Stop; the differences are the
autostart entries the run added, removed or changed."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from pathlib import Path

from localrun.util import proc

KEY_FIELDS = ("Entry Location", "Entry")


@dataclass
class AutorunsDiff:
    added: list[dict] = field(default_factory=list)
    removed: list[dict] = field(default_factory=list)
    changed: list[dict] = field(default_factory=list)   # {"before": row, "after": row}
    error: str = ""

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def parse_csv(text: str) -> list[dict]:
    text = (text or "").lstrip("﻿")
    lines = text.splitlines()
    start = next((i for i, ln in enumerate(lines) if "Entry Location" in ln), None)
    if start is None:
        return []
    rows = []
    for r in csv.DictReader(io.StringIO("\n".join(lines[start:]))):
        r = {(k or "").strip(): (v or "").strip() for k, v in r.items() if k}
        if r.get("Entry Location") or r.get("Entry"):
            rows.append(r)
    return rows


def _key(r: dict) -> tuple:
    return tuple(r.get(k, "").lower() for k in KEY_FIELDS) + (r.get("Image Path", "").lower(),)


def _fingerprint(r: dict) -> tuple:
    return (r.get("Launch String", ""), r.get("Enabled", ""), r.get("SHA-256", "") or r.get("SHA-1", "")
            or r.get("MD5", ""))


def diff(before: list[dict], after: list[dict]) -> AutorunsDiff:
    b = {_key(r): r for r in before}
    a = {_key(r): r for r in after}
    d = AutorunsDiff()
    for k, r in a.items():
        if k not in b:
            d.added.append(r)
        elif _fingerprint(r) != _fingerprint(b[k]):
            d.changed.append({"before": b[k], "after": r})
    for k, r in b.items():
        if k not in a:
            d.removed.append(r)
    return d


def describe(r: dict) -> str:
    where = f"{r.get('Entry Location', '')}\\{r.get('Entry', '')}".strip("\\")
    cmd = r.get("Launch String") or r.get("Image Path") or ""
    return f"{where}: {cmd}" if cmd else where


class Autorunsc:
    def __init__(self, exe: str, run_dir: Path, cfg):
        self.exe = exe
        self.dir = Path(run_dir)
        self.cfg = cfg
        self.args = [str(a) for a in (cfg.get("autorunsc", "args", default=None)
                                      or ["-accepteula", "-nobanner", "-a", "*", "-c", "-h"])]

    def snapshot(self, name: str, log) -> list[dict]:
        out = self.dir / f"autoruns_{name}.csv"
        log(f"Autorunsc ({name})... this can take a few minutes.")
        res = proc.run([self.exe, *self.args], timeout=self.cfg.timeout("autorunsc"))
        if not res.ok and not res.stdout:
            raise RuntimeError("Autorunsc failed: " + res.describe_failure()[:400])
        out.write_text(res.stdout, encoding="utf-8")
        rows = parse_csv(res.stdout)
        if not rows:
            raise RuntimeError("Autorunsc printed no CSV entries: " + res.describe_failure()[:300])
        log(f"Autorunsc ({name}): {len(rows)} autostart entries saved to {out.name}.")
        return rows
