"""PE-sieve (sample processes, every 30 s, each new one, and at Stop) and
HollowsHunter (all processes, at Stop). No dumps are written (/ofilter 2):
LocalRun never leaves malicious code unzipped on disk; the JSON reports are
kept."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from localrun.util import proc

MOD_KEYS = ("replaced", "hdr_modified", "hdr_mod", "patched", "iat_hooked", "implanted_pe", "implanted_shc",
            "implanted", "unreachable_file", "other")


@dataclass
class MemFinding:
    tool: str            # PE-sieve / HollowsHunter
    pid: int
    name: str
    suspicious: int
    kinds: dict = field(default_factory=dict)
    time: str = ""
    origin: str = ""
    label: str = ""

    def to_dict(self) -> dict:
        return dict(self.__dict__)

    @property
    def summary(self) -> str:
        kinds = ", ".join(f"{k} {v}" for k, v in self.kinds.items() if v)
        return f"{self.name} (PID {self.pid}): {self.suspicious} suspicious module(s){': ' + kinds if kinds else ''}"


def _json_blob(text: str):
    """The first JSON object printed by the tool."""
    start = (text or "").find("{")
    while start >= 0:
        depth = 0
        for i in range(start, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[start:i + 1])
                    except ValueError:
                        break
        start = text.find("{", start + 1)
    return None


def _kinds(d: dict) -> dict:
    return {k: int(d[k]) for k in MOD_KEYS if isinstance(d.get(k), (int, float)) and int(d[k])}


def parse_pesieve(text: str, pid: int, name: str) -> MemFinding | None:
    """PE-sieve /json report: scanned.modified.total and its parts."""
    data = _json_blob(text)
    if isinstance(data, dict):
        mod = (data.get("scanned") or {}).get("modified") or data.get("modified") or {}
        if isinstance(mod, dict) and "total" in mod:
            return MemFinding("PE-sieve", pid, name, int(mod.get("total") or 0), _kinds(mod))
    m = re.search(r"(?i)total suspicious:\s*(\d+)", text or "")
    if m:
        return MemFinding("PE-sieve", pid, name, int(m.group(1)))
    return None


def parse_hollows(text: str) -> list[MemFinding] | None:
    """HollowsHunter /json summary: a list of suspicious processes."""
    data = _json_blob(text)
    if not isinstance(data, dict):
        return None
    items = data.get("suspicious")
    if items is None:
        items = next((v for v in data.values() if isinstance(v, list) and v and isinstance(v[0], dict)
                      and "pid" in v[0]), [])
    out = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        kinds = _kinds(it)
        out.append(MemFinding("HollowsHunter", int(it.get("pid") or 0), str(it.get("name") or ""),
                              sum(kinds.values()) or 1, kinds))
    return out


class MemScanner:
    def __init__(self, pesieve: str, hollows: str, run_dir: Path, cfg):
        self.pesieve = pesieve
        self.hollows = hollows
        self.dir = Path(run_dir) / "memscan"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.cfg = cfg
        self.errors: list[str] = []

    def scan_pid(self, pid: int, name: str) -> MemFinding | None:
        out = self.dir / f"pesieve_{pid}"
        res = proc.run([self.pesieve, "/pid", str(pid), "/ofilter", "2", "/json", "/dir", str(out)],
                       timeout=self.cfg.timeout("pesieve"), cwd=str(self.dir))
        (self.dir / f"pesieve_{pid}.txt").write_text(res.output, encoding="utf-8", errors="replace")
        f = parse_pesieve(res.output, pid, name)
        if f is None:
            self.errors.append(f"PE-sieve on {name} (PID {pid}): " + (res.describe_failure()[:200] if not res.ok
                                                                          else "no report"))
        return f

    def hollows_hunter(self) -> list[MemFinding]:
        out = self.dir / "hollows_hunter"
        res = proc.run([self.hollows, "/ofilter", "2", "/json", "/dir", str(out)],
                       timeout=self.cfg.timeout("hollows_hunter"), cwd=str(self.dir))
        (self.dir / "hollows_hunter.txt").write_text(res.output, encoding="utf-8", errors="replace")
        found = parse_hollows(res.output)
        if found is None:
            self.errors.append("HollowsHunter: " + (res.describe_failure()[:300] if not res.ok else "no JSON report"))
            return []
        return found
