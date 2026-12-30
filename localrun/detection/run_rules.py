"""Run detections (phase 3): rules\\run_rules.yaml applied to what the run
recorded. Pure Python, unit tested anywhere.

Records come from Sample-side Sysmon events, Procmon entries, script blocks
and the FakeNet-NG log. Built-in checks cover what one record cannot show
(a dropped file that is executed later, injected processes, memory scans,
new autostart entries, possibly linked processes).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from localrun import paths
from localrun.detection.scoring import (ORIGIN_BACKGROUND, ORIGIN_POSSIBLY_LINKED, ORIGIN_SAMPLE, SEVERITY_ORDER,
                                        Detection)

MAX_EVIDENCE = 12
SOURCES = ("sysmon", "procmon", "scriptblock", "fakenet")
BUILTINS = ("dropped_and_executed", "injected_process", "memory_modified", "memory_modified_background",
            "autorun_added", "possibly_linked")


class RuleError(ValueError):
    pass


@dataclass
class Record:
    source: str
    fields: dict[str, str]
    origin: str                     # Sample / Possibly linked / Background (scoring origins)
    process: str = ""
    time: str = ""
    summary: str = ""
    label: str = ""                 # "Linked via ..." / "Injected by sample (...)" for inferred items
    keys: list[str] = field(default_factory=list)   # items this record is about (for per-item severity)
    event_id: int = 0

    def evidence(self) -> str:
        who = f"{self.process}: " if self.process else ""
        lab = f" [{self.label}]" if self.label else ""
        return f"{self.time[11:19] + ' ' if len(self.time) > 18 else ''}{who}{self.summary}{lab}".strip()


@dataclass
class Rule:
    id: str
    name: str
    severity: str
    mitre: list[str]
    source: str
    events: list[int]
    where: list[dict]               # alternatives (where_any); [] = always
    not_: dict
    min_count: int = 1

    def matches(self, r: Record) -> bool:
        if r.source != self.source:
            return False
        if self.events and r.event_id not in self.events:
            return False
        f = dict(r.fields, _event=str(r.event_id))
        if self.where and not any(all(_field_match(f, k, rx) for k, rx in alt.items()) for alt in self.where):
            return False
        return not any(_field_match(f, k, rx) for k, rx in self.not_.items())


def _field_match(fields: dict, key: str, rx: re.Pattern) -> bool:
    value = fields.get(key)
    return value is not None and bool(rx.search(str(value)))


def _compile(d: dict, where: str) -> dict:
    out = {}
    for k, v in (d or {}).items():
        try:
            out[str(k)] = re.compile(str(v), re.I | re.S)
        except re.error as exc:
            raise RuleError(f"{where}: bad regular expression for {k}: {exc}") from exc
    return out


@dataclass
class RunRules:
    rules: list[Rule]
    builtin: dict[str, dict]

    @classmethod
    def load(cls, path: Path | None = None) -> "RunRules":
        path = Path(path or paths.RULES_DIR / "run_rules.yaml")
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        rules, seen = [], set()
        for i, r in enumerate(raw.get("rules") or []):
            where = f"{path.name} rule {i + 1} ({r.get('id', '?')})"
            rid = str(r.get("id") or "")
            if not rid or rid in seen:
                raise RuleError(f"{where}: missing or duplicate id")
            seen.add(rid)
            sev = str(r.get("severity", "")).lower()
            if sev not in SEVERITY_ORDER:
                raise RuleError(f"{where}: severity must be one of {', '.join(SEVERITY_ORDER)}")
            src = str(r.get("source", "sysmon"))
            if src not in SOURCES:
                raise RuleError(f"{where}: source must be one of {', '.join(SOURCES)}")
            alts = [_compile(a, where) for a in (r.get("where_any") or [])]
            if r.get("where"):
                alts = [dict(_compile(r["where"], where), **a) for a in alts] if alts else [_compile(r["where"], where)]
            rules.append(Rule(rid, str(r.get("name") or rid), sev, [str(m) for m in r.get("mitre") or []], src,
                              [int(e) for e in r.get("events") or []], alts, _compile(r.get("not"), where),
                              int(r.get("min_count", 1))))
        builtin = {}
        for name in BUILTINS:
            b = (raw.get("builtin") or {}).get(name) or {}
            sev = str(b.get("severity", "info")).lower()
            if sev not in SEVERITY_ORDER:
                raise RuleError(f"{path.name} builtin {name}: bad severity {sev}")
            builtin[name] = {"name": str(b.get("name") or name), "severity": sev,
                             "mitre": [str(m) for m in b.get("mitre") or []]}
        return cls(rules, builtin)


@dataclass
class RunFacts:
    """What the built-in checks need besides the records."""
    injected: list[dict] = field(default_factory=list)      # {"process", "reason", "guid"}
    possibly: list[dict] = field(default_factory=list)      # {"process", "reason", "guid"}
    memory: list[dict] = field(default_factory=list)        # {"summary", "origin", "guid", "process"}
    autoruns_added: list[dict] = field(default_factory=list)  # {"summary", "origin", "reason", "key"}


@dataclass
class Hit:
    detection: Detection
    keys: set[str]


def _origin_of(records: list[Record]) -> str:
    if any(r.origin == ORIGIN_SAMPLE for r in records):
        return ORIGIN_SAMPLE
    if any(r.origin == ORIGIN_POSSIBLY_LINKED for r in records):
        return ORIGIN_POSSIBLY_LINKED
    return ORIGIN_BACKGROUND


def _evidence(items: list[str]) -> list[str]:
    out = []
    for e in items:
        if e not in out:
            out.append(e)
    if len(out) > MAX_EVIDENCE:
        out = out[:MAX_EVIDENCE] + [f"... and {len(out) - MAX_EVIDENCE} more"]
    return out


def evaluate(rules: RunRules, records: list[Record], facts: RunFacts | None = None) -> list[Hit]:
    facts = facts or RunFacts()
    hits: list[Hit] = []
    for rule in rules.rules:
        matched = [r for r in records if r.origin != ORIGIN_BACKGROUND and rule.matches(r)]
        if len(matched) < max(1, rule.min_count):
            continue
        reason = rule.name + (f" ({len(matched)} times)" if len(matched) > 1 else "")
        d = Detection(rule.id, rule.name, rule.severity, reason, _evidence([r.evidence() for r in matched]),
                      list(rule.mitre), "run", _origin_of(matched))
        hits.append(Hit(d, {k for r in matched for k in r.keys}))

    def builtin(name: str, evidence: list[str], origin: str, keys: set[str], suffix: str = "") -> None:
        b = rules.builtin[name]
        rid = f"run_builtin_{name}"
        hits.append(Hit(Detection(rid, b["name"], b["severity"], b["name"] + suffix, _evidence(evidence),
                                  list(b["mitre"]), "run", origin), keys))

    # A file written by the sample, then started as a process by the sample.
    created = {}
    for r in records:
        if r.source == "sysmon" and r.event_id == 11 and r.origin == ORIGIN_SAMPLE:
            created.setdefault(r.fields.get("TargetFilename", "").lower(), r)
    ran = [r for r in records if r.source == "sysmon" and r.event_id == 1 and r.origin == ORIGIN_SAMPLE
           and r.fields.get("Image", "").lower() in created]
    if ran:
        builtin("dropped_and_executed", [f"{created[r.fields['Image'].lower()].evidence()} -> started: "
                                         f"{r.evidence()}" for r in ran], ORIGIN_SAMPLE,
                {k for r in ran for k in r.keys} | {f"file:{r.fields['Image'].lower()}" for r in ran})
    if facts.injected:
        builtin("injected_process", [f"{i['process']}: {i['reason']}" for i in facts.injected], ORIGIN_SAMPLE,
                {f"proc:{i['guid']}" for i in facts.injected if i.get("guid")})
    sample_mem = [m for m in facts.memory if m["origin"] == ORIGIN_SAMPLE]
    bg_mem = [m for m in facts.memory if m["origin"] != ORIGIN_SAMPLE]
    if sample_mem:
        builtin("memory_modified", [m["summary"] for m in sample_mem], ORIGIN_SAMPLE,
                {f"proc:{m['guid']}" for m in sample_mem if m.get("guid")})
    if bg_mem:
        builtin("memory_modified_background", [m["summary"] for m in bg_mem], ORIGIN_BACKGROUND, set())
    if facts.autoruns_added:
        sample_ar = [a for a in facts.autoruns_added if a["origin"] == ORIGIN_SAMPLE]
        group = sample_ar or facts.autoruns_added
        builtin("autorun_added", [f"{a['summary']} ({a['reason']})" for a in group],
                ORIGIN_SAMPLE if sample_ar else ORIGIN_BACKGROUND, {a["key"] for a in group})
    if facts.possibly:
        builtin("possibly_linked", [f"{p['process']}: {p['reason']}" for p in facts.possibly], ORIGIN_POSSIBLY_LINKED,
                {f"proc:{p['guid']}" for p in facts.possibly if p.get("guid")})
    return hits
