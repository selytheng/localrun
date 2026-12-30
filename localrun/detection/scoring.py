"""Severity, points and verdicts. Pure Python (no Windows calls)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from localrun import paths

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

NO_THREATS = "No threats found"
SUSPICIOUS = "Suspicious"
MALICIOUS = "Malicious"
INCONCLUSIVE = "Inconclusive"

ORIGIN_SAMPLE = "Sample"
ORIGIN_BACKGROUND = "Background"
ORIGIN_POSSIBLY_LINKED = "Possibly linked"


@dataclass
class SeverityDef:
    key: str
    label: str
    points: int
    color: str


@dataclass
class ScoringConfig:
    severities: dict[str, SeverityDef]
    max_score: int = 100
    suspicious_from: int = 15
    malicious_from: int = 60
    capa_default: str = "info"
    capa_overrides: dict = field(default_factory=dict)
    yara_default: str = "medium"
    yara_overrides: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | None = None) -> "ScoringConfig":
        path = Path(path or paths.RULES_DIR / "scoring.yaml")
        with open(path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        sev = {}
        for key in SEVERITY_ORDER:
            d = (raw.get("severities") or {}).get(key)
            if not d:
                raise ValueError(f"{path}: severity '{key}' is missing")
            sev[key] = SeverityDef(key, str(d.get("label", key.title())), int(d["points"]),
                                   str(d.get("color", "#9e9e9e")))
        v = raw.get("verdicts") or {}
        cfg = cls(
            severities=sev,
            max_score=int(raw.get("max_score", 100)),
            suspicious_from=int(v.get("suspicious_from", 15)),
            malicious_from=int(v.get("malicious_from", 60)),
            capa_default=str((raw.get("capa") or {}).get("default_severity", "info")).lower(),
            capa_overrides={str(k): str(s).lower() for k, s in ((raw.get("capa") or {}).get("overrides") or {}).items()},
            yara_default=str((raw.get("yara") or {}).get("default_severity", "medium")).lower(),
            yara_overrides={str(k): str(s).lower() for k, s in ((raw.get("yara") or {}).get("overrides") or {}).items()},
        )
        for s in [cfg.capa_default, cfg.yara_default, *cfg.capa_overrides.values(), *cfg.yara_overrides.values()]:
            cfg.check(s)
        return cfg

    def check(self, severity: str) -> str:
        s = str(severity).lower()
        if s not in self.severities:
            raise ValueError(f"Unknown severity '{severity}'. Use one of: {', '.join(SEVERITY_ORDER)}")
        return s

    def points(self, severity: str) -> int:
        return self.severities[self.check(severity)].points

    def capa_severity(self, rule_name: str) -> str:
        return self.capa_overrides.get(rule_name, self.capa_default)

    def yara_severity(self, rule_name: str) -> str:
        return self.yara_overrides.get(rule_name, self.yara_default)


@dataclass
class Detection:
    rule_id: str          # unique per rule; a rule is counted only once
    name: str
    severity: str
    reason: str
    evidence: list[str] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    source: str = "static"   # static / yara / capa / evasion / run
    origin: str = ORIGIN_SAMPLE

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScoreResult:
    score: int
    verdict: str
    detections: list[Detection]
    counts: dict[str, int]
    points: dict[str, int]          # rule_id -> points added
    inconclusive_reasons: list[str]
    incomplete_notes: list[str]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["detections"] = [x.to_dict() for x in self.detections]
        return d


def _rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity)


def merge_detections(detections: list[Detection]) -> list[Detection]:
    """One entry per rule_id: keep the highest severity, merge evidence,
    and prefer Sample origin."""
    merged: dict[str, Detection] = {}
    for d in detections:
        cur = merged.get(d.rule_id)
        if cur is None:
            merged[d.rule_id] = Detection(**{**d.to_dict(), "evidence": list(d.evidence), "mitre": list(d.mitre)})
            continue
        if _rank(d.severity) < _rank(cur.severity):
            cur.severity = d.severity
        if d.origin == ORIGIN_SAMPLE:
            cur.origin = ORIGIN_SAMPLE
        for e in d.evidence:
            if e not in cur.evidence:
                cur.evidence.append(e)
        for m in d.mitre:
            if m not in cur.mitre:
                cur.mitre.append(m)
    return sorted(merged.values(), key=lambda x: (_rank(x.severity), x.name.lower()))


def score_detections(detections: list[Detection], cfg: ScoringConfig,
                     inconclusive_reasons: list[str] | None = None) -> ScoreResult:
    """inconclusive_reasons: conditions under which 0-14 must not be shown
    as "No threats found" (failed tool, incomplete run, strong evasion...)."""
    inconclusive_reasons = list(inconclusive_reasons or [])
    for d in detections:
        cfg.check(d.severity)
    merged = merge_detections(detections)
    points = {d.rule_id: (cfg.points(d.severity) if d.origin == ORIGIN_SAMPLE else 0) for d in merged}
    total = min(cfg.max_score, sum(points.values()))
    counts = {k: 0 for k in SEVERITY_ORDER}
    for d in merged:
        counts[d.severity] += 1

    if total >= cfg.malicious_from:
        verdict = MALICIOUS
    elif total >= cfg.suspicious_from:
        verdict = SUSPICIOUS
    else:
        verdict = INCONCLUSIVE if inconclusive_reasons else NO_THREATS
    notes = list(inconclusive_reasons) if verdict != INCONCLUSIVE else []
    return ScoreResult(total, verdict, merged, counts, points, inconclusive_reasons, notes)
