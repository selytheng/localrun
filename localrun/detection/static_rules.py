"""Evaluate rules/static_rules.yaml against scan facts and text. Pure Python."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from localrun import paths
from localrun.detection.scoring import Detection, ScoringConfig
from localrun.detection.textmatch import TextItem, compile_pattern, match_patterns


@dataclass
class Feature:
    value: object
    evidence: list[str] = field(default_factory=list)


@dataclass
class StaticRules:
    rules: list[dict]

    @classmethod
    def load(cls, path: Path | None = None, scoring: ScoringConfig | None = None) -> "StaticRules":
        path = Path(path or paths.RULES_DIR / "static_rules.yaml")
        with open(path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        rules = raw.get("rules") or []
        seen = set()
        for r in rules:
            rid = r.get("id")
            if not rid or rid in seen:
                raise ValueError(f"{path}: every rule needs a unique id (problem: {rid!r})")
            seen.add(rid)
            if r.get("type") not in ("feature", "text"):
                raise ValueError(f"{path}: rule {rid} has unknown type {r.get('type')!r}")
            if scoring:
                scoring.check(r.get("severity", ""))
            if r["type"] == "text":
                for p in r.get("patterns") or []:
                    compile_pattern(p)  # fail early on a bad regex
        return cls(rules)

    def evaluate(self, features: dict[str, Feature], items: list[TextItem]) -> tuple[list[Detection], set[str]]:
        """Returns (detections, tags of rules that fired)."""
        detections, tags = [], set()
        for r in self.rules:
            if r["type"] == "feature":
                f = features.get(r["feature"])
                if f is None:
                    continue
                if "min" in r:
                    try:
                        hit = float(f.value) >= float(r["min"])
                    except (TypeError, ValueError):
                        hit = False
                else:
                    hit = bool(f.value)
                if not hit:
                    continue
                evidence = list(f.evidence)[:10]
            else:
                res = match_patterns(r.get("patterns") or [], items, r.get("sources"))
                if res.count < int(r.get("min_count", 1)) or res.distinct < int(r.get("min_distinct", 1)):
                    continue
                evidence = [str(e) for e in res.evidence]
                if res.count > len(res.evidence):
                    evidence.append(f"({res.count} matches in total)")
            if r.get("tag"):
                tags.add(r["tag"])
            detections.append(Detection(rule_id=r["id"], name=r.get("name", r["id"]),
                                        severity=str(r.get("severity", "info")).lower(),
                                        reason=r.get("reason", ""), evidence=evidence,
                                        mitre=list(r.get("mitre") or []), source="static"))
        return detections, tags
