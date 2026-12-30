"""Evaluate rules/evasion.yaml, capa anti-analysis matches and evasion.yar
YARA matches. Pure Python."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from localrun import paths
from localrun.detection.scoring import Detection
from localrun.detection.textmatch import TextItem, compile_pattern, match_patterns, match_sleeps

STRONG = "strong"
WEAK = "weak"


@dataclass
class Indicator:
    id: str
    name: str
    strength: str
    source: str                 # rules / capa / yara
    evidence: list[str] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class EvasionResult:
    strong: list[Indicator] = field(default_factory=list)
    weak: list[Indicator] = field(default_factory=list)
    limited: list[str] = field(default_factory=list)   # why the check may have missed things

    @property
    def status(self) -> str:
        parts = []
        if self.strong:
            parts.append("Evasion detected")
        if self.limited:
            parts.append("Evasion check limited")
        if parts:
            return " + ".join(parts)
        if self.weak:
            return "Weak indicators only (warnings)"
        return "No evasion indicators found"

    def to_dict(self) -> dict:
        return {"status": self.status, "strong": [i.to_dict() for i in self.strong],
                "weak": [i.to_dict() for i in self.weak], "limited": list(self.limited)}


def _split_mitre(value) -> list[str]:
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [v.strip() for v in str(value).split(",") if v.strip()]


@dataclass
class EvasionConfig:
    severity_by_strength: dict[str, str]
    capa_namespaces: list[dict]
    limited_capa_namespaces: list[str]
    indicators: list[dict]
    capa_rule_names: list[dict] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path | None = None) -> "EvasionConfig":
        path = Path(path or paths.RULES_DIR / "evasion.yaml")
        with open(path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        inds = raw.get("indicators") or []
        seen = set()
        for i in inds:
            iid = i.get("id")
            if not iid or iid in seen:
                raise ValueError(f"{path}: every indicator needs a unique id (problem: {iid!r})")
            seen.add(iid)
            if i.get("type") == "sleep":
                for p in i.get("patterns") or []:
                    compile_pattern({"regex": p["regex"]})
                continue
            if i.get("strength") not in (STRONG, WEAK):
                raise ValueError(f"{path}: indicator {iid} needs strength: strong or weak")
            for p in i.get("patterns") or []:
                compile_pattern(p)
            for group in i.get("all_groups") or []:
                for p in group:
                    compile_pattern(p)
        sev = {STRONG: "medium", WEAK: "info", **(raw.get("severity_by_strength") or {})}
        return cls(sev, list(raw.get("capa_namespaces") or []),
                   list(raw.get("limited_capa_namespaces") or []), inds,
                   list(raw.get("capa_rule_names") or []))

    def capa_evasion_entry(self, rule: dict) -> dict | None:
        """The evasion.yaml entry a capa rule falls under, or None."""
        ns = rule.get("namespace") or ""
        for entry in self.capa_namespaces:
            if ns.startswith(entry.get("prefix", "\0")):
                return entry
        name = (rule.get("name") or "").lower()
        for entry in self.capa_rule_names:
            if entry.get("contains") and entry["contains"].lower() in name:
                return entry
        return None

    # ------------------------------------------------------------------

    def evaluate(self, items: list[TextItem], capa_rules: list[dict] | None = None,
                 yara_matches: list[dict] | None = None, limited: list[str] | None = None) -> EvasionResult:
        """items: text to search. capa_rules: parse_capa()["rules"].
        yara_matches: evasion.yar matches as {"rule", "meta", "strings"}.
        limited: reasons found elsewhere (packed file, VBA stomping...)."""
        res = EvasionResult(limited=list(limited or []))
        found: list[Indicator] = []

        for ind in self.indicators:
            sources = ind.get("sources")
            if ind.get("type") == "sleep":
                hits = match_sleeps(ind.get("patterns") or [], items, sources)
                weak_s = float(ind.get("weak_seconds", 60))
                strong_s = float(ind.get("strong_seconds", 300))
                longest = max((s for s, _ in hits), default=0)
                if longest >= weak_s:
                    strength = STRONG if longest >= strong_s else WEAK
                    ev = [f"{e} ({secs:g} s)" for secs, e in sorted(hits, key=lambda h: -h[0]) if secs >= weak_s]
                    found.append(Indicator(ind["id"], ind.get("name", ind["id"]), strength, "rules",
                                           ev[:10], _split_mitre(ind.get("mitre"))))
                continue
            if ind.get("all_groups"):
                evidence, ok = [], True
                for group in ind["all_groups"]:
                    m = match_patterns(group, items, sources, max_evidence=3)
                    if not m.count:
                        ok = False
                        break
                    evidence.extend(str(e) for e in m.evidence)
                if not ok:
                    continue
            else:
                m = match_patterns(ind.get("patterns") or [], items, sources)
                if m.distinct < int(ind.get("min_distinct", 1)) or not m.count:
                    continue
                evidence = [str(e) for e in m.evidence]
            found.append(Indicator(ind["id"], ind.get("name", ind["id"]), ind["strength"], "rules",
                                   evidence, _split_mitre(ind.get("mitre"))))

        for rule in capa_rules or []:
            ns = rule.get("namespace") or ""
            entry = self.capa_evasion_entry(rule)
            if entry is not None:
                found.append(Indicator(f"CAPA:{rule['name']}", f"capa: {rule['name']}",
                                       entry.get("strength", WEAK), "capa",
                                       [f"[capa] rule '{rule['name']}' in {ns or 'no namespace'} "
                                        f"({rule.get('matches', 0)} match(es))"],
                                       list(rule.get("attack") or entry.get("mitre") or [])))
            if any(ns.startswith(p) for p in self.limited_capa_namespaces):
                res.limited.append(f"capa: {rule['name']} ({ns})")

        for ym in yara_matches or []:
            meta = ym.get("meta") or {}
            strength = str(meta.get("strength", WEAK)).lower()
            strength = strength if strength in (STRONG, WEAK) else WEAK
            where = ym.get("file") or "sample"
            ev = [f"[yara] {where}: {s}" for s in (ym.get("strings") or [])[:10]] or [f"[yara] {where}: rule {ym['rule']}"]
            found.append(Indicator(f"YARA:{ym['rule']}", f"{ym['rule']}: {meta.get('description', '')}".rstrip(": "),
                                   strength, "yara", ev, _split_mitre(meta.get("mitre"))))

        for ind in found:
            (res.strong if ind.strength == STRONG else res.weak).append(ind)
        # de-duplicate limited reasons, keep order
        res.limited = list(dict.fromkeys(res.limited))
        return res

    def detections(self, result: EvasionResult) -> list[Detection]:
        out = []
        for ind in result.strong + result.weak:
            sev = self.severity_by_strength.get(ind.strength, "info")
            label = "Strong" if ind.strength == STRONG else "Weak"
            out.append(Detection(rule_id=f"EVASION:{ind.id}", name=f"Evasion: {ind.name}", severity=sev,
                                 reason=f"{label} VM/sandbox evasion indicator.",
                                 evidence=list(ind.evidence), mitre=list(ind.mitre), source="evasion"))
        return out
