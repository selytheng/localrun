"""Pattern matching over text with evidence (source, location, snippet).
Used by the static rules and the evasion indicators. Pure Python."""

from __future__ import annotations

import bisect
import re
from dataclasses import asdict, dataclass
from typing import Callable


@dataclass
class TextItem:
    source: str      # strings / script / macro / decoded / pdf_js / lnk / extracted
    text: str
    location: str    # e.g. "file offset 0x1A2B", "Module1", "script"
    line_numbers: bool = False   # report "line N" inside text
    locator: Callable[[int], str] | None = None   # for joined items

    def where(self, pos: int) -> str:
        if self.locator is not None:
            return self.locator(pos)
        if self.line_numbers:
            line = self.text.count("\n", 0, pos) + 1
            return f"{self.location} line {line}"
        return self.location


def joined_item(source: str, entries: list[tuple[str, str]]) -> TextItem:
    """Join many short strings (text, location) into one item, so patterns
    run once instead of once per string. Matches never cross strings because
    strings are separated by newlines and patterns do not match newlines
    unless written to."""
    starts, parts, pos = [], [], 0
    locations = []
    for text, loc in entries:
        starts.append(pos)
        locations.append(loc)
        parts.append(text)
        pos += len(text) + 1
    joined = "\n".join(parts)

    def locate(i: int) -> str:
        idx = bisect.bisect_right(starts, i) - 1
        return locations[idx] if 0 <= idx < len(locations) else source

    return TextItem(source, joined, source, locator=locate)


@dataclass
class Evidence:
    source: str
    location: str
    snippet: str
    pattern: str = ""

    def __str__(self) -> str:
        return f"[{self.source}] {self.location}: {self.snippet}"

    def to_dict(self) -> dict:
        return asdict(self)


def compile_pattern(p) -> tuple[re.Pattern, str]:
    """A pattern is a plain string (case-insensitive substring) or a mapping
    {regex: ..., case_sensitive: false}."""
    if isinstance(p, str):
        return re.compile(re.escape(p), re.IGNORECASE), p
    if isinstance(p, dict) and "regex" in p:
        flags = 0 if p.get("case_sensitive") else re.IGNORECASE
        return re.compile(p["regex"], flags | re.MULTILINE), p["regex"]
    raise ValueError(f"Bad pattern: {p!r} (use a string or {{regex: ...}})")


def snippet(text: str, start: int, end: int, ctx: int = 40, limit: int = 200) -> str:
    """The match with some context, never crossing into another line (in
    joined string lists every string is its own line)."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line_end = len(text) if line_end < 0 else line_end
    a = max(line_start, start - ctx)
    b = min(line_end, end + ctx)
    s = re.sub(r"\s+", " ", text[a:b]).strip()
    s = ("..." if a > line_start else "") + s + ("..." if b < line_end else "")
    return s if len(s) <= limit else s[:limit] + "..."


@dataclass
class MatchResult:
    evidence: list[Evidence]
    distinct: int
    count: int


def match_patterns(patterns: list, items: list[TextItem], sources: list[str] | None = None,
                   max_evidence: int = 10, max_hits_per_item: int = 50) -> MatchResult:
    compiled = [compile_pattern(p) for p in patterns]
    evidence: list[Evidence] = []
    matched: set[str] = set()
    count = 0
    for item in items:
        if sources and item.source not in sources:
            continue
        for rx, label in compiled:
            hits = 0
            for m in rx.finditer(item.text):
                hits += 1
                count += 1
                matched.add(label)
                if len(evidence) < max_evidence:
                    ev = Evidence(item.source, item.where(m.start()), snippet(item.text, m.start(), m.end()), label)
                    if not any(e.location == ev.location and e.snippet == ev.snippet for e in evidence):
                        evidence.append(ev)
                if hits >= max_hits_per_item:
                    break
    return MatchResult(evidence, len(matched), count)


def match_sleeps(patterns: list[dict], items: list[TextItem], sources: list[str] | None = None
                 ) -> list[tuple[float, Evidence]]:
    """Find sleeps/delays. Each pattern: {regex: ..., unit: s|ms|min}; group 1
    is the number. Returns (seconds, evidence) pairs."""
    factor = {"s": 1.0, "ms": 0.001, "min": 60.0}
    found = []
    for p in patterns:
        rx = re.compile(p["regex"], re.IGNORECASE | re.MULTILINE)
        mult = factor.get(p.get("unit", "s"), 1.0)
        for item in items:
            if sources and item.source not in sources:
                continue
            for m in rx.finditer(item.text):
                try:
                    secs = float(m.group(1)) * mult
                except (TypeError, ValueError, IndexError):
                    continue
                found.append((secs, Evidence(item.source, item.where(m.start()),
                                             snippet(item.text, m.start(), m.end()), p["regex"])))
    return found
