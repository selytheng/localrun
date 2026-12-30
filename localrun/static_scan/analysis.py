"""Turn static scan step results into features, text, IOCs, detections, the
evasion result and the verdict. Pure Python: no tools are run here."""

from __future__ import annotations

import ntpath
from dataclasses import dataclass, field

from localrun.detection.scoring import Detection, ScoreResult, ScoringConfig, score_detections
from localrun.detection.static_rules import Feature, StaticRules
from localrun.detection.textmatch import TextItem, joined_item
from localrun.evasion.engine import EvasionConfig, EvasionResult
from localrun.static_scan import scripts as scriptmod
from localrun.static_scan.filetype import SCRIPT_EXTENSIONS
from localrun.static_scan.pe_info import HIGH_ENTROPY, packing_signs
from localrun.static_scan.textutil import IOCs, collect_iocs

OK = "ok"
FAILED = "failed"
SKIPPED = "skipped"   # left out on purpose (quick scan); never counts as a complete scan

INTERPRETERS = {"cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe",
                "rundll32.exe", "regsvr32.exe", "conhost.exe", "msiexec.exe", "certutil.exe", "bitsadmin.exe",
                "forfiles.exe", "curl.exe", "wmic.exe", "explorer.exe", "hh.exe", "schtasks.exe"}
REMOTE_TEMPLATE_TYPES = {"attachedtemplate", "subdocument", "frame"}
EXTERNAL_OBJECT_TYPES = {"oleobject"}
PROGRAM_KINDS = {"exe", "dll", "msi"}
PADDING_MIN_MB = 20       # "padded": at least this much filler, and at least half of the file


@dataclass
class StepResult:
    id: str
    name: str
    status: str = "not run"        # not run / waiting / running / ok / failed
    error: str = ""
    timed_out: bool = False
    seconds: float = 0.0
    timeout: int = 0
    data: object = None
    started_at: float | None = None   # time.monotonic() when the step really started

    def elapsed(self, now: float) -> float:
        """Seconds so far (running) or in total (finished)."""
        if self.status == "running" and self.started_at is not None:
            return now - self.started_at
        return self.seconds

    @property
    def failed(self) -> bool:
        return self.status == FAILED


@dataclass
class StaticAnalysis:
    kind: str
    features: dict[str, Feature]
    items: list[TextItem]
    iocs: IOCs
    decoded: list[scriptmod.DecodedBlob]
    detections: list[Detection]
    evasion: EvasionResult
    score: ScoreResult
    failed_steps: list[StepResult]
    notes: list[str] = field(default_factory=list)

    @property
    def needs_evasion_checkbox(self) -> bool:
        return bool(self.evasion.strong)

    @property
    def needs_limited_checkbox(self) -> bool:
        return bool(self.evasion.limited)


def _data(steps: dict[str, StepResult], sid: str):
    s = steps.get(sid)
    return s.data if s is not None and s.status == OK else None


def _hexloc(prefix: str, value) -> str:
    if isinstance(value, int):
        return f"{prefix} 0x{value:X}"
    return f"{prefix} {value}" if value not in (None, "") else prefix


def build_items(kind: str, steps: dict[str, StepResult]) -> tuple[list[TextItem], list[scriptmod.DecodedBlob]]:
    items: list[TextItem] = []
    to_decode: list[tuple[str, str]] = []   # (text, location)

    floss = _data(steps, "floss")
    entries: list[tuple[str, str]] = []
    if floss:
        entries += [(s["string"], _hexloc("file offset", s["location"])) for s in floss["static"]]
        entries += [(s["string"], _hexloc("stack string in function", s["location"])) for s in floss["stack"]]
        entries += [(s["string"], _hexloc("tight string in function", s["location"])) for s in floss["tight"]]
        entries += [(s["string"], _hexloc("decoded string at", s["location"])) for s in floss["decoded"]]
    elif kind not in SCRIPT_EXTENSIONS:
        strings = _data(steps, "strings") or []
        entries += [(s.text, f"file offset 0x{s.offset:X}") for s in strings]
    archive = _data(steps, "archive")
    if archive:
        entries += archive.get("string_entries", [])
        for text, loc in archive.get("texts", []):
            items.append(TextItem("script", text, loc, line_numbers=True))
            to_decode.append((text, loc))
    if entries:
        items.append(joined_item("strings", entries))

    script = _data(steps, "script")
    if script:
        items.append(TextItem("script", script["text"], "script", line_numbers=True))
        to_decode.append((script["text"], "script"))

    office = _data(steps, "office")
    if office:
        for m in office.macros:
            loc = f"macro {m.stream or m.name}"
            items.append(TextItem("macro", m.code, loc, line_numbers=True))
            to_decode.append((m.code, loc))
        for x in office.embedded:
            if x.text:
                items.append(TextItem("script", x.text, f"embedded {x.name}", line_numbers=True))
                to_decode.append((x.text, f"embedded {x.name}"))

    pdf = _data(steps, "pdf_streams")
    if pdf:
        for i, js in enumerate(pdf.javascript, 1):
            items.append(TextItem("pdf_js", js, f"PDF JavaScript #{i}", line_numbers=True))
            to_decode.append((js, f"PDF JavaScript #{i}"))

    lnk_text = lnk_command(steps)
    if lnk_text:
        items.append(TextItem("lnk", lnk_text, "shortcut target + arguments"))
        to_decode.append((lnk_text, "shortcut arguments"))

    decoded: list[scriptmod.DecodedBlob] = []
    for text, loc in to_decode:
        decoded.extend(scriptmod.find_encoded(text, loc))
    for d in decoded:
        items.append(TextItem("decoded", d.decoded, f"decoded from {d.location}", line_numbers="\n" in d.decoded.strip()))
    return items, decoded


def lnk_fields(steps: dict[str, StepResult]) -> dict:
    """Shortcut fields: LECmd first, the built-in parser fills gaps."""
    out = {"target": "", "arguments": "", "working_dir": "", "icon_location": "", "show_command": ""}
    lec = _data(steps, "lecmd") or {}
    own = _data(steps, "lnk")
    own_d = own.to_dict() if own is not None else {}
    for k in out:
        out[k] = (lec.get(k) or own_d.get(k) or "")
    return out


def lnk_command(steps: dict[str, StepResult]) -> str:
    if steps.get("lecmd") is None and steps.get("lnk") is None:
        return ""
    f = lnk_fields(steps)
    return f"{f['target']} {f['arguments']}".strip()


def build_features(kind: str, steps: dict[str, StepResult], decoded: list[scriptmod.DecodedBlob],
                   iocs: IOCs) -> tuple[dict[str, Feature], list[str]]:
    """Returns (features, limited reasons)."""
    f: dict[str, Feature] = {}
    limited: list[str] = []

    sig = _data(steps, "signature")
    if sig:
        state = sig.get("state")
        f["pe_unsigned"] = Feature(state == "unsigned", [sig.get("summary", "")])
        f["signature_invalid"] = Feature(state == "invalid", [sig.get("summary", "")])

    hashes = _data(steps, "hashes") or {}
    padding, size = hashes.get("padding", 0), hashes.get("size", 0)
    mb = 1024 * 1024
    f["file_padded"] = Feature(padding >= PADDING_MIN_MB * mb and padding * 2 >= size,
                               [f"{padding // mb:,} of {size // mb:,} MB are empty or repeated data"])

    pe = _data(steps, "pe")
    die = _data(steps, "die")
    if pe:
        hi = [f"section {s.name}: entropy {s.entropy}" for s in pe.sections if s.entropy >= HIGH_ENTROPY]
        f["pe_high_entropy"] = Feature(bool(hi), hi)
        f["pe_tls_callbacks"] = Feature(pe.has_tls_callbacks, ["TLS callback table present"])
        f["pe_overlay"] = Feature(pe.overlay_size > 0, [f"{pe.overlay_size} bytes after the last section"])
        f["pe_dotnet"] = Feature(pe.is_dotnet, [".NET metadata directory present"])
        signs = packing_signs(pe)
    else:
        signs = []
        if steps.get("pe") is not None and steps["pe"].failed:
            limited.append("The program structure could not be read (pefile failed).")
    if die:
        signs += [f"Detect It Easy: {p['string']}" for p in die.get("packers", [])]
    capa = _data(steps, "capa")
    if capa:
        signs += [f"capa: {r['name']}" for r in capa["rules"] if r["namespace"].startswith("anti-analysis/packer")]
    if kind in ("exe", "dll") or die:
        f["pe_packed"] = Feature(bool(signs), signs)
    # capa packer matches are added to "limited" by the evasion engine itself.
    limited += [f"Packed: {s}" for s in signs if not s.startswith("capa: ")]

    office = _data(steps, "office")
    if office:
        f["office_has_macros"] = Feature(office.has_vba or office.has_xlm,
                                         [f"{len(office.macros)} macro module(s)"])
        f["office_autoexec"] = Feature(bool(office.autoexec), [f"{k}: {d}" for k, d in office.autoexec])
        f["office_suspicious"] = Feature(bool(office.suspicious), [f"{k}: {d}" for k, d in office.suspicious])
        f["office_iocs"] = Feature(bool(office.iocs), [f"{k}: {d}" for k, d in office.iocs])
        f["office_xlm"] = Feature(office.has_xlm, ["Excel 4.0 macro sheet"])
        f["office_vba_stomping"] = Feature(office.vba_stomping, ["Source code and p-code differ"])
        rt = [f"{r['part']}: {r['type']} -> {r['target']}" for r in office.external_relationships
              if r["type"].lower() in REMOTE_TEMPLATE_TYPES]
        eo = [f"{r['part']}: {r['type']} -> {r['target']}" for r in office.external_relationships
              if r["type"].lower() in EXTERNAL_OBJECT_TYPES]
        f["office_remote_template"] = Feature(bool(rt), rt)
        f["office_external_object"] = Feature(bool(eo), eo)
        f["office_dde"] = Feature(bool(office.dde), list(office.dde))
        inside = [(x.program, f"{x.where}: {x.name}" + (f" ({x.size:,} bytes)" if x.size else "")) for x in office.embedded]
        f["office_embedded_program"] = Feature(any(p for p, _ in inside), [t for p, t in inside if p])
        f["office_embedded_file"] = Feature(any(not p for p, _ in inside), [t for p, t in inside if not p])
        f["office_exploit_object"] = Feature(bool(office.exploit_objects), list(office.exploit_objects))
        f["office_run_action"] = Feature(bool(office.run_actions), list(office.run_actions))
        if office.unreadable_objects:
            limited.append(f"{office.unreadable_objects} embedded object(s) in the document could not be read.")
        limited += [n for n in office.notes if "check failed" in n and not n.startswith("VBA")]
        if office.vba_stomping:
            limited.append("VBA stomping: the macro source shown may not be the code that runs.")
        if rt or eo:
            limited.append("The document loads content from the network; that content was not checked.")

    pdfid = _data(steps, "pdfid")
    pdf = _data(steps, "pdf_streams")
    if pdfid is not None or pdf is not None:
        counts = (pdfid or {}).get("counts", {})
        js = counts.get("/JS", 0) + counts.get("/JavaScript", 0)
        js_found = len(pdf.javascript) if pdf else 0
        f["pdf_javascript"] = Feature(bool(js or js_found),
                                      [f"pdfid: /JS {counts.get('/JS', 0)}, /JavaScript {counts.get('/JavaScript', 0)}",
                                       f"{js_found} JavaScript block(s) read"])
        f["pdf_openaction"] = Feature(counts.get("/OpenAction", 0) > 0, [f"/OpenAction {counts.get('/OpenAction', 0)}"])
        f["pdf_autoaction"] = Feature(counts.get("/AA", 0) > 0, [f"/AA {counts.get('/AA', 0)}"])
        f["pdf_launch"] = Feature(counts.get("/Launch", 0) > 0, [f"/Launch {counts.get('/Launch', 0)}"])
        emb = counts.get("/EmbeddedFile", 0) + counts.get("/EmbeddedFiles", 0)
        f["pdf_embedded_file"] = Feature(emb > 0, [f"/EmbeddedFile(s) {emb}"])
        f["pdf_encrypted"] = Feature(counts.get("/Encrypt", 0) > 0, [f"/Encrypt {counts.get('/Encrypt', 0)}"])
        if counts.get("/Encrypt", 0):
            limited.append("The PDF is encrypted; its streams could not be read.")
        if pdf and pdf.streams_undecodable and (js or counts.get("/ObjStm", 0)):
            limited.append(f"{pdf.streams_undecodable} PDF stream(s) use filters LocalRun cannot decode, "
                           "and the PDF has JavaScript or object streams.")
        if emb:
            limited.append("The PDF carries embedded files; they were not extracted.")

    if steps.get("lecmd") is not None or steps.get("lnk") is not None:
        lf = lnk_fields(steps)
        exe = ntpath.basename(lf["target"]).lower()
        f["lnk_runs_interpreter"] = Feature(exe in INTERPRETERS, [f"target: {lf['target']}"])
        f["lnk_long_arguments"] = Feature(len(lf["arguments"]) > 259, [f"{len(lf['arguments'])} characters"])
        f["lnk_hidden_window"] = Feature("minimized" in (lf["show_command"] or "").lower(),
                                         [f"show: {lf['show_command']}"])

    enc = [d for d in decoded if d.kind != "base64 blob"]
    f["script_encoded_command"] = Feature(bool(enc), [f"{d.kind} at {d.location}: {d.decoded[:150]}" for d in enc])

    archive = _data(steps, "archive")
    if archive:
        progs = [e["path"] for e in archive.get("extracted", [])
                 if e.get("kind") in PROGRAM_KINDS or e.get("kind") in SCRIPT_EXTENSIONS]
        f["archive_contains_programs"] = Feature(bool(progs), progs[:20])
        limited += archive.get("problems", [])

    public = [ip for ip in iocs.ips if ip.scope == "public"]
    f["public_ips"] = Feature(bool(public), [ip.ip for ip in public][:30])
    f["urls"] = Feature(bool(iocs.urls), iocs.urls[:30])
    return f, limited


def yara_detections(steps: dict[str, StepResult], scoring: ScoringConfig) -> list[Detection]:
    out = []
    matches = list((_data(steps, "yara") or {}).get("matches", []))
    matches += (_data(steps, "archive") or {}).get("yara_matches", [])
    for m in matches:
        meta = m.get("meta") or {}
        ev = [f"{m.get('file', 'sample')}: {s}" for s in (m.get("strings") or [])[:10]] or [f"{m.get('file', 'sample')}"]
        mitre = [x.strip() for x in str(meta.get("mitre_attack", meta.get("mitre", "")) or "").split(",") if x.strip()]
        out.append(Detection(rule_id=f"YARA:{m['rule']}", name=m["rule"], severity=scoring.yara_severity(m["rule"]),
                             reason=str(meta.get("description") or "YARA rule matched."), evidence=ev,
                             mitre=mitre, source="yara"))
    return out


def capa_detections(steps: dict[str, StepResult], scoring: ScoringConfig, evasion_cfg: EvasionConfig) -> list[Detection]:
    capa = _data(steps, "capa")
    if not capa:
        return []
    out = []
    for r in capa["rules"]:
        if evasion_cfg.capa_evasion_entry(r) is not None:
            continue  # reported once, as an evasion detection
        ns = f" ({r['namespace']})" if r["namespace"] else ""
        out.append(Detection(rule_id=f"CAPA:{r['name']}", name=f"capa: {r['name']}",
                             severity=scoring.capa_severity(r["name"]),
                             reason=f"capa found this capability{ns}.",
                             evidence=[f"{r['matches']} match(es)"], mitre=list(r["attack"]), source="capa"))
    return out


def analyze(kind: str, steps: dict[str, StepResult], scoring: ScoringConfig, static_rules: StaticRules,
            evasion_cfg: EvasionConfig) -> StaticAnalysis:
    items, decoded = build_items(kind, steps)

    texts = [i.text for i in items if i.source != "strings"]
    office = _data(steps, "office")
    if office is not None:
        texts += getattr(office, "ooxml_texts", [])
    pdf = _data(steps, "pdf_streams")
    if pdf is not None:
        texts += pdf.texts
    seq = []
    for i in items:
        if i.source == "strings":
            seq = i.text.split("\n")
    iocs = collect_iocs(texts, seq)

    features, limited = build_features(kind, steps, decoded, iocs)
    detections, tags = static_rules.evaluate(features, items)
    if "obfuscation" in tags:
        limited.append("The code is obfuscated; text checks may miss hidden parts.")

    evasion_yara = list((_data(steps, "evasion_yara") or {}).get("matches", []))
    evasion_yara += (_data(steps, "archive") or {}).get("evasion_matches", [])
    capa = _data(steps, "capa")
    evasion = evasion_cfg.evaluate(items, capa["rules"] if capa else [], evasion_yara, limited)

    detections += capa_detections(steps, scoring, evasion_cfg)
    detections += yara_detections(steps, scoring)
    detections += evasion_cfg.detections(evasion)

    failed = [s for s in steps.values() if s.failed]
    reasons = [f"Static tool failed: {s.name}" + (" (timed out)" if s.timed_out else "") for s in failed]
    quick = [f"Quick scan: {s.name} was skipped" for s in steps.values() if s.status == SKIPPED]
    floss = _data(steps, "floss")
    if floss and floss.get("quick"):
        quick.append("Quick scan: FLOSS extracted static strings only (no stack, tight or decoded strings)")
    reasons += quick
    if quick:
        evasion.limited.extend(q + "; code-level evasion checks were not done." for q in quick)
    if evasion.strong:
        reasons.append("Strong evasion indicators were found.")
    score = score_detections(detections, scoring, reasons)

    notes = []
    not_read = getattr(_data(steps, "strings"), "not_read", 0)
    if not_read:
        notes.append(f"Strings were read from the start and the end of the file; {not_read // (1024 * 1024):,} MB in the "
                     "middle were not searched (config.yaml static_scan strings_max_mb, strings_tail_mb).")
    archive = _data(steps, "archive")
    if archive and archive.get("extracted"):
        notes.append("Files inside the package were checked with YARA, strings and the evasion rules. "
                     "capa and FLOSS run only on the selected file.")
    return StaticAnalysis(kind, features, items, iocs, decoded, detections=score.detections, evasion=evasion,
                          score=score, failed_steps=failed, notes=notes)
