"""Static scan results as HTML for the results view. Every value that comes
from the sample or a tool is escaped, so the sample cannot inject markup.
No images, links or external resources are produced."""

from __future__ import annotations

import html
from typing import Iterable

from localrun.detection.scoring import INCONCLUSIVE, MALICIOUS, NO_THREATS, SUSPICIOUS
from localrun.static_scan.analysis import OK, StaticAnalysis, lnk_fields

VERDICT_COLORS = {MALICIOUS: "#7f0000", SUSPICIOUS: "#ef6c00", NO_THREATS: "#1b7f3b", INCONCLUSIVE: "#555555"}
MAX_ROWS = 200


def e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _table(headers: list[str], rows: Iterable[list], raw_cols: tuple = ()) -> str:
    out = ["<table border='1' cellspacing='0' cellpadding='3' width='100%'>",
           "<tr>" + "".join(f"<th align='left' bgcolor='#eeeeee'>{e(h)}</th>" for h in headers) + "</tr>"]
    n = 0
    for row in rows:
        n += 1
        if n > MAX_ROWS:
            out.append(f"<tr><td colspan='{len(headers)}'><i>... more rows not shown (see static_scan.json)</i></td></tr>")
            break
        cells = [(str(c) if i in raw_cols else e(c)) for i, c in enumerate(row)]
        out.append("<tr>" + "".join(f"<td valign='top'>{c}</td>" for c in cells) + "</tr>")
    out.append("</table>")
    return "".join(out)


def _ul(items: Iterable, limit: int = 50) -> str:
    items = list(items)
    if not items:
        return ""
    lis = "".join(f"<li>{e(i)}</li>" for i in items[:limit])
    more = f"<li><i>... {len(items) - limit} more</i></li>" if len(items) > limit else ""
    return f"<ul>{lis}{more}</ul>"


def _kv(rows: list[tuple[str, object]]) -> str:
    return _table(["Item", "Value"], [[k, v] for k, v in rows if v not in (None, "")])


def _sev(scoring, severity: str) -> str:
    d = scoring.severities[severity]
    return f"<b><font color='{d.color}'>{e(d.label)}</font></b>"


def render(scanner) -> str:
    a: StaticAnalysis = scanner.analysis
    steps = scanner.steps
    scoring = scanner.scoring
    data = {k: (s.data if s.status == OK else None) for k, s in steps.items()}
    parts: list[str] = []
    h = parts.append

    # ------------------------------------------------------------ verdict
    sc = a.score
    color = VERDICT_COLORS.get(sc.verdict, "#555555")
    h(f"<h2><font color='{color}'>{e(sc.verdict)}</font> &nbsp; score {sc.score}/100</h2>")
    counts = " &nbsp; ".join(f"{_sev(scoring, k)}: {v}" for k, v in sc.counts.items())
    h(f"<p>Detections per severity: {counts}</p>")
    if sc.verdict == INCONCLUSIVE:
        h("<p><b>Why Inconclusive:</b></p>" + _ul(sc.inconclusive_reasons))
    if sc.incomplete_notes:
        h("<p><b>Note - the scan is incomplete:</b></p>" + _ul(sc.incomplete_notes))
    pts = [d for d in sc.detections if sc.points.get(d.rule_id)]
    if pts:
        h("<p><b>Reason for every point:</b></p>")
        h(_table(["Points", "Severity", "Detection"],
                 [[sc.points[d.rule_id], _sev(scoring, d.severity), e(d.name)] for d in pts], raw_cols=(1, 2)))
    elif sc.verdict == NO_THREATS:
        h("<p>No rule that adds points matched. This is a static result only; the file has not been run.</p>")

    # ------------------------------------------------------------ evasion
    ev = a.evasion
    h(f"<h3>Evasion check: {e(ev.status)}</h3>")
    if ev.strong:
        h("<p><b><font color='#b00020'>Strong indicators</font></b> - the file may hide its behavior in a VM.</p>")
        h(_table(["Indicator", "Source", "Evidence", "MITRE"],
                 [[i.name, i.source, "<br>".join(e(x) for x in i.evidence[:8]), ", ".join(i.mitre)] for i in ev.strong],
                 raw_cols=(2,)))
    if ev.weak:
        h("<p><b>Weak indicators</b> (warnings only; common in normal programs):</p>")
        h(_table(["Indicator", "Source", "Evidence", "MITRE"],
                 [[i.name, i.source, "<br>".join(e(x) for x in i.evidence[:5]), ", ".join(i.mitre)] for i in ev.weak],
                 raw_cols=(2,)))
    if ev.limited:
        h("<p><b><font color='#c26a00'>Limited</font></b> - the check could not see inside the whole file:</p>")
        h(_ul(ev.limited))
    if not (ev.strong or ev.weak or ev.limited):
        h("<p>No VM, sandbox, debugger or analysis-tool checks were found in the static data.</p>")

    # ------------------------------------------------------------ failures
    failed = [s for s in steps.values() if s.failed]
    if failed:
        h("<h3><font color='#b00020'>Failed steps</font></h3>")
        h(_table(["Step", "Error"], [[e(s.name), e(s.error).replace("\n", "<br>")] for s in failed], raw_cols=(0, 1)))

    # ------------------------------------------------------------ detections
    h("<h3>Detections</h3>")
    if sc.detections:
        h(_table(["Severity", "Detection", "Reason", "Evidence", "MITRE ATT&CK"],
                 [[_sev(scoring, d.severity), e(d.name), e(d.reason), "<br>".join(e(x) for x in d.evidence[:8]),
                   e(", ".join(d.mitre))] for d in sc.detections], raw_cols=(0, 1, 2, 3, 4)))
    else:
        h("<p>None.</p>")

    # ------------------------------------------------------------ file
    hs = data.get("hashes") or {}
    tc = scanner.intake.type_check
    h("<h3>File</h3>")
    h(_kv([("Selected file", scanner.intake.shown_path), ("Working copy", scanner.intake.working_path),
           ("Type", f"{tc.type_info.description} (treated as .{tc.effective_type})"),
           ("Size", f"{hs.get('size', scanner.intake.size):,} bytes"), ("MD5", hs.get("md5")),
           ("SHA1", hs.get("sha1")), ("SHA256", hs.get("sha256")), ("Entropy (whole file)", hs.get("entropy"))]))

    sig = data.get("signature")
    if sig:
        h(_kv([("Digital signature", sig.get("summary")), ("Issuer", sig.get("Issuer")),
               ("Valid until", sig.get("NotAfter")), ("Timestamp", sig.get("TimeStamper"))]))

    pe = data.get("pe")
    if pe:
        h("<h3>Program</h3>")
        h(_kv([("Architecture", f"{pe.machine} ({pe.bits}-bit)" if pe.bits else pe.machine),
               ("Kind", "DLL" if pe.is_dll else "Executable"), (".NET", "yes" if pe.is_dotnet else "no"),
               ("Subsystem", pe.subsystem), ("Compile time (can be faked)", pe.timestamp),
               ("Entry point", f"0x{pe.entry_point:X} in {pe.entry_section or '?'}"), ("Imphash", pe.imphash),
               ("Imports", f"{pe.import_count} functions from {len(pe.imports)} DLLs"),
               ("Overlay", f"{pe.overlay_size:,} bytes" if pe.overlay_size else "none")]))
        h("<p><b>Sections</b></p>")
        h(_table(["Name", "Virtual size", "Raw size", "Entropy", "Flags"],
                 [[s.name, f"{s.virtual_size:,}", f"{s.raw_size:,}", s.entropy,
                   ("X" if s.executable else "") + ("W" if s.writable else "")] for s in pe.sections]))
        if pe.is_dll or pe.exports:
            h(f"<p><b>Exports</b> ({len(pe.exports)})</p>")
            h(_table(["Ordinal", "Name", "Forwarded to"],
                     [[x["ordinal"], x["name"] or "(by ordinal only)", x["forwarder"]] for x in pe.exports]))
        h("<p><b>Imports</b></p>")
        h(_table(["DLL", "Functions"], [[dll, ", ".join(f[:60] for f in funcs[:80]) + (" ..." if len(funcs) > 80 else "")]
                                        for dll, funcs in pe.imports.items()]))
    die = data.get("die")
    if die:
        h("<p><b>Detect It Easy</b></p>")
        h(_ul([d["string"] for d in die.get("detections", [])] or ["nothing identified"]))
    capa = data.get("capa")
    if capa:
        h(f"<h3>capa capabilities ({len(capa['rules'])})</h3>")
        h(_table(["Capability", "Namespace", "ATT&CK", "Matches"],
                 [[r["name"], r["namespace"], ", ".join(r["attack"]), r["matches"]] for r in capa["rules"]]))
    floss = data.get("floss")
    if floss:
        h("<h3>FLOSS strings</h3>")
        h(f"<p>static {len(floss['static'])}, stack {len(floss['stack'])}, tight {len(floss['tight'])}, "
          f"decoded {len(floss['decoded'])}. All strings are in floss.json.</p>")
        special = [(k, s) for k in ("decoded", "stack", "tight") for s in floss[k]]
        if special:
            h(_table(["Kind", "String"], [[k, s["string"][:300]] for k, s in special]))

    # ------------------------------------------------------------ packages
    arc = data.get("archive")
    if arc and arc.get("format", "package"):      # empty: a program that is not an installer
        h(f"<h3>Package contents ({e(arc.get('format', 'package'))}; unpacked, not run)</h3>")
        if arc.get("problems"):
            h(_ul(arc["problems"]))
        h(_table(["Path", "Size", "Type", "SHA256"],
                 [[x["path"], f"{x['size']:,}", x["kind"], x["sha256"]] for x in arc.get("extracted", [])]))

    # ------------------------------------------------------------ office
    off = data.get("office")
    if off:
        h("<h3>Office document</h3>")
        h(_kv([("VBA macros", "yes" if off.has_vba else "no"), ("Excel 4.0 (XLM) macros", "yes" if off.has_xlm else "no"),
               ("VBA stomping", "YES" if off.vba_stomping else "no")]))
        if off.autoexec:
            h("<p><b>Runs automatically</b></p>" + _ul([f"{k}: {d}" for k, d in off.autoexec]))
        if off.suspicious:
            h("<p><b>Suspicious keywords</b></p>" + _ul([f"{k}: {d}" for k, d in off.suspicious]))
        if off.iocs:
            h("<p><b>IOCs in macros</b></p>" + _ul([f"{k}: {d}" for k, d in off.iocs]))
        if off.external_relationships:
            h("<p><b>External links loaded by the document</b></p>")
            h(_table(["Part", "Type", "Target"], [[r["part"], r["type"], r["target"]] for r in off.external_relationships]))
        if off.dde:
            h("<p><b>DDE</b></p>" + _ul(off.dde))
        if off.run_actions:
            h("<p><b>Slides that start a program</b></p>" + _ul(off.run_actions))
        if off.embedded:
            h("<p><b>Files and objects inside the document</b> (not opened)</p>")
            h(_table(["Where", "Name", "Type", "Size", "SHA256"],
                     [[x.where, x.name, x.kind, f"{x.size:,}" if x.size else "", x.sha256] for x in off.embedded]))
        for m in off.macros[:20]:
            h(f"<p><b>Macro {e(m.stream or m.name)}</b> ({m.code.count(chr(10)) + 1} lines)</p>")
            h(f"<pre>{e(m.code[:6000])}{'...' if len(m.code) > 6000 else ''}</pre>")

    # ------------------------------------------------------------ pdf
    pdfid = data.get("pdfid")
    pdf = data.get("pdf_streams")
    if pdfid or pdf:
        h("<h3>PDF</h3>")
        if pdfid:
            interesting = ("/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/EmbeddedFiles",
                           "/URI", "/AcroForm", "/XFA", "/RichMedia", "/ObjStm", "/Encrypt", "/SubmitForm")
            h(_table(["Keyword", "Count"], [[k, pdfid["counts"].get(k, 0)] for k in interesting]))
        if pdf:
            h(f"<p>Streams: {pdf.streams_total}, decoded {pdf.streams_decoded}, "
              f"not decodable {pdf.streams_undecodable}.</p>")
            for i, js in enumerate(pdf.javascript[:10], 1):
                h(f"<p><b>JavaScript #{i}</b></p><pre>{e(js[:4000])}{'...' if len(js) > 4000 else ''}</pre>")

    # ------------------------------------------------------------ lnk
    if "lnk" in steps or "lecmd" in steps:
        lf = lnk_fields(steps)
        h("<h3>Shortcut</h3>")
        h(_kv([("Target", lf["target"]), ("Arguments", lf["arguments"]), ("Working folder", lf["working_dir"]),
               ("Icon", lf["icon_location"]), ("Window", lf["show_command"])]))

    # ------------------------------------------------------------ decoded
    if a.decoded:
        h("<h3>Decoded commands</h3>")
        h(_table(["Where", "Kind", "Decoded text"], [[d.location, d.kind, d.decoded[:1500]] for d in a.decoded]))

    # ------------------------------------------------------------ IOCs
    h("<h3>IOCs</h3>")
    rows = [["URL", u, "Info", "Found in the file"] for u in a.iocs.urls]
    rows += [["Domain", d, "Info", "Host of a URL found in the file"] for d in a.iocs.domains]
    rows += [["IP", f"{ip.ip} ({ip.scope})", "Info", "Found in the file (version numbers skipped)"] for ip in a.iocs.ips]
    if hs:
        rows = [["SHA256", hs.get("sha256"), "-", "The sample"], ["MD5", hs.get("md5"), "-", "The sample"]] + rows
    h(_table(["Type", "Value", "Severity", "Reason"], rows))

    # ------------------------------------------------------------ steps
    h(f"<h3>Scan steps (total {getattr(scanner, 'run_seconds', 0):.1f} s)</h3>")
    h(_table(["Step", "Status", "Seconds", "Timeout (s)"],
             [[s.name, ("TIMED OUT" if s.timed_out else "FAILED") if s.failed else s.status, s.seconds, s.timeout]
              for s in steps.values()]))
    log_text = scanner.log_text() if hasattr(scanner, "log_text") else ""
    if log_text:
        h(f"<p><b>Scan log</b> (also in scan_log.txt)</p><pre>{e(log_text)}</pre>")
    for note in a.notes:
        h(f"<p><i>{e(note)}</i></p>")
    h(f"<p><i>Saved: {e(scanner.out_dir / 'static_scan.json')}</i></p>")
    return "<html><body>" + "".join(parts) + "</body></html>"
