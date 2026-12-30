"""Results as HTML: sections for the Results tabs (QTextBrowser) and the
offline report.html. Every value from the sample, the run or a tool is
escaped. report.html carries a Content-Security-Policy that blocks all
scripts, and uses no external scripts, fonts or images: the screenshots are
part of the page itself."""

from __future__ import annotations

import base64
import datetime as dt
import html
from pathlib import Path
from typing import Iterable

from localrun.detection.scoring import SEVERITY_ORDER
from localrun.static_scan.render import VERDICT_COLORS

MAX_ROWS = 2000
CSP = ("default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; "
       "connect-src 'none'; base-uri 'none'; form-action 'none'")


def e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def sev_html(scoring, severity: str) -> str:
    if severity not in scoring.severities:
        return ""
    d = scoring.severities[severity]
    return f"<b><font color='{d.color}'>{e(d.label)}</font></b>"


def table(headers: list[str], rows: Iterable[list], raw_cols: tuple = (), note: str = "") -> str:
    out = ["<table border='1' cellspacing='0' cellpadding='3' width='100%'>",
           "<tr>" + "".join(f"<th align='left' bgcolor='#eeeeee'>{e(h)}</th>" for h in headers) + "</tr>"]
    n = 0
    for row in rows:
        n += 1
        if n > MAX_ROWS:
            out.append(f"<tr><td colspan='{len(headers)}'><i>... more rows in report.json {e(note)}</i></td></tr>")
            break
        cells = [(str(c) if i in raw_cols else e(c)) for i, c in enumerate(row)]
        out.append("<tr>" + "".join(f"<td valign='top'>{c}</td>" for c in cells) + "</tr>")
    if n == 0:
        out.append(f"<tr><td colspan='{len(headers)}'><i>None recorded.</i></td></tr>")
    out.append("</table>")
    return "".join(out)


def ul(items: Iterable) -> str:
    items = [i for i in items if i]
    return "<ul>" + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>" if items else ""


# ------------------------------------------------------------------ sections
def summary(res, scoring, meta: dict) -> str:
    s = res.score
    color = VERDICT_COLORS.get(s.verdict, "#555555")
    run = res.run
    p = [f"<h2><font color='{color}'>{e(s.verdict)}</font> &nbsp; score {s.score}/100</h2>"]
    counts = " &nbsp; ".join(f"{sev_html(scoring, k)}: {s.counts.get(k, 0)}" for k in SEVERITY_ORDER)
    p.append(f"<p>Detections per severity: {counts}</p>")
    rows = [("File", meta.get("file_name")), ("SHA256", meta.get("sha256")), ("Type", meta.get("type")),
            ("Static verdict", f"{res.static.get('verdict', '?')} ({res.static.get('score', '?')}/100)"),
            ("Evasion check", (res.static.get("evasion") or {}).get("status", "")),
            ("Run", run.get("status")), ("Network mode", meta.get("network_mode")),
            ("Started (UTC)", run.get("started_utc")), ("Duration", f"{run.get('duration_seconds', 0)} s"),
            ("Stop reason", run.get("stop_reason")),
            ("ROOT", f"PID {(run.get('root') or {}).get('pid')}, {(run.get('root') or {}).get('integrity')} integrity, "
                     f"{(run.get('root') or {}).get('token', '')}"),
            ("Launch command", (run.get("plan") or {}).get("command_line")),
            ("Report created", meta.get("created"))]
    p.append(table(["Item", "Value"], [[k, v] for k, v in rows if v not in (None, "")]))
    if run.get("incomplete_reasons"):
        p.append("<h3><font color='#b00020'>INCOMPLETE</font></h3>" + ul(run["incomplete_reasons"]))
    if s.inconclusive_reasons and s.verdict == "Inconclusive":
        p.append("<h3>Why Inconclusive</h3>" + ul(s.inconclusive_reasons))
    elif s.incomplete_notes:
        p.append("<h3>Notes</h3><p>The score is 15 or more, so these do not change the verdict:</p>"
                 + ul(s.incomplete_notes))
    warn = list(run.get("warnings") or []) + list(run.get("monitor_notes") or [])
    if warn:
        p.append("<h3>Warnings</h3>" + ul(warn))
    p.append("<h3>The reason for every point</h3>")
    rows = []
    for d in s.detections:
        pts = s.points.get(d.rule_id, 0)
        why = "" if pts or scoring.points(d.severity) == 0 else f" (no points: {d.origin})"
        rows.append([sev_html(scoring, d.severity), pts, d.reason + why, d.source, d.origin])
    p.append(table(["Severity", "Points", "Detection", "Source", "Origin"], rows, raw_cols=(0,)))
    p.append(f"<p>Total: {sum(s.points.values())} points (maximum {scoring.max_score}) = score {s.score}.</p>")
    return "".join(p)


def detections(res, scoring, min_severity: str = "info") -> str:
    limit = SEVERITY_ORDER.index(min_severity) if min_severity in SEVERITY_ORDER else len(SEVERITY_ORDER)
    rows = []
    for d in res.score.detections:
        if SEVERITY_ORDER.index(d.severity) > limit:
            continue
        rows.append([sev_html(scoring, d.severity), d.name, "<br>".join(e(x) for x in d.evidence[:15]),
                     ", ".join(d.mitre), f"{d.source} / {d.origin}"])
    return ("<h3>Detections (highest severity first)</h3>"
            + table(["Severity", "Rule", "Evidence", "MITRE ATT&CK", "Source / origin"], rows, raw_cols=(0, 2)))


def processes(res, scoring) -> str:
    rows = []
    for p in res.processes:
        indent = "&nbsp;&nbsp;&nbsp;&nbsp;" * p["depth"] + ("&#8627; " if p["depth"] else "")
        rows.append([indent + e(p["name"]), p["pid"], p["path"], p["command_line"], p["user"], p["integrity"],
                     p["how"], sev_html(scoring, p["severity"]), p["start"][11:], p["end"][11:] or "running"])
    return ("<h3>Process tree</h3><p>ROOT first. Only Sample, Linked, Injected and Possibly linked processes; "
            "Background processes are not listed.</p>"
            + table(["Process", "PID", "Path", "Command line", "User", "Integrity", "How it is linked", "Severity",
                     "Started (UTC)", "Ended"], rows, raw_cols=(0, 7)))


def attack(res, scoring) -> str:
    rows, last = [], ""
    for t in res.attack:
        name = t["name"] or "(not in the ATT&CK table)"
        rows.append(["" if t["tactic"] == last else t["tactic"], t["id"] + (f" (was {t['was']})" if t["was"] else ""), name,
                     sev_html(scoring, t["severity"]), "; ".join(t["detections"][:6])])
        last = t["tactic"]
    return ("<h3>MITRE ATT&amp;CK overview</h3><p>Techniques of all detections of the static scan and the run, without "
            "Background. A technique can belong to more than one tactic.</p>"
            + table(["Tactic", "ID", "Technique", "Severity", "Detected by"], rows, raw_cols=(3,)))


def _offset(start: str, time: str) -> str:
    try:
        fmt = "%Y-%m-%d %H:%M:%S.%f"
        seconds = (dt.datetime.strptime(time, fmt) - dt.datetime.strptime(start, fmt)).total_seconds()
    except ValueError:
        return ""
    sign, seconds = "-" if seconds < 0 else "+", abs(int(seconds))
    return f"{sign}{seconds // 60:02}:{seconds % 60:02}"


def timeline(res, scoring) -> str:
    start = res.run.get("started_utc", "")
    rows = [[_offset(start, t["time"]), t["time"][11:19], t["kind"], t["what"], t["process"],
             sev_html(scoring, t["severity"])] for t in res.timeline]
    return ("<h3>Timeline</h3><p>What the sample did, in order. Each thing is listed when it first happened."
            + (f" {e(res.timeline_note)}" if res.timeline_note else "") + "</p>"
            + table(["Min:sec", "Time (UTC)", "What", "Details", "Process", "Severity"], rows, raw_cols=(5,)))


def screenshots(res, folder, width: str) -> str:
    """The pictures as data: URLs. They are made by LocalRun, never taken from the sample."""
    shots = res.run.get("screenshots") or []
    if not shots:
        return ""
    out = ["<h3>Screenshots</h3><p>Taken when the screen changed.</p>"]
    for n, s in enumerate(shots, 1):
        try:
            data = base64.b64encode((Path(folder) / s["file"]).read_bytes()).decode()
        except OSError:
            continue
        out.append(f"<p>Screenshot {n}, {e(_offset(res.run.get('started_utc', ''), s['time']))} "
                   f"({e(s['time'][11:19])} UTC)<br><img width='{width}' alt='Screenshot {n}' "
                   f"src='data:image/jpeg;base64,{data}'></p>")
    return "".join(out)


def files(res, scoring) -> str:
    rows = [[f["path"], ", ".join(f["actions"]), f["sha256"], ", ".join(f["processes"][:5]),
             ", ".join(f["labels"]), sev_html(scoring, f["severity"])] for f in res.files]
    return "<h3>Files</h3>" + table(["Path", "Action", "SHA256", "Process", "Label", "Severity"], rows, raw_cols=(5,))


def registry(res, scoring) -> str:
    rows = [[r["time"][11:19], r["key"], r["action"], r["value"], r["process"], r["label"],
             sev_html(scoring, r["severity"])] for r in res.registry]
    prow = [[p["source"], p["change"], p["entry"], p.get("before", ""), p.get("origin", ""), p.get("reason", ""),
             sev_html(scoring, p.get("severity", ""))] for p in res.persistence]
    return ("<h3>Persistence</h3>"
            + table(["Source", "Change", "Entry", "Before", "Origin", "Why", "Severity"], prow, raw_cols=(6,))
            + "<h3>Registry changes by the sample</h3>"
            + table(["Time (UTC)", "Key", "Action", "Value", "Process", "Label", "Severity"], rows, raw_cols=(6,)))


def network(res, scoring) -> str:
    rows = [[n["type"], n["domain"], n.get("url") or n["ip"], n["port"], n["protocol"], n["process"],
             n["traffic"], n["label"], sev_html(scoring, n["severity"])] for n in res.network]
    p = ["<h3>Network (by the sample)</h3>",
         table(["Type", "Domain", "IP / URL", "Port", "Protocol", "Process", "Traffic", "Label", "Severity"], rows,
               raw_cols=(8,))]
    c = res.capture or {}
    if c:
        p.append("<h3>Capture (all processes, tshark)</h3><p>Packets carry no process ID: this is everything the VM "
                 "sent, including Windows itself. The table above is the sample's part.</p>")
        if c.get("error"):
            p.append(f"<p><font color='#b00020'>{e(c['error'])}</font></p>")
        p.append(table(["Domain queried", "From"], [[d["domain"], d["src"]] for d in c.get("dns", [])]))
        p.append(table(["Protocol", "Destination", "Port", "Application protocol"],
                       [[f["protocol"], f["dst"], f["port"], f["app_protocol"]] for f in c.get("flows", [])]))
        if c.get("http"):
            p.append(table(["Method", "Host", "URI", "Destination"],
                           [[h["method"], h["host"], h["uri"], h["dst"]] for h in c["http"]]))
        if c.get("tls"):
            p.append(table(["TLS server name", "Destination", "Port"],
                           [[t["server_name"], t["dst"], t["port"]] for t in c["tls"]]))
    return "".join(p)


def iocs(res, scoring) -> str:
    rows = [[i["type"], i["value"], sev_html(scoring, i["severity"]), i["reason"]] for i in res.iocs]
    return "<h3>IOCs</h3>" + table(["Type", "Value", "Severity", "Reason"], rows, raw_cols=(2,))


def extras(res, scoring) -> str:
    p = ["<h3>PowerShell script blocks (event 4104) of Sample processes</h3>"]
    p.append(table(["Time (UTC)", "Process", "Script (first 2,000 characters)"],
                   [[b["time"][11:19], b["process"], b["text"][:2000]] for b in res.scriptblocks]))
    p.append("<h3>Memory scans (PE-sieve / HollowsHunter)</h3>")
    p.append(table(["Tool", "Process", "PID", "Suspicious", "Kinds", "Origin"],
                   [[m["tool"], m["name"], m["pid"], m["suspicious"], ", ".join(f"{k} {v}" for k, v in m["kinds"].items()),
                     m.get("origin", "")] for m in res.memory]))
    return "".join(p)


STYLE = """
body { font-family: Segoe UI, Arial, sans-serif; font-size: 13px; margin: 18px; color: #111; }
table { border-collapse: collapse; margin: 6px 0 14px 0; }
th, td { border: 1px solid #bbb; padding: 3px 5px; vertical-align: top; word-break: break-word; }
th { background: #eee; text-align: left; }
h1 { font-size: 20px; } h2 { font-size: 18px; } h3 { font-size: 15px; margin-top: 22px; }
img { max-width: 1280px; border: 1px solid #bbb; }
.note { background: #fff8e1; border: 1px solid #f9a825; padding: 8px; }
"""


def report_page(res, scoring, meta: dict, static_html: str, file_list: list[str], shots_dir=None) -> str:
    body = [f"<h1>LocalRun report: {e(meta.get('file_name'))}</h1>",
            "<p class='note'>This report describes a malware sample. Every value in it comes from the sample or "
            "from tools and is shown as text only. Copy the report out of the VM, then restore the clean "
            "snapshot. dropped_files.zip uses the password <b>infected</b>: never open it outside an analysis VM."
            "</p>",
            summary(res, scoring, meta), attack(res, scoring), detections(res, scoring), timeline(res, scoring),
            screenshots(res, shots_dir, "100%") if shots_dir else "", processes(res, scoring), files(res, scoring),
            registry(res, scoring), network(res, scoring), iocs(res, scoring), extras(res, scoring),
            "<h2>Static scan</h2>", static_html,
            "<h2>Files in this report</h2>", ul(file_list)]
    return ("<!DOCTYPE html>\n<html lang='en'><head><meta charset='utf-8'>"
            f"<meta http-equiv='Content-Security-Policy' content=\"{CSP}\">"
            "<meta name='referrer' content='no-referrer'>"
            f"<title>LocalRun report - {e(meta.get('file_name'))}</title><style>{STYLE}</style></head><body>"
            + "".join(body) + "</body></html>\n")
