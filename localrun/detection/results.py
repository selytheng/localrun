"""Final results of a run (STEP 7): run detections + static detections,
one score and verdict, and the tables shown in the Results tabs and the
report (processes, files, registry and persistence, network, detections,
IOCs). Pure Python, unit tested anywhere."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from localrun.detection import attack
from localrun.detection.run_rules import Record, RunFacts, RunRules, evaluate
from localrun.detection.scoring import (ORIGIN_BACKGROUND, ORIGIN_POSSIBLY_LINKED,
                                        ORIGIN_SAMPLE, SEVERITY_ORDER, ScoreResult, ScoringConfig, score_detections)
from localrun.monitors.fakenet_log import url_of
from localrun.run.events import describe, format_time
from localrun.static_scan.filetype import SCRIPT_EXTENSIONS
from localrun.run.tracker import INJECTED, LINKED, POSSIBLY, SAMPLE, program_path

FILE_ACTIONS = {2: "time changed", 11: "created", 15: "stream created", 23: "deleted (copy archived)",
                26: "deleted"}


@dataclass
class RunData:
    """Everything a finished run collected."""
    summary: dict
    tracker: object                       # ProcessTracker
    events: list                          # Classified, Sample side (Sample / Linked / Possibly linked)
    procmon: list = field(default_factory=list)        # ProcmonEntry, matched to Sample processes
    fakenet: object = None                # FakeNetLog
    capture: object = None                # CaptureSummary
    autoruns: object = None               # AutorunsDiff
    memory: list = field(default_factory=list)         # MemFinding
    scriptblocks: list = field(default_factory=list)   # ScriptBlock, linked to Sample processes
    network_mode: str = "Simulated"
    dropped: list = field(default_factory=list)        # dropped_files.json "saved" entries
    trusted: dict = field(default_factory=dict)        # written files signed by the sample's publisher (run\publisher.py)
    monitor_notes: list = field(default_factory=list)  # tool problems that did not stop the run


@dataclass
class Results:
    score: ScoreResult
    static: dict
    run: dict
    processes: list[dict]
    files: list[dict]
    registry: list[dict]
    persistence: list[dict]
    network: list[dict]
    capture: dict
    iocs: list[dict]
    scriptblocks: list[dict]
    memory: list[dict]
    item_severity: dict[str, str]
    timeline: list[dict] = field(default_factory=list)
    timeline_note: str = ""
    attack: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"verdict": self.score.verdict, "score": self.score.score, "scoring": self.score.to_dict(),
                "static": self.static, "run": self.run, "processes": self.processes, "files": self.files,
                "registry": self.registry, "persistence": self.persistence, "network": self.network,
                "capture": self.capture, "iocs": self.iocs, "scriptblocks": self.scriptblocks,
                "memory": self.memory, "timeline": self.timeline, "timeline_note": self.timeline_note,
                "attack": self.attack}


def scoring_origin(tracker_origin: str) -> str:
    if tracker_origin in (SAMPLE, LINKED, INJECTED):
        return ORIGIN_SAMPLE
    if tracker_origin == POSSIBLY:
        return ORIGIN_POSSIBLY_LINKED
    return ORIGIN_BACKGROUND


def _worst(a: str | None, b: str) -> str:
    if a is None:
        return b
    return a if SEVERITY_ORDER.index(a) <= SEVERITY_ORDER.index(b) else b


# ---------------------------------------------------------------- records
def event_keys(ev) -> list[str]:
    keys = []
    if ev.actor_guid:
        keys.append(f"proc:{ev.actor_guid}")
    g = ev.get
    i = ev.event_id
    if i == 1 and g("Image"):
        keys.append(f"file:{g('Image').lower()}")
    if i in FILE_ACTIONS and g("TargetFilename"):
        keys.append(f"file:{g('TargetFilename').lower()}")
    if i in (12, 13, 14) and g("TargetObject"):
        keys.append(f"reg:{g('TargetObject').lower()}")
    if i == 22 and g("QueryName"):
        keys.append(f"dns:{g('QueryName').lower()}")
    if i == 3:
        if g("DestinationIp"):
            keys.append(f"ip:{g('DestinationIp')}")
        if g("DestinationHostname") not in ("", "-"):
            keys.append(f"dns:{g('DestinationHostname').lower()}")
    if i in (8, 10):
        tg = (g("TargetProcessGuid") or g("TargetProcessGUID")).strip("{}").upper()
        if tg:
            keys.append(f"proc:{tg}")
    return keys


def build_records(data: RunData) -> list[Record]:
    recs: list[Record] = []
    for c in data.events:
        ev = c.event
        recs.append(Record("sysmon", dict(ev.data), scoring_origin(c.origin), c.process, format_time(ev.time),
                           f"{ev.name}: {describe(ev)}", c.label, event_keys(ev), ev.event_id))
    for e in data.procmon:
        recs.append(Record("procmon", {"Operation": e.operation, "Action": e.action, "Path": e.path,
                                       "Result": e.result, "Detail": e.detail, "Process": e.process},
                           ORIGIN_SAMPLE, f"{e.process} ({e.pid})", format_time(e.time),
                           f"Procmon {e.action}: {e.path}", "",
                           [f"file:{e.path.lower()}"] + ([f"proc:{e.process_guid}"] if e.process_guid else [])))
    for b in data.scriptblocks:
        first = " ".join(b.text.split())[:160]
        recs.append(Record("scriptblock", {"ScriptBlockText": b.text, "Path": b.path}, ORIGIN_SAMPLE, b.process,
                           format_time(b.time), f"PowerShell script block: {first}", "",
                           [f"proc:{b.process_guid}"] if b.process_guid else []))
    sample_pids = {p.pid for p in data.tracker.procs.values() if p.origin in (SAMPLE, LINKED, INJECTED)}
    if data.fakenet is not None:
        for d in data.fakenet.dns:
            origin = ORIGIN_SAMPLE if d.get("pid") and d["pid"] in sample_pids else ORIGIN_BACKGROUND
            recs.append(Record("fakenet", {"Domain": d["domain"], "Process": d.get("process", "")}, origin,
                               f"{d.get('process')} ({d.get('pid')})" if d.get("pid") else "", "",
                               f"FakeNet-NG DNS {d['type']} {d['domain']}", "", [f"dns:{d['domain'].lower()}"]))
    return recs


def build_facts(data: RunData) -> RunFacts:
    t = data.tracker
    facts = RunFacts(trusted=dict(data.trusted))
    for p in t.procs.values():
        if p.origin == INJECTED:
            facts.injected.append({"process": f"{p.name} (PID {p.pid})", "reason": p.link_reason, "guid": p.guid})
        elif p.origin == POSSIBLY:
            facts.possibly.append({"process": f"{p.name} (PID {p.pid})", "reason": p.link_reason, "guid": p.guid})
    by_pid = {}
    for p in t.procs.values():
        if p.origin in (SAMPLE, LINKED, INJECTED):
            by_pid.setdefault(p.pid, p)
    for m in data.memory:
        p = by_pid.get(m.pid)
        if m.suspicious <= 0:
            continue
        facts.memory.append({"summary": f"{m.tool}: {m.summary}", "origin": ORIGIN_SAMPLE if p else ORIGIN_BACKGROUND,
                             "guid": p.guid if p else "", "process": m.name})
    if data.autoruns is not None:
        from localrun.monitors.autoruns import describe as ar_describe
        sample_paths = set()
        for c in data.events:
            ev = c.event
            if scoring_origin(c.origin) != ORIGIN_SAMPLE:
                continue
            for k in ("TargetObject", "TargetFilename", "Details"):
                v = ev.get(k)
                if v:
                    sample_paths.add(v.lower())
        for r in list(data.autoruns.added) + [c["after"] for c in data.autoruns.changed]:
            text = ar_describe(r)
            hay = " ".join([r.get("Entry Location", ""), r.get("Entry", ""), r.get("Image Path", ""),
                            r.get("Launch String", "")]).lower()
            linked = any(_entry_matches(hay, r, sp) for sp in sample_paths)
            facts.autoruns_added.append({
                "summary": text, "key": f"autorun:{text.lower()}",
                "service_program": program_path(r.get("Launch String", "") or r.get("Image Path", ""))
                if (r.get("Entry Location") or "").lower().endswith("\\services") else "",
                "origin": ORIGIN_SAMPLE if linked else ORIGIN_BACKGROUND,
                "reason": "matches a registry or file change by the sample" if linked
                else "no Sample event changed it: Background, no points"})
    return facts


def _entry_matches(hay: str, row: dict, sample_value: str) -> bool:
    entry = (row.get("Entry") or "").lower()
    img = (row.get("Image Path") or "").lower()
    if img and img in sample_value:
        return True
    return bool(entry) and len(entry) > 3 and sample_value.endswith("\\" + entry)


# ------------------------------------------------------------------ tables
def _how(p) -> str:
    if p.is_root:
        return "ROOT (started by LocalRun)"
    if p.origin == SAMPLE:
        return "child of the ROOT"
    return p.label


def build(data: RunData, static_analysis, static_hashes: dict, static_failed: list[str], scoring: ScoringConfig,
          rules: RunRules) -> Results:
    t = data.tracker
    records = build_records(data)
    facts = build_facts(data)
    hits = evaluate(rules, records, facts)
    sev: dict[str, str] = {}
    for h in hits:
        for k in h.keys:
            sev[k] = _worst(sev.get(k), h.detection.severity)

    static_dets = list(static_analysis.detections) if static_analysis is not None else []
    reasons = []
    for r in data.summary.get("incomplete_reasons") or []:
        reasons.append(f"Run INCOMPLETE: {r}")
    if data.summary.get("status") == "NOT STARTED":
        reasons.append("The run did not start.")
    if static_analysis is None:
        reasons.append("The static scan did not finish.")
    else:
        # static tool failures and strong evasion (made by the static analysis)
        for r in static_analysis.score.inconclusive_reasons:
            if r not in reasons:
                reasons.append(r)
    if facts.possibly:
        reasons.append(f"{len(facts.possibly)} Possibly linked process(es) exist.")
    score = score_detections(static_dets + [h.detection for h in hits], scoring, reasons)

    # processes
    procs = []
    for p, depth in t.tree():
        procs.append({"depth": depth, "name": p.name, "pid": p.pid, "path": p.image, "command_line": p.command_line,
                      "user": p.user, "integrity": p.integrity, "start": format_time(p.start),
                      "end": format_time(p.end), "how": _how(p), "origin": p.origin, "guid": p.guid,
                      "severity": sev.get(f"proc:{p.guid}", "")})

    # files
    files: dict[str, dict] = {}
    dropped_hash = {d["original_path"].lower(): d.get("sha256", "") for d in data.dropped if d.get("original_path")}

    def add_file(path: str, action: str, process: str, sha: str = "", label: str = ""):
        if not path:
            return
        f = files.setdefault(path.lower(), {"path": path, "actions": [], "processes": [], "sha256": "",
                                            "labels": [], "severity": ""})
        if action not in f["actions"]:
            f["actions"].append(action)
        if process and process not in f["processes"]:
            f["processes"].append(process)
        if label and label not in f["labels"]:
            f["labels"].append(label)
        f["sha256"] = f["sha256"] or sha

    for c in data.events:
        ev = c.event
        if ev.event_id in FILE_ACTIONS:
            sha = ""
            for part in (ev.get("Hashes") or ev.get("Hash")).split(","):
                if part.upper().startswith("SHA256="):
                    sha = part.split("=", 1)[1].lower()
            add_file(ev.get("TargetFilename"), FILE_ACTIONS[ev.event_id], c.process, sha, c.label or c.origin)
    for e in data.procmon:
        add_file(e.path, f"{e.action} (Procmon)", f"{e.process} ({e.pid})", "", "Sample")
    for f in files.values():
        f["sha256"] = f["sha256"] or dropped_hash.get(f["path"].lower(), "")
        f["severity"] = sev.get(f"file:{f['path'].lower()}", "")

    # registry
    registry = []
    for c in data.events:
        ev = c.event
        if ev.event_id in (12, 13, 14):
            registry.append({"time": format_time(ev.time), "key": ev.get("TargetObject"),
                             "action": ev.get("EventType") or ev.name,
                             "value": ev.get("Details") or ev.get("NewName"), "process": c.process,
                             "label": c.label or c.origin,
                             "severity": sev.get(f"reg:{ev.get('TargetObject').lower()}", "")})

    # persistence
    persistence = [{"source": "LocalRun tracking", "entry": n, "change": "created", "origin": "Sample",
                    "severity": ""} for n in t.notes if not n.startswith("msix")]
    if data.autoruns is not None:
        from localrun.monitors.autoruns import describe as ar_describe
        linked = {a["summary"]: a for a in facts.autoruns_added}
        for r in data.autoruns.added:
            a = linked.get(ar_describe(r), {})
            persistence.append({"source": "Autorunsc", "entry": ar_describe(r), "change": "added",
                                "origin": a.get("origin", ""), "reason": a.get("reason", ""),
                                "severity": sev.get(a.get("key", ""), "")})
        for c in data.autoruns.changed:
            a = linked.get(ar_describe(c["after"]), {})
            persistence.append({"source": "Autorunsc", "entry": ar_describe(c["after"]), "change": "changed",
                                "before": ar_describe(c["before"]), "origin": a.get("origin", ""),
                                "reason": a.get("reason", ""), "severity": sev.get(a.get("key", ""), "")})
        for r in data.autoruns.removed:
            persistence.append({"source": "Autorunsc", "entry": ar_describe(r), "change": "removed", "origin": "",
                                "severity": ""})

    # network
    simulated = data.network_mode == "Simulated"
    traffic = "Simulated (FakeNet-NG)" if simulated else "Real internet"
    network = []
    for c in data.events:
        ev = c.event
        if ev.event_id == 22:
            network.append({"type": "DNS", "domain": ev.get("QueryName"), "ip": ev.get("QueryResults"), "port": "",
                            "protocol": "DNS", "process": c.process, "traffic": traffic,
                            "label": c.label or c.origin, "severity": sev.get(f"dns:{ev.get('QueryName').lower()}", "")})
        elif ev.event_id == 3:
            host = ev.get("DestinationHostname")
            network.append({"type": "Connection", "domain": "" if host in ("", "-") else host,
                            "ip": ev.get("DestinationIp"), "port": ev.get("DestinationPort"),
                            "protocol": (ev.get("Protocol") or "").upper(), "process": c.process,
                            "traffic": traffic, "label": c.label or c.origin,
                            "severity": sev.get(f"ip:{ev.get('DestinationIp')}", "")})
    sample_domains = {n["domain"].lower() for n in network if n["domain"]}
    sample_ips = {n["ip"] for n in network if n["type"] == "Connection"}
    sample_pids = {p.pid for p in t.procs.values() if p.origin in (SAMPLE, LINKED, INJECTED)}
    if data.fakenet is not None:
        for d in data.fakenet.dns:
            if d.get("pid") and d["pid"] in sample_pids:
                network.append({"type": "DNS (FakeNet-NG)", "domain": d["domain"], "ip": "", "port": "53",
                                "protocol": "DNS", "process": f"{d.get('process')} ({d['pid']})",
                                "traffic": "Simulated (FakeNet-NG)", "label": "Sample",
                                "severity": sev.get(f"dns:{d['domain'].lower()}", "")})
                sample_domains.add(d["domain"].lower())
        for r in data.fakenet.http:
            host = (r.get("host") or "").split(":")[0].lower()
            if host and (host in sample_domains or host in sample_ips):
                network.append({"type": "HTTP (FakeNet-NG)", "domain": host, "ip": "", "port": "",
                                "protocol": "HTTP", "process": "", "url": url_of(r), "method": r.get("method"),
                                "traffic": "Simulated (FakeNet-NG)",
                                "label": "Linked via the domain the sample resolved",
                                "severity": sev.get(f"dns:{host}", "")})

    # IOCs
    iocs: dict[tuple, dict] = {}

    def ioc(typ: str, value: str, severity: str, reason: str):
        if not value:
            return
        k = (typ, value.lower())
        cur = iocs.get(k)
        if cur is None:
            iocs[k] = {"type": typ, "value": value, "severity": severity or "info", "reasons": [reason]}
        else:
            cur["severity"] = _worst(cur["severity"], severity or "info")
            if reason not in cur["reasons"]:
                cur["reasons"].append(reason)

    top = score.detections[0].severity if score.detections else "info"
    for k in ("sha256", "sha1", "md5"):
        ioc(k, static_hashes.get(k, ""), top, f"The sample (verdict {score.verdict}, score {score.score})")
    for d in data.dropped:
        if d.get("sha256"):
            ioc("sha256", d["sha256"], files.get(d["original_path"].lower(), {}).get("severity") or "info",
                f"Dropped file {d['original_path']} ({d.get('how')}, by {d.get('process')})")
    for f in files.values():
        if any(a.startswith("created") or a.startswith("write") for a in f["actions"]):
            ioc("path", f["path"], f["severity"], "File written by " + ", ".join(f["processes"][:3]))
    for n in network:
        if n["domain"]:
            ioc("domain", n["domain"], n["severity"], f"{n['type']} by {n['process'] or 'the sample'}")
        if n["type"] == "Connection" and n["ip"] and _public(n["ip"]):
            ioc("ip", n["ip"], n["severity"], f"Connection to port {n['port']} by {n['process']}")
        if n.get("url"):
            ioc("url", n["url"], n["severity"], f"HTTP {n.get('method')} seen by FakeNet-NG")
    if static_analysis is not None:
        for u in static_analysis.iocs.urls:
            ioc("url", u, "", "Found in the file (static scan)")
        for d in static_analysis.iocs.domains:
            ioc("domain", d, "", "Found in the file (static scan)")
        for ip in static_analysis.iocs.ips:
            if ip.scope == "public":
                ioc("ip", ip.ip, "", f"Found in the file (static scan): {ip.context}")
    ioc_list = sorted(iocs.values(), key=lambda i: (SEVERITY_ORDER.index(i["severity"]), i["type"], i["value"]))
    for i in ioc_list:
        i["reason"] = "; ".join(i.pop("reasons"))

    timeline, timeline_note = build_timeline(data, procs, sev)
    capture = data.capture.to_dict() if data.capture is not None else {}
    static = {}
    if static_analysis is not None:
        static = {"verdict": static_analysis.score.verdict, "score": static_analysis.score.score,
                  "evasion": static_analysis.evasion.to_dict(), "hashes": static_hashes,
                  "failed_steps": static_failed}
    run = dict(data.summary)
    run["monitor_notes"] = list(data.monitor_notes)
    run["autoruns"] = data.autoruns.to_dict() if data.autoruns is not None else None
    return Results(
        score=score, static=static, run=run, processes=procs,
        files=sorted(files.values(), key=lambda f: (_sev_rank(f["severity"]), f["path"].lower())),
        registry=registry, persistence=persistence, network=network, capture=capture, iocs=ioc_list,
        scriptblocks=[b.to_dict() for b in data.scriptblocks],
        memory=[m.to_dict() for m in data.memory], item_severity=sev, timeline=timeline, timeline_note=timeline_note,
        attack=attack.overview(score.detections, (ORIGIN_SAMPLE,)))


# Files worth a line in the timeline even when no rule matched them.
TIMELINE_FILES = ("exe", "dll", "sys", "scr", "com", "msi", "msix", "lnk", "zip", "7z", "docm", "xlsm", "pptm") + SCRIPT_EXTENSIONS
TIMELINE_MAX = 1000
PROCESS_ACCESS = {8: "Thread started in another process", 10: "Another process opened", 25: "Process image replaced"}


def build_timeline(data: RunData, procs: list[dict], sev: dict[str, str]) -> tuple[list[dict], str]:
    """What the sample did, in order of time: programs, notable files and registry changes, network, scripts and
    screenshots. Each thing is listed once, when it first happened. Everything is in the other tables."""
    rows: list[dict] = []
    seen: set[tuple] = set()
    more = 0

    def add(time: str, kind: str, what: str, process: str = "", severity: str = "", key=None):
        if not time or (kind, key or what) in seen:
            return
        seen.add((kind, key or what))
        rows.append({"time": time, "kind": kind, "what": what, "process": process, "severity": severity})

    run = data.summary
    add(run.get("started_utc", ""), "Run", "The sample was started")
    for p in procs:
        name = f"{p['name']} (PID {p['pid']})"
        add(p["start"], "Program started", p["command_line"] or p["path"] or p["name"], name, p["severity"], p["guid"])
        add(p["end"], "Program ended", p["path"] or p["name"], name, "", p["guid"])
    for c in data.events:
        ev, g, when = c.event, c.event.get, format_time(c.event.time)
        i = ev.event_id
        if i in FILE_ACTIONS and i != 2:
            path = g("TargetFilename")
            s = sev.get(f"file:{path.lower()}", "")
            if s or path.rpartition(".")[2].lower() in TIMELINE_FILES:
                add(when, "File " + FILE_ACTIONS[i].split(" (")[0], path, c.process, s, path.lower())
            else:
                more += 1
        elif i in (12, 13, 14):
            s = sev.get(f"reg:{g('TargetObject').lower()}", "")
            if s:
                value = g("Details") or g("NewName")
                add(when, "Registry change", g("TargetObject") + (f" = {value}" if value else ""), c.process, s,
                    g("TargetObject").lower())
            else:
                more += 1
        elif i == 22:
            name = g("QueryName").lower()
            add(when, "DNS query", g("QueryName"), c.process, sev.get(f"dns:{name}", ""), name)
        elif i == 3:
            host = "" if g("DestinationHostname") in ("", "-") else f" ({g('DestinationHostname')})"
            add(when, "Connection", f"{g('DestinationIp')}:{g('DestinationPort')}{host}", c.process,
                sev.get(f"ip:{g('DestinationIp')}", ""))
        elif i in PROCESS_ACCESS:
            target = g("TargetImage") or g("Image")
            guid = (g("TargetProcessGuid") or g("TargetProcessGUID")).strip("{}").upper()
            s = sev.get(f"proc:{guid}", "") if guid else ""
            if i != 10 or s:
                add(when, PROCESS_ACCESS[i], target, c.process, s, (c.process, target))
    for b in data.scriptblocks:
        text = " ".join(b.text.split())
        add(format_time(b.time), "PowerShell script", text[:200] + ("..." if len(text) > 200 else ""), b.process,
            sev.get(f"proc:{b.process_guid}", "") if b.process_guid else "", text)
    for n, shot in enumerate(run.get("screenshots") or [], 1):
        add(shot["time"], "Screenshot", f"Screenshot {n}")
    add(run.get("stopped_utc", ""), "Run", f"Stopped: {run.get('stop_reason', '')}")

    note = f"{more:,} other file and registry changes are only in the Files and Registry tables." if more else ""
    if len(rows) > TIMELINE_MAX:
        keep = sorted(rows, key=lambda r: (_sev_rank(r["severity"]), r["time"]))[:TIMELINE_MAX]
        note = f"{len(rows) - TIMELINE_MAX:,} less important lines were left out. {note}".strip()
        rows = keep
    return sorted(rows, key=lambda r: r["time"]), note


def _sev_rank(s: str) -> int:
    return SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else len(SEVERITY_ORDER)


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global
