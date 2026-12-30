"""After Stop: run detections + static detections -> score and verdict ->
report folder. Called in a worker thread right after RunSession.stop()."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path

from localrun.detection import results as results_mod
from localrun.detection.run_rules import RunRules
from localrun.detection.scoring import ScoringConfig
from localrun.report.builder import write_report
from localrun.run import publisher
from localrun.static_scan.analysis import OK

log = logging.getLogger(__name__)


@dataclass
class Final:
    results: results_mod.Results
    scoring: ScoringConfig
    report_dir: Path | None
    report_error: str = ""
    rules_error: str = ""


def run_data(session) -> results_mod.RunData:
    with session.lock:
        events = list(session.sample_events)
    saved = session.drop_result.saved if session.drop_result is not None else []
    return results_mod.RunData(
        summary=session.summary(), tracker=session.tracker, events=events, procmon=list(session.procmon_entries),
        fakenet=session.fakenet_log, capture=session.capture, autoruns=session.autoruns_diff,
        memory=session.memory_findings(), scriptblocks=list(session.scriptblocks),
        network_mode=session.options.network_mode, dropped=[_drop_dict(d) for d in saved],
        monitor_notes=list(session.monitor_notes))


def _drop_dict(d) -> dict:
    return d if isinstance(d, dict) else (d.to_dict() if hasattr(d, "to_dict") else dict(d.__dict__))


def static_parts(scanner) -> tuple:
    """(analysis, hashes, failed step names, html)"""
    if scanner is None or scanner.analysis is None:
        return None, {}, [], "<p>The static scan did not finish.</p>"
    st = scanner.steps.get("hashes")
    hashes = dict(st.data) if st is not None and st.status == OK and isinstance(st.data, dict) else {}
    failed = [s.name + (" (timed out)" if s.timed_out else "") for s in scanner.failed]
    try:
        from localrun.static_scan.render import render
        page = render(scanner)
    except Exception as exc:  # noqa: BLE001 - the report must still be written
        log.exception("static render failed")
        page = f"<p>Static results could not be shown: {exc}</p>"
    return scanner.analysis, hashes, failed, page


def finalize(cfg, session, scanner, log_fn=print, write: bool = True) -> Final:
    scoring = scanner.scoring if scanner is not None else ScoringConfig.load()
    rules_error = ""
    try:
        rules = RunRules.load()
    except Exception as exc:  # noqa: BLE001 - a broken rules file must not lose the run
        rules_error = f"rules\\run_rules.yaml could not be read: {exc}. Run detections were skipped."
        log_fn("ERROR: " + rules_error)
        rules = RunRules([], {n: {"name": n, "severity": "info", "mitre": []}
                              for n in ("dropped_and_executed", "injected_process", "memory_modified",
                                        "memory_modified_background", "autorun_added", "possibly_linked")})
    analysis, hashes, failed, static_html = static_parts(scanner)
    data = run_data(session)
    st = scanner.steps.get("signature") if scanner is not None else None
    data.trusted, problem = publisher.trusted_files(
        cfg, data.events, st.data if st is not None and st.status == OK else None,
        Path(session.run_dir) / "_signature_staging", log_fn)
    if problem:
        data.monitor_notes.append(problem)
        log_fn("WARNING: " + problem)
    if rules_error:
        data.summary.setdefault("incomplete_reasons", []).append(rules_error)
    res = results_mod.build(data, analysis, hashes, failed, scoring, rules)
    log_fn(f"Final verdict: {res.score.verdict} (score {res.score.score}/100, "
           f"{len(res.score.detections)} detection(s)).")
    (Path(session.run_dir) / "results.json").write_text(json.dumps(res.to_dict(), indent=2, default=str,
                                                                    ensure_ascii=False), encoding="utf-8")
    try:
        (Path(session.run_dir) / "run_log.txt").write_text(session.log_text() + "\n", encoding="utf-8")
    except OSError:
        pass
    folder, err = None, ""
    if write:
        meta = {"file_name": scanner.intake.original_path.name if scanner is not None else session.sample.safe_name,
                "sha256": session.sample.sha256, "type": session.plan.kind,
                "network_mode": session.options.network_mode}
        try:
            folder = write_report(cfg, res, scoring, meta, session.run_dir,
                                  scanner.out_dir if scanner is not None else None, static_html)
            log_fn(f"Report saved in {folder}")
        except Exception as exc:  # noqa: BLE001
            log.exception("report failed")
            err = f"The report could not be written: {exc}"
            log_fn("ERROR: " + err)
    return Final(res, scoring, folder, err, rules_error)
