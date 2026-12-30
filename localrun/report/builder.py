"""Write the report folder: report\\yyyymmddhhmmss-<file name>\\

report.html (offline, scripts blocked by CSP), report.json, iocs.csv,
screenshots\\, network\\ (tshark capture, FakeNet-NG captures), logs\\ (Sysmon .evtx, Procmon
.pml, FakeNet-NG log, Autorunsc before/after, run log, events, memory scans,
script blocks), static\\ (static scan results) and dropped_files.zip
(7-Zip, AES-256, password "infected"). Dropped files are never copied
unzipped."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import shutil
from pathlib import Path

from localrun import __version__, paths
from localrun.report import html as rhtml
from localrun.util.sanitize import safe_filename

CSV_DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


def csv_cell(value) -> str:
    """Stop spreadsheet formula injection: a value from the sample that starts
    with = + - @ is written with a leading apostrophe."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(CSV_DANGEROUS) else text


def iocs_csv(iocs: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["type", "value", "severity", "reason"])
    for i in iocs:
        w.writerow([csv_cell(i["type"]), csv_cell(i["value"]), csv_cell(i["severity"]), csv_cell(i["reason"])])
    return buf.getvalue()


def report_folder(cfg, file_name: str, now: dt.datetime | None = None) -> Path:
    root = paths.resolve_app_path(cfg.get("report_dir", default="report"))
    stamp = (now or dt.datetime.now()).strftime("%Y%m%d%H%M%S")
    stem = safe_filename(Path(file_name).name, max_len=60)
    folder = root / f"{stamp}-{stem}"
    n = 1
    while folder.exists():
        n += 1
        folder = root / f"{stamp}-{stem}-{n}"
    return folder


# (source inside the run folder or static folder, destination inside the report)
RUN_FILES = [
    ("capture.pcapng", "network/capture.pcapng"),
    ("sysmon.evtx", "logs/sysmon.evtx"),
    ("procmon.pml", "logs/procmon.pml"),
    ("procmon.csv", "logs/procmon.csv"),
    ("fakenet/fakenet.log", "logs/fakenet.log"),
    ("fakenet/fakenet_console.txt", "logs/fakenet_console.txt"),
    ("autoruns_before.csv", "logs/autoruns_before.csv"),
    ("autoruns_after.csv", "logs/autoruns_after.csv"),
    ("run_log.txt", "logs/run_log.txt"),
    ("run.json", "logs/run.json"),
    ("processes.json", "logs/processes.json"),
    ("sysmon_events.jsonl", "logs/sysmon_events.jsonl"),
    ("scriptblocks.json", "logs/scriptblocks.json"),
    ("dropped_files.json", "dropped_files.json"),
    ("dropped_files.zip", "dropped_files.zip"),
]


def _copy(src: Path, dst: Path, copied: list[str], folder: Path) -> None:
    if not src.is_file():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    copied.append(str(dst.relative_to(folder)).replace("/", "\\"))


def write_report(cfg, results, scoring, meta: dict, run_dir: Path, static_dir: Path | None, static_html: str,
                 folder: Path | None = None) -> Path:
    folder = folder or report_folder(cfg, meta.get("file_name", "sample"))
    folder.mkdir(parents=True, exist_ok=False)
    copied: list[str] = []
    run_dir = Path(run_dir)
    for src, dst in RUN_FILES:
        _copy(run_dir / src, folder / dst, copied, folder)
    for shot in results.run.get("screenshots") or []:
        _copy(run_dir / "screenshots" / shot["file"], folder / "screenshots" / shot["file"], copied, folder)
    fk = run_dir / "fakenet"
    if fk.is_dir():
        for pcap in sorted(fk.glob("*.pcap")):
            _copy(pcap, folder / "network" / f"fakenet_{pcap.name}", copied, folder)
    mem = run_dir / "memscan"
    if mem.is_dir():
        for f in sorted(mem.rglob("*")):
            if f.is_file() and f.suffix.lower() in (".json", ".txt"):
                _copy(f, folder / "logs" / "memscan" / f.relative_to(mem), copied, folder)
    if static_dir is not None and Path(static_dir).is_dir():
        for f in sorted(Path(static_dir).iterdir()):
            if f.is_file() and f.suffix.lower() in (".json", ".txt"):
                _copy(f, folder / "static" / f.name, copied, folder)

    meta = dict(meta, created=dt.datetime.now().isoformat(timespec="seconds"), localrun_version=__version__)
    all_files = ["report.html", "report.json", "iocs.csv"] + copied
    data = {"meta": meta, **results.to_dict(), "files": all_files}
    (folder / "report.json").write_text(json.dumps(data, indent=2, default=str, ensure_ascii=False),
                                        encoding="utf-8")
    (folder / "iocs.csv").write_text(iocs_csv(results.iocs), encoding="utf-8-sig")
    static_body = static_html.replace("<html><body>", "").replace("</body></html>", "")
    (folder / "report.html").write_text(rhtml.report_page(results, scoring, meta, static_body, all_files,
                                                          run_dir / "screenshots"),
                                        encoding="utf-8")
    return folder
