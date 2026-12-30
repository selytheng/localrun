"""Screenshots, timeline and MITRE ATT&CK overview (results and report)."""

from __future__ import annotations

import re
import types
from pathlib import Path

import pytest

from localrun.detection import attack
from localrun.detection import results as results_mod
from localrun.detection.scoring import Detection, ScoringConfig
from localrun.detection.run_rules import RunRules
from localrun.monitors import screenshots as shots
from localrun.report import html as rhtml
from localrun.report.builder import write_report
from localrun.run.events import format_time
from localrun.run.tracker import ProcessTracker
from tests.test_run import FakeBackend, at, ev, pstart, session_for

SAMPLE = "C:\\w\\s.exe"
ROOT_DIR = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- ATT&CK
def test_names_tactics_and_replaced_ids():
    t = attack.technique("t1055.012")
    assert t["name"] == "Process Injection: Process Hollowing" and "privilege-escalation" in t["tactics"]
    old = attack.technique("T1562.001")
    assert old["id"] == "T1685" and old["was"] == "T1562.001" and old["tactics"]
    assert attack.technique("T9999") == {"id": "T9999", "was": "", "name": "", "tactics": []}


def test_every_id_in_the_rules_is_known():
    files = [*ROOT_DIR.glob("rules/**/*.y*"), *ROOT_DIR.glob("localrun/**/*.py")]
    used = {i for f in files for i in re.findall(r"\bT1\d{3}(?:\.\d{3})?\b", f.read_text(encoding="utf-8"))}
    assert len(used) > 40 and not [i for i in used if not attack.technique(i)["tactics"]]


def det(name, severity, mitre, origin="Sample"):
    return Detection(rule_id=name, name=name, severity=severity, reason="r", evidence=[], mitre=mitre, source="s",
                     origin=origin)


def test_overview_groups_by_tactic_without_background():
    rows = attack.overview([det("low", "low", ["T1027"]), det("hollow", "critical", ["T1055.012", "T1027"]),
                            det("odd", "info", ["T9999"]), det("other", "high", ["T1486"], "Background")], ("Sample",))
    assert [(r["tactic"], r["id"], r["severity"]) for r in rows] == [
        ("Privilege Escalation", "T1055.012", "critical"), ("Stealth", "T1027", "critical"),
        ("Stealth", "T1055.012", "critical"), ("Other", "T9999", "info")]
    assert rows[1]["detections"] == ["hollow", "low"]


# ---------------------------------------------------------------- timeline
def run_results(events, summary=None, scriptblocks=()):
    t = ProcessTracker("exe", at(0), own_pid=900)
    t.set_root(4321, at(1))
    classified = [t.feed(e) for e in events]
    data = results_mod.RunData(summary={"status": "COMPLETE", "started_utc": format_time(at(1)),
                                        "stopped_utc": format_time(at(60)), "stop_reason": "Stop pressed", **(summary or {})},
                               tracker=t, events=[c for c in classified if c.is_sample_side], scriptblocks=list(scriptblocks))
    return results_mod.build(data, None, {}, [], ScoringConfig.load(), RunRules.load())


def by_root(i, t, **data):
    return ev(i, t, ProcessGuid="{root}", ProcessId=4321, Image=SAMPLE, **data)


def events():
    return [pstart(1, "root", 4321, SAMPLE, "LR", 900),
            by_root(11, 3, TargetFilename="C:\\Users\\a\\AppData\\evil.exe"),
            by_root(11, 4, TargetFilename="C:\\Users\\a\\AppData\\readme.txt"),
            by_root(11, 5, TargetFilename="C:\\Users\\a\\AppData\\evil.exe"),
            by_root(13, 6, EventType="SetValue", Details="C:\\Users\\a\\AppData\\evil.exe",
                    TargetObject="HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\evil"),
            by_root(13, 6, EventType="SetValue", Details="1", TargetObject="HKU\\S-1\\Software\\Foo\\Bar"),
            by_root(22, 7, QueryName="evil.example", QueryResults="1.2.3.4"),
            by_root(3, 8, DestinationIp="1.2.3.4", DestinationPort="443", Protocol="tcp", DestinationHostname="-"),
            pstart(9, "kid", 50, "C:\\Users\\a\\AppData\\evil.exe", "root", 4321, SAMPLE, cmd="evil.exe /s"),
            ev(5, 20, ProcessGuid="{kid}", ProcessId=50, Image="C:\\Users\\a\\AppData\\evil.exe")]


def test_timeline_in_order_and_each_thing_once():
    res = run_results(events(), {"screenshots": [{"file": "01.jpg", "time": format_time(at(10))}]})
    kinds = [t["kind"] for t in res.timeline]
    assert kinds == ["Run", "Program started", "File created", "Registry change", "DNS query", "Connection",
                     "Program started", "Screenshot", "Program ended", "Run"]
    assert [t["time"] for t in res.timeline] == sorted(t["time"] for t in res.timeline)
    assert "\\Run\\evil = C:" in next(t["what"] for t in res.timeline if t["kind"] == "Registry change")
    assert res.timeline_note.startswith("2 other file and registry changes")
    page = rhtml.timeline(res, ScoringConfig.load())
    assert "+00:02" in page and "evil.example" in page and "+00:59" in page
    assert res.to_dict()["timeline"] == res.timeline and res.to_dict()["attack"] == res.attack


def test_long_timeline_keeps_the_important_lines(monkeypatch):
    monkeypatch.setattr(results_mod, "TIMELINE_MAX", 20)
    many = events() + [by_root(11, 30 + i / 100, TargetFilename=f"C:\\p\\{i}.dll") for i in range(100)]
    res = run_results(many)
    assert len(res.timeline) == 20 and "less important lines were left out" in res.timeline_note
    assert any(t["kind"] == "Registry change" for t in res.timeline)


def test_offset():
    assert rhtml._offset("2026-01-01 10:00:00.000", "2026-01-01 10:01:05.900") == "+01:05"
    assert rhtml._offset("2026-01-01 10:00:00.000", "2026-01-01 09:59:58.000") == "-00:02"
    assert rhtml._offset("", "x") == ""


# ---------------------------------------------------------------- screenshots
def frame(width=1920, height=1080, box=None, own=(), value=255):
    row = bytearray(b"\x20\x20\x20\x00" * width)
    if not box:
        return shots.Frame(width, height, bytes(row) * height, frozenset(own))
    x, y, w, h = box
    lit = bytearray(row)
    lit[x * 4:(x + w) * 4] = bytes([value, value, value, 0]) * w
    return shots.Frame(width, height, bytes(row) * y + bytes(lit) * h + bytes(row) * (height - y - h), frozenset(own))


def recorder(tmp_path, frames, **settings):
    pytest.importorskip("PySide6.QtGui")
    it = iter(frames)

    def grab():
        f = next(it)
        if isinstance(f, Exception):
            raise f
        return f
    return shots.Recorder(tmp_path / "screenshots", grab, settings)


def test_only_changes_are_kept(tmp_path):
    r = recorder(tmp_path, [frame(), frame(), frame(box=(5, 5, 20, 12)), frame(box=(600, 400, 420, 200)),
                            frame(box=(600, 400, 420, 200))])
    assert [r.take(at(i)) for i in range(5)] == [True, False, False, True, False]
    assert [s["time"] for s in r.shots] == [format_time(at(0)), format_time(at(3))]
    from PySide6.QtGui import QImage
    img = QImage(str(tmp_path / "screenshots" / r.shots[1]["file"]))
    assert (img.width(), img.height()) == (1280, 720)
    assert img.pixelColor(540, 330).lightness() > 240 and img.pixelColor(20, 20).lightness() < 50


def test_localruns_own_window_is_no_change_but_a_dialog_over_it_is(tmp_path):
    own = {y * 64 + x for y in range(36) for x in range(32)}
    dialog = own - {y * 64 + x for y in range(10, 14) for x in range(8, 16)}
    r = recorder(tmp_path, [frame(own=own), frame(box=(0, 0, 900, 1000), own=own), frame(own=own),
                            frame(box=(960, 0, 300, 300), own=own)])
    assert [r.take(at(i)) for i in range(4)] == [True, False, False, True]
    r = recorder(tmp_path / "b", [frame(own=dialog), frame(box=(240, 300, 240, 120), own=dialog)])
    assert [r.take(at(i)) for i in range(2)] == [True, True]


def test_limit_keeps_a_place_for_the_last_picture(tmp_path):
    r = recorder(tmp_path, [frame(box=(i * 200, 0, 200, 1000)) for i in range(9)], max_count=3)
    assert [r.take(at(i)) for i in range(4)] == [True, True, False, False]
    assert r.take(at(5), final=True) and not r.take(at(6), final=True) and len(r.shots) == 3


def test_hidden_screen_is_not_fatal(tmp_path):
    r = recorder(tmp_path, [RuntimeError("the screen could not be read"), frame()])
    assert not r.take(at(0)) and r.problem == "the screen could not be read" and r.take(at(1))


def test_session_takes_screenshots(tmp_path, cfg, fake_registry, monkeypatch):
    pytest.importorskip("PySide6.QtGui")
    pictures = iter([frame()] * 1 + [frame(box=(0, 0, 900, 900))] * 1000)
    monkeypatch.setattr(FakeBackend, "grab_screen", lambda self: next(pictures), raising=False)
    s, _backend = session_for(tmp_path, cfg, [pstart(1, "root", 4321, SAMPLE, "LR", 900)])
    s.start()
    s.stop(True, "test")
    taken = s.summary()["screenshots"]
    assert len(taken) == 2 and all((s.run_dir / "screenshots" / x["file"]).stat().st_size > 500 for x in taken)


def test_screenshots_can_be_turned_off(tmp_path, cfg, monkeypatch):
    monkeypatch.setattr(FakeBackend, "grab_screen", lambda self: pytest.fail("used"), raising=False)
    cfg.raw["monitors"]["screenshots"] = False
    s, _backend = session_for(tmp_path, cfg, [pstart(1, "root", 4321, SAMPLE, "LR", 900)])
    assert s.shots is None and s.summary()["screenshots"] == []


@pytest.mark.windows
def test_real_screen_can_be_read():
    """The picture stays in memory; nothing is saved."""
    f = shots.grab_screen()
    assert f.width > 300 and len(f.pixels) == f.width * f.height * 4 and len(shots.cells(f)) == 64 * 36


# ---------------------------------------------------------------- report
def test_report_shows_everything_and_stays_offline(tmp_path, cfg):
    r = recorder(tmp_path / "run", [frame(box=(600, 400, 420, 200))])
    r.take(at(5))
    evil = by_root(22, 7, QueryName="<img src=http://evil.example/x.png>", QueryResults="")
    res = run_results([*events(), evil], {"screenshots": r.shots})
    folder = write_report(cfg, res, ScoringConfig.load(), {"file_name": "s.exe"}, tmp_path / "run", None, "<p>static</p>",
                          folder=tmp_path / "report")
    page = (folder / "report.html").read_text(encoding="utf-8")
    assert "script-src 'none'" in page and "img-src data:;" in page
    assert re.findall(r"<img\b[^>]*?src='(.{22})", page) == ["data:image/jpeg;base64"]
    assert "&lt;img src=http://evil.example" in page
    assert "MITRE ATT&amp;CK overview" in page and "Registry Run Keys" in page and "<h3>Timeline</h3>" in page
    assert (folder / "screenshots" / r.shots[0]["file"]).is_file()
    assert "screenshots\\" + r.shots[0]["file"] in (folder / "report.json").read_text(encoding="utf-8").replace("\\\\", "\\")


def test_results_tab_shows_the_new_views(tmp_path):
    pytest.importorskip("PySide6.QtWidgets")
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from localrun.gui.results_tab import ResultsTab
    r = recorder(tmp_path, [frame()])
    r.take(at(5))
    res = run_results(events(), {"screenshots": r.shots})
    tab = ResultsTab()
    session = types.SimpleNamespace(run_dir=tmp_path, events_since=lambda n: [], background_snapshot=lambda: [])
    tab.show_final(types.SimpleNamespace(results=res, scoring=ScoringConfig.load(), report_dir=None, report_error="",
                                         rules_error=""), session, {"file_name": "s.exe"})
    names = [tab.tabs.tabText(i) for i in range(tab.tabs.count())]
    assert names[:4] == ["Summary", "ATT&&CK", "Timeline", "Screenshots"]
    assert "evil.example" in tab.timeline.toPlainText() and "T1547.001" in tab.attack.toPlainText()
    doc = tab.shots.document()
    doc.setTextWidth(1000)              # lay it out although the window is not shown
    assert doc.size().height() > 500, "the picture was not loaded"
    app.processEvents()
