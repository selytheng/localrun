"""Config files, YARA rules, Sysmon config and tool discovery."""

import datetime as dt
import importlib.util
import os
import xml.etree.ElementTree as ET

import pytest
import yaml

from localrun import paths
from localrun.checks import tools, yara_rules
from localrun.checks.models import Status
from localrun.config import TOOL_PATHS_MARKER, load_config, write_tool_paths
from localrun.util import proc


# ---------------------------------------------------------------- config files
def test_config_files_load(cfg):
    assert cfg.timeout("capa") == 600
    assert cfg.timeout("does-not-exist") == cfg.timeout("default")
    assert cfg.get("flarevm", "required_signals") == 2


def test_every_exe_tool_has_a_probe_and_group(cfg):
    for tid, spec in cfg.tools["tools"].items():
        assert spec.get("group") in ("static", "run"), tid
        assert spec.get("install"), tid
        if spec.get("kind", "exe") == "exe":
            assert spec.get("exe"), tid
            assert spec.get("probe", tid) in tools.PROBES, tid


def test_required_tools_are_all_listed(cfg):
    required = {"sysmon", "procmon", "fakenet", "tshark", "npcap", "yara", "capa", "floss", "die", "oletools",
                "pdfid", "7zip", "lecmd", "autorunsc", "pesieve", "hollowshunter"}
    assert required <= set(cfg.tools["tools"])


def test_save_tool_path_keeps_comments(tmp_path):
    src = paths.CONFIG_FILE.read_text(encoding="utf-8")
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(src, encoding="utf-8")
    write_tool_paths(cfg_file, {"capa": "C:\\Tools\\capa\\capa.exe"})
    text = cfg_file.read_text(encoding="utf-8")
    assert "# LocalRun settings." in text and text.count(TOOL_PATHS_MARKER) == 1
    loaded = load_config(cfg_file, paths.TOOLS_FILE)
    assert loaded.tool_path("capa") == "C:\\Tools\\capa\\capa.exe"
    loaded.save_tool_path("capa", None)
    assert load_config(cfg_file, paths.TOOLS_FILE).tool_path("capa") is None
    assert yaml.safe_load(cfg_file.read_text(encoding="utf-8"))["timeouts"]["capa"] == 600


# ---------------------------------------------------------------- YARA
def test_find_date_and_release_date():
    assert yara_rules.find_date("YARA Forge 20261220") == dt.date(2026, 12, 20)
    assert yara_rules.find_date("built 2026-11-08 ok") == dt.date(2026, 11, 8)
    assert yara_rules.find_date("version 1.2.3") is None
    d, src = yara_rules.parse_release_date("20261220\n", None, [])
    assert d == dt.date(2026, 12, 20) and src == "version file"
    d, src = yara_rules.parse_release_date(None, "/*\n * Version: 20261108\n */\nrule a {condition: true}", [])
    assert d == dt.date(2026, 11, 8) and src == "rule file header"
    d, _ = yara_rules.parse_release_date(None, "rule x { condition: true }", ["yara-forge-rules-core-20261001"])
    assert d == dt.date(2026, 10, 1)
    assert yara_rules.parse_release_date(None, "nothing here", ["core.yar"]) == (None, "")


def test_count_rules_in_source_ignores_comments():
    src = """
    // rule fake1 { condition: true }
    /* rule fake2 { condition: true } */
    rule a { condition: true }
    private rule b { condition: true }
    global private rule c { condition: true }
    """
    assert yara_rules.count_rules_in_source(src) == 3


needs_yara = pytest.mark.skipif(importlib.util.find_spec("yara") is None, reason="yara-python not installed")


@needs_yara
def test_evasion_rules_compile_with_strength(cfg):
    r = yara_rules.check_evasion_rules(cfg)
    assert r.status == Status.READY and r.extra["rule_count"] >= 5
    compiled, _ = yara_rules.compile_files([paths.YARA_DIR / "evasion.yar"])
    for rule in compiled:
        assert rule.meta.get("strength") in ("strong", "weak"), rule.identifier
        assert rule.meta.get("mitre"), rule.identifier


@needs_yara
def test_evasion_test_marker_matches():
    compiled, _ = yara_rules.compile_files([paths.YARA_DIR / "evasion.yar"])
    hits = {m.rule for m in compiled.match(data=b"..LOCALRUN-EVASION-TEST-STRONG..")}
    assert "LocalRun_Test_Evasion_Marker" in hits


@needs_yara
def test_ruleset_check(tmp_path, cfg, monkeypatch):
    monkeypatch.setitem(cfg.raw["yara"], "ruleset_dir", str(tmp_path))
    assert yara_rules.check_yara_ruleset(cfg).status == Status.MISSING
    (tmp_path / "bad.yar").write_text("rule broken { condition: }")
    assert yara_rules.check_yara_ruleset(cfg).status == Status.BROKEN
    (tmp_path / "bad.yar").unlink()
    (tmp_path / "core.yar").write_text(
        'rule a { strings: $x = "a" condition: $x and filename != "" }\nrule b { condition: false }\n')
    (tmp_path / "VERSION.txt").write_text("20261220\n")
    r = yara_rules.check_yara_ruleset(cfg)
    assert r.status == Status.READY and r.extra["rule_count"] == 2
    assert r.extra["release_date"] == "2026-12-20"


@needs_yara
def test_ruleset_with_zero_rules_is_broken(tmp_path, cfg, monkeypatch):
    monkeypatch.setitem(cfg.raw["yara"], "ruleset_dir", str(tmp_path))
    (tmp_path / "empty.yar").write_text("// nothing\n")
    assert yara_rules.check_yara_ruleset(cfg).status == Status.BROKEN


# ---------------------------------------------------------------- Sysmon config
NEVER_EXCLUDE = ("wscript", "cscript", "powershell", "pwsh", "mshta", "rundll32", "msiexec", "svchost",
                 "wmiprvse", "cmd.exe", "regsvr32", "explorer")


def _sysmon_tree():
    return ET.parse(paths.SYSMON_DIR / "localrun-sysmon.xml").getroot()


def test_sysmon_config_events_present():
    root = _sysmon_tree()
    tags = {el.tag for el in root.find("EventFiltering").iter()}
    for tag in ("ProcessCreate", "NetworkConnect", "ProcessTerminate", "ImageLoad", "CreateRemoteThread",
                "ProcessAccess", "FileCreate", "RegistryEvent", "FileCreateStreamHash", "PipeEvent", "WmiEvent",
                "DnsQuery", "FileDelete", "ProcessTampering", "FileDeleteDetected"):
        assert tag in tags, tag
    assert root.findtext("ArchiveDirectory")


def test_sysmon_logged_events_are_exclude_mode():
    for el in _sysmon_tree().iter():
        if el.tag in ("ProcessCreate", "NetworkConnect", "ProcessTerminate", "ImageLoad", "CreateRemoteThread",
                      "ProcessAccess", "FileCreate", "RegistryEvent", "FileCreateStreamHash", "PipeEvent",
                      "WmiEvent", "DnsQuery", "FileDelete", "ProcessTampering", "FileDeleteDetected"):
            assert el.get("onmatch") == "exclude", el.tag


def test_sysmon_no_exclusions_for_1_8_25():
    for el in _sysmon_tree().iter():
        if el.tag in ("ProcessCreate", "CreateRemoteThread", "ProcessTampering"):
            assert len(list(el)) == 0, el.tag


def test_sysmon_no_location_exclusions_for_file_events():
    for el in _sysmon_tree().iter():
        if el.tag in ("FileCreate", "FileDelete", "FileDeleteDetected", "FileCreateStreamHash", "RegistryEvent"):
            for cond in el.iter():
                assert cond.tag not in ("TargetFilename", "TargetObject"), (el.tag, cond.tag)


def test_sysmon_exclusions_only_by_full_windows_path():
    for el in _sysmon_tree().iter():
        if el.tag in ("Image", "SourceImage"):
            assert el.get("condition") == "is", el.text
            assert el.text.lower().startswith("c:\\windows\\system32\\"), el.text
            assert not any(n in el.text.lower() for n in NEVER_EXCLUDE), el.text


def test_sysmon_imageload_exclusions_are_signed_system_dlls():
    for il in _sysmon_tree().iter("ImageLoad"):
        for rule in il:
            assert rule.tag == "Rule" and rule.get("groupRelation") == "and"
            fields = {c.tag: c.text for c in rule}
            assert fields["ImageLoaded"].lower() in ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\")
            assert fields["SignatureStatus"] == "Valid"
            assert fields["Signature"].startswith("Microsoft")


def test_sysmon_marker_matches_config(cfg):
    text = (paths.SYSMON_DIR / "localrun-sysmon.xml").read_text(encoding="utf-8")
    assert cfg.get("sysmon", "config_marker") in text


# ---------------------------------------------------------------- tool discovery
class _Cfg:
    def __init__(self, spec, manual=None, local_dir="does-not-exist-local-tools"):
        self._spec, self._manual, self._local = spec, manual, str(local_dir)

    def tool_spec(self, _):
        return self._spec

    def tool_path(self, _):
        return self._manual

    def get(self, key, default=None):
        return self._local if key == "local_tools_dir" else default


def test_find_tool_prefers_first_name_any_depth(tmp_path, monkeypatch):
    (tmp_path / "pe-sieve.exe").write_bytes(b"MZ")
    deep = tmp_path / "sub" / "bin"
    deep.mkdir(parents=True)
    (deep / "pe-sieve64.exe").write_bytes(b"MZ")
    monkeypatch.setenv("LR_TEST_DIR", str(tmp_path))
    spec = {"exe": ["pe-sieve64.exe", "pe-sieve.exe"], "search": ["%LR_TEST_DIR%"]}
    path, how, source = tools.find_tool(_Cfg(spec), "pesieve")
    assert path == str(deep / "pe-sieve64.exe") and "Found in" in how


def test_find_tool_manual_path(tmp_path):
    exe = tmp_path / "capa.exe"
    exe.write_bytes(b"MZ")
    assert tools.find_tool(_Cfg({"exe": ["capa.exe"]}, str(exe)), "capa")[0] == str(exe)
    path, how, _ = tools.find_tool(_Cfg({"exe": ["capa.exe"]}, str(tmp_path / "nope.exe")), "capa")
    assert path is None and "does not exist" in how


def test_find_tool_skips_unset_variables(monkeypatch):
    monkeypatch.delenv("LR_UNSET_VAR", raising=False)
    monkeypatch.setenv("PATH", "")
    path, how, _ = tools.find_tool(_Cfg({"exe": ["zz-none.exe"], "search": ["%LR_UNSET_VAR%\\x"]}), "x")
    assert path is None and "Not found" in how


def _mk(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"MZ")
    return path


def test_local_tools_folder_wins_over_system(tmp_path, monkeypatch):
    local = tmp_path / "localrun_tools"
    system = tmp_path / "system"
    sys_exe = _mk(system / "capa" / "capa.exe")
    loc_exe = _mk(local / "capa" / "capa.exe")
    monkeypatch.setenv("LR_SYS", str(system))
    spec = {"exe": ["capa.exe"], "local": ["capa"], "search": ["%LR_SYS%\\capa".replace("\\", os.sep)]}
    path, how, source = tools.find_tool(_Cfg(spec, local_dir=local), "capa")
    assert path == str(loc_exe) and source == tools.SOURCE_LOCAL and "LocalRun tools folder" in how
    # Remove the local copy: the system one is used.
    loc_exe.unlink()
    path, _, source = tools.find_tool(_Cfg(spec, local_dir=local), "capa")
    assert path == str(sys_exe) and source == tools.SOURCE_SYSTEM


def test_browse_path_still_wins_over_local(tmp_path):
    local = tmp_path / "tools"
    _mk(local / "capa" / "capa.exe")
    chosen = _mk(tmp_path / "elsewhere" / "capa.exe")
    path, _, source = tools.find_tool(_Cfg({"exe": ["capa.exe"], "local": ["capa"]}, str(chosen), local), "capa")
    assert path == str(chosen) and source == tools.SOURCE_BROWSE


def test_local_hint_folder_before_rest_of_tools_folder(tmp_path):
    local = tmp_path / "tools"
    other = _mk(local / "aaa-other" / "Sysmon64.exe")
    hinted = _mk(local / "sysinternals" / "Sysmon64.exe")
    spec = {"exe": ["Sysmon64.exe"], "local": ["sysinternals"]}
    assert tools.find_tool(_Cfg(spec, local_dir=local), "sysmon")[0] == str(hinted)
    hinted.unlink()
    # Not in the hinted folder: found anywhere inside tools\ (up to 3 levels).
    assert tools.find_tool(_Cfg(spec, local_dir=local), "sysmon")[0] == str(other)
    deep = _mk(local / "a" / "b" / "c" / "x" / "Sysmon64.exe")  # 4 levels: too deep
    other.unlink()
    assert tools.find_tool(_Cfg(spec, local_dir=local), "sysmon")[0] != str(deep)


def test_local_prefers_64bit_name(tmp_path):
    local = tmp_path / "tools"
    _mk(local / "pe-sieve" / "pe-sieve.exe")
    p64 = _mk(local / "pe-sieve" / "x64" / "pe-sieve64.exe")
    spec = {"exe": ["pe-sieve64.exe", "pe-sieve.exe"], "local": ["pe-sieve"]}
    assert tools.find_tool(_Cfg(spec, local_dir=local), "pesieve")[0] == str(p64)


def test_tool_id_used_as_hint_when_no_local_entry(tmp_path):
    local = tmp_path / "tools"
    exe = _mk(local / "floss" / "floss.exe")
    assert tools.find_tool(_Cfg({"exe": ["floss.exe"]}, local_dir=local), "floss")[0] == str(exe)


def test_every_exe_tool_has_local_hints(cfg):
    for tid, spec in cfg.tools["tools"].items():
        if spec.get("kind", "exe") == "exe":
            assert spec.get("local"), tid


def test_local_tools_dir_default_is_inside_localrun(cfg):
    assert tools.local_tools_dir(cfg) == paths.APP_DIR / "tools"


def test_find_tool_explicit_file_in_search(tmp_path, monkeypatch):
    exe = tmp_path / "Sysmon64.exe"
    exe.write_bytes(b"MZ")
    monkeypatch.setenv("LR_TEST_DIR", str(tmp_path))
    spec = {"exe": ["Sysmon64.exe"], "search": [os.path.join("%LR_TEST_DIR%", "Sysmon64.exe")]}
    assert tools.find_tool(_Cfg(spec), "sysmon")[0] == str(exe)


# ---------------------------------------------------------------- helpers
def test_decode_output():
    assert proc.decode_output("héllo".encode("utf-16-le")) == "héllo"
    assert proc.decode_output(b"\xff\xfe" + "x".encode("utf-16-le")) == "x"
    assert proc.decode_output(b"plain") == "plain"
    assert proc.decode_output(b"caf\xe9")  # not UTF-8, must not raise


def test_expand_env():
    env = {"RAW_TOOLS_DIR": "C:\\Tools", "Foo": "bar"}
    assert proc.expand_env("%RAW_TOOLS_DIR%\\capa", env) == "C:\\Tools\\capa"
    assert proc.expand_env("%FOO%", env) == "bar"
    assert proc.has_unexpanded(proc.expand_env("%MISSING%\\x", env))


@pytest.mark.parametrize("probe_regex,text,expected", [
    (r"TShark \(Wireshark\) (\d[\w.\-]*)", "TShark (Wireshark) 4.4.2 (v4.4.2-0-g1234).", "4.4.2"),
    (r"(?i)capa\s+v?(\d[\w.\-+]*)", "capa v9.1.0", "9.1.0"),
    (r"(?i)floss\s+v?(\d[\w.\-+]*)", "floss v3.1.1-0-g8e5bbd4", "3.1.1-0-g8e5bbd4"),
    (r"7-Zip\s+(?:\(\w\)\s+)?(\d+\.\d+)", "7-Zip 24.09 (x64) : Copyright (c) 1999-2024", "24.09"),
    (r"PE-sieve v\.?\s*(\d[\d.]*)", "PE-sieve v.0.4.1.1 (x64)", "0.4.1.1"),
])
def test_version_regexes(probe_regex, text, expected):
    assert tools._search(probe_regex, text) == expected


# Real outputs reported from FLARE-VM (Dec 2026).
@pytest.mark.parametrize("tool,output,expected", [
    ("capa", "capa.exe 9.4.0\r\n", "9.4.0"),
    ("capa", "capa v7.4.0\n", "7.4.0"),
    ("floss", "floss.exe v3.1.1-0-g3cd3ee6\r\n", "3.1.1-0-g3cd3ee6"),
    ("floss", "floss v3.1.0\n", "3.1.0"),
])
def test_version_probe_real_outputs(monkeypatch, tool, output, expected):
    monkeypatch.setattr(tools.proc, "run",
                        lambda args, timeout, **kw: proc.ProcResult(list(args), 0, output, ""))
    ctx = tools.ProbeContext(type("C", (), {"timeout": lambda self, n="default": 10})(), None)
    outcome = tools.PROBES[tool](ctx, f"C:\\Tools\\{tool}\\{tool}.exe")
    assert outcome.status == Status.READY and outcome.version == expected


def test_version_probe_falls_back_to_any_version_number(monkeypatch):
    monkeypatch.setattr(tools.proc, "run",
                        lambda args, timeout, **kw: proc.ProcResult(list(args), 0, "SomeNewName 10.2.1\n", ""))
    ctx = tools.ProbeContext(type("C", (), {"timeout": lambda self, n="default": 10})(), None)
    assert tools.PROBES["capa"](ctx, "capa.exe").version == "10.2.1"


@pytest.mark.parametrize("result", [
    proc.ProcResult(["x"], 1, "capa.exe 9.4.0", ""),          # non-zero exit
    proc.ProcResult(["x"], 0, "usage: capa.exe [-h]", ""),    # no version number
    proc.ProcResult(["x"], None, "", "", timed_out=True),     # timeout
    proc.ProcResult(["x"], error="FileNotFoundError"),        # did not start
])
def test_version_probe_still_detects_failures(monkeypatch, result):
    monkeypatch.setattr(tools.proc, "run", lambda args, timeout, **kw: result)
    ctx = tools.ProbeContext(type("C", (), {"timeout": lambda self, n="default": 10})(), None)
    assert tools.PROBES["capa"](ctx, "capa.exe").status == Status.BROKEN


def test_skipped_apps_saved_with_tool_paths(tmp_path):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(paths.CONFIG_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    c = load_config(cfg_file, paths.TOOLS_FILE)
    assert c.skipped_apps == set()
    c.save_tool_path("capa", "C:\\x\\capa.exe")
    c.set_skipped(["office_word", "office_excel"], True)
    again = load_config(cfg_file, paths.TOOLS_FILE)
    assert again.skipped_apps == {"office_word", "office_excel"}
    assert again.tool_path("capa") == "C:\\x\\capa.exe"  # Skip did not lose Browse paths
    again.set_skipped("office_excel", False)
    assert load_config(cfg_file, paths.TOOLS_FILE).skipped_apps == {"office_word"}
    text = cfg_file.read_text(encoding="utf-8")
    assert text.count("LocalRun-managed") == 1 and "# LocalRun settings." in text


def test_old_managed_block_is_upgraded(tmp_path):
    """config.yaml written by the previous build (old marker) must not end up
    with two tool_paths blocks."""
    from localrun.config import OLD_MARKERS

    head = paths.CONFIG_FILE.read_text(encoding="utf-8")
    head = head[:head.index("# ==== LocalRun-managed")]
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(head + OLD_MARKERS[0] + "\ntool_paths:\n  floss: C:\\f\\floss.exe\n", encoding="utf-8")
    c = load_config(cfg_file, paths.TOOLS_FILE)
    assert c.tool_path("floss") == "C:\\f\\floss.exe"
    c.set_skipped("office_word", True)
    text = cfg_file.read_text(encoding="utf-8")
    assert OLD_MARKERS[0] not in text and text.count("tool_paths:") == 1
    again = load_config(cfg_file, paths.TOOLS_FILE)
    assert again.tool_path("floss") == "C:\\f\\floss.exe" and again.skipped_apps == {"office_word"}
