"""Find each required tool and test that it really starts.

Every probe below runs the tool in a way that has no lasting side effect
(no network redirection, no capture left running, nothing installed).
"""

from __future__ import annotations

import glob
import os
import re
import shutil
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from localrun import paths
from localrun.checks.models import CheckResult, Fix, Group, Status
from localrun.util import proc
from localrun.util.fileinfo import get_file_version


@dataclass
class ProbeOutcome:
    status: Status
    version: str = ""
    detail: str = ""
    fix: Fix | None = None
    extra: dict = field(default_factory=dict)


@dataclass
class ProbeContext:
    cfg: object
    tmp: Path

    def timeout(self, name: str = "default") -> int:
        return self.cfg.timeout(name)


# --------------------------------------------------------------------------
# Finding tools
# --------------------------------------------------------------------------


SOURCE_BROWSE = "Browse"
SOURCE_LOCAL = "LocalRun tools folder"
SOURCE_SYSTEM = "System"


def local_tools_dir(cfg) -> Path:
    """The LocalRun tools folder (default: <LocalRun>\\tools)."""
    value = cfg.get("local_tools_dir", default="tools") if hasattr(cfg, "get") else "tools"
    return paths.resolve_app_path(proc.expand_env(str(value or "tools")))


def _find_in_dir(base: str, names: list[str], max_depth: int) -> str | None:
    """Search base and up to max_depth sub-folder levels. Earlier names
    (64-bit builds) win at any depth; shallower hits win for the same name."""
    lower = {n.lower() for n in names}
    if os.path.isfile(base):
        return base if os.path.basename(base).lower() in lower else None
    if not os.path.isdir(base):
        return None
    for name in names:
        for depth in range(max_depth + 1):
            pattern = os.path.join(base, *(["*"] * depth), name)
            for cand in sorted(glob.glob(pattern)):
                if os.path.isfile(cand):
                    return cand
    return None


def find_in_local_tools(cfg, names: list[str], hints: list[str]) -> str | None:
    """Look in <tools>\\<hint> folders first, then anywhere in <tools>."""
    root = local_tools_dir(cfg)
    if not root.is_dir():
        return None
    for hint in hints:
        hit = _find_in_dir(str(root / hint), names, 2)
        if hit:
            return hit
    return _find_in_dir(str(root), names, 3)


def find_tool(cfg, tool_id: str) -> tuple[str | None, str, str]:
    """Return (path, how it was found, source).

    Order: 1. path set with Browse  2. the LocalRun tools folder
           3. the system folders listed in tools.yaml  4. PATH.
    """
    spec = cfg.tool_spec(tool_id)
    names = list(spec.get("exe", []))
    manual = cfg.tool_path(tool_id)
    if manual:
        p = proc.expand_env(manual)
        if os.path.isfile(p):
            return p, "Path set with Browse", SOURCE_BROWSE
        return None, f"The path set with Browse does not exist: {manual}", SOURCE_BROWSE

    local_root = local_tools_dir(cfg)
    hit = find_in_local_tools(cfg, names, list(spec.get("local", [])) or [tool_id])
    if hit:
        return hit, f"Found in the LocalRun tools folder ({local_root})", SOURCE_LOCAL

    searched = [str(local_root)]
    for pattern in spec.get("search", []):
        base = proc.expand_env(pattern)
        if proc.has_unexpanded(base):
            continue
        searched.append(base)
        for match in sorted(glob.glob(base)):
            hit = _find_in_dir(match, names, 2)
            if hit:
                return hit, f"Found in {base}", SOURCE_SYSTEM
    for name in names:
        w = shutil.which(name)
        if w:
            return w, "Found on PATH", SOURCE_SYSTEM
    return None, (f"Not found. Looked for {', '.join(names)} in: " + "; ".join(searched)
                  + "; and on PATH"), ""


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


GENERIC_VERSION = r"(?<![\w.])v?(\d+\.\d+(?:\.\d+)*(?:[\w.\-+]*)?)"


def _search(regex: str | None, text: str) -> str | None:
    if not regex or not text:
        return None
    m = re.search(regex, text)
    return m.group(1) if m else None


def _version(exe: str, text: str = "", regex: str | None = None) -> str:
    return _search(regex, text) or get_file_version(exe) or ""


def service_state(name: str, timeout: int = 30) -> str | None:
    """Return the Windows service state (e.g. RUNNING) or None if missing."""
    res = proc.run(["sc.exe", "query", name], timeout=timeout)
    if not res.started or res.timed_out or res.returncode != 0:
        return None
    m = re.search(r"STATE\s*:\s*\d+\s+(\w+)", res.stdout)
    return m.group(1).upper() if m else None


def _broken(res: proc.ProcResult, what: str, version: str = "") -> ProbeOutcome:
    return ProbeOutcome(Status.BROKEN, version, f"{what}\n{res.describe_failure()}")


def _version_probe(regex: str, args=("--version",)) -> Callable:
    """Probe for tools where printing the version proves they start."""

    def probe(ctx: ProbeContext, exe: str) -> ProbeOutcome:
        res = proc.run([exe, *args], timeout=ctx.timeout())
        # Tool-specific pattern first; then any version number. Output formats
        # change between releases (e.g. "capa 9.4.0" vs "capa.exe 9.4.0").
        version = _search(regex, res.output) or _search(GENERIC_VERSION, res.output)
        if res.started and not res.timed_out and res.returncode == 0 and version:
            return ProbeOutcome(Status.READY, version, f"Started OK: {' '.join(args)} printed version {version}.")
        return _broken(res, "The tool did not start correctly (no version number in its output, "
                            "or a non-zero exit code).", version or "")

    return probe


# --------------------------------------------------------------------------
# Probes for each tool
# --------------------------------------------------------------------------


def probe_sysmon(ctx: ProbeContext, exe: str) -> ProbeOutcome:
    scfg = ctx.cfg.get("sysmon", default={}) or {}
    t = ctx.timeout()
    cfg_file = paths.resolve_app_path(scfg.get("config_file", "sysmon/localrun-sysmon.xml"))
    install_cmd = f'"{exe}" -accepteula -i "{cfg_file}"'
    update_cmd = f'"{exe}" -c "{cfg_file}"'
    fix = Fix("install_sysmon_config", "Install / load the LocalRun Sysmon config",
              f"LocalRun will run:\n  {install_cmd}\n(or, if Sysmon is already installed)\n  {update_cmd}")

    svc = None
    for name in scfg.get("service_names", ["Sysmon64", "Sysmon"]):
        state = service_state(name, t)
        if state:
            svc = (name, state)
            break
    version = get_file_version(exe) or ""
    if not svc:
        return ProbeOutcome(Status.BROKEN, version,
                            f"Sysmon is not installed as a service.\nInstall it with:\n  {install_cmd}", fix)
    if svc[1] != "RUNNING":
        return ProbeOutcome(Status.BROKEN, version,
                            f"Sysmon service '{svc[0]}' is {svc[1]}. Start it: sc.exe start {svc[0]}")
    drv = scfg.get("driver_name", "SysmonDrv")
    drv_state = service_state(drv, t)
    if drv_state != "RUNNING":
        return ProbeOutcome(Status.BROKEN, version, f"Sysmon driver '{drv}' is {drv_state or 'missing'}.", fix)

    res = proc.run([exe, "-c"], timeout=t)
    if not res.started or res.timed_out:
        return _broken(res, "Sysmon did not start.", version)
    version = _search(r"System Monitor v(\d[\d.]*)", res.output) or version
    marker = scfg.get("config_marker", "")
    loaded = (marker and marker in res.output) or str(cfg_file).lower() in res.output.lower()
    if not loaded:
        return ProbeOutcome(Status.BROKEN, version,
                            "Sysmon is running but the LocalRun config is not loaded "
                            f"(marker '{marker}' not found in 'sysmon -c' output).\nLoad it with:\n  {update_cmd}",
                            fix)

    token = f"LocalRun-Sysmon-Probe-{uuid.uuid4().hex}"
    proc.run(["cmd.exe", "/c", "rem", token], timeout=15)
    log = scfg.get("log_name", "Microsoft-Windows-Sysmon/Operational")
    deadline = time.monotonic() + int(scfg.get("test_event_wait_seconds", 15))
    while time.monotonic() < deadline:
        q = proc.run(["wevtutil", "qe", log, "/q:*[System[(EventID=1)]]", "/c:200", "/rd:true", "/f:xml"],
                     timeout=t)
        if token in q.stdout:
            return ProbeOutcome(Status.READY, version,
                                f"Service '{svc[0]}' and driver running, LocalRun config loaded, "
                                "test event received.", extra={"service": svc[0]})
        time.sleep(1)
    return ProbeOutcome(Status.BROKEN, version,
                        f"Sysmon is running with the LocalRun config, but the test process event did not "
                        f"appear in {log} within the wait time.")


def probe_procmon(ctx: ProbeContext, exe: str) -> ProbeOutcome:
    t = ctx.timeout()
    version = get_file_version(exe) or ""
    proc.run([exe, "/AcceptEula", "/Terminate"], timeout=t)  # clear any leftover instance
    pml = ctx.tmp / "procmon_probe.pml"
    bg = proc.Background.start([exe, "/AcceptEula", "/Quiet", "/Minimized", "/BackingFile", str(pml)])
    try:
        idle = proc.run([exe, "/WaitForIdle"], timeout=t)
        if idle.timed_out:
            return _broken(idle, "Procmon did not become ready.", version)
        time.sleep(2)
    finally:
        term = proc.run([exe, "/Terminate"], timeout=t)
        try:
            bg.popen.wait(timeout=15)
        except Exception:
            bg.stop()
    if not term.started or term.timed_out:
        return _broken(term, "Procmon could not be stopped with /Terminate.", version)
    if pml.exists() and pml.stat().st_size > 0:
        return ProbeOutcome(Status.READY, version,
                            f"Started a capture to a temp file and stopped it with /Terminate ({pml.stat().st_size} bytes).")
    return ProbeOutcome(Status.BROKEN, version, "Procmon ran but wrote no capture file.")


def probe_fakenet(ctx: ProbeContext, exe: str) -> ProbeOutcome:
    # Help output only: never start the redirection during checks.
    res = proc.run([exe, "-h"], timeout=ctx.timeout())
    text = res.output
    version = _version(exe, text, r"(?i)version\s*:?\s*v?(\d[\d.]*)")
    if res.started and not res.timed_out and re.search(r"(?i)usage|fakenet", text):
        has_stop = "stop-flag" in text.lower()
        return ProbeOutcome(Status.READY, version,
                            "Help output printed (redirection not started). "
                            f"Stop-flag option {'listed' if has_stop else 'NOT listed'} in --help.",
                            extra={"stop_flag_option": has_stop})
    return _broken(res, "FakeNet-NG did not print its help output.", version)


def probe_tshark(ctx: ProbeContext, exe: str) -> ProbeOutcome:
    return _version_probe(r"TShark \(Wireshark\) (\d[\w.\-]*)")(ctx, exe)


def probe_autorunsc(ctx: ProbeContext, exe: str) -> ProbeOutcome:
    res = proc.run([exe, "-accepteula", "-nobanner", "-a", "b", "-c"], timeout=ctx.timeout("autorunsc"))
    version = get_file_version(exe) or ""
    if res.started and not res.timed_out and re.search(r"(?i)entry location", res.output):
        return ProbeOutcome(Status.READY, version, "Listed boot-execute entries as CSV.")
    return _broken(res, "Autorunsc did not produce its CSV output.", version)


def _memory_scanner_probe(banner_regex: str, name: str) -> Callable:
    def probe(ctx: ProbeContext, exe: str) -> ProbeOutcome:
        helper = proc.Background.start(["ping", "-n", "120", "127.0.0.1"])
        try:
            time.sleep(0.5)
            res = proc.run([exe, "/pid", str(helper.pid), "/ofilter", "2"], timeout=ctx.timeout(),
                           cwd=ctx.tmp)
        finally:
            helper.stop()
        version = _version(exe, res.output, banner_regex)
        if res.started and not res.timed_out and re.search(
                r"(?i)total scanned|summary|finished scan|total suspicious", res.output):
            return ProbeOutcome(Status.READY, version, f"Scanned a harmless test process (ping.exe) with {name}.")
        return _broken(res, f"{name} did not complete a test scan.", version)

    return probe


def probe_yara(ctx: ProbeContext, exe: str) -> ProbeOutcome:
    t = ctx.timeout()
    ver = proc.run([exe, "--version"], timeout=t)
    version = _search(r"(\d+\.\d+\.\d+)", ver.output) or get_file_version(exe) or ""
    rule = ctx.tmp / "probe.yar"
    target = ctx.tmp / "probe.bin"
    rule.write_text('rule localrun_probe { strings: $a = "LOCALRUN_PROBE_STRING" condition: $a }\n')
    target.write_bytes(b"xx LOCALRUN_PROBE_STRING xx")
    res = proc.run([exe, str(rule), str(target)], timeout=t)
    if not (res.started and not res.timed_out and "localrun_probe" in res.output):
        return _broken(res, "The YARA command line tool did not match a test rule.", version)
    try:
        import yara  # type: ignore

        rules = yara.compile(source='rule t { strings: $a = "LOCALRUN" condition: $a }')
        if not rules.match(data=b"LOCALRUN"):
            raise RuntimeError("yara-python did not match the test rule")
        py = f"yara-python {getattr(yara, '__version__', '?')}"
    except Exception as exc:  # noqa: BLE001
        return ProbeOutcome(Status.BROKEN, version,
                            f"yara CLI works, but the yara-python library does not: {exc}\n"
                            "Fix: pip install -r requirements.txt")
    return ProbeOutcome(Status.READY, version, f"CLI matched a test rule; {py} works.")


def probe_die(ctx: ProbeContext, exe: str) -> ProbeOutcome:
    t = ctx.timeout()
    notepad = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
    res = proc.run([exe, notepad], timeout=t)
    ver = proc.run([exe, "--version"], timeout=t)
    version = _version(exe, ver.output, r"(\d+\.\d+(?:\.\d+)?)")
    if res.started and not res.timed_out and re.search(r"(?i)PE64|PE32", res.output):
        return ProbeOutcome(Status.READY, version, "Identified notepad.exe as a PE file.")
    return _broken(res, "Detect It Easy (diec) did not identify a test file.", version)


_TEST_PDF = (b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
             b"2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n"
             b"trailer << /Root 1 0 R >>\n%%EOF\n")


def probe_pdfid(ctx: ProbeContext, exe: str) -> ProbeOutcome:
    pdf = ctx.tmp / "probe.pdf"
    pdf.write_bytes(_TEST_PDF)
    args = [sys.executable, exe, str(pdf)] if exe.lower().endswith(".py") else [exe, str(pdf)]
    res = proc.run(args, timeout=ctx.timeout())
    version = _search(r"PDFiD\s+(\d[\d.]*)", res.output) or ""
    if res.started and not res.timed_out and "PDF Header" in res.output:
        return ProbeOutcome(Status.READY, version, "Scanned a test PDF.")
    return _broken(res, "pdfid did not scan a test PDF.", version)


def probe_7zip(ctx: ProbeContext, exe: str) -> ProbeOutcome:
    t = ctx.timeout()
    src = ctx.tmp / "probe.txt"
    src.write_text("LocalRun 7-Zip probe\n")
    arc = ctx.tmp / "probe.zip"
    add = proc.run([exe, "a", "-tzip", "-mem=AES256", "-pinfected", str(arc), str(src)], timeout=t)
    version = _version(exe, add.output, r"7-Zip\s+(?:\(\w\)\s+)?(\d+\.\d+)")
    if not add.ok:
        return _broken(add, "7-Zip could not create a password-protected test zip.", version)
    test = proc.run([exe, "t", "-pinfected", str(arc)], timeout=t)
    listing = proc.run([exe, "l", "-slt", "-pinfected", str(arc)], timeout=t)
    if test.ok and "Everything is Ok" in test.output and "AES-256" in listing.output:
        return ProbeOutcome(Status.READY, version, "Created and tested an AES-256 zip with password.")
    return _broken(test, "7-Zip could not test the AES-256 zip.", version)


def probe_lecmd(ctx: ProbeContext, exe: str) -> ProbeOutcome:
    t = ctx.timeout()
    lnk = ctx.tmp / "probe.lnk"
    notepad = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
    script = (f"$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{lnk}');"
              f"$s.TargetPath='{notepad}';$s.Save()")
    mk = proc.run_powershell(script, timeout=t)
    if not lnk.exists():
        return _broken(mk, "Could not create a test shortcut for LECmd.")
    res = proc.run([exe, "-f", str(lnk)], timeout=t)
    version = _version(exe, res.output, r"(?i)LECmd version\s*(\d[\d.]*)")
    if res.started and not res.timed_out and re.search(r"(?i)notepad\.exe", res.output):
        return ProbeOutcome(Status.READY, version, "Parsed a test shortcut.")
    return _broken(res, "LECmd did not parse a test shortcut (is the .NET runtime it needs installed?).",
                   version)


PROBES: dict[str, Callable[[ProbeContext, str], ProbeOutcome]] = {
    "sysmon": probe_sysmon,
    "procmon": probe_procmon,
    "fakenet": probe_fakenet,
    "tshark": probe_tshark,
    "autorunsc": probe_autorunsc,
    "pesieve": _memory_scanner_probe(r"PE-sieve v\.?\s*(\d[\d.]*)", "PE-sieve"),
    "hollowshunter": _memory_scanner_probe(r"HollowsHunter v\.?\s*(\d[\d.]*)", "HollowsHunter"),
    "yara": probe_yara,
    "capa": _version_probe(r"(?i)capa(?:\.exe)?\s+v?(\d[\w.\-+]*)"),
    "floss": _version_probe(r"(?i)floss(?:\.exe)?\s+v?(\d[\w.\-+]*)"),
    "die": probe_die,
    "pdfid": probe_pdfid,
    "7zip": probe_7zip,
    "lecmd": probe_lecmd,
}


def format_install(spec: dict) -> str:
    text = spec.get("install", "")
    sysmon_cfg = paths.SYSMON_DIR / "localrun-sysmon.xml"
    return text.replace("{app_dir}", str(paths.APP_DIR)).replace("{sysmon_config}", str(sysmon_cfg))


def group_of(spec: dict) -> Group:
    return Group.STATIC if spec.get("group") == "static" else Group.RUN


def check_tool(ctx: ProbeContext, tool_id: str) -> CheckResult:
    spec = ctx.cfg.tool_spec(tool_id)
    name = spec.get("name", tool_id)
    group = group_of(spec)
    install = format_install(spec)
    path, how, source = find_tool(ctx.cfg, tool_id)
    if not path:
        return CheckResult(tool_id, name, group, Status.MISSING, detail=how, install=install, browsable=True)
    probe = PROBES.get(spec.get("probe", tool_id))
    if probe is None:
        return CheckResult(tool_id, name, group, Status.BROKEN, path=path,
                           detail=f"No probe defined for '{tool_id}'.", install=install, browsable=True)
    try:
        outcome = probe(ctx, path)
    except Exception as exc:  # noqa: BLE001 - a probe must never crash the app
        outcome = ProbeOutcome(Status.BROKEN, detail=f"Internal error while testing: {exc!r}")
    return CheckResult(tool_id, name, group, outcome.status, path=path, version=outcome.version,
                       detail=f"{how}.\n{outcome.detail}", install=install, fix=outcome.fix,
                       browsable=True, extra={**outcome.extra, "source": source})


def check_python_module(cfg, check_id: str) -> CheckResult:
    """Python libraries LocalRun imports (oletools, pefile), installed from
    requirements.txt. tools.yaml lists the modules to import under `modules:`."""
    import importlib

    spec = cfg.tool_spec(check_id)
    name = spec.get("name", check_id)
    install = format_install(spec)
    modules = list(spec.get("modules") or [check_id])
    try:
        loaded = [importlib.import_module(m) for m in modules]
        top = importlib.import_module(modules[0].split(".")[0])
        version = next((str(getattr(m, "__version__", "")) for m in [*loaded, top] if getattr(m, "__version__", "")), "")
        return CheckResult(check_id, name, Group.STATIC, Status.READY,
                           path=os.path.dirname(getattr(top, "__file__", "") or ""), version=version,
                           detail=f"Python library imported ({', '.join(modules)}).", install=install)
    except Exception as exc:  # noqa: BLE001
        return CheckResult(check_id, name, Group.STATIC, Status.MISSING,
                           detail=f"Cannot import {name}: {exc}", install=install)


def check_npcap(cfg, tshark_path: str | None) -> CheckResult:
    spec = cfg.tool_spec("npcap")
    install = format_install(spec)
    name = spec.get("name", "Npcap")
    t = cfg.timeout("default")
    driver = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "npcap.sys")
    version = get_file_version(driver) or ""
    state = service_state(spec.get("service", "npcap"), t)
    if state is None:
        return CheckResult("npcap", name, Group.RUN, Status.MISSING, detail="Npcap service not found.",
                           install=install)
    if state != "RUNNING":
        return CheckResult("npcap", name, Group.RUN, Status.BROKEN, path=driver, version=version,
                           detail=f"Npcap service is {state}. Start it: sc.exe start npcap", install=install)
    if not tshark_path:
        return CheckResult("npcap", name, Group.RUN, Status.BROKEN, path=driver, version=version,
                           detail="Npcap service is running, but it cannot be tested without tshark.",
                           install=install)
    res = proc.run([tshark_path, "-D"], timeout=t)
    if not (res.started and not res.timed_out and res.stdout.strip()):
        return CheckResult("npcap", name, Group.RUN, Status.BROKEN, path=driver, version=version,
                           detail="tshark -D listed no capture adapters.\n" + res.describe_failure(),
                           install=install)
    if not re.search(r"(?i)loopback", res.stdout):
        return CheckResult("npcap", name, Group.RUN, Status.BROKEN, path=driver, version=version,
                           detail="No Npcap loopback adapter. Reinstall Npcap with "
                                  "'Support loopback traffic' selected.\n" + res.stdout.strip(),
                           install=install)
    return CheckResult("npcap", name, Group.RUN, Status.READY, path=driver, version=version,
                       detail="Service running; tshark -D lists adapters including loopback:\n"
                              + res.stdout.strip(), install=install)
