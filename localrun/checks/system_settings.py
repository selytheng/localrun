"""PowerShell Script Block Logging and the Sysmon event log size."""

from __future__ import annotations

import os
import shutil

from localrun.checks.models import CheckResult, Fix, Group, Status
from localrun.util import proc
from localrun.util.registry import REG_DWORD

PS5_KEY = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
PS7_KEY = r"SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging"
SBL_VALUE = "EnableScriptBlockLogging"
PS7_LOG = "PowerShellCore/Operational"


def find_pwsh() -> str | None:
    w = shutil.which("pwsh.exe") or shutil.which("pwsh")
    if w:
        return w
    cand = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "PowerShell", "7", "pwsh.exe")
    return cand if os.path.isfile(cand) else None


def _is_on(reg, key: str) -> bool:
    exists, _, value = reg.get("HKLM", key, SBL_VALUE)
    return bool(exists and value == 1)


def evaluate_sbl(ps5_on: bool, pwsh: str | None, ps7_on: bool, ps7_log_ok: bool) -> tuple[Status, str]:
    lines = [f"Windows PowerShell 5.1: {'ON' if ps5_on else 'OFF'} (HKLM\\{PS5_KEY})"]
    ok = ps5_on
    if pwsh:
        lines.append(f"PowerShell 7 ({pwsh}): {'ON' if ps7_on else 'OFF'} (HKLM\\{PS7_KEY})")
        ok = ok and ps7_on
        if not ps7_log_ok:
            lines.append(f"PowerShell 7 event log '{PS7_LOG}' is not registered "
                         "(run RegisterManifest.ps1 in the PowerShell 7 folder).")
            ok = False
    else:
        lines.append("PowerShell 7: not installed (only 5.1 is checked).")
    return (Status.READY if ok else Status.BROKEN), "\n".join(lines)


def check_script_block_logging(cfg, reg) -> CheckResult:
    pwsh = find_pwsh()
    ps5 = _is_on(reg, PS5_KEY)
    ps7 = _is_on(reg, PS7_KEY) if pwsh else False
    log_ok = True
    if pwsh:
        log_ok = proc.run(["wevtutil", "gl", PS7_LOG], timeout=cfg.timeout("default")).ok
    status, detail = evaluate_sbl(ps5, pwsh, ps7, log_ok)
    fix = None
    if status != Status.READY:
        steps = [f"Set HKLM\\{PS5_KEY}\\{SBL_VALUE} = 1 (DWORD)"]
        if pwsh:
            steps.append(f"Set HKLM\\{PS7_KEY}\\{SBL_VALUE} = 1 (DWORD)")
            if not log_ok:
                steps.append("Run RegisterManifest.ps1 from the PowerShell 7 folder")
        fix = Fix("enable_sbl", "Enable Script Block Logging", "LocalRun will:\n- " + "\n- ".join(steps))
    return CheckResult("sbl", "PowerShell Script Block Logging", Group.RUN, status, detail=detail, fix=fix,
                       extra={"pwsh": pwsh, "ps7_log_ok": log_ok})


def enable_script_block_logging(reg, pwsh: str | None, ps7_log_ok: bool, timeout: int) -> str:
    reg.set("HKLM", PS5_KEY, SBL_VALUE, REG_DWORD, 1)
    done = ["Enabled for Windows PowerShell 5.1."]
    if pwsh:
        reg.set("HKLM", PS7_KEY, SBL_VALUE, REG_DWORD, 1)
        done.append("Enabled for PowerShell 7.")
        if not ps7_log_ok:
            manifest = os.path.join(os.path.dirname(pwsh), "RegisterManifest.ps1")
            res = proc.run([proc.powershell_exe(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", manifest],
                           timeout=timeout)
            done.append("Registered the PowerShell 7 event log." if res.ok
                        else "Could not register the PowerShell 7 event log:\n" + res.describe_failure())
    return "\n".join(done)


# --------------------------------------------------------------------------
# Sysmon event log size
# --------------------------------------------------------------------------


def parse_wevtutil_gl(text: str) -> dict[str, str]:
    info: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.strip().partition(":")
        if key and value.strip():
            info.setdefault(key.strip(), value.strip())
    return info


def evaluate_sysmon_log(info: dict[str, str], min_bytes: int) -> tuple[Status, str]:
    try:
        size = int(info.get("maxSize", "0"))
    except ValueError:
        size = 0
    enabled = info.get("enabled", "").lower() == "true"
    mb = size // (1024 * 1024)
    want = min_bytes // (1024 * 1024)
    if not enabled:
        return Status.BROKEN, "The Sysmon event log is disabled."
    if size < min_bytes:
        return Status.BROKEN, f"Maximum size is {mb} MB; at least {want} MB is required so events are not lost."
    return Status.READY, f"Maximum size {mb} MB (minimum {want} MB). Retention: {info.get('retention', '?')}."


def check_sysmon_log(cfg) -> CheckResult:
    scfg = cfg.get("sysmon", default={}) or {}
    log = scfg.get("log_name", "Microsoft-Windows-Sysmon/Operational")
    min_bytes = int(scfg.get("min_log_size_mb", 1024)) * 1024 * 1024
    name = "Sysmon event log size"
    res = proc.run(["wevtutil", "gl", log], timeout=cfg.timeout("default"))
    if not res.ok:
        return CheckResult("sysmon_log", name, Group.RUN, Status.MISSING,
                           detail=f"The log '{log}' does not exist yet. Install Sysmon first.\n"
                                  + res.describe_failure())
    info = parse_wevtutil_gl(res.stdout)
    status, detail = evaluate_sysmon_log(info, min_bytes)
    fix = None
    if status != Status.READY:
        fix = Fix("set_sysmon_log_size", f"Set the Sysmon log size to {min_bytes // (1024 * 1024)} MB",
                  f"LocalRun will run:\n  wevtutil sl {log} /e:true /ms:{min_bytes}")
    return CheckResult("sysmon_log", name, Group.RUN, status, path=log,
                       version=f"{int(info.get('maxSize', '0') or 0) // (1024 * 1024)} MB",
                       detail=detail, fix=fix)
