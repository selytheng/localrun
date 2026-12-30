"""Platform checks: Windows, Administrator, VM, FLARE-VM, Defender.

The evaluate_* functions are pure (no Windows calls) so they can be unit
tested anywhere. The collect_* functions talk to Windows.
"""

from __future__ import annotations

import glob
import os
import struct
import sys

from localrun.checks.models import CheckResult, Group, Status
from localrun.util import proc

# --------------------------------------------------------------------------
# Windows / Administrator
# --------------------------------------------------------------------------


def check_windows() -> CheckResult:
    if sys.platform != "win32":
        return CheckResult("windows", "Windows 10/11 x64", Group.PLATFORM, Status.BROKEN,
                           detail=f"Not Windows (platform: {sys.platform}). LocalRun runs only on FLARE-VM.")
    import platform

    build = sys.getwindowsversion().build
    machine = platform.machine().upper()
    py64 = struct.calcsize("P") == 8
    version = f"Windows build {build}, {machine}, Python {platform.python_version()} {'64' if py64 else '32'}-bit"
    problems = []
    if build < 10240:
        problems.append("Windows 10 or 11 is required.")
    if machine not in ("AMD64", "X86_64"):
        problems.append(f"x64 Windows is required (found {machine}).")
    if not py64:
        problems.append("64-bit Python is required (32-bit Python sees redirected System32 paths).")
    if problems:
        return CheckResult("windows", "Windows 10/11 x64", Group.PLATFORM, Status.BROKEN,
                           version=version, detail=" ".join(problems))
    return CheckResult("windows", "Windows 10/11 x64", Group.PLATFORM, Status.READY, version=version,
                       path=sys.executable, detail="Windows x64 with 64-bit Python.")


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(module_args: str = "-m localrun") -> bool:
    """Ask Windows (UAC) to start LocalRun again as Administrator."""
    import ctypes

    from localrun import paths

    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, module_args, str(paths.APP_DIR), 1)
    return rc > 32


def check_admin() -> CheckResult:
    if is_admin():
        return CheckResult("admin", "Running as Administrator", Group.PLATFORM, Status.READY,
                           detail="LocalRun has Administrator rights.")
    return CheckResult("admin", "Running as Administrator", Group.PLATFORM, Status.BROKEN,
                       detail="Start LocalRun with run_localrun.bat or right-click > Run as administrator.")


# --------------------------------------------------------------------------
# Virtual machine
# --------------------------------------------------------------------------


def _conditions(sig: dict) -> list[dict]:
    if "all" in sig:
        return list(sig["all"])
    return [{"field": sig.get("field"), "contains": sig.get("contains")}]


def match_hypervisor(info: dict, signatures: list[dict]) -> tuple[str | None, str]:
    """Return (hypervisor name, evidence) for the first matching signature.

    A signature matches when ALL its conditions match (case-insensitive
    substring of the named WMI field).
    """
    for sig in signatures or []:
        evidence = []
        for cond in _conditions(sig):
            fld, needle = cond.get("field"), cond.get("contains")
            value = str(info.get(fld) or "")
            if not needle or needle.lower() not in value.lower():
                evidence = None
                break
            evidence.append(f"{fld}='{value}'")
        if evidence:
            return sig.get("name", "Unknown hypervisor"), ", ".join(evidence)
    return None, ""


VM_INFO_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
$b = Get-CimInstance -ClassName Win32_BIOS
[pscustomobject]@{
  Manufacturer = [string]$cs.Manufacturer
  Model = [string]$cs.Model
  HypervisorPresent = [bool]$cs.HypervisorPresent
  BIOSManufacturer = [string]$b.Manufacturer
  BIOSVersion = [string]$b.SMBIOSBIOSVersion
  BIOSSerial = [string]$b.SerialNumber
} | ConvertTo-Json -Compress
"""


def check_vm(cfg) -> CheckResult:
    data, res = proc.powershell_json(VM_INFO_SCRIPT, timeout=cfg.timeout("default"))
    if data is None:
        return CheckResult("vm", "Running in a virtual machine", Group.PLATFORM, Status.BROKEN,
                           detail="Could not read WMI system information.\n" + res.describe_failure())
    name, evidence = match_hypervisor(data, cfg.get("vm_signatures", default=[]))
    summary = (f"Manufacturer: {data.get('Manufacturer')}; Model: {data.get('Model')}; "
               f"BIOS: {data.get('BIOSManufacturer')} {data.get('BIOSVersion')}")
    if name:
        return CheckResult("vm", "Running in a virtual machine", Group.PLATFORM, Status.READY,
                           version=name, detail=f"Hypervisor: {name} ({evidence}).\n{summary}",
                           extra={"hypervisor": name, "wmi": data})
    note = ""
    if data.get("HypervisorPresent"):
        note = ("\nWindows reports a hypervisor, but that is also true on physical PCs with "
                "Hyper-V/VBS turned on, so it is not accepted alone. If this really is a VM, add "
                "its Manufacturer/Model to vm_signatures in config.yaml.")
    return CheckResult("vm", "Running in a virtual machine", Group.PLATFORM, Status.BROKEN,
                       detail="No known hypervisor found. LocalRun will not start outside a VM.\n"
                              + summary + note, extra={"wmi": data})


# --------------------------------------------------------------------------
# FLARE-VM
# --------------------------------------------------------------------------


def _machine_env(name: str) -> str | None:
    """Environment variable from this process, or from the machine-wide
    registry if this process started before FLARE-VM set it."""
    value = os.environ.get(name)
    if value:
        return value
    if sys.platform != "win32":
        return None
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment") as k:
            raw, _ = winreg.QueryValueEx(k, name)
            return os.path.expandvars(str(raw))
    except OSError:
        return None


def collect_flarevm_signals(cfg) -> dict[str, tuple[bool, str]]:
    sigcfg = cfg.get("flarevm", "signals", default={}) or {}
    signals: dict[str, tuple[bool, str]] = {}

    for signal_name, env_names in (("common_dir", sigcfg.get("common_dir_env", [])),
                                   ("tools_dir", sigcfg.get("tools_dir_env", []))):
        found, notes = False, []
        for env in env_names:
            value = _machine_env(env)
            if value and os.path.isdir(value):
                found = True
                notes.append(f"%{env}% = {value}")
            elif value:
                notes.append(f"%{env}% = {value} (folder does not exist)")
            else:
                notes.append(f"%{env}% not set")
        signals[signal_name] = (found, "; ".join(notes))

    patterns = sigcfg.get("choco_vm_packages", [])
    pkgs: list[str] = []
    for pattern in patterns:
        expanded = proc.expand_env(pattern)
        if proc.has_unexpanded(expanded):
            continue
        pkgs.extend(p for p in glob.glob(expanded) if os.path.isdir(p))
    pkgs = sorted({os.path.basename(p) for p in pkgs})
    if pkgs:
        shown = ", ".join(pkgs[:8]) + (" ..." if len(pkgs) > 8 else "")
        signals["choco_vm_packages"] = (True, f"{len(pkgs)} Chocolatey *.vm packages ({shown})")
    else:
        signals["choco_vm_packages"] = (False, "No Chocolatey *.vm packages found")
    return signals


def evaluate_flarevm(signals: dict[str, tuple[bool, str]], required: int) -> tuple[bool, str]:
    found = [name for name, (ok, _) in signals.items() if ok]
    lines = [f"[{'found' if ok else 'not found'}] {name}: {note}" for name, (ok, note) in signals.items()]
    verdict = len(found) >= required
    head = f"{len(found)} of {len(signals)} FLARE-VM signals found ({required} required)."
    return verdict, head + "\n" + "\n".join(lines)


def check_flarevm(cfg) -> CheckResult:
    required = int(cfg.get("flarevm", "required_signals", default=2))
    ok, detail = evaluate_flarevm(collect_flarevm_signals(cfg), required)
    return CheckResult("flarevm", "FLARE-VM detected", Group.PLATFORM,
                       Status.READY if ok else Status.BROKEN,
                       detail=detail if ok else detail + "\nLocalRun runs only on FLARE-VM.")


# --------------------------------------------------------------------------
# Microsoft Defender
# --------------------------------------------------------------------------

DEFENDER_SCRIPT = r"""
$s = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
$r = [ordered]@{ ServiceExists = [bool]$s; ServiceStatus = $null; RealTime = $null; Error = $null }
if ($s) { $r.ServiceStatus = [string]$s.Status }
if ($s -and $s.Status -eq 'Running') {
  try { $m = Get-MpComputerStatus -ErrorAction Stop; $r.RealTime = [bool]$m.RealTimeProtectionEnabled }
  catch { $r.Error = $_.Exception.Message }
}
[pscustomobject]$r | ConvertTo-Json -Compress
"""


def evaluate_defender(data: dict | None) -> tuple[Status, str]:
    how = ("Turn it off: Windows Security > Virus & threat protection > Manage settings > "
           "turn off Tamper Protection, then Real-time protection. FLARE-VM normally does this.")
    if data is None:
        return Status.BROKEN, "Could not read the Defender state. " + how
    if not data.get("ServiceExists"):
        return Status.READY, "Defender service (WinDefend) is not present."
    if data.get("ServiceStatus") != "Running":
        return Status.READY, f"Defender service is {data.get('ServiceStatus')}."
    if data.get("Error"):
        return Status.BROKEN, f"Defender service is running but its state could not be read: {data['Error']}. " + how
    if data.get("RealTime") is False:
        return Status.READY, "Defender real-time protection is off."
    return Status.BROKEN, ("Defender real-time protection is ON. It would delete the sample and dropped "
                           "files. " + how)


def check_defender(cfg) -> CheckResult:
    data, _ = proc.powershell_json(DEFENDER_SCRIPT, timeout=cfg.timeout("default"))
    status, detail = evaluate_defender(data)
    return CheckResult("defender", "Defender real-time protection off", Group.SYSTEM, status, detail=detail)


def run_platform_gate(cfg) -> list[CheckResult]:
    """The checks that decide whether LocalRun may start at all."""
    results = [check_windows()]
    if results[0].status != Status.READY:
        return results
    results.append(check_admin())
    results.append(check_vm(cfg))
    results.append(check_flarevm(cfg))
    return results
