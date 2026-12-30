"""Network state: Isolated / Simulated (FakeNet-NG) / Real internet.
No test traffic is ever sent to the internet."""

from __future__ import annotations

from localrun.checks.models import CheckResult, Group, Status
from localrun.util import proc

NETWORK_SCRIPT = r"""
$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue |
  Select-Object InterfaceAlias, NextHop, DestinationPrefix)
$up = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' |
  Select-Object Name, InterfaceDescription)
$fk = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like 'fakenet*' } |
  Select-Object Id, ProcessName)
[pscustomobject]@{ Routes = $routes; Adapters = $up; FakeNet = $fk } | ConvertTo-Json -Compress -Depth 4
"""

ISOLATED, SIMULATED, REAL = "Isolated", "Simulated", "Real internet"


def evaluate_network(data: dict) -> tuple[str, str]:
    routes = proc.as_list(data.get("Routes"))
    adapters = proc.as_list(data.get("Adapters"))
    fakenet = proc.as_list(data.get("FakeNet"))
    gateways = [r for r in routes if str(r.get("NextHop") or "") not in ("", "0.0.0.0", "::")]

    if fakenet:
        pids = ", ".join(str(p.get("Id")) for p in fakenet)
        return SIMULATED, (f"FakeNet-NG is running (PID {pids}). Close it before Run now: LocalRun starts and "
                           "stops its own FakeNet-NG for each Simulated run.")
    if gateways:
        gw = "; ".join(f"{r.get('InterfaceAlias')} via {r.get('NextHop')}" for r in gateways)
        return REAL, (f"Default gateway present: {gw}. The sample could reach the internet. "
                      "(Detected from the routing table; no test traffic was sent.)")
    detail = "No adapter has a default gateway."
    if adapters:
        names = ", ".join(f"{a.get('Name')} ({a.get('InterfaceDescription')})" for a in adapters)
        detail += (f"\nAdapters still up: {names}. A host-only adapter has no gateway but can still reach "
                   "the host machine.")
    return ISOLATED, detail


def check_network(cfg) -> CheckResult:
    data, res = proc.powershell_json(NETWORK_SCRIPT, timeout=cfg.timeout("default"))
    if data is None:
        return CheckResult("network", "Network state", Group.NETWORK, Status.INFO, version="Unknown",
                           detail="Could not read the network state.\n" + res.describe_failure(),
                           extra={"state": "Unknown"})
    state, detail = evaluate_network(data)
    return CheckResult("network", "Network state", Group.NETWORK, Status.INFO, version=state, detail=detail,
                       extra={"state": state})
