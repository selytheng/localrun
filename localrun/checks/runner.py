"""Run every startup check and collect a CheckReport."""

from __future__ import annotations

import logging
import shutil
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from localrun import paths
from localrun.checks import documents, network, platform, system_settings, tools, yara_rules
from localrun.checks.models import CheckReport, CheckResult, Group, Status

log = logging.getLogger(__name__)

ProgressFn = Callable[[int, int, str], None]


def _safe(check_id: str, name: str, group: Group, fn, *args) -> CheckResult | list[CheckResult] | None:
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - a check must never crash the app
        log.exception("check %s failed", check_id)
        return CheckResult(check_id, name, group, Status.BROKEN, detail=f"Internal error while checking: {exc!r}")


def _tool_task(cfg, tool_id: str) -> CheckResult:
    tmp = paths.TMP_DIR / f"probe-{tool_id}-{uuid.uuid4().hex[:8]}"
    tmp.mkdir(parents=True, exist_ok=True)
    try:
        return tools.check_tool(tools.ProbeContext(cfg, tmp), tool_id)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_all_checks(cfg, progress: ProgressFn | None = None, registry=None) -> CheckReport:
    from localrun.util.registry import default_registry

    reg = registry or default_registry()
    tool_ids = [t for t, spec in (cfg.tools.get("tools") or {}).items() if spec.get("kind", "exe") == "exe"]

    tasks: list[tuple[str, str, Group, Callable, tuple]] = [
        ("defender", "Defender real-time protection off", Group.SYSTEM, platform.check_defender, (cfg,)),
        *[(t, spec.get("name", t), Group.STATIC, tools.check_python_module, (cfg, t))
          for t, spec in (cfg.tools.get("tools") or {}).items() if spec.get("kind") == "python"],
        ("yara_rules", "YARA rule set", Group.STATIC, yara_rules.check_yara_ruleset, (cfg,)),
        ("evasion_rules", "LocalRun evasion rules", Group.STATIC, yara_rules.check_evasion_rules, (cfg,)),
        ("sbl", "PowerShell Script Block Logging", Group.RUN, system_settings.check_script_block_logging,
         (cfg, reg)),
        ("sysmon_log", "Sysmon event log size", Group.RUN, system_settings.check_sysmon_log, (cfg,)),
        ("documents", "Document apps", Group.DOCUMENT, documents.check_document_apps, (cfg, reg)),
        ("office_macro_leftover", "Office macro leftover", Group.RUN, documents.check_macro_leftover, (cfg,)),
        ("network", "Network state", Group.NETWORK, network.check_network, (cfg,)),
    ]
    for tid in tool_ids:
        spec = cfg.tool_spec(tid)
        tasks.append((tid, spec.get("name", tid), tools.group_of(spec), _tool_task, (cfg, tid)))

    total = len(tasks) + 5  # + platform checks + npcap
    done = 0
    results: list[CheckResult] = []

    def tick(label: str):
        nonlocal done
        done += 1
        if progress:
            progress(done, total, label)

    for r in platform.run_platform_gate(cfg):
        results.append(r)
        tick(r.name)
    while done < 4:
        tick("Platform")

    with ThreadPoolExecutor(max_workers=int(cfg.get("checks", "parallel_workers", default=4))) as pool:
        futures = [(tid, name, group, pool.submit(_safe, tid, name, group, fn, *args))
                   for tid, name, group, fn, args in tasks]
        for tid, name, group, fut in futures:
            r = fut.result()
            if isinstance(r, list):
                results.extend(r)
            elif r is not None:
                results.append(r)
            tick(name)

    tshark = next((r for r in results if r.id == "tshark"), None)
    tshark_path = tshark.path if tshark and tshark.status == Status.READY else None
    npcap = _safe("npcap", "Npcap", Group.RUN, tools.check_npcap, cfg, tshark_path)
    results.append(npcap)
    tick("Npcap")

    order = list(Group)
    results.sort(key=lambda r: order.index(r.group))
    return CheckReport(results)
