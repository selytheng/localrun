"""Actions behind the "Fix..." button. Each one runs only after the user
confirms the exact change shown in the Fix explanation."""

from __future__ import annotations

from localrun import paths
from localrun.checks import documents, system_settings, tools
from localrun.checks.models import CheckResult
from localrun.util import proc


def apply_fix(cfg, result: CheckResult, registry=None) -> tuple[bool, str]:
    from localrun.util.registry import default_registry

    if result.fix is None:
        return False, "Nothing to fix."
    action = result.fix.action_id
    t = cfg.timeout("default")

    if action == "enable_sbl":
        reg = registry or default_registry()
        msg = system_settings.enable_script_block_logging(
            reg, result.extra.get("pwsh"), result.extra.get("ps7_log_ok", True), t)
        return True, msg

    if action == "set_sysmon_log_size":
        scfg = cfg.get("sysmon", default={}) or {}
        log = scfg.get("log_name", "Microsoft-Windows-Sysmon/Operational")
        size = int(scfg.get("min_log_size_mb", 1024)) * 1024 * 1024
        res = proc.run(["wevtutil", "sl", log, "/e:true", f"/ms:{size}"], timeout=t)
        return res.ok, ("Sysmon log size set." if res.ok else res.describe_failure())

    if action == "install_sysmon_config":
        exe = result.path
        cfg_file = paths.resolve_app_path((cfg.get("sysmon", default={}) or {}).get(
            "config_file", "sysmon/localrun-sysmon.xml"))
        installed = any(tools.service_state(n, t)
                        for n in cfg.get("sysmon", "service_names", default=["Sysmon64", "Sysmon"]))
        args = [exe, "-c", str(cfg_file)] if installed else [exe, "-accepteula", "-i", str(cfg_file)]
        res = proc.run(args, timeout=cfg.timeout("sysmon_install"))
        return res.ok, ("Sysmon config loaded:\n" + res.output[-1500:] if res.ok else res.describe_failure())

    if action == "restore_office_override":
        reg = registry or default_registry()
        path = documents.macro_backup_path(cfg)
        backup = documents.load_macro_backup(path)
        if backup is None:
            return True, "No backup found; nothing to restore."
        done = documents.restore_macro_backup(backup, reg)
        path.unlink()
        return True, "\n".join(done) or "Backup was empty."

    return False, f"Unknown fix action: {action}"
