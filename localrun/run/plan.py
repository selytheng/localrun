"""Launch by type (STEP 5): which program LocalRun starts for the sample.

The process LocalRun creates is the ROOT process of the run. Pure Python:
builds the program path and the exact command line, unit tested anywhere.
"""

from __future__ import annotations

import os
import re
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import PureWindowsPath

from localrun.static_scan.filetype import DOCUMENT_KINDS, OFFICE_KINDS, SCAN_ONLY_KINDS  # noqa: F401

PROGRAM_EXTS = ("exe", "com", "scr")
SCRIPT_HOSTS = {"bat": "cmd", "cmd": "cmd", "ps1": "powershell", "vbs": "wscript", "vbe": "wscript",
                "js": "wscript", "jse": "wscript", "wsf": "wscript", "hta": "mshta"}
EXPORT_RE = re.compile(r"^(#\d{1,5}|[^\s,\"'#][^\s,\"']{0,255})$")
PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9.\-]{3,50}$")
APP_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9.]{0,63}$")


class PlanError(Exception):
    pass


@dataclass
class LaunchPlan:
    kind: str
    application: str                 # full path of the program the ROOT runs
    command_line: str                # complete command line (program first)
    cwd: str
    description: str                 # one line for the warning and the log
    confirm: str = ""                # non-empty: the user must confirm this before launch
    doc_app_exe: str = ""            # document programs: must not be running already
    script_file: str = ""            # msix: helper script LocalRun writes before launch
    script_text: str = ""
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if k != "script_text"}


def quote(args: list[str]) -> str:
    """Windows command-line quoting (the rules CreateProcess programs use)."""
    return subprocess.list2cmdline([str(a) for a in args])


def system_programs(system_root: str) -> dict[str, str]:
    sr = system_root.rstrip("\\")
    s32 = f"{sr}\\System32"
    return {
        "cmd": f"{s32}\\cmd.exe",
        "powershell": f"{s32}\\WindowsPowerShell\\v1.0\\powershell.exe",
        "wscript": f"{s32}\\wscript.exe",
        "mshta": f"{s32}\\mshta.exe",
        "msiexec": f"{s32}\\msiexec.exe",
        "rundll32_64": f"{s32}\\rundll32.exe",
        "rundll32_32": f"{sr}\\SysWOW64\\rundll32.exe",
    }


def _ext(path: str) -> str:
    name = PureWindowsPath(path).name
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def script_command(host: str, path: str, progs: dict[str, str], extra_args: str = "") -> tuple[str, str]:
    """(application, command line) to run a script file with its host."""
    tail = f" {extra_args}" if extra_args else ""
    if host == "cmd":
        # /s: cmd removes only the outer quotes, so paths with spaces, & or ( work.
        return progs["cmd"], f'{quote([progs["cmd"]])} /d /s /c ""{path}"{tail}"'
    if host == "powershell":
        return progs["powershell"], quote([progs["powershell"], "-ExecutionPolicy", "Bypass", "-File", path]) + tail
    if host == "mshta":
        return progs["mshta"], quote([progs["mshta"], path]) + tail
    return progs["wscript"], quote([progs["wscript"], path]) + tail


def valid_export(export: str) -> bool:
    return bool(EXPORT_RE.match((export or "").strip()))


def msix_identity(path) -> dict:
    """Name, Publisher and Application Ids from AppxManifest.xml (read with
    zipfile, nothing is installed)."""
    with zipfile.ZipFile(path) as z:
        try:
            info = z.getinfo("AppxManifest.xml")
        except KeyError as exc:
            raise PlanError("AppxManifest.xml not found in the package (msixbundle files are not supported).") \
                from exc
        if info.file_size > 2 * 1024 * 1024:
            raise PlanError("AppxManifest.xml is larger than 2 MB.")
        root = ET.fromstring(z.read(info))
    ident = next((e for e in root.iter() if e.tag.split("}")[-1] == "Identity"), None)
    if ident is None:
        raise PlanError("AppxManifest.xml has no Identity element.")
    apps = [e.get("Id", "") for e in root.iter() if e.tag.split("}")[-1] == "Application"]
    return {"name": ident.get("Name", ""), "publisher": ident.get("Publisher", ""),
            "version": ident.get("Version", ""), "apps": [a for a in apps if a]}


def _ps_quote(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def msix_script(package: str, name: str, app_ids: list[str], out_json: str) -> str:
    """PowerShell run as the ROOT for msix: install the package, record where
    it went, then start the app through shell:AppsFolder."""
    if not PACKAGE_NAME_RE.match(name):
        raise PlanError(f"Unexpected package name in AppxManifest.xml: {name!r}")
    apps = [a for a in app_ids if APP_ID_RE.match(a)]
    if not apps:
        raise PlanError("AppxManifest.xml lists no application LocalRun can start.")
    return "\r\n".join([
        "# Written by LocalRun: install the msix and start its first application.",
        "$ErrorActionPreference = 'Stop'",
        f"$out = {_ps_quote(out_json)}",
        "function Save($o) { $o | ConvertTo-Json -Compress | Set-Content -LiteralPath $out -Encoding UTF8 }",
        "try {",
        f"  Add-AppxPackage -Path {_ps_quote(package)}",
        f"  $p = Get-AppxPackage -Name {_ps_quote(name)} | Select-Object -First 1",
        "  if (-not $p) { throw 'The package was not found after Add-AppxPackage.' }",
        f"  $app = {_ps_quote(apps[0])}",
        "  Save ([pscustomobject]@{ InstallLocation = $p.InstallLocation; "
        "PackageFamilyName = $p.PackageFamilyName; PackageFullName = $p.PackageFullName; AppId = $app })",
        "  Start-Process (\"shell:AppsFolder\\\" + $p.PackageFamilyName + \"!\" + $app)",
        "  Start-Sleep -Seconds 5",
        "} catch {",
        "  Save ([pscustomobject]@{ Error = $_.Exception.Message })",
        "  Write-Host $_.Exception.Message",
        "  Start-Sleep -Seconds 30",
        "  exit 1",
        "}",
        "",
    ])


def build_plan(kind: str, sample: str, *, system_root: str = "C:\\Windows", export: str = "",
               bits: int = 0, lnk: dict | None = None, doc_apps: dict[str, str] | None = None,
               run_dir: str = "", msix: dict | None = None, exists=os.path.exists,
               environ: dict | None = None) -> LaunchPlan:
    """kind is the effective file type. doc_apps maps file type -> program
    path of the app that opens it (from the startup checks)."""
    progs = system_programs(system_root)
    folder = str(PureWindowsPath(sample).parent)
    doc_apps = doc_apps or {}

    if kind == "exe":
        return LaunchPlan(kind, sample, quote([sample]), folder, f"Start the program: {sample}")

    if kind == "dll":
        export = (export or "").strip()
        if not valid_export(export):
            raise PlanError("Choose the export to call (a name from the list, or an ordinal such as #1).")
        if bits not in (32, 64):
            raise PlanError("The DLL's architecture (32 or 64-bit) is unknown, so LocalRun cannot pick rundll32.")
        rd = progs["rundll32_32" if bits == 32 else "rundll32_64"]
        return LaunchPlan(kind, rd, f'{quote([rd])} "{sample}",{export}', folder,
                          f"{bits}-bit DLL: {rd} calls export {export}")

    if kind == "msi":
        app = progs["msiexec"]
        return LaunchPlan(kind, app, quote([app, "/i", sample]), folder, f"Install with msiexec /i: {sample}",
                          notes=["The install itself runs in the Windows Installer service; its custom actions "
                                 "are labeled \"Linked via msi\"."])

    if kind == "msix":
        if not msix or not run_dir:
            raise PlanError("The msix manifest was not read.")
        out_json = f"{run_dir}\\msix_install.json"
        script = f"{run_dir}\\msix_launch.ps1"
        text = msix_script(sample, msix.get("name", ""), msix.get("apps", []), out_json)
        app, cmd = script_command("powershell", script, progs)
        return LaunchPlan(kind, app, cmd, folder,
                          f"Install with Add-AppxPackage, then start shell:AppsFolder\\<family>!{msix['apps'][0]}",
                          script_file=script, script_text=text,
                          notes=["Processes started from the installed package folder are labeled "
                                 "\"Linked via msix\"."])

    if kind in SCAN_ONLY_KINDS:
        raise PlanError(f"LocalRun only scans .{kind} files: Windows does not run them by itself.")

    if kind in SCRIPT_HOSTS:
        app, cmd = script_command(SCRIPT_HOSTS[kind], sample, progs)
        return LaunchPlan(kind, app, cmd, folder, f"Run the script with {PureWindowsPath(app).name}: {sample}")

    if kind in DOCUMENT_KINDS:
        exe = doc_apps.get(kind, "")
        if not exe:
            raise PlanError(f"No program to open .{kind} files was found (see Startup checks).")
        return LaunchPlan(kind, exe, quote([exe, sample]), folder,
                          f"Open with {PureWindowsPath(exe).name}: {sample}", doc_app_exe=exe)

    if kind == "lnk":
        return _lnk_plan(sample, lnk or {}, progs, doc_apps, exists, environ)

    raise PlanError(f"LocalRun cannot launch .{kind} files.")


def _expand(value: str, environ: dict | None) -> str:
    from localrun.util.proc import expand_env
    return expand_env(value or "", environ)


def _lnk_plan(sample: str, lnk: dict, progs: dict, doc_apps: dict, exists, environ) -> LaunchPlan:
    """Spawn the shortcut's target directly (not through ShellExecute), so the
    ROOT is the target program and stays a child of LocalRun."""
    target = _expand(lnk.get("target", ""), environ).strip()
    args = (lnk.get("arguments") or "").strip()
    if not target:
        raise PlanError("The shortcut has no target LocalRun could read.")
    wd = _expand(lnk.get("working_dir", ""), environ).strip()
    folder = str(PureWindowsPath(sample).parent)
    notes = []
    if not wd or not exists(wd):
        if wd:
            notes.append(f"The shortcut's working folder does not exist here ({wd}); using {folder}.")
        wd = folder
    shown = f"{target} {args}".strip()

    if re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", target):
        app, cmd = progs["cmd"], f'{quote([progs["cmd"]])} /d /c start "" {quote([target])}'
        return LaunchPlan("lnk", app, cmd, wd, f"Shortcut to a URL: {target}",
                          confirm=f"The shortcut points to a URL, not a program:\n{target}\n"
                                  "It will be opened with the default program for it (through cmd start; "
                                  "processes started by Windows for it may not be linked to the sample).",
                          notes=notes)
    if not exists(target):
        raise PlanError(f"The shortcut's target does not exist on this machine: {target}")
    ext = _ext(target)
    if ext in PROGRAM_EXTS:
        return LaunchPlan("lnk", target, f"{quote([target])} {args}".rstrip(), wd,
                          f"Shortcut target (started directly): {shown}", notes=notes)
    if ext in SCRIPT_HOSTS:
        app, cmd = script_command(SCRIPT_HOSTS[ext], target, progs, args)
        if ext == "ps1":
            notes.append("Double-clicking a shortcut to a .ps1 normally opens it in Notepad; LocalRun runs it "
                         "with PowerShell.")
        return LaunchPlan("lnk", app, cmd, wd, f"Shortcut target script, run with {PureWindowsPath(app).name}: "
                                               f"{shown}", notes=notes)
    if ext in doc_apps:
        exe = doc_apps[ext]
        return LaunchPlan("lnk", exe, quote([exe, target]), wd, f"Shortcut target document, opened with "
                                                                f"{PureWindowsPath(exe).name}: {target}",
                          confirm=f"The shortcut target is not a program:\n{target}\n"
                                  f"It will be opened with {exe}.",
                          doc_app_exe=exe, notes=notes)
    app, cmd = progs["cmd"], f'{quote([progs["cmd"]])} /d /c start "" {quote([target])} {args}'.rstrip()
    return LaunchPlan("lnk", app, cmd, wd, f"Shortcut target (not a program): {shown}",
                      confirm=f"The shortcut target is not a program:\n{target}\n"
                              "It will be opened with its default program (through cmd start; processes "
                              "started by Windows for it may not be linked to the sample).",
                      notes=notes)
