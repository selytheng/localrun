"""FakeNet-NG for the "Simulated" network mode.

Started before the sample, with --stop-flag (stop flag file), --log-file
and --no-pause (no "press Enter" pause at exit); only the options its -h
output lists are used. FakeNet-NG checks once a second for the
stop-flag file; when it appears it stops its listeners and diverter, restores
the DNS settings it changed, deletes the flag file and exits. FakeNet-NG logs
no "started" line, so LocalRun waits until its listeners are listening.

LocalRun saves the DNS servers, the Dnscache service state and the default
gateways before starting FakeNet-NG, and compares them after it stopped.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from localrun.util import proc

SNAPSHOT_SCRIPT = r"""
$dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Select-Object InterfaceAlias, @{n='Servers';e={($_.ServerAddresses -join ',')}})
$svc = Get-Service Dnscache -ErrorAction SilentlyContinue
$gw = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
  Select-Object InterfaceAlias, NextHop)
[pscustomobject]@{ Dns = $dns; Dnscache = $(if ($svc) { $svc.Status.ToString() } else { '' }); Gateways = $gw } |
  ConvertTo-Json -Compress -Depth 4
"""

LISTEN_SCRIPT = r"""
$root = {pid}
$names = @({names})
$all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object ProcessId, ParentProcessId, Name)
$tree = New-Object 'System.Collections.Generic.HashSet[int]'
[void]$tree.Add($root)
foreach ($p in $all) {{ if ($names -contains ([IO.Path]::GetFileNameWithoutExtension([string]$p.Name)).ToLower()) {{ [void]$tree.Add([int]$p.ProcessId) }} }}
do {{
  $added = $false
  foreach ($p in $all) {{
    if ($tree.Contains([int]$p.ParentProcessId) -and -not $tree.Contains([int]$p.ProcessId)) {{
      [void]$tree.Add([int]$p.ProcessId); $added = $true }}
  }}
}} while ($added)
$pids = @($tree)
$tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object {{ $pids -contains $_.OwningProcess }} |
  ForEach-Object {{ $_.LocalPort }})
$udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object {{ $pids -contains $_.OwningProcess }} |
  ForEach-Object {{ $_.LocalPort }})
[pscustomobject]@{{ Pids = $pids; Tcp = $tcp; Udp = $udp }} | ConvertTo-Json -Compress -Depth 3
"""


@dataclass
class NetSnapshot:
    dns: dict[str, str] = field(default_factory=dict)       # interface -> "1.1.1.1,8.8.8.8"
    dnscache: str = ""
    gateways: list[str] = field(default_factory=list)      # "Ethernet0 via 192.168.1.1"
    error: str = ""

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def parse_snapshot(data: dict | None) -> NetSnapshot:
    if not data:
        return NetSnapshot(error="Could not read the network settings.")
    dns = {str(d.get("InterfaceAlias")): str(d.get("Servers") or "") for d in proc.as_list(data.get("Dns"))}
    gws = sorted(f"{g.get('InterfaceAlias')} via {g.get('NextHop')}" for g in proc.as_list(data.get("Gateways")))
    return NetSnapshot(dns=dns, dnscache=str(data.get("Dnscache") or ""), gateways=gws)


def take_snapshot(timeout: float) -> NetSnapshot:
    data, res = proc.powershell_json(SNAPSHOT_SCRIPT, timeout=timeout)
    snap = parse_snapshot(data)
    if data is None:
        snap.error = "Could not read the network settings: " + res.describe_failure()[:300]
    return snap


def compare_snapshots(before: NetSnapshot, after: NetSnapshot) -> list[str]:
    """Differences that mean FakeNet-NG did not restore the settings."""
    if before.error or after.error:
        return [f"Network settings could not be compared: {before.error or after.error}"]
    out = []
    for alias, servers in sorted(before.dns.items()):
        now = after.dns.get(alias)
        if now is not None and now != servers:
            fix = (f'netsh interface ip set dns "{alias}" dhcp' if not servers else
                   f'netsh interface ip set dns "{alias}" static {servers.split(",")[0]}')
            out.append(f"DNS servers of '{alias}' were '{servers or '(automatic)'}' and are now "
                       f"'{now or '(automatic)'}'. Fix: {fix}")
    if before.dnscache and after.dnscache and before.dnscache != after.dnscache:
        out.append(f"The DNS Client service (Dnscache) was {before.dnscache} and is now {after.dnscache}. "
                   "Fix: restart the VM, or sc.exe start Dnscache")
    if before.gateways != after.gateways:
        out.append(f"Default gateways changed: before {before.gateways or 'none'}, now {after.gateways or 'none'}.")
    return out


def parse_listening(data: dict | None) -> tuple[list[int], set[int], set[int]]:
    if not data:
        return [], set(), set()
    return ([int(x) for x in proc.as_list(data.get("Pids"))],
            {int(x) for x in proc.as_list(data.get("Tcp"))}, {int(x) for x in proc.as_list(data.get("Udp"))})


def ready(tcp: set[int], udp: set[int], want_tcp: list[int], want_udp: list[int]) -> bool:
    return all(p in tcp for p in want_tcp) and all(p in udp for p in want_udp)


BANNER_RE = re.compile(r"^[\s_|\\/()'`.,<>-]*$|Developed by FLARE|Copyright \(C\)|^\s*Version \d")
ERROR_RE = re.compile(r"(?i)error|exception|traceback|usage:|denied|failed|not found|invalid|no such option|"
                      r"cannot|could not|unable")


def detect_options(help_text: str) -> dict[str, str]:
    """FakeNet-NG options this build supports, from its -h output (long forms)."""
    t = help_text or ""
    out = {}
    for key, long in (("stop_flag", "--stop-flag"), ("log_file", "--log-file"), ("no_pause", "--no-pause"),
                      ("config", "--config-file")):
        if long in t:
            out[key] = long
    return out


def interesting_output(text: str, max_lines: int = 15) -> str:
    """Error lines first (FakeNet prints errors unbuffered, so they can come
    BEFORE its banner), then the last lines that are not banner art."""
    lines = [ln.rstrip() for ln in (text or "").splitlines() if ln.strip()]
    errors = [ln for ln in lines if ERROR_RE.search(ln) and not BANNER_RE.search(ln)]
    plain = [ln for ln in lines if not BANNER_RE.search(ln)]
    out = errors[:max_lines]
    for ln in plain[-5:]:
        if ln not in out:
            out.append(ln)
    return "\n".join(out) or "(no output)"


class FakeNet:
    def __init__(self, exe: str, out_dir: Path, cfg):
        self.exe = exe
        self.dir = Path(out_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.cfg = cfg
        fc = cfg.get("fakenet", default={}) or {}
        self.config_file = str(fc.get("config_file") or "")
        self.start_timeout = float(fc.get("start_timeout_seconds", 90))
        self.stop_wait = float(fc.get("stop_wait_seconds", 30))
        self.want_tcp = [int(x) for x in fc.get("ready_tcp_ports", [80])]
        self.want_udp = [int(x) for x in fc.get("ready_udp_ports", [53])]
        self.process_names = sorted({str(x).lower() for x in fc.get("process_names", ["fakenet"])}
                                    | {Path(exe).stem.lower()})
        self.log_file = self.dir / "fakenet.log"
        self.console_file = self.dir / "fakenet_console.txt"
        self.flag = self.dir / "fakenet.stop"
        self.popen: subprocess.Popen | None = None
        self.pids: list[int] = []
        self.forced = False
        self._console = None
        self.options: dict[str, str] = {"stop_flag": "--stop-flag", "log_file": "--log-file",
                                        "no_pause": "--no-pause", "config": "--config-file"}

    def args(self) -> list[str]:
        o = self.options
        a = [self.exe]
        if self.config_file and "config" in o:
            a += [o["config"], self.config_file]
        if "stop_flag" in o:
            a += [o["stop_flag"], str(self.flag)]
        if "log_file" in o:
            a += [o["log_file"], str(self.log_file)]
        if "no_pause" in o:
            a.append(o["no_pause"])
        return a

    def read_help(self, log) -> None:
        res = proc.run([self.exe, "-h"], timeout=60)
        found = detect_options(res.output)
        if not found and "usage" not in res.output.lower():
            log("FakeNet-NG -h printed no option list; using the FakeNet-NG 3.x options. "
                + interesting_output(res.output, 5).replace("\n", " | "))
            return
        self.options = found
        missing = [k for k in ("stop_flag", "log_file", "no_pause") if k not in self.options]
        log(f"FakeNet-NG options found in its -h output: {', '.join(self.options.values()) or 'none'}"
            + (f" (missing: {', '.join(missing)})" if missing else ""))
        if "stop_flag" not in self.options:
            log("WARNING: this FakeNet-NG has no --stop-flag option: Stop will have to force-close it, then LocalRun "
                "checks the DNS and network settings.")

    def start(self, log) -> None:
        """Start FakeNet-NG and wait until its listeners listen."""
        self.read_help(log)
        if self.flag.exists():
            self.flag.unlink()
        self._console = open(self.console_file, "wb")
        kwargs = {"creationflags": proc.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
        env = dict(os.environ, PYTHONUNBUFFERED="1")
        self.popen = subprocess.Popen(self.args(), stdin=subprocess.DEVNULL, stdout=self._console,
                                      stderr=subprocess.STDOUT, cwd=str(self.dir), env=env, **kwargs)
        proc.notify_started(self.popen.pid, "FakeNet-NG")
        log(f"FakeNet-NG started (PID {self.popen.pid}): {' '.join(self.args())}")
        script = LISTEN_SCRIPT.format(pid=int(self.popen.pid),
                                      names=",".join(f"'{n}'" for n in self.process_names))
        deadline = time.monotonic() + self.start_timeout
        next_note = time.monotonic() + 10
        tcp: set[int] = set()
        udp: set[int] = set()
        while time.monotonic() < deadline:
            if self.popen.poll() is not None:
                raise RuntimeError(f"FakeNet-NG exited during start-up (exit code {self.popen.returncode}). "
                                   f"Its output:\n{self.output_summary()}")
            data, _res = proc.powershell_json(script, timeout=30)
            self.pids, tcp, udp = parse_listening(data)
            if ready(tcp, udp, self.want_tcp, self.want_udp):
                log(f"FakeNet-NG is listening (TCP {sorted(tcp)[:12]}, UDP {sorted(udp)[:12]}).")
                return
            if time.monotonic() >= next_note:
                next_note = time.monotonic() + 10
                log(f"Waiting for FakeNet-NG to listen on TCP {self.want_tcp} / UDP {self.want_udp}: now TCP "
                    f"{sorted(tcp)[:12]}, UDP {sorted(udp)[:12]} (processes {self.pids[:6]}).")
            time.sleep(2)
        raise RuntimeError(f"FakeNet-NG did not start listening on TCP {self.want_tcp} / UDP {self.want_udp} "
                           f"within {self.start_timeout:.0f} s (listening now: TCP {sorted(tcp)}, UDP "
                           f"{sorted(udp)}). Its output:\n{self.output_summary()}")

    def full_output(self) -> str:
        texts = []
        for f in (self.console_file, self.log_file):
            try:
                texts.append(proc.decode_output(f.read_bytes()[-200000:]))
            except OSError:
                continue
        return "\n".join(t for t in texts if t)

    def output_summary(self) -> str:
        return interesting_output(self.full_output())

    def alive(self) -> bool:
        return self.popen is not None and self.popen.poll() is None

    def tail(self, lines: int = 8) -> str:
        return interesting_output(self.full_output(), max_lines=lines)

    def stop(self, log) -> None:
        """Create the stop flag, wait, force-close only if needed."""
        if self.popen is None:
            return
        if self.alive():
            wait = self.stop_wait if "stop_flag" in self.options else 0.5
            self.flag.write_text("stop", encoding="ascii")
            log(f"FakeNet-NG: stop flag created ({self.flag}); waiting up to {wait:.0f} s.")
            try:
                self.popen.wait(timeout=wait)
                log(f"FakeNet-NG stopped by itself (exit code {self.popen.returncode}).")
            except subprocess.TimeoutExpired:
                self.forced = True
                log("FakeNet-NG did not stop in time: force-closing it.")
                proc.kill_tree(self.popen.pid)
                try:
                    self.popen.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    pass
        if self._console:
            self._console.close()
            self._console = None
