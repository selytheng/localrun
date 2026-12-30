"""tshark: capture every Npcap adapter (including the loopback adapter, where
FakeNet-NG's answers travel) to capture.pcapng during the run, then summarize
it (DNS, connections, HTTP requests, TLS server names) after Stop.

The capture is not linked to processes (packets carry no process ID); the
Network tab shows it as "Capture (all processes)". Sysmon events 3 and 22
give the per-process view."""

from __future__ import annotations

import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from localrun.util import proc

FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport",
          "udp.srcport", "udp.dstport", "frame.protocols", "dns.qry.name", "http.host", "http.request.method",
          "http.request.uri", "tls.handshake.extensions_server_name", "dns.flags.response"]
DISPLAY_FILTER = ("(dns and dns.flags.response == 0) or (tcp.flags.syn == 1 and tcp.flags.ack == 0) "
                  "or http.request or tls.handshake.type == 1 or (udp and not dns)")


def parse_interfaces(text: str) -> list[tuple[str, str]]:
    """'tshark -D' lines '1. \\Device\\NPF_{..} (Ethernet0)' -> [(device, description)]."""
    out = []
    for line in (text or "").splitlines():
        m = re.match(r"^\s*\d+\.\s+(\\Device\\NPF_\S+)(?:\s+\((.*)\))?\s*$", line)
        if m:
            out.append((m.group(1), m.group(2) or ""))
    return out


@dataclass
class CaptureSummary:
    dns: list[dict] = field(default_factory=list)
    flows: list[dict] = field(default_factory=list)
    http: list[dict] = field(default_factory=list)
    tls: list[dict] = field(default_factory=list)
    packets_read: int = 0
    error: str = ""

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def app_protocol(protocols: str) -> str:
    """frame.protocols 'eth:ethertype:ip:tcp:http' -> 'HTTP' (the last layer)."""
    parts = [x for x in (protocols or "").split(":") if x and x not in ("data", "eth", "ethertype", "ip", "ipv6",
                                                                       "sll", "null", "loop")]
    return parts[-1].upper() if parts else ""


def parse_fields(text: str) -> CaptureSummary:
    s = CaptureSummary()
    seen_dns, seen_flow, seen_http, seen_tls = set(), set(), set(), set()
    for line in (text or "").splitlines():
        cols = line.split("\t")
        if len(cols) < len(FIELDS):
            cols += [""] * (len(FIELDS) - len(cols))
        r = dict(zip(FIELDS, cols))
        s.packets_read += 1
        src = r["ip.src"] or r["ipv6.src"]
        dst = r["ip.dst"] or r["ipv6.dst"]
        if r["dns.qry.name"] and r["dns.flags.response"] in ("0", "False", ""):
            key = (r["dns.qry.name"].lower(), src)
            if key not in seen_dns:
                seen_dns.add(key)
                s.dns.append({"domain": r["dns.qry.name"], "src": src, "dst": dst})
            continue
        if r["http.request.method"]:
            key = (r["http.host"], r["http.request.uri"], r["http.request.method"])
            if key not in seen_http:
                seen_http.add(key)
                s.http.append({"method": r["http.request.method"], "host": r["http.host"],
                               "uri": r["http.request.uri"], "dst": dst, "port": r["tcp.dstport"]})
        if r["tls.handshake.extensions_server_name"]:
            key = (r["tls.handshake.extensions_server_name"], dst)
            if key not in seen_tls:
                seen_tls.add(key)
                s.tls.append({"server_name": r["tls.handshake.extensions_server_name"], "dst": dst,
                              "port": r["tcp.dstport"]})
        app = app_protocol(r["frame.protocols"])
        proto = "TCP" if r["tcp.dstport"] else "UDP" if r["udp.dstport"] else (app or "?")
        port = r["tcp.dstport"] or r["udp.dstport"]
        if dst and port:
            key = (proto, dst, port)
            if key not in seen_flow:
                seen_flow.add(key)
                s.flows.append({"protocol": proto, "src": src, "dst": dst, "port": port,
                                "app_protocol": app})
    return s


class Tshark:
    def __init__(self, exe: str, run_dir: Path, cfg):
        self.exe = exe
        self.pcap = Path(run_dir) / "capture.pcapng"
        self.cfg = cfg
        self.popen: subprocess.Popen | None = None
        self.interfaces: list[tuple[str, str]] = []

    def start(self, log) -> None:
        res = proc.run([self.exe, "-D"], timeout=self.cfg.timeout("default"))
        self.interfaces = parse_interfaces(res.output)
        if not self.interfaces:
            raise RuntimeError("tshark -D lists no Npcap adapters: " + res.describe_failure()[:300])
        args = [self.exe, "-q", "-n"]
        for dev, _desc in self.interfaces:
            args += ["-i", dev]
        args += ["-w", str(self.pcap)]
        kwargs = {"creationflags": proc.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
        self.popen = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, **kwargs)
        proc.notify_started(self.popen.pid, "tshark")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.popen.poll() is not None:
                raise RuntimeError(f"tshark exited during start-up (exit code {self.popen.returncode}).")
            if self.pcap.exists():
                log(f"tshark capturing {len(self.interfaces)} adapter(s) to {self.pcap}: "
                    + ", ".join(d or dev for dev, d in self.interfaces))
                return
            time.sleep(0.5)
        raise RuntimeError(f"tshark did not create {self.pcap} within 30 s.")

    def alive(self) -> bool:
        return self.popen is not None and self.popen.poll() is None

    def stop(self, log) -> None:
        if self.popen is None:
            return
        if self.alive():
            time.sleep(1)            # let the last packets reach the file
            proc.kill_tree(self.popen.pid)
            try:
                self.popen.wait(timeout=15)
            except subprocess.TimeoutExpired:
                pass
        size = self.pcap.stat().st_size if self.pcap.exists() else 0
        log(f"tshark stopped; capture {self.pcap} ({size:,} bytes).")

    def summarize(self) -> CaptureSummary:
        if not self.pcap.exists():
            return CaptureSummary(error="No capture file.")
        args = [self.exe, "-r", str(self.pcap), "-n", "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f",
                "-Y", DISPLAY_FILTER]
        for f in FIELDS:
            args += ["-e", f]
        res = proc.run(args, timeout=self.cfg.timeout("tshark_read"))
        s = parse_fields(res.stdout)
        if res.timed_out or (res.returncode not in (0, None) and not res.stdout):
            s.error = "Reading the capture failed: " + res.describe_failure()[:300]
        return s
