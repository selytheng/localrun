"""Read FakeNet-NG's log: DNS requests (with the requesting process when
FakeNet-NG logs it) and HTTP requests. Everything here is simulated
traffic: FakeNet-NG answered it inside the VM."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

DNS_RE = re.compile(r"Received (\w+) request for domain '([^']+)'(?:\s+from\s+(.+?)\s+\((\d+)\))?")
HTTP_RE = re.compile(r"\[\s*([^\]]+?)\s*\]\s+(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT)\s+(\S+)\s+HTTP/\d")
HOST_RE = re.compile(r"\[\s*([^\]]+?)\s*\]\s+Host:\s*(\S+)", re.I)
UA_RE = re.compile(r"\[\s*([^\]]+?)\s*\]\s+User-Agent:\s*(.+)$", re.I)


@dataclass
class FakeNetLog:
    dns: list[dict] = field(default_factory=list)
    http: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def parse(text: str) -> FakeNetLog:
    out = FakeNetLog()
    open_req: dict[str, dict] = {}
    seen_dns = set()
    for line in (text or "").splitlines():
        m = DNS_RE.search(line)
        if m:
            key = (m.group(2).lower(), m.group(1), m.group(4))
            if key not in seen_dns:
                seen_dns.add(key)
                out.dns.append({"type": m.group(1), "domain": m.group(2), "process": m.group(3) or "",
                                "pid": int(m.group(4)) if m.group(4) else 0})
            continue
        m = HTTP_RE.search(line)
        if m:
            req = {"listener": m.group(1), "method": m.group(2), "uri": m.group(3), "host": "", "user_agent": ""}
            out.http.append(req)
            open_req[m.group(1)] = req
            continue
        m = HOST_RE.search(line)
        if m and m.group(1) in open_req and not open_req[m.group(1)]["host"]:
            open_req[m.group(1)]["host"] = m.group(2)
            continue
        m = UA_RE.search(line)
        if m and m.group(1) in open_req and not open_req[m.group(1)]["user_agent"]:
            open_req[m.group(1)]["user_agent"] = m.group(2).strip()
    return out


def url_of(req: dict) -> str:
    uri = req.get("uri", "")
    if uri.startswith("http://") or uri.startswith("https://"):
        return uri
    host = req.get("host") or "?"
    return f"http://{host}{uri if uri.startswith('/') else '/' + uri}"
