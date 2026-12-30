"""Entropy, string extraction, URL and IP extraction. Pure Python."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable


def _entropy_from_counts(counts, n: int) -> float:
    if not n:
        return 0.0
    return max(0.0, -sum(c / n * math.log2(c / n) for c in counts if c))


def shannon_entropy(data: bytes) -> float:
    return _entropy_from_counts(Counter(data).values(), len(data))


def file_entropy(path, chunk: int = 8 * 1024 * 1024) -> float:
    counts: Counter = Counter()
    n = 0
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            n += len(block)
            counts.update(block)
    return _entropy_from_counts(counts.values(), n)


@dataclass
class FoundString:
    offset: int
    text: str
    encoding: str  # ascii / utf-16le


_ASCII_RE = re.compile(rb"[\x20-\x7e\t]{%d,}")
_WIDE_RE = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}")


def extract_strings(data: bytes, min_len: int = 6, limit: int = 300000) -> list[FoundString]:
    """ASCII and UTF-16LE strings with their file offsets."""
    out: list[FoundString] = []
    for m in re.finditer(_ASCII_RE.pattern % min_len, data):
        out.append(FoundString(m.start(), m.group().decode("ascii"), "ascii"))
        if len(out) >= limit:
            return out
    for m in re.finditer(_WIDE_RE.pattern % min_len, data):
        out.append(FoundString(m.start(), m.group().decode("utf-16le"), "utf-16le"))
        if len(out) >= limit:
            break
    out.sort(key=lambda s: s.offset)
    return out


# --------------------------------------------------------------------------
# URLs
# --------------------------------------------------------------------------

URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>()\[\]{}\\^`|]{3,2048}")
_TRAILING = ".,;:!?)]}'\""
_HOST_RE = re.compile(r"(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def url_host(url: str) -> str:
    rest = url.split("://", 1)[1]
    host = re.split(r"[/?#]", rest, 1)[0]
    host = host.rsplit("@", 1)[-1]
    if host.startswith("["):
        return host.split("]")[0] + "]"
    return host.split(":")[0].lower()


def valid_host(host: str) -> bool:
    if _HOST_RE.match(host):
        return True
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


# XML namespace / schema identifiers: they look like URLs but are never contacted.
IGNORED_URL_HOSTS = {"schemas.openxmlformats.org", "schemas.microsoft.com", "www.w3.org", "w3.org", "purl.org",
                     "ns.adobe.com", "schemas.xmlsoap.org", "www.openxmlformats.org", "schemas.android.com"}


def extract_urls(text: str) -> list[str]:
    urls = []
    for m in URL_RE.finditer(text or ""):
        url = m.group().rstrip(_TRAILING)
        host = url_host(url)
        if valid_host(host) and host not in IGNORED_URL_HOSTS:
            urls.append(url)
    return urls


# --------------------------------------------------------------------------
# IPv4 addresses (skip version-number look-alikes)
# --------------------------------------------------------------------------

IP_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.]|\.\d)")
_VERSION_CONTEXT = re.compile(
    r"(?i)(?:\b(?:file|product|assembly|os|image|linker|subsystem)?\s*version|\bver|\bbuild|\brelease|\brev|\bv)"
    r"[\s:=\"'(\[]*$")
_VERSION_KEYS = re.compile(r"(?i)^(?:file|product|assembly)\s*version$|^version$|^ver$")


@dataclass
class FoundIP:
    ip: str
    scope: str       # public / private / loopback / reserved
    context: str


def is_version_like(ip: str, preceding: str, previous_string: str = "") -> bool:
    """True if the dotted quad is a version number, e.g. "version 1.0.0.1",
    'Version="4.0.0.0"' or the value after a FileVersion key."""
    if _VERSION_CONTEXT.search(preceding[-30:]):
        return True
    if _VERSION_KEYS.match(previous_string.strip()):
        return True
    return False


def ip_scope(ip: str) -> str | None:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    if addr.is_loopback:
        return "loopback"
    if addr.is_private:
        return "private"
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified or addr.is_link_local:
        return "reserved"
    return "public"


def extract_ips(text: str, previous_string: str = "") -> list[FoundIP]:
    found = []
    for m in IP_RE.finditer(text or ""):
        ip = m.group(1)
        scope = ip_scope(ip)
        if scope is None:  # an octet above 255
            continue
        preceding = text[max(0, m.start() - 40):m.start()]
        if is_version_like(ip, preceding, previous_string):
            continue
        found.append(FoundIP(ip, scope, text[max(0, m.start() - 30):m.end() + 30]))
    return found


@dataclass
class IOCs:
    urls: list[str]
    domains: list[str]
    ips: list[FoundIP]


def collect_iocs(texts: Iterable[str], string_sequence: list[str] | None = None) -> IOCs:
    """texts: free text (scripts, macros, decoded strings). string_sequence:
    strings in file order, so a value after a 'FileVersion' key is skipped."""
    urls: dict[str, None] = {}
    ips: dict[str, FoundIP] = {}
    for t in texts:
        for u in extract_urls(t):
            urls.setdefault(u, None)
        for ip in extract_ips(t):
            ips.setdefault(ip.ip, ip)
    prev = ""
    for s in string_sequence or []:
        for u in extract_urls(s):
            urls.setdefault(u, None)
        for ip in extract_ips(s, prev):
            ips.setdefault(ip.ip, ip)
        prev = s
    domains = sorted({url_host(u) for u in urls if _HOST_RE.match(url_host(u))})
    return IOCs(sorted(urls), domains, sorted(ips.values(), key=lambda x: tuple(int(p) for p in x.ip.split("."))))
