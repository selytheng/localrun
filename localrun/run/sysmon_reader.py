"""Read new events from Microsoft-Windows-Sysmon/Operational.

Two ways to read, both returning the event XML, oldest first:
- "evtapi": the Windows Event Log API through pywin32 (EvtQuery / EvtNext);
- "wevtutil": wevtutil.exe qe (the same tool the startup check uses).
The run session proves that the reader works before the sample starts: it
creates a marker process and waits until the reader returns its Sysmon
event. If the first way returns nothing, the second is tried. Record IDs
are tracked to detect lost events.
"""

from __future__ import annotations

import logging
import re

from localrun.run.events import RecordGaps

log = logging.getLogger(__name__)

ERROR_NO_MORE_ITEMS = 259
ERROR_TIMEOUT = 1460
EVTAPI, WEVTUTIL = "evtapi", "wevtutil"
MODES = (EVTAPI, WEVTUTIL)

EVENT_RE = re.compile(r"<Event\b.*?</Event>", re.S)
RECORD_RE = re.compile(r"<EventRecordID>\s*(\d+)\s*</EventRecordID>")


class ReaderError(Exception):
    pass


def record_query(after: int) -> str:
    return f"*[System[(EventRecordID>{int(after)})]]"


def split_events(text: str) -> list[str]:
    """wevtutil prints the events one after another with no root element."""
    return EVENT_RE.findall(text or "")


def record_id_of(xml_text: str) -> int:
    m = RECORD_RE.search(xml_text or "")
    return int(m.group(1)) if m else 0


class SysmonReader:
    def __init__(self, channel: str = "Microsoft-Windows-Sysmon/Operational", mode: str = EVTAPI,
                 batch: int = 500, wevtutil_timeout: float = 60):
        if mode not in MODES:
            raise ValueError(f"unknown reader mode {mode}")
        self.mode = mode
        self.channel = channel
        self.batch = batch
        self.wevtutil_timeout = wevtutil_timeout
        self.ev = None
        if mode == EVTAPI:
            import win32evtlog  # pywin32 (Windows only)
            self.ev = win32evtlog
        self.start_record = self.newest_record()
        self.gaps = RecordGaps(self.start_record)

    # ---------------------------------------------------------- wevtutil
    def _wevtutil(self, args: list[str]) -> str:
        from localrun.util import proc
        res = proc.run(["wevtutil", "qe", self.channel, *args, "/f:xml"], timeout=self.wevtutil_timeout)
        if not res.ok:
            raise ReaderError("wevtutil qe failed: " + res.describe_failure()[:300])
        return res.stdout

    # ------------------------------------------------------------- common
    def newest_record(self) -> int:
        """Record ID of the newest event now in the log (0 if empty)."""
        try:
            if self.mode == WEVTUTIL:
                return record_id_of(self._wevtutil(["/c:1", "/rd:true"]))
            ev = self.ev
            h = ev.EvtQuery(self.channel, ev.EvtQueryChannelPath | ev.EvtQueryReverseDirection, "*")
            items = self._next(h, 1)
            if not items:
                return 0
            return record_id_of(ev.EvtRender(items[0], ev.EvtRenderEventXml))
        except ReaderError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ReaderError(f"Cannot read {self.channel}: {exc}") from exc

    def oldest_record(self) -> int | None:
        if self.mode == WEVTUTIL:
            try:
                return record_id_of(self._wevtutil(["/c:1"])) or None
            except ReaderError:
                return None
        ev = self.ev
        try:
            h = ev.EvtOpenLog(None, self.channel, ev.EvtOpenChannelPath)
            value, _type = ev.EvtGetLogInfo(h, ev.EvtLogOldestRecordNumber)
            return int(value)
        except Exception as exc:  # noqa: BLE001 - best effort; gaps in record IDs are still checked
            log.debug("EvtGetLogInfo failed: %s", exc)
            return None

    def _next(self, handle, count: int):
        try:
            return self.ev.EvtNext(handle, count, 2000, 0)
        except Exception as exc:  # pywintypes.error
            if getattr(exc, "winerror", None) in (ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT):
                return ()
            raise

    def read_new(self, limit: int = 20000) -> list[str]:
        """XML of every event after the last one fed to self.gaps, oldest
        first. Does not move self.gaps (the caller feeds what it handled)."""
        out: list[str] = []
        try:
            oldest = self.oldest_record()
            if oldest:
                self.gaps.check_oldest(oldest)
            if self.mode == WEVTUTIL:
                after = self.gaps.last
                while len(out) < limit:
                    chunk = split_events(self._wevtutil([f"/q:{record_query(after)}", f"/c:{self.batch * 4}"]))
                    if not chunk:
                        break
                    out.extend(chunk)
                    after = max(after, record_id_of(chunk[-1]))
                    if len(chunk) < self.batch * 4:
                        break
                return out
            ev = self.ev
            h = ev.EvtQuery(self.channel, ev.EvtQueryChannelPath | ev.EvtQueryForwardDirection,
                            record_query(self.gaps.last))
            while len(out) < limit:
                items = self._next(h, self.batch)
                if not items:
                    break
                for item in items:
                    out.append(ev.EvtRender(item, ev.EvtRenderEventXml))
        except ReaderError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ReaderError(f"Reading {self.channel} ({self.mode}) failed: {exc}") from exc
        return out
