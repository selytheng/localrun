"""Process tracking (STEP 5, main rule).

The ROOT is the process LocalRun created for the sample, found by its PID and
start time in Sysmon event 1 (never by its name or its parent). The sample is
the ROOT and every process descended from it, followed by ProcessGuid and
ParentProcessGuid. Everything else is Background unless one of the strict
indirect links below is proven; each linked item carries "Linked via <reason>".

LocalRun's own processes are recognized by the PID and start time recorded
when LocalRun started them (turned into their ProcessGuid by event 1), never
by name. They and their children are always Background, except the ROOT.

The Windows Installer service (msiexec.exe /V) does the work of an MSI install
for a client process, so it is linked only for the time it works for the
sample: while a Sample msiexec.exe client runs, or, when a program calls the
Windows Installer directly, from the service's start until the sample ends.

Pure Python: fed with parsed SysmonEvent objects, unit tested anywhere.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field

from localrun.run.events import SysmonEvent, base_name, norm_guid, to_int

SAMPLE = "Sample"
LINKED = "Linked"
INJECTED = "Injected by sample"
POSSIBLY = "Possibly linked"
BACKGROUND = "Background"
OWN = "LocalRun"

SHOWN = (SAMPLE, LINKED, INJECTED, POSSIBLY)

# ProcessAccess rights that allow injection (any group fully present counts).
DEFAULT_INJECTION_ACCESS = [
    0x0028,   # PROCESS_VM_OPERATION | PROCESS_VM_WRITE
    0x000A,   # PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD
    0x1F0FFF,  # PROCESS_ALL_ACCESS (older)
]


@dataclass
class Window:
    """A time span in which the Windows Installer service works for the sample."""
    start: dt.datetime | None
    end: dt.datetime | None = None      # None: still open
    client: str = ""                    # ProcessGuid of the msiexec client ('' = linked by timing)

    def covers(self, when: dt.datetime | None) -> bool:
        if when is None:
            return self.end is None
        return (self.start is None or when >= self.start) and (self.end is None or when <= self.end)


@dataclass
class ProcInfo:
    guid: str
    pid: int
    image: str = ""
    command_line: str = ""
    parent_guid: str = ""
    parent_pid: int = 0
    parent_image: str = ""
    parent_command_line: str = ""
    user: str = ""
    integrity: str = ""
    start: dt.datetime | None = None
    end: dt.datetime | None = None
    origin: str = BACKGROUND
    link_reason: str = ""          # for LINKED / INJECTED / POSSIBLY
    is_root: bool = False
    seen_start: bool = False       # event 1 seen during the run
    injected_at: dt.datetime | None = None
    events: int = 0
    windows: list[Window] | None = None   # only for the Windows Installer service, see Window

    def linked_at(self, when: dt.datetime | None) -> bool:
        return self.windows is None or any(w.covers(when) for w in self.windows)

    @property
    def name(self) -> str:
        return base_name(self.image) or f"PID {self.pid}"

    @property
    def label(self) -> str:
        if self.is_root:
            return "ROOT (started by LocalRun)"
        if self.origin == LINKED:
            return f"Linked via {self.link_reason}"
        if self.origin == INJECTED:
            return f"Injected by sample ({self.link_reason})"
        if self.origin == POSSIBLY:
            return f"Possibly linked: {self.link_reason}"
        return self.origin

    def to_dict(self) -> dict:
        from localrun.run.events import format_time
        return {"guid": self.guid, "pid": self.pid, "image": self.image, "command_line": self.command_line,
                "parent_guid": self.parent_guid, "parent_pid": self.parent_pid, "parent_image": self.parent_image,
                "user": self.user, "integrity": self.integrity, "start": format_time(self.start),
                "end": format_time(self.end), "origin": self.origin, "label": self.label,
                "is_root": self.is_root, "injected_at": format_time(self.injected_at), "events": self.events}


@dataclass
class Classified:
    event: SysmonEvent
    origin: str                 # SAMPLE / LINKED / POSSIBLY / BACKGROUND / OWN
    label: str = ""             # "Linked via ..." etc. for inferred items
    process: str = ""           # actor name (PID)

    @property
    def is_sample_side(self) -> bool:
        return self.origin in (SAMPLE, LINKED, POSSIBLY)

    def to_dict(self) -> dict:
        d = self.event.to_dict()
        d.update({"origin": self.origin, "label": self.label, "process": self.process})
        return d


@dataclass
class _Pending:
    pid: int
    time: dt.datetime
    note: str = ""


@dataclass
class TrackerSettings:
    root_tolerance_seconds: float = 2.0
    own_tolerance_seconds: float = 10.0
    possibly_parents: list[str] = field(default_factory=lambda: ["wmiprvse.exe", "dllhost.exe"])
    wmi_consumer_hosts: list[str] = field(default_factory=lambda: ["wmiprvse.exe", "scrcons.exe"])
    injection_access: list[int] = field(default_factory=lambda: list(DEFAULT_INJECTION_ACCESS))
    system_root: str = "C:\\Windows"

    @classmethod
    def from_config(cls, cfg) -> "TrackerSettings":
        raw = (cfg.get("run", "tracking", default={}) or {}) if cfg is not None else {}
        s = cls()
        if "root_match_tolerance_seconds" in raw:
            s.root_tolerance_seconds = float(raw["root_match_tolerance_seconds"])
        if raw.get("possibly_linked_parents"):
            s.possibly_parents = [str(x).lower() for x in raw["possibly_linked_parents"]]
        if raw.get("wmi_consumer_hosts"):
            s.wmi_consumer_hosts = [str(x).lower() for x in raw["wmi_consumer_hosts"]]
        if raw.get("injection_access_masks"):
            s.injection_access = [to_int(x) for x in raw["injection_access_masks"]]
        return s


# ------------------------------------------------------------ path helpers
def program_path(command: str, system_root: str = "C:\\Windows") -> str:
    """The program of a command line or service image path, lower case:
    '"C:\\A B\\x.exe" -k' -> 'c:\\a b\\x.exe'. Expands \\SystemRoot\\,
    %SystemRoot%, %windir% and paths relative to the Windows folder."""
    text = (command or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        text = text[1:end if end > 0 else None]
    else:
        low = text.lower()
        cut = -1
        for ext in (".exe", ".com", ".scr", ".bat", ".cmd"):
            pos = low.find(ext)
            if pos >= 0 and (cut < 0 or pos < cut):
                cut = pos + len(ext)
        text = text[:cut] if cut > 0 else text.split()[0]
    text = text.replace("/", "\\")
    low = text.lower()
    sr = system_root.rstrip("\\")
    for prefix in ("\\??\\",):
        if low.startswith(prefix):
            text, low = text[len(prefix):], low[len(prefix):]
    for prefix in ("\\systemroot\\", "%systemroot%\\", "%windir%\\"):
        if low.startswith(prefix):
            text = sr + "\\" + text[len(prefix):]
            low = text.lower()
    if low.startswith("system32\\") or low.startswith("syswow64\\"):
        text = sr + "\\" + text
    return text.lower()


def same_program(image: str, wanted: str) -> bool:
    """wanted may be a bare name ('evil.exe') or a full path."""
    if not image or not wanted:
        return False
    img = image.lower().replace("/", "\\")
    if "\\" not in wanted:
        return base_name(img) == wanted
    return img == wanted


def _value_after(pattern: str, text: str) -> str:
    m = re.search(pattern + r"""\s*(?:"((?:\\"|[^"])*)"|'([^']*)'|(\S+))""", text, re.I)
    if not m:
        return ""
    val = next(g for g in m.groups() if g is not None)
    return val.replace('\\"', '"')


def parse_sc_create(cmdline: str) -> tuple[str, str] | None:
    """sc.exe create <name> binPath= <path>  -> (name, path)."""
    m = re.search(r"""\bcreate\s+("[^"]+"|\S+)""", cmdline or "", re.I)
    if not m:
        return None
    path = _value_after(r"\bbinpath=", cmdline)
    return (m.group(1).strip('"'), path) if path else None


def parse_task_create(cmdline: str) -> tuple[str, str] | None:
    """schtasks /create ... /tn <name> /tr <command>, or PowerShell
    New-ScheduledTaskAction -Execute <program>  -> (name, command)."""
    text = cmdline or ""
    if re.search(r"(?i)/create\b", text):
        cmd = _value_after(r"(?<![\w-])/tr\b", text)
        if cmd:
            return _value_after(r"(?<![\w-])/tn\b", text) or "(no name)", cmd
    if re.search(r"(?i)-execute\b", text):
        cmd = _value_after(r"-execute\b", text)
        if cmd:
            return _value_after(r"-taskname\b", text) or "(no name)", cmd
    return None


SERVICE_IMAGE_RE = re.compile(r"(?i)\\services\\([^\\]+)\\imagepath$")
INSTALLER_SERVICE_RE = re.compile(r"(?i)(^|\s)[/-]v(\s|$)")
SYSTEM_MSIEXEC_RE = re.compile(r"(?i)\\(system32|syswow64)\\msiexec\.exe$")
INSTALLER_GRACE = dt.timedelta(seconds=5)     # the service finishes a moment after its client


def is_installer_service(image: str, command_line: str) -> bool:
    return base_name(image).lower() == "msiexec.exe" and bool(INSTALLER_SERVICE_RE.search(command_line or ""))


def is_task_scheduler(image: str, command_line: str) -> bool:
    """svchost.exe -k netsvcs -p -s Schedule; on small VMs all netsvcs services share one svchost (no -s)."""
    if base_name(image).lower() != "svchost.exe":
        return False
    m = re.search(r"(?i)\s-s\s+(\S+)", command_line or "")
    return m.group(1).lower() == "schedule" if m else bool(re.search(r"(?i)-k\s+netsvcs\b", command_line or ""))


# ---------------------------------------------------------------- tracker
class ProcessTracker:
    def __init__(self, kind: str, run_start: dt.datetime, settings: TrackerSettings | None = None,
                 own_pid: int = 0):
        self.kind = kind
        self.run_start = run_start
        self.s = settings or TrackerSettings()
        self.own_pid = own_pid            # LocalRun's own PID (python)
        self.procs: dict[str, ProcInfo] = {}
        self.root_guid = ""
        self.root_pending: _Pending | None = None
        self.root_near_miss: dt.datetime | None = None   # start of the ROOT's PID that missed the time window
        self.own_pending: list[_Pending] = []
        self.own_guids: set[str] = set()
        self.msix_location = ""
        self.services: dict[str, tuple[str, str]] = {}    # program -> (service name, created by)
        self.tasks: dict[str, tuple[str, str]] = {}       # program -> (task name, created by)
        self.wmi_consumers: dict[str, str] = {}           # program -> consumer name
        self.notes: list[str] = []                        # link facts found (for the report)
        self.sample_path = ""                             # the sample file itself (lower case)
        self.written: dict[str, str] = {}                 # file written by the sample (lower case) -> by whom
        self.api_services: dict[str, str] = {}            # service name -> image path written by services.exe
        self.install_windows: list[Window] = []           # when the Windows Installer works for the sample
        self.msi_written = ""                             # last .msi file the sample wrote

    # -------------------------------------------------------- registration
    def set_root(self, pid: int, created: dt.datetime) -> None:
        self.root_pending = _Pending(pid, created, "ROOT")

    def add_own(self, pid: int, started: dt.datetime, note: str = "") -> None:
        self.own_pending.append(_Pending(pid, started, note))

    def set_msix_location(self, path: str) -> None:
        self.msix_location = (path or "").lower().rstrip("\\")
        if self.msix_location:
            self.notes.append(f"msix package installed in {path}")
            # processes that already started from the package folder
            for p in self.procs.values():
                if p.origin == BACKGROUND and p.seen_start and self._in_msix(p.image):
                    self._link(p, LINKED, f"msix: image is inside the installed package folder {path}")

    @property
    def root(self) -> ProcInfo | None:
        return self.procs.get(self.root_guid)

    # ------------------------------------------------------------- queries
    def origin_at(self, guid: str, when: dt.datetime | None) -> str:
        p = self.procs.get(guid)
        if p is None:
            return BACKGROUND
        if p.origin == INJECTED:
            return SAMPLE if (p.injected_at is None or when is None or when >= p.injected_at) else BACKGROUND
        if p.origin == LINKED and not p.linked_at(when):
            return BACKGROUND
        return p.origin

    def is_sample_actor(self, guid: str, when: dt.datetime | None) -> bool:
        return self.origin_at(guid, when) in (SAMPLE, LINKED)

    def sample_alive(self) -> bool:
        return any(p.origin == SAMPLE and p.end is None for p in self.procs.values())

    def shown(self) -> list[ProcInfo]:
        return [p for p in self.procs.values() if p.origin in SHOWN]

    def remaining(self) -> list[ProcInfo]:
        """Sample and linked processes started during the run that have not
        ended (candidates for the kill question at Stop). The Windows
        Installer service is part of Windows and is never offered."""
        return [p for p in self.procs.values()
                if p.origin in (SAMPLE, LINKED) and p.seen_start and p.end is None and p.windows is None]

    def tree(self) -> list[tuple[ProcInfo, int]]:
        """Shown processes in tree order: (process, depth). ROOT first."""
        shown = {p.guid: p for p in self.shown()}
        children: dict[str, list[ProcInfo]] = {}
        tops: list[ProcInfo] = []
        for p in shown.values():
            if p.parent_guid in shown and p.parent_guid != p.guid:
                children.setdefault(p.parent_guid, []).append(p)
            else:
                tops.append(p)
        key = (lambda p: (p.start or dt.datetime.max, p.pid))
        tops.sort(key=lambda p: (not p.is_root, key(p)))
        out: list[tuple[ProcInfo, int]] = []
        seen: set[str] = set()

        def walk(p: ProcInfo, depth: int):
            if p.guid in seen:
                return
            seen.add(p.guid)
            out.append((p, depth))
            for c in sorted(children.get(p.guid, []), key=key):
                walk(c, depth + 1)

        for t in tops:
            walk(t, 0)
        return out

    # ------------------------------------------------------------- feeding
    def _get(self, guid: str, pid: int = 0, image: str = "") -> ProcInfo:
        p = self.procs.get(guid)
        if p is None:
            p = self.procs[guid] = ProcInfo(guid=guid, pid=pid, image=image)
        else:
            if image and not p.image:
                p.image = image
            if pid and not p.pid:
                p.pid = pid
        return p

    def _link(self, p: ProcInfo, origin: str, reason: str) -> None:
        p.origin = origin
        p.link_reason = reason

    def _match_pending(self, pending: _Pending | None, pid: int, start: dt.datetime | None, tol: float) -> bool:
        if pending is None or pid != pending.pid or start is None:
            return False
        return abs((start - pending.time).total_seconds()) <= tol

    def _in_msix(self, image: str) -> bool:
        return bool(self.msix_location) and image.lower().startswith(self.msix_location + "\\")

    def _learn_own_parent(self, ev: SysmonEvent) -> None:
        if self.own_pid and to_int(ev.get("ParentProcessId")) == self.own_pid:
            g = norm_guid(ev.get("ParentProcessGuid"))
            if g:
                self.own_guids.add(g)
                self._get(g, self.own_pid, ev.get("ParentImage")).origin = OWN

    def _new_process(self, ev: SysmonEvent) -> ProcInfo:
        g = norm_guid(ev.get("ProcessGuid"))
        p = self._get(g, to_int(ev.get("ProcessId")), ev.get("Image"))
        p.image = ev.get("Image") or p.image
        p.command_line = ev.get("CommandLine")
        p.parent_guid = norm_guid(ev.get("ParentProcessGuid"))
        p.parent_pid = to_int(ev.get("ParentProcessId"))
        p.parent_image = ev.get("ParentImage")
        p.parent_command_line = ev.get("ParentCommandLine")
        p.user = ev.get("User")
        p.integrity = ev.get("IntegrityLevel")
        p.start = ev.time
        p.seen_start = True

        if (not self.root_guid and self.root_pending is not None and p.pid == self.root_pending.pid
                and not self._match_pending(self.root_pending, p.pid, p.start, self.s.root_tolerance_seconds)):
            self.root_near_miss = p.start
        if not self.root_guid and self._match_pending(self.root_pending, p.pid, p.start,
                                                      self.s.root_tolerance_seconds):
            self.root_guid = g
            p.is_root = True
            p.origin = SAMPLE
            self._learn_own_parent(ev)
            return p
        for pend in list(self.own_pending):
            if self._match_pending(pend, p.pid, p.start, self.s.own_tolerance_seconds):
                self.own_pending.remove(pend)
                self.own_guids.add(g)
                p.origin = OWN
                self._learn_own_parent(ev)
                return p

        parent = self.procs.get(p.parent_guid)
        if (parent is not None and parent.windows is not None) or is_installer_service(
                p.parent_image, self._parent_cmdline(p)):
            if self._link_installer_child(p):
                return p
        elif parent is not None:
            porigin = self.origin_at(parent.guid, p.start)
            if porigin == SAMPLE and parent.origin == SAMPLE:
                p.origin = SAMPLE
                return p
            if porigin == SAMPLE and parent.origin == INJECTED:
                self._link(p, LINKED, f"injected parent {parent.name} (PID {parent.pid})")
                return p
            if parent.origin == OWN:
                p.origin = OWN
                return p
            if parent.origin == LINKED:
                reason = parent.link_reason
                if "(child of" not in reason:
                    reason += f" (child of {parent.name} PID {parent.pid})"
                self._link(p, LINKED, reason)
                return p
            if parent.origin == POSSIBLY:
                self._link(p, POSSIBLY, f"child of possibly linked {parent.name} (PID {parent.pid})")
                return p
        if p.parent_guid in self.own_guids:
            p.origin = OWN
            return p

        if is_installer_service(p.image, p.command_line):
            self._adopt_installer(p, p.start)
            return p
        if p.start is not None and p.start < self.run_start:
            return p
        self._apply_link_rules(p)
        return p

    # ---------------------------------------------- Windows Installer service
    def _adopt_installer(self, p: ProcInfo, when: dt.datetime | None) -> None:
        """p is the Windows Installer service. Link it if it works for the sample now."""
        p.windows = self.install_windows
        if p.linked_at(when):
            self._link(p, LINKED, "msi: the Windows Installer service, doing the sample's install")
        elif when is not None and when >= self.run_start and self.sample_alive():
            # no msiexec client: a program that calls the Windows Installer itself
            if self.msi_written:
                self.install_windows.append(Window(when))
                self._link(p, LINKED, f"timing: the Windows Installer service worked after the sample wrote "
                                      f"{self.msi_written}")
            elif p.seen_start:
                self._link(p, POSSIBLY, "the Windows Installer service started while the sample was running")

    def _open_install(self, client: ProcInfo) -> None:
        """A Sample msiexec.exe client started: what the service does until it ends is the sample's install."""
        self.install_windows.append(Window(client.start, None, client.guid))
        for p in self.procs.values():
            if p.windows is not None and p.end is None and p.origin in (BACKGROUND, POSSIBLY):
                self._link(p, LINKED, "msi: the Windows Installer service, doing the sample's install")

    def _close_installs(self, ended: ProcInfo) -> None:
        alive = self.sample_alive()
        for w in self.install_windows:
            if w.end is None and ended.end is not None and (w.client == ended.guid or (not w.client and not alive)):
                w.end = ended.end + INSTALLER_GRACE

    def _link_installer_child(self, p: ProcInfo) -> bool:
        """p was started by the Windows Installer service (a custom action)."""
        if p.start is not None and p.start < self.run_start:
            return False
        parent = self._get(p.parent_guid, p.parent_pid, p.parent_image) if p.parent_guid else None
        if parent is not None and parent.windows is None:
            self._adopt_installer(parent, p.start)
        if self.kind == "msi" or (parent is not None and parent.origin == LINKED and parent.linked_at(p.start)):
            self._link(p, LINKED, "msi: started by the Windows Installer service during this install")
            return True
        if parent is not None and parent.origin == POSSIBLY:
            self._link(p, POSSIBLY, f"child of possibly linked {parent.name} (PID {parent.pid})")
            return True
        return False

    # ---------------------------------- services and tasks made through the API
    def _written_in(self, command: str) -> str:
        """The file written by the sample (or the sample itself) that a command line runs, or ''."""
        prog = program_path(command, self.s.system_root)
        if prog and (prog in self.written or prog == self.sample_path):
            return prog
        low = (command or "").lower()
        for path in [self.sample_path, *self.written]:
            pos = low.find(path) if path else -1
            if pos >= 0 and low[pos + len(path):pos + len(path) + 1] in ("", '"', "'", " ", ",", ";", ")", "\t"):
                return path
        return ""

    def _link_api_start(self, p: ProcInfo) -> bool:
        """A program of the sample started by the service manager or the task scheduler. Services and
        tasks made through the Windows API have no sc.exe / schtasks.exe command line to follow."""
        service = base_name(p.parent_image).lower() == "services.exe"
        if not service and not is_task_scheduler(p.parent_image, p.parent_command_line):
            return False
        path = self._written_in(p.command_line) or self._written_in(p.image)
        if not path:
            return False
        by = "it is the sample file" if path == self.sample_path else f"written by {self.written[path]}"
        if service:
            name = next((n for n, cmd in self.api_services.items() if self._written_in(cmd) == path), "(unknown name)")
            self._link(p, LINKED, f"service '{name}' (made through the Windows API; it runs {base_name(path)}, {by})")
        else:
            self._link(p, LINKED, f"scheduled task (made through the Windows API; it runs {base_name(path)}, {by})")
        return True

    def _api_service(self, ev: SysmonEvent, name: str) -> str:
        """services.exe saved a service. Returns the link label if it runs a file the sample wrote."""
        command = ev.get("Details")
        self.api_services[name] = command
        if not self._written_in(command):
            return ""
        self.notes.append(f"Service '{name}' made through the Windows API; it runs a file of the sample: {command}")
        return f"Linked via service '{name}' (made through the Windows API; it runs a file of the sample)"

    def _apply_link_rules(self, p: ProcInfo) -> None:
        img = (p.image or "").lower()
        parent_name = base_name(p.parent_image).lower()
        if self._in_msix(img):
            self._link(p, LINKED, f"msix: image is inside the installed package folder {self.msix_location}")
            return
        for prog, (name, creator) in self.services.items():
            if same_program(img, prog):
                self._link(p, LINKED, f"service '{name}' (created by {creator})")
                return
        for prog, (name, creator) in self.tasks.items():
            if same_program(img, prog):
                self._link(p, LINKED, f"scheduled task '{name}' (created by {creator})")
                return
        if self._link_api_start(p):
            return
        if parent_name in self.s.wmi_consumer_hosts:
            for prog, name in self.wmi_consumers.items():
                if same_program(img, prog):
                    self._link(p, LINKED, f"WMI subscription '{name}'")
                    return
        if parent_name in self.s.possibly_parents:
            self._link(p, POSSIBLY, f"started by {base_name(p.parent_image)} during the run")

    def _parent_cmdline(self, p: ProcInfo) -> str:
        parent = self.procs.get(p.parent_guid)
        return (parent.command_line if parent is not None else "") or p.parent_command_line

    def _injection_rights(self, access: int) -> bool:
        return any(mask and (access & mask) == mask for mask in self.s.injection_access)

    def _mark_injected(self, ev: SysmonEvent, how: str) -> None:
        tg = norm_guid(ev.get("TargetProcessGuid") or ev.get("TargetProcessGUID"))
        if not tg:
            return
        target = self._get(tg, to_int(ev.get("TargetProcessId")), ev.get("TargetImage"))
        if target.origin in (SAMPLE, LINKED, OWN, INJECTED):
            return
        src = self.procs.get(ev.actor_guid)
        src_name = f"{src.name} PID {src.pid}" if src else ev.actor_image
        target.origin = INJECTED
        target.injected_at = ev.time
        target.link_reason = f"{how} from {src_name}"

    def _creator(self, guid: str) -> str:
        p = self.procs.get(guid)
        return f"{p.name} PID {p.pid}" if p else "sample"

    def _register_persistence(self, p: ProcInfo) -> None:
        """A Sample process that runs sc.exe create / schtasks /create."""
        name = p.name.lower()
        if name == "sc.exe":
            got = parse_sc_create(p.command_line)
            if got:
                prog = program_path(got[1], self.s.system_root)
                self.services[prog] = (got[0], self._creator(p.guid))
                self.notes.append(f"Service '{got[0]}' created by {self._creator(p.guid)}: {got[1]}")
        got = parse_task_create(p.command_line)
        if got and name in ("schtasks.exe", "powershell.exe", "pwsh.exe"):
            prog = program_path(got[1], self.s.system_root)
            self.tasks[prog] = (got[0], self._creator(p.guid))
            self.notes.append(f"Scheduled task '{got[0]}' created by {self._creator(p.guid)}: {got[1]}")

    def feed(self, ev: SysmonEvent) -> Classified:
        i = ev.event_id
        if i == 1:
            p = self._new_process(ev)
            p.events += 1
            if p.origin in (SAMPLE, LINKED):
                self._register_persistence(p)
                if (p.name.lower() == "msiexec.exe" and p.windows is None
                        and not re.search(r"(?i)[/-]embedding\b", p.command_line)):
                    self._open_install(p)
            return Classified(ev, self._event_origin(p.origin), self._event_label(p), f"{p.name} ({p.pid})")

        if i in (19, 20, 21):
            return self._wmi(ev)

        actor = ev.actor_guid
        p = self._get(actor, ev.actor_pid, ev.actor_image) if actor else None
        if (p is not None and p.origin == BACKGROUND and (p.windows is not None or not p.seen_start)
                and (self.msi_written or self.install_windows) and SYSTEM_MSIEXEC_RE.search(p.image)):
            self._adopt_installer(p, ev.time)     # the service was already running before this install
        origin = self.origin_at(actor, ev.time) if actor else BACKGROUND
        if p is not None:
            p.events += 1
            if i == 5:
                p.end = ev.time
                self._close_installs(p)
        sample_actor = origin in (SAMPLE, LINKED)
        if sample_actor and i == 11 and ev.get("TargetFilename"):
            self.written[ev.get("TargetFilename").lower()] = self._creator(actor)
            if ev.get("TargetFilename").lower().endswith(".msi"):
                self.msi_written = ev.get("TargetFilename")
        if p is not None and p.windows is not None and i in (8, 10):
            pass     # the service opens other processes itself; custom actions run in its children
        elif sample_actor and i == 8:
            self._mark_injected(ev, "CreateRemoteThread")
        elif sample_actor and i == 10:
            access = to_int(ev.get("GrantedAccess"))
            if self._injection_rights(access):
                self._mark_injected(ev, f"ProcessAccess {ev.get('GrantedAccess')}")
        elif sample_actor and i in (12, 13):
            m = SERVICE_IMAGE_RE.search(ev.get("TargetObject"))
            if m and i == 13 and ev.get("Details"):
                prog = program_path(ev.get("Details"), self.s.system_root)
                self.services[prog] = (m.group(1), self._creator(actor))
                self.notes.append(f"Service '{m.group(1)}' image path set by {self._creator(actor)}: "
                                  f"{ev.get('Details')}")
        elif i == 13 and p is not None and p.name.lower() == "services.exe" and ev.get("Details"):
            m = SERVICE_IMAGE_RE.search(ev.get("TargetObject"))
            linked = self._api_service(ev, m.group(1)) if m else ""
            if linked:
                return Classified(ev, LINKED, linked, f"{p.name} ({p.pid})")
        label = self._event_label(p) if p is not None and not (p.windows is not None and origin == BACKGROUND) else ""
        if p is not None and p.origin == INJECTED and origin == SAMPLE:
            label = p.label
        who = f"{p.name} ({p.pid})" if p is not None else ""
        return Classified(ev, self._event_origin(origin), label, who)

    def _wmi(self, ev: SysmonEvent) -> Classified:
        """Sysmon WMI events do not record the creating process. A subscription
        created during the run while a Sample process was running is linked
        by that timing, and labeled so."""
        created = (ev.get("Operation") or "").lower() == "created"
        during = ev.time is not None and ev.time >= self.run_start
        if created and during and self.sample_alive():
            label = "Linked via timing: WMI subscription created during the run while the sample was running"
            if ev.event_id == 20 and (ev.get("Type") or "").lower().startswith("command"):
                prog = program_path(ev.get("Destination"), self.s.system_root)
                if prog:
                    self.wmi_consumers[prog] = ev.get("Name") or "(no name)"
                    self.notes.append(f"WMI consumer '{ev.get('Name')}' created during the run: "
                                      f"{ev.get('Destination')}")
            return Classified(ev, LINKED, label, "")
        return Classified(ev, BACKGROUND, "", "")

    @staticmethod
    def _event_origin(proc_origin: str) -> str:
        if proc_origin == INJECTED:
            return BACKGROUND
        return proc_origin

    @staticmethod
    def _event_label(p: ProcInfo | None) -> str:
        if p is None or p.origin in (SAMPLE, BACKGROUND, OWN):
            return ""
        return p.label

    def snapshot(self) -> dict:
        return {"root_guid": self.root_guid, "msix_location": self.msix_location, "notes": list(self.notes),
                "processes": [p.to_dict() for p in self.procs.values() if p.origin in SHOWN or p.origin == OWN]}
