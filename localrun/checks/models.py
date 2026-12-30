"""Data model for check results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Status(str, Enum):
    READY = "Ready"
    MISSING = "Missing"
    BROKEN = "Broken"
    INFO = "Info"
    SKIPPED = "Skipped"  # optional item the user marked as not needed


class Group(str, Enum):
    PLATFORM = "Platform (required to start)"
    SYSTEM = "System"
    STATIC = "Static tools (needed for Select file)"
    RUN = "Run tools (needed for Run now)"
    DOCUMENT = "Document apps (needed only for document files)"
    NETWORK = "Network"


# Groups that must be all Ready before "Select file" is enabled.
SELECT_FILE_GROUPS = (Group.PLATFORM, Group.SYSTEM, Group.STATIC)


@dataclass
class Fix:
    """An action the user can approve to fix a problem."""

    action_id: str
    label: str
    explanation: str


@dataclass
class CheckResult:
    id: str
    name: str
    group: Group
    status: Status
    path: str = ""
    version: str = ""
    detail: str = ""
    install: str = ""
    fix: Fix | None = None
    browsable: bool = False
    extra: dict = field(default_factory=dict)

    @property
    def ready(self) -> bool:
        """Not blocking anything (Skipped items block only their own file types)."""
        return self.status in (Status.READY, Status.INFO, Status.SKIPPED)


@dataclass
class CheckReport:
    results: list[CheckResult]

    def get(self, check_id: str) -> CheckResult | None:
        for r in self.results:
            if r.id == check_id:
                return r
        return None

    def in_group(self, group: Group) -> list[CheckResult]:
        return [r for r in self.results if r.group == group]

    def not_ready(self, *groups: Group) -> list[CheckResult]:
        return [r for r in self.results if r.group in groups and not r.ready]

    @property
    def platform_ok(self) -> bool:
        return not self.not_ready(Group.PLATFORM)

    @property
    def select_file_allowed(self) -> bool:
        return not self.not_ready(*SELECT_FILE_GROUPS)

    @property
    def run_allowed(self) -> bool:
        return self.select_file_allowed and not self.not_ready(Group.RUN)

    @property
    def network_state(self) -> str:
        r = self.get("network")
        return r.extra.get("state", "Unknown") if r else "Unknown"

    def document_app_ready(self, check_id: str) -> bool:
        r = self.get(check_id)
        return bool(r and r.status == Status.READY)

    def replace_group(self, group: Group, new_results: list[CheckResult]) -> "CheckReport":
        """A copy of this report with one group's results replaced."""
        kept = [r for r in self.results if r.group != group]
        order = list(Group)
        merged = kept + list(new_results)
        merged.sort(key=lambda r: order.index(r.group))
        return CheckReport(merged)
