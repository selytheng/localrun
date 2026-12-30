"""Load config.yaml and tools.yaml, and save the settings changed from the
window: tool paths chosen with "Browse" and document apps marked "Skip"."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from localrun import paths

MANAGED_MARKER = "# ==== LocalRun-managed: tool_paths and skipped_apps (written by the Browse and Skip buttons) ===="
# Marker used by earlier builds; replaced on the next save.
OLD_MARKERS = ("# ==== LocalRun-managed: tool_paths (written by the Browse button) ====",)
TOOL_PATHS_MARKER = MANAGED_MARKER  # backwards-compatible name

_save_lock = threading.Lock()


@dataclass
class AppConfig:
    raw: dict
    tools: dict
    config_path: Path
    tools_path: Path
    tool_paths: dict = field(default_factory=dict)
    skipped_apps: set = field(default_factory=set)

    def get(self, *keys, default=None):
        node = self.raw
        for k in keys:
            if not isinstance(node, dict) or k not in node:
                return default
            node = node[k]
        return node

    def timeout(self, name: str) -> int:
        timeouts = self.raw.get("timeouts", {}) or {}
        return int(timeouts.get(name, timeouts.get("default", 120)))

    def tool_spec(self, tool_id: str) -> dict:
        return (self.tools.get("tools") or {}).get(tool_id, {})

    def tool_path(self, tool_id: str) -> str | None:
        value = self.tool_paths.get(tool_id)
        return str(value) if value else None

    def save_tool_path(self, tool_id: str, value: str | None) -> None:
        if value:
            self.tool_paths[tool_id] = str(value)
        else:
            self.tool_paths.pop(tool_id, None)
        self._save()

    def is_skipped(self, app_id: str) -> bool:
        return app_id in self.skipped_apps

    def set_skipped(self, app_ids, skipped: bool) -> None:
        """Mark document apps as not needed (or needed again)."""
        for app_id in ([app_ids] if isinstance(app_ids, str) else app_ids):
            if skipped:
                self.skipped_apps.add(app_id)
            else:
                self.skipped_apps.discard(app_id)
        self._save()

    def _save(self) -> None:
        write_managed_block(self.config_path, self.tool_paths, self.skipped_apps)


def load_yaml(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping at the top level")
    return data


def load_config(config_path: Path | None = None, tools_path: Path | None = None) -> AppConfig:
    config_path = Path(config_path or paths.CONFIG_FILE)
    tools_path = Path(tools_path or paths.TOOLS_FILE)
    raw = load_yaml(config_path)
    tools = load_yaml(tools_path)
    tool_paths = raw.get("tool_paths") or {}
    if not isinstance(tool_paths, dict):
        tool_paths = {}
    skipped = raw.get("skipped_apps") or []
    if not isinstance(skipped, list):
        skipped = []
    return AppConfig(raw=raw, tools=tools, config_path=config_path, tools_path=tools_path,
                     tool_paths=dict(tool_paths), skipped_apps={str(x) for x in skipped})


def write_managed_block(config_path: Path, tool_paths: dict, skipped_apps=()) -> None:
    """Rewrite only the managed block at the end of config.yaml, so comments
    in the rest of the file are kept."""
    with _save_lock:
        text = Path(config_path).read_text(encoding="utf-8")
        positions = [text.find(m) for m in (MANAGED_MARKER, *OLD_MARKERS)]
        positions = [i for i in positions if i >= 0]
        head = text[:min(positions)] if positions else text.rstrip("\n") + "\n\n"
        block = yaml.safe_dump({"tool_paths": dict(sorted(tool_paths.items())) or {},
                                "skipped_apps": sorted(skipped_apps)},
                               default_flow_style=False, allow_unicode=True)
        new_text = f"{head}{MANAGED_MARKER}\n{block}"
        yaml.safe_load(new_text)  # never write a file that does not parse
        tmp = Path(str(config_path) + ".tmp")
        tmp.write_text(new_text, encoding="utf-8")
        tmp.replace(config_path)


def write_tool_paths(config_path: Path, tool_paths: dict) -> None:
    """Kept for earlier callers: saves tool paths, keeps skipped apps."""
    existing = load_yaml(Path(config_path)).get("skipped_apps") or []
    write_managed_block(config_path, tool_paths, existing)
