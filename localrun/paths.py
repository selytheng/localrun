"""Well-known locations inside the LocalRun folder."""

from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = APP_DIR / "config"
RULES_DIR = APP_DIR / "rules"
YARA_DIR = RULES_DIR / "yara"
SYSMON_DIR = APP_DIR / "sysmon"
DATA_DIR = APP_DIR / "data"
STATE_DIR = DATA_DIR / "state"
LOG_DIR = DATA_DIR / "logs"
TMP_DIR = DATA_DIR / "tmp"

CONFIG_FILE = CONFIG_DIR / "config.yaml"
TOOLS_FILE = CONFIG_DIR / "tools.yaml"


def resolve_app_path(value: str | Path) -> Path:
    """Relative paths in config files are relative to the LocalRun folder."""
    p = Path(value)
    return p if p.is_absolute() else APP_DIR / p
