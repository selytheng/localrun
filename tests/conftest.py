import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT, ROOT / "tests"):  # the app, and test helpers such as builders.py
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))


def pytest_collection_modifyitems(config, items):
    if sys.platform == "win32":
        return
    skip = pytest.mark.skip(reason="needs Windows / FLARE-VM")
    for item in items:
        if "windows" in item.keywords:
            item.add_marker(skip)


class FakeRegistry:
    """In-memory stand-in for localrun.util.registry.WinRegistry."""

    def __init__(self, values=None):
        self.values = dict(values or {})  # (hive, key, name) -> (type, value)

    def get(self, hive, key, name):
        k = (hive, key.lower(), name.lower())
        if k in self.values:
            typ, value = self.values[k]
            return True, typ, value
        return False, None, None

    def get_default(self, hive, key):
        return self.get(hive, key, "")

    def set(self, hive, key, name, typ, value):
        self.values[(hive, key.lower(), name.lower())] = (typ, value)

    def delete(self, hive, key, name):
        self.values.pop((hive, key.lower(), name.lower()), None)


@pytest.fixture
def fake_registry():
    return FakeRegistry()


@pytest.fixture
def cfg():
    from localrun.config import load_config

    return load_config()
