import dataclasses
import os

os.environ.setdefault("ENV", "test")

import pytest  # noqa: E402

from app import access, config  # noqa: E402


@pytest.fixture
def settings(monkeypatch):
    """Change settings for one test: settings(api_tokens=("abc",))."""
    def apply(**kw):
        monkeypatch.setattr(config, "CONFIG", dataclasses.replace(config.CONFIG, **kw))
    access.reset()
    return apply
