"""Folder kerja: kunci dan keyring disimpan di $ECSIGN_HOME (default ./.ecsign)."""
import os
from pathlib import Path


def home() -> Path:
    h = Path(os.environ.get("ECSIGN_HOME", ".ecsign"))
    h.mkdir(parents=True, exist_ok=True)
    return h