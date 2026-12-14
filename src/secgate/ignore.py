"""Ignore-file support: one fnmatch pattern per line, '#' comments allowed."""

from __future__ import annotations

import fnmatch
from pathlib import Path


def load_patterns(path: str | Path | None) -> list[str]:
    if path is None:
        return []
    file = Path(path)
    if not file.exists():
        return []
    patterns = []
    for line in file.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        patterns.append(stripped)
    return patterns


def is_ignored(posix_path: str, patterns: list[str]) -> bool:
    if not patterns:
        return False
    path = posix_path.replace("\\", "/")
    name = path.rsplit("/", 1)[-1]
    for pattern in patterns:
        if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(name, pattern):
            return True
        if pattern.endswith("/") and path.startswith(pattern):
            return True
    return False
