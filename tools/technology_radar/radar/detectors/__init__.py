"""Shared helpers for Bearing detectors."""

from __future__ import annotations

import inspect
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


DEFAULT_EXCLUDED_NAMES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
}

DEFAULT_EXCLUDED_FILES = {
    ".env.example",
}


try:
    from ..models import TechEntry  # type: ignore
except Exception:  # pragma: no cover - used only before scanner models exist.

    @dataclass
    class TechEntry:  # type: ignore[no-redef]
        name: str
        category: str
        source: str = "detector"
        confidence: float = 1.0
        evidence: list[str] = field(default_factory=list)
        metadata: dict[str, Any] = field(default_factory=dict)


def configured_exclusions(config: dict[str, Any] | None) -> set[str]:
    config = config or {}
    values = set(DEFAULT_EXCLUDED_NAMES)
    values.update(DEFAULT_EXCLUDED_FILES)
    for key in ("exclude_paths", "excluded_paths", "ignore_paths"):
        raw = config.get(key, [])
        if isinstance(raw, str):
            values.add(raw)
        else:
            values.update(str(item) for item in raw)
    return {item.strip() for item in values if str(item).strip()}


def is_excluded(path: Path, root: Path, exclusions: set[str]) -> bool:
    try:
        relative = path.relative_to(root)
    except ValueError:
        relative = path

    parts = set(relative.parts)
    if parts.intersection(DEFAULT_EXCLUDED_NAMES):
        return True

    name = path.name
    if name in exclusions or name in DEFAULT_EXCLUDED_FILES:
        return True

    relative_posix = relative.as_posix()
    return any(
        relative_posix == pattern
        or relative_posix.startswith(f"{pattern.rstrip('/')}/")
        or name == pattern
        for pattern in exclusions
    )


def iter_files(
    repo_path: str,
    config: dict[str, Any] | None = None,
    *,
    suffixes: Iterable[str] | None = None,
    names: Iterable[str] | None = None,
) -> Iterable[Path]:
    root = Path(repo_path).resolve()
    if not root.exists() or not root.is_dir():
        return

    exclusions = configured_exclusions(config)
    suffix_set = {suffix.lower() for suffix in suffixes or ()}
    name_set = {name.lower() for name in names or ()}

    for path in root.rglob("*"):
        if is_excluded(path, root, exclusions):
            if path.is_dir():
                continue
            continue
        if not path.is_file():
            continue
        lower_name = path.name.lower()
        if suffix_set and path.suffix.lower() not in suffix_set:
            continue
        if name_set and lower_name not in name_set:
            continue
        yield path


def read_text(path: Path, *, max_bytes: int = 1_000_000) -> str:
    try:
        if path.stat().st_size > max_bytes:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def relative_path(path: Path, repo_path: str) -> str:
    root = Path(repo_path).resolve()
    try:
        return path.resolve().relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def make_entry(
    name: str,
    category: str,
    evidence: Iterable[str],
    *,
    confidence: float = 1.0,
    metadata: dict[str, Any] | None = None,
    source: str = "detector",
) -> TechEntry:
    evidence_list = list(dict.fromkeys(evidence))
    confidence_value = _confidence_label(confidence)
    payload = {
        "name": name,
        "category": category,
        "source": source,
        "confidence": confidence_value,
        "evidence": evidence_list,
        "metadata": metadata or {},
    }

    try:
        parameters = inspect.signature(TechEntry).parameters
        if "source_files" in parameters:
            model_payload = {
                "name": name,
                "category": category,
                "version": payload["metadata"].get("version", ""),
                "source_files": evidence_list,
                "status": payload["metadata"].get("status", "active"),
                "confidence": confidence_value,
                "risky": bool(payload["metadata"].get("risky", False)),
                "notes": payload["metadata"].get("notes", ""),
            }
            return TechEntry(**{key: value for key, value in model_payload.items() if key in parameters})

        if any(param.kind == inspect.Parameter.VAR_KEYWORD for param in parameters.values()):
            return TechEntry(**payload)
        return TechEntry(**{key: value for key, value in payload.items() if key in parameters})
    except TypeError:
        compact_payload = {"name": name, "category": category, "confidence": confidence_value, "evidence": evidence_list}
        return TechEntry(**compact_payload)


def _confidence_label(confidence: float | str) -> str:
    if isinstance(confidence, str):
        return confidence
    if confidence >= 0.85:
        return "high"
    if confidence >= 0.6:
        return "medium"
    return "low"
