from __future__ import annotations

import inspect
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:  # Prefer the shared model when the rest of the tool is present.
    from ..models import TechEntry  # type: ignore
except Exception:  # pragma: no cover - fallback for standalone detector use

    @dataclass
    class TechEntry:  # type: ignore[no-redef]
        name: str
        category: str
        version: str = ""
        source_files: list[str] = field(default_factory=list)
        status: str = "detected"
        confidence: str = "medium"
        risky: bool = False
        notes: str = ""


DEFAULT_EXCLUDES = {
    ".git",
    ".hg",
    ".svn",
    ".tox",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    "dist",
    "build",
}


def detect(repo_path: str, config: dict) -> list[TechEntry]:
    """Detect Docker and Docker Compose configuration."""
    root = Path(repo_path)
    if not root.exists():
        return []

    dockerfiles: list[Path] = []
    compose_files: list[Path] = []
    ignore_files: list[Path] = []

    for path in _iter_files(root, config):
        name = path.name
        lower_name = name.lower()
        if name == "Dockerfile" or name.startswith("Dockerfile."):
            dockerfiles.append(path)
        elif lower_name in {
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
        }:
            compose_files.append(path)
        elif name == ".dockerignore":
            ignore_files.append(path)

    entries: list[TechEntry] = []
    if dockerfiles:
        entries.append(
            _entry(
                name="Docker",
                category="Infrastructure",
                confidence=0.98,
                evidence=[f"Dockerfile present: {_rel(root, path)}" for path in dockerfiles[:10]],
                files=[_rel(root, path) for path in dockerfiles],
                description="Container image build configuration detected.",
                tags=["containers", "build"],
            )
        )

    if compose_files:
        entries.append(
            _entry(
                name="Docker Compose",
                category="Infrastructure",
                confidence=0.98,
                evidence=[f"Compose file present: {_rel(root, path)}" for path in compose_files[:10]],
                files=[_rel(root, path) for path in compose_files],
                description="Multi-container local or deployment orchestration detected.",
                tags=["containers", "orchestration"],
            )
        )

    if ignore_files:
        entries.append(
            _entry(
                name="Docker Ignore",
                category="Infrastructure",
                confidence=0.86,
                evidence=[f".dockerignore present: {_rel(root, path)}" for path in ignore_files[:10]],
                files=[_rel(root, path) for path in ignore_files],
                description="Docker build context exclusions detected.",
                tags=["containers", "build"],
            )
        )

    return entries


def _iter_files(root: Path, config: dict) -> list[Path]:
    exclude_parts = DEFAULT_EXCLUDES | set(config.get("exclude_paths") or [])
    results: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(_excluded(part, rel_parts, exclude_parts) for part in rel_parts):
            continue
        results.append(path)
    return results


def _excluded(part: str, rel_parts: tuple[str, ...], exclude_parts: set[str]) -> bool:
    rel_path = "/".join(rel_parts)
    return part in exclude_parts or rel_path in exclude_parts or any(rel_path.startswith(f"{item}/") for item in exclude_parts)


def _rel(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _entry(**kwargs: Any) -> TechEntry:
    evidence = kwargs.get("evidence") or []
    source_files = kwargs.get("source_files") or kwargs.get("files") or []
    notes = kwargs.get("notes") or kwargs.get("description") or ""
    if evidence:
        notes = "; ".join(filter(None, [notes, "Evidence: " + ", ".join(evidence[:5])]))
    payload = {
        "name": kwargs["name"],
        "category": str(kwargs["category"]).lower(),
        "version": kwargs.get("version") or "",
        "source_files": source_files,
        "status": kwargs.get("status") or "active",
        "confidence": _confidence(kwargs.get("confidence", "medium")),
        "risky": bool(kwargs.get("risky", False)),
        "notes": notes,
        "evidence": evidence,
        "files": source_files,
        "metadata": {"tags": kwargs.get("tags") or [], "detector": "docker"},
        "detector": "docker",
    }
    try:
        parameters = inspect.signature(TechEntry).parameters
        if any(param.kind == inspect.Parameter.VAR_KEYWORD for param in parameters.values()):
            return TechEntry(**payload)
        return TechEntry(**{key: value for key, value in payload.items() if key in parameters})
    except Exception:
        return TechEntry(**payload)


def _confidence(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return "medium"
    if numeric >= 0.85:
        return "high"
    if numeric >= 0.6:
        return "medium"
    return "low"
