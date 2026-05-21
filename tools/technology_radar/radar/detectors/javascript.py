from __future__ import annotations

import inspect
import json
import re
from pathlib import Path
from typing import Any

try:
    from ..models import TechEntry
except Exception:  # pragma: no cover - lets this detector run before the shared model exists.
    class TechEntry:  # type: ignore[no-redef]
        def __init__(
            self,
            name: str,
            category: str,
            version: str = "",
            source_files: list[str] | None = None,
            status: str = "active",
            confidence: str = "medium",
            risky: bool = False,
            notes: str = "",
        ) -> None:
            self.name = name
            self.category = category
            self.version = version
            self.source_files = source_files or []
            self.status = status
            self.confidence = confidence
            self.risky = risky
            self.notes = notes


MAX_READ_BYTES = 1_000_000
PACKAGE_MANAGER_LOCKS = {
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "yarn.lock": "yarn",
    "pnpm-lock.yaml": "pnpm",
    "bun.lock": "bun",
    "bun.lockb": "bun",
}
VERSION_FILES = {".nvmrc", ".node-version"}
MANIFEST_NAMES = {"package.json", *PACKAGE_MANAGER_LOCKS.keys(), *VERSION_FILES}


def detect(repo_path: str, config: dict) -> list[TechEntry]:
    root = Path(repo_path).resolve()
    exclude_paths = _exclude_paths(config)
    files = [path for path in _iter_files(root, exclude_paths) if path.name in MANIFEST_NAMES]

    entries: list[TechEntry] = []
    package_managers: dict[str, set[str]] = {}
    node_versions: set[str] = set()
    package_json_paths: list[str] = []
    package_json_metadata: list[dict[str, Any]] = []

    for path in files:
        rel = _rel(path, root)
        text = _safe_read(path)
        if text is None:
            continue

        if path.name in PACKAGE_MANAGER_LOCKS:
            manager = PACKAGE_MANAGER_LOCKS[path.name]
            package_managers.setdefault(manager, set()).add(rel)
        elif path.name in VERSION_FILES:
            version = text.strip()
            if version:
                node_versions.add(version)
        elif path.name == "package.json":
            package_json_paths.append(rel)
            package_data = _parse_package_json(text)
            if not package_data:
                continue
            engines = package_data.get("engines")
            if isinstance(engines, dict) and engines.get("node"):
                node_versions.add(str(engines["node"]))
            package_manager = package_data.get("packageManager")
            if isinstance(package_manager, str) and package_manager:
                manager, version = _parse_package_manager_field(package_manager)
                package_managers.setdefault(manager, set()).add(rel)
                package_json_metadata.append(
                    {"path": rel, "package_manager": manager, "package_manager_version": version}
                )
            scripts = package_data.get("scripts")
            dependencies = _dependency_names(package_data)
            package_json_metadata.append(
                {
                    "path": rel,
                    "name": package_data.get("name"),
                    "private": package_data.get("private"),
                    "engines": engines if isinstance(engines, dict) else {},
                    "script_names": sorted(scripts) if isinstance(scripts, dict) else [],
                    "dependency_count": len(dependencies),
                }
            )

    evidence = sorted({_rel(path, root) for path in files})
    if package_json_paths or package_managers or node_versions:
        entries.append(
            _entry(
                "JavaScript / Node.js",
                "runtime",
                version=", ".join(sorted(node_versions)) or None,
                confidence="high" if package_json_paths or package_managers else "medium",
                evidence=evidence,
                metadata={
                    "package_json": sorted(package_json_paths),
                    "package_managers": sorted(package_managers),
                    "node_versions": sorted(node_versions),
                    "packages": package_json_metadata,
                },
            )
        )

    for manager, manager_evidence in sorted(package_managers.items()):
        entries.append(
            _entry(
                _manager_name(manager),
                "package_manager",
                confidence="high",
                evidence=sorted(manager_evidence),
                metadata={"ecosystem": "javascript", "manager": manager},
            )
        )

    return entries


def _entry(
    name: str,
    category: str,
    *,
    version: str | None = None,
    confidence: str = "medium",
    evidence: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> TechEntry:
    evidence = evidence or []
    metadata = metadata or {}
    notes = "Evidence: " + ", ".join(evidence[:5]) if evidence else ""
    payload = {
        "name": name,
        "category": category,
        "version": version or "",
        "source_files": evidence,
        "status": "active",
        "confidence": confidence,
        "risky": False,
        "notes": notes,
        "evidence": evidence,
        "metadata": metadata,
        "detector": "javascript",
    }
    try:
        parameters = inspect.signature(TechEntry).parameters
        if any(param.kind == inspect.Parameter.VAR_KEYWORD for param in parameters.values()):
            return TechEntry(**payload)
        return TechEntry(**{key: value for key, value in payload.items() if key in parameters})
    except Exception:
        return TechEntry(**payload)


def _exclude_paths(config: dict) -> tuple[str, ...]:
    raw = config.get("exclude_paths", []) if isinstance(config, dict) else []
    return tuple(str(item).strip().strip("/") for item in raw if str(item).strip())


def _iter_files(root: Path, exclude_paths: tuple[str, ...]) -> list[Path]:
    if not root.exists():
        return []
    return [path for path in root.rglob("*") if path.is_file() and not _is_excluded(path, root, exclude_paths)]


def _is_excluded(path: Path, root: Path, exclude_paths: tuple[str, ...]) -> bool:
    rel = _rel(path, root)
    parts = set(Path(rel).parts)
    for excluded in exclude_paths:
        if rel == excluded or rel.startswith(f"{excluded}/") or Path(rel).match(excluded):
            return True
        if "/" not in excluded and excluded in parts:
            return True
    return False


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _safe_read(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_READ_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _parse_package_json(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def _parse_package_manager_field(value: str) -> tuple[str, str | None]:
    match = re.match(r"([A-Za-z0-9_.-]+)@(.+)", value)
    if not match:
        return value.strip().lower(), None
    return match.group(1).strip().lower(), match.group(2).strip()


def _dependency_names(package_data: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        value = package_data.get(key)
        if isinstance(value, dict):
            names.update(str(name) for name in value)
    return names


def _manager_name(manager: str) -> str:
    return {
        "npm": "npm",
        "yarn": "Yarn",
        "pnpm": "pnpm",
        "bun": "Bun",
    }.get(manager, manager)
