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
MANIFEST_NAMES = {
    "requirements.txt",
    "Pipfile",
    "Pipfile.lock",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "poetry.lock",
    "runtime.txt",
    ".python-version",
}


def detect(repo_path: str, config: dict) -> list[TechEntry]:
    root = Path(repo_path).resolve()
    exclude_paths = _exclude_paths(config)
    manifests = [path for path in _iter_files(root, exclude_paths) if path.name in MANIFEST_NAMES]

    entries: list[TechEntry] = []
    packages: dict[str, dict[str, Any]] = {}
    versions: set[str] = set()
    managers: set[str] = set()
    manager_evidence: dict[str, set[str]] = {}
    evidence: list[str] = []

    for manifest in manifests:
        rel = _rel(manifest, root)
        text = _safe_read(manifest)
        if text is None:
            continue

        evidence.append(rel)
        if manifest.name == "requirements.txt":
            managers.add("pip")
            manager_evidence.setdefault("pip", set()).add(rel)
            packages.update(_parse_requirements(text, rel))
        elif manifest.name == "Pipfile":
            managers.add("pipenv")
            manager_evidence.setdefault("pipenv", set()).add(rel)
            packages.update(_parse_pipfile(text, rel))
            versions.update(_extract_python_versions(text))
        elif manifest.name == "Pipfile.lock":
            managers.add("pipenv")
            manager_evidence.setdefault("pipenv", set()).add(rel)
            packages.update(_parse_pipfile_lock(text, rel))
        elif manifest.name == "pyproject.toml":
            if "[tool.poetry" in text:
                managers.add("poetry")
                manager_evidence.setdefault("poetry", set()).add(rel)
            if "[project]" in text or "[build-system]" in text:
                managers.add("pyproject")
                manager_evidence.setdefault("pyproject", set()).add(rel)
            packages.update(_parse_pyproject(text, rel))
            versions.update(_extract_python_versions(text))
        elif manifest.name == "setup.py":
            managers.add("setuptools")
            manager_evidence.setdefault("setuptools", set()).add(rel)
            packages.update(_parse_setup_py(text, rel))
        elif manifest.name == "setup.cfg":
            managers.add("setuptools")
            manager_evidence.setdefault("setuptools", set()).add(rel)
            packages.update(_parse_setup_cfg(text, rel))
        elif manifest.name == "poetry.lock":
            managers.add("poetry")
            manager_evidence.setdefault("poetry", set()).add(rel)
            packages.update(_parse_poetry_lock(text, rel))
        elif manifest.name == "runtime.txt":
            versions.update(_extract_python_versions(text))
        elif manifest.name == ".python-version":
            version = text.strip()
            if version:
                versions.add(version)

    if manifests:
        entries.append(
            _entry(
                "Python",
                "language",
                version=", ".join(sorted(versions)) or None,
                confidence="high",
                evidence=evidence,
                metadata={
                    "manifests": sorted(evidence),
                    "package_count": len(packages),
                    "package_managers": sorted(managers),
                },
            )
        )

    for manager in sorted(managers):
        entries.append(
            _entry(
                _manager_name(manager),
                "package_manager",
                confidence="high",
                evidence=sorted(manager_evidence.get(manager, set())),
                metadata={"ecosystem": "python", "manager": manager},
            )
        )

    risky_config = _risky_package_map(config)
    for package, detail in sorted(packages.items()):
        risk = risky_config.get(package)
        if not risk:
            continue
        entries.append(
            _entry(
                detail.get("display_name", package),
                "other",
                version=detail.get("version"),
                confidence="high",
                evidence=detail.get("evidence", []),
                metadata={"package": package, "risk": risk, "ecosystem": "python"},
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
    notes_parts = []
    if metadata.get("risk"):
        notes_parts.append(str(metadata["risk"]))
    if evidence:
        notes_parts.append("Evidence: " + ", ".join(evidence[:5]))
    payload = {
        "name": name,
        "category": category,
        "version": version or "",
        "source_files": evidence,
        "status": "active",
        "confidence": confidence,
        "risky": bool(metadata.get("risk")),
        "notes": "; ".join(notes_parts),
        "evidence": evidence,
        "metadata": metadata,
        "detector": "python",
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


def _record_package(packages: dict[str, dict[str, Any]], name: str, version: str | None, evidence: str) -> None:
    normalized = _normalize_package_name(name)
    if not normalized:
        return
    packages.setdefault(
        normalized,
        {"display_name": name.strip(), "version": version, "evidence": []},
    )
    if version and not packages[normalized].get("version"):
        packages[normalized]["version"] = version
    packages[normalized]["evidence"].append(evidence)


def _normalize_package_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _risky_package_map(config: dict) -> dict[str, str]:
    risky: dict[str, str] = {}
    for item in config.get("risky_packages", []) if isinstance(config, dict) else []:
        if isinstance(item, str):
            risky[_normalize_package_name(item)] = "Configured as risky package"
        elif isinstance(item, dict) and item.get("name"):
            reason = item.get("reason") or "Configured as risky package"
            safe_above = item.get("safe_above")
            if safe_above:
                reason = f"{reason}; safe above {safe_above}"
            risky[_normalize_package_name(str(item["name"]))] = str(reason)
    return risky


def _parse_requirements(text: str, evidence: str) -> dict[str, dict[str, Any]]:
    packages: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned or cleaned.startswith(("-", "http:", "https:", "git+")):
            continue
        match = re.match(r"([A-Za-z0-9_.-]+)\s*(?:\[.*?\])?\s*([<>=!~]=?\s*[^;,\s]+)?", cleaned)
        if match:
            _record_package(packages, match.group(1), (match.group(2) or "").replace(" ", "") or None, evidence)
    return packages


def _parse_pipfile(text: str, evidence: str) -> dict[str, dict[str, Any]]:
    packages: dict[str, dict[str, Any]] = {}
    current_section = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            current_section = stripped.strip("[]").lower()
            continue
        if current_section not in {"packages", "dev-packages"} or "=" not in stripped:
            continue
        name, value = stripped.split("=", 1)
        version = value.strip().strip('"').strip("'")
        _record_package(packages, name.strip().strip('"').strip("'"), None if version == "*" else version, evidence)
    return packages


def _parse_pipfile_lock(text: str, evidence: str) -> dict[str, dict[str, Any]]:
    packages: dict[str, dict[str, Any]] = {}
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return packages
    for section in ("default", "develop"):
        for name, detail in payload.get(section, {}).items():
            version = detail.get("version") if isinstance(detail, dict) else None
            _record_package(packages, name, version, evidence)
    return packages


def _parse_pyproject(text: str, evidence: str) -> dict[str, dict[str, Any]]:
    packages: dict[str, dict[str, Any]] = {}
    dependency_patterns = [
        r"dependencies\s*=\s*\[(.*?)\]",
        r"requires\s*=\s*\[(.*?)\]",
    ]
    for pattern in dependency_patterns:
        for block in re.findall(pattern, text, flags=re.DOTALL):
            for value in re.findall(r"""["']([^"']+)["']""", block):
                _record_requirement_value(packages, value, evidence)
    for name, version in re.findall(r"""^\s*([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']""", text, flags=re.MULTILINE):
        _record_package(packages, name, None if version == "*" else version, evidence)
    return packages


def _parse_setup_py(text: str, evidence: str) -> dict[str, dict[str, Any]]:
    packages: dict[str, dict[str, Any]] = {}
    for block in re.findall(r"(?:install_requires|requires)\s*=\s*\[(.*?)\]", text, flags=re.DOTALL):
        for value in re.findall(r"""["']([^"']+)["']""", block):
            _record_requirement_value(packages, value, evidence)
    return packages


def _parse_setup_cfg(text: str, evidence: str) -> dict[str, dict[str, Any]]:
    packages: dict[str, dict[str, Any]] = {}
    in_options = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_options = stripped.lower() == "[options]"
            continue
        if in_options and stripped and not stripped.startswith(("install_requires", "=")):
            _record_requirement_value(packages, stripped, evidence)
    return packages


def _parse_poetry_lock(text: str, evidence: str) -> dict[str, dict[str, Any]]:
    packages: dict[str, dict[str, Any]] = {}
    current_name: str | None = None
    current_version: str | None = None
    for line in text.splitlines() + ["[[package]]"]:
        stripped = line.strip()
        if stripped == "[[package]]":
            if current_name:
                _record_package(packages, current_name, current_version, evidence)
            current_name = None
            current_version = None
        elif stripped.startswith("name ="):
            current_name = stripped.split("=", 1)[1].strip().strip('"').strip("'")
        elif stripped.startswith("version ="):
            current_version = stripped.split("=", 1)[1].strip().strip('"').strip("'")
    return packages


def _record_requirement_value(packages: dict[str, dict[str, Any]], value: str, evidence: str) -> None:
    match = re.match(r"([A-Za-z0-9_.-]+)\s*(?:\[.*?\])?\s*([<>=!~]=?\s*[^;,\s]+)?", value.strip())
    if match:
        _record_package(packages, match.group(1), (match.group(2) or "").replace(" ", "") or None, evidence)


def _extract_python_versions(text: str) -> set[str]:
    versions: set[str] = set()
    for pattern in (
        r"python_version\s*=\s*['\"]([^'\"]+)['\"]",
        r"python_full_version\s*=\s*['\"]([^'\"]+)['\"]",
        r"requires-python\s*=\s*['\"]([^'\"]+)['\"]",
        r"python_requires\s*=\s*['\"]([^'\"]+)['\"]",
        r"python-([\d.]+)",
        r"^\s*(\d+\.\d+(?:\.\d+)?)\s*$",
    ):
        versions.update(match.strip() for match in re.findall(pattern, text, flags=re.MULTILINE))
    return versions


def _manager_name(manager: str) -> str:
    return {
        "pip": "pip",
        "pipenv": "Pipenv",
        "poetry": "Poetry",
        "pyproject": "pyproject.toml",
        "setuptools": "setuptools",
    }.get(manager, manager)
