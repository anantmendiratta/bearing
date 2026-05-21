from __future__ import annotations

import inspect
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
PYTHON_MANIFESTS = {"requirements.txt", "Pipfile", "Pipfile.lock", "pyproject.toml", "setup.py", "setup.cfg"}
TARGET_PACKAGES = {"fastapi", "uvicorn", "gunicorn"}
FASTAPI_IMPORT_RE = re.compile(r"^\s*(?:from\s+fastapi\b\s+import\b|import\s+fastapi\b)", re.MULTILINE)
FASTAPI_APP_RE = re.compile(r"\bFastAPI\s*\(")


def detect(repo_path: str, config: dict) -> list[TechEntry]:
    root = Path(repo_path).resolve()
    exclude_paths = _exclude_paths(config)
    files = _iter_files(root, exclude_paths)

    package_hits = _find_manifest_hits(root, files)
    source_hits = _find_source_hits(root, files)
    entries: list[TechEntry] = []

    fastapi_evidence = sorted(set(package_hits.get("fastapi", {}).get("evidence", [])) | set(source_hits))
    if fastapi_evidence:
        entries.append(
            _entry(
                "FastAPI",
                "framework",
                version=package_hits.get("fastapi", {}).get("version"),
                confidence="high" if source_hits else "medium",
                evidence=fastapi_evidence,
                metadata={
                    "manifest_evidence": sorted(package_hits.get("fastapi", {}).get("evidence", [])),
                    "source_evidence": sorted(source_hits),
                },
            )
        )

    for package, display_name in (("uvicorn", "Uvicorn"), ("gunicorn", "Gunicorn")):
        detail = package_hits.get(package)
        if not detail:
            continue
        entries.append(
            _entry(
                display_name,
                "application_server",
                version=detail.get("version"),
                confidence="high",
                evidence=sorted(detail.get("evidence", [])),
                metadata={"package": package, "ecosystem": "python"},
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
        "detector": "fastapi",
    }
    try:
        parameters = inspect.signature(TechEntry).parameters
        if any(param.kind == inspect.Parameter.VAR_KEYWORD for param in parameters.values()):
            return TechEntry(**payload)
        return TechEntry(**{key: value for key, value in payload.items() if key in parameters})
    except Exception:
        return TechEntry(**payload)


def _find_manifest_hits(root: Path, files: list[Path]) -> dict[str, dict[str, Any]]:
    hits: dict[str, dict[str, Any]] = {}
    for path in files:
        if path.name not in PYTHON_MANIFESTS:
            continue
        text = _safe_read(path)
        if text is None:
            continue
        rel = _rel(path, root)
        for package, version in _manifest_packages(text).items():
            normalized = _normalize_package_name(package)
            if normalized not in TARGET_PACKAGES:
                continue
            hits.setdefault(normalized, {"version": version, "evidence": []})
            if version and not hits[normalized].get("version"):
                hits[normalized]["version"] = version
            hits[normalized]["evidence"].append(rel)
    return hits


def _find_source_hits(root: Path, files: list[Path]) -> list[str]:
    evidence: list[str] = []
    for path in files:
        if path.suffix != ".py":
            continue
        text = _safe_read(path)
        if text is None:
            continue
        if FASTAPI_IMPORT_RE.search(text) or FASTAPI_APP_RE.search(text):
            evidence.append(_rel(path, root))
    return sorted(evidence)


def _manifest_packages(text: str) -> dict[str, str | None]:
    packages: dict[str, str | None] = {}
    for line in text.splitlines():
        cleaned = line.split("#", 1)[0].strip().strip('"').strip("'")
        match = re.match(r"([A-Za-z0-9_.-]+)\s*(?:\[.*?\])?\s*([<>=!~]=?\s*[^;,\s]+)?", cleaned)
        if match:
            packages[match.group(1)] = _clean_version(match.group(2))
    for value in re.findall(r"""["']([A-Za-z0-9_.-]+(?:\[.*?\])?\s*[<>=!~]=?\s*[^"']+)["']""", text):
        match = re.match(r"([A-Za-z0-9_.-]+)\s*(?:\[.*?\])?\s*([<>=!~]=?\s*[^;,\s]+)?", value)
        if match:
            packages[match.group(1)] = _clean_version(match.group(2))
    return packages


def _clean_version(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.replace(" ", "").strip().strip("=").strip('"').strip("'")
    return None if cleaned in {"", "*"} else cleaned


def _normalize_package_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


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
