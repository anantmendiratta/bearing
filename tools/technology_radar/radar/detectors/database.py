from __future__ import annotations

import inspect
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from ..models import TechEntry  # type: ignore
except Exception:  # pragma: no cover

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
TEXT_SUFFIXES = {".cfg", ".conf", ".env", ".ini", ".py", ".toml", ".txt", ".yaml", ".yml"}
DEPENDENCIES = {
    "psycopg2": "PostgreSQL",
    "psycopg2-binary": "PostgreSQL",
    "asyncpg": "PostgreSQL",
    "pg8000": "PostgreSQL",
    "mysqlclient": "MySQL",
    "pymysql": "MySQL",
    "mysql-connector-python": "MySQL",
    "sqlite": "SQLite",
    "redis": "Redis",
    "django-redis": "Redis",
    "celery": "Celery",
    "django-celery-beat": "Celery",
    "django-celery-results": "Celery",
}
URL_HINTS = {
    "postgres://": "PostgreSQL",
    "postgresql://": "PostgreSQL",
    "mysql://": "MySQL",
    "sqlite://": "SQLite",
    "redis://": "Redis",
    "rediss://": "Redis",
}
DJANGO_ENGINES = {
    "django.db.backends.postgresql": "PostgreSQL",
    "django.db.backends.mysql": "MySQL",
    "django.db.backends.sqlite3": "SQLite",
    "django.db.backends.oracle": "Oracle Database",
}


def detect(repo_path: str, config: dict) -> list[TechEntry]:
    """Detect databases, queues/caches, migrations, and Celery integration."""
    root = Path(repo_path)
    if not root.exists():
        return []

    evidence: dict[str, set[str]] = {}
    migration_files: set[str] = set()

    for path in _iter_files(root, config):
        rel = _rel(root, path)
        if _is_migration(path):
            migration_files.add(rel)

        if path.name in {"Pipfile", "pyproject.toml", "requirements.txt", "requirements-dev.txt", "setup.cfg", "setup.py"}:
            text = _read_text(path)
            lower_text = text.lower()
            for dependency, label in DEPENDENCIES.items():
                if dependency in lower_text:
                    _add(evidence, label, f"Dependency `{dependency}` in {rel}")

        if path.suffix.lower() in TEXT_SUFFIXES or path.name.startswith(".env"):
            text = _read_text(path)
            lower_text = text.lower()
            for token, label in URL_HINTS.items():
                if token in lower_text:
                    _add(evidence, label, f"Connection URL `{token}` in {rel}")
            for engine, label in DJANGO_ENGINES.items():
                if engine in text:
                    _add(evidence, label, f"Django database engine `{engine}` in {rel}")
            if re.search(r"\bDATABASES\s*=", text):
                _add(evidence, "Django ORM", f"Django `DATABASES` setting in {rel}")
            if re.search(r"\bDATABASE_URL\b", text):
                _add(evidence, "Database URL Configuration", f"`DATABASE_URL` reference in {rel}")
            if re.search(r"\b(CACHES|CACHE_URL|REDIS_URL|CELERY_BROKER_URL|CELERY_RESULT_BACKEND)\b", text):
                _add(evidence, "Redis", f"Cache/broker setting in {rel}")
            if re.search(r"\bcelery\b|from\s+celery\s+import|import\s+celery", lower_text):
                _add(evidence, "Celery", f"Celery usage in {rel}")

    if migration_files:
        _add(evidence, "Django Migrations", f"Django migration files present, for example {sorted(migration_files)[0]}")

    entries: list[TechEntry] = []
    for label, lines in sorted(evidence.items()):
        entries.append(
            _entry(
                name=label,
                category=_category_for(label),
                confidence=_confidence_for(label, lines),
                evidence=sorted(lines)[:15],
                files=_files_from_lines(lines),
                description=_description_for(label),
                tags=_tags_for(label),
            )
        )
    return entries


def _category_for(label: str) -> str:
    if label in {"Redis", "Celery"}:
        return "Messaging / Cache"
    if label in {"Django ORM", "Django Migrations", "Database URL Configuration"}:
        return "Data Access"
    return "Database"


def _confidence_for(label: str, lines: set[str]) -> float:
    if any("engine" in line.lower() or "connection url" in line.lower() for line in lines):
        return 0.92
    if label in {"Django Migrations", "Django ORM"}:
        return 0.86
    return 0.82


def _description_for(label: str) -> str:
    descriptions = {
        "Redis": "Redis detected as a cache, broker, or dependency.",
        "Celery": "Celery task queue integration detected.",
        "Django ORM": "Django database configuration detected.",
        "Django Migrations": "Django schema migration files detected.",
        "Database URL Configuration": "Database connection URL configuration detected.",
    }
    return descriptions.get(label, f"{label} database usage detected.")


def _tags_for(label: str) -> list[str]:
    if label == "Celery":
        return ["queue", "tasks"]
    if label == "Redis":
        return ["cache", "broker"]
    if label.startswith("Django"):
        return ["django", "orm"]
    return ["database"]


def _is_migration(path: Path) -> bool:
    return path.suffix == ".py" and "migrations" in path.parts and path.name != "__init__.py"


def _iter_files(root: Path, config: dict) -> list[Path]:
    exclude_parts = DEFAULT_EXCLUDES | set(config.get("exclude_paths") or [])
    return [path for path in root.rglob("*") if path.is_file() and not _is_excluded(root, path, exclude_parts)]


def _is_excluded(root: Path, path: Path, exclude_parts: set[str]) -> bool:
    rel_parts = path.relative_to(root).parts
    rel_path = "/".join(rel_parts)
    return any(part in exclude_parts for part in rel_parts) or rel_path in exclude_parts or any(rel_path.startswith(f"{item}/") for item in exclude_parts)


def _read_text(path: Path, limit: int = 1_000_000) -> str:
    try:
        if path.stat().st_size > limit:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _add(bucket: dict[str, set[str]], key: str, evidence: str) -> None:
    bucket.setdefault(key, set()).add(evidence)


def _files_from_lines(lines: set[str]) -> list[str]:
    files: set[str] = set()
    for line in lines:
        match = re.search(r"\bin ([^`]+)$|example ([^`]+)$", line)
        if match:
            files.add((match.group(1) or match.group(2)).strip())
    return sorted(files)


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
        "metadata": {"tags": kwargs.get("tags") or [], "detector": "database"},
        "detector": "database",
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
