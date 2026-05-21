from __future__ import annotations

import ast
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
SETTING_NAMES = {"INSTALLED_APPS", "DATABASES", "CACHES", "CHANNEL_LAYERS"}


def detect(repo_path: str, config: dict) -> list[TechEntry]:
    root = Path(repo_path).resolve()
    exclude_paths = _exclude_paths(config)
    files = _iter_files(root, exclude_paths)

    manifest_hits = _find_manifest_hits(root, files)
    settings_hits = _find_settings_hits(root, files)
    manage_py = sorted(_rel(path, root) for path in files if path.name == "manage.py")

    entries: list[TechEntry] = []
    django_evidence = sorted(set(manifest_hits.get("django", [])) | set(manage_py) | set(settings_hits["evidence"]))
    if django_evidence:
        entries.append(
            _entry(
                "Django",
                "framework",
                version=manifest_hits.get("versions", {}).get("django"),
                confidence="high" if settings_hits["evidence"] or manifest_hits.get("django") else "medium",
                evidence=django_evidence,
                metadata={
                    "manage_py": manage_py,
                    "settings_files": sorted(settings_hits["evidence"]),
                    "installed_apps": sorted(settings_hits["installed_apps"]),
                    "database_engines": sorted(settings_hits["database_engines"]),
                    "cache_backends": sorted(settings_hits["cache_backends"]),
                    "channel_layer_backends": sorted(settings_hits["channel_layer_backends"]),
                },
            )
        )

    for app in sorted(settings_hits["installed_apps"]):
        category = "django_contrib_app" if app.startswith("django.contrib.") else "django_app"
        entries.append(
            _entry(
                app,
                category,
                confidence="high",
                evidence=sorted(settings_hits["app_evidence"].get(app, [])),
                metadata={"setting": "INSTALLED_APPS"},
            )
        )

    for engine in sorted(settings_hits["database_engines"]):
        entries.append(
            _entry(
                _database_name(engine),
                "database",
                confidence="high",
                evidence=sorted(settings_hits["database_evidence"].get(engine, [])),
                metadata={"django_engine": engine, "setting": "DATABASES"},
            )
        )

    for backend in sorted(settings_hits["cache_backends"]):
        entries.append(
            _entry(
                _cache_name(backend),
                "cache",
                confidence="high",
                evidence=sorted(settings_hits["cache_evidence"].get(backend, [])),
                metadata={"django_backend": backend, "setting": "CACHES"},
            )
        )

    for backend in sorted(settings_hits["channel_layer_backends"]):
        entries.append(
            _entry(
                _channel_layer_name(backend),
                "realtime",
                confidence="high",
                evidence=sorted(settings_hits["channel_evidence"].get(backend, [])),
                metadata={"django_backend": backend, "setting": "CHANNEL_LAYERS"},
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
    setting = metadata.get("setting")
    notes_parts = [f"Detected from {setting}" if setting else ""]
    if evidence:
        notes_parts.append("Evidence: " + ", ".join(evidence[:5]))
    payload = {
        "name": name,
        "category": category,
        "version": version or "",
        "source_files": evidence,
        "status": "active",
        "confidence": confidence,
        "risky": False,
        "notes": "; ".join(part for part in notes_parts if part),
        "evidence": evidence,
        "metadata": metadata,
        "detector": "django",
    }
    try:
        parameters = inspect.signature(TechEntry).parameters
        if any(param.kind == inspect.Parameter.VAR_KEYWORD for param in parameters.values()):
            return TechEntry(**payload)
        return TechEntry(**{key: value for key, value in payload.items() if key in parameters})
    except Exception:
        return TechEntry(**payload)


def _find_manifest_hits(root: Path, files: list[Path]) -> dict[str, Any]:
    hits: dict[str, Any] = {"versions": {}}
    for path in files:
        if path.name not in PYTHON_MANIFESTS:
            continue
        text = _safe_read(path)
        if text is None:
            continue
        rel = _rel(path, root)
        for package, version in _manifest_packages(text).items():
            normalized = _normalize_package_name(package)
            if normalized == "django":
                hits.setdefault("django", []).append(rel)
                if version:
                    hits["versions"]["django"] = version
    return hits


def _find_settings_hits(root: Path, files: list[Path]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "evidence": set(),
        "installed_apps": set(),
        "database_engines": set(),
        "cache_backends": set(),
        "channel_layer_backends": set(),
        "app_evidence": {},
        "database_evidence": {},
        "cache_evidence": {},
        "channel_evidence": {},
    }
    for path in files:
        if path.suffix != ".py":
            continue
        text = _safe_read(path)
        if text is None or not any(name in text for name in SETTING_NAMES):
            continue
        rel = _rel(path, root)
        settings = _literal_settings(text)
        if not settings and not re.search(r"\b(INSTALLED_APPS|DATABASES|CACHES|CHANNEL_LAYERS)\b\s*=", text):
            continue

        result["evidence"].add(rel)
        for app in _as_string_list(settings.get("INSTALLED_APPS")):
            result["installed_apps"].add(app)
            result["app_evidence"].setdefault(app, set()).add(rel)
        for engine in _database_engines(settings.get("DATABASES")):
            result["database_engines"].add(engine)
            result["database_evidence"].setdefault(engine, set()).add(rel)
        for backend in _backend_values(settings.get("CACHES")):
            result["cache_backends"].add(backend)
            result["cache_evidence"].setdefault(backend, set()).add(rel)
        for backend in _backend_values(settings.get("CHANNEL_LAYERS")):
            result["channel_layer_backends"].add(backend)
            result["channel_evidence"].setdefault(backend, set()).add(rel)

        if "CHANNEL_LAYERS" in text and not result["channel_layer_backends"]:
            backend = "channels.layers.InMemoryChannelLayer"
            result["channel_layer_backends"].add(backend)
            result["channel_evidence"].setdefault(backend, set()).add(rel)

    return result


def _literal_settings(text: str) -> dict[str, Any]:
    settings: dict[str, Any] = {}
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return settings
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if isinstance(target, ast.Name) and target.id in SETTING_NAMES:
                try:
                    settings[target.id] = ast.literal_eval(node.value)
                except (ValueError, SyntaxError):
                    settings.setdefault(target.id, None)
    return settings


def _as_string_list(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple, set)):
        return []
    return [item for item in value if isinstance(item, str) and item]


def _database_engines(value: Any) -> set[str]:
    engines: set[str] = set()
    if not isinstance(value, dict):
        return engines
    for config in value.values():
        if isinstance(config, dict) and isinstance(config.get("ENGINE"), str):
            engines.add(config["ENGINE"])
    return engines


def _backend_values(value: Any) -> set[str]:
    backends: set[str] = set()
    if not isinstance(value, dict):
        return backends
    for config in value.values():
        if isinstance(config, dict) and isinstance(config.get("BACKEND"), str):
            backends.add(config["BACKEND"])
    return backends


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


def _database_name(engine: str) -> str:
    lowered = engine.lower()
    if "postgresql" in lowered or "postgis" in lowered:
        return "PostgreSQL"
    if "mysql" in lowered:
        return "MySQL"
    if "sqlite" in lowered:
        return "SQLite"
    if "oracle" in lowered:
        return "Oracle Database"
    return engine


def _cache_name(backend: str) -> str:
    lowered = backend.lower()
    if "redis" in lowered:
        return "Redis"
    if "memcache" in lowered:
        return "Memcached"
    if "locmem" in lowered:
        return "Django local memory cache"
    if "database" in lowered:
        return "Django database cache"
    if "filebased" in lowered:
        return "Django file cache"
    return backend


def _channel_layer_name(backend: str) -> str:
    lowered = backend.lower()
    if "redis" in lowered:
        return "Django Channels Redis"
    if "inmemory" in lowered:
        return "Django Channels in-memory layer"
    return backend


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
