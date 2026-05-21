from __future__ import annotations

from datetime import datetime, timezone
from importlib import import_module
from pathlib import Path

from .models import RadarReport, TechEntry
from .standards.golden_state import compute_score, run_checks


DETECTOR_ORDER = [
    "python",
    "javascript",
    "django",
    "fastapi",
    "docker",
    "aws",
    "database",
    "frontend",
    "deployment",
    "ci_cd",
    "security",
]

CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
VALID_CATEGORIES = {
    "language",
    "backend_framework",
    "frontend_framework",
    "database",
    "cache",
    "queue",
    "cloud_service",
    "containerisation",
    "infrastructure",
    "ci_cd",
    "auth_security",
    "testing",
    "observability",
    "api_layer",
    "runtime",
    "bundler",
    "package_manager",
    "other",
}
CATEGORY_ALIASES = {
    "framework": "backend_framework",
    "django_app": "other",
    "django_contrib_app": "backend_framework",
    "application_server": "runtime",
    "dependency_risk": "other",
    "cloud": "cloud_service",
    "security": "auth_security",
    "messaging / cache": "cache",
    "data access": "database",
    "realtime": "queue",
    "ci/cd": "ci_cd",
    "ci-cd": "ci_cd",
}
VALID_STATUSES = {"active", "suspected", "deprecated"}


def _merge_entries(entries: list[TechEntry]) -> list[TechEntry]:
    merged: dict[tuple[str, str], TechEntry] = {}
    for raw_entry in entries:
        entry = _normalize_entry(raw_entry)
        key = (entry.name.lower(), entry.category)
        if key not in merged:
            merged[key] = TechEntry(
                name=entry.name,
                category=entry.category,
                version=entry.version,
                source_files=sorted(set(entry.source_files)),
                status=entry.status,
                confidence=entry.confidence,
                risky=entry.risky,
                notes=entry.notes,
            )
            continue

        existing = merged[key]
        existing.source_files = sorted(set(existing.source_files) | set(entry.source_files))
        if CONFIDENCE_RANK.get(entry.confidence, 0) > CONFIDENCE_RANK.get(existing.confidence, 0):
            existing.confidence = entry.confidence
        if not existing.version and entry.version:
            existing.version = entry.version
        elif entry.version and entry.confidence == "high" and existing.confidence != "high":
            existing.version = entry.version
        existing.risky = existing.risky or entry.risky
        if entry.notes and entry.notes not in existing.notes:
            existing.notes = "; ".join(filter(None, [existing.notes, entry.notes]))

    return sorted(merged.values(), key=lambda item: (item.category, item.name.lower(), item.version))


def _normalize_entry(entry: TechEntry) -> TechEntry:
    category = entry.category.strip()
    category = CATEGORY_ALIASES.get(category.lower(), category.lower())
    if category not in VALID_CATEGORIES:
        category = "other"
    status = entry.status if entry.status in VALID_STATUSES else "active"
    confidence = entry.confidence if entry.confidence in CONFIDENCE_RANK else "medium"
    return TechEntry(
        name=entry.name,
        category=category,
        version=entry.version or "",
        source_files=sorted(set(entry.source_files or [])),
        status=status,
        confidence=confidence,
        risky=bool(entry.risky),
        notes=entry.notes or "",
    )


def scan(repo_path: str, config: dict) -> RadarReport:
    root = Path(repo_path).expanduser().resolve()
    config = _with_output_excluded(config)
    technologies: list[TechEntry] = []
    secret_warnings: list[dict] = []

    for detector_name in DETECTOR_ORDER:
        module = import_module(f".detectors.{detector_name}", package=__package__)
        if detector_name == "security" and hasattr(module, "collect_secret_warnings"):
            secret_warnings = module.collect_secret_warnings(str(root), config)
        detected = module.detect(str(root), {**config, "_technologies": technologies})
        technologies = _merge_entries(technologies + detected)

    golden_checks = run_checks(str(root), config, technologies, secret_warnings)
    score, band = compute_score(golden_checks, config)
    risky_deps = sorted(
        [entry for entry in technologies if entry.risky],
        key=lambda item: (item.category, item.name.lower()),
    )

    return RadarReport(
        schema_version="1.0",
        scan_time=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        repo_path=str(root),
        technologies=technologies,
        golden_state_score=score,
        golden_state_band=band,
        golden_checks=golden_checks,
        risky_deps=risky_deps,
        secret_warnings=secret_warnings,
    )


def _with_output_excluded(config: dict) -> dict:
    effective = dict(config)
    excludes = list(effective.get("exclude_paths", []))
    output_dir = str(effective.get("output_dir", ".technology-radar")).strip()
    if output_dir:
        excludes.append(output_dir)
        excludes.append(Path(output_dir).name)
    effective["exclude_paths"] = sorted(set(str(item).strip() for item in excludes if str(item).strip()))
    return effective
