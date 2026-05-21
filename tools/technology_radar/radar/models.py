from __future__ import annotations

from dataclasses import dataclass


@dataclass
class TechEntry:
    name: str
    category: str
    version: str
    source_files: list[str]
    status: str
    confidence: str
    risky: bool
    notes: str


@dataclass
class GoldenCheck:
    id: str
    name: str
    category: str
    status: str
    evidence: list[str]
    recommendation: str
    severity: str
    weight: float


@dataclass
class RadarReport:
    schema_version: str
    scan_time: str
    repo_path: str
    technologies: list[TechEntry]
    golden_state_score: int
    golden_state_band: str
    golden_checks: list[GoldenCheck]
    risky_deps: list[TechEntry]
    secret_warnings: list[dict]

