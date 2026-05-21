"""Security tooling and secret-risk detector."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import TechEntry, iter_files, make_entry, read_text, relative_path


SECURITY_FILES = {
    ".semgrep.yml": ("Semgrep", 0.95),
    ".semgrep.yaml": ("Semgrep", 0.95),
    ".snyk": ("Snyk", 0.95),
    ".trivyignore": ("Trivy", 0.75),
    "bandit.yml": ("Bandit", 0.9),
    ".bandit": ("Bandit", 0.9),
    "safety-policy.yml": ("Safety", 0.9),
    "safety-policy.yaml": ("Safety", 0.9),
    ".pre-commit-config.yaml": ("pre-commit", 0.8),
    ".pre-commit-config.yml": ("pre-commit", 0.8),
}

SECURITY_COMMANDS = {
    "bandit": ("Bandit", 0.95),
    "safety check": ("Safety", 0.95),
    "pip-audit": ("pip-audit", 0.95),
    "semgrep": ("Semgrep", 0.9),
    "trivy": ("Trivy", 0.9),
    "snyk": ("Snyk", 0.9),
    "gitleaks": ("Gitleaks", 0.9),
    "detect-secrets": ("detect-secrets", 0.9),
    "trufflehog": ("TruffleHog", 0.9),
    "codeql-action": ("GitHub CodeQL", 0.9),
}

SECRET_FILE_NAMES = {
    ".env",
    "config.ini",
    "settings.ini",
    "credentials",
    "credentials.json",
    "secrets.json",
}
AUTH_PACKAGES = {
    "pyjwt": "PyJWT",
    "python-jose": "python-jose",
    "passlib": "passlib",
    "cryptography": "cryptography",
    "django-allauth": "django-allauth",
    "authlib": "Authlib",
    "oauthlib": "OAuthLib",
}

SECRET_PATTERNS = {
    "AWS access key id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b"),
    "Private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "Generic secret assignment": re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd)\b\s*[:=]\s*['\"]?[^'\"\s#]{8,}"
    ),
}

TEXT_SUFFIXES = (
    ".cfg",
    ".conf",
    ".env",
    ".ini",
    ".json",
    ".properties",
    ".py",
    ".sh",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".yaml",
    ".yml",
)


def _candidate_secret_files(repo_path: str, config: dict[str, Any]) -> list[Path]:
    files = []
    for path in iter_files(repo_path, config):
        lower_name = path.name.lower()
        if lower_name in SECRET_FILE_NAMES or path.suffix.lower() in TEXT_SUFFIXES:
            files.append(path)
    return files


def collect_secret_warnings(repo_path: str, config: dict[str, Any]) -> list[dict]:
    """Collect secret-risk warnings without returning matched secret values."""

    warnings: list[dict] = []
    for path in _candidate_secret_files(repo_path, config):
        rel = relative_path(path, repo_path)
        text = read_text(path, max_bytes=500_000)
        if not text:
            continue

        for line_number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for label, pattern in SECRET_PATTERNS.items():
                if pattern.search(line):
                    # IMPORTANT: matched value is intentionally discarded
                    warnings.append(
                        {
                            "file": rel,
                            "line": line_number,
                            "pattern": label,
                            "value_redacted": True,
                        }
                    )
                    break

    return warnings


def detect(repo_path: str, config: dict[str, Any]) -> list[TechEntry]:
    """Detect security scanning tools and expose secret-risk presence."""

    evidence: dict[str, list[str]] = {}
    confidence: dict[str, float] = {}

    security_names = {name.lower() for name in SECURITY_FILES}
    for path in iter_files(repo_path, config, names=security_names):
        rel = relative_path(path, repo_path)
        name, score = SECURITY_FILES[path.name.lower()]
        evidence.setdefault(name, []).append(rel)
        confidence[name] = max(confidence.get(name, 0), score)

    for path in iter_files(repo_path, config, suffixes=(".yml", ".yaml", ".toml", ".json", ".txt", ".cfg", ".ini")):
        rel = relative_path(path, repo_path)
        lower_text = read_text(path).lower()
        if not lower_text:
            continue
        for needle, (name, score) in SECURITY_COMMANDS.items():
            if needle in lower_text:
                evidence.setdefault(name, []).append(rel)
                confidence[name] = max(confidence.get(name, 0), score)
        if path.name in {"requirements.txt", "Pipfile", "pyproject.toml", "setup.cfg"} or path.name.startswith("requirements"):
            for package, display in AUTH_PACKAGES.items():
                if re.search(rf"(?im)^\s*{re.escape(package)}(?:\[.*?\])?\s*(?:[=<>~!]|$)", lower_text):
                    evidence.setdefault(display, []).append(rel)
                    confidence[display] = max(confidence.get(display, 0), 0.95)

    secret_warnings = collect_secret_warnings(repo_path, config)
    if secret_warnings:
        evidence["Potential Secret Exposure"] = sorted({warning["file"] for warning in secret_warnings})
        confidence["Potential Secret Exposure"] = 0.65

    return [
        make_entry(
            name,
            "Security",
            paths,
            confidence=confidence.get(name, 0.75),
            metadata={"detector": "security"},
        )
        for name, paths in sorted(evidence.items())
    ]
