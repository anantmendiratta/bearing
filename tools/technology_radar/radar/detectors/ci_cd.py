"""CI/CD technology detector."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import TechEntry, iter_files, make_entry, read_text, relative_path


CI_FILES = {
    ".travis.yml": ("Travis CI", 0.95),
    ".gitlab-ci.yml": ("GitLab CI", 0.95),
    "circle.yml": ("CircleCI", 0.85),
    "jenkinsfile": ("Jenkins", 0.95),
    "azure-pipelines.yml": ("Azure Pipelines", 0.95),
    "azure-pipelines.yaml": ("Azure Pipelines", 0.95),
    "bitbucket-pipelines.yml": ("Bitbucket Pipelines", 0.95),
    ".drone.yml": ("Drone CI", 0.9),
    "buildkite.yml": ("Buildkite", 0.9),
}

ACTION_USES = {
    "actions/checkout": "GitHub Actions Checkout",
    "actions/setup-python": "GitHub Actions Python Setup",
    "actions/setup-node": "GitHub Actions Node Setup",
    "docker/build-push-action": "Docker Build Push Action",
    "github/codeql-action": "GitHub CodeQL Action",
}


def _workflow_files(repo_path: str, config: dict[str, Any]) -> list[Path]:
    return [
        path
        for path in iter_files(
            repo_path,
            config,
            suffixes=(".yml", ".yaml"),
        )
        if ".github/workflows/" in path.as_posix()
    ]


def detect(repo_path: str, config: dict[str, Any]) -> list[TechEntry]:
    """Detect CI/CD platforms and common workflow actions."""

    evidence: dict[str, list[str]] = {}
    confidence: dict[str, float] = {}

    for path in _workflow_files(repo_path, config):
        rel = relative_path(path, repo_path)
        text = read_text(path).lower()
        evidence.setdefault("GitHub Actions", []).append(rel)
        confidence["GitHub Actions"] = max(confidence.get("GitHub Actions", 0), 0.98)

        if "workflow_dispatch" in text:
            evidence.setdefault("GitHub Actions Manual Dispatch", []).append(rel)
            confidence["GitHub Actions Manual Dispatch"] = 0.85
        if "pull_request" in text:
            evidence.setdefault("GitHub Actions Pull Request Trigger", []).append(rel)
            confidence["GitHub Actions Pull Request Trigger"] = 0.8
        if "push:" in text or "push\n" in text:
            evidence.setdefault("GitHub Actions Push Trigger", []).append(rel)
            confidence["GitHub Actions Push Trigger"] = 0.8

        for needle, action_name in ACTION_USES.items():
            if needle in text:
                evidence.setdefault(action_name, []).append(rel)
                confidence[action_name] = 0.9

    ci_names = {name.lower() for name in CI_FILES}
    for path in iter_files(repo_path, config, names=ci_names):
        rel = relative_path(path, repo_path)
        name, score = CI_FILES[path.name.lower()]
        evidence.setdefault(name, []).append(rel)
        confidence[name] = max(confidence.get(name, 0), score)

    return [
        make_entry(
            name,
            "CI/CD",
            paths,
            confidence=confidence.get(name, 0.75),
            metadata={"detector": "ci_cd"},
        )
        for name, paths in sorted(evidence.items())
    ]

